"""Claude (Anthropic) provider: snapshot normalization, limit-reset planning, login parsing, engine and console."""
import json
import sys
import tempfile
import time
import unittest
import uuid
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from tests.test_engine_and_providers import FakeCursor, _ensure_psycopg_stub, _unwrap
except ImportError:  # pragma: no cover - direct discovery from tests/
    from test_engine_and_providers import FakeCursor, _ensure_psycopg_stub, _unwrap

_ensure_psycopg_stub()

from quota_refresh import bindings, catalog, claude, console, console_pages, device, engine, imports, login, pricing, probe, profiles  # noqa: E402
from quota_refresh.console_ui import ViewContext, reset_context, set_context  # noqa: E402
from quota_refresh.quota import ProviderError  # noqa: E402

AT = 1_800_000_000
ISO = lambda ts: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))  # noqa: E731


def _usage(*, five=40, week=10, five_reset=AT + 3600, week_reset=AT + 3 * 86400, grants=None, eligible=True,
           next_id=None, exhausted=(), cooldown=None):
    return {
        "five_hour": {"utilization": five, "resets_at": ISO(five_reset)},
        "seven_day": {"utilization": week, "resets_at": ISO(week_reset)},
        "seven_day_opus": {"utilization": 100, "resets_at": ISO(week_reset)},
        "seven_day_sonnet": None,
        "extra_usage": {"is_enabled": False},
        "cedar_ember": {
            "eligible": eligible, "ineligible_reason": None if eligible else "plan", "at_limit": bool(exhausted),
            "exhausted": list(exhausted), "grants": grants or [], "next_grant_id": next_id,
            "weekly_resets_at": ISO(week_reset), "cooldown_until": ISO(cooldown) if cooldown else None,
        },
    }


def _grant(gid="g1", *, left=1, total=1, ends=AT + 2 * 86400, clears=("five_hour", "seven_day"), usable=True,
           requires_limit=True, kind="full", reason=None):
    return {"id": gid, "label": "Holiday reset", "resets_total": total, "resets_left": left, "starts_at": ISO(AT - 86400),
            "ends_at": ISO(ends), "clears": list(clears), "paused": False, "usable_now": usable,
            "use_requires_limit": requires_limit, "percent_used": {"five_hour": 100}, "blocking": [], "type": kind,
            "gives_back_weekly": False, "unavailable_reason": reason}


PROFILE = {"account": {"uuid": "acc-uuid", "email": "max@example.com", "has_claude_max": True},
           "organization": {"uuid": "0f0e0d0c-1111-2222-3333-444455556666", "name": "Personal",
                            "organization_type": "claude_max", "rate_limit_tier": "default_claude_max_20x"}}


class SnapshotTests(unittest.TestCase):
    def test_usage_document_maps_to_groups_cards_identity_and_plan(self):
        snap = claude.claude_snapshot(_usage(five=100, grants=[_grant(), _grant("g2", left=0, total=2)], next_id="g1",
                                             exhausted=["five_hour"]), PROFILE)
        self.assertEqual(set(snap["groups"]), {"Claude", "Opus"})
        main = snap["groups"]["Claude"]["windows"]
        self.assertEqual(main["five_hour"]["remaining"], 0.0)
        self.assertAlmostEqual(main["seven_day"]["remaining"], 0.9)
        self.assertEqual(main["five_hour"]["reset"], AT + 3600)
        self.assertEqual(snap["groups"]["Opus"]["windows"]["seven_day_opus"]["remaining"], 0.0)
        self.assertEqual(snap["identity"], {"user": "acc-uuid", "workspace": PROFILE["organization"]["uuid"]})
        self.assertEqual(snap["email"], "max@example.com")
        self.assertIsNone(snap["workspace_name"])  # personal orgs are not workspaces
        self.assertEqual(snap["plan"], "claude_max_20x")
        self.assertEqual(snap["card_count"], 1)
        cards = {c["id"]: c for c in snap["cards"]}
        self.assertEqual(cards["g1"]["status"], "available")
        self.assertEqual(cards["g2"]["status"], "used")
        self.assertEqual(cards["g1"]["type"], "claudeLimitReset")
        self.assertEqual(cards["g1"]["expires"], AT + 2 * 86400)
        self.assertEqual(snap["reset_program"]["next_grant_id"], "g1")
        self.assertEqual(snap["reset_program"]["exhausted"], ["five_hour"])

    def test_missing_program_and_bad_grants(self):
        usage = _usage()
        usage.pop("cedar_ember")
        snap = claude.claude_snapshot(usage, {})
        self.assertIsNone(snap["reset_program"])
        self.assertIsNone(snap["card_count"])
        bad = claude.claude_snapshot(_usage(grants=[{"id": "bad id!"}, {"no": "id"}], next_id="ghost"), {})
        self.assertEqual(bad["cards"], [])
        self.assertIsNone(bad["reset_program"]["next_grant_id"])
        with self.assertRaises(ProviderError):
            claude.claude_snapshot({"five_hour": None}, {})

    def test_team_plan_shows_workspace_name(self):
        team = {"account": {"uuid": "u"}, "organization": {"uuid": "o", "name": "Acme", "organization_type": "claude_team"}}
        snap = claude.claude_snapshot(_usage(), team)
        self.assertEqual(snap["plan"], "claude_team")
        self.assertEqual(snap["workspace_name"], "Acme")


class PlannerTests(unittest.TestCase):
    def snap(self, **kw):
        return claude.claude_snapshot(_usage(**kw), PROFILE)

    def test_limit_outlasting_grant_claims_now(self):
        # Weekly limit exhausted until after the grant expires: waiting would lose the grant.
        snap = self.snap(week=100, week_reset=AT + 5 * 86400, grants=[_grant(ends=AT + 2 * 86400)], next_id="g1")
        plan = claude.plan_claude_grants(snap, AT, lead_seconds=300)
        self.assertEqual(plan["g1"], {"due_at": AT, "expires": AT + 2 * 86400, "reason": "limit_outlasts_grant", "now": True})

    def test_unusable_grants_are_only_rechecked(self):
        snap = self.snap(week=100, week_reset=AT + 5 * 86400, grants=[_grant(usable=False, reason="needs_limit")])
        plan = claude.plan_claude_grants(snap, AT, lead_seconds=300)
        self.assertFalse(plan["g1"]["now"])
        self.assertEqual(plan["g1"]["due_at"], AT + 300)  # reason holds -> re-check in 5 minutes
        idle = claude.plan_claude_grants(self.snap(grants=[_grant(usable=False)]), AT, lead_seconds=300)
        self.assertEqual(idle["g1"], {"due_at": AT + 2 * 86400 - 300, "expires": AT + 2 * 86400, "reason": None, "now": False})

    def test_expiry_fallback_and_next_grant_gating(self):
        ends = AT + 200
        snap = self.snap(grants=[_grant("g1", ends=ends), _grant("g2", ends=ends + 10)], next_id="g2")
        plan = claude.plan_claude_grants(snap, AT, lead_seconds=300)
        self.assertEqual(plan["g2"]["reason"], "expiry_fallback")
        self.assertTrue(plan["g2"]["now"])
        self.assertFalse(plan["g1"]["now"])  # server wants g2 first

    def test_smart_rule_requires_long_block_and_opt_in(self):
        snap = self.snap(five=100, five_reset=AT + 4 * 3600, grants=[_grant(ends=AT + 2 * 86400)], next_id="g1")
        self.assertFalse(claude.plan_claude_grants(snap, AT, smart=False)["g1"]["now"])
        smart = claude.plan_claude_grants(snap, AT, smart=True)["g1"]
        self.assertEqual((smart["reason"], smart["now"]), ("session_block_long", True))
        short = self.snap(five=100, five_reset=AT + 20 * 60, grants=[_grant(ends=AT + 2 * 86400)], next_id="g1")
        self.assertFalse(claude.plan_claude_grants(short, AT, smart=True)["g1"]["now"])
        weekly = self.snap(week=100, week_reset=AT + 86400, grants=[_grant(ends=AT + 2 * 86400)], next_id="g1")
        self.assertFalse(claude.plan_claude_grants(weekly, AT, smart=True)["g1"]["now"])  # < half of 7 days

    def test_cooldown_and_ineligible(self):
        snap = self.snap(week=100, week_reset=AT + 5 * 86400, grants=[_grant()], next_id="g1", cooldown=AT + 600)
        plan = claude.plan_claude_grants(snap, AT)["g1"]
        self.assertEqual((plan["now"], plan["due_at"]), (False, AT + 600))
        self.assertEqual(claude.plan_claude_grants(self.snap(eligible=False, grants=[_grant()]), AT), {})

    def test_grant_not_clearing_the_exhausted_limit_waits(self):
        snap = self.snap(five=100, five_reset=AT + 3 * 86400, grants=[_grant(clears=("seven_day",))], next_id="g1")
        self.assertIsNone(claude.plan_claude_grants(snap, AT, smart=True)["g1"]["reason"])


class LoginParsingTests(unittest.TestCase):
    def test_code_state_and_callback_url(self):
        self.assertEqual(device._parse_claude_code_input("abc#st8", "st8"), "abc")
        self.assertEqual(device._parse_claude_code_input("abc", "st8"), "abc")
        url = "https://platform.claude.com/oauth/code/callback?code=xyz&state=st8"
        self.assertEqual(device._parse_claude_code_input(url, "st8"), "xyz")
        for bad in ("abc#other", "", "a b#st8", "https://evil.example/oauth/code/callback?code=x&state=st8"):
            with self.assertRaises(ValueError):
                device._parse_claude_code_input(bad, "st8")

    def test_credential_import_rejects_unsupported_tokens_and_refreshes_once(self):
        with self.assertRaisesRegex(ValueError, "setup-token"):
            login._build_claude_oauth("sk-ant-oat01-abc")
        with self.assertRaisesRegex(ValueError, "API Key"):
            login._build_claude_oauth("sk-ant-api03-abc")
        with self.assertRaisesRegex(ValueError, "refresh_token"):
            login._build_claude_oauth(json.dumps({"claudeAiOauth": {"accessToken": "sk-ant-oat01-x"}}))
        fresh = {"accessToken": "a", "refreshToken": "sk-ant-ort01-new"}
        with mock.patch.object(claude, "refresh_tokens", return_value=fresh) as refresh:
            doc = {"claudeAiOauth": {"accessToken": "old", "refreshToken": "sk-ant-ort01-old", "subscriptionType": "max"}}
            self.assertEqual(login._build_claude_oauth(json.dumps(doc)), fresh)
            refresh.assert_called_once_with({"subscriptionType": "max", "refreshToken": "sk-ant-ort01-old"})
            login._build_claude_oauth("sk-ant-ort01-bare")
            self.assertEqual(refresh.call_args.args[0], {"refreshToken": "sk-ant-ort01-bare"})

    def test_batch_import_parsing(self):
        entries = imports.split_credential_entries("claude", "sk-ant-ort01-a\nsk-ant-ort01-b\n")
        self.assertEqual(len(entries), 2)
        self.assertTrue(all("sk-ant-ort01" not in e.description for e in entries))
        files = [("creds.json", json.dumps({"claudeAiOauth": {"refreshToken": "sk-ant-ort01-c"}}))]
        self.assertEqual(len(imports.split_credential_entries("claude", "", files)), 1)
        for text in ("sk-ant-oat01-x", "sk-ant-api03-x", "1//google"):
            with self.assertRaises(ValueError):
                imports.split_credential_entries("claude", text)
        with self.assertRaises(ValueError):
            imports.split_credential_entries("codex", "sk-ant-ort01-a")

    def test_probe_classifies_grant_use(self):
        prev = {"cards": [{"id": "g1", "uses_left": 2, "expires": AT + 999}]}
        self.assertEqual(probe.classify_card_reset("claude", prev, {"cards": [{"id": "g1", "uses_left": 1}]}, AT - 60, AT),
                         "card_reset")
        self.assertEqual(probe.classify_card_reset("claude", prev, {"cards": []}, AT - 60, AT), "card_reset")
        self.assertIsNone(probe.classify_card_reset("claude", prev, prev, AT - 60, AT))


class ClientTests(unittest.TestCase):
    def test_claim_posts_official_idempotent_request(self):
        client = claude.Claude(mock.Mock(home=Path("/nonexistent")))
        calls = []

        def fake_api(method, path, *, body=None):
            calls.append((method, path, body))
            return {"result": "reset", "resets_left": 0, "cleared": ["five_hour"], "extra": "ignored"}

        with mock.patch.object(client, "profile_meta", return_value=PROFILE), mock.patch.object(client, "_api", fake_api):
            res = client.claim("g1", "0f0e0d0c11112222")
        self.assertEqual(res, {"result": "reset", "reason": None, "resets_left": 0, "cleared": ["five_hour"]})
        self.assertEqual(calls, [("POST", f"/api/organizations/{PROFILE['organization']['uuid']}/reset_rate_limits",
                                  {"program": "cedar_ember", "grant_id": "g1", "request_id": "0f0e0d0c11112222"})])
        with self.assertRaises(ProviderError):
            client.claim("bad id", "r")
        with mock.patch.object(client, "profile_meta", return_value=PROFILE), \
                mock.patch.object(client, "_api", return_value={"result": "weird"}):
            self.assertEqual(client.claim("g1", "r1")["result"], "unavailable")


class ActionDB:
    """Just enough SQL for queue_claude_grants / claim_claude_one."""

    def __init__(self):
        self.actions = {}
        self.seq = 0

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        args = tuple(_unwrap(a) for a in args)
        if s.startswith("UPDATE actions SET state='done',outcome=COALESCE(outcome,'observed_redeemed')"):
            acct, gen, _like, ids = args
            for a in self.actions.values():
                if a["state"] == "pending" and a["event_key"].startswith("claude:") and a["target"] not in ids:
                    a.update(state="done", outcome=a["outcome"] or "observed_redeemed")
            return FakeCursor([])
        if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,expires,context)"):
            acct, gen, target, key, req, due, created, expires, ctx = args
            for a in self.actions.values():
                if a["event_key"] == key:
                    if a["state"] == "pending":
                        a.update(expires=expires, due_at=due)
                        a["context"] = {**{k: v for k, v in a["context"].items() if k != "reason"}, **ctx}
                    return FakeCursor([dict(a)])
            self.seq += 1
            self.actions[self.seq] = {"id": self.seq, "account": acct, "generation": gen, "kind": "redeem", "target": target,
                                      "event_key": key, "request_id": req, "state": "pending", "due_at": due,
                                      "created_at": created, "expires": expires, "context": dict(ctx), "attempts": 0,
                                      "attempted_at": None, "outcome": None, "evidence": {}}
            return FakeCursor([dict(self.actions[self.seq])])
        if s.startswith("UPDATE actions SET state='expired'"):
            return FakeCursor([])
        if s.startswith("SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='redeem' AND state IN"):
            _acct, _gen, at, auto = args
            rows = sorted((a for a in self.actions.values() if a["state"] in ("pending", "dispatching") and a["due_at"] <= at
                           and (auto or (a["state"] == "dispatching" and a["outcome"] == "uncertain"))),
                          key=lambda a: (a["expires"] is None, a["expires"], a["id"]))
            return FakeCursor([dict(r) for r in rows[:1]])
        if s.startswith("UPDATE actions SET due_at=%s,context=%s WHERE id=%s"):
            self.actions[args[2]].update(due_at=args[0], context=args[1])
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='dispatching'"):
            at, due, ctx, aid = args
            self.actions[aid].update(state="dispatching", attempts=self.actions[aid]["attempts"] + 1, attempted_at=at,
                                     due_at=due, outcome="uncertain", context=ctx)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET due_at=%s WHERE id=%s"):
            self.actions[args[1]]["due_at"] = args[0]
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state=%s,outcome=%s,due_at=%s,request_id=%s,context=%s WHERE id=%s"):
            state, outcome, due, req, ctx, aid = args
            self.actions[aid].update(state=state, outcome=outcome, due_at=due, request_id=req, context=ctx)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET evidence=%s WHERE id=%s"):
            self.actions[args[1]]["evidence"] = args[0]
            return FakeCursor([])
        raise AssertionError(s)


class EngineTests(unittest.TestCase):
    def cycle(self, snap, *, redeem=True, smart=False, result="reset"):
        db = ActionDB()
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen = db, "claude_aaaaaaaaaaaaaaaa", "g1"
        cyc.a = {"provider": "claude", "redeem": redeem, "smart_redeem": smart, "lead_seconds": 300, "poll_seconds": 600,
                 "wake": True, "name": cyc.name}
        cyc.snap = snap
        cyc.clock = lambda: AT
        cyc.client = mock.Mock()
        cyc.client.claim.return_value = {"result": result, "reason": None, "resets_left": 0, "cleared": ["seven_day"]}
        after = claude.claude_snapshot(_usage(week=0, week_reset=AT + 7 * 86400, grants=[_grant(left=0)]), PROFILE)

        def read(reason):
            cyc.snap = after
        cyc.read = read
        return cyc, db

    def test_dominant_rule_claims_once_and_records_evidence(self):
        snap = claude.claude_snapshot(_usage(week=100, week_reset=AT + 5 * 86400, grants=[_grant()], next_id="g1"), PROFILE)
        cyc, db = self.cycle(snap)
        cyc.queue_claude_grants(snap, AT)
        (row,) = db.actions.values()
        self.assertEqual((row["event_key"], row["due_at"], row["context"]["reason"]), ("claude:g1:1", AT, "limit_outlasts_grant"))
        self.assertEqual(cyc.claim_claude_one(), "reset")
        cyc.client.claim.assert_called_once_with("g1", str(row["request_id"]))
        row = db.actions[row["id"]]
        self.assertEqual((row["state"], row["outcome"]), ("done", "reset"))
        self.assertEqual(row["context"]["uses_left_before"], 1)
        self.assertTrue(row["evidence"])
        # Re-queue after the claim: the used grant no longer produces work.
        cyc.queue_claude_grants(cyc.snap, AT)
        self.assertEqual(len(db.actions), 1)
        self.assertIsNone(cyc.claim_claude_one())

    def test_not_yet_usable_is_deferred_and_disabled_redeem_queues_nothing(self):
        snap = claude.claude_snapshot(_usage(grants=[_grant(usable=False)]), PROFILE)
        cyc, db = self.cycle(snap)
        cyc.queue_claude_grants(snap, AT)
        (row,) = db.actions.values()
        self.assertEqual(row["due_at"], AT + 2 * 86400 - 300)
        self.assertIsNone(cyc.claim_claude_one())
        cyc.client.claim.assert_not_called()
        off, db_off = self.cycle(snap, redeem=False)
        off.queue_claude_grants(snap, AT)
        self.assertEqual(db_off.actions, {})

    def test_not_limited_reply_keeps_action_pending_with_fresh_request(self):
        snap = claude.claude_snapshot(_usage(week=100, week_reset=AT + 5 * 86400, grants=[_grant()], next_id="g1"), PROFILE)
        cyc, db = self.cycle(snap, result="not_limited")
        cyc.queue_claude_grants(snap, AT)
        (row,) = db.actions.values()
        first_request = row["request_id"]
        self.assertEqual(cyc.claim_claude_one(), "not_limited")
        row = db.actions[row["id"]]
        self.assertEqual(row["state"], "pending")
        self.assertNotEqual(row["request_id"], first_request)
        self.assertEqual(row["due_at"], AT + 600)

    def test_transport_failure_is_uncertain_and_replays_same_request(self):
        snap = claude.claude_snapshot(_usage(week=100, week_reset=AT + 5 * 86400, grants=[_grant()], next_id="g1"), PROFILE)
        cyc, db = self.cycle(snap)
        err = ProviderError("Claude: provider rate limit")
        err.retry_after = 120
        cyc.client.claim.side_effect = err
        cyc.queue_claude_grants(snap, AT)
        (row,) = db.actions.values()
        self.assertEqual(cyc.claim_claude_one(), "uncertain")
        row = db.actions[row["id"]]
        self.assertEqual((row["state"], row["outcome"], row["due_at"]), ("dispatching", "uncertain", AT + 120))


class ConsoleTests(unittest.TestCase):
    class DB:
        def __init__(self, account, snap, book=None):
            self.account, self.snap, self.book = account, snap, book

        def execute(self, sql, args=()):
            s = " ".join(sql.split())
            if s.startswith("SELECT * FROM accounts WHERE name=%s"):
                return FakeCursor([dict(self.account)])
            if s.startswith("SELECT data FROM snapshots WHERE id=%s"):
                return FakeCursor([{"data": self.snap}])
            if s.startswith("SELECT * FROM price_catalogs WHERE runner=%s"):
                return FakeCursor([dict(self.book)] if self.book else [])
            if "FROM accounts a LEFT JOIN snapshots" in s:
                return FakeCursor([dict(self.account, snap=self.snap)])
            return FakeCursor([])

    class Devices:
        def __init__(self, live=None):
            self.live = live or {}
            import threading
            self.lock = threading.Lock()
            self.sessions = {}

        def current(self, name):
            return dict(self.live)

    def setUp(self):
        self.snap = claude.claude_snapshot(
            _usage(week=100, week_reset=AT + 5 * 86400, grants=[_grant(), _grant("g2", usable=False, reason="needs_limit")],
                   next_id="g1"), PROFILE)
        self.account = {
            "name": "claude_aaaaaaaaaaaaaaaa", "provider": "claude", "runner": profiles.RUNNER, "label": "", "enabled": True,
            "wake": True, "redeem": True, "smart_redeem": False, "poll_seconds": 600, "min_poll_seconds": 60,
            "accel_ratio": 0.25, "lead_seconds": 300, "targets": None, "identity": {}, "last_snapshot": 1,
            "last_seen": AT - 60, "due_at": AT + 300, "status": "ready", "error": None,
        }
        token = set_context(ViewContext(conn={"kind": "public"}))
        self.addCleanup(reset_context, token)
        patcher = mock.patch.object(console, "now", return_value=AT)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_account_page_shows_limit_resets_and_claude_policy(self):
        html = console.account_page(self.DB(self.account, self.snap), self.account["name"], 0, "c" * 32, self.Devices())
        for text in ("限额重置（Limit reset）", "剩余 2 次", "Holiday reset", "5h 会话、周额度", "现在可用", "下一张",
                     "需触及对应限额后才能使用", "立即使用并刷新", "自动使用限额重置", "智能提前使用", "MAX 20x", "max@example.com"):
            self.assertIn(text, html, text)
        self.assertEqual(html.count("立即使用并刷新"), 1)  # only the server's next usable grant
        self.assertIn('name="card_id" value="g1"', html)
        self.assertNotIn("<script", html)

    def test_login_waiting_state_asks_for_code_and_state(self):
        account = dict(self.account, status="awaiting_login", last_snapshot=None)
        live = {"status": "waiting", "mode": "claude", "url": "https://claude.com/cai/oauth/authorize?x=1"}
        html = console.account_page(self.DB(account, {}), account["name"], 0, "c" * 32, self.Devices(live))
        self.assertIn("打开 Claude 官方授权页面", html)
        self.assertIn("code#state", html)
        idle = console.account_page(self.DB(account, {}), account["name"], 0, "c" * 32, self.Devices())
        self.assertIn("发起 Claude 网页授权", idle)
        self.assertIn('name="mode" value="claude"', idle)
        self.assertIn(".credentials.json", idle)

    def test_connect_page_lists_claude_methods_and_cockpit_matrix(self):
        imports_stub = mock.Mock()
        imports_stub.recent.return_value = []
        html = console_pages.connect_page(self.DB(self.account, self.snap), "c" * 32, {"provider": "claude"},
                                          devices=self.Devices(), imports=imports_stub, fetch_rows=lambda db: [])
        for text in ("Claude 网页授权", "Claude Code 本机同步", "sync-local -Provider claude", "setup-token",
                     "Claude Desktop Cookie 快照", "sk-ant-ort01-"):
            self.assertIn(text, html, text)

    def test_claude_catalog_reference_prices_and_dropdown_display(self):
        import datetime

        today = datetime.date.today()
        book = {
            "release": catalog.app_release(),
            "wanted": "stamp-c",
            "day": today,
            "checked_at": AT,
            "errors": {},
            "sources": {
                "anthropic": {
                    "stamp": "stamp-c",
                    "urls": [pricing.CLAUDE],
                    "rates": {
                        "claude-opus-4-6": {"standard": {"input": "5", "output": "25"}},
                        "claude-opus-4-1": {"standard": {"input": "15", "output": "75"}},
                        "claude-sonnet-4-6": {"standard": {"input": "3", "output": "15"}},
                        "claude-haiku-4-5": {"standard": {"input": "1", "output": "5"}},
                        "claude-haiku-3-5": {"standard": {"input": "0.80", "output": "4"}},
                        "claude-haiku-3": {"standard": {"input": "0.25", "output": "1.25"}},
                    },
                    "flags": {
                        "claude-haiku-3": ["deprecated"],
                    },
                }
            },
        }
        snap = claude.claude_snapshot(_usage(), PROFILE)
        catalog.attach_prices("claude", snap, book)
        self.assertFalse(snap["groups"]["Claude"]["catalog_pending"])
        self.assertFalse(snap["groups"]["Opus"]["catalog_pending"])
        by_id = {m["id"]: m for m in snap["models"]}
        self.assertEqual(by_id["haiku"]["prices"]["standard"], {"input": "1", "output": "5"})
        self.assertEqual(by_id["sonnet"]["prices"]["standard"], {"input": "3", "output": "15"})
        self.assertEqual(by_id["opus"]["prices"]["standard"], {"input": "5", "output": "25"})
        self.assertEqual(by_id["haiku"]["price_source"], pricing.CLAUDE)
        self.assertNotIn("deprecated", by_id["haiku"].get("flags", ()))

        # Even if stored snapshot lacked attached prices, account_page enriches from price_catalogs book.
        unpriced_snap = claude.claude_snapshot(_usage(), PROFILE)
        html = console.account_page(self.DB(self.account, unpriced_snap, book=book), self.account["name"], 0, "c" * 32, self.Devices())
        self.assertNotIn("<datalist", html)
        self.assertNotIn("<script", html)
        self.assertIn("自动（最低消耗 · 当前：haiku $1/$5）", html)
        self.assertIn("Claude Haiku (haiku) · $1/$5", html)
        self.assertIn("Claude Sonnet (sonnet) · $3/$15", html)
        self.assertIn("Claude Opus (opus) · $5/$25", html)
        self.assertIn("订阅不按此计费", html)
        self.assertIn(pricing.CLAUDE, html)

        # Fallback preserves pinned full Claude model ID not present in WAKE_MODELS.
        pinned_acct = dict(self.account, targets={"Claude": "claude-sonnet-4-5"})
        html_pinned = console.account_page(self.DB(pinned_acct, unpriced_snap, book=book), self.account["name"], 0, "c" * 32, self.Devices())
        self.assertIn("已固定：claude-sonnet-4-5（当前列表暂无）", html_pinned)

        # Without price_catalogs book, dropdown still renders cleanly without crashing or blocking.
        html_no_book = console.account_page(self.DB(self.account, unpriced_snap), self.account["name"], 0, "c" * 32, self.Devices())
        self.assertIn('<option value="haiku"', html_no_book)
        self.assertEqual(bindings.resolve_wake_model("claude", "", unpriced_snap["models"], "Claude", unpriced_snap["groups"]["Claude"])["model"], "haiku")

    def test_claude_wake_minimal_vs_probe_mode_and_console_effort_prompt_display(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            claude_bin = bin_dir / "claude"
            claude_bin.write_text("stub", encoding="utf-8")
            prof = profiles.Profile("claude-wake-test")
            client = claude.Claude(prof)
            ok_proc = mock.Mock(
                returncode=0,
                stdout=json.dumps({"type": "result", "subtype": "success", "is_error": False}) + "\n",
                stderr="",
            )
            with mock.patch("quota_refresh.claude.BIN", bin_dir), \
                    mock.patch.object(client, "_token", return_value="oauth-tok"), \
                    mock.patch("subprocess.run", return_value=ok_proc) as run_mock:
                self.assertEqual(client.wake("haiku"), "sent")
                self.assertEqual(
                    client.wake("sonnet", effort="high", prompt="Think step by step", minimal=False),
                    "sent",
                )

        min_call, probe_call = run_mock.call_args_list
        min_args, min_env = min_call.args[0], min_call.kwargs["env"]
        for expected in (
            str(claude_bin), "-p", "Output OK only", "--model", "haiku", "--effort", "low",
            "--disable-slash-commands", "--setting-sources", "", "--system-prompt", claude.WAKE_SYSTEM_PROMPT,
        ):
            self.assertIn(expected, min_args)
        self.assertEqual(min_env["CLAUDE_CODE_DISABLE_THINKING"], "1")
        self.assertEqual(min_env["MAX_THINKING_TOKENS"], "0")
        self.assertEqual(min_env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "16")

        probe_args, probe_env = probe_call.args[0], probe_call.kwargs["env"]
        for expected in ("-p", "Think step by step", "--model", "sonnet", "--effort", "high"):
            self.assertIn(expected, probe_args)
        for omitted in ("--disable-slash-commands", "--setting-sources", "--system-prompt"):
            self.assertNotIn(omitted, probe_args)
        for key in ("CLAUDE_CODE_DISABLE_THINKING", "MAX_THINKING_TOKENS", "CLAUDE_CODE_MAX_OUTPUT_TOKENS"):
            self.assertNotIn(key, probe_env)

        # Effort selector follows model capability, and console shows configured wake prompt.
        class PromptDB(self.DB):
            def execute(self, sql, args=()):
                if "FROM console_settings" in " ".join(sql.split()):
                    return FakeCursor([{"key": "wake_prompt", "value": "Reply 1"}])
                return super().execute(sql, args)

        snap = claude.claude_snapshot(_usage(), PROFILE)
        html_default = console.account_page(
            self.DB(dict(self.account, targets={"Claude": "sonnet@high"}), snap),
            self.account["name"], 0, "c" * 32, self.Devices(),
        )
        claude_panel_default = html_default.split('<span class="pp-name">Claude</span>', 1)[1].split('<span class="pp-name">Opus</span>', 1)[0]
        self.assertIn("请求内容：<code>Output OK only</code>", claude_panel_default)
        self.assertIn('name="effort"', claude_panel_default)
        self.assertIn('<option value="high" selected>high</option>', claude_panel_default)

        html_haiku = console.account_page(
            PromptDB(dict(self.account, targets={"Claude": "haiku"}), snap),
            self.account["name"], 0, "c" * 32, self.Devices(),
        )
        claude_panel_haiku = html_haiku.split('<span class="pp-name">Claude</span>', 1)[1].split('<span class="pp-name">Opus</span>', 1)[0]
        self.assertIn("请求内容：<code>Reply 1</code>", claude_panel_haiku)
        self.assertNotIn('name="effort"', claude_panel_haiku)


if __name__ == "__main__":
    unittest.main()
