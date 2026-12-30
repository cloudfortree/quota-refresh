"""Regression tests covering end-to-end scheduling scenarios, conformance, and hygiene checks.

Strictly offline: zero network traffic, zero real OAuth logins, zero real account quota spent.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from tests.test_engine_and_providers import FakeCursor, FakeDB, _ensure_psycopg_stub, _snap, _unwrap
    from tests.test_windows import assert_pg_sandbox_isolated
except ImportError:  # pragma: no cover - direct discovery from tests/
    from test_engine_and_providers import FakeCursor, FakeDB, _ensure_psycopg_stub, _snap, _unwrap
    from test_windows import assert_pg_sandbox_isolated

_ensure_psycopg_stub()

from quota_refresh import (  # noqa: E402
    auth,
    bindings,
    catalog,
    claude,
    console,
    console_pages,
    console_probes,
    console_ui,
    db as db_mod,
    device,
    dubias,
    engine,
    errors,
    login,
    pricing,
    probe,
    probes,
    profiles,
    providers,
    quota,
    settings,
)

AT = 1_800_000_000


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class AuditRegressionTests(unittest.TestCase):
    # 1 & 2: Read-only check_only skips both wake (unstarted full window) and redeem (expiring card).
    def test_01_02_check_only_never_wakes_or_redeems(self):
        snap = _snap(1.0, None, 1.0, AT + 7 * 86400, cards=[{
            "id": "card_exp", "type": "codexRateLimits", "status": "available",
            "granted": AT - 86400, "expires": AT + 60,
        }])
        snap["models"] = [{
            "id": "gpt-6-luna", "name": "GPT-6 Luna", "hidden": False,
            "flags": [], "tiers": ["default"], "efforts": ["low"],
            "prices": {"standard": {"input": "0.10", "output": "0.50"}},
        }]

        class DummyClient:
            wake_calls = 0
            redeem_calls = 0

            def __init__(self, _prof):
                pass

            def read(self):
                return copy.deepcopy(snap)

            def wake(self, *a, **kw):
                DummyClient.wake_calls += 1
                return "sent"

            def consume(self, *a, **kw):
                DummyClient.redeem_calls += 1
                return "reset"

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(engine, "RUNNER", "r1"), \
                mock.patch.object(engine, "now", return_value=AT), \
                mock.patch.dict(engine.PROVIDERS, {"codex": DummyClient}):
            prof = profiles.Profile("codex_ro")
            prof.activate("codex:sess1")
            acct = {
                "name": "codex_ro", "provider": "codex", "runner": "r1", "enabled": True,
                "status": "ready", "wake": True, "redeem": True, "smart_redeem": True,
                "targets": None, "window_modes": None, "wake_models": {}, "probe_configs": {},
                "probe_state": {}, "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25,
                "lead_seconds": 300, "generation": "codex:sess1", "identity": {"user": "u1", "workspace": "ws_1"},
                "last_snapshot": None, "last_seen": 0, "due_at": 0, "failures": 0, "check_only": True,
                "trashed_at": None, "plan_tag": "PRO",
            }
            orig_exec = FakeDB.execute

            class RoDB(FakeDB):
                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if s.startswith("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s"):
                        self.account["check_only"] = False
                        self.account["due_at"] = args[0]
                        return FakeCursor([])
                    if s.startswith("UPDATE accounts SET check_only=FALSE WHERE name=%s"):
                        self.account["check_only"] = False
                        return FakeCursor([])
                    if s.startswith("UPDATE accounts SET status=%s,generation=%s"):
                        if len(args) == 9:
                            st, gen, ident, ptag, mres, pres, sid, seen, _name = args
                            self.account.update(status=st, generation=gen, identity=ident, plan_tag=ptag,
                                                probe_priority=None, min_reset_at=mres, probe_reset_at=pres,
                                                last_snapshot=sid, last_seen=seen)
                        else:
                            st, gen, ident, ptag, mres, sid, seen, _name = args
                            self.account.update(status=st, generation=gen, identity=ident, plan_tag=ptag,
                                                probe_priority=None, min_reset_at=mres, last_snapshot=sid, last_seen=seen)
                        return FakeCursor([])
                    if s.startswith("SELECT MIN(due_at) AS due FROM actions WHERE account=%s AND generation=%s AND state IN ('dispatching','observe','verify')"):
                        return FakeCursor([{"due": None}])
                    if "FROM console_settings" in s or "FROM probe_policies" in s:
                        return FakeCursor([])
                    return orig_exec(self, sql, args)

            fdb = RoDB(acct)
            orig_cycle_init = engine.Cycle.__init__
            with mock.patch.object(
                engine.Cycle, "__init__",
                lambda self, db, a, gen, client, clock=None, book=None: orig_cycle_init(self, db, a, gen, client, clock=lambda: AT, book=book),
            ):
                engine.run_account(fdb, acct)
            self.assertEqual(DummyClient.wake_calls, 0)
            self.assertEqual(DummyClient.redeem_calls, 0)
            self.assertFalse(fdb.account["check_only"])
            # Must NOT queue pending wakes/redeems or pull due_at to AT+1, while clamping before the expiring card (AT+60).
            self.assertEqual(fdb.actions, {})
            self.assertEqual(fdb.account["due_at"], AT + 50)
            self.assertLess(fdb.account["due_at"], AT + 60)
            self.assertGreater(fdb.account["due_at"], AT + 1)
            # Without an expiring card (redeem=False), check_only keeps the full poll interval.
            no_rd = dict(acct, redeem=False, check_only=True, due_at=0, last_snapshot=None)
            ndb = RoDB(no_rd)
            with mock.patch.object(
                engine.Cycle, "__init__",
                lambda self, db, a, gen, client, clock=None, book=None: orig_cycle_init(self, db, a, gen, client, clock=lambda: AT, book=book),
            ):
                engine.run_account(ndb, no_rd)
            self.assertGreaterEqual(ndb.account["due_at"], AT + 600)

            # Halted (unavailable) account: check_only must update snapshot without resurrecting status or due_at.
            halted = dict(acct, status="unavailable", error="workspace deactivated", failures=5,
                          check_only=True, due_at=0, last_snapshot=None)
            hdb = RoDB(halted)
            with mock.patch.object(
                engine.Cycle, "__init__",
                lambda self, db, a, gen, client, clock=None, book=None: orig_cycle_init(self, db, a, gen, client, clock=lambda: AT, book=book),
            ):
                engine.run_account(hdb, halted)
            self.assertEqual(hdb.account["status"], "unavailable")
            self.assertEqual(hdb.account["error"], "workspace deactivated")
            self.assertIsNone(hdb.account["probe_priority"])
            self.assertEqual(hdb.account["due_at"], errors.STOPPED_DUE_AT)
            self.assertFalse(hdb.account["check_only"])
            self.assertIsNotNone(hdb.account["last_snapshot"])
            self.assertEqual(hdb.actions, {})

    # 3: Weekly-only mode: 5h recovers 0%->100% and unblocks -> 0 wakes; independent spend_blocked still emits permission.
    def test_03_weekly_only_suppresses_spurious_permission_on_5h_recovery(self):
        before = {
            "allowed": False,
            "groups": {"codex": {
                "blocked": True, "spend_blocked": False,
                "windows": {
                    "primary": {"label": "5h", "minutes": 300, "remaining": 0.0, "unit": "fraction", "reset": AT - 5, "disabled": False},
                    "secondary": {"label": "weekly", "minutes": 10080, "remaining": 0.6, "unit": "fraction", "reset": AT + 86400, "disabled": False},
                },
            }},
        }
        after = copy.deepcopy(before)
        after["allowed"] = True
        after["groups"]["codex"]["blocked"] = False
        after["groups"]["codex"]["windows"]["primary"].update(remaining=1.0, reset=None)
        recs = quota.recoveries(before, after, AT - 10, AT)
        sigs = dict(recs).get("codex", [])
        self.assertNotIn("permission", sigs)
        self.assertEqual(bindings.wake_signals({"*": "weekly"}, "codex", after["groups"]["codex"]["windows"], sigs), [])

        # Defense-in-depth: even if "permission" were explicitly passed with only primary recovery on weekly-only mode.
        self.assertEqual(
            bindings.wake_signals({"*": "weekly"}, "codex", after["groups"]["codex"]["windows"], ["primary", "permission"]),
            [],
        )

        # Independent spend_blocked clearing (no empty window recovering) MUST still emit "permission".
        sb_before = copy.deepcopy(before)
        sb_before["groups"]["codex"]["spend_blocked"] = True
        sb_before["groups"]["codex"]["windows"]["primary"].update(remaining=0.5, reset=AT + 3000)
        sb_after = copy.deepcopy(sb_before)
        sb_after["allowed"] = True
        sb_after["groups"]["codex"]["blocked"] = False
        sb_after["groups"]["codex"]["spend_blocked"] = False
        sb_recs = dict(quota.recoveries(sb_before, sb_after, AT - 10, AT)).get("codex", [])
        self.assertIn("permission", sb_recs)

    # 4: Bulk apply_bulk_policy handles short, weekly, and explicit all when {"*": "weekly"} is set.
    def test_04_apply_bulk_policy_refresh_modes(self):
        rows = {
            "a1": {
                "name": "a1", "provider": "codex", "runner": "r1", "label": "", "enabled": True,
                "wake": True, "redeem": False, "smart_redeem": False, "poll_seconds": 600,
                "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300, "targets": None,
                "window_modes": {"*": "weekly"}, "status": "ready", "trashed_at": None,
                "snap": _snap(1.0, AT + 3600, 0.8, AT + 86400 * 5),
            }
        }
        calls = []

        class BulkDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM accounts" in s:
                    return FakeCursor(list(rows.values()))
                return FakeCursor([])

        def fake_policy(_db, name, *args, window_modes=None, **kw):
            calls.append((name, copy.deepcopy(window_modes)))
            rows[name]["window_modes"] = copy.deepcopy(window_modes)

        with mock.patch.object(console_pages, "policy", side_effect=fake_policy):
            console_pages.apply_bulk_policy(BulkDB(), {"confirm": "on", "refresh_mode": "short"})
            self.assertEqual(calls[-1][1]["codex"], "short")
            console_pages.apply_bulk_policy(BulkDB(), {"confirm": "on", "refresh_mode": "weekly"})
            self.assertEqual(calls[-1][1]["codex"], "weekly")
            console_pages.apply_bulk_policy(BulkDB(), {"confirm": "on", "refresh_mode": "all"})
            self.assertEqual(calls[-1][1]["codex"], "all")

    # 5: Pending 5h wake closed as mode_filtered after switching to weekly-only.
    def test_05_pending_5h_wake_closed_as_mode_filtered(self):
        snap = _snap(1.0, AT + 10000, 0.8, AT + 400000)
        acct = {
            "name": "a1", "provider": "codex", "runner": "r1", "enabled": True, "wake": True,
            "redeem": False, "targets": {"codex": "gpt-6-luna"}, "window_modes": {"codex": "weekly"},
            "wake_models": {}, "probe_configs": {}, "probe_state": {}, "poll_seconds": 600,
            "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300, "last_seen": AT,
            "plan_tag": "PRO",
        }
        closed = []

        class ModeDB(FakeDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "outcome='mode_filtered'" in s:
                    closed.append(args[0])
                    self.actions[args[0]].update(state="closed", outcome="mode_filtered")
                    return FakeCursor([])
                return super().execute(sql, args)

        fdb = ModeDB(acct)
        fdb.actions[1] = {
            "id": 1, "account": "a1", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "1:codex", "state": "pending", "due_at": AT, "created_at": AT - 5,
            "attempts": 0, "attempted_at": None, "outcome": None, "expires": None,
            "context": {"signals": ["primary"], "required": ["primary", "secondary"]},
        }
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen, cyc.a, cyc.snap = fdb, "a1", "g1", acct, snap
        cyc.targets = {"codex": "gpt-6-luna"}
        cyc.clock = lambda: AT
        cyc.client = mock.Mock()
        cyc.read = mock.Mock()
        cyc.wake_one()
        self.assertEqual(closed, [1])
        self.assertEqual(fdb.actions[1]["outcome"], "mode_filtered")
        cyc.client.wake.assert_not_called()

    # 6 & 7: Manual probe claims pending wake (0 extra minimal wakes); dubias3 runs strictly 3 calls.
    def test_06_07_manual_probe_claims_pending_wake_and_dubias3_is_strictly_3(self):
        snap = _snap(1.0, None, 1.0, AT + 7 * 86400)
        snap["models"] = [{"id": "gpt-6-luna", "name": "GPT-6 Luna", "hidden": False, "flags": [], "tiers": ["default"], "efforts": ["low"]}]
        calls = []

        class ProbeClient:
            def __init__(self, _prof):
                self.last_wake_result = {"reply": " ".join(str((i * 13) % 355 + 1) for i in range(300)), "elapsed_ms": 50}

            def read(self):
                return copy.deepcopy(snap)

            def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
                calls.append((model, minimal))
                return "sent"

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(engine, "RUNNER", "r1"), \
                mock.patch.dict(engine.PROVIDERS, {"codex": ProbeClient}), \
                mock.patch.object(engine, "sync_prices", return_value=None), \
                mock.patch.object(dubias, "load_scorer", return_value=None):
            prof = profiles.Profile("codex_p")
            prof.activate("codex:s1")
            acct = {
                "name": "codex_p", "provider": "codex", "runner": "r1", "enabled": True,
                "status": "ready", "wake": True, "redeem": False, "targets": {"codex": "gpt-6-luna"},
                "window_modes": None, "wake_models": {}, "probe_configs": {}, "probe_state": {},
                "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
                "generation": "codex:s1", "identity": {"user": "u1", "workspace": "ws_1"},
                "last_snapshot": None, "last_seen": AT, "due_at": AT + 600, "failures": 0,
                "trashed_at": None, "plan_tag": "PRO",
            }
            orig_exec = FakeDB.execute

            class ProbeDB(FakeDB):
                def __init__(self, *a, **kw):
                    super().__init__(*a, **kw)
                    self.probe_rows = []

                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if "FROM console_settings" in s or "FROM probe_policies" in s:
                        return FakeCursor([])
                    if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s AND state='pending'" in s:
                        rows = [dict(x) for x in self.actions.values() if x["state"] == "pending" and x["target"] == args[2]]
                        return FakeCursor(rows[:1])
                    if s.startswith("INSERT INTO probe_results"):
                        pid = len(self.probe_rows) + 1
                        self.probe_rows.append({"id": pid, "args": args})
                        return FakeCursor([{"id": pid}])
                    if "FROM probe_results" in s:
                        return FakeCursor([])
                    return orig_exec(self, sql, args)

            fdb = ProbeDB(acct)
            fdb.actions[10] = {
                "id": 10, "account": "codex_p", "generation": "codex:s1", "kind": "wake", "target": "codex",
                "event_key": "e1", "state": "pending", "due_at": AT, "created_at": AT - 5,
                "attempts": 0, "attempted_at": None, "outcome": None, "expires": None,
                "context": {"signals": ["primary"], "required": ["primary", "secondary"]},
            }
            res = engine.run_probe_now(fdb, "codex_p", "codex", "dubias3", clock=lambda: AT)
            self.assertEqual(len(calls), 3)
            self.assertTrue(all(minimal is False for _, minimal in calls))
            self.assertEqual(fdb.actions[10]["state"], "observe")
            self.assertEqual(fdb.actions[10]["outcome"], "sent")
            self.assertEqual(res["status"], "fingerprint_only")
            # Subsequent wake_one sees no pending wakes and sends 0 extra minimal calls.
            cyc = engine.Cycle.__new__(engine.Cycle)
            cyc.db, cyc.name, cyc.gen, cyc.a, cyc.snap = fdb, "codex_p", "codex:s1", acct, snap
            cyc.targets = {"codex": "gpt-6-luna"}
            cyc.clock = lambda: AT + 10
            cyc.client = ProbeClient(prof)
            cyc.read = mock.Mock()
            cyc.wake_one()
            self.assertEqual(len(calls), 3)

    # 8 & 9: sync_prices persists backoff across restarts & never wakes unavailable accounts.
    def test_08_09_sync_prices_backoff_and_no_wake_unavailable(self):
        saved = {}
        wake_sqls = []
        now_ts = 1_800_000_000

        class SyncDB:
            def transaction(self):
                return nullcontext()

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "COALESCE(MAX(last_snapshot)" in s:
                    return FakeCursor([{"m": 1, "c": 1}])
                if "pg_try_advisory_lock" in s:
                    return FakeCursor([{"ok": True}])
                if "pg_advisory_unlock" in s or "NOTIFY quota_refresh_wakeup" in s:
                    return FakeCursor([])
                if "SELECT DISTINCT s.data->>'catalog_hash'" in s:
                    return FakeCursor([{"h": "fp-1"}])
                if "SELECT * FROM price_catalogs WHERE runner=%s" in s:
                    return FakeCursor([copy.deepcopy(saved["row"])] if "row" in saved else [])
                if "FROM console_settings" in s:
                    return FakeCursor([{"key": "price_doc_sync_hours", "value": 24}])
                if s.startswith("INSERT INTO price_catalogs"):
                    saved["row"] = {
                        "runner": args[0], "release": args[1], "wanted": args[2], "day": args[3],
                        "checked_at": args[4], "retry_at": args[5], "catalog_hashes": list(_unwrap(args[6])),
                        "sources": copy.deepcopy(_unwrap(args[7])), "errors": copy.deepcopy(_unwrap(args[8])),
                    }
                    return FakeCursor([])
                if s.startswith("UPDATE accounts SET due_at"):
                    wake_sqls.append(s)
                    return FakeCursor([])
                return FakeCursor([])

        g_calls = []

        def fake_src(src_name, *a, **kw):
            if src_name == "google":
                g_calls.append(1)
                raise ValueError("doc parse boom")
            if src_name == "openrouter":
                return {"brands": {"openai": {"rates": {"gpt-6-luna": {"standard": {"input": "0.10", "output": "0.50"}}}, "flags": {}, "urls": [pricing.OPENROUTER]}}, "urls": [pricing.OPENROUTER]}
            return {"rates": {"m1": {"standard": {"input": "1", "output": "2"}}} if src_name != "antigravity" else {}, "flags": {}, "urls": ["https://example.test"]}

        db = SyncDB()
        catalog._SYNC_MEMO.clear()
        with mock.patch.object(catalog.time, "time", return_value=now_ts), \
                mock.patch.object(catalog, "fetch_source", side_effect=fake_src):
            catalog.sync_prices(db, "r1", {"codex": "1.0"})
            self.assertEqual(len(g_calls), 1)
            # Simulate worker restart by clearing _SYNC_MEMO; google must still be skipped due to DB retry_after backoff.
            catalog._SYNC_MEMO.clear()
            catalog.sync_prices(db, "r1", {"codex": "1.0"})
            self.assertEqual(len(g_calls), 1)
            for ws in wake_sqls:
                self.assertIn("enabled", ws)
                self.assertIn("trashed_at IS NULL", ws)
                self.assertIn("status IN ('ready','retry')", ws)

    # 10, 16 & 17: queue_cards/queue_claude_grants reopen closed(attempts=0) SQL; Claude decrements & backoff.
    def test_10_16_17_card_and_claude_grant_sql_contracts(self):
        captured = []

        class SqlDB:
            def execute(self, sql, args=()):
                captured.append((" ".join(sql.split()), args))
                return FakeCursor([])

        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen = SqlDB(), "c1", "g1"
        cyc.a = {"provider": "codex", "redeem": True, "smart_redeem": False, "lead_seconds": 300, "poll_seconds": 600, "wake": True}
        cyc.targets = {"codex": ""}
        cyc.clock = lambda: AT
        snap = _snap(1.0, AT + 3600, cards=[{"id": "k1", "type": "codexRateLimits", "status": "available", "expires": AT + 1000}])
        cyc.queue_cards(snap, AT)
        ins_codex = next(s for s, _ in captured if "INSERT INTO actions" in s)
        self.assertIn("actions.state='closed' AND actions.attempts=0", ins_codex)
        self.assertIn("'account_trashed'", ins_codex)

        # Claude grant
        captured.clear()
        cyc.a["provider"] = "claude"
        iso = lambda ts: _iso(ts)
        usage = {
            "five_hour": {"utilization": 100, "resets_at": iso(AT + 3600)},
            "seven_day": {"utilization": 100, "resets_at": iso(AT + 5 * 86400)},
            "extra_usage": {"is_enabled": False},
            "cedar_ember": {
                "eligible": True, "at_limit": True, "exhausted": ["seven_day"], "next_grant_id": "gr1",
                "grants": [{"id": "gr1", "label": "Reset", "resets_total": 2, "resets_left": 1,
                            "starts_at": iso(AT - 86400), "ends_at": iso(AT + 2 * 86400),
                            "clears": ["seven_day"], "paused": False, "usable_now": True,
                            "use_requires_limit": True, "percent_used": {"seven_day": 100},
                            "blocking": [], "type": "full", "gives_back_weekly": False}],
            },
        }
        csnap = claude.claude_snapshot(usage, {"account": {"uuid": "u", "email": "u@example.com"}, "organization": {"uuid": "o"}})
        cyc.queue_claude_grants(csnap, AT)
        close_sql, close_args = next((s, a) for s, a in captured if "UPDATE actions SET state='done',outcome=COALESCE" in s)
        self.assertIn("NOT (event_key = ANY(%s))", close_sql)
        self.assertEqual(close_args[-1], ["claude:gr1:1"])
        ins_cl = next(s for s, _ in captured if "INSERT INTO actions" in s)
        self.assertIn("actions.attempts>0 AND actions.outcome IN ('not_limited','cooldown')", ins_cl)
        self.assertIn("actions.state='closed' AND actions.attempts=0", ins_cl)

        # next_grant_id strictness (README §118 alignment): missing next_grant_id does NOT mark now=True.
        usage_no_next = copy.deepcopy(usage)
        usage_no_next["cedar_ember"]["next_grant_id"] = None
        csnap_no = claude.claude_snapshot(usage_no_next, {"account": {"uuid": "u", "email": "u@example.com"}, "organization": {"uuid": "o"}})
        self.assertFalse(claude.plan_claude_grants(csnap_no, AT)["gr1"]["now"])

    # 11: Duplicate account merge rollback keeps src_dir & dst_dir .login-id / old session intact.
    def test_11_reconcile_merge_rollback_preserves_sessions(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "RUNNER", "r1"):
            ident = {"user": "u-dup", "workspace": "ws-dup"}
            target = profiles.canonical_account_id("codex", ident, "dup@example.com")
            src = "codex_pending_12345678"
            new_sid = str(uuid.uuid4())
            old_sid = str(uuid.uuid4())
            src_prof = profiles.Profile(src, codex_session=new_sid)
            (src_prof.codex).mkdir(parents=True, exist_ok=True)
            (src_prof.codex / "auth.json").write_text('{"tokens":{"refresh_token":"rt-new"}}', encoding="utf-8")
            profiles.Profile(src).activate(f"codex:{new_sid}")
            dst_prof = profiles.Profile(target, codex_session=old_sid)
            (dst_prof.codex).mkdir(parents=True, exist_ok=True)
            (dst_prof.codex / "auth.json").write_text('{"tokens":{"refresh_token":"rt-old"}}', encoding="utf-8")
            profiles.Profile(target).activate(f"codex:{old_sid}")

            class FailMergeDB:
                @contextmanager
                def transaction(self):
                    yield
                    raise OSError("synthetic db commit failure")

                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if "pg_advisory" in s or "NOTIFY" in s:
                        return FakeCursor([])
                    if "WHERE a.name=%s" in s and args[0] == src:
                        return FakeCursor([{"name": src, "provider": "codex", "runner": "r1", "label": "",
                                            "identity": ident, "generation": f"codex:{new_sid}", "last_snapshot": None,
                                            "email": "dup@example.com"}])
                    if "WHERE name=%s" in s and args[0] == target:
                        return FakeCursor([{"name": target, "provider": "codex", "runner": "r1", "label": "orig"}])
                    if "WHERE a.name=%s" in s and args[0] == target:
                        return FakeCursor([{"name": target, "provider": "codex", "runner": "r1", "label": "orig",
                                            "identity": ident, "status": "ready", "enabled": False,
                                            "trashed_at": 123, "trash_reason": "paused", "targets": None,
                                            "wake": True, "redeem": False, "last_snapshot": None,
                                            "email": "dup@example.com"}])
                    return FakeCursor([])

            with self.assertRaises(OSError):
                db_mod.reconcile_account_identity_key(FailMergeDB(), src)
            # Original src and dst must stay completely intact, and dst .login-id rolled back to old-sess.
            self.assertTrue((src_prof.codex / "auth.json").is_file())
            self.assertTrue((dst_prof.codex / "auth.json").is_file())
            self.assertEqual(profiles.Profile(target).generation(), f"codex:{old_sid}")
            self.assertFalse((Path(tmp) / "accounts" / target / "codex-sessions" / new_sid).exists())

            # Transient Busy on dst_prof must release src_prof before retrying (no ExitStack self-deadlock).
            held = set()
            dst_attempts = [0]
            lock_order = []

            @contextmanager
            def tracking_exclusive(prof):
                key = prof.account
                if key in held:
                    raise login.Busy(f"self-deadlock on {key}")
                if key == target:
                    dst_attempts[0] += 1
                    if dst_attempts[0] == 1:
                        raise login.Busy("dst busy once")
                held.add(key)
                try:
                    yield
                finally:
                    held.discard(key)

            class OkMergeDB(FailMergeDB):
                def __init__(self):
                    self.sqls = []

                @contextmanager
                def transaction(self):
                    yield

                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if "pg_advisory_lock" in s:
                        lock_order.append(args[0])
                        return FakeCursor([])
                    self.sqls.append(s)
                    return super().execute(sql, args)

            okdb = OkMergeDB()
            with mock.patch.object(login, "exclusive", tracking_exclusive), \
                    mock.patch.object(db_mod.time, "sleep", lambda _s: None):
                res = db_mod.reconcile_account_identity_key(okdb, src)
            self.assertEqual(res, target)
            self.assertEqual(dst_attempts[0], 2)
            self.assertEqual(held, set())
            self.assertEqual(lock_order, sorted((src, target)))
            self.assertTrue(any("UPDATE account_redirects SET new_name=%s WHERE new_name=%s" in s for s in okdb.sqls))
            self.assertEqual(profiles.Profile(target).generation(), f"codex:{new_sid}")
            self.assertFalse((Path(tmp) / "accounts" / src / "codex-sessions").exists())

    # 12: Same email active + trashed: prefer_active=False ambiguous, trashed_only picks trashed, empty_trash skips restored.
    def test_12_resolve_account_and_empty_trash_race(self):
        rows = {
            "codex_1111111111111111": {"name": "codex_1111111111111111", "provider": "codex", "label": "", "identity": {},
                                       "trashed_at": None, "runner": "other", "snap": {"email": "shared@example.com"}},
            "codex_2222222222222222": {"name": "codex_2222222222222222", "provider": "codex", "label": "", "identity": {},
                                       "trashed_at": 1700, "runner": "other", "snap": {"email": "shared@example.com"}},
        }

        class ResDB:
            def __init__(self, flip_on_delete=False):
                self.flip = flip_on_delete

            def transaction(self):
                return nullcontext()

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_advisory" in s or "NOTIFY" in s:
                    return FakeCursor([])
                if "FROM account_redirects" in s:
                    return FakeCursor([])
                if "SELECT name, provider, runner, trashed_at FROM accounts WHERE name=%s FOR UPDATE" in s:
                    r = dict(rows[args[0]])
                    if self.flip and args[0] == "codex_2222222222222222":
                        r["trashed_at"] = None  # concurrently restored!
                    return FakeCursor([r])
                if "SELECT name FROM accounts WHERE trashed_at IS NOT NULL" in s:
                    return FakeCursor([{"name": k} for k, v in rows.items() if v["trashed_at"]])
                if "FROM accounts WHERE name=%s" in s:
                    return FakeCursor([rows[args[0]]] if args[0] in rows else [])
                if "FROM accounts a LEFT JOIN snapshots" in s:
                    return FakeCursor(list(rows.values()))
                return FakeCursor([])

        rdb = ResDB()
        with self.assertRaises(ValueError):
            db_mod.resolve_account(rdb, "shared@example.com", prefer_active=False)
        trashed = db_mod.resolve_account(rdb, "shared@example.com", trashed_only=True)
        self.assertEqual(trashed["name"], "codex_2222222222222222")
        self.assertEqual(db_mod.empty_trash(ResDB(flip_on_delete=True)), 0)

    # 13: Single-account import rejects foreign-vendor tokens before outbound refresh calls.
    def test_13_foreign_vendor_tokens_rejected_before_network(self):
        with mock.patch.object(login, "_post_token_request") as post_fn, \
                mock.patch.object(claude, "refresh_tokens") as cl_refresh:
            for bad in ("1//google-refresh-token", "sk-ant-ort01-claude-token"):
                with self.assertRaises(ValueError):
                    login._build_codex_auth_json(bad)
            with self.assertRaises(ValueError):
                login._build_claude_oauth("1//google-refresh-token")
            with self.assertRaises(ValueError):
                login._build_antigravity_token_json("sk-ant-ort01-claude-token")
            post_fn.assert_not_called()
            cl_refresh.assert_not_called()

    # 14: Pricing/selection: OpenRouter expiration isolation, fresh OR primary, Gemini future deprecated, stale prior, rejection TTL, Claude scoped pools.
    def test_14_pricing_and_sticky_selection_invariants(self):
        today = datetime.date(2026, 12, 17)
        snap = {
            "groups": {"Gemini Models": {"windows": {}, "members": ["gemini-4-hydrogen"]}},
            "models": [{"id": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}],
        }
        book = {
            "release": catalog.app_release(), "wanted": "t", "day": today, "checked_at": AT,
            "catalog_hashes": [catalog.catalog_fingerprint(snap)], "errors": {},
            "sources": {
                "google": {"stamp": "t", "urls": [pricing.GEMINI],
                           "rates": {"gemini-4-hydrogen": {"standard": {"input": "2.00", "output": "8.00"}}}, "flags": {}},
                "antigravity": {"stamp": "t", "urls": [], "rates": {}, "flags": {}},
                "openrouter": {"stamp": "t", "urls": [pricing.OPENROUTER], "brands": {
                    "google": {"urls": [pricing.OPENROUTER],
                               "rates": {"gemini-4-hydrogen": {"standard": {"input": "1.50", "output": "7.50"}}},
                               "flags": {"gemini-4-hydrogen": ["retired"]}},
                }},
            },
        }
        with mock.patch("quota_refresh.catalog.datetime") as fdt:
            fdt.now.return_value = datetime.datetime(2026, 12, 17, 6, 0, tzinfo=datetime.timezone.utc)
            catalog.attach_prices("antigravity", snap, book)
        m = snap["models"][0]
        self.assertIn("openrouter_expired", m["flags"])
        self.assertNotIn("retired", m["flags"])
        self.assertEqual(m["prices"]["standard"], {"input": "1.50", "output": "7.50"})
        self.assertEqual(m.get("price_origin"), "openrouter_api")
        self.assertEqual(snap["groups"]["Gemini Models"].get("catalog_status"), "fresh")
        self.assertEqual(m.get("official_standard_price"), {"input": "2.00", "output": "8.00"})

        # Gemini future shutdown under deprecated heading must NOT be marked retired.
        g_status = "### Deprecated models\n<table><tr><th>Model</th><th>Release</th><th>Shutdown date</th></tr><tr><td>`gemini-4-future`</td><td>Jan 1, 2026</td><td>March 1, 2027</td></tr></table>"
        _, g_flags = pricing.gemini_rates("", g_status, today)
        self.assertNotEqual(g_flags["gemini-4-future"], ["retired"])
        self.assertIn(g_flags["gemini-4-future"][0], ("deprecated", "retiring"))

        # Stale baseline price must never trigger auto_cheaper.
        self.assertFalse(bindings._is_strictly_cheaper(
            {"model": "m-new", "effort": "low", "api_price": {"input": "0.1", "output": "0.1"}},
            {"model": "m-old", "effort": "low", "api_price": {"input": "10", "output": "10", "stale": True}},
        ))

        # Rejected model auto-expires after 24h or catalog_hash change.
        models = [
            {"id": "cheap", "efforts": ["low"], "tiers": ["default"], "prices": {"standard": {"input": "0.1", "output": "0.1"}}},
            {"id": "mid", "efforts": ["low"], "tiers": ["default"], "prices": {"standard": {"input": "1.0", "output": "1.0"}}},
        ]
        prior = {"rejected": ["cheap"], "rejected_meta": {"cheap": {"at": AT - 100, "catalog_hash": "h1", "plan_tag": "PRO"}}}
        grp = {"catalog_status": "fresh", "catalog_pending": False}
        self.assertEqual(bindings.resolve_wake_model("codex", "", models, "codex", grp, prior=prior, now_ts=AT, catalog_hash="h1")["model"], "mid")
        self.assertEqual(bindings.resolve_wake_model("codex", "", models, "codex", grp, prior=prior, now_ts=AT + 90000, catalog_hash="h1")["model"], "cheap")
        self.assertEqual(bindings.resolve_wake_model("codex", "", models, "codex", grp, prior=prior, now_ts=AT, catalog_hash="h2")["model"], "cheap")

        # Claude scoped pool defaults.
        self.assertEqual(bindings.resolve_wake_model("claude", "", [], "Opus", {})["model"], "opus")
        self.assertEqual(bindings.resolve_wake_model("claude", "", [], "Sonnet", {})["model"], "sonnet")
        self.assertEqual(bindings.resolve_wake_model("claude", "", [], "Claude", {})["model"], "haiku")

    # 15: assert_pg_sandbox_isolated fails closed on qrefresh DB, public schema, or missing temp table.
    def test_15_pg_sandbox_isolated_fails_closed(self):
        class PgMock:
            def __init__(self, dbname, schemas, present):
                self.dbname, self.schemas, self.present = dbname, schemas, present

            def execute(self, sql, args=()):
                if "current_database()" in sql:
                    return FakeCursor([{"name": self.dbname}])
                if "current_schemas" in sql:
                    return FakeCursor([{"s": self.schemas}])
                return FakeCursor([{"ok": 1}] if args[0] in self.present else [])

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("QR_ALLOW_UNISOLATED_DB", None)
            with self.assertRaises(RuntimeError):
                assert_pg_sandbox_isolated(PgMock("qrefresh", ["pg_temp_3"], {"accounts"}), ("accounts",))
            with self.assertRaises(RuntimeError):
                assert_pg_sandbox_isolated(PgMock("qrefresh_verify_1", ["pg_temp_3", "public"], {"accounts"}), ("accounts",))
            with self.assertRaises(RuntimeError):
                assert_pg_sandbox_isolated(PgMock("qrefresh_verify_1", ["pg_temp_3"], set()), ("accounts",))
            assert_pg_sandbox_isolated(PgMock("qrefresh_verify_1", ["pg_temp_3"], {"accounts"}), ("accounts",))

    # 18 & 19: Scheduled probe wrong answer updates probe_state; deleting probe_results doesn't alter cadence; timezone decoupled & clearable.
    def test_18_19_probe_state_decoupled_from_results_and_timezone(self):
        acct = {
            "name": "a1", "provider": "codex", "runner": "r1", "enabled": True, "wake": True,
            "redeem": False, "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "probe_configs": {"codex": {"template": "ifeval1075", "frequency": "daily_first"}},
            "probe_state": {}, "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25,
            "lead_seconds": 300, "last_seen": AT, "plan_tag": "PRO",
        }
        snap = _snap(1.0, AT + 10000, 0.8, AT + 400000)
        prompts_sent = []

        class WrongClient:
            last_wake_result = {"reply": "definitely not json", "elapsed_ms": 20}

            def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
                prompts_sent.append(prompt)
                return "sent"

        orig_exec = FakeDB.execute

        class StateDB(FakeDB):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self.probe_rows = []

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM console_settings" in s:
                    # User display timezone is far ahead (+14), server zone stays UTC.
                    return FakeCursor([{"key": "timezone", "value": "Pacific/Kiritimati"}])
                if s.startswith("INSERT INTO probe_results"):
                    self.probe_rows.append({"id": 1, "args": args})
                    return FakeCursor([{"id": 1}])
                if s.startswith("DELETE FROM probe_results"):
                    self.probe_rows.clear()
                    return FakeCursor([{"id": 1}])
                return orig_exec(self, sql, args)

        fdb = StateDB(acct)
        fdb.actions[1] = {
            "id": 1, "account": "a1", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "e1", "state": "pending", "due_at": AT, "created_at": AT - 5,
            "attempts": 0, "attempted_at": None, "outcome": None, "expires": None,
            "context": {"signals": ["primary"], "required": ["primary", "secondary"]},
        }
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen, cyc.a, cyc.snap = fdb, "a1", "g1", acct, snap
        cyc.targets = {"codex": "gpt-6-luna"}
        cyc.clock = lambda: AT
        cyc.client = WrongClient()
        cyc.read = mock.Mock()
        with mock.patch.dict(os.environ, {"QR_TZ": "UTC"}):
            cyc.wake_one()
            self.assertEqual(len(prompts_sent), 1)
            self.assertNotEqual(prompts_sent[0], bindings.WAKE_PROMPT)
            # Delete probe_results row; cadence still tracked in probe_state!
            db_mod.delete_probe_result(fdb, 1)
            fdb.actions[2] = {
                "id": 2, "account": "a1", "generation": "g1", "kind": "wake", "target": "codex",
                "event_key": "e2", "state": "pending", "due_at": AT + 60, "created_at": AT + 55,
                "attempts": 0, "attempted_at": None, "outcome": None, "expires": None,
                "context": {"signals": ["primary"], "required": ["primary", "secondary"]},
            }
            cyc.clock = lambda: AT + 60
            cyc.wake_one()
        self.assertEqual(prompts_sent[1], "Output OK only")

        # Clearing timezone via nullable_keys.
        parsed = settings.parse_settings_form({"timezone": "", "nullable_keys": "timezone"})
        self.assertEqual(parsed.get("timezone"), "")

    # 20: probe.py skips paused/deleted catching_up target & emits workspace_reset_confirmed when same-ws only.
    def test_20_probe_skips_paused_target_and_distinguishes_workspace_reset(self):
        fdb = FakeDB({"name": "seed"})
        fdb.probe_policies["codex"] = {
            "provider": "codex", "enabled": True, "probe_seconds": 600, "min_probe_seconds": 60,
            "accel_ratios": [0.25, 0.5], "last_probe_at": AT,
            "state": {
                "stage": "catching_up", "event_id": 1, "triggered_at": AT, "until": AT + 7200,
                "backoff_step": 0, "runner": "r1", "next_probe_at": AT,
                "runner_due": {"r1": AT},
                "baselines": {
                    "paused_acct": {"runner": "r1", "reset_at": AT + 10000, "checked_at": 0},
                    "live_acct": {"runner": "r1", "reset_at": AT + 10000, "checked_at": 1},
                },
                "excluded": [],
            },
        }
        fdb.accounts = {
            "paused_acct": {"name": "paused_acct", "provider": "codex", "runner": "r1", "enabled": False,
                            "status": "ready", "due_at": AT + 5000, "trashed_at": None},
            "live_acct": {"name": "live_acct", "provider": "codex", "runner": "r1", "enabled": True,
                          "status": "ready", "due_at": AT + 5000, "trashed_at": None},
        }
        probe.evaluate_canary_probes(fdb, "r1", AT + 10)
        st = fdb.probe_policies["codex"]["state"]
        self.assertNotIn("paused_acct", st["baselines"])
        self.assertEqual(st["verifier"], "live_acct")
        self.assertEqual(fdb.accounts["live_acct"]["due_at"], 0)
        self.assertEqual(fdb.accounts["paused_acct"]["due_at"], AT + 5000)

        # Same-workspace-only panel -> workspace_reset_confirmed (not confirmed_global_reset).
        state_ws = {
            "trigger_workspace": "ws_only", "trigger_user": "u1",
            "panel": {"a2": ["ws_only", "TEAM", AT + 5000, "r1", "u2"]},
            "excluded": [],
        }
        self.assertEqual(probe._corroboration_scope("codex", state_ws, ["a2"]), "workspace")

    # 21: Invalid OAuth callback on ready account and duplicate state rejected.
    def test_21_oauth_callback_rejects_duplicate_state_and_wrong_state(self):
        mgr = device.DeviceLogins()
        dup_res = mgr.handle_console_callback("/auth/callback?code=abc&state=s1&state=s2")
        self.assertIsNotNone(dup_res)
        self.assertFalse(dup_res["ok"])
        mgr._record_completed_state("real-state-123", "acct_ready", "acct_ready")
        self.assertTrue(mgr.was_callback_completed("acct_ready", "http://127.0.0.1:1455/auth/callback?code=x&state=real-state-123"))
        self.assertFalse(mgr.was_callback_completed("acct_ready", "http://127.0.0.1:1455/auth/callback?code=x&state=wrong"))
        self.assertFalse(mgr.was_callback_completed("acct_ready", "garbage"))

    # 22: Explicit model_access_denied / invalid_model with HTTP 403 -> invalid_model (not AccountUnavailable).
    def test_22_http_403_model_access_denied_is_invalid_model(self):
        cat, _, _ = errors.detect_error_category("HTTP 403 Forbidden: model_access_denied for model gpt-x", "Codex")
        self.assertEqual(cat, "invalid_model")
        cat2, _, _ = errors.detect_error_category("HTTP 403: invalid_model requested", "Codex")
        self.assertEqual(cat2, "invalid_model")

    # 23: ProbeRunner rejects concurrent duplicate submission for the same account.
    def test_23_probe_runner_deduplicates_per_account(self):
        gate = threading.Event()
        started = threading.Event()

        def slow_run(_db, *a, **kw):
            started.set()
            gate.wait(timeout=3)
            return {"id": 1, "summary": "ok"}

        runner = console_probes.ProbeRunner(max_workers=2)
        try:
            jid = runner.start(lambda: nullcontext(None), slow_run, account="acct_dup", template="minimal")
            self.assertTrue(started.wait(timeout=2))
            self.assertTrue(runner.is_busy("acct_dup"))
            with self.assertRaises(ValueError):
                runner.start(lambda: nullcontext(None), slow_run, account="acct_dup", template="minimal")
            self.assertTrue(jid)
        finally:
            gate.set()
            runner._executor.shutdown(wait=True, cancel_futures=True)

    # Extra: Output OK only default, IFEval NaN/Infinity, full-width digits, dubias SHA-256 & parse.json conformance.
    def test_extra_prompt_graders_dubias_conformance_and_ui_semantics(self):
        self.assertEqual(bindings.WAKE_PROMPT, "Output OK only")
        self.assertEqual(bindings.WAKE_PROMPT_PRESETS, ("Output OK only", "Reply OK only", "Reply 1"))
        self.assertEqual(probes.MINIMAL_PROMPT, "Output OK only")

        for bad_json in ("NaN", "Infinity", '{"x": NaN}', '{"x": -Infinity}'):
            self.assertEqual(probes.grade_reply("ifeval1075", bad_json)["status"], "failed")
        self.assertEqual(probes.grade_reply("ifeval1075", '{"ad": "soft"}')["status"], "passed")
        with self.assertRaises(ValueError):
            probes.parse_exact_json('{"n": １２３}')

        # All 11 upstream Ikaleio/dubias parse.json conformance vectors.
        vectors = [
            ("12, 13, 14", [12, 13, 14]),
            ("abc 12, 13 def 9", [12, 13]),
            ("-5, 007, 3.5, 99999, 400, 355, 0, 1", [5, 7, 3, 5, 355, 1]),
            ("1、2、3。４５ 6", [1, 2, 3, 6]),
            ("中12，13文14 15", [12, 13]),
            ("été 1 2 3 x 4 5", [1, 2, 3]),
            ("1\n2\r\n3\t4", [1, 2, 3, 4]),
            ("", []),
            ("ｱ1 2", [1, 2]),
            ("1e5 2 3", [5, 2, 3]),
            ("١٢٣ 5 6", [5, 6]),
        ]
        for text, expected in vectors:
            self.assertEqual(dubias.parse_numbers(text), expected, msg=f"input={text!r}")

        # dubias SHA-256 verification rejects tampered bytes.
        bad_bundle = json.dumps({
            "schema": "lmfpd-data-v1", "detector_schema": "shared-detector-v2",
            "files": {"shared_detector.bin": {"sha256": "0" * 64, "parts": ["p0.zst"]}},
        }).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(dubias, "_download_bytes", side_effect=[bad_bundle, b"fake-zst"]), \
                mock.patch.object(dubias, "_decompress_zstd", return_value=b"tampered-bytes"):
            with self.assertRaisesRegex(RuntimeError, "ValueError"):
                dubias._refresh_cache(("https://example.invalid/data/",), Path(tmp) / "data.bin")

        # dubias _supports checks response_count mismatch.
        self.assertFalse(dubias._supports(
            {"built_at": "b1", "models": [{"id": "m1", "response_count": 10}]},
            {"schema": "shared-detector-v2", "bank_built_at": "b1", "model_ids": ["m1"], "response_counts": [9]},
        ))

        # Oversized preview degrades to scriptless; static CSP includes HTTP sandbox.
        self.assertIn("sandbox;", auth.PROBE_PREVIEW_CSP)
        big_svg = "<svg>" + ("a" * (probes.MAX_PREVIEW_HTML_BYTES + 100)) + "</svg><script>alert(1)</script>"
        doc, eff_scripts = probes.extract_preview_document(big_svg, allow_scripts=True)
        self.assertFalse(eff_scripts)
        self.assertIsNotNone(doc)
        self.assertNotIn("<script", doc.lower())

        # UI semantics: popover="auto" has no aria-modal; mixed qswitch uses role="checkbox".
        modal = console_ui.confirm_modal("m1", "删", "标题", "<p>x</p>", "<button>ok</button>")
        self.assertIn('popover="auto"', modal)
        self.assertNotIn("aria-modal", modal)
        mixed_sw = console_ui.qswitch("tok", "", "k", "k", "partial", "混合")
        self.assertIn('role="checkbox"', mixed_sw)
        self.assertIn('aria-checked="mixed"', mixed_sw)
        on_sw = console_ui.qswitch("tok", "", "k", "k", "on", "开")
        self.assertIn('role="switch"', on_sw)

    # Extra: Zero CRLF line endings in tracked Python, SQL, and shell files.
    def test_extra_no_crlf_in_core_files(self):
        try:
            out = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True, timeout=10)
            files = [ROOT / line for line in out.splitlines() if line]
        except Exception:
            # Tarball verification on server has no .git directory; scan deployed source tree directly.
            files = list((ROOT / "quota_refresh").rglob("*")) + list((ROOT / "deploy").rglob("*")) + list((ROOT / "tests").rglob("*"))
        crlf = []
        for p in files:
            if p.is_file() and p.suffix in (".py", ".sql", ".sh"):
                if b"\r\n" in p.read_bytes():
                    crlf.append(str(p.relative_to(ROOT)))
        self.assertEqual(crlf, [], msg=f"Files contain CRLF line endings: {crlf}")

    # Extra: provider, console, and probe invariants.
    def test_extra_round2_audit_invariants(self):
        # Antigravity read_usage(verify_identity=True) ignores non-live fallback email; strict_identity rejects empty.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            ag = providers.Antigravity(profiles.Profile("agy_test"))
            with mock.patch.object(ag, "_ensure_version"), \
                    mock.patch.object(ag, "report", return_value={"status": "OK", "models": []}), \
                    mock.patch.object(providers, "agy_snapshot", return_value={"groups": {}, "models": [], "identity": {}}), \
                    mock.patch.object(ag, "_read_account_meta", return_value={"email": "spoof@example.com", "live_email": False}):
                snap_ag = ag.read_usage(verify_identity=True)
            self.assertFalse(snap_ag.get("email"))
            with self.assertRaises(quota.IdentityChanged):
                quota.verified_identity("antigravity", snap_ag, {}, strict_identity=True)
            self.assertEqual(quota.verified_identity("antigravity", snap_ag, {}), {})

        # _quick(op="model") on a closed pool raises and never reopens the pool (neither with slug nor empty string).
        acct = {"name": "c_q", "provider": "codex", "trashed_at": None, "targets": {"codex": ""}, "window_modes": None, "last_snapshot": 1, "wake": True}
        snap_q = {"groups": {"codex": {"windows": {}}, "other": {"windows": {}}}, "models": [{"id": "gpt-6-luna", "efforts": ["low"]}]}
        with mock.patch.object(console, "one", return_value=acct), \
                mock.patch.object(console, "_snapshot_data", return_value=snap_q), \
                mock.patch.object(console, "_quick_pool_change") as qpc:
            for val in ("gpt-6-luna", ""):
                with self.assertRaises(ValueError):
                    console._quick(mock.Mock(), "c_q", {"op": "model", "key": "other", "value": val})
            qpc.assert_not_called()

        # effective_targets forwards now_ts/catalog_hash/plan_tag so expired rejections recover.
        models = [
            {"id": "cheap", "flags": [], "tiers": ["default"], "efforts": ["low"], "prices": {"standard": {"input": "0.1", "output": "0.1"}}},
            {"id": "mid", "flags": [], "tiers": ["default"], "efforts": ["low"], "prices": {"standard": {"input": "1.0", "output": "1.0"}}},
        ]
        snap_m = {"groups": {"codex": {"windows": {}}}, "models": models, "catalog_hash": "h2"}
        wm = {"codex": {"rejected": ["cheap"], "rejected_meta": {"cheap": {"at": AT, "catalog_hash": "h1", "plan_tag": "PLUS"}}}}
        self.assertEqual(bindings.effective_targets("codex", None, snap_m, wake_models=wm, now_ts=AT, catalog_hash="h1", plan_tag="PLUS")["codex"]["model"], "mid")
        self.assertEqual(bindings.effective_targets("codex", None, snap_m, wake_models=wm, now_ts=AT + 90000, catalog_hash="h1", plan_tag="PLUS")["codex"]["model"], "cheap")
        self.assertEqual(bindings.effective_targets("codex", None, snap_m, wake_models=wm, now_ts=AT, catalog_hash="h2", plan_tag="PLUS")["codex"]["model"], "cheap")

        # dubias3 partial (2/3 rounds) is NOT saved as comparable fingerprint; effort="" is filtered (not skipped).
        seq = " ".join(str((i * 17 + 7) % 355 + 1) for i in range(300))
        with mock.patch.object(dubias, "analyze_dubias_outputs", return_value=(
            {"decision": "partial", "prediction": "m1"},
            {"count": 600, "valid_rounds": 2, "hellinger": [0.1], "ordered": [1]},
        )), mock.patch.object(engine, "recent_fingerprint_comparisons") as rfc, \
                mock.patch.object(engine, "record_probe_result", return_value=7) as rpr:
            engine._evaluate_and_record_probe(
                mock.Mock(), account="a", provider="codex", pool="codex", template="dubias3",
                model="m1", effort="", trigger="manual",
                rounds_data=[{"prompt": "p", "reply": seq}, {"prompt": "p", "reply": seq}],
                custom_keyword="", save_history=True, at=AT, expected_rounds=3,
            )
            rfc.assert_not_called()
            self.assertIsNone(rpr.call_args.kwargs["fingerprint"])

        sqls = []
        class CmpDB:
            def execute(self, sql, args=()):
                sqls.append((" ".join(sql.split()), args))
                return FakeCursor([])
        db_mod.recent_fingerprint_comparisons(CmpDB(), "a", "m1", {"count": 300}, template="dubias", effort="", pool="")
        self.assertIn("effort=%s", sqls[0][0])
        self.assertIn("pool=%s", sqls[0][0])
        self.assertIn("p.effort=%s", sqls[1][0])

        # Multi-pool Codex: codex 5h 0->1 with allowed False->True must NOT leak permission to untouched sibling pool.
        prev_mp = {
            "allowed": False,
            "groups": {
                "codex": {"blocked": True, "windows": {"primary": {"remaining": 0.0, "unit": "fraction", "reset": AT - 5, "disabled": False}}},
                "codex_spark": {"blocked": False, "windows": {"secondary": {"remaining": 0.5, "unit": "fraction", "reset": AT + 86400, "disabled": False}}},
            },
        }
        cur_mp = copy.deepcopy(prev_mp)
        cur_mp["allowed"] = True
        cur_mp["groups"]["codex"]["blocked"] = False
        cur_mp["groups"]["codex"]["windows"]["primary"].update(remaining=1.0, reset=None)
        recs_mp = quota.recoveries(prev_mp, cur_mp, AT - 10, AT)
        self.assertNotIn("permission", recs_mp.get("codex", []))
        self.assertNotIn("codex_spark", recs_mp)

        # _providers_for_sources scopes google-only changes to antigravity only.
        self.assertEqual(catalog._providers_for_sources({"openrouter:google"}), {"antigravity"})
        self.assertEqual(catalog._providers_for_sources({"openai"}), {"codex", "antigravity"})
        self.assertEqual(catalog._providers_for_sources({"anthropic"}), {"claude", "antigravity"})

        # _global_quick_bar excludes enabled=False accounts.
        rows_bar = [
            {"provider": "codex", "status": "ready", "enabled": True, "wake": True, "trashed_at": None, "targets": None, "window_modes": None,
             "snap": {"groups": {"codex": {"windows": {"primary": {"label": "5h", "minutes": 300, "remaining": 0.5, "disabled": False}}}}}},
            {"provider": "codex", "status": "ready", "enabled": False, "wake": False, "trashed_at": None, "targets": {}, "window_modes": None,
             "snap": {"groups": {"codex": {"windows": {"primary": {"label": "5h", "minutes": 300, "remaining": 0.5, "disabled": False}}}}}},
        ]
        tok_ctx = console_ui.set_context(console_ui.ViewContext(path="/", principal=mock.Mock(can=lambda _s: True)))
        try:
            bar_html = console._global_quick_bar(rows_bar, "c" * 32)
        finally:
            console_ui.reset_context(tok_ctx)
        self.assertIn("（1/1）", bar_html)

        # ProbeRunner.shutdown releases executor cleanly.
        pr = console_probes.ProbeRunner(max_workers=1)
        pr.shutdown(wait=True)
        self.assertTrue(pr._executor._shutdown)

        # Claude or_fresh_cl rejects stale day.
        cl_snap = {"groups": {"Claude": {"windows": {}}}, "models": [{"id": "claude-sonnet-5", "name": "Sonnet"}]}
        cl_book = {
            "release": catalog.app_release(), "wanted": "w1", "day": datetime.date(2026, 12, 16), "errors": {},
            "sources": {
                "openrouter": {"stamp": "w1", "brands": {"anthropic": {"urls": [pricing.OPENROUTER], "rates": {"claude-sonnet-5": {"standard": {"input": "1.0", "output": "5.0"}}}, "flags": {}}}},
                "anthropic": {"stamp": "w1", "urls": [pricing.CLAUDE], "rates": {"claude-sonnet-5": {"standard": {"input": "3.0", "output": "15.0"}}}, "flags": {}},
            },
        }
        with mock.patch("quota_refresh.catalog.datetime") as fdt:
            fdt.now.return_value = datetime.datetime(2026, 12, 17, 6, 0, tzinfo=datetime.timezone.utc)
            catalog.attach_prices("claude", cl_snap, cl_book)
        self.assertEqual(cl_snap["models"][0]["prices"]["standard"], {"input": "3.0", "output": "15.0"})

        # dubias _supports rejects bool response_count.
        self.assertFalse(dubias._supports(
            {"built_at": "b1", "models": [{"id": "m1", "response_count": True}]},
            {"schema": "shared-detector-v2", "bank_built_at": "b1", "model_ids": ["m1"], "response_counts": [1]},
        ))

        # auth.set_admin_status / delete_admin_user lock active admins BEFORE target username.
        for fn in (lambda d: auth.set_admin_status(d, "a1", disabled=True), lambda d: auth.delete_admin_user(d, "a1")):
            seq_sql = []
            class AdmDB:
                def transaction(self):
                    return nullcontext()
                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    seq_sql.append(s)
                    if "role='admin' AND NOT disabled" in s:
                        return FakeCursor([{"id": 1}, {"id": 2}])
                    if "WHERE username=%s FOR UPDATE" in s:
                        return FakeCursor([{"id": 1, "role": "admin", "disabled": False}])
                    return FakeCursor([])
            fn(AdmDB())
            self.assertIn("ORDER BY id FOR UPDATE", seq_sql[0])
            self.assertIn("WHERE username=%s FOR UPDATE", seq_sql[1])

        # probe.on_snapshot_recorded skips failing _request_verifier candidate before writing state.
        class ProbeDB:
            def __init__(self):
                self.updates = []
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "UPDATE probe_policies SET state=" in s:
                    self.updates.append(_unwrap(args[0]))
                return FakeCursor([])
        pdb = ProbeDB()
        req_calls = []
        def fake_req(_db, _prov, cand, _due):
            req_calls.append(cand)
            return cand == "v2"
        with mock.patch.object(probe, "lock", return_value=nullcontext(True)), \
                mock.patch.object(pdb, "transaction", return_value=nullcontext(), create=True), \
                mock.patch.object(probe, "_ensure_policy_row", return_value={"provider": "codex", "enabled": True, "state": {}, "probe_seconds": 600, "min_probe_seconds": 60, "accel_ratios": [0.25]}), \
                mock.patch.object(probe, "detect_unexpected_reset", return_value={"kind": "unexpected_reset", "windows": [{"group": "codex"}]}), \
                mock.patch.object(probe, "_candidate_panel", return_value=({"v1": ["w1", "p", AT + 3600, "r1", "u1"], "v2": ["w2", "p", AT + 3600, "r1", "u2"]}, True)), \
                mock.patch.object(probe, "_request_verifier", side_effect=fake_req):
            probe.on_snapshot_recorded(
                pdb, {"name": "t1", "provider": "codex", "runner": "r1", "targets": None, "wake": True, "redeem": False, "identity": {"user": "ut", "workspace": "wt"}},
                {"groups": {"codex": {"windows": {"primary": {"remaining": 0.5, "reset": AT + 3600, "disabled": False}}}}},
                {"groups": {"codex": {"windows": {"primary": {"remaining": 1.0, "reset": AT + 18000, "disabled": False}}}}},
                AT - 60, AT,
            )
        self.assertEqual(req_calls, ["v1", "v2"])
        self.assertEqual(pdb.updates[-1]["verifier"], "v2")
        self.assertIn("v1", pdb.updates[-1]["excluded"])

        # Check failure (/check -> check_failed) and disabled schedule guard (/run-schedule rejects enabled=False) via HTTP console.
        from http.client import HTTPConnection
        from urllib.parse import urlencode
        backend = auth.FullAuthBackend(0)
        tok, csrf = backend.session_store.create_session(subject="ops", role="admin", scopes=auth.ALL_SCOPES)
        class HttpDB:
            def __init__(self):
                self.acct = {"name": "c_http", "provider": "codex", "runner": profiles.RUNNER, "trashed_at": None,
                             "enabled": False, "status": "ready", "last_snapshot": 10, "check_only": False}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def commit(self): pass
            def transaction(self): return nullcontext()
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_advisory" in s or "NOTIFY" in s: return FakeCursor([])
                if "FROM probe_results WHERE id=%s" in s:
                    return FakeCursor([{"reply": "<svg><script>alert(1)</script></svg>", "has_html": True, "analysis": {"reply_truncated": True}}])
                if "FROM runners WHERE name=%s" in s:
                    return FakeCursor([{"last_seen": int(time.time())}])
                if "SELECT last_snapshot, check_only FROM accounts" in s:
                    return FakeCursor([{"last_snapshot": 10, "check_only": False}])
                if "FROM accounts WHERE name=%s" in s:
                    return FakeCursor([dict(self.acct)])
                return FakeCursor([])
        with mock.patch.object(console, "connect", side_effect=HttpDB):
            srv, _devs = console.build_http_server(0, auth_backend=backend)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                hdrs = {"Cookie": f"qr_full_0={tok}", "Origin": f"http://127.0.0.1:{port}"}
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/probe-preview?id=1&mode=full", headers=hdrs)
                resp = conn.getresponse(); body = resp.read().decode("utf-8", "replace")
                self.assertEqual(resp.status, 200)
                self.assertIn("sandbox;", resp.getheader("Content-Security-Policy") or "")
                self.assertNotIn("<script", body.lower())

                conn.request("POST", "/check", urlencode({"csrf": csrf, "name": "c_http"}),
                             headers={**hdrs, "Content-Type": "application/x-www-form-urlencoded"})
                resp = conn.getresponse(); resp.read()
                self.assertEqual(resp.status, 303)
                self.assertIn("notice=check_failed", resp.getheader("Location") or "")

                conn.request("POST", "/run-schedule", urlencode({"csrf": csrf, "name": "c_http"}),
                             headers={**hdrs, "Content-Type": "application/x-www-form-urlencoded"})
                resp = conn.getresponse(); body = resp.read().decode("utf-8", "replace")
                self.assertEqual(resp.status, 400)
                self.assertIn("暂停", body)
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2)
            self.assertTrue(srv._probe_runner._executor._shutdown)

        # worker.tick releases claim_account lock before reconcile; reconcile ignores missing/awaiting_login targets.
        events = []
        @contextmanager
        def fake_claim(_db, _runner, _at):
            events.append("lock_enter")
            try:
                yield {"name": "codex_pending_deadbeef", "provider": "codex", "runner": "r1"}
            finally:
                events.append("lock_exit")
        from quota_refresh import worker as worker_mod
        with mock.patch.object(worker_mod, "claim_account", fake_claim), \
                mock.patch.object(worker_mod, "run_account", side_effect=lambda db, a, reconcile=True: events.append(f"run:{reconcile}") or ("codex_pending_deadbeef", {"user": "u"}, "e@example.com")), \
                mock.patch.object(worker_mod, "reconcile_account_identity_key", side_effect=lambda db, n, **kw: events.append(f"reconcile:{n}")):
            self.assertTrue(worker_mod.tick(mock.Mock(), "r1"))
        self.assertEqual(events, ["lock_enter", "run:False", "lock_exit", "reconcile:codex_pending_deadbeef"])

        # Stale source row removed before dual lock is acquired must NOT update target.
        ident = {"user": "u-stale", "workspace": "ws-stale"}
        tgt = profiles.canonical_account_id("codex", ident, "s@example.com")
        src = "codex_pending_abcdef01"
        src_reads = [0]
        target_writes = []
        class StaleRowDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_advisory" in s or "NOTIFY" in s: return FakeCursor([])
                if "WHERE a.name=%s" in s and args[0] == src:
                    src_reads[0] += 1
                    if src_reads[0] == 1:
                        return FakeCursor([{"name": src, "provider": "codex", "runner": profiles.RUNNER, "label": "old",
                                            "identity": ident, "generation": "codex:old", "last_snapshot": None, "email": "s@example.com"}])
                    return FakeCursor([])  # vanished while waiting for dual lock!
                if "FROM account_redirects" in s:
                    return FakeCursor([{"new_name": tgt}])
                if "UPDATE accounts" in s:
                    target_writes.append(s)
                return FakeCursor([])
        self.assertEqual(db_mod.reconcile_account_identity_key(StaleRowDB(), src), tgt)
        self.assertEqual(target_writes, [])

        # awaiting_login guard: unbound awaiting_login target is never silently merged into.
        class UnboundTargetDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_advisory" in s or "NOTIFY" in s: return FakeCursor([])
                if "WHERE a.name=%s" in s and args[0] == src:
                    return FakeCursor([{"name": src, "provider": "codex", "runner": profiles.RUNNER, "label": "",
                                        "identity": ident, "generation": "codex:g1", "last_snapshot": None, "email": "s@example.com"}])
                if "WHERE a.name=%s" in s and args[0] == tgt:
                    return FakeCursor([{"name": tgt, "provider": "codex", "runner": profiles.RUNNER, "label": "",
                                        "identity": {}, "status": "awaiting_login", "enabled": True, "trashed_at": None,
                                        "trash_reason": "", "targets": None, "wake": True, "redeem": False, "last_snapshot": None, "email": ""}])
                return FakeCursor([])
        self.assertEqual(db_mod.reconcile_account_identity_key(UnboundTargetDB(), src), src)

        # check_only preserves expiring pending redeem and concurrent due_at=0 tightening when claim_due is set.
        class SchedDB:
            def __init__(self, pending_due, urgent_due=None, urgent_exp=None, cur_due=AT + 30):
                self.pending_due = pending_due
                self.urgent_due = urgent_due
                self.urgent_exp = urgent_exp
                self.cur_due = cur_due
                self.written = None
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "MIN(due_at) AS due, MIN(expires) AS exp" in s:
                    return FakeCursor([{"due": self.urgent_due, "exp": self.urgent_exp}])
                if "MIN(due_at) AS due FROM actions" in s:
                    return FakeCursor([{"due": self.pending_due}])
                if "CASE WHEN due_at=0 THEN %s" in s:
                    soon, claim, cap, normal, _n = args
                    self.written = soon if self.cur_due == 0 else (min(self.cur_due, cap) if self.cur_due != claim else normal)
                    return FakeCursor([])
                if s.startswith("UPDATE accounts SET check_only=FALSE, due_at=%s"):
                    self.written = args[0]
                    return FakeCursor([])
                return FakeCursor([])
        def _run_sched(sdb, claim_due=AT + 30):
            c = engine.Cycle.__new__(engine.Cycle)
            c.db, c.name, c.gen, c.clock = sdb, "c1", "g1", lambda: AT
            c.probe_due, c.split_brain, c.targets = None, False, {"codex": ""}
            c.snap = {"groups": {"codex": {"windows": {"primary": {"remaining": 0.5, "reset": AT + 3600, "disabled": False}}}}}
            c.a = {"provider": "codex", "redeem": True, "smart_redeem": False, "wake": True, "enabled": True,
                   "trashed_at": None, "status": "ready", "poll_seconds": 600, "min_poll_seconds": 60,
                   "accel_ratio": 0.25, "lead_seconds": 300}
            if claim_due is not None:
                c.a["claim_due"] = claim_due
            c.schedule(check_only=True)
            return sdb.written
        # Pending redeem at AT+100 (expires AT+400) must NOT be delayed to AT+600.
        self.assertEqual(_run_sched(SchedDB(AT + 100)), AT + 100)
        # Urgent pending redeem at AT+15 (expires AT+30) must NOT be delayed to AT+60.
        self.assertEqual(_run_sched(SchedDB(AT + 15, AT + 15, AT + 30)), AT + 15)
        # Overdue pending redeem with expires AT+400 uses floor AT+60; with expires AT+25 clamps to AT+15.
        self.assertEqual(_run_sched(SchedDB(AT - 5, AT - 5, AT + 400)), AT + 60)
        self.assertEqual(_run_sched(SchedDB(AT - 5, AT - 5, AT + 25)), AT + 15)
        # Concurrent /run-schedule setting due_at=0 during claimed check_only writes AT+1 instead of AT+600.
        self.assertEqual(_run_sched(SchedDB(None, cur_due=0)), AT + 1)

        # manual_check followed by poll compares against prior non-manual_check snapshot (id < sid),
        # never against the newly inserted poll snapshot itself.
        s_old = {"id": 1, "account": "c_mc", "generation": "g1", "reason": "poll", "at": AT - 600, "data": _snap(0.0, AT - 10, 0.5, AT + 86400)}
        s_chk = {"id": 2, "account": "c_mc", "generation": "g1", "reason": "manual_check", "at": AT - 60, "data": _snap(1.0, AT + 18000, 0.5, AT + 86400)}
        s_cur = _snap(1.0, AT + 18000, 0.5, AT + 86400)
        acct_mc = {"name": "c_mc", "provider": "codex", "runner": "r1", "enabled": True, "status": "ready",
                   "wake": True, "redeem": False, "smart_redeem": False, "targets": None, "window_modes": None,
                   "wake_models": {}, "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25,
                   "lead_seconds": 300, "generation": "g1", "identity": {"user": "u1", "workspace": "ws_1"},
                   "last_snapshot": 2, "last_seen": AT - 60, "due_at": 0, "failures": 0}
        class McDB(FakeDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM probe_policies" in s:
                    return FakeCursor([])
                return super().execute(sql, args)
        mcdb = McDB(acct_mc)
        mcdb.snapshots = {1: copy.deepcopy(s_old), 2: copy.deepcopy(s_chk)}
        mcdb._seq = 2
        cl = mock.Mock()
        cl.read.return_value = copy.deepcopy(s_cur)
        cyc_mc = engine.Cycle(mcdb, acct_mc, "g1", cl, clock=lambda: AT)
        with mock.patch.object(cyc_mc, "queue_wake") as qw:
            cyc_mc.read("poll")
            qw.assert_called_once()
            self.assertIn("primary", qw.call_args.args[1])
        self.assertEqual(mcdb._seq, 3)

        # when only a manual_check snapshot exists before poll, baseline must be None (is_initial=True).
        mcdb2 = McDB(dict(acct_mc, last_snapshot=2))
        mcdb2.snapshots = {2: copy.deepcopy(s_chk)}
        mcdb2._seq = 2
        cyc_mc2 = engine.Cycle(mcdb2, dict(acct_mc, last_snapshot=2), "g1", cl, clock=lambda: AT)
        with mock.patch.object(cyc_mc2, "queue_unstarted_windows") as quw:
            cyc_mc2.read("poll")
            quw.assert_called_once()
            self.assertTrue(quw.call_args.kwargs["is_initial"])

        # reconcile returns `name` (not `target`) if source row vanished with no redirect.
        src2_reads = [0]
        class DeletedNoRedirDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_advisory" in s or "NOTIFY" in s or "FROM account_redirects" in s:
                    return FakeCursor([])
                if "WHERE a.name=%s" in s and args[0] == src:
                    src2_reads[0] += 1
                    if src2_reads[0] == 1:
                        return FakeCursor([{"name": src, "provider": "codex", "runner": profiles.RUNNER, "label": "",
                                            "identity": ident, "generation": "codex:g1", "last_snapshot": None, "email": "s@example.com"}])
                    return FakeCursor([])
                return FakeCursor([])
        self.assertEqual(db_mod.reconcile_account_identity_key(DeletedNoRedirDB(), src), src)

        # worker.serve() reaps stale probe_jobs on startup and shuts down shared _probe_runner in finally.
        fake_runner = mock.Mock()
        fake_srv = mock.Mock(_probe_runner=fake_runner)
        fake_srv.serve_forever = lambda **_kw: None
        fake_srv.has_active_work = lambda: False
        orig_event = threading.Event
        ev_count = [0]
        def _stop_first_event():
            ev_count[0] += 1
            ev = orig_event()
            if ev_count[0] == 1:
                ev.set()
            return ev
        with mock.patch.object(worker_mod, "serve_sentinel", return_value=False), \
                mock.patch.object(console, "build_console_servers", return_value=([fake_srv], mock.Mock())), \
                mock.patch.object(worker_mod, "connect", side_effect=HttpDB), \
                mock.patch.object(console_probes.ProbeRunner, "reap_stale_jobs") as reap_fn, \
                mock.patch.object(worker_mod.threading, "Event", side_effect=_stop_first_event):
            worker_mod.serve(1, "r1", console_port=8765, child_mode=True)
        reap_fn.assert_called_once()
        fake_runner.shutdown.assert_called_once_with(wait=False)

        # quota.verified_identity strips whitespace-only Antigravity email.
        with self.assertRaises(quota.IdentityChanged):
            quota.verified_identity("antigravity", {"email": "   \t "}, {}, strict_identity=True)

        # Telemetry-driven oscillation fix: Antigravity replica flapping weekly 0<->0.0014 while masking 5h disabled=True.
        prev_fl = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
            "gemini-5h/5h": {"remaining": 0.9899, "unit": "fraction", "reset": None, "disabled": True},
            "gemini-weekly/weekly": {"remaining": 0.0, "unit": "fraction", "reset": AT + 400000, "disabled": False},
        }}}}
        cur_fl = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
            "gemini-5h/5h": {"remaining": 0.9995, "unit": "fraction", "reset": AT + 17000, "disabled": False},
            "gemini-weekly/weekly": {"remaining": 0.001439, "unit": "fraction", "reset": AT + 400000, "disabled": False},
        }}}}
        self.assertEqual(quota.recoveries(prev_fl, cur_fl, AT - 240, AT), {})
        # Same flip when weekly genuinely resets 0 -> 1.0 MUST still recover both windows.
        cur_real = copy.deepcopy(cur_fl)
        cur_real["groups"]["Gemini Models"]["windows"]["gemini-weekly/weekly"]["remaining"] = 1.0
        self.assertEqual(
            sorted(quota.recoveries(prev_fl, cur_real, AT - 240, AT)["Gemini Models"]),
            ["gemini-5h/5h", "gemini-weekly/weekly"],
        )
        # Compact wake usage helper filters booleans/negatives/unknown keys cleanly.
        self.assertEqual(
            engine._compact_wake_usage({
                "elapsed_ms": 1200, "agent": "qr-minimal",
                "usage": {"input_tokens": 120, "output_tokens": 2, "thinking_tokens": False, "bogus": 9, "total_tokens": -1},
            }),
            {"usage": {"input_tokens": 120, "output_tokens": 2}, "elapsed_ms": 1200, "agent": "qr-minimal"},
        )
        self.assertEqual(engine._compact_wake_usage({"elapsed_ms": 100}), {"elapsed_ms": 100})
        self.assertEqual(engine._compact_wake_usage({"agent": "qr-minimal"}), {"agent": "qr-minimal"})
        self.assertIsNone(engine._compact_wake_usage({}))
        self.assertNotIn("agent", engine._compact_wake_usage({"agent": 123, "usage": {"input_tokens": 1}}))
        # Suppressed 0 -> tiny fraction jitter on a blocked pool must NOT leak a spurious "permission" signal.
        prev_cx = {"allowed": False, "groups": {"codex": {"blocked": True, "spend_blocked": False, "windows": {
            "primary": {"remaining": 0.0, "unit": "fraction", "reset": AT + 7200, "disabled": False},
        }}}}
        cur_cx = {"allowed": True, "groups": {"codex": {"blocked": False, "spend_blocked": False, "windows": {
            "primary": {"remaining": 0.01, "unit": "fraction", "reset": AT + 7200, "disabled": False},
        }}}}
        self.assertEqual(quota.recoveries(prev_cx, cur_cx, AT - 240, AT), {})
        # Independent spend_blocked clearing still emits "permission".
        prev_sb = copy.deepcopy(prev_cx)
        prev_sb["groups"]["codex"]["spend_blocked"] = True
        self.assertEqual(quota.recoveries(prev_sb, cur_cx, AT - 240, AT), {"codex": ["permission"]})
        # Sibling-masked disabled bucket with non-null reset drifting +200s and tiny delta stays suppressed.
        prev_fl_drift = copy.deepcopy(prev_fl)
        prev_fl_drift["groups"]["Gemini Models"]["windows"]["gemini-5h/5h"]["reset"] = AT + 16800
        self.assertEqual(quota.recoveries(prev_fl_drift, cur_fl, AT - 240, AT), {})
        # Matching probe.detect_unexpected_reset suppression on sibling-masked disabled flip & blocked jitter
        # (including allowed False -> True verbatim and multi-pool sibling isolation).
        from quota_refresh import probe as probe_mod
        prev_fl_rst = copy.deepcopy(prev_fl)
        prev_fl_rst["groups"]["Gemini Models"]["windows"]["gemini-5h/5h"]["reset"] = AT + 17000
        self.assertIsNone(probe_mod.detect_unexpected_reset("antigravity", prev_fl_rst, cur_fl, AT - 240, AT))
        self.assertIsNone(probe_mod.detect_unexpected_reset("codex", prev_cx, cur_cx, AT - 240, AT))
        prev_mp = copy.deepcopy(prev_cx)
        cur_mp = copy.deepcopy(cur_cx)
        prev_mp["groups"]["codex_spark"] = {"blocked": False, "spend_blocked": False, "windows": {
            "secondary": {"remaining": 0.5, "unit": "fraction", "reset": AT + 86400, "disabled": False},
        }}
        cur_mp["groups"]["codex_spark"] = copy.deepcopy(prev_mp["groups"]["codex_spark"])
        self.assertIsNone(probe_mod.detect_unexpected_reset("codex", prev_mp, cur_mp, AT - 240, AT))
        # Independent spend_blocked clearing still triggers detect_unexpected_reset even with sibling 0 -> 0.01.
        self.assertIsNotNone(probe_mod.detect_unexpected_reset("codex", prev_sb, cur_cx, AT - 240, AT))

    def test_astra_r2_p1_p2_regressions(self):
        import re as _re
        from quota_refresh import auth as auth_mod, catalog as cat_mod, device as dev_mod, imports as imp_mod, probe as probe_mod, providers as prov_mod

        # staggered masking T0->T1->T2->T3 repeated 3x produces 0 recoveries across window_obs.
        R, W = AT + 18000, AT + 400000
        def _ag_snap(r5, d5, rst5, rw, obs=None):
            s = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
                "5h/5h": {"remaining": r5, "unit": "fraction", "reset": rst5, "disabled": d5, "label": "5h"},
                "w/weekly": {"remaining": rw, "unit": "fraction", "reset": W, "disabled": False, "label": "weekly"},
            }}}}
            if obs:
                s["window_obs"] = obs
            return s
        cur = _ag_snap(0.98, False, R, 0.028)
        t = AT
        rec_hits = []
        for _ in range(3):
            for nxt_args in ((0.98, True, None, 0.0), (0.98, True, None, 0.028), (0.98, False, R, 0.028)):
                t += 60
                nxt = _ag_snap(*nxt_args)
                found, obs, _ = quota.analyze_snapshot_transition(cur, nxt, t - 60, t, provider="antigravity")
                if found:
                    rec_hits.append(found)
                if obs:
                    nxt["window_obs"] = obs
                cur = nxt
        self.assertEqual(rec_hits, [])
        # Variant: disabled bucket with remaining=None and +277s reset drift stays suppressed.
        p_none = _ag_snap(None, True, R, 0.0)
        c_none = _ag_snap(0.98, False, R + 277, 0.01)
        self.assertEqual(quota.recoveries(p_none, c_none, AT, AT + 60, provider="antigravity"), {})

        # short mode preserves structural pool kind when 5h is temporarily disabled or absent.
        w_masked = {"5h/5h": {"label": "5h", "disabled": True}, "w/weekly": {"label": "weekly", "disabled": False}}
        self.assertEqual(bindings.wake_signals({"*": "short"}, "Gemini Models", w_masked, ["w/weekly"]), [])
        self.assertEqual(
            bindings.wake_signals(
                {"*": "short"}, "Gemini Models", {"w/weekly": {"label": "weekly", "disabled": False}},
                ["w/weekly"], fallback_windows={"5h/5h": {"label": "5h"}},
            ),
            [],
        )

        # Antigravity unmasked full+None suppressed during sibling jitter; Codex null-reset pins episode start.
        s1 = _ag_snap(1.0, True, None, 0.0)
        s2 = _ag_snap(1.0, False, None, 0.028)
        _, obs2, meta2 = quota.analyze_snapshot_transition(s1, s2, AT, AT + 60, provider="antigravity")
        s2["window_obs"] = obs2
        cyc_u = engine.Cycle.__new__(engine.Cycle)
        cyc_u.db, cyc_u.name, cyc_u.gen = mock.Mock(), "antigravity_aaaa", "g1"
        cyc_u.a = {"provider": "antigravity", "poll_seconds": 600, "window_modes": None}
        cyc_u.targets = {"Gemini Models": ""}
        cyc_u.floating_episodes = {}
        cyc_u._unmasked_suppressed = meta2["unmasked_suppressed"]
        cyc_u.queue_wake = mock.Mock()
        cyc_u.queue_unstarted_windows(s2, 1, AT + 60)
        cyc_u.queue_wake.assert_not_called()
        cx0 = {"allowed": True, "groups": {"codex": {"blocked": False, "windows": {
            "primary": {"remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False, "minutes": 300},
        }}}}
        _, cx_obs1, _ = quota.analyze_snapshot_transition({}, cx0, AT, AT, provider="codex")
        cx1 = copy.deepcopy(cx0); cx1["window_obs"] = cx_obs1
        _, cx_obs2, _ = quota.analyze_snapshot_transition(cx1, cx0, AT, AT + 5000, provider="codex")
        self.assertEqual(cx_obs2["codex"]["unstarted_null"]["primary"]["start"], AT)

        # flat Codex credential rejected for Antigravity and Claude; conflicting object rejected; opaque allowed.
        flat_codex = {
            "auth_mode": "chatgpt", "account_id": "acc-1", "id_token": "hdr.pay.sig",
            "oauth_provenance": {"issuer": "https://auth.openai.com", "client_id": "app_123"},
            "refresh_token": "opaque_rt_value",
        }
        login.validate_provider_credential_shape("codex", obj=flat_codex, refresh="opaque_rt_value")
        for wrong in ("antigravity", "claude"):
            with self.assertRaises(ValueError):
                login.validate_provider_credential_shape(wrong, obj=flat_codex, refresh="opaque_rt_value")
        with self.assertRaises(ValueError):
            login.validate_provider_credential_shape("claude", obj={"claudeAiOauth": {}, "auth_mode": "chatgpt"}, refresh="sk-ant-ort1")
        login.validate_provider_credential_shape("antigravity", obj={"refresh_token": "opaque_rt_value"}, refresh="opaque_rt_value")

        # copytree failure cleans staging & never activates partial or missing source session.
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "RUNNER", "r1"):
            ident_m = {"user": "u-stg", "workspace": "ws-stg"}
            tgt_m = profiles.canonical_account_id("codex", ident_m, "stg@example.com")
            src_m = "codex_pending_abcdef01"
            sid_m = str(uuid.uuid4())
            sp = profiles.Profile(src_m, codex_session=sid_m)
            (sp.codex / "auth.json").write_text('{"tokens":{"refresh_token":"rt-stg"}}', encoding="utf-8")
            profiles.Profile(src_m).activate(f"codex:{sid_m}")
            class _StgDB:
                def transaction(self): return nullcontext()
                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if "WHERE a.name=%s" in s and args[0] == src_m:
                        return FakeCursor([{"name": src_m, "provider": "codex", "runner": "r1", "label": "",
                                            "identity": ident_m, "generation": f"codex:{sid_m}", "last_snapshot": None, "email": "stg@example.com"}])
                    if "WHERE name=%s" in s and args[0] == tgt_m:
                        return FakeCursor([{"name": tgt_m, "provider": "codex", "runner": "r1", "label": ""}])
                    if "WHERE a.name=%s" in s and args[0] == tgt_m:
                        return FakeCursor([{"name": tgt_m, "provider": "codex", "runner": "r1", "label": "",
                                            "identity": ident_m, "generation": "codex:keep", "status": "ready", "enabled": True,
                                            "trashed_at": None, "trash_reason": "", "targets": None, "wake": True,
                                            "redeem": False, "last_snapshot": None, "email": "stg@example.com"}])
                    return FakeCursor([])
            with mock.patch.object(db_mod.shutil, "copytree", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    db_mod.reconcile_account_identity_key(_StgDB(), src_m)
            d_sess = Path(tmp) / "accounts" / tgt_m / "codex-sessions" / sid_m
            self.assertFalse(d_sess.exists())
            self.assertEqual(list((Path(tmp) / "accounts" / tgt_m / "codex-sessions").glob(".merge-*")), [])
            # Pre-existing incomplete dir is healed safely when source is complete.
            (d_sess / ".codex").mkdir(parents=True, exist_ok=True)
            self.assertEqual(db_mod.reconcile_account_identity_key(_StgDB(), src_m), tgt_m)
            self.assertTrue((d_sess / ".codex" / "auth.json").is_file())
            # Missing source session dir raises FileNotFoundError before touching target.
            src_miss = "codex_pending_00001111"
            profiles.Profile(src_miss).activate("codex:missing-sid")
            class _MissDB(_StgDB):
                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if "WHERE a.name=%s" in s and args and args[0] == src_miss:
                        return FakeCursor([{"name": src_miss, "provider": "codex", "runner": "r1", "label": "",
                                            "identity": ident_m, "generation": "codex:missing-sid", "last_snapshot": None, "email": "stg@example.com"}])
                    return super().execute(sql, args)
            with self.assertRaises(FileNotFoundError):
                db_mod.reconcile_account_identity_key(_MissDB(), src_miss)

        # untrusted proxy peer rejected even with X-Forwarded-Proto: https.
        pub = auth_mod.FullAuthBackend(9443, public=True, trust_proxy=True, allow_bare_ip=True, allow_http=False)
        hdr_https = {"Host": "203.0.113.10:9443", "X-Forwarded-Proto": "https"}
        self.assertFalse(pub.allowed_transport(hdr_https, is_tls=False, peer="203.0.113.99"))
        self.assertFalse(pub.allowed_request(hdr_https, is_tls=False, peer="203.0.113.99"))
        self.assertFalse(pub.allowed_transport({"Host": "127.0.0.1:9443"}, is_tls=False, peer="127.0.0.1"))
        self.assertTrue(pub.allowed_transport(hdr_https, is_tls=False, peer="127.0.0.1"))
        self.assertTrue(pub.allowed_transport({"Host": "203.0.113.10:9443"}, is_tls=True, peer="203.0.113.99"))

        # delayed blocked/allowed flip + unscoped pool A suppression.
        def _cx(rem, blk, allowed, obs=None):
            s = {"allowed": allowed, "groups": {"codex": {"blocked": blk, "spend_blocked": False, "windows": {
                "primary": {"remaining": rem, "unit": "fraction", "reset": R, "disabled": False, "minutes": 300},
            }}}}
            if obs:
                s["window_obs"] = obs
            return s
        p0 = _cx(0.0, True, False)
        p1 = _cx(0.028, True, False)
        r1, o1, _ = quota.analyze_snapshot_transition(p0, p1, AT, AT + 60, provider="codex")
        self.assertEqual(r1, {})
        p1["window_obs"] = o1
        p2 = _cx(0.028, False, True)
        r2, _, _ = quota.analyze_snapshot_transition(p1, p2, AT + 60, AT + 120, provider="codex")
        self.assertEqual(r2, {})
        self.assertIsNone(probe_mod.detect_unexpected_reset("codex", p1, p2, AT + 60, AT + 120))
        # Unselected pool A drives allowed False->True while selected pool B stays unchanged.
        full_prev = {"poolA": p0["groups"]["codex"], "poolB": {"blocked": False, "spend_blocked": False, "windows": {"p": {"remaining": 0.5, "unit": "fraction", "reset": R, "disabled": False}}}}
        full_cur = {"poolA": _cx(0.028, False, True)["groups"]["codex"], "poolB": full_prev["poolB"]}
        self.assertIsNone(probe_mod.detect_unexpected_reset(
            "codex", {"allowed": False, "groups": {"poolB": full_prev["poolB"]}},
            {"allowed": True, "groups": {"poolB": full_cur["poolB"]}}, AT, AT + 60,
            permission_groups=full_prev, permission_cur_groups=full_cur,
        ))

        # (A) near-expiry full-window advance confirmed on next stable read; (B) 0 -> 0.028 -> 0.65.
        na0 = _cx(0.98, False, True); na0["groups"]["codex"]["windows"]["primary"]["reset"] = AT + 5
        na1 = _cx(1.0, False, True); na1["groups"]["codex"]["windows"]["primary"]["reset"] = AT + 18005
        ra1, oa1, _ = quota.analyze_snapshot_transition(na0, na1, AT - 60, AT, provider="codex")
        self.assertEqual(ra1, {})
        na1["window_obs"] = oa1
        na2 = _cx(1.0, False, True); na2["groups"]["codex"]["windows"]["primary"]["reset"] = AT + 18005
        ra2, oa2, _ = quota.analyze_snapshot_transition(na1, na2, AT, AT + 60, provider="codex")
        self.assertEqual(ra2, {"codex": ["primary"]})
        p_prog = _cx(0.65, False, True)
        rp, _, _ = quota.analyze_snapshot_transition(p1, p_prog, AT + 60, AT + 120, provider="codex")
        self.assertEqual(rp, {"codex": ["primary"]})

        # strict _is_unsupported_agy_agent checks.
        for case in (
            (1, {"num_turns": 0, "usage": {"input_tokens": 5}, "error": 'unknown agent "qr-minimal"'}, "", ""),
            (1, {"num_turns": 0, "response": "OK", "error": 'unknown agent "qr-minimal"'}, "", ""),
            (1, {"reply": "OK", "error": 'unknown agent "qr-minimal"'}, "", ""),
            (1, {"num_turns": 0, "error": 'unknown agent "other"'}, "", ""),
            (2, None, "", "Error: unknown flag: --agent-mode"),
            (2, None, "", "Error: flag provided but not defined: -agentName"),
            (1, None, 'prefix {"num_turns":1} unknown agent "qr-minimal"', ""),
        ):
            self.assertFalse(prov_mod._is_unsupported_agy_agent(*case, agent_name="qr-minimal"), case)
        self.assertTrue(prov_mod._is_unsupported_agy_agent(
            1, {"num_turns": 0, "usage": {"input_tokens": 0}, "error": 'unknown agent "qr-minimal"'}, "", "", agent_name="qr-minimal",
        ))
        self.assertTrue(prov_mod._is_unsupported_agy_agent(2, None, "", "Error: unknown flag: --agent", agent_name="qr-minimal"))

        # pool model eligibility.
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("claude", "haiku", [], "Opus", {"scope_key": "seven_day_opus"})
        bindings.validate_pool_model("claude", "opus", [], "Opus", {"scope_key": "seven_day_opus"})
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("antigravity", "claude-opus-4-6", [], "Gemini Models", {"members": []})

        # Claude grant requires explicit next_grant_id.
        self.assertFalse(claude.claude_grant_usable_now({"id": "g1", "status": "available", "usable_now": True}, None))
        self.assertTrue(claude.claude_grant_usable_now({"id": "g1", "status": "available", "usable_now": True}, "g1"))

        # stale_cache blocks auto_cheaper; Claude per-model official fallback.
        models_mix = [
            {"id": "m-old", "efforts": ["low"], "prices": {"standard": {"input": "5", "output": "15"}}, "price_origin": "stale_cache"},
            {"id": "m-new", "efforts": ["low"], "prices": {"standard": {"input": "1", "output": "3"}}, "price_origin": "openrouter_api"},
        ]
        sel_mix = bindings.resolve_wake_model(
            "codex", "", models_mix, "codex", {"catalog_status": "api_primary", "catalog_pending": False},
            prior={"model": "m-old", "effort": "low"},
        )
        self.assertEqual(sel_mix["model"], "m-old")
        self.assertNotEqual(sel_mix.get("decision"), "auto_cheaper")
        today = datetime.datetime.now(datetime.timezone.utc).date()
        cl_snap = {"groups": {"claude": {"windows": {}}}, "models": [{"id": "claude-haiku-4-5"}, {"id": "claude-opus-4-6"}]}
        cl_book = {
            "release": cat_mod.app_release(), "day": today, "wanted": "w1", "errors": {},
            "sources": {
                "openrouter": {"stamp": "w1", "brands": {"anthropic": {"rates": {"claude-haiku-4-5": {"standard": {"input": "0.8", "output": "4"}}}, "urls": ["https://openrouter.ai"]}}},
                "anthropic": {"stamp": "w1", "rates": {"claude-opus-4-6": {"standard": {"input": "15", "output": "75"}}}, "urls": ["https://anthropic.com"]},
            },
        }
        cat_mod.attach_prices("claude", cl_snap, cl_book)
        by_id = {m["id"]: m for m in cl_snap["models"]}
        self.assertEqual(by_id["claude-haiku-4-5"]["price_origin"], "openrouter_api")
        self.assertEqual(by_id["claude-opus-4-6"]["price_origin"], "official")

        # app_release matches independent CRLF->LF SHA-256 (even with literal \r\n in source).
        root_dir = Path(cat_mod.__file__).resolve().parent
        rel_lines = "".join(
            f"{hashlib.sha256(p.read_bytes().replace(bytes([13, 10]), bytes([10]))).hexdigest()}  quota_refresh/{p.name}\n"
            for p in [*sorted(root_dir.glob("*.py")), root_dir / "schema.sql"]
        )
        cat_mod.app_release.cache_clear()
        self.assertEqual(cat_mod.app_release(), hashlib.sha256(rel_lines.encode()).hexdigest()[:16])

        # shared slot lock + callable extra_busy evaluated inside critical section.
        sl = threading.RLock()
        d_log = dev_mod.DeviceLogins(slot_lock=sl)
        i_job = imp_mod.ImportJobs(slot_lock=sl)
        self.assertIs(d_log.lock, i_job.lock)
        seen_busy = []
        class _SlotDB:
            def execute(self, sql, args=()):
                return FakeCursor([{"name": "codex_pending_11111111"}, {"name": "codex_pending_22222222"}])
        def _cb():
            seen_busy.append(True)
            return {"codex_pending_11111111"}
        with mock.patch.object(d_log, "start"), mock.patch.object(d_log, "current", return_value={"url": "https://x"}):
            picked = d_log.start_batch(_SlotDB(), "codex", 1, extra_busy=_cb)
        self.assertEqual(seen_busy, [True])
        self.assertEqual([p["slot"] for p in picked], ["codex_pending_22222222"])

        # POSIX quota-refresh.sh credential trimmer whitelist & camelCase support.
        sh_txt = (ROOT / "deploy" / "quota-refresh.sh").read_text(encoding="utf-8")
        m_py = _re.search(r'"\$payload_tmp" <<\'PY\'\n(.*?)\nPY\n', sh_txt, _re.S)
        self.assertIsNotNone(m_py)
        with tempfile.TemporaryDirectory() as tmp:
            def _run_trim(obj, prov="", sel=""):
                fp = Path(tmp) / "c.json"
                fp.write_text(json.dumps(obj), encoding="utf-8")
                res = subprocess.run([sys.executable, "-B", "-c", m_py.group(1), "import", prov, sel, str(fp)],
                              capture_output=True, text=True, check=True)
                return json.loads(res.stdout)
            t_flat = _run_trim({"refresh_token": "r1", "junk": "secret_drop", "oauth_provenance": {"issuer": "https://auth.openai.com", "extra": "x"}})
            self.assertEqual(t_flat, {"refresh_token": "r1", "oauth_provenance": {"issuer": "https://auth.openai.com"}})
            t_cx = _run_trim({"account_id": "a1", "tokens": {"refreshToken": "r1"}, "oauth_provenance": {"issuer": "https://auth.openai.com", "client_id": "c1", "x": 1}}, "codex")
            self.assertEqual(t_cx, {"auth_mode": "chatgpt", "tokens": {"refreshToken": "r1", "account_id": "a1", "oauth_provenance": {"issuer": "https://auth.openai.com", "client_id": "c1"}}})
            t_cl = _run_trim({"claudeAiOauth": {"refreshToken": "rt", "accessToken": "drop", "scopes": ["drop"], "subscriptionType": "max"}}, "claude")
            self.assertEqual(t_cl, {"claudeAiOauth": {"refreshToken": "rt", "subscriptionType": "max"}})
            t_ag = _run_trim({"token": {"refresh_token": "1//x", "expiry_timestamp": 9999999999, "id_token": "id1", "junk": 1}}, "antigravity")
            self.assertEqual(t_ag["token"], {"refresh_token": "1//x", "expiry_timestamp": 9999999999, "id_token": "id1"})
            # non-dict array element rejected cleanly; cross-vendor envelope preserved for server validation.
            fp_bad = Path(tmp) / "bad.json"
            fp_bad.write_text("[123]", encoding="utf-8")
            bad_res = subprocess.run([sys.executable, "-B", "-c", m_py.group(1), "import", "codex", "", str(fp_bad)], capture_output=True, text=True)
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("JSON object", bad_res.stderr)
            # explicit target mismatch is rejected client-side; unknown target preserves envelope for server validation.
            fp_cross = Path(tmp) / "cross.json"
            fp_cross.write_text(json.dumps({"tokens": {"refresh_token": "rt1"}}), encoding="utf-8")
            cross_res = subprocess.run([sys.executable, "-B", "-c", m_py.group(1), "import", "claude", "", str(fp_cross)], capture_output=True, text=True)
            self.assertNotEqual(cross_res.returncode, 0)
            self.assertIn("not claude", cross_res.stderr)
            t_cross_unk = _run_trim({"tokens": {"refresh_token": "rt1"}}, "")
            self.assertIn("tokens", t_cross_unk)

        # SQL checks for reopenable non-consuming redeem outcomes and peer provider/pool predicates.
        eng_src = (root_dir / "engine.py").read_text(encoding="utf-8")
        self.assertIn("actions.state='closed' AND actions.outcome='nothingToReset' AND EXCLUDED.expires IS NOT NULL", eng_src)
        self.assertIn("actions.state='closed' AND actions.outcome IN ('not_limited','cooldown')", eng_src)
        peer_sqls = []
        class _PeerDB:
            def execute(self, sql, args=()):
                peer_sqls.append((" ".join(sql.split()), args))
                return FakeCursor([])
        db_mod.recent_fingerprint_comparisons(_PeerDB(), "a1", "m1", {"count": 1}, pool="codex", provider="codex")
        self.assertIn("a.provider=%s", peer_sqls[-1][0])
        self.assertIn("p.pool=%s", peer_sqls[-1][0])

        # set_window_class & class_state preserve dual pool kind while 5h is temporarily disabled.
        detail_masked = {"Gemini Models": {"windows": {
            "5h/5h": {"minutes": 300, "disabled": True, "remaining": 0.98, "unit": "fraction"},
            "w/weekly": {"minutes": 10080, "disabled": False, "remaining": 0.5, "unit": "fraction"},
        }}}
        self.assertEqual(
            bindings.set_window_class("antigravity", {"Gemini Models": ""}, {"Gemini Models": "all"}, detail_masked, "long", False),
            (None, {"Gemini Models": "short"}),
        )
        self.assertEqual(
            bindings.set_window_class("antigravity", {"Gemini Models": ""}, {"Gemini Models": "short"}, detail_masked, "long", False),
            (None, {"Gemini Models": "short"}),
        )
        self.assertEqual(
            bindings.set_window_class("antigravity", {"Gemini Models": ""}, {"Gemini Models": "short"}, detail_masked, "long", True),
            (None, None),
        )
        self.assertEqual(bindings.class_state("antigravity", {"Gemini Models": ""}, {"Gemini Models": "all"}, detail_masked, "short"), "on")
        self.assertEqual(bindings.class_state("antigravity", {"Gemini Models": ""}, {"Gemini Models": "weekly"}, detail_masked, "short"), "off")

        # Google JWT + account_id accepted for Antigravity; claudeAiOauth=null & auth_method="oauth" non-fatal; outer wrapper checked.
        import base64
        g_pay = base64.urlsafe_b64encode(b'{"iss":"https://accounts.google.com"}').decode().rstrip("=")
        login.validate_provider_credential_shape(
            "antigravity",
            obj={"account_id": "g-1", "id_token": f"e30.{g_pay}.sig", "refresh_token": "1//tok", "claudeAiOauth": None},
            refresh="1//tok",
        )
        login.validate_provider_credential_shape("codex", obj={"auth_method": "oauth", "refresh_token": "opaque"}, refresh="opaque")
        with self.assertRaises(ValueError):
            login._validate_outer_wrapper("antigravity", json.dumps({"claudeAiOauth": {"refreshToken": "sk-ant-ort1"}, "accounts": []}))

        # same-Unix-second poll preserves pending_advance instead of dropping it.
        _, oa_same, _ = quota.analyze_snapshot_transition(na1, na2, AT, AT, provider="codex")
        self.assertIn("primary", (oa_same.get("codex") or {}).get("pending_advance") or {})
        na_same = copy.deepcopy(na2); na_same["window_obs"] = oa_same
        ra_after, _, _ = quota.analyze_snapshot_transition(na_same, na2, AT, AT + 60, provider="codex")
        self.assertEqual(ra_after, {"codex": ["primary"]})


class _R3CycleMixin:
    """Shared cycle/snapshot helpers for end-to-end regression suites."""

    def _make_codex_acct(self, name="cx_r3", *, targets=None, redeem=False, poll=600, lead=300):
        return {
            "name": name, "provider": "codex", "runner": "r1", "enabled": True,
            "status": "ready", "wake": True, "redeem": redeem, "smart_redeem": False,
            "targets": targets, "window_modes": None, "wake_models": {},
            "probe_configs": {}, "probe_state": {}, "poll_seconds": poll,
            "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": lead,
            "generation": "codex:g1", "identity": {"user": "u-r3", "workspace": "ws-r3"},
            "last_snapshot": None, "last_seen": None, "due_at": 0, "failures": 0,
            "trashed_at": None, "plan_tag": "PRO", "check_only": False,
        }

    def _make_codex_snap(self, windows, *, cards=(), models=None, allowed=True, blocked=False):
        return {
            "allowed": allowed,
            "identity": {"user": "u-r3", "workspace": "ws-r3"},
            "plan": "pro",
            "cards": list(cards),
            "card_count": len(cards),
            "card_details": True,
            "models": (
                list(models) if models is not None
                else [{"id": "gpt-5.1-codex", "hidden": False, "flags": [], "tiers": ["default"], "efforts": ["low"]}]
            ),
            "groups": {"codex": {"blocked": blocked, "spend_blocked": False, "windows": windows}},
        }

    def _make_cycle_db(self, acct):
        class _R3DB(FakeDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM console_settings" in s or "FROM probe_policies" in s or "FROM price_catalogs" in s:
                    return FakeCursor([])
                if s.startswith("UPDATE accounts SET wake_models="):
                    val = args[0].obj if hasattr(args[0], "obj") else args[0]
                    self.account["wake_models"] = copy.deepcopy(val)
                    return FakeCursor([])
                if s.startswith("UPDATE actions SET state='observe',outcome=%s,context=COALESCE"):
                    outcome, patch, aid = args
                    row = self.actions.get(aid)
                    if row:
                        row["state"] = "observe"
                        row["outcome"] = outcome
                        p_obj = patch.obj if hasattr(patch, "obj") else patch
                        if isinstance(p_obj, dict):
                            row["context"] = {**(row.get("context") or {}), **p_obj}
                    return FakeCursor([])
                if "SELECT MIN(due_at) AS due, MIN(expires) AS exp FROM actions" in s:
                    acct_n, gen_n, at_n = args
                    rows = [
                        a for a in self.actions.values()
                        if a["account"] == acct_n and a["generation"] == gen_n
                        and a["kind"] == "redeem" and a["state"] == "pending"
                        and (a.get("expires") is None or a["expires"] > at_n)
                    ]
                    if not rows:
                        return FakeCursor([{"due": None, "exp": None}])
                    dues = [a["due_at"] for a in rows if a.get("due_at") is not None]
                    exps = [a["expires"] for a in rows if a.get("expires") is not None]
                    return FakeCursor([{"due": min(dues) if dues else None, "exp": min(exps) if exps else None}])
                if s.startswith("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s"):
                    self.account["check_only"] = False
                    self.account["due_at"] = args[0]
                    return FakeCursor([])
                if s.startswith("UPDATE actions SET state='done',outcome=COALESCE(outcome,'observed_redeemed')"):
                    return FakeCursor([])
                return super().execute(sql, args)

        return _R3DB(acct)


class AstraRound3EndToEndTests(_R3CycleMixin, unittest.TestCase):
    """Standalone end-to-end call-count and contract regression suite."""

    def test_p1_n1_pending_advance_dual_window_single_send(self):
        # Dual-window pool with 5s old-reset offset sends exactly 1 wake for 0s, 1s, 6s, and 30s latency.
        for latency in (0, 1, 6, 30):
            with self.subTest(latency=latency):
                now_box = [1000]
                acct = self._make_codex_acct()
                acct["due_at"] = 1000
                db = self._make_cycle_db(acct)
                snaps = [
                    self._make_codex_snap({
                        "primary": {"remaining": 0.98, "unit": "fraction", "reset": 1305, "disabled": False, "minutes": 300},
                        "secondary": {"remaining": 0.10, "unit": "fraction", "reset": 1300, "disabled": False, "minutes": 10080},
                    }),
                    self._make_codex_snap({
                        "primary": {"remaining": 1.0, "unit": "fraction", "reset": 19305, "disabled": False, "minutes": 300},
                        "secondary": {"remaining": 1.0, "unit": "fraction", "reset": 606100, "disabled": False, "minutes": 10080},
                    }),
                ]
                idx = [0]
                wake_calls = []

                class _Client:
                    last_wake_result = {"elapsed_ms": latency * 1000}

                    def read(self):
                        return copy.deepcopy(snaps[min(idx[0], len(snaps) - 1)])

                    def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
                        wake_calls.append((now_box[0], model))
                        now_box[0] += latency
                        return "sent"

                cyc = engine.Cycle(db, acct, "codex:g1", _Client(), clock=lambda: now_box[0])
                cyc.read("poll")
                cyc.wake_one()
                now_box[0] = 1300
                idx[0] = 1
                cyc.read("poll")
                cyc.wake_one()
                now_box[0] = max(now_box[0] + 5, 1307)
                cyc.read("poll")
                cyc.wake_one()
                cyc.schedule()
                if latency < 16:
                    # Within the 15s Codex floating-lock confirmation window, observe() schedules a +15s check.
                    self.assertEqual(db.account["due_at"], now_box[0] + 15)
                    now_box[0] = max(now_box[0] + 20, 1326)
                    cyc.a["due_at"] = db.account["due_at"]
                    cyc.read("poll")
                    cyc.wake_one()
                    cyc.schedule()
                self.assertEqual(len(wake_calls), 1)
                self.assertEqual(db.account["due_at"], now_box[0] + 600)

    def test_p1_r1_recovery_into_unstarted_null_single_send(self):
        # 60% reset=24000 -> 100% reset=None/0 sends exactly 1 wake for both 'sent' and 'uncertain' outcomes.
        for outcome in ("sent", "uncertain"):
            for null_rst in (None, 0):
                for latency in (0, 2, 12):
                    with self.subTest(outcome=outcome, null_rst=null_rst, latency=latency):
                        now_box = [1000]
                        acct = self._make_codex_acct(poll=300)
                        db = self._make_cycle_db(acct)
                        snaps = [
                            self._make_codex_snap({
                                "primary": {"remaining": 0.60, "unit": "fraction", "reset": 24000, "disabled": False, "minutes": 300},
                            }),
                            self._make_codex_snap({
                                "primary": {"remaining": 1.0, "unit": "fraction", "reset": null_rst, "disabled": False, "minutes": 300},
                            }),
                        ]
                        idx = [0]
                        wake_calls = []

                        class _Client:
                            last_wake_result = {"elapsed_ms": latency * 1000}

                            def read(self):
                                return copy.deepcopy(snaps[min(idx[0], len(snaps) - 1)])

                            def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
                                wake_calls.append(now_box[0])
                                now_box[0] += latency
                                if outcome == "uncertain":
                                    raise quota.AmbiguousSend("timeout")
                                return "sent"

                        cyc = engine.Cycle(db, acct, "codex:g1", _Client(), clock=lambda: now_box[0])
                        cyc.read("poll")
                        cyc.wake_one()
                        now_box[0] = 1300
                        idx[0] = 1
                        cyc.read("poll")
                        cyc.wake_one()
                        for ts in (1400, 1700, 5000):
                            now_box[0] = ts
                            cyc.read("poll")
                            cyc.wake_one()
                        self.assertEqual(len(wake_calls), 1)

    def test_p1_r2_reverse_staggered_masking_zero_sends(self):
        # T0: 5h 98% (R), w 2.8% -> T1: 5h disabled, w 2.8% -> T2: 5h 98% (R), w 0% -> T3: 5h 98% (R), w 2.8%.
        for mode in ("all", "short", "weekly"):
            with self.subTest(mode=mode):
                now_box = [1000]
                acct = {
                    "name": "ag_r3", "provider": "antigravity", "runner": "r1", "enabled": True,
                    "status": "ready", "wake": True, "redeem": False, "smart_redeem": False,
                    "targets": {"Gemini Models": ""}, "window_modes": {"*": mode}, "wake_models": {},
                    "probe_configs": {}, "probe_state": {}, "poll_seconds": 60,
                    "min_poll_seconds": 30, "accel_ratio": 0.25, "lead_seconds": 300,
                    "generation": "google:g1", "identity": {"user": "u@example.com"},
                    "last_snapshot": None, "last_seen": None, "due_at": 0, "failures": 0,
                    "trashed_at": None, "plan_tag": "PRO", "check_only": False,
                }
                db = self._make_cycle_db(acct)
                R, W = 19000, 400000
                def _ag(d5, rst5, rw):
                    return {
                        "allowed": True, "email": "u@example.com", "identity": {"user": "u@example.com"},
                        "plan": "PRO", "cards": [], "card_count": None, "card_details": False,
                        "models": [{"id": "gemini-2.5-flash", "hidden": False, "flags": []}],
                        "groups": {"Gemini Models": {"blocked": False, "members": ["gemini-2.5-flash"], "windows": {
                            "5h/5h": {"remaining": 0.98, "unit": "fraction", "reset": rst5, "disabled": d5, "label": "5h"},
                            "w/weekly": {"remaining": rw, "unit": "fraction", "reset": W, "disabled": False, "label": "weekly"},
                        }}},
                    }
                seq = [_ag(False, R, 0.028), _ag(True, None, 0.028), _ag(False, R, 0.0), _ag(False, R, 0.028)]
                idx = [0]
                calls = []
                class _Client:
                    def read(self): return copy.deepcopy(seq[idx[0]])
                    def wake(self, *a, **kw): calls.append(now_box[0]); return "sent"
                cyc = engine.Cycle(db, acct, "google:g1", _Client(), clock=lambda: now_box[0])
                for step in range(4):
                    idx[0] = step
                    now_box[0] = 1000 + step * 60
                    cyc.read("poll")
                    cyc.wake_one()
                self.assertEqual(calls, [])

    def test_p1_r3_outer_wrapper_validation_web_and_posix(self):
        import re as _re
        from quota_refresh import imports as imp_mod
        codex_list_wrap = {"auth_mode": "chatgpt", "accounts": [{"refresh_token": "opaque_rt_1"}]}
        codex_dict_wrap = {"auth_mode": "chatgpt", "accounts": {"a": {"refresh_token": "opaque_rt_1"}}}
        claude_wrap = {"claudeAiOauth": {"refreshToken": "sk-ant-ort-outer"}, "accounts": [{"refresh_token": "opaque_rt_2"}]}
        for payload in (codex_list_wrap, codex_dict_wrap):
            raw = json.dumps(payload)
            for wrong in ("antigravity", "claude"):
                with self.assertRaises(ValueError):
                    imp_mod.split_credential_entries(wrong, text=raw)
                with self.assertRaises(ValueError):
                    login._validate_outer_wrapper(wrong, raw)
            entries = imp_mod.split_credential_entries("codex", text=raw)
            self.assertEqual(json.loads(entries[0].raw).get("auth_mode"), "chatgpt")
        for wrong in ("codex", "antigravity"):
            with self.assertRaises(ValueError):
                imp_mod.split_credential_entries(wrong, text=json.dumps(claude_wrap))
            with self.assertRaises(ValueError):
                login._validate_outer_wrapper(wrong, json.dumps(claude_wrap))
        # POSIX trimmer preserves/validates outer wrapper (list & dict) plus authMethod and id_token_email.
        sh_txt = (ROOT / "deploy" / "quota-refresh.sh").read_text(encoding="utf-8")
        m_py = _re.search(r"\"\$payload_tmp\" <<'PY'\n(.*?)\nPY\n", sh_txt, _re.S)
        self.assertIsNotNone(m_py)
        with tempfile.TemporaryDirectory() as tmp:
            def _trim(obj, prov="", sel=""):
                fp = Path(tmp) / "in.json"
                fp.write_text(json.dumps(obj), encoding="utf-8")
                return subprocess.run(
                    [sys.executable, "-B", "-c", m_py.group(1), "import", prov, sel, str(fp)],
                    capture_output=True, text=True,
                )
            for payload in (codex_list_wrap, codex_dict_wrap):
                self.assertNotEqual(_trim(payload, "antigravity").returncode, 0)
                self.assertNotEqual(_trim(payload, "claude").returncode, 0)
                ok_unknown = _trim(payload, "")
                self.assertEqual(ok_unknown.returncode, 0, ok_unknown.stderr)
                self.assertEqual(json.loads(ok_unknown.stdout).get("auth_mode"), "chatgpt")
            self.assertNotEqual(_trim(claude_wrap, "codex").returncode, 0)
            cl_unknown = _trim(claude_wrap, "")
            self.assertEqual(cl_unknown.returncode, 0, cl_unknown.stderr)
            self.assertIn("claudeAiOauth", json.loads(cl_unknown.stdout))
            self.assertNotIn("sk-ant-ort-outer", cl_unknown.stdout)
            flat_g = _trim({"refresh_token": "opaque", "authMethod": "consumer", "id_token_email": "u@example.com"}, "")
            self.assertEqual(flat_g.returncode, 0, flat_g.stderr)
            self.assertEqual(json.loads(flat_g.stdout), {"refresh_token": "opaque", "authMethod": "consumer", "id_token_email": "u@example.com"})

    def test_p1_r4_corrupt_session_and_missing_src_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "RUNNER", "r1"):
            ident = {"user": "u-r4", "workspace": "ws-r4"}
            tgt = profiles.canonical_account_id("codex", ident, "r4@example.com")
            src = "codex_pending_44445555"
            sid = str(uuid.uuid4())
            sp = profiles.Profile(src, codex_session=sid)
            d_sess = Path(tmp) / "accounts" / tgt / "codex-sessions" / sid
            (d_sess / ".codex").mkdir(parents=True, exist_ok=True)
            class _DB:
                def __init__(self, tgt_gen="codex:keep"):
                    self.tgt_gen = tgt_gen
                def transaction(self): return nullcontext()
                def execute(self, sql, args=()):
                    s = " ".join(sql.split())
                    if "WHERE a.name=%s" in s and args and args[0] == src:
                        return FakeCursor([{"name": src, "provider": "codex", "runner": "r1", "label": "",
                                            "identity": ident, "generation": f"codex:{sid}", "last_snapshot": None, "email": "r4@example.com"}])
                    if "WHERE name=%s" in s and args and args[0] == tgt:
                        return FakeCursor([{"name": tgt, "provider": "codex", "runner": "r1", "label": ""}])
                    if "WHERE a.name=%s" in s and args and args[0] == tgt:
                        return FakeCursor([{"name": tgt, "provider": "codex", "runner": "r1", "label": "",
                                            "identity": ident, "generation": self.tgt_gen, "status": "ready", "enabled": True,
                                            "trashed_at": None, "trash_reason": "", "targets": None, "wake": True,
                                            "redeem": False, "last_snapshot": None, "email": "r4@example.com"}])
                    return FakeCursor([])
            # 1-byte source JSON must fail without touching target.
            (sp.codex / "auth.json").write_text("{", encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                db_mod.reconcile_account_identity_key(_DB(), src)
            self.assertEqual(profiles.Profile(tgt).generation(), "")
            # Empty tokens source JSON also rejected.
            (sp.codex / "auth.json").write_text('{"tokens":{}}', encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                db_mod.reconcile_account_identity_key(_DB(), src)
            # Valid source replaces 1-byte corrupt destination auth.json and activates .login-id.
            (sp.codex / "auth.json").write_text('{"tokens":{"refresh_token":"rt-good"}}', encoding="utf-8")
            (d_sess / ".codex" / "auth.json").write_text("{", encoding="utf-8")
            self.assertEqual(db_mod.reconcile_account_identity_key(_DB(), src), tgt)
            self.assertEqual(json.loads((d_sess / ".codex" / "auth.json").read_text("utf-8"))["tokens"]["refresh_token"], "rt-good")
            self.assertEqual(profiles.Profile(tgt).generation(), f"codex:{sid}")
            # Missing src_dir with complete d_sess but mismatched DB generation OR .login-id must fail.
            self.assertFalse((Path(tmp) / "accounts" / src).exists())
            with self.assertRaises(FileNotFoundError):
                db_mod.reconcile_account_identity_key(_DB(tgt_gen="codex:other"), src)
            (Path(tmp) / "accounts" / tgt / ".login-id").write_text("codex:other", encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                db_mod.reconcile_account_identity_key(_DB(tgt_gen=f"codex:{sid}"), src)
            # When DB generation, .login-id, and destination JSON all match, idempotent retry succeeds.
            (Path(tmp) / "accounts" / tgt / ".login-id").write_text(f"codex:{sid}", encoding="utf-8")
            self.assertEqual(db_mod.reconcile_account_identity_key(_DB(tgt_gen=f"codex:{sid}"), src), tgt)

    def test_p2_n1_check_only_schedule_preserves_expiring_card_deadline(self):
        for exp, expected_due in ((1120, 1060), (1025, 1015), (1480, 1180), (1740, 1440), (5000, 1600)):
            with self.subTest(exp=exp):
                acct = self._make_codex_acct(redeem=True, poll=600, lead=300)
                db = self._make_cycle_db(acct)
                db.actions[1] = {
                    "id": 1, "account": "cx_r3", "generation": "codex:g1", "kind": "redeem",
                    "target": "c1", "event_key": "c1", "state": "closed", "outcome": "account_trashed",
                    "due_at": exp - 300, "created_at": 500, "expires": exp, "attempts": 0, "attempted_at": None, "context": {},
                }
                cyc = engine.Cycle(db, acct, "codex:g1", mock.Mock(), clock=lambda: 1000)
                cyc.targets = {"codex": ""}
                cyc.snap = self._make_codex_snap(
                    {"primary": {"remaining": 0.5, "unit": "fraction", "reset": 5000, "disabled": False, "minutes": 300}},
                    cards=[{"id": "c1", "type": "codexRateLimits", "status": "available", "expires": exp}],
                )
                cyc.schedule(check_only=True)
                self.assertEqual(db.account["due_at"], expected_due)
                self.assertLess(db.account["due_at"], exp)

    def test_p2_n2_unstarted_null_invalid_model_recovers_on_new_model(self):
        now_box = [1000]
        acct = self._make_codex_acct(targets={"codex": "bad-model"}, poll=300)
        db = self._make_cycle_db(acct)
        models = [
            {"id": "bad-model", "hidden": False, "flags": [], "tiers": ["default"], "efforts": ["low"]},
            {"id": "good-model", "hidden": False, "flags": [], "tiers": ["default"], "efforts": ["low"]},
        ]
        snap = self._make_codex_snap(
            {"primary": {"remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False, "minutes": 300}},
            models=models,
        )
        calls = []

        class _Client:
            def read(self): return copy.deepcopy(snap)
            def wake(self, model, *a, **kw):
                calls.append((now_box[0], model))
                if model == "bad-model":
                    raise quota.ProviderError("invalid model")
                return "sent"

        cyc = engine.Cycle(db, acct, "codex:g1", _Client(), clock=lambda: now_box[0])
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(calls, [(1000, "bad-model")])
        # Unchanged bad-model stays suppressed while actively rejected inside 24h.
        now_box[0] = 2000
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(len(calls), 1)
        # Switching to good-model recovers and sends once (then stays deduped).
        acct["targets"] = {"codex": "good-model"}
        now_box[0] = 2100
        cyc.read("poll")
        cyc.wake_one()
        now_box[0] = 5000
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(calls, [(1000, "bad-model"), (2100, "good-model")])

    def test_p2_r1_structural_windows_when_key_omitted_and_ttl(self):
        snap_absent = {
            "groups": {"Gemini Models": {"windows": {
                "w/weekly": {"minutes": 10080, "disabled": False, "remaining": 0.5, "unit": "fraction"},
            }}},
            "window_obs": {"Gemini Models": {"known_windows": {
                "5h/5h": {"minutes": 300, "label": "5h", "since": 1000},
            }}},
        }
        sg = bindings.structural_groups(snap_absent)
        self.assertEqual(bindings.pool_kind(bindings.structural_windows(snap_absent, "Gemini Models"), include_disabled=True), "both")
        self.assertEqual(bindings.class_state("antigravity", {"Gemini Models": ""}, {"Gemini Models": "short"}, sg, "long"), "off")
        self.assertEqual(bindings.class_state("antigravity", {"Gemini Models": ""}, {"Gemini Models": "short"}, sg, "short"), "on")
        self.assertEqual(
            bindings.set_window_class("antigravity", {"Gemini Models": ""}, {"Gemini Models": "short"}, sg, "long", False),
            (None, {"Gemini Models": "short"}),
        )
        # Expires after KNOWN_WINDOWS_TTL_SECONDS or on plan change.
        nxt_cur = {"groups": {"Gemini Models": {"windows": {"w/weekly": {"minutes": 10080, "disabled": False, "remaining": 0.5, "unit": "fraction"}}}}}
        _, obs_exp, _ = quota.analyze_snapshot_transition(snap_absent, nxt_cur, 1000, 1000 + quota.KNOWN_WINDOWS_TTL_SECONDS + 1)
        self.assertNotIn("5h/5h", (obs_exp.get("Gemini Models") or {}).get("known_windows") or {})
        _, obs_plan, _ = quota.analyze_snapshot_transition(
            dict(snap_absent, plan="PRO"), dict(nxt_cur, plan="FREE"), 1000, 1060,
        )
        self.assertNotIn("5h/5h", (obs_plan.get("Gemini Models") or {}).get("known_windows") or {})

    def test_p2_r2_probe_ignores_unselected_pool_recovery_and_masked_zero_unmask(self):
        from quota_refresh import probe as probe_mod
        R = AT + 18000
        full_prev = {
            "poolA": {"blocked": True, "spend_blocked": False, "windows": {"p": {"remaining": 0.0, "unit": "fraction", "reset": R, "disabled": False}}},
            "poolB": {"blocked": False, "spend_blocked": False, "windows": {"p": {"remaining": 0.5, "unit": "fraction", "reset": R, "disabled": False}}},
        }
        full_cur = {
            "poolA": {"blocked": False, "spend_blocked": False, "windows": {"p": {"remaining": 0.65, "unit": "fraction", "reset": R, "disabled": False}}},
            "poolB": {"blocked": False, "spend_blocked": False, "windows": {"p": {"remaining": 0.5, "unit": "fraction", "reset": R, "disabled": False}}},
        }
        self.assertIsNone(probe_mod.detect_unexpected_reset(
            "codex", {"allowed": False, "groups": {"poolB": full_prev["poolB"]}},
            {"allowed": True, "groups": {"poolB": full_cur["poolB"]}}, AT, AT + 60,
            permission_groups=full_prev, permission_cur_groups=full_cur,
        ))
        # Disabled 5h reporting remaining=0 unmasks to 0.98 while weekly bounces 0 -> 0.028.
        p_mask = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
            "5h/5h": {"remaining": 0.0, "unit": "fraction", "reset": R, "disabled": True, "label": "5h"},
            "w/weekly": {"remaining": 0.0, "unit": "fraction", "reset": R + 100000, "disabled": False, "label": "weekly"},
        }}}}
        c_mask = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
            "5h/5h": {"remaining": 0.98, "unit": "fraction", "reset": R, "disabled": False, "label": "5h"},
            "w/weekly": {"remaining": 0.028, "unit": "fraction", "reset": R + 100000, "disabled": False, "label": "weekly"},
        }}}}
        self.assertIsNone(probe_mod.detect_unexpected_reset("antigravity", p_mask, c_mask, AT, AT + 60))

    def test_p2_r3_agy_agent_fallback_rejects_contradictory_evidence(self):
        from quota_refresh import providers as prov_mod
        for case in (
            (1, None, "OK\n", 'Error: unknown agent "qr-minimal"'),
            (1, None, '{"result": "OK"', 'Error: unknown agent "qr-minimal"'),
            (1, {"num_turns": 0, "error": 'unknown agent "qr-minimal"'}, "", 'debug: {"usage":{"input_tokens":5}}'),
            (1, {"num_turns": 0, "status": "SUCCESS"}, "", 'Error: unknown agent "qr-minimal"'),
            (1, {"num_turns": 0, "usage": {"tokens": {"input": 5}}, "error": 'unknown agent "qr-minimal"'}, "", ""),
            (1, None, "", 'Error: unknown agent "qr-minimal.extra"'),
        ):
            self.assertFalse(prov_mod._is_unsupported_agy_agent(*case, agent_name="qr-minimal"), case)
        self.assertTrue(prov_mod._is_unsupported_agy_agent(1, None, "", 'Error: unknown agent "qr-minimal".', agent_name="qr-minimal"))

    def test_p2_r4_pool_models_and_run_probe_now_reject_inherited_cross_pool(self):
        cl_models = [{"id": "haiku"}, {"id": "sonnet"}, {"id": "opus"}]
        self.assertEqual([m["id"] for m in bindings.pool_models("claude", cl_models, "Opus", {"scope_key": "seven_day_opus"})], ["opus"])
        ag_models = [{"id": "claude-opus-4-6"}, {"id": "gemini-2.5-flash"}]
        self.assertEqual([m["id"] for m in bindings.pool_models("antigravity", ag_models, "Gemini Models", {"members": []})], ["gemini-2.5-flash"])
        # run_probe_now with blank override inheriting stale cross-pool configured model raises ValueError with 0 wake calls.
        calls = []
        class _Client:
            def read(self):
                return {
                    "allowed": True, "identity": {"user": "u-cl", "workspace": "org-cl"}, "plan": "max",
                    "cards": [], "models": cl_models,
                    "groups": {"Opus": {"blocked": False, "scope_key": "seven_day_opus", "windows": {
                        "seven_day_opus": {"remaining": 0.9, "unit": "fraction", "reset": AT + 10000, "disabled": False, "minutes": 10080},
                    }}},
                }
            def wake(self, *a, **kw): calls.append(a); return "sent"
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(engine, "RUNNER", "r1"), \
                mock.patch.dict(engine.PROVIDERS, {"claude": lambda _p: _Client()}), \
                mock.patch.object(dubias, "load_scorer", return_value=None):
            profiles.Profile("cl_p").activate("claude:s1")
            acct = {
                "name": "cl_p", "provider": "claude", "runner": "r1", "enabled": True, "status": "ready",
                "wake": True, "redeem": False, "targets": {"Opus": "haiku"}, "window_modes": None,
                "wake_models": {}, "probe_configs": {}, "probe_state": {}, "poll_seconds": 600,
                "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
                "generation": "claude:s1", "identity": {"user": "u-cl", "workspace": "org-cl"},
                "last_snapshot": None, "last_seen": None, "due_at": 0, "failures": 0,
                "trashed_at": None, "plan_tag": "MAX",
            }
            fdb = self._make_cycle_db(acct)
            with self.assertRaises(ValueError):
                engine.run_probe_now(fdb, "cl_p", "Opus", "minimal", clock=lambda: AT)
            self.assertEqual(calls, [])

    def test_p2_r5_claude_generation_transition_migrates_same_identity_redeem(self):
        sqls = []
        class _CapDB:
            def execute(self, sql, args=()):
                sqls.append((" ".join(sql.split()), args))
                return FakeCursor([])
        same = {"user": "u-c1", "workspace": "org-c1"}
        db_mod.transition_account_generation(_CapDB(), "cl_1", "claude", "claude:g1", "claude:g2", pinned=same, who=dict(same))
        self.assertTrue(any("UPDATE actions SET generation=%s" in s for s, _ in sqls))
        sqls.clear()
        db_mod.transition_account_generation(_CapDB(), "cl_1", "claude", "claude:g1", "claude:g2", pinned=same, who={"user": "u-c1"})
        self.assertFalse(any("UPDATE actions SET generation=%s" in s for s, _ in sqls))
        # Replay of uncertain Claude claim closes as observed_redeemed when uses_left already dropped.
        acct = {
            "name": "cl_1", "provider": "claude", "runner": "r1", "enabled": True, "status": "ready",
            "wake": False, "redeem": True, "smart_redeem": False, "lead_seconds": 300, "poll_seconds": 600,
            "generation": "claude:g2",
        }
        closed = []
        class _RepDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "SELECT * FROM actions" in s:
                    return FakeCursor([{"id": 7, "target": "gr1", "request_id": uuid.uuid4(), "state": "dispatching",
                                        "outcome": "uncertain", "expires": AT + 1000, "context": {"uses_left_before": 2}}])
                if "observed_redeemed" in s:
                    closed.append(args)
                return FakeCursor([])
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen, cyc.a, cyc.clock = _RepDB(), "cl_1", "claude:g2", acct, lambda: AT
        cyc.client = mock.Mock()
        cyc.snap = {"cards": [{"id": "gr1", "type": "claudeLimitReset", "status": "available", "uses_left": 1}],
                    "reset_program": {"eligible": True, "grants_present": True}, "card_count": 1}
        self.assertIsNone(cyc.claim_claude_one())
        cyc.client.claim.assert_not_called()
        self.assertEqual(closed, [(7,)])


class Round4ReviewRegressionTests(_R3CycleMixin, unittest.TestCase):
    """End-to-end regressions for scheduling, catalog, and quota-window invariants."""

    def test_p1_1_covered_pending_crash_manual_check_uncertain_and_same_second(self):
        # 1c: after_wake crashes (sent) -> manual_check -> poll (lat=0, 2, 6, 30) => strictly 1 send.
        for lat in (0, 2, 6, 30):
            with self.subTest(case="1c", lat=lat):
                now_box = [1000]
                acct = self._make_codex_acct()
                acct["due_at"] = 1000
                db = self._make_cycle_db(acct)
                snaps = [
                    self._make_codex_snap({
                        "primary": {"remaining": 0.98, "unit": "fraction", "reset": 1305, "disabled": False, "minutes": 300},
                        "secondary": {"remaining": 0.10, "unit": "fraction", "reset": 1300, "disabled": False, "minutes": 10080},
                    }),
                    self._make_codex_snap({
                        "primary": {"remaining": 1.0, "unit": "fraction", "reset": 19305, "disabled": False, "minutes": 300},
                        "secondary": {"remaining": 1.0, "unit": "fraction", "reset": 606100, "disabled": False, "minutes": 10080},
                    }),
                ]
                state = {"idx": 0, "fail_next_read": False}
                calls = []
                class _C:
                    def read(self):
                        if state["fail_next_read"]:
                            state["fail_next_read"] = False
                            raise quota.ProviderError("after_wake boom")
                        return copy.deepcopy(snaps[state["idx"]])
                    def wake(self, *a, **kw):
                        calls.append(now_box[0])
                        now_box[0] += lat
                        state["fail_next_read"] = True
                        return "sent"
                cyc = engine.Cycle(db, acct, "codex:g1", _C(), clock=lambda: now_box[0])
                cyc.read("poll")
                now_box[0] = 1300; state["idx"] = 1
                cyc.read("poll")
                with self.assertRaises(quota.ProviderError):
                    cyc.wake_one()
                now_box[0] = max(now_box[0] + 1, 1307)
                cyc.read("manual_check")
                now_box[0] += 13
                cyc.read("poll")
                cyc.wake_one()
                self.assertEqual(calls, [1300])

        # 1d3 (non-crash 91s uncertain timeout) and 1d2 (crash + poll@1400 uncertain) => strictly 1 send.
        for crash_after in (False, True):
            with self.subTest(case="1d", crash_after=crash_after):
                now_box = [1000]
                acct = self._make_codex_acct()
                acct["due_at"] = 1000
                db = self._make_cycle_db(acct)
                s0 = self._make_codex_snap({
                    "primary": {"remaining": 0.98, "unit": "fraction", "reset": 1305, "disabled": False, "minutes": 300},
                    "secondary": {"remaining": 0.10, "unit": "fraction", "reset": 1300, "disabled": False, "minutes": 10080},
                })
                s1 = self._make_codex_snap({
                    "primary": {"remaining": 1.0, "unit": "fraction", "reset": 19305, "disabled": False, "minutes": 300},
                    "secondary": {"remaining": 1.0, "unit": "fraction", "reset": 606100, "disabled": False, "minutes": 10080},
                })
                st = {"cur": s0, "fail": False}
                calls = []
                class _CU:
                    def read(self):
                        if st["fail"]:
                            st["fail"] = False
                            raise quota.ProviderError("boom")
                        return copy.deepcopy(st["cur"])
                    def wake(self, *a, **kw):
                        calls.append(now_box[0])
                        now_box[0] += 91 if not crash_after else 1
                        st["fail"] = crash_after
                        raise quota.AmbiguousSend("slow timeout")
                cyc = engine.Cycle(db, acct, "codex:g1", _CU(), clock=lambda: now_box[0])
                cyc.read("poll")
                now_box[0] = 1300; st["cur"] = s1
                cyc.read("poll")
                if crash_after:
                    with self.assertRaises(quota.ProviderError):
                        cyc.wake_one()
                else:
                    cyc.wake_one()
                now_box[0] = 1400
                cyc.read("poll")
                cyc.wake_one()
                self.assertEqual(calls, [1300])

        # 1k: lat=0 after_wake crash -> same-second poll@1300 -> poll@1320 => strictly 1 send.
        now_box = [1000]
        acct = self._make_codex_acct()
        acct["due_at"] = 1000
        db = self._make_cycle_db(acct)
        s0 = self._make_codex_snap({
            "primary": {"remaining": 0.98, "unit": "fraction", "reset": 1305, "disabled": False, "minutes": 300},
            "secondary": {"remaining": 0.10, "unit": "fraction", "reset": 1300, "disabled": False, "minutes": 10080},
        })
        s1 = self._make_codex_snap({
            "primary": {"remaining": 1.0, "unit": "fraction", "reset": 19305, "disabled": False, "minutes": 300},
            "secondary": {"remaining": 1.0, "unit": "fraction", "reset": 606100, "disabled": False, "minutes": 10080},
        })
        st = {"cur": s0, "fail": False}
        calls = []
        class _CK:
            def read(self):
                if st["fail"]:
                    st["fail"] = False
                    raise quota.ProviderError("boom")
                return copy.deepcopy(st["cur"])
            def wake(self, *a, **kw):
                calls.append(now_box[0])
                st["fail"] = True
                return "sent"
        cyc = engine.Cycle(db, acct, "codex:g1", _CK(), clock=lambda: now_box[0])
        cyc.read("poll")
        now_box[0] = 1300; st["cur"] = s1
        cyc.read("poll")
        with self.assertRaises(quota.ProviderError):
            cyc.wake_one()
        cyc.read("poll")
        now_box[0] = 1320
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(calls, [1300])

        # Control: manual_check -> poll WITHOUT any prior wake still confirms pending_advance and sends once.
        now_box = [1000]
        acct2 = self._make_codex_acct()
        acct2["due_at"] = 1000
        db2 = self._make_cycle_db(acct2)
        p0 = self._make_codex_snap({"primary": {"remaining": 0.98, "unit": "fraction", "reset": 1305, "disabled": False, "minutes": 300}})
        p1 = self._make_codex_snap({"primary": {"remaining": 1.0, "unit": "fraction", "reset": 19305, "disabled": False, "minutes": 300}})
        st2 = {"cur": p0}
        calls2 = []
        class _Ctrl:
            def read(self): return copy.deepcopy(st2["cur"])
            def wake(self, *a, **kw): calls2.append(now_box[0]); return "sent"
        cyc2 = engine.Cycle(db2, acct2, "codex:g1", _Ctrl(), clock=lambda: now_box[0])
        cyc2.read("poll")
        now_box[0] = 1300; st2["cur"] = p1
        cyc2.read("poll")
        cyc2.wake_one()
        self.assertEqual(calls2, [])
        now_box[0] = 1307
        cyc2.read("manual_check")
        now_box[0] = 1320
        cyc2.read("poll")
        cyc2.wake_one()
        self.assertEqual(calls2, [1320])

    def test_p2_1_run_probe_now_without_pending_persists_covered_pending(self):
        now_box = [1000]
        acct = self._make_codex_acct()
        acct["due_at"] = 1000
        db = self._make_cycle_db(acct)
        orig_exec = db.execute
        def _exec(sql, args=()):
            s = " ".join(sql.split())
            if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s AND state='pending'" in s:
                return FakeCursor([])
            if s.startswith("INSERT INTO probe_results"):
                return FakeCursor([{"id": 1}])
            if "FROM probe_results" in s:
                return FakeCursor([])
            return orig_exec(sql, args)
        db.execute = _exec
        p0 = self._make_codex_snap({"primary": {"remaining": 0.98, "unit": "fraction", "reset": 1305, "disabled": False, "minutes": 300}})
        p1 = self._make_codex_snap({"primary": {"remaining": 1.0, "unit": "fraction", "reset": 19305, "disabled": False, "minutes": 300}})
        st = {"cur": p0, "fail_after": False}
        calls = []
        class _CP:
            last_wake_result = {"reply": "OK", "elapsed_ms": 10}
            def read(self):
                if st["fail_after"]:
                    st["fail_after"] = False
                    raise quota.ProviderError("after_probe boom sslpassword=HIDDEN /auth/callback?code=4%2FHIDDEN&state=HIDDEN")
                return copy.deepcopy(st["cur"])
            def wake(self, *a, **kw):
                calls.append(now_box[0])
                st["fail_after"] = True
                return "sent"
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(engine, "RUNNER", "r1"), \
                mock.patch.dict(engine.PROVIDERS, {"codex": lambda _p: _CP()}), \
                mock.patch.object(engine, "sync_prices", return_value=None), \
                mock.patch.object(engine, "reconcile_account_identity_key", return_value="cx_r3"), \
                mock.patch.object(dubias, "load_scorer", return_value=None):
            profiles.Profile("cx_r3").activate("codex:g1")
            cyc = engine.Cycle(db, acct, "codex:g1", _CP(), clock=lambda: now_box[0])
            cyc.read("poll")
            now_box[0] = 1300; st["cur"] = p1
            cyc.read("poll")
            with self.assertLogs(level="WARNING") as warnings:
                engine.run_probe_now(db, "cx_r3", "codex", "minimal", clock=lambda: now_box[0])
            self.assertIn("after_probe boom", str(warnings.output))
            self.assertNotIn("HIDDEN", str(warnings.output))
            last_data = db.snapshots[db.account["last_snapshot"]]["data"]
            self.assertNotIn("primary", ((last_data.get("window_obs") or {}).get("codex") or {}).get("pending_advance") or {})
            now_box[0] = 1320
            cyc2 = engine.Cycle(db, dict(db.account), "codex:g1", _CP(), clock=lambda: now_box[0])
            cyc2.read("poll")
            cyc2.wake_one()
        self.assertEqual(calls, [1300])

    def test_p2_2_reverse_staggered_masking_with_manual_check_t2(self):
        for t3_w in (0.028, 0.65):
            for mode in ("all", "short", "weekly"):
                with self.subTest(t3_w=t3_w, mode=mode):
                    now_box = [1000]
                    acct = {
                        "name": "ag_r4", "provider": "antigravity", "runner": "r1", "enabled": True,
                        "status": "ready", "wake": True, "redeem": False, "smart_redeem": False,
                        "targets": {"Gemini Models": ""}, "window_modes": {"*": mode}, "wake_models": {},
                        "probe_configs": {}, "probe_state": {}, "poll_seconds": 60,
                        "min_poll_seconds": 30, "accel_ratio": 0.25, "lead_seconds": 300,
                        "generation": "google:g1", "identity": {"user": "u@example.com"},
                        "last_snapshot": None, "last_seen": None, "due_at": 1000, "failures": 0,
                        "trashed_at": None, "plan_tag": "PRO", "check_only": False,
                    }
                    db = self._make_cycle_db(acct)
                    R, W = 19000, 400000
                    def _ag(d5, rst5, rw):
                        return {
                            "allowed": True, "email": "u@example.com", "identity": {"user": "u@example.com"},
                            "plan": "PRO", "cards": [], "card_count": None, "card_details": False,
                            "models": [{"id": "gemini-2.5-flash", "hidden": False, "flags": []}],
                            "groups": {"Gemini Models": {"blocked": False, "members": ["gemini-2.5-flash"], "windows": {
                                "5h/5h": {"remaining": 0.98, "unit": "fraction", "reset": rst5, "disabled": d5, "label": "5h"},
                                "w/weekly": {"remaining": rw, "unit": "fraction", "reset": W, "disabled": False, "label": "weekly"},
                            }}},
                        }
                    steps = [
                        (1000, "poll", _ag(False, R, 0.028)),
                        (1060, "poll", _ag(True, None, 0.028)),
                        (1120, "manual_check", _ag(False, R, 0.0)),
                        (1180, "poll", _ag(False, R, t3_w)),
                    ]
                    cur_s = [steps[0][2]]
                    calls = []
                    class _CA:
                        def read(self): return copy.deepcopy(cur_s[0])
                        def wake(self, *a, **kw): calls.append(now_box[0]); return "sent"
                    cyc = engine.Cycle(db, acct, "google:g1", _CA(), clock=lambda: now_box[0])
                    for ts, reason, sn in steps:
                        now_box[0] = ts; cur_s[0] = sn
                        cyc.read(reason)
                        if reason != "manual_check":
                            cyc.wake_one()
                    expected = [1180] if (t3_w == 0.65 and mode in ("all", "weekly")) else []
                    self.assertEqual(calls, expected)

    def test_p2_3_and_p3_7_claude_outer_refresh_and_nested_prefixes(self):
        with self.assertRaises(ValueError):
            login._build_claude_oauth(json.dumps({"refresh_token": "1//outer", "accounts": [{"refresh_token": "opaque_1"}]}))
        for wrong in ("codex", "claude"):
            with self.assertRaises(ValueError):
                login.validate_provider_credential_shape(
                    wrong, obj={"token": {"refresh_token": "1//outer"}, "accounts": [{"refresh_token": "opaque"}]},
                )

    def test_p2_4_codex_custom_pinned_slug_allowed_but_hidden_rejected(self):
        models = [
            {"id": "gpt-5.1-codex", "hidden": False, "flags": [], "efforts": ["low"]},
            {"id": "gpt-5.1-hidden", "hidden": True, "flags": [], "efforts": ["low"]},
        ]
        # Custom slug pinned on main codex pool succeeds for both explicit and blank-inherited validation.
        bindings.validate_pool_model("codex", "gpt-5.1-codex-custom", models, "codex", {"windows": {}}, configured="gpt-5.1-codex-custom")
        # Hidden model pinned on main pool is still rejected.
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("codex", "gpt-5.1-hidden", models, "codex", {"windows": {}}, configured="gpt-5.1-hidden")
        # Cross-pool custom slug on scoped pool is still rejected.
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("codex", "gpt-5.1-codex-custom", models, "codex_spark", {"model": "gpt-5.3-codex-spark"}, configured="gpt-5.1-codex-custom")

    def test_p3_5_agy_agent_depth_fail_closed_and_unquoted_suffix(self):
        from quota_refresh import providers as prov_mod
        deep = 0
        for _ in range(12):
            deep = {"k": deep}
        self.assertTrue(prov_mod._has_positive_usage(deep))
        self.assertFalse(prov_mod._is_unsupported_agy_agent(1, None, "", "Error: unknown agent qr-minimal/extra", agent_name="qr-minimal"))
        self.assertFalse(prov_mod._is_unsupported_agy_agent(1, None, "", "Error: unknown agent qr-minimal:v2", agent_name="qr-minimal"))
        self.assertTrue(prov_mod._is_unsupported_agy_agent(1, None, "", "Error: unknown agent qr-minimal: not found", agent_name="qr-minimal"))

    def test_r5_p2_1_new_pool_introduced_in_manual_check_does_not_keyerror(self):
        # T1 poll has only 'codex'; T2 manual_check discovers 'NewPool' at 0% (reset=1150); T3 poll sees 'NewPool' recovered -> 1 wake, no KeyError.
        now_box = [1000]
        acct = self._make_codex_acct(targets=None)
        acct["due_at"] = 1000
        db = self._make_cycle_db(acct)
        s1 = self._make_codex_snap({"primary": {"remaining": 0.5, "unit": "fraction", "reset": 19000, "disabled": False, "minutes": 300}})
        s2 = copy.deepcopy(s1)
        s2["groups"]["NewPool"] = {"blocked": False, "spend_blocked": False, "windows": {
            "primary": {"remaining": 0.0, "unit": "fraction", "reset": 1150, "disabled": False, "minutes": 300},
        }}
        s3 = copy.deepcopy(s1)
        s3["groups"]["NewPool"] = {"blocked": False, "spend_blocked": False, "windows": {
            "primary": {"remaining": 1.0, "unit": "fraction", "reset": 19150, "disabled": False, "minutes": 300},
        }}
        cur = [s1]
        calls = []
        class _CN:
            def read(self): return copy.deepcopy(cur[0])
            def wake(self, model, *a, **kw): calls.append((now_box[0], model)); return "sent"
        cyc = engine.Cycle(db, acct, "codex:g1", _CN(), clock=lambda: now_box[0])
        cyc.read("poll")
        now_box[0] = 1100; cur[0] = s2
        cyc.read("manual_check")
        now_box[0] = 1180; cur[0] = s3
        cyc.read("poll")
        cyc.wake_one()
        # Repeating poll does not double-wake because T2's expired reset=1150 was claimed via old_windows fallback.
        now_box[0] = 1200
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(len(calls), 1)
        # Permission-only recovery on NewPool is also skipped cleanly without KeyError or wake.
        s3p = copy.deepcopy(s1)
        s3p["allowed"] = True
        s2p = copy.deepcopy(s2)
        s2p["allowed"] = False
        s2p["groups"]["NewPool"]["windows"]["primary"] = {"remaining": 0.5, "unit": "fraction", "reset": 19000, "disabled": False, "minutes": 300}
        s3p["groups"]["NewPool"] = copy.deepcopy(s2p["groups"]["NewPool"])
        acct_p = self._make_codex_acct(name="cx_r5p", targets=None)
        acct_p["due_at"] = 1000
        db_p = self._make_cycle_db(acct_p)
        cur_p = [s1]
        calls_p = []
        class _CNP:
            def read(self): return copy.deepcopy(cur_p[0])
            def wake(self, *a, **kw): calls_p.append(now_box[0]); return "sent"
        now_box[0] = 1000
        cyc_p = engine.Cycle(db_p, acct_p, "codex:g1", _CNP(), clock=lambda: now_box[0])
        cyc_p.read("poll")
        now_box[0] = 1100; cur_p[0] = s2p
        cyc_p.read("manual_check")
        now_box[0] = 1180; cur_p[0] = s3p
        cyc_p.read("poll")
        cyc_p.wake_one()
        self.assertEqual(calls_p, [])

    def test_r5_p3_2_codex_all_hidden_models_still_rejected(self):
        all_hidden = [{"id": "m-hid", "hidden": True, "flags": [], "efforts": ["low"]}]
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("codex", "m-hid", all_hidden, "codex", {"windows": {}}, configured="m-hid")
        # unlisted model with configured="" is also rejected when all catalog models are hidden.
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("codex", "m-custom", all_hidden, "codex", {"windows": {}}, configured="")
        bindings.validate_pool_model("codex", "m-custom", all_hidden, "codex", {"windows": {}}, configured="m-custom")
        # Antigravity hidden member rejected even when all members in the pool are hidden.
        ag_hid = [{"id": "gemini-2.5-flash", "name": "Gemini 2.5 Flash", "hidden": True, "flags": []}]
        with self.assertRaises(ValueError):
            bindings.validate_pool_model("antigravity", "gemini-2.5-flash", ag_hid, "Gemini Models", {"members": ["Gemini 2.5 Flash"]})

    def test_r6_and_r4_p3_polish_contracts(self):
        from quota_refresh import probe as probe_mod
        # _load_covered_pending includes state='closed' with outcome in ('sent','uncertain').
        acct = self._make_codex_acct()
        db = self._make_cycle_db(acct)
        db.actions[9] = {
            "id": 9, "account": "cx_r3", "generation": "codex:g1", "kind": "wake", "target": "codex",
            "state": "closed", "outcome": "sent", "attempted_at": 1300, "context": {"covered_pending": {"primary": 19305}},
        }
        cyc = engine.Cycle(db, acct, "codex:g1", mock.Mock(), clock=lambda: 1320)
        self.assertEqual(cyc._load_covered_pending([{"codex": {"pending_advance": {"primary": {"new_reset": 19305, "since": 1300}}}}]), {"codex": {"primary": [19305]}})
        # newer expired reset in T2 manual_check (> base + jitter) overrides stale claimed T1 reset.
        now_box = [1000]
        acct3 = self._make_codex_acct(name="cx_r63")
        acct3["due_at"] = 1000
        db3 = self._make_cycle_db(acct3)
        seq = [
            (1000, "poll", self._make_codex_snap({"primary": {"remaining": 0.0, "unit": "fraction", "reset": 1100, "disabled": False, "minutes": 300}})),
            (1105, "poll", self._make_codex_snap({"primary": {"remaining": 1.0, "unit": "fraction", "reset": 1100, "disabled": False, "minutes": 300}})),
            (1500, "manual_check", self._make_codex_snap({"primary": {"remaining": 0.0, "unit": "fraction", "reset": 19100, "disabled": False, "minutes": 300}})),
            (19150, "poll", self._make_codex_snap({"primary": {"remaining": 1.0, "unit": "fraction", "reset": 37100, "disabled": False, "minutes": 300}})),
        ]
        cur3 = [seq[0][2]]
        calls3 = []
        class _C3:
            def read(self): return copy.deepcopy(cur3[0])
            def wake(self, *a, **kw): calls3.append(now_box[0]); return "sent"
        cyc3 = engine.Cycle(db3, acct3, "codex:g1", _C3(), clock=lambda: now_box[0])
        for ts, rsn, sn in seq:
            now_box[0] = ts; cur3[0] = sn
            cyc3.read(rsn)
            if rsn != "manual_check":
                cyc3.wake_one()
        self.assertEqual(calls3, [1105, 19150])
        # expiry_timestamp strictly checks positive finite int/float or digit string.
        for bad in (None, False, True, 0, 0.0, -5, "", "   ", "0", "00", [0], [1], {"a": 1}):
            self.assertFalse(login._is_positive_expiry_ts(bad), bad)
        for good in (1, 1.5, 4070908800, "4070908800"):
            self.assertTrue(login._is_positive_expiry_ts(good), good)
        # probe respects its 0.50 sibling recovery bar when weekly bounces 0 -> 0.15 without 5h reset jump.
        R = AT + 18000
        pm = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
            "5h/5h": {"remaining": 0.0, "unit": "fraction", "reset": R, "disabled": True, "label": "5h"},
            "w/weekly": {"remaining": 0.0, "unit": "fraction", "reset": R + 100000, "disabled": False, "label": "weekly"},
        }}}}
        cm = {"allowed": True, "groups": {"Gemini Models": {"blocked": False, "windows": {
            "5h/5h": {"remaining": 0.98, "unit": "fraction", "reset": R, "disabled": False, "label": "5h"},
            "w/weekly": {"remaining": 0.15, "unit": "fraction", "reset": R + 100000, "disabled": False, "label": "weekly"},
        }}}}
        self.assertIsNone(probe_mod.detect_unexpected_reset("antigravity", pm, cm, AT, AT + 60))
        # stray secondary google credential file in dst causes _session_creds_match to return False.
        with tempfile.TemporaryDirectory() as tmp:
            sp, dp = Path(tmp) / "src", Path(tmp) / "dst"
            (sp / ".gemini" / "antigravity-cli").mkdir(parents=True)
            (dp / ".gemini" / "antigravity-cli").mkdir(parents=True)
            good_g = '{"token":{"refresh_token":"1//ok"}}'
            (sp / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").write_text(good_g, encoding="utf-8")
            (dp / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").write_text(good_g, encoding="utf-8")
            self.assertTrue(db_mod._session_creds_match("google:", sp, dp))
            (dp / ".gemini" / "jetski-standalone-oauth-token").write_text("{", encoding="utf-8")
            self.assertFalse(db_mod._session_creds_match("google:", sp, dp))


class AstraRound4RegressionTests(_R3CycleMixin, unittest.TestCase):
    """End-to-end regressions for closed-wake, credential trimming, and Claude grant handling."""

    def test_p1_01_unstarted_null_closed_after_send_or_dispatch_crash(self):
        snap = self._make_codex_snap(
            {"primary": {"remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False, "minutes": 300}}
        )
        for outcome in ("sent", "uncertain"):
            for close_reason in ("stopped_by_operator", "account_trashed"):
                with self.subTest(outcome=outcome, close_reason=close_reason):
                    now_box = [1000]
                    acct = self._make_codex_acct(poll=300)
                    acct["due_at"] = 1000
                    db = self._make_cycle_db(acct)
                    calls = []

                    class _Client:
                        def read(self): return copy.deepcopy(snap)
                        def wake(self, *a, **kw):
                            calls.append(now_box[0])
                            if outcome == "uncertain":
                                raise quota.AmbiguousSend("timeout")
                            return "sent"

                    cyc = engine.Cycle(db, acct, "codex:g1", _Client(), clock=lambda: now_box[0])
                    cyc.read("poll")
                    cyc.wake_one()
                    self.assertEqual(calls, [1000])
                    # Simulate pause/trash closing the in-observation wake while preserving outcome.
                    now_box[0] = 1010
                    for a in db.actions.values():
                        if a["state"] in ("pending", "dispatching", "observe"):
                            a["state"] = "closed"
                            a["outcome"] = a.get("outcome") or close_reason
                    # Restore check_only read (manual_check is read_only), then normal poll after cooldown.
                    now_box[0] = 1020
                    cyc.read("manual_check")
                    now_box[0] = 1320
                    cyc.read("poll")
                    cyc.wake_one()
                    self.assertEqual(calls, [1000])

        # Dispatching crash (outcome=None, attempts=1) closed by trash also suppresses duplicate wake & covers pending_advance.
        for label, row_extra, expect_calls in (
            ("dispatch_crash_closed", {"outcome": "account_trashed", "attempts": 1, "attempted_at": 1000}, []),
            ("unstarted_limit_closed", {"outcome": "unstarted_limit", "attempts": 3, "attempted_at": 1000}, []),
            ("pending_never_attempted", {"outcome": "account_trashed", "attempts": 0, "attempted_at": None}, [1320]),
            ("failed_past_cooldown", {"outcome": "failed", "attempts": 1, "attempted_at": 900}, [1320]),
        ):
            with self.subTest(case=label):
                now_box = [1000]
                acct = self._make_codex_acct(poll=300)
                acct["due_at"] = 1000
                db = self._make_cycle_db(acct)
                calls = []

                class _C2:
                    def read(self): return copy.deepcopy(snap)
                    def wake(self, *a, **kw): calls.append(now_box[0]); return "sent"

                cyc = engine.Cycle(db, acct, "codex:g1", _C2(), clock=lambda: now_box[0])
                cyc.read("manual_check")
                db.actions[99] = {
                    "id": 99, "account": "cx_r3", "generation": "codex:g1", "kind": "wake", "target": "codex",
                    "event_key": "0:codex", "state": "closed",
                    "context": {"covered_pending": {"primary": 19305}}, **row_extra,
                }
                now_box[0] = 1320
                cov = cyc._load_covered_pending([{"codex": {"pending_advance": {"primary": {"new_reset": 19305, "since": 1000}}}}])
                if label == "dispatch_crash_closed":
                    self.assertEqual(cov, {"codex": {"primary": [19305]}})
                cyc.read("poll")
                cyc.wake_one()
                self.assertEqual(calls, expect_calls)

    def test_p1_02_client_trim_preserves_item_vendor_across_all_paths(self):
        import re as _re
        import shutil as _shutil
        from quota_refresh import claude as cl_mod, imports as imp_mod

        codex_tok = {"auth_mode": "chatgpt", "token": {"refresh_token": "opaque_rt"}}
        codex_tok_list = {"accounts": [codex_tok]}
        codex_tok_dict = {"accounts": {"first": codex_tok}}
        codex_tok_acct = {"account_id": "acc1", "id_token": "not-a-jwt", "token": {"refresh_token": "opaque_rt"}}
        codex_tok_oauth = {"auth_mode": "chatgpt", "auth_method": "oauth", "token": {"refresh_token": "opaque_rt"}}
        claude_tok = {"subscriptionType": "max", "token": {"refresh_token": "opaque_rt"}}
        claude_tok_pref = {"token": {"refresh_token": "sk-ant-ort-opaque"}}
        ag_tok_pref = {"token": {"refresh_token": "1//opaque_rt"}}
        neutral_tok = {"token": {"refresh_token": "opaque_rt"}}

        sh_txt = (ROOT / "deploy" / "quota-refresh.sh").read_text(encoding="utf-8")
        m_py = _re.search(r"\"\$payload_tmp\" <<'PY'\n(.*?)\nPY\n", sh_txt, _re.S)
        self.assertIsNotNone(m_py)

        ps_txt = (ROOT / "deploy" / "quota-refresh.ps1").read_text(encoding="utf-8")
        ps_start = ps_txt.index("function Get-JwtClaims")
        ps_end = ps_txt.index("function Extract-AntigravityRefreshToken")
        ps_helpers = ps_txt[ps_start:ps_end]
        has_pwsh = bool(_shutil.which("pwsh"))

        def _assert_server_rejects(wrong_prov, raw_json):
            with mock.patch.object(login, "_post_token_request") as post_mock, \
                    mock.patch.object(cl_mod, "refresh_tokens") as cl_mock:
                builder = {
                    "antigravity": login._build_antigravity_token_json,
                    "codex": login._build_codex_auth_json,
                    "claude": login._build_claude_oauth,
                }[wrong_prov]
                with self.assertRaises(ValueError, msg=(wrong_prov, raw_json)):
                    builder(raw_json)
                post_mock.assert_not_called()
                cl_mock.assert_not_called()

        with tempfile.TemporaryDirectory() as tmp:
            def _trim_posix(obj, prov=""):
                fp = Path(tmp) / "in.json"
                fp.write_text(json.dumps(obj), encoding="utf-8")
                return subprocess.run(
                    [sys.executable, "-B", "-c", m_py.group(1), "import", prov, "", str(fp)],
                    capture_output=True, text=True,
                )

            ps_batch_script = Path(tmp) / "trim_batch.ps1"
            ps_batch_script.write_text(
                ps_helpers + "\n"
                "$cases = Get-Content -Raw -Encoding utf8 -LiteralPath $args[0] | ConvertFrom-Json\n"
                "$res = @()\n"
                "foreach ($c in $cases) {\n"
                "  try { $o = ConvertTo-MinimalOAuthPayload -RawText $c.raw -Provider ([string]$c.prov); $res += [ordered]@{ ok = $true; out = $o } }\n"
                "  catch { $res += [ordered]@{ ok = $false; err = $_.Exception.Message } }\n"
                "}\n"
                "$res | ConvertTo-Json -Depth 6 -Compress\n",
                encoding="utf-8",
            )
            ps_cases = []
            vendor_cases = [
                (codex_tok, ("antigravity", "claude")),
                (codex_tok_list, ("antigravity", "claude")),
                (codex_tok_dict, ("antigravity", "claude")),
                (codex_tok_acct, ("antigravity", "claude")),
                (codex_tok_oauth, ("antigravity", "claude")),
                (claude_tok, ("antigravity", "codex")),
                (claude_tok_pref, ("antigravity", "codex")),
                (ag_tok_pref, ("codex", "claude")),
                ({"token": {"refresh_token": "opaque_rt", "auth_mode": "chatgpt"}}, ("antigravity", "claude")),
            ]
            conflict_cases = [
                {"claudeAiOauth": {"refreshToken": "opaque_rt", "auth_mode": "chatgpt"}},
                {"claudeAiOauth": {"refreshToken": "opaque_rt", "auth_method": "consumer"}},
                {"accounts": [{"claudeAiOauth": {"refreshToken": "opaque_rt", "auth_mode": "chatgpt"}}]},
                {"accounts": {"a": {"claudeAiOauth": {"refreshToken": "opaque_rt", "auth_method": "consumer"}}}},
                {"tokens": {"refresh_token": "opaque_rt", "auth_method": "consumer"}},
                {"tokens": {"refresh_token": "opaque_rt", "subscriptionType": "max"}},
            ]
            for payload in conflict_cases:
                raw = json.dumps(payload)
                for p in ("codex", "antigravity", "claude"):
                    _assert_server_rejects(p, raw)
                    with self.assertRaises(ValueError):
                        imp_mod.split_credential_entries(p, text=raw)
                    r = _trim_posix(payload, p)
                    self.assertNotEqual(r.returncode, 0, (payload, p, r.stdout))
                    ps_cases.append(("reject", {"raw": raw, "prov": p}))
                r_u = _trim_posix(payload, "")
                self.assertNotEqual(r_u.returncode, 0, (payload, "", r_u.stdout))
                ps_cases.append(("reject", {"raw": raw, "prov": ""}))
            valid_cl = {"claudeAiOauth": {"refreshToken": "sk-ant-ort-ok", "accessToken": "sk-ant-oat-drop", "subscriptionType": "max"}}
            self.assertEqual(json.loads(_trim_posix(valid_cl, "claude").stdout), {"claudeAiOauth": {"refreshToken": "sk-ant-ort-ok", "subscriptionType": "max"}})
            ps_cases.append(("valid_ok", {"raw": json.dumps(valid_cl), "prov": "claude"}))
            for payload, wrong_provs in vendor_cases:
                raw = json.dumps(payload)
                for wp in wrong_provs:
                    _assert_server_rejects(wp, raw)
                    with self.assertRaises(ValueError):
                        imp_mod.split_credential_entries(wp, text=raw)
                    r = _trim_posix(payload, wp)
                    self.assertNotEqual(r.returncode, 0, (payload, wp, r.stdout))
                    ps_cases.append(("reject", {"raw": raw, "prov": wp}))
                r_unk = _trim_posix(payload, "")
                self.assertEqual(r_unk.returncode, 0, r_unk.stderr)
                for wp in wrong_provs:
                    _assert_server_rejects(wp, r_unk.stdout)
                ps_cases.append(("unknown", {"raw": raw, "prov": ""}, wrong_provs))

            # Neutral token without vendor markers does not fabricate auth_method when provider is unknown.
            r_neu = _trim_posix(neutral_tok, "")
            self.assertEqual(r_neu.returncode, 0, r_neu.stderr)
            self.assertNotIn("auth_method", json.loads(r_neu.stdout))
            r_neu_ag = _trim_posix(neutral_tok, "antigravity")
            self.assertEqual(json.loads(r_neu_ag.stdout).get("auth_method"), "consumer")
            r_ag_unk = _trim_posix(ag_tok_pref, "")
            self.assertEqual(json.loads(r_ag_unk.stdout).get("auth_method"), "consumer")
            ps_cases.append(("neu_unk", {"raw": json.dumps(neutral_tok), "prov": ""}))
            ps_cases.append(("neu_ag", {"raw": json.dumps(neutral_tok), "prov": "Antigravity"}))
            ps_cases.append(("ag_unk", {"raw": json.dumps(ag_tok_pref), "prov": ""}))

            if has_pwsh:
                cf = Path(tmp) / "cases.json"
                cf.write_text(json.dumps([c[1] for c in ps_cases]), encoding="utf-8")
                pr = subprocess.run(
                    ["pwsh", "-NoProfile", "-File", str(ps_batch_script), str(cf)],
                    capture_output=True, text=True,
                )
                self.assertEqual(pr.returncode, 0, pr.stderr)
                results = json.loads(pr.stdout)
                for spec, got in zip(ps_cases, results):
                    kind = spec[0]
                    if kind == "reject":
                        self.assertFalse(got["ok"], (spec[1], got))
                    elif kind == "valid_ok":
                        self.assertTrue(got["ok"], (spec[1], got))
                    elif kind == "unknown":
                        self.assertTrue(got["ok"], (spec[1], got))
                        for wp in spec[2]:
                            _assert_server_rejects(wp, got["out"])
                    elif kind == "neu_unk":
                        self.assertTrue(got["ok"], got)
                        self.assertNotIn("auth_method", json.loads(got["out"]))
                    else:
                        self.assertTrue(got["ok"], got)
                        self.assertEqual(json.loads(got["out"]).get("auth_method"), "consumer")

    def test_p2_01_claude_grant_paused_and_missing_program_preserved(self):
        base_usage = {
            "five_hour": {"utilization": 100, "resets_at": _iso(AT + 3600)},
            "seven_day": {"utilization": 100, "resets_at": _iso(AT + 5 * 86400)},
            "extra_usage": {"is_enabled": False},
        }
        profile = {"account": {"uuid": "u", "email": "u@example.com"}, "organization": {"uuid": "o"}}
        snap_missing = claude.claude_snapshot(dict(base_usage), profile)
        snap_no_grants = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True}}, profile)
        def _g(left=2, paused=False):
            return {"id": "gr1", "label": "R", "resets_total": 2, "resets_left": left,
                    "starts_at": _iso(AT - 3600), "ends_at": _iso(AT + 86400), "clears": ["seven_day"],
                    "paused": paused, "usable_now": not paused, "use_requires_limit": True,
                    "percent_used": {"seven_day": 100}, "blocking": [], "type": "full", "gives_back_weekly": False}
        snap_paused = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [_g(2, True)], "next_grant_id": "gr1"}}, profile)
        g_no_left_p = _g(2, True); g_no_left_p.pop("resets_left")
        g_null_left_p = _g(2, True); g_null_left_p["resets_left"] = None
        g_bool_left_p = _g(2, True); g_bool_left_p["resets_left"] = False
        g_no_left_a = _g(2, False); g_no_left_a.pop("resets_left")
        snap_no_left_p = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [g_no_left_p]}}, profile)
        snap_null_left_p = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [g_null_left_p]}}, profile)
        snap_bool_left_p = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [g_bool_left_p]}}, profile)
        snap_no_left_a = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [g_no_left_a]}}, profile)
        snap_malformed = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [{}]}}, profile)
        snap_unknown = {**snap_paused, "cards": [{**snap_paused["cards"][0], "status": "suspended"}]}
        snap_resumed = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [_g(2, False)], "next_grant_id": "gr1"}}, profile)
        snap_dec_paused = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [_g(1, True)], "next_grant_id": "gr1"}}, profile)
        snap_used = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [_g(0, False)], "next_grant_id": None}}, profile)
        snap_vanished = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": [], "next_grant_id": None}}, profile)

        class _ClDB:
            def __init__(self, row):
                self.row = dict(row)
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s.startswith("UPDATE actions SET state='done',outcome=COALESCE(outcome,'observed_redeemed')"):
                    keep = set(args[3])
                    hold = set(args[4]) if len(args) >= 5 else set()
                    if self.row["state"] == "pending" and self.row["event_key"] not in keep and self.row["target"] not in hold:
                        self.row.update(state="done", outcome=self.row["outcome"] or "observed_redeemed")
                elif s.startswith("SELECT * FROM actions"):
                    if self.row["state"] in ("pending", "dispatching"):
                        return FakeCursor([dict(self.row)])
                elif s.startswith("UPDATE actions SET state='done',outcome='observed_redeemed' WHERE id=%s"):
                    self.row.update(state="done", outcome="observed_redeemed")
                elif s.startswith("UPDATE actions SET due_at=%s WHERE id=%s"):
                    self.row["due_at"] = args[0]
                elif s.startswith("UPDATE actions SET state='dispatching'"):
                    self.row.update(state="dispatching", outcome="uncertain", due_at=args[1])
                elif s.startswith("UPDATE actions SET state=%s,outcome=%s,due_at=%s,request_id=%s,context=%s WHERE id=%s"):
                    self.row.update(state=args[0], outcome=args[1], due_at=args[2], request_id=args[3])
                return FakeCursor([])

        def _make_cyc(row, snap):
            db = _ClDB(row)
            cyc = engine.Cycle.__new__(engine.Cycle)
            cyc.db, cyc.name, cyc.gen, cyc.clock = db, "cl_1", "cg1", lambda: AT
            cyc.a = {"provider": "claude", "redeem": True, "smart_redeem": False, "lead_seconds": 300, "poll_seconds": 600}
            cyc.snap = snap
            cyc.client = mock.Mock()
            cyc.client.claim.return_value = {"result": "reset", "resets_left": 1, "cleared": ["seven_day"], "reason": None}
            cyc.read = lambda _r: None
            return cyc, db

        req_id = uuid.uuid4()
        base_disp = {"id": 1, "target": "gr1", "event_key": "claude:gr1:2", "request_id": req_id,
                     "state": "dispatching", "outcome": "uncertain", "due_at": AT, "expires": AT + 86400,
                     "context": {"uses_left_before": 2}}
        base_pend = {"id": 2, "target": "gr1", "event_key": "claude:gr1:2", "request_id": req_id,
                     "state": "pending", "outcome": None, "due_at": AT, "expires": AT + 86400, "context": {}}
        for label, sn in (
            ("missing", snap_missing), ("no_grants", snap_no_grants), ("paused", snap_paused),
            ("no_left_p", snap_no_left_p), ("null_left_p", snap_null_left_p), ("bool_left_p", snap_bool_left_p),
            ("no_left_a", snap_no_left_a), ("malformed", snap_malformed), ("unknown", snap_unknown),
        ):
            cyc_d, db_d = _make_cyc(base_disp, sn)
            self.assertIsNone(cyc_d.claim_claude_one(), label)
            cyc_d.client.claim.assert_not_called()
            self.assertEqual((db_d.row["state"], db_d.row["outcome"], db_d.row["request_id"]), ("dispatching", "uncertain", req_id), label)
            self.assertGreater(db_d.row["due_at"], AT, label)
            cyc_p, db_p = _make_cyc(base_pend, sn)
            cyc_p.queue_claude_grants(sn, AT)
            self.assertEqual(db_p.row["state"], "pending", label)
            self.assertIsNone(cyc_p.claim_claude_one(), label)
            cyc_p.client.claim.assert_not_called()
            self.assertEqual(db_p.row["state"], "pending", label)
            self.assertGreater(db_p.row["due_at"], AT, label)
        # Resumed grant replays with the original request_id; incomplete snapshots yield 'unverified' (not unexpected_reset) and recent redeem upgrades to card_reset without waking peers (verified with FakeDB fleet + positive control).
        from quota_refresh import console as con_mod, probe as probe_mod
        self.assertEqual(probe_mod.classify_card_reset("claude", snap_resumed, snap_no_left_p, AT - 60, AT), "unverified")
        self.assertEqual(probe_mod.classify_card_reset("claude", snap_resumed, snap_malformed, AT - 60, AT), "unverified")
        full_usage = {**base_usage, "seven_day": {"utilization": 0, "resets_at": _iso(AT + 5 * 86400)}}
        snap_mixed_mal = claude.claude_snapshot({**full_usage, "cedar_ember": {"eligible": True, "grants": [_g(1, False), {}]}}, profile)
        snap_same_mal = claude.claude_snapshot({**full_usage, "cedar_ember": {"eligible": True, "grants": [_g(2, False), {}]}}, profile)
        snap_prev_unk_cur_1 = claude.claude_snapshot({**full_usage, "cedar_ember": {"eligible": True, "grants": [_g(1, False)]}}, profile)
        self.assertEqual(probe_mod.classify_card_reset("claude", snap_no_left_p, snap_mixed_mal, AT - 60, AT), "unverified")
        self.assertEqual(probe_mod.classify_card_reset("claude", snap_resumed, snap_same_mal, AT - 60, AT), "unverified")
        self.assertEqual(probe_mod.classify_card_reset("claude", snap_no_left_p, snap_prev_unk_cur_1, AT - 60, AT), "unverified")
        self.assertEqual(probe_mod.classify_card_reset("claude", snap_malformed, snap_vanished, AT - 60, AT), "unverified")

        def _make_claude_fleet():
            rows = [{
                "name": f"cl_{i}", "provider": "claude", "runner": "r1", "generation": "cg1",
                "enabled": True, "status": "ready", "wake": True, "redeem": True, "targets": None,
                "identity": {"user": f"u{i}", "workspace": f"w{i}"}, "plan_tag": "MAX 20x", "probe_priority": 0,
                "min_reset_at": AT + 3600, "last_seen": AT - 60, "due_at": AT + 600, "trashed_at": None,
            } for i in range(3)]
            fdb = FakeDB(rows[0])
            fdb.accounts.update({r["name"]: r for r in rows[1:]})
            fdb.probe_policies["claude"] = {
                "provider": "claude", "enabled": True, "probe_seconds": 600, "min_probe_seconds": 60,
                "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
            }
            return fdb, rows[0]

        # Positive control: genuine early reset with no prior grants enters confirming and wakes a peer (due_at=0).
        fdb_pos, a0_pos = _make_claude_fleet()
        prev_empty = claude.claude_snapshot({**base_usage, "cedar_ember": {"eligible": True, "grants": []}}, profile)
        cur_empty = claude.claude_snapshot({**full_usage, "cedar_ember": {"eligible": True, "grants": []}}, profile)
        probe_mod.on_snapshot_recorded(fdb_pos, a0_pos, prev_empty, cur_empty, AT - 60, AT)
        self.assertEqual(fdb_pos.probe_policies["claude"]["state"].get("stage"), "confirming")
        self.assertTrue(any(fdb_pos.accounts[f"cl_{i}"]["due_at"] == 0 for i in (1, 2)))

        for prev_s, bad_after in (
            (snap_resumed, claude.claude_snapshot({**full_usage, "cedar_ember": {"eligible": True, "grants": [g_no_left_p]}}, profile)),
            (snap_resumed, claude.claude_snapshot({**full_usage, "cedar_ember": {"eligible": True, "grants": [{}]}}, profile)),
            (snap_no_left_p, snap_mixed_mal),
            (snap_resumed, snap_same_mal),
        ):
            for redeem_outcome in (None, "reset", "already_used"):
                fdb_t, a0_t = _make_claude_fleet()
                if redeem_outcome is not None:
                    fdb_t.actions[1] = {
                        "id": 1, "account": "cl_0", "generation": "cg1", "kind": "redeem", "target": "gr1",
                        "state": "done", "outcome": redeem_outcome, "attempted_at": AT - 10, "created_at": AT - 20, "context": {},
                    }
                probe_mod.on_snapshot_recorded(fdb_t, a0_t, prev_s, bad_after, AT - 60, AT)
                self.assertEqual(fdb_t.probe_policies["claude"]["state"].get("stage"), None, (redeem_outcome, bad_after.get("cards")))
                self.assertEqual([fdb_t.accounts["cl_1"]["due_at"], fdb_t.accounts["cl_2"]["due_at"]], [AT + 600, AT + 600])
                expected_ev = "card_reset_excluded" if redeem_outcome is not None else "unverified_reset_excluded"
                self.assertTrue(any(expected_ev in ev for ev in fdb_t.reset_events), (expected_ev, fdb_t.reset_events))
        # Claude reset section summary & detail KPI match unknown counts, malformed list, and missing reset_program.
        a_ui = {"name": "cl_1", "provider": "claude", "runner": "r1", "label": "", "enabled": True, "status": "ready",
                "wake": True, "redeem": True, "smart_redeem": False, "lead_seconds": 300, "poll_seconds": 600,
                "min_poll_seconds": 60, "accel_ratio": 0.25, "targets": None, "identity": {}, "last_snapshot": 1,
                "last_seen": AT - 60, "due_at": AT + 300, "error": None}
        html_unk = con_mod._claude_reset_section(a_ui, snap_null_left_p, "c" * 32, AT, can_use=False)
        self.assertIn("剩余次数未知", html_unk)
        self.assertNotIn("剩余 0 次", html_unk)
        self.assertIn("? / 2", html_unk)
        html_mal = con_mod._claude_reset_section(a_ui, snap_malformed, "c" * 32, AT, can_use=False)
        self.assertIn("本次额度信息不完整", html_mal)
        self.assertNotIn("暂无已发放的限额重置", html_mal)
        class _UiDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s.startswith("SELECT * FROM accounts WHERE name=%s"): return FakeCursor([dict(a_ui)])
                if s.startswith("SELECT data FROM snapshots WHERE id=%s"): return FakeCursor([{"data": snap_missing}])
                if "FROM accounts a LEFT JOIN snapshots" in s: return FakeCursor([dict(a_ui, snap=snap_missing)])
                return FakeCursor([])
        class _Dev:
            def current(self, _n): return {}
        from quota_refresh.console_ui import ViewContext, reset_context, set_context
        tok_ctx = set_context(ViewContext(conn={"kind": "public"}))
        try:
            with mock.patch.object(con_mod, "now", return_value=AT):
                page_missing = con_mod.account_page(_UiDB(), "cl_1", 0, "c" * 32, _Dev())
        finally:
            reset_context(tok_ctx)
        self.assertIn("剩余次数未知", page_missing)
        self.assertIn(">未知<", page_missing)
        self.assertNotIn('0 <small class="muted">次</small>', page_missing)
        cyc_r, db_r = _make_cyc(base_disp, snap_resumed)
        self.assertEqual(cyc_r.claim_claude_one(), "reset")
        cyc_r.client.claim.assert_called_once_with("gr1", str(req_id))
        # Genuine evidence settles as observed_redeemed with 0 claim calls.
        for label, sn in (("dec_paused", snap_dec_paused), ("used", snap_used), ("vanished", snap_vanished)):
            cyc_s, db_s = _make_cyc(base_disp, sn)
            self.assertIsNone(cyc_s.claim_claude_one(), label)
            cyc_s.client.claim.assert_not_called()
            self.assertEqual((db_s.row["state"], db_s.row["outcome"]), ("done", "observed_redeemed"), label)
            cyc_sp, db_sp = _make_cyc(base_pend, sn)
            cyc_sp.queue_claude_grants(sn, AT)
            self.assertEqual((db_sp.row["state"], db_sp.row["outcome"]), ("done", "observed_redeemed"), label)

    def test_p2_02_agy_fallback_kv_and_numeric_string_usage(self):
        from quota_refresh import providers as prov_mod

        def _run_wake(first_resp):
            ag = prov_mod.Antigravity.__new__(prov_mod.Antigravity)
            ag.last_wake_result = None
            seen_args = []
            def _exec(args, timeout):
                seen_args.append(list(args))
                if len(seen_args) == 1:
                    return first_resp
                return (0, '{"status":"SUCCESS","result":"OK"}', "")
            with mock.patch.object(ag, "_ensure_minimal_agent", return_value="qr-minimal"), \
                    mock.patch.object(ag, "exec_raw", side_effect=_exec):
                try:
                    ag.wake("gemini-3-flash")
                except quota.AmbiguousSend:
                    pass
            return len(seen_args)

        for resp in (
            (1, "", 'status=SUCCESS\ntext=OK\nError: unknown agent "qr-minimal"'),
            (1, "", 'status=SUCCESS\nError: unknown agent "qr-minimal"'),
            (1, "", 'output="OK"\nError: unknown agent "qr-minimal"'),
            (1, "", 'content=OK\nError: unknown agent "qr-minimal"'),
            (1, "", 'text=0\nError: unknown agent "qr-minimal"'),
            (1, "", 'reply=false\nError: unknown agent "qr-minimal"'),
            (1, "", 'response=none\nError: unknown agent "qr-minimal"'),
            (1, "", 'result=[]\nError: unknown agent "qr-minimal"'),
            (1, "", 'result={}\nError: unknown agent "qr-minimal"'),
            (1, "", 'text=null\nError: unknown agent "qr-minimal"'),
            (1, "", 'input_tokens=0.5\nError: unknown agent "qr-minimal"'),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": 'input_tokens=250\nError: unknown agent "qr-minimal"'}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "usage": {"input_tokens": 5}}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'input_tokens=250\nError: unknown agent "qr-minimal"'}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "result": "OK"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "conversation_id": "c1"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "extra": "text=OK"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "extra": "log\ninput_tokens=250"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "extra": "line\ntext=OK"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "extra": "line\nstatus=SUCCESS"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "stats": "input_tokens=250"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "usage": "input_tokens=250"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "usage": {"note": "a\ntext=OK"}}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "code": "input_tokens=250"}}), ""),
            (1, json.dumps({"num_turns": 0, "usage": {"input_tokens": "250"}, "error": 'unknown agent "qr-minimal"'}), ""),
            (1, json.dumps({"num_turns": 0, "stats": {"nested": [{"t": " 12.5 "}]}, "error": 'unknown agent "qr-minimal"'}), ""),
        ):
            self.assertEqual(_run_wake(resp), 1, resp)

        for resp in (
            (1, "", 'Error: unknown agent "qr-minimal"\nUsage: agy [flags]'),
            (1, "", 'status=ERROR\nnum_turns=0\nError: unknown agent "qr-minimal"'),
            (1, "", 'text=""\nError: unknown agent "qr-minimal"'),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": 'Error: unknown agent "qr-minimal"'}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"'}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": "unknown flag: --agent", "code": "BAD_FLAG"}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "usage": {"input_tokens": 0}}}), ""),
            (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": {"message": 'unknown agent "qr-minimal"', "stats": "input_tokens=0"}}), ""),
            (1, json.dumps({"num_turns": 0, "usage": {"input_tokens": "0"}, "error": 'unknown agent "qr-minimal"'}), ""),
            (1, json.dumps({"num_turns": 0, "usage": {"input_tokens": "NaN"}, "error": 'unknown agent "qr-minimal"'}), ""),
            (1, json.dumps({"num_turns": 0, "usage": {"input_tokens": "inf"}, "error": 'unknown agent "qr-minimal"'}), ""),
        ):
            self.assertEqual(_run_wake(resp), 2, resp)

    def test_p3_01_email_and_custom_label_skip_provider_prefix_inference(self):
        import re as _re
        import shutil as _shutil

        sh_path = ROOT / "deploy" / "quota-refresh.sh"
        ps_path = ROOT / "deploy" / "quota-refresh.ps1"
        sh_txt = sh_path.read_text(encoding="utf-8")
        ps_txt = ps_path.read_text(encoding="utf-8")
        m_fn = _re.search(r"infer_provider_from_account\(\)\s*\{.*?\n\}", sh_txt, _re.S)
        self.assertIsNotNone(m_fn)
        self.assertIn("infer_provider_from_account", sh_txt.split("sync-local|import-auth", 1)[1].split("mode=\"sync\"", 1)[0])
        self.assertIn("infer_provider_from_account", sh_txt.split("mode=\"sync\"", 1)[1].split("mode=\"import\"", 1)[0])
        infer_cases = [
            ("codex", "codex"), ("claude", "claude"), ("antigravity", "antigravity"), ("Claude", "claude"),
            ("codex_9aad49", "codex"), ("codex_9aad49e8b1381725", "codex"), ("claude_pending_1234abcd", "claude"),
            ("antigravity_pending_1a2b", "antigravity"),
            ("codex_u@example.com", ""), ("codex_deadbeef@example.com", ""), ("claude_u@example.com", ""),
            ("antigravity_u@example.com", ""), ("claude-lab", ""), ("codex-work", ""), ("claude_notes", ""),
            ("codex_12345", ""), ("claude_pending_", ""), ("", ""),
        ]
        if _shutil.which("sh"):
            with tempfile.TemporaryDirectory() as tmp:
                env = {k: v for k, v in os.environ.items() if not k.startswith("QR_")}
                env.update(HOME=tmp, XDG_CONFIG_HOME=tmp, QR_REMOTE_SERVER="test.invalid")
                probe_sh = "set -eu\n" + m_fn.group(0) + "\n" + "\n".join(
                    f'got=$(infer_provider_from_account "{inp}")\nprintf "%s=%s\\n" "{inp}" "$got"' for inp, _ in infer_cases
                )
                ri = subprocess.run(["sh", "-c", probe_sh], capture_output=True, text=True, env=env)
                self.assertEqual(ri.returncode, 0, ri.stderr)
                self.assertEqual(ri.stdout.splitlines(), [f"{inp}={exp}" for inp, exp in infer_cases])
                for acct in ("codex_u@example.com", "claude_u@example.com", "antigravity_u@example.com", "claude-lab", "codex-work", "codex_12345"):
                    r = subprocess.run(
                        ["sh", str(sh_path), "sync-local", "--server", "test.invalid", "--account", acct],
                        capture_output=True, text=True, env=env,
                    )
                    self.assertNotEqual(r.returncode, 0, acct)
                    self.assertIn("--provider", r.stderr, (acct, r.stderr))
        if _shutil.which("pwsh"):
            with tempfile.TemporaryDirectory() as tmp:
                env = {k: v for k, v in os.environ.items() if not k.startswith("QR_")}
                env.update(USERPROFILE=tmp, LOCALAPPDATA=tmp)
                ps_fn = ps_txt[ps_txt.index("function Get-ProviderFromAccountId"):ps_txt.index("function Get-CredentialVendors")]
                ps_check = ps_fn + "\n" + "\n".join(
                    f'"{inp}=$(Get-ProviderFromAccountId \'{inp}\')"' for inp, _ in infer_cases
                )
                ri = subprocess.run(["pwsh", "-NoProfile", "-Command", ps_check], capture_output=True, text=True, env=env)
                self.assertEqual(ri.returncode, 0, ri.stderr)
                self.assertEqual(ri.stdout.splitlines(), [f"{inp}={exp}" for inp, exp in infer_cases])
                for acct in ("codex_u@example.com", "claude_u@example.com", "antigravity_u@example.com", "claude-lab", "codex-work"):
                    r = subprocess.run(
                        ["pwsh", "-NoProfile", "-File", str(ps_path), "sync-local", "-Server", "test.invalid", "-Account", acct],
                        capture_output=True, text=True, env=env,
                    )
                    self.assertNotEqual(r.returncode, 0, acct)
                    self.assertIn("-Provider", r.stderr + r.stdout, (acct, r.stderr, r.stdout))


if __name__ == "__main__":
    unittest.main()
