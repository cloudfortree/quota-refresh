"""Tests for error taxonomy, anti-retry circuit breaking, Recycle Bin, and confirmation modals."""
import io
import json
import re
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager
from urllib.parse import urlencode
from unittest import mock

from test_engine_and_providers import FakeCursor, _ensure_psycopg_stub

_ensure_psycopg_stub()

from quota_refresh import auth, claude, console, console_pages, db as db_mod, engine, errors, profiles, providers  # noqa: E402
from quota_refresh.console_ui import ViewContext, reset_context, set_context  # noqa: E402
from quota_refresh.quota import AccountUnavailable, IdentityChanged, LoginRequired, ProviderError  # noqa: E402

NOW = 1_796_500_000


class LifecycleDB:
    """In-memory DB double supporting accounts, actions, console settings, and Recycle Bin transitions."""

    def __init__(self, accounts=(), actions=()):
        self.accounts = {a["name"]: dict(a) for a in accounts}
        self.actions = {a["id"]: dict(a) for a in actions}
        self.settings = {}
        self.removed = []
        self.notified = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    @contextmanager
    def transaction(self):
        yield

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        args = tuple(getattr(a, "obj", a) for a in args)
        if "pg_advisory_" in s or s == "NOTIFY quota_refresh_wakeup":
            if s == "NOTIFY quota_refresh_wakeup":
                self.notified += 1
            return FakeCursor([{"ok": True}])
        if "INSERT INTO console_settings" in s:
            self.settings[args[0]] = args[1]
            return FakeCursor([])
        if "FROM console_settings" in s:
            return FakeCursor([{"key": k, "value": v} for k, v in self.settings.items()])
        if "FROM accounts a LEFT JOIN snapshots" in s:
            rows = [dict(a, snap=a.get("snap") or {}) for a in sorted(self.accounts.values(), key=lambda r: (r["provider"], r["name"]))]
            return FakeCursor(rows)
        if s.startswith("SELECT name FROM accounts WHERE trashed_at IS NOT NULL"):
            return FakeCursor([{"name": a["name"]} for a in sorted(self.accounts.values(), key=lambda r: r["name"]) if a.get("trashed_at")])
        if s.startswith("SELECT name FROM accounts WHERE status='unavailable' AND trashed_at IS NULL"):
            return FakeCursor([
                {"name": a["name"]} for a in sorted(self.accounts.values(), key=lambda r: r["name"])
                if a.get("status") == "unavailable" and not a.get("trashed_at")
            ])
        if s.startswith("SELECT * FROM accounts WHERE name=%s") or s.startswith("SELECT name FROM accounts WHERE name=%s") or s.startswith("SELECT name, provider, runner FROM accounts WHERE name=%s") or s.startswith("SELECT name, provider, runner, trashed_at FROM accounts WHERE name=%s"):
            acct = self.accounts.get(args[0])
            return FakeCursor([dict(acct)] if acct else [])
        if s.startswith("SELECT 1 AS ok FROM accounts WHERE name=%s"):
            return FakeCursor([{"ok": 1}] if args[0] in self.accounts else [])
        if s.startswith("SELECT data FROM snapshots WHERE id=%s"):
            for acct in self.accounts.values():
                if acct.get("last_snapshot") == args[0] and acct.get("snap"):
                    return FakeCursor([{"data": acct["snap"]}])
            return FakeCursor([])
        if s.startswith("SELECT * FROM actions WHERE account=%s ORDER BY id DESC"):
            acct_name = args[0]
            rows = [dict(x) for x in sorted(self.actions.values(), key=lambda r: r["id"], reverse=True) if x["account"] == acct_name]
            return FakeCursor(rows)
        if "UPDATE actions SET state='closed'" in s and "WHERE account=%s" in s:
            if "kind='wake' AND state='pending'" in s:
                acct_name = args[0]
                closed = []
                for act in self.actions.values():
                    if act["account"] == acct_name and act["kind"] == "wake" and act["state"] == "pending":
                        act["state"] = "closed"
                        act["outcome"] = act.get("outcome") or "auth_required"
                        closed.append({"id": act["id"]})
                return FakeCursor(closed)
            if len(args) == 2:
                outcome, acct_name = args
            else:
                acct_name = args[0]
                outcome = "account_trashed" if "account_trashed" in s else "account_unavailable"
            closed = []
            for act in self.actions.values():
                if act["account"] == acct_name and act["state"] in ("pending", "dispatching", "observe", "verify"):
                    act["state"] = "closed"
                    act["outcome"] = act.get("outcome") or outcome
                    closed.append({"id": act["id"]})
            return FakeCursor(closed)
        if s.startswith("SELECT MIN(expires) AS expiry FROM actions"):
            acct_name, gen, at = args
            exps = [
                act["expires"] for act in self.actions.values()
                if act["account"] == acct_name and act.get("generation") == gen
                and act["kind"] == "redeem" and act["state"] in ("pending", "dispatching")
                and act.get("expires") and act["expires"] > at
            ]
            return FakeCursor([{"expiry": min(exps) if exps else None}])
        if s.startswith("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s"):
            self.accounts[args[1]].update(check_only=False, due_at=args[0])
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET status=%s,error=%s,failures=failures+1"):
            status, err_txt, retry_at, name = args
            acct = self.accounts[name]
            acct["status"] = status
            acct["error"] = err_txt
            acct["failures"] = int(acct.get("failures") or 0) + 1
            acct["check_only"] = False
            if "due_at=%s WHERE" in s or acct.get("due_at") != 0:
                acct["due_at"] = retry_at
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET enabled=FALSE, trashed_at=%s, trash_reason=%s"):
            ts, reason, due, name = args
            self.accounts[name].update(enabled=False, trashed_at=ts, trash_reason=reason, probe_priority=None, check_only=False, due_at=due)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET enabled=FALSE, probe_priority=NULL"):
            due, name = args
            self.accounts[name].update(enabled=False, probe_priority=None, check_only=False, due_at=due)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET trashed_at=NULL, trash_reason='', enabled=TRUE"):
            next_status, name = args
            self.accounts[name].update(trashed_at=None, trash_reason="", enabled=True, status=next_status, failures=0, check_only=True, due_at=0)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET trashed_at=NULL, trash_reason='', enabled=FALSE"):
            due, name = args
            self.accounts[name].update(trashed_at=None, trash_reason="", enabled=False, check_only=False, due_at=due)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET status='retry', failures=0, due_at=0 WHERE name=%s"):
            self.accounts[args[0]].update(status="retry", failures=0, due_at=0)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET due_at=0 WHERE name=%s"):
            self.accounts[args[0]]["due_at"] = 0
            return FakeCursor([])
        if s.startswith("DELETE FROM accounts WHERE name=%s"):
            self.removed.append(args[0])
            self.accounts.pop(args[0], None)
            return FakeCursor([])
        return FakeCursor([])


def _acct(name, provider="codex", *, email="u@example.com", plan="team", workspace="WorkspaceAlpha", status="ready",
          enabled=True, error=None, failures=0, due_at=NOW + 300, trashed_at=None, trash_reason=""):
    snap = {
        "email": email,
        "plan": plan,
        "workspace_name": workspace,
        "allowed": True,
        "groups": {
            "codex": {
                "windows": {
                    "primary": {"label": "300 min", "minutes": 300, "remaining": 0.8, "unit": "fraction", "reset": NOW + 3600, "disabled": False},
                    "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 0.9, "unit": "fraction", "reset": NOW + 86400, "disabled": False},
                },
                "blocked": False,
                "blocked_until": None,
                "model": "gpt-6-luna",
            }
        },
        "cards": [],
        "card_count": 0,
        "card_details": True,
        "models": [{"id": "gpt-6-luna", "name": "GPT-6 Luna", "efforts": ["low", "medium"]}],
    }
    return {
        "name": name,
        "provider": provider,
        "runner": profiles.RUNNER,
        "label": "",
        "enabled": enabled,
        "wake": True,
        "redeem": provider in ("codex", "claude"),
        "smart_redeem": False,
        "poll_seconds": 600,
        "min_poll_seconds": 60,
        "accel_ratio": 0.25,
        "lead_seconds": 300,
        "targets": None,
        "window_modes": None,
        "identity": {"user": email, "workspace": workspace or ""},
        "generation": "gen-1",
        "last_snapshot": 1,
        "last_seen": NOW - 120,
        "due_at": due_at,
        "status": status,
        "error": error,
        "failures": failures,
        "trashed_at": trashed_at,
        "trash_reason": trash_reason,
        "snap": snap,
    }


class ErrorTaxonomyTests(unittest.TestCase):
    def test_codex_deactivated_workspace_is_never_misclassified_as_rate_limit(self):
        raw_rpc_error = {
            "code": -32603,
            "message": (
                "failed to fetch codex rate limits: GET https://chatgpt.com/backend-api/wham/usage failed: "
                "402 Payment Required; content-type=text/plain; body={\n"
                '  "error": {\n    "message": "Payment Required",\n    "type": null,\n'
                '    "code": "deactivated_workspace",\n    "param": null\n  },\n  "status": 402\n}'
            ),
        }
        exc = providers.classify(raw_rpc_error, "account/rateLimits/read")
        self.assertIsInstance(exc, AccountUnavailable)
        self.assertEqual(exc.category, "workspace_deactivated")
        self.assertEqual(exc.http_status, 402)
        self.assertEqual(exc.error_code, "deactivated_workspace")
        self.assertIn("[HTTP 402 · deactivated_workspace]", str(exc))

        desc = errors.describe_error(str(exc), account_status="unavailable")
        self.assertEqual(desc["category"], "workspace_deactivated")
        self.assertFalse(desc["retryable"])
        self.assertIn("工作区已停用", desc["title"])

    def test_all_analogous_unavailability_and_transient_categories(self):
        cases = [
            ("GET /usage failed: 402 Payment Required; {\"code\":\"subscription_expired\"}", "subscription_expired", AccountUnavailable, False),
            ("{\"error\":{\"code\":\"seat_revoked\",\"message\":\"You were removed from the workspace\"}}", "member_removed", AccountUnavailable, False),
            ("{\"error\":{\"code\":\"account_deactivated\",\"message\":\"Account has been suspended\"}}", "account_suspended", AccountUnavailable, False),
            ("HTTP 403 {\"error\":{\"code\":\"permission_denied\",\"message\":\"Consumer account sign-in is disabled by administrator policy\"}}", "access_forbidden", AccountUnavailable, False),
            ("Claude: setup-token lacks user:profile scope", "unsupported_credential", AccountUnavailable, False),
            ("HTTP 401 {\"error\":\"invalid_grant\"}", "auth_expired", LoginRequired, False),
            ("model gpt-old does not exist", "invalid_model", ProviderError, False),
            ("failed to fetch codex rate limits: HTTP 429 Too Many Requests", "rate_limited", ProviderError, True),
            ("failed to fetch codex rate limits: HTTP 503 Service Unavailable", "upstream_transient", ProviderError, True),
        ]
        for raw, expected_cat, expected_cls, retryable in cases:
            with self.subTest(expected_cat=expected_cat):
                exc = providers.classify(raw, "op")
                self.assertIsInstance(exc, expected_cls)
                if expected_cls is ProviderError:
                    self.assertNotIsInstance(exc, (AccountUnavailable, LoginRequired))
                self.assertEqual(exc.category, expected_cat)
                desc = errors.describe_error(str(exc))
                self.assertEqual(desc["category"], expected_cat)
                self.assertEqual(desc["retryable"], retryable)

    def test_claude_http_distinguishes_terminal_402_403_from_refreshable_auth_and_429(self):
        def make_http_err(code, payload, headers=None):
            body = io.BytesIO(json.dumps(payload).encode("utf-8"))
            return urllib.error.HTTPError("https://api.anthropic.com/api/oauth/usage", code, "err", headers or {}, body)

        with mock.patch("urllib.request.OpenerDirector.open", side_effect=make_http_err(402, {"error": {"code": "subscription_expired"}})):
            with self.assertRaises(AccountUnavailable) as cm:
                claude._http("GET", "https://api.anthropic.com/api/oauth/usage", token="t")
            self.assertEqual(cm.exception.category, "subscription_expired")

        with mock.patch("urllib.request.OpenerDirector.open", side_effect=make_http_err(403, {"error": {"code": "workspace_deactivated"}})):
            with self.assertRaises(AccountUnavailable) as cm:
                claude._http("GET", "https://api.anthropic.com/api/oauth/usage", token="t")
            self.assertEqual(cm.exception.category, "workspace_deactivated")

        # Plain 403 tries one token refresh via _api(), then escalates to AccountUnavailable (access_forbidden) if still 403.
        client = claude.Claude(mock.Mock(home=profiles.STATE))
        with mock.patch.object(client, "_token", side_effect=["tok1", "tok2"]) as tok_mock, \
                mock.patch("urllib.request.OpenerDirector.open", side_effect=[make_http_err(403, {}), make_http_err(403, {})]):
            with self.assertRaises(AccountUnavailable) as cm:
                client._api("GET", "/api/oauth/usage")
            self.assertEqual(tok_mock.call_count, 2)
            self.assertEqual(cm.exception.category, "access_forbidden")


class EngineStopRetryAndTrashTests(unittest.TestCase):
    def test_terminal_and_auth_errors_stop_retries_and_close_actions_immediately(self):
        acct = _acct("codex_team1")
        actions = [
            {"id": 1, "account": "codex_team1", "generation": "gen-1", "kind": "wake", "state": "pending", "outcome": None},
            {"id": 2, "account": "codex_team1", "generation": "gen-1", "kind": "redeem", "state": "pending", "outcome": None, "expires": NOW + 600},
        ]
        db = LifecycleDB([acct], actions)
        unavail = providers.classify('402 Payment Required {"code":"deactivated_workspace"}', "account/rateLimits/read")
        engine.failure(db, acct, unavail, NOW)
        updated = db.accounts["codex_team1"]
        self.assertEqual(updated["status"], "unavailable")
        self.assertEqual(updated["due_at"], errors.STOPPED_DUE_AT)
        self.assertEqual(db.actions[1]["state"], "closed")
        self.assertEqual(db.actions[2]["state"], "closed")
        self.assertEqual(db.actions[1]["outcome"], "account_unavailable")

        # LoginRequired also stops 5-minute endless retries while preserving redeem tracking across reauth.
        acct2 = _acct("codex_auth1")
        actions2 = [
            {"id": 3, "account": "codex_auth1", "generation": "gen-1", "kind": "wake", "state": "pending", "outcome": None},
            {"id": 4, "account": "codex_auth1", "generation": "gen-1", "kind": "redeem", "state": "pending", "outcome": None, "expires": NOW + 600},
        ]
        db2 = LifecycleDB([acct2], actions2)
        engine.failure(db2, acct2, LoginRequired("ChatGPT subscription login required"), NOW)
        self.assertEqual(db2.accounts["codex_auth1"]["status"], "needs_login")
        self.assertEqual(db2.accounts["codex_auth1"]["due_at"], errors.STOPPED_DUE_AT)
        self.assertEqual(db2.actions[3]["state"], "closed")
        self.assertEqual(db2.actions[4]["state"], "pending")

    def test_consecutive_transient_failures_trip_circuit_breaker(self):
        acct = _acct("codex_flaky", failures=2)
        db = LifecycleDB([acct], [{"id": 10, "account": "codex_flaky", "generation": "gen-1", "kind": "wake", "state": "pending", "outcome": None}])
        engine.failure(db, dict(db.accounts["codex_flaky"]), ProviderError("network timeout"), NOW, max_failures=4)
        self.assertEqual(db.accounts["codex_flaky"]["status"], "retry")
        self.assertLess(db.accounts["codex_flaky"]["due_at"], NOW + 600)

        engine.failure(db, dict(db.accounts["codex_flaky"]), ProviderError("network timeout"), NOW, max_failures=4)
        self.assertEqual(db.accounts["codex_flaky"]["status"], "unavailable")
        self.assertEqual(db.accounts["codex_flaky"]["due_at"], errors.STOPPED_DUE_AT)
        self.assertIn("[circuit_breaker]", db.accounts["codex_flaky"]["error"])
        self.assertEqual(db.actions[10]["state"], "closed")

    def test_trash_restore_empty_and_active_disambiguation(self):
        codex_dead = _acct(
            "codex_1111aaaa2222bbbb", provider="codex", email="member-one@example.com", plan="team",
            status="unavailable", error="account/rateLimits/read: workspace deactivated [HTTP 402 · deactivated_workspace]",
        )
        agy_healthy = _acct(
            "antigravity_3333cccc4444dddd", provider="antigravity", email="member-one@example.com", plan="pro", workspace=None,
        )
        db = LifecycleDB(
            [codex_dead, agy_healthy],
            [{"id": 1, "account": "codex_1111aaaa2222bbbb", "generation": "gen-1", "kind": "wake", "state": "pending", "outcome": None}],
        )
        with mock.patch.object(db_mod, "now", return_value=NOW):
            res = db_mod.trash_account(db, "codex_1111aaaa2222bbbb")
        self.assertEqual(res["closed_actions"], 1)
        self.assertIn("工作区已停用", res["trash_reason"])
        self.assertFalse(db.accounts["codex_1111aaaa2222bbbb"]["enabled"])
        self.assertEqual(db.accounts["codex_1111aaaa2222bbbb"]["due_at"], errors.STOPPED_DUE_AT)
        self.assertEqual(db.actions[1]["state"], "closed")
        self.assertEqual(db.actions[1]["outcome"], "account_trashed")

        # Default resolution picks the active sibling while exact ID still finds the trashed one,
        # and destructive resolution (prefer_active=False) refuses to auto-pick the active sibling!
        self.assertEqual(db_mod.resolve_account(db, "member-one")["name"], "antigravity_3333cccc4444dddd")
        self.assertEqual(db_mod.resolve_account(db, "codex_1111aaaa2222bbbb")["name"], "codex_1111aaaa2222bbbb")
        with self.assertRaises(ValueError):
            db_mod.resolve_account(db, "member-one", prefer_active=False)

        db_mod.restore_account(db, "codex_1111aaaa2222bbbb", enable=False)
        self.assertIsNone(db.accounts["codex_1111aaaa2222bbbb"]["trashed_at"])
        self.assertFalse(db.accounts["codex_1111aaaa2222bbbb"]["enabled"])

        db_mod.restore_account(db, "codex_1111aaaa2222bbbb", enable=True)
        self.assertTrue(db.accounts["codex_1111aaaa2222bbbb"]["enabled"])
        self.assertTrue(db.accounts["codex_1111aaaa2222bbbb"]["check_only"])
        self.assertEqual(db.accounts["codex_1111aaaa2222bbbb"]["status"], "retry")
        self.assertEqual(db.accounts["codex_1111aaaa2222bbbb"]["due_at"], 0)

        with mock.patch.object(db_mod, "now", return_value=NOW):
            db_mod.trash_account(db, "codex_1111aaaa2222bbbb", reason="工作区停用")
        with mock.patch("quota_refresh.login.purge_account_credentials") as purge:
            removed_n = db_mod.empty_trash(db)
        self.assertEqual(removed_n, 1)
        purge.assert_called_once_with("codex_1111aaaa2222bbbb", "codex")
        self.assertNotIn("codex_1111aaaa2222bbbb", db.accounts)
        self.assertIn("antigravity_3333cccc4444dddd", db.accounts)


class ConsoleRecycleBinAndConfirmModalTests(unittest.TestCase):
    def setUp(self):
        self.accounts = [
            _acct("codex_5555eeee6666ffff", email="member-two@example.com", plan="team",
                  status="unavailable", failures=3, due_at=errors.STOPPED_DUE_AT,
                  error="account/rateLimits/read: workspace deactivated [HTTP 402 · deactivated_workspace]"),
            _acct("codex_1111aaaa2222bbbb", email="member-one@example.com", plan="team",
                  status="unavailable", enabled=False, failures=2, due_at=errors.STOPPED_DUE_AT,
                  trashed_at=NOW - 60, trash_reason="工作区已停用 / 解散 (HTTP 402 · deactivated_workspace)",
                  error="account/rateLimits/read: workspace deactivated [HTTP 402 · deactivated_workspace]"),
            _acct("antigravity_3333cccc4444dddd", provider="antigravity", email="member-one@example.com", plan="pro", workspace=None),
        ]
        self.db = LifecycleDB(self.accounts, [
            {"id": 1, "account": "codex_5555eeee6666ffff", "generation": "gen-1", "kind": "wake", "target": "codex",
             "state": "pending", "outcome": None, "created_at": NOW - 30, "attempted_at": None, "context": {}, "evidence": {}},
        ])
        self.backend = auth.FullAuthBackend(0)
        self.server, self.devices = console.build_http_server(0, auth_backend=self.backend)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 3)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        patcher = mock.patch.object(console, "connect", return_value=self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        now_patch = mock.patch.object(console, "now", return_value=NOW)
        now_patch.start()
        self.addCleanup(now_patch.stop)

    def _request(self, method, path, role="admin", data=None):
        session, csrf = self.backend.session_store.create_session(role, role)
        headers = {"Cookie": f"qr_full_0={session}", "Origin": self.origin}
        payload = None
        if method == "POST":
            merged = dict(data or {})
            merged.setdefault("csrf", csrf)
            payload = urlencode(merged, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(self.origin + path, data=payload, method=method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=5)

    def test_pages_render_error_banners_trash_and_popover_modals_without_script(self):
        dash = self._request("GET", "/").read().decode("utf-8")
        self.assertIn("工作区已停用 / 解散", dash)
        self.assertIn("HTTP 402 · deactivated_workspace", dash)
        self.assertIn("已停止自动重试", dash)
        self.assertIn("一键移入回收站（1）", dash)
        self.assertIn("回收站（1）", dash)
        self.assertIn('popover="auto"', dash)
        self.assertNotIn("member-one@example.com · TEAM", dash)  # Trashed account hidden from active overview
        self.assertIn("member-one@example.com · PRO", dash)      # Healthy Antigravity account shown
        self.assertNotIn("3000-", dash)
        self.assertNotIn("<script", dash)

        accts = self._request("GET", "/accounts?err_cat=workspace_deactivated").read().decode("utf-8")
        self.assertIn("member-two@example.com", accts)
        self.assertNotIn("member-one@example.com · PRO", accts)
        self.assertIn("续订与采集错误原因 / 错误码分类说明", accts)
        self.assertNotIn("<script", accts)

        trash = self._request("GET", "/trash").read().decode("utf-8")
        self.assertIn("member-one@example.com · TEAM", trash)
        self.assertIn("清空回收站（1）", trash)
        self.assertIn("恢复（保持暂停）", trash)
        self.assertIn("彻底删除", trash)
        self.assertIn('popover="auto"', trash)
        self.assertNotIn("<script", trash)

        detail = self._request("GET", "/account?name=codex_5555eeee6666ffff").read().decode("utf-8")
        self.assertIn("已停止重试", detail)
        self.assertIn("停止全部任务并暂停", detail)
        self.assertIn("彻底删除账号", detail)
        self.assertNotIn("<script", detail)

    def test_post_confirm_requirement_role_boundaries_and_lifecycle_routes(self):
        # Missing confirm=on is rejected with 400.
        for path in ("/trash-account", "/restore-account", "/stop-tasks", "/trash-unavailable", "/trash-empty"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._request("POST", path, role="admin", data={"name": "codex_5555eeee6666ffff"})
            self.assertEqual(cm.exception.code, 400, path)
            cm.exception.close()

        # Operator can move unavailable accounts to Recycle Bin and restore them, but cannot permanently wipe credentials.
        resp = self._request("POST", "/trash-account", role="operator",
                             data={"name": "codex_5555eeee6666ffff", "confirm": "on", "reason": "WorkspaceAlpha 工作区已停用"})
        self.assertIn("已停止对应账号的全部任务并移入回收站", resp.read().decode("utf-8"))
        self.assertIsNotNone(self.db.accounts["codex_5555eeee6666ffff"]["trashed_at"])
        self.assertEqual(self.db.actions[1]["state"], "closed")

        for admin_only in ("/remove-account", "/trash-empty"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._request("POST", admin_only, role="operator", data={"name": "codex_5555eeee6666ffff", "confirm": "on"})
            self.assertEqual(cm.exception.code, 403, admin_only)
            cm.exception.close()

        # Admin empties Recycle Bin cleanly.
        with mock.patch("quota_refresh.login.purge_account_credentials"):
            emptied = self._request("POST", "/trash-empty", role="admin", data={"confirm": "on"}).read().decode("utf-8")
        self.assertIn("已清空回收站，共彻底删除 2 个账号", emptied)
        self.assertEqual(list(self.db.accounts), ["antigravity_3333cccc4444dddd"])


if __name__ == "__main__":
    unittest.main()
