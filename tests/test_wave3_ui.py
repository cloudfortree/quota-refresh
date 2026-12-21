"""Wave 3 tests: UI polish, redeem confirmation modals, unified error pages, onboarding checklist & gzip transport."""
import copy
import gzip
import json
import logging
import os
from contextlib import ExitStack, nullcontext
import pathlib
import re
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from unittest import mock
from urllib.parse import urlencode

try:
    from tests.test_engine_and_providers import _ensure_psycopg_stub
except ImportError:  # pragma: no cover - direct discovery from tests/
    from test_engine_and_providers import _ensure_psycopg_stub

_ensure_psycopg_stub()

from quota_refresh import (  # noqa: E402
    auth,
    claude,
    console,
    console_pages,
    console_probes,
    console_ui,
    profiles,
    settings,
)
from quota_refresh.console_ui import ViewContext, reset_context, set_context

AT = 1_770_000_000


def _srgb_to_lin(channel):
    c = channel / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _rel_luminance(hex_color):
    h = hex_color.strip().lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return 0.2126 * _srgb_to_lin(r) + 0.7152 * _srgb_to_lin(g) + 0.0722 * _srgb_to_lin(b)


def _wcag_contrast(hex_a, hex_b):
    l1, l2 = sorted((_rel_luminance(hex_a), _rel_luminance(hex_b)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def _parse_css_vars(block):
    return {m.group(1): m.group(2).strip() for m in re.finditer(r"--([a-z0-9-]+)\s*:\s*([^;]+);", block)}


def _codex_snap(email="user01@example.com", *, rem5h=0.45, remw=0.10, cards=(), plan="plus", ws="Workspace-A"):
    return {
        "email": email,
        "plan": plan,
        "workspace_name": ws,
        "groups": {
            "Codex": {
                "windows": {
                    "primary": {"label": "300 min", "minutes": 300, "remaining": rem5h, "unit": "fraction", "reset": AT + 3600, "disabled": False},
                    "secondary": {"label": "10080 min", "minutes": 10080, "remaining": remw, "unit": "fraction", "reset": AT + 3 * 86400, "disabled": False},
                }
            }
        },
        "cards": list(cards),
        "card_count": sum(1 for c in cards if c.get("status") == "available"),
        "models": [],
    }


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _claude_snap(email="user02@example.com", *, rem5h=0.20, remw=0.0, grants=(), next_id=None, plan="max_20x"):
    usage = {
        "five_hour": {"utilization": round((1 - rem5h) * 100), "resets_at": _iso(AT + 3600)},
        "seven_day": {"utilization": round((1 - remw) * 100), "resets_at": _iso(AT + 5 * 86400)},
        "cedar_ember": {
            "eligible": True,
            "ineligible_reason": None,
            "at_limit": remw == 0.0,
            "exhausted": ["seven_day"] if remw == 0.0 else [],
            "next_grant_id": next_id,
            "weekly_resets_at": _iso(AT + 5 * 86400),
            "grants": list(grants),
        },
    }
    profile = {
        "account": {"uuid": "acc-synthetic-01", "email": email, "has_claude_max": True},
        "organization": {
            "uuid": "org-synthetic-01",
            "name": "Workspace-B",
            "organization_type": "claude_max",
            "rate_limit_tier": "default_claude_max_20x" if plan == "max_20x" else "default_claude_pro",
        },
    }
    return claude.claude_snapshot(usage, profile)


def _acct(name, provider="codex", *, status="ready", enabled=True, snap_id=None, error=None, runner=None):
    return {
        "name": name,
        "provider": provider,
        "runner": runner or profiles.RUNNER,
        "label": "",
        "enabled": enabled,
        "wake": True,
        "redeem": True,
        "smart_redeem": False,
        "poll_seconds": 600,
        "min_poll_seconds": 60,
        "accel_ratio": 0.25,
        "lead_seconds": 300,
        "targets": None,
        "window_modes": {},
        "identity": {},
        "last_snapshot": snap_id,
        "last_seen": AT - 60,
        "due_at": AT + 300,
        "status": status,
        "error": error,
        "trashed_at": None,
        "failures": 0,
    }


class _Cursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeDB:
    def __init__(self, accounts=(), snapshots=None, *, runners=(), admin_users=(), audits=(), settings_map=None):
        self.accounts = [dict(a) for a in accounts]
        self.snapshots = dict(snapshots or {})
        self.runners = [dict(r) for r in runners]
        self.admin_users = [dict(u) for u in admin_users]
        self.audits = [dict(ev) for ev in audits]
        self.settings = dict(settings_map or {})
        self.probes = [
            {"provider": "codex", "enabled": True, "probe_seconds": 600, "min_poll_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": AT - 120, "state": {}},
        ]
        self.snapshot_history = {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def transaction(self):
        return nullcontext()

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        if s.startswith("SELECT 1 FROM accounts"):
            return _Cursor([{"?column?": 1}])
        if s.startswith("SELECT a.name, a.provider, a.window_modes, a.trashed_at, s.data AS snap FROM accounts a"):
            return _Cursor(self.accounts)
        if s.startswith("SELECT a.*, s.data AS snap FROM accounts a"):
            rows = [dict(a, snap=self.snapshots.get(a.get("last_snapshot"), {})) for a in self.accounts]
            return _Cursor(rows)
        if s.startswith("SELECT 1 AS ok FROM accounts WHERE name=%s"):
            hit = [a for a in self.accounts if a["name"] == args[0]]
            return _Cursor([{"ok": 1}] if hit else [])
        if s.startswith("SELECT * FROM accounts WHERE name=%s"):
            hit = [dict(a) for a in self.accounts if a["name"] == args[0]]
            return _Cursor(hit)
        if s.startswith("SELECT data FROM snapshots WHERE id=%s"):
            snap = self.snapshots.get(args[0])
            return _Cursor([{"data": snap}] if snap is not None else [])
        if "FROM snapshots WHERE account=%s ORDER BY id DESC" in s:
            return _Cursor(self.snapshot_history.get(args[0], []))
        if "FROM probe_policies" in s:
            return _Cursor(self.probes)
        if "FROM runners" in s:
            return _Cursor(self.runners)
        if "FROM actions" in s:
            return _Cursor([])
        if "FROM global_reset_events" in s or "FROM job_runs" in s or "FROM price_catalogs" in s or "FROM probe_results" in s or "FROM account_redirects" in s:
            return _Cursor([])
        if "FROM console_settings" in s:
            return _Cursor([{"key": k, "value": v} for k, v in self.settings.items()])
        if s.startswith("INSERT INTO console_settings"):
            self.settings[args[0]] = json.loads(args[1]) if isinstance(args[1], str) else args[1]
            return _Cursor([])
        if "FROM admin_users" in s:
            return _Cursor(self.admin_users)
        if "FROM admin_sessions" in s:
            return _Cursor([])
        if "FROM auth_audit_log WHERE event<>'console_action'" in s:
            return _Cursor([dict(ev) for ev in reversed(self.audits) if ev.get("event") != "console_action"][:30])
        if "FROM auth_audit_log" in s:
            return _Cursor(list(reversed(self.audits)))
        if s.startswith("INSERT INTO auth_audit_log("):
            raw_detail = args[4].obj if hasattr(args[4], "obj") else args[4]
            detail = json.loads(raw_detail) if isinstance(raw_detail, str) else raw_detail
            self.audits.append({
                "id": len(self.audits) + 1,
                "at": args[0],
                "username": args[1],
                "event": args[2],
                "client_ip": args[3],
                "detail": detail,
            })
            return _Cursor([])
        if s.startswith("CREATE TABLE") or s.startswith("CREATE INDEX"):
            return _Cursor([])
        return _Cursor([])


class _StubDevices:
    def __init__(self, live_map=None):
        self.lock = threading.Lock()
        self.sessions = dict(live_map or {})

    def current(self, name):
        return dict(self.sessions.get(name) or {})

    def has_active(self):
        return False

    def active_waiting_groups(self):
        return []

    def close(self):
        pass


def _start_server(db, *, auth_backend=None):
    ctx_patch = mock.patch.object(console, "connect", side_effect=lambda: db)
    ctx_patch.start()
    srv, _devs = console.build_http_server(0, "127.0.0.1", auth_backend=auth_backend)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    return srv, port, th, ctx_patch


class O1RedeemConfirmModalTests(unittest.TestCase):
    def setUp(self):
        self.codex_card = {"id": "rc_codex_01", "expires": AT + 7200, "status": "available", "type": "codexRateLimits"}
        self.codex_acct = _acct("codex_1111111111111111", "codex", snap_id=1)
        self.codex_snap = _codex_snap("user01@example.com", rem5h=0.45, remw=0.10, cards=[self.codex_card])

        self.claude_grant = {
            "id": "gr_claude_01",
            "label": "Seasonal Reset",
            "type": "full",
            "usable_now": True,
            "use_requires_limit": True,
            "clears": ["five_hour", "seven_day"],
            "resets_left": 1,
            "resets_total": 1,
            "starts_at": _iso(AT - 86400),
            "ends_at": _iso(AT + 3 * 86400),
            "paused": False,
        }
        self.claude_grant_2 = {
            "id": "gr_claude_02",
            "label": "Reserve Reset",
            "type": "weekly",
            "usable_now": False,
            "unavailable_reason": "needs_limit",
            "use_requires_limit": True,
            "clears": ["seven_day"],
            "resets_left": 1,
            "resets_total": 1,
            "starts_at": _iso(AT - 86400),
            "ends_at": _iso(AT + 7 * 86400),
            "paused": False,
        }
        self.claude_acct = _acct("claude_2222222222222222", "claude", snap_id=2)
        self.claude_snap = _claude_snap(
            "user02@example.com", rem5h=0.20, remw=0.0,
            grants=[self.claude_grant, self.claude_grant_2], next_id="gr_claude_01",
        )
        self.db = _FakeDB(
            [self.codex_acct, self.claude_acct],
            {1: self.codex_snap, 2: self.claude_snap},
            runners=[{"name": profiles.RUNNER, "architecture": "x86_64", "last_seen": AT - 10}],
        )
        self.tok = set_context(ViewContext(conn={"kind": "ssh"}, settings=dict(settings.DEFAULTS)))
        self.addCleanup(reset_context, self.tok)
        p = mock.patch.object(console, "now", return_value=AT)
        p.start()
        self.addCleanup(p.stop)

    def test_all_three_redeem_entries_use_confirm_modal_with_required_details(self):
        csrf = "c" * 32
        # 1) Dashboard overview card control modal (both Codex & Claude)
        dash_html = console.dashboard(self.db, csrf, 0, devices=_StubDevices())
        self.assertRegex(dash_html, r'popovertarget="cfm-redeem-ctl-codex_1111111111111111-rc_codex_01-[0-9a-f]{12}"')
        self.assertRegex(dash_html, r'popovertarget="cfm-redeem-ctl-claude_2222222222222222-gr_claude_01-[0-9a-f]{12}"')
        for token in (
            "确认提前兑换重置卡", "rc_codex_01", "45%", "10%", "重置 5h 会话与周额度窗口",
            "确认使用限额重置", "gr_claude_01", "20%", "5h 会话、周额度",
            'name="confirm" value="on"', "btn-danger", "确认立即兑换", "确认立即使用",
        ):
            self.assertIn(token, dash_html, token)
        self.assertNotIn("<script", dash_html.lower())

        # 2) Codex account page card table entry
        codex_html = console.account_page(self.db, self.codex_acct["name"], 0, csrf, _StubDevices())
        self.assertRegex(codex_html, r'popovertarget="cfm-redeem-codex-tbl-codex_1111111111111111-rc_codex_01-[0-9a-f]{12}"')
        self.assertIn("提前兑换并刷新", codex_html)
        self.assertIn("确认提前兑换重置卡", codex_html)
        self.assertIn("rc_codex_01", codex_html)
        self.assertIn("当前 5h 剩余", codex_html)
        self.assertIn("当前周额度剩余", codex_html)
        self.assertIn("45%", codex_html)
        self.assertIn("10%", codex_html)
        self.assertIn('name="card_id" value="rc_codex_01"', codex_html)
        self.assertIn('class="btn-sm btn-danger"', codex_html)

        # 3) Claude account page grant table entry
        claude_html = console.account_page(self.db, self.claude_acct["name"], 0, csrf, _StubDevices())
        self.assertRegex(claude_html, r'popovertarget="cfm-redeem-claude-tbl-claude_2222222222222222-gr_claude_01-[0-9a-f]{12}"')
        self.assertEqual(claude_html.count("立即使用并刷新"), 1)
        self.assertIn("确认使用限额重置", claude_html)
        self.assertIn("Seasonal Reset", claude_html)
        self.assertIn("gr_claude_01", claude_html)
        self.assertIn("20%", claude_html)
        self.assertIn("0%", claude_html)
        self.assertIn('name="card_id" value="gr_claude_01"', claude_html)
        self.assertIn("确认立即使用", claude_html)

    def test_redeem_now_post_requires_confirm_flag_and_succeeds_with_confirm(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(profiles, "STATE", pathlib.Path(tmp)):
                backend = auth.build_auth_backend(0, mode="ssh")
                srv, port, th, db_patch = _start_server(self.db, auth_backend=backend)
                try:
                    origin = f"http://127.0.0.1:{port}"
                    ticket = auth.issue_ssh_ticket(key=backend.key)
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", f"/auth/ssh?ticket={ticket}", headers={"Host": f"127.0.0.1:{port}"})
                    r = conn.getresponse()
                    r.read()
                    cookie = (r.getheader("Set-Cookie") or "").split(";", 1)[0]
                    conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie})
                    r = conn.getresponse()
                    dash = r.read().decode("utf-8")
                    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', dash).group(1)

                    with mock.patch.object(console, "redeem_now") as m_redeem:
                        # Missing confirm=on -> 400 and redeem_now NOT called
                        conn.request(
                            "POST",
                            "/redeem-now",
                            urlencode({"csrf": csrf, "name": self.codex_acct["name"], "card_id": "rc_codex_01"}),
                            headers={
                                "Host": f"127.0.0.1:{port}",
                                "Origin": origin,
                                "Cookie": cookie,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                        )
                        r = conn.getresponse()
                        body = r.read().decode("utf-8")
                        self.assertEqual(r.status, 400)
                        self.assertIn("确认", body)
                        m_redeem.assert_not_called()

                        # Empty / falsy confirm values (confirm="" or confirm="0") -> MUST also reject with 400!
                        for bad_confirm in ("", "0", "false", "no"):
                            conn.request(
                                "POST",
                                "/redeem-now",
                                urlencode({"csrf": csrf, "name": self.codex_acct["name"], "card_id": "rc_codex_01", "confirm": bad_confirm}),
                                headers={
                                    "Host": f"127.0.0.1:{port}",
                                    "Origin": origin,
                                    "Cookie": cookie,
                                    "Content-Type": "application/x-www-form-urlencoded",
                                },
                            )
                            r_bad = conn.getresponse()
                            r_bad.read()
                            self.assertEqual(r_bad.status, 400, f"confirm={bad_confirm!r} must be rejected")
                        m_redeem.assert_not_called()
                        self.assertFalse(console_ui.is_confirmed({"confirm": ""}))
                        self.assertFalse(console_ui.is_confirmed({"confirm": "0"}))
                        self.assertTrue(console_ui.is_confirmed({"confirm": "on"}))

                        # With confirm=on -> 303 redirect and redeem_now called once
                        conn.request(
                            "POST",
                            "/redeem-now",
                            urlencode({
                                "csrf": csrf, "name": self.codex_acct["name"],
                                "card_id": "rc_codex_01", "confirm": "on",
                            }),
                            headers={
                                "Host": f"127.0.0.1:{port}",
                                "Origin": origin,
                                "Cookie": cookie,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                        )
                        r = conn.getresponse()
                        r.read()
                        self.assertEqual(r.status, 303)
                        self.assertIn("notice=redeemed", r.getheader("Location") or "")
                        m_redeem.assert_called_once_with(self.db, self.codex_acct["name"], "rc_codex_01")
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=2)
                    db_patch.stop()


class O2UnifiedErrorPagesTests(unittest.TestCase):
    def _login_ssh(self, port, backend):
        ticket = auth.issue_ssh_ticket(key=backend.key)
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", f"/auth/ssh?ticket={ticket}", headers={"Host": f"127.0.0.1:{port}"})
        r = conn.getresponse()
        r.read()
        cookie = (r.getheader("Set-Cookie") or "").split(";", 1)[0]
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie})
        r = conn.getresponse()
        dash = r.read().decode("utf-8")
        conn.close()
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', dash).group(1)
        return cookie, csrf

    def test_403_csrf_unauth_role_and_413_render_friendly_html(self):
        db = _FakeDB([_acct("codex_1111111111111111", snap_id=1)], {1: _codex_snap()})
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(profiles, "STATE", pathlib.Path(tmp)):
                backend = auth.build_auth_backend(0, mode="ssh")
                srv, port, th, db_patch = _start_server(db, auth_backend=backend)
                try:
                    origin = f"http://127.0.0.1:{port}"
                    cookie, _csrf = self._login_ssh(port, backend)
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)

                    # 1) Unauthenticated POST -> 403 friendly HTML with session-expired copy + SSH hint
                    conn.request(
                        "POST", "/check", urlencode({"name": "codex_1111111111111111"}),
                        headers={"Host": f"127.0.0.1:{port}", "Origin": origin, "Content-Type": "application/x-www-form-urlencoded"},
                    )
                    r = conn.getresponse(); body = r.read().decode("utf-8")
                    self.assertEqual(r.status, 403)
                    self.assertIn("会话已过期或服务已更新，请刷新页面或重新登录后重试", body)
                    self.assertIn("quota-refresh console", body)
                    self.assertIn("刷新当前页", body)
                    self.assertIn("返回上一页", body)
                    self.assertIn("返回总览", body)
                    self.assertEqual(r.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)

                    # 2) Invalid / expired CSRF on authenticated POST -> 403 friendly HTML
                    conn.request(
                        "POST", "/check", urlencode({"csrf": "0" * 32, "name": "codex_1111111111111111", "back": "/accounts"}),
                        headers={
                            "Host": f"127.0.0.1:{port}", "Origin": origin, "Cookie": cookie,
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                    )
                    r = conn.getresponse(); body = r.read().decode("utf-8")
                    self.assertEqual(r.status, 403)
                    self.assertIn("HTTP 403", body)
                    self.assertIn("会话已过期或服务已更新，请刷新页面或重新登录后重试", body)
                    self.assertIn('href="/accounts"', body)
                    self.assertIn("quota-refresh console", body)
                    self.assertNotIn("<script", body.lower())

                    # 3) Oversized body (>64 KB) -> 413 friendly HTML (not empty)
                    big_body = "a=" + ("x" * 70000)
                    conn.request(
                        "POST", "/check", big_body,
                        headers={
                            "Host": f"127.0.0.1:{port}", "Origin": origin, "Cookie": cookie,
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                    )
                    r = conn.getresponse(); body = r.read().decode("utf-8")
                    self.assertEqual(r.status, 413)
                    self.assertIn("HTTP 413", body)
                    self.assertIn("超过允许大小上限", body)
                    self.assertIn("返回总览", body)
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=2)
                    db_patch.stop()

    def test_role_denied_403_friendly_html(self):
        db = _FakeDB([_acct("codex_1111111111111111", snap_id=1)], {1: _codex_snap()})
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(profiles, "STATE", pathlib.Path(tmp)):
                backend = auth.build_auth_backend(0, mode="ssh")
                viewer = auth.AuthPrincipal(
                    subject="reader01", role="viewer", auth_mode="public",
                    csrf_token="v" * 32, scopes=auth.ROLE_SCOPES["viewer"],
                )
                srv, port, th, db_patch = _start_server(db, auth_backend=backend)
                try:
                    origin = f"http://127.0.0.1:{port}"
                    with mock.patch.object(backend, "authenticate", return_value=viewer):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        for path in ("/settings/alerts", "/check", "/import-batch"):
                            conn.request(
                                "POST", path, urlencode({"csrf": "v" * 32}),
                                headers={"Host": f"127.0.0.1:{port}", "Origin": origin, "Content-Type": "application/x-www-form-urlencoded"},
                            )
                            r = conn.getresponse(); body = r.read().decode("utf-8")
                            self.assertEqual(r.status, 403, path)
                            self.assertIn("权限不足", body, path)
                            self.assertIn("返回总览", body, path)
                        conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=2)
                    db_patch.stop()

    def test_500_fallback_hides_stack_writes_sanitized_audit_and_preserves_json_health(self):
        db = _FakeDB([_acct("codex_1111111111111111", snap_id=1)], {1: _codex_snap()})
        secret_boom = ("boom sk-ant-ort01-supersecret9876543210 /etc/shadow "
                       r"sslpassword=HIDDEN password=HIDDEN\ HIDDENtail "
                       r"/auth/callback?code=4%2FHIDDEN&state=HIDDEN {'Authorization': 'Basic HIDDEN'}")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(profiles, "STATE", pathlib.Path(tmp)):
                backend = auth.build_auth_backend(0, mode="ssh")
                srv, port, th, db_patch = _start_server(db, auth_backend=backend)
                try:
                    origin = f"http://127.0.0.1:{port}"
                    cookie, csrf = self._login_ssh(port, backend)
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)

                    # GET 500 fallback
                    with mock.patch.object(console, "dashboard", side_effect=RuntimeError(secret_boom)), \
                         mock.patch.object(logging, "error") as m_log:
                        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie})
                        r = conn.getresponse(); body = r.read().decode("utf-8")
                        self.assertEqual(r.status, 500)
                        self.assertIn("HTTP 500", body)
                        self.assertIn("服务暂时发生异常", body)
                        self.assertIn("返回总览", body)
                        self.assertNotIn("Traceback", body)
                        self.assertNotIn("RuntimeError", body)
                        self.assertNotIn("sk-ant-ort01", body)
                        self.assertNotIn("/etc/shadow", body)
                        self.assertTrue(m_log.called)
                        self.assertIn("Traceback", str(m_log.call_args))
                        self.assertNotIn("sk-ant-ort01", str(m_log.call_args))
                        self.assertNotIn("HIDDEN", str(m_log.call_args))

                    # POST 500 fallback
                    with mock.patch.object(console, "queue_manual_check", side_effect=RuntimeError(secret_boom)), \
                         mock.patch.object(logging, "error") as m_log2:
                        conn.request(
                            "POST", "/check", urlencode({"csrf": csrf, "name": "codex_1111111111111111"}),
                            headers={
                                "Host": f"127.0.0.1:{port}", "Origin": origin, "Cookie": cookie,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                        )
                        r = conn.getresponse(); body = r.read().decode("utf-8")
                        self.assertEqual(r.status, 500)
                        self.assertIn("HTTP 500", body)
                        self.assertNotIn("Traceback", body)
                        self.assertNotIn("sk-ant-ort01", body)
                        self.assertTrue(m_log2.called)
                        self.assertNotIn("HIDDEN", str(m_log2.call_args))

                    # Sanitized audit entries recorded without leaking raw exception message or secrets
                    err_audits = [ev for ev in db.audits if ev["event"] == "console_error"]
                    self.assertEqual(len(err_audits), 2)
                    for ev in err_audits:
                        self.assertEqual(ev["detail"]["status"], 500)
                        self.assertEqual(ev["detail"]["error_type"], "RuntimeError")
                        self.assertNotIn("sk-ant-ort01", json.dumps(ev["detail"]))

                    # JSON endpoint (/auth/status) keeps JSON contract even on 500 & normal 200
                    conn.request("GET", "/auth/status", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie})
                    r = conn.getresponse(); raw = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                    self.assertIn("application/json", r.getheader("Content-Type") or "")
                    self.assertIn("authenticated", json.loads(raw))

                    with mock.patch.object(backend, "handle_auth_get", side_effect=RuntimeError(secret_boom)), \
                         mock.patch.object(logging, "error"):
                        conn.request("GET", "/auth/status", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie})
                        r = conn.getresponse(); raw = r.read().decode("utf-8")
                        self.assertEqual(r.status, 500)
                        self.assertIn("application/json", r.getheader("Content-Type") or "")
                        self.assertEqual(json.loads(raw), {"error": "internal_error"})
                        self.assertNotIn("sk-ant-ort01", raw)

                    # /health keeps plain "ok"
                    conn.request("GET", "/health", headers={"Host": f"127.0.0.1:{port}"})
                    r = conn.getresponse(); raw = r.read()
                    self.assertEqual(r.status, 200)
                    self.assertEqual(raw, b"ok")
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=2)
                    db_patch.stop()

    def test_logout_expired_csrf_renders_friendly_403_in_both_ssh_and_full_modes(self):
        db = _FakeDB([_acct("codex_1111111111111111", snap_id=1)], {1: _codex_snap()})
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(profiles, "STATE", pathlib.Path(tmp)):
                # 1) SSH mode: POST /auth/logout with stale CSRF -> friendly 403 HTML with SSH hint
                ssh_backend = auth.build_auth_backend(0, mode="ssh")
                srv, port, th, db_patch = _start_server(db, auth_backend=ssh_backend)
                try:
                    origin = f"http://127.0.0.1:{port}"
                    cookie, _csrf = self._login_ssh(port, ssh_backend)
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(
                        "POST", "/auth/logout", urlencode({"csrf": "0" * 32}),
                        headers={
                            "Host": f"127.0.0.1:{port}", "Origin": origin, "Cookie": cookie,
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                    )
                    r = conn.getresponse(); body = r.read().decode("utf-8")
                    self.assertEqual(r.status, 403)
                    self.assertGreater(len(body), 100)
                    self.assertIn("HTTP 403", body)
                    self.assertIn("会话已过期或服务已更新，请刷新页面或重新登录后重试", body)
                    self.assertIn("quota-refresh console", body)
                    self.assertEqual(r.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=2)
                    db_patch.stop()

                # 2) Public/Full mode: POST /auth/logout with stale CSRF -> friendly 403 HTML without SSH hint
                cfg = auth.PublicListenerConfig(
                    port=9443, bind="127.0.0.1", allow_http=True, allow_bare_ip=True,
                )
                pub_backend = auth.build_public_backend(cfg, key="k" * 40, persistent=False)
                srv2, port2, th2, db_patch2 = _start_server(db, auth_backend=pub_backend)
                try:
                    origin2 = f"http://127.0.0.1:{port2}"
                    conn2 = HTTPConnection("127.0.0.1", port2, timeout=5)
                    conn2.request(
                        "POST", "/auth/logout", urlencode({"csrf": "0" * 32}),
                        headers={
                            "Host": f"127.0.0.1:{port2}", "Origin": origin2,
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                    )
                    r2 = conn2.getresponse(); body2 = r2.read().decode("utf-8")
                    self.assertEqual(r2.status, 403)
                    self.assertGreater(len(body2), 100)
                    self.assertIn("HTTP 403", body2)
                    self.assertIn("会话已过期或服务已更新，请刷新页面或重新登录后重试", body2)
                    self.assertNotIn("quota-refresh console", body2)
                    self.assertEqual(r2.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                    conn2.close()
                finally:
                    srv2.shutdown()
                    srv2.server_close()
                    th2.join(timeout=2)
                    db_patch2.stop()


class U1U2MobileLayoutCSSTests(unittest.TestCase):
    def test_u1_account_header_and_id_wrapping_rules(self):
        css = console_ui.STYLE
        self.assertIn(".acct-ident{flex:1 1 280px;min-width:min(100%,280px)}", css)
        self.assertIn(".acct-meta code{word-break:break-all;overflow-wrap:anywhere}", css)
        self.assertIn(".acct-card-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}", css)

    def test_u2_mobile_kpi_2x2_scroll_fade_and_decision_summary_wrap(self):
        css = console_ui.STYLE
        self.assertIn("@media(max-width:560px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.kpi{padding:10px 12px}", css)
        self.assertIn("mask-image:linear-gradient(90deg,#000 0,#000 calc(100% - 28px),transparent 100%)", css)
        self.assertIn("no-repeat local", css)
        self.assertIn("no-repeat scroll", css)
        self.assertIn("details.layer>summary{padding:11px 14px;font-weight:700;cursor:pointer;display:flex;align-items:center;flex-wrap:wrap;", css)
        self.assertIn("details.layer>summary small{flex-basis:100%;padding-left:18px;line-height:1.4}", css)


class U3OverviewAttentionLoopTests(unittest.TestCase):
    def setUp(self):
        self.accts = [
            _acct("codex_ready_01", "codex", status="ready", snap_id=1),
            _acct("codex_await_02", "codex", status="awaiting_login", snap_id=None),
            _acct("codex_reauth_03", "codex", status="needs_login", snap_id=2, error="token_expired"),
            _acct("claude_mismatch_04", "claude", status="identity_mismatch", snap_id=3, error="workspace_changed"),
            _acct("codex_unavail_05", "codex", status="unavailable", snap_id=4, error="account_deactivated"),
            _acct("agy_retry_06", "antigravity", status="retry", snap_id=5, error="HTTP 503"),
        ]
        self.snaps = {
            1: _codex_snap("user01@example.com"),
            2: _codex_snap("user03@example.com"),
            3: _claude_snap("user04@example.com"),
            4: _codex_snap("user05@example.com"),
            5: {"email": "user06@example.com", "plan": "pro", "groups": {}},
        }
        self.db = _FakeDB(self.accts, self.snaps, runners=[{"name": profiles.RUNNER, "architecture": "x86_64", "last_seen": AT - 5}])
        self.tok = set_context(ViewContext(conn={"kind": "ssh"}, settings=dict(settings.DEFAULTS)))
        self.addCleanup(reset_context, self.tok)
        p = mock.patch.object(console, "now", return_value=AT)
        p.start()
        self.addCleanup(p.stop)

    def test_attention_kpi_link_filter_banners_and_overview_priority(self):
        csrf = "c" * 32
        dash = console.dashboard(self.db, csrf, 0, devices=_StubDevices())
        # KPI has clickable attention link pointing to /accounts?status=attention with exact count (4)
        self.assertIn('href="/accounts?status=attention"', dash)
        self.assertIn("4 个需处理", dash)
        # Top banners cover BOTH needs_login/identity_mismatch (with reauth shortcut) AND unavailable
        self.assertIn("需要重新授权或确认身份", dash)
        self.assertIn("去重新授权", dash)
        self.assertIn("确认身份变更", dash)
        self.assertIn("检测到 1 个不可用账号", dash)
        # Overview card grid places attention accounts ahead of ready accounts
        grid_part = dash.split('<div class="acct-grid">', 1)[1]
        pos_reauth = grid_part.index("user03@example.com")
        pos_mismatch = grid_part.index("user04@example.com")
        pos_unavail = grid_part.index("user05@example.com")
        pos_retry = grid_part.index("user06@example.com")
        pos_ready = grid_part.index("user01@example.com")
        self.assertLess(pos_reauth, pos_ready)
        self.assertLess(pos_mismatch, pos_ready)
        self.assertLess(pos_unavail, pos_ready)
        self.assertLess(pos_retry, pos_ready)

        # /accounts?status=attention filters strictly to the 4 attention statuses
        att_html = console.accounts_page(self.db, csrf, {"status": "attention"}, devices=_StubDevices())
        self.assertIn("需处理", att_html)
        self.assertIn("筛选结果 <b>4</b> 个", att_html)
        for email in ("user03@example.com", "user04@example.com", "user05@example.com", "user06@example.com"):
            self.assertIn(email, att_html)
        self.assertNotIn("user01@example.com", att_html)
        self.assertNotIn("codex_await_02", att_html)


class U4WcagContrastTests(unittest.TestCase):
    def test_wcag_contrast_ratios_light_and_dark(self):
        light = _parse_css_vars(console_ui._LIGHT)
        dark = _parse_css_vars(console_ui._DARK)

        # Light theme badges >= 4.5:1
        self.assertGreaterEqual(_wcag_contrast(light["codex"], light["codex-bg"]), 4.5)
        self.assertGreaterEqual(_wcag_contrast(light["claude"], light["claude-bg"]), 4.5)
        self.assertGreaterEqual(_wcag_contrast(light["agy"], light["agy-bg"]), 4.5)

        # Light focus ring == --brand and >= 3.0:1 vs white panel
        self.assertEqual(light["focus"], light["brand"])
        self.assertGreaterEqual(_wcag_contrast(light["focus"], light["panel"]), 3.0)

        # Light field border --field-line >= 3.0:1 vs panel & panel-alt, and used in CSS
        self.assertGreaterEqual(_wcag_contrast(light["field-line"], light["panel"]), 3.0)
        self.assertGreaterEqual(_wcag_contrast(light["field-line"], light["panel-alt"]), 3.0)
        self.assertIn("border:1px solid var(--field-line)", console_ui.STYLE)

        # Light meter track >= 1.5:1 vs white panel
        self.assertGreaterEqual(_wcag_contrast(light["track"], light["panel"]), 1.5)

        # Dark theme high-contrast tokens zero regression
        self.assertGreaterEqual(_wcag_contrast(dark["on-brand"], dark["brand"]), 8.0)
        self.assertGreaterEqual(_wcag_contrast(dark["muted"], dark["panel"]), 7.0)
        self.assertGreaterEqual(_wcag_contrast(dark["faint"], dark["panel"]), 6.4)
        self.assertGreaterEqual(_wcag_contrast(dark["codex"], dark["codex-bg"]), 7.0)
        self.assertGreaterEqual(_wcag_contrast(dark["claude"], dark["claude-bg"]), 6.5)
        self.assertGreaterEqual(_wcag_contrast(dark["agy"], dark["agy-bg"]), 6.3)
        self.assertGreaterEqual(_wcag_contrast(dark["field-line"], dark["panel"]), 3.0)
        self.assertGreaterEqual(_wcag_contrast(dark["focus"], dark["panel"]), 8.0)


class U5PolishAccessibilityAndTerminologyTests(unittest.TestCase):
    def test_compare_icon_is_split_pane_not_empty_rects(self):
        svg = console_ui.icon("compare")
        self.assertNotIn('width="7.5"', svg)
        self.assertIn("M12 4v16", svg)
        bar = console_probes._quick_compare_bar({"pelican": 2, "candy": 1, "dubias_all": 3, "custom": 0})
        self.assertIn("M12 4v16", bar)

    def test_security_audit_logs_humanized_with_collapsible_redacted_json(self):
        audits = [
            {"at": AT - 60, "username": "ops", "event": "login_blocked_no_totp", "client_ip": "198.51.100.1", "detail": {"listener": "public"}},
            {"at": AT - 50, "username": "cli", "event": "console_key_rotated", "client_ip": "local", "detail": {"reencrypted_totp_users": 2}},
            {"at": AT - 40, "username": "ops", "event": "totp_decrypt_failed", "client_ip": "198.51.100.2", "detail": {"listener": "public"}},
            {"at": AT - 30, "username": "ops", "event": "totp_rotated", "client_ip": "127.0.0.1", "detail": {"target": "ops", "verified": True}},
            {"at": AT - 20, "username": "ops", "event": "settings_changed", "client_ip": "127.0.0.1", "detail": {"section": "alerts", "enabled": True, "channel": "webhook"}},
            {"at": AT - 10, "username": "ops", "event": "console_error", "client_ip": "127.0.0.1", "detail": {"status": 500, "method": "POST", "path": "/policy", "error_type": "RuntimeError"}},
        ]
        db = _FakeDB(audits=audits)
        tok = set_context(ViewContext(conn={"kind": "ssh"}, settings=dict(settings.DEFAULTS)))
        self.addCleanup(reset_context, tok)
        html = console_pages.security_page(db, "c" * 32)
        for phrase in (
            "公网入口拒绝登录：该账号尚未绑定离线 TOTP 双因素认证",
            "原子轮换主密钥 console.key",
            "同步重加密 2 个管理员 TOTP 密钥",
            "TOTP 密钥解密失败",
            "完成账号 ops 的两阶段 TOTP 校验绑定",
            "修改外发告警配置（状态：已启用，通道：通用 Webhook（JSON POST））",
            "处理 POST /policy 时发生服务端内部异常",
            '<details class="audit-raw"><summary>原始记录（JSON）</summary>',
        ):
            self.assertIn(phrase, html, phrase)
        # Also verify console_action & redaction directly
        act_html = console_pages.format_audit_detail_html(
            "console_action",
            {"action": "/policy", "title": "修改调度策略", "name": "codex_1111111111111111", "note": "sk-ant-ort01-secret1234567890"},
        )
        self.assertIn("修改调度策略", act_html)
        self.assertNotIn("sk-ant-ort01-secret1234567890", act_html)

    def test_sparkline_and_history_distinguish_5h_solid_vs_weekly_dashed(self):
        # Backwards-compatible 2-tuple still works
        legacy = console_ui.sparkline([("--brand", [(1, 0.2), (2, 0.8)])])
        self.assertIn("<polyline", legacy)
        self.assertNotIn("stroke-dasharray:6", legacy)

        # Account history separates 5h (solid --brand) vs weekly (dashed --warn)
        db = _FakeDB()
        db.snapshot_history["codex_1111111111111111"] = [
            {"id": 2, "at": AT, "reason": "poll", "groups": _codex_snap(rem5h=0.5, remw=0.8)["groups"]},
            {"id": 1, "at": AT - 600, "reason": "poll", "groups": _codex_snap(rem5h=0.9, remw=0.85)["groups"]},
        ]
        tok = set_context(ViewContext(conn={"kind": "ssh"}, settings=dict(settings.DEFAULTS)))
        self.addCleanup(reset_context, tok)
        sec = console._history_section(db, "codex_1111111111111111", AT)
        self.assertIn("stroke:var(--brand)", sec)
        self.assertIn("stroke:var(--warn);stroke-dasharray:6 3", sec)
        self.assertIn('class="leg-dash"', sec)
        self.assertIn("周额度（虚线）", sec)

    def test_aria_roles_skip_link_and_connect_anchor_cards(self):
        self.assertIn('role="alert"', console_ui.alert("bad", "err"))
        self.assertIn('role="alert"', console_ui.alert("warn", "warn"))
        self.assertIn('role="status"', console_ui.alert("good", "ok"))
        self.assertIn('role="status"', console_ui.alert("info", "info"))

        html = console_ui.page("测试页", "<p>hello</p>")
        self.assertIn('<a class="skip-link" href="#main-content">跳到主内容</a>', html)
        self.assertIn('<main id="main-content"', html)

        imports_stub = mock.Mock()
        imports_stub.recent.return_value = []
        tok = set_context(ViewContext(conn={"kind": "ssh"}, settings=dict(settings.DEFAULTS)))
        self.addCleanup(reset_context, tok)
        for prov in ("codex", "claude", "antigravity"):
            chtml = console_pages.connect_page(_FakeDB(), "c" * 32, {"provider": prov}, devices=_StubDevices(), imports=imports_stub, fetch_rows=lambda db: [])
            for anchor in ("oauth", "import", "sync", "cli"):
                if anchor == "oauth" and prov == "antigravity" and not console.login.google_oauth_configured():
                    self.assertIn(console.login.GOOGLE_OAUTH_SETUP_HINT, chtml)
                    self.assertNotIn('action="/batch-login"', chtml)
                    continue
                self.assertIn(f'class="method-card" href="#{anchor}"', chtml, (prov, anchor))
                self.assertIn(f'id="{anchor}"', chtml, (prov, anchor))

    def test_terminology_unified_no_zhanghu_and_card_equivalence_tips(self):
        root = pathlib.Path(__file__).resolve().parent.parent / "quota_refresh"
        leftovers = []
        for py in sorted(root.glob("*.py")):
            if "账户" in py.read_text(encoding="utf-8"):
                leftovers.append(py.name)
        self.assertEqual(leftovers, [], f"Found inconsistent term 账户 in: {leftovers}")
        self.assertIn("同一类", console.FLAG_TIPS["redeem"])
        self.assertIn("同一类", console.FLAG_TIPS["smart_redeem"])


class EQ7OnboardingChecklistTests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(console, "now", return_value=AT)
        p.start()
        self.addCleanup(p.stop)

    def test_empty_db_renders_four_step_dynamic_onboarding_checklist(self):
        # Case A: SSH-only (public disabled), runner offline, alerts disabled
        db_a = _FakeDB([], {}, runners=[], admin_users=[], settings_map={"alert_enabled": False})
        tok = set_context(ViewContext(
            conn={"kind": "ssh"},
            settings=dict(settings.DEFAULTS, alert_enabled=False),
            public=auth.PublicListenerConfig(port=0),
        ))
        try:
            html_a = console.dashboard(db_a, "c" * 32, 0, devices=_StubDevices())
        finally:
            reset_context(tok)
        self.assertIn("首次使用引导清单", html_a)
        self.assertIn("添加第一个账号", html_a)
        self.assertIn('href="/connect"', html_a)
        self.assertIn("未检测到在线运行器", html_a)
        self.assertIn("当前仅 SSH 本地访问，可选", html_a)
        self.assertIn('href="/settings?tab=alerts"', html_a)
        self.assertIn("未开启（推荐）", html_a)

        # Case B: Public enabled, runner online, TOTP admin exists, alerts enabled
        db_b = _FakeDB(
            [], {},
            runners=[{"name": profiles.RUNNER, "architecture": "x86_64", "last_seen": AT - 10}],
            admin_users=[{"id": 1, "username": "ops", "role": "admin", "disabled": False, "has_totp": True}],
            settings_map={"alert_enabled": True},
        )
        pub_cfg = auth.PublicListenerConfig(
            port=9443, bind="0.0.0.0", origins=("https://console.example.com:9443",),
            tls_cert="/tmp/cert.pem", tls_key="/tmp/key.pem",
        )
        tok = set_context(ViewContext(
            conn={"kind": "ssh"},
            settings=dict(settings.DEFAULTS, alert_enabled=True),
            public=pub_cfg,
        ))
        try:
            html_b = console.dashboard(db_b, "c" * 32, 0, devices=_StubDevices())
        finally:
            reset_context(tok)
        self.assertIn("首次使用引导清单", html_b)
        self.assertIn("已在线（1/1）", html_b)
        self.assertIn("已配置 TOTP 管理员", html_b)
        self.assertIn("已启用", html_b)
        self.assertIn("进度 3 / 4", html_b)

        # Case C: Public enabled, NO TOTP admin -> marks step 3 mandatory
        db_c = _FakeDB([], {}, runners=[], admin_users=[{"id": 1, "username": "ops", "role": "admin", "disabled": False, "has_totp": False}])
        tok = set_context(ViewContext(conn={"kind": "ssh"}, settings=dict(settings.DEFAULTS), public=pub_cfg))
        try:
            html_c = console.dashboard(db_c, "c" * 32, 0, devices=_StubDevices())
        finally:
            reset_context(tok)
        self.assertIn("待完成 · 公网必选", html_c)
        self.assertIn('href="/security"', html_c)


class P1GzipCompressionAndHealthCompatTests(unittest.TestCase):
    def test_default_csp_unchanged_and_no_external_css(self):
        self.assertEqual(
            auth.DEFAULT_CSP,
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        html = console_ui.page("CSP Check", "<p>ok</p>")
        self.assertIn("<style>", html)
        self.assertNotIn('rel="stylesheet"', html)

    def test_gzip_roundtrip_health_uncompressed_and_head_support(self):
        db = _FakeDB(
            [_acct(f"codex_{i:016x}", "codex", snap_id=i) for i in range(1, 6)],
            {i: _codex_snap(f"user{i:02d}@example.com") for i in range(1, 6)},
            runners=[{"name": profiles.RUNNER, "architecture": "x86_64", "last_seen": AT - 5}],
        )
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(profiles, "STATE", pathlib.Path(tmp)):
                backend = auth.build_auth_backend(0, mode="ssh")
                srv, port, th, db_patch = _start_server(db, auth_backend=backend)
                try:
                    ticket = auth.issue_ssh_ticket(key=backend.key)
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", f"/auth/ssh?ticket={ticket}", headers={"Host": f"127.0.0.1:{port}"})
                    r = conn.getresponse(); r.read()
                    cookie = (r.getheader("Set-Cookie") or "").split(";", 1)[0]

                    # 1) /health MUST remain uncompressed b"ok" with exact headers even when Accept-Encoding: gzip!
                    conn.request("GET", "/health", headers={"Host": f"127.0.0.1:{port}", "Accept-Encoding": "gzip, deflate"})
                    r = conn.getresponse(); raw_health = r.read()
                    self.assertEqual(r.status, 200)
                    self.assertEqual(raw_health, b"ok")
                    self.assertEqual(r.getheader("Content-Length"), "2")
                    self.assertIsNone(r.getheader("Content-Encoding"))
                    self.assertIsNone(r.getheader("Vary"))
                    self.assertEqual(r.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                    self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
                    self.assertTrue(r.getheader("X-QR-Instance"))

                    # 2) GET / uncompressed vs gzipped -> byte-for-byte identical after decompression
                    conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie, "Accept-Encoding": "identity"})
                    r_plain = conn.getresponse(); plain_bytes = r_plain.read()
                    self.assertEqual(r_plain.status, 200)
                    self.assertIsNone(r_plain.getheader("Content-Encoding"))
                    self.assertEqual(r_plain.getheader("Vary"), "Accept-Encoding")
                    self.assertEqual(r_plain.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)

                    conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie, "Accept-Encoding": "gzip, deflate"})
                    r_gz = conn.getresponse(); gz_bytes = r_gz.read()
                    self.assertEqual(r_gz.status, 200)
                    self.assertEqual(r_gz.getheader("Content-Encoding"), "gzip")
                    self.assertEqual(r_gz.getheader("Vary"), "Accept-Encoding")
                    self.assertEqual(r_gz.getheader("Content-Length"), str(len(gz_bytes)))
                    self.assertEqual(r_gz.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                    self.assertLess(len(gz_bytes), len(plain_bytes) // 3)
                    # Decompressed HTML matches (modulo 1-second timestamp line in footer if tick crossed)
                    plain_txt = re.sub(r"页面生成于 [0-9:-]+ [0-9:]+", "页面生成于 TS", plain_bytes.decode("utf-8"))
                    gz_txt = re.sub(r"页面生成于 [0-9:-]+ [0-9:]+", "页面生成于 TS", gzip.decompress(gz_bytes).decode("utf-8"))
                    self.assertEqual(gz_txt, plain_txt)

                    # 3) Explicit gzip;q=0 -> MUST NOT compress
                    conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie, "Accept-Encoding": "gzip;q=0, identity"})
                    r_q0 = conn.getresponse(); q0_bytes = r_q0.read()
                    self.assertEqual(r_q0.status, 200)
                    self.assertIsNone(r_q0.getheader("Content-Encoding"))
                    self.assertEqual(r_q0.getheader("Vary"), "Accept-Encoding")
                    self.assertGreater(len(q0_bytes), 10000)

                    # 4) HEAD / with gzip -> headers + exact compressed Content-Length, empty body
                    conn.request("HEAD", "/", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie, "Accept-Encoding": "gzip"})
                    r_head = conn.getresponse(); head_bytes = r_head.read()
                    self.assertEqual(r_head.status, 200)
                    self.assertEqual(head_bytes, b"")
                    self.assertEqual(r_head.getheader("Content-Encoding"), "gzip")
                    self.assertEqual(r_head.getheader("Vary"), "Accept-Encoding")
                    self.assertGreater(int(r_head.getheader("Content-Length") or "0"), 1000)

                    # 5) HEAD /health -> 200, Content-Length: 2, uncompressed, empty body
                    conn.request("HEAD", "/health", headers={"Host": f"127.0.0.1:{port}", "Accept-Encoding": "gzip"})
                    r_hhead = conn.getresponse(); hhead_bytes = r_hhead.read()
                    self.assertEqual(r_hhead.status, 200)
                    self.assertEqual(hhead_bytes, b"")
                    self.assertEqual(r_hhead.getheader("Content-Length"), "2")
                    self.assertIsNone(r_hhead.getheader("Content-Encoding"))

                    # 6) HEAD on single-use /auth/ssh -> 405 Method Not Allowed
                    conn.request("HEAD", "/auth/ssh?ticket=unused", headers={"Host": f"127.0.0.1:{port}"})
                    r_405 = conn.getresponse(); r_405.read()
                    self.assertEqual(r_405.status, 405)
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=2)
                    db_patch.stop()

    def test_gzip_helper_thresholds_types_and_no_double_compress(self):
        big_json = json.dumps({"items": [{"id": i, "label": "quota-refresh-entry"} for i in range(40)]}).encode("utf-8")
        self.assertGreaterEqual(len(big_json), 512)
        out, is_gz = console._maybe_gzip_payload(big_json, "application/json; charset=utf-8", {"Accept-Encoding": "gzip"}, {})
        self.assertTrue(is_gz)
        self.assertEqual(gzip.decompress(out), big_json)

        # Below 512B threshold -> not compressed
        small = b'{"ok":true}'
        out_s, is_gz_s = console._maybe_gzip_payload(small, "application/json", {"Accept-Encoding": "gzip"}, {})
        self.assertFalse(is_gz_s)
        self.assertEqual(out_s, small)

        # Already encoded -> never double compress
        out_d, is_gz_d = console._maybe_gzip_payload(out, "application/json", {"Accept-Encoding": "gzip"}, {"Content-Encoding": "gzip"})
        self.assertFalse(is_gz_d)
        self.assertEqual(out_d, out)

        # Binary content type -> not compressed
        out_b, is_gz_b = console._maybe_gzip_payload(b"A" * 2048, "application/octet-stream", {"Accept-Encoding": "gzip"}, {})
        self.assertFalse(is_gz_b)
        self.assertEqual(out_b, b"A" * 2048)

        # SVG & text/plain -> compressed
        svg = (b"<svg>" + b'<rect width="10" height="10"/>' * 40 + b"</svg>")
        out_svg, is_gz_svg = console._maybe_gzip_payload(svg, "image/svg+xml", {"Accept-Encoding": "gzip"}, {})
        self.assertTrue(is_gz_svg)
        self.assertEqual(gzip.decompress(out_svg), svg)


class ReadinessConsoleTests(unittest.TestCase):
    def test_modal_parts_admin_collisions_and_labels(self):
        inputs = [("ab.cd",), ("ab-cd",), ("ab_cd",), ("ab", "cd"), ("ab", None, "cd"), ("ab", "", "cd")]
        mids = [console_ui.modal_id(*parts) for parts in inputs]
        self.assertEqual(len(mids), len(set(mids)))
        self.assertEqual(mids, [console_ui.modal_id(*parts) for parts in inputs])
        users = [dict(id=n, username=parts[0], role="admin", disabled=False, has_totp=True)
                 for n, parts in enumerate(inputs[:3], 41)]
        html = console_pages.security_page(_FakeDB(admin_users=users), "csrf", principal=None)
        ids = re.findall(r'\bid="([^"]+)"', html)
        self.assertEqual(len(ids), len(set(ids)))
        for user in users:
            for action in ("totp-start", "totp-off", "disable-user", "del-user"):
                mid = console_ui.modal_id(action, user["id"])
                self.assertIn(f'popovertarget="{mid}"', html)
                self.assertIn(f'id="{mid}" popover="auto"', html)
                self.assertIn(f'aria-labelledby="{mid}-t"', html)
                self.assertIn(f'id="{mid}-t"', html)
        self.assertNotIn("<script", html)

    def test_seeded_slots_and_google_setup(self):
        accounts = [_acct(p + "_pending_12345678", p, status="awaiting_login") for p in ("codex", "claude", "antigravity")]
        db = _FakeDB(accounts)
        html = console.dashboard(db, "csrf", 0, devices=_StubDevices())
        self.assertIn("首次使用引导清单", html)
        self.assertIn("acct-grid", html)
        for a in accounts:
            self.assertIn(f'href="/account?name={a["name"]}#login"', html)
        db.accounts[0]["status"] = "ready"
        self.assertNotIn("首次使用引导清单", console.dashboard(db, "csrf", 0, devices=_StubDevices()))
        with mock.patch.dict(os.environ, {"QR_GOOGLE_CLIENT_ID": "", "QR_GOOGLE_CLIENT_SECRET_FILE": ""}):
            panel = console._login_section(accounts[-1], "csrf", _StubDevices())
            self.assertIn(console.login.GOOGLE_OAUTH_SETUP_HINT, panel)
            self.assertIn("导入", panel)
            self.assertNotIn('value="google"', panel)
        with mock.patch.object(console.login, "google_oauth_configured", return_value=True):
            self.assertIn('value="google"', console._login_section(accounts[-1], "csrf", _StubDevices()))

    def test_confirm_and_stale_target_preflight_over_http(self):
        rows = [_acct("codex_1111111111111111"), _acct("codex_2222222222222222")]
        db = _FakeDB(rows)
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(profiles, "STATE", pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))))
            backend = auth.build_auth_backend(0, mode="ssh")
            srv, port, th, patch_db = _start_server(db, auth_backend=backend)
            stack.callback(patch_db.stop)
            stack.callback(th.join, 3)
            stack.callback(srv.server_close)
            stack.callback(srv.shutdown)
            cookie, csrf = O2UnifiedErrorPagesTests()._login_ssh(port, backend)
            headers = {"Origin": f"http://127.0.0.1:{port}", "Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"}

            def post(path, data):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("POST", path, urlencode(dict(data, csrf=csrf), doseq=True), headers)
                    resp = conn.getresponse()
                    return resp.status, resp.read().decode(), resp.getheader("Set-Cookie")
                finally:
                    conn.close()

            mocks = [stack.enter_context(mock.patch.object(mod, func)) for mod, func in (
                (console, "stop_account_tasks"), (console, "trash_account"), (console, "rebind_account"),
                (console, "remove_job"), (console_pages, "revoke_other_sessions"), (console_pages, "revoke_ssh_sessions"),
                (console, "delete_probe_result"), (console_pages, "revoke_session_prefix"), (console_pages, "policy"))]
            mocks[2].return_value = rows[0]["name"]
            expected = {"expected_" + a["name"]: console._target_version(a) for a in rows}
            selection = dict(expected, sel=[a["name"] for a in rows])
            forms = [("/bulk?action=stop_tasks", selection), ("/bulk?action=trash", selection),
                     ("/rebind", dict(name=rows[0]["name"], expected=console._target_version(rows[0]))),
                     ("/remove-job", {"name": "example"}), ("/security/revoke-others", {}), ("/security/revoke-ssh", {}),
                     ("/probe-delete", {"id": "81"}), ("/security/revoke-session", {"prefix": "aa123456"}),
                     ("/bulk-policy", {"wake": "on", "redeem": "on"})]
            for path, fields in forms:
                for extra in ({}, {"confirm": "0"}):
                    code, body, _ = post(path, {**fields, **extra})
                    self.assertEqual(code, 400, path)
                    self.assertIn("确认", body)
            for path, fields in forms[:3]:
                for change in (dict(status="identity_mismatch"), dict(identity={"user_id": "new"}), dict(generation="new")):
                    index = 1 if path.startswith("/bulk") else 0
                    db.accounts[index].update(change)
                    code, body, _ = post(path, dict(fields, confirm="on"))
                    self.assertEqual(code, 400)
                    self.assertIn("刷新页面", body)
                    db.accounts[index] = dict(rows[index])
            for m in mocks:
                m.assert_not_called()
            for (path, fields), m in zip(forms, mocks):
                self.assertEqual(post(path, dict(fields, confirm="on"))[0], 303, path)
                self.assertTrue(m.called)
            mocks[-1].assert_any_call(db, rows[0]["name"], wake=True, redeem=True)
            for key in ("enabled", "wake", "redeem", "smart_redeem"):
                self.assertEqual(post("/bulk-policy", {key: "on"})[0], 400)
            probe_modal = console_probes._delete_probe_modal({"id": 81, "template": "minimal"}, csrf, "/probes")
            session = dict(session_prefix="aa123456", username="fixture", role="admin", client_ip="local",
                           user_agent="fixture", issued_at=AT, expires_at=AT+60, is_current=False)
            with mock.patch.object(console_pages, "list_active_sessions", return_value=[session]), \
                    mock.patch.object(console_pages, "can", return_value=True):
                security = console_pages.security_page(db, csrf)
                schedule = console_pages._settings_schedule(db, csrf, None)
            for html, path in ((probe_modal, "/probe-delete"), (security, "/security/revoke-session"),
                               (schedule, "/bulk-policy")):
                fragment = html.split(f'action="{path}"', 1)[1].split("</form>", 1)[0]
                self.assertIn('name="confirm" value="on"', fragment)
                self.assertIn('popover="auto"', html)
                self.assertNotIn("<script", fragment)
            table = console._accounts_table(rows, csrf, AT, {})
            for path, _ in forms[:2]:
                self.assertIn(f'formaction="{path}" name="confirm" value="on"', table)
            with mock.patch.object(console.login, "google_oauth_configured", return_value=False), \
                    mock.patch.object(console, "add_account") as add:
                code, body, _ = post("/add", {"provider": "antigravity", "then": "login"})
                self.assertEqual(code, 400)
                self.assertIn(console.login.GOOGLE_OAUTH_SETUP_HINT, body)
                add.assert_not_called()
            with mock.patch.object(backend, "handle_auth_post", return_value=auth.AuthResponse(403, auth.BOOTSTRAP_CLOSED_MESSAGE, bootstrap_closed=True)):
                code, body, sent_cookie = post("/auth/bootstrap", {})
                self.assertEqual(code, 403)
                self.assertIn("HTTP 403", body)
                self.assertIsNone(sent_cookie)

    def test_encoding_negotiation(self):
        from email.message import Message
        for value, accept in (("*", True), ("*;q=0", False), ("gzip;q=0, *;q=1", False),
                              ("*;q=0, GZIP;q=.5", True), ("gzip, gzip;q=0", False),
                              ("gzip;q=0, gzip", False), ("gzip;q=0.2, gzip", True),
                              ("gzip;q=nan", False), ("gzip;q=2", False)):
            self.assertEqual(console._accepts_gzip({"Accept-Encoding": value}), accept, value)
        msg = Message()
        msg["Accept-Encoding"] = "gzip"
        msg["Accept-Encoding"] = "gzip;q=0"
        self.assertFalse(console._accepts_gzip(msg))


if __name__ == "__main__":
    unittest.main()
