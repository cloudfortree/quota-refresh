"""Tests for the unified console: SSH + public listeners, batch import, settings and new pages."""
import http.cookiejar
import json
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

try:
    from tests.test_engine_and_providers import FakeCursor, _ensure_psycopg_stub
except ImportError:  # pragma: no cover - direct discovery from tests/
    from test_engine_and_providers import FakeCursor, _ensure_psycopg_stub

_ensure_psycopg_stub()

from quota_refresh import auth, console, console_pages, imports, profiles, settings  # noqa: E402


NOW = int(time.time())


def _snap(email="user@example.com", plan="plus", short=0.5, week=0.2, cards=0):
    return {
        "email": email, "plan": plan,
        "groups": {"codex": {"windows": {
            "primary": {"label": "300 min", "minutes": 300, "remaining": short, "unit": "fraction", "reset": NOW + 3600},
            "secondary": {"label": "10080 min", "minutes": 10080, "remaining": week, "unit": "fraction", "reset": NOW + 86400},
        }}},
        "cards": [{"id": f"c{i}", "status": "available", "type": "codexRateLimits", "expires": NOW + 7200} for i in range(cards)],
        "card_count": cards,
    }


def _account(name, provider="codex", snap=None, **extra):
    row = {
        "name": name, "provider": provider, "runner": profiles.RUNNER, "label": "", "enabled": True, "wake": True,
        "redeem": provider == "codex", "smart_redeem": False, "poll_seconds": 600, "min_poll_seconds": 60,
        "accel_ratio": 0.25, "lead_seconds": 300, "targets": None, "identity": {}, "last_snapshot": 1 if snap else None,
        "last_seen": NOW - 60 if snap else None, "due_at": NOW + 300, "status": "ready" if snap else "awaiting_login",
        "error": None, "snap": snap,
    }
    row.update(extra)
    return row


class ConsoleDB:
    """Answers every console query from a small in-memory account list."""

    def __init__(self, accounts):
        self.accounts = accounts
        self.executed = []
        self.settings = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    @contextmanager
    def transaction(self):
        yield

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        self.executed.append((s, args))
        if "INSERT INTO console_settings" in s:
            self.settings[args[0]] = getattr(args[1], "obj", args[1])
            return FakeCursor([])
        if "FROM console_settings" in s:
            return FakeCursor([{"key": k, "value": v} for k, v in self.settings.items()])
        if "FROM accounts a LEFT JOIN snapshots" in s:
            return FakeCursor([dict(a) for a in self.accounts])
        if s.startswith("SELECT * FROM accounts WHERE name=%s"):
            return FakeCursor([dict(a) for a in self.accounts if a["name"] == args[0]])
        if s.startswith("SELECT 1 AS ok FROM accounts WHERE name=%s"):
            return FakeCursor([{"ok": 1}] if any(a["name"] == args[0] for a in self.accounts) else [])
        if s.startswith("SELECT data FROM snapshots WHERE id=%s"):
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET due_at=0 WHERE name=%s") or s.startswith("UPDATE accounts SET check_only=TRUE, due_at=0 WHERE name=%s"):
            for a in self.accounts:
                if a["name"] == args[0]:
                    a["due_at"] = 0
                    if "check_only=TRUE" in s:
                        a["check_only"] = True
            return FakeCursor([])
        return FakeCursor([])


class CredentialParsingTests(unittest.TestCase):
    def test_token_lines_json_arrays_jsonl_and_dedupe(self):
        text = "1//token-a\n# comment\n1//token-b\n1//token-a\n"
        entries = imports.split_credential_entries("antigravity", text)
        self.assertEqual([e.raw for e in entries], ["1//token-a", "1//token-b"])
        self.assertTrue(all("Google refresh_token" in e.description for e in entries))

        cockpit = json.dumps([{"email": "a@example.com", "refresh_token": "1//r1"},
                              {"email": "b@example.com", "token": {"refresh_token": "1//r2"}}])
        files = [("tools.json", json.dumps({"accounts": [{"email": "c@example.com", "refresh_token": "1//r3"}]})),
                 ("lines.txt", '{"email": "d@example.com", "refresh_token": "1//r4"}\n{"email": "a@example.com", "refresh_token": "1//r1"}')]
        entries = imports.split_credential_entries("antigravity", cockpit, files)
        self.assertEqual(len(entries), 4)
        self.assertEqual({e.source for e in entries}, {"粘贴内容", "tools.json", "lines.txt"})
        for entry in entries:
            self.assertNotIn("1//r", entry.description)

    def test_provider_mismatch_api_keys_and_limits_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Antigravity"):
            imports.split_credential_entries("codex", "1//google-token")
        with self.assertRaisesRegex(ValueError, "API Key"):
            imports.split_credential_entries("codex", "sk-live-abc")
        with self.assertRaisesRegex(ValueError, "Codex"):
            imports.split_credential_entries("antigravity", json.dumps({"tokens": {"id_token": "a.b.c", "refresh_token": "rt"}}))
        with self.assertRaisesRegex(ValueError, "一个 refresh_token"):
            imports.split_credential_entries("codex", "two tokens on one line")
        with self.assertRaisesRegex(ValueError, "最多"):
            imports.split_credential_entries("codex", "\n".join(f"rt_{i:04d}" for i in range(imports.MAX_ENTRIES + 1)))
        with self.assertRaises(ValueError):
            imports.split_credential_entries("codex", "", [])

    def test_multipart_parsing_limits(self):
        boundary = "XyZ"
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\ntok\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"../a.json\"\r\n"
            "Content-Type: application/json\r\n\r\n{\"refresh_token\": \"x\"}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"\"\r\n\r\n\r\n"
            f"--{boundary}--\r\n"
        ).encode()
        fields, files = imports.parse_multipart(f"multipart/form-data; boundary={boundary}", body)
        self.assertEqual(fields["csrf"], "tok")
        self.assertEqual(files, [("..a.json", '{"refresh_token": "x"}')])
        with self.assertRaises(ValueError):
            imports.parse_multipart("application/json", body)
        with self.assertRaises(ValueError):
            imports.parse_multipart(f"multipart/form-data; boundary={boundary}", b"x" * (imports.MAX_UPLOAD_BYTES + 1))

    def test_import_job_reuses_slots_rolls_back_failures_and_reports_masked_results(self):
        class SlotDB(ConsoleDB):
            def execute(self, sql, args=()):
                if "status='awaiting_login'" in sql:
                    return FakeCursor([{"name": "existing-slot"}])
                return super().execute(sql, args)

        db = SlotDB([])
        created, removed, imported = [], [], []

        def add_fn(_db, name, provider, runner, label=""):
            slot = f"new-{len(created)}"
            created.append((slot, label))
            return slot

        def import_fn(slot, provider, raw, allow_multi=False):
            imported.append(slot)
            if raw == "bad-token":
                raise ValueError("OAuth token refresh rejected (HTTP 400)")

        audits = []
        jobs = imports.ImportJobs()
        entries = imports.split_credential_entries("codex", "good-token\nbad-token\nother-token")
        job_id = jobs.start("codex", entries, runner=profiles.RUNNER, connect_fn=lambda: db, import_fn=import_fn,
                            add_fn=add_fn, remove_fn=lambda _db, slot: removed.append(slot), label="batch",
                            audit_fn=audits.append)
        deadline = time.time() + 5
        while jobs.has_active() and time.time() < deadline:
            time.sleep(0.02)
        job = jobs.get(job_id)
        self.assertEqual((job["status"], job["ok"], job["failed"], job["done"]), ("done", 2, 1, 3))
        self.assertEqual(imported[0], "existing-slot")
        self.assertEqual(removed, [created[0][0]])
        self.assertEqual(created[0][1], "batch")
        self.assertEqual([r["status"] for r in job["results"]], ["ok", "failed", "ok"])
        self.assertIn("HTTP 400", job["results"][1]["detail"])
        self.assertEqual(audits, [{"provider": "codex", "total": 3, "ok": 2, "failed": 1}])
        self.assertFalse(any("good-token" in json.dumps(r) for r in job["results"]))

    def test_import_job_requires_admin_to_create_slots(self):
        db = ConsoleDB([])
        jobs = imports.ImportJobs()
        entries = imports.split_credential_entries("codex", "token-1")
        job_id = jobs.start("codex", entries, runner=profiles.RUNNER, connect_fn=lambda: db,
                            import_fn=lambda *a, **k: None, add_fn=lambda *a, **k: "never", remove_fn=lambda *a: None,
                            allow_create=False)
        deadline = time.time() + 5
        while jobs.has_active() and time.time() < deadline:
            time.sleep(0.02)
        result = jobs.get(job_id)["results"][0]
        self.assertEqual(result["status"], "failed")
        self.assertIn("管理员", result["detail"])


class PublicListenerConfigTests(unittest.TestCase):
    def test_config_parsing_transport_and_problems(self):
        cfg = auth.public_listener_config({})
        self.assertFalse(cfg.enabled)
        cfg = auth.public_listener_config({"QR_PUBLIC_PORT": "9443"})
        self.assertTrue(cfg.blocking())
        self.assertEqual(cfg.transport, "http")
        self.assertTrue(cfg.allow_bare_ip)
        cfg = auth.public_listener_config({"QR_PUBLIC_PORT": "9443", "QR_TLS_CERT": "/c", "QR_TLS_KEY": "/k"})
        self.assertFalse(cfg.blocking())
        self.assertEqual(cfg.transport, "tls")
        self.assertEqual(cfg.access_urls(["203.0.113.9", "2001:db8::1"]),
                         ["https://203.0.113.9:9443", "https://[2001:db8::1]:9443"])
        cfg_default = auth.public_listener_config({"QR_PUBLIC_PORT": "9443", "QR_TRUST_PROXY": "1"})
        self.assertEqual(cfg_default.bind, "127.0.0.1")
        self.assertFalse(cfg_default.blocking())
        cfg = auth.public_listener_config({"QR_PUBLIC_PORT": "9443", "QR_TRUST_PROXY": "1",
                                           "QR_PUBLIC_ORIGINS": "https://Quota.Example.com/", "QR_PUBLIC_BIND": "0.0.0.0"})
        self.assertEqual(cfg.origins, ["https://quota.example.com"])
        self.assertFalse(cfg.allow_bare_ip)
        self.assertTrue(cfg.blocking())
        self.assertTrue(any("QR_PUBLIC_BIND=127.0.0.1" in p for p in cfg.problems()))
        for bad in ({"QR_PUBLIC_ORIGINS": "quota.example.com"}, {"QR_PUBLIC_ORIGINS": "https://a.example/path"},
                    {"QR_PUBLIC_BIND": "localhost"}, {"QR_PUBLIC_PORT": "99999"}):
            with self.assertRaises(ValueError):
                auth.public_listener_config(bad)

    def test_public_backend_rejects_console_key_and_trusts_proxy_only_from_private_peers(self):
        cfg = auth.public_listener_config({"QR_PUBLIC_PORT": "9443", "QR_TRUST_PROXY": "1", "QR_PUBLIC_BIND": "127.0.0.1",
                                           "QR_PUBLIC_ORIGINS": "https://quota.example.com"})
        backend = auth.build_public_backend(cfg, key="k" * 40, persistent=False)
        self.assertIsNone(backend.authenticate({"X-Console-Key": "k" * 40}))
        self.assertTrue(backend.public)
        self.assertEqual(backend.client_ip("127.0.0.1", {"X-Forwarded-For": "198.51.100.1, 203.0.113.7"}), "203.0.113.7")
        self.assertEqual(backend.client_ip("203.0.113.50", {"X-Forwarded-For": "1.2.3.4"}), "203.0.113.50")
        self.assertTrue(backend.is_https({"X-Forwarded-Proto": "https"}, peer="127.0.0.1"))
        self.assertFalse(backend.is_https({"X-Forwarded-Proto": "https"}, peer="203.0.113.50"))
        self.assertFalse(backend.is_https({"X-Forwarded-Proto": "https"}))
        self.assertTrue(backend.allowed_request({"Host": "quota.example.com", "Origin": "https://quota.example.com"}))
        self.assertFalse(backend.allowed_request({"Host": "203.0.113.10:9443"}))
        self.assertFalse(backend.allowed_request({"Host": "evil.example"}))
        self.assertFalse(backend.allowed_request({"Host": "quota.example.com", "Origin": "null"}))
        name, attrs = backend._cookie_spec({"X-Forwarded-Proto": "https"}, peer="127.0.0.1")
        self.assertEqual(name, "__Host-qr_session")
        self.assertIn("Secure", attrs)
        main = auth.FullAuthBackend(8765, key="k" * 40)
        self.assertIsNotNone(main.authenticate({"X-Console-Key": "k" * 40}))
        self.assertEqual(main.client_ip("127.0.0.1", {"X-Forwarded-For": "1.2.3.4"}), "127.0.0.1")

    def test_persistent_throttle_blocks_after_recorded_failures(self):
        audit = []

        class AuthDB:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s.startswith("SELECT 1 AS ok FROM admin_users"):
                    return FakeCursor([{"ok": 1}])
                if "COUNT(*) AS n FROM auth_audit_log" in s:
                    return FakeCursor([{"n": auth.IP_FAILURE_LIMIT if "client_ip=%s" in s else 0}])
                if s.startswith("INSERT INTO auth_audit_log"):
                    audit.append(args[2])
                    return FakeCursor([])
                raise AssertionError(s)

        backend = auth.FullAuthBackend(0, connect_fn=AuthDB, key="k" * 40)
        self.assertEqual(backend._verify_against_db("admin", "whatever", client_ip="203.0.113.5"), "throttled")
        self.assertEqual(audit, ["login_throttled"])
        resp = backend.handle_auth_post("/auth/login", {"username": "admin", "password": "x"}, {"Host": "127.0.0.1:1"},
                                        "203.0.113.5", console.page, console.e)
        self.assertEqual(resp.status, 429)
        self.assertEqual(resp.headers["Retry-After"], str(auth.FAILURE_WINDOW_SECONDS))

    def test_password_totp_and_self_signed_helpers(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            with self.assertRaises(ValueError):
                auth.hash_password("short")
            encoded = auth.hash_password("CorrectHorseBattery123!")
            self.assertTrue(auth.verify_password("CorrectHorseBattery123!", encoded))
            self.assertFalse(auth.verify_password("nope-nope-nope", encoded))
            secret = auth.generate_totp_secret()
            wrapped = auth.encrypt_totp_secret(secret)
            self.assertNotIn(secret, wrapped)
            self.assertEqual(auth.decrypt_totp_secret(wrapped), secret)
            code = auth.totp_code_now(secret, now_ts=1_800_000_000)
            step = auth.verify_totp_code(secret, code, now_ts=1_800_000_005)
            self.assertEqual(step, 1_800_000_000 // 30)
            self.assertIsNone(auth.verify_totp_code(secret, code, now_ts=1_800_000_010, last_step=step))
        self.assertIsNone(auth.certificate_info("/definitely/missing.pem"))


class SettingsTests(unittest.TestCase):
    def test_validation_defaults_and_form_mapping(self):
        self.assertEqual(settings.load_settings(None), settings.DEFAULTS)

        class Broken:
            def execute(self, *a):
                raise RuntimeError("down")

        self.assertEqual(settings.load_settings(Broken()), settings.DEFAULTS)
        db = ConsoleDB([])
        self.assertEqual(settings.load_wake_prompt(None), "Output OK only")
        self.assertEqual(settings.load_wake_prompt(db), "Output OK only")
        saved = settings.save_settings(db, {"theme": "dark", "page_size": "40", "hide_disabled": True, "unknown": 1})
        self.assertEqual(saved, {"theme": "dark", "page_size": 40, "hide_disabled": True})
        self.assertEqual(settings.load_settings(db)["theme"], "dark")
        self.assertEqual(settings.save_settings(db, {"wake_prompt": "Reply 1"}), {"wake_prompt": "Reply 1"})
        self.assertEqual(settings.load_wake_prompt(db), "Reply 1")
        for bad in ({"theme": "neon"}, {"page_size": 5}, {"auto_refresh": 2}, {"timezone": "Mars/Base"}, {"wake_prompt": "custom"}):
            with self.assertRaises(ValueError):
                settings.save_settings(db, bad)
        self.assertEqual(settings.parse_settings_form({"theme": "light", "hide_disabled__present": "1",
                                                      "wake_prompt": "Reply 1"}),
                         {"theme": "light", "hide_disabled": False, "wake_prompt": "Reply 1"})


class DualListenerConsoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(profiles, "STATE", Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.accounts = [
            _account("codex_aaaaaaaaaaaaaaaa", snap=_snap("team@example.com", "team", short=0.0, cards=2)),
            _account("codex_bbbbbbbbbbbbbbbb", snap=_snap("plus@example.com", "plus", short=0.9)),
            _account("antigravity_cccccccccccccccc", provider="antigravity",
                     snap={"email": "u@example.com", "plan": "g1-ultra-tier", "groups": {
                         "Gemini Pro": {"windows": {"g": {"label": "5h", "remaining": 0.4, "unit": "fraction", "reset": NOW + 900}}},
                         "Claude and GPT models": {"windows": {"c": {"label": "5h", "remaining": 1.0, "unit": "fraction", "reset": None}}}}}),
            _account("codex_pending_deadbeef"),
        ]
        self.db = ConsoleDB(self.accounts)
        patcher = mock.patch.object(console, "connect", side_effect=lambda: self.db)
        patcher.start()
        self.addCleanup(patcher.stop)

        def verifier(username, password, otp=""):
            return {"subject": username, "role": "admin"} if password == "GoodPassword123" else None

        def free_port():
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            return port

        self.ssh_port, self.public_port = free_port(), free_port()
        cfg = auth.PublicListenerConfig(port=self.public_port, bind="127.0.0.1", trust_proxy=True)
        with mock.patch.object(console, "build_public_backend",
                               side_effect=lambda c: auth.FullAuthBackend(c.port, verifier=verifier, public=True, require_totp=False, allow_bare_ip=True,
                                                                          trust_proxy=True, key="k" * 40)), \
                mock.patch.object(console, "build_auth_backend",
                                  side_effect=lambda port, mode=None: auth.SshTunnelAuthBackend(port, key="k" * 40)):
            self.servers, self.devices = console.build_console_servers(self.ssh_port, "127.0.0.1", public_config=cfg, mode="ssh")
        self.assertEqual([s.auth_backend.listener for s in self.servers], ["ssh", "public"])
        for srv in self.servers:
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

    def _opener(self):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                           urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def _ssh_login(self):
        opener = self._opener()
        origin = f"http://127.0.0.1:{self.ssh_port}"
        html = opener.open(auth.issue_ssh_login_url(origin, key="k" * 40), timeout=5).read().decode()
        return opener, origin, html

    def test_both_connection_methods_share_one_console(self):
        opener, origin, dash = self._ssh_login()
        self.assertIn("调度总览", dash)
        self.assertIn("SSH 隧道", dash)
        self.assertIn("额度组总览", dash)

        pub_origin = f"http://127.0.0.1:{self.public_port}"
        proxy_https = {"X-Forwarded-Proto": "https"}
        # Without X-Forwarded-Proto: https on a proxy listener (allow_http=False), plaintext HTTP is rejected before form read (P1-07).
        for method, path in (("GET", "/"), ("POST", "/auth/login")):
            conn = HTTPConnection("127.0.0.1", self.public_port, timeout=5)
            conn.request(method, path, urlencode({"username": "ops", "password": "GoodPassword123"}) if method == "POST" else None,
                         {"Origin": pub_origin, "Content-Type": "application/x-www-form-urlencoded"})
            resp = conn.getresponse()
            body = resp.read().decode()
            conn.close()
            self.assertEqual(resp.status, 403, f"{method} {path}: {body[:120]}")
            self.assertIn("拒绝明文访问", body)
        # Forwarded HTTPS from a trusted local proxy renders login, rejects console key, and produces HSTS + Secure cookie.
        conn = HTTPConnection("127.0.0.1", self.public_port, timeout=5)
        conn.request("GET", "/", headers={**proxy_https, "X-Console-Key": "k" * 40})
        resp = conn.getresponse()
        login_page = resp.read().decode()
        self.assertEqual(resp.status, 200)
        self.assertIn("管理登录", login_page)
        self.assertIn("公网入口", login_page)
        self.assertEqual(resp.getheader("Referrer-Policy"), "same-origin")
        conn.close()
        conn = HTTPConnection("127.0.0.1", self.public_port, timeout=5)
        conn.request("POST", "/auth/login", urlencode({"username": "ops", "password": "GoodPassword123"}),
                     {**proxy_https, "Origin": f"https://127.0.0.1:{self.public_port}",
                      "Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 303)
        cookie_hdr = resp.getheader("Set-Cookie") or ""
        self.assertIn("__Host-qr_session", cookie_hdr)
        self.assertEqual(resp.getheader("Strict-Transport-Security"), "max-age=31536000")
        conn.close()
        sess_cookie = cookie_hdr.split(";", 1)[0]
        conn = HTTPConnection("127.0.0.1", self.public_port, timeout=5)
        conn.request("GET", "/", headers={**proxy_https, "Cookie": sess_cookie})
        resp = conn.getresponse()
        dash_pub = resp.read().decode()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn("调度总览", dash_pub)
        self.assertIn("ops · 管理员", dash_pub)
        conn = HTTPConnection("127.0.0.1", self.public_port, timeout=5)
        conn.request("POST", "/auth/login", urlencode({"username": "ops", "password": "GoodPassword123"}),
                     {**proxy_https, "Origin": "null", "Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        self.assertIn("请求来源校验未通过", resp.read().decode())
        conn.close()

    def test_pages_render_filters_and_views(self):
        opener, origin, _ = self._ssh_login()
        cards = opener.open(origin + "/accounts", timeout=5).read().decode()
        self.assertIn("账号与配额", cards)
        for text in ("全部厂商", "账号类型", "额度组", "Gemini Pro", "TEAM", "ULTRA"):
            self.assertIn(text, cards)
        team = opener.open(origin + "/accounts?provider=codex&plan=TEAM", timeout=5).read().decode()
        self.assertIn("team@example.com", team)
        self.assertNotIn("plus@example.com · PLUS</strong>", team)
        matrix = opener.open(origin + "/accounts?view=matrix&provider=antigravity", timeout=5).read().decode()
        self.assertIn('class="matrix"', matrix)
        self.assertIn("Claude and GPT models", matrix)
        table_html = opener.open(origin + "/accounts?view=table&status=exhausted", timeout=5).read().decode()
        self.assertIn('name="sel" value="codex_aaaaaaaaaaaaaaaa"', table_html)
        self.assertNotIn('value="codex_bbbbbbbbbbbbbbbb"', table_html)
        for path, marker in (("/connect", "与 Cockpit 登录方式对照"), ("/connect?provider=antigravity", "Antigravity Tools"),
                             ("/activity", "最近的更新进度"), ("/settings?tab=access", "开启公网 IP / 域名访问"),
                             ("/settings?tab=schedule", "批量应用调度策略"), ("/settings?tab=ui", "界面偏好"),
                             ("/settings?tab=jobs", "扩展任务"), ("/security", "管理员账号与离线双因素"),
                             ("/account?name=codex_aaaaaaaaaaaaaaaa", "额度池、窗口与续订")):
            html = opener.open(origin + path, timeout=5).read().decode()
            self.assertIn(marker, html, path)
            self.assertNotIn("<script", html, path)

    def test_bulk_actions_and_ui_settings_post(self):
        opener, origin, dash = self._ssh_login()
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', dash).group(1)
        body = urlencode([("csrf", csrf), ("action", "check"), ("back", "/accounts?view=table"),
                          ("sel", "codex_aaaaaaaaaaaaaaaa"), ("sel", "codex_bbbbbbbbbbbbbbbb")]).encode()
        req = urllib.request.Request(origin + "/bulk", data=body, method="POST", headers={"Origin": origin})
        opener.open(req, timeout=5).read()
        self.assertEqual([a["due_at"] for a in self.accounts[:2]], [0, 0])
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(urllib.request.Request(origin + "/bulk", method="POST", headers={"Origin": origin},
                                               data=urlencode({"csrf": csrf, "action": "check"}).encode()), timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()
        req = urllib.request.Request(origin + "/settings/ui", method="POST", headers={"Origin": origin},
                                     data=urlencode({"csrf": csrf, "theme": "dark", "page_size": "30",
                                                     "hide_disabled__present": "1"}).encode())
        html = opener.open(req, timeout=5).read().decode()
        self.assertIn('data-theme="dark"', html)
        self.assertEqual(self.db.settings["theme"], "dark")
        self.assertIs(self.db.settings["hide_disabled"], False)

        sched = opener.open(origin + "/settings?tab=schedule", timeout=5).read().decode()
        self.assertIn("全局唤醒设置", sched)
        self.assertIn('<select name="wake_prompt">', sched)
        self.assertIn('<option value="Output OK only" selected>', sched)
        self.assertNotIn("<script", sched)

        wake_req = urllib.request.Request(
            origin + "/settings/ui", method="POST", headers={"Origin": origin},
            data=urlencode({"csrf": csrf, "wake_prompt": "Reply 1",
                            "back": "/settings?tab=schedule&wake_saved=1"}).encode(),
        )
        wake_saved_html = opener.open(wake_req, timeout=5).read().decode()
        self.assertIn("最低唤醒提示词设置已保存", wake_saved_html)
        self.assertEqual(self.db.settings["wake_prompt"], "Reply 1")
        self.assertNotIn("<script", wake_saved_html)

        orig_execute = self.db.execute

        def execute_with_snap(sql, args=()):
            if " ".join(sql.split()).startswith("SELECT data FROM snapshots WHERE id=%s"):
                return FakeCursor([{"data": self.accounts[0]["snap"]}])
            return orig_execute(sql, args)

        with mock.patch.object(self.db, "execute", side_effect=execute_with_snap):
            acct_html = opener.open(origin + "/account?name=codex_aaaaaaaaaaaaaaaa", timeout=5).read().decode()
        self.assertIn("请求内容：<code>Reply 1</code>", acct_html)
        self.assertNotIn("<script", acct_html)

    def test_batch_import_requires_admin_and_reaches_job_page(self):
        opener, origin, dash = self._ssh_login()
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', dash).group(1)
        started = threading.Event()

        def fake_import(slot, provider, raw, allow_multi=False):
            started.set()

        boundary = "BoUnDaRy"
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"provider\"\r\n\r\nantigravity\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"credentials\"\r\n\r\n\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"acct.json\"\r\n\r\n"
            '[{"email": "x@example.com", "refresh_token": "1//abc"}]\r\n'
            f"--{boundary}--\r\n"
        ).encode()
        with mock.patch.object(console, "import_auth", side_effect=fake_import), \
                mock.patch.object(console, "add_account", return_value="antigravity_pending_new"):
            req = urllib.request.Request(origin + "/import-batch", data=body, method="POST",
                                         headers={"Origin": origin, "Content-Type": f"multipart/form-data; boundary={boundary}"})
            html = opener.open(req, timeout=5).read().decode()
            self.assertTrue(started.wait(5))
        self.assertIn("批量导入进度", html)
        self.assertIn("x***@example.com", html)
        self.assertNotIn("1//abc", html)


class ActivityFeedTests(unittest.TestCase):
    def test_collect_activity_merges_sources_and_respects_roles(self):
        class FeedDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM actions WHERE COALESCE" in s:
                    return FakeCursor([{"id": 1, "account": "a1", "kind": "wake", "target": "codex", "state": "done",
                                        "outcome": "advanced", "attempted_at": NOW - 10, "created_at": NOW - 20, "context": {}}])
                if "FROM snapshots WHERE at>=" in s:
                    return FakeCursor([{"id": 9, "account": "a1", "at": NOW - 5, "reason": "poll"}])
                if "FROM global_reset_events" in s:
                    return FakeCursor([{"provider": "codex", "detected_at": NOW - 30, "confirmed_at": NOW - 25,
                                        "outcome": "confirmed_global_reset", "trigger_account": "a1", "affected_accounts": 2, "detail": {}}])
                if "FROM auth_audit_log" in s:
                    return FakeCursor([{"at": NOW - 1, "username": "x", "event": "login_failed", "client_ip": "1.2.3.4", "detail": {}},
                                       {"at": NOW - 2, "username": "ops", "event": "console_action", "client_ip": "127.0.0.1",
                                        "detail": {"action": "/check", "title": "立即检查额度", "name": "a1"}}])
                if "FROM accounts" in s:
                    return FakeCursor([{"name": "a1", "provider": "codex", "label": "", "identity": {}, "snap": {"email": "a@x"}}])
                return FakeCursor([])

        admin = auth.AuthPrincipal("root", "admin", "full", "c", scopes=auth.ALL_SCOPES)
        viewer = auth.AuthPrincipal("v", "viewer", "full", "c", scopes=auth.ROLE_SCOPES["viewer"])
        items = console_pages.collect_activity(FeedDB(), principal=admin)
        self.assertEqual([i["kind"] for i in items], ["auth", "op", "wake", "reset"])
        items = console_pages.collect_activity(FeedDB(), principal=viewer, kinds=list(console_pages.LOG_KINDS))
        self.assertNotIn("auth", [i["kind"] for i in items])
        self.assertIn("collect", [i["kind"] for i in items])
        only_codex = console_pages.collect_activity(FeedDB(), principal=admin, provider="antigravity")
        self.assertEqual(only_codex, [])


if __name__ == "__main__":
    unittest.main()
