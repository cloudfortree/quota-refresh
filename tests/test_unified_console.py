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
        # Without X-Forwarded-Proto: https on a proxy listener (allow_http=False), plaintext HTTP is rejected before form read.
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

    def test_round2_p3_01_02_console_floating_status_and_global_upgrade_activity_filter(self):
        # Codex floating `now + duration` placeholder never shows contradictory countdown + pending activation.
        obs_ts = 1_767_000_000
        ref_ts = obs_ts + 30
        floating_snap = {
            "observed_at": obs_ts,
            "allowed": True,
            "plan": "team",
            "cards": [],
            "groups": {
                "codex": {
                    "blocked": False,
                    "windows": {
                        "primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 18000, "disabled": False},
                        "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 604800, "disabled": False},
                    },
                }
            },
        }
        acct = {
            "name": "cx_ui_float", "provider": "codex", "enabled": True, "wake": True,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "last_seen": obs_ts + 5,
            "status": "ready", "generation": "g1",
        }
        tone, msg = console._account_event(acct, floating_snap, ref_ts)
        self.assertEqual(tone, "badge-amber")
        self.assertIn("待唤醒", msg)
        self.assertNotIn("最近刷新", msg)

        # Latest wake phase awareness: observe -> 等待锁定, retry_after -> 等待补发, unstarted_limit -> 已达本轮上限.
        _, msg_obs = console._account_event(acct, floating_snap, ref_ts, latest_wakes={"codex": {"state": "observe", "outcome": "sent", "context": {}}})
        self.assertIn("等待锁定", msg_obs)
        _, msg_retry = console._account_event(acct, floating_snap, ref_ts, latest_wakes={"codex": {"state": "pending", "outcome": None, "context": {"retry_after": ref_ts + 600}}})
        self.assertIn("等待补发", msg_retry)
        _, msg_lim = console._account_event(acct, floating_snap, ref_ts, latest_wakes={"codex": {"state": "done", "outcome": "unstarted_limit", "context": {}}})
        self.assertIn("已达本轮上限", msg_lim)

        w5 = floating_snap["groups"]["codex"]["windows"]["primary"]
        html_rst = console.fmt_reset_html(w5["reset"], window=w5, ref_ts=ref_ts, renewing=True, provider="codex", observed_at=obs_ts)
        self.assertIn("待激活计时", html_rst)
        self.assertNotIn("5小时", html_rst)
        short_s, week_s = console._quota_window_summary(floating_snap, ref_ts, provider="codex", observed_at=obs_ts)
        self.assertIn("满额待激活", short_s)
        self.assertIn("满额待激活", week_s)

        # Filtering activity by the external upgrade verifier (or settled account) surfaces the global reset event
        # and displays both workspace confirmation and global confirmation provenance.
        class UpgradeFeedDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM global_reset_events" in s:
                    return FakeCursor([{
                        "id": 9,
                        "provider": "codex",
                        "detected_at": NOW - 60,
                        "confirmed_at": NOW - 20,
                        "outcome": "confirmed_global_reset",
                        "trigger_account": "acct_a",
                        "verifier_account": "acct_c",
                        "affected_accounts": 4,
                        "detail": {
                            "workspace_confirmed_at": NOW - 45,
                            "workspace_verifier_account": "acct_b",
                            "global_confirmed_at": NOW - 20,
                            "global_verifier_account": "acct_c",
                            "settled_accounts": ["acct_a", "acct_b", "acct_c", "acct_d"],
                            "refreshed_accounts": ["acct_c", "acct_d"],
                        },
                    }])
                if "FROM accounts" in s:
                    return FakeCursor([
                        {"name": n, "provider": "codex", "label": "", "identity": {}, "snap": {"email": f"{n}@example.com"}}
                        for n in ("acct_a", "acct_b", "acct_c", "acct_d")
                    ])
                return FakeCursor([])

        admin = auth.AuthPrincipal("root", "admin", "full", "c", scopes=auth.ALL_SCOPES)
        for target_acct in ("acct_b", "acct_c", "acct_d"):
            with self.subTest(account=target_acct):
                ev_items = console_pages.collect_activity(
                    UpgradeFeedDB(), principal=admin, kinds=["reset"], account=target_acct,
                )
                self.assertEqual(len(ev_items), 1)
                self.assertIn("工作区确认", ev_items[0]["detail"])
                self.assertIn("acct_b", ev_items[0]["detail"])
                self.assertIn("全球确认", ev_items[0]["detail"])
                self.assertIn("acct_c", ev_items[0]["detail"])

    def test_round3_p3_01_overview_rail_cards_detail_consistency_anchor_uncertain_and_budget_delay(self):
        # Overview, sidebar rail, accounts table, and account detail share one unified window/wake
        # status resolver with batch-loaded latest pool wakes, respecting wake anchors (+6s jitter),
        # uncertain / closed-attempted blocks, and rolling-budget due_at delays.
        obs_ts = 1_767_000_000
        ref_ts = obs_ts + 30
        floating_snap = {
            "observed_at": obs_ts,
            "allowed": True,
            "plan": "team",
            "cards": [],
            "groups": {
                "codex": {
                    "blocked": False,
                    "windows": {
                        "primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 18000, "disabled": False},
                        "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 604800, "disabled": False},
                    },
                }
            },
        }
        acct_base = {
            "name": "cx_ui_r3", "provider": "codex", "runner": "oci", "label": "R3 UI",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "probe_configs": {}, "probe_state": {}, "identity": {"user": "u1", "workspace": "ws_1"},
            "last_snapshot": 1, "last_seen": obs_ts + 5, "due_at": ref_ts + 300, "status": "ready", "error": None,
            "failures": 0, "generation": "g1", "trashed_at": None, "trash_reason": "",
        }

        class _ConsoleR3DB:
            def __init__(self, wake_row, snap_doc):
                self.wake_row = wake_row
                self.snap_doc = snap_doc
                self.batch_calls = 0

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM accounts a LEFT JOIN snapshots s" in s:
                    return FakeCursor([dict(acct_base, snap=self.snap_doc)])
                if s.startswith("SELECT * FROM accounts WHERE name=%s"):
                    return FakeCursor([dict(acct_base)])
                if s.startswith("SELECT data FROM snapshots WHERE id=%s") or s.startswith("SELECT * FROM snapshots WHERE id=%s"):
                    return FakeCursor([{"id": 1, "at": obs_ts + 5, "data": self.snap_doc}])
                if "SELECT DISTINCT ON (account, generation, target)" in s:
                    self.batch_calls += 1
                    return FakeCursor([dict(self.wake_row, account="cx_ui_r3", generation="g1", target="codex")])
                if "SELECT DISTINCT ON (target)" in s:
                    return FakeCursor([dict(self.wake_row, target="codex")])
                if "FROM price_catalogs" in s or "FROM probe_policies" in s or "FROM runners" in s or "FROM snapshots WHERE account=%s" in s or "FROM actions" in s or "FROM probe_results" in s or "FROM global_reset_events" in s or "FROM auth_audit_log" in s:
                    return FakeCursor([])
                return FakeCursor([])

        # 1) Compare full dashboard() + account_page() + rail + card + table across all floating phases!
        phase_cases = [
            ("observe_sent", {"state": "observe", "outcome": "sent", "attempts": 1, "due_at": ref_ts + 15, "attempted_at": ref_ts - 5, "context": {}}, "等待锁定"),
            ("unstarted_limit", {"state": "done", "outcome": "unstarted_limit", "attempts": 3, "due_at": ref_ts, "attempted_at": ref_ts - 20, "context": {}}, "已达本轮上限"),
            ("done_uncertain", {"state": "done", "outcome": "uncertain", "attempts": 1, "due_at": ref_ts, "attempted_at": ref_ts - 20, "context": {}}, "结果待确认"),
            ("closed_attempted", {"state": "closed", "outcome": "stopped_by_operator", "attempts": 1, "due_at": ref_ts, "attempted_at": ref_ts - 20, "context": {}}, "结果待确认"),
            ("budget_due_at", {"state": "pending", "outcome": None, "attempts": 0, "due_at": ref_ts + 900, "attempted_at": None, "context": {"wait_reason": "budget_limit", "wait_until": ref_ts + 900}}, "预算冷却等待"),
        ]
        admin = auth.AuthPrincipal("root", "admin", "full", "c", scopes=auth.ALL_SCOPES)
        fake_devs = mock.Mock()
        fake_devs.current.return_value = {}
        for cname, wrow, expect_text in phase_cases:
            with self.subTest(phase=cname):
                fdb = _ConsoleR3DB(wrow, floating_snap)
                tok = console.set_context(console.ViewContext(principal=admin, path="/"))
                try:
                    with mock.patch.object(console, "now", return_value=ref_ts):
                        dash_html = console.dashboard(fdb, "csrf-tok", 0, principal=admin, devices=fake_devs)
                        detail_html = console.account_page(
                            fdb, "cx_ui_r3", 0, "csrf-tok", fake_devs, principal=admin,
                        )
                    active_rows, _ = console._fetch_all_accounts(fdb)
                    row = active_rows[0]
                    rail_html = console._rail_item(row, "codex", "", ref_ts)
                    card_html = console._account_overview_card(row, "csrf-tok", ref_ts)
                    table_html = console._accounts_table(active_rows, "csrf-tok", ref_ts, {})
                    detail_wakes = console._latest_pool_wakes(fdb, row)
                    detail_badge = console._event_badge(row, floating_snap, ref_ts, latest_wakes=detail_wakes)
                    _, _, preview_txt = console._floating_wake_phase(detail_wakes.get("codex"), ref_ts)
                finally:
                    console.reset_context(tok)
                self.assertGreaterEqual(fdb.batch_calls, 1)
                for view_name, html_txt in (
                    ("dashboard", dash_html),
                    ("account_page", detail_html),
                    ("rail", rail_html),
                    ("card", card_html),
                    ("table", table_html),
                    ("detail_badge", detail_badge),
                ):
                    self.assertIn(expect_text, html_txt, f"{cname}/{view_name}")
                    self.assertNotIn("待唤醒 · 满额未计时", html_txt, f"{cname}/{view_name}")
                if cname == "budget_due_at":
                    self.assertIn("滚动预算冷却等待", preview_txt)
                    self.assertIn("滚动预算冷却等待", detail_html)
                if cname in ("done_uncertain", "closed_attempted"):
                    self.assertIn("暂不自动重发", preview_txt)
                    self.assertIn("暂不自动重发", dash_html)
                    self.assertIn("暂不自动重发", detail_html)

        # 2) Confirmed source='wake' anchor +6s jitter (still within +-15s floating tolerance, within ANCHOR_JITTER_SECONDS=12)
        #    MUST NOT display as pending activation ("满额待激活" / "待激活计时" / "待唤醒")!
        anchored_obs = obs_ts + 20
        anchored_ref = anchored_obs + 2
        anchored_snap = {
            "observed_at": anchored_obs,
            "allowed": True,
            "plan": "team",
            "cards": [],
            "window_obs": {
                "codex": {
                    "anchored": {
                        "primary": {"reset": obs_ts + 18000, "locked_at": obs_ts + 16, "dur": 18000, "source": "wake"},
                        "secondary": {"reset": obs_ts + 604800, "locked_at": obs_ts + 16, "dur": 604800, "source": "wake"},
                    }
                }
            },
            "groups": {
                "codex": {
                    "blocked": False,
                    "windows": {
                        # +6s jitter past anchor (obs_ts + 18006 vs anchored_obs + 18000 => diff -14s, inside +-15s floating!)
                        "primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 18006, "disabled": False},
                        "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 604806, "disabled": False},
                    },
                }
            },
        }
        acct_anc = dict(acct_base, last_seen=anchored_obs)
        tone_a, msg_a = console._account_event(acct_anc, anchored_snap, anchored_ref)
        self.assertEqual(tone_a, "badge-info")
        self.assertIn("最近刷新", msg_a)
        self.assertNotIn("待唤醒", msg_a)
        short_a, week_a = console._quota_window_summary(anchored_snap, anchored_ref, provider="codex", observed_at=anchored_obs)
        self.assertNotIn("满额待激活", short_a)
        self.assertNotIn("满额待激活", week_a)
        w5_a = anchored_snap["groups"]["codex"]["windows"]["primary"]
        rst_a = console.fmt_reset_html(
            w5_a["reset"], window=w5_a, ref_ts=anchored_ref, renewing=True,
            provider="codex", observed_at=anchored_obs,
            anchor=console._window_anchor(anchored_snap, "codex", "primary"),
        )
        self.assertNotIn("待激活计时", rst_a)

    def test_round4_matrix13_per_window_console_matching_explicit_wait_reasons_and_unconfirmed_scope(self):
        # Multi-case regression scenario:
        # A) Old primary uncertain wake must NOT pollute an independently floating secondary window.
        # B) Explicit wait_reason distinguishes quota_blocked, waiting_model, budget_limit, split_brain_retry,
        #    never guessing budget_limit from a bare future due_at (and clears stale waiting_model).
        # C) Post-3rd-lock rolling budget wait persisted on floating_episodes renders 预算冷却等待.
        # D) unconfirmed_scope label renders explicitly (never 同工作区提前重置).
        from quota_refresh import console_ui

        self.assertIn("unconfirmed_scope", console_ui.LABELS)
        self.assertNotEqual(console_ui.LABELS["unconfirmed_scope"], console_ui.LABELS["workspace_reset"])

        obs_ts = 1_767_000_000
        ref_ts = obs_ts + 10
        acct_base = {
            "name": "cx_ui_r4", "provider": "codex", "runner": "oci", "label": "R4 UI",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "probe_configs": {}, "probe_state": {}, "identity": {"user": "u1", "workspace": "ws_1"},
            "last_snapshot": 1, "last_seen": obs_ts + 2, "due_at": ref_ts + 300, "status": "ready", "error": None,
            "failures": 0, "generation": "g1", "trashed_at": None, "trash_reason": "",
        }

        # Counterexample A: primary active (70%), secondary floating (100%@obs+604800),
        # latest wake is done/uncertain covering ONLY primary -> secondary shows 待唤醒 · 满额未计时!
        snap_a = {
            "observed_at": obs_ts, "allowed": True, "plan": "team", "cards": [],
            "groups": {"codex": {"blocked": False, "windows": {
                "primary": {"label": "300 min", "minutes": 300, "remaining": 0.7, "unit": "fraction", "reset": obs_ts + 9000, "disabled": False},
                "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 604800, "disabled": False},
            }}},
        }
        primary_uncertain = {
            "state": "done", "outcome": "uncertain", "attempts": 1, "due_at": obs_ts - 50,
            "attempted_at": obs_ts - 150,
            "context": {"signals": ["primary"], "covered_windows": {"primary": {"before_reset": obs_ts - 150, "dur": 18000, "floating": False}}},
        }
        _tone_a, ev_a = console._account_event(acct_base, snap_a, ref_ts, latest_wakes={"codex": primary_uncertain})
        self.assertEqual(ev_a, "待唤醒 · 满额未计时")
        _, lbl_sec, _ = console._floating_wake_phase(primary_uncertain, ref_ts, wid="secondary")
        self.assertEqual(lbl_sec, "待激活计时")
        _, lbl_pri, _ = console._floating_wake_phase(primary_uncertain, ref_ts, wid="primary")
        self.assertEqual(lbl_pri, "结果待确认")

        # Partial settlement window_outcomes={primary: limit, secondary: settled}
        partial_act = {
            "state": "done", "outcome": "unstarted_limit", "attempts": 3, "due_at": obs_ts - 10,
            "attempted_at": obs_ts - 50,
            "context": {"signals": ["primary", "secondary"], "window_outcomes": {"primary": "limit", "secondary": "settled"}},
        }
        self.assertEqual(console._floating_wake_phase(partial_act, ref_ts, wid="primary")[1], "已达本轮上限")
        self.assertEqual(console._floating_wake_phase(partial_act, ref_ts, wid="secondary")[1], "待激活计时")

        # Counterexample B: explicit wait_reason distinguishes quota_blocked vs budget_limit vs waiting_model vs bare due_at!
        snap_both_flt = {
            "observed_at": obs_ts, "allowed": True, "plan": "team", "cards": [],
            "groups": {"codex": {"blocked": False, "windows": {
                "primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 18000, "disabled": False},
                "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 1.0, "unit": "fraction", "reset": obs_ts + 604800, "disabled": False},
            }}},
        }
        for cname, wrow, expect_lbl, forbid_lbl in (
            ("quota_blocked", {"state": "pending", "outcome": None, "attempts": 0, "due_at": ref_ts + 600, "context": {"signals": ["primary"], "wait_reason": "quota_blocked"}}, "额度受阻等待", "预算冷却等待"),
            ("bare_future_due", {"state": "pending", "outcome": None, "attempts": 0, "due_at": ref_ts + 600, "context": {"signals": ["primary"]}}, "排队等待", "预算冷却等待"),
            ("waiting_model", {"state": "pending", "outcome": "waiting_model", "attempts": 0, "due_at": ref_ts + 600, "context": {"signals": ["primary"], "wait_reason": "waiting_model"}}, "等待可用模型", "预算冷却等待"),
            ("budget_limit", {"state": "pending", "outcome": None, "attempts": 0, "due_at": ref_ts + 600, "context": {"signals": ["primary"], "wait_reason": "budget_limit", "wait_until": ref_ts + 600}}, "预算冷却等待", "额度受阻等待"),
        ):
            with self.subTest(wait_case=cname):
                _, lbl, _prev, ev_txt = console._resolve_floating_wake_status(wrow, ref_ts, wid="primary")
                self.assertEqual(lbl, expect_lbl)
                self.assertNotIn(forbid_lbl, ev_txt)

        # Counterexample C: post-3rd-lock rolling budget wait persisted on floating_episodes (no pending row) -> 预算冷却等待!
        import copy as _copy
        snap_ep_budget = _copy.deepcopy(snap_both_flt)
        snap_ep_budget["floating_episodes"] = {
            "codex": {
                "primary": {"start": obs_ts - 1500, "settled_attempt": 3, "settled_at": obs_ts - 599, "reappear_since": obs_ts, "wait_reason": "budget_limit", "wait_until": ref_ts + 300},
                "secondary": {"start": obs_ts - 1500, "settled_attempt": 3, "settled_at": obs_ts - 599, "reappear_since": obs_ts, "wait_reason": "budget_limit", "wait_until": ref_ts + 300},
            }
        }
        _tone_c, ev_c = console._account_event(acct_base, snap_ep_budget, ref_ts, latest_wakes={})
        self.assertIn("预算冷却等待", ev_c)
        self.assertNotIn("待唤醒 · 满额未计时", ev_c)

        # End-to-end engine -> console check: waiting_model transitioning to quota_blocked clears stale waiting_model!
        from quota_refresh import engine
        from test_engine_and_providers import FakeDB, _snap
        acc_e2e = dict(acct_base, name="cx_e2e_r4", targets={"codex": ""}, last_snapshot=None, last_seen=None)
        fdb = FakeDB(acc_e2e)
        at_e = 1000
        cur_e = [dict(_snap(1.0, 19000, 1.0, 605800), models=[])]
        cl_e = mock.Mock()
        cl_e.read.side_effect = lambda: _copy.deepcopy(cur_e[0])
        c0 = engine.Cycle(fdb, dict(fdb.account), "g1", cl_e, clock=lambda: at_e)
        c0.read("poll")
        c0.wake_one()
        act_e, = fdb.actions.values()
        self.assertEqual((act_e["outcome"], act_e["context"].get("wait_reason")), ("waiting_model", "waiting_model"))
        self.assertEqual(console._floating_wake_phase(act_e, at_e + 5, wid="primary")[1], "等待可用模型")
        # Models recover, but sibling secondary window is exhausted (0%) -> quota_blocked MUST clear waiting_model!
        at_e = 1010
        cur_e[0] = _snap(1.0, 19010, 0.0, 605810)
        c1 = engine.Cycle(fdb, dict(fdb.account), "g1", cl_e, clock=lambda: at_e)
        c1.read("poll")
        c1.wake_one()
        act_e, = fdb.actions.values()
        self.assertIsNone(act_e["outcome"])
        self.assertEqual(act_e["context"].get("wait_reason"), "quota_blocked")
        lbl_qb = console._floating_wake_phase(act_e, at_e + 5, wid="primary")[1]
        self.assertEqual(lbl_qb, "额度受阻等待")

    def test_round5_matrix16_per_window_uncertain_and_limit_not_shadowed_by_sibling_sent_across_all_4_views(self):
        # Multi-case regression scenario:
        # 1) Old primary done/uncertain + newer secondary done/sent + primary re-floating:
        #    engine persists `wait_reason="uncertain_blocked"` on primary's floating_episode so ALL 4 console
        #    views (overview _account_event, sidebar _event_badge, card _account_event, detail _floating_wake_phase
        #    badge + preview) show 结果待确认 (NEVER 待唤醒 · 满额未计时)!
        # 2) Same non-shadowing guarantee when primary hit 3rd-attempt unstarted_limit (`limit_unsettled`)
        #    and secondary later succeeded with a newer done/sent action!
        import copy as _copy
        from quota_refresh import engine
        from test_engine_and_providers import FakeDB, _snap

        acc = {
            "name": "cx_ui_r5_m16", "provider": "codex", "runner": "oci", "label": "R5 M16",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "probe_configs": {}, "probe_state": {}, "identity": {"user": "u1", "workspace": "ws_1"},
            "last_snapshot": None, "last_seen": None, "due_at": 0, "status": "ready", "error": None,
            "failures": 0, "generation": "g1", "trashed_at": None, "trash_reason": "",
        }
        fdb = FakeDB(acc)
        at = 900
        cur = [_snap(0.5, 1000, 0.7, 500000)]
        sends = []

        class _M16Cl:
            def read(self): return _copy.deepcopy(cur[0])
            def wake(self, *a, **kw):
                sends.append(at)
                if len(sends) == 1:
                    return "uncertain"
                return "sent"

        cl = _M16Cl()

        def _poll(ts, doc):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(fdb, dict(fdb.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()
            c.schedule()

        # 900 baseline -> 1000 primary natural expiry -> done/uncertain at 1091.
        _poll(900, _snap(0.5, 1000, 0.7, 500000))
        _poll(1000, _snap(1.0, 1000, 0.7, 500000))
        _poll(1091, _snap(1.0, 1000, 0.7, 500000))
        self.assertEqual(sends, [1000])

        # 1200: primary active (100%@19000, fixed), secondary independently floats -> wakes & locks!
        _poll(1200, _snap(1.0, 19000, 1.0, 1200 + 604800))
        _poll(1235, _snap(1.0, 19000, 0.99, 1202 + 604800))
        self.assertEqual(sends, [1000, 1200])

        # 1600..3400: primary re-floats while secondary stays fixed -> engine keeps blocking primary AND persists wait_reason!
        for ts in (1600, 2200, 2800, 3400):
            _poll(ts, _snap(1.0, ts + 18000, 0.99, 1202 + 604800))
        self.assertEqual(sends, [1000, 1200])

        latest_act = max(fdb.actions.values(), key=lambda a: a["id"])
        self.assertEqual((latest_act["state"], latest_act["outcome"]), ("done", "sent"))
        self.assertEqual(latest_act["context"].get("signals"), ["secondary"])
        snap_now = fdb.snapshots[fdb.account["last_snapshot"]]["data"]
        ep_pri = console._window_floating_episode(snap_now, "codex", "primary")
        self.assertEqual((ep_pri or {}).get("wait_reason"), "uncertain_blocked")

        # Verify ALL 4 console surfaces agree: Overview, Sidebar badge, Card event, Detail window badge & preview!
        ref_ts = 3405
        acct_view = dict(fdb.account)
        latest_wakes = {"codex": latest_act}
        # 1) Overview / Card _account_event
        tone_ev, msg_ev = console._account_event(acct_view, snap_now, ref_ts, latest_wakes=latest_wakes)
        self.assertEqual(tone_ev, "badge-amber")
        self.assertIn("结果待确认", msg_ev)
        self.assertNotIn("待唤醒 · 满额未计时", msg_ev)
        # 2) Sidebar / Rail _event_badge HTML
        badge_html = console._event_badge(acct_view, snap_now, ref_ts, latest_wakes=latest_wakes)
        self.assertIn("结果待确认", badge_html)
        self.assertNotIn("待唤醒 · 满额未计时", badge_html)
        # 3 & 4) Detail per-window badge & preview via _floating_wake_phase
        b_cls, b_lbl, b_prev = console._floating_wake_phase(latest_act, ref_ts, wid="primary", ep_info=ep_pri)
        self.assertEqual(b_cls, "badge-amber")
        self.assertEqual(b_lbl, "结果待确认")
        self.assertIn("上次唤醒结果待确认", b_prev)

        # Also verify limit_unsettled persisted on episode is not shadowed by newer sibling done/sent!
        snap_lim = _copy.deepcopy(snap_now)
        snap_lim["floating_episodes"]["codex"]["primary"]["wait_reason"] = "limit_unsettled"
        ep_lim = console._window_floating_episode(snap_lim, "codex", "primary")
        _, msg_lim = console._account_event(acct_view, snap_lim, ref_ts, latest_wakes=latest_wakes)
        self.assertIn("已达本轮上限", msg_lim)
        self.assertIn("已达本轮上限", console._event_badge(acct_view, snap_lim, ref_ts, latest_wakes=latest_wakes))
        _, lbl_lim, prev_lim = console._floating_wake_phase(latest_act, ref_ts, wid="primary", ep_info=ep_lim)
        self.assertEqual(lbl_lim, "已达本轮上限")
        self.assertIn("已达本轮唤醒上限", prev_lim)

    def test_round6_r5_p3_01_console_clears_stale_uncertain_after_verified_consumed_new_cycle(self):
        # After primary natural-expiry uncertain at 1000 -> locked + consumed successor (60%@19002) ->
        # manual_check observes new independent floating reset at 4000 (no new pending action yet, so latest
        # pool action in DB is STILL the old 1000 done/uncertain), ALL console views MUST stop displaying
        # stale "结果待确认 · 暂不自动重发" and agree with engine authorization!
        import copy as _copy
        from quota_refresh import engine
        from test_engine_and_providers import FakeDB, _snap

        acc = {
            "name": "cx_ui_r6_p3_01", "provider": "codex", "runner": "oci", "label": "R6 P3-01",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "probe_configs": {}, "probe_state": {}, "identity": {"user": "u1", "workspace": "ws_1"},
            "last_snapshot": None, "last_seen": None, "due_at": 0, "status": "ready", "error": None,
            "failures": 0, "generation": "g1", "trashed_at": None, "trash_reason": "",
        }
        fdb = FakeDB(acc)
        at = 900
        cur = [_snap(0.5, 1000, 0.7, 500000)]
        sends = []

        class _P301Cl:
            def read(self): return _copy.deepcopy(cur[0])
            def wake(self, *a, **kw): sends.append(at); return "uncertain"

        cl = _P301Cl()

        def _poll(ts, doc, *, check_only=False):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(fdb, dict(fdb.account), "g1", cl, clock=lambda: at)
            c.read("manual_check" if check_only else "poll")
            if not check_only:
                c.wake_one()
            c.schedule(check_only=check_only)

        _poll(900, _snap(0.5, 1000, 0.7, 500000))
        _poll(1000, _snap(1.0, 1000, 0.7, 500000))
        _poll(1002, _snap(0.98, 19002, 0.7, 500000))
        _poll(1602, _snap(0.60, 19002, 0.7, 500000))
        _poll(2202, _snap(0.55, 19002, 0.7, 500000))
        self.assertEqual(sends, [1000])

        # 4000: manual_check observes new independent floating reset -> engine unblocks (no uncertain_blocked),
        # while latest DB wake row is STILL the old 1000 done/uncertain!
        _poll(4000, _snap(1.0, 4000 + 18000, 0.7, 500000), check_only=True)
        self.assertEqual(sends, [1000])
        old_uncertain_act, = fdb.actions.values()
        self.assertEqual((old_uncertain_act["state"], old_uncertain_act["outcome"]), ("done", "uncertain"))
        snap_4000 = fdb.snapshots[fdb.account["last_snapshot"]]["data"]
        ep_4000 = console._window_floating_episode(snap_4000, "codex", "primary")
        self.assertEqual((ep_4000 or {}).get("start"), 4000)
        self.assertIsNone((ep_4000 or {}).get("wait_reason"))

        ref_ts = 4005
        acct_view = dict(fdb.account)
        latest_wakes = {"codex": old_uncertain_act}
        # 1) Overview / Card _account_event
        tone_ev, msg_ev = console._account_event(acct_view, snap_4000, ref_ts, latest_wakes=latest_wakes)
        self.assertEqual(tone_ev, "badge-amber")
        self.assertEqual(msg_ev, "待唤醒 · 满额未计时")
        self.assertNotIn("结果待确认", msg_ev)
        # 2) Sidebar / Rail _event_badge HTML
        badge_html = console._event_badge(acct_view, snap_4000, ref_ts, latest_wakes=latest_wakes)
        self.assertIn("待唤醒 · 满额未计时", badge_html)
        self.assertNotIn("结果待确认", badge_html)
        # 3 & 4) Detail per-window badge & preview via _floating_wake_phase
        b_cls, b_lbl, b_prev = console._floating_wake_phase(
            old_uncertain_act, ref_ts, wid="primary", ep_info=ep_4000, snap=snap_4000, group="codex", obs_ts=4000,
        )
        self.assertEqual(b_cls, "badge-amber")
        self.assertEqual(b_lbl, "待激活计时")
        self.assertNotIn("结果待确认", b_prev)

        # Next scheduled normal poll at 4600 actually wakes cleanly!
        next_due = fdb.account["due_at"]
        _poll(next_due, _snap(1.0, next_due + 18000, 0.7, 500000))
        self.assertEqual(sends, [1000, next_due])


if __name__ == "__main__":
    unittest.main()
