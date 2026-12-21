"""Wave 1 security & authentication hardening tests (S-1 through S-5).

Strictly offline: zero network traffic, zero real accounts or credentials, zero quota spent.
"""
import base64
import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

try:
    from tests.test_engine_and_providers import FakeCursor, FakeDB, _ensure_psycopg_stub, _unwrap
except ImportError:  # pragma: no cover - direct discovery from tests/
    from test_engine_and_providers import FakeCursor, FakeDB, _ensure_psycopg_stub, _unwrap

_ensure_psycopg_stub()

from quota_refresh import (  # noqa: E402
    __main__ as cli_main,
    auth,
    catalog,
    console,
    console_pages,
    console_probes,
    console_ui,
    engine,
    errors,
    imports,
    profiles,
    qr_svg,
    quota,
)

ROOT = Path(__file__).resolve().parent.parent


class InMemoryAdminDB:
    """In-memory PostgreSQL double covering admin_users, admin_sessions, and auth_audit_log with rollback."""

    def __init__(self, *, fail_commit=False, meta_enabled=False):
        self.users = []
        self.sessions = []
        self.audits = []
        self.sqls = []
        self._next_uid = 1
        self._next_aid = 1
        self.fail_commit = fail_commit
        # Commit applies but the acknowledgement is lost (connection drop after COMMIT).
        self.lose_commit_ack = False
        self.meta_enabled = meta_enabled
        self.meta_fp = None
        self.lock_calls = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    @contextmanager
    def transaction(self):
        snap_users = copy.deepcopy(self.users)
        snap_sessions = copy.deepcopy(self.sessions)
        snap_audits = copy.deepcopy(self.audits)
        snap_uid = self._next_uid
        snap_aid = self._next_aid
        snap_meta = self.meta_fp
        try:
            yield
            if self.fail_commit:
                raise OSError("synthetic commit failure")
        except Exception:
            self.users = snap_users
            self.sessions = snap_sessions
            self.audits = snap_audits
            self._next_uid = snap_uid
            self._next_aid = snap_aid
            self.meta_fp = snap_meta
            raise
        if self.lose_commit_ack:
            self.lose_commit_ack = False
            raise OSError("synthetic connection lost after COMMIT")

    def _find_user(self, username):
        for u in self.users:
            if u["username"] == username:
                return u
        return None

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        self.sqls.append(s)
        if s.startswith("CREATE TABLE IF NOT EXISTS console_key_meta"):
            self.meta_enabled = True
        if s.startswith("CREATE TABLE") or s.startswith("ALTER TABLE") or s.startswith("CREATE INDEX"):
            return FakeCursor([])
        if "pg_advisory_xact_lock" in s or "pg_try_advisory_xact_lock" in s:
            self.lock_calls.append(args[0])
            return FakeCursor([{"ok": True}]) if "pg_try" in s else FakeCursor([])
        if s.startswith("SELECT to_regclass('console_key_meta')"):
            return FakeCursor([{"t": "console_key_meta" if self.meta_enabled else None}])
        if s.startswith("SELECT fingerprint FROM console_key_meta"):
            return FakeCursor([{"fingerprint": self.meta_fp}] if self.meta_fp else [])
        if s.startswith("INSERT INTO console_key_meta("):
            if self.meta_enabled:
                self.meta_fp = args[0]
            return FakeCursor([])
        if s.startswith("UPDATE console_key_meta SET fingerprint=%s WHERE id=1 AND fingerprint=%s"):
            if self.meta_fp == args[1]:
                self.meta_fp = args[0]
            return FakeCursor([])
        if s.startswith("SELECT auth_version FROM admin_users WHERE username=%s"):
            u = self._find_user(args[0])
            return FakeCursor([{"auth_version": u["auth_version"]}] if u else [])
        if s.startswith("UPDATE admin_users SET auth_version=auth_version+1 WHERE id=%s"):
            for u in self.users:
                if u["id"] == args[0]:
                    u["auth_version"] += 1
                    return FakeCursor([{"auth_version": u["auth_version"]}])
            return FakeCursor([])
        if s.startswith("UPDATE admin_users SET password_hash=%s WHERE username=%s RETURNING id"):
            u = self._find_user(args[1])
            if not u:
                return FakeCursor([])
            u["password_hash"] = args[0]
            return FakeCursor([{"id": u["id"]}])
        if s.startswith("DELETE FROM admin_sessions WHERE user_id=%s AND token_sha256=%s AND auth_listener='public'"):
            self.sessions = [x for x in self.sessions
                             if not (x["user_id"] == args[0] and x["token_sha256"] == args[1] and x.get("auth_listener") == "public")]
            return FakeCursor([])
        if s.startswith("UPDATE admin_sessions SET auth_version=%s"):
            for x in self.sessions:
                if x["user_id"] == args[-2] and x["token_sha256"] == args[-1]:
                    x["auth_version"] = args[0]
                    if "mfa_verified" in s:
                        x["mfa_verified"] = args[1]
            return FakeCursor([])
        if s.startswith("SELECT id, totp_secret FROM admin_users ORDER BY id"):
            return FakeCursor([{"id": u["id"], "totp_secret": u["totp_secret"]} for u in sorted(self.users, key=lambda x: x["id"])])
        if s.startswith("UPDATE admin_users SET totp_secret=%s WHERE id=%s AND totp_secret=%s"):
            for u in self.users:
                if u["id"] == args[1] and u["totp_secret"] == args[2]:
                    u["totp_secret"] = args[0]
            return FakeCursor([])
        if s.startswith("SELECT 1 AS ok FROM admin_users WHERE username=%s"):
            return FakeCursor([{"ok": 1}] if self._find_user(args[0]) else [])
        if s.startswith("SELECT 1 AS ok FROM admin_users WHERE NOT disabled LIMIT 1"):
            return FakeCursor([{"ok": 1}] if any(not u["disabled"] for u in self.users) else [])
        if s.startswith("SELECT 1 AS ok FROM admin_users LIMIT 1"):
            return FakeCursor([{"ok": 1}] if self.users else [])
        if s.startswith("INSERT INTO admin_users("):
            username, pw_hash, enc_totp, role, created_at = args
            row = {
                "id": self._next_uid,
                "username": username,
                "password_hash": pw_hash,
                "totp_secret": enc_totp,
                "last_totp_step": 0,
                "role": role,
                "disabled": False,
                "created_at": created_at,
                "last_login_at": None,
                "auth_version": 1,
            }
            self._next_uid += 1
            self.users.append(row)
            return FakeCursor([{"id": row["id"], "username": row["username"], "role": row["role"], "created_at": created_at, "auth_version": 1}])
        if s.startswith("INSERT INTO auth_audit_log("):
            at, username, event, client_ip, detail = args
            self.audits.append({
                "id": self._next_aid,
                "at": at,
                "username": username,
                "event": event,
                "client_ip": client_ip,
                "detail": copy.deepcopy(_unwrap(detail)),
            })
            self._next_aid += 1
            return FakeCursor([])
        if "SELECT COUNT(*) AS n FROM auth_audit_log WHERE event='login_failed'" in s:
            if "client_ip=%s" in s:
                cnt = sum(1 for a in self.audits if a["event"] == "login_failed" and a["client_ip"] == args[0] and a["at"] > args[1])
            else:
                cnt = sum(1 for a in self.audits if a["event"] == "login_failed" and a["username"] == args[0] and a["at"] > args[1])
            return FakeCursor([{"n": cnt}])
        if s.startswith("SELECT id, username, password_hash, totp_secret, last_totp_step, role, disabled FROM admin_users WHERE username=%s"):
            u = self._find_user(args[0])
            return FakeCursor([dict(u)] if u else [])
        if s.startswith("SELECT id, username, (totp_secret IS NOT NULL) AS has_totp FROM admin_users WHERE username=%s"):
            u = self._find_user(args[0])
            return FakeCursor([{"id": u["id"], "username": u["username"], "has_totp": u["totp_secret"] is not None}] if u else [])
        if s.startswith("SELECT id, (totp_secret IS NOT NULL) AS has_totp FROM admin_users WHERE username=%s"):
            u = self._find_user(args[0])
            return FakeCursor([{"id": u["id"], "has_totp": u["totp_secret"] is not None}] if u else [])
        if s.startswith("SELECT id, username, totp_secret FROM admin_users ORDER BY id FOR UPDATE"):
            return FakeCursor([{"id": u["id"], "username": u["username"], "totp_secret": u["totp_secret"]} for u in sorted(self.users, key=lambda x: x["id"])])
        if s.startswith("SELECT id, username, role, disabled, (totp_secret IS NOT NULL) AS has_totp, created_at, last_login_at FROM admin_users"):
            return FakeCursor([
                {
                    "id": u["id"],
                    "username": u["username"],
                    "role": u["role"],
                    "disabled": u["disabled"],
                    "has_totp": u["totp_secret"] is not None,
                    "created_at": u["created_at"],
                    "last_login_at": u["last_login_at"],
                }
                for u in sorted(self.users, key=lambda x: x["id"])
            ])
        if s.startswith("SELECT id FROM admin_users WHERE role='admin' AND NOT disabled ORDER BY id FOR UPDATE"):
            return FakeCursor([{"id": u["id"]} for u in self.users if u["role"] == "admin" and not u["disabled"]])
        if s.startswith("SELECT id, role, disabled FROM admin_users WHERE username=%s FOR UPDATE"):
            u = self._find_user(args[0])
            return FakeCursor([{"id": u["id"], "role": u["role"], "disabled": u["disabled"]}] if u else [])
        if s.startswith("UPDATE admin_users SET totp_secret=%s WHERE id=%s"):
            for u in self.users:
                if u["id"] == args[1]:
                    u["totp_secret"] = args[0]
            return FakeCursor([])
        if s.startswith("UPDATE admin_users SET totp_secret=%s, last_totp_step=%s WHERE username=%s RETURNING id"):
            u = self._find_user(args[2])
            if not u:
                return FakeCursor([])
            u["totp_secret"] = args[0]
            u["last_totp_step"] = args[1]
            return FakeCursor([{"id": u["id"]}])
        if s.startswith("UPDATE admin_users SET totp_secret=%s, last_totp_step=0 WHERE username=%s RETURNING id"):
            u = self._find_user(args[1])
            if not u:
                return FakeCursor([])
            u["totp_secret"] = args[0]
            u["last_totp_step"] = 0
            return FakeCursor([{"id": u["id"]}])
        if s.startswith("UPDATE admin_users SET last_totp_step=%s, last_login_at=%s WHERE id=%s AND last_totp_step<%s RETURNING id"):
            step, login_at, uid, guard = args
            for u in self.users:
                if u["id"] == uid and u["last_totp_step"] < guard:
                    u["last_totp_step"] = step
                    u["last_login_at"] = login_at
                    return FakeCursor([{"id": uid}])
            return FakeCursor([])
        if s.startswith("UPDATE admin_users SET last_login_at=%s WHERE id=%s"):
            for u in self.users:
                if u["id"] == args[1]:
                    u["last_login_at"] = args[0]
            return FakeCursor([])
        if s.startswith("UPDATE admin_users SET disabled=%s, role=%s WHERE id=%s"):
            for u in self.users:
                if u["id"] == args[2]:
                    u["disabled"] = args[0]
                    u["role"] = args[1]
            return FakeCursor([])
        if s.startswith("DELETE FROM admin_sessions WHERE user_id=%s AND token_sha256<>%s"):
            self.sessions = [sess for sess in self.sessions if not (sess["user_id"] == args[0] and sess["token_sha256"] != args[1])]
            return FakeCursor([])
        if s.startswith("DELETE FROM admin_sessions WHERE user_id=%s"):
            self.sessions = [sess for sess in self.sessions if sess["user_id"] != args[0]]
            return FakeCursor([])
        if "FROM admin_sessions s JOIN admin_users u" in s:
            now_ts = args[0]
            out = []
            for sess in self.sessions:
                u = next((x for x in self.users if x["id"] == sess["user_id"]), None)
                if u and not u["disabled"] and sess["idle_expires_at"] > now_ts and sess["abs_expires_at"] > now_ts:
                    out.append({**sess, "username": u["username"], "role": u["role"]})
            return FakeCursor(out)
        if "FROM auth_audit_log WHERE event<>'console_action'" in s:
            return FakeCursor([dict(a) for a in reversed(self.audits) if a["event"] != "console_action"][:30])
        return FakeCursor([])


class S1PublicRequireTotpTests(unittest.TestCase):
    def test_env_flag_parsing_fail_closed(self):
        self.assertTrue(auth.public_require_totp({}))
        self.assertTrue(auth.public_require_totp({"QR_PUBLIC_REQUIRE_TOTP": ""}))
        self.assertTrue(auth.public_require_totp({"QR_PUBLIC_REQUIRE_TOTP": "1"}))
        self.assertTrue(auth.public_require_totp({"QR_PUBLIC_REQUIRE_TOTP": "true"}))
        self.assertTrue(auth.public_require_totp({"QR_PUBLIC_REQUIRE_TOTP": "unexpected"}))
        for relaxed in ("0", "false", "FALSE", "off", "Off", "no", " 0 "):
            self.assertFalse(auth.public_require_totp({"QR_PUBLIC_REQUIRE_TOTP": relaxed}), relaxed)
        cfg_default = auth.public_listener_config({"QR_PUBLIC_PORT": "9443", "QR_TLS_CERT": "/c", "QR_TLS_KEY": "/k"})
        self.assertTrue(cfg_default.require_totp)
        pub_default = auth.build_public_backend(cfg_default, key="k" * 40, persistent=False)
        self.assertTrue(pub_default.is_public)
        self.assertTrue(pub_default.require_totp)
        cfg_relaxed = auth.public_listener_config(
            {"QR_PUBLIC_PORT": "9443", "QR_TLS_CERT": "/c", "QR_TLS_KEY": "/k", "QR_PUBLIC_REQUIRE_TOTP": "0"}
        )
        self.assertFalse(cfg_relaxed.require_totp)
        pub_relaxed = auth.build_public_backend(cfg_relaxed, key="k" * 40, persistent=False)
        self.assertFalse(pub_relaxed.require_totp)

    def test_public_login_blocks_user_without_totp_without_locking_account(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            auth.create_admin_user(db, "admin_nototp", "StrongPass#2026", role="admin", enable_totp=False)
            created_totp = auth.create_admin_user(db, "admin_totp", "StrongPass#2026", role="admin", enable_totp=True)
            key_val = auth.console_key()
            limiter = auth.LoginRateLimiter(max_failures=2, window_seconds=300)
            pub = auth.FullAuthBackend(
                9443,
                connect_fn=lambda: db,
                key=key_val,
                public=True,
                allow_bare_ip=True,
                rate_limiter=limiter,
            )
            # Even repeated attempts (> IP_FAILURE_LIMIT and > limiter.max_failures) with valid password
            # MUST NOT record login_failed or lock out the account; instead return clear actionable guidance.
            for _ in range(12):
                resp = pub.handle_auth_post(
                    "/auth/login",
                    {"username": "admin_nototp", "password": "StrongPass#2026", "otp": ""},
                    {"Host": "127.0.0.1:9443"},
                    "203.0.113.10",
                    console.page,
                    console.e,
                    is_tls=True,
                )
                self.assertEqual(resp.status, 403)
                self.assertIn("TOTP", resp.body)
                self.assertIn("SSH", resp.body)
                self.assertIn("安全", resp.body)
            self.assertEqual([a for a in db.audits if a["event"] == "login_failed"], [])
            self.assertEqual(len([a for a in db.audits if a["event"] == "login_blocked_no_totp"]), 12)

            # Account with TOTP logs in cleanly on the same IP (proving no lockout happened).
            otp_code = auth.totp_code_now(created_totp["totp_secret"])
            ok_resp = pub.handle_auth_post(
                "/auth/login",
                {"username": "admin_totp", "password": "StrongPass#2026", "otp": otp_code},
                {"Host": "127.0.0.1:9443"},
                "203.0.113.10",
                console.page,
                console.e,
                is_tls=True,
            )
            self.assertEqual(ok_resp.status, 303)

            # Wrong password on admin_nototp still gets generic failure and records login_failed.
            bad_resp = pub.handle_auth_post(
                "/auth/login",
                {"username": "admin_nototp", "password": "WrongPassword999", "otp": ""},
                {"Host": "127.0.0.1:9443"},
                "203.0.113.11",
                console.page,
                console.e,
                is_tls=True,
            )
            self.assertEqual(bad_resp.status, 403)
            self.assertNotIn("尚未绑定 TOTP", bad_resp.body)
            self.assertEqual(len([a for a in db.audits if a["event"] == "login_failed"]), 1)

            # Explicit QR_PUBLIC_REQUIRE_TOTP=0 relaxes public TOTP enforcement.
            with mock.patch.dict(os.environ, {"QR_PUBLIC_REQUIRE_TOTP": "0"}):
                pub_relax = auth.FullAuthBackend(9443, connect_fn=lambda: db, key=key_val, public=True, allow_bare_ip=True)
                relax_resp = pub_relax.handle_auth_post(
                    "/auth/login",
                    {"username": "admin_nototp", "password": "StrongPass#2026", "otp": ""},
                    {"Host": "127.0.0.1:9443"},
                    "203.0.113.12",
                    console.page,
                    console.e,
                    is_tls=True,
                )
                self.assertEqual(relax_resp.status, 303)

    def test_security_page_highlights_unbound_active_users_when_public_enabled(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            auth.create_admin_user(db, "bound_admin", "StrongPass#2026", role="admin", enable_totp=True)
            auth.create_admin_user(db, "unbound_ops", "StrongPass#2026", role="operator", enable_totp=False)
            auth.create_admin_user(db, "disabled_viewer", "StrongPass#2026", role="viewer", enable_totp=False)
            auth.set_admin_status(db, "disabled_viewer", disabled=True, actor="cli")

            principal = auth.AuthPrincipal("ssh-operator", "admin", "ssh", "csrf123", scopes=auth.ALL_SCOPES)
            pub_cfg = auth.PublicListenerConfig(port=9443, tls_cert="/c", tls_key="/k", require_totp=True)
            tok = console_ui.set_context(console_ui.ViewContext(principal=principal, public=pub_cfg, conn={"kind": "ssh"}))
            try:
                html = console_pages.security_page(db, "csrf123", principal=principal)
            finally:
                console_ui.reset_context(tok)
            self.assertIn("alert alert-err", html)
            self.assertIn("unbound_ops", html)
            self.assertIn("未绑定 · 公网拒登", html)
            self.assertIn("totp-warn-cell", html)
            # Disabled user without TOTP must not appear in the active-user warning banner.
            alert_part = html.split('<div class="kpi-grid">', 1)[0]
            self.assertIn("unbound_ops", alert_part)
            self.assertNotIn("disabled_viewer", alert_part)
            # Unbound active user is sorted ahead of already-bound user.
            body_html = html.split("</style>", 1)[1]
            self.assertLess(body_html.find("totp-warn-cell"), body_html.find("<strong>bound_admin</strong>"))

            # When public listener is disabled, no top red banner is shown.
            off_cfg = auth.PublicListenerConfig(port=0)
            tok = console_ui.set_context(console_ui.ViewContext(principal=principal, public=off_cfg, conn={"kind": "ssh"}))
            try:
                html_off = console_pages.security_page(db, "csrf123", principal=principal)
            finally:
                console_ui.reset_context(tok)
            self.assertNotIn("未绑定 · 公网拒登", html_off)

    def test_cli_admin_create_without_totp_warns_and_access_reports_require_totp(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with mock.patch("quota_refresh.db.connect", return_value=db), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "admin", "create", "ops01", "--password-stdin"]), \
                    mock.patch.object(cli_main.sys, "stdin", io.StringIO("VeryStrongPass#2026\n")), \
                    mock.patch.object(cli_main.sys, "stdout", out_buf), \
                    mock.patch.object(cli_main.sys, "stderr", err_buf):
                rc = cli_main.main()
            self.assertEqual(rc, 0)
            doc = json.loads(out_buf.getvalue())
            self.assertEqual(doc["username"], "ops01")
            self.assertIn("QR_PUBLIC_REQUIRE_TOTP=1", err_buf.getvalue())

            acc_buf = io.StringIO()
            with mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "access"]), \
                    mock.patch.object(cli_main.sys, "stdout", acc_buf):
                rc2 = cli_main.main()
            self.assertEqual(rc2, 0)
            acc = json.loads(acc_buf.getvalue())
            self.assertTrue(acc["public_listener"]["require_totp"])


class S2ConsoleKeyRotateAndTotpDecryptTests(unittest.TestCase):
    def test_rotate_console_key_reencrypts_totp_atomically_and_revokes_ssh(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            old_key = auth.console_key()
            db = InMemoryAdminDB()
            u1 = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            u2 = auth.create_admin_user(db, "ops02", "StrongPass#2026", role="operator", enable_totp=True)
            auth.create_admin_user(db, "viewer03", "StrongPass#2026", role="viewer", enable_totp=False)

            ssh_backend = auth.SshTunnelAuthBackend(8765, session_seed="seed-rot")
            old_cookie, _csrf = ssh_backend._tokens()
            old_ticket = auth.issue_ssh_ticket(key=old_key)
            self.assertIsNotNone(ssh_backend.authenticate({"Cookie": f"qr_admin_8765={old_cookie}"}))

            # Public backend without explicit key picks up disk changes automatically.
            pub_backend = auth.FullAuthBackend(9443, connect_fn=lambda: db, public=True)
            self.assertEqual(pub_backend.key, old_key)

            res = auth.rotate_console_key(db, actor="cli")
            self.assertTrue(res["rotated"])
            self.assertEqual(res["reencrypted_totp_users"], 2)
            self.assertTrue(res["ssh_sessions_revoked"])
            self.assertTrue(any("FOR UPDATE" in sql for sql in db.sqls))

            new_key = auth.console_key()
            self.assertNotEqual(new_key, old_key)
            self.assertEqual(res["instance_id"], auth.console_instance_id(new_key))
            # No leftover temp files.
            self.assertEqual(list(Path(tmp).glob(".console.key.*.tmp")), [])

            # All TOTP secrets decrypt with new_key and fail with old_key.
            for uname, expected_plain in (("admin01", u1["totp_secret"]), ("ops02", u2["totp_secret"])):
                row = db._find_user(uname)
                self.assertEqual(auth.decrypt_totp_secret(row["totp_secret"], key=new_key), expected_plain)
                with self.assertRaises(auth.TotpDecryptError):
                    auth.decrypt_totp_secret(row["totp_secret"], key=old_key)

            # Old SSH cookie and old SSH ticket are immediately invalid.
            self.assertIsNone(ssh_backend.authenticate({"Cookie": f"qr_admin_8765={old_cookie}"}))
            self.assertFalse(auth.verify_and_consume_ssh_ticket(old_ticket))

            # Public login works seamlessly with newly rotated key.
            code1 = auth.totp_code_now(u1["totp_secret"])
            ok = pub_backend._verify_against_db("admin01", "StrongPass#2026", code1, "203.0.113.20")
            self.assertIsInstance(ok, dict)
            self.assertEqual(ok["subject"], "admin01")

    def test_rotate_console_key_preserves_consistency_on_every_failure(self):
        # A. Corrupted TOTP ciphertext -> TotpDecryptError, disk key untouched.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            old_key = auth.console_key()
            db = InMemoryAdminDB()
            u1 = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            db._find_user("admin01")["totp_secret"] = "v1:" + "00" * 16 + ":deadbeef:" + "ff" * 16
            with self.assertRaises(auth.TotpDecryptError):
                auth.rotate_console_key(db)
            self.assertEqual(auth.console_key(), old_key)
            self.assertEqual(list(Path(tmp).glob(".console.key.*.tmp")), [])

        # B. DB transaction COMMIT fails -> disk key untouched, temp file cleaned up.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            old_key = auth.console_key()
            db = InMemoryAdminDB()
            u1 = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            orig_cipher = db._find_user("admin01")["totp_secret"]
            db.fail_commit = True
            with self.assertRaises(OSError):
                auth.rotate_console_key(db)
            self.assertEqual(auth.console_key(), old_key)
            self.assertEqual(db._find_user("admin01")["totp_secret"], orig_cipher)
            self.assertEqual(list(Path(tmp).glob(".console.key.*.tmp")), [])

        # C. os.replace fails after DB commit -> compensating DB rollback restores original ciphertext.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            old_key = auth.console_key()
            db = InMemoryAdminDB()
            u1 = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            orig_cipher = db._find_user("admin01")["totp_secret"]
            with mock.patch("quota_refresh.auth.os.replace", side_effect=OSError("read-only filesystem")):
                with self.assertRaisesRegex(OSError, "已回滚数据库"):
                    auth.rotate_console_key(db)
            self.assertEqual(auth.console_key(), old_key)
            self.assertEqual(db._find_user("admin01")["totp_secret"], orig_cipher)
            self.assertEqual(auth.decrypt_totp_secret(db._find_user("admin01")["totp_secret"], key=old_key), u1["totp_secret"])
            self.assertEqual(list(Path(tmp).glob(".console.key.*.tmp")), [])

    def test_totp_decrypt_error_is_caught_explicitly_on_login_without_throttling(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            key_a = "A" * 44
            key_b = "B" * 44
            (Path(tmp) / "console.key").write_text(key_a + "\n", encoding="utf-8")
            created = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            self.assertTrue(issubclass(auth.TotpDecryptError, ValueError))
            with self.assertRaises(auth.TotpDecryptError):
                auth.decrypt_totp_secret(db._find_user("admin01")["totp_secret"], key=key_b)

            limiter = auth.LoginRateLimiter(max_failures=2, window_seconds=300)
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, key=key_b, public=True, rate_limiter=limiter)
            for _ in range(4):
                resp = pub.handle_auth_post(
                    "/auth/login",
                    {"username": "admin01", "password": "StrongPass#2026", "otp": auth.totp_code_now(created["totp_secret"])},
                    {"Host": "127.0.0.1:9443"},
                    "203.0.113.30",
                    console.page,
                    console.e,
                    is_tls=True,
                )
                self.assertEqual(resp.status, 503)
                self.assertIn("TOTP", resp.body)
                self.assertIn("console.key", resp.body)
                self.assertIn("SSH", resp.body)
                self.assertNotIn("认证服务暂时不可用", resp.body)
            self.assertEqual([a for a in db.audits if a["event"] == "login_failed"], [])
            self.assertEqual(len([a for a in db.audits if a["event"] == "totp_decrypt_failed"]), 4)

    def test_cli_console_key_print_unchanged_and_rotate_flag(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            old_key = auth.console_key()
            out_print = io.StringIO()
            with mock.patch("quota_refresh.db.connect", side_effect=AssertionError("plain console-key must not connect to DB")), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "console-key"]), \
                    mock.patch.object(cli_main.sys, "stdout", out_print):
                self.assertEqual(cli_main.main(), 0)
            self.assertEqual(out_print.getvalue().strip(), old_key)

            db = InMemoryAdminDB()
            auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            out_rot = io.StringIO()
            with mock.patch("quota_refresh.db.connect", return_value=db), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "console-key", "--rotate"]), \
                    mock.patch.object(cli_main.sys, "stdout", out_rot):
                self.assertEqual(cli_main.main(), 0)
            doc = json.loads(out_rot.getvalue())
            self.assertTrue(doc["rotated"])
            self.assertEqual(doc["reencrypted_totp_users"], 1)
            new_key = auth.console_key()
            self.assertNotEqual(new_key, old_key)
            # New raw master key is not leaked to CLI stdout log.
            self.assertNotIn(new_key, out_rot.getvalue())


class S3TwoPhaseTotpQrSvgAndConfirmModalsTests(unittest.TestCase):
    def test_security_page_uses_confirm_modal_for_totp_and_disable_user(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            auth.create_admin_user(db, "admin01", "StrongPass#2026", role="admin", enable_totp=True)
            auth.create_admin_user(db, "ops02", "StrongPass#2026", role="operator", enable_totp=False)
            principal = auth.AuthPrincipal("admin01", "admin", "full", "csrf-xyz", scopes=auth.ALL_SCOPES, user_id=1)
            pub_cfg = auth.PublicListenerConfig(port=9443, tls_cert="/c", tls_key="/k")
            tok = console_ui.set_context(console_ui.ViewContext(principal=principal, public=pub_cfg, conn={"kind": "public"}))
            try:
                html = console_pages.security_page(db, "csrf-xyz", principal=principal)
            finally:
                console_ui.reset_context(tok)
            self.assertNotIn("<script", html)
            for mid in (
                console_ui.modal_id("totp-start", 1),
                console_ui.modal_id("totp-off", 1),
                console_ui.modal_id("totp-start", 2),
                console_ui.modal_id("disable-user", 2),
                console_ui.modal_id("del-user", 2),
            ):
                self.assertIn(f'popovertarget="{mid}"', html)
                self.assertIn(f'id="{mid}" popover="auto"', html)

            # Backend enforces confirm=on for rotate, disable TOTP, and disable user.
            with self.assertRaisesRegex(ValueError, "确认"):
                console_pages.handle_security_post(
                    db, "/security/totp", {"username": "admin01", "action": "rotate"},
                    principal=principal, client_ip="127.0.0.1",
                )
            with self.assertRaisesRegex(ValueError, "确认"):
                console_pages.handle_security_post(
                    db, "/security/totp", {"username": "admin01", "action": "disable"},
                    principal=principal, client_ip="127.0.0.1",
                )
            with self.assertRaisesRegex(ValueError, "确认"):
                console_pages.handle_security_post(
                    db, "/security/user-status", {"username": "ops02", "action": "disable"},
                    principal=principal, client_ip="127.0.0.1",
                )

    def test_two_phase_totp_binding_end_to_end_and_security_invariants(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            created = auth.create_admin_user(db, "admin01", "StrongPass#2026", role="admin", enable_totp=True)
            old_plain = created["totp_secret"]
            old_cipher = db._find_user("admin01")["totp_secret"]
            now_ts = int(time.time())
            db.sessions.append({
                "token_sha256": "a" * 64, "user_id": created["id"], "csrf_token": "c1",
                "issued_at": now_ts - 60, "idle_expires_at": now_ts + 3600, "abs_expires_at": now_ts + 86400,
                "client_ip": "127.0.0.1", "user_agent": "current",
            })
            db.sessions.append({
                "token_sha256": "b" * 64, "user_id": created["id"], "csrf_token": "c2",
                "issued_at": now_ts - 120, "idle_expires_at": now_ts + 3600, "abs_expires_at": now_ts + 86400,
                "client_ip": "198.51.100.7", "user_agent": "other-phone",
            })
            principal = auth.AuthPrincipal(
                "admin01", "admin", "full", "csrf-1", scopes=auth.ALL_SCOPES, user_id=created["id"], session_hash="a" * 64,
            )
            tok = console_ui.set_context(console_ui.ViewContext(principal=principal, conn={"kind": "ssh"}))
            try:
                # Stage 1: start rotation -> MUST NOT overwrite existing totp_secret or revoke sessions.
                stage1_html = console_pages.handle_security_post(
                    db,
                    "/security/totp",
                    {"username": "admin01", "action": "rotate", "confirm": "on"},
                    principal=principal,
                    client_ip="127.0.0.1",
                )
                self.assertEqual(db._find_user("admin01")["totp_secret"], old_cipher)
                self.assertEqual(len(db.sessions), 2)
                self.assertNotIn("<script", stage1_html)
                self.assertIn('action="/security/totp-confirm"', stage1_html)
                self.assertIn("otpauth://totp/", stage1_html)

                qr_match = re.search(r'src="(data:image/svg\+xml;base64,[A-Za-z0-9+/=]+)"', stage1_html)
                self.assertIsNotNone(qr_match)
                svg_xml = base64.b64decode(qr_match.group(1).split(",", 1)[1]).decode("utf-8")
                root = ET.fromstring(svg_xml)
                self.assertTrue(root.tag.endswith("svg"))

                tok_match = re.search(r'name="pending_token" value="([^"]+)"', stage1_html)
                self.assertIsNotNone(tok_match)
                pending_token = tok_match.group(1)
                pending = auth.inspect_pending_totp_token(pending_token, expected_username="admin01", expected_actor="admin01")
                self.assertNotEqual(pending["secret"], old_plain)

                # Stage 2 (bad OTP): keeps pending UI + clear error, leaves DB & sessions untouched!
                bad_code = "000000" if auth.totp_code_now(pending["secret"]) != "000000" else "999999"
                bad_html = console_pages.handle_security_post(
                    db,
                    "/security/totp-confirm",
                    {"username": "admin01", "pending_token": pending_token, "otp": bad_code},
                    principal=principal,
                    client_ip="127.0.0.1",
                )
                self.assertIn("6 位动态口令校验未通过", bad_html)
                self.assertIn(pending_token, bad_html)
                self.assertEqual(db._find_user("admin01")["totp_secret"], old_cipher)
                self.assertEqual(len(db.sessions), 2)

                # Security checks: tampered token, cross-user, cross-actor, expired token all rejected.
                with self.assertRaises(ValueError):
                    auth.inspect_pending_totp_token(pending_token[:-2] + ("ff" if pending_token.endswith("00") else "00"))
                with self.assertRaises(ValueError):
                    auth.inspect_pending_totp_token(pending_token, expected_username="other_user")
                with self.assertRaises(ValueError):
                    auth.inspect_pending_totp_token(pending_token, expected_actor="other_actor")
                with self.assertRaises(ValueError):
                    auth.inspect_pending_totp_token(pending_token, now_ts=pending["exp"] + 1)

                # Stage 2 (valid OTP): writes encrypted secret + last_totp_step, revokes other sessions, audits!
                good_code = auth.totp_code_now(pending["secret"])
                ok_html = console_pages.handle_security_post(
                    db,
                    "/security/totp-confirm",
                    {"username": "admin01", "pending_token": pending_token, "otp": good_code},
                    principal=principal,
                    client_ip="127.0.0.1",
                )
                self.assertIn("已验证并生效", ok_html)
                updated_row = db._find_user("admin01")
                self.assertEqual(auth.decrypt_totp_secret(updated_row["totp_secret"]), pending["secret"])
                self.assertGreater(updated_row["last_totp_step"], 0)
                # Only current session ("a"*64) remains.
                self.assertEqual([s["token_sha256"] for s in db.sessions], ["a" * 64])
                self.assertTrue(any(a["event"] == "totp_rotated" and a["detail"].get("verified") is True for a in db.audits))

                # Replaying the already-consumed pending_token is rejected.
                with self.assertRaisesRegex(ValueError, "已生效|重复"):
                    console_pages.handle_security_post(
                        db,
                        "/security/totp-confirm",
                        {"username": "admin01", "pending_token": pending_token, "otp": good_code},
                        principal=principal,
                        client_ip="127.0.0.1",
                    )
            finally:
                console_ui.reset_context(tok)

    @staticmethod
    def _decode_and_verify_qr_matrix(grid):
        size = len(grid)
        ver = (size - 17) // 4
        assert size == 17 + 4 * ver
        # Verify 3 finder patterns (7x7) and 1-module white separators.
        for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
            for dr in range(-1, 8):
                for dc in range(-1, 8):
                    r, c = top + dr, left + dc
                    if 0 <= r < size and 0 <= c < size:
                        in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                        expected = in_outer and (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                        assert grid[r][c] is expected, f"Finder mismatch at ({r},{c})"
        # Timing patterns & mandatory dark module.
        for i in range(8, size - 8):
            assert grid[6][i] is (i % 2 == 0)
            assert grid[i][6] is (i % 2 == 0)
        assert grid[4 * ver + 9][8] is True

        # Format info (both redundant copies).
        coords_a = (
            (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
        )
        fmt_a = 0
        for r, c in coords_a:
            fmt_a = (fmt_a << 1) | int(grid[r][c])
        fmt_b = 0
        for i in range(7):
            fmt_b = (fmt_b << 1) | int(grid[size - 1 - i][8])
        for i in range(8):
            fmt_b = (fmt_b << 1) | int(grid[8][size - 8 + i])
        assert fmt_a == fmt_b
        mask_id = ((fmt_a ^ 0x5412) >> 10) & 0x7
        assert qr_svg._format_bits(mask_id) == fmt_a
        if ver >= 7:
            vb1 = vb2 = 0
            for bit_idx in range(18):
                r = bit_idx // 3
                c = size - 11 + (bit_idx % 3)
                vb1 |= int(grid[r][c]) << bit_idx
                vb2 |= int(grid[c][r]) << bit_idx
            assert vb1 == vb2 == qr_svg._version_bits(ver)

        # Unmask, de-interleave, verify all Reed-Solomon syndromes == 0, and decode payload.
        _, is_func = qr_svg._make_function_matrix(ver)
        fn = qr_svg._MASK_FNS[mask_id]
        bits = []
        col = size - 1
        upward = True
        while col > 0:
            if col == 6:
                col -= 1
            for r in (range(size - 1, -1, -1) if upward else range(size)):
                for dc in (0, -1):
                    c = col + dc
                    if not is_func[r][c]:
                        bits.append(int(grid[r][c] ^ fn(r, c)))
            col -= 2
            upward = not upward
        ec_len, groups = qr_svg._ECC_M_BLOCKS[ver]
        total_cw = sum(cnt * (dcw + ec_len) for cnt, dcw in groups)
        cw = [sum(bits[i * 8 + j] << (7 - j) for j in range(8)) for i in range(total_cw)]
        block_sizes = [dcw for cnt, dcw in groups for _ in range(cnt)]
        data_blocks = [[] for _ in block_sizes]
        ec_blocks = [[] for _ in block_sizes]
        pos = 0
        for i in range(max(block_sizes)):
            for b_idx, b_len in enumerate(block_sizes):
                if i < b_len:
                    data_blocks[b_idx].append(cw[pos])
                    pos += 1
        for i in range(ec_len):
            for b_idx in range(len(block_sizes)):
                ec_blocks[b_idx].append(cw[pos])
                pos += 1
        for dblk, eblk in zip(data_blocks, ec_blocks):
            full = dblk + eblk
            for j in range(ec_len):
                root = qr_svg._GF_EXP[j]
                val = 0
                for coeff in full:
                    val = qr_svg._gf_mul(val, root) ^ coeff
                assert val == 0, f"RS syndrome non-zero at V{ver} root {j}"
        raw_data = [b for dblk in data_blocks for b in dblk]
        dbits = "".join(f"{b:08b}" for b in raw_data)
        assert int(dbits[:4], 2) == 0b0100
        c_bits = 8 if ver <= 9 else 16
        length = int(dbits[4:4 + c_bits], 2)
        return ver, bytes(int(dbits[4 + c_bits + i * 8:4 + c_bits + (i + 1) * 8], 2) for i in range(length))

    def test_qr_svg_generator_standards_compliance_and_roundtrip_decode(self):
        uris = [
            "otpauth://totp/QR:u?secret=JBSWY3DP",
            auth.totp_provisioning_uri("admin", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
            auth.totp_provisioning_uri("user01.operator-prod_2026", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", issuer="QuotaRefresh-Ops"),
            auth.totp_provisioning_uri("long_" + "a" * 42, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", issuer="QuotaRefresh-" + "X" * 90),
            "otpauth://totp/QuotaRefresh:max?" + "p=" + "Z" * 340,
        ]
        seen_versions = set()
        for uri in uris:
            ver, _mask, grid = qr_svg.encode_qr(uri)
            seen_versions.add(ver)
            dec_ver, dec_bytes = self._decode_and_verify_qr_matrix(grid)
            self.assertEqual(dec_ver, ver)
            self.assertEqual(dec_bytes.decode("utf-8"), uri)

            svg = qr_svg.qr_svg(uri, quiet_zone=4)
            root = ET.fromstring(svg)
            self.assertTrue(root.tag.endswith("svg"))
            dim = len(grid) + 8
            self.assertEqual(root.attrib["viewBox"], f"0 0 {dim} {dim}")
            path_el = next(el for el in root if el.tag.endswith("path"))
            # Every drawn module coordinate respects the 4-module quiet zone on all 4 sides.
            coords = [(int(x), int(y), int(w)) for x, y, w in re.findall(r"M(\d+),(\d+)h(\d+)v1", path_el.attrib["d"])]
            self.assertTrue(coords)
            for x, y, w in coords:
                self.assertGreaterEqual(x, 4)
                self.assertGreaterEqual(y, 4)
                self.assertLessEqual(x + w, dim - 4)
                self.assertLessEqual(y + 1, dim - 4)

            data_uri = qr_svg.qr_svg_data_uri(uri)
            self.assertTrue(data_uri.startswith("data:image/svg+xml;base64,"))
            self.assertEqual(base64.b64decode(data_uri.split(",", 1)[1]).decode("utf-8"), svg)

        # Ensure multiple versions including >=7 (with Version Information blocks) and >=10 (16-bit length) were covered.
        self.assertTrue(any(v >= 7 for v in seen_versions))
        self.assertTrue(any(v >= 10 for v in seen_versions))
        with self.assertRaises(ValueError):
            qr_svg.encode_qr("")

    def test_http_two_phase_totp_keeps_default_csp_and_requires_admin(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            auth.create_admin_user(db, "admin01", "StrongPass#2026", role="admin", enable_totp=False)
            key_val = auth.console_key()
            ssh_backend = auth.SshTunnelAuthBackend(0, key=key_val, session_seed="seed-s3-http")
            with mock.patch("quota_refresh.console.connect", side_effect=lambda: db):
                srv, _ = console.build_http_server(0, "127.0.0.1", auth_backend=ssh_backend)
                port = srv.server_address[1]
                ssh_backend.port = port
                ssh_backend.cookie_name = f"qr_admin_{port}"
                t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                t.start()
                self.addCleanup(t.join, 3)
                self.addCleanup(srv.server_close)
                self.addCleanup(srv.shutdown)

                cookie_val, csrf = ssh_backend._tokens()
                headers = {
                    "Cookie": f"qr_admin_{port}={cookie_val}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Content-Type": "application/x-www-form-urlencoded",
                }
                # Stage 1 over HTTP
                c = HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    c.request("POST", "/security/totp", urlencode({
                        "csrf": csrf, "username": "admin01", "action": "rotate", "confirm": "on",
                    }), headers)
                    r = c.getresponse()
                    body1 = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                    self.assertIn("data:image/svg+xml;base64,", body1)
                    self.assertIsNone(db._find_user("admin01")["totp_secret"])
                finally:
                    c.close()

                pending_token = re.search(r'name="pending_token" value="([^"]+)"', body1).group(1)
                pending = auth.inspect_pending_totp_token(pending_token, expected_username="admin01", key=key_val)
                otp_code = auth.totp_code_now(pending["secret"])

                # Stage 2 over HTTP
                c = HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    c.request("POST", "/security/totp-confirm", urlencode({
                        "csrf": csrf, "username": "admin01", "pending_token": pending_token, "otp": otp_code,
                    }), headers)
                    r = c.getresponse()
                    body2 = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                    self.assertIn("已验证并生效", body2)
                    self.assertEqual(auth.decrypt_totp_secret(db._find_user("admin01")["totp_secret"], key=key_val), pending["secret"])
                finally:
                    c.close()


class S4SshCookieExpiryAndThrottleRefreshTests(unittest.TestCase):
    def test_ssh_cookie_issued_at_idle_abs_expiry_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            backend = auth.SshTunnelAuthBackend(8765, key="k" * 40, session_seed="seed-s4")
            t0 = 1_800_000_000
            cookie, csrf = backend._tokens(issued_at=t0, last_active=t0, now_ts=t0)
            self.assertTrue(cookie.startswith(f"v2.{t0}.{t0}."))

            # Within refresh throttle (< 300s): authenticates without emitting Set-Cookie.
            p_fast = backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + 299)
            self.assertIsNotNone(p_fast)
            self.assertEqual(p_fast.csrf_token, csrf)
            self.assertEqual(p_fast.refresh_cookie, "")

            # At/after 300s: authenticates AND emits refreshed Set-Cookie preserving original issued_at & CSRF.
            p_ref = backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + 300)
            self.assertIsNotNone(p_ref)
            self.assertEqual(p_ref.csrf_token, csrf)
            self.assertIn(f"qr_admin_8765=v2.{t0}.{t0 + 300}.", p_ref.refresh_cookie)
            refreshed_val = p_ref.refresh_cookie.split(";", 1)[0].split("=", 1)[1]

            # Idle expiry boundary: 12h - 1s passes, 12h exact fails.
            self.assertIsNotNone(backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + auth.SSH_IDLE_TTL - 1))
            self.assertIsNone(backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + auth.SSH_IDLE_TTL))

            # Refreshed cookie extends idle window past original t0 + 12h.
            self.assertIsNotNone(backend.authenticate({"Cookie": f"qr_admin_8765={refreshed_val}"}, now_ts=t0 + auth.SSH_IDLE_TTL + 100))

            # Absolute expiry boundary: even with recent last_active, >= 7 days from issued_at MUST fail.
            near_abs_la = t0 + auth.SSH_ABS_TTL - 10
            c_near, _ = backend._tokens(issued_at=t0, last_active=near_abs_la, now_ts=near_abs_la)
            self.assertIsNotNone(backend.authenticate({"Cookie": f"qr_admin_8765={c_near}"}, now_ts=t0 + auth.SSH_ABS_TTL - 1))
            self.assertIsNone(backend.authenticate({"Cookie": f"qr_admin_8765={c_near}"}, now_ts=t0 + auth.SSH_ABS_TTL))

            # Tampering, legacy bare hex cookie, or future timestamps are all rejected.
            parts = cookie.split(".")
            for bad in (
                f"v2.{t0 + 1}.{parts[2]}.{parts[3]}",
                f"v2.{parts[1]}.{t0 + 1}.{parts[3]}",
                f"v2.{parts[1]}.{parts[2]}.{'0' * 64}",
                "a" * 64,
                f"v1.{parts[1]}.{parts[2]}.{parts[3]}",
            ):
                self.assertIsNone(backend.authenticate({"Cookie": f"qr_admin_8765={bad}"}, now_ts=t0 + 10), bad)
            future_cookie, _ = backend._tokens(issued_at=t0 + 500, last_active=t0 + 500, now_ts=t0 + 500)
            self.assertIsNone(backend.authenticate({"Cookie": f"qr_admin_8765={future_cookie}"}, now_ts=t0))

            # Logout epoch rotation immediately invalidates valid cookies.
            backend.revoke_all_sessions()
            self.assertIsNone(backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + 10))

    def test_http_server_writes_refreshed_ssh_cookie_only_after_throttle_interval(self):
        class MinimalDB:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def execute(self, sql, args=()):
                return FakeCursor([])

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch("quota_refresh.console.connect", side_effect=MinimalDB):
            backend = auth.SshTunnelAuthBackend(0, key="k" * 40, session_seed="seed-http-s4", refresh_interval=300)
            srv, _ = console.build_http_server(0, "127.0.0.1", auth_backend=backend)
            port = srv.server_address[1]
            backend.port = port
            backend.cookie_name = f"qr_admin_{port}"
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self.addCleanup(t.join, 3)
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

            now_ts = int(time.time())
            fresh_cookie, _ = backend._tokens(issued_at=now_ts - 60, last_active=now_ts - 60, now_ts=now_ts)
            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("GET", "/", headers={"Cookie": f"qr_admin_{port}={fresh_cookie}"})
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 200)
                self.assertIsNone(r.getheader("Set-Cookie"))
            finally:
                c.close()

            orig_iat = now_ts - 1000
            stale_cookie, _ = backend._tokens(issued_at=orig_iat, last_active=now_ts - 400, now_ts=now_ts)
            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("GET", "/", headers={"Cookie": f"qr_admin_{port}={stale_cookie}"})
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 200)
                set_cookie = r.getheader("Set-Cookie") or ""
                self.assertIn(f"qr_admin_{port}=v2.{orig_iat}.", set_cookie)
                self.assertIn("HttpOnly", set_cookie)
            finally:
                c.close()


class S5DefenseInDepthTests(unittest.TestCase):
    def test_redact_secrets_and_redact_obj_cover_all_secret_shapes(self):
        jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyMDEifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        raw = (
            "HTTP 401 failed: "
            f"sk-ant-ort01-secretClaudeToken987654321 "
            f"sk-proj-OpenAISecretKey9876543210abcdef "
            f"ya29.a0AfH6SMB_googleAccessSecret123456 "
            f"1//0gGoogleRefreshSecretToken123456 "
            f"{jwt} "
            "Authorization: Bearer topSecretBearerValue999 "
            "X-Console-Key: superSecretMasterKeyValue123456789 "
            '{"refresh_token": "rt_secret_val_1", "access_token": "at_secret_val_2", "id_token": "idt_secret_val_3"} '
            "refresh_token=query_rt_secret_99&code=invalid_grant "
            "Cookie: __Host-qr_session=sessSecretValue12345"
        )
        cleaned = errors.redact_secrets(raw)
        for leak in (
            "sk-ant-ort01", "secretClaudeToken", "sk-proj-OpenAI", "ya29.a0AfH6",
            "1//0gGoogle", "eyJhbGci", "SflKxwRJSMe", "topSecretBearerValue",
            "superSecretMasterKeyValue", "rt_secret_val_1", "at_secret_val_2",
            "idt_secret_val_3", "query_rt_secret_99", "sessSecretValue12345",
        ):
            self.assertNotIn(leak, cleaned, f"Leaked {leak!r} in {cleaned!r}")
        # Safe metadata and error codes stay intact.
        self.assertIn("HTTP 401", cleaned)
        self.assertIn("invalid_grant", cleaned)
        self.assertIn("[REDACTED]", cleaned)

        safe_msg = "Codex: workspace deactivated [HTTP 403 · deactivated_workspace] refresh_token_reused"
        self.assertEqual(errors.redact_secrets(safe_msg), safe_msg)

        ev_obj = {
            "primary": {"label": "5h Authorization: Bearer leakBearer12345", "observation": "advanced"},
            "nested": [{"refresh_token": "secret-nested-rt", "note": "ya29.secretGoogleTok123456"}],
        }
        redacted_obj = errors.redact_obj(ev_obj)
        dumped = json.dumps(redacted_obj)
        for leak in ("leakBearer12345", "secret-nested-rt", "ya29.secretGoogleTok"):
            self.assertNotIn(leak, dumped)
        self.assertEqual(redacted_obj["primary"]["observation"], "advanced")

    def test_secrets_never_persisted_to_accounts_error_actions_evidence_or_displayed(self):
        acct = {
            "name": "codex_redact01", "provider": "codex", "runner": "r1", "enabled": True,
            "status": "ready", "failures": 0, "generation": "g1",
        }

        class FailDB(FakeDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "SELECT MIN(expires) AS expiry FROM actions" in s:
                    return FakeCursor([{"expiry": None}])
                if s.startswith("UPDATE accounts SET status=%s,error=%s"):
                    self.account["status"] = args[0]
                    self.account["error"] = args[1]
                    return FakeCursor([])
                return super().execute(sql, args)

        fdb = FailDB(acct)
        exc = quota.ProviderError("upstream error sk-ant-ort01-secretLeak98765 Authorization: Bearer leakTok999999")
        engine.failure(fdb, acct, exc, 1_800_000_000)
        persisted_err = fdb.account["error"]
        self.assertNotIn("sk-ant-ort01", persisted_err)
        self.assertNotIn("leakTok999999", persisted_err)
        self.assertIn("[REDACTED]", persisted_err)

        # describe_error also redacts legacy/raw inputs at display exit.
        desc = errors.describe_error("legacy raw ya29.leakedGoogleToken123456789 [HTTP 401]")
        self.assertNotIn("ya29.leakedGoogleToken", desc["raw"])
        self.assertEqual(desc["category"], "auth_expired")

        # ProbeRunner also redacts errors persisted to probe_jobs.error.
        probe_errs = []

        class ProbeErrDB:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def execute(self, sql, args=()):
                if "INSERT INTO probe_jobs" in sql and "error" in sql:
                    probe_errs.append(args[-1])
                return FakeCursor([])

        pr = console_probes.ProbeRunner()
        try:
            jid_p = pr.start(
                lambda: ProbeErrDB(),
                lambda *a, **k: (_ for _ in ()).throw(RuntimeError("probe boom X-Console-Key: secretKeyVal999999")),
                account="codex_redact01",
                pool="codex",
                template="minimal",
            )
            deadline = time.time() + 5
            while pr.has_active() and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(probe_errs)
            self.assertNotIn("secretKeyVal999999", probe_errs[-1])
            self.assertIn("[REDACTED]", probe_errs[-1])
            self.assertNotIn("secretKeyVal999999", pr.jobs[jid_p]["error"])
        finally:
            pr.shutdown(wait=True)

        # actions.evidence written by Cycle.observe is scrubbed through redact_obj.
        ev_written = []

        class ObsDB(FakeDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "UPDATE actions SET state=%s,outcome=%s,evidence=%s" in s:
                    ev_written.append(_unwrap(args[2]))
                return super().execute(sql, args)

        odb = ObsDB(acct)
        odb.actions[1] = {
            "id": 1, "account": "codex_redact01", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "e1", "state": "observe", "due_at": 1_800_000_000, "created_at": 1_799_999_990,
            "attempted_at": 1_799_999_995, "attempts": 1, "outcome": "sent", "expires": None,
            "context": {
                "before": {"primary": {"label": "5h sk-ant-ort01-secretEvidence999", "minutes": 300, "reset": 1_800_000_100}},
                "signals": ["primary"],
            },
        }
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen, cyc.a = odb, "codex_redact01", "g1", acct
        snap = {"groups": {"codex": {"windows": {"primary": {"label": "5h ya29.secretLabel123456789", "minutes": 300, "reset": 1_800_018_000}}}}}
        cyc.observe(snap, 1_800_000_000)
        self.assertTrue(ev_written)
        ev_dump = json.dumps(ev_written[0])
        self.assertNotIn("sk-ant-ort01", ev_dump)
        self.assertNotIn("ya29.secretLabel", ev_dump)

        # ImportJobs redacts exception text before storing detail.
        class ImportDB:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def execute(self, sql, args=()):
                return FakeCursor([])

        jobs = imports.ImportJobs()
        entries = imports.split_credential_entries("codex", "rt_dummy_token_entry")
        jid = jobs.start(
            "codex", entries, runner="r1",
            connect_fn=lambda: ImportDB(),
            import_fn=lambda *a, **k: (_ for _ in ()).throw(ValueError("failed with Authorization: Bearer secretImportLeak999")),
            add_fn=lambda *a, **k: "codex_pending_1",
            remove_fn=lambda *a, **k: None,
        )
        deadline = time.time() + 5
        while jobs.has_active() and time.time() < deadline:
            time.sleep(0.02)
        detail = jobs.get(jid)["results"][0]["detail"]
        self.assertNotIn("secretImportLeak999", detail)
        self.assertIn("[REDACTED]", detail)

    def test_bootstrap_token_lifecycle_and_public_bootstrap_rejects_console_key(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = InMemoryAdminDB()
            master = auth.console_key()
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, key=master, public=True, allow_bare_ip=True)

            # Login page renders bootstrap form referencing admin bootstrap-token (not console-key input).
            login_html = pub.render_login_page(console.page, console.e, is_tls=True, headers={"Host": "127.0.0.1:9443"})
            self.assertIn("admin bootstrap-token", login_html)
            self.assertIn('name="bootstrap_token"', login_html)

            # Raw console.key is rejected on /auth/bootstrap!
            rej = pub.handle_auth_post(
                "/auth/bootstrap",
                {"bootstrap_token": master, "username": "admin", "password": "UltraStrongPass#2026", "enable_totp": "on"},
                {"Host": "127.0.0.1:9443"},
                "203.0.113.40",
                console.page,
                console.e,
                is_tls=True,
            )
            self.assertEqual(rej.status, 403)
            self.assertIn("bootstrap-token", rej.body)
            self.assertEqual(db.users, [])

            # CLI issues a short-lived one-time bootstrap token.
            out_buf = io.StringIO()
            with mock.patch("quota_refresh.db.connect", return_value=db), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "admin", "bootstrap-token", "--ttl", "300"]), \
                    mock.patch.object(cli_main.sys, "stdout", out_buf):
                self.assertEqual(cli_main.main(), 0)
            tok_doc = json.loads(out_buf.getvalue())
            boot_tok = tok_doc["bootstrap_token"]
            self.assertTrue(boot_tok.startswith("bt1."))
            self.assertEqual(tok_doc["expires_in"], 300)
            self.assertTrue(tok_doc["single_use"])

            # Public bootstrap with require_totp=True rejects missing enable_totp WITHOUT burning the token.
            no_totp = pub.handle_auth_post(
                "/auth/bootstrap",
                {"bootstrap_token": boot_tok, "username": "admin", "password": "UltraStrongPass#2026"},
                {"Host": "127.0.0.1:9443"},
                "203.0.113.40",
                console.page,
                console.e,
                is_tls=True,
            )
            self.assertEqual(no_totp.status, 400)
            self.assertIn("TOTP", no_totp.body)
            self.assertEqual(db.users, [])

            # Valid one-time token with TOTP succeeds and displays QR SVG + Base32 secret.
            ok = pub.handle_auth_post(
                "/auth/bootstrap",
                {"bootstrap_token": boot_tok, "username": "admin", "password": "UltraStrongPass#2026", "enable_totp": "on"},
                {"Host": "127.0.0.1:9443"},
                "203.0.113.40",
                console.page,
                console.e,
                is_tls=True,
            )
            self.assertEqual(ok.status, 200)
            self.assertIn("data:image/svg+xml;base64,", ok.body)
            self.assertEqual(len(db.users), 1)
            self.assertIsNotNone(db.users[0]["totp_secret"])

            # Replaying the exact same bootstrap token is blocked even if admin_users were empty again.
            db.users.clear()
            replay = pub.handle_auth_post(
                "/auth/bootstrap",
                {"bootstrap_token": boot_tok, "username": "admin2", "password": "UltraStrongPass#2026", "enable_totp": "on"},
                {"Host": "127.0.0.1:9443"},
                "203.0.113.40",
                console.page,
                console.e,
                is_tls=True,
            )
            self.assertEqual(replay.status, 403)

            # Expired bootstrap token is rejected.
            exp_tok = auth.issue_bootstrap_token(ttl=60, key=master, now_ts=1_700_000_000)
            self.assertFalse(auth.verify_and_consume_bootstrap_token(exp_tok, key=master, now_ts=1_700_000_061))

            # CLI refuses to issue bootstrap-token once an admin exists.
            auth.create_admin_user(db, "existing_admin", "UltraStrongPass#2026", enable_totp=True)
            with mock.patch("quota_refresh.db.connect", return_value=db), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "admin", "bootstrap-token"]):
                with self.assertRaisesRegex(ValueError, "管理员已存在"):
                    cli_main.main()

    def test_systemd_unit_hardening_csp_and_packaging_contracts(self):
        # 1. DEFAULT_CSP MUST remain completely unchanged.
        self.assertEqual(
            auth.DEFAULT_CSP,
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )

        # 2. systemd worker unit includes all 11 defense-in-depth directives and NEVER sets RestrictNamespaces.
        unit_text = (ROOT / "deploy" / "quota-refresh-worker.service").read_text(encoding="utf-8")
        active_lines = [line.strip() for line in unit_text.splitlines() if line.strip() and not line.strip().startswith("#")]
        required_directives = (
            "CapabilityBoundingSet=",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "ProtectClock=yes",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "RestrictRealtime=yes",
            "PrivateDevices=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        )
        for directive in required_directives:
            self.assertIn(directive, active_lines, f"Missing systemd directive: {directive}")
        self.assertFalse(any(line.startswith("RestrictNamespaces=") for line in active_lines))

        # 3. Packaging covers qr_svg.py automatically.
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("!quota_refresh/*.py", dockerignore)
        install_sh = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        self.assertIn("quota_refresh/*.py", install_sh)
        self.assertTrue((ROOT / "quota_refresh" / "qr_svg.py").is_file())
        self.assertEqual(len(catalog.app_release()), 16)

        # 4. Dockerfile mentions optional digest pinning without fabricating a fake digest hash.
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM debian:trixie-slim", dockerfile)
        self.assertFalse(re.search(r"@sha256:[0-9a-f]{64}", dockerfile))


class SessionAdminDB(InMemoryAdminDB):
    """Adds admin_sessions INSERT ... SELECT / resolve semantics used by PostgresSessionStore."""

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        if s.startswith("INSERT INTO admin_sessions("):
            digest, csrf, now_ts, idle, absx, ip, ua, listener, mfa, version, uid = args
            u = next((x for x in self.users if x["id"] == uid and not x["disabled"]), None)
            if not u:
                return FakeCursor([])
            self.sessions.append({
                "token_sha256": digest, "user_id": uid, "csrf_token": csrf, "issued_at": now_ts,
                "idle_expires_at": idle, "abs_expires_at": absx, "client_ip": ip, "user_agent": ua,
                "auth_listener": listener,
                "mfa_verified": (u["totp_secret"] is not None) if mfa is None else bool(mfa),
                "auth_version": u["auth_version"] if version is None else int(version),
            })
            return FakeCursor([{"token_sha256": digest}])
        if s.startswith("DELETE FROM admin_sessions WHERE idle_expires_at<=%s"):
            self.sessions = [x for x in self.sessions if x["idle_expires_at"] > args[0] and x["abs_expires_at"] > args[1]]
            return FakeCursor([])
        if s.startswith("SELECT s.token_sha256, s.user_id, s.csrf_token, s.idle_expires_at, s.abs_expires_at, s.auth_listener"):
            for x in self.sessions:
                if x["token_sha256"] == args[0]:
                    u = next(y for y in self.users if y["id"] == x["user_id"])
                    return FakeCursor([{**x, "username": u["username"], "role": u["role"], "disabled": u["disabled"],
                                        "user_auth_version": u["auth_version"],
                                        "user_has_totp": u["totp_secret"] is not None}])
            return FakeCursor([])
        if s.startswith("DELETE FROM admin_sessions WHERE token_sha256=%s"):
            self.sessions = [x for x in self.sessions if x["token_sha256"] != args[0]]
            return FakeCursor([])
        if s.startswith("UPDATE admin_sessions SET idle_expires_at=%s"):
            return FakeCursor([])
        return super().execute(sql, args)


class LockingAdminDB(InMemoryAdminDB):
    """Emulates transaction-scoped advisory locks with real thread locks (no snapshot rollback)."""

    _locks = {}
    _guard = threading.Lock()

    def __init__(self, **kw):
        super().__init__(**kw)
        self._held = threading.local()

    @contextmanager
    def transaction(self):
        self._held.names = getattr(self._held, "names", [])
        depth_mark = len(self._held.names)
        try:
            yield
        finally:
            while len(self._held.names) > depth_mark:
                LockingAdminDB._locks[self._held.names.pop()].release()

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        if "pg_advisory_xact_lock" in s:
            with LockingAdminDB._guard:
                lk = LockingAdminDB._locks.setdefault(args[0], threading.Lock())
            lk.acquire()
            self._held.names = getattr(self._held, "names", [])
            self._held.names.append(args[0])
            self.lock_calls.append(args[0])
            return FakeCursor([])
        return super().execute(sql, args)


class Batch1SecurityHardeningTests(unittest.TestCase):
    # ---- P1-05: table-driven redaction -------------------------------------------------------
    def test_audit_and_normal_text_redaction_boundaries(self):
        db = InMemoryAdminDB()
        payload = {"headers": {"Authorization": "Basic HIDDEN", "Proxy-Authorization": "Bearer HIDDEN"},
                   "nested": [r"password=HIDDEN\ HIDDEN", "sslpassword=HIDDEN", "oauth_client_secret=HIDDEN"],
                   "url": "/auth/callback?state=HIDDEN&code=%2FHIDDEN"}
        principal = mock.Mock(subject="fixture")
        console._audit(db, principal, "local", "/test", payload)
        self.assertNotIn("HIDDEN", str(db.audits))
        self.assertIn("[REDACTED]", str(db.audits))
        for safe in ("code=invalid_grant state=running", "/jobs?state=ready&code=ok",
                     "Authorization failed", "sslmode=verify-full", "HTTP 400 invalid_request"):
            self.assertEqual(errors.redact_secrets(safe), safe)

    def test_redaction_covers_all_reported_shapes_without_false_positives(self):
        leak_samples = [
            ("refreshToken=SYNrt0001value", "SYNrt0001value"),
            ('{"accessToken":"SYNat0002value"}', "SYNat0002value"),
            ("clientSecret=SYNcs0003value", "SYNcs0003value"),
            ("ticket=SYNtk0004value", "SYNtk0004value"),
            ("1800000000.abcdEFGH1234.0123456789abcdef0123456789abcdef", "abcdEFGH1234"),
            ("alert_secret=SYNal0005value", "SYNal0005value"),
            ("postgresql://qr:SYNpg0006pass@db.invalid/qrefresh", "SYNpg0006pass"),
            ("postgres://qr:SYNpg0007pass@db.invalid:5432/x", "SYNpg0007pass"),
            ("otpauth://totp/QuotaRefresh:admin?secret=JBSWY3DPSYNTHETIC&issuer=QuotaRefresh", "JBSWY3DPSYNTHETIC"),
            ("{'refresh_token': 'SYNpy0008value', 'note': 'x'}", "SYNpy0008value"),
            ('{"refresh_token": "SYNtr0009truncated', "SYNtr0009truncated"),
            ("GOCSPX" + "-" + "SyntheticSecret0010", "SyntheticSecret0010"),
            ("sessionToken: SYNst0011value", "SYNst0011value"),
            ("idToken=SYNid0012value", "SYNid0012value"),
            ("ID-TOKEN=SYNid0013value", "SYNid0013value"),
            ("password='SYNpw0014value'", "SYNpw0014value"),
            ("passphrase=SYNpp0015value", "SYNpp0015value"),
            ("apiKey=SYNak0016value", "SYNak0016value"),
            ("totp_secret=SYNts0017value", "SYNts0017value"),
            ('{\\"refreshToken\\":\\"SYNesc0018value\\"}', "SYNesc0018value"),
            ("ProviderError({'clientSecret': 'SYNrepr0019'})", "SYNrepr0019"),
            ("/auth/callback?code=4/0AeSYNTHETICauthCode0020xyz&state=s1", "4/0AeSYNTHETICauthCode0020xyz"),
            ("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=SYNwecom0021", "SYNwecom0021"),
            ("https://api.telegram.org/bot123456789:AAEsyntheticTelegramToken0022abcdef/sendMessage", "AAEsyntheticTelegramToken0022"),
        ]
        for raw, secret in leak_samples:
            with self.subTest(raw=raw):
                cleaned = errors.redact_secrets(raw)
                self.assertNotIn(secret, cleaned)
                self.assertIn("[REDACTED]", cleaned)
        safe_samples = [
            "Codex: workspace deactivated [HTTP 403 · deactivated_workspace] refresh_token_reused",
            "refresh token expired; please sign in again",
            "HTTP 401 error_code=invalid_grant",
            "code=invalid_grant",
            "http://127.0.0.1:8765/auth/callback",
            "secret rotation completed for 2 users",
            "postgresql://db.invalid/qrefresh",
        ]
        for raw in safe_samples:
            with self.subTest(safe=raw):
                self.assertEqual(errors.redact_secrets(raw), raw)
        obj = errors.redact_obj({
            "refreshToken": "SYNobj1", "Access-Token": "SYNobj2", "CLIENT_SECRET": "SYNobj3", "alertSecret": "SYNobj4",
            "code": "invalid_grant", "nested": [{"sessionToken": "SYNobj5", "label": "ok"}],
        })
        dumped = json.dumps(obj)
        for leak in ("SYNobj1", "SYNobj2", "SYNobj3", "SYNobj4", "SYNobj5"):
            self.assertNotIn(leak, dumped)
        self.assertEqual(obj["code"], "invalid_grant")
        self.assertEqual(obj["nested"][0]["label"], "ok")
        deep = cur = {}
        for _ in range(30):
            cur["k"] = {}
            cur = cur["k"]
        cur["refresh_token"] = "SYNdeep"
        deep_dump = json.dumps(errors.redact_obj(deep))
        self.assertNotIn("SYNdeep", deep_dump)
        self.assertIn("[REDACTED_DEPTH]", deep_dump)

    # ---- P1-01: recoverable rotation -----------------------------------------------------
    def _rotation_fixture(self, tmp, **kw):
        db = InMemoryAdminDB(meta_enabled=True, **kw)
        u1 = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
        u2 = auth.create_admin_user(db, "ops02", "StrongPass#2026", role="operator", enable_totp=True)
        return db, u1, u2, auth.console_key()

    def test_second_rotation_waits_for_first_promotion_then_fails_before_commit(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, user, _, old = self._rotation_fixture(tmp)
            first_in_promote, second_started = threading.Event(), threading.Event()
            names, results = [], []
            promote, write = auth._promote_pending, auth._write_pending_key

            def delayed_promote(*args):
                first_in_promote.set()
                self.assertTrue(second_started.wait(5))
                self.assertEqual(len(names), 1)
                promote(*args)

            def write_once(path, key):
                names.append(path.name)
                if len(names) == 2:
                    self.assertEqual(db.meta_fp, auth.console_key_fingerprint(key))
                    raise OSError("second write failed before COMMIT")
                write(path, key)

            def rotate():
                try:
                    results.append(auth.rotate_console_key(db))
                except Exception as exc:
                    results.append(exc)

            with mock.patch.object(auth, "_promote_pending", side_effect=delayed_promote), \
                    mock.patch.object(auth, "_write_pending_key", side_effect=write_once):
                first = threading.Thread(target=rotate)
                first.start()
                self.assertTrue(first_in_promote.wait(5))
                self.assertEqual(auth.recover_console_key_rotation(db), "busy")
                second = threading.Thread(target=rotate)
                second.start()
                second_started.set()
                first.join(10)
                second.join(10)
            self.assertEqual(len(set(names)), 2)
            self.assertEqual(sum(isinstance(r, OSError) for r in results), 1, results)
            self.assertTrue(any(isinstance(r, dict) and r["rotated"] for r in results))
            self.assertFalse(auth.pending_key_paths(Path(tmp)))
            key = auth.console_key()
            self.assertNotEqual(key, old)
            self.assertEqual(db.meta_fp, auth.console_key_fingerprint(key))
            self.assertEqual(auth.decrypt_totp_secret(db.users[0]["totp_secret"], key=key), user["totp_secret"])
            (Path(tmp) / "console.key").write_text(old, encoding="utf-8")
            with self.assertLogs(level="ERROR"), self.assertRaisesRegex(auth.ConsoleKeyRotationPending, "指纹"):
                auth.recover_console_key_rotation(db)

    def test_rotation_excludes_a_second_process_during_postcommit_promotion(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, _, _, _ = self._rotation_fixture(tmp)
            promote = auth._promote_pending

            def check_process():
                code = ("from quota_refresh import auth\n"
                        "with auth._key_file_lock(blocking=False) as ok: print(ok)")
                return subprocess.check_output(
                    [sys.executable, "-B", "-c", code], cwd=ROOT, text=True, timeout=15,
                    env=dict(os.environ, QR_STATE=tmp),
                ).strip()

            def during_promotion(*args):
                self.assertEqual(check_process(), "False")
                promote(*args)

            with mock.patch.object(auth, "_promote_pending", side_effect=during_promotion):
                auth.rotate_console_key(db)
            self.assertEqual(check_process(), "True")

    def test_directory_sync_failure_after_promotion_does_not_revert_database(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, admin, _, _ = self._rotation_fixture(tmp)
            with mock.patch.object(auth, "_fsync_dir", side_effect=[None, OSError("directory fsync")]), \
                    self.assertRaisesRegex(auth.ConsoleKeyRotationPending, "fsync"):
                auth.rotate_console_key(db)
            current = auth.console_key()
            self.assertEqual(db.meta_fp, auth.console_key_fingerprint(current))
            self.assertEqual(auth.decrypt_totp_secret(db.users[0]["totp_secret"], key=current), admin["totp_secret"])
            self.assertEqual(auth.recover_console_key_rotation(db), "clean")

    def test_foreign_candidate_never_installed_or_discarded(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, _, _, original = self._rotation_fixture(tmp)
            real = auth._promote_pending

            def substitute(conn, path, *args):
                path.write_text("X" * 43, encoding="utf-8")
                real(conn, path, *args)

            with mock.patch.object(auth, "_promote_pending", side_effect=substitute), \
                    self.assertRaises(auth.ConsoleKeyRotationPending):
                auth.rotate_console_key(db)
            self.assertEqual(auth._read_key_value(Path(tmp) / "console.key"), original)
            self.assertEqual(len(auth.pending_key_paths(Path(tmp))), 1)
            with self.assertLogs(level="ERROR"), self.assertRaises(auth.ConsoleKeyRotationPending):
                auth.recover_console_key_rotation(db)

    def test_rotation_commit_ack_lost_but_committed_completes_switch(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, u1, _u2, old_key = self._rotation_fixture(tmp)
            db.lose_commit_ack = True
            res = auth.rotate_console_key(db, connect_fn=lambda: db)
            new_key = auth.console_key()
            self.assertTrue(res["rotated"])
            self.assertNotEqual(new_key, old_key)
            self.assertEqual(db.meta_fp, auth.console_key_fingerprint(new_key))
            self.assertFalse(auth.pending_key_paths(Path(tmp)))
            self.assertEqual(auth.decrypt_totp_secret(db._find_user("admin01")["totp_secret"], key=new_key), u1["totp_secret"])
            self.assertIn(auth.CONSOLE_KEY_LOCK, db.lock_calls)

    def test_rotation_commit_failure_rolls_back_and_removes_candidate(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, u1, _u2, old_key = self._rotation_fixture(tmp)
            orig = db._find_user("admin01")["totp_secret"]
            meta_before = db.meta_fp
            db.fail_commit = True
            with self.assertRaises(OSError):
                auth.rotate_console_key(db, connect_fn=lambda: db)
            self.assertEqual(auth.console_key(), old_key)
            self.assertEqual(db._find_user("admin01")["totp_secret"], orig)
            self.assertEqual(db.meta_fp, meta_before)
            self.assertFalse(auth.pending_key_paths(Path(tmp)))

    def test_rotation_unknowable_commit_keeps_candidate_then_recovery_completes(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, u1, _u2, old_key = self._rotation_fixture(tmp)
            db.lose_commit_ack = True
            with mock.patch.object(auth, "_probe_rotation_committed", return_value=None):
                with self.assertRaises(auth.ConsoleKeyRotationPending):
                    auth.rotate_console_key(db, connect_fn=lambda: db)
            pending, = auth.pending_key_paths(Path(tmp))
            self.assertTrue(pending.exists(), "candidate key must never be blindly deleted")
            candidate = pending.read_text(encoding="utf-8").strip()
            self.assertEqual(db.meta_fp, auth.console_key_fingerprint(candidate))
            self.assertEqual(auth.recover_console_key_rotation(db), "completed")
            self.assertFalse(pending.exists())
            self.assertEqual(auth.console_key(), candidate)
            self.assertEqual(auth.decrypt_totp_secret(db._find_user("admin01")["totp_secret"], key=candidate), u1["totp_secret"])
            self.assertEqual(auth.recover_console_key_rotation(db), "clean")

    def test_crash_between_commit_and_replace_is_recovered_on_next_key_read(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, u1, _u2, old_key = self._rotation_fixture(tmp)

            class Crash(BaseException):
                pass

            with mock.patch.object(auth, "_promote_pending", side_effect=Crash()):
                with self.assertRaises(Crash):
                    auth.rotate_console_key(db, connect_fn=lambda: db)
            pending, = auth.pending_key_paths(Path(tmp))
            self.assertTrue(pending.exists())
            self.assertEqual((Path(tmp) / "console.key").read_text(encoding="utf-8").strip(), old_key)
            candidate = pending.read_text(encoding="utf-8").strip()
            # "Restarted" process: the first key read finishes the interrupted switch from DB truth.
            auth._RECOVERY_LAST[0] = 0.0
            with mock.patch("quota_refresh.db.connect", return_value=db):
                recovered = auth.console_key()
            self.assertEqual(recovered, candidate)
            self.assertFalse(pending.exists())
            self.assertEqual(auth.decrypt_totp_secret(db._find_user("admin01")["totp_secret"], key=recovered), u1["totp_secret"])

            # A stale candidate whose fingerprint was never committed is rolled back instead.
            pending = Path(tmp) / auth.CONSOLE_KEY_PENDING_FILE  # legacy candidate
            pending.write_text("S" * 43 + "\n", encoding="utf-8")
            self.assertEqual(auth.recover_console_key_rotation(db), "rolled_back")
            self.assertFalse(pending.exists())
            self.assertEqual(auth.console_key(), candidate)

    def test_compensation_is_conditional_and_never_overwrites_concurrent_totp_change(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db, u1, _u2, old_key = self._rotation_fixture(tmp)
            orig1 = db._find_user("admin01")["totp_secret"]
            meta_before = db.meta_fp

            def replace_fails_after_concurrent_change(*_a, **_k):
                db._find_user("ops02")["totp_secret"] = "v1:concurrent-reset-by-other-admin"
                raise OSError("read-only filesystem")

            with mock.patch.object(auth, "_promote_pending", side_effect=replace_fails_after_concurrent_change):
                with self.assertRaisesRegex(OSError, "已回滚数据库"):
                    auth.rotate_console_key(db, connect_fn=lambda: db)
            self.assertEqual(db._find_user("admin01")["totp_secret"], orig1)
            self.assertEqual(db._find_user("ops02")["totp_secret"], "v1:concurrent-reset-by-other-admin")
            self.assertIn(db.meta_fp, (meta_before, auth.console_key_fingerprint(old_key)))
            self.assertEqual(db.meta_fp, auth.console_key_fingerprint(old_key))
            self.assertEqual(auth.console_key(), old_key)
            self.assertFalse(auth.pending_key_paths(Path(tmp)))

    def test_key_cache_binds_content_to_fstat_of_same_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            key_path = Path(tmp) / "console.key"
            key_a, key_b = "A" * 43, "B" * 43
            key_path.write_text(key_a + "\n", encoding="utf-8")
            value, sig = auth._read_key_fd(key_path)
            st = os.stat(key_path)
            self.assertEqual(value, key_a)
            self.assertEqual(sig, (str(key_path), st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size))
            for backend_cls, kwargs in ((auth.SshTunnelAuthBackend, {"session_seed": "s"}), (auth.FullAuthBackend, {})):
                key_path.write_text(key_a + "\n", encoding="utf-8")
                backend = backend_cls(8765, **kwargs)
                real_read = auth._console_key_with_sig

                def read_then_rotate():
                    result = real_read()
                    staged = Path(tmp) / "staged.key"
                    staged.write_text(key_b + "\n", encoding="utf-8")
                    os.replace(staged, key_path)  # rotation lands right after the read
                    return result

                backend._key_cache = (None, "")
                with mock.patch.object(auth, "_console_key_with_sig", side_effect=read_then_rotate):
                    self.assertEqual(backend.key, key_a)
                # Cached signature belongs to the descriptor that produced key_a, so the new file is re-read.
                self.assertEqual(backend.key, key_b)

    # ---- P1-06: bootstrap mutual exclusion ------------------------------------------------
    def test_cli_wins_while_web_bootstrap_is_in_progress(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = LockingAdminDB()
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, public=True)
            self.assertFalse(pub._has_any_db_admin())
            form = {"bootstrap_token": auth.issue_bootstrap_token(), "username": "web_admin",
                    "password": "StrongPass#2026", "enable_totp": "on"}
            real_hash = auth.hash_password

            def finish_cli_first(password):
                with mock.patch.object(auth, "hash_password", real_hash):
                    auth.create_admin_user(db, "first_cli", password, actor="cli")
                return real_hash(password)

            with mock.patch.object(auth, "hash_password", side_effect=finish_cli_first):
                response = pub.handle_auth_post("/auth/bootstrap", form, {}, "local", console.page, console.e, is_tls=True)
            self.assertEqual(response.status, 403)
            self.assertTrue(response.bootstrap_closed)
            self.assertEqual([u["username"] for u in db.users], ["first_cli"])
            auth.create_admin_user(db, "second_cli", form["password"], actor="cli")
            self.assertEqual(len(db.users), 2)
            self.assertEqual(db.lock_calls, [auth.BOOTSTRAP_LOCK, auth.CONSOLE_KEY_LOCK] * 3)

    def test_bootstrap_requires_first_otp_and_session_store_defaults_to_false(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = SessionAdminDB()
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, persistent=True, public=True)

            def post(path, form):
                return pub.handle_auth_post(path, form, {"Host": "localhost"}, "local", console.page, console.e, is_tls=True)

            start = post("/auth/bootstrap", {"username": "first", "password": "StrongPass#2026",
                                            "enable_totp": "on", "bootstrap_token": auth.issue_bootstrap_token()})
            self.assertEqual(start.status, 200)
            self.assertNotIn("Set-Cookie", start.headers)
            self.assertFalse(db.sessions)
            token = re.search(r'name="pending_token" value="([^"]+)"', start.body)[1]
            secret = auth.inspect_pending_totp_token(token)["secret"]
            confirm = "/auth/bootstrap/confirm"
            self.assertIn(confirm, start.body)
            data = {"pending_token": token, "otp": "invalid"}
            self.assertEqual(post(confirm, data).status, 403)
            self.assertFalse(db.sessions)
            data["otp"] = auth._totp_at_step(secret, int(time.time()) // auth.TOTP_STEP)
            success = post(confirm, data)
            self.assertEqual(success.status, 303)
            self.assertIn("Set-Cookie", success.headers)
            self.assertTrue(db.sessions[0]["mfa_verified"])
            self.assertGreater(db.users[0]["last_totp_step"], 0)
            self.assertEqual(post(confirm, data).status, 403)
            self.assertEqual(len(db.sessions), 1)
            pub.session_store.create_session("first", user_id=db.users[0]["id"])
            self.assertFalse(db.sessions[-1]["mfa_verified"])
            self.assertFalse(pub.session_policy_ok(db.sessions[-1]))

    def test_bootstrap_proof_expires_on_ssh_revocation_or_restore(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = SessionAdminDB()
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, persistent=True, public=True, require_totp=False)
            data = {"username": "first", "password": "StrongPass#2026", "bootstrap_token": auth.issue_bootstrap_token()}

            def post(path, fields):
                return pub.handle_auth_post(path, fields, {}, "local", console.page, console.e, is_tls=True)

            self.assertEqual(post("/auth/bootstrap", data).status, 400)
            body = post("/auth/bootstrap", dict(data, enable_totp="on")).body
            token = re.search(r'name="pending_token" value="([^"]+)"', body)[1]
            otp = auth.totp_code_now(auth.inspect_pending_totp_token(token)["secret"])
            auth.revoke_ssh_sessions()
            denied = post("/auth/bootstrap/confirm", {"pending_token": token, "otp": otp})
            self.assertEqual(denied.status, 403)
            self.assertFalse(db.sessions)
            self.assertEqual(post("/auth/login", dict(data, otp=otp)).status, 303)
            self.assertTrue(db.sessions[0]["mfa_verified"])

    def test_interleaved_ssh_revocations_invalidate_intermediate_cookie_everywhere(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            def backend():
                return auth.SshTunnelAuthBackend(8765, key="x" * 43, session_seed="shared", refresh_interval=1)

            first, second = backend(), backend()
            real_replace = os.replace
            middle = {}

            def interleave(src, dst):
                real_replace(src, dst)
                if Path(dst).name == ".ssh-logout-epoch" and not middle:
                    middle["cookie"], _ = second._tokens(now_ts=100)
                    middle["check"] = second._verify_cookie(middle["cookie"], now_ts=103)
                    auth.revoke_ssh_sessions()

            with mock.patch.object(auth.os, "replace", side_effect=interleave):
                first.revoke_all_sessions()
            self.assertTrue(middle["check"].valid)
            for reader in (first, second, backend()):
                self.assertFalse(reader._verify_cookie(middle["cookie"], now_ts=104).valid)
                self.assertEqual(reader._refresh_cookie_for(middle["check"], issued_at=100, now_ts=104), "")

    def test_concurrent_bootstrap_with_two_valid_tokens_creates_exactly_one_admin(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = LockingAdminDB()
            master = auth.console_key()
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, key=master, public=True, allow_bare_ip=True)
            tokens = [auth.issue_bootstrap_token(key=master), auth.issue_bootstrap_token(key=master)]
            barrier = threading.Barrier(2, timeout=10)
            real_hash = auth.hash_password
            calls = {"n": 0}
            calls_lock = threading.Lock()

            def hash_after_both_validated(password):
                with calls_lock:
                    calls["n"] += 1
                    nth = calls["n"]
                if nth <= 2:
                    barrier.wait()  # both requests passed token + pre-validation before any insert
                return real_hash(password)

            results = {}

            def run(idx):
                results[idx] = pub.handle_auth_post(
                    "/auth/bootstrap",
                    {"bootstrap_token": tokens[idx], "username": f"admin_{idx}", "password": "UltraStrongPass#2026",
                     "enable_totp": "on"},
                    {"Host": "127.0.0.1:9443"}, f"203.0.113.{50 + idx}", console.page, console.e, is_tls=True,
                )

            with mock.patch.object(auth, "hash_password", side_effect=hash_after_both_validated):
                threads = [threading.Thread(target=run, args=(i,)) for i in range(2)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(15)
            self.assertEqual(len(db.users), 1)
            winners = [r for r in results.values() if r.status == 200]
            losers = [r for r in results.values() if r.status != 200]
            self.assertTrue(all("Set-Cookie" not in r.headers for r in results.values()))
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), 1)
            self.assertEqual(losers[0].status, 403)
            self.assertTrue(losers[0].bootstrap_closed)
            self.assertIn("首次初始化入口已关闭", losers[0].body)
            self.assertIn(auth.BOOTSTRAP_LOCK, db.lock_calls)
            # Direct API path obeys the same one-shot rule.
            with self.assertRaises(auth.BootstrapClosed):
                auth.create_admin_user(db, "late_admin", "UltraStrongPass#2026", bootstrap_only=True)

    # ---- P1-07: session listener / MFA / auth_version binding -------------------------------
    def test_sessions_bind_listener_mfa_and_auth_version(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            db = SessionAdminDB()
            created = auth.create_admin_user(db, "admin01", "StrongPass#2026", enable_totp=True)
            key_val = auth.console_key()
            pub = auth.FullAuthBackend(9443, connect_fn=lambda: db, key=key_val, public=True, allow_bare_ip=True,
                                       persistent=True, require_totp=True)
            local = auth.FullAuthBackend(8765, connect_fn=lambda: db, key=key_val, persistent=True)
            self.assertIsInstance(pub.session_store, auth.PostgresSessionStore)

            def cookie(tok):
                return {"Cookie": f"__Host-qr_session={tok}"}

            # (a) Local-listener session is never accepted by the public listener.
            local_tok, _ = local.session_store.create_session("admin01", "admin", user_id=created["id"], mfa_verified=True)
            self.assertIsNotNone(local.authenticate(cookie(local_tok)))
            self.assertIsNone(pub.authenticate(cookie(local_tok)))
            # (b) Public session without verified MFA is rejected while TOTP is required.
            weak_tok, _ = pub.session_store.create_session("admin01", "admin", user_id=created["id"], mfa_verified=False)
            self.assertIsNone(pub.authenticate(cookie(weak_tok)))
            relaxed = auth.FullAuthBackend(9443, connect_fn=lambda: db, key=key_val, public=True, allow_bare_ip=True,
                                           persistent=True, require_totp=False)
            self.assertIsNotNone(relaxed.authenticate(cookie(weak_tok)))
            # (c) Real public login records listener=public + mfa_verified=True + observed auth_version.
            resp = pub.handle_auth_post(
                "/auth/login",
                {"username": "admin01", "password": "StrongPass#2026", "otp": auth.totp_code_now(created["totp_secret"])},
                {"Host": "127.0.0.1:9443"}, "203.0.113.60", console.page, console.e, is_tls=True,
            )
            self.assertEqual(resp.status, 303)
            pub_tok = resp.headers["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
            rec = next(x for x in db.sessions if x["token_sha256"] == hashlib_sha256(pub_tok))
            self.assertEqual((rec["auth_listener"], rec["mfa_verified"], rec["auth_version"]), ("public", True, 1))
            principal = pub.authenticate(cookie(pub_tok))
            self.assertIsNotNone(principal)
            # (d) Password change bumps auth_version; only the kept session is carried forward.
            other_tok, _ = pub.session_store.create_session("admin01", "admin", user_id=created["id"], mfa_verified=True)
            auth.set_admin_password(db, "admin01", "AnotherPass#2026", keep_hash=principal.session_hash)
            self.assertIsNotNone(pub.authenticate(cookie(pub_tok)))
            self.assertIsNone(pub.authenticate(cookie(other_tok)))
            self.assertEqual(db._find_user("admin01")["auth_version"], 2)
            # (e) Disabling TOTP keeps only the operator's own local session; a kept PUBLIC session is
            #     dropped because it would no longer be backed by an MFA factor.
            local_keep, _ = local.session_store.create_session("admin01", "admin", user_id=created["id"], mfa_verified=True)
            local_principal = local.authenticate(cookie(local_keep))
            auth.configure_admin_totp(db, "admin01", enable=False, keep_hash=local_principal.session_hash)
            self.assertIsNone(pub.authenticate(cookie(pub_tok)))
            self.assertIsNotNone(local.authenticate(cookie(local_keep)))
            pub2_tok, _ = pub.session_store.create_session("admin01", "admin", user_id=created["id"], mfa_verified=True)
            auth.configure_admin_totp(db, "admin01", enable=False, keep_hash=hashlib_sha256(pub2_tok))
            self.assertFalse(any(x["token_sha256"] == hashlib_sha256(pub2_tok) for x in db.sessions))
            # (f) Verification raced with a security change: the stale observed version is rejected.
            ver = db._find_user("admin01")["auth_version"]
            stale_tok, _ = local.session_store.create_session("admin01", "admin", user_id=created["id"], auth_version=ver - 1)
            self.assertIsNone(local.authenticate(cookie(stale_tok)))
            # (g) Legacy migrated sessions (unknown listener, no MFA proof, version 0) must log in again.
            db.sessions.append({
                "token_sha256": hashlib_sha256("legacy-token"), "user_id": created["id"], "csrf_token": "c",
                "issued_at": 1, "idle_expires_at": 2**40, "abs_expires_at": 2**40, "client_ip": "", "user_agent": "",
                "auth_listener": "unknown", "mfa_verified": False, "auth_version": 0,
            })
            self.assertIsNone(local.authenticate(cookie("legacy-token")))
            self.assertIsNone(pub.authenticate(cookie("legacy-token")))

    # ---- P1-08: SSH cookie refresh bound to verified epoch & key ---------------------------
    def test_ssh_refresh_never_uses_epoch_or_key_newer_than_verification(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            backend = auth.SshTunnelAuthBackend(8765, key="k" * 40, session_seed="seed-p108")
            t0 = 1_800_000_000
            cookie, _ = backend._tokens(issued_at=t0, last_active=t0, now_ts=t0)
            check = backend._verify_cookie(cookie, now_ts=t0 + 400)
            self.assertTrue(check.valid and check.needs_refresh)
            self.assertEqual(check.key_fingerprint, auth.console_key_fingerprint("k" * 40))
            self.assertEqual(check.epoch, backend._logout_epoch())

            real_verify = backend._verify_cookie
            for interleave in ("revoke", "rotate"):
                backend.key = "k" * 40
                cookie, _ = backend._tokens(issued_at=t0, last_active=t0, now_ts=t0)

                def verify_then_interleave(token, *, now_ts=None, _mode=interleave):
                    res = real_verify(token, now_ts=now_ts)
                    if _mode == "revoke":
                        backend.revoke_all_sessions()  # admin revokes all SSH sessions meanwhile
                    else:
                        backend._explicit_key = "r" * 40  # console.key rotated meanwhile
                    return res

                with mock.patch.object(backend, "_verify_cookie", side_effect=verify_then_interleave):
                    principal = backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + 400)
                self.assertIsNotNone(principal)
                self.assertEqual(principal.refresh_cookie, "", interleave)
                self.assertIsNone(backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + 401))

            # Without interleaving the refreshed cookie stays valid.
            backend.key = "k" * 40
            cookie, _ = backend._tokens(issued_at=t0, last_active=t0, now_ts=t0)
            p_ok = backend.authenticate({"Cookie": f"qr_admin_8765={cookie}"}, now_ts=t0 + 400)
            refreshed = p_ok.refresh_cookie.split(";", 1)[0].split("=", 1)[1]
            self.assertIsNotNone(backend.authenticate({"Cookie": f"qr_admin_8765={refreshed}"}, now_ts=t0 + 401))

    # ---- P3-09: client hint opt-out ----------------------------------------------------------
    def test_client_hint_can_be_disabled_and_cleared(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            hint = auth.record_ssh_client_hint(client_script="C:\\Users\\demo\\quota-refresh.ps1")
            self.assertTrue(hint)
            self.assertTrue(auth.load_ssh_client_hint())
            with mock.patch.dict(os.environ, {"QR_DISABLE_CLIENT_HINT": "1"}):
                self.assertTrue(auth.client_hint_disabled())
                self.assertEqual(auth.load_ssh_client_hint(), {})
                self.assertEqual(auth.record_ssh_client_hint(client_script="/home/demo/quota-refresh.sh"), {})
            self.assertTrue(auth.clear_ssh_client_hint())
            self.assertFalse(auth.clear_ssh_client_hint())
            self.assertEqual(auth.load_ssh_client_hint(), {})

    # ---- P2-N01 & v1.0.0: independent worker-only status after central rotation ---------------
    def test_worker_only_status_succeeds_after_central_rotation_while_console_still_enforces_fingerprint(self):
        import quota_refresh

        self.assertEqual(quota_refresh.__version__, "1.0.0")
        self.assertEqual(console_ui.APP_VERSION, "1.0.0")
        ver_out = subprocess.check_output(
            [sys.executable, "-B", "-m", "quota_refresh", "--version"],
            cwd=ROOT, text=True, timeout=15,
        ).strip()
        self.assertIn("1.0.0", ver_out)

        with tempfile.TemporaryDirectory() as primary_dir, tempfile.TemporaryDirectory() as worker_dir:
            primary_state = Path(primary_dir)
            worker_state = Path(worker_dir)
            with mock.patch.object(profiles, "STATE", primary_state):
                db, _, _, _ = self._rotation_fixture(primary_dir)
                auth.rotate_console_key(db)
                self.assertTrue(db.meta_fp)

            # Independent worker-only runner with separate empty STATE can still run `status`.
            buf = io.StringIO()
            with mock.patch.object(profiles, "STATE", worker_state), \
                    mock.patch("quota_refresh.db.connect", return_value=db), \
                    mock.patch.dict(os.environ, {"QR_CONSOLE_PORT": "0"}, clear=False), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "status"]), \
                    mock.patch.object(cli_main.sys, "stdout", buf):
                self.assertEqual(cli_main.main(), 0)
            payload = json.loads(buf.getvalue())
            self.assertIn("accounts", payload)

            # Console/admin operations without the matching console.key still strictly fail on fingerprint mismatch.
            with mock.patch.object(profiles, "STATE", worker_state), \
                    mock.patch("quota_refresh.db.connect", return_value=db), \
                    mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "admin", "list"]):
                with self.assertLogs(level="ERROR"), self.assertRaisesRegex(auth.ConsoleKeyRotationPending, "指纹"):
                    cli_main.main()
            with mock.patch.object(profiles, "STATE", worker_state), \
                    mock.patch("quota_refresh.db.connect", return_value=db):
                with self.assertLogs(level="ERROR"), self.assertRaisesRegex(auth.ConsoleKeyRotationPending, "指纹"):
                    auth.recover_console_key_rotation(db)

            # Primary console itself missing console.key is also explicitly rejected.
            (primary_state / auth.CONSOLE_KEY_FILE).unlink()
            with mock.patch.object(profiles, "STATE", primary_state):
                with self.assertLogs(level="ERROR"), self.assertRaisesRegex(auth.ConsoleKeyRotationPending, "指纹"):
                    auth.recover_console_key_rotation(db)

            # Fail-closed when key verification is busy or deferred for admin / rotation / console paths.
            for blocked_state in ("busy", "deferred"):
                with mock.patch.object(auth, "recover_console_key_rotation", return_value=blocked_state):
                    with self.assertRaisesRegex(auth.ConsoleKeyRotationPending, blocked_state):
                        auth.require_console_key_verified(db, blocking=False, context="admin")
                    for argv in (["quota-refresh", "admin", "list"], ["quota-refresh", "console-key", "--rotate"]):
                        with mock.patch.object(profiles, "STATE", worker_state), \
                                mock.patch("quota_refresh.db.connect", return_value=db), \
                                mock.patch.object(cli_main.sys, "argv", argv):
                            with self.assertRaisesRegex(auth.ConsoleKeyRotationPending, blocked_state):
                                cli_main.main()


def hashlib_sha256(text):
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    unittest.main()
