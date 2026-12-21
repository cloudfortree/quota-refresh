"""Wave 2 operations, outbound alerting, doctor upgrade, POSIX parity, backup/restore & check.sh tests.

Strictly offline: zero real network requests, zero real accounts/emails, zero quota spent.
"""
import copy
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import sys
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager, nullcontext
from http.client import HTTPConnection
from unittest import mock
from urllib.parse import urlencode

try:
    from tests.test_engine_and_providers import FakeCursor, FakeDB, _ensure_psycopg_stub, _unwrap
except ImportError:  # pragma: no cover
    from test_engine_and_providers import FakeCursor, FakeDB, _ensure_psycopg_stub, _unwrap

_ensure_psycopg_stub()

from quota_refresh import (  # noqa: E402
    __main__ as cli_main,
    alerts,
    auth,
    backup,
    catalog,
    console,
    console_pages,
    console_ui,
    db as db_mod,
    doctor,
    engine,
    probe,
    profiles,
    quota,
    settings,
    worker,
)

ROOT = Path(__file__).resolve().parent.parent


def _find_posix_sh():
    found = shutil.which("sh")
    if found:
        return found
    for cand in (r"C:\Program Files\Git\usr\bin\sh.exe", r"C:\Program Files\Git\bin\sh.exe"):
        if os.path.isfile(cand):
            return cand
    return None


def _pattern_to_regex(pat):
    pat = pat.strip().lstrip("/")
    i = 0
    out = ["^"]
    n = len(pat)
    while i < n:
        if pat[i:i + 2] == "**":
            if i + 2 < n and pat[i + 2] == "/":
                out.append("(?:.*/)?")
                i += 3
            else:
                out.append(".*")
                i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _parse_dockerignore(path):
    rules = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        if neg:
            line = line[1:].strip()
        if not line:
            continue
        dir_only = line.endswith("/")
        rules.append((neg, dir_only, _pattern_to_regex(line.rstrip("/"))))
    return rules


def _docker_ignored(rel_posix, rules, *, is_dir=False):
    parts = rel_posix.split("/")
    for k in range(1, len(parts)):
        anc = "/".join(parts[:k])
        anc_ignored = False
        for neg, _dir_only, regex in rules:
            if regex.match(anc):
                anc_ignored = not neg
        if anc_ignored:
            return True
    ignored = False
    for neg, dir_only, regex in rules:
        if neg:
            if dir_only and not is_dir:
                continue
            if regex.match(rel_posix):
                ignored = False
        else:
            if any(regex.match("/".join(parts[:k])) for k in range(1, len(parts) + 1)):
                ignored = True
    return ignored


def _extract_dockerfile_copy_sources(dockerfile_path):
    sources = []
    for raw in dockerfile_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not re.match(r"^COPY\s+", line, re.I):
            continue
        rest = re.sub(r"^COPY\s+", "", line, flags=re.I).strip()
        skip = False
        while rest.startswith("--"):
            m = re.match(r"^(--[a-zA-Z0-9_-]+=\S+)\s+(.*)$", rest)
            if not m:
                break
            if m.group(1).lower().startswith("--from="):
                skip = True
                break
            rest = m.group(2).strip()
        if skip:
            continue
        if rest.startswith("["):
            sources.extend(json.loads(rest)[:-1])
        else:
            sources.extend(shlex.split(rest)[:-1])
    return sources


class InMemoryAlertsDB:
    """In-memory DB double supporting console_settings, alert_deliveries, runners, accounts, jobs."""

    def __init__(self, initial_settings=None):
        self.settings = {}
        for k, v in (initial_settings or {}).items():
            self.settings[k] = v
        self.deliveries = {}
        self.runners = []
        self.accounts = []
        self.jobs = {}
        self.audits = []
        self._claim_lock = threading.Lock()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    @contextmanager
    def transaction(self):
        yield

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        if s.startswith(("CREATE TABLE", "CREATE INDEX", "ALTER TABLE", "NOTIFY")):
            return FakeCursor([])
        if s.startswith("SELECT key, value FROM console_settings"):
            return FakeCursor([{"key": k, "value": v} for k, v in self.settings.items()])
        if s.startswith("INSERT INTO console_settings("):
            k, v, _at, _by = args
            self.settings[k] = _unwrap(v)
            return FakeCursor([])
        if s.startswith("SELECT last_sent_at, last_status FROM alert_deliveries"):
            ev, sc = args
            rec = self.deliveries.get((ev, sc))
            if rec:
                return FakeCursor([{"last_sent_at": rec["last_sent_at"], "last_status": rec["last_status"]}])
            return FakeCursor([])
        if s.startswith("INSERT INTO alert_deliveries(") and "claim_token" in s:
            # Atomic claim emulation mirroring the conditional ON CONFLICT ... WHERE ... RETURNING.
            ev, sc, ts, token, lease_exp, now_ts, ok_cut, err_cut = args
            with self._claim_lock:
                rec = self.deliveries.get((ev, sc))
                allowed = rec is None or (rec["last_sent_at"] <= ts and (
                    (rec["last_status"] == "pending" and rec.get("claim_expires_at", 0) <= now_ts)
                    or (rec["last_status"] == "ok" and rec["last_sent_at"] <= ok_cut)
                    or (rec["last_status"] not in ("ok", "pending") and rec["last_sent_at"] <= err_cut)))
                if not allowed:
                    return FakeCursor([])
                self.deliveries[(ev, sc)] = {
                    "event_type": ev, "scope_key": sc, "last_sent_at": ts, "last_status": "pending",
                    "last_detail": "", "claim_token": token, "claim_expires_at": lease_exp,
                }
            return FakeCursor([{"claim_token": token}])
        if s.startswith("UPDATE alert_deliveries SET last_status=%s"):
            st, det, ev, sc, token = args
            rec = self.deliveries.get((ev, sc))
            if rec and rec.get("claim_token") == token:
                rec.update(last_status=st, last_detail=det, claim_token="", claim_expires_at=0)
                return FakeCursor([{"scope_key": sc}])
            return FakeCursor([])
        if s.startswith("INSERT INTO alert_deliveries("):
            ev, sc, ts, st, det = args
            rec = self.deliveries.get((ev, sc))
            if rec is None or rec["last_sent_at"] <= ts:
                self.deliveries[(ev, sc)] = {
                    "event_type": ev, "scope_key": sc, "last_sent_at": ts, "last_status": st, "last_detail": det,
                }
            return FakeCursor([])
        if "FROM alert_deliveries ORDER BY" in s:
            rows = sorted(self.deliveries.values(), key=lambda r: -r["last_sent_at"])
            return FakeCursor(rows[:20])
        if s.startswith("SELECT name, last_seen FROM runners"):
            return FakeCursor([dict(r) for r in self.runners])
        if s.startswith("INSERT INTO auth_audit_log("):
            self.audits.append(args)
            return FakeCursor([])
        if s.startswith("INSERT INTO probe_policies("):
            return FakeCursor([])
        if s.startswith("INSERT INTO jobs("):
            if "prune-history" in s:
                name, runner, due = "prune-history", args[0], args[1]
                if name in self.jobs:
                    return FakeCursor([])
                self.jobs[name] = {"name": name, "runner": runner, "entry": name, "period": 86400, "due_at": due}
                return FakeCursor([{"name": name}])
            if "daily-doctor" in s:
                name, runner, due = "daily-doctor", args[0], args[1]
                if name not in self.jobs:
                    self.jobs[name] = {"name": name, "runner": runner, "entry": name, "period": 86400, "due_at": due}
                return FakeCursor([])
        if s.startswith("SELECT 1 AS ok FROM accounts LIMIT 1"):
            return FakeCursor([{"ok": 1}] if self.accounts else [])
        return FakeCursor([])


class _FakeHTTPResponse:
    def __init__(self, status=200, body=b'{"ok":true,"errcode":0,"code":0}'):
        self.status = status
        self._body = body

    def read(self, _n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class D1DockerIgnoreConsistencyTests(unittest.TestCase):
    def test_dockerfile_copy_sources_exist_and_are_allowed_by_dockerignore(self):
        dockerfile = ROOT / "Dockerfile"
        dockerignore = ROOT / ".dockerignore"
        self.assertTrue(dockerfile.is_file())
        self.assertTrue(dockerignore.is_file())

        rules = _parse_dockerignore(dockerignore)
        sources = _extract_dockerfile_copy_sources(dockerfile)
        self.assertIn("THIRD_PARTY_NOTICES", sources)
        self.assertIn("deploy/jobs/daily-doctor", sources)
        self.assertIn("deploy/jobs/prune-history", sources)

        for src in sources:
            p = ROOT / src
            self.assertTrue(p.exists(), f"Dockerfile COPY source missing: {src}")
            rel = p.relative_to(ROOT).as_posix()
            if p.is_dir():
                self.assertFalse(_docker_ignored(rel, rules, is_dir=True), f"Dir excluded by .dockerignore: {rel}")
                for child in sorted(p.rglob("*")):
                    if "__pycache__" in child.parts or child.suffix == ".pyc":
                        continue
                    if child.is_file():
                        crel = child.relative_to(ROOT).as_posix()
                        self.assertFalse(_docker_ignored(crel, rules, is_dir=False), f"File excluded by .dockerignore: {crel}")
            else:
                self.assertFalse(_docker_ignored(rel, rules, is_dir=False), f"File excluded by .dockerignore: {rel}")

        # Secrets and local files must remain excluded by .dockerignore.
        for sensitive in ("deploy/remote.local.json", ".env", "quota_refresh/console.key", "deploy/secret.pem"):
            self.assertTrue(_docker_ignored(sensitive, rules, is_dir=False), f"Expected ignored: {sensitive}")

        # Every job under deploy/jobs/* must be synced in Dockerfile, .dockerignore, install.sh and verify.sh.
        install_txt = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        verify_txt = (ROOT / "deploy" / "verify.sh").read_text(encoding="utf-8")
        for job_file in sorted((ROOT / "deploy" / "jobs").iterdir()):
            if not job_file.is_file():
                continue
            rel = job_file.relative_to(ROOT).as_posix()
            self.assertIn(rel, sources, f"Dockerfile missing COPY for {rel}")
            self.assertFalse(_docker_ignored(rel, rules, is_dir=False), f".dockerignore blocks {rel}")
            self.assertIn(rel, install_txt, f"install.sh missing install for {rel}")
        self.assertIn("deploy/jobs/*", verify_txt)


class O3AlertsSubsystemTests(unittest.TestCase):
    def test_defaults_off_and_url_ssrf_validation(self):
        self.assertFalse(settings.DEFAULTS["alert_enabled"])
        self.assertEqual(settings.DEFAULTS["alert_url"], "")
        self.assertEqual(settings.DEFAULTS["alert_secret"], "")

        # Default disabled settings NEVER trigger network I/O.
        db = InMemoryAlertsDB()
        with mock.patch.object(alerts, "_open_alert_request", side_effect=AssertionError("must not send when disabled")):
            res = alerts.notify_alert(db, "account_error", "acc1:needs_login", "t", "m", now_ts=1000)
        self.assertFalse(res["sent"])
        self.assertEqual(res["reason"], "disabled")

        # Savepoint safety inside open PG transaction when console_settings table is absent.
        tx_events = []

        class _TxInfo:
            transaction_status = 2  # PQTRANS_INTRANS

        class _MissingSettingsTxDB:
            info = _TxInfo()

            @contextmanager
            def transaction(self):
                tx_events.append("savepoint_enter")
                try:
                    yield
                except Exception:
                    tx_events.append("savepoint_rollback")
                    raise
                else:
                    tx_events.append("savepoint_release")

            def execute(self, sql, args=()):
                raise RuntimeError("relation console_settings does not exist")

        loaded = settings.load_settings(_MissingSettingsTxDB())
        self.assertFalse(loaded["alert_enabled"])
        self.assertEqual(tx_events, ["savepoint_enter", "savepoint_rollback"])

        # Strict URL validation: HTTPS by default, no loopback/private/link-local/userinfo/fragment.
        self.assertEqual(alerts.validate_alert_url("https://hooks.example.com/v1/abc"), "https://hooks.example.com/v1/abc")
        with mock.patch.dict(os.environ, {"QR_ALERT_ALLOW_HTTP": "", "QR_ALERT_ALLOW_PRIVATE": "", "QR_ALERT_ALLOWED_HOSTS": ""}):
            with self.assertRaises(ValueError):
                alerts.validate_alert_url("http://127.0.0.1:8080/hook")
        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.com/hook",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
            "http:///missing-host",
            "https://",
            "https://hooks.example.com/a\r\nX-Injected: 1",
            "https://hooks.example.com/a b",
            "https://hooks.example.com:99999/hook",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                alerts.validate_alert_url(bad_url)

    def test_all_six_channel_presets_privacy_redaction_and_cooldown(self):
        # 1. Generic webhook with Bearer & custom header + privacy redaction.
        url, hdrs, body = alerts.build_channel_request(
            "webhook", "https://hooks.example.com/secret-path-9999",
            secret="tok-secret-1234",
            event_type="account_error", severity="critical",
            title="Account alert for alice@example.com",
            message="Failed with sk-ant-api03-ABCDEF1234567890 and refresh_token=rt_secret_xyz",
            scope_key="codex_12345678:needs_login", now_ts=1700000000,
        )
        self.assertEqual(url, "https://hooks.example.com/secret-path-9999")
        self.assertEqual(hdrs["Authorization"], "Bearer tok-secret-1234")
        doc = json.loads(body.decode("utf-8"))
        self.assertNotIn("alice@example.com", body.decode("utf-8"))
        self.assertNotIn("sk-ant-api03", body.decode("utf-8"))
        self.assertNotIn("rt_secret_xyz", body.decode("utf-8"))
        self.assertNotIn("secret-path-9999", body.decode("utf-8"))
        self.assertEqual(doc["event"], "account_error")

        # Custom header format Name: Value.
        _, hdrs2, _ = alerts.build_channel_request(
            "webhook", "https://hooks.example.com/h", secret="X-Hook-Token: custom-val-42",
            event_type="test", title="ok", message="ok", now_ts=100,
        )
        self.assertEqual(hdrs2["X-Hook-Token"], "custom-val-42")

        # 2. Telegram
        tg_url, _, tg_body = alerts.build_channel_request(
            "telegram", "https://api.telegram.org", secret="123456:ABCdef", chat_id="-100998877",
            event_type="runner_offline", title="Runner down", message="offline", now_ts=100,
        )
        self.assertEqual(tg_url, "https://api.telegram.org/bot123456:ABCdef/sendMessage")
        self.assertEqual(json.loads(tg_body.decode("utf-8"))["chat_id"], "-100998877")

        # 3. Bark
        bark_url, _, bark_body = alerts.build_channel_request(
            "bark", "https://api.day.app/push", chat_id="devkey01",
            event_type="doctor_fail", severity="critical", title="Fail", message="Detail", now_ts=100,
        )
        self.assertEqual(bark_url, "https://api.day.app/push")
        bark_doc = json.loads(bark_body.decode("utf-8"))
        self.assertEqual(bark_doc["device_key"], "devkey01")
        self.assertEqual(bark_doc["level"], "timeSensitive")

        # 4. ntfy (Chinese title must be ASCII-safe RFC 2047 header!)
        ntfy_url, ntfy_hdrs, ntfy_body = alerts.build_channel_request(
            "ntfy", "https://ntfy.example.com", chat_id="qr-alerts", secret="tk_ntfy",
            event_type="card_expiry", severity="warning", title="重置卡即将到期", message="详情", now_ts=100,
        )
        self.assertEqual(ntfy_url, "https://ntfy.example.com/qr-alerts")
        ntfy_hdrs["Title"].encode("ascii")  # must not raise UnicodeEncodeError
        self.assertEqual(ntfy_hdrs["Authorization"], "Bearer tk_ntfy")
        self.assertIn("重置卡即将到期", ntfy_body.decode("utf-8"))

        # 5. WeCom
        _, _, wc_body = alerts.build_channel_request(
            "wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1",
            event_type="price_sync_failed", title="Price Fail", message="3 times", now_ts=100,
        )
        self.assertEqual(json.loads(wc_body.decode("utf-8"))["msgtype"], "markdown")

        # 6. Feishu with HMAC signature
        _, _, fs_body = alerts.build_channel_request(
            "feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/abc", secret="feishu-sec",
            event_type="global_reset_confirmed", title="Global Reset", message="confirmed", now_ts=1700000123,
        )
        fs_doc = json.loads(fs_body.decode("utf-8"))
        self.assertEqual(fs_doc["timestamp"], "1700000123")
        expected_sig = alerts.base64.b64encode(
            hmac.new(b"1700000123\nfeishu-sec", b"", digestmod=hashlib.sha256).digest()
        ).decode("ascii")
        self.assertEqual(fs_doc["sign"], expected_sig)

        # Persistent deduplication & cooldown via alert_deliveries.
        db = InMemoryAlertsDB({
            "alert_enabled": True,
            "alert_channel": "webhook",
            "alert_url": "https://hooks.example.com/notify",
            "alert_cooldown_minutes": 30,
        })
        sent_calls = []

        def fake_urlopen(req, timeout=10):
            sent_calls.append((req.full_url, req.data))
            return _FakeHTTPResponse(200, b'{"ok":true}')

        with mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            r1 = alerts.notify_alert(db, "runner_offline", "runner:r1", "Offline", "body", now_ts=1000)
            r2 = alerts.notify_alert(db, "runner_offline", "runner:r1", "Offline", "body", now_ts=2000)
            r3 = alerts.notify_alert(db, "runner_offline", "runner:r1", "Offline", "body", now_ts=1000 + 1800)
        self.assertTrue(r1["sent"])
        self.assertFalse(r2["sent"])
        self.assertEqual(r2["reason"], "cooldown")
        self.assertTrue(r3["sent"])
        self.assertEqual(len(sent_calls), 2)

    def test_alert_failure_persisted_with_error_backoff_and_periodic_short_circuit(self):
        cfg = {
            "alert_enabled": True,
            "alert_channel": "webhook",
            "alert_url": "https://hooks.example.com/tok-secret-999",
            "alert_secret": "hdr-secret-888",
            "alert_cooldown_minutes": 60,
        }
        db = InMemoryAlertsDB(cfg)
        calls = []

        def fail_urlopen(req, timeout=10):
            calls.append(req.full_url)
            raise OSError("timed out reaching https://hooks.example.com/tok-secret-999")

        # 1) Non-forced failure persists last_status='error' with redacted detail & backs off for 300s.
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fail_urlopen):
            r_err = alerts.notify_alert(db, "runner_offline", "runner:r1", "Offline", "body", now_ts=1000)
            r_back = alerts.notify_alert(db, "runner_offline", "runner:r1", "Offline", "body", now_ts=1200)
        self.assertFalse(r_err["sent"])
        self.assertEqual(r_err["reason"], "error")
        self.assertFalse(r_back["sent"])
        self.assertEqual(r_back["reason"], "cooldown")
        self.assertEqual(len(calls), 1)
        rec = db.deliveries.get(("runner_offline", "runner:r1"))
        self.assertIsNotNone(rec)
        self.assertEqual(rec["last_status"], "error")
        self.assertNotIn("tok-secret-999", rec["last_detail"])
        self.assertNotIn("hdr-secret-888", rec["last_detail"])

        # After ERROR_BACKOFF_SECONDS (300s), retry is allowed (well before 3600s ok-cooldown) and recovers to 'ok'.
        with mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(200, b'{"ok":true}')):
            r_ok = alerts.notify_alert(db, "runner_offline", "runner:r1", "Offline", "body", now_ts=1305)
        self.assertTrue(r_ok["sent"])
        self.assertEqual(db.deliveries[("runner_offline", "runner:r1")]["last_status"], "ok")

        # 2) check_periodic_alerts with online runner first + 2 offline runners + 2 expiring-card accounts
        #    short-circuits after the FIRST transport error instead of stalling N*10s in one heartbeat.
        class PeriodicDB(InMemoryAlertsDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM accounts a JOIN snapshots s" in s:
                    return FakeCursor([
                        {
                            "name": "codex_1111222233334444", "provider": "codex", "label": "A", "plan_tag": "PLUS",
                            "enabled": True, "redeem": False, "trashed_at": None,
                            "snap": {"cards": [{"id": "c1", "type": "codexRateLimits", "status": "available", "expires": 5000 + 3600}]},
                        },
                        {
                            "name": "codex_5555666677778888", "provider": "codex", "label": "B", "plan_tag": "PLUS",
                            "enabled": True, "redeem": False, "trashed_at": None,
                            "snap": {"cards": [{"id": "c2", "type": "codexRateLimits", "status": "available", "expires": 5000 + 3600}]},
                        },
                    ])
                return super().execute(sql, args)

        pdb = PeriodicDB(cfg)
        pdb.runners = [
            {"name": "r-online", "last_seen": 4990},
            {"name": "r-dead-1", "last_seen": 4000},
            {"name": "r-dead-2", "last_seen": 4000},
        ]
        calls.clear()
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fail_urlopen):
            out = alerts.check_periodic_alerts(pdb, "r-online", now_ts=5000)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["reason"], "error")

    def test_six_event_triggers_and_fail_isolation(self):
        base_cfg = {
            "alert_enabled": True,
            "alert_channel": "webhook",
            "alert_url": "https://hooks.example.com/events",
            "alert_cooldown_minutes": 60,
        }
        sent = []

        def fake_urlopen(req, timeout=10):
            sent.append(json.loads(req.data.decode("utf-8")))
            return _FakeHTTPResponse(200, b'{"ok":true}')

        # Event 1: engine.failure() triggers ONLY on fresh transition into needs_login/unavailable.
        class FailureDB(InMemoryAlertsDB):
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s.startswith(("UPDATE accounts", "UPDATE actions")):
                    return FakeCursor([])
                if "SELECT MIN(expires)" in s:
                    return FakeCursor([{"expiry": None}])
                return super().execute(sql, args)

        fdb = FailureDB(base_cfg)
        acct_ready = {"name": "codex_1122334455667788", "provider": "codex", "label": "TeamA", "status": "ready", "failures": 0, "generation": "g1", "enabled": True}
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            engine.failure(fdb, acct_ready, quota.LoginRequired("token expired for bob@example.com"), 1000)
            # Already needs_login -> must NOT re-trigger!
            acct_same = dict(acct_ready, status="needs_login")
            engine.failure(fdb, acct_same, quota.LoginRequired("still expired"), 1010)
            # Transition to unavailable -> triggers!
            engine.failure(fdb, acct_same, quota.AccountUnavailable("workspace deactivated"), 1020)
            # Transient error -> must NOT trigger!
            engine.failure(fdb, dict(acct_ready, status="ready"), quota.ProviderError("timeout"), 1030)
        self.assertEqual([m["event"] for m in sent], ["account_error", "account_error"])
        self.assertNotIn("bob@example.com", json.dumps(sent))

        # Fail isolation: network error in alert delivery MUST NOT raise out of engine.failure().
        with mock.patch.object(alerts, "_open_alert_request", side_effect=OSError("network unreachable")):
            engine.failure(fdb, dict(acct_ready, name="codex_9999888877776666", status="ready"), quota.LoginRequired("401"), 1040)

        # Event 2: card_expiry (<24h & redeem=False for Codex and Claude).
        sent.clear()
        db2 = InMemoryAlertsDB(base_cfg)
        cx_acct = {"name": "codex_aaaabbbbccccdddd", "provider": "codex", "enabled": True, "redeem": False, "trashed_at": None}
        cl_acct = {"name": "claude_aaaabbbbccccdddd", "provider": "claude", "enabled": True, "redeem": False, "trashed_at": None}
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            alerts.check_expiring_cards_for_account(
                db2, cx_acct,
                {"cards": [{"id": "c-soon", "type": "codexRateLimits", "status": "available", "expires": 1000 + 3600}]},
                now_ts=1000,
            )
            alerts.check_expiring_cards_for_account(
                db2, cl_acct,
                {"cards": [{"id": "g-soon", "type": "claudeLimitReset", "status": "available", "uses_left": 1, "expires": 1000 + 7200}]},
                now_ts=1000,
            )
            # Auto-redeem ON -> no alert!
            alerts.check_expiring_cards_for_account(
                db2, dict(cx_acct, redeem=True),
                {"cards": [{"id": "c-auto", "type": "codexRateLimits", "status": "available", "expires": 1000 + 3600}]},
                now_ts=1000,
            )
            # >24h away -> no alert!
            alerts.check_expiring_cards_for_account(
                db2, cx_acct,
                {"cards": [{"id": "c-later", "type": "codexRateLimits", "status": "available", "expires": 1000 + 100000}]},
                now_ts=1000,
            )
        self.assertEqual([m["event"] for m in sent], ["card_expiry", "card_expiry"])

        # Event 3: runner_offline (> 300s).
        sent.clear()
        db3 = InMemoryAlertsDB(base_cfg)
        db3.runners = [{"name": "r-ok", "last_seen": 1900}, {"name": "r-dead", "last_seen": 1500}]
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            alerts.check_runner_offline(db3, now_ts=2000)
        self.assertEqual([m["dedupe_key"] for m in sent], [alerts.public_dedupe_key("runner_offline", "runner:r-dead")])
        self.assertTrue(all("scope" not in m for m in sent))

        # Event 4: price_sync_failed (>= 3 consecutive failures via catalog.sync_prices).
        sent.clear()
        class CatalogDB(InMemoryAlertsDB):
            def __init__(self):
                super().__init__(base_cfg)
                self.price_row = None
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_try_advisory_lock" in s:
                    return FakeCursor([{"ok": True}])
                if "pg_advisory_unlock" in s:
                    return FakeCursor([])
                if "COALESCE(MAX(last_snapshot)" in s:
                    return FakeCursor([{"m": 1, "c": 1}])
                if "SELECT DISTINCT s.data->>'catalog_hash'" in s:
                    return FakeCursor([{"h": "h1"}])
                if "SELECT * FROM price_catalogs" in s:
                    return FakeCursor([copy.deepcopy(self.price_row)] if self.price_row else [])
                if "INSERT INTO price_catalogs" in s:
                    runner, rev, wanted, day, checked_at, retry_at, hashes, srcs, errs = args
                    self.price_row = {
                        "runner": runner, "release": rev, "wanted": wanted, "day": day,
                        "checked_at": checked_at, "retry_at": retry_at,
                        "catalog_hashes": _unwrap(hashes), "sources": _unwrap(srcs), "errors": _unwrap(errs),
                    }
                    return FakeCursor([])
                return super().execute(sql, args)

        cdb = CatalogDB()
        catalog._SYNC_MEMO.clear()
        with mock.patch.object(catalog, "fetch_source", side_effect=OSError("upstream down")), \
                mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            for idx, ts in enumerate((10_000, 15_000, 20_000), start=1):
                with mock.patch.object(catalog.time, "time", return_value=ts):
                    catalog._SYNC_MEMO.clear()
                    catalog.sync_prices(cdb, "r-price", {"codex": "1"})
                if idx < 3:
                    self.assertEqual(sent, [], f"Should not alert on failure #{idx}")
        self.assertTrue(any(m["event"] == "price_sync_failed" for m in sent))

        # Event 5: global_reset_confirmed via probe.on_snapshot_recorded.
        sent.clear()
        class ProbeAlertDB(InMemoryAlertsDB):
            def __init__(self):
                super().__init__(base_cfg)
                self.policy_state = {
                    "stage": "confirming",
                    "trigger_account": "cx_a",
                    "trigger_workspace": "ws_a",
                    "trigger_user": "u_a",
                    "triggered_at": 1000,
                    "last_positive_at": 1000,
                    "until": 20000,
                    "backoff_step": 0,
                    "runner": "r1",
                    "panel": {"cx_b": ["ws_b", "PLUS", 18000, "r1", "u_b"]},
                    "panel_order": ["cx_b"],
                    "neg_checked": {},
                    "positive_verifiers": [],
                    "workspaces": ["ws_a"],
                    "plans": ["PLUS"],
                }
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "pg_advisory" in s:
                    return FakeCursor([])
                if "SELECT * FROM probe_policies" in s:
                    return FakeCursor([{"provider": "codex", "enabled": True, "probe_seconds": 600, "min_probe_seconds": 60, "accel_ratios": [0.25], "last_probe_at": 1000, "state": copy.deepcopy(self.policy_state)}])
                if "INSERT INTO global_reset_events" in s:
                    return FakeCursor([{"id": 77}])
                if "UPDATE probe_policies SET state=" in s:
                    self.policy_state = _unwrap(args[0])
                    return FakeCursor([])
                if "FROM accounts WHERE enabled AND trashed_at IS NULL" in s or "WITH initial_checks" in s:
                    return FakeCursor([])
                return super().execute(sql, args)

        pdb = ProbeAlertDB()
        prev_snap = {"groups": {"codex": {"windows": {"primary": {"remaining": 0.2, "unit": "fraction", "reset": 18000, "disabled": False}}}}}
        cur_snap = {"groups": {"codex": {"windows": {"primary": {"remaining": 1.0, "unit": "fraction", "reset": 36000, "disabled": False}}}}, "plan": "plus"}
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            probe.on_snapshot_recorded(
                pdb,
                {"name": "cx_b", "provider": "codex", "runner": "r1", "targets": None, "wake": True, "redeem": False, "identity": {"user": "u_b", "workspace": "ws_b"}},
                prev_snap, cur_snap, 1000, 1200,
            )
        self.assertEqual([m["event"] for m in sent], ["global_reset_confirmed"])

        # Event 6: doctor_fail.
        sent.clear()
        db6 = InMemoryAlertsDB(base_cfg)
        with mock.patch.object(alerts, "_open_alert_request", side_effect=fake_urlopen):
            alerts.notify_doctor_fail(db6, {"status": "warn", "checks": [{"id": "disk_space", "status": "warn", "title": "Disk", "detail": "low"}]}, now_ts=5000)
            self.assertEqual(sent, [])
            alerts.notify_doctor_fail(db6, {"status": "fail", "checks": [{"id": "claude_cli", "status": "fail", "title": "Claude CLI", "detail": "missing", "hint": "reinstall"}]}, now_ts=5000)
        self.assertEqual([m["event"] for m in sent], ["doctor_fail"])

    def test_console_alerts_ui_admin_rbac_secret_masking_and_csp(self):
        secret_url = "https://hooks.example.com/private/super-secret-path-9876?key=my-wecom-key"
        secret_tok = "Bearer super-secret-token-xyz"
        secret_chat = "-1001234567890"
        db = InMemoryAlertsDB({
            "alert_enabled": True,
            "alert_channel": "webhook",
            "alert_url": secret_url,
            "alert_secret": secret_tok,
            "alert_chat_id": secret_chat,
            "alert_cooldown_minutes": 45,
        })

        # Operator cannot mutate alert settings via /settings/ui form parser.
        parsed_ui = settings.parse_settings_form({"theme": "dark", "alert_enabled": "on", "alert_url": "https://evil.example/x", "bool_keys": "alert_enabled"})
        self.assertEqual(parsed_ui, {"theme": "dark"})

        # Admin-only HTTP verification.
        backend = auth.FullAuthBackend(0)
        adm_tok, adm_csrf = backend.session_store.create_session(subject="adm1", role="admin", scopes=auth.ALL_SCOPES)
        op_tok, op_csrf = backend.session_store.create_session(subject="op1", role="operator", scopes=auth.ROLE_SCOPES["operator"])

        with mock.patch.object(console, "connect", side_effect=lambda: db):
            srv, _devs = console.build_http_server(0, auth_backend=backend)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                base_hdrs = {"Origin": f"http://127.0.0.1:{port}"}
                adm_hdrs = {**base_hdrs, "Cookie": f"qr_full_0={adm_tok}"}
                op_hdrs = {**base_hdrs, "Cookie": f"qr_full_0={op_tok}"}
                conn = HTTPConnection("127.0.0.1", port, timeout=5)

                # Operator does NOT see alerts tab and gets 403 on GET /settings?tab=alerts & POST /settings/alerts*.
                conn.request("GET", "/settings?tab=ui", headers=op_hdrs)
                r = conn.getresponse(); body_op = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertNotIn("/settings?tab=alerts", body_op)

                conn.request("GET", "/settings?tab=alerts", headers=op_hdrs)
                r = conn.getresponse(); r.read()
                self.assertEqual(r.status, 403)

                for admin_ep in ("/settings/alerts", "/settings/alerts/test"):
                    self.assertIn(admin_ep, console.ADMIN_PATHS)
                    conn.request("POST", admin_ep, urlencode({"csrf": op_csrf}),
                                 headers={**op_hdrs, "Content-Type": "application/x-www-form-urlencoded"})
                    r = conn.getresponse(); r.read()
                    self.assertEqual(r.status, 403)

                # Admin GET /settings?tab=alerts -> masks secrets, NEVER echoes plaintext into HTML, keeps DEFAULT_CSP!
                conn.request("GET", "/settings?tab=alerts", headers=adm_hdrs)
                r = conn.getresponse(); html_adm = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertEqual(r.getheader("Content-Security-Policy"), auth.DEFAULT_CSP)
                self.assertNotIn("<script", html_adm.lower())
                self.assertNotIn("super-secret-path-9876", html_adm)
                self.assertNotIn("my-wecom-key", html_adm)
                self.assertNotIn("super-secret-token-xyz", html_adm)
                self.assertNotIn(secret_chat, html_adm)
                self.assertIn("https://hooks.example.com/••••••", html_adm)
                ver_match = re.search(r'name="expected_target_version"\s+value="([0-9a-f]{24})"', html_adm)
                self.assertIsNotNone(ver_match)
                cur_ver = ver_match.group(1)

                # Admin POST /settings/alerts with blank URL/secret preserves existing values!
                conn.request(
                    "POST", "/settings/alerts",
                    urlencode({
                        "csrf": adm_csrf, "expected_target_version": cur_ver,
                        "alert_enabled": "on", "alert_channel": "webhook",
                        "alert_cooldown_minutes": "30", "alert_url": "", "alert_secret": "", "alert_chat_id": "",
                        "alert_on_account_error": "on", "alert_on_doctor_fail": "on",
                    }),
                    headers={**adm_hdrs, "Content-Type": "application/x-www-form-urlencoded"},
                )
                r = conn.getresponse(); r.read()
                self.assertEqual(r.status, 303)
                self.assertEqual(db.settings["alert_url"], secret_url)
                self.assertEqual(db.settings["alert_secret"], secret_tok)
                self.assertEqual(db.settings["alert_cooldown_minutes"], 30)

                # Admin POST /settings/alerts/test sends a mocked test alert cleanly.
                sent_test = []
                with mock.patch.object(alerts, "_open_alert_request", side_effect=lambda req, timeout=10: sent_test.append(req.full_url) or _FakeHTTPResponse(200)):
                    conn.request(
                        "POST", "/settings/alerts/test",
                        urlencode({"csrf": adm_csrf}),
                        headers={**adm_hdrs, "Content-Type": "application/x-www-form-urlencoded"},
                    )
                    r = conn.getresponse(); r.read()
                    self.assertEqual(r.status, 303)
                    self.assertIn("tested=1", r.getheader("Location") or "")
                self.assertEqual(sent_test, [secret_url])
                conn.request("GET", r.getheader("Location"), headers=adm_hdrs)
                test_msg = conn.getresponse().read().decode("utf-8")
                self.assertIn("测试告警已成功发送（HTTP 200）", test_msg)
                with mock.patch.object(alerts, "send_test_alert", return_value={"sent": False}):
                    conn.request("POST", "/settings/alerts/test", urlencode({"csrf": adm_csrf}),
                                 headers={**adm_hdrs, "Content-Type": "application/x-www-form-urlencoded"})
                    result = conn.getresponse()
                    self.assertEqual(result.status, 400)
                    self.assertIn("测试告警发送失败", result.read().decode())
                conn.request("POST", "/settings/alerts",
                             urlencode({"csrf": adm_csrf, "expected_target_version": cur_ver,
                                        "alert_url": "https://example.org/new", "alert_channel": "ntfy"}),
                             headers={**adm_hdrs, "Content-Type": "application/x-www-form-urlencoded"})
                result = conn.getresponse()
                result.read()
                self.assertEqual(result.status, 303)
                self.assertEqual(db.settings["alert_secret"], "")
                self.assertEqual(db.settings["alert_chat_id"], "")
                conn.request("GET", result.getheader("Location"), headers=adm_hdrs)
                saved = conn.getresponse().read().decode()
                for needle in ("URL 已变更", "渠道已切换", "原 Secret / Token 已自动清空", "原 Chat ID / Target 已自动清空"):
                    self.assertIn(needle, saved)
                self.assertNotIn(secret_tok, saved)

                # Stale-version or missing-version POST is rejected so old tabs never attach secrets to a new target.
                for stale_fields in (
                    {"csrf": adm_csrf, "expected_target_version": cur_ver, "alert_channel": "ntfy", "alert_secret": "stale-tok"},
                    {"csrf": adm_csrf, "alert_channel": "ntfy", "alert_secret": "missing-ver-tok"},
                ):
                    conn.request("POST", "/settings/alerts", urlencode(stale_fields),
                                 headers={**adm_hdrs, "Content-Type": "application/x-www-form-urlencoded"})
                    stale_r = conn.getresponse(); stale_body = stale_r.read().decode("utf-8")
                    self.assertEqual(stale_r.status, 400)
                    self.assertIn("刷新", stale_body)
                    self.assertEqual(db.settings["alert_secret"], "")

                next_ver = re.search(r'name="expected_target_version"\s+value="([0-9a-f]{24})"', saved).group(1)
                self.assertNotEqual(next_ver, cur_ver)

                # Admin explicit clear_alert_url / clear_alert_secret wipes stored secrets.
                conn.request(
                    "POST", "/settings/alerts",
                    urlencode({
                        "csrf": adm_csrf, "expected_target_version": next_ver,
                        "alert_channel": "webhook", "alert_cooldown_minutes": "60",
                        "clear_alert_url": "on", "clear_alert_secret": "on", "clear_alert_chat_id": "on",
                    }),
                    headers={**adm_hdrs, "Content-Type": "application/x-www-form-urlencoded"},
                )
                r = conn.getresponse(); r.read()
                self.assertEqual(r.status, 303)
                self.assertEqual(db.settings["alert_url"], "")
                self.assertEqual(db.settings["alert_secret"], "")
                self.assertEqual(db.settings["alert_chat_id"], "")
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2)

    def test_alert_get_concurrent_target_change_and_read_failure_guard(self):
        # 1. GET /settings?tab=alerts must bind expected_target_version to the exact same DB read as the rendered form.
        db = InMemoryAlertsDB()
        first_url = "https://first.example.test/push"
        second_url = "https://second.example.test/notify"
        settings.save_settings(db, {
            "alert_enabled": False,
            "alert_channel": "webhook",
            "alert_url": first_url,
            "alert_secret": "fixture-first",
        })
        first_ver = settings.alert_target_version(db.settings)
        backend = auth.FullAuthBackend(0)
        adm_tok, adm_csrf = backend.session_store.create_session(subject="admin_u", role="admin", scopes=auth.ALL_SCOPES)
        with mock.patch.object(console, "connect", side_effect=lambda: db), \
                mock.patch.object(alerts, "_deliver_http") as outbound:
            srv, _ = console.build_http_server(0, "127.0.0.1", auth_backend=backend)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                port = srv.server_port
                hdrs = {"Cookie": f"qr_full_0={adm_tok}", "Origin": f"http://127.0.0.1:{port}"}
                orig_load = console.load_settings
                switched = []

                def load_then_concurrent_save(dbcon):
                    cfg = orig_load(dbcon)
                    if dbcon is not None and not switched:
                        switched.append(True)
                        settings.save_settings(db, {
                            "alert_channel": "webhook",
                            "alert_url": second_url,
                            "alert_secret": "",
                        })
                    return cfg

                with mock.patch.object(console, "load_settings", side_effect=load_then_concurrent_save):
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/settings?tab=alerts", headers=hdrs)
                    r = conn.getresponse()
                    html = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                self.assertIn("first.example.test", html)
                ver_match = re.search(r'name="expected_target_version"\s+value="([0-9a-f]{24})"', html)
                self.assertIsNotNone(ver_match)
                self.assertEqual(ver_match.group(1), first_ver)
                self.assertNotEqual(ver_match.group(1), settings.alert_target_version(db.settings))

                conn.request(
                    "POST", "/settings/alerts",
                    urlencode({
                        "csrf": adm_csrf,
                        "expected_target_version": ver_match.group(1),
                        "alert_channel": "webhook",
                        "alert_url": "",
                        "alert_secret": "fixture-for-first",
                    }),
                    headers={**hdrs, "Content-Type": "application/x-www-form-urlencoded"},
                )
                post_r = conn.getresponse()
                post_body = post_r.read().decode("utf-8")
                self.assertEqual(post_r.status, 400)
                self.assertIn("刷新", post_body)
                self.assertEqual(db.settings["alert_url"], second_url)
                self.assertEqual(db.settings["alert_secret"], "")
                self.assertEqual(outbound.call_count, 0)

                # 2. When console_settings read fails, GET must block submission against default empty target.
                class _BrokenSettingsDB(InMemoryAlertsDB):
                    def execute(self, sql, args=()):
                        if "FROM console_settings" in " ".join(str(sql).split()):
                            raise RuntimeError("settings table unavailable")
                        return super().execute(sql, args)

                broken = _BrokenSettingsDB()
                self.assertEqual(settings.current_alert_target_version(broken), "")
                loaded_err = settings.load_settings(broken)
                self.assertTrue(loaded_err.load_error)
                self.assertEqual(loaded_err.alert_target_version, "")
                with mock.patch.object(console, "connect", side_effect=lambda: broken):
                    conn.request("GET", "/settings?tab=alerts", headers=hdrs)
                    err_r = conn.getresponse()
                    err_html = err_r.read().decode("utf-8")
                self.assertEqual(err_r.status, 200)
                self.assertIn("无法读取当前告警配置", err_html)
                self.assertNotIn('action="/settings/alerts"', err_html)
                self.assertNotIn('name="expected_target_version"', err_html)
                self.assertNotIn('action="/settings/alerts/test"', err_html)

                # Direct POST with empty version token is also rejected (HTTP 400).
                conn.request(
                    "POST", "/settings/alerts",
                    urlencode({"csrf": adm_csrf, "expected_target_version": "", "alert_channel": "webhook", "alert_secret": "blocked"}),
                    headers={**hdrs, "Content-Type": "application/x-www-form-urlencoded"},
                )
                empty_r = conn.getresponse(); empty_r.read()
                self.assertEqual(empty_r.status, 400)
                self.assertEqual(db.settings["alert_secret"], "")
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2)


class D5DoctorUpgradeTests(unittest.TestCase):
    def test_doctor_collects_all_checks_without_short_circuiting_and_checks_new_items(self):
        # Disk thresholds (read-only).
        for free_b, total_b, expected in (
            (5 * 1024**3, 20 * 1024**3, "ok"),
            (800 * 1024**2, 20 * 1024**3, "warn"),
            (2 * 1024**3, 50 * 1024**3, "warn"),     # < 10%
            (100 * 1024**2, 20 * 1024**3, "fail"),   # < 256 MiB
        ):
            with mock.patch("shutil.disk_usage", return_value=shutil._ntuple_diskusage(total_b, total_b - free_b, free_b)):
                st, _det, _hint, _info = doctor._check_disk_space(Path("."))
                self.assertEqual(st, expected)

        # TLS certificate checks.
        pub_tls = auth.PublicListenerConfig(port=9443, tls_cert="/fake/cert.pem", tls_key="/fake/key.pem")
        with mock.patch.object(doctor, "certificate_info", return_value={"path": "/fake/cert.pem", "expires_at": 1000 + 60 * 86400}):
            self.assertEqual(doctor._check_tls_certificate(pub_tls, now_ts=1000)[0], "ok")
        with mock.patch.object(doctor, "certificate_info", return_value={"path": "/fake/cert.pem", "expires_at": 1000 + 10 * 86400}):
            self.assertEqual(doctor._check_tls_certificate(pub_tls, now_ts=1000)[0], "warn")
        with mock.patch.object(doctor, "certificate_info", return_value={"path": "/fake/cert.pem", "expires_at": 1000 - 3600}):
            self.assertEqual(doctor._check_tls_certificate(pub_tls, now_ts=1000)[0], "fail")
        with mock.patch.object(doctor, "certificate_info", return_value=None):
            self.assertEqual(doctor._check_tls_certificate(pub_tls, now_ts=1000)[0], "fail")

        # Claude CLI check.
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp)
            with mock.patch.object(doctor, "BIN", fake_bin):
                self.assertEqual(doctor._check_claude_cli(tmp, {})[0], "fail")
                c_path = fake_bin / "claude"
                c_path.write_text("#!/bin/sh\necho 2.1.337\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(c_path, 0o755)
                ok_proc = subprocess.CompletedProcess([str(c_path), "--version"], 0, stdout="2.1.337 (Claude Code)\n", stderr="")
                with mock.patch("subprocess.run", return_value=ok_proc):
                    st, det, _hint, ver = doctor._check_claude_cli(tmp, {})
                    self.assertEqual(st, "ok")
                    self.assertIn("2.1.337", det)
                    self.assertEqual(ver, "2.1.337 (Claude Code)")

        # Full inspect_installation does NOT short-circuit when DB & CLIs fail!
        with mock.patch.object(doctor, "connect", side_effect=OSError("db down")), \
                mock.patch("subprocess.run", side_effect=FileNotFoundError("no cli")), \
                mock.patch("urllib.request.build_opener") as mock_open:
            mock_open.return_value.open.side_effect = OSError("console down")
            rep = doctor.inspect_installation(check_network=False)
        ids = [c["id"] for c in rep["checks"]]
        for expected_id in ("postgresql", "disk_space", "tls_certificate", "codex_cli", "antigravity_cli", "claude_cli", "console_local", "public_console"):
            self.assertIn(expected_id, ids)
        self.assertNotIn("outbound_network", ids)
        self.assertEqual(rep["status"], "fail")
        checklist = doctor.format_checklist(rep)
        self.assertIn("❌", checklist)
        self.assertIn("建议:", checklist)

        # Outbound network check (opt-in, warn-only on failure).
        import urllib.error
        with mock.patch("urllib.request.build_opener") as mop:
            mop.return_value.open.side_effect = urllib.error.URLError("dns error")
            st, det, _ = doctor._check_outbound_network()
            self.assertEqual(st, "warn")
            self.assertIn("OpenAI", det)

    def test_doctor_clock_skew_db_size_public_totp_and_cli_exit_codes(self):
        now_ts = int(time.time())

        class DoctorDB:
            def __init__(self, skew_sec=0.0, unbound_rows=(), db_bytes=1024 * 1024):
                self.skew = skew_sec
                self.unbound = unbound_rows
                self.db_bytes = db_bytes

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "server_version" in s:
                    return FakeCursor([{"version": "18.1"}])
                if "EXTRACT(EPOCH FROM NOW())" in s:
                    return FakeCursor([{"pg_now": time.time() - self.skew}])
                if "pg_database_size" in s:
                    return FakeCursor([{"size_bytes": self.db_bytes}])
                if "FROM runners WHERE name=%s" in s:
                    return FakeCursor([{"name": profiles.RUNNER, "last_seen": now_ts - 10, "architecture": "x86_64", "clients": {}}])
                if "FROM accounts WHERE provider='codex'" in s:
                    return FakeCursor([])
                if "FROM accounts a LEFT JOIN snapshots" in s:
                    return FakeCursor([])
                if "COUNT(*) AS c FROM accounts WHERE trashed_at" in s:
                    return FakeCursor([{"c": 0}])
                if "FROM probe_policies" in s:
                    return FakeCursor([])
                if "FROM job_runs" in s:
                    return FakeCursor([{"result": "ok", "finished_at": now_ts - 100}])
                if "FROM admin_users WHERE NOT disabled" in s:
                    return FakeCursor(list(self.unbound))
                return FakeCursor([])

        # Warn-only report exits 0; fail report exits 1 and triggers --notify!
        warn_report = {
            "status": "warn",
            "summary": {"ok": 8, "warn": 1, "fail": 0, "total": 9},
            "checks": [{"id": "disk_space", "title": "磁盘剩余空间", "status": "warn", "detail": "low", "hint": "check"}],
        }
        fail_report = {
            "status": "fail",
            "summary": {"ok": 7, "warn": 0, "fail": 1, "total": 8},
            "checks": [{"id": "claude_cli", "title": "Claude CLI", "status": "fail", "detail": "missing", "hint": "install"}],
        }
        out_w = io.StringIO()
        with mock.patch("quota_refresh.doctor.inspect_installation", return_value=warn_report), \
                mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "doctor"]), \
                mock.patch.object(cli_main.sys, "stdout", out_w):
            self.assertEqual(cli_main.main(), 0)
        self.assertIn("⚠️", out_w.getvalue())

        out_j = io.StringIO()
        with mock.patch("quota_refresh.doctor.inspect_installation", return_value=fail_report), \
                mock.patch("quota_refresh.alerts.notify_doctor_fail") as mock_notify, \
                mock.patch("quota_refresh.db.connect", return_value=InMemoryAlertsDB()), \
                mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "doctor", "--json", "--notify"]), \
                mock.patch.object(cli_main.sys, "stdout", out_j):
            self.assertEqual(cli_main.main(), 1)
        self.assertEqual(json.loads(out_j.getvalue())["status"], "fail")
        mock_notify.assert_called_once()

        # Public TOTP admin check + clock skew warn (10s) inside inspect_installation.
        pub_on = auth.PublicListenerConfig(port=9443, tls_cert="", tls_key="", trust_proxy=True, bind="127.0.0.1", require_totp=True)
        with mock.patch.object(doctor, "connect", side_effect=lambda: DoctorDB(skew_sec=12.0, unbound_rows=[{"username": "ops1", "role": "admin"}])), \
                mock.patch.object(doctor, "public_listener_config", return_value=pub_on), \
                mock.patch.object(doctor, "_check_local_listener", return_value="ok"), \
                mock.patch.object(doctor, "_check_public_listener", return_value=("ok", "ok", "")), \
                mock.patch.object(doctor, "_check_claude_cli", return_value=("ok", "2.1.337", "", "2.1.337")), \
                mock.patch("subprocess.run", side_effect=FileNotFoundError("skip")):
            rep = doctor.inspect_installation()
        by_id = {c["id"]: c for c in rep["checks"]}
        self.assertEqual(by_id["clock_skew"]["status"], "warn")
        self.assertEqual(by_id["public_totp_admins"]["status"], "fail")
        self.assertIn("SSH", by_id["public_totp_admins"]["hint"])
        self.assertIn("postgresql", rep)
        self.assertIn("database_size_bytes", rep)

        # seed_defaults creates both prune-history and daily-doctor, and remove_job protects both.
        sdb = InMemoryAlertsDB()
        sdb.accounts.append({"name": "existing"})
        db_mod.seed_defaults(sdb, "r-seed")
        self.assertIn("prune-history", sdb.jobs)
        self.assertIn("daily-doctor", sdb.jobs)
        for builtin in ("prune-history", "daily-doctor"):
            with self.assertRaises(ValueError):
                worker.remove_job(sdb, builtin)


class D2PosixClientParityTests(unittest.TestCase):
    def test_posix_client_subcommands_and_unsupported_action_hint(self):
        sh_bin = _find_posix_sh()
        sh_script = ROOT / "deploy" / "quota-refresh.sh"
        self.assertTrue(sh_script.is_file())
        src = sh_script.read_text(encoding="utf-8")
        for expected in (
            "add-account)", "batch-login)", "probe-policy)", "codex-login)",
            "antigravity-login)", "claude-login)", "models)", "wake-test)", "redeem-card)",
            "backup)", "restore)", "--rotate", "--firewall-hint", "Unsupported action:",
        ):
            self.assertIn(expected, src)

        if not sh_bin:  # pragma: no cover - sh exists on Linux and Windows Git Bash
            return

        # Syntax check every POSIX script in repo.
        scripts = [
            *sorted((ROOT / "deploy").glob("*.sh")),
            ROOT / "deploy" / "quota-refresh",
            *sorted((ROOT / "deploy" / "jobs").glob("*")),
        ]
        for s_path in scripts:
            chk = subprocess.run([sh_bin, "-n", str(s_path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, f"sh -n failed for {s_path}: {chk.stderr}")

        # Exercise subcommand forwarding against a fake `ssh` binary (no network, cleared QR_* env).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            bin_dir = tmp_p / "bin"
            bin_dir.mkdir()
            log_file = tmp_p / "ssh.log"
            fake_ssh = bin_dir / "ssh"
            fake_ssh.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log_file.as_posix()}'\n"
                "case \"$*\" in *batch-login*) printf '[]\\n' ;; *console-url*) echo 'http://127.0.0.1:8765/auth/ssh?ticket=abc' ;; esac\n",
                encoding="utf-8", newline="\n",
            )
            os.chmod(fake_ssh, 0o755)

            env = {k: v for k, v in os.environ.items() if not k.startswith("QR_")}
            env["HOME"] = tmp_p.as_posix()
            env["XDG_CONFIG_HOME"] = (tmp_p / "cfg").as_posix()
            env["QR_SKIP_AUTO_INSTALL"] = "1"
            # Git Bash adds its own OpenSSH to PATH. Bind to this fixture before loading the client.
            run_client = [sh_bin, "-c", 'export PATH="$PWD/bin:$PATH"; '
                          'test "$(command -v ssh)" = "$PWD/bin/ssh" || exit 96; exec "$@"',
                          "qr-test", sh_bin, str(sh_script)]
            if os.name == "nt":
                # Launching Git for Windows' sh.exe wrapper would reset PATH again.
                run_client[2] = run_client[2].replace('exec "$@"', 'shift; script=$1; shift; . "$script"')
                run_client[3] = str(sh_script)

            cases = [
                (["add-account", "--provider", "codex", "--label", "TeamA"], "add codex --label 'TeamA'"),
                (["batch-login", "--provider", "claude", "--count", "4"], "batch-login claude --count 4"),
                (["probe-policy", "--provider", "codex", "--every", "600", "--min-every", "60", "--ratios", "0.25, 0.5", "--enabled", "on"],
                 "probe-policy codex --enabled on --every 600 --min-every 60 --ratios '0.25, 0.5'"),
                (["codex-login", "--device-auth", "--account", "cx_1"], "login 'cx_1'"),
                (["antigravity-login", "--account", "ag_1"], "preserve-env=SSH_CONNECTION,SSH_TTY -u qrefresh -H /usr/local/bin/quota-refresh login 'ag_1'"),
                (["claude-login", "--account", "cl_1"], "login 'cl_1'"),
                (["models", "--account", "ag_1"], "models 'ag_1'"),
                (["wake-test", "--account", "ag_1", "--group", "Gemini Pro"], "wake-now 'ag_1' --group 'Gemini Pro'"),
                (["redeem-card", "--account", "cx_1", "--card", "card_99"], "redeem-now 'cx_1' --card 'card_99'"),
                (["console-key", "--rotate"], "console-key --rotate"),
                (["access", "--firewall-hint"], "access --firewall-hint"),
                (["doctor", "--json", "--notify"], "doctor --json --notify"),
                (["backup", "--out", "/tmp/b.tgz", "--encrypt", "--passphrase-file", "/private/pw"],
                 "backup --out '/tmp/b.tgz' --encrypt --passphrase-file '/private/pw'"),
                (["clear-client-hint"], "quota-refresh clear-client-hint"),
                (["restore", "--in", "/tmp/b.tgz", "--dry-run"], "restore --in '/tmp/b.tgz' --dry-run"),
                (["restore", "--account", "cx_1", "--enable"], "restore 'cx_1' --enable"),
            ]
            for extra_args, expected_fragment in cases:
                log_file.unlink(missing_ok=True)
                res = subprocess.run(
                    [*run_client, *extra_args, "--server", "test.invalid"],
                    env=env, cwd=tmp_p, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(res.returncode, 0, f"{extra_args} failed: {res.stderr}")
                recorded = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
                self.assertIn(expected_fragment, recorded, f"{extra_args} -> {recorded}")

            for opts, flag in ((["--no-client-hint"], "0"), ([], "1")):
                log_file.unlink(missing_ok=True)
                result = subprocess.run([*run_client, "login-url", *opts, "--server", "test.invalid"],
                                        env=dict(env, QR_DISABLE_CLIENT_HINT=flag), cwd=tmp_p,
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("--installed-script", log_file.read_text())
                self.assertNotIn("--client-script", log_file.read_text())

            for malformed in (
                ["restore", "--in", "/tmp/a", "--dryrun"], ["restore", "--in", "/tmp/a", "--force", "--dry-run"],
                ["restore", "acct", "--force"], ["restore", "acct", "--in", "f", "--dry-run"],
                ["backup", "--out", "f", "--dry-run"], ["backup", "--out", "f", "--passphrase-file", "/tmp/key"],
                ["wake-test", "-q"], ["wake-test", "--card", "c"], ["redeem-card", "--gruop", "p"],
                ["probe-policy", "--every", "--enabled"], ["status", "--rotate"], ["console-key", "--rotat"],
                ["access", "--firewall-hint", "x"], ["trash", "a", "--account", "b"],
                *([cmd, "extra"] for cmd in ("backup", "console-key", "install", "doctor", "firewall-hint")),
            ):
                log_file.unlink(missing_ok=True)
                bad = subprocess.run([*run_client, *malformed, "--server", "test.invalid"],
                                     env=env, cwd=tmp_p, capture_output=True, text=True, timeout=10)
                self.assertEqual(bad.returncode, 2, malformed)
                self.assertFalse(log_file.exists(), malformed)

            # Unsupported action prints equivalent ssh command hint to stderr and exits 2.
            bad = subprocess.run(
                [*run_client, "unknown-subcmd", "--server", "test.invalid"],
                env=env, cwd=tmp_p, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(bad.returncode, 2)
            self.assertIn("Unsupported action: unknown-subcmd", bad.stderr)
            self.assertIn("sudo -u qrefresh -H /usr/local/bin/quota-refresh unknown-subcmd", bad.stderr)

            # list-local runs strictly offline without --server and never prints secret contents.
            local_home = tmp_p / "local_home"
            codex_dir = local_home / ".codex"
            codex_dir.mkdir(parents=True)
            (codex_dir / "auth.json").write_text('{"tokens":{"refresh_token":"rt_local_super_secret"}}', encoding="utf-8")
            list_env = dict(env)
            list_env["HOME"] = str(local_home)
            list_env["CODEX_HOME"] = str(codex_dir)
            list_env["CLAUDE_CONFIG_DIR"] = str(local_home / ".claude")
            log_file.unlink(missing_ok=True)
            res_ll = subprocess.run(
                [sh_bin, str(sh_script), "list-local"],
                env=list_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res_ll.returncode, 0, res_ll.stderr)
            self.assertIn("codex\t", res_ll.stdout)
            self.assertIn("sha256#", res_ll.stdout)
            self.assertNotIn("rt_local_super_secret", res_ll.stdout)
            self.assertFalse(log_file.exists())


class D3BackupRestoreAndRollbackTests(unittest.TestCase):
    def test_pg_tool_env_never_exposes_password_in_argv(self):
        args, env = backup._pg_tool_options(dsn="postgresql://qrefresh:SuperSecretPW@db.local:5432/qrefresh?sslmode=require", password_file="")
        self.assertNotIn("SuperSecretPW", " ".join(args))
        self.assertEqual(env["password"], "SuperSecretPW")

        args2, env2 = backup._pg_tool_options(dsn="host=db dbname=qrefresh user=qrefresh password=ConnSecret", password_file="")
        self.assertNotIn("ConnSecret", " ".join(args2))
        self.assertEqual(env2["password"], "ConnSecret")

    def test_backup_encrypt_dry_run_restore_and_archive_security_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            state_dir = tmp_p / "state"
            (state_dir / "accounts" / "codex_1234567890abcdef" / "tmp").mkdir(parents=True)
            (state_dir / "console.key").write_text("k" * 44 + "\n", encoding="utf-8")
            (state_dir / "accounts" / "codex_1234567890abcdef" / ".login-id").write_text("codex:u1", encoding="utf-8")
            (state_dir / "accounts" / "codex_1234567890abcdef" / ".lock").write_text("lock", encoding="utf-8")
            (state_dir / "accounts" / "codex_1234567890abcdef" / "tmp" / "scratch.dat").write_text("tmp", encoding="utf-8")
            (state_dir / ".console.key.abc.tmp").write_text("leftover", encoding="utf-8")
            out_archive = tmp_p / "backup.tar.gz"

            dump_calls = []

            def fake_subproc(cmd, **kwargs):
                dump_calls.append((cmd, kwargs.get("env") or {}))
                if "pg_dump" in Path(cmd[0]).name:
                    f_idx = cmd.index("--file") + 1
                    Path(cmd[f_idx]).write_text("-- SQL DUMP\nSELECT 1;\n", encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if "psql" in Path(cmd[0]).name:
                    return subprocess.CompletedProcess(cmd, 0, '{"secrets":[],"accounts":[]}' if "-XAtq" in cmd else "OK", "")
                if "openssl" in Path(cmd[0]).name:
                    in_p = Path(cmd[cmd.index("-in") + 1])
                    out_p = Path(cmd[cmd.index("-out") + 1])
                    if "-d" in cmd:
                        raw = in_p.read_bytes()
                        assert raw.startswith(backup.OPENSSL_SALTED_MAGIC)
                        out_p.write_bytes(raw[len(backup.OPENSSL_SALTED_MAGIC):])
                    else:
                        out_p.write_bytes(backup.OPENSSL_SALTED_MAGIC + in_p.read_bytes())
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("pg_dump", "psql", "openssl") else None), \
                    mock.patch("subprocess.run", side_effect=fake_subproc), \
                    mock.patch.object(backup, "_is_worker_active", return_value=False):
                # Plain backup
                res = backup.create_backup(out_archive, state_dir=state_dir, dsn="dbname=qrefresh password=pgsecret", runner=backup.RUNNER)
                self.assertTrue(out_archive.is_file())
                self.assertEqual(res["state_file_count"], 2)  # console.key + .login-id (excluded .lock, tmp/, *.tmp)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(out_archive.stat().st_mode), 0o600)
                self.assertNotIn("pgsecret", " ".join(dump_calls[0][0]))
                self.assertNotIn("PGPASSWORD", dump_calls[0][1])
                self.assertEqual(dump_calls[0][1]["PGSERVICE"], "qr_backup")
                self.assertFalse(Path(dump_calls[0][1]["PGSERVICEFILE"]).exists())

                # Dry-run validates without modifying target state_dir
                restore_dir = tmp_p / "restored_state"
                dry = backup.restore_backup(out_archive, dry_run=True, state_dir=restore_dir)
                self.assertTrue(dry["valid"])
                self.assertTrue(dry["dry_run"])
                self.assertFalse(restore_dir.exists())

                # Real restore requires --force
                with self.assertRaisesRegex(ValueError, "--force"):
                    backup.restore_backup(out_archive, dry_run=False, force=False, state_dir=restore_dir)

                # Real restore blocked when worker active
                with mock.patch.object(backup, "_is_worker_active", return_value=True):
                    with self.assertRaisesRegex(ValueError, "quota-refresh-worker"):
                        backup.restore_backup(out_archive, dry_run=False, force=True, state_dir=restore_dir)

                # Real restore with --force succeeds
                restored = backup.restore_backup(out_archive, dry_run=False, force=True, state_dir=restore_dir, dsn="dbname=qrefresh password=pgsecret")
                self.assertTrue(restored["restored"])
                self.assertEqual((restore_dir / "console.key").read_text(encoding="utf-8"), "k" * 44 + "\n")

                # Encrypted backup requires env passphrase and never puts it in argv
                enc_archive = tmp_p / "backup.tar.gz.enc"
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("QR_BACKUP_PASSPHRASE", None)
                    os.environ.pop("QR_BACKUP_AGE_RECIPIENT", None)
                    with self.assertRaisesRegex(ValueError, "QR_BACKUP_PASSPHRASE"):
                        backup.create_backup(enc_archive, encrypt=True, state_dir=state_dir)

                dump_calls.clear()
                with mock.patch.dict(os.environ, {"QR_BACKUP_PASSPHRASE": "TopSecretPass!2026"}):
                    enc_res = backup.create_backup(enc_archive, encrypt=True, state_dir=state_dir)
                    self.assertTrue(enc_res["encrypted"])
                    for argv, _env in dump_calls:
                        self.assertNotIn("TopSecretPass!2026", " ".join(argv))
                    dry_enc = backup.restore_backup(enc_archive, dry_run=True, state_dir=restore_dir)
                    self.assertTrue(dry_enc["valid"])
                    self.assertTrue(dry_enc["encrypted"])

            # Malicious archive rejection: traversal, absolute path, symlink, corrupted/missing/empty hash.
            for bad_kind in ("traversal", "absolute", "symlink", "bad_hash", "missing_state_sha", "empty_state_sha"):
                bad_tar = tmp_p / f"bad_{bad_kind}.tar.gz"
                with tarfile.open(bad_tar, "w:gz") as tf:
                    if bad_kind == "traversal":
                        ti = tarfile.TarInfo("state/../../evil.txt")
                        ti.size = 1
                        tf.addfile(ti, io.BytesIO(b"x"))
                    elif bad_kind == "absolute":
                        ti = tarfile.TarInfo("/etc/passwd")
                        ti.size = 1
                        tf.addfile(ti, io.BytesIO(b"x"))
                    elif bad_kind == "symlink":
                        ti = tarfile.TarInfo("state/link")
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = "/etc/shadow"
                        tf.addfile(ti)
                    elif bad_kind == "bad_hash":
                        m = json.dumps({"format": backup.BACKUP_FORMAT, "db_dump_sha256": "0" * 64, "state_files": []}).encode()
                        ti_m = tarfile.TarInfo("manifest.json"); ti_m.size = len(m)
                        tf.addfile(ti_m, io.BytesIO(m))
                        d = b"SELECT 1;\n"
                        ti_d = tarfile.TarInfo("database.sql"); ti_d.size = len(d)
                        tf.addfile(ti_d, io.BytesIO(d))
                    elif bad_kind in ("missing_state_sha", "empty_state_sha"):
                        d = b"SELECT 1;\n"
                        s = b"secret-key\n"
                        entry = {"path": "state/console.key", "size": len(s)}
                        if bad_kind == "empty_state_sha":
                            entry["sha256"] = ""
                        m = json.dumps({
                            "format": backup.BACKUP_FORMAT,
                            "db_dump_sha256": hashlib.sha256(d).hexdigest(),
                            "state_files": [entry],
                        }).encode()
                        ti_m = tarfile.TarInfo("manifest.json"); ti_m.size = len(m)
                        tf.addfile(ti_m, io.BytesIO(m))
                        ti_d = tarfile.TarInfo("database.sql"); ti_d.size = len(d)
                        tf.addfile(ti_d, io.BytesIO(d))
                        ti_s = tarfile.TarInfo("state/console.key"); ti_s.size = len(s)
                        tf.addfile(ti_s, io.BytesIO(s))
                with self.assertRaises(ValueError, msg=bad_kind):
                    backup.validate_backup_archive(bad_tar)

    def test_install_sh_rollback_and_previous_release_outside_releases_dir(self):
        install_txt = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        self.assertIn("--rollback", install_txt)
        self.assertIn("$base/.previous-release", install_txt)
        self.assertNotIn("$base/releases/.previous-release", install_txt)

        # Verify both English default README.md and Chinese README.zh-CN.md carry backup & rollback warnings.
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("plaintext OAuth refresh tokens", readme)
        self.assertIn("console.key", readme)
        self.assertIn("0600", readme)
        self.assertIn("--rollback", readme)
        self.assertIn("README.zh-CN.md", readme)
        self.assertIn("GPL-3.0-only", readme)
        self.assertIn("1.0.0", readme)

        readme_zh = (ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("明文 OAuth 刷新令牌", readme_zh)
        self.assertIn("console.key", readme_zh)
        self.assertIn("0600", readme_zh)
        self.assertIn("--rollback", readme_zh)
        self.assertIn("README.md", readme_zh)
        self.assertIn("GPL-3.0-only", readme_zh)
        self.assertIn("1.0.0", readme_zh)

        sh_bin = _find_posix_sh()
        if not sh_bin:
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opt = root / "opt"
            for name in ("bin", "opt/releases", "deploy", "jobs", "units"):
                (root / name).mkdir(parents=True)
            # All privileged commands are local doubles. On Git Bash a text pointer emulates a symlink.
            helpers = {
                "id": "echo 0",
                "flock": "exit 0",
                "systemctl": 'echo "$*" >> events',
                "runuser": ('echo "$*" >> events\n'
                            'case "$*" in *doctor*) if [ -e fail ] && grep -q previous launcher; then exit 1; fi ;; esac\nexit 0'),
            }
            if os.name == "nt":
                helpers["ln"] = 'printf "%s\\n" "$2" > "$3"'
                helpers["readlink"] = 'if [ -f "$2" ]; then cat "$2"; else printf "%s\\n" "$2"; fi'
            for tool, code in helpers.items():
                stub = root / "bin" / tool
                stub.write_text("#!/bin/sh\n" + code + "\n", encoding="utf-8", newline="\n")
                stub.chmod(0o755)
            patched = (install_txt.replace('set -eu', 'set -eu\nexport PATH="$PWD/bin:$PATH"')
                       .replace("base=/opt/quota-refresh", 'base="$PWD/opt"')
                       .replace("/run/lock/quota-refresh-install.lock", "install.lock")
                       .replace("unit_dir=/etc/systemd/system", "unit_dir=units")
                       .replace("job_dir=/etc/quota-refresh/jobs", "job_dir=jobs")
                       .replace("launcher=/usr/local/bin/quota-refresh", "launcher=launcher")
                       .replace("python_bin=/usr/bin/python3", 'python_bin="$QR_TEST_PYTHON"'))
            script = root / "deploy/install.sh"
            script.write_text(patched, encoding="utf-8", newline="\n")
            env = dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                       QR_TEST_PYTHON=sys.executable)
            shell_root = subprocess.check_output([sh_bin, "-c", "pwd"], cwd=root, env=env, text=True).strip()
            manifest_py = re.search(r'release_manifest\(\).*?<<\'PY\'\n(.*?)\nPY\n', patched, re.S)[1]

            def release(label, schema):
                path = opt / "releases" / label
                (path / "quota_refresh").mkdir(parents=True)
                (path / "deploy/jobs").mkdir(parents=True)
                (path / "quota_refresh/__main__.py").write_bytes((ROOT / "quota_refresh/__main__.py").read_bytes())
                (path / "quota_refresh/schema.sql").write_bytes(schema)
                for job in ("daily-doctor", "prune-history"):
                    shutil.copyfile(ROOT / "deploy/jobs" / job, path / "deploy/jobs" / job)
                for name in ("quota-refresh", "quota-refresh-worker.service"):
                    (path / "deploy" / name).write_bytes(label.encode())
                subprocess.run([sys.executable, "-IB", "-c", manifest_py, "write", str(path)], check=True)
                release_id = patched[patched.index("release_id()"):patched.index("release_manifest()")]
                ident = subprocess.check_output([sh_bin, "-c", 'export LC_ALL=C\n' + release_id + "release_id ."],
                                                cwd=path, env=env, text=True).strip()
                path.rename(path.with_name(ident))
                return ident

            current, target, older = release("current", b"schema"), release("previous", b"schema"), release("old", b"legacy")
            pointer = opt / "current"
            if os.name != "nt":
                pointer.symlink_to(opt / "releases" / current)
            else:
                pointer.write_bytes(f"{shell_root}/opt/releases/{current}\n".encode())
            prev = opt / ".previous-release"
            prev.write_bytes((target + "\n").encode())

            def rollback(*params):
                return subprocess.run([sh_bin, "deploy/install.sh", "--rollback", *params], cwd=root, env=env,
                                      capture_output=True, text=True, timeout=25)

            traversal = rollback("../escape")
            self.assertEqual(traversal.returncode, 2, traversal.stderr)
            self.assertIn("Incompatible schema", rollback(older).stderr)
            metadata = opt / "releases" / older / "release-manifest.json"
            metadata.unlink()
            self.assertIn("Unversioned release", rollback(older).stderr)
            job = opt / "releases" / target / "deploy/jobs/daily-doctor"
            job.write_bytes(b"exec /usr/local/bin/quota-refresh unknown\n")
            self.assertIn("Incompatible built-in job", rollback().stderr)
            self.assertFalse((root / "events").exists())
            shutil.copyfile(ROOT / "deploy/jobs/daily-doctor", job)
            (root / "fail").touch()
            fail = rollback()
            self.assertNotEqual(fail.returncode, 0)
            self.assertIn("recovering", fail.stderr)
            self.assertEqual((root / "launcher").read_text(), "current")
            self.assertEqual((root / "units/quota-refresh-worker.service").read_text(), "current")
            self.assertEqual(prev.read_text().strip(), target)
            self.assertEqual((root / "events").read_text().count("restart quota-refresh-worker"), 2)
            (root / "fail").unlink()
            success = rollback()
            self.assertEqual(success.returncode, 0, success.stderr)
            self.assertEqual((root / "launcher").read_text(), "previous")
            self.assertEqual((root / "jobs/daily-doctor").read_bytes(), job.read_bytes())
            linked = pointer.read_text().strip() if os.name == "nt" else os.readlink(pointer)
            self.assertEqual(Path(linked).name, target)
            self.assertEqual(prev.read_text().strip(), current)
            self.assertIn("wait-ready", (root / "events").read_text())


class D4WindowsPathDockerDocsFirewallHintTests(unittest.TestCase):
    def test_firewall_hint_cli_and_docs(self):
        with mock.patch.dict(os.environ, {"QR_PUBLIC_PORT": "9443", "QR_TLS_CERT": "/c", "QR_TLS_KEY": "/k"}, clear=False):
            hint = auth.firewall_hint()
            self.assertEqual(hint["port"], 9443)
            self.assertIn("ufw allow 9443/tcp", hint["ufw"])
            self.assertIn("--dport 9443", hint["iptables"])
            self.assertIn("tcp dport 9443", hint["nftables"])

            buf = io.StringIO()
            with mock.patch.object(cli_main.sys, "argv", ["quota-refresh", "access", "--firewall-hint"]), \
                    mock.patch.object(cli_main.sys, "stdout", buf):
                self.assertEqual(cli_main.main(), 0)
            text = buf.getvalue()
            for kw in ("ufw", "iptables", "nft", "9443"):
                self.assertIn(kw, text)

        # Proxy-only loopback config adds explicit note.
        proxy_cfg = auth.PublicListenerConfig(port=9443, bind="127.0.0.1", trust_proxy=True)
        self.assertIn("反向代理", auth.firewall_hint(proxy_cfg)["text"])

        # ACCESS.md simplified to reference --firewall-hint; compose.yaml has QR_TZ; README covers Docker diffs.
        access_md = (ROOT / "deploy" / "ACCESS.md").read_text(encoding="utf-8")
        self.assertIn("access --firewall-hint", access_md)
        self.assertNotIn("reject_line=", access_md)

        compose_txt = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertIn("QR_TZ", compose_txt)
        for doc_name in ("README.md", "README.zh-CN.md"):
            readme_txt = (ROOT / doc_name).read_text(encoding="utf-8")
            self.assertIn("QR_TZ", readme_txt)
            self.assertIn("daily-doctor", readme_txt)
            self.assertIn("prune-history", readme_txt)

    def test_windows_install_local_path_detection_and_add_to_path_switch(self):
        ps1 = ROOT / "deploy" / "quota-refresh.ps1"
        src = ps1.read_text(encoding="utf-8")
        self.assertIn("[switch]$AddToPath", src)
        self.assertIn("Test-DirInPathString", src)
        self.assertIn("GetEnvironmentVariable('Path', 'User')", src)
        self.assertIn("SetEnvironmentVariable('Path',", src)

        pwsh = shutil.which("pwsh")
        if not pwsh:
            return
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            appdata = tmp_p / "appdata"
            home_dir = tmp_p / "home"
            appdata.mkdir()
            home_dir.mkdir()
            env = {k: v for k, v in os.environ.items() if not k.startswith("QR_")}
            env["LOCALAPPDATA"] = str(appdata)
            env["HOME"] = str(home_dir)
            env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
            # Run without -AddToPath (strictly read-only on user PATH!).
            res = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(ps1), "install-local"],
                env=env, cwd=str(tmp_p), capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            doc = json.loads(res.stdout)
            self.assertIn("in_user_path", doc)
            self.assertFalse(doc["path_updated"])
            self.assertFalse(doc["in_user_path"])
            if os.name == "nt":
                self.assertIn("-AddToPath", doc["path_hint"])
                self.assertIn("-AddToPath", res.stderr)
            else:
                self.assertEqual(doc["path_shim_dir"], "")
                self.assertEqual(doc["path_hint"], "")

            # -AddToPath rejected for actions other than install-local.
            bad = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(ps1), "status", "-Server", "test.invalid", "-AddToPath"],
                env=env, cwd=str(tmp_p), capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(bad.returncode, 0)

            # Action-scoped switches & --compat flags are validated and forwarded properly.
            bad_fw = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(ps1), "status", "-Server", "test.invalid", "-FirewallHint"],
                env=env, cwd=str(tmp_p), capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(bad_fw.returncode, 0)
            bad_fw2 = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(ps1), "status", "-Server", "test.invalid", "--firewall-hint"],
                env=env, cwd=str(tmp_p), capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(bad_fw2.returncode, 0)
            bad_rot = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(ps1), "status", "-Server", "test.invalid", "--rotate"],
                env=env, cwd=str(tmp_p), capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(bad_rot.returncode, 0)

            if os.name == "nt":
                # Verify real pwsh forwarding for access -FirewallHint, access --firewall-hint, console-key -Rotate, doctor -Json.
                fake_bin = tmp_p / "fake_bin"
                fake_bin.mkdir()
                ps_ssh_log = tmp_p / "ps_ssh.log"
                (fake_bin / "ssh.cmd").write_text(
                    '@echo off\r\necho %*>>"%QR_SHIM_LOG%"\r\nif defined QR_SHIM_REPLY echo %QR_SHIM_REPLY%\r\nexit /b 0\r\n',
                    encoding="ascii", newline="",
                )
                env_ssh = dict(env, QR_SHIM_LOG=str(ps_ssh_log))
                env_ssh["SystemRoot"] = str(tmp_p / "empty_sysroot")
                env_ssh["PATH"] = str(fake_bin) + os.pathsep + env_ssh.get("PATH", "")
                for ps_args, expected_frag in (
                    (["access", "-FirewallHint"], "access --firewall-hint"),
                    (["access", "--firewall-hint"], "access --firewall-hint"),
                    (["console-key", "-Rotate"], "console-key --rotate"),
                    (["console-key", "--rotate"], "console-key --rotate"),
                    (["doctor", "-Json", "-Notify"], "doctor --json --notify"),
                    (["backup", "-BackupOut", "/backup/b", "-Encrypt", "-PassphraseFile", "/private/pw"],
                     "backup --out '/backup/b' --encrypt --passphrase-file '/private/pw'"),
                    (["restore", "-BackupIn", "/backup/b", "-DryRun"], "restore --in '/backup/b' --dry-run"),
                    (["restore", "-Account", "acct", "-EnableOnRestore"], "restore 'acct' --enable"),
                ):
                    ps_ssh_log.unlink(missing_ok=True)
                    r_ps = subprocess.run(
                        [pwsh, "-NoProfile", "-File", str(ps1), *ps_args, "-Server", "test.invalid"],
                        env=env_ssh, cwd=str(tmp_p), capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(r_ps.returncode, 0, f"{ps_args} failed: {r_ps.stderr}")
                    logged = ps_ssh_log.read_text(encoding="utf-8") if ps_ssh_log.exists() else ""
                    self.assertIn(expected_frag, logged, f"{ps_args} -> {logged}")
                for reply in ("cli_missing", "sudo_denied", "ok"):
                    result = subprocess.run([pwsh, "-NoProfile", "-File", str(ps1), "ssh-check", "-Server", "test.invalid"],
                                            env=dict(env_ssh, QR_SHIM_REPLY=reply), cwd=tmp, capture_output=True,
                                            text=True, timeout=15)
                    self.assertEqual(result.returncode, 0 if reply == "ok" else 1, result.stderr)
                    probe = json.loads(result.stdout)
                    self.assertTrue(probe["connected"])
                    self.assertEqual(probe["probe_status"], reply)
                for flag, options in (("1", []), ("0", ["-NoClientHint"])):
                    ps_ssh_log.unlink(missing_ok=True)
                    res = subprocess.run([pwsh, "-NoProfile", "-File", str(ps1), "login-url", *options, "-Server", "test.invalid"],
                                         env=dict(env_ssh, QR_SHIM_REPLY="http://127.0.0.1:8765/auth/ssh?ticket=fixture",
                                                  QR_DISABLE_CLIENT_HINT=flag), cwd=tmp, capture_output=True, text=True, timeout=15)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    logged = ps_ssh_log.read_text(encoding="utf-8")
                    self.assertIn("console-url", logged)
                    self.assertNotIn("--client-script", logged)
                    self.assertNotIn("--installed-script", logged)


class D6CheckScriptTests(unittest.TestCase):
    def test_check_sh_structure_lf_and_syntax(self):
        chk_path = ROOT / "deploy" / "check.sh"
        self.assertTrue(chk_path.is_file())
        raw = chk_path.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        txt = raw.decode("utf-8")
        for needle in ("ast.parse", "py_compile", "sh -n", "Parser]::ParseFile", ".dockerignore", "unittest discover"):
            self.assertIn(needle, txt)
        sh_bin = _find_posix_sh()
        if sh_bin:
            res = subprocess.run([sh_bin, "-n", str(chk_path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)


_POLICY_CLEAN_ENV = {
    "QR_ALERT_ALLOW_HTTP": "", "QR_ALERT_ALLOW_PRIVATE": "", "QR_ALERT_ALLOWED_HOSTS": "", "QR_ALERT_USE_PROXY": "",
}


class Batch1AlertHardeningTests(unittest.TestCase):
    def test_target_transitions_bind_each_final_request(self):
        old = dict(alert_channel="webhook", alert_url="https://old.example/old-path",
                   alert_secret="old-auth", alert_chat_id="old-recipient")
        for channel, url, recipient, token, target in (
            ("webhook", "https://new.example/hook", "", "X-Hook: new-auth", "https://new.example/hook"),
            ("telegram", "", "new-chat", "new-bot", "https://api.telegram.org/botnew-bot/sendMessage"),
            ("bark", "https://new.example/push", "", "", "https://new.example/push"),
            ("ntfy", "https://new.example", "new-topic", "", "https://new.example/new-topic"),
            ("wecom", "https://new.example/send?key=new-key", "", "", "https://new.example/send?key=new-key"),
            ("feishu", "https://new.example/sign", "", "new-sign", "https://new.example/sign"),
        ):
            with self.subTest(channel=channel):
                current = dict(old)
                if channel == "bark":
                    current["alert_channel"] = channel
                if channel == "ntfy":
                    current.update(alert_channel=channel, alert_url=url)
                form = dict(alert_channel=channel, alert_url=url, alert_chat_id=recipient, alert_secret=token)
                db = InMemoryAlertsDB(current)
                settings.save_settings(db, settings.parse_alerts_form(form, current))
                with mock.patch.object(alerts, "_deliver_http", return_value=200) as deliver:
                    alerts.send_test_alert(db, now_ts=123)
                endpoint, headers, body = deliver.call_args.args
                self.assertEqual(endpoint, target)
                self.assertNotIn("old-", str((endpoint, headers, body)))
                self.assertNotIn("Authorization", headers)
                if channel == "webhook":
                    self.assertEqual(headers["X-Hook"], "new-auth")
                    self.assertNotIn(b"new-auth", body)
                elif channel == "telegram":
                    self.assertEqual(json.loads(body)["chat_id"], recipient)
                    self.assertNotIn(b"new-bot", body)
                elif channel == "bark":
                    self.assertNotIn("device_key", json.loads(body))
                elif channel == "ntfy":
                    self.assertTrue(headers["Content-Type"].startswith("text/plain"))
                    self.assertNotIn(b"new-topic", body)
                elif channel == "wecom":
                    self.assertEqual(json.loads(body)["msgtype"], "markdown")
                    self.assertNotIn(b"new-key", body)
                else:
                    sig = hmac.new(b"123\nnew-sign", b"", hashlib.sha256).digest()
                    self.assertEqual(json.loads(body)["sign"], alerts.base64.b64encode(sig).decode())
                    self.assertNotIn(b"new-sign", body)

    def test_bot_change_topic_change_and_explicit_default_address(self):
        db = InMemoryAlertsDB(dict(alert_channel="telegram", alert_url="https://bot.example/base?tenant=a",
                                   alert_chat_id="old-chat", alert_secret="old-bot"))
        settings.save_settings(db, {"alert_secret": "new-bot"})
        self.assertEqual(db.settings["alert_chat_id"], "")
        settings.save_settings(db, {"alert_chat_id": "new-chat", "alert_secret": "new-bot"})
        with mock.patch.object(alerts, "_deliver_http", return_value=200) as http:
            alerts.send_test_alert(db)
            self.assertEqual(http.call_args.args[0], "https://bot.example/base/botnew-bot/sendMessage?tenant=a")
            self.assertEqual(json.loads(http.call_args.args[2])["chat_id"], "new-chat")
        settings.save_settings(db, {"clear_alert_url": "on", "alert_channel": "telegram"}, alert_form=True)
        self.assertFalse(db.settings["alert_url"] or db.settings["alert_secret"] or db.settings["alert_chat_id"])
        db.settings.update(alert_channel="ntfy", alert_url="https://notify.example/?tenant=a",
                           alert_chat_id="old-topic", alert_secret="old-secret")
        settings.save_settings(db, {"alert_chat_id": "new topic", "alert_secret": "new-secret"})
        with mock.patch.object(alerts, "_deliver_http", return_value=200) as http:
            alerts.send_test_alert(db)
            self.assertEqual(http.call_args.args[0], "https://notify.example/new%20topic?tenant=a")
            self.assertEqual(http.call_args.args[1]["Authorization"], "Bearer new-secret")

    def test_policy_change_blocks_saved_url_even_for_forced_test(self):
        db = InMemoryAlertsDB(dict(alert_channel="telegram", alert_enabled=True, alert_url="http://bot.example/",
                                   alert_secret="private-bot", alert_chat_id="private-chat"))
        with mock.patch.dict(os.environ, {"QR_ALERT_ALLOWED_HOSTS": "bot.example", "QR_ALERT_ALLOW_HTTP": "0"}):
            self.assertTrue(settings.load_settings(db)["alert_url"])
            os.environ["QR_ALERT_ALLOWED_HOSTS"] = ""
            cfg = settings.load_settings(db)
            self.assertTrue(cfg["alert_target_invalid"])
            self.assertFalse(cfg["alert_secret"])
            with mock.patch.object(alerts, "_deliver_http") as http, self.assertLogs(level="ERROR"):
                self.assertEqual(alerts.notify_alert(db, "test", "r", "t", "m")["reason"], "invalid_target")
                with self.assertRaisesRegex(ValueError, "策略"):
                    alerts.send_test_alert(db)
                http.assert_not_called()

    def test_claim_error_never_sends_or_runs_ddl(self):
        db = InMemoryAlertsDB(dict(alert_enabled=True, alert_url="https://hooks.example/notify"))
        execute = db.execute

        def no_claim(sql, args=()):
            if "alert_deliveries" in sql:
                raise OSError("synthetic write failure")
            return execute(sql, args)

        with mock.patch.object(alerts, "_deliver_http") as http, mock.patch.object(db, "execute", side_effect=no_claim), \
                mock.patch.object(alerts, "ensure_schema") as ddl, self.assertLogs(level="ERROR") as logs:
            for _ in range(2):
                result = alerts.notify_alert(db, "account_error", "r", "t", "m")
                self.assertEqual(result["reason"], "claim_failed")
            self.assertIn("认领失败", logs.output[0])
            http.assert_not_called()
            ddl.assert_not_called()

    def test_identity_reconciliation_logs_only_redacted_errors(self):
        with mock.patch.object(worker, "claim_account", return_value=nullcontext({"name": "fixture"})), \
                mock.patch.object(worker, "run_account", return_value=("fixture", {}, "")), \
                mock.patch.object(worker, "reconcile_account_identity_key",
                                  side_effect=ValueError(r"sslpassword=HIDDEN password=HIDDEN\ HIDDENtail")), \
                self.assertLogs(level="WARNING") as logs:
            self.assertTrue(worker.tick(object(), "fixture"))
        self.assertNotIn("HIDDEN", str(logs.output))
        self.assertIn("[REDACTED]", str(logs.output))

    def test_extended_redaction_reaches_webhook_and_delivery_record(self):
        db = InMemoryAlertsDB(dict(alert_enabled=True, alert_url="https://hooks.example/notify"))
        examples = [r"sslpassword=HIDDENssl password=HIDDENa\ HIDDENb\ HIDDENc",
                    r"host=db password=HIDDEN&foo;bar\ HIDDENtail user=fixture",
                    "postgresql://db.invalid/test?sslpassword=HIDDENa,HIDDENb&user=example",
                    json.dumps({"dsn": r"host=db password=HIDDENa\ HIDDENb user=example"}),
                    json.dumps({"dsn": r"host=db password='HIDDENa\' HIDDENb' user=example"}),
                    "?code=4%2FHIDDEN&state=HIDDEN2",
                    "code=4%2FHIDDEN&state=HIDDEN2",
                    json.dumps({"cb": "?code=4%2FHIDDEN&state=HIDDEN2"}),
                    "/oauth2callback?state=HIDDEN&code=4%2FHIDDEN",
                    "https://example.invalid/auth/callback?code=4%2FHIDDENcode&state=HIDDENst%2Bx",
                    "/oauth-callback?%73tate=HIDDENstate&%63ode=HIDDENcode",
                    '{"Authorization":"Basic HIDDENbasic"}', "{'Authorization': 'Bearer HIDDENbearer'}",
                    "oauth_client_secret=HIDDENoauth"]
        for i, message in enumerate(examples):
            with self.subTest(i=i), mock.patch.object(alerts, "_deliver_http", return_value=200) as deliver:
                result = alerts.notify_account_status_change(
                    db, {"name": f"codex_{i}", "provider": "codex"}, prev_status="ready",
                    new_status="needs_login", error_text=message)
                self.assertTrue(result["sent"])
                body = json.loads(deliver.call_args.args[2])
                self.assertNotIn("HIDDEN", str(body))
                self.assertIn("[REDACTED]", body["message"])
        from quota_refresh import errors
        # Non-sensitive values must stay readable.
        for benign in (
            '{"code": "invalid_grant", "state": "failed"}',
            "status=ok&state=ready&user=example",
            "/jobs?state=ready&code=ok",
            "HTTP 400 error_code=invalid_grant",
        ):
            self.assertEqual(errors.redact_secrets(benign), benign)
        self.assertIn("user=example", errors.redact_secrets(
            "postgresql://db.invalid/test?sslpassword=HIDDENa,HIDDENb&user=example"
        ))
        self.assertIn("user=example", errors.redact_secrets(
            json.dumps({"dsn": r"host=db password=HIDDENa\ HIDDENb user=example"})
        ))
        with mock.patch.object(alerts, "_deliver_http", side_effect=ValueError(" ".join(examples))), \
                self.assertLogs(level="WARNING") as log:
            alerts.notify_alert(db, "doctor_fail", "r", "t", "m")
            self.assertNotIn("HIDDEN", str(log.output))
            self.assertNotIn("HIDDEN", str(db.deliveries))

    def test_probe_warning_and_summary_redacted_in_storage_and_detail_page(self):
        from quota_refresh import console_probes, engine
        saved_row = {}

        class _ProbeDB:
            def execute(self, sql, params=None):
                s = " ".join(sql.split())
                if s.startswith("INSERT INTO probe_results"):
                    saved_row["summary"] = params[12]
                    saved_row["analysis"] = params[16].obj if hasattr(params[16], "obj") else params[16]
                    saved_row["id"] = 77
                    return mock.Mock(fetchone=lambda: {"id": 77})
                if "FROM probe_results WHERE id=%s" in s:
                    return mock.Mock(fetchall=lambda: [{
                        "id": 77, "account": "fixture_probe", "provider": "codex", "pool": "codex",
                        "template": "dubias3", "model": "synthetic", "effort": "low", "trigger": "scheduled",
                        "at": 1700000000, "elapsed_ms": 1, "status": "unscorable",
                        "score_passed": None, "score_total": None,
                        "summary": saved_row["summary"], "prompt": "fixture", "reply": "fixture",
                        "has_html": False, "analysis": saved_row["analysis"], "has_fp": False,
                    }])
                return mock.Mock(fetchall=lambda: [], fetchone=lambda: None)

        pdb = _ProbeDB()
        warn_msg = "第 2 轮请求中断：sslpassword=HIDDENa,HIDDENb ?code=4%2FHIDDEN&state=HIDDEN2"
        res = engine._evaluate_and_record_probe(
            pdb, account="fixture_probe", provider="codex", pool="codex", template="dubias3",
            model="synthetic", effort="low", trigger="scheduled",
            rounds_data=[{"prompt": "fixture", "reply": "fixture", "elapsed_ms": 1}],
            expected_rounds=3, allow_download=False, warning=warn_msg,
        )
        self.assertEqual(res["id"], 77)
        self.assertNotIn("HIDDEN", saved_row["summary"])
        self.assertNotIn("HIDDEN", json.dumps(saved_row["analysis"], ensure_ascii=False))
        self.assertIn("[REDACTED]", saved_row["summary"])
        self.assertIn("[REDACTED]", saved_row["analysis"]["warning"])
        detail_html = console_probes.probe_detail_page(pdb, 77, "csrf_fixture")
        self.assertNotIn("HIDDEN", detail_html)
        self.assertIn("[REDACTED]", detail_html)


    # ---- P1-04: destination policy ---------------------------------------------------------
    def test_alert_url_policy_defaults_and_explicit_allowlists(self):
        with mock.patch.dict(os.environ, _POLICY_CLEAN_ENV):
            for ok_url in ("https://hooks.example.com/v1/abc", "https://8.8.8.8/hook", "https://[2606:4700::1111]/x"):
                self.assertEqual(alerts.validate_alert_url(ok_url), ok_url)
            for bad in (
                "http://hooks.example.com/plain-http",
                "https://127.0.0.1/hook", "https://127.1/hook", "https://2130706433/hook", "https://0x7f.0.0.1/hook",
                "https://[::1]/hook", "https://localhost/hook", "https://api.localhost/hook",
                "https://10.0.0.5/hook", "https://172.16.3.4/hook", "https://192.168.1.2/hook", "https://[fc00::1]/hook",
                "https://169.254.169.254/latest", "https://[fe80::1]/hook", "https://0.0.0.0/hook", "https://[::]/hook",
                "https://224.0.0.1/hook", "https://240.0.0.1/hook", "https://[::ffff:127.0.0.1]/hook",
                "https://user:pw@hooks.example.com/hook", "https://token@hooks.example.com/hook",
                "https://hooks.example.com/hook#frag",
            ):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    alerts.validate_alert_url(bad)
        with mock.patch.dict(os.environ, dict(_POLICY_CLEAN_ENV, QR_ALERT_ALLOW_HTTP="1")):
            self.assertEqual(alerts.validate_alert_url("http://hooks.example.com/x"), "http://hooks.example.com/x")
            with self.assertRaises(ValueError):
                alerts.validate_alert_url("http://127.0.0.1/x")
        with mock.patch.dict(os.environ, dict(_POLICY_CLEAN_ENV, QR_ALERT_ALLOW_PRIVATE="1")):
            self.assertEqual(alerts.validate_alert_url("https://10.0.0.5/hook"), "https://10.0.0.5/hook")
            for still_bad in ("https://127.0.0.1/hook", "https://169.254.169.254/x", "https://0.0.0.0/x"):
                with self.assertRaises(ValueError):
                    alerts.validate_alert_url(still_bad)
        allow = dict(_POLICY_CLEAN_ENV, QR_ALERT_ALLOWED_HOSTS="ntfy.lan, .corp.example, 127.0.0.1, 10.9.0.0/16")
        with mock.patch.dict(os.environ, allow):
            for ok_url in ("http://ntfy.lan/topic", "http://bark.corp.example/push", "http://127.0.0.1:8080/hook",
                           "https://10.9.3.4/hook"):
                self.assertEqual(alerts.validate_alert_url(ok_url), ok_url)
            with self.assertRaises(ValueError):
                alerts.validate_alert_url("https://10.8.0.1/hook")

    def test_every_resolved_address_is_checked_and_connection_is_pinned(self):
        def resolver_for(*ips):
            return lambda host, port, *_a: [(2, 1, 6, "", (ip, port)) for ip in ips]

        with mock.patch.dict(os.environ, _POLICY_CLEAN_ENV):
            self.assertEqual(alerts.resolve_alert_addresses("https://hooks.example.com/x", resolver=resolver_for("8.8.8.8")),
                             ["8.8.8.8"])
            # DNS rebinding: one private answer poisons the whole target.
            for poisoned in (("8.8.8.8", "127.0.0.1"), ("10.1.2.3",), ("169.254.169.254",), ("::1",)):
                with self.assertRaises(alerts.AlertTargetRejected):
                    alerts.resolve_alert_addresses("https://hooks.example.com/x", resolver=resolver_for(*poisoned))
        with mock.patch.dict(os.environ, dict(_POLICY_CLEAN_ENV, QR_ALERT_ALLOWED_HOSTS="ntfy.lan")):
            self.assertEqual(alerts.resolve_alert_addresses("http://ntfy.lan/t", resolver=resolver_for("192.168.7.7")),
                             ["192.168.7.7"])

        # The real opener dials ONLY the vetted IP (Host/SNI stay on the hostname) and never a proxy.
        import socket as socket_mod
        dialed = []

        def fake_create_connection(address, *a, **k):
            dialed.append(address)
            raise OSError("synthetic offline")

        with mock.patch.dict(os.environ, dict(_POLICY_CLEAN_ENV, HTTPS_PROXY="http://proxy.invalid:3128")), \
                mock.patch.object(socket_mod, "getaddrinfo", side_effect=resolver_for("8.8.4.4")), \
                mock.patch.object(socket_mod, "create_connection", side_effect=fake_create_connection):
            with self.assertRaises(RuntimeError):
                alerts._deliver_http("https://hooks.example.com/notify", {"Authorization": "Bearer t"}, b"{}", channel="webhook")
        self.assertEqual(dialed, [("8.8.4.4", 443)])
        with mock.patch.dict(os.environ, _POLICY_CLEAN_ENV), \
                mock.patch.object(socket_mod, "getaddrinfo", side_effect=resolver_for("127.0.0.1")), \
                mock.patch.object(socket_mod, "create_connection", side_effect=AssertionError("must not dial")):
            with self.assertRaisesRegex(RuntimeError, "回环|内网"):
                alerts._deliver_http("https://rebind.example.com/x", {}, b"{}", channel="webhook")

    # ---- P1-03: no redirects ------------------------------------------------------------------
    def test_redirects_are_refused_and_reported(self):
        import urllib.error
        import urllib.request
        handler = alerts._NoRedirectHandler()
        req = urllib.request.Request("https://hooks.example.com/x", data=b"{}", headers={"Authorization": "Bearer t"})
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/collect")
        built = []
        real_build = urllib.request.build_opener

        def spy_build(*handlers):
            built.append(handlers)
            return real_build(*handlers)

        with mock.patch.dict(os.environ, _POLICY_CLEAN_ENV), \
                mock.patch.object(alerts, "resolve_alert_addresses", return_value=["8.8.8.8"]), \
                mock.patch("urllib.request.build_opener", side_effect=spy_build), \
                mock.patch("urllib.request.OpenerDirector.open", side_effect=OSError("offline")):
            with self.assertRaises(OSError):
                alerts._open_alert_request(req, timeout=1)
        self.assertTrue(any(isinstance(h, alerts._NoRedirectHandler) for h in built[0]))
        self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in built[0]))
        redirect = urllib.error.HTTPError("https://hooks.example.com/x", 307, "redirect refused", {}, None)
        with mock.patch.object(alerts, "_open_alert_request", side_effect=redirect):
            with self.assertRaisesRegex(RuntimeError, "重定向"):
                alerts._deliver_http("https://hooks.example.com/x", {"Authorization": "Bearer t"}, b"{}", channel="webhook")
        with mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(302, b"")):
            with self.assertRaisesRegex(RuntimeError, "重定向"):
                alerts._deliver_http("https://hooks.example.com/x", {}, b"{}", channel="webhook")

    # ---- P2-02: strict JSON success fields ---------------------------------------------------
    def test_strict_json_business_success_for_preset_channels(self):
        html = b"<html><body>Please sign in</body></html>"
        cases = {
            "wecom": (b'{"errcode":0,"errmsg":"ok"}', [b'{"errmsg":"ok"}', b'{"errcode":93000}', b'{"errcode":false}']),
            "feishu": (b'{"code":0,"msg":"success"}', [b'{"msg":"x"}', b'{"code":19021}', b'{"StatusCode":1}']),
            "telegram": (b'{"ok":true,"result":{}}', [b'{"result":{}}', b'{"ok":false,"description":"chat not found"}']),
            "bark": (b'{"code":200,"message":"success"}', [b'{"message":"x"}', b'{"code":400}', b'{"code":true}']),
        }
        for channel, (good, bads) in cases.items():
            with mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(200, good)):
                self.assertEqual(alerts._deliver_http("https://hooks.example.com/x", {}, b"{}", channel=channel), 200)
            for bad in [html, b""] + bads:
                with self.subTest(channel=channel, body=bad), \
                        mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(200, bad)):
                    with self.assertRaises(RuntimeError):
                        alerts._deliver_http("https://hooks.example.com/x", {}, b"{}", channel=channel)
        for channel in ("webhook", "ntfy"):
            with mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(204, html)):
                self.assertEqual(alerts._deliver_http("https://hooks.example.com/x", {}, b"{}", channel=channel), 204)
        # A 200 HTML login page is an error with short backoff, not a full success cooldown.
        db = InMemoryAlertsDB({"alert_enabled": True, "alert_channel": "wecom", "alert_cooldown_minutes": 60,
                               "alert_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1"})
        with mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(200, html)):
            res = alerts.notify_alert(db, "runner_offline", "runner:r1", "t", "m", now_ts=1000)
        self.assertEqual(res["reason"], "error")
        self.assertEqual(db.deliveries[("runner_offline", "runner:r1")]["last_status"], "error")
        with mock.patch.object(alerts, "_open_alert_request", return_value=_FakeHTTPResponse(200, b'{"errcode":0}')):
            self.assertTrue(alerts.notify_alert(db, "runner_offline", "runner:r1", "t", "m", now_ts=1000 + 301)["sent"])

    # ---- P2-01: atomic delivery claim ----------------------------------------------------------
    def test_concurrent_alerts_send_once_and_stale_sender_cannot_overwrite(self):
        db = InMemoryAlertsDB({"alert_enabled": True, "alert_channel": "webhook",
                               "alert_url": "https://hooks.example.com/notify", "alert_cooldown_minutes": 30})
        release = threading.Event()
        sent = []

        def slow_send(req, timeout=10):
            sent.append(req.full_url)
            release.wait(5)
            return _FakeHTTPResponse(200, b'{"ok":true}')

        results = []
        with mock.patch.object(alerts, "_open_alert_request", side_effect=slow_send):
            first = threading.Thread(target=lambda: results.append(
                alerts.notify_alert(db, "runner_offline", "runner:r1", "t", "m", now_ts=2000)))
            first.start()
            deadline = time.time() + 5
            while not sent and time.time() < deadline:
                time.sleep(0.01)
            second = alerts.notify_alert(db, "runner_offline", "runner:r1", "t", "m", now_ts=2001)
            release.set()
            first.join(5)
        self.assertEqual(len(sent), 1)
        self.assertEqual(second["reason"], "cooldown")
        self.assertTrue(results[0]["sent"])
        rec = db.deliveries[("runner_offline", "runner:r1")]
        self.assertEqual((rec["last_status"], rec["last_sent_at"]), ("ok", 2000))

        # Lease expiry: a crashed/slow sender's late result never overwrites the newer claim.
        tok_old = alerts.claim_alert_delivery(db, "doctor_fail", "doctor:r1", 5000, 3600, lease_seconds=10)
        self.assertTrue(tok_old)
        self.assertIsNone(alerts.claim_alert_delivery(db, "doctor_fail", "doctor:r1", 5005, 3600, lease_seconds=10))
        tok_new = alerts.claim_alert_delivery(db, "doctor_fail", "doctor:r1", 5020, 3600, lease_seconds=10)
        self.assertTrue(tok_new)
        self.assertFalse(alerts.finish_alert_delivery(db, "doctor_fail", "doctor:r1", tok_old, "ok", "late"))
        self.assertEqual(db.deliveries[("doctor_fail", "doctor:r1")]["last_status"], "pending")
        self.assertTrue(alerts.finish_alert_delivery(db, "doctor_fail", "doctor:r1", tok_new, "error", "boom"))
        rec = db.deliveries[("doctor_fail", "doctor:r1")]
        self.assertEqual((rec["last_status"], rec["last_sent_at"]), ("error", 5020))
        # Older timestamps can never claim / move the record backwards.
        self.assertIsNone(alerts.claim_alert_delivery(db, "doctor_fail", "doctor:r1", 4000, 60))

    # ---- P1-02: credential follows target ----------------------------------------------------
    def test_changing_alert_target_or_channel_drops_stored_credentials(self):
        current = dict(settings.DEFAULTS, alert_enabled=True, alert_channel="webhook",
                       alert_url="https://old.example.com/a", alert_secret="synthetic-old-secret", alert_chat_id="-100123")
        same = settings.parse_alerts_form({"alert_channel": "webhook", "alert_url": "", "alert_secret": ""}, current)
        self.assertNotIn("alert_secret", same)
        self.assertFalse(same.target_changed or same.channel_changed)
        normalized = settings.parse_alerts_form({"alert_channel": "webhook", "alert_url": "HTTPS://Old.Example.com:443/a"}, current)
        self.assertNotIn("alert_secret", normalized)
        self.assertFalse(normalized.target_changed)

        moved = settings.parse_alerts_form({"alert_channel": "webhook", "alert_url": "https://new.example.com/b"}, current)
        self.assertTrue(moved.target_changed)
        self.assertEqual(moved["alert_secret"], "")
        self.assertIn("alert_secret", moved.auto_cleared)
        self.assertTrue(moved.notices)
        merged = dict(current, **moved)
        _url, hdrs, _body = alerts.build_channel_request(
            merged["alert_channel"], merged["alert_url"], secret=merged["alert_secret"], chat_id=merged["alert_chat_id"],
            event_type="test", title="t", message="m", now_ts=1)
        self.assertNotIn("Authorization", hdrs)

        switched = settings.parse_alerts_form({"alert_channel": "ntfy"}, current)
        self.assertTrue(switched.channel_changed)
        self.assertEqual((switched["alert_secret"], switched["alert_chat_id"]), ("", ""))
        self.assertEqual(set(settings.alert_form_changes(switched)["auto_cleared"]), {"alert_url", "alert_secret", "alert_chat_id"})
        self.assertEqual(switched["alert_url"], "")

        fresh = settings.parse_alerts_form({"alert_channel": "webhook", "alert_url": "https://new.example.com/b",
                                            "alert_secret": "synthetic-new-secret"}, current)
        self.assertEqual(fresh["alert_secret"], "synthetic-new-secret")
        self.assertEqual(fresh.auto_cleared, ("alert_chat_id",))

        # The whole group is saved in ONE transaction.
        db = InMemoryAlertsDB(current)
        entered = []
        real_tx = db.transaction

        @contextmanager
        def counting_tx():
            entered.append(1)
            with real_tx():
                yield

        db.transaction = counting_tx
        settings.save_settings(db, moved, actor="adm")
        self.assertEqual(len(entered), 1)
        self.assertEqual(db.settings["alert_url"], "https://new.example.com/b")
        self.assertEqual(db.settings["alert_secret"], "")

    # ---- P1-05 / P2-03: payload minimisation and idle sentinel wakeups -------------------------
    def test_webhook_payload_minimised_and_sentinel_alert_wakeups(self):
        from quota_refresh import sentinel
        _url, _hdrs, body = alerts.build_channel_request(
            "webhook", "https://hooks.example.com/h", event_type="card_expiry", title="t",
            message="refreshToken=SYNTHrt01 ticket=SYNTHtk02 postgresql://u:SYNTHpw03@db/x",
            scope_key="codex_1122334455667788:card-abcdefghijklmnop", now_ts=1,
            meta={"account_prefix": "1122334455667788", "clientSecret": "SYNTHcs04"})
        doc = json.loads(body.decode("utf-8"))
        text = body.decode("utf-8")
        self.assertNotIn("scope", doc)
        self.assertEqual(doc["dedupe_key"], alerts.public_dedupe_key("card_expiry", "codex_1122334455667788:card-abcdefghijklmnop"))
        for leak in ("1122334455667788:card", "card-abcdefghijklmnop", "SYNTHrt01", "SYNTHtk02", "SYNTHpw03", "SYNTHcs04"):
            self.assertNotIn(leak, text)
        self.assertEqual(alerts.safe_account_label({"name": "codex_1122334455667788", "provider": "codex"}).split("[")[-1],
                         "11223344…]")

        # Periodic checks persist a marker that the idle sentinel turns into a 5-minute wakeup.
        self.assertIn(b"console_settings", sentinel.ALERT_DUE_SQL)
        self.assertIn(b"alert_periodic_check:", sentinel.ALERT_DUE_SQL)
        self.assertNotIn(b"console_settings", sentinel.NEXT_DUE_SQL)
        self.assertEqual(sentinel.combine_due(None, None, 100), None)
        self.assertEqual(sentinel.combine_due(500, None, 100), 500)
        self.assertEqual(sentinel.combine_due(None, 400, 100), 400)
        self.assertEqual(sentinel.combine_due(900, 400, 100), 400)
        self.assertEqual(sentinel.combine_due(900, 50, 100, alert_floor_at=400), 400)
        self.assertTrue(alerts.periodic_alerts_active({"alert_enabled": True}))
        self.assertFalse(alerts.periodic_alerts_active({"alert_enabled": False}))
        self.assertFalse(alerts.periodic_alerts_active({"alert_enabled": True, "alert_on_runner_offline": False,
                                                        "alert_on_card_expiry": False}))
        db = InMemoryAlertsDB({"alert_enabled": True, "alert_channel": "webhook", "alert_url": "https://hooks.example.com/n"})
        alerts.check_periodic_alerts(db, "r-idle", now_ts=7000)
        self.assertEqual(db.settings.get(alerts.periodic_check_marker_key("r-idle")), 7000)
        self.assertNotIn(alerts.periodic_check_marker_key("r-idle"), settings.load_settings(db))
        off = InMemoryAlertsDB({"alert_enabled": False})
        alerts.check_periodic_alerts(off, "r-idle", now_ts=7000)
        self.assertNotIn(alerts.periodic_check_marker_key("r-idle"), off.settings)


class ReadinessPackagingTests(unittest.TestCase):
    def test_verify_stops_or_uses_disposable_database_without_dsn_arguments(self):
        verify = (ROOT / "deploy/verify.sh").read_text(encoding="utf-8")
        self.assertIn('for file in deploy/*.sh deploy/quota-refresh deploy/jobs/*; do sh -n "$file"; done', verify)
        self.assertNotIn("env QR_DSN=", verify)
        self.assertLess(verify.index("wait-ready"), verify.index("quota-refresh doctor"))
        self.assertLess(verify.index('server["name"] in'), verify.index("init(db)"))
        sh = _find_posix_sh()
        if not sh:
            return
        script = """set -eu
active=installed
src=source
id() { echo 0; }
createdb() { return 0; }
runuser() {
    case "$*" in
        *test-secret*) echo 'secret in argv' >&2; exit 99 ;;
        *createdb*) echo "create $*" >> events; test "$AVAILABLE" = yes ;;
        *dropdb*) echo "drop $*" >> events ;;
        *-IB*) echo production ;;
        *-B*) echo "suite $QR_DSN" >> events; return "$SUITE_STATUS" ;;
        *) return 98 ;;
    esac
}
""" + verify[verify.index("run_as_qrefresh()"):verify.index("# The sentinel")] + verify[verify.index("prod_name=$("):]
        with tempfile.TemporaryDirectory() as work:
            log = Path(work) / "events"
            for local, custom, result in (("no", "", 1), ("yes", "", 0), ("yes", "", 7),
                                          ("no", "dbname=qr_verify_custom password=test-secret", 0)):
                log.unlink(missing_ok=True)
                env = dict(os.environ, QR_DSN="dbname=production password=test-secret", QR_VERIFY_DSN=custom,
                           AVAILABLE=local, SUITE_STATUS=str(result))
                run = subprocess.run([sh, "-s"], input=script, cwd=work, env=env, text=True,
                                     capture_output=True, timeout=10)
                self.assertEqual(run.returncode, result, run.stderr)
                trace = log.read_text(encoding="utf-8")
                self.assertNotIn("production", trace)
                if custom:
                    self.assertEqual(trace.strip(), "suite " + custom)
                elif local == "yes":
                    match = re.search(r"suite dbname=(qr_verify_[a-z0-9_]+)", trace)
                    self.assertIsNotNone(match, trace)
                    self.assertIn("dropdb --if-exists --force " + match[1], trace)
                else:
                    self.assertNotIn("suite", trace)
                    self.assertIn("QR_VERIFY_DSN", run.stderr)
        # Non-qr_verify_* custom DB names are rejected by verify.sh BEFORE init(db) runs.
        self.assertIn('not server["name"].startswith("qr_verify_")', verify)
        self.assertLess(
            verify.index('not server["name"].startswith("qr_verify_")'),
            verify.index("init(db)"),
        )

    def test_two_clients_release_and_verify_lists_in_git_and_exported_source(self):
        manifest = (ROOT / "deploy/package.files").read_text(encoding="utf-8").splitlines()
        expected = [line.split(" ", 1)[1] for line in manifest]
        release = [line.split(" ", 1)[1] for line in manifest if line.startswith("release ")]
        self.assertEqual(len(set(expected)), len(expected))
        self.assertIn("deploy/verify.sh", expected)
        self.assertNotIn("deploy/verify.sh", release)
        self.assertFalse(any(name.startswith("tests/") for name in release))
        self.assertTrue({p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").glob("test_*.py")} <= set(expected))
        self.assertTrue({"deploy/quota-refresh-worker.service", "deploy/jobs/daily-doctor",
                         "quota_refresh/schema.sql", "deploy/install.sh"} <= set(release))
        sh = (ROOT / "deploy/quota-refresh.sh").read_text(encoding="utf-8")
        ps = (ROOT / "deploy/quota-refresh.ps1").read_text(encoding="utf-8")
        for text in (sh, ps):
            self.assertIn("ls-files", text)
            self.assertIn("tar -tzf release.tgz > members", text)
            self.assertIn("members' | sha256sum -c -", text)
        package_code = re.search(r'hashes=\(?.*?<<\'PY\'\n(.*?)\nPY\n', sh, re.S)[1]
        ps_func = ps[ps.index("function Get-PackageFiles"):ps.index("switch ($Action) {", ps.index("function Get-PackageFiles"))]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            exported = folder / "source"
            for name in expected:
                (exported / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, exported / name)
            for private in ("deploy/.credentials.json", "quota_refresh/auth.local.json", "tests/db.dump",
                            "deploy/development.sh", "quota_refresh/untracked.py", "tests/new.secret", "private.sql"):
                (exported / private).write_text("fixture", encoding="utf-8")
            ps_wrapper = folder / "list.ps1"
            ps_wrapper.write_text('$ErrorActionPreference = "Stop"\n' + ps_func +
                                  '\nGet-PackageFiles -Root $args[0] -IncludeTests:($args[1] -eq "1")\n', encoding="utf-8")
            for project in (ROOT, exported):
                for verify, names in (("0", release), ("1", expected)):
                    archive = folder / "test.tgz"
                    hashes = subprocess.check_output([sys.executable, "-B", "-c", package_code,
                                                      str(project), verify, str(archive)], text=True).split()
                    self.assertEqual(hashes, [hashlib.sha256(archive.read_bytes()).hexdigest(),
                                              hashlib.sha256(("\n".join(names) + "\n").encode()).hexdigest()])
                    with tarfile.open(archive, "r:gz") as tar:
                        self.assertEqual(tar.getnames(), names)
                        self.assertTrue(all(m.isfile() for m in tar))
                    if shutil.which("pwsh"):
                        ps_names = subprocess.check_output(["pwsh", "-NoProfile", "-File", str(ps_wrapper),
                                                           str(project), verify], text=True, timeout=20)
                        self.assertEqual(ps_names.splitlines(), names)


class ReadinessDoctorTests(unittest.TestCase):
    def test_worker_only_and_wait_for_registration(self):
        with mock.patch.dict(os.environ, {"QR_CONSOLE_PORT": "0", "QR_CONSOLE_ORIGIN": "http://wrong.invalid"}), \
                mock.patch.object(doctor, "connect", side_effect=OSError("isolated")), \
                mock.patch("subprocess.run", side_effect=FileNotFoundError()), \
                mock.patch("subprocess.check_output", side_effect=FileNotFoundError()), \
                mock.patch.object(doctor, "_direct_opener") as http:
            checks = {c["id"]: c for c in doctor.inspect_installation()["checks"]}
            for key in ("console_local", "public_console"):
                self.assertEqual(checks[key]["status"], "ok")
                self.assertIn("worker-only", checks[key]["detail"])
            http.assert_not_called()
        with mock.patch.object(doctor, "connect", return_value=mock.MagicMock()), \
                mock.patch.object(doctor, "one", side_effect=[None, {"last_seen": 101}, {"last_seen": 102}]), \
                mock.patch.object(doctor, "checked_console", side_effect=[OSError("starting"), None]) as probe, \
                mock.patch.object(doctor, "now", return_value=102), mock.patch.object(time, "sleep") as sleep, \
                mock.patch.dict(os.environ, {"QR_CONSOLE_PORT": "9001"}):
            doctor.wait_ready(since=100)
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual(probe.call_count, 2)
        with mock.patch.object(doctor, "connect", side_effect=OSError("offline")), self.assertRaisesRegex(ValueError, "超时"):
            doctor.wait_ready(timeout=0)
        source = (ROOT / "quota_refresh/worker.py").read_text(encoding="utf-8")
        self.assertLess(source.index("INSERT INTO runners"), source.index("sync_prices(db"))
        self.assertTrue({"QR_ALERT_ALLOW_HTTP", "QR_ALERT_ALLOW_PRIVATE", "QR_ALERT_ALLOWED_HOSTS",
                         "QR_ALERT_USE_PROXY"} <= set(worker._JOB_PASSTHROUGH_ENV))

    def test_key_only_after_health_and_no_redirect(self):
        import urllib.request
        browser = doctor._direct_opener()
        handlers = [h for h in browser.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertEqual(len(handlers), 1)
        self.assertIsNone(handlers[0].redirect_request(None, None, 302, "", {}, "https://example.invalid"))
        with mock.patch.dict(os.environ, {"QR_CONSOLE_PORT": "9876", "QR_CONSOLE_ORIGIN": ""}), \
                mock.patch.object(doctor, "console_key", return_value="fixture-key"), \
                mock.patch.object(doctor, "_direct_opener") as opener:
            health = _FakeHTTPResponse(200, b"ok")
            health.headers = {"X-QR-Instance": "other"}
            opener.return_value.open.return_value = health
            with mock.patch.object(sys, "argv", ["quota-refresh", "batch-login", "codex"]), \
                    self.assertRaisesRegex(ValueError, "实例不匹配"):
                cli_main.main()
            opener.return_value.open.assert_called_once_with("http://127.0.0.1:9876/health", timeout=10)
            health.headers["X-QR-Instance"] = auth.console_instance_id("fixture-key")
            self.assertEqual(doctor.checked_console()[0], "http://127.0.0.1:9876")
            with mock.patch.dict(os.environ, {"QR_CONSOLE_ORIGIN": "https://example.invalid:443"}), self.assertRaises(ValueError):
                doctor.checked_console()
        self.assertIn("QR_CONSOLE_PORT: \"0\"", (ROOT / "compose.yaml").read_text(encoding="utf-8"))

    def test_local_tls_listener_uses_public_domain_for_sni_host_and_san(self):
        import ssl
        from http.server import BaseHTTPRequestHandler, HTTPServer

        hosts, names = [], []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hosts.append((self.path, self.headers.get("Host")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok" if self.path == "/health" else "管理登录 公网入口".encode())

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
            domain = "console.example.invalid"
            openssl = shutil.which("openssl")
            if not openssl and os.name == "nt":
                openssl = r"C:\Program Files\Git\usr\bin\openssl.exe"
            for san in ("DNS:" + domain, "IP:127.0.0.1"):
                subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                                "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=fixture",
                                "-addext", "subjectAltName=" + san, "-addext", "basicConstraints=critical,CA:FALSE"],
                               check=True, capture_output=True, timeout=15)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                ctx.set_servername_callback(lambda sock, name, context: names.append(name))
                with HTTPServer(("127.0.0.1", 0), Handler) as server:
                    server.socket = ctx.wrap_socket(server.socket, server_side=True)
                    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
                    thread.start()
                    cfg = auth.PublicListenerConfig(port=server.server_port, tls_cert=str(cert), tls_key=str(key))
                    authority = f"127.0.0.1:{server.server_port}"
                    if san.startswith("DNS"):
                        authority = domain + ":8443"
                        cfg.origins = ["https://" + authority]
                    try:
                        with mock.patch.object(doctor, "public_listener_config", return_value=cfg):
                            self.assertEqual(doctor._check_public_listener()[0], "ok")
                            self.assertEqual(hosts[-2:], [("/health", authority), ("/", authority)])
                            if cfg.origins:
                                self.assertEqual(names[-2:], [domain, domain])
                            cfg.origins = ["https://mismatch.example.invalid"]
                            with self.assertRaises(ssl.SSLCertVerificationError):
                                doctor._check_public_listener()
                    finally:
                        server.shutdown()
                        thread.join(3)

    def test_console_healthcheck_is_separate_from_worker(self):
        compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        service = compose.split("\n  console:\n", 1)[1].split("\nsecrets:", 1)[0]
        self.assertIn("healthcheck:", service)
        self.assertIn("http://127.0.0.1:8765/health", service)
        self.assertNotIn("doctor", service)
        self.assertNotIn("X-Console-Key", service)

    def test_proxy_health_never_sends_real_key_or_weakens_tls(self):
        cfg = auth.PublicListenerConfig(port=9011, trust_proxy=True, bind="127.0.0.1",
                                        origins=["https://console.example.org"], allow_bare_ip=False)
        with mock.patch.object(doctor, "console_key", side_effect=AssertionError("no key")), \
                mock.patch.object(doctor, "public_listener_config", return_value=cfg), \
                mock.patch.object(doctor, "_direct_opener") as opener:
            opener.return_value.open.side_effect = [_FakeHTTPResponse(200, b"ok"), _FakeHTTPResponse(200, "管理登录 公网入口".encode())]
            self.assertEqual(doctor._check_public_listener()[0], "ok")
            for call in opener.return_value.open.call_args_list:
                req = call.args[0]
                self.assertTrue(req.full_url.startswith("http://127.0.0.1:9011/"))
                self.assertEqual(req.get_header("Host"), "console.example.org")
                self.assertEqual(req.get_header("X-forwarded-proto"), "https")
                self.assertNotIn("X-console-key", req.headers)
            backend = auth.build_public_backend(cfg, persistent=False)
            self.assertFalse(backend.allowed_transport({}, is_tls=False, peer="127.0.0.1"))
            self.assertTrue(backend.allowed_transport({"X-Forwarded-Proto": "https"}, is_tls=False, peer="127.0.0.1"))
        self.assertNotIn("CERT_NONE", (ROOT / "quota_refresh/doctor.py").read_text(encoding="utf-8"))

    def test_admin_count_mfa_and_per_record_authenticated_decryption(self):
        good = auth.encrypt_totp_secret("ABCDEF", key="test-key")
        admin, operator = {"role": "admin", "totp_secret": good}, {"role": "operator", "totp_secret": good}
        no_totp = dict(admin, totp_secret=None)
        for rows, required, expected in [
            ([], True, "fail"), ([operator], False, "fail"), ([no_totp], True, "fail"),
            ([no_totp], False, "warn"), ([admin, operator], True, "ok"),
            ([admin, dict(operator, totp_secret=good + "0")], True, "fail"),
        ]:
            with self.subTest(rows=len(rows), policy=required), mock.patch.object(auth, "console_key", return_value="test-key"), \
                    mock.patch.object(auth, "decrypt_totp_secret", wraps=auth.decrypt_totp_secret) as decrypt:
                db = mock.Mock()
                db.execute.return_value = FakeCursor(rows)
                checks = []
                doctor._check_admins(db, auth.PublicListenerConfig(require_totp=required), checks)
                self.assertEqual(checks[-1]["status"], expected)
                self.assertEqual(decrypt.call_count, sum(bool(row["totp_secret"]) for row in rows))
                self.assertNotIn(good, repr(checks))
                if not required:
                    self.assertIn("仅凭密码", checks[-1]["detail"])
                    self.assertNotIn("拒绝登录", checks[-1]["detail"])


class ReadinessBackupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.src = self.tmp / "backup.tgz"
        self.state = self.tmp / "state"
        self.state.mkdir()
        for patcher in (mock.patch.object(backup, "_is_worker_active", return_value=False),
                        mock.patch.dict(os.environ, {"QR_DSN": "dbname=qr_verify_synthetic", "QR_DB_PASSWORD_FILE": ""})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_pg18_oauth_and_other_private_options_only_in_service_file(self):
        for dsn in ("host=db.example user=backup oauth_client_secret='hidden oauth' sslkey=hidden-key",
                    "postgresql://backup@db.example/db?oauth_client_secret=hidden%20oauth&sslkey=hidden-key"):
            with self.subTest(dsn=dsn):
                with backup._pg_tools(self.tmp, dsn, "") as (args, child):
                    self.assertIn("db.example", str(args))
                    self.assertNotIn("hidden", str(args))
                    self.assertNotIn("oauth_client_secret", str(args))
                    self.assertNotIn("sslkey", str(args))
                    self.assertNotIn("hidden oauth", str(child))
                    self.assertEqual(child["PGSERVICE"], "qr_backup")
                    service = Path(child["PGSERVICEFILE"])
                    self.assertIn("oauth_client_secret=hidden oauth\n", service.read_text())
                    self.assertIn("sslkey=hidden-key\n", service.read_text())
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(service.stat().st_mode), 0o600)
                self.assertFalse(service.exists())
        with self.assertRaises(ValueError):
            with backup._pg_tools(self.tmp, "sslpassword='line\nhost=bad'", ""):
                self.fail("multiline service value accepted")

    def test_worker_and_wrong_runner_refused_without_touching_original(self):
        original = self.state / "profile"
        original.write_bytes(b"original")
        with mock.patch.object(backup, "_is_worker_active", return_value=True), \
                mock.patch.object(backup, "_dump") as dump, self.assertRaisesRegex(ValueError, "quota-refresh-worker"):
            backup.create_backup(self.src, state_dir=self.state)
        dump.assert_not_called()
        self.archive(mutate=lambda entry: entry.update(runner="other-runner"))
        with mock.patch.object(backup, "_load_sql") as load, self.assertRaisesRegex(ValueError, "QR_RUNNER"):
            backup.restore_backup(self.src, state_dir=self.state, force=True)
        load.assert_not_called()
        self.assertEqual(original.read_bytes(), b"original")

    def test_verified_accounts_include_generation_and_legacy_layouts(self):
        backup._verify_accounts(self.state, [])
        backup._verify_accounts(self.state, [dict(runner="elsewhere")])
        for provider, prefix, rel, doc in (
            ("codex", "codex", ".codex/auth.json", {"tokens": {"refresh_token": "synthetic"}}),
            ("antigravity", "google", ".gemini/antigravity-cli/antigravity-oauth-token",
             {"token": {"refresh_token": "synthetic"}}),
            ("antigravity", "google", ".gemini/jetski-standalone-oauth-token",
             {"token": {"refreshToken": "synthetic"}}),
            ("claude", "claude", ".claude/.credentials.json", {"claudeAiOauth": {"refreshToken": "synthetic"}}),
        ):
            for legacy in (False, True):
                with self.subTest(provider=provider, rel=rel, legacy=legacy):
                    uid = "00000000-0000-0000-0000-000000000001"
                    gen = uid if legacy else f"{prefix}:{uid}"
                    row = dict(name=provider, provider=provider, generation=gen, runner=backup.RUNNER)
                    base = self.state / "accounts" / provider
                    path = (base if legacy else base / f"{prefix}-sessions" / uid) / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    marker = base / ".login-id"
                    marker.write_text("wrong", encoding="utf-8")
                    path.write_text(json.dumps(doc), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "generation"):
                        backup._verify_accounts(self.state, [row])
                    marker.write_text(gen, encoding="utf-8")
                    backup._verify_accounts(self.state, [row])
                    path.write_text("{}", encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "凭据文件"):
                        backup._verify_accounts(self.state, [row])

    def test_libpq_password_and_sslpassword_are_private(self):
        examples = [
            ("dbname='a b' password = 'foo bar' sslpassword='private key'", "foo bar", "private key"),
            (r"host=db password='can\'t leak\\secret' sslpassword='abc\'def'", "can't leak\\secret", "abc'def"),
            (r"host=localhost password=space\ escaped", "space escaped", None),
            ("postgresql://dbuser:p%40ss%20wd@[::1]:5544/db?sslpassword=t%27k", "p@ss wd", "t'k"),
            ("postgres://dbuser@db/db?password=q%20u%2Bery&sslmode=require", "q u+ery", None),
            ("postgresql://user:previous@db/db?password=override", "override", None),
            ("password='secret\"quote' dbname=test", 'secret"quote', None),
        ]
        for dsn, pw, sslpw in examples:
            with self.subTest(dsn=dsn), mock.patch.dict(os.environ, {"QR_DSN": dsn, "QR_BACKUP_PASSPHRASE": "hidden"}):
                args, env = backup._pg_tool_options(password_file="")
                self.assertEqual(env["password"], pw)
                self.assertEqual(env.get("sslpassword"), sslpw)
                self.assertNotIn("QR_DSN", env)
                self.assertNotIn("QR_BACKUP_PASSPHRASE", env)
                self.assertNotIn(pw, str(args))
                self.assertNotIn("password", str(args))
                self.assertNotIn("previous", str(args))
                parsed = backup._parse_libpq(dsn)
                self.assertEqual(parsed["password"], pw)
                self.assertEqual(backup._parse_libpq(backup._make_libpq(**parsed)), parsed)
                with backup._pg_tools(self.tmp, dsn, "") as (args2, child):
                    self.assertEqual(args2, args)
                    self.assertNotIn("PGPASSWORD", child)
                    self.assertNotIn("PGSSLPASSWORD", child)
                    service = Path(child["PGSERVICEFILE"])
                    self.assertIn("password=" + pw + "\n", service.read_text(encoding="utf-8"))
                    if sslpw is not None:
                        self.assertIn("sslpassword=" + sslpw, service.read_text())
                        if os.name == "posix":
                            self.assertEqual(stat.S_IMODE(service.stat().st_mode), 0o600)
                self.assertFalse((self.tmp / "pg_service.conf").exists())
        file = self.tmp / "password"
        file.write_text("from file\n", encoding="utf-8")
        args, env = backup._pg_tool_options("password='dsn-value'", file)
        self.assertEqual(env["password"], "from file")
        self.assertNotIn("dsn-value", str(args))
        file.write_bytes(b" spaced and ends in n \r\n")
        with mock.patch.dict(os.environ, {"QR_DB_PASSWORD_FILE": str(file), "QR_DSN": "dbname=qr_verify_mock"}), \
                mock.patch.object(db_mod.psycopg, "connect") as connect:
            db_mod.connect()
            self.assertEqual(connect.call_args.kwargs["password"], " spaced and ends in n ")
            self.assertEqual(backup._pg_tool_options()[1]["password"], " spaced and ends in n ")
        with self.assertRaises(ValueError) as exc:
            backup._pg_tool_options("password='unfinished")
        self.assertNotIn("unfinished", str(exc.exception))

    def archive(self, entries=(), *, mutate=None):
        sql = b"SELECT 1;\n"
        file_list = [dict(path=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest()) for name, raw in entries]
        meta = dict(format=backup.BACKUP_FORMAT, runner=backup.RUNNER, db_dump="database.sql", db_dump_bytes=len(sql),
                    db_dump_sha256=hashlib.sha256(sql).hexdigest(), state_files=file_list,
                    state_file_count=len(file_list))
        if mutate:
            mutate(meta)
        with tarfile.open(self.src, "w:gz") as tf:
            for name, raw in [("manifest.json", json.dumps(meta).encode()), ("database.sql", sql), *entries]:
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                tf.addfile(info, io.BytesIO(raw))

    def test_path_and_manifest_aliases_limits_and_empty_state(self):
        self.archive()
        self.assertEqual(backup.validate_backup_archive(self.src)["state_file_count"], 0)
        for names in [("state/f", "state/./f"), ("state/f", "state//f"), ("state/f", "state/f"),
                      ("state",), ("state/f/g", "state/f"), ("state/../file",), ("state/file:ads",)]:
            self.archive([(name, b"x") for name in names])
            with self.assertRaises(ValueError, msg=names):
                backup.validate_backup_archive(self.src)
        files = [("state/a", b"aa"), ("state/b", b"bb")]
        for change in (lambda m: m.update(state_file_count=0), lambda m: m.update(db_dump_bytes=0),
                       lambda m: m["state_files"][0].update(size=22),
                       lambda m: m["state_files"][1].update(m["state_files"][0]),
                       lambda m: m.pop("state_file_count"), lambda m: m.update(db_dump="wrong")):
            self.archive(files, mutate=change)
            with self.assertRaises(ValueError):
                backup.validate_backup_archive(self.src)
        self.archive(files)
        for limit in ("MAX_MEMBERS", "MAX_FILE_BYTES", "MAX_TOTAL_BYTES", "MAX_MANIFEST_BYTES"):
            with mock.patch.object(backup, limit, 1), self.assertRaises(ValueError):
                backup.validate_backup_archive(self.src)
        with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=0)), self.assertRaises(OSError):
            backup.restore_backup(self.src, state_dir=self.state, dry_run=True)
        with mock.patch("os.chmod", side_effect=PermissionError), self.assertRaises(PermissionError):
            backup._chmod_private(self.src)
        with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p == self.state), \
                self.assertRaisesRegex(ValueError, "符号链接"):
            backup.restore_backup(self.src, state_dir=self.state, dry_run=True)

    def test_real_encrypt_then_mac_roundtrip_rejects_before_decryption(self):
        self.archive([("state/f", b"sample")])
        enc = self.tmp / "archive.enc"
        with mock.patch.dict(os.environ, {"QR_BACKUP_PASSPHRASE": "fake file password"}):
            backup._encrypt_file(self.src, enc)
            self.assertTrue(backup.restore_backup(enc, dry_run=True, state_dir=self.state)["valid"])
            content = enc.read_bytes()
            self.assertTrue(content.startswith(b"QRBK2"))
            with mock.patch.object(backup, "_openssl") as decrypt:
                for pos in (6, len(content) // 2, -1):
                    damaged = bytearray(content)
                    damaged[pos] ^= 1
                    enc.write_bytes(damaged)
                    with self.assertRaisesRegex(ValueError, "MAC"):
                        backup.restore_backup(enc, dry_run=True, state_dir=self.state)
                enc.write_bytes(content)
                with mock.patch.dict(os.environ, {"QR_BACKUP_PASSPHRASE": "different"}), self.assertRaises(ValueError):
                    backup.restore_backup(enc, dry_run=True, state_dir=self.state)
                decrypt.assert_not_called()

    def test_restore_rescue_transaction_session_cleanup_and_failure_recovery(self):
        key = "x" * 44
        wrapped = auth.encrypt_totp_secret("ABCDEF", key=key)
        original_replace = os.replace
        stale = self.state / "obsolete" / "old-token"
        stale.parent.mkdir()
        stale.write_bytes(b"previous")
        for fault in ("sql", "install", "totp", "fingerprint", "missing_login", "missing_credentials", None):
            calls = []
            entries = [("state/console.key", key.encode()), ("state/profile", b"valid")]
            generation = "codex:00000000-0000-0000-0000-000000000001"
            if fault == "missing_credentials":
                entries.append(("state/accounts/fixture/.login-id", generation.encode()))
            self.archive(entries)

            def run(cmd, **kwargs):
                self.assertNotIn("QR_DSN", kwargs["env"])
                if cmd[0] == "pg_dump":
                    self.src.write_bytes(b"changed after validation")
                    Path(cmd[cmd.index("--file") + 1]).write_bytes(b"old db")
                elif "-XAtq" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "accounts": [dict(name="fixture", provider="codex", generation=generation,
                                          runner=backup.RUNNER)] if fault in ("missing_login", "missing_credentials") else [],
                        "secrets": [wrapped + "a" if fault == "totp" else wrapped],
                        "fingerprint": "invalid" if fault == "fingerprint" else auth.console_key_fingerprint(key),
                    }))
                else:
                    self.assertEqual(cmd[1:5], ["-X", "--single-transaction", "--set", "ON_ERROR_STOP=1"])
                    calls.append(Path(cmd[cmd.index("--file") + 1]).read_bytes())
                    if len(calls) == 1:
                        self.assertIn("admin_sessions", cmd[-1])
                        self.assertIn("login_sessions", cmd[-1])
                        if fault == "sql":
                            return subprocess.CompletedProcess(cmd, 1)
                return subprocess.CompletedProcess(cmd, 0)

            def replace(src, dest):
                if fault == "install" and dest == self.state / "profile":
                    raise OSError("synthetic STATE failure")
                original_replace(src, dest)

            with mock.patch("shutil.which", side_effect=lambda tool: tool), mock.patch("subprocess.run", side_effect=run), \
                    mock.patch("os.replace", side_effect=replace):
                if fault:
                    with self.assertRaises((OSError, ValueError, auth.TotpDecryptError)):
                        backup.restore_backup(self.src, force=True, state_dir=self.state)
                    self.assertEqual(calls, [b"SELECT 1;\n", b"old db"])
                    self.assertEqual(stale.read_bytes(), b"previous")
                    self.assertFalse((self.state / "console.key").exists())
                else:
                    result = backup.restore_backup(self.src, force=True, state_dir=self.state)
                    self.assertEqual(calls, [b"SELECT 1;\n"])
                    self.assertFalse(stale.exists())
                    rescue = Path(result["rescue"])
                    self.assertEqual((rescue / "state/obsolete/old-token").read_bytes(), b"previous")
                    self.assertEqual((rescue / "database.sql").read_bytes(), b"old db")
                    self.assertTrue((self.state / ".ssh-logout-epoch").is_file())
                    self.assertEqual((self.state / "profile").read_bytes(), b"valid")

    def test_epoch_revocation_includes_outstanding_tickets_and_cli_hint_cleanup(self):
        with mock.patch.object(profiles, "STATE", self.state), mock.patch.dict(os.environ, {"QR_DISABLE_CLIENT_HINT": "0"}):
            key = "x" * 44
            ssh = auth.issue_ssh_ticket(key=key)
            bootstrap = auth.issue_bootstrap_token(key=key)
            auth.revoke_ssh_sessions(state_dir=self.state)
            self.assertFalse(auth.verify_and_consume_ssh_ticket(ssh, key=key))
            self.assertFalse(auth.verify_and_consume_bootstrap_token(bootstrap, key=key))
            self.assertTrue(auth.verify_and_consume_ssh_ticket(auth.issue_ssh_ticket(key=key), key=key))
            auth.record_ssh_client_hint(installed_script="/home/example/.local/bin/quota-refresh.sh")
            path = self.state / "ssh_client_hint.json"
            self.assertTrue(path.exists())
            with mock.patch.object(sys, "argv", ["quota-refresh", "clear-client-hint"]), mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(cli_main.main(), 0)
            self.assertFalse(path.exists())

    def test_single_read_under_tar_and_db_rescue_failure_before_replacement(self):
        (self.state / "profile").write_bytes(b"safe")
        reads = []
        original = Path.open

        def record(path, *args, **kw):
            if path == self.state / "profile":
                reads.append(path)
            return original(path, *args, **kw)

        with mock.patch.object(Path, "open", record), \
                mock.patch.object(backup, "_dump", side_effect=lambda dest, _: dest.write_bytes(b"synthetic dump")):
            backup.create_backup(self.src, state_dir=self.state)
        self.assertEqual(len(reads), 1)
        backup.validate_backup_archive(self.src)
        with mock.patch.object(backup, "_dump", side_effect=OSError), self.assertRaises(OSError):
            backup.restore_backup(self.src, force=True, state_dir=self.state)
        self.assertEqual((self.state / "profile").read_bytes(), b"safe")


if __name__ == "__main__":
    unittest.main()
