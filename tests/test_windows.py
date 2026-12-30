"""Window arithmetic and the deployed PostgreSQL boundary key. No provider sessions."""
import os
import unittest
import uuid

from quota_refresh.quota import agy_snapshot, codex_snapshot, window_evidence, window_recovered, windows_ready

# Standalone window tests also run on hosts without the production DB driver.
try:
    from .test_engine_and_providers import _ensure_psycopg_stub
except ImportError:
    from test_engine_and_providers import _ensure_psycopg_stub

_ensure_psycopg_stub()


def window(remaining, reset=100, *, minutes=300, disabled=False, unit="fraction"):
    return {"label": str(minutes), "reset": reset, "remaining": remaining, "minutes": minutes,
            "disabled": disabled, "unit": unit}


class WindowTests(unittest.TestCase):
    def test_rate_limit_exhaustion_is_distinct_from_workspace_and_metered_spend_blocks(self):
        cases = [
            ("team", None, "0", True, False, False),
            ("team", "rateLimitReached", 0, True, False, False),
            ("team", None, 100, True, False, True),
            ("team", None, "0", False, False, True),
            ("team", {"type": "workspace_member_usage_limit_reached"}, "0", True, False, True),
            ("team", "workspaceOwnerCreditsDepleted", "0", True, False, True),
            ("team", "unknown-new-restriction", "0", True, False, True),
            ("team_usage_based", "secondary", "0", True, False, True),
            ("teamUsageBased", "secondary", "0", True, False, True),
            ("team", None, "0", False, True, False),
        ]
        for plan, kind, limit, empty, allowed, blocked in cases:
            with self.subTest(plan=plan, kind=kind, limit=limit, empty=empty, allowed=allowed):
                pool = {"primary": {"usedPercent": 100 if empty else 12}, "secondary": {"usedPercent": 0},
                        "individualLimit": {"limit": limit, "remainingPercent": 0, "resetsAt": 3000},
                        "spendControlReached": True, "rateLimitReachedType": kind}
                snap = codex_snapshot({"account": {"type": "chatgpt", "planType": plan}},
                                      {"ordinaryUsageAllowed": allowed, "rateLimitsByLimitId": {"codex": pool}})
                group = snap["groups"]["codex"]
                self.assertIs(group["spend_blocked"], blocked)
                self.assertEqual(group["blocked_until"], 3000 if blocked else None)
                if empty or blocked:
                    self.assertTrue(group["blocked"])

    def test_elapsed_full_window_and_late_successor_have_same_boundary(self):
        stale = window(1)
        self.assertTrue(window_recovered(stale, stale, 99, 100))
        self.assertFalse(window_recovered(stale, stale, 100, 105))
        self.assertTrue(window_recovered(stale, window(1, 18100), 105, 110))

    def test_week_only_or_overlapping_window(self):
        week = window(0.7, 604800, minutes=10080)
        self.assertTrue(windows_ready({"week": week}, ["week"]))
        self.assertFalse(windows_ready({"short": window(1), "week": window(0)}, ["short", "week"]))
        self.assertTrue(windows_ready({"short": window(1), "week": week}, ["short", "week"]))

    def test_missing_disabled_and_unknown_windows(self):
        self.assertFalse(windows_ready({"short": window(1)}, ["short", "week"]))
        self.assertFalse(windows_ready({"short": window(1), "week": window(None)}))
        self.assertTrue(windows_ready({"short": window(1), "week": window(None, disabled=True)}, ["week"]))
        self.assertFalse(windows_ready({"week": window(1, disabled=True)}))

    def test_early_restore_or_reenabled_bucket(self):
        self.assertTrue(window_recovered(window(0), window(0.5), 50, 60))
        self.assertTrue(window_recovered(window(None, disabled=True), window(1), 50, 60))
        self.assertTrue(window_recovered(window(2, unit="amount"), window(4, 130, unit="amount"), 50, 60))
        # Upstream replica oscillation inside the same active window must NOT be treated as recovery.
        self.assertFalse(window_recovered(window(0.0, 1000), window(0.0282, 1000), 50, 60))
        self.assertFalse(window_recovered(window(0.0, 1000), window(0.0022, 1000), 50, 60))
        self.assertFalse(window_recovered(window(0.0, 1000), window(0.0022, None), 50, 60))
        self.assertFalse(window_recovered(window(0.0, 1000), window(0.0022, 1200), 50, 60))
        self.assertTrue(window_recovered(window(0.0, 1000), window(0.06, 1200), 50, 60))
        self.assertFalse(window_recovered(window(0.5, 1000), window(0.51, 1005), 50, 60))
        self.assertFalse(window_recovered(window(0.5, 1000), window(0.51, 1200), 50, 60))
        self.assertFalse(window_recovered(window(0.9899, 1000), window(1.0, 1200), 50, 60))
        self.assertTrue(window_recovered(window(0.90, 1000), window(1.0, 1200), 50, 60))
        self.assertFalse(window_recovered(window(0.9899, 0), window(0.9995, 1000), 50, 60))
        # Genuine crossed boundary still recovers even with tiny remaining headroom.
        self.assertTrue(window_recovered(window(0.0, 100), window(0.0022, 18100), 95, 105))

    def test_timer_only_and_clock_rollback(self):
        self.assertFalse(window_recovered(window(0.5), window(0.5, 120), 50, 60))
        self.assertFalse(window_recovered(window(0), window(1), 70, 60))
        self.assertFalse(window_recovered(window(0), window(None), 50, 60))

    def test_observe_timers_separately(self):
        before = {"short": window(1, None), "week": window(0.8, 1000), "other": window(0.5, 500)}
        after = {"short": window(1, 18100), "week": window(0.8, 1000), "other": window(0.5, 700)}
        result = window_evidence(before, after, 100)
        self.assertEqual({k: w["observation"] for k, w in result.items()},
                         {"short": "started", "week": "unchanged", "other": "advanced"})

    def test_nullable_minutes_and_omitted_zero_recovery(self):
        self.assertTrue(window_recovered(window(0, 100, minutes=300), window(1, None, minutes=None), 95, 105))
        self.assertFalse(window_recovered(window(0, 100, minutes=300), window(1, 18100, minutes=10080), 95, 105))
        omitted = window(None, 100, minutes=None, unit=None)
        self.assertFalse(window_recovered(omitted, window(0.8, 100, minutes=None), 50, 60))
        self.assertTrue(window_recovered(omitted, window(1.0, 18100, minutes=None), 95, 105))

    def test_codex_and_agy_snapshot_edge_cases(self):
        # Team account with $0 monthly overage limit (spendControlReached=True) but ordinaryUsageAllowed=True is NOT blocked!
        team_ok = codex_snapshot(
            {"userId": "u1", "account": {"type": "chatgpt", "email": "a@b.c", "planType": "team", "workspaceName": "Team"}},
            {"accountId": "ws_1", "ordinaryUsageAllowed": True,
             "rateLimits": {"usedPercent": 0},
             "rateLimitsByLimitId": {"codex": {
                 "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 500},
                 "individualLimit": {"limit": "0", "used": "110", "remainingPercent": 0, "resetsAt": 900},
                 "spendControlReached": True,
                 "rateLimitReachedType": None,
             }}},
        )
        self.assertFalse(team_ok["groups"]["codex"]["blocked"])
        self.assertFalse(team_ok["groups"]["codex"]["spend_blocked"])
        self.assertIsNone(team_ok["groups"]["codex"]["blocked_until"])

        # Team account with $0 overage limit hitting rate-limit exhaustion (usedPercent=100, ordinaryUsageAllowed=False)
        # is rate-limited (blocked=True), NOT spend_blocked=True, so smart reset-card redemption remains eligible!
        team_rl = codex_snapshot(
            {"userId": "u1", "account": {"type": "chatgpt", "email": "a@b.c", "planType": "team", "workspaceName": "Team"}},
            {"accountId": "ws_1", "ordinaryUsageAllowed": False,
             "rateLimitsByLimitId": {"codex": {
                 "primary": {"usedPercent": 30, "windowDurationMins": 300, "resetsAt": 500},
                 "secondary": {"usedPercent": 100, "windowDurationMins": 10080, "resetsAt": 9000},
                 "individualLimit": {"limit": "10", "used": "10", "remainingPercent": 0, "resetsAt": 99999},
                 "spendControlReached": True,
                 "rateLimitReachedType": "secondary",
             }}},
        )
        self.assertTrue(team_rl["groups"]["codex"]["blocked"])
        self.assertFalse(team_rl["groups"]["codex"]["spend_blocked"])
        self.assertIsNone(team_rl["groups"]["codex"]["blocked_until"])

        # When ordinaryUsageAllowed is False (or usage-based plan / rateLimitReachedType set), spend control blocks the pool.
        snap = codex_snapshot(
            {"userId": "u1", "account": {"type": "chatgpt", "email": "a@b.c", "planType": "pro", "workspaceName": "Team"}},
            {"accountId": "ws_1", "ordinaryUsageAllowed": False,
             "rateLimits": {"usedPercent": 0},
             "rateLimitsByLimitId": {"codex_pro": {
                 "primary": {"usedPercent": 20, "windowDurationMins": 300, "resetsAt": 500},
                 "individualLimit": {"limit": "100", "used": "100", "remainingPercent": 0, "resetsAt": 900},
             }}},
        )
        self.assertEqual(list(snap["groups"]), ["codex_pro"])
        self.assertTrue(snap["groups"]["codex_pro"]["blocked"])
        self.assertEqual(snap["groups"]["codex_pro"]["blocked_until"], 900)
        self.assertEqual(snap["email"], "a@b.c")

        agy = agy_snapshot({
            "status": "SUCCESS",
            "command": {"name": "/usage", "data": {"groups": [{
                "name": "Gemini Pro",
                "buckets": [{"window": "5h", "exhausted": True, "reset_time": "2026-11-30T08:00:00Z"}],
            }]}},
        }, models=[{"id": "gemini-3.8-flash-medium", "name": "Gemini 3.8 Flash (Medium)"}])
        bucket = agy["groups"]["Gemini Pro"]["windows"]["5h/5h"]
        self.assertEqual(bucket["remaining"], 0.0)
        self.assertEqual(bucket["unit"], "fraction")
        self.assertEqual(agy["models"][0]["id"], "gemini-3.8-flash-medium")

    def test_proportional_backoff_and_floating_unstarted_detection(self):
        from quota_refresh.db import parse_accel_ratios, parse_single_ratio
        from quota_refresh.probe import (
            classify_card_reset,
            is_plan_change_reset,
            policy_probe_interval,
            proportional_probe_interval,
        )
        from quota_refresh.quota import inferred_window_seconds, is_floating_unstarted

        self.assertEqual(inferred_window_seconds({"label": "5h", "minutes": None}), 18000)
        self.assertEqual(inferred_window_seconds({"label": "weekly", "minutes": None}), 604800)
        self.assertTrue(is_floating_unstarted("antigravity", {"label": "5h", "minutes": None, "unit": "fraction", "remaining": 1.0, "reset": 19000, "disabled": False}, 1002))
        self.assertFalse(is_floating_unstarted("antigravity", {"label": "5h", "minutes": None, "unit": "fraction", "remaining": 0.9995, "reset": 19000, "disabled": False}, 1002))
        self.assertFalse(is_floating_unstarted("antigravity", {"label": "5h", "minutes": None, "unit": "fraction", "remaining": 1.0, "reset": 19000, "disabled": False}, 1060))
        self.assertTrue(is_floating_unstarted("codex", {"label": "300 min", "minutes": 300, "unit": "fraction", "remaining": 1.0, "reset": 19000, "disabled": False}, 1002))
        self.assertFalse(is_floating_unstarted("codex", {"label": "300 min", "minutes": 300, "unit": "fraction", "remaining": 0.99, "reset": 19000, "disabled": False}, 1002))
        self.assertFalse(is_floating_unstarted("codex", {"label": "300 min", "minutes": 300, "unit": "fraction", "remaining": 1.0, "reset": 19000, "disabled": False}, 1060))
        self.assertFalse(is_floating_unstarted("claude", {"label": "300 min", "minutes": 300, "unit": "fraction", "remaining": 1.0, "reset": 19000, "disabled": False}, 1002))

        # Default 10m base (600s), 1m floor (60s), clean [0.25, 0.5] tiers -> 150s -> 300s -> 600s
        self.assertEqual(
            [policy_probe_interval(600, s) for s in range(4)],
            [150, 300, 600, 600],
        )
        # 1m (60s) floor clamps fast steps while custom user ratios work in both decimal & percent form
        self.assertEqual(
            [policy_probe_interval(160, s) for s in range(3)],
            [60, 80, 160],
        )
        custom_pol = {"probe_seconds": 1200, "min_probe_seconds": 90, "accel_ratios": parse_accel_ratios("20%, 50%")}
        self.assertEqual(custom_pol["accel_ratios"], [0.2, 0.5])
        self.assertEqual([policy_probe_interval(custom_pol, s) for s in range(3)], [240, 600, 1200])
        self.assertEqual(parse_single_ratio("30%"), 0.3)
        with self.assertRaises(ValueError):
            parse_accel_ratios("0.5, 0.25")
        with self.assertRaises(ValueError):
            parse_accel_ratios("0.1, 0.2, 0.3, 0.4, 0.5")
        self.assertEqual(proportional_probe_interval(1, 0, min_seconds=1), 1)

        # Official card & plan subtype classification
        c_old = {"id": "c1", "granted": 100, "expires": 9000, "status": "available", "type": "codexRateLimits"}
        c_new = {"id": "c2", "granted": 500, "expires": 9500, "status": "available", "type": "codexRateLimits"}
        self.assertEqual(
            classify_card_reset("codex", {"cards": [c_old], "card_count": 1, "card_details": True},
                                {"cards": [c_new], "card_count": 1, "card_details": True}, 450, 520),
            "card_reset",
        )
        self.assertIsNone(
            classify_card_reset("codex", {"cards": [c_old], "card_count": 1, "card_details": True},
                                {"cards": [c_old], "card_count": 1, "card_details": True}, 450, 520)
        )
        self.assertTrue(is_plan_change_reset("codex", {"plan": "prolite"}, {"plan": "pro"}))
        self.assertFalse(is_plan_change_reset("antigravity", {"plan": "pro"}, {"plan": "g1-pro-tier"}))
        self.assertTrue(is_plan_change_reset("antigravity", {"plan": "g1-pro-tier"}, {"plan": "g1-ultra-tier"}))

    def test_floating_deadline_and_natural_unlock_without_cross_pool_false_signal(self):
        from quota_refresh.probe import detect_unexpected_reset

        before = {"short": window(1, 19000)}
        after = {"short": window(1, 19057)}
        self.assertEqual(window_evidence(before, after, 1057, provider="antigravity")["short"]["observation"], "floating")
        self.assertEqual(window_evidence(before, after, 1057, provider="codex")["short"]["observation"], "floating")
        self.assertEqual(window_evidence(before, after, 1057, provider="claude")["short"]["observation"], "advanced")
        prev = {"allowed": False, "groups": {
            "quota": {"blocked": True, "blocked_until": 1000, "windows": {"long": window(.4, 20000)}},
            "other": {"blocked": False, "windows": {"long": window(.7, 30000)}},
        }}
        cur = {"allowed": True, "groups": {**prev["groups"], "quota": {**prev["groups"]["quota"], "blocked": False}}}
        self.assertIsNone(detect_unexpected_reset("codex", prev, cur, 970, 1001))
        cur["groups"]["other"] = {"blocked": False, "windows": {"long": window(1, None)}}
        hit = detect_unexpected_reset("codex", prev, cur, 970, 1001)
        self.assertEqual([w["group"] for w in hit["windows"]], ["other"])


def assert_pg_sandbox_isolated(db, required_tables):
    """Fail closed if the session can see `public` or any required table is missing from `pg_temp`."""
    cur_db = db.execute("SELECT current_database() AS name").fetchone()["name"]
    if cur_db == "qrefresh" and os.environ.get("QR_ALLOW_UNISOLATED_DB") != "1":
        raise RuntimeError("Refusing to run PostgreSQL acceptance test against production database 'qrefresh'")
    schemas = list(db.execute("SELECT current_schemas(false) AS s").fetchone()["s"] or ())
    if "public" in schemas or not schemas or not all(str(sc).startswith("pg_temp") for sc in schemas):
        raise RuntimeError(f"search_path must stay strictly inside pg_temp (got {schemas!r})")
    for tbl in required_tables:
        row = db.execute(
            """SELECT 1 AS ok FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE c.relname=%s AND n.oid = pg_my_temp_schema()""",
            (tbl,),
        ).fetchone()
        if not row:
            raise RuntimeError(f"Required temp table pg_temp.{tbl} is missing; refusing to continue")


def _enter_pg_sandbox(db, tables, *, custom=()):
    """Clone `tables` into pg_temp with isolated temp sequences, switch search_path=pg_temp, and assert isolation."""
    cur_db = db.execute("SELECT current_database() AS name").fetchone()["name"]
    if cur_db == "qrefresh" and os.environ.get("QR_ALLOW_UNISOLATED_DB") != "1":
        raise RuntimeError("Refusing to run PostgreSQL acceptance test against production database 'qrefresh'")
    for tbl in tables:
        db.execute(f"CREATE TEMP TABLE {tbl} (LIKE public.{tbl} INCLUDING DEFAULTS INCLUDING INDEXES) ON COMMIT DROP")
        # Rebind any serial/bigserial nextval() default onto an isolated temp sequence so public sequences stay untouched.
        cols = db.execute(
            """SELECT a.attname FROM pg_attribute a
               JOIN pg_class c ON c.oid = a.attrelid
               JOIN pg_namespace n ON n.oid = c.relnamespace
               JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
               WHERE n.oid = pg_my_temp_schema() AND c.relname=%s
                 AND a.attnum > 0 AND NOT a.attisdropped
                 AND pg_get_expr(d.adbin, d.adrelid) LIKE 'nextval(%%'""",
            (tbl,),
        ).fetchall()
        for col in cols or ():
            cname = col["attname"]
            seq = f"tmp_seq_{tbl}_{cname}_{uuid.uuid4().hex[:8]}"
            db.execute(f"CREATE TEMP SEQUENCE {seq}")
            db.execute(f"ALTER TABLE pg_temp.{tbl} ALTER COLUMN {cname} SET DEFAULT nextval('pg_temp.{seq}')")
    for ddl in custom:
        db.execute(ddl)
    db.execute("SET LOCAL search_path = pg_temp")
    all_names = list(tables)
    assert_pg_sandbox_isolated(db, all_names)


@unittest.skipUnless(os.environ.get("QR_TEST_POSTGRES") == "1", "requires the installed PostgreSQL schema")
class BoundaryKeyTests(unittest.TestCase):
    def test_public_login_totp_replay_throttle_sessions_and_settings_in_postgres(self):
        import tempfile
        from contextlib import contextmanager
        from pathlib import Path
        from unittest import mock
        from quota_refresh import auth, profiles, settings
        from quota_refresh.db import connect, one

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                connect() as db, db.transaction():
            auth.FullAuthBackend.ensure_schema(db)
            settings.ensure_schema(db)
            _enter_pg_sandbox(db, ("admin_users", "admin_sessions", "auth_audit_log", "console_settings"))

            @contextmanager
            def shared():
                yield db

            created = auth.create_admin_user(db, "verify_admin", "UltraSafePass#2026", enable_totp=True)
            backend = auth.FullAuthBackend(9443, connect_fn=shared, persistent=True, public=True)
            self.assertIsInstance(backend.session_store, auth.PostgresSessionStore)
            code = auth.totp_code_now(created["totp_secret"])
            ok = backend._verify_against_db("verify_admin", "UltraSafePass#2026", code, "203.0.113.9")
            self.assertEqual(ok["subject"], "verify_admin")
            self.assertIsNone(backend._verify_against_db("verify_admin", "UltraSafePass#2026", code, "203.0.113.9"))
            for _ in range(auth.IP_FAILURE_LIMIT):
                backend._verify_against_db("verify_admin", "wrong-password!!", "", "198.51.100.4")
            self.assertEqual(backend._verify_against_db("verify_admin", "UltraSafePass#2026", "", "198.51.100.4"), "throttled")
            token, _csrf = backend.session_store.create_session(
                "verify_admin", "admin", user_id=ok["user_id"], auth_listener="public",
                mfa_verified=ok["mfa_verified"], auth_version=ok["auth_version"],
            )
            principal = backend.authenticate({"Cookie": f"qr_full_9443={token}"})
            self.assertEqual(principal.subject, "verify_admin")
            session = auth.list_active_sessions(db, current_hash=principal.session_hash)[0]
            self.assertEqual((session["auth_listener"], session["mfa_verified"], session["auth_version"]),
                             ("public", True, ok["auth_version"]))
            auth.set_admin_status(db, "verify_admin", role="admin")
            with self.assertRaises(ValueError):
                auth.set_admin_status(db, "verify_admin", disabled=True)
            auth.set_admin_password(db, "verify_admin", "AnotherSafePass#1", keep_hash=principal.session_hash)
            self.assertIsNotNone(backend.authenticate({"Cookie": f"qr_full_9443={token}"}))
            self.assertEqual(auth.revoke_other_sessions(db), 1)
            self.assertIsNone(backend.authenticate({"Cookie": f"qr_full_9443={token}"}))
            settings.save_settings(db, {"theme": "dark", "page_size": 40}, actor="verify")
            self.assertEqual(settings.load_settings(db)["page_size"], 40)
            self.assertGreaterEqual(one(db, "SELECT COUNT(*) AS n FROM pg_temp.auth_audit_log WHERE event='login_failed'")["n"],
                                    auth.IP_FAILURE_LIMIT)

    def test_policy_closes_unselected_groups_and_empty_selection_in_postgres(self):
        from unittest import mock
        from quota_refresh.db import connect, one, policy

        with connect() as db, db.transaction(), mock.patch("quota_refresh.db.notify_wakeup"):
            _enter_pg_sandbox(db, ("accounts", "actions"))
            name = "verify-group-policy"
            db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,redeem) VALUES(%s,'antigravity','verify',false)", (name,))
            for idx, (group, state) in enumerate((("A", "pending"), ("B", "pending"), ("B", "observe")), 1):
                db.execute("""INSERT INTO pg_temp.actions(id,account,generation,kind,target,event_key,request_id,state,due_at,created_at)
                            VALUES(%s,%s,'g','wake',%s,%s,%s,%s,100,100)""", (-idx, name, group, str(idx), uuid.uuid4(), state))
            policy(db, name, targets={"A": ""})
            self.assertEqual(one(db, "SELECT targets FROM pg_temp.accounts")["targets"], {"A": ""})
            self.assertEqual(one(db, "SELECT state,outcome FROM pg_temp.actions WHERE id=-2"),
                             {"state": "closed", "outcome": "target_removed"})
            self.assertEqual(one(db, "SELECT state FROM pg_temp.actions WHERE id=-1")["state"], "pending")
            policy(db, name, targets={})
            self.assertEqual(one(db, "SELECT targets FROM pg_temp.accounts")["targets"], {})
            self.assertEqual(one(db, "SELECT outcome FROM pg_temp.actions WHERE id=-1")["outcome"], "target_removed")
            self.assertEqual(one(db, "SELECT state FROM pg_temp.actions WHERE id=-3")["state"], "observe")
            policy(db, name, defaults=True)
            self.assertIsNone(one(db, "SELECT targets FROM pg_temp.accounts")["targets"])

    def test_repeated_claim_and_independent_boundaries(self):
        from quota_refresh.db import claim_window_reset, connect, one
        with connect() as db, db.transaction():
            # Exercises the production insert against a temporary copy of its
            # actual indexes. Nothing is written to the persistent quota tables.
            _enter_pg_sandbox(db, ("window_resets",))
            self.assertTrue(one(db, """SELECT 'window_resets'::regclass <>
                                'public.window_resets'::regclass AS isolated""")["isolated"])
            name = "boundary-check"
            self.assertTrue(claim_window_reset(db, name, "check", "group", "short", 100))
            self.assertFalse(claim_window_reset(db, name, "check", "group", "short", 100))
            self.assertFalse(claim_window_reset(db, name, "check", "group", "short", 102))
            self.assertTrue(claim_window_reset(db, name, "check", "group", "week", 100))
            self.assertTrue(claim_window_reset(db, name, "check", "group", "short", 18100))
            self.assertTrue(claim_window_reset(db, name, "check", "another-group", "short", 100))

    def test_busy_first_page_preserves_deadlines_and_finds_next_account(self):
        from quota_refresh.db import claim_account, connect, one
        prefix = "verify-" + uuid.uuid4().hex + "-"
        with connect() as holder, connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts",))
            db.execute("""INSERT INTO pg_temp.accounts(name,provider,runner,due_at)
                       SELECT %s || lpad(i::text,3,'0'),'codex','verify',10 FROM generate_series(0,64) AS i""", (prefix,))
            holder.execute("""SELECT pg_advisory_lock(hashtextextended(%s || lpad(i::text,3,'0'),41))
                           FROM generate_series(0,63) AS i""", (prefix,))
            with claim_account(db, "verify", 10) as account:
                self.assertEqual(account["name"], prefix + "064")
                self.assertEqual(one(db, "SELECT count(*) AS n FROM pg_temp.accounts WHERE due_at=10")["n"], 64)
                self.assertFalse(one(holder, "SELECT pg_try_advisory_lock(hashtextextended(%s,41)) AS ok",
                                     (account["name"],))["ok"])
            self.assertTrue(one(holder, "SELECT pg_try_advisory_lock(hashtextextended(%s,41)) AS ok",
                                (prefix + "064",))["ok"])

    def test_reinstall_keeps_intentionally_empty_account_list(self):
        from quota_refresh.db import connect, one, seed_defaults
        with connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "jobs", "probe_policies"))
            seed_defaults(db, "verify")
            seeded = [r["name"] for r in db.execute("SELECT name FROM pg_temp.accounts ORDER BY name")]
            self.assertEqual(len(seeded), 3)
            self.assertRegex(seeded[0], r"^antigravity_pending_[0-9a-f]{8}$")
            self.assertRegex(seeded[1], r"^claude_pending_[0-9a-f]{8}$")
            self.assertRegex(seeded[2], r"^codex_pending_[0-9a-f]{8}$")
            db.execute("DELETE FROM pg_temp.accounts")
            db.execute("UPDATE pg_temp.jobs SET enabled=false,due_at=91")
            seed_defaults(db, "verify")
            self.assertEqual(one(db, "SELECT count(*) AS n FROM pg_temp.accounts")["n"], 0)
            self.assertEqual(one(db, "SELECT enabled,due_at FROM pg_temp.jobs"), {"enabled": False, "due_at": 91})

    def test_failed_poll_preserves_check_now_and_card_retry_before_expiry(self):
        from quota_refresh.db import connect, one
        from quota_refresh.engine import failure
        from quota_refresh.quota import ProviderError
        with connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "actions"))
            account = one(db, """INSERT INTO pg_temp.accounts(name,provider,runner,generation,due_at)
                          VALUES('verify','codex','verify','login',130) RETURNING *""")
            db.execute("""INSERT INTO pg_temp.actions(id,account,generation,kind,target,event_key,request_id,state,
                       due_at,expires,created_at) VALUES(-1,'verify','login','redeem','card','key',%s,
                       'dispatching',101,102,95)""", (uuid.uuid4(),))
            failure(db, account, ProviderError("timeout"), 100)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts")["due_at"], 101)
            db.execute("UPDATE pg_temp.accounts SET due_at=0")
            failure(db, account, ProviderError("timeout"), 100)
            self.assertEqual(one(db, "SELECT due_at,failures FROM pg_temp.accounts"), {"due_at": 0, "failures": 2})

    def test_wake_now_records_evidence_and_skips_blocked_groups(self):
        import datetime
        import tempfile
        from pathlib import Path
        from unittest import mock
        from psycopg.types.json import Jsonb
        from quota_refresh import catalog, engine, pricing, profiles

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(profiles, "RUNNER", "verify"), \
                mock.patch.object(engine, "RUNNER", "verify"):
            prof = profiles.Profile("verify-agy")
            prof.activate("google:" + str(uuid.uuid4()))
            today = datetime.datetime.now(datetime.timezone.utc).date()
            before_snap = {
                "groups": {
                    "Claude and GPT models": {
                        "windows": {"3p-5h/5h": {"label": "5h", "minutes": None, "remaining": 1.0, "unit": "fraction", "reset": 0, "disabled": False}},
                        "blocked": False, "blocked_until": None, "model": None,
                        "members": ["Claude Sonnet 5.5"],
                    },
                    "Exhausted Group": {
                        "windows": {"ex-5h/5h": {"label": "5h", "minutes": None, "remaining": 0.0, "unit": "fraction", "reset": 5000, "disabled": False}},
                        "blocked": False, "blocked_until": None, "model": None,
                        "members": ["Claude Sonnet 5.5"],
                    },
                },
                "allowed": True, "identity": {}, "email": "t@example.com", "workspace_name": None,
                "plan": "pro", "cards": [], "card_count": None, "card_details": False,
                "models": [{"id": "claude-sonnet-5-5-low", "name": "Claude Sonnet 5.5 (Low)"}],
            }
            after_snap = {
                **before_snap,
                "groups": {
                    **before_snap["groups"],
                    "Claude and GPT models": {
                        **before_snap["groups"]["Claude and GPT models"],
                        "windows": {"3p-5h/5h": {"label": "5h", "minutes": None, "remaining": 0.99, "unit": "fraction", "reset": 18200, "disabled": False}},
                    },
                },
            }
            cat_hash = catalog.catalog_fingerprint(before_snap)
            reads = [before_snap, after_snap]
            wakes = []

            class FakeAgy:
                def __init__(self, _profile):
                    pass

                def read(self):
                    import copy
                    return copy.deepcopy(reads.pop(0))

                def wake(self, model, effort="low", service_tier="default"):
                    wakes.append((model, effort, service_tier))
                    return "sent"

            from quota_refresh.db import connect
            with connect() as db, db.transaction(), mock.patch.dict(engine.PROVIDERS, {"antigravity": FakeAgy}):
                _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "price_catalogs", "window_resets", "probe_policies", "global_reset_events", "account_redirects", "probe_results", "console_settings"))
                db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,targets) VALUES('verify-agy','antigravity','verify',NULL)")
                sources = {
                    "antigravity": {"stamp": "s1", "urls": [pricing.ANTIGRAVITY_STATUS], "rates": {}, "flags": {}},
                    "google": {"stamp": "s1", "urls": [pricing.GEMINI], "rates": {"gemini-4-hydrogen": {"standard": {"input": "1.5", "output": "7.5"}}}, "flags": {}},
                    "anthropic": {"stamp": "s1", "urls": [pricing.CLAUDE], "rates": {"claude-sonnet-5-5": {"standard": {"input": "2", "output": "10"}}}, "flags": {}},
                }
                db.execute(
                    """INSERT INTO pg_temp.price_catalogs(runner,release,wanted,day,checked_at,retry_at,catalog_hashes,sources,errors)
                       VALUES('verify',%s,'s1',%s,100,400,%s,%s,'{}'::jsonb)""",
                    (catalog.app_release(), today, Jsonb([cat_hash]), Jsonb(sources)),
                )
                report = engine.wake_now(db, "verify-agy", clock=lambda: 200)
                by_group = {r["group"]: r for r in report["results"]}
                self.assertEqual(wakes, [("claude-sonnet-5-5-low", "low", "default")])
                self.assertEqual(by_group["Claude and GPT models"]["state"], "done")
                self.assertEqual(by_group["Claude and GPT models"]["outcome"], "sent")
                self.assertEqual(by_group["Claude and GPT models"]["evidence"]["3p-5h/5h"]["observation"], "started")
                self.assertEqual(by_group["Exhausted Group"]["status"], "blocked")

    def test_event_driven_wakeup_and_next_due_delay(self):
        from quota_refresh.db import connect, next_due_delay, notify_wakeup
        with connect() as listener, connect() as sender, sender.transaction():
            _enter_pg_sandbox(sender, ("accounts", "jobs"))
            sender.execute("INSERT INTO pg_temp.accounts(name,provider,runner,due_at) VALUES('idle-1','codex','verify-idle',1900)")
            sender.execute("INSERT INTO pg_temp.jobs(name,runner,entry,period,due_at) VALUES('j1','verify-idle','prune-history',3600,2500)")
            self.assertEqual(next_due_delay(sender, "verify-idle", 1000, max_sleep=60.0), 60.0)
            self.assertEqual(next_due_delay(sender, "verify-idle", 1885, max_sleep=60.0), 15.0)
            listener.execute("LISTEN quota_refresh_wakeup")
            with connect() as notifier:
                notify_wakeup(notifier)
            received = list(listener.notifies(timeout=2.0))
            self.assertTrue(any(n.channel == "quota_refresh_wakeup" for n in received))

    def test_legacy_account_id_migration_and_smart_resolution(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        from psycopg.types.json import Jsonb
        from quota_refresh import db as db_mod
        from quota_refresh import profiles

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "RUNNER", "verify-mig"):
            old_prof = profiles.Profile("codex-main")
            old_prof.activate("codex:" + str(uuid.uuid4()))
            with db_mod.connect() as db, db.transaction():
                _enter_pg_sandbox(
                    db,
                    ("accounts", "applied_migrations", "global_reset_events", "account_redirects", "actions", "window_resets", "probe_results"),
                    custom=("""CREATE TEMP TABLE snapshots (
                    id bigserial PRIMARY KEY, account text NOT NULL REFERENCES pg_temp.accounts(name) ON UPDATE CASCADE,
                    generation text NOT NULL, at bigint NOT NULL, reason text NOT NULL, data jsonb NOT NULL
                ) ON COMMIT DROP""",),
                )
                assert_pg_sandbox_isolated(db, ("snapshots",))
                db.execute("""INSERT INTO pg_temp.accounts(name,provider,runner,label,identity,status)
                              VALUES('codex-main','codex','verify-mig','主力号','{"user":"u-42","workspace":"ws-1"}'::jsonb,'ready')""")
                sid = db_mod.one(
                    db,
                    """INSERT INTO pg_temp.snapshots(account,generation,at,reason,data)
                       VALUES('codex-main','g1',100,'poll',%s) RETURNING id""",
                    (Jsonb({"email": "dev@example.com", "plan": "plus", "groups": {}}),),
                )["id"]
                db.execute("UPDATE pg_temp.accounts SET last_snapshot=%s WHERE name='codex-main'", (sid,))
                db_mod.migrate_legacy_account_ids(db)

                expected_hash = profiles.canonical_account_id("codex", {"user": "u-42", "workspace": "ws-1"}, "dev@example.com")
                migrated = db_mod.one(db, "SELECT * FROM pg_temp.accounts")
                new_id = migrated["name"]
                self.assertEqual(new_id, expected_hash)
                self.assertFalse((Path(tmp) / "accounts" / "codex-main").exists())
                self.assertTrue((Path(tmp) / "accounts" / new_id / ".login-id").is_file())
                self.assertEqual(db_mod.one(db, "SELECT account FROM pg_temp.snapshots")["account"], new_id)

                # Test pending slot auto-merge when the same identity logs in again
                dup_id = db_mod.add_account(db, None, "codex", "verify-mig")
                self.assertTrue(profiles.is_pending_account_id(dup_id, "codex"))
                dup_sid = str(uuid.uuid4())
                dup_sess = profiles.Profile(dup_id, codex_session=dup_sid)
                (dup_sess.codex / "auth.json").write_text('{"tokens":{"refresh_token":"rt-dup"}}', encoding="utf-8")
                profiles.Profile(dup_id).activate(f"codex:{dup_sid}")
                merged_to = db_mod.reconcile_account_identity_key(
                    db, dup_id, explicit_identity={"user": "u-42", "workspace": "ws-1"}, explicit_email="dev@example.com"
                )
                self.assertEqual(merged_to, expected_hash)
                self.assertEqual(db_mod.one(db, "SELECT count(*) AS n FROM pg_temp.accounts")["n"], 1)
                self.assertEqual(db_mod.resolve_account(db, dup_id)["name"], expected_hash)

                # Smart resolution by provider, legacy redirect, email, custom label, and hash prefix
                self.assertEqual(db_mod.resolve_account(db, "codex-main")["name"], new_id)
                self.assertEqual(db_mod.resolve_account(db, "codex")["name"], new_id)
                self.assertEqual(db_mod.resolve_account(db, "dev@example.com")["name"], new_id)
                self.assertEqual(db_mod.resolve_account(db, "主力号")["name"], new_id)
                self.assertEqual(db_mod.resolve_account(db, new_id.split("_")[1][:8])["name"], new_id)

    def test_global_reset_canary_confirmation_and_card_exclusion(self):
        from psycopg.types.json import Jsonb
        from quota_refresh.db import connect, one, set_probe_policy, snapshot_summary_fields
        from quota_refresh.probe import evaluate_canary_probes, on_snapshot_recorded

        def make_snap(rem, reset, *, cards=(), plan="plus", ws="ws_a"):
            return {
                "groups": {"codex": {"windows": {
                    "primary": {"label": "5h", "minutes": 300, "remaining": rem, "unit": "fraction", "reset": reset, "disabled": False},
                }, "blocked": rem == 0, "blocked_until": reset if rem == 0 else None}},
                "allowed": rem > 0,
                "plan": plan,
                "workspace_name": ws,
                "cards": list(cards),
                "card_count": len(cards),
            }

        with connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "probe_policies", "global_reset_events"))
            # Verify 1-second minimum, 18000-second maximum, custom floor, and custom ratios are all accepted
            set_probe_policy(db, "codex", enabled=True, probe_seconds=1, min_probe_seconds=1, accel_ratios="0.5")
            set_probe_policy(db, "codex", enabled=True, probe_seconds=180, min_probe_seconds=60, accel_ratios="25%, 50%")
            set_probe_policy(db, "antigravity", enabled=True, probe_seconds=18000, min_probe_seconds=60, accel_ratios=[0.2, 0.5])

            def put_acct(aid, provider, rem, reset, *, seen=100, due=9000, cards=(), plan="plus", ws="ws_a"):
                snap = make_snap(rem, reset, cards=cards, plan=plan, ws=ws)
                plan_tag, prio, min_reset = snapshot_summary_fields(provider, snap, seen)
                ident = {"user": aid, "workspace": ws}
                db.execute(
                    """INSERT INTO pg_temp.accounts(name,provider,runner,identity,plan_tag,probe_priority,min_reset_at,
                                                    generation,last_seen,due_at,status)
                       VALUES(%s,%s,'verify-probe',%s,%s,%s,%s,'g1',%s,%s,'ready')""",
                    (aid, provider, Jsonb(ident), plan_tag, prio, min_reset, seen, due),
                )
                sid = one(
                    db,
                    "INSERT INTO pg_temp.snapshots(account,generation,at,reason,data) VALUES(%s,'g1',%s,'poll',%s) RETURNING id",
                    (aid, seen, Jsonb(snap)),
                )["id"]
                db.execute("UPDATE pg_temp.accounts SET last_snapshot=%s WHERE name=%s", (sid, aid))
                return one(db, "SELECT * FROM pg_temp.accounts WHERE name=%s", (aid,)), snap

            card_avail = {"id": "rc1", "status": "available", "expires": 20000, "type": "codexRateLimits"}
            card_used = {"id": "rc1", "status": "redeemed", "expires": 20000, "type": "codexRateLimits"}
            # c1 & c2_same_ws share ws_a ("plus"), while c3_diff_ws is in ws_b ("team"), c4_diff_ws is in ws_c ("pro")
            c1, c1_prev = put_acct("codex_1111111111111111", "codex", 0.0, 5000, seen=100, due=5000, cards=[card_avail], plan="plus", ws="ws_a")
            c2_same, c2_prev = put_acct("codex_2222222222222222", "codex", 0.3, 5200, seen=105, due=5200, plan="plus", ws="ws_a")
            c3_diff, c3_prev = put_acct("codex_3333333333333333", "codex", 0.2, 5400, seen=120, due=5400, plan="team", ws="ws_b")
            c4_diff, c4_prev = put_acct("codex_4444444444444444", "codex", 0.4, 5500, seen=125, due=5500, plan="pro", ws="ws_c")
            c5_diff, c5_prev = put_acct("codex_5555555555555555", "codex", 0.5, 5600, seen=130, due=5600, plan="plus", ws="ws_d")
            c6_idle, _ = put_acct("codex_6666666666666666", "codex", 1.0, None, seen=90, due=9000, plan="plus", ws="ws_e")

            # 1) Index-only canary probe scheduling: skips idle c6, wakes oldest consumed c1 after anchor(130) + 180 = 310s
            self.assertEqual(evaluate_canary_probes(db, "verify-probe", 210), 100.0)
            self.assertEqual(evaluate_canary_probes(db, "verify-probe", 315), 0.0)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_1111111111111111'")["due_at"], 0)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_6666666666666666'")["due_at"], 9000)
            db.execute("UPDATE pg_temp.accounts SET due_at=5000 WHERE name='codex_1111111111111111'")

            # 2) Manual reset card usage -> card_reset_excluded, 0 sibling accounts woken!
            on_snapshot_recorded(db, c1, c1_prev, make_snap(1.0, None, cards=[card_used], plan="plus", ws="ws_a"), 100, 320)
            self.assertEqual(one(db, "SELECT outcome FROM pg_temp.global_reset_events ORDER BY id DESC LIMIT 1")["outcome"], "card_reset_excluded")

            # 3) User-configured ratios on Antigravity (`probe_seconds=18000, accel_ratios=[0.2, 0.5]` -> step 0=3600s, step 1=9000s!)
            a1, a1_prev = put_acct("antigravity_aaaa111111111111", "antigravity", 0.1, 16000, seen=100, due=16000, plan="g1-pro-tier", ws="g1")
            a2, a2_prev = put_acct("antigravity_bbbb222222222222", "antigravity", 0.4, 16100, seen=105, due=16100, plan="g1-ultra-tier", ws="g2")
            a3, a3_prev = put_acct("antigravity_cccc333333333333", "antigravity", 0.5, 16200, seen=110, due=16200, plan="g1-pro-tier", ws="g3")
            a4, a4_prev = put_acct("antigravity_dddd444444444444", "antigravity", 0.6, 16300, seen=115, due=16300, plan="free-tier", ws="g4")
            a5, a5_prev = put_acct("antigravity_eeee555555555555", "antigravity", 0.7, 16400, seen=120, due=16400, plan="g1-pro-tier", ws="g5")
            on_snapshot_recorded(db, a1, a1_prev, make_snap(1.0, 34000, plan="g1-pro-tier", ws="g1"), 100, 330)
            # Stratified SQL picks distinct-workspace + distinct-plan a2 ("ULTRA") first!
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='antigravity_bbbb222222222222'")["due_at"], 0)
            db.execute("UPDATE pg_temp.accounts SET due_at=16100 WHERE name='antigravity_bbbb222222222222'")
            # At probe_seconds=18000 & accel_ratios=[0.2, 0.5], step=1 interval is 0.50 * 18000 = 9000s -> next_probe_at = 332 + 9000 = 9332!
            on_snapshot_recorded(db, a2, a2_prev, a2_prev, 105, 332)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='antigravity_dddd444444444444'")["due_at"], 9332)
            self.assertEqual(one(db, "SELECT state->>'stage' AS s FROM pg_temp.probe_policies WHERE provider='antigravity'")["s"], "confirming")
            on_snapshot_recorded(db, a4, a4_prev, a4_prev, 115, 9332)
            on_snapshot_recorded(db, a3, a3_prev, a3_prev, 110, 9400)
            on_snapshot_recorded(db, a5, a5_prev, a5_prev, 120, 9500)
            # Once all pre-reset candidate deadlines (<= 16400) pass without another reset, converges to isolated_single_account!
            agy_until = one(db, "SELECT (state->>'until')::bigint AS u FROM pg_temp.probe_policies WHERE provider='antigravity'")["u"]
            evaluate_canary_probes(db, "verify-probe", max(agy_until, 16401))
            ev_rej = one(db, "SELECT * FROM pg_temp.global_reset_events ORDER BY id DESC LIMIT 1")
            self.assertEqual(ev_rej["outcome"], "isolated_single_account")

            # 4) Staggered multi-hour arrival on Codex (`probe_seconds=180, min_probe_seconds=60, accel_ratios=[0.25, 0.5]` -> 60s -> 90s -> 180s):
            # c1 (ws_a, plus) resets first at t=400 -> stratified SQL picks c3_diff (ws_b, team), NOT same-workspace c2_same!
            on_snapshot_recorded(db, c1, c1_prev, make_snap(1.0, 22000, cards=[card_avail], plan="plus", ws="ws_a"), 100, 400)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_3333333333333333'")["due_at"], 0)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_2222222222222222'")["due_at"], 5200)
            # Same-workspace seat c2_same (ws_a) resets at t=401 -> workspace corroboration only, keeps confirming external workspaces!
            db.execute("UPDATE pg_temp.accounts SET min_reset_at=22401, last_seen=401, due_at=5200 WHERE name='codex_2222222222222222'")
            c2_same = one(db, "SELECT * FROM pg_temp.accounts WHERE name='codex_2222222222222222'")
            on_snapshot_recorded(db, c2_same, c2_prev, make_snap(1.0, 22401, plan="plus", ws="ws_a"), 105, 401)
            self.assertEqual(one(db, "SELECT state->>'stage' AS s FROM pg_temp.probe_policies WHERE provider='codex'")["s"], "confirming")
            # At t=402, c3_diff (ws_b) has NOT reset yet -> step 1 proportional interval (0.50 * 180 = 90s -> 492) to single account c4_diff!
            db.execute("UPDATE pg_temp.accounts SET due_at=5400, last_seen=402 WHERE name='codex_3333333333333333'")
            on_snapshot_recorded(db, c3_diff, c3_prev, c3_prev, 120, 402)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_4444444444444444'")["due_at"], 492)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_5555555555555555'")["due_at"], 5600)
            # At t=492, independent-workspace c4_diff (ws_c, pro) resets -> CONFIRMED!
            db.execute("UPDATE pg_temp.accounts SET min_reset_at=22492, last_seen=492, due_at=5500 WHERE name='codex_4444444444444444'")
            c4_diff = one(db, "SELECT * FROM pg_temp.accounts WHERE name='codex_4444444444444444'")
            on_snapshot_recorded(db, c4_diff, c4_prev, make_snap(1.0, 22492, plan="pro", ws="ws_c"), 125, 492)
            ev_ok = one(db, "SELECT * FROM pg_temp.global_reset_events ORDER BY id DESC LIMIT 1")
            self.assertEqual(ev_ok["outcome"], "confirmed_global_reset")
            self.assertEqual(ev_ok["affected_accounts"], 3)
            self.assertCountEqual(ev_ok["detail"]["refreshed_accounts"], [c3_diff["name"], c5_diff["name"], c6_idle["name"]])
            # c6_idle gets 1 paced check at 492 + max(60, 45) = 552 (1-min floor!); ONLY 1 unchecked laggard (c5_diff) gets immediate due_at=0!
            self.assertEqual(one(db, "SELECT due_at FROM accounts WHERE name=%s", (c6_idle["name"],))["due_at"], 552)
            self.assertEqual(one(db, "SELECT due_at FROM accounts WHERE name=%s", (c5_diff["name"],))["due_at"], 0)
            self.assertEqual(one(db, "SELECT due_at FROM accounts WHERE name=%s", (c3_diff["name"],))["due_at"], 5400)

            pol_state = one(db, "SELECT state FROM pg_temp.probe_policies WHERE provider='codex'")["state"]
            self.assertEqual(pol_state["stage"], "catching_up")
            self.assertCountEqual(pol_state["baselines"].keys(), ["codex_3333333333333333", "codex_5555555555555555"])
            # c5_diff still negative at t=495 -> single-clock rotates to c3_diff at 495 + round(180*0.50) = 585!
            db.execute("UPDATE pg_temp.accounts SET due_at=5600, last_seen=495 WHERE name='codex_5555555555555555'")
            on_snapshot_recorded(db, c5_diff, c5_prev, c5_prev, 130, 495)
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_3333333333333333'")["due_at"], 585)
            # Over 1 hour later (t=4200, beyond old 30-min cap!), c3_diff & c5_diff receive OpenAI's reset -> merged into single event!
            ev_cnt_before = one(db, "SELECT COUNT(*) AS n FROM pg_temp.global_reset_events")["n"]
            db.execute("UPDATE pg_temp.accounts SET min_reset_at=26200, last_seen=4200, due_at=5400 WHERE name='codex_3333333333333333'")
            c3_diff = one(db, "SELECT * FROM pg_temp.accounts WHERE name='codex_3333333333333333'")
            on_snapshot_recorded(db, c3_diff, c3_prev, make_snap(1.0, 26200, plan="team", ws="ws_b"), 402, 4200)
            # Re-excitation immediately chains remaining laggard c5_diff (`due_at = 0`)!
            self.assertEqual(one(db, "SELECT due_at FROM pg_temp.accounts WHERE name='codex_5555555555555555'")["due_at"], 0)
            db.execute("UPDATE pg_temp.accounts SET min_reset_at=26202, last_seen=4202, due_at=5600 WHERE name='codex_5555555555555555'")
            c5_diff = one(db, "SELECT * FROM pg_temp.accounts WHERE name='codex_5555555555555555'")
            on_snapshot_recorded(db, c5_diff, c5_prev, make_snap(1.0, 26202, plan="plus", ws="ws_d"), 495, 4202)
            final = one(db, "SELECT state FROM pg_temp.probe_policies WHERE provider='codex'")["state"]
            self.assertEqual((final["baselines"], final["runner_due"], final["next_probe_at"]), ({}, {}, final["until"]))
            on_snapshot_recorded(db, c5_diff, c5_prev, make_snap(1.0, 26210, plan="plus", ws="ws_d"), 4202, 4210)
            self.assertEqual(one(db, "SELECT affected_accounts FROM global_reset_events WHERE id=%s", (ev_ok["id"],))["affected_accounts"], 5)
            self.assertEqual(one(db, "SELECT COUNT(*) AS n FROM pg_temp.global_reset_events")["n"], ev_cnt_before)
            evaluate_canary_probes(db, "verify-probe", final["until"])
            self.assertEqual(one(db, "SELECT state FROM pg_temp.probe_policies WHERE provider='codex'")["state"], {})

    def test_resident_sentinel_executes_runner_deadlines_and_malformed_json_in_postgres(self):
        from psycopg import sql
        from psycopg.types.json import Jsonb
        from quota_refresh.db import connect, one
        from quota_refresh.probe import DEFAULT_WAVE_HORIZON_SECONDS
        from quota_refresh.sentinel import NEXT_DUE_SQL

        with connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("jobs", "accounts", "probe_policies"))
            db.execute("PREPARE sentinel_due (text) AS " + NEXT_DUE_SQL.decode("ascii"))
            db.execute("INSERT INTO probe_policies(provider) VALUES ('codex')")
            at = one(db, "SELECT floor(extract(epoch FROM statement_timestamp()))::bigint AS t")["t"]

            def set_state(value):
                db.execute("UPDATE probe_policies SET state=%s WHERE provider='codex'", (Jsonb(value),))

            def due(runner):
                row = one(db, sql.SQL("EXECUTE sentinel_due ({})").format(sql.Literal(runner)))
                return next(iter(row.values()))

            wave = {"stage": "confirming", "runner": "first", "trigger_account": "sample",
                    "triggered_at": at, "next_probe_at": at + 15}
            set_state(wave)
            self.assertEqual(due("first"), at + 15)
            self.assertIsNone(due("other"))
            for invalid in (None, True, "-1", -1, 0, 1.5, 10**32, [], {}):
                set_state(dict(wave, next_probe_at=invalid))
                self.assertEqual(due("first"), 0)
            set_state(dict(wave, next_probe_at=at + 50000))
            self.assertEqual(due("first"), at + DEFAULT_WAVE_HORIZON_SECONDS)
            set_state(dict(wave, until=at + 7200, next_probe_at=at + 50000))
            self.assertEqual(due("first"), at + 7200)
            until = at + 1800
            wave.update(stage="catching_up", until=until, runner_due={"laggard": at + 45, "bad": 2.5})
            set_state(wave)
            self.assertEqual(due("first"), until)
            self.assertEqual(due("laggard"), at + 45)
            self.assertEqual(due("bad"), 0)
            self.assertIsNone(due("other"))
            set_state({})
            db.execute("""INSERT INTO accounts(name,provider,runner,status,probe_priority,min_reset_at,last_seen,due_at)
                       VALUES('sample','codex','first','retry',0,%s,%s,%s)""", (at + 9000, at, at + 900))
            self.assertEqual(due("first"), at + 600)
            db.execute("UPDATE accounts SET min_reset_at=%s WHERE name='sample'", (at + 30,))
            self.assertEqual(due("first"), at + 900)

    def test_smart_redeem_queue_and_policy_sql_in_postgres(self):
        from quota_refresh import db as db_mod, engine
        from unittest import mock
        from psycopg.types.json import Jsonb
        with db_mod.connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "actions"))
            db.execute(
                """INSERT INTO pg_temp.accounts(name,provider,runner,redeem,smart_redeem,lead_seconds,generation)
                   VALUES('codex_pg_smart','codex','verify-smart',true,true,300,'g1')"""
            )
            acc = db_mod.one(db, "SELECT * FROM pg_temp.accounts WHERE name='codex_pg_smart'")
            snap = {
                "groups": {"codex": {"windows": {
                    "primary": {"label": "300 min", "minutes": 300, "remaining": 0.5, "unit": "fraction", "reset": 15000, "disabled": False},
                    "secondary": {"label": "10080 min", "minutes": 10080, "remaining": 0.0, "unit": "fraction", "reset": 90000, "disabled": False},
                }, "blocked": True, "spend_blocked": False}},
                "allowed": False,
                "cards": [{"id": "c_pg_1", "expires": 50000, "status": "available", "type": "codexRateLimits"}],
                "card_count": 1, "card_details": True,
            }
            cyc = engine.Cycle(db, dict(acc), "g1", None, clock=lambda: 1000)
            cyc.queue_cards(snap, 1000)
            act = db_mod.one(db, "SELECT due_at, context FROM pg_temp.actions WHERE account='codex_pg_smart'")
            self.assertEqual(act["due_at"], 1000)
            self.assertEqual(act["context"].get("smart_reason"), "weekly_exhausted_past_expiry")

            # Also verify non-smart (has_smart=False) path in PostgreSQL
            cyc_off = engine.Cycle(db, dict(acc, smart_redeem=False), "g1", None, clock=lambda: 1000)
            cyc_off.queue_cards(snap, 1000)
            act_mid = db_mod.one(db, "SELECT due_at, context FROM pg_temp.actions WHERE account='codex_pg_smart'")
            self.assertEqual(act_mid["due_at"], 49700)
            self.assertNotIn("smart_reason", act_mid["context"])

            cyc.queue_cards(snap, 1000)
            db_mod.policy(db, "codex_pg_smart", smart_redeem=False)
            act_after = db_mod.one(db, "SELECT due_at, context FROM pg_temp.actions WHERE account='codex_pg_smart'")
            self.assertEqual(act_after["due_at"], 49700)
            self.assertNotIn("smart_reason", act_after["context"])

            # A subsequent read must preserve a definite no-op's backoff, including
            # when the same fresh snapshot still satisfies the early rule.
            db.execute("""UPDATE pg_temp.actions SET attempts=1, outcome='nothingToReset',due_at=1900,context=%s""",
                       (Jsonb({"eligibility": {"allowed": False, "remaining": {"primary": .5, "secondary": 0}}}),))
            cyc.queue_cards(snap, 1001)
            self.assertEqual(db_mod.one(db, "SELECT due_at FROM pg_temp.actions")["due_at"], 1900)
            with mock.patch.object(db_mod, "now", return_value=1002):
                db_mod.policy(db, acc["name"], lead=1000)
            self.assertEqual(db_mod.one(db, "SELECT due_at FROM pg_temp.actions")["due_at"], 49000)
            db.execute("UPDATE pg_temp.actions SET state='dispatching',outcome='uncertain',due_at=1200")
            prior = db_mod.one(db, "SELECT due_at,request_id FROM pg_temp.actions")
            cyc.queue_cards(snap, 1003)
            db_mod.policy(db, acc["name"], lead=2000)
            self.assertEqual(db_mod.one(db, "SELECT due_at,request_id FROM pg_temp.actions"), prior)

    def test_snapshot_catalog_compaction_keeps_all_current_pointers_and_resumes(self):
        from psycopg.types.json import Jsonb
        from quota_refresh import db as db_mod
        with db_mod.connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "snapshots", "applied_migrations"))
            doc = Jsonb({"models": [{"id": "m"}], "groups": {}, "catalog_hash": "h"})
            db.execute("""INSERT INTO pg_temp.snapshots(id,account,generation,at,reason,data)
                          SELECT i,'review','g',100,'poll',%s FROM generate_series(1,270) AS i""", (doc,))
            db.execute("""INSERT INTO pg_temp.accounts(name,provider,runner,last_snapshot)
                          VALUES('review','codex','verify',270),('other','codex','verify',3)""")
            db_mod.prune_historical_snapshot_models(db)
            db_mod.prune_historical_snapshot_models(db)
            self.assertEqual([r["id"] for r in db.execute("SELECT id FROM pg_temp.snapshots WHERE data ? 'models' ORDER BY id")], [3, 270])
            self.assertEqual(db_mod.one(db, "SELECT COUNT(*) AS n FROM pg_temp.snapshots WHERE data->>'catalog_hash'='h'")["n"], 270)
            db_mod.strip_superseded_models(db, 3)
            self.assertTrue(db_mod.one(db, "SELECT data ? 'models' AS present FROM pg_temp.snapshots WHERE id=3")["present"])
            db.execute("UPDATE pg_temp.accounts SET last_snapshot=NULL WHERE name='other'")
            db_mod.strip_superseded_models(db, 3)
            self.assertFalse(db_mod.one(db, "SELECT data ? 'models' AS present FROM pg_temp.snapshots WHERE id=3")["present"])

    def test_remove_account_wipes_local_profile_in_postgres(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        from quota_refresh import db as db_mod, profiles
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "RUNNER", "verify-rm"):
            prof = profiles.Profile("agy_rm_test")
            (prof.home / "secret-token").write_text("sensitive", encoding="utf-8")
            with db_mod.connect() as db, db.transaction():
                _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "window_resets", "account_redirects", "probe_results", "console_settings"))
                db.execute("""INSERT INTO pg_temp.accounts(name,provider,runner,status)
                              VALUES('agy_rm_test','antigravity','verify-rm','ready')""")
                db_mod.remove_account(db, "agy_rm_test")
                self.assertIsNone(db_mod.one(db, "SELECT * FROM pg_temp.accounts WHERE name='agy_rm_test'"))
                self.assertFalse((Path(tmp) / "accounts" / "agy_rm_test").exists())

    def test_trash_and_unavailable_stop_retry_in_postgres(self):
        from quota_refresh import db as db_mod, engine, errors, providers
        with db_mod.connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "window_resets", "account_redirects", "probe_results", "console_settings"))
            acct = db_mod.one(db, """INSERT INTO pg_temp.accounts(name,provider,runner,generation,due_at,status)
                                     VALUES('dead_team','codex','verify','g1',100,'ready') RETURNING *""")
            db.execute("""INSERT INTO pg_temp.actions(id,account,generation,kind,target,event_key,request_id,state,due_at,created_at)
                          VALUES(-10,'dead_team','g1','wake','codex','k1',%s,'pending',100,90)""", (uuid.uuid4(),))
            exc = providers.classify('402 Payment Required {"code":"deactivated_workspace"}', "account/rateLimits/read")
            engine.failure(db, acct, exc, 100)
            row = db_mod.one(db, "SELECT status,due_at,error FROM pg_temp.accounts WHERE name='dead_team'")
            self.assertEqual((row["status"], row["due_at"]), ("unavailable", errors.STOPPED_DUE_AT))
            self.assertEqual(db_mod.one(db, "SELECT state,outcome FROM pg_temp.actions WHERE id=-10"),
                             {"state": "closed", "outcome": "account_unavailable"})
            res = db_mod.trash_account(db, "dead_team")
            self.assertIn("工作区已停用", res["trash_reason"])
            self.assertEqual(list(db_mod.due_accounts(db, "verify", errors.STOPPED_DUE_AT + 10)), [])
            db_mod.restore_account(db, "dead_team", enable=True)
            restored = db_mod.one(db, "SELECT enabled,trashed_at,status,check_only,due_at FROM pg_temp.accounts WHERE name='dead_team'")
            self.assertEqual(restored, {"enabled": True, "trashed_at": None, "status": "retry", "check_only": True, "due_at": 0})

    def test_activate_verified_and_duplicate_reconcile_write_fresh_snapshot_in_postgres(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        from quota_refresh import db as db_mod, login, profiles
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(db_mod, "STATE", Path(tmp)), \
                mock.patch.object(login, "RUNNER", "verify-act"), \
                mock.patch.object(db_mod, "RUNNER", "verify-act"):
            with db_mod.connect() as db, db.transaction():
                _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "window_resets", "account_redirects", "price_catalogs", "probe_results"))
                # 1. Direct re-auth of an expired account commits fresh snapshot + ready status immediately.
                canon_id = profiles.canonical_account_id("codex", {"user": "u1", "workspace": "w1"}, "a@example.com")
                db.execute(
                    """INSERT INTO pg_temp.accounts(name,provider,runner,status,error,failures,due_at,last_seen)
                       VALUES(%s,'codex','verify-act','needs_login','auth_expired',3,4102444800,100)""",
                    (canon_id,),
                )
                snap1 = {
                    "identity": {"user": "u1", "workspace": "w1"},
                    "email": "a@example.com",
                    "plan": "team",
                    "groups": {"codex": {"windows": {"five_hour": {"label": "5h", "remaining": 0.9, "unit": "fraction", "reset": 9999999999}}}},
                }
                prof1 = profiles.Profile(canon_id)
                who, email = login.activate_verified(prof1, "codex", "codex:gen1", snap1, db=db)
                self.assertEqual((who, email), ({"user": "u1", "workspace": "w1"}, "a@example.com"))
                row1 = db_mod.one(db, "SELECT status,error,failures,due_at,last_snapshot,last_seen,plan_tag FROM pg_temp.accounts WHERE name=%s", (canon_id,))
                self.assertEqual(row1["status"], "ready")
                self.assertIsNone(row1["error"])
                self.assertEqual(row1["failures"], 0)
                self.assertEqual(row1["due_at"], 0)
                self.assertIsNotNone(row1["last_snapshot"])
                self.assertGreater(row1["last_seen"], 100)
                snap_row = db_mod.one(db, "SELECT reason,data FROM pg_temp.snapshots WHERE id=%s", (row1["last_snapshot"],))
                self.assertEqual(snap_row["reason"], "login")
                self.assertEqual(snap_row["data"]["email"], "a@example.com")

                # 2. Duplicate login via codex_pending_ slot merges without UniqueViolation and writes fresh snapshot to canonical target.
                pending_id = "codex_pending_dup12345"
                db.execute(
                    """INSERT INTO pg_temp.accounts(name,provider,runner,status)
                       VALUES(%s,'codex','verify-act','awaiting_login')""",
                    (pending_id,),
                )
                snap2 = dict(snap1, plan="pro")
                prof2 = profiles.Profile(pending_id)
                (prof2.root / "codex-sessions" / "gen2" / ".codex").mkdir(parents=True, exist_ok=True)
                (prof2.root / "codex-sessions" / "gen2" / ".codex" / "auth.json").write_text('{"tokens":{"refresh_token":"rt-gen2"}}', encoding="utf-8")
                who2, email2 = login.activate_verified(prof2, "codex", "codex:gen2", snap2, db=db)
                merged = db_mod.reconcile_account_identity_key(
                    db, pending_id, explicit_identity=who2, explicit_email=email2, explicit_snapshot=snap2,
                )
                self.assertEqual(merged, canon_id)
                row2 = db_mod.one(db, "SELECT status,generation,last_snapshot,plan_tag FROM pg_temp.accounts WHERE name=%s", (canon_id,))
                self.assertEqual((row2["status"], row2["generation"]), ("ready", "codex:gen2"))
                self.assertNotEqual(row2["last_snapshot"], row1["last_snapshot"])
                self.assertEqual(db_mod.resolve_redirect(db, pending_id), canon_id)

    def test_probe_configs_and_dubias_results_in_postgres(self):
        from quota_refresh import db as db_mod, dubias
        with db_mod.connect() as db, db.transaction():
            _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "probe_results"))
            db.execute(
                """INSERT INTO pg_temp.accounts(name,provider,runner,status)
                   VALUES('acct_p1','codex','verify-probe','ready'),
                         ('acct_p2','codex','verify-probe','ready')"""
            )
            saved = db_mod.save_pool_probe_config(db, "acct_p1", "codex", {
                "template": "dubias3", "frequency": "weekly_first", "save_history": True,
            })
            self.assertEqual(saved["codex"]["template"], "dubias3")
            self.assertEqual(saved["codex"]["frequency"], "weekly_first")

            seq1 = " ".join(str((i * 17 + 7) % 355 + 1) for i in range(300))
            seq2 = " ".join(str((i * 17 + 7) % 355 + 1) for i in range(300))
            fp1 = dubias.extract_fingerprint_profile([{"text": seq1, "expected_count": 300}])
            fp2 = dubias.extract_fingerprint_profile([{"text": seq2, "expected_count": 300}])

            id1 = db_mod.record_probe_result(
                db, account="acct_p1", provider="codex", pool="codex", template="dubias3",
                model="gpt-6-luna", effort="low", trigger="manual", at=1000, elapsed_ms=1200,
                status="scored", summary="三轮识别：GPT-6 Luna", analysis={"prediction": "gpt-6-luna"}, fingerprint=fp1,
            )
            id2 = db_mod.record_probe_result(
                db, account="acct_p2", provider="codex", pool="codex", template="dubias3",
                model="gpt-6-luna", effort="low", trigger="manual", at=1010, elapsed_ms=1100,
                status="scored", summary="三轮识别：GPT-6 Luna", analysis={"prediction": "gpt-6-luna"}, fingerprint=fp2,
            )
            self.assertIsNotNone(id1)
            self.assertIsNotNone(id2)

            cmps = db_mod.recent_fingerprint_comparisons(db, "acct_p1", "gpt-6-luna", fp2, exclude_id=None)
            self.assertEqual(cmps["same_account"]["id"], id1)
            self.assertAlmostEqual(cmps["same_account"]["similarity"], 1.0, places=3)
            self.assertEqual(len(cmps["cross_account"]), 1)
            self.assertEqual(cmps["cross_account"][0]["account"], "acct_p2")

            last_at, wakes_since = db_mod.last_pool_probe_stats(db, "acct_p1", "codex", "dubias3")
            self.assertEqual((last_at, wakes_since), (1000, 0))
            self.assertTrue(db_mod.delete_probe_result(db, id1))

    def test_round2_audit_contracts_in_postgres(self):
        from quota_refresh import auth, claude, console_probes, db as db_mod, dubias, engine
        import datetime as _dt
        at = 1_780_000_000
        iso = lambda ts: _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).isoformat().replace("+00:00", "Z")
        with db_mod.connect() as db, db.transaction():
            auth.FullAuthBackend.ensure_schema(db)
            _enter_pg_sandbox(db, ("accounts", "snapshots", "actions", "window_resets", "account_redirects", "probe_policies", "global_reset_events", "probe_jobs", "probe_results", "admin_users", "admin_sessions", "auth_audit_log"))
            db.execute(
                """INSERT INTO pg_temp.accounts(name,provider,runner,status,enabled,check_only,due_at)
                   VALUES('pg_c1','codex','r1','ready',TRUE,TRUE,0),
                         ('pg_cl1','claude','r1','ready',TRUE,FALSE,0)"""
            )
            # 1. queue_cards reopens closed(attempts=0, outcome='account_trashed') and leaves attempts>0 closed.
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,due_at,created_at,expires,attempts,outcome,context)
                   VALUES('pg_c1','g1','redeem','k_reopen','k_reopen',%s,'closed',%s,%s,%s,0,'account_trashed','{}'::jsonb),
                         ('pg_c1','g1','redeem','k_spent','k_spent',%s,'closed',%s,%s,%s,1,'account_trashed','{}'::jsonb)""",
                (uuid.uuid4(), at - 10, at - 100, at + 5000, uuid.uuid4(), at - 10, at - 100, at + 5000),
            )
            cyc = engine.Cycle.__new__(engine.Cycle)
            cyc.db, cyc.name, cyc.gen = db, "pg_c1", "g1"
            cyc.a = {"provider": "codex", "redeem": True, "smart_redeem": False, "lead_seconds": 300, "poll_seconds": 600, "wake": True}
            cyc.targets = {"codex": ""}
            cyc.clock = lambda: at
            csnap = {
                "allowed": True, "card_details": True, "card_count": 2,
                "groups": {"codex": {"blocked": False, "windows": {"primary": {"remaining": 0.5, "unit": "fraction", "reset": at + 3600, "disabled": False}}}},
                "cards": [
                    {"id": "k_reopen", "type": "codexRateLimits", "status": "available", "expires": at + 5000},
                    {"id": "k_spent", "type": "codexRateLimits", "status": "available", "expires": at + 5000},
                ],
            }
            cyc.queue_cards(csnap, at)
            r_reopen = db_mod.one(db, "SELECT state,outcome FROM pg_temp.actions WHERE event_key='k_reopen'")
            r_spent = db_mod.one(db, "SELECT state,outcome FROM pg_temp.actions WHERE event_key='k_spent'")
            self.assertEqual((r_reopen["state"], r_reopen["outcome"]), ("pending", None))
            self.assertEqual((r_spent["state"], r_spent["outcome"]), ("closed", "account_trashed"))

            # 2. queue_claude_grants: decremented uses_left settled, not_limited backoff preserved, closed(attempts=0) reopened, empty active_keys handled.
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,due_at,created_at,expires,attempts,outcome,context)
                   VALUES('pg_cl1','g1','redeem','g1','claude:g1:2',%s,'pending',%s,%s,%s,0,NULL,'{}'::jsonb),
                         ('pg_cl1','g1','redeem','g1','claude:g1:1',%s,'closed',%s,%s,%s,0,'account_trashed','{}'::jsonb),
                         ('pg_cl1','g1','redeem','g2','claude:g2:1',%s,'pending',%s,%s,%s,1,'not_limited','{}'::jsonb)""",
                (
                    uuid.uuid4(), at - 10, at - 100, at + 86400,
                    uuid.uuid4(), at - 10, at - 100, at + 86400,
                    uuid.uuid4(), at + 86300, at - 100, at + 86400,
                ),
            )
            cyc.name, cyc.a = "pg_cl1", {"provider": "claude", "redeem": True, "smart_redeem": False, "lead_seconds": 300, "poll_seconds": 600, "wake": True}
            usage = {
                "five_hour": {"utilization": 100, "resets_at": iso(at + 3600)},
                "seven_day": {"utilization": 100, "resets_at": iso(at + 5 * 86400)},
                "extra_usage": {"is_enabled": False},
                "cedar_ember": {
                    "eligible": True, "at_limit": True, "exhausted": ["seven_day"], "next_grant_id": "g1",
                    "grants": [
                        {"id": "g1", "label": "R1", "resets_total": 2, "resets_left": 1,
                         "starts_at": iso(at - 3600), "ends_at": iso(at + 86400), "clears": ["seven_day"],
                         "paused": False, "usable_now": True, "use_requires_limit": True,
                         "percent_used": {"seven_day": 100}, "blocking": [], "type": "full", "gives_back_weekly": False},
                        {"id": "g2", "label": "R2", "resets_total": 1, "resets_left": 1,
                         "starts_at": iso(at - 3600), "ends_at": iso(at + 86400), "clears": ["seven_day"],
                         "paused": False, "usable_now": True, "use_requires_limit": True,
                         "percent_used": {"seven_day": 100}, "blocking": [], "type": "full", "gives_back_weekly": False},
                    ],
                },
            }
            cl_snap = claude.claude_snapshot(usage, {"account": {"uuid": "u", "email": "u@example.com"}, "organization": {"uuid": "o"}})
            cyc.queue_claude_grants(cl_snap, at)
            g1_old = db_mod.one(db, "SELECT state,outcome FROM pg_temp.actions WHERE event_key='claude:g1:2'")
            g1_new = db_mod.one(db, "SELECT state,outcome FROM pg_temp.actions WHERE event_key='claude:g1:1'")
            g2_row = db_mod.one(db, "SELECT state,outcome,due_at FROM pg_temp.actions WHERE event_key='claude:g2:1'")
            self.assertEqual((g1_old["state"], g1_old["outcome"]), ("done", "observed_redeemed"))
            self.assertEqual((g1_new["state"], g1_new["outcome"]), ("pending", None))
            self.assertEqual(g2_row["due_at"], at + 86300)

            # Empty active_keys=[] settles remaining pending Claude grants cleanly without SQL errors.
            cyc.queue_claude_grants({**cl_snap, "cards": []}, at + 1)
            self.assertEqual(db_mod.one(db, "SELECT state FROM pg_temp.actions WHERE event_key='claude:g1:1'")["state"], "done")

            # 3. trash_account / restore_account clear check_only.
            db_mod.trash_account(db, "pg_c1", reason="test")
            self.assertFalse(db_mod.one(db, "SELECT check_only FROM pg_temp.accounts WHERE name='pg_c1'")["check_only"])
            db.execute("UPDATE pg_temp.accounts SET check_only=TRUE WHERE name='pg_c1'")
            db_mod.restore_account(db, "pg_c1", enable=False)
            self.assertFalse(db_mod.one(db, "SELECT check_only FROM pg_temp.accounts WHERE name='pg_c1'")["check_only"])

            # 4. ProbeRunner.reap_stale_jobs marks old queued/running rows interrupted and keeps fresh ones.
            db.execute(
                """INSERT INTO pg_temp.probe_jobs(id,account,pool,template,status,created_at,started_at)
                   VALUES('old_q','pg_c1','codex','dubias','queued',%s,NULL),
                         ('old_r','pg_c1','codex','dubias','running',%s,%s),
                         ('new_r','pg_c1','codex','dubias','running',%s,%s)""",
                (at - 7200, at - 7200, at - 4000, at - 60, at - 30),
            )
            console_probes.ProbeRunner.reap_stale_jobs(db, at=at, strict=True)
            statuses = {r["id"]: r["status"] for r in db.execute("SELECT id,status FROM pg_temp.probe_jobs").fetchall()}
            self.assertEqual(statuses, {"old_q": "interrupted", "old_r": "interrupted", "new_r": "running"})

            # 5. set_admin_status / delete_admin_user last-admin guard works in PG with active-first lock order.
            auth.create_admin_user(db, "pg_adm1", "StrongPass#2026a", role="admin")
            auth.create_admin_user(db, "pg_adm2", "StrongPass#2026b", role="admin")
            auth.delete_admin_user(db, "pg_adm1")
            with self.assertRaises(ValueError):
                auth.delete_admin_user(db, "pg_adm2")
            with self.assertRaises(ValueError):
                auth.set_admin_status(db, "pg_adm2", disabled=True)

            # 6. recent_fingerprint_comparisons excludes partial/incomplete dubias3 and separates effort='' from effort='high'.
            seq = " ".join(str((i * 17 + 7) % 355 + 1) for i in range(300))
            fp = dubias.extract_fingerprint_profile([{"text": seq, "expected_count": 300}])
            fp2 = dubias.extract_fingerprint_profile([{"text": seq, "expected_count": 300}] * 2)
            fp3 = dubias.extract_fingerprint_profile([{"text": seq, "expected_count": 300}] * 3)
            db_mod.record_probe_result(db, account="pg_c1", provider="codex", pool="codex", template="dubias3",
                                       model="m1", effort="", trigger="manual", at=100, elapsed_ms=10,
                                       status="partial", summary="p", analysis={}, fingerprint=fp2)
            db_mod.record_probe_result(db, account="pg_c1", provider="codex", pool="codex", template="dubias3",
                                       model="m1", effort="", trigger="manual", at=105, elapsed_ms=10,
                                       status="fingerprint_only", summary="f2", analysis={}, fingerprint=fp2)
            db_mod.record_probe_result(db, account="pg_c1", provider="codex", pool="codex", template="dubias",
                                       model="m1", effort="high", trigger="manual", at=100, elapsed_ms=10,
                                       status="partial", summary="p", analysis={}, fingerprint=fp)
            self.assertIsNone(db_mod.recent_fingerprint_comparisons(db, "pg_c1", "m1", fp3, template="dubias3", effort="", pool="codex")["same_account"])
            self.assertIsNone(db_mod.recent_fingerprint_comparisons(db, "pg_c1", "m1", fp, template="dubias", effort="", pool="codex")["same_account"])
            ok3_id = db_mod.record_probe_result(db, account="pg_c1", provider="codex", pool="codex", template="dubias3",
                                                model="m1", effort="", trigger="manual", at=110, elapsed_ms=10,
                                                status="fingerprint_only", summary="f3", analysis={}, fingerprint=fp3)
            self.assertEqual(db_mod.recent_fingerprint_comparisons(db, "pg_c1", "m1", fp3, template="dubias3", effort="", pool="codex")["same_account"]["id"], ok3_id)

            # 7. check_only schedule with claim_due preserves concurrent due_at=0 in real PG.
            db.execute("UPDATE pg_temp.accounts SET enabled=TRUE, status='ready', check_only=TRUE, due_at=0 WHERE name='pg_c1'")
            cyc_s = engine.Cycle.__new__(engine.Cycle)
            cyc_s.db, cyc_s.name, cyc_s.gen, cyc_s.clock = db, "pg_c1", "g1", lambda: at
            cyc_s.probe_due, cyc_s.split_brain, cyc_s.targets = None, False, {"codex": ""}
            cyc_s.snap = {"groups": {"codex": {"windows": {"primary": {"remaining": 0.5, "reset": at + 3600, "disabled": False}}}}}
            cyc_s.a = {"provider": "codex", "redeem": False, "smart_redeem": False, "wake": True, "enabled": True,
                       "trashed_at": None, "status": "ready", "poll_seconds": 600, "min_poll_seconds": 60,
                       "accel_ratio": 0.25, "lead_seconds": 300, "claim_due": at + 30}
            cyc_s.schedule(check_only=True)
            row_s = db_mod.one(db, "SELECT check_only, due_at FROM pg_temp.accounts WHERE name='pg_c1'")
            self.assertEqual((row_s["check_only"], row_s["due_at"]), (False, at + 1))

            # 8. reconcile_account_identity_key: post-merge early exit AND mid-race in-lock re-read never overwrite target.
            ident_r = {"user": "u-r2-pg", "workspace": "ws-r2-pg"}
            from quota_refresh import profiles as prof_mod
            from contextlib import contextmanager as _cm
            from psycopg.types.json import Jsonb as _Jsonb
            import tempfile
            from pathlib import Path
            from unittest import mock
            canon_r = prof_mod.canonical_account_id("codex", ident_r, "r2@example.com")
            pend_r = "codex_pending_feedface"
            db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,status,generation,identity) VALUES(%s,'codex',%s,'ready','codex:new',%s::jsonb)",
                       (canon_r, prof_mod.RUNNER, '{"user":"u-r2-pg","workspace":"ws-r2-pg"}'))
            db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,status,generation,identity) VALUES(%s,'codex',%s,'ready','codex:old','{}'::jsonb)",
                       (pend_r, prof_mod.RUNNER))
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(prof_mod, "STATE", Path(tmp)), mock.patch.object(db_mod, "STATE", Path(tmp)):
                p_cred = Path(tmp) / "accounts" / pend_r / "codex-sessions" / "old" / ".codex"
                p_cred.mkdir(parents=True, exist_ok=True)
                (p_cred / "auth.json").write_text('{"tokens":{"refresh_token":"rt-old"}}', encoding="utf-8")
                keep_req = uuid.uuid4()
                db.execute(
                    """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,due_at,created_at,context)
                       VALUES(%s,'codex:new','redeem','c-verify','c-verify',%s,'verify',%s,%s,'{}'::jsonb),
                             (%s,'codex:new','wake','codex','wk-old',%s,'pending',%s,%s,'{}'::jsonb)""",
                    (canon_r, keep_req, at, at - 60, canon_r, uuid.uuid4(), at, at - 60),
                )
                first_res = db_mod.reconcile_account_identity_key(db, pend_r, explicit_identity=ident_r, explicit_email="r2@example.com")
                self.assertEqual(first_res, canon_r)
                mig_rd = db_mod.one(db, "SELECT generation, state, request_id FROM pg_temp.actions WHERE account=%s AND event_key='c-verify'", (canon_r,))
                self.assertEqual((mig_rd["generation"], mig_rd["state"], str(mig_rd["request_id"])), ("codex:old", "verify", str(keep_req)))
                old_wk = db_mod.one(db, "SELECT state, outcome FROM pg_temp.actions WHERE account=%s AND event_key='wk-old'", (canon_r,))
                self.assertEqual((old_wk["state"], old_wk["outcome"]), ("closed", "profile_replaced"))
                db.execute("UPDATE pg_temp.accounts SET generation='codex:rotated', error='keep-me' WHERE name=%s", (canon_r,))
                # Post-merge early exit (source row already gone before dual lock).
                second_res = db_mod.reconcile_account_identity_key(db, pend_r, explicit_identity=ident_r, explicit_email="r2@example.com")
                self.assertEqual(second_res, pend_r)
                # Mid-race: simulate concurrent merge deleting source row after initial read, right as dual lock starts.
                pend_r2 = "codex_pending_deadbeef"
                db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,status,generation,identity) VALUES(%s,'codex',%s,'ready','codex:stale','{}'::jsonb)",
                           (pend_r2, prof_mod.RUNNER))
                orig_lock = db_mod.lock
                raced = [False]
                @_cm
                def racing_lock(conn, lname, wait=False):
                    if not raced[0]:
                        raced[0] = True
                        conn.execute("DELETE FROM pg_temp.accounts WHERE name=%s", (pend_r2,))
                        conn.execute("INSERT INTO pg_temp.account_redirects(old_name,new_name,created_at) VALUES(%s,%s,%s)", (pend_r2, canon_r, at))
                    with orig_lock(conn, lname, wait=wait) as acq:
                        yield acq
                p2_cred = Path(tmp) / "accounts" / pend_r2 / "codex-sessions" / "stale" / ".codex"
                p2_cred.mkdir(parents=True, exist_ok=True)
                (p2_cred / "auth.json").write_text('{"tokens":{"refresh_token":"rt-stale"}}', encoding="utf-8")
                with mock.patch.object(db_mod, "lock", racing_lock):
                    raced_res = db_mod.reconcile_account_identity_key(db, pend_r2, explicit_identity=ident_r, explicit_email="r2@example.com")
                self.assertEqual(raced_res, canon_r)
                after_r = db_mod.one(db, "SELECT generation, error FROM pg_temp.accounts WHERE name=%s", (canon_r,))
                self.assertEqual((after_r["generation"], after_r["error"]), ("codex:rotated", "keep-me"))

            # 9. real PG manual_check -> poll compares against pre-manual_check snapshot (id < sid), not self.
            db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,status,enabled,wake,redeem,generation,identity) VALUES('pg_mc','codex','r1','ready',TRUE,TRUE,FALSE,'g1','{\"user\":\"um\",\"workspace\":\"wm\"}'::jsonb)")
            s1_data = {"allowed": True, "cards": [], "card_details": True, "card_count": 0, "identity": {"user": "um", "workspace": "wm"}, "groups": {"codex": {"blocked": False, "windows": {"primary": {"remaining": 0.0, "unit": "fraction", "reset": at - 10, "disabled": False}}}}, "models": []}
            s2_data = {"allowed": True, "cards": [], "card_details": True, "card_count": 0, "identity": {"user": "um", "workspace": "wm"}, "groups": {"codex": {"blocked": False, "windows": {"primary": {"remaining": 1.0, "unit": "fraction", "reset": at + 18000, "disabled": False}}}}, "models": []}
            db.execute("INSERT INTO pg_temp.snapshots(account,generation,at,reason,data) VALUES('pg_mc','g1',%s,'poll',%s)", (at - 600, _Jsonb(s1_data)))
            s2_id = db_mod.one(db, "INSERT INTO pg_temp.snapshots(account,generation,at,reason,data) VALUES('pg_mc','g1',%s,'manual_check',%s) RETURNING id", (at - 60, _Jsonb(s2_data)))["id"]
            db.execute("UPDATE pg_temp.accounts SET last_snapshot=%s, last_seen=%s WHERE name='pg_mc'", (s2_id, at - 60))
            mc_acct = dict(db_mod.one(db, "SELECT * FROM pg_temp.accounts WHERE name='pg_mc'"))
            mc_client = mock.Mock()
            mc_client.read.return_value = dict(s2_data)
            engine.Cycle(db, mc_acct, "g1", mc_client, clock=lambda: at).read("poll")
            mc_wakes = db.execute("SELECT id, target, context FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake' AND state='pending'").fetchall()
            self.assertEqual(len(mc_wakes), 1)
            self.assertIn("primary", (mc_wakes[0]["context"] or {}).get("signals") or ())
            # 10. Real PG jsonb merge for compact wake usage telemetry preserves existing context keys.
            u_patch = engine._compact_wake_usage({"elapsed_ms": 420, "agent": "qr-minimal", "usage": {"input_tokens": 90, "output_tokens": 2}})
            db.execute(
                """UPDATE pg_temp.actions SET state='observe',outcome=%s,
                   context=COALESCE(context,'{}'::jsonb) || %s::jsonb WHERE id=%s""",
                ("sent", _Jsonb(u_patch), mc_wakes[0]["id"]),
            )
            merged_ctx = db_mod.one(db, "SELECT context FROM pg_temp.actions WHERE id=%s", (mc_wakes[0]["id"],))["context"]
            self.assertEqual(merged_ctx["usage"], {"input_tokens": 90, "output_tokens": 2})
            self.assertIn("primary", merged_ctx["signals"])

            # 11. real PG queue_cards / queue_claude_grants reopen closed non-consuming actions without clearing outcome.
            old_uuid = uuid.uuid4()
            exp_ts = at + 7200
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,expires,context)
                   VALUES('pg_mc','g1','redeem','c-ntr','c-ntr',%s,'closed','nothingToReset',1,%s,%s,%s,'{}'::jsonb)""",
                (old_uuid, at + 1800, at - 600, exp_ts),
            )
            cyc_r = engine.Cycle.__new__(engine.Cycle)
            cyc_r.db, cyc_r.name, cyc_r.gen, cyc_r.clock = db, "pg_mc", "g1", lambda: at
            cyc_r.a = {"provider": "codex", "redeem": True, "smart_redeem": False, "wake": False, "lead_seconds": 300, "poll_seconds": 600}
            cyc_r.targets = {"codex": ""}
            cyc_r.queue_cards(
                {"allowed": True, "cards": [{"id": "c-ntr", "type": "codexRateLimits", "status": "available", "expires": exp_ts}],
                 "card_details": True, "card_count": 1, "groups": {"codex": {"blocked": False, "spend_blocked": False, "windows": {"primary": {"remaining": 0.0, "unit": "fraction", "reset": at + 3600, "disabled": False}}}}},
                at,
            )
            re_cx = db_mod.one(db, "SELECT state, outcome, request_id FROM pg_temp.actions WHERE account='pg_mc' AND event_key='c-ntr'")
            self.assertEqual((re_cx["state"], re_cx["outcome"], str(re_cx["request_id"])), ("pending", "nothingToReset", str(old_uuid)))
            # Claude closed + cooldown retains outcome='cooldown' and backoff due_at across repeated queue_claude_grants.
            db.execute("INSERT INTO pg_temp.accounts(name,provider,runner,status,enabled,wake,redeem,generation,identity) VALUES('pg_cl','claude','r1','ready',TRUE,FALSE,TRUE,'cg1','{}'::jsonb)")
            cd_due = at + 3600
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,expires,context)
                   VALUES('pg_cl','cg1','redeem','gr1','claude:gr1:1',%s,'closed','cooldown',1,%s,%s,%s,'{"program":"cedar_ember"}'::jsonb)""",
                (uuid.uuid4(), cd_due, at - 600, at + 86400),
            )
            cyc_cl = engine.Cycle.__new__(engine.Cycle)
            cyc_cl.db, cyc_cl.name, cyc_cl.gen, cyc_cl.clock = db, "pg_cl", "cg1", lambda: at
            cyc_cl.a = {"provider": "claude", "redeem": True, "smart_redeem": False, "wake": False, "lead_seconds": 300, "poll_seconds": 600}
            cl_snap_r = {"cards": [{"id": "gr1", "type": "claudeLimitReset", "status": "available", "uses_left": 1, "usable_now": True, "expires": at + 86400}],
                         "reset_program": {"eligible": True, "next_grant_id": "gr1", "grants_present": True}, "card_count": 1}
            with mock.patch.object(cyc_cl, "_claude_plan", return_value={"gr1": {"due_at": at, "expires": at + 86400, "reason": "expiry_fallback", "now": True}}):
                cyc_cl.queue_claude_grants(cl_snap_r, at)
                cyc_cl.queue_claude_grants(cl_snap_r, at + 10)
            re_cl = db_mod.one(db, "SELECT state, outcome, due_at FROM pg_temp.actions WHERE account='pg_cl' AND event_key='claude:gr1:1'")
            self.assertEqual((re_cl["state"], re_cl["outcome"], re_cl["due_at"]), ("pending", "cooldown", cd_due))

            # 12. real PG queue_unstarted_windows 9-arg SQL & Claude generation redeem migration.
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                   VALUES('pg_mc','g1','wake','codex','wk-inv',%s,'done','invalid_model',1,%s,%s,%s,'{"model":"bad-m"}'::jsonb)""",
                (uuid.uuid4(), at - 120, at - 120, at - 120),
            )
            cyc_un = engine.Cycle.__new__(engine.Cycle)
            cyc_un.db, cyc_un.name, cyc_un.gen = db, "pg_mc", "g1"
            cyc_un.a = {"provider": "codex", "poll_seconds": 300, "window_modes": None, "wake_models": {"codex": {"rejected": ["bad-m"], "rejected_meta": {"bad-m": {"at": at - 120}}}}, "plan_tag": "PRO"}
            cyc_un.targets = {"codex": "bad-m"}
            cyc_un._unmasked_suppressed = {}
            cyc_un.floating_episodes = {}
            un_snap = {"allowed": True, "models": [{"id": "bad-m", "efforts": ["low"]}, {"id": "good-m", "efforts": ["low"]}],
                       "groups": {"codex": {"blocked": False, "windows": {"primary": {"remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False}}}},
                       "window_obs": {"codex": {"unstarted_null": {"primary": {"start": at - 120}}}}}
            db.execute("DELETE FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake' AND state IN ('pending','dispatching','observe')")
            cyc_un.queue_unstarted_windows(un_snap, 1, at)
            self.assertEqual(db_mod.one(db, "SELECT count(*) AS n FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake' AND state='pending'")["n"], 0)
            cyc_un.targets = {"codex": "good-m"}
            cyc_un.queue_unstarted_windows(un_snap, 2, at)
            self.assertEqual(db_mod.one(db, "SELECT count(*) AS n FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake' AND state='pending'")["n"], 1)
            cl_req = uuid.uuid4()
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,expires,context)
                   VALUES('pg_cl','cg1','redeem','gr2','claude:gr2:1',%s,'dispatching','uncertain',1,%s,%s,%s,'{"uses_left_before":1}'::jsonb)""",
                (cl_req, at + 60, at - 60, at + 86400),
            )
            cl_ident = {"user": "uc-pg", "workspace": "oc-pg"}
            db_mod.transition_account_generation(db, "pg_cl", "claude", "cg1", "cg2", pinned=cl_ident, who=cl_ident)
            mig_cl = db_mod.one(db, "SELECT generation, state, outcome, request_id FROM pg_temp.actions WHERE account='pg_cl' AND event_key='claude:gr2:1'")
            self.assertEqual((mig_cl["generation"], mig_cl["state"], mig_cl["outcome"], str(mig_cl["request_id"])), ("cg2", "dispatching", "uncertain", str(cl_req)))
            # 13. real PG _load_covered_pending jsonb key lookup SQL.
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                   VALUES('pg_mc','g1','wake','codex','wk-cov',%s,'done','uncertain',1,%s,%s,%s,'{"covered_pending":{"primary":19305}}'::jsonb)""",
                (uuid.uuid4(), at, at, at),
            )
            cyc_un.db = db
            loaded_cov = cyc_un._load_covered_pending([{"codex": {"pending_advance": {"primary": {"new_reset": 19305, "since": at}}}}])
            self.assertEqual(loaded_cov, {"codex": {"primary": [19305]}})

            # 14. real PG closed-wake done_n counting and Claude incomplete/paused grant preservation.
            for idx, (outcome, attempts, att_at, expect_pending) in enumerate((
                ("sent", 1, at - 60, 0),
                ("uncertain", 1, at - 60, 0),
                ("unstarted_limit", 3, at - 60, 0),
                ("account_trashed", 1, at - 60, 0),
                ("stopped_by_operator", 0, None, 1),
                ("failed", 1, at - 600, 1),
            )):
                db.execute("DELETE FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake'")
                db.execute(
                    """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                       VALUES('pg_mc','g1','wake','codex',%s,%s,'closed',%s,%s,%s,%s,%s,'{}'::jsonb)""",
                    (f"wk-cl-{idx}", uuid.uuid4(), outcome, attempts, att_at, at - 60, at - 60),
                )
                cyc_un.queue_unstarted_windows(un_snap, 100 + idx, at)
                got_n = db_mod.one(db, "SELECT count(*) AS n FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake' AND state='pending'")["n"]
                self.assertEqual(got_n, expect_pending, (outcome, attempts))
            db.execute("DELETE FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake'")
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                   VALUES('pg_mc','g1','wake','codex','wk-cov-crash',%s,'closed','account_trashed',1,%s,%s,%s,'{"covered_pending":{"primary":19305}}'::jsonb)""",
                (uuid.uuid4(), at, at, at),
            )
            self.assertEqual(
                cyc_un._load_covered_pending([{"codex": {"pending_advance": {"primary": {"new_reset": 19305, "since": at}}}}]),
                {"codex": {"primary": [19305]}},
            )
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,expires,context)
                   VALUES('pg_cl','cg1','redeem','gr3','claude:gr3:2',%s,'pending',NULL,0,%s,%s,%s,'{}'::jsonb)""",
                (uuid.uuid4(), at + 60, at - 60, at + 86400),
            )
            for snap_keep in (
                {"cards": [], "reset_program": None, "card_count": None},
                {"cards": [], "reset_program": {"eligible": True, "grants_present": False}, "card_count": 0},
                {"cards": [], "reset_program": {"eligible": True, "grants_present": True, "grants_complete": False}, "card_count": 0},
                {"cards": [{"id": "gr3", "type": "claudeLimitReset", "status": "paused", "uses_left": 2}],
                 "reset_program": {"eligible": True, "grants_present": True, "grants_complete": True}, "card_count": 0},
                {"cards": [{"id": "gr3", "type": "claudeLimitReset", "status": "paused", "uses_left": None}],
                 "reset_program": {"eligible": True, "grants_present": True, "grants_complete": True}, "card_count": 0},
                {"cards": [{"id": "gr3", "type": "claudeLimitReset", "status": "unknown", "uses_left": None}],
                 "reset_program": {"eligible": True, "grants_present": True, "grants_complete": True}, "card_count": 0},
            ):
                cyc_cl.queue_claude_grants(snap_keep, at)
                self.assertEqual(db_mod.one(db, "SELECT state FROM pg_temp.actions WHERE account='pg_cl' AND event_key='claude:gr3:2'")["state"], "pending", snap_keep)
            cyc_cl.queue_claude_grants(
                {"cards": [{"id": "gr3", "type": "claudeLimitReset", "status": "paused", "uses_left": 1}],
                 "reset_program": {"eligible": True, "grants_present": True}, "card_count": 0},
                at,
            )
            gr3_done = db_mod.one(db, "SELECT state, outcome FROM pg_temp.actions WHERE account='pg_cl' AND event_key='claude:gr3:2'")
            self.assertEqual((gr3_done["state"], gr3_done["outcome"]), ("done", "observed_redeemed"))

            # 15. PG contracts: DB-filtered rolling budget & pool history (>64 unrelated wakes),
            #     unattempted window_resets release, batch latest wakes, and nested on_commit ownership.
            db.execute("DELETE FROM pg_temp.actions WHERE account='pg_mc' AND kind='wake'")
            db.execute("DELETE FROM pg_temp.window_resets WHERE account='pg_mc'")
            for idx, ts_f in enumerate((at - 1000, at - 950, at - 900)):
                db.execute(
                    """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                       VALUES('pg_mc','g1','wake','codex',%s,%s,'done','sent',1,%s,%s,%s,%s)""",
                    (f"r3-flt-{idx}", uuid.uuid4(), ts_f, ts_f, ts_f, _Jsonb({"signals": ["primary"], "floating_windows": {"primary": ts_f + 18000}})),
                )
            for idx in range(66):
                ts_o = at - 800 + idx * 10
                db.execute(
                    """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                       VALUES('pg_mc','g1','wake','codex',%s,%s,'done','sent',1,%s,%s,%s,'{"signals":["primary"]}'::jsonb)""",
                    (f"r3-ord-{idx}", uuid.uuid4(), ts_o, ts_o, ts_o),
                )
            cyc_r3 = engine.Cycle.__new__(engine.Cycle)
            cyc_r3.db, cyc_r3.name, cyc_r3.gen = db, "pg_mc", "g1"
            self.assertEqual(len(cyc_r3._rolling_floating_wakes("codex", at)), 3)
            self.assertGreaterEqual(len(cyc_r3._pool_wake_history("codex", at - 1800)), 3)
            # release_unattempted_window_resets deletes claim owned solely by attempts=0 closed action.
            db_mod.claim_window_reset(db, "pg_mc", "g1", "codex", "primary", at - 50)
            rel_id = db_mod.one(
                db,
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,context)
                   VALUES('pg_mc','g1','wake','codex','r3-rel',%s,'closed','mode_filtered',0,%s,%s,%s) RETURNING id""",
                (uuid.uuid4(), at, at, _Jsonb({"signals": ["primary"], "claimed_resets": {"primary": at - 50}})),
            )["id"]
            released_n = db_mod.release_unattempted_window_resets(
                db, [{"id": rel_id, "account": "pg_mc", "generation": "g1", "kind": "wake", "target": "codex",
                      "attempts": 0, "context": {"claimed_resets": {"primary": at - 50}}}],
            )
            self.assertEqual(released_n, 1)
            self.assertFalse(db_mod.window_reset_claimed(db, "pg_mc", "g1", "codex", "primary", at - 50))
            # Batch latest wakes query executes cleanly in PG.
            from quota_refresh import console as console_mod
            wmap_pg = console_mod._fetch_latest_pool_wakes_map(db, [{"name": "pg_mc", "generation": "g1"}])
            self.assertIn("codex", wmap_pg.get("pg_mc") or {})
            # Nested savepoint rollback inside enclosing PG transaction suppresses on_commit hook.
            pg_hooks = []
            try:
                with db.transaction():
                    db_mod.on_commit(db, lambda: pg_hooks.append("inner_aborted"))
                    raise RuntimeError("abort inner pg savepoint")
            except RuntimeError:
                pass
            self.assertEqual(pg_hooks, [])

            # 16. PG integration contracts:
            #     Each sub-case uses its own isolated account & generation (`pg_r4_1..4`) so
            #     `one_pending_wake` partial unique index and claimed_resets never bleed across cases.
            for r4_acct, r4_gen in (("pg_r4_1", "g1"), ("pg_r4_2", "g2"), ("pg_r4_3", "g3"), ("pg_r4_4", "g4")):
                db.execute(
                    """INSERT INTO pg_temp.accounts(name,provider,runner,generation,status,enabled)
                       VALUES(%s,'codex','verify-r4',%s,'ready',true) ON CONFLICT(name) DO NOTHING""",
                    (r4_acct, r4_gen),
                )

            #     (a) Previous cycle successful floating wake before_reset == current claimed_resets does NOT block release.
            prev_cycle_ts = at - 18000
            cur_boundary = at
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                   VALUES('pg_r4_1','g1','wake','codex','r4-prev-cycle',%s,'done','sent',1,%s,%s,%s,%s)""",
                (uuid.uuid4(), prev_cycle_ts, prev_cycle_ts, prev_cycle_ts, _Jsonb({
                    "signals": ["primary"],
                    "floating_windows": {"primary": cur_boundary},
                    "covered_windows": {"primary": {"before_reset": cur_boundary, "dur": 18000, "floating": True}},
                })),
            )
            # Also insert a malformed-JSONB sibling row to verify SQL CASE hardening never raises cast errors in PG.
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                   VALUES('pg_r4_1','g1','wake','codex','r4-legacy-shape',%s,'done','sent',1,%s,%s,%s,%s)""",
                (uuid.uuid4(), prev_cycle_ts - 500, prev_cycle_ts - 500, prev_cycle_ts - 500, _Jsonb({
                    "signals": ["primary"],
                    "claimed_resets": {"primary": "bad_str"},
                    "covered_windows": {"primary": {"before_reset": "not_int", "floating": "nope"}},
                })),
            )
            db_mod.claim_window_reset(db, "pg_r4_1", "g1", "codex", "primary", cur_boundary)
            r4_cur_id = db_mod.one(
                db,
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,context)
                   VALUES('pg_r4_1','g1','wake','codex','r4-cur-cycle',%s,'closed','mode_filtered',0,%s,%s,%s) RETURNING id""",
                (uuid.uuid4(), at, at, _Jsonb({"signals": ["primary"], "claimed_resets": {"primary": [cur_boundary]}})),
            )["id"]
            self.assertEqual(
                db_mod.release_unattempted_window_resets(
                    db, [{"id": r4_cur_id, "account": "pg_r4_1", "generation": "g1", "kind": "wake", "target": "codex",
                          "attempts": 0, "context": {"claimed_resets": {"primary": [cur_boundary]}}}],
                ),
                1,
            )
            self.assertFalse(db_mod.window_reset_claimed(db, "pg_r4_1", "g1", "codex", "primary", cur_boundary))

            #     (b) Multi-window partial cancel + multi-cycle accumulated claimed_resets list via real _narrow_unattempted_wake().
            b1, b2, b_sec = at - 18000, at, at - 100
            db_mod.claim_window_reset(db, "pg_r4_2", "g2", "codex", "primary", b1)
            db_mod.claim_window_reset(db, "pg_r4_2", "g2", "codex", "primary", b2)
            db_mod.claim_window_reset(db, "pg_r4_2", "g2", "codex", "secondary", b_sec)
            r4_multi_row = db_mod.one(
                db,
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,context)
                   VALUES('pg_r4_2','g2','wake','codex','r4-multi-cycle',%s,'pending',NULL,0,%s,%s,%s) RETURNING *""",
                (uuid.uuid4(), at, at, _Jsonb({"signals": ["primary", "secondary"], "claimed_resets": {"primary": [b2, b1], "secondary": [b_sec]}})),
            )
            narrowed_ctx = dict(r4_multi_row["context"], signals=["secondary"])
            engine._narrow_unattempted_wake(db, dict(r4_multi_row), narrowed_ctx, {"primary"})
            self.assertFalse(db_mod.window_reset_claimed(db, "pg_r4_2", "g2", "codex", "primary", b1))
            self.assertFalse(db_mod.window_reset_claimed(db, "pg_r4_2", "g2", "codex", "primary", b2))
            self.assertTrue(db_mod.window_reset_claimed(db, "pg_r4_2", "g2", "codex", "secondary", b_sec))
            persisted_multi = db_mod.one(db, "SELECT state, context FROM pg_temp.actions WHERE id=%s", (r4_multi_row["id"],))
            self.assertEqual(persisted_multi["state"], "pending")
            self.assertEqual(persisted_multi["context"]["signals"], ["secondary"])
            self.assertEqual(persisted_multi["context"]["claimed_resets"], {"secondary": [b_sec]})
            # Legacy scalar claimed_resets on an unrelated active wake also matches cleanly via SQL CASE!
            db_mod.claim_window_reset(db, "pg_r4_2", "g2", "codex", "primary", b2)
            db.execute(
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,attempted_at,due_at,created_at,context)
                   VALUES('pg_r4_2','g2','wake','codex','r4-scalar-owner',%s,'done','sent',1,%s,%s,%s,%s)""",
                (uuid.uuid4(), at, at, at, _Jsonb({"signals": ["primary"], "claimed_resets": {"primary": b2}})),
            )
            r4_dup_id = db_mod.one(
                db,
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,context)
                   VALUES('pg_r4_2','g2','wake','codex','r4-scalar-closed',%s,'closed','mode_filtered',0,%s,%s,%s) RETURNING id""",
                (uuid.uuid4(), at, at, _Jsonb({"signals": ["primary"], "claimed_resets": {"primary": [b2]}})),
            )["id"]
            self.assertEqual(
                db_mod.release_unattempted_window_resets(
                    db, [{"id": r4_dup_id, "account": "pg_r4_2", "generation": "g2", "kind": "wake", "target": "codex",
                          "attempts": 0, "context": {"claimed_resets": {"primary": [b2]}}}],
                ),
                0,
            )
            self.assertTrue(db_mod.window_reset_claimed(db, "pg_r4_2", "g2", "codex", "primary", b2))

            #     (c) Real psycopg.Rollback() on inner savepoint AND outer transaction suppresses callbacks!
            import psycopg as _pg
            rb_inner_hooks = []
            with db.transaction():
                db_mod.on_commit(db, lambda: rb_inner_hooks.append("inner_rb_outer_ok"))
                with db.transaction():
                    db_mod.on_commit(db, lambda: rb_inner_hooks.append("inner_rb_discarded"))
                    raise _pg.Rollback()
            self.assertEqual(rb_inner_hooks, [])  # Outer test tx not yet committed; inner callback already discarded!
            # Test a standalone tracked connection's outer Rollback() via a separate fresh connection!
            rb_outer_hooks = []
            with db_mod.connect() as db2:
                with db2.transaction():
                    db_mod.on_commit(db2, lambda: rb_outer_hooks.append("outer_rb_discarded"))
                    raise _pg.Rollback()
                self.assertEqual(rb_outer_hooks, [])
                with db2.transaction():
                    db_mod.on_commit(db2, lambda: rb_outer_hooks.append("outer_commit_ok"))
                    with db2.transaction():
                        db_mod.on_commit(db2, lambda: rb_outer_hooks.append("savepoint_rb_discarded"))
                        raise _pg.Rollback()
                self.assertEqual(rb_outer_hooks, ["outer_commit_ok"])

            #     (d) Atomic rollback between action close and release_unattempted_window_resets on injected error.
            b_atom = at - 30
            db_mod.claim_window_reset(db, "pg_r4_4", "g4", "codex", "primary", b_atom)
            atom_row = db_mod.one(
                db,
                """INSERT INTO pg_temp.actions(account,generation,kind,target,event_key,request_id,state,outcome,attempts,due_at,created_at,context)
                   VALUES('pg_r4_4','g4','wake','codex','r4-atom',%s,'pending',NULL,0,%s,%s,%s) RETURNING *""",
                (uuid.uuid4(), at, at, _Jsonb({"signals": ["primary"], "claimed_resets": {"primary": [b_atom]}})),
            )
            with mock.patch.object(engine, "release_unattempted_window_resets", side_effect=RuntimeError("mid-close boom")):
                with self.assertRaises(RuntimeError):
                    engine._close_unattempted_wake(db, dict(atom_row), "retry_closed", due_at=at)
            # Savepoint rolled back: action MUST remain pending and claim MUST remain intact!
            self.assertEqual(db_mod.one(db, "SELECT state FROM pg_temp.actions WHERE id=%s", (atom_row["id"],))["state"], "pending")
            self.assertTrue(db_mod.window_reset_claimed(db, "pg_r4_4", "g4", "codex", "primary", b_atom))
            engine._close_unattempted_wake(db, dict(atom_row), "retry_closed", due_at=at)
            self.assertEqual(db_mod.one(db, "SELECT state, outcome FROM pg_temp.actions WHERE id=%s", (atom_row["id"],))["outcome"], "retry_closed")
            self.assertFalse(db_mod.window_reset_claimed(db, "pg_r4_4", "g4", "codex", "primary", b_atom))

    def test_dual_state_worker_only_status_after_central_key_rotation_in_postgres(self):
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock
        from quota_refresh import auth, db as db_mod, profiles

        repo_root = Path(auth.__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as primary_dir, tempfile.TemporaryDirectory() as worker_dir:
            primary_state = Path(primary_dir)
            worker_state = Path(worker_dir)
            worker_env = dict(
                os.environ,
                QR_STATE=str(worker_state),
                QR_RUNNER="worker-only-verify",
                QR_CONSOLE_PORT="0",
                PYTHONDONTWRITEBYTECODE="1",
            )

            def run_worker_cli(*cli_args):
                return subprocess.run(
                    [sys.executable, "-B", "-m", "quota_refresh", *cli_args],
                    cwd=repo_root, env=worker_env, capture_output=True, text=True, timeout=20,
                )

            with db_mod.connect() as db:
                if not str(db.info.dbname or "").startswith("qr_verify_"):
                    self.skipTest("Dual-state subprocess test requires a disposable qr_verify_* database")
                auth.FullAuthBackend.ensure_schema(db)
                prev_meta = db.execute("SELECT fingerprint, rotated_at FROM console_key_meta WHERE id=1").fetchone()
                username = f"pg_dual_admin_{uuid.uuid4().hex[:10]}"
                actor_tag = f"pg-test-{uuid.uuid4().hex[:8]}"
                created_id = None
                try:
                    before = run_worker_cli("status")
                    self.assertEqual(before.returncode, 0, before.stderr)
                    with mock.patch.object(profiles, "STATE", primary_state):
                        created = auth.create_admin_user(db, username, "StrongPass#2026", enable_totp=True, actor=actor_tag)
                        created_id = created["id"]
                        # Duplicate creation must fail without deleting the existing user row.
                        with self.assertRaises(ValueError):
                            auth.create_admin_user(db, username, "StrongPass#2026", actor=actor_tag)
                        self.assertIsNotNone(db.execute("SELECT 1 FROM admin_users WHERE id=%s", (created_id,)).fetchone())
                        rot = auth.rotate_console_key(db, actor=actor_tag)
                        self.assertTrue(rot["rotated"])
                    after = run_worker_cli("status")
                    self.assertEqual(after.returncode, 0, after.stderr)
                    admin_fail = run_worker_cli("admin", "list")
                    self.assertNotEqual(admin_fail.returncode, 0)
                    self.assertIn("指纹", admin_fail.stderr)
                    # Holding CONSOLE_KEY_LOCK in another transaction must also reject worker-only `admin list` (fail-closed on busy).
                    with db.transaction():
                        auth._advisory_xact_lock(db, auth.CONSOLE_KEY_LOCK)
                        busy_fail = run_worker_cli("admin", "list")
                    self.assertNotEqual(busy_fail.returncode, 0)
                    self.assertIn("busy", busy_fail.stderr)
                finally:
                    if created_id is not None:
                        db.execute("DELETE FROM admin_users WHERE id=%s", (created_id,))
                    db.execute("DELETE FROM auth_audit_log WHERE username=%s", (actor_tag,))
                    if prev_meta:
                        db.execute(
                            "INSERT INTO console_key_meta(id, fingerprint, rotated_at) VALUES(1, %s, %s) "
                            "ON CONFLICT(id) DO UPDATE SET fingerprint=EXCLUDED.fingerprint, rotated_at=EXCLUDED.rotated_at",
                            (prev_meta["fingerprint"], prev_meta["rotated_at"]),
                        )
                    else:
                        db.execute("DELETE FROM console_key_meta WHERE id=1")


if __name__ == "__main__":
    unittest.main()
