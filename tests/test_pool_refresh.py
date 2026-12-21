"""Per-pool refresh switches: pool classification, weekly-only wake filtering, persistence and rendering."""
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from tests.test_engine_and_providers import FakeCursor, _ensure_psycopg_stub
except ImportError:  # pragma: no cover - direct discovery from tests/
    from test_engine_and_providers import FakeCursor, _ensure_psycopg_stub

_ensure_psycopg_stub()

from quota_refresh import bindings, claude, console, console_pages, db as dbmod, engine, profiles  # noqa: E402
from quota_refresh.console_ui import ViewContext, reset_context, set_context  # noqa: E402

AT = int(time.time())
SHORT = {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False}
WEEK = {"label": "10080 min", "minutes": 10080, "remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False}


class PoolClassificationTests(unittest.TestCase):
    def test_window_classes_and_pool_kinds(self):
        self.assertEqual(bindings.window_class(SHORT), "short")
        self.assertEqual(bindings.window_class(WEEK), "long")
        self.assertEqual(bindings.window_class({"label": "5h"}), "short")
        self.assertEqual(bindings.window_class({"label": "weekly"}), "long")
        self.assertEqual(bindings.window_class({"label": "7d"}), "long")
        self.assertIsNone(bindings.window_class({"label": "quota"}))
        self.assertEqual(bindings.pool_kind({"p": SHORT, "s": WEEK}), "both")
        self.assertEqual(bindings.pool_kind({"s": WEEK}), "long")
        self.assertEqual(bindings.pool_kind({"p": SHORT}), "short")
        self.assertEqual(bindings.pool_kind({"p": SHORT, "s": dict(WEEK, disabled=True)}), "short")
        self.assertEqual(bindings.pool_kind({}), "other")

    def test_weekly_mode_only_filters_dual_pools(self):
        both = {"primary": SHORT, "secondary": WEEK}
        modes = {"codex": "weekly"}
        self.assertEqual(bindings.wake_signals(modes, "codex", both, ["primary", "secondary", "redeemed"]),
                         ["secondary", "redeemed"])
        self.assertEqual(bindings.wake_signals({}, "codex", both, ["primary"]), ["primary"])
        # A stale "weekly" on a session-only pool never silences it.
        self.assertEqual(bindings.wake_signals(modes, "codex", {"primary": SHORT}, ["primary"]), ["primary"])
        self.assertEqual(bindings.refresh_mode({"g": "bogus"}, "g"), "all")


class EngineFilterTests(unittest.TestCase):
    def cycle(self, modes):
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db = mock.Mock()
        cyc.db.execute.return_value = FakeCursor([{"done_n": 0, "retry_n": 0}])
        cyc.name, cyc.gen = "codex_aaaaaaaaaaaaaaaa", "g1"
        cyc.a = {"provider": "codex", "poll_seconds": 600, "window_modes": modes}
        cyc.targets = {"codex": ""}
        cyc.floating_episodes = {}
        cyc.queue_wake = mock.Mock()
        return cyc

    def test_unstarted_windows_respect_weekly_only(self):
        snap = {"allowed": True, "groups": {"codex": {"windows": {"primary": SHORT, "secondary": WEEK}}}}
        both = self.cycle(None)
        both.queue_unstarted_windows(snap, 1, AT)
        self.assertEqual(both.queue_wake.call_args.args[1], ["primary", "secondary"])
        weekly = self.cycle({"codex": "weekly"})
        weekly.queue_unstarted_windows(snap, 1, AT)
        self.assertEqual(weekly.queue_wake.call_args.args[1], ["secondary"])
        started = {"allowed": True, "groups": {"codex": {"windows": {"primary": SHORT, "secondary": dict(WEEK, reset=AT + 99999, remaining=0.5)}}}}
        idle = self.cycle({"codex": "weekly"})
        idle.queue_unstarted_windows(started, 1, AT)
        idle.queue_wake.assert_not_called()  # only the 5h window is idle -> no wake in weekly-only mode


class PolicyPersistenceTests(unittest.TestCase):
    def test_policy_writes_modes_only_when_changed(self):
        executed = []

        class DB:
            def __init__(self, row):
                self.row = row

            def transaction(self):
                return mock.MagicMock()

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                executed.append((s, args))
                if s.startswith("SELECT * FROM accounts WHERE name=%s"):
                    return FakeCursor([dict(self.row)])
                return FakeCursor([])

        row = {"name": "a", "provider": "codex", "label": "", "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
               "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300, "targets": None,
               "window_modes": None, "last_snapshot": None}
        with mock.patch.object(dbmod, "lock", return_value=mock.MagicMock()):
            dbmod.policy(DB(row), "a", window_modes={})
            self.assertFalse(any("window_modes" in s for s, _ in executed))
            dbmod.policy(DB(row), "a", window_modes={"codex": "weekly", "x": "bogus"})
            writes = [a for s, a in executed if s.startswith("UPDATE accounts SET window_modes")]
            self.assertEqual(len(writes), 1)
            self.assertEqual(getattr(writes[0][0], "obj", writes[0][0]), {"codex": "weekly"})
            executed.clear()
            dbmod.policy(DB(dict(row, window_modes={"codex": "weekly"})), "a", window_modes={})
            writes = [a for s, a in executed if s.startswith("UPDATE accounts SET window_modes")]
            self.assertEqual(writes, [(None, "a")])

    def test_bulk_policy_applies_refresh_mode_to_dual_pools(self):
        snap_codex = {"groups": {"codex": {"windows": {"primary": SHORT, "secondary": WEEK}}}}
        snap_agy = {"groups": {"Gemini": {"windows": {"g": dict(SHORT, label="5h")}}}}
        rows = [{"name": "c1", "provider": "codex", "window_modes": None, "snap": snap_codex},
                {"name": "g1", "provider": "antigravity", "window_modes": None, "snap": snap_agy}]
        calls = []
        with mock.patch.object(console_pages, "_safe_rows", return_value=rows), \
                mock.patch.object(console_pages, "policy", side_effect=lambda db, name, **kw: calls.append((name, kw))):
            self.assertEqual(console_pages.apply_bulk_policy(object(), {"confirm": "on", "refresh_mode": "weekly"}), 1)
        self.assertEqual(calls, [("c1", {"window_modes": {"codex": "weekly"}})])
        with self.assertRaises(ValueError):
            console_pages.apply_bulk_policy(object(), {"confirm": "on", "refresh_mode": "keep"})


class PoolRenderingTests(unittest.TestCase):
    class DB:
        def __init__(self, account, snap):
            self.account, self.snap = account, snap

        def execute(self, sql, args=()):
            s = " ".join(sql.split())
            if s.startswith("SELECT * FROM accounts WHERE name=%s"):
                return FakeCursor([dict(self.account)])
            if s.startswith("SELECT data FROM snapshots WHERE id=%s"):
                return FakeCursor([{"data": self.snap}])
            if "FROM accounts a LEFT JOIN snapshots" in s:
                return FakeCursor([dict(self.account, snap=self.snap)])
            return FakeCursor([])

    class Devices:
        def current(self, name):
            return {}

    def setUp(self):
        token = set_context(ViewContext(conn={"kind": "ssh"}))
        self.addCleanup(reset_context, token)

    def account(self, provider, **extra):
        row = {"name": f"{provider}_aaaaaaaaaaaaaaaa", "provider": provider, "runner": profiles.RUNNER, "label": "", "enabled": True,
               "wake": True, "redeem": False, "smart_redeem": False, "poll_seconds": 600, "min_poll_seconds": 60,
               "accel_ratio": 0.25, "lead_seconds": 300, "targets": None, "identity": {}, "last_snapshot": 1,
               "last_seen": AT - 60, "due_at": AT + 300, "status": "ready", "error": None, "window_modes": None}
        row.update(extra)
        return row

    def test_codex_pool_card_with_mode_switch(self):
        snap = {"email": "a@example.com", "plan": "plus", "groups": {"codex": {"windows": {
            "primary": dict(SHORT, remaining=0.4, reset=AT + 3600), "secondary": dict(WEEK, remaining=0.8, reset=AT + 86400)}}},
            "cards": [], "card_count": 0}
        acct = self.account("codex", window_modes={"codex": "weekly"})
        html = console.account_page(self.DB(acct, snap), acct["name"], 0, "c" * 32, self.Devices())
        for text in ('class="pool-panel on"', 'name="op" value="pool"', "5h + 周限", 'name="value" value="weekly" class="active"',
                     "仅周限 · 跳过此窗口", "额度池、窗口与续订", "常用开关", "调度参数（高级）", "唤醒模型与请求（高级）",
                     'class="tip"', 'name="op" value="class"', "重置卡管理"):
            self.assertIn(text, html, text)
        self.assertNotIn("<script", html)
        overview = console._account_overview_card(dict(acct, snap=snap), "csrf", AT)
        self.assertIn("仅周限", overview)
        self.assertIn('class="card-link"', overview)
        self.assertIn('class="acct-card clickable"', overview)
        self.assertIn("精细控制", overview)
        self.assertIn('class="modal-dialog ctl-dialog', overview)
        self.assertNotIn('class="ac-quick"', overview)
        self.assertNotIn("已布防", overview)
        plain = console.account_page(self.DB(self.account("codex"), snap), acct["name"], 0, "c" * 32, self.Devices())
        self.assertIn('name="value" value="all" class="active"', plain)
        self.assertNotIn("跳过此窗口", plain)
        short_only = console.account_page(self.DB(self.account("codex", window_modes={"*": "short"}), snap), acct["name"], 0,
                                          "c" * 32, self.Devices())
        self.assertIn("仅 5 小时 · 跳过此窗口", short_only)

    def test_card_settings_toggle_click_target_and_quick_controls(self):
        snap = {"email": "a@example.com", "plan": "plus", "groups": {"codex": {"windows": {"primary": SHORT, "secondary": WEEK}}}}
        acct = dict(self.account("codex"), snap=snap)
        token = set_context(ViewContext(conn={"kind": "ssh"}, settings={"card_click": False, "card_quick_controls": False,
                                                                       "reset_format": "relative"}))
        try:
            html = console._account_overview_card(acct, "csrf", AT)
        finally:
            reset_context(token)
        self.assertNotIn("card-link", html)
        self.assertNotIn('action="/quick"', html)
        self.assertNotIn("ctl-dialog", html)

    def test_claude_pools_show_weekly_only_scoped_caps_and_off_state(self):
        usage = {"five_hour": {"utilization": 10, "resets_at": None}, "seven_day": {"utilization": 20, "resets_at": None},
                 "seven_day_opus": {"utilization": 50, "resets_at": None}}
        snap = claude.claude_snapshot(usage, {})
        acct = self.account("claude", wake=False)
        html = console.account_page(self.DB(acct, snap), acct["name"], 0, "c" * 32, self.Devices())
        self.assertIn("仅周限", html)  # Opus pool kind
        self.assertIn('class="pool-panel off"', html)  # scoped cap is off by default
        self.assertIn("总开关已关闭", html)
        self.assertIn("限额重置管理", html)


class QuickLogicTests(unittest.TestCase):
    GROUPS = {"codex": {"windows": {"p": SHORT, "s": WEEK}}, "Opus": {"windows": {"o": WEEK}}, "Fast": {"windows": {"f": SHORT}}}

    def test_set_window_class_switches_every_pool(self):
        t, m = bindings.set_window_class("antigravity", None, None, self.GROUPS, "short", False)
        self.assertEqual(t, {"codex": "", "Opus": ""})
        self.assertEqual(m, {"codex": "weekly"})
        self.assertEqual(bindings.class_state("antigravity", t, m, self.GROUPS, "short"), "off")
        self.assertEqual(bindings.class_state("antigravity", t, m, self.GROUPS, "long"), "on")
        t2, m2 = bindings.set_window_class("antigravity", t, m, self.GROUPS, "short", True)
        self.assertIsNone(t2)  # back to the automatic binding
        self.assertIsNone(m2)
        t3, m3 = bindings.set_window_class("antigravity", None, None, self.GROUPS, "long", False)
        self.assertEqual((t3, m3), ({"codex": "", "Fast": ""}, {"codex": "short"}))
        self.assertEqual(bindings.class_state("antigravity", {"codex": ""}, None, self.GROUPS, "short"), "partial")

    def test_set_pool_mode_model_and_clean_modes(self):
        t, m = bindings.set_pool("antigravity", None, None, self.GROUPS, "Opus", on=False)
        self.assertEqual(t, {"codex": "", "Fast": ""})
        t, m = bindings.set_pool("antigravity", t, m, self.GROUPS, "codex", mode="short")
        self.assertEqual(m, {"codex": "short"})
        t, m = bindings.set_pool("antigravity", t, m, self.GROUPS, "Opus", model="gemini-flash")
        self.assertEqual(t["Opus"], "gemini-flash")
        self.assertEqual(bindings.clean_modes({"*": "weekly", "codex": "weekly", "x": "all", "y": "bad"}), {"*": "weekly", "x": "all"})
        self.assertEqual(bindings.refresh_mode({"*": "weekly"}, "anything"), "weekly")
        both = {"p": SHORT, "s": WEEK}
        self.assertEqual(bindings.wake_signals({"g": "short"}, "g", both, ["p", "s", "redeemed"]), ["p", "redeemed"])


class SettingsDefaultsTests(unittest.TestCase):
    def test_parse_validate_and_new_account_overrides(self):
        from quota_refresh import settings as st
        form = {"bool_keys": "card_click,new_redeem", "timeline_hours": "48", "reset_format": "relative",
                "new_accel_ratio": "30%", "new_refresh_mode": "weekly", "new_poll_seconds": ""}
        parsed = st.parse_settings_form(form)
        self.assertEqual(parsed, {"timeline_hours": "48", "reset_format": "relative", "new_accel_ratio": "30%",
                                  "new_refresh_mode": "weekly", "card_click": False, "new_redeem": False})
        clean = {k: st._validate(k, v) for k, v in parsed.items()}
        self.assertEqual(clean["new_accel_ratio"], 0.3)
        with self.assertRaises(ValueError):
            st._validate("timeline_hours", 5)
        merged = dict(st.DEFAULTS, **clean)
        self.assertEqual(st.new_account_overrides(merged, "codex"),
                         {"accel_ratio": 0.3, "redeem": False, "window_modes": {"*": "weekly"}})
        self.assertEqual(st.new_account_overrides(st.DEFAULTS, "antigravity"), {})
        executed = []

        class DB:
            def execute(self, sql, args=()):
                executed.append((" ".join(sql.split()), args))

        self.assertFalse(dbmod.apply_new_account_defaults(DB(), "x", {}))
        self.assertTrue(dbmod.apply_new_account_defaults(DB(), "x", {"poll_seconds": 300, "wake": False}))
        self.assertEqual(executed, [("UPDATE accounts SET poll_seconds=%s, wake=%s WHERE name=%s AND last_snapshot IS NULL",
                                     (300, False, "x"))])


if __name__ == "__main__":
    unittest.main()
