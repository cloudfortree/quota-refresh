"""Tests for multi-method OAuth login, credential import/rollback, pricing selection, and config hygiene."""
import base64
import copy
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import contextmanager
from html.parser import HTMLParser
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

try:
    from tests.test_engine_and_providers import FakeCursor, FakeDB, LoginDB, _ensure_psycopg_stub
except ModuleNotFoundError:
    from test_engine_and_providers import FakeCursor, FakeDB, LoginDB, _ensure_psycopg_stub

_ensure_psycopg_stub()

from quota_refresh import auth, bindings, catalog, console, console_pages, device, login, pricing, profiles, providers  # noqa: E402
from quota_refresh.quota import IdentityChanged, LoginRequired, ProviderError  # noqa: E402

# Purely synthetic deployer OAuth client used by Google flows in this module (never a real credential).
SYNTHETIC_GOOGLE_ENV = {
    "QR_GOOGLE_CLIENT_ID": "synthetic-test-client.apps.example.invalid",
    "QR_GOOGLE_CLIENT_SECRET": "synthetic-test-client-secret-value",
}
_GOOGLE_ENV_PATCH = None


def setUpModule():
    global _GOOGLE_ENV_PATCH
    _GOOGLE_ENV_PATCH = mock.patch.dict(os.environ, SYNTHETIC_GOOGLE_ENV)
    _GOOGLE_ENV_PATCH.start()


def tearDownModule():
    if _GOOGLE_ENV_PATCH is not None:
        _GOOGLE_ENV_PATCH.stop()


def _fake_jwt(claims):
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{body}.sig"


class PricingAndBindingTests(unittest.TestCase):
    def test_auto_selection_picks_cheapest_non_retired_models_and_lowest_effort(self):
        today = datetime.date(2026, 11, 30)
        book = {
            "release": catalog.app_release(),
            "wanted": "stamp-1",
            "day": today,
            "checked_at": 1000,
            "errors": {"google_partner": "URLError"},
            "sources": {
                "openai": {
                    "stamp": "stamp-1",
                    "urls": [pricing.OPENAI],
                    "rates": {
                        "gpt-6-luna": {"standard": {"input": "0.10", "output": "0.50"}},
                        "gpt-6-2-astra": {"standard": {"input": "8.00", "output": "40.00"}},
                        "gpt-5-1-codex": {"standard": {"input": "1.25", "output": "10.00"}},
                        "gpt-5-1-codex-max": {"standard": {"input": "2.50", "output": "20.00"}},
                    },
                    "flags": {},
                },
                "google": {
                    "stamp": "stamp-1",
                    "urls": [pricing.GEMINI],
                    "rates": {
                        "gemini-4-hydrogen": {"standard": {"input": "1.50", "output": "7.50"}},
                        "gemini-4-neon": {"standard": {"input": "4.00", "output": "20.00"}},
                        "gemini-3-8-flash": {"standard": {"input": "0.15", "output": "0.60"}},
                    },
                    "flags": {},
                },
                "anthropic": {
                    "stamp": "stamp-1",
                    "urls": [pricing.CLAUDE],
                    "rates": {
                        "claude-sonnet-5-5": {"standard": {"input": "2", "output": "10"}},
                        "claude-opus-5-5": {"standard": {"input": "4", "output": "20"}},
                        "claude-sonnet-4-6": {"standard": {"input": "3", "output": "15"}},
                    },
                    "flags": {},
                },
                "antigravity": {
                    "stamp": "stamp-1",
                    "urls": [pricing.ANTIGRAVITY_STATUS],
                    "rates": {},
                    "flags": {
                        "gemini-3-8-flash": ["retiring"],
                        "gemini-4-argon": ["retired"],
                        "claude-sonnet-4-6": ["deprecated"],
                        "gpt-oss-120b": ["retired"],
                    },
                },
            },
        }
        codex_snap = {
            "groups": {"codex_pro": {"windows": {}, "model": None}},
            "models": [
                {"id": "gpt-6.2-astra", "name": "GPT-6.2 Astra", "hidden": False, "efforts": ["low", "high"], "tiers": []},
                {"id": "gpt-6-luna-2026-09-01", "name": "GPT-6 Luna", "hidden": False, "efforts": ["low", "medium"], "tiers": []},
                {"id": "unpriced-mystery", "name": "Mystery", "hidden": False, "efforts": ["low"], "tiers": []},
            ],
        }
        agy_snap = {
            "groups": {
                "Gemini Models": {
                    "windows": {},
                    "members": ["Gemini 3.8 Flash", "Gemini 4 Hydrogen", "Gemini 4 Neon"],
                },
                "Claude and GPT models": {
                    "windows": {},
                    "members": ["Claude Sonnet 4.6", "Claude Sonnet 5.5", "Claude Opus 5.5", "GPT-OSS-120b"],
                },
            },
            "models": [
                {"id": "gemini-3.8-flash-low", "name": "Gemini 3.8 Flash (Low)"},
                {"id": "gemini-4-hydrogen-medium", "name": "Gemini 4 Hydrogen (Medium)"},
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)"},
                {"id": "gemini-4-neon-low", "name": "Gemini 4 Neon (Low)"},
                {"id": "claude-sonnet-4-6-low", "name": "Claude Sonnet 4.6 (Low)"},
                {"id": "claude-sonnet-5-5-low", "name": "Claude Sonnet 5.5 (Low)"},
                {"id": "claude-opus-5-5-low", "name": "Claude Opus 5.5 (Low)"},
                {"id": "gpt-oss-120b", "name": "GPT-OSS-120b"},
            ],
        }
        retiring_only_snap = {
            "groups": {"Gemini Legacy": {"windows": {}, "members": ["Gemini 3.8 Flash"]}},
            "models": [{"id": "gemini-3.8-flash-low", "name": "Gemini 3.8 Flash (Low)"}],
        }
        book["catalog_hashes"] = [
            catalog.catalog_fingerprint(snap) for snap in (codex_snap, agy_snap, retiring_only_snap)
        ]
        with mock.patch("quota_refresh.catalog.datetime") as fake_dt:
            fake_dt.now.return_value = datetime.datetime(2026, 11, 30, 1, 0, tzinfo=datetime.timezone.utc)
            catalog.attach_prices("codex", codex_snap, book)
            catalog.attach_prices("antigravity", agy_snap, book)
            catalog.attach_prices("antigravity", retiring_only_snap, book)

        self.assertEqual(pricing.model_family("gpt-5.1-codex-max"), "gpt-5-1-codex-max")
        self.assertEqual(pricing.model_family("gemini-4-hydrogen-2026-09-01-low"), "gemini-4-hydrogen")
        codex_resolved = bindings.effective_targets("codex", None, codex_snap)
        self.assertEqual(codex_resolved["codex_pro"]["model"], "gpt-6-luna-2026-09-01")
        self.assertEqual(codex_resolved["codex_pro"]["effort"], "low")
        agy_resolved = bindings.effective_targets("antigravity", None, agy_snap)
        self.assertEqual(agy_resolved["Gemini Models"]["model"], "gemini-4-hydrogen-low")
        self.assertEqual(agy_resolved["Gemini Models"]["effort"], "low")
        self.assertEqual(agy_resolved["Claude and GPT models"]["model"], "claude-sonnet-5-5-low")
        self.assertEqual(agy_resolved["Claude and GPT models"]["effort"], "low")
        # Group containing only retiring/deprecated models still falls back to callable retiring model with UI advisory,
        # while a group containing only hard-retired models returns None.
        retiring_choice = bindings.effective_targets("antigravity", None, retiring_only_snap)["Gemini Legacy"]
        self.assertEqual(retiring_choice["model"], "gemini-3.8-flash-low")
        self.assertEqual(retiring_choice["advisory"]["code"], "only_retiring_available")
        retired_only_snap = {
            "groups": {"Gemini Dead": {"windows": {}, "members": ["Gemini 4 Argon"]}},
            "models": [{"id": "gemini-4-argon-low", "name": "Gemini 4 Argon (Low)", "flags": ["retired"]}],
        }
        self.assertIsNone(bindings.effective_targets("antigravity", None, retired_only_snap)["Gemini Dead"])
        # Calling attach_prices twice must keep catalog_fingerprint stable
        first_fp = codex_snap["catalog_hash"]
        with mock.patch("quota_refresh.catalog.datetime") as fake_dt:
            fake_dt.now.return_value = datetime.datetime(2026, 11, 30, 1, 0, tzinfo=datetime.timezone.utc)
            catalog.attach_prices("codex", codex_snap, book)
        self.assertEqual(codex_snap["catalog_hash"], first_fp)
        self.assertFalse(codex_snap["groups"]["codex_pro"]["catalog_pending"])

    def test_openai_deprecations_only_flag_affected_column_not_replacement(self):
        doc = """### Standard pricing data\n| Model | Input | Output |\n| --- | --- | --- |\n| gpt-6-luna | $0.10 | $0.50 |\n| gpt-5.5-old | $0.20 | $1.00 |\n"""
        status = """| Shutdown date | Affected model | Recommended replacement |\n| --- | --- | --- |\n| August 1, 2026 | `gpt-5.5-old` | Shutting down; migrate to `gpt-6-luna` |\n"""
        rates, flags = pricing.openai_rates(doc, status, datetime.date(2026, 11, 30))
        self.assertIn("gpt-6-luna", rates)
        self.assertEqual(flags.get("gpt-5-5-old"), ["retired"])
        self.assertNotIn("gpt-6-luna", flags)

    def test_gemini_rates_parses_html_tables_and_legacy_markdoc_and_catalog_callout(self):
        html_doc = """
## Gemini 4 Hydrogen {#gemini-4-hydrogen}

Standard

<table>
<thead><tr><th>Feature</th><th>Free Tier</th><th>Paid Tier, per 1M tokens in USD</th></tr></thead>
<tbody>
<tr><th>Input price</th><th>Free</th><th>$1.50</th></tr>
<tr><td>Output price (including thinking tokens)</td><td>Free</td><td>$7.50</td></tr>
</tbody>
</table>

Batch

<table>
<thead><tr><th>Feature</th><th>Free Tier</th><th>Paid Tier, per 1M tokens in USD</th></tr></thead>
<tbody>
<tr><th>Input price</th><th>Not available</th><th>$0.75</th></tr>
<tr><td>Output price</td><td>Not available</td><td>$3.75</td></tr>
</tbody>
</table>

## Gemini 4 Carbon {#gemini-4-carbon}

Standard

<table>
<thead><tr><th>Feature</th><th>Free Tier</th><th>Paid Tier, per 1M tokens in USD</th></tr></thead>
<tbody>
<tr><th>Input price</th><th>Not available</th><th>$4.00</th></tr>
<tr><td>Output price</td><td>Not available</td><td>$20.00</td></tr>
</tbody>
</table>

Contributor

> **Note:** Invite-only 50% off Standard.

<table>
<thead><tr><th>Feature</th><th>Free Tier</th><th>Paid Tier, per 1M tokens in USD*</th></tr></thead>
<tbody>
<tr><th>Input price</th><th>Not available</th><th>$2.00</th></tr>
<tr><td>Output price</td><td>Not available</td><td>$10.00</td></tr>
</tbody>
</table>
"""
        html_status = """
## Gemini 4 models {#gemini-4-models}

<table>
<thead><tr><th>Model</th><th>Release date</th><th>Shutdown date</th><th>Replacement</th></tr></thead>
<tbody>
<tr><td>`gemini-4-hydrogen`</td><td>November 12, 2026</td><td>No shutdown date announced</td><td></td></tr>
<tr><td>[`gemini-decision-2`](/docs/models/gemini-decision-2)</td><td>December 15, 2026</td><td>March 1, 2027</td><td></td></tr>
</tbody>
</table>

### Deprecated models {#gemini-4-deprecated-models}

<table>
<thead><tr><th>Model</th><th>Release date</th><th>Shutdown date</th><th>Replacement</th></tr></thead>
<tbody>
<tr><th>`gemini-4-argon`</th><th>October 13, 2026</th><th>December 15, 2026</th><th>`gemini-4-carbon`</th></tr>
</tbody>
</table>

### Preview models {#gemini-3-preview-models}

<table>
<thead><tr><th>Model</th><th>Release date</th><th>Shutdown date</th><th>Replacement</th></tr></thead>
<tbody>
<tr><td>`gemini-3.1-pro-preview` (`v1beta`)</td><td>June 1, 2026</td><td>No shutdown date announced</td><td></td></tr>
</tbody>
</table>
"""
        today = datetime.date(2026, 12, 17)
        rates, flags = pricing.gemini_rates(html_doc, html_status, today)
        self.assertEqual(rates["gemini-4-hydrogen"]["standard"], {"input": "1.50", "output": "7.50"})
        self.assertEqual(rates["gemini-4-hydrogen"]["batch"], {"input": "0.75", "output": "3.75"})
        self.assertEqual(rates["gemini-4-carbon"]["standard"], {"input": "4.00", "output": "20.00"})
        self.assertEqual(rates["gemini-4-carbon"]["contributor"], {"input": "2.00", "output": "10.00"})
        self.assertEqual(flags["gemini-4-argon"], ["retired"])
        self.assertEqual(flags["gemini-decision-2"], ["retiring"])
        self.assertEqual(flags["gemini-3-1-pro-preview"], ["preview"])
        self.assertNotIn("gemini-4-hydrogen", flags)

        # Legacy Markdoc format continues to parse cleanly too
        markdoc = """
## Gemini 4 Neon {% id="gemini-4-neon" %}
{% tab title="Standard" %}
{% table %}
* Feature
* Free Tier
* Paid Tier, per 1M tokens in USD
---
* Input price
* Free
* $3.00
---
* Output price (including thinking tokens)
* Free
* $15.00
{% /table %}
{% /tab %}
"""
        markdoc_status = """
### Deprecated models
{% table %}
* Model
* Release date
* Shutdown date
---
* `gemini-4-argon`
* October 13, 2026
* December 15, 2026
{% /table %}
"""
        m_rates, m_flags = pricing.gemini_rates(markdoc, markdoc_status, today)
        self.assertEqual(m_rates["gemini-4-neon"]["standard"], {"input": "3.00", "output": "15.00"})
        self.assertEqual(m_flags["gemini-4-argon"], ["retired"])

        # Catalog error banner surfaces prominently on dashboard and account detail
        class CatErrDB(LoginDB):
            def execute(self, sql, args=()):
                if "FROM price_catalogs" in sql:
                    return FakeCursor([{"runner": profiles.RUNNER, "errors": {"google": "ValueError"}}])
                return FakeCursor([])

        agy_row = {
            "name": "antigravity_demo", "provider": "antigravity", "runner": profiles.RUNNER,
            "enabled": True, "wake": True, "status": "ready",
            "snap": {"groups": {"Gemini Models": {"catalog_pending": True}}},
        }
        dash_warn = console._catalog_error_callout_html(CatErrDB({}), [agy_row])
        acct_warn = console._catalog_error_callout_html(CatErrDB({}), [agy_row], account=agy_row)
        self.assertIn("官方价表同步异常", dash_warn)
        self.assertIn("google", dash_warn)
        self.assertIn("Antigravity（1 个账号）", dash_warn)
        self.assertIn("自动选模暂缓中", acct_warn)
        self.assertIn("ValueError", acct_warn)

    def test_pool_models_filters_hidden_unavailable_and_groups_and_effort_bindings(self):
        codex_models = [
            {"id": "gpt-6.2-astra", "name": "GPT-6.2 Astra", "hidden": False, "efforts": ["low", "high"],
             "prices": {"standard": {"input": "8.00", "output": "40.00"}}, "price_source": pricing.OPENAI},
            {"id": "gpt-6-luna", "name": "GPT-6 Luna", "hidden": False, "efforts": ["none", "minimal", "low", "medium", "high"],
             "prices": {"standard": {"input": "0.10", "output": "0.50"}, "flex": {"input": "0.05", "output": "0.25"}},
             "tiers": ["flex"], "price_source": pricing.OPENAI},
            {"id": "gpt-hidden", "name": "Hidden", "hidden": True, "efforts": ["low"]},
            {"id": "gpt-old", "name": "Retired", "hidden": False, "flags": ["retired"], "efforts": ["low"]},
            {"id": "gpt-mystery", "name": "Mystery", "hidden": False, "efforts": ["low"]},
        ]
        codex_avail = bindings.pool_models("codex", codex_models, "codex", {"windows": {}, "model": None})
        self.assertEqual([m["id"] for m in codex_avail], ["gpt-6-luna", "gpt-6.2-astra", "gpt-mystery"])
        dedicated = bindings.pool_models("codex", codex_models, "codex_astra", {"windows": {}, "model": "gpt-6.2-astra"})
        self.assertEqual([m["id"] for m in dedicated], ["gpt-6.2-astra"])
        self.assertEqual([m["id"] for m in bindings.pool_models("codex", codex_models, None, None)],
                         ["gpt-6-luna", "gpt-6.2-astra", "gpt-mystery"])

        agy_models = [
            {"id": "gemini-4-hydrogen-medium", "name": "Gemini 4 Hydrogen (Medium)",
             "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI},
            {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)",
             "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI},
            {"id": "gemini-3.8-flash-low", "name": "Gemini 3.8 Flash (Low)", "flags": ["retiring"]},
            {"id": "claude-sonnet-5-5-low", "name": "Claude Sonnet 5.5 (Low)",
             "prices": {"standard": {"input": "2", "output": "10"}}, "price_source": pricing.CLAUDE},
        ]
        gem_group = {"windows": {}, "members": ["Gemini 3.8 Flash", "Gemini 4 Hydrogen"]}
        gem_avail = bindings.pool_models("antigravity", agy_models, "Gemini Models", gem_group)
        self.assertEqual([m["id"] for m in gem_avail], ["gemini-4-hydrogen-low", "gemini-4-hydrogen-medium"])
        # Exact Antigravity slug pin keeps -medium rather than collapsing to -low; family pin still resolves -low.
        exact_med = bindings.resolve_wake_model("antigravity", "gemini-4-hydrogen-medium", agy_models, "Gemini Models", gem_group)
        self.assertEqual((exact_med["model"], exact_med["effort"]), ("gemini-4-hydrogen-medium", "medium"))
        self.assertEqual(exact_med["api_price"]["input"], "1.50")
        fam_pin = bindings.resolve_wake_model("antigravity", "gemini-4-hydrogen", agy_models, "Gemini Models", gem_group)
        self.assertEqual((fam_pin["model"], fam_pin["effort"]), ("gemini-4-hydrogen-low", "low"))

        # Effort bindings normalize cleanly and resolve back to bare model + chosen effort.
        self.assertEqual(bindings.format_model_binding("codex", codex_models, "gpt-6.2-astra", "low"), "gpt-6.2-astra")
        self.assertEqual(bindings.format_model_binding("codex", codex_models, "gpt-6.2-astra", "high"), "gpt-6.2-astra@high")
        self.assertEqual(bindings.format_model_binding("codex", codex_models, "gpt-6-luna", "low"), "gpt-6-luna@low")
        self.assertEqual(bindings.format_model_binding("codex", codex_models, "gpt-6-luna", "none"), "gpt-6-luna")
        self.assertEqual(bindings.format_model_binding("codex", codex_models, "gpt-6.2-astra", "xhigh"), "gpt-6.2-astra")
        self.assertEqual(bindings.split_model_binding("user@example.com:slug"), ("user@example.com:slug", ""))
        sel_med = bindings.resolve_wake_model("codex", "gpt-6-luna@medium", codex_models, "codex", {"windows": {}})
        self.assertEqual((sel_med["model"], sel_med["effort"], sel_med["api_price"]["input"]), ("gpt-6-luna", "medium", "0.10"))

    def test_console_model_dropdowns_efforts_fallback_and_wake_compatibility(self):
        from quota_refresh import engine
        from quota_refresh.console_ui import ViewContext, reset_context, set_context

        codex_snap = {
            "email": "u@example.com",
            "plan": "plus",
            "allowed": True,
            "groups": {
                "codex": {
                    "windows": {"primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False}},
                    "blocked": False,
                    "model": None,
                },
                "codex_spark": {
                    "windows": {"primary": {"label": "300 min", "minutes": 300, "remaining": 0.5, "unit": "fraction", "reset": 9999999999, "disabled": False}},
                    "blocked": False,
                    "model": "gpt-6.2-astra",
                },
            },
            "models": [
                {
                    "id": "gpt-6.2-astra", "name": "GPT-6.2 Astra", "hidden": False,
                    "efforts": ["low", "high"], "tiers": [],
                    "prices": {"standard": {"input": "8.00", "output": "40.00"}},
                    "price_source": pricing.OPENAI,
                },
                {
                    "id": "gpt-6-luna", "name": "GPT-6 Luna", "hidden": False,
                    "efforts": ["minimal", "low", "medium", "high"], "tiers": ["flex"],
                    "prices": {"standard": {"input": "0.10", "output": "0.50"}, "flex": {"input": "0.05", "output": "0.25"}},
                    "price_source": pricing.OPENAI,
                },
                {"id": "gpt-hidden", "name": "Hidden", "hidden": True, "efforts": ["low"]},
                {"id": "gpt-retired", "name": "Retired", "hidden": False, "flags": ["retired"], "efforts": ["low"]},
                {"id": "unpriced-mystery", "name": "Mystery", "hidden": False, "efforts": ["low"]},
            ],
            "cards": [],
            "card_count": 0,
        }
        agy_snap = {
            "email": "agy@example.com",
            "plan": "g1-pro-tier",
            "groups": {
                "Gemini Models": {
                    "windows": {"g5": {"label": "5h", "remaining": 0.9, "unit": "fraction", "reset": 9999999999}},
                    "members": ["Gemini 3.8 Flash", "Gemini 4 Hydrogen", "Gemini 4 Neon"],
                },
                "Claude and GPT models": {
                    "windows": {"c5": {"label": "5h", "remaining": 0.8, "unit": "fraction", "reset": 9999999999}},
                    "members": ["Claude Sonnet 4.6", "Claude Sonnet 5.5"],
                },
            },
            "models": [
                {"id": "gemini-3.8-flash-low", "name": "Gemini 3.8 Flash (Low)", "flags": ["retiring"],
                 "prices": {"standard": {"input": "0.15", "output": "0.60"}}, "price_source": pricing.GEMINI},
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)",
                 "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI},
                {"id": "gemini-4-hydrogen-medium", "name": "Gemini 4 Hydrogen (Medium)",
                 "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI},
                {"id": "claude-sonnet-4-6-low", "name": "Claude Sonnet 4.6 (Low)", "flags": ["deprecated"],
                 "prices": {"standard": {"input": "3", "output": "15"}}, "price_source": pricing.CLAUDE},
                {"id": "claude-sonnet-5-5-low", "name": "Claude Sonnet 5.5 (Low)",
                 "prices": {"standard": {"input": "2", "output": "10"}}, "price_source": pricing.CLAUDE},
            ],
        }

        class DropdownDB(FakeDB):
            def __init__(self, account, snap):
                super().__init__(account)
                self.snap = snap

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s in ("SELECT * FROM snapshots WHERE id=%s", "SELECT data FROM snapshots WHERE id=%s"):
                    return FakeCursor([{"data": self.snap}])
                if "FROM accounts a LEFT JOIN snapshots" in s:
                    return FakeCursor([dict(self.account, snap=self.snap)])
                if s.startswith("SELECT * FROM actions WHERE account=%s ORDER BY"):
                    return FakeCursor([])
                return super().execute(sql, args)

        token_ctx = set_context(ViewContext(conn={"kind": "ssh"}))
        self.addCleanup(reset_context, token_ctx)

        codex_acct = {
            "name": "codex_dd", "provider": "codex", "runner": profiles.RUNNER, "label": "", "enabled": True,
            "wake": True, "redeem": False, "smart_redeem": False, "poll_seconds": 600, "min_poll_seconds": 60,
            "accel_ratio": 0.25, "lead_seconds": 300, "targets": None, "identity": {}, "last_snapshot": 1,
            "last_seen": 1000, "due_at": 1600, "status": "ready", "error": None, "window_modes": None,
        }
        cdb = DropdownDB(codex_acct, codex_snap)
        html_codex = console.account_page(cdb, "codex_dd", 0, "c" * 32, device.DeviceLogins())
        self.assertNotIn("<datalist", html_codex)
        self.assertNotIn("<script", html_codex)
        self.assertIn("自动（组内最低成本 · 当前：gpt-6-luna $0.05/$0.25）", html_codex)
        self.assertIn("gpt-6-luna · $0.10/$0.50", html_codex)
        self.assertIn("gpt-6.2-astra · $8.00/$40.00", html_codex)
        self.assertIn("unpriced-mystery", html_codex)
        self.assertNotIn("gpt-hidden", html_codex)
        self.assertNotIn("gpt-retired", html_codex)
        # Verify Codex dedicated model pool (`codex_spark`) only includes its own model and efforts.
        codex_panels = [p.split("</details>", 1)[0] for p in html_codex.split('class="pool-panel ')[1:]]
        spark_panel = next(p for p in codex_panels if ">codex_spark<" in p)
        self.assertIn("gpt-6.2-astra", spark_panel)
        self.assertNotIn("gpt-6-luna", spark_panel)
        self.assertNotIn("medium", spark_panel)
        self.assertIn('<select name="effort"', html_codex)
        self.assertIn('<option value="low" selected>low</option>', html_codex)
        self.assertIn('<select name="extra_model"', html_codex)
        self.assertIn('<select name="extra_effort"', html_codex)
        self.assertIn("flex $0.05/$0.25", html_codex)
        self.assertIn(pricing.OPENAI, html_codex)

        # Save gpt-6-luna + medium effort through /quick and verify round-trip rendering and Engine wake compatibility.
        console._quick(cdb, "codex_dd", {"op": "model", "key": "codex", "value": "gpt-6-luna", "effort": "medium"})
        self.assertEqual(cdb.account["targets"], {"codex": "gpt-6-luna@medium", "codex_spark": ""})
        html_pinned = console.account_page(cdb, "codex_dd", 0, "c" * 32, device.DeviceLogins())
        self.assertIn('<option value="gpt-6-luna" selected', html_pinned)
        self.assertIn('<option value="medium" selected>medium</option>', html_pinned)
        self.assertIn("实际使用 <b>gpt-6-luna</b> · 推理等级 medium", html_pinned)

        # Verify Cycle.wake_one passes bare model + medium effort from targets.
        cdb.actions[1] = {
            "id": 1, "account": "codex_dd", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "ev1", "request_id": str(uuid.uuid4()), "state": "pending", "due_at": 1000,
            "created_at": 900, "attempts": 0, "attempted_at": None, "outcome": None,
            "context": {"required": ["primary"]}, "evidence": {},
        }
        woken = []
        cyc = engine.Cycle.__new__(engine.Cycle)
        cyc.db, cyc.name, cyc.gen = cdb, "codex_dd", "g1"
        cyc.a = dict(cdb.account, last_seen=1000)
        cyc.snap = codex_snap
        cyc.targets = bindings.target_groups("codex", cdb.account["targets"], codex_snap["groups"])
        cyc.clock = lambda: 1000
        cyc.client = mock.Mock()
        cyc.client.wake.side_effect = lambda m, eff, tier: woken.append((m, eff, tier)) or "sent"
        cyc.read = lambda reason: None
        cyc.wake_one()
        self.assertEqual(woken, [("gpt-6-luna", "medium", "default")])
        self.assertEqual((cdb.actions[1]["context"]["model"], cdb.actions[1]["context"]["effort"]), ("gpt-6-luna", "medium"))

        # Selecting auto restores targets to None.
        console._quick(cdb, "codex_dd", {"op": "model", "key": "codex", "value": "", "effort": "high"})
        self.assertIsNone(cdb.account["targets"])

        # Fallback option preserves pinned missing/retired model + effort without silent loss.
        cdb.account["targets"] = {"codex": "legacy-missing-slug@high", "codex_spark": ""}
        html_fallback = console.account_page(cdb, "codex_dd", 0, "c" * 32, device.DeviceLogins())
        self.assertIn('<option value="legacy-missing-slug" selected', html_fallback)
        self.assertIn("已固定：legacy-missing-slug（当前列表暂无）", html_fallback)
        self.assertIn('<option value="high" selected>high</option>', html_fallback)
        with self.assertRaisesRegex(ValueError, "推理等级"):
            console._quick(cdb, "codex_dd", {"op": "model", "key": "codex", "value": "gpt-6-luna", "effort": "bogus"})

        # /policy extra_group + extra_model + extra_effort saves via HTTP server.
        backend = auth.FullAuthBackend(0)
        sess_tok, csrf_tok = backend.session_store.create_session("fixture", "operator")
        srv, _ = console.build_http_server(0, auth_backend=backend)
        port = srv.server_address[1]
        thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thr.start()
        self.addCleanup(thr.join, 3)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with mock.patch.object(console, "connect", return_value=cdb):
            conn = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                conn.request(
                    "POST",
                    "/policy",
                    urlencode({
                        "csrf": csrf_tok, "name": "codex_dd", "poll": "600", "min_poll": "60",
                        "accel_ratio": "0.25", "lead": "300", "binding_mode": "custom",
                        "extra_group": "codex_extra", "extra_model": "gpt-6-luna", "extra_effort": "high",
                    }),
                    headers={"Cookie": f"qr_full_0={sess_tok}", "Origin": f"http://127.0.0.1:{port}"},
                )
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 303)
            finally:
                conn.close()
        self.assertEqual(cdb.account["targets"]["codex_extra"], "gpt-6-luna@high")

        # Antigravity per-pool filtering & exact effort slug selection.
        agy_acct = dict(codex_acct, name="agy_dd", provider="antigravity", targets=None)
        adb = DropdownDB(agy_acct, agy_snap)
        html_agy = console.account_page(adb, "agy_dd", 0, "c" * 32, device.DeviceLogins())
        self.assertIn("gemini-4-hydrogen-low · $1.50/$7.50", html_agy)
        self.assertIn("gemini-4-hydrogen-medium · $1.50/$7.50", html_agy)
        self.assertIn("claude-sonnet-5-5-low · $2/$10", html_agy)
        self.assertNotIn("gemini-3.8-flash-low", html_agy)
        self.assertNotIn("claude-sonnet-4-6-low", html_agy)
        self.assertNotIn('name="effort"', html_agy)
        # Verify group scoping between the two Antigravity panels.
        panel_parts = [p.split("</details>", 1)[0] for p in html_agy.split('class="pool-panel ')[1:]]
        claude_panel = next(p for p in panel_parts if ">Claude and GPT models<" in p)
        gemini_panel = next(p for p in panel_parts if ">Gemini Models<" in p)
        self.assertIn("claude-sonnet-5-5-low", claude_panel)
        self.assertNotIn("gemini-4-hydrogen-low", claude_panel)
        self.assertIn("gemini-4-hydrogen-low", gemini_panel)
        self.assertNotIn("claude-sonnet-5-5-low", gemini_panel)
        console._quick(adb, "agy_dd", {"op": "model", "key": "Gemini Models", "value": "gemini-4-hydrogen-medium"})
        html_agy_pinned = console.account_page(adb, "agy_dd", 0, "c" * 32, device.DeviceLogins())
        self.assertIn("实际使用 <b>gemini-4-hydrogen-medium</b> · 推理等级 medium", html_agy_pinned)

    def test_openrouter_json_parser_html_hardening_and_split_status_resilience(self):
        today = datetime.date(2026, 12, 17)
        payload = json.dumps({
            "data": [
                {"id": "openai/gpt-6-luna", "pricing": {"prompt": "0.0000001", "completion": "0.0000005"}},
                {"id": "openai/gpt-6-luna:batch", "pricing": {"prompt": "0.00000005", "completion": "0.00000025"}},
                {"id": "openai/gpt-6-luna:free", "pricing": {"prompt": "0", "completion": "0"}},
                {"id": "google/gemini-4-hydrogen", "pricing": {"prompt": "0.0000015", "completion": "0.0000075"}},
                {"id": "google/gemini-3.8-flash", "pricing": {"prompt": "0.00000015", "completion": "0.0000006"},
                 "expiration_date": "2027-02-01"},
                {"id": "google/gemini-4-argon", "pricing": {"prompt": "0.000001", "completion": "0.000005"},
                 "expiration_date": "2026-12-15"},
                {"id": "anthropic/claude-sonnet-5.5", "pricing": {"prompt": "0.000002", "completion": "0.00001"}},
                {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}},
            ]
        })
        brands = pricing.openrouter_rates(payload, today)
        self.assertEqual(brands["openai"]["rates"]["gpt-6-luna"]["standard"], {"input": "0.10", "output": "0.50"})
        self.assertEqual(brands["openai"]["rates"]["gpt-6-luna"]["batch"], {"input": "0.05", "output": "0.25"})
        self.assertEqual(brands["google"]["rates"]["gemini-4-hydrogen"]["standard"], {"input": "1.50", "output": "7.50"})
        self.assertEqual(brands["google"]["flags"]["gemini-3-8-flash"], ["retiring"])
        self.assertEqual(brands["google"]["flags"]["gemini-4-argon"], ["retired"])
        self.assertEqual(brands["anthropic"]["rates"]["claude-sonnet-5-5"]["standard"], {"input": "2", "output": "10"})

        # OpenAI and Claude parsers also tolerate HTML tables and markdown links
        oa_html = (
            "## Standard\n"
            "<table><tr><th>Model</th><th>Input</th><th>Output</th></tr>"
            "<tr><td>`gpt-6-luna`</td><td>$0.10</td><td>$0.50</td></tr></table>\n"
        )
        oa_status_html = (
            "<table><tr><th>Shutdown date</th><th>Affected model</th><th>Replacement</th></tr>"
            "<tr><td>January 10, 2027</td><td>`gpt-5.5-old`</td><td>`gpt-6-luna`</td></tr></table>"
        )
        oa_rates, oa_flags = pricing.openai_rates(oa_html, oa_status_html, today)
        self.assertEqual(oa_rates["gpt-6-luna"]["standard"], {"input": "0.10", "output": "0.50"})
        self.assertEqual(oa_flags["gpt-5-5-old"], ["retiring"])

        cl_html = (
            "<table><tr><th>Model</th><th>Base input tokens</th><th>Output tokens</th></tr>"
            "<tr><td>[Claude Sonnet 5.5](/docs)</td><td>$2</td><td>$10</td></tr></table>"
        )
        cl_status_html = (
            "<table><tr><th>Model</th><th>Current state</th></tr>"
            "<tr><td>`claude-opus-4-1`</td><td>Retired</td></tr></table>"
        )
        cl_rates, cl_flags = pricing.claude_rates(cl_html, cl_status_html, today)
        self.assertEqual(cl_rates["claude-sonnet-5-5"]["standard"], {"input": "2", "output": "10"})
        self.assertEqual(cl_flags["claude-opus-4-1"], ["retired"])

        # Split pricing/status fetch keeps valid pricing rates even if only deprecations.md fails
        def fake_get(url, **_kw):
            if url == pricing.OPENAI:
                return oa_html
            raise RuntimeError("deprecations layout changed")

        with mock.patch.object(pricing, "get_document", side_effect=fake_get):
            res = pricing.fetch_source("openai", today=today)
        self.assertEqual(res["rates"]["gpt-6-luna"]["standard"], {"input": "0.10", "output": "0.50"})
        self.assertEqual(res["status_error"], "RuntimeError")

    def test_catalog_pool_isolation_stale_retention_and_openrouter_fallback(self):
        today = datetime.date(2026, 12, 17)
        snap = {
            "groups": {
                "Gemini Models": {
                    "windows": {},
                    "members": ["Gemini 4 Hydrogen", "Gemini 4 Lite"],
                },
                "Claude and GPT models": {
                    "windows": {},
                    "members": ["Claude Sonnet 5.5", "Claude Opus 5.5"],
                },
            },
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)"},
                {"id": "gemini-4-lite-low", "name": "Gemini 4 Lite (Low)"},
                {"id": "claude-sonnet-5-5-low", "name": "Claude Sonnet 5.5 (Low)"},
                {"id": "claude-opus-5-5-low", "name": "Claude Opus 5.5 (Low)"},
            ],
        }
        # Google failed today (only yesterday's stale cache exists for hydrogen + OpenRouter JSON covers new lite),
        # while Anthropic and Antigravity are completely fresh today.
        book = {
            "release": catalog.app_release(),
            "wanted": "stamp-today",
            "day": today,
            "checked_at": 2000,
            "catalog_hashes": [catalog.catalog_fingerprint(snap)],
            "errors": {"google": "ValueError"},
            "sources": {
                "google": {
                    "stamp": "stamp-yesterday",
                    "urls": [pricing.GEMINI],
                    "rates": {"gemini-4-hydrogen": {"standard": {"input": "1.50", "output": "7.50"}}},
                    "flags": {},
                },
                "anthropic": {
                    "stamp": "stamp-today",
                    "urls": [pricing.CLAUDE],
                    "rates": {
                        "claude-sonnet-5-5": {"standard": {"input": "2", "output": "10"}},
                        "claude-opus-5-5": {"standard": {"input": "4", "output": "20"}},
                    },
                    "flags": {},
                },
                "antigravity": {
                    "stamp": "stamp-today",
                    "urls": [pricing.ANTIGRAVITY_STATUS],
                    "rates": {},
                    "flags": {},
                },
                "openrouter": {
                    "stamp": "stamp-today",
                    "urls": [pricing.OPENROUTER],
                    "brands": {
                        "google": {
                            "urls": [pricing.OPENROUTER],
                            "rates": {
                                "gemini-4-hydrogen": {"standard": {"input": "1.50", "output": "7.50"}},
                                "gemini-4-lite": {"standard": {"input": "0.30", "output": "1.20"}},
                            },
                            "flags": {},
                        },
                    },
                },
            },
        }
        with mock.patch("quota_refresh.catalog.datetime") as fake_dt:
            fake_dt.now.return_value = datetime.datetime(2026, 12, 17, 6, 0, tzinfo=datetime.timezone.utc)
            catalog.attach_prices("antigravity", snap, book)

        # Per-pool isolation: Claude pool is unaffected by google error!
        self.assertFalse(snap["groups"]["Claude and GPT models"]["catalog_pending"])
        self.assertEqual(snap["groups"]["Claude and GPT models"]["catalog_status"], "fresh")
        self.assertNotIn("catalog_errors", snap["groups"]["Claude and GPT models"])

        # OpenRouter public JSON API is PRIMARY: even when google doc fails, Gemini pool is served cleanly via api_primary!
        self.assertFalse(snap["groups"]["Gemini Models"]["catalog_pending"])
        self.assertEqual(snap["groups"]["Gemini Models"]["catalog_status"], "api_primary")
        self.assertEqual(snap["groups"]["Gemini Models"]["catalog_errors"], {"google": "ValueError"})
        by_id = {m["id"]: m for m in snap["models"]}
        self.assertEqual(by_id["gemini-4-hydrogen-low"]["price_origin"], "openrouter_api")
        self.assertEqual(by_id["gemini-4-lite-low"]["price_origin"], "openrouter_api")
        self.assertEqual(by_id["gemini-4-lite-low"]["prices"]["standard"], {"input": "0.30", "output": "1.20"})

        # When OpenRouter ALSO fails, Gemini pool gracefully falls back to stale_cache and flags catalog_pending=True.
        snap_stale = copy.deepcopy({
            "groups": {
                "Gemini Models": {"windows": {}, "members": ["gemini-4-hydrogen-low", "gemini-4-lite-low"]},
            },
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)"},
                {"id": "gemini-4-lite-low", "name": "Gemini 4 Lite (Low)"},
            ],
        })
        book_no_or = copy.deepcopy(book)
        book_no_or["errors"]["openrouter"] = "URLError"
        book_no_or["sources"]["openrouter"]["stamp"] = "stamp-yesterday"
        with mock.patch("quota_refresh.catalog.datetime") as fake_dt:
            fake_dt.now.return_value = datetime.datetime(2026, 12, 17, 6, 0, tzinfo=datetime.timezone.utc)
            catalog.attach_prices("antigravity", snap_stale, book_no_or)
        self.assertTrue(snap_stale["groups"]["Gemini Models"]["catalog_pending"])
        self.assertEqual(snap_stale["groups"]["Gemini Models"]["catalog_status"], "stale")
        by_id_stale = {m["id"]: m for m in snap_stale["models"]}
        self.assertEqual(by_id_stale["gemini-4-hydrogen-low"]["price_origin"], "stale_cache")

        # sync_prices fetches OpenRouter primary first AND respects price_doc_sync_hours for supplementary official docs!
        class SyncDB:
            def __init__(self, existing=None):
                self.saved = existing

            def transaction(self):
                return contextmanager(lambda: (yield))()

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "COALESCE(MAX(last_snapshot)" in s:
                    return FakeCursor([{"m": 1, "c": 1}])
                if "pg_try_advisory_lock" in s:
                    return FakeCursor([{"ok": True}])
                if "pg_advisory_unlock" in s:
                    return FakeCursor([])
                if "SELECT DISTINCT s.data->>'catalog_hash'" in s:
                    return FakeCursor([{"h": "fp-1"}])
                if "SELECT * FROM price_catalogs WHERE runner=%s" in s:
                    return FakeCursor([self.saved] if self.saved else [])
                if "FROM console_settings" in s:
                    return FakeCursor([{"key": "price_doc_sync_hours", "value": 24}])
                if s.startswith("INSERT INTO price_catalogs"):
                    self.saved = {
                        "runner": args[0], "release": args[1], "wanted": args[2], "day": args[3],
                        "checked_at": args[4], "retry_at": args[5],
                        "catalog_hashes": getattr(args[6], "obj", args[6]),
                        "sources": getattr(args[7], "obj", args[7]),
                        "errors": getattr(args[8], "obj", args[8]),
                    }
                    return FakeCursor([])
                return FakeCursor([])

        sdb = SyncDB()
        fetched = []

        def fake_fetch(name, _today=None):
            fetched.append(name)
            if name == "google":
                raise ValueError("doc layout changed")
            if name == "openrouter":
                return {"brands": {"google": {"rates": {"gemini-4-hydrogen": {"standard": {"input": "1.50", "output": "7.50"}}}, "flags": {}, "urls": [pricing.OPENROUTER]}}, "urls": [pricing.OPENROUTER]}
            return {"rates": {"m1": {"standard": {"input": "1", "output": "2"}}} if name != "antigravity" else {}, "flags": {}, "urls": ["https://example.test"]}

        catalog._SYNC_MEMO.clear()
        with mock.patch.object(catalog, "fetch_source", side_effect=fake_fetch):
            catalog.sync_prices(sdb, "test-runner", {"agy": "1.0"})
        self.assertEqual(fetched[0], "openrouter")
        self.assertEqual(sdb.saved["errors"], {"google": "ValueError"})

        # Periodic doc check: on a subsequent sync within backoff (e.g. client version bump),
        # OpenRouter refreshes while errored 'google' respects persisted DB backoff (not retried immediately).
        fetched.clear()
        catalog._SYNC_MEMO.clear()
        with mock.patch.object(catalog, "fetch_source", side_effect=fake_fetch):
            catalog.sync_prices(sdb, "test-runner", {"agy": "1.1"})
        self.assertIn("openrouter", fetched)
        self.assertNotIn("google", fetched)
        self.assertIn("google", sdb.saved["errors"])
        self.assertNotIn("openai", fetched)
        self.assertNotIn("anthropic", fetched)
        self.assertNotIn("antigravity", fetched)
        self.assertIn("openrouter", sdb.saved["sources"])

    def test_decoupled_sticky_wake_selection_and_ui_advisories(self):
        from quota_refresh.console_ui import ViewContext, reset_context, set_context

        # 1. Fresh catalog with strictly cheaper healthy model -> auto-switches directly
        snap_cheaper = {
            "groups": {"Gemini Models": {"windows": {}, "members": ["Gemini 4 Neon", "Gemini 4 Hydrogen"], "catalog_pending": False, "catalog_status": "fresh"}},
            "models": [
                {"id": "gemini-4-neon-low", "name": "Gemini 4 Neon (Low)", "prices": {"standard": {"input": "3.00", "output": "15.00"}}, "price_source": pricing.GEMINI, "price_origin": "official"},
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)", "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI, "price_origin": "official"},
            ],
        }
        prior_neon = {"model": "gemini-4-neon-low", "effort": "low", "service_tier": "default", "api_price": {"input": "3.00", "output": "15.00", "tier": "standard"}}
        sel_up = bindings.resolve_wake_model("antigravity", "", snap_cheaper["models"], "Gemini Models", snap_cheaper["groups"]["Gemini Models"], prior=prior_neon)
        self.assertEqual(sel_up["model"], "gemini-4-hydrogen-low")
        self.assertEqual(sel_up["decision"], "auto_cheaper")
        self.assertNotIn("advisory", sel_up)

        # 2. Catalog failed/degraded -> keep old model + advisory (even if OpenRouter suggests another)
        snap_degraded = {
            "groups": {"Gemini Models": {"windows": {}, "members": ["Gemini 4 Hydrogen", "Gemini 4 Lite"], "catalog_pending": True, "catalog_status": "fallback_json", "catalog_errors": {"google": "ValueError"}}},
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)", "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI, "price_origin": "stale_cache"},
                {"id": "gemini-4-lite-low", "name": "Gemini 4 Lite (Low)", "prices": {"standard": {"input": "0.30", "output": "1.20"}}, "price_source": pricing.OPENROUTER, "price_origin": "openrouter_fallback"},
            ],
        }
        prior_h = {"model": "gemini-4-hydrogen-low", "effort": "low", "service_tier": "default", "api_price": {"input": "1.50", "output": "7.50", "tier": "standard"}}
        sel_deg = bindings.resolve_wake_model("antigravity", "", snap_degraded["models"], "Gemini Models", snap_degraded["groups"]["Gemini Models"], prior=prior_h)
        self.assertEqual(sel_deg["model"], "gemini-4-hydrogen-low")
        self.assertEqual(sel_deg["advisory"]["code"], "catalog_degraded_sticky")

        # 3. Prior enters retiring while alternative is MORE expensive -> keep old model + warn UI
        snap_retiring = {
            "groups": {"Gemini Models": {"windows": {}, "members": ["Gemini 4 Hydrogen", "Gemini 4 Neon"], "catalog_pending": False, "catalog_status": "fresh"}},
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)", "flags": ["retiring"], "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI, "price_origin": "official"},
                {"id": "gemini-4-neon-low", "name": "Gemini 4 Neon (Low)", "prices": {"standard": {"input": "3.00", "output": "15.00"}}, "price_source": pricing.GEMINI, "price_origin": "official"},
            ],
        }
        sel_ret = bindings.resolve_wake_model("antigravity", "", snap_retiring["models"], "Gemini Models", snap_retiring["groups"]["Gemini Models"], prior=prior_h)
        self.assertEqual(sel_ret["model"], "gemini-4-hydrogen-low")
        self.assertEqual(sel_ret["advisory"]["code"], "prior_retiring")
        self.assertEqual(sel_ret["advisory"]["suggested"]["model"], "gemini-4-neon-low")

        # 4. Prior enters retiring while a STRICTLY CHEAPER healthy model exists -> switch directly!
        snap_retiring_cheaper = {
            "groups": {"Gemini Models": {"windows": {}, "members": ["Gemini 4 Hydrogen", "Gemini 4 Lite"], "catalog_pending": False, "catalog_status": "fresh"}},
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)", "flags": ["retiring"], "prices": {"standard": {"input": "1.50", "output": "7.50"}}, "price_source": pricing.GEMINI, "price_origin": "official"},
                {"id": "gemini-4-lite-low", "name": "Gemini 4 Lite (Low)", "prices": {"standard": {"input": "0.30", "output": "1.20"}}, "price_source": pricing.GEMINI, "price_origin": "official"},
            ],
        }
        sel_ret_sw = bindings.resolve_wake_model("antigravity", "", snap_retiring_cheaper["models"], "Gemini Models", snap_retiring_cheaper["groups"]["Gemini Models"], prior=prior_h)
        self.assertEqual(sel_ret_sw["model"], "gemini-4-lite-low")
        self.assertEqual(sel_ret_sw["decision"], "auto_cheaper")

        # 5. Prior missing price while expensive model is priced -> keep old model + warn UI
        snap_unpriced_prior = {
            "groups": {"codex": {"windows": {}, "catalog_pending": False, "catalog_status": "fresh"}},
            "models": [
                {"id": "gpt-6-luna", "name": "GPT-6 Luna", "efforts": ["low"]},
                {"id": "gpt-6.2-astra", "name": "GPT-6.2 Astra", "efforts": ["low"], "prices": {"standard": {"input": "8.00", "output": "40.00"}}, "price_origin": "official"},
            ],
        }
        prior_luna = {"model": "gpt-6-luna", "effort": "low", "service_tier": "default", "api_price": {"input": "0.10", "output": "0.50", "tier": "standard"}}
        sel_unp = bindings.resolve_wake_model("codex", "", snap_unpriced_prior["models"], "codex", snap_unpriced_prior["groups"]["codex"], prior=prior_luna)
        self.assertEqual(sel_unp["model"], "gpt-6-luna")
        self.assertEqual(sel_unp["advisory"]["code"], "prior_unpriced")

        # 6. Prior actually retired (past shutdown date) -> auto-failover to healthy model + warn UI
        snap_dead_prior = {
            "groups": {"Gemini Models": {"windows": {}, "members": ["Gemini 4 Hydrogen", "Gemini 4 Neon"], "catalog_pending": False, "catalog_status": "fresh"}},
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)", "flags": ["retired"], "prices": {"standard": {"input": "1.50", "output": "7.50"}}},
                {"id": "gemini-4-neon-low", "name": "Gemini 4 Neon (Low)", "prices": {"standard": {"input": "3.00", "output": "15.00"}}, "price_origin": "official"},
            ],
        }
        sel_dead = bindings.resolve_wake_model("antigravity", "", snap_dead_prior["models"], "Gemini Models", snap_dead_prior["groups"]["Gemini Models"], prior=prior_h)
        self.assertEqual(sel_dead["model"], "gemini-4-neon-low")
        self.assertEqual(sel_dead["advisory"]["code"], "switched_after_prior_unavailable")

        # 7. Console UI renders prominent advisories on dashboard, overview card, and account detail (zero <script>)
        class AdvDB(FakeDB):
            def __init__(self, account, snap):
                super().__init__(account)
                self.snap = snap

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM price_catalogs" in s:
                    return FakeCursor([])
                if s in ("SELECT * FROM snapshots WHERE id=%s", "SELECT data FROM snapshots WHERE id=%s"):
                    return FakeCursor([{"data": self.snap}])
                if "FROM accounts a LEFT JOIN snapshots" in s:
                    return FakeCursor([dict(self.account, snap=self.snap)])
                if s.startswith("SELECT * FROM actions WHERE account=%s ORDER BY"):
                    return FakeCursor([])
                return super().execute(sql, args)

        token_ctx = set_context(ViewContext(conn={"kind": "ssh"}))
        self.addCleanup(reset_context, token_ctx)
        acct = {
            "name": "antigravity_retire_demo", "provider": "antigravity", "runner": profiles.RUNNER,
            "label": "", "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": None, "wake_models": {"Gemini Models": prior_h}, "identity": {},
            "last_snapshot": 1, "last_seen": 1000, "due_at": 1600, "status": "ready",
            "error": None, "window_modes": None,
        }
        adb = AdvDB(acct, snap_retiring)
        dash_warn = console._catalog_error_callout_html(adb, [dict(acct, snap=snap_retiring)])
        self.assertIn("唤醒模型变动提醒", dash_warn)
        self.assertIn("模型临期 · 沿用中", dash_warn)
        card_html = console._account_overview_card(dict(acct, snap=snap_retiring), "c" * 32, 1000)
        self.assertIn("模型临期 · 沿用中", card_html)
        detail_html = console.account_page(adb, acct["name"], 0, "c" * 32, device.DeviceLogins())
        self.assertIn("唤醒模型变更与临期提示", detail_html)
        self.assertIn("gemini-4-hydrogen-low", detail_html)
        self.assertIn("gemini-4-neon-low", detail_html)
        self.assertIn("<details open>", detail_html)
        self.assertNotIn("<script", detail_html)

    def test_engine_sticky_wake_survives_catalog_error_and_failovers_on_invalid_model(self):
        from quota_refresh import engine

        acct = {
            "name": "agy_sticky", "provider": "antigravity", "runner": profiles.RUNNER, "label": "",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": None, "wake_models": {}, "identity": {"email": "u@example.com"},
            "generation": "g1", "last_snapshot": None, "last_seen": 0, "due_at": 0,
            "status": "ready", "error": None, "window_modes": None,
        }
        db = FakeDB(acct)
        # 1. Seed sticky model on healthy read
        snap_ok = {
            "email": "u@example.com", "identity": {"email": "u@example.com"}, "allowed": True, "cards": [],
            "groups": {
                "Gemini Models": {
                    "windows": {"g5": {"label": "5h", "remaining": 1.0, "unit": "fraction", "reset": None, "disabled": False}},
                    "members": ["Gemini 4 Hydrogen", "Gemini 4 Neon"],
                    "catalog_pending": False, "catalog_status": "fresh",
                }
            },
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)", "prices": {"standard": {"input": "1.50", "output": "7.50"}}},
                {"id": "gemini-4-neon-low", "name": "Gemini 4 Neon (Low)", "prices": {"standard": {"input": "3.00", "output": "15.00"}}},
            ],
        }
        today = datetime.datetime.now(datetime.timezone.utc).date()
        book_ok = {
            "release": catalog.app_release(), "wanted": "w1", "day": today, "checked_at": 1000,
            "catalog_hashes": [catalog.catalog_fingerprint(snap_ok)], "errors": {},
            "sources": {
                "google": {"stamp": "w1", "urls": [pricing.GEMINI], "rates": {
                    "gemini-4-hydrogen": {"standard": {"input": "1.50", "output": "7.50"}},
                    "gemini-4-neon": {"standard": {"input": "3.00", "output": "15.00"}},
                }, "flags": {}},
                "antigravity": {"stamp": "w1", "urls": [pricing.ANTIGRAVITY_STATUS], "rates": {}, "flags": {}},
            },
        }
        client = mock.Mock()
        client.read.return_value = copy.deepcopy(snap_ok)
        cyc = engine.Cycle(db, dict(acct), "g1", client, clock=lambda: 1000, book=book_ok)
        cyc.read("poll")
        self.assertEqual(db.account["wake_models"]["Gemini Models"]["model"], "gemini-4-hydrogen-low")

        # 2. Now catalog breaks completely (errors={'google': 'ValueError'}, no prices at all) -> wake_one STILL wakes with sticky model!
        snap_broken = copy.deepcopy(snap_ok)
        for m in snap_broken["models"]:
            m.pop("prices", None)
        snap_broken["groups"]["Gemini Models"]["catalog_pending"] = True
        snap_broken["groups"]["Gemini Models"]["catalog_status"] = "unavailable"
        snap_broken["groups"]["Gemini Models"]["catalog_errors"] = {"google": "ValueError"}
        cyc.snap = snap_broken
        called = []
        client.wake.side_effect = lambda m, eff, tier, **_kw: called.append(m) or "sent"
        cyc.read = lambda _reason: None
        cyc.wake_one()
        self.assertEqual(called, ["gemini-4-hydrogen-low"])
        self.assertEqual(db.account["wake_models"]["Gemini Models"]["source"], "wake")

        # 3. Runtime invalid_model on gemini-4-hydrogen-low -> rejects it and immediately fails over to gemini-4-neon-low!
        db.actions[99] = {
            "id": 99, "account": "agy_sticky", "generation": "g1", "kind": "wake", "target": "Gemini Models",
            "event_key": "ev99", "request_id": str(uuid.uuid4()), "state": "pending", "due_at": 2000,
            "created_at": 1990, "attempts": 0, "attempted_at": None, "outcome": None,
            "context": {"required": ["g5"]}, "evidence": {},
        }
        called.clear()

        def wake_failover(m, eff, tier, **_kw):
            called.append(m)
            if m == "gemini-4-hydrogen-low":
                raise ProviderError("invalid model: gemini-4-hydrogen-low")
            return "sent"

        client.wake.side_effect = wake_failover
        cyc.wake_one()
        self.assertEqual(called, ["gemini-4-hydrogen-low", "gemini-4-neon-low"])
        self.assertEqual(db.account["wake_models"]["Gemini Models"]["model"], "gemini-4-neon-low")
        self.assertIn("gemini-4-hydrogen-low", db.account["wake_models"]["Gemini Models"]["rejected"])
        self.assertEqual(db.actions[99]["context"]["fallback_from"], "gemini-4-hydrogen-low")
        self.assertEqual(db.actions[99]["outcome"], "sent")



class LoginAndImportTests(unittest.TestCase):
    def setUp(self):
        accounts = {name: ("codex", {}) for name in ("codex-slot-1", "codex-slot-2", "codex-slot-3", "codex-main")}
        accounts["antigravity-main"] = ("antigravity", {})
        self.login_db = LoginDB(accounts)
        connection = mock.patch.object(login, "connect", return_value=self.login_db)
        connection.start()
        self.addCleanup(connection.stop)

    def test_codex_browser_oauth_and_manual_callback_delivery(self):
        import urllib.request
        from urllib.parse import parse_qs, urlsplit
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            prof1 = profiles.Profile("codex-slot-1")
            prof2 = profiles.Profile("codex-slot-2")
            prof3 = profiles.Profile("codex-slot-3")
            mgr = device.DeviceLogins()
            fake_id_jwt = _fake_jwt({
                "email": "multi@example.com",
                "https://api.openai.com/auth": {"chatgpt_account_id": "acct_1", "chatgpt_plan_type": "team"},
            })
            token_reply = {
                "id_token": fake_id_jwt,
                "access_token": fake_id_jwt,
                "refresh_token": "rt_multi_ok",
            }
            try:
                with mock.patch("quota_refresh.device._post_token_request", return_value=token_reply), \
                        mock.patch.object(providers.Codex, "read", return_value={"identity": {"user": "u1"}}):
                    # Start 3 concurrent Codex browser OAuth sessions on the same shared callback listener!
                    for slot in ("codex-slot-1", "codex-slot-2", "codex-slot-3"):
                        mgr.start(slot, mode="browser", provider="codex")
                    c1 = mgr.current("codex-slot-1")
                    c2 = mgr.current("codex-slot-2")
                    c3 = mgr.current("codex-slot-3")
                    self.assertEqual(c1["status"], "waiting")
                    self.assertEqual(c2["status"], "waiting")
                    self.assertEqual(c3["status"], "waiting")
                    port = c1["callback_port"]
                    self.assertEqual(port, c2["callback_port"])
                    self.assertEqual(port, c3["callback_port"])

                    st1 = parse_qs(urlsplit(c1["url"]).query)["state"][0]
                    st2 = parse_qs(urlsplit(c2["url"]).query)["state"][0]
                    st3 = parse_qs(urlsplit(c3["url"]).query)["state"][0]
                    self.assertEqual(len({st1, st2, st3}), 3)

                    # Wrong state rejected
                    with self.assertRaisesRegex(ValueError, "state"):
                        mgr.submit_callback("codex-slot-1", f"http://127.0.0.1:{port}/auth/callback?code=abc&state=wrong")

                    # Complete #2 via live loopback HTTP callback (out-of-order!) and #1 + #3 via manual/HTTP
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/auth/callback?code=c2&state={st2}", timeout=5) as r:
                        self.assertIn(b"Signed in to Codex", r.read())
                    mgr.submit_callback("codex-slot-1", f"http://127.0.0.1:{port}/auth/callback?code=c1&state={st1}")
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/auth/callback?code=c3&state={st3}", timeout=5) as r:
                        self.assertEqual(r.status, 200)

                    for _ in range(50):
                        if all(mgr.current(s).get("status") == "success" for s in ("codex-slot-1", "codex-slot-2", "codex-slot-3")):
                            break
                        time.sleep(0.02)

                    self.assertEqual(mgr.current("codex-slot-1")["status"], "success")
                    self.assertEqual(mgr.current("codex-slot-2")["status"], "success")
                    self.assertEqual(mgr.current("codex-slot-3")["status"], "success")
                    self.assertTrue(prof1.generation().startswith("codex:"))
                    self.assertTrue(prof2.generation().startswith("codex:"))
                    self.assertTrue(prof3.generation().startswith("codex:"))
                    self.assertCountEqual(self.login_db.due, ["codex-slot-1", "codex-slot-2", "codex-slot-3"])
            finally:
                mgr._stop_pkce_listener()

    def test_google_web_pty_session_extracts_url_and_blocks_cancelled_activation(self):
        from urllib.parse import parse_qs, urlsplit
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            root = profiles.Profile("antigravity-main")
            root.activate("old-gen")
            mgr = device.DeviceLogins()
            fake_id_jwt = _fake_jwt({"email": "agy-user@example.com", "sub": "g-sub-1"})
            token_resp = {
                "access_token": "ya29.pkce-ok",
                "refresh_token": "1//pkce-refresh",
                "expires_in": 3600,
                "id_token": fake_id_jwt,
            }

            with mock.patch("quota_refresh.device._post_token_request", return_value=token_resp), \
                    mock.patch.object(providers.Antigravity, "read_usage", return_value={"groups": {}, "email": "agy-user@example.com"}):
                mgr.start("antigravity-main", mode="google", provider="antigravity")
                cur = mgr.current("antigravity-main")
                self.assertEqual(cur["status"], "waiting")
                parsed = urlsplit(cur["url"])
                self.assertEqual(parsed.hostname, "accounts.google.com")
                qs = parse_qs(parsed.query)
                self.assertEqual(qs["code_challenge_method"], ["S256"])
                gstate = qs["state"][0]

                # Missing or wrong state in callback URL must both be rejected
                with self.assertRaisesRegex(ValueError, "state"):
                    mgr.submit_callback("antigravity-main", "https://antigravity.google/oauth-callback?code=4/abc")
                with self.assertRaisesRegex(ValueError, "state"):
                    mgr.submit_callback("antigravity-main", "https://antigravity.google/oauth-callback?code=4/abc&state=bad")

                mgr.submit_callback(
                    "antigravity-main",
                    f"https://antigravity.google/oauth-callback?code=4/good-code&state={gstate}",
                )
                for _ in range(40):
                    if mgr.current("antigravity-main").get("status") == "success":
                        break
                    time.sleep(0.02)

            self.assertEqual(mgr.current("antigravity-main")["status"], "success")
            active_gen = root.generation()
            self.assertTrue(active_gen.startswith("google:"))
            self.assertEqual(self.login_db.due, ["antigravity-main"])

            # Verify cancellation during token exchange prevents overwriting active generation
            def cancel_mid_flight(*_a, **_kw):
                mgr.cancel("antigravity-main")
                return token_resp

            with mock.patch("quota_refresh.device._post_token_request", side_effect=cancel_mid_flight):
                mgr.start("antigravity-main", mode="google", provider="antigravity")
                st_cancel = parse_qs(urlsplit(mgr.current("antigravity-main")["url"]).query)["state"][0]
                mgr.submit_callback(
                    "antigravity-main",
                    f"https://antigravity.google/oauth-callback?code=4/late-code&state={st_cancel}",
                )
                for _ in range(40):
                    if mgr.current("antigravity-main").get("status") == "cancelled":
                        break
                    time.sleep(0.02)
                self.assertEqual(mgr.current("antigravity-main")["status"], "cancelled")
                self.assertEqual(root.generation(), active_gen)
                self.assertEqual(self.login_db.due, ["antigravity-main"])

    def test_start_batch_reuses_idle_awaiting_slots_and_generates_instant_pkce_urls(self):
        from urllib.parse import parse_qs, urlsplit
        created = []

        class BatchDB:
            def execute(self, sql, args=()):
                if "status='awaiting_login'" in sql:
                    return FakeCursor([{"name": "codex_pending_existing1"}, {"name": "codex_pending_busy"}])
                return FakeCursor([])

        mgr = device.DeviceLogins()
        try:
            mgr.start("codex_pending_busy", mode="browser", provider="codex")
            with mock.patch("quota_refresh.device.add_account", side_effect=lambda _db, _n, p, _r: created.append(p) or f"{p}_pending_new{len(created)}"):
                codex_items = mgr.start_batch(BatchDB(), "codex", 3, runner=profiles.RUNNER)
                agy_items = mgr.start_batch(BatchDB(), "antigravity", 2, runner=profiles.RUNNER)
            self.assertEqual([x["slot"] for x in codex_items], ["codex_pending_existing1", "codex_pending_new1", "codex_pending_new2"])
            self.assertEqual(len({parse_qs(urlsplit(x["url"]).query)["state"][0] for x in codex_items}), 3)
            self.assertEqual(len({parse_qs(urlsplit(x["url"]).query)["state"][0] for x in agy_items}), 2)
        finally:
            mgr._stop_pkce_listener()

    def test_codex_import_handles_bom_isolates_candidate_and_prunes_old_sessions(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            prof = profiles.Profile("codex-main")
            legacy_auth = prof.codex / "auth.json"
            original_content = '{"auth_mode":"chatgpt","tokens":{"refresh_token":"rt-old","access_token":"at-old","id_token":"id-old"}}\n'
            legacy_auth.write_text(original_content, encoding="utf-8")
            prof.activate("gen-original")

            # Reject short-lived personal access tokens even with UTF-8 BOM without sending outbound token requests
            with mock.patch("quota_refresh.login._post_token_request") as post_mock:
                with self.assertRaisesRegex(ValueError, "refresh_token"):
                    login.import_auth("codex-main", "codex", '\ufeff{"personal_access_token":"at-short"}')
                post_mock.assert_not_called()
            self.assertEqual(legacy_auth.read_text(encoding="utf-8"), original_content)

            # Verification failure or BaseException leaves active profile untouched and cleans candidate directory
            bom_cockpit_export = "\ufeff" + json.dumps([{
                "email": "user@example.com",
                "tokens": {
                    "access_token": _fake_jwt({"https://api.openai.com/auth": {"chatgpt_account_id": "ws-123"}}),
                    "id_token": _fake_jwt({"sub": "u-1"}),
                    "refresh_token": "rt-new",
                    "oauth_provenance": {"issuer": "https://auth.openai.com", "client_id": login.CODEX_CLIENT_ID},
                },
            }])
            with mock.patch.object(providers.Codex, "read", side_effect=LoginRequired("expired")):
                with self.assertRaises(LoginRequired):
                    login.import_auth("codex-main", "codex", bom_cockpit_export)
            self.assertEqual(legacy_auth.read_text(encoding="utf-8"), original_content)
            self.assertEqual(prof.generation(), "gen-original")
            self.assertEqual(list((prof.root / "codex-sessions").iterdir()), [])

            # Successful import activates isolated codex:<uuid> profile, preserves oauth_provenance, and prunes legacy auth.json
            with mock.patch.object(providers.Codex, "read", return_value={"identity": {"user": "u1"}}):
                login.import_auth("codex-main", "codex", bom_cockpit_export)
            first_gen = prof.generation()
            self.assertTrue(first_gen.startswith("codex:"))
            self.assertFalse(legacy_auth.exists())
            active_first = prof.active_codex_profile()
            saved_first = json.loads((active_first.codex / "auth.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_first["tokens"]["oauth_provenance"]["issuer"], "https://auth.openai.com")

            # Standalone refresh_token exchanges and prunes the superseded codex-sessions directory
            refreshed_payload = {
                "access_token": _fake_jwt({"https://api.openai.com/auth": {"chatgpt_account_id": "ws-999"}}),
                "id_token": _fake_jwt({"sub": "u-9"}),
                "refresh_token": "rt-rotated",
            }
            with mock.patch("quota_refresh.login._post_token_request", return_value=refreshed_payload), \
                    mock.patch.object(providers.Codex, "read", return_value={"identity": {"user": "u9"}}):
                login.import_auth("codex-main", "codex", "rt-raw-input")
            second_gen = prof.generation()
            self.assertNotEqual(second_gen, first_gen)
            remaining_dirs = [p.name for p in (prof.root / "codex-sessions").iterdir()]
            self.assertEqual(remaining_dirs, [second_gen.removeprefix("codex:")])

            # Multi-account Cockpit export requires selector, lists masked emails, and imports matching account
            multi_export = json.dumps([
                {
                    "email": "first.user@example.com",
                    "plan_type": "plus",
                    "password": "should-never-be-copied",
                    "tokens": {
                        "access_token": _fake_jwt({"https://api.openai.com/auth": {"chatgpt_account_id": "ws-first"}}),
                        "id_token": _fake_jwt({"sub": "u-first", "email": "first.user@example.com"}),
                        "refresh_token": "rt-first",
                    },
                },
                {
                    "email": "target.team@example.com",
                    "plan_type": "team",
                    "totp_secret": "JBSWY3DPEHPK3PXP",
                    "tokens": {
                        "access_token": _fake_jwt({"https://api.openai.com/auth": {"chatgpt_account_id": "ws-target"}}),
                        "id_token": _fake_jwt({"sub": "u-target", "email": "target.team@example.com"}),
                        "refresh_token": "rt-target",
                    },
                },
            ])
            with self.assertRaisesRegex(ValueError, r"fi\*\*\*r@example\.com.*ta\*\*\*m@example\.com"):
                login.import_auth("codex-main", "codex", multi_export)
            with self.assertRaisesRegex(ValueError, "超出范围"):
                login.import_auth("codex-main", "codex", multi_export, select="#9")
            with self.assertRaisesRegex(ValueError, "网页面板仅接受单账号凭据"):
                login.import_auth("codex-main", "codex", multi_export, allow_multi=False)
            with mock.patch.object(providers.Codex, "read", return_value={"identity": {"user": "target"}}):
                login.import_auth("codex-main", "codex", multi_export, select="target.team")
            active_third = prof.active_codex_profile()
            saved_third = json.loads((active_third.codex / "auth.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_third["tokens"]["refresh_token"], "rt-target")
            self.assertNotIn("totp_secret", json.dumps(saved_third))
            self.assertNotIn("password", json.dumps(saved_third))

    def test_antigravity_import_supports_cockpit_json_and_cleans_up_failed_candidate(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            prof = profiles.Profile("antigravity-main")
            prof.activate("old-google-gen")

            cockpit_json = "\ufeff" + json.dumps([{"email": "dev@example.com", "refresh_token": "1//0g-refresh"}])
            google_refresh = {"access_token": "ya29.fresh", "expires_in": 3600}

            with mock.patch("quota_refresh.login._post_token_request", return_value=google_refresh), \
                    mock.patch.object(providers.Antigravity, "read_usage", side_effect=ProviderError("unauthenticated")):
                with self.assertRaises(ProviderError):
                    login.import_auth("antigravity-main", "antigravity", cockpit_json)
            self.assertEqual(prof.generation(), "old-google-gen")
            self.assertEqual(list((prof.root / "google-sessions").iterdir()), [])

            with mock.patch("quota_refresh.login._post_token_request", return_value=google_refresh), \
                    mock.patch.object(providers.Antigravity, "read_usage", return_value={"groups": {}, "email": "agy-user@example.com"}):
                login.import_auth("antigravity-main", "antigravity", cockpit_json)
            self.assertTrue(prof.generation().startswith("google:"))
            active = prof.active_google_profile()
            stored = json.loads((active.home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").read_text("utf-8"))
            self.assertEqual(stored["token"]["refresh_token"], "1//0g-refresh")
            self.assertEqual(stored["token"]["access_token"], "ya29.fresh")

    def test_console_renders_all_login_methods_without_exposing_device_code_by_default(self):
        class ConsoleDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s.startswith("SELECT * FROM accounts"):
                    return FakeCursor([{
                        "name": "codex-main", "provider": "codex", "runner": profiles.RUNNER,
                        "enabled": True, "wake": True, "redeem": True, "poll_seconds": 900,
                        "lead_seconds": 300, "targets": None, "identity": {}, "last_snapshot": None,
                        "last_seen": None, "due_at": 0, "status": "awaiting_login", "error": None,
                    }])
                return FakeCursor([])

        html_codex = console.account_page(ConsoleDB(), "codex-main", 0, "csrf-tok", device.DeviceLogins())
        self.assertIn("发起 ChatGPT 网页授权（推荐）", html_codex)
        self.assertIn("导入已有凭据", html_codex)
        self.assertIn("备选：使用设备代码登录", html_codex)
        self.assertIn('class="workbench"', html_codex)

    def test_console_auth_modes_ssh_ticket_and_full_auth_upgrade_seam(self):
        import http.cookiejar
        import threading
        import urllib.error
        import urllib.request
        from quota_refresh import auth

        sample_snap = {
            "email": "operator@example.com",
            "plan": "team",
            "workspace_name": "OpsTeam",
            "card_count": 2,
            "cards": [{"id": "c-1", "status": "available", "expires": int(time.time()) + 3600}],
            "groups": {
                "codex": {
                    "windows": {
                        "short": {"label": "5h", "remaining": 1.0, "unit": "fraction", "reset": 0, "disabled": False},
                        "week": {"label": "weekly", "remaining": 0.42, "unit": "fraction", "reset": int(time.time()) + 86400, "disabled": False},
                    }
                }
            },
        }

        class LiveConsoleDB:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "FROM accounts" in s:
                    return FakeCursor([{
                        "name": "codex_0123456789abcdef", "provider": "codex", "runner": profiles.RUNNER,
                        "label": "主号", "enabled": True, "wake": True, "redeem": True, "poll_seconds": 900,
                        "lead_seconds": 300, "targets": None, "identity": {"user": "u1", "workspace": "w1"},
                        "last_snapshot": 1, "last_seen": int(time.time()) - 20, "due_at": int(time.time()) + 600,
                        "status": "ready", "error": None, "snap": sample_snap,
                    }])
                if "FROM probe_policies" in s:
                    return FakeCursor([{"provider": "codex", "enabled": True, "probe_seconds": 300, "last_probe_at": 0, "state": {}}])
                if "FROM runners" in s:
                    return FakeCursor([{"name": profiles.RUNNER, "architecture": "x86_64", "clients": {"codex": "0.172.0"}, "last_seen": int(time.time())}])
                return FakeCursor([])

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch("quota_refresh.console.connect", side_effect=LiveConsoleDB):
            # 1) Tier A: SSH-simplified mode with single-use signed ticket + workbench rendering
            srv, dev = console.build_http_server(0, "127.0.0.1")
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                origin = f"http://127.0.0.1:{port}"
                jar = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))

                # Unauthenticated GET / shows sign-in page
                unauth_html = opener.open(origin + "/", timeout=5).read().decode("utf-8")
                self.assertIn("管理登录", unauth_html)

                # Tampered or expired tickets return 403
                bad_url = f"{origin}/auth/ssh?ticket=9999999999.nonce12345.{'0' * 32}"
                with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
                    opener.open(bad_url, timeout=5)
                self.assertEqual(ctx_bad.exception.code, 403)
                ctx_bad.exception.close()

                # Valid SSH ticket logs in on first visit, renders split-pane workbench, and blocks replay on second visit
                ticket_url = auth.issue_ssh_login_url(origin=origin, ttl=120)
                dash_html = opener.open(ticket_url, timeout=5).read().decode("utf-8")
                self.assertIn("调度总览", dash_html)
                self.assertIn('class="workbench"', dash_html)
                self.assertIn("待激活计时", dash_html)
                self.assertIn("临期自动兑换", dash_html)

                with self.assertRaises(urllib.error.HTTPError) as ctx_replay:
                    opener.open(ticket_url, timeout=5)
                self.assertEqual(ctx_replay.exception.code, 403)
                ctx_replay.exception.close()

                st_json = json.loads(opener.open(origin + "/auth/status", timeout=5).read().decode("utf-8"))
                self.assertEqual(st_json["mode"], "ssh")
                self.assertTrue(st_json["authenticated"])
            finally:
                dev._stop_pkce_listener()
                srv.shutdown()
                srv.server_close()

            # 2) Tier B: FullAuthBackend upgrade seam (unconfigured 503, verifier login, 429 rate-limit, RBAC scopes, logout revoke)
            unconf_srv, _ = console.build_http_server(0, "127.0.0.1", auth_backend=auth.build_auth_backend(0, mode="full"))
            uport = unconf_srv.server_address[1]
            threading.Thread(target=unconf_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            try:
                req_503 = urllib.request.Request(
                    f"http://127.0.0.1:{uport}/auth/login",
                    data=urlencode({"username": "admin", "password": "pw"}).encode(),
                    headers={"Origin": f"http://127.0.0.1:{uport}"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_503:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req_503, timeout=5)
                self.assertEqual(ctx_503.exception.code, 503)
                ctx_503.exception.close()
            finally:
                unconf_srv.shutdown()
                unconf_srv.server_close()

            def fake_verifier(username, password, otp=""):
                if username == "ro_user" and password == "good-ro" and otp == "123456":
                    return {"subject": "ro_user", "role": "viewer"}
                return None

            limiter = auth.LoginRateLimiter(max_failures=2, window_seconds=300)
            full_backend = auth.build_auth_backend(8765, mode="full", verifier=fake_verifier, rate_limiter=limiter)
            fsrv, _ = console.build_http_server(0, "127.0.0.1", auth_backend=full_backend)
            fport = fsrv.server_address[1]
            threading.Thread(target=fsrv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            try:
                forigin = f"http://127.0.0.1:{fport}"
                fjar = http.cookiejar.CookieJar()
                fopener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(fjar))

                # Two failed attempts -> 403; third attempt -> 429 rate limited
                for expected_code in (403, 403, 429):
                    bad_login = urllib.request.Request(
                        forigin + "/auth/login",
                        data=urlencode({"username": "attacker", "password": "wrong"}).encode(),
                        headers={"Origin": forigin},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_lim:
                        fopener.open(bad_login, timeout=5)
                    self.assertEqual(ctx_lim.exception.code, expected_code)
                    ctx_lim.exception.close()

                # Valid viewer login succeeds for GET / but RBAC blocks admin POST /add with 403
                limiter.reset("127.0.0.1")  # End the preceding client's throttled window.
                ok_login = urllib.request.Request(
                    forigin + "/auth/login",
                    data=urlencode({"username": "ro_user", "password": "good-ro", "otp": "123456"}).encode(),
                    headers={"Origin": forigin},
                    method="POST",
                )
                ro_dash = fopener.open(ok_login, timeout=5).read().decode("utf-8")
                self.assertIn("调度总览", ro_dash)
                csrf_match = re.search(r'name="csrf" value="([0-9a-f]+)"', ro_dash)
                self.assertIsNotNone(csrf_match)
                ro_csrf = csrf_match.group(1)

                add_req = urllib.request.Request(
                    forigin + "/add",
                    data=urlencode({"csrf": ro_csrf, "provider": "codex", "runner": profiles.RUNNER}).encode(),
                    headers={"Origin": forigin},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_rbac:
                    fopener.open(add_req, timeout=5)
                self.assertEqual(ctx_rbac.exception.code, 403)
                ctx_rbac.exception.close()

                # Logout revokes server-side session
                logout_req = urllib.request.Request(
                    forigin + "/auth/logout",
                    data=urlencode({"csrf": ro_csrf}).encode(),
                    headers={"Origin": forigin},
                    method="POST",
                )
                after_logout = fopener.open(logout_req, timeout=5).read().decode("utf-8")
                self.assertIn("管理登录", after_logout)
            finally:
                fsrv.shutdown()
                fsrv.server_close()

    def test_no_personal_config_in_repository_files(self):
        repo_root = Path(__file__).resolve().parent.parent
        forbidden = re.compile(
            r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
            r"|ssh-key-\d{4}-\d{2}-\d{2}\.key"
            r"|[A-Za-z]:[/\\]Users[/\\](?!you[/\\]|<)[A-Za-z0-9._-]+"
            r"|ubuntu@(?!203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|<)\d{1,3}(?:\.\d{1,3}){3}"
            r"|[A-Za-z0-9._%+-]+@(?:gmail|googlemail|outlook|hotmail|live|qq|163|126|icloud|me|yahoo|proton|protonmail|foxmail)\.[A-Za-z]{2,})",
            re.I,
        )
        checked = 0
        for folder in ("quota_refresh", "deploy", "tests"):
            for path in (repo_root / folder).rglob("*"):
                if not path.is_file() or "__pycache__" in path.parts or path.name.endswith(".local.json"):
                    continue
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(forbidden.search(text), f"Personal config pattern leaked in {path}")
                checked += 1
        for top in ("README.md", "Dockerfile", "compose.yaml", ".gitignore", ".dockerignore"):
            top_path = repo_root / top
            if top_path.is_file():
                text = top_path.read_text(encoding="utf-8")
                self.assertIsNone(forbidden.search(text), f"Personal config pattern leaked in {top}")
                checked += 1
        self.assertGreater(checked, 15)


class AccountActivationTests(unittest.TestCase):
    @contextmanager
    def active_account(self, provider):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            root = profiles.Profile("review-slot")
            session = uuid.uuid4()
            if provider == "codex":
                old = profiles.Profile(root.account, codex_session=session)
                generation = f"codex:{session}"
                identity = {"user": "subject", "workspace": "workspace-id"}
            else:
                old = profiles.Profile(root.account, google_session=session)
                generation = f"google:{session}"
                identity = {"user": "bound@example.org"}
            root.activate(generation)
            marker = old.home / "original"
            marker.write_bytes(b"original credentials")
            database = LoginDB({root.account: (provider, identity)})
            with mock.patch.object(login, "connect", return_value=database):
                yield root, database
            self.assertEqual(root.generation(), generation)
            self.assertEqual(marker.read_bytes(), b"original credentials")
            self.assertEqual(list(old.home.parent.iterdir()), [old.home])
            self.assertEqual(database.due, [])

    def credential(self):
        jwt = _fake_jwt({"sub": "fixture"})
        return {"access_token": jwt, "id_token": jwt, "refresh_token": "test-refresh", "expires_in": 3600}

    def test_cli_login_and_import_reject_mismatched_or_unverifiable_candidates(self):
        cases = [
            ("codex", {"identity": {"user": "other", "workspace": "workspace-id"}}),
            ("codex", {"identity": {"user": "subject", "workspace": "another-id"}, "workspace_name": "Team"}),
            ("codex", {"identity": {"workspace": "workspace-id"}}),
            ("antigravity", {"email": "other@example.org", "identity": {}}),
            ("antigravity", {"email": None, "identity": {}}),
        ]
        for provider, snapshot in cases:
            for method in ("cli", "import"):
                with self.subTest(provider=provider, snapshot=snapshot, method=method), self.active_account(provider) as (root, db):
                    client, read = (providers.Codex, "read") if provider == "codex" else (providers.Antigravity, "read_usage")
                    with mock.patch.object(client, read, return_value=snapshot), mock.patch.object(login, "_run_login", return_value=0):
                        with self.assertRaisesRegex(IdentityChanged, "原凭据已保留.*rebind"):
                            if method == "cli":
                                login.login(root.account, provider, db=db)
                            else:
                                key = "tokens" if provider == "codex" else "token"
                                login.import_auth(root.account, provider, json.dumps({key: self.credential()}), db=db)

    def test_authorized_identity_accepts_workspace_upgrade_and_usage_email(self):
        for provider, binding, snapshot in (
            ("codex", {"user": "subject", "workspace": "Team"},
             {"identity": {"user": "subject", "workspace": "new-id"}, "workspace_name": "Team"}),
            ("antigravity", {"user": "bound@example.org"}, {"identity": {}, "email": "bound@example.org"}),
        ):
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
                root = profiles.Profile("review-slot")
                database = LoginDB({root.account: (provider, binding)})
                generation = ("codex:" if provider == "codex" else "google:") + str(uuid.uuid4())
                login.activate_verified(root, provider, generation, snapshot, db=database)
                self.assertEqual(root.generation(), generation)
                self.assertEqual(database.due, [root.account])

    def test_failed_commit_restores_marker_and_keeps_previous_directory(self):
        with self.active_account("codex") as (root, db):
            original_transaction = db.transaction

            @contextmanager
            def fail_commit():
                with original_transaction():
                    yield
                    self.assertTrue(root.generation().startswith("codex:"))
                    self.assertEqual(len(list((root.root / "codex-sessions").iterdir())), 2)
                    raise OSError("synthetic commit failure")

            with mock.patch.object(db, "transaction", side_effect=fail_commit), \
                    mock.patch.object(providers.Codex, "read", return_value={"identity": db.accounts[root.account][1]}):
                with self.assertRaisesRegex(OSError, "commit failure"):
                    login.import_auth(root.account, "codex", json.dumps({"tokens": self.credential()}), db=db)

    def test_pkce_and_device_completion_after_delete_or_identity_mismatch(self):
        for mode in ("browser", "google", "device"):
            provider = "antigravity" if mode == "google" else "codex"
            client, read = (providers.Antigravity, "read_usage") if mode == "google" else (providers.Codex, "read")
            for deleted in (True, False):
                with self.subTest(mode=mode, deleted=deleted), self.active_account(provider) as (root, db):
                    mgr = device.DeviceLogins()
                    entry = {"status": "verifying", "mode": mode, "until": time.monotonic() + 900, "_cancel": threading.Event()}
                    mgr.sessions[root.account] = entry

                    def read_candidate(**_kw):
                        if deleted:
                            del db.accounts[root.account]
                        return {"identity": {"user": "other", "workspace": "another"}, "email": "other@example.org"}

                    with mock.patch.object(client, read, side_effect=read_candidate), \
                            mock.patch.object(device, "_post_token_request", return_value=self.credential()):
                        if mode == "device":
                            rpc = mock.MagicMock()
                            rpc.call.return_value = {"verificationUrl": "https://auth.openai.com/codex/device", "loginId": "login", "userCode": "TEST"}
                            rpc.receive.return_value = {"method": "account/login/completed", "params": {"loginId": "login", "success": True}}
                            with mock.patch.object(providers.Codex, "rpc") as rpc_ctx:
                                rpc_ctx.return_value.__enter__.return_value = rpc
                                mgr._run_device(root.account, entry)
                        elif mode == "browser":
                            mgr._exchange_codex_pkce(root.account, entry, "fixture")
                        else:
                            mgr._exchange_google_pkce(root.account, entry, "fixture")
                    self.assertEqual(mgr.current(root.account)["status"], "failed")
                    if not deleted:
                        rendered = console._login_section({"name": root.account, "provider": provider, "runner": profiles.RUNNER}, "csrf", mgr)
                        self.assertIn("原凭据已保留", rendered)
                        self.assertIn("重置身份绑定", rendered)
                    mgr.close()


class WorkbenchUrgencyTests(unittest.TestCase):
    def test_policy_form_round_trip_toggles_groups_and_closes_only_pending_wakes(self):
        class Form(HTMLParser):
            def __init__(self, html):
                super().__init__()
                self.active = False
                self.select_name = None
                self.fields = {}
                self.feed(html)

            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "form":
                    self.active = a.get("action") == "/policy"
                if not self.active:
                    return
                if tag == "select":
                    self.select_name = a.get("name")
                elif tag == "input" and a.get("name") and (a.get("type") != "checkbox" or "checked" in a):
                    self.fields[a["name"]] = a.get("value", "on" if a.get("type") == "checkbox" else "")
                elif tag == "option" and "selected" in a and self.select_name:
                    self.fields[self.select_name] = a.get("value", "")

            def handle_endtag(self, tag):
                if tag == "form":
                    self.active = False
                    self.select_name = None
                elif tag == "select":
                    self.select_name = None

        class PolicyDB(FakeDB):
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def execute(self, sql, args=()):
                if "SELECT data FROM snapshots" in sql:
                    return FakeCursor([{"data": snap}])
                if "LEFT JOIN snapshots" in sql:
                    return FakeCursor([dict(self.account, snap=snap)])
                if sql.lstrip().startswith("SELECT * FROM actions WHERE account=%s ORDER BY"):
                    return FakeCursor([])
                return super().execute(sql, args)

        enabled_group, other = "Gemini Models", "Claude and GPT models"
        window = {"label": "5h", "remaining": 1.0, "reset": None, "unit": "fraction"}
        snap = {"groups": {g: {"windows": {"short": window}} for g in (enabled_group, other)}}
        database = PolicyDB({"name": "review-slot", "runner": profiles.RUNNER, "provider": "antigravity", "status": "ready",
                             "poll_seconds": 900, "lead_seconds": 300, "targets": None, "enabled": True, "redeem": False,
                             "wake": True, "label": "", "last_snapshot": 1})
        for index, (group, kind, state) in enumerate(((other, "wake", "pending"), (enabled_group, "wake", "pending"),
                                                      (other, "wake", "observe"), (other, "redeem", "pending"))):
            database.actions[index] = dict(account="review-slot", target=group, kind=kind, state=state)
        backend = auth.FullAuthBackend(0)
        token, _ = backend.session_store.create_session("fixture", "operator")
        server, _ = console.build_http_server(0, auth_backend=backend)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def request(fields=None, path="/policy"):
            conn = HTTPConnection("127.0.0.1", port, timeout=4)
            headers = {"Cookie": f"qr_full_0={token}", "Origin": f"http://127.0.0.1:{port}"}
            try:
                if fields is None:
                    conn.request("GET", "/account?name=review-slot", headers=headers)
                else:
                    conn.request("POST", path, urlencode(fields), headers=headers)
                response = conn.getresponse()
                html = response.read().decode()
                self.assertEqual(response.status, 200 if fields is None else 303, html)
                return html
            finally:
                conn.close()

        def quick(csrf_value, op, key, value):
            return request({"csrf": csrf_value, "name": "review-slot", "op": op, "key": key, "value": value},
                           path="/quick")

        with mock.patch.object(console, "connect", return_value=database):
            html = request()
            fields = Form(html).fields
            self.assertEqual(fields["binding_mode"], "auto")
            self.assertNotIn("use0", fields)  # pool switches are one-click forms outside the parameter form
            self.assertIn('class="pool-panels"', html)
            csrf_value = fields["csrf"]
            # One-click: switch the other pool off.
            quick(csrf_value, "pool", other, "off")
            self.assertEqual(database.account["targets"], {enabled_group: ""})
            self.assertEqual(database.actions[0]["outcome"], "target_removed")
            self.assertEqual([v["state"] for v in database.actions.values()], ["closed", "pending", "observe", "pending"])
            html = request()
            fields = Form(html).fields
            self.assertEqual(fields["binding_mode"], "custom")
            self.assertIn('badge badge-muted">续订已关闭', html)
            self.assertIn('badge badge-muted">未开始计时', html)
            self.assertIn('badge badge-amber">待激活计时', html)
            self.assertIn('class="mini-period">5h', html)
            overview = console._account_overview_card(dict(database.account, snap=snap), "csrf", 1000)
            self.assertIn('class="renewal-off">已关闭', overview)
            self.assertEqual(overview.count("未开始计时"), 1)
            # Switching it back on restores the automatic binding (all pools, auto models).
            quick(csrf_value, "pool", other, "on")
            self.assertIsNone(database.account["targets"])
            # Folded parameter form keeps targets and only updates the numbers it carries.
            request(dict(fields, binding_mode="auto", min_poll="90", accel_ratio="30%"))
            self.assertEqual(database.account["min_poll_seconds"], 90)
            self.assertEqual(database.account["accel_ratio"], 0.3)
            self.assertIsNone(database.account["targets"])
            # Pinning a model materialises an explicit binding for that pool only.
            quick(csrf_value, "model", other, "chosen-model")
            self.assertEqual(database.account["targets"], {enabled_group: "", other: "chosen-model"})

            conn = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                conn.request(
                    "POST",
                    "/probe-policy",
                    urlencode({
                        "csrf": csrf_value,
                        "provider": "codex",
                        "enabled": "on",
                        "probe_seconds": "600",
                        "min_probe_seconds": "75",
                        "accel_ratios": "20%, 50%",
                    }),
                    headers={"Cookie": f"qr_full_0={token}", "Origin": f"http://127.0.0.1:{port}"},
                )
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 303)
            finally:
                conn.close()
            self.assertEqual(
                (database.probe_policies["codex"]["probe_seconds"],
                 database.probe_policies["codex"]["min_probe_seconds"],
                 database.probe_policies["codex"]["accel_ratios"]),
                (600, 75, [0.2, 0.5]),
            )
            request(dict(Form(request()).fields, extra_group="New group", extra_model=""))
            self.assertIn("New group", database.account["targets"])
            self.assertEqual(database.account["targets"][other], "chosen-model")
            for group in (enabled_group, other, "New group"):
                quick(csrf_value, "pool", group, "off")
            self.assertEqual(database.account["targets"], {})
            self.assertNotIn('badge badge-amber">待激活计时', request())
            # Unknown quick operations are rejected without touching the account.
            with self.assertRaises(AssertionError):
                quick(csrf_value, "pool", other, "maybe")

    def test_codex_smart_redeem_policy_toggle_and_audit_rendering(self):
        snap = {
            "groups": {"codex": {"windows": {"primary": self.window("300 min", 0.5), "secondary": self.window("10080 min", 0.0)}}},
            "cards": [{"id": "c_demo", "expires": 9000, "status": "available", "type": "codexRateLimits"}],
            "card_count": 1,
        }

        class SmartPolicyDB(FakeDB):
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def execute(self, sql, args=()):
                if "SELECT data FROM snapshots" in sql:
                    return FakeCursor([{"data": snap}])
                if "LEFT JOIN snapshots" in sql:
                    return FakeCursor([dict(self.account, snap=snap)])
                if sql.lstrip().startswith("SELECT * FROM actions WHERE account=%s ORDER BY"):
                    return FakeCursor(list(self.actions.values()))
                return super().execute(sql, args)

        database = SmartPolicyDB({
            "name": "codex_demo", "runner": profiles.RUNNER, "provider": "codex", "status": "ready",
            "poll_seconds": 900, "lead_seconds": 300, "targets": None, "enabled": True,
            "redeem": False, "smart_redeem": False, "wake": True, "label": "", "last_snapshot": 1,
        })
        database.actions[1] = {
            "id": 1, "account": "codex_demo", "kind": "redeem", "target": "c_prev",
            "state": "done", "outcome": "reset", "attempts": 1, "attempted_at": 1200, "created_at": 1200,
            "context": {"smart_redeem": True, "smart_reason": "weekly_exhausted_past_expiry"}, "evidence": {},
        }
        backend = auth.FullAuthBackend(0)
        token, csrf_tok = backend.session_store.create_session("fixture", "operator")
        server, _ = console.build_http_server(0, auth_backend=backend)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def post_policy(extra):
            conn = HTTPConnection("127.0.0.1", port, timeout=4)
            headers = {"Cookie": f"qr_full_0={token}", "Origin": f"http://127.0.0.1:{port}"}
            body = urlencode({"csrf": csrf_tok, "name": "codex_demo", "poll": "900", "lead": "300",
                              "binding_mode": "auto", "group0": "codex", "use0": "on", "model0": "", **extra})
            try:
                conn.request("POST", "/policy", body, headers=headers)
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 303)
            finally:
                conn.close()

        def get_account():
            conn = HTTPConnection("127.0.0.1", port, timeout=4)
            headers = {"Cookie": f"qr_full_0={token}", "Origin": f"http://127.0.0.1:{port}"}
            try:
                conn.request("GET", "/account?name=codex_demo", headers=headers)
                resp = conn.getresponse()
                html = resp.read().decode()
                self.assertEqual(resp.status, 200)
                return html
            finally:
                conn.close()

        with mock.patch.object(console, "connect", return_value=database):
            # Checking smart_redeem when redeem was off auto-enables redeem too
            post_policy({"enabled": "on", "wake": "on", "smart_redeem": "on"})
            self.assertTrue(database.account["smart_redeem"])
            self.assertTrue(database.account["redeem"])
            html = get_account()
            self.assertIn("智能兑换已开启（方案 A）", html)
            self.assertIn("智能提前兑换 · 周额度耗尽且晚于卡到期", html)
            ov = console._account_overview_card(dict(database.account, snap=snap), "csrf", 1000)
            self.assertIn("临期自动兑换 · 智能兑换", ov)
            # Unchecking redeem while smart_redeem stays checked pauses auto-redeem cleanly
            post_policy({"enabled": "on", "wake": "on", "smart_redeem": "on"})  # already on; now omit redeem
            self.assertFalse(database.account["redeem"])
            self.assertTrue(database.account["smart_redeem"])
            self.assertIn("智能兑换待生效（需同时开启临期兑换）", get_account())

    def window(self, label="5h", remaining=0.5, **extra):
        return dict(label=label, remaining=remaining, unit="fraction", reset=5000, disabled=False, **extra)

    def test_window_order_is_independent_of_group_and_bucket_insertion_order(self):
        windows = {
            "weekly": self.window("weekly", 0),
            "short-low": self.window("5h", 0.05),
            "short-full": dict(self.window(remaining=1), reset=None),
            "short-exhausted": self.window(remaining=0),
            "short-off": dict(self.window(remaining=0), disabled=True),
            "short-high": self.window(remaining=0.9),
            "hour": self.window("60 min", 0.9),
        }
        a = {"groups": {"z": {"windows": windows}, "a": {"windows": {"tie": self.window(remaining=0.05)}}}}
        b = {"groups": {k: {"windows": dict(reversed(list(v["windows"].items())))}
                        for k, v in reversed(list(a["groups"].items()))}}
        self.assertEqual(console._iter_flat_windows(a), console._iter_flat_windows(b))
        out = console._iter_flat_windows(a)
        self.assertEqual([w["remaining"] for _, _, w in out[:3]], [0.9, 0, 1])
        self.assertEqual(out[3][0], "a")
        self.assertEqual(out[-2][2]["label"], "weekly")
        self.assertTrue(out[-1][2]["disabled"])
        self.assertEqual(console._window_minutes({"label": "7d"}), 10080)
        self.assertEqual(console._window_minutes({"label": "unknown", "minutes": 360}), 360)

    def test_nonfraction_and_unknown_do_not_render_percentage_tracks_in_either_panel(self):
        for value in (dict(self.window(remaining=17), unit="amount"),
                      self.window(remaining=None), self.window(remaining=float("nan"))):
            with self.subTest(value=value):
                snap = {"groups": {"Requests": {"windows": {"q": value}}}}
                a = {"name": "codex-demo", "provider": "codex", "snap": snap, "enabled": True, "status": "ready"}
                mini = console._render_workbench([a], "", "csrf")
                card = console._account_overview_card(a, "csrf", 1000)
                expected = "17 次" if value["unit"] == "amount" else "未知"
                for rendered in (mini, card, console._meter_html(value)):
                    self.assertIn(expected, rendered)
                    self.assertNotIn('class="bar ', rendered)
                    self.assertNotIn("0%", rendered)

    def test_mini_selects_two_critical_windows_and_escapes_provider_labels(self):
        snap = {"groups": {"<img src=x>": {"windows": {
            "week": self.window("weekly", 0),
            "less-critical": self.window("5h", 0.8),
            "urgent": self.window("5h", 0.01),
            "empty": self.window("5h", 0),
        }}}}
        account = {"name": "codex-demo", "provider": "codex", "snap": snap, "status": "ready"}
        html = console._render_workbench([account], "", "csrf")
        self.assertEqual(html.count('class="mini-line"'), 2)
        self.assertNotIn("weekly", html)
        self.assertIn("1%", html)
        self.assertNotIn("<img", html)

    def test_event_precedence_expiry_unstarted_exhausted_and_recovery(self):
        account = {"provider": "codex", "wake": True, "enabled": True, "targets": None}
        full = dict(self.window(remaining=1), reset=None)
        empty = dict(self.window("weekly", 0), reset=2000)
        snap = {"cards": [{"status": "available", "expires": 1300},
                          {"status": "redeemed", "expires": 1100},
                          {"status": "available", "expires": 999}],
                "groups": {"codex": {"windows": {"full": full, "empty": empty}}}}
        self.assertEqual(console._account_event(account, snap, 1000), ("badge-amber", "重置卡 5分00秒后到期"))
        snap["cards"] = []
        self.assertIn("待唤醒", console._account_event(account, snap, 1000)[1])
        self.assertEqual(console._account_event(dict(account, targets={}), snap, 1000), ("badge-muted", "续订已关闭"))
        self.assertIn("暂停", console._account_event(dict(account, enabled=False), snap, 1000)[1])
        del snap["groups"]["codex"]["windows"]["full"]
        self.assertIn("额度耗尽", console._account_event(account, snap, 1000)[1])
        empty["reset"] = None
        self.assertIn("刷新时间未知", console._account_event(account, snap, 1000)[1])
        empty.update(remaining=0.2, reset=5000)
        self.assertIn("最近刷新", console._account_event(account, snap, 1000)[1])
        self.assertIn("刷新时间未知", console.fmt_reset_html(None, window=self.window(remaining=None)))

    def test_same_event_badge_is_shown_in_rail_and_overview(self):
        account = {"name": "codex-demo", "provider": "codex", "enabled": True, "snap": {
            "cards": [{"status": "available", "expires": 1600}], "groups": {}}}
        with mock.patch.object(console, "now", return_value=1000):
            badge = console._event_badge(account, account["snap"], 1000)
            self.assertIn(badge, console._render_workbench([account], "", "csrf"))
            self.assertIn(badge, console._account_overview_card(account, "csrf", 1000))


class AuthenticationBoundaryTests(unittest.TestCase):
    def test_full_auth_batch_reuses_slots_and_requires_admin_for_creation(self):
        class SlotDB(LoginDB):
            def execute(self, sql, args=()):
                if "status='awaiting_login'" in sql:
                    return FakeCursor([{"name": "existing"}])
                return super().execute(sql, args)

        database = SlotDB({})
        backend = auth.FullAuthBackend(0)
        server, devices = console.build_http_server(0, auth_backend=backend)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def post(path, role, **fields):
            session, csrf = backend.session_store.create_session(role, role)
            http = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                http.request("POST", path, urlencode(dict(fields, csrf=csrf)), {
                    "Cookie": f"qr_full_0={session}", "Origin": f"http://127.0.0.1:{port}",
                    "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
                })
                reply = http.getresponse()
                return reply.status, reply.read()
            finally:
                http.close()

        with mock.patch.object(console, "connect", return_value=database), \
                mock.patch.object(device, "add_account", return_value="new-slot") as add:
            batch = {"provider": "antigravity", "count": 2}
            self.assertEqual(post("/batch-login", "viewer", **batch)[0], 403)
            status, body = post("/batch-login", "operator", **batch)
            self.assertEqual(status, 403)
            self.assertIn("管理员", body.decode())
            self.assertEqual(devices.sessions, {})
            status, body = post("/batch-login", "operator", provider="antigravity", count=1)
            self.assertEqual(status, 200)
            self.assertEqual([item["slot"] for item in json.loads(body)["items"]], ["existing"])
            self.assertEqual(post("/batch-login", "operator", provider="antigravity", count=1)[0], 403)
            add.assert_not_called()
            devices.cancel("existing")
            status, body = post("/batch-login", "admin", **batch)
            self.assertEqual(status, 200)
            self.assertEqual([item["slot"] for item in json.loads(body)["items"]], ["existing", "new-slot"])
            add.assert_called_once()

            def remove_after_cancel(db, name):
                self.assertIs(db, database)
                self.assertEqual(devices.current(name)["status"], "cancelled")

            with mock.patch.object(console, "remove_account", side_effect=remove_after_cancel) as remove:
                self.assertEqual(post("/remove-account", "admin", name="existing", confirm="on")[0], 303)
                remove.assert_called_once_with(database, "existing")

    def test_ticket_is_single_use_across_processes_and_persists_after_restart(self):
        from quota_refresh import auth
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            ticket = auth.issue_ssh_ticket(key="test-key")
            program = (
                "import sys; from quota_refresh import auth; "
                "print(int(auth.verify_and_consume_ssh_ticket(sys.stdin.read(),key='test-key')))"
            )
            def consume(_):
                p = subprocess.run([sys.executable, "-B", "-c", program], input=ticket, text=True,
                                   capture_output=True, timeout=10, env=dict(os.environ, QR_STATE=tmp))
                self.assertEqual(p.returncode, 0, p.stderr)
                return int(p.stdout.strip())
            with ThreadPoolExecutor(max_workers=6) as pool:
                self.assertEqual(sum(pool.map(consume, range(6))), 1)
            self.assertFalse(auth.verify_and_consume_ssh_ticket(ticket, key="test-key"))
            (Path(tmp) / "ssh_tickets.sqlite3").write_bytes(b"corrupt")
            self.assertFalse(auth.verify_and_consume_ssh_ticket(auth.issue_ssh_ticket(key="test-key"), key="test-key"))

    def test_ticket_malformed_expired_unicode_and_redirect_validation(self):
        from quota_refresh import auth
        with mock.patch.object(auth.time, "time", return_value=1000):
            ticket = auth.issue_ssh_ticket(ttl=10, key="key")
        with mock.patch.object(auth.time, "time", return_value=1010):
            self.assertFalse(auth.verify_and_consume_ssh_ticket(ticket, key="key"))
        for value in ("1000.非ASCIIabcdefgh." + "0" * 32, "1" * 5000 + ".abcdefgh." + "0" * 32):
            self.assertFalse(auth.verify_and_consume_ssh_ticket(value, key="key"))
        for path in ("//evil.example", "/\\evil.example", "/%5cevil.example", "/%2fexample.com", "/a%0d%0aInjected:yes"):
            self.assertEqual(auth.sanitize_next_path(path), "/")
        self.assertEqual(auth.sanitize_next_path("/account?name=demo"), "/account?name=demo")
        for origin in ("https://evil.example", "http://127.0.0.1:8765@evil.example", "http://localhost:8765/a"):
            with self.assertRaises(ValueError):
                auth.issue_ssh_login_url(origin, key="key")

    def test_full_auth_fail_closed_scopes_hosts_and_invalid_cookie(self):
        from quota_refresh import auth
        store = auth.InMemorySessionStore()
        for role, scopes in (("unknown", None), ("viewer", ()), ("viewer", ("read", "admin"))):
            token, _ = store.create_session("u", role, scopes)
            self.assertNotIn("admin", store.resolve_session(token)["scopes"])
        self.assertIsNone(store.resolve_session("非ASCII"))
        store.revoke_session("非ASCII")
        full = auth.FullAuthBackend(8765, trusted_origins="https://console.example:8443,https://other.example")
        self.assertTrue(full.allowed_request({"Host": "console.example:8443", "Origin": "https://console.example:8443"}))
        self.assertFalse(full.allowed_request({"Host": "console.example:9876"}))
        self.assertFalse(full.allowed_request({"Host": "console.example:8443", "Origin": "https://other.example"}))
        ssh = auth.SshTunnelAuthBackend(8765, key="key")
        self.assertFalse(ssh.allowed_request({"Host": "localhost:8765@evil.example"}))
        self.assertFalse(ssh.allowed_request({"Host": "localhost:8765", "Origin": "https://evil.example"}))
        self.assertFalse(auth.AuthPrincipal("u", "unknown", "full", "csrf").can("admin"))
        deny = auth.FullAuthBackend(8765, verifier=lambda **kw: {"subject": "u", "role": "viewer", "scopes": []})
        result = deny.handle_auth_post("/auth/login", {"username": "u"}, {"Host": "127.0.0.1:8765"}, "ip", console.page, console.e)
        principal = deny.authenticate({"Cookie": result.headers["Set-Cookie"]})
        self.assertFalse(principal.can("read"))

    def test_rate_limiter_reserves_concurrent_attempts(self):
        from quota_refresh import auth
        from concurrent.futures import ThreadPoolExecutor
        limiter = auth.LoginRateLimiter(max_failures=3)
        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(lambda _: limiter.begin("same-client"), range(30)))
        self.assertEqual(sum(results), 3)

    def test_callback_rejects_wrong_host_port_path_duplicates_and_replay(self):
        for url in ("http://evil.example:1455/auth/callback?code=c&state=s",
                    "http://127.0.0.1:1457/auth/callback?code=c&state=s",
                    "?code=c&code=d&state=s", "?code=c&state=s&state=s"):
            with self.assertRaises(ValueError):
                device._parse_codex_callback_input(url, 1455, "/auth/callback", "s")
        for url in ("https://evil.example/oauth-callback?code=c&state=s",
                    "https://antigravity.google/oauth-callback?code=c&code=d&state=s"):
            with self.assertRaises(ValueError):
                device._parse_google_code_input(url, "s")
        mgr = device.DeviceLogins()
        try:
            mgr.start("demo", mode="browser")
            state = parse_qs(urlsplit(mgr.current("demo")["url"]).query)["state"][0]
            self.assertIsNone(mgr._claim_browser_state(state, "different-account"))
            self.assertIsNotNone(mgr._claim_browser_state(state, "demo"))
            self.assertIsNone(mgr._claim_browser_state(state, "demo"))
        finally:
            mgr.close()

    def test_cancel_during_credential_validation_preserves_old_account_for_both_providers(self):
        fake_jwt = _fake_jwt({"email": "demo@example.com", "sub": "user"})
        token = {"id_token": fake_jwt, "access_token": fake_jwt, "refresh_token": "test-refresh", "expires_in": 3600}
        for provider in ("codex", "antigravity"):
            login_db = LoginDB({"demo": (provider, {})})
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as tmp, \
                    mock.patch.object(profiles, "STATE", Path(tmp)), \
                    mock.patch.object(device, "_post_token_request", return_value=token), \
                    mock.patch.object(login, "connect", return_value=login_db):
                root = profiles.Profile("demo")
                root.activate("old-generation")
                mgr = device.DeviceLogins()
                try:
                    mode = "browser" if provider == "codex" else "google"
                    mgr.start("demo", mode=mode, provider=provider)
                    entry = mgr.sessions["demo"]
                    entry["status"] = "verifying"
                    client = providers.Codex if provider == "codex" else providers.Antigravity
                    method = "read" if provider == "codex" else "read_usage"
                    with mock.patch.object(client, method, side_effect=lambda **_kw: mgr.cancel("demo")):
                        exchange = mgr._exchange_codex_pkce if provider == "codex" else mgr._exchange_google_pkce
                        exchange("demo", entry, "test-code")
                    self.assertEqual(mgr.current("demo")["status"], "cancelled")
                    self.assertEqual(root.generation(), "old-generation")
                    self.assertEqual(login_db.due, [])
                    self.assertEqual(list((root.root / ("codex-sessions" if provider == "codex" else "google-sessions")).iterdir()), [])
                finally:
                    mgr.close()

    def test_listener_survives_active_session_and_verification_past_link_deadline(self):
        mgr = device.DeviceLogins()
        try:
            mgr.start("one", mode="browser")
            mgr.start("two", mode="browser")
            server = mgr._pkce_server
            mgr.cancel("one")
            self.assertIs(server, mgr._pkce_server)
            entry = mgr.sessions["two"]
            entry.update(status="verifying", until=time.monotonic() - 1)
            self.assertTrue(mgr.has_active())
            self.assertEqual(mgr.current("two")["status"], "verifying")
            mgr.start("two", mode="browser")
            self.assertIs(entry, mgr.sessions["two"])
            mgr._finish_entry(entry, "success")
            self.assertFalse(mgr.has_active())
            self.assertIsNone(mgr._pkce_server)
        finally:
            mgr.close()

    def test_batch_rejects_foreign_runner_and_start_failure_is_terminal(self):
        mgr = device.DeviceLogins()
        with self.assertRaises(ValueError):
            mgr.start_batch(mock.Mock(), "codex", 2, runner=profiles.RUNNER + "-elsewhere")
        with mock.patch.object(mgr, "_ensure_pkce_listener", side_effect=ProviderError("failed")):
            with self.assertRaises(ProviderError):
                mgr.start("demo", mode="browser")
        self.assertEqual(mgr.current("demo")["status"], "failed")
        self.assertFalse(mgr.has_active())

    def test_expired_google_credentials_refresh_and_provenance_cannot_redirect_tokens(self):
        bad = {"issuer": "https://auth.openai.com@evil.example", "client_id": "x"}
        self.assertEqual(login._resolve_codex_token_endpoint(bad), login.CODEX_TOKEN_URL)
        native = {"token": {"access_token": "expired", "refresh_token": "refresh", "expiry": "2001-01-01T00:00:00Z"}}
        with mock.patch.object(login, "_post_token_request", return_value={"access_token": "new", "expires_in": 3600}) as refresh:
            result = json.loads(login._build_antigravity_token_json(json.dumps(native)))
        refresh.assert_called_once()
        self.assertEqual(result["token"]["access_token"], "new")
        sent_form = refresh.call_args[0][1]
        self.assertEqual(sent_form["client_id"], SYNTHETIC_GOOGLE_ENV["QR_GOOGLE_CLIENT_ID"])
        self.assertEqual(sent_form["client_secret"], SYNTHETIC_GOOGLE_ENV["QR_GOOGLE_CLIENT_SECRET"])

    def test_google_oauth_client_config_from_env_file_and_unconfigured_guidance(self):
        self.assertFalse(hasattr(login, "GOOGLE_CLIENT_SECRET"))
        self.assertFalse(hasattr(login, "GOOGLE_CLIENT_ID"))
        for path in (Path(login.__file__), Path(device.__file__)):
            self.assertNotIn("GOCSPX" + "-", path.read_text(encoding="utf-8"))
        self.assertFalse(login.google_oauth_configured({}))
        with self.assertRaises(ValueError) as ctx:
            login.google_oauth_client_config({})
        self.assertIn("QR_GOOGLE_CLIENT_ID", str(ctx.exception))
        self.assertIn("QR_GOOGLE_CLIENT_SECRET_FILE", str(ctx.exception))
        self.assertIn("antigravity-login", str(ctx.exception))
        self.assertEqual(login.google_oauth_client_config(SYNTHETIC_GOOGLE_ENV),
                         (SYNTHETIC_GOOGLE_ENV["QR_GOOGLE_CLIENT_ID"], SYNTHETIC_GOOGLE_ENV["QR_GOOGLE_CLIENT_SECRET"]))
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "google-client-secret"
            secret_file.write_text("synthetic-file-secret\n", encoding="utf-8")
            env = {"QR_GOOGLE_CLIENT_ID": "cid-synthetic", "QR_GOOGLE_CLIENT_SECRET": "ignored-inline",
                   "QR_GOOGLE_CLIENT_SECRET_FILE": str(secret_file)}
            self.assertEqual(login.google_oauth_client_config(env), ("cid-synthetic", "synthetic-file-secret"))
            self.assertTrue(login.google_oauth_configured(env))
            missing = dict(env, QR_GOOGLE_CLIENT_SECRET_FILE=str(Path(tmp) / "absent"))
            self.assertFalse(login.google_oauth_configured(missing))

        far_future = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with mock.patch.dict(os.environ, {"QR_GOOGLE_CLIENT_ID": "", "QR_GOOGLE_CLIENT_SECRET": "", "QR_GOOGLE_CLIENT_SECRET_FILE": ""}), \
                mock.patch.object(login, "_post_token_request", side_effect=AssertionError("must not refresh")):
            # Valid, unexpired access_token imports without any OAuth client configuration.
            fresh = {"token": {"access_token": "still-valid", "refresh_token": "refresh", "expiry": far_future}}
            ok = json.loads(login._build_antigravity_token_json(json.dumps(fresh)))
            self.assertEqual(ok["token"]["access_token"], "still-valid")
            # Refresh-needing import fails with actionable guidance instead of a hard-coded client.
            expired = {"token": {"access_token": "expired", "refresh_token": "refresh", "expiry": "2001-01-01T00:00:00Z"}}
            with self.assertRaises(ProviderError) as perr:
                login._build_antigravity_token_json(json.dumps(expired))
            self.assertIn("QR_GOOGLE_CLIENT_ID", str(perr.exception))
            # Inline Google web OAuth refuses to start (and registers no session) when unconfigured.
            mgr = device.DeviceLogins()
            with self.assertRaises(ValueError):
                mgr.start("antigravity-main", mode="google", provider="antigravity")
            self.assertEqual(mgr.current("antigravity-main"), {})
            # Codex browser OAuth is unaffected.
            mgr.start("codex-main", mode="browser", provider="codex")
            self.assertIn("auth.openai.com", mgr.current("codex-main")["url"])
            mgr.close()
        mgr2 = device.DeviceLogins()
        try:
            mgr2.start("antigravity-main", mode="google", provider="antigravity")
            url = mgr2.current("antigravity-main")["url"]
            self.assertIn("client_id=synthetic-test-client.apps.example.invalid", url)
            self.assertNotIn("synthetic-test-client-secret-value", url)
        finally:
            mgr2.close()

    def test_powershell_quoting_and_config_port_validation_without_ssh(self):
        import shutil
        repo_root = Path(__file__).resolve().parent.parent
        qr_ps1 = repo_root / "deploy" / "quota-refresh.ps1"
        qr_sh = repo_root / "deploy" / "quota-refresh.sh"
        self.assertTrue(qr_ps1.is_file())
        self.assertTrue(qr_sh.is_file())
        self.assertFalse((repo_root / "deploy" / "oci.ps1").exists())
        self.assertFalse((repo_root / "deploy" / "oci.example.json").exists())
        self.assertTrue((repo_root / "deploy" / "remote.example.json").is_file())
        pwsh = shutil.which("pwsh")
        source = qr_ps1.read_text(encoding="utf8")
        escaped = source.split("function ConvertTo-PosixSingleQuoted", 1)[1].split("\nfunction ", 1)[0]
        if pwsh is None:
            posix_sh = shutil.which("sh")
            self.assertIsNotNone(posix_sh)
            py_quoted = "'" + "x';echo injected;#".replace("'", "'\"'\"'") + "'"
            res = subprocess.run([posix_sh, "-c", f"printf '%s' {py_quoted}"], capture_output=True, text=True, timeout=5)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout, "x';echo injected;#")
            return
        script = "function ConvertTo-PosixSingleQuoted" + escaped + "\nConvertTo-PosixSingleQuoted 'x'';echo injected;#'"
        result = subprocess.run([pwsh, "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "'x'\"'\"';echo injected;#'")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            appdata = tmp_path / "appdata"
            home_dir = tmp_path / "home"
            appdata.mkdir()
            home_dir.mkdir()
            env = {k: v for k, v in os.environ.items() if not k.startswith("QR_")}
            env["LOCALAPPDATA"] = str(appdata)
            env["HOME"] = str(home_dir)
            env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
            # Verify auto-install to fixed user-directory absolute path + client.json metadata
            inst_res = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(qr_ps1), "install-local"],
                env=env, cwd=str(tmp_path), capture_output=True, text=True, timeout=12,
            )
            self.assertEqual(inst_res.returncode, 0, inst_res.stderr)
            inst_out = json.loads(inst_res.stdout)
            self.assertTrue(Path(inst_out["installed_script"]).is_file())
            client_meta = json.loads((Path(inst_out["config_path"]).parent / "client.json").read_text(encoding="utf-8"))
            self.assertEqual(Path(client_meta["projectDir"]).resolve(), repo_root.resolve())
            config = tmp_path / "remote.json"
            config.write_text(json.dumps({"localPort": 65536}), encoding="utf8")
            result = subprocess.run([pwsh, "-NoProfile", "-File", inst_out["installed_script"], "status",
                                     "-Server", "test.invalid", "-ConfigPath", str(config)],
                                    env=env, cwd=str(tmp_path), capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("LocalPort must be between", result.stderr)

            # Reject LocalPort == OAuthPort on console when -OAuthForward is explicitly enabled
            same_port = subprocess.run(
                [pwsh, "-NoProfile", "-File", inst_out["installed_script"], "console",
                 "-Server", "my_ssh_alias", "-LocalPort", "1455", "-OAuthPort", "1455", "-OAuthForward"],
                env=env, cwd=str(tmp_path), capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(same_port.returncode, 0)
            self.assertIn("LocalPort and OAuthPort cannot be the same", same_port.stderr)

            # Reject missing IdentityFile before invoking ssh
            missing_key = subprocess.run(
                [pwsh, "-NoProfile", "-File", inst_out["installed_script"], "status",
                 "-Server", "my_ssh_alias", "-IdentityFile", str(tmp_path / "does_not_exist.key")],
                env=env, cwd=str(tmp_path), capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(missing_key.returncode, 0)
            self.assertIn("SSH IdentityFile does not exist", missing_key.stderr)

        # Static SSH hardening & opt-in 1455 invariants across both .ps1 and .sh
        sh_source = qr_sh.read_text(encoding="utf8")
        for src_name, src in (("ps1", source), ("sh", sh_source)):
            for required in (
                "ForwardAgent=no",
                "ForwardX11=no",
                "PermitLocalCommand=no",
                "TCPKeepAlive=yes",
                "IdentitiesOnly=yes",
                "ClearAllForwardings=yes",
                "RequestTTY=no",
                "ExitOnForwardFailure=yes",
                "opt_in_off",
            ):
                self.assertIn(required, src, f"{src_name} missing {required}")
            self.assertNotIn("1457", src, f"{src_name} should not forward legacy port 1457")
        self.assertIn("[switch]$OAuthForward", source)
        self.assertIn("--oauth-forward", sh_source)
        posix_sh = shutil.which("sh")
        if posix_sh:
            chk = subprocess.run([posix_sh, "-n", str(qr_sh)], capture_output=True, text=True, timeout=5)
            self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_console_launcher_health_process_and_ticket_output(self):
        import shutil
        from http.server import BaseHTTPRequestHandler, HTTPServer

        script_path = Path(__file__).resolve().parents[1] / "deploy" / "quota-refresh.ps1"
        pwsh = shutil.which("pwsh")
        if not pwsh:
            # Linux runners without pwsh exercise static invariants; Windows exercises the PowerShell process below.
            source = script_path.read_text(encoding="utf-8")
            self.assertIn("$handler.UseProxy = $false", source)
            self.assertIn("$handler.AllowAutoRedirect = $false", source)
            self.assertIn("Open-TunnelConsole $tunnel", source)
            return

        paths = []
        responses = iter(("auto", "manual", "reconnect", "bad-status", "bad-body", "redirect", "bad-csp", "no-nosniff", "exit-during-health"))
        csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

        class Health(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                paths.append(self.path)
                mode = next(responses, "unexpected")
                self.send_response({"bad-status": 503, "redirect": 302}.get(mode, 200))
                if mode == "redirect":
                    self.send_header("Location", "/different")
                if mode != "no-nosniff":
                    self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src *" if mode == "bad-csp" else csp)
                if mode == "exit-during-health":
                    signal.touch()
                    time.sleep(0.3)
                self.end_headers()
                self.wfile.write(b"wrong" if mode == "bad-body" else b"ok")

        server = HTTPServer(("127.0.0.1", 0), Health)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        # Use the installed PowerShell and real child handles. Replace only the SSH
        # executable and browser launch. The HTTP requests stay on loopback.
        script = """
$ErrorActionPreference = 'Stop'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($env:QR_TEST_SCRIPT, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'PowerShell syntax error' }
foreach ($decl in $ast.FindAll({param($n)
    $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Start-ConsoleTunnel','Open-TunnelConsole'
}, $true)) { . ([scriptblock]::Create($decl.Extent.Text)) }
function Get-Command($Name,$CommandType) { if ($Name -ne 'ssh') { throw 'unexpected binary' }; @{Source=$env:QR_TEST_PYTHON} }
function Start-Process($FilePath) {
    if ($FilePath -cne $entry) { throw 'unexpected browser address' }
    $script:opened++
}
$origin = $env:QR_TEST_ORIGIN
$entry = $origin + '/auth/ssh?ticket=test-ticket'
foreach ($case in 'auto','manual','reconnect','bad-status','bad-body','redirect','bad-csp','no-nosniff','exit-during-health','early-exit','wrong-ready') {
    $script:opened = 0
    $program = "import sys; print('quota-refresh-forward-ready', flush=True); sys.stdin.read()"
    if ($case -eq 'wrong-ready') { $program = "print('wrong', flush=True); input()" }
    if ($case -eq 'early-exit') { $program = "print('quota-refresh-forward-ready', flush=True)" }
    if ($case -eq 'exit-during-health') { $program = $env:QR_TEST_WATCH }
    $tunnel = Start-ConsoleTunnel @('-u','-c',$program)
    try {
        if ($case -eq 'early-exit') { $tunnel.WaitForExit() }
        $success = $true
        try { Open-TunnelConsole $tunnel $origin $entry -NoBrowser:($case -eq 'manual') -Reconnect:($case -eq 'reconnect') }
        catch { $success = $false; Write-Output $_.Exception.Message }
        if ($success -ne ($case -in 'auto','manual','reconnect') -or $opened -ne [int]($case -eq 'auto')) {
            throw "Unexpected result for $case (success=$success, opened=$opened)"
        }
    } finally {
        $tunnel.StandardInput.Close()
        if (-not $tunnel.HasExited -and -not $tunnel.WaitForExit(1000)) { $tunnel.Kill() }
        $tunnel.Dispose()
    }
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            signal = Path(temporary) / "tunnel-exit"
            watch = ("import os, time\nprint('quota-refresh-forward-ready', flush=True)\n"
                     "while not os.path.exists(os.environ['QR_TEST_SIGNAL']): time.sleep(0.01)")
            origin = f"http://127.0.0.1:{server.server_port}"
            env = dict(os.environ, QR_TEST_SCRIPT=str(script_path), QR_TEST_PYTHON=sys.executable,
                       QR_TEST_ORIGIN=origin, QR_TEST_WATCH=watch, QR_TEST_SIGNAL=str(signal))
            result = subprocess.run([pwsh, "-NoProfile", "-Command", script], env=env, capture_output=True, text=True, timeout=35)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((result.stdout + result.stderr).count("?ticket="), 1)
        self.assertEqual(paths, ["/health"] * 9)

    def test_remove_account_matches_native_and_cockpit_logout_semantics(self):
        fake_jwt = _fake_jwt({"email": "clean@example.com", "https://api.openai.com/auth": {"chatgpt_account_id": "ws-c"}})
        payload = json.dumps({"tokens": {"id_token": fake_jwt, "access_token": fake_jwt, "refresh_token": "rt-c"}})
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            codex_bin = fake_bin / "codex"
            codex_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(codex_bin, 0o755)
            login_db = LoginDB({
                "codex-local": ("codex", {}),
                "codex-cockpit": ("codex", {}),
                "agy-local": ("antigravity", {}),
            })
            with mock.patch.object(profiles, "STATE", tmp_path / "state"), \
                    mock.patch.object(profiles, "BIN", fake_bin), \
                    mock.patch.object(login, "connect", return_value=login_db), \
                    mock.patch.object(providers.Codex, "read", return_value={"identity": {"user": "u"}}), \
                    mock.patch.object(providers.Antigravity, "read_usage", return_value={"email": "a@example.com", "groups": {}}), \
                    mock.patch.object(os, "access", return_value=True):
                # 1) Locally originated Codex grant (PKCE): runs native `codex logout` AND deletes profile dir
                login.import_auth("codex-local", "codex", payload, external_import=False)
                self.assertTrue((tmp_path / "state" / "accounts" / "codex-local").is_dir())
                with mock.patch("quota_refresh.login.subprocess.run") as run_logout:
                    login.purge_account_credentials("codex-local", "codex")
                self.assertEqual(run_logout.call_count, 1)
                args_passed = run_logout.call_args[0][0]
                env_passed = run_logout.call_args[1]["env"]
                self.assertEqual(args_passed[1:], ["-c", 'cli_auth_credentials_store="file"', "logout"])
                self.assertNotIn("QR_SESSION_SEED", env_passed)
                self.assertFalse((tmp_path / "state" / "accounts" / "codex-local").exists())

                # 2) Cockpit-imported Codex grant: skips upstream `codex logout` so shared tokens survive, wipes local files
                login.import_auth("codex-cockpit", "codex", payload, external_import=True)
                self.assertTrue((tmp_path / "state" / "accounts" / "codex-cockpit").is_dir())
                with mock.patch("quota_refresh.login.subprocess.run") as run_cockpit:
                    login.purge_account_credentials("codex-cockpit", "codex")
                run_cockpit.assert_not_called()
                self.assertFalse((tmp_path / "state" / "accounts" / "codex-cockpit").exists())

                # 3) Antigravity grant: local-only cleanup matching native `agy /logout` and Cockpit
                agy_doc = json.dumps({"token": {"access_token": "ya29.x", "refresh_token": "1//g", "expiry": "2099-01-01T00:00:00Z"}})
                login.import_auth("agy-local", "antigravity", agy_doc, external_import=False)
                self.assertTrue((tmp_path / "state" / "accounts" / "agy-local").is_dir())
                login.purge_account_credentials("agy-local", "antigravity")
                self.assertFalse((tmp_path / "state" / "accounts" / "agy-local").exists())

    def test_oauth_requests_reject_redirects_and_provenance_is_sanitized(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        redirect_target_hits = []

        class RedirectTrap(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length > 0:
                    self.rfile.read(length)
                if self.path == "/trap":
                    redirect_target_hits.append(self.headers.get("Authorization") or "body-leaked")
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"access_token":"leaked"}')
                    return
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/trap")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                self.do_POST()

        srv = HTTPServer(("127.0.0.1", 0), RedirectTrap)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        self.addCleanup(t.join, 3)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base_url = f"http://127.0.0.1:{srv.server_port}"

        with self.assertRaisesRegex(ProviderError, "HTTP 307"):
            login._post_token_request(base_url + "/token", {"refresh_token": "secret-rt"}, {})
        self.assertEqual(redirect_target_hits, [])

        # Provenance strips injected fields for allowlisted official pair and rejects malformed/incomplete/non-official values
        jwt = _fake_jwt({"sub": "u1", "https://api.openai.com/auth": {"chatgpt_account_id": "ws1"}})
        dirty_doc = json.dumps({
            "tokens": {
                "id_token": jwt,
                "access_token": jwt,
                "refresh_token": "rt-clean",
                "oauth_provenance": {
                    "issuer": "https://auth.openai.com",
                    "client_id": login.CODEX_CLIENT_ID,
                    "injected_secret": "must_be_dropped",
                },
            }
        })
        rendered = json.loads(login._build_codex_auth_json(dirty_doc))
        self.assertEqual(
            rendered["tokens"]["oauth_provenance"],
            {"issuer": "https://auth.openai.com", "client_id": login.CODEX_CLIENT_ID},
        )
        for bad_prov in (
            {"issuer": "https://auth.openai.com", "client_id": "bad client id"},
            {"issuer": "https://auth.openai.com", "client_id": "app_unlisted_id"},
            {"issuer": "https://auth.openai.com"},
            {"client_id": login.CODEX_CLIENT_ID},
            {"issuer": "https://evil.example", "client_id": login.CODEX_CLIENT_ID},
        ):
            bad_doc = json.dumps({"tokens": {"id_token": jwt, "access_token": jwt, "refresh_token": "rt-clean", "oauth_provenance": bad_prov}})
            with self.assertRaises(ValueError):
                login._build_codex_auth_json(bad_doc)

    def test_ssh_logout_revokes_cookie_rate_limits_key_guesses_and_cleans_fds_and_env(self):
        import socket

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
            limiter = auth.LoginRateLimiter(max_failures=2, window_seconds=300)
            backend = auth.SshTunnelAuthBackend(0, key="a" * 40, session_seed="seed1", rate_limiter=limiter)
            srv, _ = console.build_http_server(0, "127.0.0.1", auth_backend=backend)
            port = srv.server_address[1]
            backend.port = port
            backend.cookie_name = f"qr_admin_{port}"
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self.addCleanup(t.join, 3)
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

            # 1) Brute-force key guesses on POST /session hit 429 after max_failures
            for expected in (403, 403, 429):
                c = HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    c.request("POST", "/session", urlencode({"key": "wrong"}), {"Origin": f"http://127.0.0.1:{port}"})
                    r = c.getresponse()
                    r.read()
                    self.assertEqual(r.status, expected)
                finally:
                    c.close()

            # 2) Valid ticket sign-in stays valid without expiry, but explicit /auth/logout revokes old cookie server-side
            ticket = auth.issue_ssh_ticket(key="a" * 40)
            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("GET", f"/auth/ssh?ticket={ticket}")
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 303)
                cookie_hdr = r.getheader("Set-Cookie").split(";", 1)[0]
            finally:
                c.close()

            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("GET", "/", headers={"Cookie": cookie_hdr})
                html = c.getresponse().read().decode("utf-8")
                self.assertIn("调度总览", html)
                csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)
            finally:
                c.close()

            # Sec-Fetch-Site: cross-site is rejected on POST even when Origin header is absent
            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("POST", "/auth/logout", urlencode({"csrf": csrf}), {
                    "Cookie": cookie_hdr, "Sec-Fetch-Site": "cross-site",
                })
                self.assertEqual(c.getresponse().status, 403)
            finally:
                c.close()

            # Legitimate logout rotates epoch; replaying old cookie is now unauthenticated
            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("POST", "/auth/logout", urlencode({"csrf": csrf}), {
                    "Cookie": cookie_hdr, "Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin",
                })
                self.assertEqual(c.getresponse().status, 303)
            finally:
                c.close()

            c = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                c.request("GET", "/auth/status", headers={"Cookie": cookie_hdr})
                st = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertFalse(st["authenticated"])
            finally:
                c.close()

            # 3) _InheritedHTTPServer closes duplicate raw inherited_fd (POSIX); detect_binary_version scrubs QR_* env
            if os.name == "posix":
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener.bind(("127.0.0.1", 0))
                listener.listen(4)
                dup_fd = os.dup(listener.fileno())
                try:
                    inh_srv, _ = console.build_http_server(listener.getsockname()[1], "127.0.0.1", inherited_fd=dup_fd, auth_backend=backend)
                    try:
                        with self.assertRaises(OSError):
                            os.fstat(dup_fd)  # Raw duplicate closed immediately!
                    finally:
                        inh_srv.server_close()
                finally:
                    listener.close()

            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            (fake_bin / "agy").write_text("#!/bin/sh\n", encoding="utf-8")
            providers._BIN_VERSION_CACHE.clear()
            with mock.patch.object(profiles, "BIN", fake_bin), \
                    mock.patch.dict(os.environ, {"QR_SESSION_SEED": "secret-seed", "QR_DB_PASSWORD_FILE": "/secret/pw"}), \
                    mock.patch("subprocess.check_output", return_value="1.5.20\n") as chk_ver:
                self.assertEqual(providers.detect_binary_version("agy"), "1.5.20")
                sub_env = chk_ver.call_args[1]["env"]
                self.assertNotIn("QR_SESSION_SEED", sub_env)
                self.assertNotIn("QR_DB_PASSWORD_FILE", sub_env)

    def test_ssh_session_accepts_url_ticket_key_and_loopback_only_client_hints(self):
        self.assertEqual(auth.DEFAULT_SSH_TICKET_TTL, 300)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            key_val = auth.console_key()
            # Reject relative or control-character paths; store valid absolute paths for both platforms
            self.assertEqual(auth.record_ssh_client_hint(client_script="relative/path.ps1", installed_script="bad\npath"), {})
            win_inst = r"C:\Users\you\AppData\Local\QuotaRefresh\quota-refresh.ps1"
            win_repo = r"D:\Projects\quota-refresh\deploy\quota-refresh.ps1"
            sh_inst = "/home/you/.local/bin/quota-refresh.sh"
            auth.record_ssh_client_hint(client_script=win_repo, installed_script=win_inst)
            auth.record_ssh_client_hint(installed_script=sh_inst)

            ssh_backend = auth.SshTunnelAuthBackend(8765, key=key_val, session_seed="seed-ssh")
            ssh_login_html = ssh_backend.render_login_page(
                console.page, console.e, headers={"Host": "127.0.0.1:18765"}
            )
            self.assertIn(win_inst, ssh_login_html)
            self.assertIn(win_repo, ssh_login_html)
            self.assertIn(sh_inst, ssh_login_html)
            self.assertIn("/usr/local/bin/quota-refresh console-url --origin http://127.0.0.1:18765", ssh_login_html)
            self.assertNotIn("oci.ps1", ssh_login_html.lower())

            # Public / full login page MUST NEVER leak local client hint paths
            full_backend = auth.FullAuthBackend(9443, key=key_val, verifier=lambda *_: None, public=True)
            pub_login_html = full_backend.render_login_page(
                console.page, console.e, is_tls=True, headers={"Host": "203.0.113.10:9443"}
            )
            self.assertNotIn(win_inst, pub_login_html)
            self.assertNotIn(win_repo, pub_login_html)
            self.assertNotIn(sh_inst, pub_login_html)
            self.assertNotIn("oci.ps1", pub_login_html.lower())

            # POST /session accepts: 1) full console-url, 2) raw ticket, 3) persistent console-key; blocks ticket replay
            full_url = auth.issue_ssh_login_url(origin="http://127.0.0.1:8765", next_path="/trash", key=key_val)
            r1 = ssh_backend.handle_auth_post(
                "/session", {"key": f"Single-use console login (300s): {full_url}", "next": "/"},
                {"Host": "127.0.0.1:8765"}, "127.0.0.1", console.page, console.e,
            )
            self.assertEqual(r1.status, 303)
            self.assertEqual(r1.headers.get("Location"), "/trash")
            self.assertIn("qr_admin_8765=", r1.headers.get("Set-Cookie", ""))

            r1_replay = ssh_backend.handle_auth_post(
                "/session", {"key": full_url, "next": "/"},
                {"Host": "127.0.0.1:8765"}, "127.0.0.1", console.page, console.e,
            )
            self.assertEqual(r1_replay.status, 403)
            self.assertIn("已过期或已被使用", r1_replay.body)

            raw_ticket = auth.issue_ssh_ticket(key=key_val)
            r2 = ssh_backend.handle_auth_post(
                "/session", {"key": raw_ticket, "next": "/settings"},
                {"Host": "127.0.0.1:8765"}, "127.0.0.1", console.page, console.e,
            )
            self.assertEqual(r2.status, 303)
            self.assertEqual(r2.headers.get("Location"), "/settings")

            r3 = ssh_backend.handle_auth_post(
                "/session", {"key": f"  {key_val}\n", "next": "/"},
                {"Host": "127.0.0.1:8765"}, "127.0.0.1", console.page, console.e,
            )
            self.assertEqual(r3.status, 303)
            self.assertEqual(r3.headers.get("Location"), "/")


class ConsoleOAuthAndUxRegressionTests(unittest.TestCase):
    def test_loopback_auto_callback_for_codex_and_google_without_1455_and_idempotent_replay(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            key_val = "loopback-key-0123456789abcdef"
            ssh_backend = auth.SshTunnelAuthBackend(8765, key=key_val, session_seed="seed-loopback")
            cookie_val, csrf_val = ssh_backend._tokens()
            db_rows = {
                "codex_exp": {
                    "name": "codex_exp", "provider": "codex", "runner": profiles.RUNNER,
                    "status": "needs_login", "enabled": True, "wake": True, "redeem": False,
                    "smart_redeem": False, "poll_seconds": 300, "min_poll_seconds": 60,
                    "accel_ratio": 0.25, "lead_seconds": 300, "error": "auth_expired",
                    "failures": 2, "due_at": 4102444800,
                },
                "agy_exp": {
                    "name": "agy_exp", "provider": "antigravity", "runner": profiles.RUNNER,
                    "status": "needs_login", "enabled": True, "wake": True, "redeem": False,
                    "smart_redeem": False, "poll_seconds": 300, "min_poll_seconds": 60,
                    "accel_ratio": 0.25, "lead_seconds": 300, "error": "auth_expired",
                    "failures": 1, "due_at": 4102444800,
                },
            }

            class MiniDB(LoginDB):
                def __init__(self):
                    super().__init__(db_rows)

                def execute(self, sql, args=()):
                    if "FROM accounts WHERE name=%s" in sql:
                        row = db_rows.get(args[0])
                        return FakeCursor([row] if row else [])
                    if "FROM accounts" in sql:
                        return FakeCursor(list(db_rows.values()))
                    return FakeCursor([])

            def fake_import(name, provider, raw, **kwargs):
                db_rows[name]["status"] = "ready"
                db_rows[name]["error"] = None
                return name

            server, devices = console.build_http_server(0, "127.0.0.1", auth_backend=ssh_backend)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                with mock.patch.object(console, "connect", side_effect=lambda: MiniDB()), \
                        mock.patch.object(device, "_post_token_request", return_value={"access_token": "at", "refresh_token": "rt", "id_token": "it"}), \
                        mock.patch.object(device, "import_auth", side_effect=fake_import), \
                        mock.patch.object(devices, "_ensure_pkce_listener", side_effect=AssertionError("must not bind 1455 on SSH loopback")):
                    for acct_name, expected_host in (("codex_exp", "auth.openai.com"), ("agy_exp", "accounts.google.com")):
                        # 1. POST /login with go=1 from localhost:<port> canonicalizes redirect_uri to 127.0.0.1:<port>
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        form_body = urlencode({"csrf": csrf_val, "name": acct_name, "go": "1"})
                        conn.request(
                            "POST", "/login", form_body,
                            headers={
                                "Host": f"localhost:{port}",
                                "Origin": f"http://localhost:{port}",
                                "Cookie": f"{ssh_backend.cookie_name}={cookie_val}",
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                        )
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 303)
                        self.assertEqual(resp.headers.get("Location"), f"/login-launch?name={acct_name}")
                        cur = devices.current(acct_name)
                        self.assertTrue(cur["auto_callback"])
                        self.assertEqual(cur["callback_port"], port)
                        parsed_auth = urlsplit(cur["url"])
                        self.assertEqual(parsed_auth.hostname, expected_host)
                        qs = parse_qs(parsed_auth.query)
                        self.assertEqual(qs["redirect_uri"][0], f"http://127.0.0.1:{port}/auth/callback")
                        state = qs["state"][0]
                        conn.close()

                        # 2. First GET /login-launch serves immediate meta-refresh to provider; second GET (Back) goes to /account#login
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        conn.request(
                            "GET", f"/login-launch?name={acct_name}",
                            headers={"Host": f"127.0.0.1:{port}", "Cookie": f"{ssh_backend.cookie_name}={cookie_val}"},
                        )
                        r_go = conn.getresponse()
                        html_go = r_go.read().decode("utf-8")
                        self.assertEqual(r_go.status, 200)
                        self.assertIn(f'content="0;url=https://{expected_host}/', html_go)
                        conn.request(
                            "GET", f"/login-launch?name={acct_name}",
                            headers={"Host": f"127.0.0.1:{port}", "Cookie": f"{ssh_backend.cookie_name}={cookie_val}"},
                        )
                        r_back = conn.getresponse()
                        r_back.read()
                        self.assertEqual(r_back.status, 303)
                        self.assertEqual(r_back.headers.get("Location"), f"/account?name={acct_name}#login")
                        conn.close()

                        # 3. GET /auth/callback WITHOUT cookie completes synchronously and returns 200 meta-refresh (SameSite=Strict safe!)
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        cb_path = "/auth/callback?" + urlencode({"code": "code123", "state": state})
                        conn.request("GET", cb_path, headers={"Host": f"127.0.0.1:{port}"})
                        r_cb = conn.getresponse()
                        html_cb = r_cb.read().decode("utf-8")
                        self.assertEqual(r_cb.status, 200)
                        self.assertIn("授权校验通过", html_cb)
                        self.assertIn(f"http://localhost:{port}/account?name={acct_name}&amp;notice=auth_ok", html_cb)
                        self.assertEqual(db_rows[acct_name]["status"], "ready")

                        # 4. Replaying/refreshing the same callback URL is idempotent (200 OK, no meta-refresh trap, no 400!)
                        conn.request("GET", cb_path, headers={"Host": f"127.0.0.1:{port}"})
                        r_rep = conn.getresponse()
                        html_rep = r_rep.read().decode("utf-8")
                        self.assertEqual(r_rep.status, 200)
                        self.assertIn("授权已完成", html_rep)
                        self.assertNotIn('http-equiv="refresh"', html_rep)
                        conn.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_public_listener_never_enables_console_auth_callback(self):
        cfg = auth.PublicListenerConfig(
            bind="127.0.0.1", port=8443,
            origins=["http://127.0.0.1:8443"],
            trust_proxy=False, allow_http=True,
        )
        backend = auth.build_public_backend(cfg)
        server, devices = console.build_http_server(0, "127.0.0.1", auth_backend=backend)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/auth/callback?code=x&state=y", headers={"Host": "127.0.0.1:8443"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            # Must go to normal public login page instead of invoking handle_console_callback.
            self.assertEqual(resp.status, 200)
            self.assertNotIn("授权未完成", body)
            self.assertNotIn("授权校验通过", body)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_batch_login_preserves_back_shows_completion_and_idempotent_submit(self):
        devices = device.DeviceLogins()
        slots = ["codex_pending_aaaa1111", "codex_pending_bbbb2222"]
        db_state = {
            slots[0]: {"name": slots[0], "provider": "codex", "runner": profiles.RUNNER, "status": "awaiting_login", "enabled": True},
            slots[1]: {"name": slots[1], "provider": "codex", "runner": profiles.RUNNER, "status": "awaiting_login", "enabled": True},
        }

        class BatchDB(LoginDB):
            def __init__(self):
                super().__init__(db_state)

            def execute(self, sql, args=()):
                if "FROM accounts WHERE name=%s" in sql:
                    row = db_state.get(args[0])
                    return FakeCursor([row] if row else [])
                if "FROM account_redirects" in sql:
                    return FakeCursor([])
                if "FROM accounts" in sql:
                    return FakeCursor(list(db_state.values()))
                return FakeCursor([])

        db = BatchDB()
        items = devices.start_batch(
            db, "codex", 2, runner=profiles.RUNNER, allow_create=False,
            callback_origin="http://127.0.0.1:8765", return_origin="http://127.0.0.1:8765",
        )
        self.assertEqual(len(items), 2)
        self.assertTrue(all(it["auto_callback"] for it in items))
        # Connect page exposes active batch recovery link so user never loses remaining links.
        connect_html = console_pages.connect_page(
            db, "csrf-tok", {"provider": "codex"}, devices=devices, imports=console.ImportJobs(),
            fetch_rows=lambda _db: list(db_state.values()),
        )
        self.assertIn("继续", connect_html)
        self.assertIn("/batch-login?slots=", connect_html)

        # Batch page includes field("back", refresh_href) in manual callback forms, has right-aligned dismiss button, and no 10s wipe timer.
        batch_html = console.batch_login_page(db, slots, "csrf-tok", devices)
        self.assertIn('name="back" value="/batch-login?slots=', batch_html)
        self.assertIn("打开授权页", batch_html)
        self.assertIn('action="/login-cancel"', batch_html)
        self.assertIn('class="icon-btn dismiss-btn"', batch_html)
        self.assertNotIn('http-equiv="refresh"', batch_html)

        # Mark one slot complete -> header offers bulk "关闭剩余未用（1）" button to close leftover unused links.
        slot0_state = devices.sessions[slots[0]]["_state"]
        devices._finish_entry(devices.sessions[slots[0]], "success", "", final_name=slots[0])
        db_state[slots[0]]["status"] = "ready"
        mid_html = console.batch_login_page(db, slots, "csrf-tok", devices)
        self.assertIn("关闭剩余未用（1）", mid_html)

        # Mark both slots complete -> shows completion banner; mismatched callback is rejected while exact state is idempotent.
        devices._finish_entry(devices.sessions[slots[1]], "success", "", final_name=slots[1])
        db_state[slots[1]]["status"] = "ready"
        with self.assertRaises(ValueError):
            devices.submit_callback(slots[0], "anything")
        res = devices.submit_callback(slots[0], f"http://127.0.0.1:8765/auth/callback?code=c1&state={slot0_state}")
        self.assertEqual(res["status"], "success")
        done_html = console.batch_login_page(db, slots, "csrf-tok", devices)
        self.assertIn("本批全部 2 个授权链接已完成核验并激活", done_html)
        self.assertIn("查看账号列表", done_html)

    def test_upcoming_events_uses_quota_refresh_wording(self):
        single_snap = {
            "email": "u@example.com",
            "groups": {
                "codex": {
                    "windows": {
                        "five_hour": {"label": "5h", "remaining": 0.4, "unit": "fraction", "reset": 5000, "window_minutes": 300},
                    }
                }
            },
        }
        multi_snap = {
            "email": "u@example.com",
            "groups": {
                "Gemini Models": {
                    "windows": {
                        "five_hour": {"label": "5h", "remaining": 0.4, "unit": "fraction", "reset": 5000, "window_minutes": 300},
                    }
                },
                "Claude and GPT models": {
                    "windows": {
                        "five_hour": {"label": "5h", "remaining": 0.6, "unit": "fraction", "reset": 6000, "window_minutes": 300},
                    }
                },
            },
        }
        acct_single = {"name": "a_single", "provider": "codex", "enabled": True, "wake": True, "status": "ready", "snap": single_snap}
        acct_multi = {"name": "a_multi", "provider": "antigravity", "enabled": True, "wake": False, "status": "ready", "snap": multi_snap}
        ev_single = console._upcoming_events(LoginDB({}), [acct_single], 1000)
        ev_multi = console._upcoming_events(LoginDB({}), [acct_multi], 1000)
        self.assertEqual(ev_single[0][2], "5h 额度刷新")
        self.assertEqual(ev_multi[0][2], "Gemini Models · 5h 额度刷新")
        self.assertNotIn("恢复", ev_single[0][2])
        self.assertNotIn("恢复", ev_multi[0][2])

    def test_account_card_uses_single_row_pool_toggle_and_popover_without_nested_forms(self):
        snap = {
            "email": "ultra-user@example.com",
            "plan": "ultra",
            "groups": {
                "Gemini Models": {
                    "windows": {
                        "five_hour": {"label": "5h", "remaining": 0.94, "unit": "fraction", "reset": 5000, "window_minutes": 300},
                        "weekly": {"label": "7d", "remaining": 0.13, "unit": "fraction", "reset": 90000, "window_minutes": 10080},
                    }
                },
                "Claude and GPT models": {
                    "windows": {
                        "five_hour": {"label": "5h", "remaining": 1.0, "unit": "fraction", "reset": 6000, "window_minutes": 300},
                    }
                },
            },
        }
        acct = {
            "name": "antigravity_aaaa1111bbbb2222",
            "provider": "antigravity",
            "runner": profiles.RUNNER,
            "enabled": True,
            "wake": True,
            "status": "ready",
            "last_seen": 900,
            "due_at": 1500,
            "snap": snap,
        }
        html = console._account_overview_card(acct, "csrf-tok", 1000)
        # No duplicated plan label in heading or noisy status pill on healthy ready cards
        self.assertIn(">ultra-user@example.com</a>", html)
        self.assertEqual(html.count(">ULTRA<"), 2)  # once in card header, once in popover modal header
        self.assertNotIn(">已连接<", html)
        self.assertNotIn('class="ac-quick"', html)
        self.assertNotIn("已布防", html)
        self.assertIn('class="ac-foot"', html)
        self.assertIn("精细控制", html)
        self.assertIn('popover="auto"', html)
        # Verify valid HTML5 with zero nested <form> tags inside the card + popover modal
        depth = 0
        for m in re.finditer(r"<(/?)form\b", html, re.I):
            depth += -1 if m.group(1) else 1
            self.assertLessEqual(depth, 1, "Nested <form> detected inside account card / popover modal")
        self.assertEqual(depth, 0)

    def test_dismiss_login_copy_button_single_default_and_plan_workspace_separation(self):
        # 1. Plan badge (TEAM) and Workspace name ("team" / "Team Alpha") are ALWAYS explicitly preserved & separated.
        acct_same = {
            "name": "codex_1", "provider": "codex", "runner": profiles.RUNNER,
            "enabled": True, "wake": True, "status": "ready",
            "identity": {"user": "u1", "workspace": "w1"},
        }
        snap_same = {"email": "member-two@example.com", "plan": "team", "workspace_name": "team", "groups": {}}
        self.assertEqual(profiles.workspace_display_name(acct_same, snap_same), "team")
        self.assertEqual(profiles.format_account_display(acct_same, snap_same), "member-two@example.com · TEAM (team)")
        self.assertEqual(console._card_display_title(acct_same, snap_same), "member-two@example.com")
        card_html = console._account_overview_card(dict(acct_same, snap=snap_same), "csrf-tok", 1000)
        self.assertIn('title="套餐类型：TEAM">TEAM</span>', card_html)
        self.assertIn('<span class="ws-k">工作区</span><span class="ws-v">team</span>', card_html)
        rail_html = console._rail_item(dict(acct_same, snap=snap_same), "codex", "", 1000)
        self.assertIn("工作区：<b>team</b>", rail_html)

        snap_real = {"email": "member-three@example.com", "plan": "team", "workspace_name": "Team Alpha", "groups": {}}
        self.assertEqual(profiles.format_account_display(acct_same, snap_real), "member-three@example.com · TEAM (Team Alpha)")
        self.assertEqual(console._card_display_title(acct_same, snap_real), "member-three@example.com")
        card_real = console._account_overview_card(dict(acct_same, snap=snap_real), "csrf-tok", 1000)
        self.assertIn('<span class="ws-k">工作区</span><span class="ws-v">Team Alpha</span>', card_real)

        # 2. Connect page defaults to single authorization with batch option defaulting to 2.
        from quota_refresh import settings as qr_settings
        self.assertEqual(qr_settings.DEFAULTS["batch_count"], 2)
        idle_connect = console_pages.connect_page(
            LoginDB({}), "csrf-tok", {"provider": "codex"}, devices=device.DeviceLogins(),
            imports=console.ImportJobs(), fetch_rows=lambda _db: [],
        )
        self.assertIn("单个账号授权", idle_connect)
        self.assertIn("生成 Codex 授权链接", idle_connect)
        self.assertNotIn("仅生成链接", idle_connect)
        self.assertIn('name="view" value="auth"', idle_connect)
        self.assertIn('name="count" min="1" max="20" value="2"', idle_connect)
        self.assertNotIn("<script", idle_connect)  # idle connect page keeps strict zero-script CSP

        # 3. POST /login-cancel with drop_pending=1 removes unused *_pending_* slot but NEVER deletes a ready account,
        #    and /batch-login + /assets/copy.js serve copy buttons under strict script-src 'self' without changing /health CSP.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            key_val = "dismiss-key-0123456789abcdef"
            ssh_backend = auth.SshTunnelAuthBackend(8765, key=key_val, session_seed="seed-dismiss")
            cookie_val, csrf_val = ssh_backend._tokens()
            removed = []
            db_rows = {
                "codex_pending_deadbeef": {
                    "name": "codex_pending_deadbeef", "provider": "codex", "runner": profiles.RUNNER,
                    "status": "awaiting_login", "identity": {}, "last_snapshot": None,
                },
                "codex_real1234567890": {
                    "name": "codex_real1234567890", "provider": "codex", "runner": profiles.RUNNER,
                    "status": "ready", "identity": {"user": "u1"}, "last_snapshot": 10,
                },
            }

            class DismissDB(LoginDB):
                def __init__(self):
                    super().__init__(db_rows)

                def execute(self, sql, args=()):
                    if "FROM accounts WHERE name=%s" in sql:
                        row = db_rows.get(args[0])
                        return FakeCursor([row] if row else [])
                    if "WHERE a.name = ANY(%s)" in sql:
                        want = set(args[0])
                        return FakeCursor([
                            {**r, "snap": snap_same if r.get("last_snapshot") == 10 else None}
                            for r in db_rows.values() if r["name"] in want
                        ])
                    if "FROM snapshots WHERE id=%s" in sql:
                        return FakeCursor([{"data": snap_same}] if args[0] == 10 else [])
                    return FakeCursor([])

            server, devices = console.build_http_server(0, "127.0.0.1", auth_backend=ssh_backend)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                devices.start(
                    "codex_pending_deadbeef", mode="browser", provider="codex",
                    callback_origin=f"http://127.0.0.1:{port}",
                )
                devices.start(
                    "codex_real1234567890", mode="browser", provider="codex",
                    callback_origin=f"http://127.0.0.1:{port}",
                )
                with mock.patch.object(console, "connect", side_effect=lambda: DismissDB()), \
                        mock.patch.object(console, "remove_account", side_effect=lambda _db, n: removed.append(n)):
                    # Verify /health keeps exact DEFAULT_CSP, /assets/copy.js serves static JS, and /batch-login renders copy button + COPY_CSP.
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/health", headers={"Host": f"127.0.0.1:{port}"})
                    r_h = conn.getresponse()
                    r_h.read()
                    self.assertEqual(r_h.status, 200)
                    self.assertEqual(r_h.headers.get("Content-Security-Policy"), auth.DEFAULT_CSP)

                    conn.request("GET", "/assets/copy.js", headers={"Host": f"127.0.0.1:{port}"})
                    r_js = conn.getresponse()
                    js_body = r_js.read().decode("utf-8")
                    self.assertEqual(r_js.status, 200)
                    self.assertIn("text/javascript", r_js.headers.get("Content-Type", ""))
                    self.assertIn("data-copy", js_body)

                    conn.request(
                        "GET", "/batch-login?slots=codex_pending_deadbeef,codex_real1234567890",
                        headers={"Host": f"127.0.0.1:{port}", "Cookie": f"{ssh_backend.cookie_name}={cookie_val}"},
                    )
                    r_b = conn.getresponse()
                    b_html = r_b.read().decode("utf-8")
                    self.assertEqual(r_b.status, 200)
                    self.assertEqual(r_b.headers.get("Content-Security-Policy"), auth.COPY_CSP)
                    self.assertIn('src="/assets/copy.js"', b_html)
                    self.assertIn("复制链接", b_html)
                    self.assertIn('<span class="ws-k">工作区</span><span class="ws-v">team</span>', b_html)

                    body = urlencode({
                        "csrf": csrf_val,
                        "names": "codex_pending_deadbeef,codex_real1234567890",
                        "drop_pending": "1",
                        "back": "/batch-login?slots=codex_real1234567890&notice=dismissed",
                    })
                    conn.request(
                        "POST", "/login-cancel", body,
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": f"http://127.0.0.1:{port}",
                            "Cookie": f"{ssh_backend.cookie_name}={cookie_val}",
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                    )
                    resp = conn.getresponse()
                    resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 303)
                    self.assertEqual(resp.headers.get("Location"), "/batch-login?slots=codex_real1234567890&notice=dismissed")
                    self.assertEqual(devices.current("codex_pending_deadbeef").get("status"), "cancelled")
                    self.assertEqual(devices.current("codex_real1234567890").get("status"), "cancelled")
                    self.assertEqual(removed, ["codex_pending_deadbeef"])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
