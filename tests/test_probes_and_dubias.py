import contextlib
import fractions
import io
import json
import math
import random
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

try:
    from tests.test_engine_and_providers import FakeCursor, _ensure_psycopg_stub
except ImportError:
    from test_engine_and_providers import FakeCursor, _ensure_psycopg_stub

_ensure_psycopg_stub()

from quota_refresh import auth, claude, console, console_probes, dubias, engine, probes, profiles, providers, qr_svg  # noqa: E402


def _make_sample_nums(seed, count=305, bias=0):
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        base = rng.randint(1, 355)
        if bias and rng.random() < 0.35:
            base = ((base // 10) * 10 + bias) % 355 + 1
        out.append(max(1, min(355, base)))
    return out


class DubiasEngineTests(unittest.TestCase):
    def test_challenge_generation_unique_lengths_and_multi_language(self):
        chals = dubias.generate_challenges(3)
        self.assertEqual(len(chals), 3)
        lengths = [c["expected_count"] for c in chals]
        self.assertEqual(len(set(lengths)), 3)
        for c in chals:
            self.assertGreaterEqual(c["expected_count"], 292)
            self.assertLessEqual(c["expected_count"], 332)
            self.assertIn(str(c["expected_count"]), c["prompt"])
            self.assertTrue(c["id"].startswith("probe-"))

        excluded = set(range(292, 330))
        chals2 = dubias.generate_challenges(2, used_lengths=excluded)
        for c in chals2:
            self.assertNotIn(c["expected_count"], excluded)

    def test_number_parsing_out_of_range_and_sequence_shape(self):
        # Letters split runs; pick longest valid integer run in [1, 355].
        raw = "Here are 3 numbers: 1, 2, 3. Final list: 17 42 99 355 1 200 13 88 144 233"
        parsed = dubias.parse_numbers(raw)
        self.assertEqual(parsed, [17, 42, 99, 355, 1, 200, 13, 88, 144, 233])
        self.assertEqual(dubias.raw_out_of_range_count("0 356 -5 100 999"), 4)
        self.assertEqual(dubias.minimum_numbers(300), 165)
        self.assertEqual(dubias.minimum_numbers(100), 80)

        # Monotonic ascending sequence fails the anti-PRNG/non-model gate.
        mono = list(range(1, 301))
        shape_mono = dubias.sequence_shape([mono])
        self.assertFalse(shape_mono["model_like"])

        # Naturalistic noisy sequence passes features extraction.
        seq = _make_sample_nums(42, 300, bias=7)
        h = dubias.hellinger_feature(seq)
        o = dubias.ordered_block_feature(seq)
        pos = dubias.positional_features(seq)
        self.assertEqual(len(h), dubias.DIMENSION)
        self.assertAlmostEqual(sum(v * v for v in h), 1.0, places=5)
        self.assertEqual(len(o), 74)
        self.assertEqual(len(pos), 4)

    def test_fingerprint_profile_and_centered_similarity(self):
        # Same biased generator produces much higher centered similarity than distinct bias.
        a1 = [{"text": " ".join(map(str, _make_sample_nums(10, 300, bias=7))), "expected_count": 300}]
        a2 = [{"text": " ".join(map(str, _make_sample_nums(11, 300, bias=7))), "expected_count": 300}]
        b1 = [{"text": " ".join(map(str, _make_sample_nums(20, 300, bias=2))), "expected_count": 300}]
        fp_a1 = dubias.extract_fingerprint_profile(a1, include_vector=True)
        fp_a2 = dubias.extract_fingerprint_profile(a2, include_vector=True)
        fp_b1 = dubias.extract_fingerprint_profile(b1, include_vector=True)
        self.assertEqual(fp_a1["count"], 300)
        self.assertEqual(len(fp_a1["hellinger"]), dubias.DIMENSION)
        self.assertEqual(len(fp_a1["last_digits"]), 10)
        same_sim = dubias.fingerprint_similarity(fp_a1, fp_a2)
        diff_sim = dubias.fingerprint_similarity(fp_a1, fp_b1)
        self.assertGreater(same_sim, diff_sim)

        # When include_vector=False, compact profile omits heavy vectors but still supports fallback similarity.
        fp_light = dubias.extract_fingerprint_profile(a1, include_vector=False)
        self.assertNotIn("hellinger", fp_light)
        self.assertIsNotNone(dubias.fingerprint_similarity(fp_light, fp_a2))

    def test_analyze_dubias_offline_fallback(self):
        nums = " ".join(map(str, _make_sample_nums(7, 300, bias=3)))
        with tempfile.TemporaryDirectory() as tmp:
            analysis, profile = dubias.analyze_dubias_outputs(
                [{"text": nums, "expected_count": 300}],
                allow_download=False,
                cache_path=Path(tmp) / "missing.bin",
                include_vector=True,
            )
        self.assertEqual(analysis["decision"], "fingerprint_only")
        self.assertEqual(profile["count"], 300)


class CuratedProbesAndGradersTests(unittest.TestCase):
    def test_curated_suite_templates_legacy_compat_and_notices_hygiene(self):
        ids = {t["id"] for t in probes.PROBE_TEMPLATES}
        expected = {
            "minimal", "dubias", "dubias3", "pelican", "candy",
            "dingdongji", "ifeval1075", "simple1", "simple4", "livezebra5",
            "qrMathExactV1", "qrCodeTraceEs2026V1",
            "qrContextLedgerV1", "qrMultiStepV1", "custom",
        }
        self.assertEqual(ids, expected)
        for tpl in probes.PROBE_TEMPLATES:
            self.assertNotIn("cockpit", tpl["id"].lower())
            self.assertNotIn("cockpit", tpl["label"].lower())
            self.assertNotIn("cockpit", tpl["short_label"].lower())
            self.assertNotIn("cockpit", str(tpl.get("grader_version") or "").lower())

        # Retired legacy template IDs remain read-only display-compatible without prompts/answers.
        legacy_ids = (
            "cockpitMathExactV1",
            "cockpitCodeTraceV1",
            "cockpitContextLedgerV1",
            "cockpitMultiStepV1",
        )
        for old_id in legacy_ids:
            self.assertNotIn(old_id, probes.PROBE_TEMPLATE_MAP)
            self.assertIn(old_id, probes.LEGACY_TEMPLATE_LABELS)
            self.assertNotEqual(probes.template_label(old_id), probes.PROBE_TEMPLATE_MAP["minimal"]["label"])
            self.assertNotEqual(probes.template_short_label(old_id), probes.PROBE_TEMPLATE_MAP["minimal"]["short_label"])
            self.assertEqual(probes.clean_probe_config({"template": old_id})["template"], "minimal")

        # Original warehouse reservation ledger builds exactly 256 + 20 + 4 = 280 records.
        self.assertEqual(len(probes.build_context_ledger_records()), 280)

        # THIRD_PARTY_NOTICES must be clean for public GPL-3.0-only release.
        notices_path = Path(__file__).resolve().parent.parent / "THIRD_PARTY_NOTICES"
        notices_txt = notices_path.read_text(encoding="utf-8")
        self.assertNotIn("remains private", notices_txt)
        self.assertNotIn("CC BY-NC", notices_txt)
        for marker in ("Ikaleio/dubias", "IFEval", "SimpleBench", "LiveBench", "LiveCodeBench", "install-clients.sh"):
            self.assertIn(marker, notices_txt)

    def test_qr_math_exact_independent_combinatorics_verification(self):
        # Independent exact calculation with math.comb and fractions.Fraction:
        # 6 red, 5 blue, 4 green; sample 5 without replacement.
        total = math.comb(6 + 5 + 4, 5)
        all_colors = 0
        valid = 0
        for r in range(1, 7):
            for b in range(1, 6):
                g = 5 - r - b
                if 1 <= g <= 4:
                    ways = math.comb(6, r) * math.comb(5, b) * math.comb(4, g)
                    all_colors += ways
                    if r > b:
                        valid += ways
        # Cross-check all_colors via inclusion-exclusion.
        ie_all_colors = (
            math.comb(15, 5)
            - math.comb(9, 5) - math.comb(10, 5) - math.comb(11, 5)
            + math.comb(6, 5) + math.comb(5, 5)
        )
        self.assertEqual(all_colors, ie_all_colors)
        prob = fractions.Fraction(valid, total)
        cond_prob = fractions.Fraction(valid, all_colors)
        computed = {
            "validSubsets": valid,
            "totalSubsets": total,
            "probability": f"{prob.numerator}/{prob.denominator}",
            "conditionalProbability": f"{cond_prob.numerator}/{cond_prob.denominator}",
        }
        tpl_fields = {f["name"]: f["value"] for f in probes.PROBE_TEMPLATE_MAP["qrMathExactV1"]["rules"][0]["fields"]}
        self.assertEqual(tpl_fields, computed)
        self.assertEqual(probes.grade_reply("qrMathExactV1", json.dumps(computed))["status"], "passed")
        self.assertEqual(probes.grade_reply("qrMathExactV1", json.dumps({**computed, "extra": 1}))["status"], "invalid")

    def test_qr_code_trace_es2026_static_and_node_runtime_verification(self):
        expected = {
            "errCheck": [True, False, True],
            "mapVals": ["undef", 0, 1, 1],
            "seq": [2, 10],
            "steps": ["g1", "gf"],
            "sources": {"n": "1.00", "a": None},
            "b64u": "-_8",
            "disp": ["body", "second", "first"],
        }
        tpl = probes.PROBE_TEMPLATE_MAP["qrCodeTraceEs2026V1"]
        tpl_fields = {f["name"]: f["value"] for f in tpl["rules"][0]["fields"]}
        self.assertEqual(tpl_fields, expected)
        self.assertEqual(probes.grade_reply("qrCodeTraceEs2026V1", json.dumps(expected))["status"], "passed")
        self.assertEqual(probes.grade_reply("qrCodeTraceEs2026V1", json.dumps({**expected, "b64u": "wrong"}))["status"], "partial")
        self.assertEqual(probes.grade_reply("qrCodeTraceEs2026V1", json.dumps({**expected, "extra": 0}))["status"], "invalid")

        # When a local Node.js runtime supporting ES2026 is installed, verify live execution output verbatim.
        node_bin = shutil.which("node")
        if node_bin:
            feat_probe = subprocess.run(
                [
                    node_bin, "-e",
                    "process.exit((typeof Error.isError==='function' && typeof Map.prototype.getOrInsert==='function' "
                    "&& typeof Iterator?.concat==='function' && typeof Uint8Array.fromHex==='function' "
                    "&& typeof DisposableStack==='function') ? 0 : 2)",
                ],
                capture_output=True, text=True, timeout=10, check=False,
            )
            if feat_probe.returncode == 0:
                run = subprocess.run(
                    [node_bin, "-e", probes._ES2026_CODE_TRACE_SOURCE],
                    capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                parsed_out = probes.parse_exact_json(run.stdout.strip())
                self.assertEqual(parsed_out, expected)
                self.assertEqual(probes.grade_reply("qrCodeTraceEs2026V1", run.stdout.strip())["status"], "passed")

    def test_qr_context_ledger_independent_reconciler(self):
        records = probes.build_context_ledger_records()
        self.assertEqual(len(records), 280)
        # Verify embedded prompt lines match generated records verbatim.
        prompt = probes.PROBE_TEMPLATE_MAP["qrContextLedgerV1"]["prompt"]
        body = prompt.split("BEGIN_STOCK_LOG\n", 1)[1].split("\nEND_STOCK_LOG", 1)[0]
        prompt_lines = body.splitlines()
        self.assertEqual(len(prompt_lines), len(records))
        self.assertEqual([json.loads(line) for line in prompt_lines], records)

        # Independent reconciler over raw records.
        seen = {}
        for rec in records:
            if rec["warehouse"] == "WH-NORTH" and rec["batch"] == "2026-Q4":
                sid = rec["seqId"]
                if sid in seen:
                    self.assertEqual(seen[sid], rec)
                else:
                    seen[sid] = rec

        latest = {}
        for rec in seen.values():
            sku = rec["sku"]
            if sku not in latest or rec["version"] > latest[sku]["version"]:
                latest[sku] = rec

        active = {sku: rec for sku, rec in latest.items() if rec["status"] == "active"}
        cancelled = sorted(sku for sku, rec in latest.items() if rec["status"] == "cancelled")
        top_sku = min(active, key=lambda s: (-active[s]["units"], s))
        reconciled = {
            "distinctScopeEvents": len(seen),
            "activeSkuCount": len(active),
            "totalUnits": sum(rec["units"] for rec in active.values()),
            "topSku": top_sku,
            "cancelledSkus": cancelled,
            "activeSkus": sorted(active),
        }
        tpl_fields = {f["name"]: f["value"] for f in probes.PROBE_TEMPLATE_MAP["qrContextLedgerV1"]["rules"][0]["fields"]}
        self.assertEqual(tpl_fields, reconciled)
        self.assertEqual(probes.grade_reply("qrContextLedgerV1", json.dumps(reconciled))["status"], "passed")

    def test_qr_multi_step_dag_independent_exact_solver(self):
        cap = probes._MULTI_STEP_CORES
        spec = list(probes._MULTI_STEP_TASKS)
        names = [row[0] for row in spec]
        task_map = {name: (dur, cores, preds) for name, dur, cores, preds in spec}
        idx_map = {name: i for i, name in enumerate(names)}

        # Ensure prompt table matches the structured DAG definition row-for-row.
        prompt = probes.PROBE_TEMPLATE_MAP["qrMultiStepV1"]["prompt"]
        for name, dur, cores, preds in spec:
            pred_txt = ",".join(preds) if preds else "none"
            self.assertIn(f"{name} | {dur} | {cores} | {pred_txt}", prompt)

        # Confirm greedy alphabetical placement is strictly suboptimal (anti-greedy check).
        g_starts = {}
        g_usage = {}
        for name, dur, cores, preds in spec:
            earliest = max((g_starts[p] + task_map[p][0] for p in preds), default=0)
            s = earliest
            while not all(g_usage.get(tau, 0) + cores <= cap for tau in range(s, s + dur)):
                s += 1
            g_starts[name] = s
            for tau in range(s, s + dur):
                g_usage[tau] = g_usage.get(tau, 0) + cores
        greedy_finish = max(g_starts[name] + dur for name, dur, _, _ in spec)

        # Exact branch-and-bound enumeration of all optimal schedules.
        tail = {}
        for name in reversed(names):
            dur = task_map[name][0]
            succs = [u for u in names if name in task_map[u][2]]
            tail[name] = dur + max((tail[u] for u in succs), default=0)

        best_finish = [greedy_finish]
        optimal_vectors = []
        starts = [0] * len(names)
        usage = [0] * (greedy_finish + 8)

        def dfs(pos, cur_finish):
            if pos == len(names):
                if cur_finish < best_finish[0]:
                    best_finish[0] = cur_finish
                    optimal_vectors.clear()
                    optimal_vectors.append(tuple(starts))
                elif cur_finish == best_finish[0]:
                    optimal_vectors.append(tuple(starts))
                return
            name, dur, cores, preds = spec[pos]
            earliest = max((starts[idx_map[p]] + task_map[p][0] for p in preds), default=0)
            latest = best_finish[0] - tail[name]
            for s in range(earliest, latest + 1):
                if all(usage[tau] + cores <= cap for tau in range(s, s + dur)):
                    for tau in range(s, s + dur):
                        usage[tau] += cores
                    starts[pos] = s
                    dfs(pos + 1, max(cur_finish, s + dur))
                    for tau in range(s, s + dur):
                        usage[tau] -= cores

        dfs(0, 0)
        optimal_vectors.sort()
        self.assertGreater(len(optimal_vectors), 0)
        self.assertLess(best_finish[0], greedy_finish)
        lex_min = list(optimal_vectors[0])

        # Independently validate all precedence and core-capacity invariants on the unique lex-min vector.
        slot_cores = [0] * best_finish[0]
        for i, (name, dur, cores, preds) in enumerate(spec):
            s = lex_min[i]
            self.assertGreaterEqual(s, 0)
            self.assertLessEqual(s + dur, best_finish[0])
            for p in preds:
                self.assertGreaterEqual(s, lex_min[idx_map[p]] + task_map[p][0])
            for tau in range(s, s + dur):
                slot_cores[tau] += cores
                self.assertLessEqual(slot_cores[tau], cap)

        computed = {
            "minimumFinish": best_finish[0],
            "startTimes": lex_min,
            "totalCoreTime": sum(dur * cores for _, dur, cores, _ in spec),
        }
        tpl_fields = {f["name"]: f["value"] for f in probes.PROBE_TEMPLATE_MAP["qrMultiStepV1"]["rules"][0]["fields"]}
        self.assertEqual(tpl_fields, computed)
        self.assertEqual(probes.grade_reply("qrMultiStepV1", json.dumps(computed))["status"], "passed")

    def test_strict_json_and_all_curated_graders(self):
        # Duplicate keys and lossy numbers must fail parse_exact_json.
        with self.assertRaises(ValueError):
            probes.parse_exact_json('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            probes.parse_exact_json('{"n": 9007199254740993}')

        # IFEval JSON
        self.assertEqual(probes.grade_reply("ifeval1075", '```json\n{"headline":"Soft"}\n```')["status"], "passed")
        self.assertEqual(probes.grade_reply("ifeval1075", "Not JSON at all")["status"], "failed")

        # SimpleBench choices (must end with exactly one Answer: X line)
        self.assertEqual(probes.grade_reply("simple1", "Heat melts ice.\nAnswer: B")["status"], "passed")
        self.assertEqual(probes.grade_reply("simple1", "Answer: B\nExtra trailing text")["status"], "invalid")

        # Dingdongji meme wake preset: "大狗" + "叫" full pass, "大狗" alone basic pass,
        # any "叮咚"/"鸡"/derivative reply (including real screenshots) strictly fails.
        self.assertEqual(probes.MINIMAL_PROMPT, "Output OK only")
        self.assertEqual(probes.build_probe_rounds("dingdongji"), [{"index": 0, "prompt": "叮咚鸡"}])
        for ok_reply in ("大狗大狗叫", "大狗大狗叫叫叫", "大狗叫", "大狗大狗叫叫叫！"):
            g = probes.grade_reply("dingdongji", ok_reply)
            self.assertEqual(g["status"], "passed", ok_reply)
            self.assertEqual((g["passed"], g["total"]), (1, 1))
            self.assertIn("完整命中", g["checks"][0]["actual"])
        for basic_reply in ("大狗", "大狗大狗", "大狗！"):
            g = probes.grade_reply("dingdongji", basic_reply)
            self.assertEqual(g["status"], "passed", basic_reply)
            self.assertEqual((g["passed"], g["total"]), (1, 1))
            self.assertIn("基本通过", g["checks"][0]["field"])
        for bad_reply in (
            "叮咚鸡 🐔，我在！",
            "叮咚鸡！🐔🔔 咯咯哒～",
            "叮咚鸡，大狗大狗叫",
            "大狗和公鸡叫",
            "咯咯",
            "咯咯哒",
            "叮咚！公鸡咯咯叫",
            "叮咚鸡",
            "叫什么",
            "你好，请问有什么可以帮你？",
            "",
            "   ",
        ):
            g = probes.grade_reply("dingdongji", bad_reply)
            self.assertEqual(g["status"], "failed", bad_reply)
            self.assertEqual((g["passed"], g["total"]), (0, 1))
        self.assertEqual(probes.grade_reply("simple4", "Both lie.\nAnswer: C")["status"], "passed")

        # LiveBench 5-person Zebra
        self.assertEqual(
            probes.grade_reply("livezebra5", "Reasoning...\n<solution>romance, designer, nurse, 3</solution>")["status"],
            "passed",
        )
        self.assertEqual(
            probes.grade_reply("livezebra5", "<solution>romance, nurse, designer, 3</solution>")["status"],
            "partial",
        )

        # Oversized reply is ungraded ("tooLong"), never silently truncated
        self.assertEqual(probes.grade_reply("simple1", "A" * (probes.GRADING_MAX_CHARS + 5))["status"], "tooLong")

        # Open-ended Candy & Custom keyword vs open compare
        self.assertEqual(probes.grade_reply("candy", "最少 21 颗，先取 12 颗五角星再取 9 颗圆形。")["status"], "open")
        self.assertEqual(probes.grade_reply("custom", "The answer is 42", custom_keyword="42")["status"], "passed")
        self.assertEqual(probes.grade_reply("custom", "The answer is 41", custom_keyword="42")["status"], "failed")
        self.assertEqual(probes.grade_reply("custom", "Freeform answer")["status"], "open")

    def test_qr_svg_color_validation_rejects_non_hex_inputs(self):
        uri = "otpauth://totp/QuotaRefresh:test?secret=JBSWY3DPEHPK3PXP"
        for dark, light in (("#000", "#fff"), ("#1a2b", "#ffff"), ("#0f172a", "#f8fafc"), ("#112233cc", "#ffffff00")):
            svg = qr_svg.qr_svg(uri, dark=dark, light=light)
            root = ET.fromstring(svg)
            rect = next(el for el in root if el.tag.endswith("rect"))
            path = next(el for el in root if el.tag.endswith("path"))
            self.assertEqual(rect.attrib["fill"], light)
            self.assertEqual(path.attrib["fill"], dark)
            self.assertTrue(qr_svg.qr_svg_data_uri(uri, dark=dark, light=light).startswith("data:image/svg+xml;base64,"))

        bad_colors = (
            "",
            "#",
            "#12",
            "#12345",
            "#1234567",
            "#123456789",
            "#gggggg",
            "000000",
            "black",
            "rgb(0,0,0)",
            "#000000\n",
            " #000000",
            '#000" onload="alert(1)',
            '#fff"/><script>alert(1)</script>',
            None,
            123456,
        )
        for bad in bad_colors:
            with self.assertRaises(ValueError, msg=f"dark={bad!r} must be rejected"):
                qr_svg.qr_svg(uri, dark=bad)
            with self.assertRaises(ValueError, msg=f"light={bad!r} must be rejected"):
                qr_svg.qr_svg(uri, light=bad)
            with self.assertRaises(ValueError, msg=f"data_uri dark={bad!r} must be rejected"):
                qr_svg.qr_svg_data_uri(uri, dark=bad)

    def test_pelican_html_extractor_and_script_sanitizer(self):
        reply = (
            "Here is your pelican animation:\n"
            "```html\n"
            "<!doctype html><html><body>"
            '<svg viewBox="0 0 100 100" onload="alert(1)"><circle cx="50" cy="50" r="20">'
            '<animate attributeName="cx" values="20;80;20" dur="2s" repeatCount="indefinite"/></circle></svg>'
            "<script>fetch('https://evil.test')</script>"
            '<a href="javascript:alert(2)">x</a>'
            '<iframe src="https://evil.test"></iframe>'
            "</body></html>\n```"
        )
        sanitized = probes.extract_preview_html(reply, allow_scripts=False)
        self.assertIsNotNone(sanitized)
        self.assertIn("<svg", sanitized)
        self.assertIn("<animate", sanitized)
        self.assertNotIn("<script", sanitized.lower())
        self.assertNotIn("onload=", sanitized.lower())
        self.assertNotIn("javascript:", sanitized.lower())
        self.assertNotIn("<iframe", sanitized.lower())

        # Full sandboxed mode preserves inline <script> for JS/Canvas animations while still stripping embeds
        full_doc = probes.extract_preview_html(reply, allow_scripts=True)
        self.assertIn("<script>", full_doc.lower())
        self.assertNotIn("<iframe", full_doc.lower())

        # Standalone SVG snippet gets wrapped cleanly
        svg_only = 'Look: <svg viewBox="0 0 20 20"><rect width="10" height="10"/></svg>'
        wrapped = probes.extract_preview_html(svg_only)
        self.assertIn("<!doctype html>", wrapped.lower())
        self.assertIn("<svg", wrapped)
        self.assertEqual(probes.grade_reply("pelican", reply)["status"], "visual")
        self.assertEqual(probes.grade_reply("pelican", "Sorry, I cannot draw.")["status"], "no_html")

    def test_frequency_presets_default_none_and_cadence_rules(self):
        tz = ZoneInfo("Asia/Shanghai")
        t1 = int(datetime(2026, 12, 17, 10, 0, tzinfo=tz).timestamp())
        t1_later = int(datetime(2026, 12, 17, 18, 0, tzinfo=tz).timestamp())
        t2_next_day = int(datetime(2026, 12, 18, 8, 0, tzinfo=tz).timestamp())
        t4_3days = int(datetime(2026, 12, 20, 9, 0, tzinfo=tz).timestamp())
        t_next_week = int(datetime(2026, 12, 21, 9, 0, tzinfo=tz).timestamp())  # Monday of next ISO week

        # Default config is frequency="none" -> NEVER auto-runs
        self.assertFalse(probes.should_run_probe({}, None, 0, t1, tz))
        self.assertFalse(probes.should_run_probe({"template": "dubias", "frequency": "none"}, None, 10, t1, tz))
        self.assertFalse(probes.should_run_probe({"template": "minimal", "frequency": "every_wake"}, None, 10, t1, tz))

        # First run always triggers when enabled
        self.assertTrue(probes.should_run_probe({"template": "dubias", "frequency": "daily_first"}, None, 0, t1, tz))
        self.assertFalse(probes.should_run_probe({"template": "dubias", "frequency": "daily_first"}, t1, 5, t1_later, tz))
        self.assertTrue(probes.should_run_probe({"template": "dubias", "frequency": "daily_first"}, t1, 0, t2_next_day, tz))

        # Every 3 days
        self.assertFalse(probes.should_run_probe({"template": "pelican", "frequency": "every_3d"}, t1, 0, t2_next_day, tz))
        self.assertTrue(probes.should_run_probe({"template": "pelican", "frequency": "every_3d"}, t1, 0, t4_3days, tz))

        # Weekly first
        self.assertFalse(probes.should_run_probe({"template": "candy", "frequency": "weekly_first"}, t1, 0, t4_3days, tz))
        self.assertTrue(probes.should_run_probe({"template": "candy", "frequency": "weekly_first"}, t1, 0, t_next_week, tz))

        # Every N wakes
        self.assertFalse(probes.should_run_probe({"template": "simple1", "frequency": "every_3"}, t1, 1, t1_later, tz))
        self.assertTrue(probes.should_run_probe({"template": "simple1", "frequency": "every_3"}, t1, 2, t1_later, tz))
        self.assertFalse(probes.should_run_probe({"template": "simple1", "frequency": "every_5"}, t1, 3, t1_later, tz))
        self.assertTrue(probes.should_run_probe({"template": "simple1", "frequency": "every_5"}, t1, 4, t1_later, tz))
        self.assertTrue(probes.should_run_probe({"template": "simple1", "frequency": "every_wake"}, t1, 0, t1_later, tz))


class ProviderReplyCaptureAndEngineProbeTests(unittest.TestCase):
    def test_provider_reply_capture_across_codex_antigravity_and_claude(self):
        # 1. Codex RPC delta + item/completed capture
        class FakeProc:
            def __init__(self, lines):
                self.stdout = io.StringIO("\n".join(lines) + "\n")
                self.stdin = io.StringIO()

        rpc = providers.Rpc(FakeProc([
            json.dumps({"method": "item/agentMessage/delta", "params": {"threadId": "th1", "turnId": "tu1", "delta": "Hel"}}),
            json.dumps({"method": "item/agentMessage/delta", "params": {"threadId": "th1", "turnId": "tu1", "delta": "lo"}}),
            json.dumps({"method": "item/completed", "params": {"threadId": "th1", "turnId": "tu1", "item": {"type": "agentMessage", "text": "Answer: B"}}}),
            json.dumps({"method": "turn/completed", "params": {"threadId": "th1", "turn": {"id": "tu1", "status": "completed"}}}),
        ]))
        deadline = time.monotonic() + 5
        while ("th1", "tu1") not in rpc.completed:
            rpc.receive(deadline)
        self.assertEqual(rpc.replies[("th1", "tu1")]["final"], "Answer: B")
        self.assertEqual("".join(rpc.replies[("th1", "tu1")]["deltas"]), "Hello")

        # 2. Antigravity JSON response reply extractor + wake
        self.assertEqual(providers._extract_agy_reply({"status": "SUCCESS", "response": "42"}), "42")
        self.assertEqual(providers._extract_agy_reply({"status": "SUCCESS", "messages": [{"role": "assistant", "content": [{"text": "hi"}]}]}), "hi")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            p = profiles.Profile("agy_test")
            p.home = Path(tmp)
            p.work = Path(tmp)
            agy = providers.Antigravity.__new__(providers.Antigravity)
            agy.profile = p
            agy.last_wake_result = None
            with mock.patch.object(agy, "exec_raw", return_value=(0, json.dumps({"status": "SUCCESS", "response": "Answer: B"}), "")) as m_exec:
                out = agy.wake("gemini-4-hydrogen", "low", "default", prompt="test prompt", minimal=False)
            self.assertEqual(out, "sent")
            self.assertEqual(agy.last_wake_result["reply"], "Answer: B")
            # Non-minimal uses extended 160s/180s timeout
            self.assertEqual(m_exec.call_args[0][1], 180)
            self.assertIn("160s", m_exec.call_args[0][0])

        # 3. Claude JSON response reply capture
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            fake_bin = Path(tmp) / "claude"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            p = profiles.Profile("cl_test")
            p.home = Path(tmp)
            p.work = Path(tmp)
            cl = claude.Claude.__new__(claude.Claude)
            cl.profile = p
            cl.last_wake_result = None
            fake_proc = mock.Mock(returncode=0, stdout=json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "Answer: C", "duration_ms": 321}), stderr="")
            with mock.patch.object(claude, "BIN", Path(tmp)), \
                    mock.patch.object(cl, "_token", return_value="tok"), \
                    mock.patch.object(claude.subprocess, "run", return_value=fake_proc) as m_run:
                out = cl.wake("haiku", "low", "default", prompt="test", minimal=False)
            self.assertEqual(out, "sent")
            self.assertEqual(cl.last_wake_result["reply"], "Answer: C")
            self.assertEqual(cl.last_wake_result["elapsed_ms"], 321)
            self.assertEqual(m_run.call_args.kwargs["timeout"], 180)

    def test_evaluate_and_record_probe_for_dubias3_and_save_history_toggle(self):
        inserted = []

        class ProbeDB:
            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s.startswith("INSERT INTO probe_results"):
                    inserted.append(args)
                    return FakeCursor([{"id": len(inserted)}])
                return FakeCursor([])

        db = ProbeDB()
        rounds = [
            {"prompt": f"p{i}", "expected_count": 300, "reply": " ".join(map(str, _make_sample_nums(100 + i, 300, bias=5))), "elapsed_ms": 500}
            for i in range(3)
        ]
        # save_history=True stores full fingerprint vector
        res_saved = engine._evaluate_and_record_probe(
            db, account="codex_1", provider="codex", pool="codex", template="dubias3",
            model="gpt-6-luna", effort="low", trigger="manual", rounds_data=rounds,
            save_history=True, at=1000, allow_download=False,
        )
        self.assertEqual(res_saved["id"], 1)
        fp_saved = getattr(inserted[0][-1], "obj", inserted[0][-1])
        self.assertIsInstance(fp_saved, dict)
        self.assertIn("hellinger", fp_saved)

        # save_history=False omits fingerprint vector completely (NULL)
        res_nosave = engine._evaluate_and_record_probe(
            db, account="codex_1", provider="codex", pool="codex", template="dubias",
            model="gpt-6-luna", effort="low", trigger="manual", rounds_data=rounds[:1],
            save_history=False, at=1010, allow_download=False,
        )
        self.assertEqual(res_nosave["id"], 2)
        self.assertIsNone(inserted[1][-1])


class ConsoleProbesRoutesAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._patches = [
            mock.patch.object(profiles, "STATE", Path(self._tmp.name)),
            mock.patch.object(auth.profiles, "STATE", Path(self._tmp.name)),
        ]
        for p in self._patches:
            p.start()

        fp1 = dubias.extract_fingerprint_profile([{"text": " ".join(map(str, _make_sample_nums(1, 300, bias=7))), "expected_count": 300}])
        fp2 = dubias.extract_fingerprint_profile([{"text": " ".join(map(str, _make_sample_nums(2, 300, bias=7))), "expected_count": 300}])
        pelican_reply = (
            '```html\n<!doctype html><html><body>'
            '<svg viewBox="0 0 80 80" onclick="alert(1)"><circle cx="40" cy="40" r="10"/></svg>'
            '<script>window.pwn=1</script></body></html>\n```'
        )
        self.probe_rows = [
            {
                "id": 11, "account": "codex_a", "provider": "codex", "pool": "codex", "template": "pelican",
                "model": "gpt-6-luna", "effort": "low", "trigger": "manual", "at": 1765900100, "elapsed_ms": 1800,
                "status": "visual", "score_passed": 1, "score_total": 1, "summary": "已生成 SVG 动画预览，可进入快速对比",
                "prompt": probes.PELICAN_PROMPT, "reply": pelican_reply, "has_html": True, "analysis": {"has_html": True}, "fingerprint": None,
            },
            {
                "id": 12, "account": "codex_a", "provider": "codex", "pool": "codex", "template": "dubias3",
                "model": "gpt-6-luna", "effort": "low", "trigger": "manual", "at": 1765900200, "elapsed_ms": 4200,
                "status": "scored", "score_passed": None, "score_total": None, "summary": "三轮识别：GPT-6 Luna (99.4%)",
                "prompt": "p1", "reply": "1 2 3", "has_html": False,
                "analysis": {
                    "decision": "scored", "prediction": "gpt-6-luna", "prediction_name": "GPT-6 Luna",
                    "probability": 0.994, "results": [{"model": "gpt-6-luna", "display_name": "GPT-6 Luna", "score": 4.9, "probability": 0.994}],
                    "profile_summary": {k: v for k, v in fp1.items() if k not in ("hellinger", "ordered")},
                },
                "fingerprint": fp1,
            },
            {
                "id": 13, "account": "agy_b", "provider": "antigravity", "pool": "Gemini Models", "template": "dubias",
                "model": "gemini-4-hydrogen", "effort": "low", "trigger": "scheduled", "at": 1765900300, "elapsed_ms": 1600,
                "status": "partial", "score_passed": None, "score_total": None, "summary": "单轮候选：Gemini 4 Hydrogen",
                "prompt": "p2", "reply": "4 5 6", "has_html": False,
                "analysis": {
                    "decision": "partial", "prediction": "gemini-4-hydrogen", "prediction_name": "Gemini 4 Hydrogen",
                    "results": [{"model": "gemini-4-hydrogen", "display_name": "Gemini 4 Hydrogen", "score": 3.6, "probability": None}],
                    "profile_summary": {k: v for k, v in fp2.items() if k not in ("hellinger", "ordered")},
                },
                "fingerprint": fp2,
            },
            {
                "id": 14, "account": "codex_a", "provider": "codex", "pool": "codex", "template": "cockpitCodeTraceV1",
                "model": "gpt-6-luna", "effort": "low", "trigger": "manual", "at": 1765900050, "elapsed_ms": 900,
                "status": "passed", "score_passed": 7, "score_total": 7, "summary": "通过（7/7）",
                "prompt": "historical prompt", "reply": "{}", "has_html": False,
                "analysis": {"status": "passed", "checks": []},
                "fingerprint": None,
            },
        ]
        self.accounts = [
            {
                "name": "codex_a", "provider": "codex", "runner": profiles.RUNNER, "label": "主力",
                "identity": {}, "status": "ready", "trashed_at": None, "plan_tag": "PLUS", "enabled": True,
                "wake": True, "redeem": True, "smart_redeem": False, "poll_seconds": 600, "min_poll_seconds": 60,
                "accel_ratio": 0.25, "lead_seconds": 300, "targets": None, "wake_models": {}, "probe_configs": {},
                "last_snapshot": 1, "last_seen": 1765900000, "due_at": 1765900600, "error": None, "failures": 0,
                "snap": {"email": "a@example.com", "plan": "plus", "groups": {"codex": {"windows": {}}}, "models": [{"id": "gpt-6-luna", "hidden": False}]},
            },
        ]
        self.saved_probe_cfgs = {}
        parent = self

        class FakeConsoleDB:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def transaction(self):
                return contextlib.nullcontext()

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if "SELECT 1 FROM accounts LIMIT 1" in s:
                    return FakeCursor([{"?column?": 1}])
                if "FROM console_settings" in s:
                    return FakeCursor([])
                if "FROM probe_results" in s:
                    if "GROUP BY template" in s:
                        counts = {}
                        for r in parent.probe_rows:
                            counts[r["template"]] = counts.get(r["template"], 0) + 1
                        return FakeCursor([{"template": k, "n": v} for k, v in counts.items()])
                    if "WHERE id=%s" in s:
                        match = [r for r in parent.probe_rows if r["id"] == int(args[0])]
                        return FakeCursor(match)
                    if "WHERE id = ANY(%s)" in s:
                        want = set(args[0])
                        return FakeCursor([r for r in parent.probe_rows if r["id"] in want])
                    if "template IN ('dubias','dubias3')" in s:
                        return FakeCursor([r for r in parent.probe_rows if r["template"] in ("dubias", "dubias3")])
                    if "template = ANY(%s)" in s:
                        want_tpls = set(args[0])
                        return FakeCursor([{**r, "has_fp": r["fingerprint"] is not None} for r in parent.probe_rows if r["template"] in want_tpls])
                    if "WHERE template=%s" in s:
                        return FakeCursor([{**r, "has_fp": r["fingerprint"] is not None} for r in parent.probe_rows if r["template"] == args[0]])
                    return FakeCursor([{**r, "has_fp": r["fingerprint"] is not None} for r in parent.probe_rows])
                if "FROM accounts" in s:
                    return FakeCursor(parent.accounts)
                return FakeCursor([])

        self.db = FakeConsoleDB()
        self.key = "k" * 40
        self._connect_patch = mock.patch.object(console, "connect", return_value=self.db)
        self._connect_patch.start()
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        self.server, _ = console.build_http_server(
            self.port, "127.0.0.1", auth_backend=auth.SshTunnelAuthBackend(self.port, key=self.key),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self._connect_patch.stop()
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _signed_in_opener(self):
        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
        opener.open(auth.issue_ssh_login_url(self.origin, key=self.key), timeout=5).read()
        return opener

    def test_probes_hub_compare_and_sandboxed_preview_csp(self):
        # /health keeps DEFAULT_CSP strictly intact!
        with urllib.request.urlopen(self.origin + "/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers["Content-Security-Policy"], auth.DEFAULT_CSP)

        opener = self._signed_in_opener()

        # /probes hub renders quick compare entries, templates, and zero inline <script>
        with opener.open(self.origin + "/probes", timeout=5) as resp:
            hub = resp.read().decode("utf-8")
            self.assertEqual(resp.headers["Content-Security-Policy"], auth.DEFAULT_CSP)
        self.assertIn("鹈鹕动画 · 快速对比", hub)
        self.assertIn("糖果推理 · 快速对比", hub)
        self.assertIn("模型指纹 · 快速对比", hub)
        self.assertIn("自定义测试 · 快速对比", hub)
        self.assertIn("数学 · 精确组合概率", hub)
        self.assertIn("代码 · ES2026 特性追踪", hub)
        self.assertIn("历史 · 代码追踪", hub)
        self.assertNotIn("<script", hub)

        # Legacy retired template rows remain viewable in scored filter, detail view, and compare page
        with opener.open(self.origin + "/probes?template=scored", timeout=5) as resp:
            scored_hub = resp.read().decode("utf-8")
        self.assertIn("历史 · 代码追踪", scored_hub)
        self.assertNotIn("<script", scored_hub)

        with opener.open(self.origin + "/probe?id=14", timeout=5) as resp:
            legacy_detail = resp.read().decode("utf-8")
        self.assertIn("历史题 · 代码·边界追踪（已下线）", legacy_detail)
        self.assertNotIn("<script", legacy_detail)

        with opener.open(self.origin + "/probes/compare?template=cockpitCodeTraceV1", timeout=5) as resp:
            legacy_cmp = resp.read().decode("utf-8")
        self.assertIn("历史 · 代码追踪", legacy_cmp)
        self.assertIn("历史题 · 代码·边界追踪（已下线）", legacy_cmp)
        self.assertNotIn("<script", legacy_cmp)

        # Running jobs banner in probes_hub_page renders elapsed seconds cleanly (Python 3.10+ compatible path)
        fake_runner = mock.Mock()
        fake_runner.active_list.return_value = [
            {"id": "j1", "account": "codex_a", "pool": "codex", "template": "qrCodeTraceEs2026V1",
             "status": "running", "started_at": time.time() - 5, "finished_at": 0},
            {"id": "j2", "account": "codex_a", "pool": "", "template": "dubias",
             "status": "queued", "started_at": time.time(), "finished_at": 0},
        ]
        running_html = console_probes.probes_hub_page(self.db, "csrf-tok", {}, probe_runner=fake_runner)
        self.assertIn("代码 · ES2026 特性追踪", running_html)
        self.assertIn("已耗时", running_html)
        self.assertIn("排队中", running_html)

        # /probes/compare?template=pelican defaults to full sandboxed animation (allow-scripts, NO allow-same-origin)
        with opener.open(self.origin + "/probes/compare?template=pelican", timeout=5) as resp:
            cmp_pelican = resp.read().decode("utf-8")
            self.assertEqual(resp.headers["Content-Security-Policy"], auth.PREVIEW_HOST_CSP)
        self.assertIn('<iframe class="preview-frame" sandbox="allow-scripts" src="/probe-preview?id=11&amp;mode=full"', cmp_pelican)
        self.assertIn("无脚本预览", cmp_pelican)
        self.assertNotIn("<script", cmp_pelican)

        # Switching to preview=static renders zero-script <iframe sandbox="" ... mode=static>
        with opener.open(self.origin + "/probes/compare?template=pelican&preview=static", timeout=5) as resp:
            cmp_static = resp.read().decode("utf-8")
        self.assertIn('<iframe class="preview-frame" sandbox="" src="/probe-preview?id=11&amp;mode=static"', cmp_static)

        # /probe-preview?id=11 (default mode=full) serves inline <script> inside HTTP sandbox allow-scripts + air-gapped CSP + COOP
        with opener.open(self.origin + "/probe-preview?id=11", timeout=5) as resp:
            prev_full = resp.read().decode("utf-8")
            self.assertEqual(resp.headers["Content-Security-Policy"], auth.PROBE_PREVIEW_FULL_CSP)
            self.assertIn("sandbox allow-scripts", resp.headers["Content-Security-Policy"])
            self.assertNotIn("allow-same-origin", resp.headers["Content-Security-Policy"])
            self.assertEqual(resp.headers["Cross-Origin-Opener-Policy"], "same-origin")
            self.assertEqual(resp.headers["X-Frame-Options"], "SAMEORIGIN")
            self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("<svg", prev_full)
        self.assertIn("<script>", prev_full.lower())

        # /probe-preview?id=11&mode=static strips scripts/events and enforces script-src 'none' + HTTP sandbox + COOP
        with opener.open(self.origin + "/probe-preview?id=11&mode=static", timeout=5) as resp:
            prev_static = resp.read().decode("utf-8")
            self.assertEqual(resp.headers["Content-Security-Policy"], auth.PROBE_PREVIEW_CSP)
            self.assertIn("sandbox;", resp.headers["Content-Security-Policy"])
            self.assertEqual(resp.headers["Cross-Origin-Opener-Policy"], "same-origin")
            self.assertEqual(resp.headers["X-Frame-Options"], "SAMEORIGIN")
        self.assertIn("<svg", prev_static)
        self.assertNotIn("<script", prev_static.lower())
        self.assertNotIn("onclick=", prev_static.lower())

        # Dedicated /probe?id=11 detail page renders full prompt/reply outside hub table
        with opener.open(self.origin + "/probe?id=11", timeout=5) as resp:
            detail_html = resp.read().decode("utf-8")
            self.assertEqual(resp.headers["Content-Security-Policy"], auth.PREVIEW_HOST_CSP)
        self.assertIn("测试记录 #11", detail_html)
        self.assertIn("以此为基准对比", detail_html)
        self.assertNotIn("<script", detail_html)

        # /probes/compare?anchor=13 pins #13 first and renders Top-5 bars, last-digit SVG, and pairwise similarity matrix
        with opener.open(self.origin + "/probes/compare?anchor=13&template=dubias_all", timeout=5) as resp:
            cmp_dubias = resp.read().decode("utf-8")
        self.assertIn("指纹分布成对相关性矩阵", cmp_dubias)
        self.assertIn("GPT-6 Luna", cmp_dubias)
        self.assertIn("Gemini 4 Hydrogen", cmp_dubias)
        self.assertIn("fp-digits-svg", cmp_dubias)
        self.assertIn("基准", cmp_dubias)
        self.assertLess(cmp_dubias.index(">#13</a>"), cmp_dubias.index(">#12</a>"))
        self.assertNotIn("<script", cmp_dubias)


if __name__ == "__main__":
    unittest.main()
