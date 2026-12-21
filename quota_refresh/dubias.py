"""Pure-Python stdlib port of Ikaleio/dubias model fingerprinting (MIT License).

Implements:
- Exact multi-language challenge prompt generator (lengths 292-332, 11 languages).
- Exact number extraction, Hellinger/ordered-block/positional feature extraction,
  and sequence-shape anti-PRNG gate matching `shared/fingerprint-core.js`,
  `shared/positional.ts`, and `shared/shared-detector.ts`.
- On-demand download and stale-while-revalidate caching of upstream `bundle.json`
  + `shared_detector.bin` (zstd-decompressed via Python 3.14 `compression.zstd`
  or `zstd` CLI), with zero third-party pip dependencies.
- Compact fingerprint summary extraction and historical / cross-account weighted
  centered Pearson correlation for detecting model swaps or drift.
"""
from __future__ import annotations

import array
import hashlib
import io
import json
import logging
import math
import operator
import os
import re
import secrets
import shutil
import statistics
import struct
import subprocess
import threading
import time
import urllib.request
import uuid
from functools import lru_cache
from pathlib import Path

from . import profiles
from .dubias_templates import LANGUAGES

VALUE_MIN = 1
VALUE_MAX = 355
DIMENSION = VALUE_MAX - VALUE_MIN + 1
ALPHA = 0.5

DEFAULT_DATA_URLS = (
    "https://lm.ikale.io/data/",
    "https://cdn.jsdmirror.com/npm/lmfpd-data@latest/",
)
_DATA_SCHEMA = "lmfpd-data-v1"
_DETECTOR_SCHEMA = "shared-detector-v2"
_DETECTOR_FILE = "shared_detector.bin"
_CACHE_TTL_SECONDS = 86400
_MAX_DETECTOR_PARTS = 16
_MAX_COMPRESSED_BYTES = 24_000_000
_MAX_DECOMPRESSED_BYTES = 32_000_000

_DIGITS = re.compile(r"[0-9]+")
_SIGNED = re.compile(r"-?[0-9]+")

_AUTOCORRELATION_LIMIT = -0.23
_SMALL_STEP_LIMIT = 0.05
_NEARBY_PAIR_LIMIT = 0.07

POSITIONAL_WEIGHTS = (0.6, 0.15, 0.125, 0.125)
_CENTRES = tuple(1.0 + i * 354.0 / 23.0 for i in range(24))
_LAGS = (1, 2, 3, 5, 8, 13, 21, 34)
_BLOCK_SCALES = (math.sqrt(0.75), math.sqrt(0.25))
_POS_SCALES = tuple(math.sqrt(w) for w in POSITIONAL_WEIGHTS)
_NEAREST = 7

_MUL = operator.mul
_CACHE_LOCK = threading.RLock()
_LOADED_SCORER = None  # (cache_key, Scorer, sha, loaded_at, next_check_at)
_REFRESH_EVENTS = {}  # cache_key -> threading.Event


def _choose(values):
    return values[secrets.randbelow(len(values))]


def generate_challenges(count=1, *, used_lengths=()):
    """Generate 1..3 distinct dubias challenges with random languages and counts in [292, 332]."""
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= 3:
        raise ValueError("count must be an integer from 1 to 3")
    excluded = set(used_lengths or ())
    available = [n for n in range(292, 333) if n not in excluded]
    if len(available) < count:
        available = list(range(292, 333))
    lengths = [available.pop(secrets.randbelow(len(available))) for _ in range(count)]
    challenges = []
    for index, length in enumerate(lengths):
        lang = _choose(LANGUAGES)
        request = lang["request"].replace("{action}", _choose(lang["actions"])).replace("{count}", str(length))
        prompt = lang["space"].join([
            _choose(lang["openings"]),
            request,
            lang["rules"],
            _choose(lang["endings"]),
            _choose(lang["separators"]),
            lang["start"],
        ])
        challenges.append({
            "id": f"probe-{index + 1}-{uuid.uuid4()}",
            "expected_count": length,
            "prompt": prompt,
        })
    return challenges


def _value(digits):
    if len(digits) > 3:
        digits = digits.lstrip("0")
        if len(digits) > 3:
            return -1
    return int(digits) if digits else 0


@lru_cache(maxsize=4096)
def _has_letter(separator):
    return any(c.isalpha() for c in separator)


def parse_numbers(text):
    """Longest run of integers in [1, 355]; letters between numbers split runs."""
    text = str(text or "")
    best = []
    current = []
    previous_end = 0
    for match in _DIGITS.finditer(text):
        start = match.start()
        if current and start > previous_end and _has_letter(text[previous_end:start]):
            if len(current) > len(best):
                best = current
            current = []
        val = _value(match.group())
        if VALUE_MIN <= val <= VALUE_MAX:
            current.append(val)
        previous_end = match.end()
    return current if len(current) > len(best) else best


def requested_numbers(numbers, expected_count):
    return list(numbers[:expected_count]) if expected_count and expected_count > 0 else list(numbers)


def minimum_numbers(expected):
    return max(80, math.ceil((expected or 0) * 0.55))


def raw_out_of_range_count(text):
    count = 0
    for match in _SIGNED.finditer(str(text or "")):
        digits = match.group()
        if digits[0] == "-":
            count += 1
        else:
            val = _value(digits)
            if val <= 0 or val > VALUE_MAX:
                count += 1
    return count


def count_numbers(numbers):
    counts = [0] * DIMENSION
    for n in numbers:
        if VALUE_MIN <= n <= VALUE_MAX:
            counts[n - VALUE_MIN] += 1
    return counts


def _dot(a, b):
    return sum(map(_MUL, a, b))


def _norm(v):
    scale = math.sqrt(_dot(v, v))
    if scale < 1e-12:
        scale = 1e-12
    inv = 1.0 / scale
    return [x * inv for x in v]


def _z(values):
    n = len(values)
    m = sum(values) / n
    var = sum((x - m) ** 2 for x in values) / n
    s = math.sqrt(var)
    if s < 1e-12:
        s = 1e-12
    inv = 1.0 / s
    return [(x - m) * inv for x in values]


def _subtract(v, basis):
    out = list(v)
    if not basis:
        return out
    coeffs = [_dot(v, row) for row in basis]
    for coeff, row in zip(coeffs, basis):
        if coeff:
            for i in range(len(out)):
                out[i] -= coeff * row[i]
    return out


def hellinger_feature(numbers):
    counts = count_numbers(numbers)
    total = len(numbers) + ALPHA * DIMENSION
    inv = 1.0 / total
    return [math.sqrt((c + ALPHA) * inv) for c in counts]


def ordered_block_feature(numbers):
    n = len(numbers)
    base, rem = divmod(n, 4)
    pieces = []
    start = 0
    for idx in range(4):
        size = base + (1 if idx < rem else 0)
        bins = [0.5] * 16
        for val in numbers[start:start + size]:
            b = int((val - 1) * 16 / 355)
            if b > 15:
                b = 15
            bins[b] += 1.0
        inv = 1.0 / sum(bins)
        pieces.extend(math.sqrt(v * inv) for v in bins)
        start += size
    digits = [0.5] * 10
    for val in numbers:
        digits[val % 10] += 1.0
    inv_d = 1.0 / sum(digits)
    pieces.extend(math.sqrt(v * inv_d) for v in digits)
    return pieces


def _position_kernel(numbers):
    n = len(numbers)
    inv_n = 1.0 / n
    out = [0.0] * (34 * 3)
    for pos, val in enumerate(numbers):
        t = (pos + 0.5) * 2.0 * inv_n - 1.0
        b0 = t * inv_n
        b1 = 0.5 * (3.0 * t * t - 1.0) * inv_n
        b2 = 0.5 * (5.0 * t * t * t - 3.0 * t) * inv_n
        for k, centre in enumerate(_CENTRES):
            diff = (val - centre) * 0.05
            w = math.exp(-0.5 * diff * diff)
            base = k * 3
            out[base] += w * b0
            out[base + 1] += w * b1
            out[base + 2] += w * b2
        d_base = (24 + (val % 10)) * 3
        out[d_base] += b0
        out[d_base + 1] += b1
        out[d_base + 2] += b2
    return out


def _centred_transitions(symbols, bins):
    n_pairs = len(symbols) - 1
    total = n_pairs + 0.5 * bins * bins
    inv = 1.0 / total
    joint = [0.5] * (bins * bins)
    for i in range(n_pairs):
        joint[symbols[i] * bins + symbols[i + 1]] += 1.0
    joint = [v * inv for v in joint]
    rows = [sum(joint[a * bins:(a + 1) * bins]) for a in range(bins)]
    cols = [sum(joint[a * bins + b] for a in range(bins)) for b in range(bins)]
    return [joint[a * bins + b] - rows[a] * cols[b] for a in range(bins) for b in range(bins)]


def _sequence_features(numbers):
    n = len(numbers)
    m = sum(numbers) / n
    sd = math.sqrt(sum((v - m) ** 2 for v in numbers) / n)
    if sd < 1.0:
        sd = 1.0
    inv_sd = 1.0 / sd
    s = [(v - m) * inv_sd for v in numbers]
    out = []
    for lag in _LAGS:
        cnt = n - lag
        inv_c = 1.0 / cnt
        prod_s = 0.0
        abs_sum = 0.0
        pos_cnt = 0
        eq_cnt = 0
        le5_cnt = 0
        le20_cnt = 0
        for i in range(cnt):
            d = numbers[i + lag] - numbers[i]
            ad = -d if d < 0 else d
            prod_s += s[i + lag] * s[i]
            abs_sum += ad
            if d > 0:
                pos_cnt += 1
            elif d == 0:
                eq_cnt += 1
            if ad <= 5:
                le5_cnt += 1
            if ad <= 20:
                le20_cnt += 1
        out.extend((
            prod_s * inv_c,
            (abs_sum * inv_c) / 355.0,
            pos_cnt * inv_c,
            eq_cnt * inv_c,
            le5_cnt * inv_c,
            le20_cnt * inv_c,
        ))
    out.extend(_centred_transitions([min(7, (v - 1) * 8 // 355) for v in numbers], 8))
    out.extend(_centred_transitions([v % 10 for v in numbers], 10))
    diffs = [numbers[i + 1] - numbers[i] for i in range(n - 1)]
    same_sign = sum(
        1 for i in range(n - 2)
        if (diffs[i + 1] > 0) - (diffs[i + 1] < 0) == (diffs[i] > 0) - (diffs[i] < 0)
    ) / (n - 2)
    same_diff = sum(1 for i in range(n - 2) if diffs[i + 1] == diffs[i]) / (n - 2)
    same_digit = sum(1 for i in range(n - 1) if numbers[i] % 10 == numbers[i + 1] % 10) / (n - 1)
    z_gt1 = sum(1 for i in range(n - 1) if abs(s[i + 1] - s[i]) > 1.0) / (n - 1)
    z_gt2 = sum(1 for i in range(n - 1) if abs(s[i + 1] - s[i]) > 2.0) / (n - 1)
    out.extend((same_sign, same_diff, same_digit, z_gt1, z_gt2))
    buckets = [min(15, (v - 1) * 16 // 355) for v in numbers]
    for width in (4, 8, 16):
        inv_w = 1.0 / width
        total_u = 0.0
        span = n - width + 1
        for i in range(span):
            total_u += len(set(buckets[i:i + width])) * inv_w
        out.append(total_u / span)
    return out


def positional_features(numbers):
    return [
        hellinger_feature(numbers),
        ordered_block_feature(numbers),
        _position_kernel(numbers),
        _sequence_features(numbers),
    ]


def _nearby_pair_share(reply):
    close = 0
    pairs = 0
    n = len(reply)
    for lag in (1, 2, 3):
        for i in range(lag, n):
            if abs(reply[i] - reply[i - lag]) <= 20:
                close += 1
            pairs += 1
    return close / pairs if pairs else 1.0


def sequence_shape(replies):
    autocorrs = []
    small_steps = []
    nearby_shares = []
    for reply in replies:
        n = len(reply)
        m = sum(reply) / n
        centered = [v - m for v in reply]
        var = sum(c * c for c in centered) / n
        if var:
            ac = sum(centered[i + 1] * centered[i] for i in range(n - 1)) / (n - 1) / var
        else:
            ac = 1.0
        autocorrs.append(ac)
        small_steps.append(sum(1 for i in range(n - 1) if abs(reply[i + 1] - reply[i]) <= 20) / (n - 1))
        nearby_shares.append(_nearby_pair_share(reply))
    ac_med = float(statistics.median(autocorrs))
    ss_med = float(statistics.median(small_steps))
    nb_med = float(statistics.median(nearby_shares))
    return {
        "autocorrelation": round(ac_med, 4),
        "small_step_share": round(ss_med, 4),
        "nearby_pair_share": round(nb_med, 4),
        "model_like": bool(
            ac_med <= _AUTOCORRELATION_LIMIT
            or ss_med <= _SMALL_STEP_LIMIT
            or nb_med <= _NEARBY_PAIR_LIMIT
        ),
    }


def _decompress_zstd(raw, *, max_bytes=_MAX_DECOMPRESSED_BYTES):
    limit = int(max_bytes)
    try:
        from compression import zstd as std_zstd  # Python 3.14+ stdlib (PEP 784)
        with std_zstd.open(io.BytesIO(raw), "rb") as fh:
            out = fh.read(limit + 1)
        if len(out) > limit:
            raise ValueError("Dubias reference artifact exceeds decompressed size limit")
        return out
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore
        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw), read_across_frames=True) as fh:
            out = fh.read(limit + 1)
        if len(out) > limit:
            raise ValueError("Dubias reference artifact exceeds decompressed size limit")
        return out
    except ImportError:
        pass
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        import tempfile
        with tempfile.TemporaryFile() as inp:
            inp.write(raw)
            inp.flush()
            inp.seek(0)
            proc = subprocess.Popen([zstd_bin, "-d", "-c"], stdin=inp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            try:
                assert proc.stdout is not None
                out = proc.stdout.read(limit + 1)
                if len(out) > limit:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise ValueError("Dubias reference artifact exceeds decompressed size limit")
                rc = proc.wait(timeout=60)
                if rc != 0:
                    raise RuntimeError(f"zstd exited with status {rc}")
                return out
            except BaseException:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                raise
    raise RuntimeError("zstd decompression requires Python 3.14+, zstandard package, or zstd CLI")


def decode_detector(data):
    """Decode `shared_detector.bin` byte-planed float32 payload into pure-Python structures."""
    (header_len,) = struct.unpack_from("<I", data, 0)
    start = (4 + header_len + 3) // 4 * 4
    size = len(data) - start
    if size < 0 or size % 4:
        raise ValueError("Truncated detector data")
    count = size // 4
    b0 = data[start:start + count]
    b1 = data[start + count:start + 2 * count]
    b2 = data[start + 2 * count:start + 3 * count]
    b3 = data[start + 3 * count:start + 4 * count]
    interleaved = bytearray(size)
    interleaved[0::4] = b0
    interleaved[1::4] = b1
    interleaved[2::4] = b2
    interleaved[3::4] = b3
    floats = array.array("f")
    floats.frombytes(interleaved)

    def expand(obj):
        if "$f32" in obj:
            off = obj["$f32"]
            return floats[off:off + obj["n"]]
        return obj

    return json.loads(bytes(data[4:4 + header_len]).decode("utf-8"), object_hook=expand)


def _calibration_tau(detector):
    head = detector.get("calibration")
    binding = head.get("binding") if isinstance(head, dict) else None
    if not isinstance(binding, dict):
        return None
    tau = head.get("tau")
    model_ids = detector.get("model_ids")
    bound_ids = binding.get("model_ids")
    if (head.get("schema") != "shared-confidence-v2" or head.get("method") != "ranking-temperature"
            or not isinstance(tau, (int, float)) or isinstance(tau, bool) or not math.isfinite(tau)
            or tau < 0.001 or tau > 1000
            or binding.get("base_sha256") != detector.get("base_sha256")
            or binding.get("reference_sha256") != detector.get("source_reference_sha256")
            or not isinstance(bound_ids, list) or not isinstance(model_ids, list)
            or bound_ids != model_ids):
        return None
    return float(tau)


class Ranker:
    """Pure-Python exact port of dubias `shared-detector-v2` ranker."""

    def __init__(self, detector):
        r = detector["ranker"]
        self.model_ids = list(detector["model_ids"])
        self.head_params = [(p["mean"], p["scale"]) for p in r["head_params"]]
        self.full_params = [(p["mean"], p["scale"]) for p in r["full_params"]]
        self.lda_weights = r["lda_weights"]
        self.lda_bias = r["lda_bias"]
        self.references = r["references"]
        self.ref_norms = [[_dot(row, row) for row in group] for group in self.references]
        h = r["bank"]["hellinger"]
        o = r["bank"]["ordered_blocks"]
        self.h = (h["feature_mean"], h["feature_scale"], h["nuisance_basis"], h["centroids"])
        self.o = (o["feature_mean"], o["feature_scale"], o["nuisance_basis"], o["centroids"], o["environment_centroids"])
        self.blend = (float(r["blend"]["frequency"]), float(r["blend"]["positional"]))
        pos = r["positional"]
        self.pos_params = [(p["mean"], p["scale"]) for p in pos["params"]]
        self.pos_weights = pos["weights"]
        self.pos_bias = pos["bias"]
        self.tau = _calibration_tau(detector)

    @staticmethod
    def _transform(blocks, params):
        out = []
        for block, (mean, scale), weight in zip(blocks, params, _BLOCK_SCALES):
            centered = [(b - m) / s for b, m, s in zip(block, mean, scale)]
            unit = _norm(centered)
            out.extend(x * weight for x in unit)
        return out

    def _nearest(self, x, refs, norms):
        xx = _dot(x, x)
        dists = [max(0.0, xx + rn - 2.0 * _dot(x, r)) for r, rn in zip(refs, norms)]
        dists.sort()
        k = min(_NEAREST, len(dists))
        return sum(dists[:k]) / k if k else 0.0

    def _baseline(self, blocks):
        h_mean, h_scale, h_basis, h_centroids = self.h
        o_mean, o_scale, o_basis, o_centroids, env_centroids = self.o
        h_centered = [(v - m) / s for v, m, s in zip(blocks[0], h_mean, h_scale)]
        h_unit = _norm(_subtract(h_centered, h_basis))
        marginal = [_dot(h_unit, row) for row in h_centroids]
        o_centered = [(v - m) / s for v, m, s in zip(blocks[1], o_mean, o_scale)]
        raw = _norm(o_centered)
        env_scores = [[_dot(raw, row) for row in rows] for rows in env_centroids]
        n_models = len(o_centroids)
        templates = [max(scores[i] for scores in env_scores) for i in range(n_models)]
        proj = _norm(_subtract(o_centered, o_basis))
        nuisance = [_dot(proj, row) for row in o_centroids]
        tz, nz, mz = _z(templates), _z(nuisance), _z(marginal)
        ordered = _z([0.5 * a + 0.5 * b for a, b in zip(tz, nz)])
        return [0.5 * a + 0.5 * b for a, b in zip(mz, ordered)]

    def _positional(self, numbers):
        parts = positional_features(numbers)
        x = []
        for block, (mean, scale), weight in zip(parts, self.pos_params, _POS_SCALES):
            scaled = [(v - m) / s for v, m, s in zip(block, mean, scale)]
            unit = _norm(scaled)
            x.extend(v * weight for v in unit)
        return [_dot(row, x) + bias for row, bias in zip(self.pos_weights, self.pos_bias)]

    def rank(self, replies):
        n_models = len(self.model_ids)
        full_blocks = [[hellinger_feature(r), ordered_block_feature(r)] for r in replies]
        ax = [self._transform(b, self.full_params) for b in full_blocks]
        lda_rows = []
        for r in replies:
            head = r[:128]
            hx = self._transform([hellinger_feature(head), ordered_block_feature(head)], self.head_params)
            lda_rows.append(_z([_dot(row, hx) + bias for row, bias in zip(self.lda_weights, self.lda_bias)]))
        n_rep = len(replies)
        l_vec = _z([sum(row[i] for row in lda_rows) / n_rep for i in range(n_models)])
        near_vec = _z([
            float(statistics.median([-self._nearest(x, self.references[i], self.ref_norms[i]) for x in ax]))
            for i in range(n_models)
        ])
        base_rows = [self._baseline(b) for b in full_blocks]
        base_vec = _z([sum(row[i] for row in base_rows) / n_rep for i in range(n_models)])
        freq = _z([0.5 * l_vec[i] + 0.25 * near_vec[i] + 0.25 * base_vec[i] for i in range(n_models)])
        pos_rows = [_z(self._positional(r)) for r in replies]
        pos_vec = _z([sum(row[i] for row in pos_rows) / n_rep for i in range(n_models)])
        bf, bp = self.blend
        ranking = [bf * freq[i] + bp * pos_vec[i] for i in range(n_models)]
        if not all(math.isfinite(v) for v in ranking):
            raise ValueError("Ranking produced a non-finite value")
        return ranking

    def calibrate(self, ranking):
        if self.tau is None or len(ranking) != len(self.model_ids):
            return None
        logits = [self.tau * s for s in ranking]
        hi = max(logits)
        weights = [math.exp(v - hi) for v in logits]
        total = sum(weights)
        return [w / total for w in weights]


class Scorer:
    def __init__(self, bank, detector):
        self.ranker = Ranker(detector)
        self.models = [
            (m.get("id") or "", m.get("display_name") or m.get("id") or "", m.get("family") or "", m.get("family_name") or "")
            for m in bank["models"]
        ]
        self.built_at = bank.get("built_at") or ""
        self.base_sha256 = detector.get("base_sha256") or ""

    def score(self, outputs, *, strict=False, top_k=5):
        parsed = [parse_numbers(o["text"]) for o in outputs]
        diagnostics = []
        for idx, (o, nums) in enumerate(zip(outputs, parsed)):
            exp = int(o.get("expected_count") or 300)
            req_min = minimum_numbers(exp)
            diagnostics.append({
                "index": idx,
                "parsed_numbers": len(nums),
                "minimum_numbers": req_min,
                "accepted": len(nums) >= req_min,
                "raw_out_of_range_count": raw_out_of_range_count(o["text"]),
            })
        scored = [requested_numbers(nums, int(o.get("expected_count") or 0)) for nums, o in zip(parsed, outputs)]
        accepted = [nums for nums, d in zip(scored, diagnostics) if d["accepted"]]
        used = len(accepted)
        seq = sequence_shape(accepted) if used else None
        common = {
            "used_outputs": used,
            "total_outputs": len(outputs),
            "diagnostics": diagnostics,
            "sequence": seq,
            "bank_built_at": self.built_at,
            "method": "shared-detector-v2",
        }
        if not used:
            return {
                **common,
                "decision": "unscorable",
                "prediction": "",
                "prediction_name": "有效数字不足",
                "results": [],
                "probability": None,
                "probability_status": "unavailable",
                "note": f"有效整数不足（需达到题目要求数量的 55% 且不少于 80 个）",
            }
        if not seq["model_like"]:
            return {
                **common,
                "decision": "not_model",
                "prediction": "",
                "prediction_name": "不像语言模型回答",
                "results": [],
                "probability": None,
                "probability_status": "unavailable",
                "note": "相邻数字变化方式与参考库中的语言模型不同（可能为程序生成、排序或规律填充）",
            }
        if len(outputs) == 3 and used == 3:
            ranking = self.ranker.rank(scored)
            probs = self.ranker.calibrate(ranking)
            order = sorted(range(len(ranking)), key=lambda i: -ranking[i])
            results = [
                {
                    "model": self.models[i][0],
                    "display_name": self.models[i][1],
                    "family": self.models[i][2],
                    "family_name": self.models[i][3],
                    "score": round(ranking[i], 4),
                    "probability": round(probs[i], 4) if probs is not None else None,
                }
                for i in order[:top_k]
            ]
            first = order[0]
            return {
                **common,
                "decision": "scored",
                "prediction": self.models[first][0],
                "prediction_name": self.models[first][1],
                "family_prediction": self.models[first][2],
                "family_prediction_name": self.models[first][3],
                "ranking_score": round(ranking[first], 4),
                "probability": round(probs[first], 4) if probs is not None else None,
                "probability_status": "reference_calibrated" if probs is not None else "unavailable",
                "results": results,
                "note": "三轮完整检测：置信度为参考库内的闭集相对概率",
            }
        if not strict and 0 < used < 3 and len(outputs) <= 3:
            ranking = self.ranker.rank(accepted)
            order = sorted(range(len(ranking)), key=lambda i: -ranking[i])
            results = [
                {
                    "model": self.models[i][0],
                    "display_name": self.models[i][1],
                    "family": self.models[i][2],
                    "family_name": self.models[i][3],
                    "score": round(ranking[i], 4),
                    "probability": None,
                }
                for i in order[:top_k]
            ]
            first = order[0]
            return {
                **common,
                "method": "shared-ranker-partial-v1",
                "decision": "partial",
                "prediction": self.models[first][0],
                "prediction_name": self.models[first][1],
                "family_prediction": self.models[first][2],
                "family_prediction_name": self.models[first][3],
                "ranking_score": round(ranking[first], 4),
                "probability": None,
                "probability_status": "unavailable",
                "results": results,
                "note": f"基于 {used} 条有效回答生成候选排名（三轮完整检测可计算置信度）",
            }
        return {
            **common,
            "decision": "unscorable",
            "prediction": "",
            "prediction_name": "有效样本不足 3 条",
            "results": [],
            "probability": None,
            "probability_status": "unavailable",
            "note": f"当前仅 {used}/{len(outputs)} 条有效回答",
        }


def _supports(bank, detector):
    models = bank.get("models") if isinstance(bank, dict) else None
    if not isinstance(models, list) or not isinstance(detector, dict):
        return False
    ids = detector.get("model_ids")
    counts = detector.get("response_counts")
    if (detector.get("schema") != _DETECTOR_SCHEMA or bank.get("built_at") != detector.get("bank_built_at")
            or not isinstance(ids, list) or len(models) != len(ids) or len(counts) < len(ids)):
        return False
    return all(
        isinstance(m, dict)
        and m.get("id") == mid
        and (
            m.get("response_count") is None
            or (not isinstance(m["response_count"], bool) and isinstance(m["response_count"], int) and m["response_count"] == int(counts[i]))
        )
        for i, (m, mid) in enumerate(zip(models, ids))
    )


def _default_cache_path():
    return profiles.STATE / "dubias-cache" / "data.bin"


def _read_cache(path):
    try:
        mtime = path.stat().st_mtime
        content = path.read_bytes()
        (length,) = struct.unpack_from("<I", content, 0)
        bundle = json.loads(content[4:4 + length].decode("utf-8"))
        detector = decode_detector(content[4 + length:])
        if not _supports(bundle, detector):
            return None
        sha = ((bundle.get("files") or {}).get(_DETECTOR_FILE) or {}).get("sha256") or ""
        return Scorer(bundle, detector), sha, mtime
    except Exception:
        return None


def _write_cache(path, bundle_bytes, detector_bytes):
    staging = path.with_name(f"{path.name}.tmp-{secrets.token_hex(6)}")
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        staging.write_bytes(struct.pack("<I", len(bundle_bytes)) + bundle_bytes + detector_bytes)
        os.replace(staging, path)
    except OSError:
        try:
            staging.unlink()
        except OSError:
            pass


def _download_bytes(url, timeout=20, max_bytes=16_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "quota-refresh/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("Dubias reference artifact exceeds size limit")
        return raw


def _refresh_cache(sources, cache_path, cached_sha=None):
    errors = []
    for base in sources:
        base = base.rstrip("/") + "/"
        try:
            bundle_bytes = _download_bytes(base + "bundle.json", timeout=12, max_bytes=1_000_000)
            bundle = json.loads(bundle_bytes.decode("utf-8"))
            if bundle.get("schema") != _DATA_SCHEMA or bundle.get("detector_schema") != _DETECTOR_SCHEMA:
                raise ValueError("Unsupported dubias bundle schema")
            file_info = (bundle.get("files") or {}).get(_DETECTOR_FILE)
            if not isinstance(file_info, dict):
                raise ValueError("Missing dubias detector file metadata")
            expected_sha = str(file_info.get("sha256") or "").strip().lower()
            if len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha):
                raise ValueError("Invalid dubias detector sha256 digest")
            if cached_sha and expected_sha == str(cached_sha).strip().lower():
                try:
                    os.utime(cache_path)
                except OSError:
                    pass
                return None, expected_sha
            part_names = file_info.get("parts")
            if not isinstance(part_names, list) or not (1 <= len(part_names) <= _MAX_DETECTOR_PARTS):
                raise ValueError("Invalid dubias detector part count")
            parts = []
            total_compressed = 0
            for part in part_names:
                if not isinstance(part, str) or not part or "/" in part or "\\" in part or ".." in part:
                    raise ValueError("Invalid dubias detector part name")
                remaining = _MAX_COMPRESSED_BYTES - total_compressed
                if remaining <= 0:
                    raise ValueError("Dubias compressed detector exceeds size limit")
                chunk = _download_bytes(base + "chunks/" + part, timeout=60, max_bytes=min(12_000_000, remaining))
                total_compressed += len(chunk)
                parts.append(chunk)
            detector_bytes = _decompress_zstd(b"".join(parts), max_bytes=_MAX_DECOMPRESSED_BYTES)
            actual_sha = hashlib.sha256(detector_bytes).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError("Dubias detector sha256 mismatch")
            detector = decode_detector(detector_bytes)
            if not _supports(bundle, detector):
                raise ValueError("Mismatched dubias detector and bundle")
            _write_cache(cache_path, bundle_bytes, detector_bytes)
            return Scorer(bundle, detector), expected_sha
        except Exception as err:
            errors.append(f"{base}: {type(err).__name__}")
    raise RuntimeError("Could not download dubias reference data: " + "; ".join(errors))


def _start_background_refresh_locked(key, sources, path, sha, ttl):
    if key in _REFRESH_EVENTS:
        return
    ev = threading.Event()
    _REFRESH_EVENTS[key] = ev
    threading.Thread(
        target=_refresh_quietly, args=(key, sources, path, sha, ttl, ev), daemon=True,
    ).start()


def load_scorer(*, cache_path=None, sources=DEFAULT_DATA_URLS, ttl=_CACHE_TTL_SECONDS, allow_download=True):
    """Load the dubias reference scorer from memory/disk cache (or download on demand)."""
    global _LOADED_SCORER
    path = Path(cache_path) if cache_path is not None else _default_cache_path()
    key = str(path)
    ttl_sec = max(1, int(ttl or _CACHE_TTL_SECONDS))
    while True:
        wait_ev = None
        own_ev = None
        with _CACHE_LOCK:
            now_ts = time.time()
            if _LOADED_SCORER is not None and _LOADED_SCORER[0] == key:
                _, scorer, sha, loaded_at, next_check_at = _LOADED_SCORER
                if allow_download and now_ts >= next_check_at:
                    _LOADED_SCORER = (key, scorer, sha, loaded_at, now_ts + min(ttl_sec, 300))
                    _start_background_refresh_locked(key, sources, path, sha, ttl_sec)
                return scorer
            cached = _read_cache(path)
            if cached is not None:
                scorer, sha, mtime = cached
                stale = now_ts - mtime >= ttl_sec
                next_check = now_ts + min(ttl_sec, 300) if (allow_download and stale) else (mtime + ttl_sec)
                _LOADED_SCORER = (key, scorer, sha, now_ts, next_check)
                if allow_download and stale:
                    _start_background_refresh_locked(key, sources, path, sha, ttl_sec)
                return scorer
            if not allow_download:
                return None
            wait_ev = _REFRESH_EVENTS.get(key)
            if wait_ev is None:
                own_ev = threading.Event()
                _REFRESH_EVENTS[key] = own_ev
        if wait_ev is not None:
            wait_ev.wait(timeout=120)
            with _CACHE_LOCK:
                if _LOADED_SCORER is not None and _LOADED_SCORER[0] == key:
                    return _LOADED_SCORER[1]
            # Waiter saw failed or timed-out refresh; retry once if needed.
            cached = _read_cache(path)
            if cached is not None:
                return cached[0]
            raise RuntimeError("Could not download dubias reference data: concurrent refresh failed")
        try:
            scorer, sha = _refresh_cache(sources, path)
            done_ts = time.time()
            with _CACHE_LOCK:
                if scorer is not None:
                    _LOADED_SCORER = (key, scorer, sha, done_ts, done_ts + ttl_sec)
            return scorer
        finally:
            with _CACHE_LOCK:
                if _REFRESH_EVENTS.get(key) is own_ev:
                    _REFRESH_EVENTS.pop(key, None)
            own_ev.set()


def _refresh_quietly(key, sources, path, sha, ttl_sec, ev):
    global _LOADED_SCORER
    try:
        fresh, new_sha = _refresh_cache(sources, path, sha)
        done_ts = time.time()
        with _CACHE_LOCK:
            if fresh is not None:
                _LOADED_SCORER = (key, fresh, new_sha, done_ts, done_ts + ttl_sec)
            elif _LOADED_SCORER is not None and _LOADED_SCORER[0] == key:
                _, cur_scorer, cur_sha, loaded_at, _ = _LOADED_SCORER
                _LOADED_SCORER = (key, cur_scorer, new_sha or cur_sha, loaded_at, done_ts + ttl_sec)
    except Exception as err:
        logging.debug("Background dubias cache refresh skipped: %s", err)
    finally:
        with _CACHE_LOCK:
            if _REFRESH_EVENTS.get(key) is ev:
                _REFRESH_EVENTS.pop(key, None)
        ev.set()


def extract_fingerprint_profile(outputs, *, include_vector=True):
    """Build a compact statistical + Hellinger fingerprint profile from 1..3 dubias outputs."""
    all_nums = []
    per_round = []
    for o in outputs:
        parsed = parse_numbers(o.get("text", ""))
        trimmed = requested_numbers(parsed, int(o.get("expected_count") or 0))
        all_nums.extend(trimmed)
        per_round.append(trimmed)
    valid_rounds = [r for r in per_round if len(r) >= 80]
    if not all_nums:
        return {"count": 0, "valid_rounds": 0}
    counts = count_numbers(all_nums)
    n = len(all_nums)
    last_digits = [0] * 10
    range_bins = [0] * 16
    for v in all_nums:
        last_digits[v % 10] += 1
        range_bins[min(15, int((v - 1) * 16 / 355))] += 1
    top_nums = sorted(
        ((c, i + 1) for i, c in enumerate(counts) if c > 0),
        key=lambda x: (-x[0], x[1]),
    )[:12]
    mean_val = sum(all_nums) / n
    std_val = math.sqrt(sum((v - mean_val) ** 2 for v in all_nums) / n)
    profile = {
        "count": n,
        "unique": sum(1 for c in counts if c > 0),
        "valid_rounds": len(valid_rounds),
        "mean": round(mean_val, 2),
        "std": round(std_val, 2),
        "last_digits": [round(c / n, 4) for c in last_digits],
        "range_bins": [round(c / n, 4) for c in range_bins],
        "top_numbers": [[num, cnt] for cnt, num in top_nums],
        "sequence": sequence_shape(valid_rounds) if valid_rounds else None,
    }
    if include_vector:
        # Rounded Hellinger (355-dim) & ordered-block (74-dim) embeddings for accurate historical comparison.
        profile["hellinger"] = [round(v, 5) for v in hellinger_feature(all_nums)]
        profile["ordered"] = [round(v, 5) for v in ordered_block_feature(all_nums)]
    return profile


def _pearson(a, b):
    n = len(a)
    if n == 0 or n != len(b):
        return 0.0
    ma = sum(a) / n
    mb = sum(b) / n
    num = 0.0
    da2 = 0.0
    db2 = 0.0
    for x, y in zip(a, b):
        dx = x - ma
        dy = y - mb
        num += dx * dy
        da2 += dx * dx
        db2 += dy * dy
    den = math.sqrt(da2 * db2)
    return num / den if den > 1e-12 else 0.0


def fingerprint_similarity(fp_a, fp_b):
    """Compute centered Pearson distribution correlation in [-1, 1] between two saved dubias profiles.

    Using zero-mean Pearson correlation removes the uniform baseline shared by all
    Hellinger vectors (~0.95 raw cosine) so same-model runs (~0.45-0.55 for 3 rounds,
    ~0.20-0.30 for 1 round) clearly separate from cross-model runs (~0.08-0.22).
    """
    if not isinstance(fp_a, dict) or not isinstance(fp_b, dict):
        return None
    ha, hb = fp_a.get("hellinger"), fp_b.get("hellinger")
    if isinstance(ha, list) and isinstance(hb, list) and len(ha) == DIMENSION and len(hb) == DIMENSION:
        h_sim = _pearson(ha, hb)
        oa, ob = fp_a.get("ordered"), fp_b.get("ordered")
        if isinstance(oa, list) and isinstance(ob, list) and len(oa) == len(ob) and oa:
            o_sim = _pearson(oa, ob)
            return round(max(-1.0, min(1.0, 0.75 * h_sim + 0.25 * o_sim)), 4)
        return round(max(-1.0, min(1.0, h_sim)), 4)
    # Fallback to centered correlation on last_digits + range_bins when full vector was omitted.
    da, db = fp_a.get("last_digits"), fp_b.get("last_digits")
    ra, rb = fp_a.get("range_bins"), fp_b.get("range_bins")
    if (isinstance(da, list) and isinstance(db, list) and len(da) == 10 and len(db) == 10
            and isinstance(ra, list) and isinstance(rb, list) and len(ra) == 16 and len(rb) == 16):
        return round(max(-1.0, min(1.0, 0.5 * _pearson(da, db) + 0.5 * _pearson(ra, rb))), 4)
    return None


def analyze_dubias_outputs(outputs, *, strict=False, allow_download=True, cache_path=None, include_vector=True):
    """Run upstream dubias reference ranking (if available) + compact fingerprint extraction."""
    profile = extract_fingerprint_profile(outputs, include_vector=include_vector)
    analysis = {
        "used_outputs": profile.get("valid_rounds", 0),
        "total_outputs": len(outputs),
        "parsed_count": profile.get("count", 0),
        "sequence": profile.get("sequence"),
    }
    try:
        scorer = load_scorer(cache_path=cache_path, allow_download=allow_download)
    except Exception as err:
        scorer = None
        analysis["reference_error"] = str(err)[:180]
    if scorer is not None:
        scored = scorer.score(outputs, strict=strict)
        analysis.update(scored)
    else:
        analysis.setdefault("decision", "fingerprint_only" if profile.get("valid_rounds") else "unscorable")
        analysis.setdefault("prediction", "")
        analysis.setdefault("prediction_name", "仅本地指纹（未加载参考库）" if profile.get("valid_rounds") else "有效数字不足")
        analysis.setdefault("results", [])
    return analysis, profile
