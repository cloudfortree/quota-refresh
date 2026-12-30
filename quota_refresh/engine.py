from contextlib import ExitStack, nullcontext
from datetime import datetime, timezone as _dt_tz
import inspect
import logging
import os
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb

from . import dubias, probes
from .bindings import (
    _active_rejected, pool_models, resolve_wake_model, split_model_binding,
    target_groups, validate_pool_model, wake_signals,
)
from .catalog import attach_prices, sync_prices
from .claude import claude_grant_usable_now, plan_claude_grants
from .db import (
    DEFAULT_ACCOUNT_ACCEL_RATIO,
    DEFAULT_MIN_POLL_SECONDS,
    DEFAULT_POLL_SECONDS,
    claim_window_reset,
    get_pool_probe_state,
    lock,
    merge_claimed_resets,
    normalize_claimed_resets,
    notify_wakeup,
    now,
    on_commit,
    one,
    recent_fingerprint_comparisons,
    reconcile_account_identity_key,
    record_probe_result,
    release_unattempted_window_resets,
    snapshot_probe_summary,
    snapshot_summary_fields,
    strip_superseded_models,
    transition_account_generation,
    update_pool_probe_state,
    window_reset_claimed,
)
from .errors import DEFAULT_MAX_RETRY_FAILURES, STOPPED_DUE_AT, redact_obj, redact_secrets
from .login import Busy, exclusive
from .probe import (
    PENDING_PROBE_MAX_AGE_SECONDS,
    annotate_pending_advance_origins,
    defer_confirmed_alerts,
    detect_unexpected_reset,
    dispatch_confirmed_alerts,
    is_card_redemption_reset,
    on_snapshot_recorded,
)
from .profiles import RUNNER, Profile, format_account_display, is_pending_account_id
from .providers import PROVIDERS, detect_binary_version
from .quota import (
    ANCHOR_JITTER_SECONDS, AccountUnavailable, AmbiguousSend, FULL_REMAINING_EPS, IdentityChanged, LoginRequired,
    PENDING_ADVANCE_MIN_CONFIRM_SECONDS, ProviderError, RESET_JITTER_SECONDS, WINDOW_OBS_TTL_SECONDS,
    analyze_snapshot_transition,
    codex_group_key as _codex_group_key, inferred_window_seconds, is_floating_unstarted, number,
    recoveries, snapshot_observed_at, unstarted_deadlines, usable, verified_identity, window_evidence,
)
from .settings import load_settings, load_wake_prompt


def _resolve_zone(tz_name=""):
    raw = str(tz_name or os.environ.get("QR_TZ", "UTC") or "UTC").strip()
    try:
        return ZoneInfo(raw)
    except ZoneInfoNotFoundError:
        return _dt_tz.utc


def _pending_advance_map(snap, group):
    g_obs = ((snap or {}).get("window_obs") or {}).get(group)
    pending = g_obs.get("pending_advance") if isinstance(g_obs, dict) and isinstance(g_obs.get("pending_advance"), dict) else {}
    out = {}
    for k, info in pending.items():
        if isinstance(k, str) and isinstance(info, dict):
            rst = info.get("new_reset")
            if isinstance(rst, (int, float)) and not isinstance(rst, bool) and rst:
                out[k] = int(rst)
    return out


def _merge_covered_pending(*maps):
    out = {}
    for src in maps:
        if not isinstance(src, dict):
            continue
        for g, mp in src.items():
            if not isinstance(g, str) or not isinstance(mp, dict):
                continue
            dst = out.setdefault(g, {})
            for k, val in mp.items():
                if not isinstance(k, str):
                    continue
                vals = val if isinstance(val, (list, tuple, set)) else (() if val is None else (val,))
                bucket = dst.setdefault(k, [])
                for v in vals:
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        iv = int(v)
                        if iv not in bucket:
                            bucket.append(iv)
    return out


def _strip_pending_advance_in_snapshot(db, cycle, group, cov_map):
    if not group or not cov_map or not isinstance(cycle.snap, dict) or not cycle.a.get("last_snapshot"):
        return
    w_obs = cycle.snap.get("window_obs")
    if not isinstance(w_obs, dict):
        return
    g_obs = w_obs.get(group)
    if not isinstance(g_obs, dict) or not isinstance(g_obs.get("pending_advance"), dict):
        return
    pending = dict(g_obs["pending_advance"])
    changed = False
    for k, cov_rst in cov_map.items():
        info = pending.get(k)
        if not isinstance(info, dict) or not info.get("new_reset"):
            continue
        if abs(int(info["new_reset"]) - int(cov_rst)) <= RESET_JITTER_SECONDS:
            pending.pop(k, None)
            changed = True
    if not changed:
        return
    new_g = dict(g_obs)
    if pending:
        new_g["pending_advance"] = pending
    else:
        new_g.pop("pending_advance", None)
    new_obs = dict(w_obs)
    if new_g:
        new_obs[group] = new_g
    else:
        new_obs.pop(group, None)
    if new_obs:
        cycle.snap["window_obs"] = new_obs
    else:
        cycle.snap.pop("window_obs", None)
    db.execute(
        """UPDATE snapshots SET data=%s WHERE id=%s AND account=%s AND generation=%s
           AND id=(SELECT last_snapshot FROM accounts WHERE name=%s)""",
        (Jsonb(cycle.snap), cycle.a["last_snapshot"], cycle.name, cycle.gen, cycle.name),
    )


def _wake_models_copy(account):
    raw = account.get("wake_models")
    if not isinstance(raw, dict):
        return {}
    return {k: dict(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}


def _persist_wake_models(db, account, wake_models):
    account["wake_models"] = wake_models
    db.execute("UPDATE accounts SET wake_models=%s WHERE name=%s", (Jsonb(wake_models), account["name"]))


def _remember_wake_model(db, account, group, selection, at, *, source="wake"):
    if not group or not isinstance(selection, dict) or not selection.get("model"):
        return
    wm = _wake_models_copy(account)
    prev = wm.get(group) or {}
    rejected = [m for m in (prev.get("rejected") or ()) if m and m != selection["model"]][-8:]
    entry = {
        "model": selection["model"],
        "effort": selection.get("effort") or "low",
        "service_tier": selection.get("service_tier") or "default",
        "at": int(at),
        "source": source,
    }
    if isinstance(selection.get("api_price"), dict):
        entry["api_price"] = {
            k: v for k, v in selection["api_price"].items()
            if k in ("input", "output", "tier", "source", "origin")
        }
    if rejected:
        entry["rejected"] = rejected
    prev_meta = prev.get("rejected_meta")
    if isinstance(prev_meta, dict):
        kept_meta = {k: dict(v) for k, v in prev_meta.items() if k and k != selection["model"] and isinstance(v, dict)}
        if kept_meta:
            entry["rejected_meta"] = kept_meta
    if prev == entry:
        return
    wm[group] = entry
    _persist_wake_models(db, account, wm)


def _reject_wake_model(db, account, group, model_id, at, *, catalog_hash="", plan_tag=""):
    if not group or not model_id:
        return
    wm = _wake_models_copy(account)
    prev = dict(wm.get(group) or {})
    rejected = [m for m in (prev.get("rejected") or ()) if m and m != model_id][-7:]
    rejected.append(model_id)
    prev["rejected"] = rejected
    meta_map = dict(prev.get("rejected_meta") or {}) if isinstance(prev.get("rejected_meta"), dict) else {}
    meta_map[model_id] = {
        "at": int(at),
        "catalog_hash": str(catalog_hash or ""),
        "plan_tag": str(plan_tag or ""),
    }
    if len(meta_map) > 8:
        order = sorted(meta_map, key=lambda k: int((meta_map.get(k) or {}).get("at") or 0))
        for old_k in order[:-8]:
            meta_map.pop(old_k, None)
    prev["rejected_meta"] = meta_map
    if prev.get("model") == model_id:
        prev.pop("model", None)
        prev.pop("api_price", None)
    prev["rejected_at"] = int(at)
    wm[group] = prev
    _persist_wake_models(db, account, wm)


def _seed_wake_models(db, account, targets, snap, at):
    """Remember initial clean catalog-chosen wake models so a future catalog outage keeps working."""
    if account.get("provider") not in ("codex", "antigravity"):
        return
    wm = _wake_models_copy(account)
    changed = False
    models = snap.get("models") or []
    groups = snap.get("groups") or {}
    for group, binding in (targets or {}).items():
        if binding:
            continue
        existing = wm.get(group) or {}
        if existing.get("model"):
            continue
        grp = groups.get(group)
        if not isinstance(grp, dict) or grp.get("catalog_pending"):
            continue
        sel = resolve_wake_model(
            account["provider"], "", models, group, grp, prior=existing or None,
            now_ts=at, catalog_hash=str(snap.get("catalog_hash") or ""),
            plan_tag=str(account.get("plan_tag") or snap.get("plan") or ""),
        )
        if not sel or sel.get("advisory"):
            continue
        entry = {
            "model": sel["model"],
            "effort": sel.get("effort") or "low",
            "service_tier": sel.get("service_tier") or "default",
            "at": int(at),
            "source": "catalog",
        }
        if isinstance(sel.get("api_price"), dict):
            entry["api_price"] = {
                k: v for k, v in sel["api_price"].items()
                if k in ("input", "output", "tier", "source", "origin")
            }
        if existing.get("rejected"):
            entry["rejected"] = list(existing["rejected"])[-8:]
        wm[group] = entry
        changed = True
    if changed:
        _persist_wake_models(db, account, wm)


_USAGE_INT_KEYS = (
    "input_tokens", "output_tokens", "thinking_tokens",
    "cache_read_tokens", "cache_read_input_tokens",
    "cache_creation_input_tokens", "total_tokens",
)


def _compact_wake_usage(result):
    """Extract compact scalar token usage, latency, and agent from a provider's last_wake_result."""
    if not isinstance(result, dict):
        return None
    patch = {}
    raw = result.get("usage")
    if isinstance(raw, dict):
        usage = {
            k: raw[k] for k in _USAGE_INT_KEYS
            if k in raw and isinstance(raw[k], int) and not isinstance(raw[k], bool) and raw[k] >= 0
        }
        if usage:
            patch["usage"] = usage
    ems = result.get("elapsed_ms")
    if isinstance(ems, int) and not isinstance(ems, bool) and ems >= 0:
        patch["elapsed_ms"] = ems
    agent = result.get("agent")
    if isinstance(agent, str) and agent:
        patch["agent"] = agent[:64]
    return patch or None


def _mark_action_observe(db, action_id, outcome, wake_result=None):
    """Transition an action to observe, merging compact wake usage telemetry when present."""
    usage_patch = _compact_wake_usage(wake_result) if outcome == "sent" else None
    if usage_patch:
        db.execute(
            """UPDATE actions SET state='observe',outcome=%s,
               context=COALESCE(context,'{}'::jsonb) || %s::jsonb WHERE id=%s""",
            (outcome, Jsonb(usage_patch), action_id),
        )
    else:
        db.execute("UPDATE actions SET state='observe',outcome=%s WHERE id=%s", (outcome, action_id))


def _call_on_snapshot_recorded(db, account_row, prev_snap, cur_snap, prev_at, at, *, transition_result=None, covered_pending=None):
    """Invoke on_snapshot_recorded passing transition_result/covered_pending when supported (keeps 6-arg test mocks compatible)."""
    fn = on_snapshot_recorded
    target = getattr(fn, "side_effect", None)
    probe_fn = target if callable(target) else fn
    try:
        params = inspect.signature(probe_fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs = {}
    if has_varkw or "transition_result" in params:
        kwargs["transition_result"] = transition_result
    if has_varkw or "covered_pending" in params:
        kwargs["covered_pending"] = covered_pending
    return fn(db, account_row, prev_snap, cur_snap, prev_at, at, **kwargs)


def _invoke_wake(client, selection, prompt, *, minimal=True):
    """Invoke provider wake with prompt/minimal while preserving compatibility with 3-arg test doubles."""
    fn = client.wake
    target = getattr(fn, "side_effect", None)
    probe_fn = target if callable(target) else fn
    try:
        params = inspect.signature(probe_fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs = {}
    if has_varkw or "prompt" in params:
        kwargs["prompt"] = prompt
    if has_varkw or "minimal" in params:
        kwargs["minimal"] = minimal
    return fn(selection["model"], selection["effort"], selection["service_tier"], **kwargs)


REPLICA_SYNC_WINDOW_SECONDS = 900
ROLLING_FLOATING_WAKE_WINDOW_SECONDS = 1800
ROLLING_FLOATING_WAKE_LIMIT = 3
SETTLED_THIRD_ATTEMPT_QUIET_SECONDS = 600
SETTLED_THIRD_ATTEMPT_STABLE_FLOATING_SECONDS = 300
FLOATING_LOCK_JITTER_SECONDS = 6


def _window_action_outcome(row, wkey):
    """Return normalized per-window settlement outcome for `wkey` on a wake action."""
    if not isinstance(row, dict):
        return ""
    ctx = row.get("context") if isinstance(row.get("context"), dict) else {}
    w_out = ctx.get("window_outcomes")
    if isinstance(w_out, dict) and isinstance(w_out.get(wkey), str) and w_out[wkey]:
        return w_out[wkey]
    raw = row.get("outcome") or ""
    if raw == "sent":
        return "settled"
    if raw == "unstarted_retry":
        return "retry"
    if raw == "unstarted_limit":
        return "limit"
    return raw


def _tx(db):
    """Return db.transaction() context manager when supported (defensive for minimal Mock doubles)."""
    tx_fn = getattr(db, "transaction", None)
    if callable(tx_fn):
        ctx = tx_fn()
        if hasattr(ctx, "__enter__") and hasattr(ctx, "__exit__"):
            return ctx
    return nullcontext()


def _close_unattempted_wake(db, row, outcome, *, due_at=None):
    """Atomically close an unattempted wake action and release its solely-owned window_resets claims."""
    with _tx(db):
        if due_at is not None:
            db.execute(
                "UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s",
                ("closed", outcome, due_at, row["id"]),
            )
        else:
            db.execute(
                f"UPDATE actions SET state='closed',outcome='{outcome}' WHERE id=%s"
                if outcome in ("target_removed", "mode_filtered")
                else "UPDATE actions SET state='closed',outcome=%s WHERE id=%s",
                (row["id"],) if outcome in ("target_removed", "mode_filtered") else (outcome, row["id"]),
            )
        release_unattempted_window_resets(db, [row])


def _narrow_unattempted_wake(db, row, context, dropped, *, due_at=None):
    """Atomically narrow a pending wake's signals and release dropped unattempted window_resets claims."""
    with _tx(db):
        if (row.get("attempts") or 0) == 0 and dropped and isinstance(context.get("claimed_resets"), dict):
            release_unattempted_window_resets(db, [row], only_signals=dropped)
            rem_claims = {
                k: v for k, v in normalize_claimed_resets(context.get("claimed_resets")).items()
                if k not in dropped
            }
            if rem_claims:
                context["claimed_resets"] = rem_claims
            else:
                context.pop("claimed_resets", None)
        if due_at is not None:
            db.execute(
                "UPDATE actions SET context=%s,due_at=%s WHERE id=%s",
                (Jsonb(context), due_at, row["id"]),
            )
        else:
            db.execute("UPDATE actions SET context=%s WHERE id=%s", (Jsonb(context), row["id"]))


def _is_closed_attempted_wake(row):
    """True when a closed wake action may already have sent/consumed a provider turn."""
    if not isinstance(row, dict) or row.get("state") != "closed":
        return False
    outcome = row.get("outcome") or ""
    if outcome in ("sent", "uncertain", "unstarted_limit"):
        return True
    return bool(
        (row.get("attempts") or 0) > 0
        and outcome not in (
            "unstarted_retry", "failed", "invalid_model",
            "retry_closed", "mode_filtered", "target_removed", "disabled",
        )
    )


def _action_ambiguous_block(row, wkey=None):
    """True when an in-flight, uncertain, or attempted-closed wake should block resending the same cycle."""
    if not isinstance(row, dict):
        return False
    state = row.get("state")
    w_out = _window_action_outcome(row, wkey) if wkey else (row.get("outcome") or "")
    if state in ("dispatching", "observe"):
        return w_out not in ("failed", "invalid_model")
    if state == "done":
        return w_out == "uncertain"
    if state == "closed":
        return _is_closed_attempted_wake(row)
    return False


def _window_floating_attempt(row, key):
    """Return the per-window floating attempt number recorded on a wake action (1-based)."""
    ctx = (row.get("context") if isinstance(row, dict) else None) or {}
    fa = ctx.get("floating_attempts")
    if isinstance(fa, dict):
        val = fa.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    raw = ctx.get("floating_attempt")
    return raw if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0 else 1


def _normalize_floating_group_episodes(raw_group_ep, window_keys=()):
    """Read per-window floating episodes, transparently upgrading legacy group-level dicts."""
    if not isinstance(raw_group_ep, dict) or not raw_group_ep:
        return {}
    if isinstance(raw_group_ep.get("start"), int) and not isinstance(raw_group_ep.get("start"), bool):
        keys = [k for k in window_keys if isinstance(k, str) and k]
        return {k: dict(raw_group_ep) for k in keys} if keys else {"_legacy": dict(raw_group_ep)}
    out = {}
    for k, val in raw_group_ep.items():
        if isinstance(k, str) and isinstance(val, dict) and isinstance(val.get("start"), int) and not isinstance(val.get("start"), bool):
            out[k] = dict(val)
    return out


def _pending_advance_old_resets(snap, group):
    g_obs = ((snap or {}).get("window_obs") or {}).get(group)
    pending = g_obs.get("pending_advance") if isinstance(g_obs, dict) and isinstance(g_obs.get("pending_advance"), dict) else {}
    out = {}
    for k, info in pending.items():
        if isinstance(k, str) and isinstance(info, dict):
            old_rst = info.get("old_reset")
            if isinstance(old_rst, int) and not isinstance(old_rst, bool) and old_rst > 0:
                out[k] = int(old_rst)
    return out


def _build_covered_windows(before, signals, floating, before_at, *, logical_resets=None):
    """Record per-window coverage and pre-wake deadlines on dispatched wake actions."""
    sigs = set(signals or ())
    flt = set((floating or {}).keys())
    lr_map = logical_resets if isinstance(logical_resets, dict) else {}
    broad = bool(sigs & {"manual", "redeemed", "permission"})
    covered = {}
    for k, w in (before or {}).items():
        if not isinstance(w, dict) or w.get("disabled"):
            continue
        rst = w.get("reset") or None
        expired = bool(rst and before_at is not None and rst <= int(before_at) + RESET_JITTER_SECONDS)
        unstarted_null = (w.get("unit") == "fraction" and w.get("remaining") == 1 and not rst)
        if k in sigs or k in flt or (broad and (expired or unstarted_null)):
            ent = {
                "before_reset": rst,
                "dur": inferred_window_seconds(w),
                "floating": k in flt,
            }
            lr = lr_map.get(k)
            if isinstance(lr, int) and not isinstance(lr, bool) and lr > 0:
                ent["logical_reset"] = int(lr)
            covered[k] = ent
    return covered


def _action_covered_windows(action_row):
    ctx = (action_row.get("context") if isinstance(action_row, dict) else None) or {}
    explicit = ctx.get("covered_windows")
    if isinstance(explicit, dict) and explicit:
        return explicit
    before = ctx.get("before") if isinstance(ctx.get("before"), dict) else {}
    signals = ctx.get("signals") or ()
    floating = ctx.get("floating_windows") if isinstance(ctx.get("floating_windows"), dict) else {}
    before_at = ctx.get("before_at") or action_row.get("attempted_at") or action_row.get("created_at")
    lr_map = ctx.get("logical_resets") if isinstance(ctx.get("logical_resets"), dict) else None
    cov = _build_covered_windows(before, signals, floating, before_at, logical_resets=lr_map)
    for k, rst in floating.items():
        ent = cov.setdefault(k, {"before_reset": rst, "dur": inferred_window_seconds(before.get(k)), "floating": True})
        if isinstance(lr_map, dict) and k in lr_map and "logical_reset" not in ent:
            lr = lr_map[k]
            if isinstance(lr, int) and not isinstance(lr, bool) and lr > 0:
                ent["logical_reset"] = int(lr)
    return cov


def anchor_proves_new_cycle(
    anchor_info,
    cur_win,
    sample_at,
    *,
    att,
    cycle_boundary=None,
    dur=0,
    is_floating=False,
):
    """Single source of truth proving an anchor represents a real consumed successor cycle
 established strictly after `att`/`cycle_boundary`, and `cur_win` at `sample_at` is an
 independent new early reset before that successor's deadline."""
    if not isinstance(anchor_info, dict) or not anchor_info.get("consumed"):
        return False
    anc_rst = int(anchor_info.get("reset") or 0)
    anc_consumed_at = int(anchor_info.get("consumed_at") or 0)
    if not (anc_rst > 0 and anc_consumed_at > int(att)):
        return False
    if not (int(sample_at) > anc_consumed_at and int(sample_at) < anc_rst - 60):
        return False
    ref_prev = max(int(att), int(cycle_boundary or 0))
    if anc_rst <= ref_prev + RESET_JITTER_SECONDS:
        return False
    eff_dur = int(anchor_info.get("dur") or dur or inferred_window_seconds(cur_win) or 0)
    if eff_dur <= 0 or (anc_rst - eff_dur) < (ref_prev - 300):
        return False
    raw_min_rem = anchor_info.get("min_remaining")
    anc_min_rem = (
        float(raw_min_rem)
        if isinstance(raw_min_rem, (int, float)) and not isinstance(raw_min_rem, bool)
        else None
    )
    raw_samples = anchor_info.get("consumed_samples")
    anc_samples = (
        int(raw_samples)
        if isinstance(raw_samples, int) and not isinstance(raw_samples, bool)
        else (1 if anchor_info.get("consumed") else 0)
    )
    if not ((anc_min_rem is not None and anc_min_rem <= 0.95) or anc_samples >= 2):
        return False
    cur_rst = (cur_win.get("reset") or None) if isinstance(cur_win, dict) else None
    if not cur_rst:
        return True
    if int(cur_rst) > anc_rst + RESET_JITTER_SECONDS:
        return True
    if is_floating and int(cur_rst) > anc_rst + ANCHOR_JITTER_SECONDS:
        return True
    return False


def action_blocked_by_uncertain(
    act, wkey, cur_win, sample_at, ep_info=None, *, is_floating=False, anchor_info=None,
):
    """True iff ambiguous/uncertain wake action `act` still covers `wkey`'s current logical cycle."""
    if not _action_ambiguous_block(act, wkey):
        return False
    cur_rst = (cur_win.get("reset") or None) if isinstance(cur_win, dict) else None
    ep_start = int(ep_info["start"]) if isinstance(ep_info, dict) and isinstance(ep_info.get("start"), int) else None
    ctx = (act.get("context") if isinstance(act, dict) else None) or {}
    claimed_list = normalize_claimed_resets(ctx.get("claimed_resets")).get(wkey) or []
    cov = _action_covered_windows(act).get(wkey)
    if not cov and not claimed_list:
        return False
    att = int(act.get("attempted_at") or act.get("created_at") or 0)
    b_rst = (cov.get("before_reset") or None) if isinstance(cov, dict) else None
    dur = int((cov.get("dur") if isinstance(cov, dict) else 0) or inferred_window_seconds(cur_win) or 18000)
    was_floating = bool(cov.get("floating")) if isinstance(cov, dict) else False
    raw_lr = cov.get("logical_reset") if isinstance(cov, dict) else None
    if not (isinstance(raw_lr, int) and not isinstance(raw_lr, bool) and raw_lr > 0):
        lr_ctx = ctx.get("logical_resets") if isinstance(ctx.get("logical_resets"), dict) else {}
        raw_lr = lr_ctx.get(wkey)
    logical_rst = int(raw_lr) if isinstance(raw_lr, int) and not isinstance(raw_lr, bool) and raw_lr > 0 else None
    cycle_boundary = None
    if claimed_list and claimed_list[-1] <= att + RESET_JITTER_SECONDS:
        cycle_boundary = int(claimed_list[-1])
    elif logical_rst is not None and logical_rst <= att + RESET_JITTER_SECONDS:
        cycle_boundary = int(logical_rst)
    elif b_rst is not None and b_rst <= att + RESET_JITTER_SECONDS:
        cycle_boundary = int(b_rst)
    if anchor_proves_new_cycle(
        anchor_info, cur_win, sample_at,
        att=att, cycle_boundary=cycle_boundary, dur=dur, is_floating=is_floating,
    ):
        return False
    if cycle_boundary is not None:
        if sample_at < cycle_boundary + dur - 60 and (
            is_floating
            or not cur_rst
            or cur_rst <= cycle_boundary + RESET_JITTER_SECONDS
            or (b_rst is not None and b_rst > att + RESET_JITTER_SECONDS and abs(cur_rst - b_rst) <= RESET_JITTER_SECONDS)
        ):
            return True
    elif was_floating:
        if is_floating and ((ep_start is not None and att >= ep_start) or (sample_at - att < 1800)):
            return True
    elif b_rst is None:
        if (is_floating or not cur_rst) and sample_at - att < max(1800, dur - 60):
            return True
    return False


def window_blocked_by_uncertain(
    wkey, cur_win, sample_at, pool_actions, ep_info=None, *, is_floating=False, anchor_info=None,
):
    return any(
        action_blocked_by_uncertain(
            act, wkey, cur_win, sample_at, ep_info, is_floating=is_floating, anchor_info=anchor_info,
        )
        for act in (pool_actions or ())
    )


def _count_action_in_rolling_budget(row):
    """True when an action counts toward the automatic floating 30-minute rolling wake cap."""
    ctx = (row.get("context") if isinstance(row, dict) else None) or {}
    if not ctx.get("floating_windows"):
        return False
    sigs = set(ctx.get("signals") or ())
    if sigs & {"manual", "redeemed"}:
        return False
    state = row.get("state")
    outcome = row.get("outcome") or ""
    if state in ("dispatching", "observe"):
        return outcome not in ("failed", "invalid_model")
    if state == "done":
        return outcome in ("sent", "uncertain", "unstarted_retry", "unstarted_limit")
    if state == "closed":
        if outcome == "unstarted_retry":
            return True
        return _is_closed_attempted_wake(row)
    return False


def _account_fast_poll(account):
    base = max(10, int(account.get("poll_seconds") or DEFAULT_POLL_SECONDS))
    raw_floor = account.get("min_poll_seconds")
    floor = max(10, min(base, int(DEFAULT_MIN_POLL_SECONDS if raw_floor is None else raw_floor)))
    raw_ratio = account.get("accel_ratio")
    ratio = float(DEFAULT_ACCOUNT_ACCEL_RATIO if raw_ratio is None else raw_ratio)
    ratio = min(1.0, max(0.05, ratio))
    return max(floor, min(base, int(round(base * ratio))))


def _before_expiry(at, expires, preferred):
    if expires is None:
        return at + preferred
    left = expires - at
    if left <= 1:
        return expires
    return min(expires - 1, at + min(preferred, max(2, left // 2)))


def _redeem_state(outcome, retry_noop):
    if outcome == "nothingToReset":
        return "pending" if retry_noop else "done"
    if outcome == "noCredit":
        return "done"
    if outcome in ("reset", "alreadyRedeemed"):
        return "verify"
    raise ProviderError("Unrecognized Codex redemption outcome")


def _redemption_eligibility(snap):
    windows = (snap["groups"].get(_codex_group_key(snap)) or {}).get("windows") or {}
    return {"allowed": snap.get("allowed"), "remaining": {key: w.get("remaining") for key, w in windows.items()}}


def _available_reset_cards(snap, at):
    cards = {}
    for card in (snap or {}).get("cards") or ():
        if (isinstance(card, dict) and isinstance(card.get("id"), str) and card["id"]
                and card.get("status") == "available" and card.get("type") == "codexRateLimits"
                and type(card.get("expires")) is int and card["expires"] > at):
            cards[card["id"]] = card
    return sorted(cards.values(), key=lambda c: (c["expires"], c["id"]))


def _smart_windows(snap):
    group = (snap.get("groups") or {}).get(_codex_group_key(snap)) or {}
    if group.get("spend_blocked"):
        return None
    windows = group.get("windows") or {}
    pair = (windows.get("primary"), windows.get("secondary"))
    if any(not w or w.get("disabled") or w.get("unit") != "fraction"
           or number(w.get("remaining")) is None or w["remaining"] > 1 for w in pair):
        return None
    return pair


def _duration_seconds(window, default_minutes):
    minutes = window.get("minutes")
    if minutes is None:
        return default_minutes * 60
    return minutes * 60 if type(minutes) is int and minutes > 0 else 0


def plan_codex_redemptions(snap, at, *, lead_seconds=300, smart=False):
    """Dispatch against real card deadlines; speculative opportunities can only schedule a read."""
    avail = _available_reset_cards(snap, at)
    plan = {c["id"]: {"due_at": c["expires"] - lead_seconds, "expires": c["expires"], "smart_reason": None}
            for c in avail}
    if not smart or not avail or snap.get("card_count") == 0:
        return plan
    pair = _smart_windows(snap)
    if pair is None:
        return plan
    short, week = pair
    q5, qw = short["remaining"], week["remaining"]
    r5, rw = short.get("reset"), week.get("reset")
    first = plan[avail[0]["id"]]
    expiry, baseline = first["expires"], first["due_at"]
    if baseline <= at or (q5 == 1 and qw == 1):
        return plan

    # A zero observation with an elapsed or absent timer is not proof of a future lock.
    short_lock = r5 if q5 == 0 and type(r5) is int and r5 > at else at
    week_lock = rw if qw == 0 and type(rw) is int and rw > at else at
    reason = None
    if week_lock >= expiry:
        reason = "weekly_exhausted_past_expiry"
    elif short_lock >= expiry:
        reason = ("dual_pool_locked_past_expiry" if type(rw) is int and at < rw < expiry
                  else "short_exhausted_past_expiry")
    elif qw == 0 and max(week_lock, short_lock) >= baseline:
        # One independently verified lock suffices, even if the other deadline is missing.
        reason = "natural_reset_noop_deadzone"
    if reason:
        first.update(due_at=at, smart_reason=reason)
        return plan

    # Neither a fraction of a week nor desired spacing between cards predicts when
    # the user will spend. Recheck at a future opportunity without advancing consume.
    t5 = _duration_seconds(short, 300)
    tw = _duration_seconds(week, 10080)
    checks = []
    if t5 and len(avail) > 1:
        stagger_at = min(c["expires"] - i * t5 for i, c in enumerate(avail)) - lead_seconds
        if at < stagger_at < baseline:
            checks.append((stagger_at, "multi_card_collision_guard"))
    if (tw and q5 == 0 and qw > 0 and at < short_lock < baseline and
            (rw is None or (type(rw) is int and rw > short_lock)) and qw < (short_lock - at) / tw):
        checks.append((short_lock, "micro_tail_below_cycle_cost"))
    if checks:
        first["check_at"], first["check_reason"] = min(checks)
    return plan


class Cycle:
    """Runs under both the database account lock and the native profile lock."""
    def __init__(self, db, account, generation, client, clock=now, book=None):
        self.db, self.a, self.gen, self.client, self.clock = db, account, generation, client, clock
        self.name = account["name"]
        self.snap = None
        self.last_read_identity = None
        self.last_read_email = ""
        self.book = book
        self.targets = {}
        self.depleting = None
        self.split_brain = False
        self.probe_due = None
        self.floating_episodes = {}
        self.prev_snap = None
        self.prev_obs_at = None
        self._covered_pending = None
        self._reading_snap = None

    def refresh_pending_catalog(self):
        if any(g.get("catalog_pending") for g in self.snap["groups"].values()):
            sync_prices(self.db, self.a["runner"], _detect_client_versions())
            self.book = one(self.db, "SELECT * FROM price_catalogs WHERE runner=%s", (self.a["runner"],))
            attach_prices(self.a["provider"], self.snap, self.book)
            self.db.execute("""UPDATE snapshots SET data=%s WHERE id=%s AND account=%s AND generation=%s
                               AND id=(SELECT last_snapshot FROM accounts WHERE name=%s)""",
                            (Jsonb(self.snap), self.a["last_snapshot"], self.name, self.gen, self.name))

    def _load_covered_pending(self, obs_list):
        sinces = []
        for obs in obs_list:
            if not isinstance(obs, dict):
                continue
            for g_obs in obs.values():
                if not isinstance(g_obs, dict) or not isinstance(g_obs.get("pending_advance"), dict):
                    continue
                for info in g_obs["pending_advance"].values():
                    if isinstance(info, dict) and info.get("new_reset"):
                        sinces.append(int(info.get("since") or 0))
        if not sinces:
            return {}
        min_at = max(0, min(sinces) - RESET_JITTER_SECONDS)
        rows = self.db.execute(
            """SELECT target, context FROM actions
               WHERE account=%s AND generation=%s AND kind='wake'
                 AND context ? 'covered_pending'
                 AND ((state IN ('dispatching','observe') AND COALESCE(outcome,'') NOT IN ('failed','invalid_model'))
                      OR (state IN ('done','closed') AND (
                             outcome IN ('sent','uncertain')
                             OR (state = 'closed' AND COALESCE(attempts, 0) > 0
                                 AND COALESCE(outcome,'') NOT IN ('unstarted_retry','failed','invalid_model'))
                         ) AND attempted_at >= %s))
               ORDER BY id ASC""",
            (self.name, self.gen, min_at),
        ).fetchall()
        merged = {}
        for row in rows or ():
            ctx = row.get("context") if isinstance(row, dict) else None
            cp = ctx.get("covered_pending") if isinstance(ctx, dict) else None
            tgt = row.get("target") if isinstance(row, dict) else None
            if tgt and isinstance(cp, dict) and cp:
                merged = _merge_covered_pending(merged, {tgt: cp})
        return merged

    def read(self, reason):
        read_only = reason == "manual_check"
        raw_cov = getattr(self, "_covered_pending", None)
        self._covered_pending = None
        mem_covered = raw_cov if reason in ("after_wake", "after_probe") else None
        snap = self.client.read()
        at = self.clock()
        obs_at = snapshot_observed_at(snap, at)
        pinned = self.a["identity"] or {}
        who = verified_identity(self.a["provider"], snap, pinned)
        self.last_read_identity = who
        self.last_read_email = snap.get("email") or ""
        attach_prices(self.a["provider"], snap, self.book)
        self.targets = target_groups(self.a["provider"], self.a["targets"], snap["groups"])
        pending_global_alerts = []
        self._reading_snap = snap
        with ExitStack() as read_stack:
            read_stack.callback(setattr, self, "_reading_snap", None)
            read_stack.enter_context(self.db.transaction())
            previous = one(self.db, "SELECT * FROM snapshots WHERE id=%s", (self.a["last_snapshot"],))
            old_sid = previous["id"] if previous else None
            old_had_models = bool(previous and isinstance(previous.get("data"), dict) and "models" in previous["data"])
            if self.gen != self.a["generation"]:
                previous = None
            prev_snap = previous["data"] if previous else None
            prev_at = previous["at"] if previous else None
            prev_obs_at = snapshot_observed_at(prev_snap, prev_at) if prev_snap is not None else None
            self.prev_snap = prev_snap
            self.prev_obs_at = prev_obs_at
            if (self.a["provider"] == "antigravity" and prev_snap is not None
                    and snap.get("plan_from_cache") and callable(getattr(self.client, "refresh_plan", None))):
                prelim = detect_unexpected_reset("antigravity", prev_snap, snap, prev_at, at)
                if prelim and prelim["kind"] == "unexpected_reset":
                    self.client.refresh_plan(snap)
            prev_obs_map = (prev_snap or {}).get("window_obs")
            covered_pending = _merge_covered_pending(mem_covered, self._load_covered_pending((prev_obs_map,)))
            prev_changes, next_obs, obs_meta = analyze_snapshot_transition(
                prev_snap or {}, snap, prev_at if prev_at is not None else at, at,
                provider=self.a["provider"], covered_pending=covered_pending,
            )
            # Stamp first-jump local origin classification (card/plan/unverified) on newly staged
            # pending_advance entries before snap persistence and pass the single transition result to probe.
            if prev_snap is not None and next_obs:
                prev_obs_d = prev_obs_map if isinstance(prev_obs_map, dict) else {}
                has_new_pa = any(
                    isinstance(g_o, dict) and isinstance(g_o.get("pending_advance"), dict)
                    and any(
                        k not in ((prev_obs_d.get(gn) or {}).get("pending_advance") or {})
                        for k in g_o["pending_advance"]
                    )
                    for gn, g_o in next_obs.items()
                )
                if has_new_pa:
                    recent_red_pa = False
                    if self.a["provider"] in ("codex", "claude") and prev_at is not None and self.gen:
                        recent_red_pa = bool(
                            one(
                                self.db,
                                """SELECT 1 AS ok FROM actions WHERE account=%s AND generation=%s
                                   AND kind='redeem' AND (state='dispatching' OR state='verify'
                                       OR outcome IN ('reset','alreadyRedeemed','already_used','observed_redeemed'))
                                   AND COALESCE(attempted_at,created_at) BETWEEN %s AND %s LIMIT 1""",
                                (self.name, self.gen, prev_at - 60, at),
                            )
                        )
                    annotate_pending_advance_origins(
                        self.a["provider"], prev_snap, snap, prev_at, at, next_obs,
                        recent_scheduler_redeem=recent_red_pa,
                    )
                    pa_evs = obs_meta.get("pending_advance_events")
                    if isinstance(pa_evs, dict):
                        for gn, g_o in next_obs.items():
                            pa_m = g_o.get("pending_advance") if isinstance(g_o, dict) else None
                            ev_g = pa_evs.get(gn) if isinstance(pa_evs.get(gn), dict) else None
                            if isinstance(pa_m, dict) and isinstance(ev_g, dict):
                                for pk, p_ent in pa_m.items():
                                    if isinstance(p_ent, dict) and p_ent.get("origin_kind") and isinstance(ev_g.get(pk), dict):
                                        ev_g[pk]["origin_kind"] = p_ent["origin_kind"]
            self._unmasked_suppressed = dict(obs_meta.get("unmasked_suppressed") or {})
            if next_obs:
                snap["window_obs"] = next_obs
            self.floating_episodes = {}
            if self.a["wake"]:
                self.floating_episodes = self._floating_episodes(prev_snap or {}, snap, obs_at, prev_at=prev_obs_at)
                if self.floating_episodes:
                    snap["floating_episodes"] = self.floating_episodes
                if prev_snap:
                    until = self._replica_watch_deadline(prev_snap, snap, prev_obs_at, obs_at)
                    if until > at:
                        snap["replica_watch_until"] = until
            # Prepare the wave before taking a row lock or publishing the new scalars.
            # Two simultaneous recoveries can both clear min_reset_at on the new pool.
            skip_probe = read_only and (
                not self.a.get("enabled")
                or self.a.get("status") in ("unavailable", "needs_login", "identity_mismatch")
            )
            with defer_confirmed_alerts() as deferred_alerts:
                self.probe_due = None if skip_probe else _call_on_snapshot_recorded(
                    self.db, dict(self.a, generation=self.gen, identity=who), prev_snap, snap, prev_at, at,
                    transition_result=(prev_changes, next_obs, obs_meta),
                    covered_pending=covered_pending,
                )
                if deferred_alerts:
                    if callable(getattr(self.db, "on_commit", None)):
                        alerts_batch = list(deferred_alerts)
                        on_commit(self.db, lambda evs=alerts_batch: dispatch_confirmed_alerts(self.db, evs))
                    else:
                        pending_global_alerts.extend(deferred_alerts)
            self.split_brain = bool(snap.get("replica_watch_until", 0) > at)
            sid = one(self.db, """INSERT INTO snapshots(account,generation,at,reason,data)
                      VALUES(%s,%s,%s,%s,%s) RETURNING id""",
                      (self.name, self.gen, at, reason, Jsonb(snap)))["id"]
            if self.a["generation"] != self.gen:
                transition_account_generation(
                    self.db, self.name, self.a["provider"], self.a["generation"], self.gen, pinned=pinned, who=who,
                )
            plan_tag, prio, min_reset, probe_reset = snapshot_probe_summary(
                self.a["provider"], snap, at,
                targets=self.a["targets"], wake=self.a["wake"], redeem=self.a["redeem"], observed_at=obs_at,
            )
            orig_status = self.a.get("status")
            keep_halted = read_only and orig_status in ("unavailable", "needs_login", "identity_mismatch")
            if keep_halted:
                self.db.execute(
                    """UPDATE accounts SET status=%s,generation=%s,identity=%s,plan_tag=%s,probe_priority=NULL,
                       min_reset_at=%s,probe_reset_at=%s,last_snapshot=%s,last_seen=%s WHERE name=%s""",
                    (orig_status, self.gen, Jsonb(who), plan_tag, min_reset, probe_reset, sid, at, self.name),
                )
            else:
                self.db.execute("""UPDATE accounts SET generation=%s,identity=%s,plan_tag=%s,probe_priority=%s,min_reset_at=%s,
                                probe_reset_at=%s,last_snapshot=%s,last_seen=%s,status='ready',error=NULL,failures=0 WHERE name=%s""",
                                (self.gen, Jsonb(who), plan_tag, prio, min_reset, probe_reset, sid, at, self.name))
            if old_sid is not None and old_sid != sid and old_had_models:
                strip_superseded_models(self.db, old_sid)
            self.a.update(
                generation=self.gen, identity=who, plan_tag=plan_tag,
                probe_priority=None if keep_halted else prio,
                min_reset_at=min_reset, probe_reset_at=probe_reset, last_snapshot=sid, last_seen=at,
                status=orig_status if keep_halted else "ready",
            )
            _seed_wake_models(self.db, self.a, self.targets, snap, at)
            # Settle or close in-flight wake observations BEFORE evaluating fresh recoveries
            # or unstarted windows so a split-brain miss can immediately re-queue in this cycle.
            settled = self.observe(snap, at)
            if not read_only:
                # If the latest snapshot was a read-only manual_check, compare against the latest
                # non-manual_check snapshot of this generation so fixed-reset recoveries aren't lost.
                baseline = previous
                if previous and previous.get("reason") == "manual_check":
                    baseline = one(
                        self.db,
                        """SELECT * FROM snapshots WHERE account=%s AND generation=%s
                           AND reason<>'manual_check' AND id<%s ORDER BY id DESC LIMIT 1""",
                        (self.name, self.gen, sid),
                    )
                queued_in_read = {}
                if baseline and self.a["wake"]:
                    base_meta = None
                    if baseline is previous:
                        changes = prev_changes
                    else:
                        base_obs_map = (baseline["data"] or {}).get("window_obs")
                        base_covered = _merge_covered_pending(
                            covered_pending, self._load_covered_pending((base_obs_map, prev_obs_map)),
                        )
                        base_override = {}
                        for gname in set(prev_obs_map or ()) | set(next_obs or ()):
                            po = prev_obs_map.get(gname) if isinstance(prev_obs_map, dict) and isinstance(prev_obs_map.get(gname), dict) else {}
                            no = next_obs.get(gname) if isinstance(next_obs, dict) and isinstance(next_obs.get(gname), dict) else {}
                            ent = {k: v for k, v in po.items() if k != "anchored"}
                            for sec in ("suppressed_empty", "suppressed_unmask"):
                                ps = po.get(sec) if isinstance(po.get(sec), dict) else {}
                                ns = no.get(sec) if isinstance(no.get(sec), dict) else {}
                                if ps or ns:
                                    ent[sec] = {**ps, **ns}
                            # Never pull active anchors first discovered during manual_check or the current
                            # poll back into baseline comparison; only carry wake-confirmed anchors.
                            pa = po.get("anchored") if isinstance(po.get("anchored"), dict) else {}
                            wake_anc = {
                                wk: dict(av) for wk, av in pa.items()
                                if isinstance(av, dict) and av.get("source") == "wake"
                            }
                            if wake_anc:
                                ent["anchored"] = wake_anc
                            if ent:
                                base_override[gname] = ent
                        base_changes, _, base_meta = analyze_snapshot_transition(
                            baseline["data"], snap, baseline["at"], at,
                            provider=self.a["provider"],
                            prev_obs_override=base_override,
                            covered_pending=base_covered,
                        )
                        changes = {g: list(sigs) for g, sigs in base_changes.items()}
                        for pg, psigs in prev_changes.items():
                            non_perm = [pk for pk in psigs if pk != "permission"]
                            if not non_perm:
                                continue
                            dst = changes.setdefault(pg, [])
                            for pk in non_perm:
                                if pk not in dst:
                                    dst.append(pk)
                        for bg, bkeys in (base_meta.get("unmasked_suppressed") or {}).items():
                            self._unmasked_suppressed[bg] = sorted(
                                set(self._unmasked_suppressed.get(bg) or ()) | set(bkeys)
                            )
                    confirmed_pa_resets = {}
                    for meta_src in (obs_meta, base_meta):
                        if not isinstance(meta_src, dict):
                            continue
                        pa_evs_m = meta_src.get("pending_advance_events")
                        if not isinstance(pa_evs_m, dict):
                            continue
                        for gn, ev_g in pa_evs_m.items():
                            if not isinstance(ev_g, dict):
                                continue
                            for pk, ev_p in ev_g.items():
                                if (isinstance(ev_p, dict) and ev_p.get("status") == "confirmed_early"
                                        and isinstance(ev_p.get("old_reset"), int)
                                        and not isinstance(ev_p.get("old_reset"), bool)
                                        and ev_p["old_reset"] > 0):
                                    confirmed_pa_resets.setdefault(gn, {})[pk] = int(ev_p["old_reset"])
                    for group, signals in changes.items():
                        if group in self.targets:
                            base_wins = ((baseline["data"].get("groups") or {}).get(group) or {}).get("windows") or {}
                            prev_wins = (((prev_snap or {}).get("groups") or {}).get(group) or {}).get("windows") or {}
                            old_windows = {**prev_wins, **base_wins}
                            for wk in base_wins.keys() & prev_wins.keys():
                                b_rst = (base_wins[wk] or {}).get("reset") or 0
                                p_rst = (prev_wins[wk] or {}).get("reset") or 0
                                if b_rst and p_rst and b_rst <= obs_at and p_rst <= obs_at and p_rst > b_rst + RESET_JITTER_SECONDS:
                                    old_windows[wk] = prev_wins[wk]
                            cur_windows = (snap["groups"].get(group) or {}).get("windows") or {}
                            g_obs = (snap.get("window_obs") or {}).get(group) or {}
                            known_wins = g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}
                            anchored = g_obs.get("anchored") if isinstance(g_obs.get("anchored"), dict) else {}
                            fb_wins = {**known_wins, **old_windows}
                            cand = [k for k in signals if k not in settled.get(group, ())]
                            cand = wake_signals(
                                self.a.get("window_modes"), group, cur_windows, cand, fallback_windows=fb_wins,
                            )
                            fresh = self._unclaimed_signals(group, cand, old_windows, obs_at)
                            if fresh:
                                claim_resets = {
                                    sig: int(old_windows[sig]["reset"])
                                    for sig in fresh
                                    if (old_windows.get(sig) or {}).get("reset")
                                    and int(old_windows[sig]["reset"]) <= obs_at
                                }
                                pa_group_lr = confirmed_pa_resets.get(group) or {}
                                logical_resets = {
                                    sig: int(pa_group_lr[sig])
                                    for sig in fresh
                                    if sig in pa_group_lr
                                }
                                required = sorted(
                                    {k for k, w in old_windows.items() if not w["disabled"]}
                                    | {k for k, w in cur_windows.items() if not w["disabled"]}
                                )
                                base_grp = ((baseline["data"].get("groups") or {}).get(group) or {})
                                prev_grp = (((prev_snap or {}).get("groups") or {}).get(group) or {})
                                cur_grp = (snap["groups"].get(group) or {})
                                spend_cleared = bool(
                                    (base_grp.get("spend_blocked") or prev_grp.get("spend_blocked"))
                                    and not cur_grp.get("spend_blocked")
                                )
                                blocked_wins = {
                                    bw for bw in (base_grp.get("blocked_window"), prev_grp.get("blocked_window"))
                                    if isinstance(bw, str) and bw in cur_windows
                                }
                                queued = self.queue_wake(
                                    group, fresh, required, sid, at,
                                    windows=cur_windows, known_windows=known_wins,
                                    obs_at=obs_at, prev_windows=prev_wins, prev_at=prev_obs_at, anchored=anchored,
                                    claim_resets=claim_resets, spend_cleared=spend_cleared,
                                    logical_resets=logical_resets or None,
                                    blocked_windows=blocked_wins or None,
                                )
                                if queued:
                                    accepted = list(queued) if isinstance(queued, (list, tuple, set)) else fresh
                                    self._claim_signals(group, accepted, old_windows, obs_at)
                                    queued_in_read.setdefault(group, set()).update(accepted)
                    if baseline["data"].get("card_details") and is_card_redemption_reset(
                        self.a["provider"], baseline["data"], snap, baseline["at"], at
                    ):
                        gkey = _codex_group_key(snap)
                        cur_windows = snap["groups"].get(gkey, {}).get("windows", {})
                        if gkey in self.targets and cur_windows:
                            old_windows = baseline["data"]["groups"].get(gkey, {}).get("windows", {})
                            required = sorted(
                                {k for k, w in old_windows.items() if not w["disabled"]}
                                | {k for k, w in cur_windows.items() if not w["disabled"]}
                            )
                            self.queue_wake(gkey, ["redeemed"], required, sid, at)
                if self.a["wake"]:
                    self.queue_unstarted_windows(
                        snap, sid, at, is_initial=baseline is None, already_queued=queued_in_read,
                        prev_snap=prev_snap, prev_at=prev_obs_at, obs_at=obs_at,
                    )
                if self.a["provider"] == "claude":
                    self.queue_claude_grants(snap, at)
                else:
                    self.queue_cards(snap, at, sid=sid)
            if self.a["wake"] and not keep_halted:
                self._sync_episode_wait_reasons(snap, sid, at, obs_at)
            if self.a["provider"] != "claude":
                self.verify_redemptions(snap, sid, at)
        dispatch_confirmed_alerts(self.db, pending_global_alerts)
        self.depleting = None
        if prev_snap and self.a.get("smart_redeem") and self.a["redeem"] and _codex_group_key(prev_snap) == _codex_group_key(snap):
            old, new = _smart_windows(prev_snap), _smart_windows(snap)
            if old and new:
                self.depleting = tuple(b["remaining"] < a["remaining"] for a, b in zip(old, new))
        self.snap = snap
        if not read_only and not self.a.get("redeem") and self.a.get("provider") in ("codex", "claude"):
            try:
                from .alerts import check_expiring_cards_for_account
                check_expiring_cards_for_account(self.db, self.a, snap, now_ts=at)
            except Exception as err:
                logging.warning("Card expiry alert hook failed for %s: %s", self.name, type(err).__name__)
        return snap

    @staticmethod
    def _is_stationary_locked(prev_win, cur_win, prev_at, at):
        """True when a reset timestamp stayed anchored across >=15s, proving it is locked rather than floating."""
        if prev_at is None or at - int(prev_at) < 15 or not isinstance(prev_win, dict) or not isinstance(cur_win, dict):
            return False
        old_rst = prev_win.get("reset")
        new_rst = cur_win.get("reset")
        return bool(
            type(old_rst) is int
            and type(new_rst) is int
            and new_rst > at
            and abs(new_rst - old_rst) <= FLOATING_LOCK_JITTER_SECONDS
        )

    def _floating_deadlines(
        self, group, windows, at, *, fallback_windows=None, prev_windows=None, prev_at=None, anchored=None,
        apply_mode=True,
    ):
        idle = unstarted_deadlines(self.a["provider"], windows or {}, at)
        if not idle:
            return {}
        if isinstance(anchored, dict) and anchored:
            filtered_anc = {}
            for k, v in idle.items():
                anc = anchored.get(k)
                cur_rst = (windows or {}).get(k, {}).get("reset")
                if (isinstance(anc, dict) and anc.get("source") == "wake"
                        and at < int(anc.get("reset") or 0)
                        and type(cur_rst) is int
                        and abs(cur_rst - int(anc["reset"])) <= ANCHOR_JITTER_SECONDS):
                    continue
                filtered_anc[k] = v
            idle = filtered_anc
            if not idle:
                return {}
        if prev_windows is not None and prev_at is not None:
            idle = {
                k: v for k, v in idle.items()
                if not self._is_stationary_locked(prev_windows.get(k), (windows or {}).get(k), prev_at, at)
            }
            if not idle:
                return {}
        if not apply_mode:
            return idle
        kept = set(wake_signals(
            self.a.get("window_modes"), group, windows or {}, list(idle), fallback_windows=fallback_windows,
        ))
        return {k: v for k, v in idle.items() if k in kept}

    def _floating_episodes(self, previous, current, at, *, prev_at=None):
        episodes = {}
        cur_groups = (current.get("groups") if isinstance(current, dict) else None) or {}
        prev_groups = (previous.get("groups") if isinstance(previous, dict) else None) or {}
        prev_all_eps = (previous.get("floating_episodes") if isinstance(previous, dict) else None) or {}
        prev_plan = str(previous.get("plan") or "").strip().casefold() if isinstance(previous, dict) else ""
        cur_plan = str(current.get("plan") or "").strip().casefold() if isinstance(current, dict) else ""
        top_plan_changed = bool(prev_plan and cur_plan and prev_plan != cur_plan)
        configured_targets = self.a.get("targets")

        for group in self.targets:
            if group not in cur_groups:
                continue
            windows = (cur_groups.get(group) or {}).get("windows") or {}
            prev_wins = (prev_groups.get(group) or {}).get("windows") or {}
            old_gp = str((prev_groups.get(group) or {}).get("plan") or "").strip().casefold()
            cur_gp = str((cur_groups.get(group) or {}).get("plan") or "").strip().casefold()
            group_plan_changed = top_plan_changed or bool(old_gp and cur_gp and old_gp != cur_gp)
            g_obs = (current.get("window_obs") or {}).get(group) or {}
            known_wins = g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}
            anchored = g_obs.get("anchored") if isinstance(g_obs.get("anchored"), dict) else {}
            fb_wins = {**known_wins, **prev_wins}
            cur_floating = self._floating_deadlines(
                group, windows, at,
                fallback_windows=fb_wins, prev_windows=prev_wins, prev_at=prev_at, anchored=anchored,
            )
            prev_ep_map = _normalize_floating_group_episodes(
                prev_all_eps.get(group),
                set(windows) | set(prev_wins),
            )
            group_eps = {}
            for k in sorted(set(cur_floating) | set(prev_ep_map)):
                old = prev_ep_map.get(k)
                clear_since = old.get("clear_since") if old else None
                settled_attempt = int(old.get("settled_attempt") or 0) if old else 0
                settled_at = int(old.get("settled_at") or 0) if old else 0
                limit_attempt = int(old.get("limit_attempt") or 0) if old else 0
                quiet_limit = SETTLED_THIRD_ATTEMPT_QUIET_SECONDS if settled_attempt >= 3 else 1800
                if k in cur_floating:
                    if not old:
                        group_eps[k] = {"start": at}
                    elif clear_since is not None and at - clear_since >= quiet_limit:
                        group_eps[k] = {"start": at}
                    elif settled_attempt >= 3:
                        # Separate continuous split-brain flapping from an independent sustained floating reset:
                        # a real reset that first appears <600s after attempt-3 lock stays continuously floating
                        # without bouncing back to a non-floating/stale shard, unlocking cleanly.
                        reappear_since = old.get("reappear_since")
                        if not isinstance(reappear_since, int) or isinstance(reappear_since, bool):
                            reappear_since = at
                        if (at - reappear_since >= SETTLED_THIRD_ATTEMPT_STABLE_FLOATING_SECONDS
                                and (not settled_at or at - settled_at >= SETTLED_THIRD_ATTEMPT_QUIET_SECONDS)):
                            new_ep = {"start": at}
                            pp = old.get("pending_probe")
                            if isinstance(pp, dict):
                                pp_at = int(pp.get("at") or 0) if isinstance(pp.get("at"), int) and not isinstance(pp.get("at"), bool) else 0
                                raw_exp = pp.get("expires_at")
                                pp_exp = int(raw_exp) if isinstance(raw_exp, int) and not isinstance(raw_exp, bool) else (pp_at + PENDING_PROBE_MAX_AGE_SECONDS if pp_at else 0)
                                pp_orig_rst = pp.get("expected_reset")
                                if pp_orig_rst is None and isinstance(pp.get("window"), dict):
                                    pp_orig_rst = pp["window"].get("expected_reset")
                                pp_gen = str(pp.get("generation") or "")
                                pp_valid = (
                                    pp_at > 0 and pp_at <= at <= pp_exp
                                    and not (isinstance(pp_orig_rst, int) and not isinstance(pp_orig_rst, bool) and at >= pp_orig_rst)
                                    and not (pp_gen and self.gen and pp_gen != self.gen)
                                    and not (prev_at is not None and (at - prev_at) > PENDING_PROBE_MAX_AGE_SECONDS)
                                )
                                if pp_valid:
                                    new_ep["promoted_probe"] = dict(pp)
                            group_eps[k] = new_ep
                        else:
                            ent = dict(old)
                            ent.pop("clear_since", None)
                            ent.pop("missing_since", None)
                            ent.pop("promoted_probe", None)
                            ent["reappear_since"] = reappear_since
                            group_eps[k] = ent
                    elif anchor_proves_new_cycle(
                        anchored.get(k), windows.get(k), at,
                        att=int(old["start"]), cycle_boundary=int(old["start"]),
                        dur=inferred_window_seconds(windows.get(k)), is_floating=True,
                    ):
                        # Independent reset after a verified locked+consumed successor cycle opens a new episode.
                        group_eps[k] = {"start": at}
                    else:
                        ent = dict(old)
                        ent.pop("clear_since", None)
                        ent.pop("missing_since", None)
                        ent.pop("reappear_since", None)
                        ent.pop("pending_probe", None)
                        ent.pop("promoted_probe", None)
                        group_eps[k] = ent
                elif old:
                    cur_w = windows.get(k) if isinstance(windows.get(k), dict) else None
                    if cur_w is None or cur_w.get("disabled"):
                        # Temporarily omitted/disabled individual window preserves episode guards identically to group absence.
                        if not group_plan_changed:
                            raw_ms = old.get("missing_since")
                            ms = int(raw_ms) if isinstance(raw_ms, int) and not isinstance(raw_ms, bool) else int(at)
                            if at - ms <= WINDOW_OBS_TTL_SECONDS:
                                ent = dict(old)
                                ent["missing_since"] = ms
                                ent.pop("promoted_probe", None)
                                pp = ent.get("pending_probe")
                                if isinstance(pp, dict):
                                    pp_at = int(pp.get("at") or 0) if isinstance(pp.get("at"), int) and not isinstance(pp.get("at"), bool) else 0
                                    raw_exp = pp.get("expires_at")
                                    pp_exp = int(raw_exp) if isinstance(raw_exp, int) and not isinstance(raw_exp, bool) else (pp_at + PENDING_PROBE_MAX_AGE_SECONDS if pp_at else 0)
                                    if pp_at <= 0 or at > pp_exp:
                                        ent.pop("pending_probe", None)
                                group_eps[k] = ent
                        continue
                    # Absorb late trustworthy lock evidence after an attempt-3 unstarted_limit so
                    # real post-limit consumption/lock reuses the settled-attempt quiet & sustained-floating recovery
                    # without weakening continuous 60s old-replica split-brain protection.
                    ent = dict(old)
                    ent.pop("missing_since", None)
                    ent.pop("reappear_since", None)
                    ent.pop("pending_probe", None)
                    ent.pop("promoted_probe", None)
                    ent.pop("wait_reason", None)
                    ent.pop("wait_until", None)
                    if settled_attempt < 3 and limit_attempt >= 3 and cur_w and not cur_w.get("disabled"):
                        cur_rst = cur_w.get("reset")
                        dur_k = inferred_window_seconds(cur_w)
                        if type(cur_rst) is int and cur_rst > at and dur_k > 0:
                            win_start = cur_rst - dur_k
                            ep_start = int(old["start"])
                            consumed = (
                                cur_w.get("unit") == "fraction"
                                and cur_w.get("remaining") is not None
                                and cur_w["remaining"] < 0.999999
                            )
                            stationary = self._is_stationary_locked(prev_wins.get(k), cur_w, prev_at, at)
                            if (ep_start - 30 <= win_start <= at + 15) and (consumed or stationary):
                                settled_attempt = max(3, limit_attempt)
                                settled_at = int(clear_since if clear_since is not None else at)
                                quiet_limit = SETTLED_THIRD_ATTEMPT_QUIET_SECONDS
                                ent["settled_attempt"] = settled_attempt
                                ent["settled_at"] = settled_at
                    if clear_since is None or at - clear_since < quiet_limit:
                        ent["clear_since"] = at if clear_since is None else clear_since
                        group_eps[k] = ent
            if group_eps:
                episodes[group] = group_eps

        # Preserve floating episodes (start, limit_attempt, uncertain/settled guards) across
        # temporarily absent model groups in both default (targets=None) and explicit target modes.
        # Clear only when the user explicitly disabled the group, plan changed, or absence exceeds TTL.
        if not top_plan_changed and isinstance(prev_all_eps, dict):
            for group in sorted(set(prev_all_eps) - set(cur_groups)):
                if configured_targets is not None and group not in self.targets:
                    continue
                prev_wins_m = (prev_groups.get(group) or {}).get("windows") or {}
                prev_ep_m = _normalize_floating_group_episodes(prev_all_eps.get(group), set(prev_wins_m))
                carried = {}
                for k, old in prev_ep_m.items():
                    raw_ms = old.get("missing_since")
                    ms = int(raw_ms) if isinstance(raw_ms, int) and not isinstance(raw_ms, bool) else int(at)
                    if at - ms > WINDOW_OBS_TTL_SECONDS:
                        continue
                    ent = dict(old)
                    ent["missing_since"] = ms
                    ent.pop("promoted_probe", None)
                    pp = ent.get("pending_probe")
                    if isinstance(pp, dict):
                        pp_at = int(pp.get("at") or 0) if isinstance(pp.get("at"), int) and not isinstance(pp.get("at"), bool) else 0
                        raw_exp = pp.get("expires_at")
                        pp_exp = int(raw_exp) if isinstance(raw_exp, int) and not isinstance(raw_exp, bool) else (pp_at + PENDING_PROBE_MAX_AGE_SECONDS if pp_at else 0)
                        if pp_at <= 0 or at > pp_exp:
                            ent.pop("pending_probe", None)
                    carried[k] = ent
                if carried:
                    episodes[group] = carried
        return episodes

    def _sync_episode_wait_reasons(self, snap, sid, at, obs_at):
        """Record explicit per-window wait_reason/wait_until on floating_episodes when waiting without a pending action."""
        if not self.floating_episodes or not isinstance(snap, dict):
            return
        cur_groups = snap.get("groups") or {}
        changed = False
        for group, raw_ep in list(self.floating_episodes.items()):
            if not isinstance(raw_ep, dict) or group not in cur_groups:
                continue
            ep_map = _normalize_floating_group_episodes(raw_ep, raw_ep.keys())
            if not ep_map:
                continue
            cur_windows = (cur_groups.get(group) or {}).get("windows") or {}
            g_obs = (snap.get("window_obs") or {}).get(group) or {}
            anchored = g_obs.get("anchored") if isinstance(g_obs.get("anchored"), dict) else {}
            active = one(
                self.db,
                """SELECT id, state, outcome, context FROM actions
                   WHERE account=%s AND generation=%s AND kind='wake' AND target=%s
                     AND state IN ('pending','dispatching','observe') ORDER BY id DESC LIMIT 1""",
                (self.name, self.gen, group),
            )
            active_keys = set()
            if active:
                act_ctx = active.get("context") or {}
                active_keys = (
                    set(act_ctx.get("signals") or ())
                    | set((act_ctx.get("floating_windows") or {}).keys())
                    | set(_action_covered_windows(active).keys())
                )
            rolling_ts = None
            pool_actions = None
            for wkey, ep in ep_map.items():
                old_wr = ep.get("wait_reason")
                old_wu = ep.get("wait_until")
                if "clear_since" in ep or "missing_since" in ep or wkey in active_keys:
                    ep.pop("wait_reason", None)
                    ep.pop("wait_until", None)
                else:
                    if rolling_ts is None:
                        max_dur = max((inferred_window_seconds(w) for w in cur_windows.values()), default=18000)
                        ep_starts = [int(e["start"]) for e in ep_map.values() if isinstance(e.get("start"), int)]
                        hist_cut = min(
                            int(at) - ROLLING_FLOATING_WAKE_WINDOW_SECONDS,
                            int(at) - max(1800, max_dur),
                            *ep_starts,
                        )
                        pool_actions = self._pool_wake_history(group, hist_cut)
                        rolling_ts = self._rolling_floating_wakes(group, at, pool_actions=pool_actions)
                    win_obj = cur_windows.get(wkey)
                    uncertain_blk = bool(
                        isinstance(win_obj, dict)
                        and self._window_blocked_by_uncertain(
                            wkey, win_obj, obs_at, pool_actions, ep,
                            is_floating=True, anchor_info=anchored.get(wkey),
                        )
                    )
                    limit_unsettled = int(ep.get("limit_attempt") or 0) >= 3 and int(ep.get("settled_attempt") or 0) < 3
                    if uncertain_blk:
                        ep["wait_reason"] = "uncertain_blocked"
                        ep.pop("wait_until", None)
                    elif limit_unsettled:
                        ep["wait_reason"] = "limit_unsettled"
                        ep.pop("wait_until", None)
                    else:
                        budget_until = (
                            rolling_ts[ROLLING_FLOATING_WAKE_LIMIT - 1] + ROLLING_FLOATING_WAKE_WINDOW_SECONDS + 1
                            if len(rolling_ts) >= ROLLING_FLOATING_WAKE_LIMIT else 0
                        )
                        reappear_until = (
                            max(
                                int(ep["reappear_since"]) + SETTLED_THIRD_ATTEMPT_STABLE_FLOATING_SECONDS,
                                int(ep.get("settled_at") or 0) + SETTLED_THIRD_ATTEMPT_QUIET_SECONDS,
                            )
                            if int(ep.get("settled_attempt") or 0) >= 3 and isinstance(ep.get("reappear_since"), int)
                            else 0
                        )
                        if budget_until > at and budget_until >= reappear_until:
                            ep["wait_reason"] = "budget_limit"
                            ep["wait_until"] = int(budget_until)
                        elif reappear_until > at:
                            ep["wait_reason"] = "split_brain_retry"
                            ep["wait_until"] = int(reappear_until)
                        else:
                            ep.pop("wait_reason", None)
                            ep.pop("wait_until", None)
                if ep.get("wait_reason") != old_wr or ep.get("wait_until") != old_wu:
                    changed = True
            self.floating_episodes[group] = ep_map
        if changed:
            snap["floating_episodes"] = {g: dict(v) for g, v in self.floating_episodes.items()}
            if sid:
                self.db.execute(
                    """UPDATE snapshots SET data=%s WHERE id=%s AND account=%s AND generation=%s
                       AND id=(SELECT last_snapshot FROM accounts WHERE name=%s)""",
                    (Jsonb(snap), sid, self.name, self.gen, self.name),
                )

    def _replica_watch_deadline(self, previous, snap, prev_at, at):
        until = previous.get("replica_watch_until", 0)
        provider = self.a["provider"]
        for group in self.targets:
            old = (previous["groups"].get(group) or {}).get("windows", {})
            cur_wins = (snap["groups"].get(group) or {}).get("windows", {})
            ep_map = _normalize_floating_group_episodes(
                self.floating_episodes.get(group), set(cur_wins) | set(old),
            )
            for key, win in cur_wins.items():
                before = old.get(key) or {}
                new_reset = win.get("reset") or 0
                old_reset = before.get("reset") or 0
                if win["disabled"] or before.get("disabled") or min(new_reset, old_reset) <= at:
                    continue
                regressed = new_reset + 300 < old_reset
                beyond_placeholder = (is_floating_unstarted(provider, before, prev_at)
                                      and new_reset > at + inferred_window_seconds(before) + 300)
                if regressed or beyond_placeholder:
                    ep = ep_map.get(key) or (ep_map.get("_legacy") if "_legacy" in ep_map else None)
                    fast = _account_fast_poll(self.a)
                    deadline = ep["start"] + REPLICA_SYNC_WINDOW_SECONDS if ep else at + fast
                    until = max(until, deadline)
                    break
        return until

    def _unclaimed_signals(self, group, signals, old_windows, at):
        fresh = []
        for signal in signals:
            reset = old_windows.get(signal, {}).get("reset")
            if reset and reset <= at:
                if window_reset_claimed(self.db, self.name, self.gen, group, signal, reset):
                    continue
            fresh.append(signal)
        return fresh

    def _claim_signals(self, group, signals, old_windows, at):
        for signal in signals:
            reset = old_windows.get(signal, {}).get("reset")
            if reset and reset <= at:
                claim_window_reset(self.db, self.name, self.gen, group, signal, reset)

    def new_signals(self, group, signals, old_windows, at):
        # A provider may show the same expired timestamp at 100%, then publish
        # its successor minutes later. Both observations describe one boundary.
        fresh = []
        for signal in signals:
            reset = old_windows.get(signal, {}).get("reset")
            if reset and reset <= at:
                if not claim_window_reset(self.db, self.name, self.gen, group, signal, reset):
                    continue
            fresh.append(signal)
        return fresh

    def _pool_wake_history(self, group, cutoff):
        """Fetch floating/uncertain/attempted-closed wake actions without truncation by unrelated wakes."""
        return self.db.execute(
            """SELECT id, state, outcome, attempts, attempted_at, created_at, context
               FROM actions
               WHERE account=%s AND generation=%s AND kind='wake' AND target=%s
                 AND (
                     state IN ('dispatching','observe')
                     OR (
                         COALESCE(attempted_at, created_at) >= %s
                         AND (
                             (context ? 'floating_windows' AND context->'floating_windows' <> '{}'::jsonb)
                             OR (state = 'done' AND outcome = 'uncertain')
                             OR (state = 'closed' AND (
                                 outcome IN ('sent','uncertain','unstarted_limit')
                                 OR (COALESCE(attempts, 0) > 0 AND COALESCE(outcome,'') NOT IN (
                                     'unstarted_retry','failed','invalid_model','retry_closed','mode_filtered','target_removed','disabled'
                                 ))
                             ))
                         )
                     )
                 )
               ORDER BY COALESCE(attempted_at, created_at) DESC, id DESC""",
            (self.name, self.gen, group, int(cutoff)),
        ).fetchall() or []

    def _rolling_floating_wakes(self, group, at, *, pool_actions=None):
        cutoff = int(at) - ROLLING_FLOATING_WAKE_WINDOW_SECONDS
        if pool_actions is not None:
            rows = pool_actions
        else:
            rows = self.db.execute(
                """SELECT id, state, outcome, attempts, attempted_at, created_at, context
                   FROM actions
                   WHERE account=%s AND generation=%s AND kind='wake' AND target=%s
                     AND context ? 'floating_windows' AND context->'floating_windows' <> '{}'::jsonb
                     AND NOT (COALESCE(context->'signals', '[]'::jsonb) ?| ARRAY['manual','redeemed']::text[])
                     AND (
                         (state IN ('dispatching','observe') AND COALESCE(outcome,'') NOT IN ('failed','invalid_model'))
                         OR (
                             COALESCE(attempted_at, created_at) >= %s
                             AND (
                                 (state = 'done' AND outcome IN ('sent','uncertain','unstarted_retry','unstarted_limit'))
                                 OR (state = 'closed' AND (
                                     outcome IN ('sent','uncertain','unstarted_retry','unstarted_limit')
                                     OR (COALESCE(attempts, 0) > 0 AND COALESCE(outcome,'') NOT IN (
                                         'failed','invalid_model','retry_closed','mode_filtered','target_removed','disabled'
                                     ))
                                 ))
                             )
                         )
                     )
                   ORDER BY COALESCE(attempted_at, created_at) DESC, id DESC""",
                (self.name, self.gen, group, cutoff),
            ).fetchall() or []
        ts_list = []
        for r in rows:
            if not _count_action_in_rolling_budget(r):
                continue
            ts = int(r.get("attempted_at") or r.get("created_at") or 0)
            if r.get("state") in ("dispatching", "observe") or ts >= cutoff:
                ts_list.append(ts)
        ts_list.sort(reverse=True)
        return ts_list

    @staticmethod
    def _window_blocked_by_uncertain(
        wkey, cur_win, sample_at, pool_actions, ep_info=None, *, is_floating=False, anchor_info=None,
    ):
        return window_blocked_by_uncertain(
            wkey, cur_win, sample_at, pool_actions, ep_info,
            is_floating=is_floating, anchor_info=anchor_info,
        )

    def _authorize_wake_signals(
        self, group, candidate_signals, windows, sample_at, at, *,
        floating=None, physical_floating=None, blocked_windows=None,
        is_bypass=False, check_rolling_budget=True,
        default_ep_cutoff=None, spend_cleared=False, anchored=None,
    ):
        """Unified per-window wake authorization used by queue_wake() (new + merge) and wake_one()."""
        raw_sigs = list(dict.fromkeys(candidate_signals or ()))
        flt_map = dict(floating or {})
        phys_flt_map = dict(flt_map if physical_floating is None else physical_floating)
        blk_win_set = {w for w in (blocked_windows or ()) if isinstance(w, str)}
        if not raw_sigs:
            return {
                "signals": [],
                "non_flt": [],
                "flt": [],
                "retry_counts": {},
                "first_retry_ts": {},
                "budget_blocked": False,
                "rolling_ts": [],
            }
        if is_bypass or windows is None:
            flt_part = [s for s in raw_sigs if s in flt_map]
            non_flt_part = [s for s in raw_sigs if s not in flt_map]
            return {
                "signals": raw_sigs,
                "non_flt": non_flt_part,
                "flt": flt_part,
                "retry_counts": {k: 0 for k in flt_part},
                "first_retry_ts": {},
                "budget_blocked": False,
                "rolling_ts": [],
            }
        rd_snap_ep = getattr(self, "_reading_snap", None)
        cur_snap_ep = rd_snap_ep if isinstance(rd_snap_ep, dict) else (
            self.snap if isinstance(getattr(self, "snap", None), dict) else {}
        )
        raw_group_ep = (getattr(self, "floating_episodes", None) or {}).get(group)
        if not raw_group_ep:
            raw_group_ep = (cur_snap_ep.get("floating_episodes") or {}).get(group)
        ep_map = _normalize_floating_group_episodes(raw_group_ep, set(windows) | set(raw_sigs))
        if anchored is None:
            g_obs_a = (cur_snap_ep.get("window_obs") or {}).get(group) or {}
            anchored = g_obs_a.get("anchored") if isinstance(g_obs_a.get("anchored"), dict) else {}
        max_dur = max((inferred_window_seconds(w) for w in windows.values()), default=18000)
        ep_starts = [int(ep["start"]) for ep in ep_map.values() if isinstance(ep.get("start"), int)]
        hist_cutoff = min(
            int(at) - ROLLING_FLOATING_WAKE_WINDOW_SECONDS,
            int(at) - max(1800, max_dur),
            *ep_starts,
        )
        pool_actions = self._pool_wake_history(group, hist_cutoff)
        cooldown = max(300, int(self.a["poll_seconds"]))
        model_ctx = {}

        def _model_recovery_blocked(inv_rows):
            if not inv_rows:
                return False
            if not model_ctx:
                cfg_model = self.targets.get(group, "")
                prior_model = (self.a.get("wake_models") or {}).get(group)
                cur_snap = cur_snap_ep
                cat_hash = str(cur_snap.get("catalog_hash") or "")
                plan_tag = str(self.a.get("plan_tag") or cur_snap.get("plan") or "")
                sel = resolve_wake_model(
                    self.a["provider"], cfg_model, cur_snap.get("models") or [],
                    group, (cur_snap.get("groups") or {}).get(group), prior=prior_model,
                    now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag,
                )
                model_ctx["sel"] = sel
                model_ctx["next_model"] = sel["model"] if sel else split_model_binding(cfg_model)[0]
                model_ctx["active_rej"] = (
                    _active_rejected(prior_model, now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag)
                    if isinstance(prior_model, dict) else set()
                )
                model_ctx["has_models"] = bool(cur_snap.get("models"))
            nm = model_ctx["next_model"]
            if nm and nm in model_ctx["active_rej"]:
                return True
            if model_ctx["sel"] is None and model_ctx["has_models"]:
                return True
            if len(inv_rows) >= 8:
                return True
            same_inv = [r for r in inv_rows if nm and (r.get("context") or {}).get("model") == nm]
            if len(same_inv) >= 3:
                return True
            return any(
                int(r.get("attempted_at") or r.get("created_at") or 0) > at - cooldown
                for r in (same_inv if nm else inv_rows)
            )

        orig_win_sigs = [s for s in raw_sigs if s in windows]

        # 1) Filter signals blocked by an earlier in-flight / uncertain / closed-attempted wake covering the same window.
        kept_signals = []
        for sig in raw_sigs:
            win_obj = windows.get(sig)
            if isinstance(win_obj, dict):
                if self._window_blocked_by_uncertain(
                    sig, win_obj, sample_at, pool_actions, ep_map.get(sig),
                    is_floating=(sig in flt_map), anchor_info=anchored.get(sig),
                ):
                    continue
            kept_signals.append(sig)
        if not kept_signals:
            return {
                "signals": [],
                "non_flt": [],
                "flt": [],
                "retry_counts": {},
                "first_retry_ts": {},
                "budget_blocked": False,
                "rolling_ts": [],
            }

        # 2) Evaluate per-window floating episode state using per-window settlement outcomes.
        flt_sigs = [s for s in kept_signals if s in flt_map]
        non_flt_sigs = [s for s in kept_signals if s not in flt_map]
        eligible_flt = []
        flt_retry_counts = {}
        flt_first_retry_ts = {}
        fallback_ep_cut = int(default_ep_cutoff) if default_ep_cutoff is not None else int(at) - ROLLING_FLOATING_WAKE_WINDOW_SECONDS
        for k in flt_sigs:
            ep = ep_map.get(k) or (ep_map.get("_legacy") if "_legacy" in ep_map else None)
            ep_cutoff = int(ep["start"]) if ep else fallback_ep_cut
            ep_acts = []
            for act in pool_actions:
                att = int(act.get("attempted_at") or act.get("created_at") or 0)
                if att < ep_cutoff:
                    continue
                act_flt = (act.get("context") or {}).get("floating_windows") or {}
                act_cov = _action_covered_windows(act)
                if k in act_flt or (k in act_cov and act_cov[k].get("floating")):
                    ep_acts.append(act)
            blocked_done = any(
                (a.get("state") in ("dispatching", "observe")
                 and _window_action_outcome(a, k) not in ("failed", "invalid_model"))
                or (a.get("state") == "done"
                    and _window_action_outcome(a, k) in ("settled", "sent", "limit"))
                or (
                    ((a.get("state") == "done" and _window_action_outcome(a, k) == "uncertain")
                     or _is_closed_attempted_wake(a))
                    and action_blocked_by_uncertain(
                        a, k, windows.get(k), sample_at, ep,
                        is_floating=True, anchor_info=anchored.get(k),
                    )
                )
                for a in ep_acts
            )
            if blocked_done:
                continue
            retries = [a for a in ep_acts if a.get("state") == "done" and _window_action_outcome(a, k) == "retry"]
            if len(retries) >= 3:
                continue
            faileds = [a for a in ep_acts if a.get("state") == "done" and _window_action_outcome(a, k) == "failed"]
            if len(faileds) >= 3 or any(
                int(a.get("attempted_at") or a.get("created_at") or 0) > at - cooldown for a in faileds
            ):
                continue
            invalids = [a for a in ep_acts if a.get("state") == "done" and _window_action_outcome(a, k) == "invalid_model"]
            if _model_recovery_blocked(invalids):
                continue
            eligible_flt.append(k)
            flt_retry_counts[k] = len(retries)
            if retries:
                flt_first_retry_ts[k] = min(int(a.get("attempted_at") or a.get("created_at") or at) for a in retries)

        non_flt_kept = []
        for k in non_flt_sigs:
            ep = ep_map.get(k)
            if ep:
                ep_cutoff = int(ep["start"])
                had_ep_send = any(
                    int(a.get("attempted_at") or a.get("created_at") or 0) >= ep_cutoff
                    and (_window_action_outcome(a, k) in ("settled", "sent", "uncertain", "retry", "limit")
                         or _is_closed_attempted_wake(a))
                    and k in ((a.get("context") or {}).get("floating_windows") or {})
                    for a in pool_actions
                )
                if had_ep_send:
                    continue
            non_flt_kept.append(k)

        # 3) Enforce unified rolling 30-minute (1800s) automatic floating wake cap across ALL episodes.
        rolling_ts = []
        budget_blocked = False
        if eligible_flt or ((flt_map or phys_flt_map) and "permission" in non_flt_kept):
            rolling_ts = self._rolling_floating_wakes(group, at, pool_actions=pool_actions)
            if check_rolling_budget and len(rolling_ts) >= ROLLING_FLOATING_WAKE_LIMIT:
                eligible_flt = []
                budget_blocked = True

        # 4) Never allow residual `permission` to bypass window_modes or per-window
        # uncertain/limit/budget guards when associated window signals, blocked windows, or pre-mode
        # physically floating windows on this pool have no surviving authorized window signal.
        if "permission" in non_flt_kept and not spend_cleared:
            associated_wins = set(orig_win_sigs) | set(flt_map) | set(phys_flt_map) | blk_win_set
            non_perm_surviving = [s for s in non_flt_kept if s != "permission"] + eligible_flt
            if associated_wins and not non_perm_surviving:
                non_flt_kept = [s for s in non_flt_kept if s != "permission"]
            elif not associated_wins and not non_perm_surviving:
                # Even without explicit floating/window signals, reject bare permission if all expired/null
                # windows on this pool are actively blocked by an ambiguous/uncertain wake.
                exp_or_null = [
                    wk for wk, wobj in windows.items()
                    if isinstance(wobj, dict) and not wobj.get("disabled")
                    and (not (wobj.get("reset") or None) or int(wobj["reset"]) <= sample_at + RESET_JITTER_SECONDS)
                ]
                if exp_or_null and all(
                    self._window_blocked_by_uncertain(
                        wk, windows[wk], sample_at, pool_actions, ep_map.get(wk),
                        is_floating=False, anchor_info=anchored.get(wk),
                    )
                    for wk in exp_or_null
                ):
                    non_flt_kept = [s for s in non_flt_kept if s != "permission"]
        elif "permission" in non_flt_kept and spend_cleared and budget_blocked and (flt_map or phys_flt_map) and not eligible_flt:
            non_flt_kept = [s for s in non_flt_kept if s != "permission"]

        return {
            "signals": non_flt_kept + eligible_flt,
            "non_flt": non_flt_kept,
            "flt": eligible_flt,
            "retry_counts": flt_retry_counts,
            "first_retry_ts": flt_first_retry_ts,
            "budget_blocked": budget_blocked,
            "rolling_ts": rolling_ts,
        }

    def queue_unstarted_windows(
        self, snap, sid, at, *, is_initial=False, already_queued=None, prev_snap=None, prev_at=None, obs_at=None,
    ):
        """Automatically kick off unstarted full quota windows on newly onboarded, idle, or floating-reset accounts."""
        cooldown_cutoff = at - max(300, int(self.a["poll_seconds"]))
        sample_at = obs_at if obs_at is not None else snapshot_observed_at(snap, at)
        provider = self.a["provider"]
        unmasked_map = getattr(self, "_unmasked_suppressed", None) or {}
        queued_map = already_queued or {}
        prev_groups = (prev_snap.get("groups") if isinstance(prev_snap, dict) else None) or {}
        for group in self.targets:
            cur_windows = (snap["groups"].get(group) or {}).get("windows") or {}
            prev_windows = (prev_groups.get(group) or {}).get("windows") or {}
            g_obs = (snap.get("window_obs") or {}).get(group) or {}
            known_wins = g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}
            anchored = g_obs.get("anchored") if isinstance(g_obs.get("anchored"), dict) else {}
            suppressed_siblings = set(g_obs.get("suppressed_empty") or ())
            pending_adv = set(g_obs.get("pending_advance") or ())
            unmasked_suppressed = set(unmasked_map.get(group) or ())

            def _is_wake_anchored(wk, win_obj):
                anc = anchored.get(wk)
                rst = win_obj.get("reset")
                return bool(
                    isinstance(anc, dict) and anc.get("source") == "wake"
                    and sample_at < int(anc.get("reset") or 0)
                    and type(rst) is int
                    and abs(rst - int(anc["reset"])) <= ANCHOR_JITTER_SECONDS
                )

            idle_keys = sorted(
                k for k, w in cur_windows.items()
                if not w["disabled"]
                and w.get("unit") == "fraction"
                and w.get("remaining") == 1
                and k not in unmasked_suppressed
                and k not in pending_adv
                and not (suppressed_siblings - {k})
                and not _is_wake_anchored(k, w)
                and (
                    not w.get("reset")
                    or (is_floating_unstarted(provider, w, sample_at)
                        and not self._is_stationary_locked(prev_windows.get(k), w, prev_at, sample_at))
                    or (is_initial and w.get("minutes") and abs((w["reset"] - sample_at) - int(w["minutes"]) * 60) <= 10)
                )
            )
            idle_keys = wake_signals(
                self.a.get("window_modes"), group, cur_windows, idle_keys, fallback_windows=known_wins,
            )
            if not idle_keys or set(idle_keys) <= set(queued_map.get(group) or ()):
                continue
            required = sorted(k for k, w in cur_windows.items() if not w["disabled"])
            if not usable(snap, group, required):
                continue
            if self._floating_deadlines(
                group, cur_windows, sample_at,
                fallback_windows=known_wins, prev_windows=prev_windows, prev_at=prev_at, anchored=anchored,
            ):
                self.queue_wake(
                    group, idle_keys, required, sid, at,
                    windows=cur_windows, known_windows=known_wins,
                    obs_at=sample_at, prev_windows=prev_windows, prev_at=prev_at, anchored=anchored,
                )
                continue
            unstarted_null = g_obs.get("unstarted_null") if isinstance(g_obs.get("unstarted_null"), dict) else {}
            ep_starts = [
                int(unstarted_null[k]["start"]) for k in idle_keys
                if isinstance(unstarted_null.get(k), dict) and unstarted_null[k].get("start") is not None
            ]
            cutoff = min(cooldown_cutoff, *ep_starts) if ep_starts else cooldown_cutoff
            cfg_model = self.targets.get(group, "")
            prior_model = (self.a.get("wake_models") or {}).get(group)
            cat_hash = str((snap or {}).get("catalog_hash") or "")
            plan_tag = str(self.a.get("plan_tag") or (snap or {}).get("plan") or "")
            next_sel = resolve_wake_model(
                provider, cfg_model, (snap or {}).get("models") or [],
                group, (snap.get("groups") or {}).get(group), prior=prior_model,
                now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag,
            )
            next_model = next_sel["model"] if next_sel else split_model_binding(cfg_model)[0]
            active_rej = (
                _active_rejected(prior_model, now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag)
                if isinstance(prior_model, dict) else set()
            )
            stat = one(
                self.db,
                """SELECT COUNT(*) FILTER (
                       WHERE state IN ('pending','dispatching','observe')
                          OR (state = 'done' AND COALESCE(outcome,'') NOT IN ('unstarted_retry','invalid_model','failed'))
                          OR (state = 'closed' AND (
                                 outcome IN ('sent','uncertain','unstarted_limit')
                                 OR (COALESCE(attempts, 0) > 0
                                     AND COALESCE(outcome,'') NOT IN ('unstarted_retry','invalid_model','failed'))
                             ))
                   ) AS done_n,
                   COUNT(*) FILTER (
                       WHERE state = 'done' AND outcome IN ('unstarted_retry','failed')
                   ) AS retry_n,
                   COUNT(*) FILTER (
                       WHERE state = 'done' AND outcome = 'invalid_model'
                         AND %s <> '' AND COALESCE(context->>'model','') = %s
                   ) AS same_invalid_n,
                   COUNT(*) FILTER (
                       WHERE state = 'done' AND outcome = 'invalid_model'
                   ) AS total_invalid_n,
                   COUNT(*) FILTER (
                       WHERE state = 'done' AND attempted_at >= %s
                         AND (outcome = 'failed' OR (outcome = 'invalid_model'
                              AND (%s = '' OR COALESCE(context->>'model','') = %s)))
                   ) AS recent_fail_n
                   FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s
                     AND (state IN ('pending','dispatching','observe') OR attempted_at >= %s)""",
                (next_model, next_model, cooldown_cutoff, next_model, next_model, self.name, self.gen, group, cutoff),
            ) or {"done_n": 0, "retry_n": 0, "same_invalid_n": 0, "total_invalid_n": 0, "recent_fail_n": 0}
            same_inv = int(stat.get("same_invalid_n") or 0)
            total_inv = int(stat.get("total_invalid_n") or 0)
            if next_model and next_model in active_rej and total_inv >= 1:
                continue
            if total_inv >= 1 and next_sel is None and (snap or {}).get("models"):
                continue
            if (not stat["done_n"] and stat["retry_n"] < 3 and same_inv < 3
                    and total_inv < 8 and not stat.get("recent_fail_n")):
                self.queue_wake(
                    group, idle_keys, required, sid, at,
                    windows=cur_windows, known_windows=known_wins,
                    obs_at=sample_at, prev_windows=prev_windows, prev_at=prev_at, anchored=anchored,
                )

    def verify_redemptions(self, snap, sid, at):
        rows = self.db.execute("""SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='redeem'
                               AND state='verify'""", (self.name, self.gen)).fetchall()
        gkey = _codex_group_key(snap)
        for row in rows:
            # The native codexRateLimits credit applies to the ordinary Codex pool.
            # Other metered pools require independent evidence from the fresh read.
            group = snap["groups"].get(gkey, {})
            windows = group.get("windows", {})
            before = row["context"].get("before", {})
            # Even a new backend GET can briefly see the pre-consume state.
            # Reconcile by reading; never repeat a positively acknowledged consume.
            still_available = any(c.get("id") == row["target"] and c.get("status") == "available" for c in snap["cards"])
            unconfirmed = any(
                old.get("remaining") == 0 and not old.get("disabled")
                and not windows.get(k, {}).get("disabled")
                and not (windows.get(k, {}).get("remaining") or 0) > 0
                and (windows.get(k, {}).get("reset") or 0) <= (old.get("reset") or 0)
                for k, old in before.items()
            )
            if still_available or unconfirmed:
                elapsed = max(15, at - (row["attempted_at"] or row["created_at"]))
                self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (at + min(self.a["poll_seconds"], elapsed), row["id"]))
                continue
            required = [k for k, w in (before or windows).items() if not w.get("disabled")]
            if self.a["wake"] and gkey in self.targets and (windows or before):
                self.queue_wake(gkey, ["redeemed"], required, sid, at)
            self.db.execute("UPDATE actions SET state='done',evidence=%s WHERE id=%s",
                            (Jsonb(redact_obj(window_evidence(before, windows, at))), row["id"]))

    def queue_wake(
        self, group, signals, required, sid, at, *,
        windows=None, known_windows=None, obs_at=None, prev_windows=None, prev_at=None, anchored=None,
        claim_resets=None, spend_cleared=False, logical_resets=None, blocked_windows=None,
    ):
        recent = one(self.db, """SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='wake'
                     AND target=%s AND state IN ('pending','dispatching','observe') ORDER BY id DESC LIMIT 1""",
                     (self.name, self.gen, group))
        if recent and recent["state"] != "pending":
            before = recent["context"].get("before", {})
            recent_cov = _action_covered_windows(recent)
            recent_att = int(recent.get("attempted_at") or recent.get("created_at") or 0)
            next_window = False
            for key in signals:
                t = (before.get(key) or {}).get("reset") or None
                if not t or not (recent_att < t <= at):
                    continue
                # A +1..120s provider jitter on the same already-covered boundary is NOT a new window.
                if key in recent_cov and t <= recent_att + RESET_JITTER_SECONDS:
                    continue
                next_window = True
                break
            if "redeemed" not in signals and not next_window:
                return False
            recent = None
        sample_at = obs_at if obs_at is not None else at
        raw_signals = list(dict.fromkeys(signals))
        is_bypass = bool(set(raw_signals) & {"manual", "redeemed"})
        context = dict(recent["context"]) if recent else {}
        if known_windows:
            merged_kw = {**(context.get("known_windows") or {}), **known_windows}
            if merged_kw:
                context["known_windows"] = merged_kw
        physical_flt = self._floating_deadlines(
            group, windows or {}, sample_at,
            fallback_windows=context.get("known_windows"),
            prev_windows=prev_windows, prev_at=prev_at, anchored=anchored,
            apply_mode=False,
        )
        mode_kept_flt = set(wake_signals(
            self.a.get("window_modes"), group, windows or {}, list(physical_flt),
            fallback_windows=context.get("known_windows"),
        )) if physical_flt else set()
        floating = {k: v for k, v in physical_flt.items() if k in mode_kept_flt}
        blk_wins_new = sorted({w for w in (blocked_windows or ()) if isinstance(w, str)})
        if recent:
            old_signals = list(dict.fromkeys(context.get("signals") or ()))
            old_flt = dict(context.get("floating_windows") or {})
            old_attempts_map = dict(context.get("floating_attempts") or {})
            old_scalar_att = int(context.get("floating_attempt") or 1)
            for ok in old_flt:
                old_attempts_map.setdefault(ok, old_scalar_att)
            merged_is_bypass = is_bypass or bool(set(old_signals) & {"manual", "redeemed"})

            # Re-validate BOTH existing pending signals AND incoming signals through the same per-window
            # authorization checks so merging can never bypass uncertain/attempted-closed/limit guards.
            old_candidates = list(old_signals)
            if not merged_is_bypass and windows is not None:
                if old_candidates:
                    old_candidates = wake_signals(
                        self.a.get("window_modes"), group, windows, old_candidates,
                        fallback_windows=context.get("known_windows"),
                    )
                old_candidates = [
                    s for s in old_candidates
                    if s not in old_flt or s in floating or s in raw_signals
                ]
                auth_old = self._authorize_wake_signals(
                    group, old_candidates, windows, sample_at, at,
                    floating=floating, physical_floating=physical_flt,
                    blocked_windows=context.get("blocked_windows"),
                    is_bypass=False, check_rolling_budget=False,
                    default_ep_cutoff=recent.get("created_at"),
                    spend_cleared=bool(context.get("spend_cleared") or spend_cleared),
                    anchored=anchored,
                )
                valid_old = list(auth_old["signals"])
                auth_new = self._authorize_wake_signals(
                    group, raw_signals, windows, sample_at, at,
                    floating=floating, physical_floating=physical_flt,
                    blocked_windows=blk_wins_new,
                    is_bypass=False, check_rolling_budget=True,
                    spend_cleared=bool(spend_cleared),
                    anchored=anchored,
                )
                valid_new = list(auth_new["signals"])
                new_retry_counts = auth_new["retry_counts"]
                old_retry_counts = auth_old["retry_counts"]
            else:
                valid_old = list(old_candidates)
                valid_new = list(raw_signals)
                new_retry_counts = {}
                old_retry_counts = {}

            kept_merged = list(dict.fromkeys([*valid_old, *valid_new]))
            if not kept_merged:
                old_shard = bool(
                    old_flt and windows is not None and any(
                        abs(((windows.get(k) or {}).get("reset") or 0) - rst) > 300
                        for k, rst in old_flt.items()
                    )
                )
                if "retry_after" in context and old_shard and at < recent["created_at"] + 1800:
                    return False
                _close_unattempted_wake(self.db, recent, "retry_closed", due_at=at)
                return False

            dropped_old = set(old_signals) - set(kept_merged)
            if dropped_old and isinstance(context.get("logical_resets"), dict):
                rem_lr = {
                    k: v for k, v in context["logical_resets"].items()
                    if k not in dropped_old and isinstance(v, int) and not isinstance(v, bool) and v > 0
                }
                if rem_lr:
                    context["logical_resets"] = rem_lr
                else:
                    context.pop("logical_resets", None)
            if dropped_old and (recent.get("attempts") or 0) == 0 and isinstance(context.get("claimed_resets"), dict):
                with _tx(self.db):
                    release_unattempted_window_resets(self.db, [recent], only_signals=dropped_old)
                    rem_claims = {
                        k: v for k, v in normalize_claimed_resets(context.get("claimed_resets")).items()
                        if k not in dropped_old
                    }
                    if rem_claims:
                        context["claimed_resets"] = rem_claims
                    else:
                        context.pop("claimed_resets", None)

            extra_sigs = [s for s in valid_new if s not in old_flt]
            new_flt_keys = [s for s in kept_merged if s in floating and s not in old_flt]
            fresh_flt_extra = False
            for fk in new_flt_keys:
                prior_retries = new_retry_counts.get(fk, old_retry_counts.get(fk, 0))
                old_attempts_map[fk] = prior_retries + 1
                if fk in extra_sigs and prior_retries == 0:
                    fresh_flt_extra = True
            if extra_sigs and "retry_after" in context:
                # Only clear retry_after when a merged signal is genuinely fresh (non-floating or a
                # newly floating window with 0 prior retries), not a sibling window from the same retry round.
                non_flt_extra = [s for s in extra_sigs if s not in floating]
                if non_flt_extra or fresh_flt_extra:
                    context.pop("retry_after", None)
                    if context.get("wait_reason") == "split_brain_retry":
                        context.pop("wait_reason", None)
            live_merged_flt = {k: floating[k] for k in kept_merged if k in floating}
            if live_merged_flt:
                context["floating_windows"] = live_merged_flt
                merged_att = {}
                for k in live_merged_flt:
                    if k in new_retry_counts:
                        merged_att[k] = new_retry_counts[k] + 1
                    elif k in old_retry_counts:
                        merged_att[k] = old_retry_counts[k] + 1
                    else:
                        merged_att[k] = old_attempts_map.get(k, 1)
                context["floating_attempts"] = merged_att
                context["floating_attempt"] = max(merged_att.values())
            elif "retry_after" not in context:
                context.pop("floating_windows", None)
                context.pop("floating_attempts", None)
                context.pop("floating_attempt", None)
            if isinstance(claim_resets, dict) and claim_resets and valid_new:
                merged_claims = merge_claimed_resets(
                    context.get("claimed_resets"), claim_resets, allowed_keys=set(valid_new),
                )
                if merged_claims:
                    context["claimed_resets"] = merged_claims
            if isinstance(logical_resets, dict) and logical_resets and valid_new:
                merged_lr = dict(context.get("logical_resets") or {})
                for k, v in logical_resets.items():
                    if k in valid_new and isinstance(v, int) and not isinstance(v, bool) and v > 0:
                        merged_lr[k] = int(v)
                if merged_lr:
                    context["logical_resets"] = merged_lr
            context["signals"] = sorted(kept_merged)
            if "permission" in kept_merged:
                if spend_cleared or context.get("spend_cleared"):
                    context["spend_cleared"] = True
                merged_bw = sorted({*(context.get("blocked_windows") or ()), *blk_wins_new})
                if merged_bw:
                    context["blocked_windows"] = merged_bw
            else:
                context.pop("spend_cleared", None)
                context.pop("blocked_windows", None)
            if valid_new:
                context["required"] = sorted(set(required) | set(context.get("required", ())))
            due = max(at, context.get("retry_after", 0))
            self.db.execute("UPDATE actions SET context=%s,due_at=%s WHERE id=%s", (Jsonb(context), due, recent["id"]))
            return valid_new if valid_new else False

        due = at
        final_signals = list(raw_signals)
        if not is_bypass and windows is not None:
            auth = self._authorize_wake_signals(
                group, raw_signals, windows, sample_at, at,
                floating=floating, physical_floating=physical_flt,
                blocked_windows=blk_wins_new,
                is_bypass=False, check_rolling_budget=True,
                spend_cleared=bool(spend_cleared), anchored=anchored,
            )
            final_signals = list(auth["signals"])
            if not final_signals:
                return False
            eligible_flt = list(auth["flt"])
            non_flt_kept = list(auth["non_flt"])
            flt_retry_counts = auth["retry_counts"]
            flt_first_retry_ts = auth["first_retry_ts"]
            if eligible_flt:
                flt_attempts = {k: flt_retry_counts[k] + 1 for k in eligible_flt}
                min_retry_n = min(flt_retry_counts[k] for k in eligible_flt)
                if min_retry_n > 0 and not non_flt_kept:
                    if min_retry_n == 2:
                        base_ts = min(flt_first_retry_ts[k] for k in eligible_flt if k in flt_first_retry_ts)
                        due = max(at, base_ts + REPLICA_SYNC_WINDOW_SECONDS)
                    context["retry_after"] = due
                    if due > at:
                        context["wait_reason"] = "split_brain_retry"
                context["floating_windows"] = {k: floating[k] for k in eligible_flt}
                context["floating_attempts"] = flt_attempts
                context["floating_attempt"] = max(flt_attempts.values())
        elif floating:
            context["floating_windows"] = floating
            context["floating_attempts"] = {k: 1 for k in floating}
            context["floating_attempt"] = 1

        if isinstance(claim_resets, dict) and claim_resets:
            kept_claims = merge_claimed_resets({}, claim_resets, allowed_keys=set(final_signals))
            if kept_claims:
                context["claimed_resets"] = kept_claims
        if isinstance(logical_resets, dict) and logical_resets:
            kept_lr = {
                k: int(v) for k, v in logical_resets.items()
                if k in final_signals and isinstance(v, int) and not isinstance(v, bool) and v > 0
            }
            if kept_lr:
                context["logical_resets"] = kept_lr
        if "permission" in final_signals:
            if spend_cleared:
                context["spend_cleared"] = True
            if blk_wins_new:
                context["blocked_windows"] = blk_wins_new
        context["signals"] = sorted(set(final_signals))
        context["required"] = sorted(set(required))
        inserted = one(
            self.db,
            """INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
               due_at,created_at,context) VALUES(%s,%s,'wake',%s,%s,%s,'pending',%s,%s,%s)
               ON CONFLICT DO NOTHING RETURNING id""",
            (self.name, self.gen, group, f"{sid}:{group}", uuid.uuid4(), due, at, Jsonb(context)),
        )
        return final_signals if inserted is not None else False

    def queue_cards(self, snap, at, *, sid=None):
        # A late positive receipt is stronger than the card's deadline or an
        # earlier transport timeout. Reconcile even a previously expired action.
        redeemed = [c["id"] for c in snap["cards"] if c.get("id") and c.get("status") == "redeemed"]
        if redeemed:
            self.db.execute("""UPDATE actions SET state='verify',outcome='observed_redeemed',due_at=%s
                               WHERE account=%s AND generation=%s AND kind='redeem' AND target=ANY(%s)
                                 AND state IN ('pending','dispatching','expired')""",
                            (at, self.name, self.gen, redeemed))
        if snap.get("card_details") and isinstance(snap.get("card_count"), int):
            avail_ids = [c["id"] for c in snap["cards"] if c.get("status") == "available" and c.get("id")]
            if len(avail_ids) == snap["card_count"]:
                reconciled = self.db.execute(
                    """UPDATE actions SET state=CASE WHEN expires<=%s THEN 'expired' ELSE 'done' END,
                       outcome=CASE WHEN expires<=%s THEN 'expired' ELSE 'observed_redeemed' END
                       WHERE account=%s AND generation=%s AND kind='redeem' AND state='pending'
                         AND NOT (target = ANY(%s))
                       RETURNING target, outcome""",
                    (at, at, self.name, self.gen, avail_ids),
                ).fetchall()
                if sid is not None and self.a["wake"] and any(r["outcome"] == "observed_redeemed" for r in reconciled):
                    gkey = _codex_group_key(snap)
                    windows = snap["groups"].get(gkey, {}).get("windows", {})
                    required = [k for k, w in windows.items() if not w.get("disabled")]
                    if gkey in self.targets and windows:
                        self.queue_wake(gkey, ["redeemed"], required, sid, at)
        if not self.a["redeem"]:
            return
        card_plan = plan_codex_redemptions(
            snap, at, lead_seconds=self.a["lead_seconds"], smart=bool(self.a.get("smart_redeem"))
        )
        eligibility = Jsonb(_redemption_eligibility(snap))
        group = snap["groups"].get(_codex_group_key(snap)) or {}
        wait_for_quota = snap.get("card_count") == 0 or group.get("spend_blocked")
        for card_id, item in card_plan.items():
            due, expiry = item["due_at"], item["expires"]
            if due <= at and wait_for_quota:
                due = _before_expiry(at, expiry, min(self.a["poll_seconds"], 60))
            ctx_patch = Jsonb({"smart_reason": item["smart_reason"]} if item["smart_reason"] else {})
            self.db.execute(
                """INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
                   due_at,created_at,expires,context) VALUES(%s,%s,'redeem',%s,%s,%s,'pending',%s,%s,%s,%s)
                   ON CONFLICT(account,generation,kind,event_key) DO UPDATE SET expires=EXCLUDED.expires,
                   state='pending',
                   outcome=CASE WHEN actions.state='closed' AND actions.outcome IS DISTINCT FROM 'nothingToReset' THEN NULL ELSE actions.outcome END,
                   due_at=CASE
                       WHEN actions.attempts=0 OR actions.context->'eligibility' IS DISTINCT FROM %s THEN EXCLUDED.due_at
                       ELSE GREATEST(EXCLUDED.due_at, LEAST(actions.due_at, EXCLUDED.expires))
                   END,
                   context=(actions.context - 'smart_reason' - 'smart_redeem') || EXCLUDED.context
                   WHERE actions.state='pending'
                      OR (actions.state='closed' AND actions.attempts=0
                          AND actions.outcome IN ('stopped_by_operator','account_trashed','account_unavailable','auth_required','disabled'))
                      OR (actions.state='closed' AND actions.outcome='nothingToReset' AND EXCLUDED.expires IS NOT NULL)""",
                (self.name, self.gen, card_id, card_id, uuid.uuid4(), due, at, expiry, ctx_patch, eligibility),
            )

    def observe(self, snap, at):
        settled = {}
        snap_mutated = False
        provider = self.a["provider"]
        obs_at = snapshot_observed_at(snap, at)
        rows = self.db.execute("""SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='wake'
                               AND state IN ('dispatching','observe')""", (self.name, self.gen)).fetchall()
        for row in rows:
            ctx = dict(row.get("context") or {})
            ctx_mutated = False
            before = ctx.get("before", {})
            after = snap["groups"].get(row["target"], {}).get("windows", {})
            evidence = window_evidence(before, after, obs_at, provider=provider)
            dispatch_outcome = row["outcome"] or "uncertain"
            outcome = dispatch_outcome
            attempted = row["attempted_at"] or row["created_at"]
            before_at = ctx.get("before_at", attempted)
            signals = set(ctx.get("signals") or ())
            flt_ctx = ctx.get("floating_windows") if isinstance(ctx.get("floating_windows"), dict) else {}
            if "manual" in signals:
                idle_before = unstarted_deadlines(provider, before, before_at)
            else:
                idle_before = self._floating_deadlines(
                    row["target"], before, before_at, fallback_windows=ctx.get("known_windows"),
                )
            active_before = {k: w for k, w in before.items() if not w.get("disabled")}
            active_after = {k: w for k, w in after.items() if not w.get("disabled")}
            expected_present = all(k in after for k in active_before)
            # Windows already running before this wake (e.g. weekly limit during a
            # 5h wake) stay 'unchanged'; newly recovered/idle windows start or advance.
            real_signals = {k for k in (signals - {"redeemed", "permission", "manual"}) if k in after or k in before}
            needs_advance = [
                k for k in dict.fromkeys([*real_signals, *active_before, *active_after])
                if not after.get(k, {}).get("disabled")
                and (k in real_signals or k in idle_before
                     or (before.get(k, {}).get("reset") or 0) <= attempted + RESET_JITTER_SECONDS)
            ]
            floating_pairs = [
                k for k in needs_advance
                if k in idle_before and is_floating_unstarted(provider, after.get(k), obs_at)
            ]
            prev_ev = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
            obs_windows = {
                k: dict(v) for k, v in (ctx.get("observe_windows") or {}).items()
                if isinstance(k, str) and isinstance(v, dict)
            }
            window_outcomes = {
                k: v for k, v in (ctx.get("window_outcomes") or {}).items()
                if isinstance(k, str) and isinstance(v, str)
            }

            prior_obs_exists = {}
            for fk in floating_pairs:
                ow = obs_windows.get(fk)
                prev_k = prev_ev.get(fk) if isinstance(prev_ev.get(fk), dict) else None
                had_prior = bool(ow or prev_k)
                prior_obs_exists[fk] = had_prior
                cur_r = after[fk].get("reset")
                if ow and ow.get("first_after") is not None:
                    first_after = int(ow["first_after"])
                    first_at = int(ow.get("first_at") or obs_at)
                    min_after = int(ow.get("min_after") if ow.get("min_after") is not None else first_after)
                    max_after = int(ow.get("max_after") if ow.get("max_after") is not None else first_after)
                    samples = int(ow.get("samples") or 1)
                    last_at = int(ow.get("last_at") if ow.get("last_at") is not None else first_at)
                    last_wall = int(ow.get("last_wall_at") if ow.get("last_wall_at") is not None else (ow.get("first_wall_at") or at))
                    if cur_r is not None:
                        ci = int(cur_r)
                        new_min = min(min_after, ci)
                        new_max = max(max_after, ci)
                        new_samples = samples + 1 if (int(obs_at) > last_at or int(at) > last_wall or samples < 2) else samples
                        if (new_min != min_after or new_max != max_after or new_samples != samples
                                or ow.get("min_after") is None or ow.get("max_after") is None
                                or int(obs_at) != last_at or int(at) != last_wall):
                            ow["min_after"] = new_min
                            ow["max_after"] = new_max
                            ow["samples"] = new_samples
                            ow["last_at"] = int(obs_at)
                            ow["last_wall_at"] = int(at)
                            obs_windows[fk] = ow
                            ctx_mutated = True
                elif prev_k and prev_k.get("observation") == "floating":
                    raw_fa = prev_k.get("first_after") if prev_k.get("first_after") is not None else prev_k.get("after")
                    first_after = int(raw_fa) if raw_fa is not None else cur_r
                    first_at = int(prev_k.get("first_at") or obs_at)
                    if first_after is not None:
                        ci = int(cur_r) if cur_r is not None else int(first_after)
                        obs_windows[fk] = {
                            "first_after": int(first_after),
                            "min_after": min(int(first_after), ci),
                            "max_after": max(int(first_after), ci),
                            "first_at": int(first_at),
                            "first_wall_at": int(prev_k.get("first_wall_at") or at),
                            "last_at": int(obs_at),
                            "last_wall_at": int(at),
                            "samples": 2 if cur_r is not None else 1,
                        }
                        ctx_mutated = True
                else:
                    first_after = cur_r
                    first_at = int(obs_at)
                    if first_after is not None and not (prev_k and prev_k.get("observation") == "other_replica"):
                        obs_windows[fk] = {
                            "first_after": int(first_after),
                            "min_after": int(first_after),
                            "max_after": int(first_after),
                            "first_at": int(first_at),
                            "first_wall_at": int(at),
                            "last_at": int(obs_at),
                            "last_wall_at": int(at),
                            "samples": 1,
                        }
                        ctx_mutated = True
                if first_after is not None and isinstance(evidence.get(fk), dict):
                    evidence[fk]["first_after"] = int(first_after)
                    evidence[fk]["first_at"] = int(first_at)

            double_jitter = 2 * FLOATING_LOCK_JITTER_SECONDS

            def _floating_stationary_locked(key):
                """True when multi-sample bounds prove a floating-range timestamp is stationary under +-6s jitter."""
                if not prior_obs_exists.get(key):
                    return False
                ow = obs_windows.get(key)
                cur_r = after.get(key, {}).get("reset")
                if not isinstance(ow, dict) or cur_r is None or ow.get("first_after") is None:
                    return False
                samples = int(ow.get("samples") or 1)
                if samples < 2:
                    return False
                first_after = int(ow["first_after"])
                min_after = int(ow.get("min_after") if ow.get("min_after") is not None else first_after)
                max_after = int(ow.get("max_after") if ow.get("max_after") is not None else first_after)
                span = max_after - min_after
                dt_obs = int(obs_at) - int(ow.get("first_at") or obs_at)
                delta = int(cur_r) - first_after
                start = int(cur_r) - inferred_window_seconds(before.get(key))
                if not (int(cur_r) > obs_at and attempted - 30 <= start <= obs_at + 15):
                    return False
                if span <= FLOATING_LOCK_JITTER_SECONDS and dt_obs > 15:
                    return True
                if span <= double_jitter and dt_obs >= 25 and delta <= double_jitter:
                    return True
                return False

            def _window_settled(key):
                if key in floating_pairs:
                    return _floating_stationary_locked(key)
                if key in idle_before:
                    reset = after.get(key, {}).get("reset") or 0
                    start = reset - inferred_window_seconds(before[key])
                    if reset > obs_at and attempted - 30 <= start <= obs_at + 15:
                        return True
                    evidence[key]["observation"] = "other_replica" if reset else "unknown"
                    return False
                obs = evidence.get(key, {}).get("observation")
                if obs == "started":
                    return True
                if obs == "advanced":
                    old_r = before.get(key, {}).get("reset") or 0
                    new_r = after.get(key, {}).get("reset") or 0
                    if old_r and old_r <= attempted + RESET_JITTER_SECONDS:
                        return new_r > old_r + RESET_JITTER_SECONDS
                    return True
                # Sub-second wakes after a reset or card redemption can lock the new
                # deadline within the same Unix second captured in `before`.
                return (
                    obs == "unchanged"
                    and dispatch_outcome == "sent"
                    and (before.get(key, {}).get("reset") or 0) > attempted + 60
                    and (after.get(key, {}).get("reset") or 0) > obs_at
                )

            def _floating_drifted(key):
                prev_k = prev_ev.get(key) if isinstance(prev_ev.get(key), dict) else None
                if not prior_obs_exists.get(key) or _floating_stationary_locked(key):
                    # First post-wake read (even if >30s slow) or confirmed stationary lock: never trigger drift.
                    return False
                ow = obs_windows.get(key)
                if isinstance(ow, dict) and ow.get("first_after") is not None:
                    base_min = int(ow.get("min_after") if ow.get("min_after") is not None else ow["first_after"])
                    return after[key]["reset"] > base_min + double_jitter
                if prev_k and prev_k.get("observation") == "other_replica":
                    return after[key]["reset"] > idle_before[key] + double_jitter
                base_after = None
                if prev_k:
                    base_after = prev_k.get("first_after") if prev_k.get("first_after") is not None else prev_k.get("after")
                if base_after is None:
                    base_after = idle_before[key]
                return after[key]["reset"] > int(base_after) + double_jitter

            # Per-window settlement: strictly distinguish newly settled windows
            # from already-settled windows so an old replica hit on an already-locked window during sibling
            # observation can never overwrite its first trustworthy source="wake" anchor.
            target = row["target"]
            already_settled = {
                k for k in needs_advance
                if dispatch_outcome == "sent" and window_outcomes.get(k) == "settled"
            }
            newly_settled = {
                k for k in needs_advance
                if k not in already_settled and _window_settled(k)
            }
            settled_all = already_settled | newly_settled
            if dispatch_outcome == "sent" and settled_all:
                settled.setdefault(target, set()).update(settled_all)
            if dispatch_outcome == "sent" and newly_settled:
                w_obs = snap.setdefault("window_obs", {})
                g_obs = w_obs.setdefault(target, {})
                anc_map = g_obs.setdefault("anchored", {})
                ep_map = _normalize_floating_group_episodes(
                    self.floating_episodes.get(target), set(flt_ctx) | set(after),
                ) if flt_ctx else {}
                ep_changed = False
                for k in newly_settled:
                    if window_outcomes.get(k) != "settled":
                        window_outcomes[k] = "settled"
                        ctx_mutated = True
                    aw = after.get(k) or {}
                    a_rst = aw.get("reset") or 0
                    if not aw.get("disabled") and a_rst > obs_at:
                        existing_anc = anc_map.get(k) if isinstance(anc_map.get(k), dict) else None
                        if (existing_anc is None or existing_anc.get("source") != "wake"
                                or int(a_rst) >= int(existing_anc.get("reset") or 0) - RESET_JITTER_SECONDS):
                            anc_ent = {
                                "reset": int(a_rst),
                                "locked_at": int(obs_at),
                                "dur": inferred_window_seconds(aw) or inferred_window_seconds(before.get(k)),
                                "source": "wake",
                            }
                            aw_rem = aw.get("remaining")
                            if aw.get("unit") == "fraction" and aw_rem is not None and aw_rem < 1.0 - FULL_REMAINING_EPS:
                                same_prev_anc = (
                                    isinstance(existing_anc, dict)
                                    and abs(int(a_rst) - int(existing_anc.get("reset") or 0)) <= RESET_JITTER_SECONDS
                                )
                                prev_cat = int(existing_anc.get("consumed_at") or 0) if same_prev_anc else 0
                                prev_cnt = (
                                    int(existing_anc["consumed_samples"])
                                    if same_prev_anc and isinstance(existing_anc.get("consumed_samples"), int)
                                    and not isinstance(existing_anc.get("consumed_samples"), bool)
                                    else (1 if (same_prev_anc and existing_anc.get("consumed")) else 0)
                                )
                                anc_ent["consumed"] = True
                                anc_ent["consumed_at"] = max(prev_cat, int(obs_at))
                                anc_ent["consumed_samples"] = (prev_cnt + 1) if int(obs_at) > prev_cat else max(1, prev_cnt)
                                prev_min = existing_anc.get("min_remaining") if same_prev_anc else None
                                anc_ent["min_remaining"] = (
                                    min(float(prev_min), float(aw_rem))
                                    if isinstance(prev_min, (int, float)) and not isinstance(prev_min, bool)
                                    else float(aw_rem)
                                )
                            anc_map[k] = anc_ent
                            snap_mutated = True
                    if k in flt_ctx and k in ep_map:
                        attempt_n = _window_floating_attempt(row, k)
                        if attempt_n < 3:
                            ep_map.pop(k, None)
                            ep_changed = True
                        elif int(ep_map[k].get("settled_attempt") or 0) < 3:
                            # Keep attempt-3 episode guarded during active split-brain oscillation,
                            # unlocking cleanly after quiet convergence or sustained new floating.
                            ep_map[k] = dict(
                                ep_map[k],
                                settled_at=int(obs_at),
                                settled_attempt=attempt_n,
                                clear_since=int(obs_at),
                            )
                            ep_map[k].pop("reappear_since", None)
                            ep_map[k].pop("pending_probe", None)
                            ep_map[k].pop("wait_reason", None)
                            ep_map[k].pop("wait_until", None)
                            ep_changed = True
                if ep_changed:
                    if ep_map:
                        self.floating_episodes[target] = ep_map
                    else:
                        self.floating_episodes.pop(target, None)
                    if self.floating_episodes:
                        snap["floating_episodes"] = {g: dict(v) for g, v in self.floating_episodes.items()}
                    else:
                        snap.pop("floating_episodes", None)
                    snap_mutated = True

            # Require confirmed post-wake drift (or prior explicit old-replica hit) before permitting a resend.
            floating_missed = dispatch_outcome == "sent" and at > attempted + 30 and any(
                _floating_drifted(k) for k in floating_pairs if k not in settled_all
            )
            timers_settled = expected_present and bool(active_after) and all(
                (w.get("reset") or 0) > obs_at for w in active_after.values()
            ) and all(k in settled_all for k in needs_advance)
            if timers_settled:
                settled.setdefault(target, set()).update(needs_advance, signals)

            # Persist extended observation deadline for slow first floating reads & bidirectional +-6s jitter
            # confirmation so follow-up polls reach dt>=25s without prematurely timing out.
            prev_obs_until = int(ctx.get("observe_until") or 0)
            timeout_cap = max(attempted + 90, prev_obs_until)
            if dispatch_outcome == "sent" and floating_pairs:
                for fk in floating_pairs:
                    ow = obs_windows.get(fk)
                    if isinstance(ow, dict) and isinstance(ow.get("first_wall_at"), int):
                        timeout_cap = max(timeout_cap, int(ow["first_wall_at"]) + 45)
            if timeout_cap > max(attempted + 90, prev_obs_until):
                ctx["observe_until"] = int(timeout_cap)
                ctx_mutated = True
            timed_out = at >= timeout_cap

            definite_failure = dispatch_outcome in ("failed", "invalid_model")
            finished = definite_failure or floating_missed or timed_out or timers_settled
            if finished:
                cov_keys = list(dict.fromkeys([*needs_advance, *flt_ctx]))
                if dispatch_outcome in ("failed", "invalid_model", "uncertain"):
                    for k in cov_keys:
                        window_outcomes[k] = dispatch_outcome
                    ctx_mutated = True
                elif dispatch_outcome == "sent":
                    ep_map_lim = _normalize_floating_group_episodes(
                        self.floating_episodes.get(target), set(flt_ctx) | set(after),
                    ) if flt_ctx else {}
                    ep_lim_changed = False
                    for k in cov_keys:
                        if k in settled_all or window_outcomes.get(k) == "settled":
                            window_outcomes[k] = "settled"
                        elif k in flt_ctx:
                            att_k = _window_floating_attempt(row, k)
                            if att_k >= 3:
                                window_outcomes[k] = "limit"
                                if k in ep_map_lim and int(ep_map_lim[k].get("settled_attempt") or 0) < 3:
                                    ep_map_lim[k] = dict(
                                        ep_map_lim[k],
                                        limit_attempt=att_k,
                                        limit_at=int(attempted),
                                    )
                                    ep_lim_changed = True
                            else:
                                window_outcomes[k] = "retry"
                        else:
                            window_outcomes[k] = "sent"
                    ctx_mutated = True
                    if ep_lim_changed:
                        self.floating_episodes[target] = ep_map_lim
                        snap["floating_episodes"] = {g: dict(v) for g, v in self.floating_episodes.items()}
                        snap_mutated = True
                    if floating_missed or (timed_out and not timers_settled and flt_ctx):
                        unresolved_flt = [k for k in flt_ctx if window_outcomes.get(k) != "settled"]
                        if any(window_outcomes.get(k) == "retry" for k in unresolved_flt):
                            outcome = "unstarted_retry"
                        elif any(window_outcomes.get(k) == "limit" for k in unresolved_flt):
                            outcome = "unstarted_limit"
                        else:
                            outcome = "sent"

            if dispatch_outcome in ("sent", "uncertain") and isinstance(ctx.get("covered_pending"), dict):
                for pk, ptgt in ctx["covered_pending"].items():
                    if not isinstance(pk, str) or isinstance(ptgt, bool) or not isinstance(ptgt, (int, float)):
                        continue
                    aw = after.get(pk) or {}
                    a_rst = aw.get("reset") or 0
                    if (a_rst and abs(int(a_rst) - int(ptgt)) <= RESET_JITTER_SECONDS
                            and not is_floating_unstarted(provider, aw, obs_at)):
                        settled.setdefault(target, set()).add(pk)
            if obs_windows:
                ctx["observe_windows"] = obs_windows
            if window_outcomes:
                ctx["window_outcomes"] = window_outcomes
            state = "done" if finished else "observe"
            next_obs = at + 15 if floating_pairs and not finished else min(at + 20, timeout_cap)
            if ctx_mutated:
                self.db.execute(
                    """UPDATE actions SET state=%s,outcome=%s,evidence=%s,context=%s,due_at=%s WHERE id=%s""",
                    (state, outcome, Jsonb(redact_obj(evidence)), Jsonb(redact_obj(ctx)), min(next_obs, timeout_cap), row["id"]),
                )
            else:
                self.db.execute(
                    """UPDATE actions SET state=%s,outcome=%s,evidence=%s,due_at=%s WHERE id=%s""",
                    (state, outcome, Jsonb(redact_obj(evidence)), min(next_obs, timeout_cap), row["id"]),
                )

        if snap_mutated and self.a.get("last_snapshot"):
            self.db.execute(
                """UPDATE snapshots SET data=%s WHERE id=%s AND account=%s AND generation=%s
                   AND id=(SELECT last_snapshot FROM accounts WHERE name=%s)""",
                (Jsonb(snap), self.a["last_snapshot"], self.name, self.gen, self.name),
            )
        return settled

    def _claude_plan(self, snap, at):
        return plan_claude_grants(snap or {}, at, lead_seconds=int(self.a["lead_seconds"]),
                                  smart=bool(self.a.get("smart_redeem")))

    def _claude_windows(self, snap):
        out = {}
        for group in (snap.get("groups") or {}).values():
            out.update(group.get("windows") or {})
        return out

    @staticmethod
    def _claude_program_complete(snap):
        """True only when the snapshot includes a complete Claude reset_program and grant list."""
        if not isinstance(snap, dict):
            return False
        program = snap.get("reset_program")
        count = snap.get("card_count")
        if not isinstance(program, dict) or not isinstance(count, int) or isinstance(count, bool):
            return False
        return program.get("grants_present", True) is not False and program.get("grants_complete", True) is not False

    @staticmethod
    def _int_uses(val):
        return val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else None

    @staticmethod
    def _claude_grant_uses_from_key(event_key):
        if not isinstance(event_key, str) or not event_key.startswith("claude:"):
            return None
        parts = event_key.rsplit(":", 1)
        if len(parts) == 2 and parts[1].isascii() and parts[1].isdigit():
            return int(parts[1])
        return None

    def queue_claude_grants(self, snap, at):
        """Track Claude limit-reset grants as idempotent redeem actions (one per remaining use)."""
        cards = [c for c in snap.get("cards") or () if c.get("type") == "claudeLimitReset"]
        avail = {c["id"]: c for c in cards if c.get("status") == "available" and (self._int_uses(c.get("uses_left")) or 0) > 0}
        if self._claude_program_complete(snap):
            # Keep paused or unknown-status grants with remaining uses, and any non-used grant whose uses_left is unknown.
            keep_keys = [
                f"claude:{c['id']}:{c['uses_left']}" for c in cards
                if c.get("status") != "used" and (self._int_uses(c.get("uses_left")) or 0) > 0
            ]
            hold_targets = [
                c["id"] for c in cards
                if c.get("status") != "used" and self._int_uses(c.get("uses_left")) is None
            ]
            # A grant that vanished from a complete list, was used elsewhere, or changed remaining uses needs no action.
            if hold_targets:
                self.db.execute(
                    """UPDATE actions SET state='done',outcome=COALESCE(outcome,'observed_redeemed')
                       WHERE account=%s AND generation=%s AND kind='redeem' AND state='pending'
                         AND event_key LIKE %s AND NOT (event_key = ANY(%s)) AND NOT (target = ANY(%s))""",
                    (self.name, self.gen, "claude:%", keep_keys, hold_targets),
                )
            else:
                self.db.execute(
                    """UPDATE actions SET state='done',outcome=COALESCE(outcome,'observed_redeemed')
                       WHERE account=%s AND generation=%s AND kind='redeem' AND state='pending'
                         AND event_key LIKE %s AND NOT (event_key = ANY(%s))""",
                    (self.name, self.gen, "claude:%", keep_keys),
                )
        if not self.a["redeem"]:
            return
        for grant_id, item in self._claude_plan(snap, at).items():
            card = avail.get(grant_id)
            if not card:
                continue
            ctx = Jsonb({"program": "cedar_ember", "reason": item["reason"]} if item["reason"] else {"program": "cedar_ember"})
            self.db.execute(
                """INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
                   due_at,created_at,expires,context) VALUES(%s,%s,'redeem',%s,%s,%s,'pending',%s,%s,%s,%s)
                   ON CONFLICT(account,generation,kind,event_key) DO UPDATE SET expires=EXCLUDED.expires,
                   state='pending',
                   outcome=CASE WHEN actions.state='closed' AND COALESCE(actions.outcome,'') NOT IN ('not_limited','cooldown') THEN NULL ELSE actions.outcome END,
                   due_at=CASE
                       WHEN actions.attempts>0 AND actions.outcome IN ('not_limited','cooldown') THEN
                           CASE WHEN EXCLUDED.expires IS NOT NULL
                                THEN GREATEST(EXCLUDED.due_at, LEAST(actions.due_at, EXCLUDED.expires))
                                ELSE GREATEST(EXCLUDED.due_at, actions.due_at) END
                       ELSE EXCLUDED.due_at
                   END,
                   context=(actions.context - 'reason') || EXCLUDED.context
                   WHERE actions.state='pending'
                      OR (actions.state='closed' AND actions.attempts=0
                          AND actions.outcome IN ('stopped_by_operator','account_trashed','account_unavailable','auth_required','disabled'))
                      OR (actions.state='closed' AND actions.outcome IN ('not_limited','cooldown'))""",
                (self.name, self.gen, grant_id, f"claude:{grant_id}:{card['uses_left']}", uuid.uuid4(),
                 item["due_at"], at, item["expires"], ctx),
            )

    def claim_claude_one(self, *, manual_target=None):
        at = self.clock()
        self.db.execute("""UPDATE actions SET state='expired',outcome=COALESCE(outcome,'expired') WHERE account=%s
                        AND generation=%s AND kind='redeem' AND expires<=%s AND state IN ('pending','dispatching')""",
                        (self.name, self.gen, at))
        if manual_target is not None:
            row = manual_target
        else:
            row = one(self.db, """SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='redeem'
                      AND state IN ('pending','dispatching') AND due_at<=%s
                      AND (%s OR (state='dispatching' AND outcome='uncertain'))
                      ORDER BY expires NULLS LAST,id LIMIT 1""", (self.name, self.gen, at, self.a["redeem"]))
        if not row:
            return None
        cards = {c["id"]: c for c in self.snap.get("cards") or () if c.get("type") == "claudeLimitReset"}
        card = cards.get(row["target"])
        replay = row["state"] == "dispatching" and row["outcome"] == "uncertain"
        context = dict(row["context"] or {})
        expiry = row["expires"]
        program_ok = self._claude_program_complete(self.snap)
        status = (card or {}).get("status")
        cur_uses = self._int_uses((card or {}).get("uses_left"))
        prev_uses = self._int_uses(context.get("uses_left_before"))
        if prev_uses is None:
            prev_uses = self._claude_grant_uses_from_key(row.get("event_key"))
        decremented = prev_uses is not None and cur_uses is not None and cur_uses < prev_uses
        exhausted_card = card is not None and (status == "used" or cur_uses == 0)
        vanished = card is None and program_ok
        if replay:
            if decremented or exhausted_card or vanished:
                self.db.execute("UPDATE actions SET state='done',outcome='observed_redeemed' WHERE id=%s", (row["id"],))
                return None
            if not card or status != "available" or cur_uses is None:
                # Keep original request_id and pending-replay state while paused, status/count-unknown, or missing reset_program.
                poll_s = int(self.a["poll_seconds"] or 0)
                delay = min(poll_s, 60) if poll_s > 0 else 60
                self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (_before_expiry(at, expiry, delay), row["id"]))
                return None
        elif manual_target is None:
            if decremented or exhausted_card or vanished:
                self.db.execute("UPDATE actions SET state='done',outcome='observed_redeemed' WHERE id=%s", (row["id"],))
                return None
            if not card or status != "available" or cur_uses is None:
                poll_s = int(self.a["poll_seconds"] or 0)
                delay = poll_s if poll_s > 0 else 60
                self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (_before_expiry(at, expiry, delay), row["id"]))
                return None
            item = self._claude_plan(self.snap, at).get(row["target"])
            if not item or not item["now"]:
                due = item["due_at"] if item else (row["expires"] - int(self.a["lead_seconds"]) if row["expires"]
                                                   else at + int(self.a["poll_seconds"]))
                if item and item["reason"]:
                    context["reason"] = item["reason"]
                self.db.execute("UPDATE actions SET due_at=%s,context=%s WHERE id=%s",
                                (max(at + 1, due), Jsonb(context), row["id"]))
                return None
            context["reason"] = item["reason"]
        if not replay:
            context.update(before=self._claude_windows(self.snap),
                           uses_left_before=(card or {}).get("uses_left"), program="cedar_ember")
        self.db.execute("""UPDATE actions SET state='dispatching',attempts=attempts+1,attempted_at=%s,due_at=%s,
                        outcome='uncertain',context=%s WHERE id=%s""",
                        (at, _before_expiry(at, expiry, 60), Jsonb(context), row["id"]))
        try:
            res = self.client.claim(row["target"], str(row["request_id"]))
        except (LoginRequired, AccountUnavailable):
            raise
        except (ProviderError, OSError) as error:
            # Transport/HTTP ambiguity: keep the request id so a replay stays idempotent.
            delay = int(getattr(error, "retry_after", 60) or 60)
            self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (_before_expiry(at, expiry, delay), row["id"]))
            return "uncertain"
        result = res["result"]
        post = self.clock()
        if result in ("reset", "already_used"):
            state, due, request = "done", post, row["request_id"]
        elif result in ("not_limited", "cooldown"):
            program = self.snap.get("reset_program") or {}
            hint = program.get("cooldown_until") if result == "cooldown" else None
            wait = (hint - post) if hint and hint > post else (60 if result == "cooldown" else int(self.a["poll_seconds"]))
            state, due, request = "pending", _before_expiry(post, expiry, wait), uuid.uuid4()
        else:
            state, due, request = "done", post, row["request_id"]
        context.update(claim={k: res.get(k) for k in ("reason", "resets_left", "cleared")})
        self.db.execute("UPDATE actions SET state=%s,outcome=%s,due_at=%s,request_id=%s,context=%s WHERE id=%s",
                        (state, result, due, request, Jsonb(context), row["id"]))
        self.read("after_redeem")
        if result == "reset":
            self.db.execute("UPDATE actions SET evidence=%s WHERE id=%s",
                            (Jsonb(redact_obj(window_evidence(context.get("before") or {}, self._claude_windows(self.snap), self.clock()))),
                             row["id"]))
        return result

    def redeem_one(self):
        if self.a["provider"] == "claude":
            self.claim_claude_one()
            return
        at = self.clock()
        self.db.execute("""UPDATE actions SET state='expired',outcome=COALESCE(outcome,'expired') WHERE account=%s
                        AND generation=%s AND kind='redeem' AND expires<=%s AND state IN ('pending','dispatching')""",
                        (self.name, self.gen, at))
        row = one(self.db, """SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='redeem'
                  AND state IN ('pending','dispatching') AND due_at<=%s
                  AND (%s OR (state='dispatching' AND outcome='uncertain'))
                  ORDER BY expires NULLS LAST,id LIMIT 1""", (self.name, self.gen, at, self.a["redeem"]))
        if not row:
            return
        expiry = row["expires"]
        if expiry is None and row["state"] == "pending" and row["outcome"] == "nothingToReset":
            # An undated, already acknowledged no-op from an older release.
            self.db.execute("UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s",
                            ("done", "nothingToReset", at, row["id"]))
            return
        current = next((c for c in self.snap["cards"] if c["id"] == row["target"]), None)
        if current and current["status"] == "redeemed":
            ctx = dict(row["context"] or {})
            if "before" not in ctx:
                ctx["before"] = self.snap["groups"].get(_codex_group_key(self.snap), {}).get("windows", {})
            self.db.execute(
                "UPDATE actions SET state='verify',outcome='observed_redeemed',context=%s WHERE id=%s",
                (Jsonb(ctx), row["id"]),
            )
            self.read("after_redeem")
            return
        available = (current and current["status"] == "available" and current["type"] == "codexRateLimits"
                     and current.get("expires") == expiry and self.snap["card_count"] != 0)
        replay = row["state"] == "dispatching" and row["outcome"] == "uncertain"
        group = self.snap["groups"].get(_codex_group_key(self.snap)) or {}
        if not replay and (not available or group.get("spend_blocked")):
            # A rate card cannot unlock a spend restriction. Recheck until expiry.
            self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s",
                            (_before_expiry(at, expiry, 30), row["id"]))
            return
        at = self.clock()
        if expiry is not None and at >= expiry:
            self.db.execute("UPDATE actions SET state='expired',outcome=COALESCE(outcome,'expired') WHERE id=%s",
                            (row["id"],))
            return
        card_plan = plan_codex_redemptions(
            self.snap, at, lead_seconds=self.a["lead_seconds"], smart=bool(self.a.get("smart_redeem"))
        ).get(row["target"])
        planned_due = card_plan["due_at"] if card_plan else (
            expiry - self.a["lead_seconds"] if expiry is not None else at
        )
        smart_reason = card_plan["smart_reason"] if card_plan else None
        if smart_reason and not replay:
            outstanding = one(self.db, """SELECT due_at FROM actions WHERE account=%s AND generation=%s
                              AND kind='redeem' AND id<>%s AND state IN ('dispatching','verify')
                              ORDER BY due_at LIMIT 1""", (self.name, self.gen, row["id"]))
            if outstanding:
                planned_due = min(expiry - self.a["lead_seconds"], max(at + 15, outstanding["due_at"]))
        if expiry is not None and at < planned_due and not replay:
            ctx = dict(row["context"] or {})
            if smart_reason:
                ctx["smart_reason"] = smart_reason
            else:
                ctx.pop("smart_reason", None)
            self.db.execute("UPDATE actions SET due_at=%s,context=%s WHERE id=%s", (planned_due, Jsonb(ctx), row["id"]))
            return
        request = row["request_id"]
        before = self.snap["groups"].get(_codex_group_key(self.snap), {}).get("windows", {})
        eligibility = _redemption_eligibility(self.snap)
        context = row["context"]
        # A definite no-op ends that logical redemption. Transport-ambiguous
        # attempts always reuse the UUID committed before the first dispatch.
        if expiry is not None and row["state"] == "pending" and row["outcome"] == "nothingToReset":
            if context.get("eligibility") == eligibility and (expiry - at > 10 or context.get("final_try")):
                if at < expiry - self.a["lead_seconds"]:
                    next_try = min(at + self.a["poll_seconds"], expiry - self.a["lead_seconds"])
                else:
                    next_try = expiry if context.get("final_try") else min(at + 30, expiry - 8)
                self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (next_try, row["id"]))
                return
            request = uuid.uuid4()
            context["final_try"] = expiry - at <= 10
        if not replay:
            context.update(eligibility=eligibility, before=before)
            if smart_reason and (expiry is None or at < expiry - self.a["lead_seconds"]):
                context["smart_redeem"] = True
                context["smart_reason"] = smart_reason
            else:
                context.pop("smart_redeem", None)
                context.pop("smart_reason", None)
        delay = min(60, 5 * 2 ** min(row["attempts"], 4))
        self.db.execute("""UPDATE actions SET state='dispatching',request_id=%s,attempts=attempts+1,
                        attempted_at=%s,due_at=%s,outcome='uncertain',context=%s WHERE id=%s""",
                        (request, at, _before_expiry(at, expiry, delay), Jsonb(context), row["id"]))
        outcome = self.client.consume(row["target"], str(request))
        state = _redeem_state(outcome, self.a["redeem"] and expiry is not None)
        now_post = self.clock()
        if outcome == "nothingToReset" and expiry is not None and now_post < expiry - self.a["lead_seconds"]:
            retry = min(now_post + self.a["poll_seconds"], expiry - self.a["lead_seconds"])
        else:
            retry = _before_expiry(now_post, expiry, 30)
        self.db.execute("UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s",
                        (state, outcome, retry, row["id"]))
        self.read("after_redeem")

    def wake_one(self):
        if not self.a["wake"]:
            return
        at = self.clock()
        rows = self.db.execute("""SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='wake'
                               AND state='pending' ORDER BY id""", (self.name, self.gen)).fetchall()
        for row in rows:
            group = row["target"]
            if group not in self.targets:
                _close_unattempted_wake(self.db, row, "target_removed")
                continue
            context = dict(row["context"] or {})
            cur_windows = self.snap["groups"].get(group, {}).get("windows", {})
            sigs = list(context.get("signals") or ())
            if sigs and cur_windows:
                g_obs = (self.snap.get("window_obs") or {}).get(group) or {}
                fb_wins = {
                    **(g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}),
                    **(context.get("known_windows") if isinstance(context.get("known_windows"), dict) else {}),
                }
                allowed_sigs = wake_signals(
                    self.a.get("window_modes"), group, cur_windows, sigs, fallback_windows=fb_wins,
                )
                if not allowed_sigs:
                    _close_unattempted_wake(self.db, row, "mode_filtered")
                    continue
                if allowed_sigs != sigs:
                    dropped = set(sigs) - set(allowed_sigs)
                    context["signals"] = allowed_sigs
                    _narrow_unattempted_wake(self.db, row, context, dropped)
            if context.get("retry_after", 0) > at:
                continue
            obs_before = snapshot_observed_at(self.snap, self.a["last_seen"])
            g_obs_live = (self.snap.get("window_obs") or {}).get(group) or {}
            anchored_live = g_obs_live.get("anchored") if isinstance(g_obs_live.get("anchored"), dict) else {}
            prev_snap_live = getattr(self, "prev_snap", None)
            prev_wins_live = (
                ((prev_snap_live.get("groups") or {}).get(group) or {}).get("windows")
                if isinstance(prev_snap_live, dict) else None
            )
            prev_at_live = getattr(self, "prev_obs_at", None) if prev_wins_live is not None else None
            fb_wins_live = {
                **(g_obs_live.get("known_windows") if isinstance(g_obs_live.get("known_windows"), dict) else {}),
                **(context.get("known_windows") if isinstance(context.get("known_windows"), dict) else {}),
            }
            baseline_flt = context.get("floating_windows") if isinstance(context.get("floating_windows"), dict) else None
            live_sigs = list(context.get("signals") or ())
            is_bypass = bool(set(live_sigs) & {"manual", "redeemed"})
            # Pass trusted prev_windows / prev_at so waiting_model at exact dt == 15s agrees with read().
            # Keep physical_flt (pre-mode) distinct from policy-filtered live_idle.
            physical_flt = self._floating_deadlines(
                group, cur_windows, obs_before,
                fallback_windows=fb_wins_live,
                prev_windows=prev_wins_live,
                prev_at=prev_at_live,
                anchored=anchored_live,
                apply_mode=False,
            )
            mode_kept_live = set(wake_signals(
                self.a.get("window_modes"), group, cur_windows, list(physical_flt),
                fallback_windows=fb_wins_live,
            )) if physical_flt else set()
            live_idle = {k: v for k, v in physical_flt.items() if k in mode_kept_live}
            if baseline_flt and not is_bypass:
                # Re-validate ALL floating-backed pending wakes (including initial waiting_model)
                # so a rollback to an old shard or already-locked timer never dispatches stale evidence.
                extra_signals = [s for s in live_sigs if s not in baseline_flt]
                if not extra_signals and not (baseline_flt.keys() & live_idle.keys()):
                    old_shard = any(abs((cur_windows.get(k, {}).get("reset") or 0) - reset) > 300
                                    for k, reset in baseline_flt.items())
                    if "retry_after" in context and old_shard and at < row["created_at"] + 1800:
                        fast = _account_fast_poll(self.a)
                        context["wait_reason"] = "split_brain_retry"
                        context.pop("wait_until", None)
                        self.db.execute(
                            "UPDATE actions SET due_at=%s,outcome=%s,context=%s WHERE id=%s",
                            (at + fast, None, Jsonb(context), row["id"]),
                        )
                    else:
                        _close_unattempted_wake(self.db, row, "retry_closed", due_at=at)
                    continue
                # Prune any previously floating-only signals that are no longer floating before dispatch.
                live_keep = [s for s in live_sigs if s not in baseline_flt or s in live_idle]
                if live_keep and live_keep != live_sigs:
                    dropped_flt = set(live_sigs) - set(live_keep)
                    context["signals"] = live_keep
                    live_sigs = live_keep
                    _narrow_unattempted_wake(self.db, row, context, dropped_flt)
            # Re-verify per-window send authorization immediately before dispatch.
            auth_live_flt = dict(live_idle)
            auth_retry_counts = {}
            if not is_bypass and cur_windows and (live_sigs or live_idle or physical_flt):
                auth_flt_from_sigs = set()
                if live_sigs:
                    auth_pre = self._authorize_wake_signals(
                        group, live_sigs, cur_windows, obs_before, at,
                        floating=live_idle, physical_floating=physical_flt,
                        blocked_windows=context.get("blocked_windows"),
                        is_bypass=False, check_rolling_budget=False,
                        default_ep_cutoff=row.get("created_at"),
                        spend_cleared=bool(context.get("spend_cleared")),
                        anchored=anchored_live,
                    )
                    auth_sigs = list(auth_pre["signals"])
                    if not auth_sigs:
                        _close_unattempted_wake(self.db, row, "retry_closed", due_at=at)
                        continue
                    if auth_sigs != live_sigs:
                        dropped_auth = set(live_sigs) - set(auth_sigs)
                        context["signals"] = auth_sigs
                        live_sigs = auth_sigs
                        _narrow_unattempted_wake(self.db, row, context, dropped_auth)
                    auth_flt_from_sigs = set(auth_pre["flt"])
                    auth_retry_counts = dict(auth_pre["retry_counts"])
                # Authorize any additional floating windows present on the pool without letting blocked windows sneak back in.
                extra_flt_keys = [k for k in live_idle if k not in auth_flt_from_sigs]
                if extra_flt_keys:
                    auth_extra = self._authorize_wake_signals(
                        group, extra_flt_keys, cur_windows, obs_before, at,
                        floating=live_idle, physical_floating=physical_flt,
                        is_bypass=False, check_rolling_budget=False,
                        default_ep_cutoff=row.get("created_at"),
                        anchored=anchored_live,
                    )
                    allowed_flt_keys = auth_flt_from_sigs | set(auth_extra["flt"])
                    auth_retry_counts = {**auth_extra["retry_counts"], **auth_retry_counts}
                else:
                    allowed_flt_keys = auth_flt_from_sigs
                auth_live_flt = {k: live_idle[k] for k in live_idle if k in allowed_flt_keys}
            if not usable(self.snap, group, context["required"]):
                grp = self.snap["groups"].get(group, {})
                hints = [at + self.a["poll_seconds"]]
                if grp.get("blocked_until") and grp["blocked_until"] > at:
                    hints.append(grp["blocked_until"])
                for w in grp.get("windows", {}).values():
                    if not w.get("disabled") and (w.get("remaining") or 0) <= 0 and w.get("reset") and w["reset"] > at:
                        hints.append(w["reset"])
                context["wait_reason"] = "quota_blocked"
                context.pop("wait_until", None)
                self.db.execute(
                    "UPDATE actions SET due_at=%s,outcome=%s,context=%s WHERE id=%s",
                    (min(hints), None, Jsonb(context), row["id"]),
                )
                continue
            configured_model = self.targets[group]
            prior_model = (self.a.get("wake_models") or {}).get(group)
            cat_hash = str((self.snap or {}).get("catalog_hash") or "")
            plan_tag = str(self.a.get("plan_tag") or (self.snap or {}).get("plan") or "")
            selection = resolve_wake_model(
                self.a["provider"], configured_model, self.snap.get("models") or [],
                group, self.snap["groups"].get(group), prior=prior_model,
                now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag,
            )
            if selection is None:
                context["wait_reason"] = "waiting_model"
                context.pop("wait_until", None)
                self.db.execute(
                    "UPDATE actions SET due_at=%s,outcome=%s,context=%s WHERE id=%s",
                    (at + self.a["poll_seconds"], "waiting_model", Jsonb(context), row["id"]),
                )
                continue
            wake_prompt = load_wake_prompt(self.db)
            pcfg = probes.pool_probe_config(self.a.get("probe_configs"), group)
            use_probe = False
            probe_rounds = None
            probe_save_history = True
            probe_day = ""
            if pcfg["frequency"] != "none" and pcfg["template"] != "minimal":
                try:
                    st = load_settings(self.db)
                    # Always evaluate scheduled probe cadence in server timezone, never UI display timezone.
                    zone = _resolve_zone()
                    probe_day = datetime.fromtimestamp(float(at), tz=_dt_tz.utc).astimezone(zone).date().isoformat()
                    last_at, wakes_since, daily_cnt = get_pool_probe_state(
                        self.a, group, pcfg["template"], daily_date=probe_day,
                    )
                    daily_limit = int(st.get("probe_daily_limit", 20))
                    if daily_limit > 0 and daily_cnt >= daily_limit:
                        logging.info("Scheduled probe skipped for %s/%s: daily limit %d reached", self.name, group, daily_limit)
                    elif probes.should_run_probe(pcfg, last_at, wakes_since, at, zone):
                        probe_rounds = probes.build_probe_rounds(pcfg["template"], custom_prompt=pcfg["custom_prompt"])
                        use_probe = True
                        probe_save_history = (
                            bool(pcfg["save_history"]) if pcfg["save_history"] is not None
                            else bool(st.get("save_fingerprint_history", True))
                        )
                except Exception as err:
                    logging.warning("Scheduled probe check skipped for %s/%s: %s", self.name, group, redact_secrets(err))
            actual_prompt = probe_rounds[0]["prompt"] if use_probe else wake_prompt
            # Avoid embedding multi-kilobyte probe prompts (e.g. 34 KB ledger) in actions.context.
            stored_prompt = f"[probe:{pcfg['template']}]" if use_probe else actual_prompt
            context = dict(context)
            context.pop("wait_reason", None)
            context.pop("wait_until", None)
            context.update(selection, prompt=stored_prompt, before_at=obs_before, before=self.snap["groups"][group]["windows"])
            if use_probe:
                context["probe_template"] = pcfg["template"]
            prev_flt_ctx = dict(context.get("floating_windows") or {})
            prev_att_ctx = dict(context.get("floating_attempts") or {})
            prev_scalar_ctx = int(context.get("floating_attempt") or 1)
            # Keep pre-mode physical_flt, policy-allowed live_idle, and authorized
            # auth_live_flt distinct; automatic permission-backed wakes with any physical_flt still record
            # floating_windows and obey the 1800s rolling budget cap.
            floating = dict(auth_live_flt) if auth_live_flt else (
                dict(live_idle) if (not is_bypass and live_idle) else (
                    dict(physical_flt) if (not is_bypass and physical_flt and "permission" in (context.get("signals") or ())) else {}
                )
            )
            if floating:
                context["floating_windows"] = floating
                live_att_map = {}
                for fk in floating:
                    if fk in auth_retry_counts:
                        live_att_map[fk] = auth_retry_counts[fk] + 1
                    elif isinstance(prev_att_ctx.get(fk), int) and not isinstance(prev_att_ctx.get(fk), bool) and prev_att_ctx[fk] > 0:
                        live_att_map[fk] = prev_att_ctx[fk]
                    elif fk in prev_flt_ctx and not prev_att_ctx:
                        live_att_map[fk] = prev_scalar_ctx
                    else:
                        live_att_map[fk] = 1
                context["floating_attempts"] = live_att_map
                context["floating_attempt"] = max(live_att_map.values())
                if not is_bypass:
                    # Re-verify rolling 30-minute automatic floating wake cap immediately before dispatch.
                    rolling_ts = self._rolling_floating_wakes(group, at)
                    if len(rolling_ts) >= ROLLING_FLOATING_WAKE_LIMIT:
                        defer_due = max(
                            at + 1,
                            rolling_ts[ROLLING_FLOATING_WAKE_LIMIT - 1] + ROLLING_FLOATING_WAKE_WINDOW_SECONDS + 1,
                        )
                        context["wait_reason"] = "budget_limit"
                        context["wait_until"] = int(defer_due)
                        self.db.execute(
                            "UPDATE actions SET due_at=%s,outcome=%s,context=%s WHERE id=%s",
                            (defer_due, None, Jsonb(context), row["id"]),
                        )
                        continue
            else:
                context.pop("floating_windows", None)
                context.pop("floating_attempts", None)
                context.pop("floating_attempt", None)
                context.pop("retry_after", None)
            logical_resets_live = {
                **_pending_advance_old_resets(self.snap, group),
                **(context.get("logical_resets") if isinstance(context.get("logical_resets"), dict) else {}),
            }
            covered_wins = _build_covered_windows(
                context["before"], context.get("signals"), {**physical_flt, **floating}, context["before_at"],
                logical_resets=logical_resets_live or None,
            )
            if covered_wins:
                context["covered_windows"] = covered_wins
            cov_map = _pending_advance_map(self.snap, group)
            if cov_map:
                context["covered_pending"] = cov_map
            # This autocommit boundary precedes ANY native write. A crash leaves
            # 'dispatching', which can only be observed, never re-sent.
            self.db.execute("""UPDATE actions SET state='dispatching',attempts=attempts+1,attempted_at=%s,
                            due_at=%s,context=%s,outcome=NULL WHERE id=%s""", (at, at, Jsonb(context), row["id"]))
            try:
                outcome = _invoke_wake(self.client, selection, actual_prompt, minimal=not use_probe)
            except (LoginRequired, AccountUnavailable):
                self.db.execute("UPDATE actions SET state='done',outcome='failed' WHERE id=%s", (row["id"],))
                raise
            except AmbiguousSend:
                outcome = "uncertain"
            except (ProviderError, OSError) as error:
                outcome = "invalid_model" if "invalid model" in str(error).lower() else "failed"
            if outcome == "invalid_model":
                rejected_model = selection["model"]
                _reject_wake_model(self.db, self.a, group, rejected_model, at, catalog_hash=cat_hash, plan_tag=plan_tag)
                if not configured_model:
                    fallback = resolve_wake_model(
                        self.a["provider"], "", self.snap.get("models") or [],
                        group, self.snap["groups"].get(group),
                        prior=(self.a.get("wake_models") or {}).get(group),
                        now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag,
                    )
                    if fallback and fallback["model"] != rejected_model:
                        selection = fallback
                        context.update(selection, fallback_from=rejected_model)
                        self.db.execute(
                            """UPDATE actions SET state='dispatching',attempts=attempts+1,attempted_at=%s,
                               due_at=%s,context=%s,outcome=NULL WHERE id=%s""",
                            (at, at, Jsonb(context), row["id"]),
                        )
                        try:
                            outcome = _invoke_wake(self.client, selection, actual_prompt, minimal=not use_probe)
                        except (LoginRequired, AccountUnavailable):
                            self.db.execute("UPDATE actions SET state='done',outcome='failed' WHERE id=%s", (row["id"],))
                            raise
                        except AmbiguousSend:
                            outcome = "uncertain"
                        except (ProviderError, OSError) as error:
                            outcome = "invalid_model" if "invalid model" in str(error).lower() else "failed"
                        if outcome == "invalid_model":
                            _reject_wake_model(self.db, self.a, group, selection["model"], at, catalog_hash=cat_hash, plan_tag=plan_tag)
            first_wake_result = None
            if outcome == "sent":
                first_wake_result = getattr(self.client, "last_wake_result", None)
                _remember_wake_model(self.db, self.a, group, selection, at, source="wake")
                if use_probe and probe_rounds:
                    try:
                        update_pool_probe_state(
                            self.db, self.a, group, pcfg["template"],
                            sent_at=at, reset_wakes=True,
                            daily_date=probe_day or datetime.fromtimestamp(float(at), tz=_dt_tz.utc).astimezone(_resolve_zone()).date().isoformat(),
                            inc_daily=True,
                        )
                    except Exception as err:
                        logging.warning("Failed to update probe_state for %s/%s: %s", self.name, group, redact_secrets(err))
                    try:
                        first_meta = getattr(self.client, "last_wake_result", None) or {}
                        collected = [{
                            **probe_rounds[0],
                            "reply": str(first_meta.get("reply") or ""),
                            "elapsed_ms": int(first_meta.get("elapsed_ms") or 0),
                        }]
                        extra_err = ""
                        for r_idx, extra in enumerate(probe_rounds[1:], start=2):
                            try:
                                extra_out = _invoke_wake(self.client, selection, extra["prompt"], minimal=False)
                            except (ProviderError, OSError, AmbiguousSend) as err:
                                extra_err = f"第 {r_idx} 轮请求中断：{redact_secrets(err)}"
                                break
                            if extra_out != "sent":
                                extra_err = f"第 {r_idx} 轮请求未完成（{extra_out}）"
                                break
                            em = getattr(self.client, "last_wake_result", None) or {}
                            collected.append({
                                **extra,
                                "reply": str(em.get("reply") or ""),
                                "elapsed_ms": int(em.get("elapsed_ms") or 0),
                            })
                        _evaluate_and_record_probe(
                            self.db,
                            account=self.name,
                            provider=self.a["provider"],
                            pool=group,
                            template=pcfg["template"],
                            model=selection["model"],
                            effort=selection.get("effort") or "",
                            trigger="scheduled",
                            rounds_data=collected,
                            custom_keyword=pcfg["custom_keyword"],
                            save_history=probe_save_history,
                            at=max(at, self.clock()),
                            expected_rounds=len(probe_rounds),
                            warning=extra_err,
                        )
                    except Exception as err:
                        logging.warning("Scheduled probe record failed for %s/%s: %s", self.name, group, redact_secrets(err))
                elif (pcfg["frequency"] != "none" and pcfg["template"] != "minimal") or (
                    isinstance((self.a.get("probe_state") or {}).get("pools"), dict)
                    and group in self.a["probe_state"]["pools"]
                ):
                    try:
                        update_pool_probe_state(self.db, self.a, group, inc_wakes=True)
                    except Exception as err:
                        logging.warning("Failed to increment probe wake counter for %s/%s: %s", self.name, group, redact_secrets(err))
            _mark_action_observe(self.db, row["id"], outcome, first_wake_result)
            if outcome in ("sent", "uncertain") and cov_map:
                self._covered_pending = {group: cov_map}
            try:
                self.read("after_wake")
            finally:
                self._covered_pending = None
            break

    def _effective_poll_seconds(self, at, plan=None):
        base = int(self.a["poll_seconds"])
        fast = _account_fast_poll(self.a)
        if fast >= base or self.a["provider"] != "codex" or not self.a["redeem"] or not self.a.get("smart_redeem"):
            return base
        snap = self.snap or {}
        if plan is None:
            plan = plan_codex_redemptions(snap, at, lead_seconds=self.a["lead_seconds"], smart=True)
        first = next(iter(plan.values()), None)
        if not first or first["due_at"] <= at or snap.get("card_count") == 0 or snap.get("allowed") is not True:
            return base
        group = snap["groups"].get(_codex_group_key(snap)) or {}
        pair = _smart_windows(snap)
        if not pair or group.get("blocked"):
            return base
        short, week = pair
        q5, qw = short["remaining"], week["remaining"]
        if min(q5, qw) <= 0:
            return base
        # A first low observation merits one short follow-up. An unchanged pair exits fast polling.
        short_falling, week_falling = self.depleting if self.depleting is not None else (True, True)
        r5, rw = short.get("reset"), week.get("reset")
        weekly_imminent = (week_falling and type(rw) is int and rw >= first["due_at"]
                           and qw <= (0.15 if self.depleting is None else 0.30))
        short_imminent = short_falling and q5 <= 0.20 and type(r5) is int and r5 >= first["expires"]
        return fast if weekly_imminent or short_imminent else base

    def schedule(self, *, check_only=False):
        at = self.clock()
        plan = {}
        if not check_only and self.a["provider"] == "codex" and self.a["redeem"] and self.a.get("smart_redeem"):
            plan = plan_codex_redemptions(self.snap, at, lead_seconds=self.a["lead_seconds"], smart=True)
        deadlines = [at + (int(self.a["poll_seconds"]) if check_only else self._effective_poll_seconds(at, plan))]
        if not check_only and self.a["provider"] == "claude" and self.a["redeem"]:
            deadlines.extend(item["due_at"] for item in self._claude_plan(self.snap, at).values() if item["due_at"] > at)
        if type(self.probe_due) is int and (not check_only or self.probe_due > at):
            deadlines.append(self.probe_due)
        if not check_only and self.split_brain:
            deadlines.append(at + _account_fast_poll(self.a))
        first = next(iter(plan.values()), {})
        if not check_only and "check_at" in first:
            deadlines.append(first["check_at"])
        card_group = _codex_group_key(self.snap)
        monitored_groups = set()
        for gname, group in self.snap["groups"].items():
            track_wake = self.a["wake"] and gname in self.targets
            track_smart = (bool(plan) and self.snap.get("card_count") != 0 and gname == card_group
                           and not group.get("spend_blocked"))
            track_redeem = (self.a["redeem"] and self.a["provider"] == "codex"
                            and self.snap.get("card_count") != 0 and gname == card_group
                            and not group.get("spend_blocked"))
            if track_wake or track_smart or track_redeem:
                monitored_groups.add(gname)
            if not (track_wake or track_smart):
                continue
            if group.get("blocked_until") and group["blocked_until"] > at:
                deadlines.append(group["blocked_until"])
            for slot, window in group["windows"].items():
                if window.get("disabled") or (not track_wake and (slot not in ("primary", "secondary")
                        or window.get("unit") != "fraction" or window.get("remaining") != 0)):
                    continue
                reset = window["reset"]
                if reset and reset > at:
                    deadlines.append(reset)
                elif not check_only and reset and at - reset <= 180:
                    deadlines.append(at + 15)
        # Schedule bounded pre-expiry recheck for active unexpired pending_advance entries
        # only on actually monitored groups (wake targets or active redeem pool).
        pending_adv_due = None
        snap_obs = (self.snap or {}).get("window_obs")
        snap_groups = (self.snap or {}).get("groups") or {}
        if isinstance(snap_obs, dict):
            for gname, g_obs in snap_obs.items():
                if gname not in snap_groups or gname not in monitored_groups or not isinstance(g_obs, dict):
                    continue
                pa_map = g_obs.get("pending_advance")
                if not isinstance(pa_map, dict):
                    continue
                for info in pa_map.values():
                    if not isinstance(info, dict) or info.get("covered"):
                        continue
                    if info.get("origin_kind") in ("card_reset", "plan_change", "unverified_reset"):
                        continue
                    old_rst = info.get("old_reset")
                    since = info.get("since")
                    if (isinstance(old_rst, int) and not isinstance(old_rst, bool)
                            and isinstance(since, int) and not isinstance(since, bool)
                            and old_rst > at + 1 and since > 0
                            and since + PENDING_ADVANCE_MIN_CONFIRM_SECONDS < old_rst):
                        min_conf = since + PENDING_ADVANCE_MIN_CONFIRM_SECONDS
                        target_t = min_conf + 1 if min_conf + 1 < old_rst else min_conf
                        pref_cap = old_rst - 10 if old_rst - 10 >= min_conf else old_rst - 1
                        recheck_at = max(at + 1, min(pref_cap, target_t))
                        if recheck_at < old_rst:
                            deadlines.append(recheck_at)
                            pending_adv_due = recheck_at if pending_adv_due is None else min(pending_adv_due, recheck_at)
        pending = one(self.db, """SELECT MIN(due_at) AS due FROM actions WHERE account=%s AND generation=%s
                      AND state IN ('pending','dispatching','observe','verify')
                      AND ((kind='redeem' AND (%s OR (state='dispatching' AND outcome='uncertain') OR state='verify'))
                           OR (kind='wake' AND (%s OR state<>'pending')))""",
                      (self.name, self.gen, self.a["redeem"], self.a["wake"]))
        if pending["due"] is not None:
            deadlines.append(pending["due"])
        if (
            not self.a.get("enabled")
            or self.a.get("trashed_at") is not None
            or self.a.get("status") in ("unavailable", "needs_login", "identity_mismatch")
        ):
            self.db.execute("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s", (STOPPED_DUE_AT, self.name))
            return
        if check_only:
            # Avoid turning a read-only check into an immediate 1s follow-up poll, while preserving
            # any already-scheduled (or expiring) pending redemption, pending_advance confirmation, and concurrent due_at tightening.
            floor_delay = min(max(1, int(self.a["poll_seconds"])), 60)
            next_due = max(at + floor_delay, min(deadlines))
            if pending_adv_due is not None:
                next_due = max(at + 1, min(next_due, pending_adv_due))
            if self.a["redeem"] and pending["due"] is not None and pending["due"] < at + floor_delay:
                urgent = one(
                    self.db,
                    """SELECT MIN(due_at) AS due, MIN(expires) AS exp FROM actions
                       WHERE account=%s AND generation=%s AND kind='redeem' AND state='pending'
                         AND (expires IS NULL OR expires>%s)""",
                    (self.name, self.gen, at),
                ) or {}
                u_due = urgent.get("due")
                if u_due is not None:
                    u_exp = urgent.get("exp")
                    if u_due > at:
                        cap = u_due
                    elif isinstance(u_exp, int):
                        cap = min(at + floor_delay, max(at + 1, u_exp - 10))
                    else:
                        cap = at + floor_delay
                    next_due = max(at + 1, min(next_due, cap))
            if self.a["redeem"] and self.snap:
                if self.a["provider"] == "codex":
                    ro_plan = plan_codex_redemptions(
                        self.snap, at, lead_seconds=self.a["lead_seconds"], smart=bool(self.a.get("smart_redeem")),
                    )
                elif self.a["provider"] == "claude":
                    ro_plan = self._claude_plan(self.snap, at)
                else:
                    ro_plan = {}
                for item in ro_plan.values():
                    exp = item.get("expires")
                    if isinstance(exp, int) and exp <= at:
                        continue
                    due = item.get("due_at")
                    if not isinstance(due, int):
                        continue
                    if due > at:
                        cap = due
                    elif isinstance(exp, int):
                        cap = min(at + floor_delay, max(at + 1, exp - 10))
                    else:
                        cap = at + floor_delay
                    if isinstance(exp, int):
                        cap = min(cap, max(at + 1, exp - 1))
                    next_due = max(at + 1, min(next_due, cap))
            claim = self.a.get("claim_due")
            if claim is None:
                self.db.execute("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s", (next_due, self.name))
            else:
                self.db.execute(
                    """UPDATE accounts SET check_only=FALSE,
                       due_at=CASE WHEN due_at=0 THEN %s
                                   WHEN due_at IS DISTINCT FROM %s::bigint THEN LEAST(due_at, %s)
                                   ELSE %s END
                       WHERE name=%s""",
                    (at + 1, claim, next_due, next_due, self.name),
                )
            return
        next_due = max(at + 1, min(deadlines))
        # Another runner can tighten a claimed account's deadline between observation
        # and scheduling. Replace only our own claim placeholder.
        claim = self.a.get("claim_due", self.a.get("due_at"))
        self.db.execute("""UPDATE accounts SET due_at=CASE WHEN due_at=0 THEN %s
                        WHEN due_at IS DISTINCT FROM COALESCE(%s::bigint,due_at) THEN LEAST(due_at,%s)
                        ELSE %s END WHERE name=%s""", (at+1, claim, next_due, next_due, self.name))


def failure(db, account, exc, at, *, max_failures=None):
    msg = redact_secrets(str(exc)) if isinstance(exc, ProviderError) else type(exc).__name__
    prev_status = account.get("status")
    prev_failures = int(account.get("failures") or 0)
    limit = DEFAULT_MAX_RETRY_FAILURES if max_failures is None else int(max_failures)
    with _tx(db):
        if isinstance(exc, AccountUnavailable):
            status = "unavailable"
            retry_at = STOPPED_DUE_AT
            closed_f = db.execute(
                """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'account_unavailable')
                   WHERE account=%s AND state IN ('pending','dispatching','observe','verify')
                   RETURNING id, account, generation, kind, target, attempts, context""",
                (account["name"],),
            ).fetchall()
            release_unattempted_window_resets(db, closed_f)
        elif isinstance(exc, (LoginRequired, IdentityChanged)):
            status = "needs_login" if isinstance(exc, LoginRequired) else "identity_mismatch"
            retry_at = STOPPED_DUE_AT
            closed_f = db.execute(
                """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'auth_required')
                   WHERE account=%s AND kind='wake' AND state='pending'
                   RETURNING id, account, generation, kind, target, attempts, context""",
                (account["name"],),
            ).fetchall()
            release_unattempted_window_resets(db, closed_f)
        elif limit > 0 and prev_failures + 1 >= limit:
            status = "unavailable"
            retry_at = STOPPED_DUE_AT
            if "[circuit_breaker]" not in msg:
                msg = f"{msg} [circuit_breaker]"
            closed_f = db.execute(
                """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'account_unavailable')
                   WHERE account=%s AND state IN ('pending','dispatching','observe','verify')
                   RETURNING id, account, generation, kind, target, attempts, context""",
                (account["name"],),
            ).fetchall()
            release_unattempted_window_resets(db, closed_f)
        else:
            delay = min(300, 5 * 2 ** min(prev_failures, 6))
            delay = max(delay, int(getattr(exc, "retry_after", 0) or 0))
            status = "retry"
            # A transient read failure near a card deadline should still get a useful
            # retry while the card is valid.
            expiry = one(db, """SELECT MIN(expires) AS expiry FROM actions WHERE account=%s AND generation=%s
                         AND kind='redeem' AND state IN ('pending','dispatching') AND expires>%s""",
                         (account["name"], account["generation"], at))["expiry"]
            retry_at = _before_expiry(at, expiry, delay)
        # Final persistence boundary: scrub again so appended markers or subclass __str__ never leak secrets.
        msg = redact_secrets(msg)
        halted = status in ("unavailable", "needs_login", "identity_mismatch") or not account.get("enabled", True)
        if halted:
            db.execute("""UPDATE accounts SET status=%s,error=%s,failures=failures+1,check_only=FALSE,
                       due_at=%s WHERE name=%s""", (status, msg, STOPPED_DUE_AT, account["name"]))
        else:
            db.execute("""UPDATE accounts SET status=%s,error=%s,failures=failures+1,check_only=FALSE,
                       due_at=CASE WHEN due_at=0 THEN 0 ELSE %s END WHERE name=%s""",
                       (status, msg, retry_at, account["name"]))
    if status in ("needs_login", "unavailable") and prev_status != status:
        try:
            from .alerts import notify_account_status_change
            notify_account_status_change(db, account, prev_status=prev_status, new_status=status, error_text=msg, now_ts=at)
        except Exception as err:
            logging.warning("Account status alert hook failed for %s: %s", account.get("name"), type(err).__name__)


def _awaiting_login(account, generation):
    return (not generation or generation == "pending"
            or (account.get("status") == "awaiting_login" and account.get("generation") == generation
                and not account.get("identity") and account.get("last_snapshot") is None))


def _client_session(client):
    sess = getattr(type(client), "session", None)
    return client.session() if callable(sess) else nullcontext()


def run_account(db, a, *, reconcile=True):
    """Run one account cycle. Callers holding lock(db, name) must pass reconcile=False and reconcile after unlocking."""
    profile = Profile(a["name"])
    check_only = bool(a.get("check_only"))
    cycle = None
    reconcile_req = None
    try:
        with exclusive(profile):
            gen = profile.generation()
            if _awaiting_login(a, gen):
                if not a.get("enabled") or a.get("trashed_at") is not None:
                    db.execute("UPDATE accounts SET status='awaiting_login',check_only=FALSE,due_at=%s WHERE name=%s", (STOPPED_DUE_AT, a["name"]))
                else:
                    db.execute("""UPDATE accounts SET status='awaiting_login',check_only=FALSE,
                               due_at=CASE WHEN due_at=0 THEN 0 ELSE %s END WHERE name=%s""", (now()+3600, a["name"]))
                return None
            book = one(db, "SELECT * FROM price_catalogs WHERE runner=%s", (a["runner"],))
            client = PROVIDERS[a["provider"]](profile)
            with _client_session(client):
                cycle = Cycle(db, a, gen, client, book=book)
                cycle.read("manual_check" if check_only else "poll")
                if not check_only:
                    cycle.redeem_one()
                    cycle.wake_one()
                cycle.schedule(check_only=check_only)
        if is_pending_account_id(a["name"], a["provider"]):
            reconcile_req = (a["name"], None, "")
    except Busy:
        db.execute("UPDATE accounts SET due_at=%s WHERE name=%s AND due_at<>0", (now() + 15, a["name"]))
    except UniqueViolation as error:
        if is_pending_account_id(a["name"], a["provider"]) and cycle and cycle.last_read_identity:
            reconcile_req = (a["name"], cycle.last_read_identity, cycle.last_read_email)
        elif error.diag.constraint_name != "codex_account_identity":
            raise
        else:
            failure(db, a, IdentityChanged("This Codex user and workspace already has an account binding"), now())
    except (ProviderError, OSError, ValueError, KeyError, TypeError) as error:
        if check_only and a.get("status") in ("unavailable", "needs_login", "identity_mismatch") and not isinstance(
            error, (AccountUnavailable, LoginRequired, IdentityChanged)
        ):
            msg = redact_secrets(str(error)) if isinstance(error, ProviderError) else type(error).__name__
            prev_err = redact_secrets(str(a.get("error") or "").strip())
            suffix = f"最近检查失败: {msg}"
            combined = prev_err if (prev_err and suffix in prev_err) else (f"{prev_err} | {suffix}" if prev_err else suffix)
            db.execute(
                "UPDATE accounts SET error=%s, check_only=FALSE, due_at=%s WHERE name=%s",
                (redact_secrets(combined)[:400], STOPPED_DUE_AT, a["name"]),
            )
            return None
        max_fail = load_settings(db).get("max_retry_failures", DEFAULT_MAX_RETRY_FAILURES)
        failure(db, a, error, now(), max_failures=max_fail)
    if reconcile and reconcile_req is not None:
        r_name, r_ident, r_email = reconcile_req
        reconcile_account_identity_key(db, r_name, explicit_identity=r_ident, explicit_email=r_email)
    return reconcile_req


def _detect_client_versions():
    import subprocess
    versions = {}
    for binary in ("codex", "agy", "claude"):
        try:
            versions[binary] = detect_binary_version(binary)
        except (OSError, subprocess.SubprocessError, ProviderError, UnicodeError):
            versions[binary] = "unavailable"
    return versions


def wake_now(db, name, group_filter=None, *, clock=now):
    with lock(db, name, wait=True):
        a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
        if a is None:
            raise ValueError("Unknown account")
        if a.get("trashed_at") is not None:
            raise ValueError("回收站中的账号无法执行唤醒，请先从回收站恢复")
        if a["runner"] != RUNNER:
            raise ValueError("Trigger wake on the bound runner: " + a["runner"])
        profile = Profile(a["name"])
        with exclusive(profile):
            gen = profile.generation()
            if _awaiting_login(a, gen):
                raise ValueError("Account has not completed authorization yet")
            prev_row = one(db, "SELECT data FROM snapshots WHERE id=%s", (a["last_snapshot"],)) if a["last_snapshot"] else None
            prev_groups = (prev_row["data"].get("groups") or {}) if prev_row and isinstance(prev_row.get("data"), dict) else {}
            book = one(db, "SELECT * FROM price_catalogs WHERE runner=%s", (a["runner"],))
            client = PROVIDERS[a["provider"]](profile)
            with _client_session(client):
                cycle = Cycle(db, dict(a), gen, client, clock=clock, book=book)
                cycle.read("manual_wake_check")
                cycle.refresh_pending_catalog()
                groups_map = cycle.snap["groups"]
                if group_filter:
                    if group_filter not in groups_map:
                        raise ValueError(f"Unknown quota group '{group_filter}'. Available: {', '.join(groups_map)}")
                    chosen_groups = [group_filter]
                else:
                    chosen_groups = [g for g in cycle.targets if g in groups_map]
                    if not chosen_groups and a["targets"] is None:
                        chosen_groups = list(groups_map)
                results = []
                for group in chosen_groups:
                    before_win = dict(cycle.snap["groups"][group]["windows"])
                    old_win = (prev_groups.get(group) or {}).get("windows") or {}
                    required = sorted(
                        {k for k, w in old_win.items() if not w.get("disabled")}
                        | {k for k, w in before_win.items() if not w.get("disabled")}
                    )
                    if not usable(cycle.snap, group, required):
                        results.append({
                            "group": group,
                            "status": "blocked",
                            "reason": "quota_window_exhausted_or_blocked",
                            "before": before_win,
                        })
                        continue
                    configured_model = (cycle.targets or {}).get(group, "")
                    prior_model = (cycle.a.get("wake_models") or {}).get(group)
                    cat_hash = str((cycle.snap or {}).get("catalog_hash") or "")
                    plan_tag = str(cycle.a.get("plan_tag") or (cycle.snap or {}).get("plan") or "")
                    selection = resolve_wake_model(
                        a["provider"], configured_model, cycle.snap.get("models") or [],
                        group, cycle.snap["groups"].get(group), prior=prior_model,
                        now_ts=clock(), catalog_hash=cat_hash, plan_tag=plan_tag,
                    )
                    if selection is None:
                        results.append({
                            "group": group,
                            "status": "waiting_model",
                            "reason": "catalog_or_price_unavailable",
                            "before": before_win,
                        })
                        continue
                    at = clock()
                    existing_pending = one(
                        db,
                        """SELECT id,context FROM actions WHERE account=%s AND generation=%s
                           AND kind='wake' AND target=%s AND state='pending' ORDER BY id LIMIT 1""",
                        (a["name"], gen, group),
                    )
                    merged_signals = sorted({"manual", *((existing_pending["context"].get("signals") or []) if existing_pending else [])})
                    merged_required = sorted(set(required) | set((existing_pending["context"].get("required") or []) if existing_pending else []))
                    wake_prompt = load_wake_prompt(db)
                    obs_before = snapshot_observed_at(cycle.snap, cycle.a["last_seen"])
                    ctx = {
                        **(existing_pending["context"] if existing_pending else {}),
                        **selection,
                        "signals": merged_signals,
                        "required": merged_required,
                        "prompt": wake_prompt,
                        "before": before_win,
                        "before_at": obs_before,
                    }
                    floating = unstarted_deadlines(a["provider"], before_win, ctx["before_at"])
                    if floating:
                        ctx["floating_windows"] = floating
                    covered_wins = _build_covered_windows(before_win, merged_signals, floating, ctx["before_at"])
                    if covered_wins:
                        ctx["covered_windows"] = covered_wins
                    cov_map = _pending_advance_map(cycle.snap, group)
                    if cov_map:
                        ctx["covered_pending"] = cov_map
                    if existing_pending:
                        action_id = existing_pending["id"]
                        db.execute(
                            """UPDATE actions SET state='dispatching',attempts=attempts+1,attempted_at=%s,
                               due_at=%s,context=%s,outcome=NULL WHERE id=%s""",
                            (at, at, Jsonb(ctx), action_id),
                        )
                    else:
                        req_id = uuid.uuid4()
                        row = one(
                            db,
                            """INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
                               due_at,created_at,attempts,attempted_at,context)
                               VALUES(%s,%s,'wake',%s,%s,%s,'dispatching',%s,%s,1,%s,%s) RETURNING id""",
                            (a["name"], gen, group, f"manual:{req_id}", req_id, at, at, at, Jsonb(ctx)),
                        )
                        action_id = row["id"]
                    try:
                        outcome = _invoke_wake(client, selection, wake_prompt, minimal=True)
                    except (LoginRequired, AccountUnavailable):
                        db.execute("UPDATE actions SET state='done',outcome='failed' WHERE id=%s", (action_id,))
                        raise
                    except AmbiguousSend:
                        outcome = "uncertain"
                    except (ProviderError, OSError) as error:
                        outcome = "invalid_model" if "invalid model" in str(error).lower() else "failed"
                    if outcome == "invalid_model":
                        rejected_model = selection["model"]
                        _reject_wake_model(db, cycle.a, group, rejected_model, at, catalog_hash=cat_hash, plan_tag=plan_tag)
                        if not configured_model:
                            fallback = resolve_wake_model(
                                a["provider"], "", cycle.snap.get("models") or [],
                                group, cycle.snap["groups"].get(group),
                                prior=(cycle.a.get("wake_models") or {}).get(group),
                                now_ts=at, catalog_hash=cat_hash, plan_tag=plan_tag,
                            )
                            if fallback and fallback["model"] != rejected_model:
                                selection = fallback
                                ctx.update(selection, fallback_from=rejected_model)
                                db.execute(
                                    """UPDATE actions SET state='dispatching',attempts=attempts+1,attempted_at=%s,
                                       due_at=%s,context=%s,outcome=NULL WHERE id=%s""",
                                    (at, at, Jsonb(ctx), action_id),
                                )
                                try:
                                    outcome = _invoke_wake(client, selection, wake_prompt, minimal=True)
                                except (LoginRequired, AccountUnavailable):
                                    db.execute("UPDATE actions SET state='done',outcome='failed' WHERE id=%s", (action_id,))
                                    raise
                                except AmbiguousSend:
                                    outcome = "uncertain"
                                except (ProviderError, OSError) as error:
                                    outcome = "invalid_model" if "invalid model" in str(error).lower() else "failed"
                                if outcome == "invalid_model":
                                    _reject_wake_model(db, cycle.a, group, selection["model"], at, catalog_hash=cat_hash, plan_tag=plan_tag)
                    if outcome == "sent":
                        _remember_wake_model(db, cycle.a, group, selection, at, source="wake")
                    _mark_action_observe(db, action_id, outcome, getattr(client, "last_wake_result", None))
                    if outcome in ("sent", "uncertain") and cov_map:
                        cycle._covered_pending = {group: cov_map}
                    try:
                        cycle.read("after_wake")
                    finally:
                        cycle._covered_pending = None
                    updated_action = one(db, "SELECT state,outcome,evidence FROM actions WHERE id=%s", (action_id,))
                    after_win = cycle.snap["groups"].get(group, {}).get("windows", {})
                    results.append({
                        "group": group,
                        "action_id": action_id,
                        "model": selection["model"],
                        "effort": selection["effort"],
                        "service_tier": selection["service_tier"],
                        "prompt": wake_prompt,
                        "api_price": selection.get("api_price"),
                        "state": updated_action["state"],
                        "outcome": updated_action["outcome"],
                        "before": before_win,
                        "after": after_win,
                        "evidence": updated_action["evidence"],
                    })
                cycle.schedule()
                disp = format_account_display(cycle.a, cycle.snap)
                acct_name, acct_provider = a["name"], a["provider"]
    final_id = reconcile_account_identity_key(db, acct_name)
    return {
        "account": final_id,
        "display_name": disp,
        "provider": acct_provider,
        "results": results,
    }


def redeem_now(db, name, card_id=None, *, clock=now):
    """Manually redeem a Codex reset card immediately, actively refresh balance, and lock new window timers."""
    with ExitStack() as acct_lock:
        acct_lock.enter_context(lock(db, name, wait=True))
        a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
        if a is None:
            raise ValueError("Unknown account")
        if a.get("trashed_at") is not None:
            raise ValueError("回收站中的账号无法兑换重置卡，请先从回收站恢复")
        if a["provider"] == "claude":
            res = _claim_claude_now(db, a, card_id, clock)
            acct_lock.close()
            res["account"] = reconcile_account_identity_key(db, res["account"])
            return res
        if a["provider"] != "codex":
            raise ValueError("Reset cards are only supported on Codex and Claude accounts")
        if a["runner"] != RUNNER:
            raise ValueError("Trigger card redemption on the bound runner: " + a["runner"])
        profile = Profile(a["name"])
        with exclusive(profile):
            gen = profile.generation()
            if _awaiting_login(a, gen):
                raise ValueError("Account has not completed authorization yet")
            book = one(db, "SELECT * FROM price_catalogs WHERE runner=%s", (a["runner"],))
            client = PROVIDERS[a["provider"]](profile)
            with _client_session(client):
                cycle = Cycle(db, dict(a), gen, client, clock=clock, book=book)
                cycle.read("manual_redeem_check")
                cycle.refresh_pending_catalog()

                at = clock()
                cards = [c for c in (cycle.snap.get("cards") or []) if isinstance(c, dict) and c.get("id")]
                if card_id:
                    card = next((c for c in cards if c["id"] == card_id), None)
                    if card is None:
                        raise ValueError(f"Reset card '{card_id}' not found on this account")
                    if card.get("status") == "redeemed":
                        raise ValueError(f"Reset card '{card_id}' has already been redeemed")
                    if card.get("status") != "available" or card.get("type") != "codexRateLimits":
                        raise ValueError(f"Reset card '{card_id}' is not redeemable ({card.get('status')})")
                    if card.get("expires") and card["expires"] <= at:
                        raise ValueError(f"Reset card '{card_id}' has already expired")
                else:
                    avail = sorted(
                        (
                            c for c in cards
                            if c.get("status") == "available"
                            and c.get("type") == "codexRateLimits"
                            and (not c.get("expires") or c["expires"] > at)
                        ),
                        key=lambda c: (c.get("expires") is None, c.get("expires") or 0, c["id"]),
                    )
                    if not avail:
                        raise ValueError("No available Codex reset cards on this account")
                    card = avail[0]
                    card_id = card["id"]

                gkey = _codex_group_key(cycle.snap)
                before_win = dict(cycle.snap["groups"].get(gkey, {}).get("windows", {}))
                before_cards = cycle.snap.get("card_count")
                eligibility = _redemption_eligibility(cycle.snap)
                existing = one(
                    db,
                    """SELECT * FROM actions WHERE account=%s AND generation=%s
                       AND kind='redeem' AND event_key=%s LIMIT 1""",
                    (a["name"], gen, card_id),
                )
                if existing and (
                    (existing["state"] == "dispatching" and existing["outcome"] == "uncertain")
                    or existing["attempts"] == 0
                ):
                    req_id = existing["request_id"]
                else:
                    req_id = uuid.uuid4()

                expiry = card.get("expires")
                dispatch_due = _before_expiry(at, expiry, 30)
                with db.transaction():
                    ctx = dict(existing["context"] or {}) if existing else {}
                    ctx.update(eligibility=eligibility, before=before_win, manual=True)
                    if existing:
                        action_id = existing["id"]
                        db.execute(
                            """UPDATE actions SET state='dispatching',request_id=%s,attempts=attempts+1,
                               attempted_at=%s,due_at=%s,expires=%s,outcome='uncertain',context=%s WHERE id=%s""",
                            (req_id, at, dispatch_due, expiry, Jsonb(ctx), action_id),
                        )
                    else:
                        action_id = one(
                            db,
                            """INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
                               due_at,created_at,expires,attempts,attempted_at,outcome,context)
                               VALUES(%s,%s,'redeem',%s,%s,%s,'dispatching',%s,%s,%s,1,%s,'uncertain',%s) RETURNING id""",
                            (a["name"], gen, card_id, card_id, req_id, dispatch_due, at, expiry, at, Jsonb(ctx)),
                        )["id"]
                    db.execute("UPDATE accounts SET due_at=LEAST(due_at,%s) WHERE name=%s", (dispatch_due, a["name"]))
                    notify_wakeup(db)
                outcome = client.consume(card_id, str(req_id))
                post_state = _redeem_state(outcome, a["redeem"] and expiry is not None)
                now_post = clock()
                if post_state == "pending" and expiry:
                    retry_due = max(_before_expiry(now_post, expiry, 30), expiry - int(a["lead_seconds"]))
                else:
                    retry_due = now_post
                db.execute(
                    "UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s",
                    (post_state, outcome, retry_due, action_id),
                )
                # Actively refresh balance in DB & verify redemption immediately after consume
                cycle.read("after_redeem")
                wake_result = None
                if outcome in ("reset", "alreadyRedeemed") and cycle.a["wake"]:
                    cycle.wake_one()
                    w_row = one(
                        db,
                        """SELECT id,state,outcome,context,evidence FROM actions
                           WHERE account=%s AND generation=%s AND kind='wake' AND target=%s
                           ORDER BY id DESC LIMIT 1""",
                        (a["name"], gen, gkey),
                    )
                    if w_row:
                        wake_result = {
                            "action_id": w_row["id"],
                            "model": w_row["context"].get("model"),
                            "effort": w_row["context"].get("effort"),
                            "state": w_row["state"],
                            "outcome": w_row["outcome"],
                            "evidence": w_row["evidence"],
                        }
                cycle.schedule()
                redeem_row = one(db, "SELECT state,outcome,evidence FROM actions WHERE id=%s", (action_id,))
                after_win = dict(cycle.snap["groups"].get(gkey, {}).get("windows", {}))
                after_cards = cycle.snap.get("card_count")
                disp = format_account_display(cycle.a, cycle.snap)
        notify_wakeup(db)
        acct_name = a["name"]
        acct_lock.close()
        final_id = reconcile_account_identity_key(db, acct_name)
        return {
            "account": final_id,
            "display_name": disp,
            "card_id": card_id,
            "card_expires": expiry,
            "action_id": action_id,
            "state": redeem_row["state"],
            "outcome": redeem_row["outcome"],
            "cards_before": before_cards,
            "cards_after": after_cards,
            "before": before_win,
            "after": after_win,
            "evidence": redeem_row["evidence"],
            "wake": wake_result,
        }


def _claim_claude_now(db, a, grant_id, clock):
    """Manually claim a Claude limit-reset grant (server must report it usable), then refresh and wake."""
    if a["runner"] != RUNNER:
        raise ValueError("Trigger the claim on the bound runner: " + a["runner"])
    profile = Profile(a["name"])
    with exclusive(profile):
        gen = profile.generation()
        if _awaiting_login(a, gen):
            raise ValueError("Account has not completed authorization yet")
        client = PROVIDERS[a["provider"]](profile)
        cycle = Cycle(db, dict(a), gen, client, clock=clock)
        cycle.read("manual_redeem_check")
        program = cycle.snap.get("reset_program") or {}
        cards = [c for c in cycle.snap.get("cards") or () if c.get("type") == "claudeLimitReset"]
        if not program.get("eligible"):
            raise ValueError(f"This Claude account cannot use limit resets ({program.get('ineligible_reason') or 'not eligible'})")
        preferred = program.get("next_grant_id")
        if not preferred:
            raise ValueError("厂商暂未指定可兑换的下一张重置额度，请稍后重新采集后再试")
        if grant_id:
            card = next((c for c in cards if c["id"] == grant_id), None)
            if card is None:
                raise ValueError(f"Limit-reset grant '{grant_id}' not found on this account")
        else:
            card = next((c for c in cards if claude_grant_usable_now(c, preferred)), None)
            if card is None:
                raise ValueError("No Claude limit reset is usable right now (most grants require reaching a limit they refill)")
        if card.get("status") != "available" or not card.get("usable_now"):
            reason = card.get("unavailable_reason") or ("needs_limit" if card.get("use_requires_limit") else "unavailable")
            raise ValueError(f"Limit-reset grant '{card['id']}' cannot be used right now ({reason})")
        if not claude_grant_usable_now(card, preferred):
            raise ValueError(f"Claude requires using grant '{preferred}' first")
        at = clock()
        key = f"claude:{card['id']}:{card['uses_left']}"
        row = one(db, """SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='redeem' AND event_key=%s""",
                  (a["name"], gen, key))
        if row is None:
            row = one(db, """INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
                         due_at,created_at,expires,context) VALUES(%s,%s,'redeem',%s,%s,%s,'pending',%s,%s,%s,%s)
                         RETURNING *""",
                      (a["name"], gen, card["id"], key, uuid.uuid4(), at, at, card.get("expires"),
                       Jsonb({"program": "cedar_ember", "manual": True})))
        elif row["state"] not in ("pending", "dispatching"):
            raise ValueError("This grant use was already settled; refresh and try again")
        row = dict(row)
        row["context"] = dict(row.get("context") or {}, manual=True, reason="manual")
        result = cycle.claim_claude_one(manual_target=row)
        if result == "reset" and cycle.a["wake"]:
            cycle.wake_one()
        cycle.schedule()
        final = one(db, "SELECT state,outcome,evidence FROM actions WHERE id=%s", (row["id"],))
        disp = format_account_display(cycle.a, cycle.snap)
    notify_wakeup(db)
    return {"account": a["name"], "display_name": disp, "card_id": card["id"], "card_expires": card.get("expires"),
            "action_id": row["id"], "state": final["state"], "outcome": final["outcome"],
            "evidence": final["evidence"], "result": result}


def _evaluate_and_record_probe(
    db, *, account, provider, pool, template, model, effort, trigger,
    rounds_data, custom_keyword="", save_history=True, at=None, allow_download=True,
    expected_rounds=None, warning="",
):
    """Evaluate 1..3 probe round replies (dubias or Cockpit/custom) and persist into probe_results."""
    ts = int(at if at is not None else now())
    total_ms = sum(int(r.get("elapsed_ms") or 0) for r in rounds_data)
    combined_prompt = "\n\n---\n\n".join(str(r.get("prompt") or "") for r in rounds_data if r.get("prompt"))
    combined_reply = "\n\n---\n\n".join(str(r.get("reply") or "") for r in rounds_data)
    if len(rounds_data) == 1:
        combined_prompt = str(rounds_data[0].get("prompt") or "")
        combined_reply = str(rounds_data[0].get("reply") or "")

    info = probes.template_info(template)
    score_passed = None
    score_total = None
    has_html = False
    fingerprint = None

    if info["category"] == "dubias":
        outputs = [
            {"text": str(r.get("reply") or ""), "expected_count": int(r.get("expected_count") or 300)}
            for r in rounds_data
        ]
        analysis, profile = dubias.analyze_dubias_outputs(
            outputs, strict=False, allow_download=allow_download, include_vector=bool(save_history),
        )
        analysis["rounds"] = [
            {"index": i, "expected_count": o["expected_count"], "parsed": len(dubias.parse_numbers(o["text"]))}
            for i, o in enumerate(outputs)
        ]
        analysis["saved_history"] = bool(save_history)
        decision = analysis.get("decision") or "unscorable"
        total_r = int(expected_rounds or len(rounds_data) or 1)
        valid_n = int(profile.get("valid_rounds") or 0)
        if profile.get("count"):
            # Strip heavy vectors from analysis JSON; full vector lives in `fingerprint` column when saved.
            analysis["profile_summary"] = {
                k: v for k, v in profile.items() if k not in ("hellinger", "ordered")
            }
            comparable = (
                (decision in ("scored", "fingerprint_only") and valid_n >= total_r)
                if total_r > 1
                else (decision in ("scored", "partial", "fingerprint_only") and valid_n >= 1)
            )
            if save_history and comparable:
                fingerprint = dict(profile)
                if analysis.get("bank_built_at"):
                    fingerprint["bank_built_at"] = analysis["bank_built_at"]
                try:
                    analysis["comparisons"] = recent_fingerprint_comparisons(
                        db, account, model, profile,
                        template=template, effort=str(effort or ""), pool=str(pool or ""),
                        provider=str(provider or ""),
                        bank_built_at=analysis.get("bank_built_at"),
                    )
                except Exception as err:
                    logging.warning("Fingerprint comparison lookup failed for %s: %s", account, redact_secrets(err))
                    analysis["comparisons"] = {"same_account": None, "cross_account": []}
        pred_name = analysis.get("prediction_name") or analysis.get("prediction") or ""
        prob = analysis.get("probability")
        if decision == "scored":
            status = "scored"
            pct = f" ({prob * 100:.1f}%)" if isinstance(prob, (int, float)) else ""
            summary = f"三轮识别：{pred_name}{pct}"
        elif decision == "partial":
            status = "partial"
            if total_r > 1:
                summary = f"部分候选（{valid_n}/{total_r} 轮）：{pred_name}"
            else:
                summary = f"单轮候选：{pred_name}（排名第 1）"
        elif decision == "not_model":
            status = "not_model"
            summary = "异常序列：不像自然语言模型生成"
        elif decision == "fingerprint_only":
            status = "fingerprint_only"
            summary = f"已提取本地指纹（{profile.get('count', 0)} 个数字，暂不能识别具体模型）"
        else:
            status = "unscorable"
            summary = analysis.get("note") or "有效数字不足，无法评分"
        same_cmp = (analysis.get("comparisons") or {}).get("same_account")
        if isinstance(same_cmp, dict) and same_cmp.get("similarity") is not None:
            summary = f"{summary} · 同号相关 {same_cmp['similarity']:.2f}"
        if warning:
            clean_warn = redact_secrets(str(warning))
            analysis["warning"] = clean_warn[:300]
            summary = f"{summary} · {clean_warn[:80]}"
    else:
        graded = probes.grade_reply(template, combined_reply, custom_keyword=custom_keyword)
        status = graded.get("status") or "ok"
        score_passed = graded.get("passed") if graded.get("total") else None
        score_total = graded.get("total") if graded.get("total") else None
        has_html = bool(graded.get("has_html")) or (probes.extract_preview_html(combined_reply) is not None)
        summary = graded.get("summary") or ""
        analysis = {k: v for k, v in graded.items() if k != "summary"}
        if info.get("reference"):
            analysis["reference"] = info["reference"]
        if custom_keyword:
            analysis["custom_keyword"] = custom_keyword
        if warning:
            analysis["warning"] = redact_secrets(str(warning))[:300]

    probe_id = record_probe_result(
        db,
        account=account,
        provider=provider,
        pool=pool,
        template=template,
        model=model,
        effort=effort,
        trigger=trigger,
        at=ts,
        elapsed_ms=total_ms,
        status=status,
        score_passed=score_passed,
        score_total=score_total,
        summary=summary,
        prompt=combined_prompt,
        reply=combined_reply,
        has_html=has_html,
        analysis=analysis,
        fingerprint=fingerprint,
    )
    return {
        "id": probe_id,
        "account": account,
        "provider": provider,
        "pool": pool,
        "template": template,
        "model": model,
        "effort": effort,
        "trigger": trigger,
        "at": ts,
        "elapsed_ms": total_ms,
        "status": status,
        "score_passed": score_passed,
        "score_total": score_total,
        "summary": summary,
        "has_html": has_html,
        "analysis": analysis,
    }


def run_probe_now(
    db, name, group=None, template="dubias", *,
    model_override="", effort_override="", custom_prompt="", custom_keyword="",
    save_history=None, allow_blocked=False, force=False, clock=now,
):
    """Execute a manual intelligence or dubias fingerprint probe on one account/pool and persist the result."""
    tid = str(template or "dubias").strip()
    if tid not in probes.PROBE_TEMPLATE_MAP:
        raise ValueError(f"Unknown probe template: {tid}")
    if tid in ("dubias", "dubias3"):
        # Pre-warm reference scorer outside the DB account lock so concurrent callers aren't blocked.
        try:
            dubias.load_scorer(allow_download=True)
        except Exception:
            pass
    with lock(db, name, wait=True):
        a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
        if a is None:
            raise ValueError("Unknown account")
        if a.get("trashed_at") is not None:
            raise ValueError("回收站中的账号无法执行测智，请先从回收站恢复")
        if a["runner"] != RUNNER:
            raise ValueError("Trigger probe on the bound runner: " + a["runner"])
        st = load_settings(db)
        profile = Profile(a["name"])
        with exclusive(profile):
            gen = profile.generation()
            if _awaiting_login(a, gen):
                raise ValueError("Account has not completed authorization yet")
            book = one(db, "SELECT * FROM price_catalogs WHERE runner=%s", (a["runner"],))
            client = PROVIDERS[a["provider"]](profile)
            with _client_session(client), ExitStack() as probe_cleanup:
                cycle = Cycle(db, dict(a), gen, client, clock=clock, book=book)
                cycle.read("manual_probe")
                probe_scheduled = False

                def _ensure_probe_scheduled():
                    if not probe_scheduled:
                        try:
                            cycle.schedule()
                        except Exception as err:
                            logging.warning("Post-probe schedule failed for %s: %s", a["name"], redact_secrets(err))

                probe_cleanup.callback(_ensure_probe_scheduled)
                cycle.refresh_pending_catalog()
                groups_map = cycle.snap["groups"]
                if not groups_map:
                    raise ValueError("No quota pools available on this account")
                if group:
                    if group not in groups_map:
                        raise ValueError(f"Unknown quota group '{group}'. Available: {', '.join(groups_map)}")
                    chosen_group = group
                else:
                    chosen_group = next((g for g in cycle.targets if g in groups_map), next(iter(groups_map)))

                before_win = dict((groups_map.get(chosen_group) or {}).get("windows") or {})
                required = sorted(k for k, w in before_win.items() if not w.get("disabled"))
                if not allow_blocked and not usable(cycle.snap, chosen_group, required):
                    raise ValueError(f"额度池 {chosen_group} 当前已耗尽或受限，暂无法执行测智")

                probe_day = datetime.fromtimestamp(float(clock()), tz=_dt_tz.utc).astimezone(_resolve_zone()).date().isoformat()
                daily_limit = int(st.get("probe_daily_limit", 20))
                if not force and daily_limit > 0:
                    _, _, daily_cnt = get_pool_probe_state(cycle.a, chosen_group, tid, daily_date=probe_day)
                    if daily_cnt >= daily_limit:
                        raise ValueError(f"该账号今日测智次数已达上限（{daily_limit} 次），可在设置中调整上限后重试")

                pcfg = probes.pool_probe_config(cycle.a.get("probe_configs"), chosen_group)
                eff_prompt = str(custom_prompt or "").strip() or pcfg["custom_prompt"]
                eff_keyword = str(custom_keyword or "").strip() or pcfg["custom_keyword"]
                if save_history is None:
                    eff_save_history = (
                        bool(pcfg["save_history"]) if pcfg["save_history"] is not None
                        else bool(st.get("save_fingerprint_history", True))
                    )
                else:
                    eff_save_history = bool(save_history)

                rounds = probes.build_probe_rounds(tid, custom_prompt=eff_prompt)
                configured_model = (cycle.targets or {}).get(chosen_group, "")
                prior_model = (cycle.a.get("wake_models") or {}).get(chosen_group)
                explicit_model = str(model_override or "").strip()
                explicit_effort = str(effort_override or "").strip()
                snap_models = cycle.snap.get("models") or []
                cat_hash = str((cycle.snap or {}).get("catalog_hash") or "")
                plan_tag = str(cycle.a.get("plan_tag") or (cycle.snap or {}).get("plan") or "")
                now_sel = clock()
                if explicit_model:
                    validate_pool_model(
                        a["provider"], explicit_model, snap_models,
                        chosen_group, groups_map.get(chosen_group), configured=configured_model,
                    )
                    selection = resolve_wake_model(
                        a["provider"], explicit_model, snap_models,
                        chosen_group, groups_map.get(chosen_group), prior=prior_model,
                        now_ts=now_sel, catalog_hash=cat_hash, plan_tag=plan_tag,
                    )
                    if selection is None:
                        selection = {
                            "model": explicit_model,
                            "effort": explicit_effort or "low",
                            "service_tier": "default",
                        }
                else:
                    selection = resolve_wake_model(
                        a["provider"], configured_model, snap_models,
                        chosen_group, groups_map.get(chosen_group), prior=prior_model,
                        now_ts=now_sel, catalog_hash=cat_hash, plan_tag=plan_tag,
                    )
                if selection is None:
                    raise ValueError("未能确定可用测试模型，请在下拉列表中手动指定模型后重试")
                validate_pool_model(
                    a["provider"], selection["model"], snap_models,
                    chosen_group, groups_map.get(chosen_group), configured=configured_model,
                )
                if explicit_effort:
                    selection = dict(selection, effort=explicit_effort)

                # Claim any existing pending wake on this pool so a successful manual probe settles it
                # instead of leaving an extra duplicate minimal wake for the next worker poll.
                start_at = clock()
                existing_pending = one(
                    db,
                    """SELECT id,context FROM actions WHERE account=%s AND generation=%s
                       AND kind='wake' AND target=%s AND state='pending' ORDER BY id LIMIT 1""",
                    (a["name"], gen, chosen_group),
                )
                claimed_action_id = None
                cov_map = _pending_advance_map(cycle.snap, chosen_group)
                if existing_pending:
                    old_ctx = dict(existing_pending.get("context") or {})
                    merged_signals = sorted({"manual", *(old_ctx.get("signals") or ())})
                    merged_required = sorted(set(required) | set(old_ctx.get("required") or ()))
                    obs_before = snapshot_observed_at(cycle.snap, cycle.a["last_seen"])
                    wake_ctx = {
                        **old_ctx,
                        **selection,
                        "signals": merged_signals,
                        "required": merged_required,
                        "prompt": f"[probe:{tid}]",
                        "probe_template": tid,
                        "before": before_win,
                        "before_at": obs_before,
                    }
                    floating = unstarted_deadlines(a["provider"], before_win, wake_ctx["before_at"])
                    if floating:
                        wake_ctx["floating_windows"] = floating
                    covered_wins = _build_covered_windows(before_win, merged_signals, floating, wake_ctx["before_at"])
                    if covered_wins:
                        wake_ctx["covered_windows"] = covered_wins
                    if cov_map:
                        wake_ctx["covered_pending"] = cov_map
                    claimed_action_id = existing_pending["id"]
                    db.execute(
                        """UPDATE actions SET state='dispatching',attempts=attempts+1,attempted_at=%s,
                           due_at=%s,context=%s,outcome=NULL WHERE id=%s""",
                        (start_at, start_at, Jsonb(wake_ctx), claimed_action_id),
                    )

                collected = []
                failure_reason = ""
                first_round_outcome = "failed"
                first_wake_result = None
                is_minimal = tid == "minimal"
                try:
                    for idx, rnd in enumerate(rounds):
                        try:
                            outcome = _invoke_wake(client, selection, rnd["prompt"], minimal=is_minimal)
                        except (LoginRequired, AccountUnavailable) as err:
                            failure_reason = redact_secrets(str(err))
                            if idx == 0:
                                first_round_outcome = "failed"
                            break
                        except AmbiguousSend as err:
                            failure_reason = redact_secrets(f"第 {idx + 1} 轮请求超时或返回不确定：{err}")
                            if idx == 0:
                                first_round_outcome = "uncertain"
                            break
                        except (ProviderError, OSError) as err:
                            failure_reason = redact_secrets(str(err))
                            if idx == 0:
                                first_round_outcome = "invalid_model" if "invalid model" in str(err).lower() else "failed"
                            break
                        if outcome != "sent":
                            failure_reason = (
                                f"模型 {selection['model']} 不可用（invalid_model）" if outcome == "invalid_model"
                                else f"第 {idx + 1} 轮测试未成功完成（{outcome}）"
                            )
                            if idx == 0:
                                first_round_outcome = outcome
                            break
                        if idx == 0:
                            first_round_outcome = "sent"
                            first_wake_result = getattr(client, "last_wake_result", None)
                            _remember_wake_model(db, cycle.a, chosen_group, selection, start_at, source="probe")
                        meta = getattr(client, "last_wake_result", None) or {}
                        collected.append({
                            **rnd,
                            "reply": str(meta.get("reply") or ""),
                            "elapsed_ms": int(meta.get("elapsed_ms") or 0),
                        })
                finally:
                    if claimed_action_id is not None:
                        _mark_action_observe(db, claimed_action_id, first_round_outcome, first_wake_result)
                    elif first_round_outcome in ("sent", "uncertain") and cov_map:
                        try:
                            _strip_pending_advance_in_snapshot(db, cycle, chosen_group, cov_map)
                        except Exception as err:
                            logging.warning("Failed to persist covered pending_advance for %s/%s: %s", a["name"], chosen_group, redact_secrets(str(err)))

                at = clock()
                if collected:
                    try:
                        # Manual probes count toward the daily limit without altering scheduled cadence.
                        update_pool_probe_state(db, cycle.a, chosen_group, daily_date=probe_day, inc_daily=True)
                    except Exception as err:
                        logging.warning("Failed to update daily probe count for %s: %s", a["name"], redact_secrets(str(err)))
                    result = _evaluate_and_record_probe(
                        db,
                        account=a["name"],
                        provider=a["provider"],
                        pool=chosen_group,
                        template=tid,
                        model=selection["model"],
                        effort=selection.get("effort") or "",
                        trigger="manual",
                        rounds_data=collected,
                        custom_keyword=eff_keyword,
                        save_history=eff_save_history,
                        at=at,
                        expected_rounds=len(rounds),
                        warning=failure_reason,
                    )
                    if failure_reason:
                        result["warning"] = failure_reason
                else:
                    pid = record_probe_result(
                        db,
                        account=a["name"],
                        provider=a["provider"],
                        pool=chosen_group,
                        template=tid,
                        model=selection["model"],
                        effort=selection.get("effort") or "",
                        trigger="manual",
                        at=at,
                        elapsed_ms=0,
                        status="request_failed",
                        summary=failure_reason or "测试请求失败",
                        prompt="\n\n---\n\n".join(r["prompt"] for r in rounds),
                        reply="",
                        has_html=False,
                        analysis={"error": failure_reason or "request_failed"},
                        fingerprint=None,
                    )
                    result = {
                        "id": pid,
                        "account": a["name"],
                        "provider": a["provider"],
                        "pool": chosen_group,
                        "template": tid,
                        "model": selection["model"],
                        "effort": selection.get("effort") or "",
                        "trigger": "manual",
                        "at": at,
                        "status": "request_failed",
                        "summary": failure_reason or "测试请求失败",
                        "has_html": False,
                    }
                try:
                    if first_round_outcome in ("sent", "uncertain") and cov_map:
                        cycle._covered_pending = {chosen_group: cov_map}
                    cycle.read("after_probe")
                except Exception as err:
                    logging.warning("Post-probe quota read failed for %s: %s", a["name"], redact_secrets(err))
                finally:
                    cycle._covered_pending = None
                    probe_scheduled = True
                    try:
                        cycle.schedule()
                    except Exception as err:
                        logging.warning("Post-probe schedule failed for %s: %s", a["name"], redact_secrets(err))
                disp = format_account_display(cycle.a, cycle.snap)
                result["display_name"] = disp
                acct_name = a["name"]
    reconcile_account_identity_key(db, acct_name)
    return result
