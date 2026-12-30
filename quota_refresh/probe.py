"""Detect staggered quota resets using official native API fields and proportional backoff.

1. Official-API deterministic attribution per account:
   - Excludes scheduled natural window expiry (`old_reset <= at + margin`).
   - Excludes Codex reset-credit consumption via official `rateLimitResetCredits`
     (`status` in `redeeming`/`redeemed`, `grantedAt` count conservation, ID disappearance
     on complete inventories, and local `actions` `kind='redeem'` records); marks truncated
     inventories with ambiguous drops as `unverified_reset` without suppressing self-wake.
   - Excludes subscription tier / pool plan changes (exact Codex `planType`, pool `planType`,
     and live-refreshed Antigravity `loadCodeAssist` tier) and workspace spend-cap unblocks
     (`individualLimit`) where subscription window quota did not reset.
2. Cross-account corroboration & multi-hour proportional geometric backoff:
   - First account wakes itself immediately in the same `Cycle`.
   - Same-workspace Codex seats corroborate workspace-level resets; confirming a global reset
     requires independent account/workspace evidence whenever external workspaces exist.
   - All accelerated intervals read user-configured `accel_ratios` (default `[0.25, 0.5]`, i.e.,
     `25% -> 50% -> 100%`) and `min_probe_seconds` (default `60s`) from `probe_policies`, probing
     a single round-robin account per tick across multi-hour rollouts and re-exciting (`step = 0` +
     immediate chain) whenever a new cohort arrives.
"""
import contextvars
from contextlib import contextmanager

from psycopg.types.json import Jsonb

from .db import (
    DEFAULT_ACCEL_RATIOS,
    DEFAULT_MIN_PROBE_SECONDS,
    DEFAULT_PROBE_SECONDS,
    lock,
    notify_wakeup,
    on_commit,
    one,
    scoped_probe_groups,
)
from .profiles import normalize_plan_badge
from .providers import PROVIDERS
from .quota import (
    ADVANCE_RECOVERY_MIN_DELTA,
    ANCHOR_JITTER_SECONDS,
    FLOATING_UNSTARTED_PROVIDERS,
    MIN_BLIND_RESET_ADVANCE_SECONDS,
    RESET_JITTER_SECONDS,
    analyze_snapshot_transition,
    inferred_window_seconds,
    is_floating_unstarted,
    snapshot_observed_at,
)


_DEFERRED_CONFIRMED_ALERTS = contextvars.ContextVar("_DEFERRED_CONFIRMED_ALERTS", default=None)


@contextmanager
def defer_confirmed_alerts():
    """Collect confirmed global-reset alerts while an outer DB transaction is open."""
    bucket = []
    token = _DEFERRED_CONFIRMED_ALERTS.set(bucket)
    try:
        yield bucket
    finally:
        _DEFERRED_CONFIRMED_ALERTS.reset(token)


def dispatch_confirmed_alerts(db, confirmed_events):
    """Deliver outbound global-reset alerts strictly after the enclosing DB transaction commits."""
    for conf in confirmed_events or ():
        try:
            from .alerts import notify_global_reset_confirmed
            notify_global_reset_confirmed(
                db,
                conf["provider"],
                event_id=conf.get("event_id"),
                affected_accounts=conf.get("affected_accounts", 0),
                now_ts=conf.get("at"),
            )
        except Exception:
            pass


MIN_PROBE_SECONDS = 1
MAX_PROBE_SECONDS = 18000
DEFAULT_WAVE_HORIZON_SECONDS = 21600
SETTLED_ABSORB_MIN_SECONDS = 1800
PENDING_PROBE_MAX_AGE_SECONDS = 1800
EARLY_MARGIN_SECONDS = 60
MAX_VERIFIERS = 12


def policy_probe_interval(policy_or_base, step=0, *, min_seconds=None, ratios=None):
    """Compute probe interval from user-configured `probe_seconds`, `min_probe_seconds`, and `accel_ratios`."""
    if isinstance(policy_or_base, dict):
        base = int(policy_or_base.get("probe_seconds") or DEFAULT_PROBE_SECONDS)
        raw_floor = policy_or_base.get("min_probe_seconds") if min_seconds is None else min_seconds
        floor = int(DEFAULT_MIN_PROBE_SECONDS if raw_floor is None else raw_floor)
        sched = policy_or_base.get("accel_ratios") if ratios is None else ratios
    else:
        base = int(policy_or_base or DEFAULT_PROBE_SECONDS)
        floor = int(DEFAULT_MIN_PROBE_SECONDS if min_seconds is None else min_seconds)
        sched = ratios
    base = max(MIN_PROBE_SECONDS, base)
    floor = max(MIN_PROBE_SECONDS, min(base, floor))
    tiers = list(sched) if isinstance(sched, (list, tuple)) and sched else list(DEFAULT_ACCEL_RATIOS)
    idx = max(0, int(step or 0))
    ratio = float(tiers[idx]) if idx < len(tiers) else 1.0
    ratio = min(1.0, max(0.05, ratio))
    return max(floor, min(base, int(round(base * ratio))))


proportional_probe_interval = policy_probe_interval


def _wave_ceiling(at, base_probe_seconds):
    base = max(MIN_PROBE_SECONDS, int(base_probe_seconds or DEFAULT_PROBE_SECONDS))
    return at + max(DEFAULT_WAVE_HORIZON_SECONDS, base * 6)


def _wave_horizon(at, base_probe_seconds, reset_deadlines):
    valid = [int(r) for r in reset_deadlines if type(r) is int and r > at]
    ceiling = _wave_ceiling(at, base_probe_seconds)
    return max(at + MIN_PROBE_SECONDS, min(max(valid), ceiling)) if valid else ceiling


def window_probe_priority(snap, at, provider=None, *, observed_at=None):
    """Return 0 if snapshot has consumed quota with a future deadline, 1 if active timer only, None if idle."""
    if not isinstance(snap, dict):
        return None
    sample_at = snapshot_observed_at(snap, at) if observed_at is None else observed_at
    best = None
    for group in (snap.get("groups") or {}).values():
        if (group.get("blocked") and not group.get("spend_blocked")
                and (group.get("blocked_until") or 0) > at + EARLY_MARGIN_SECONDS):
            return 0
        for win in (group.get("windows") or {}).values():
            if win.get("disabled") or (provider and is_floating_unstarted(provider, win, sample_at)):
                continue
            reset = win.get("reset")
            if not reset or reset <= at + EARLY_MARGIN_SECONDS:
                continue
            rem = win.get("remaining")
            if rem is not None and (win.get("unit") != "fraction" or rem < 0.999999):
                return 0
            best = 1
    return best


def classify_card_reset(provider, prev_snap, cur_snap, prev_at, at, recent_scheduler_redeem=False):
    """Classify Codex reset-credit activity from official `rateLimitResetCredits` fields.

    Returns `'card_reset'`, `'unverified'` (when truncated credit lists cannot rule out
    consumption), or `None` when official credit inventory rules out card redemption.
    """
    if recent_scheduler_redeem:
        return "card_reset"
    if provider == "claude" and isinstance(prev_snap, dict) and isinstance(cur_snap, dict):
        # A limit-reset grant use shows up as a lower `resets_left` (or a vanished grant before expiry).
        cur_prog = cur_snap.get("reset_program")
        prev_prog = prev_snap.get("reset_program")
        prev_malformed = isinstance(prev_prog, dict) and (prev_prog.get("grants_present") is False or prev_prog.get("grants_complete") is False)
        cur_incomplete = (
            ("reset_program" in cur_snap and cur_prog is None)
            or (isinstance(cur_prog, dict) and (cur_prog.get("grants_present") is False or cur_prog.get("grants_complete") is False))
        )
        prev_g = {c["id"]: c for c in prev_snap.get("cards") or () if isinstance(c, dict) and c.get("id")}
        cur_g = {c["id"]: c for c in cur_snap.get("cards") or () if isinstance(c, dict) and c.get("id")}
        ambiguous = prev_malformed
        for gid, old in prev_g.items():
            new = cur_g.get(gid)
            left_raw = old.get("uses_left")
            left = left_raw if isinstance(left_raw, int) and not isinstance(left_raw, bool) else None
            unexpired = old.get("expires") is None or old["expires"] > at + 5
            had_uses = (left is None and old.get("status") != "used") or (left is not None and left > 0)
            if new is not None:
                new_raw = new.get("uses_left")
                new_left = new_raw if isinstance(new_raw, int) and not isinstance(new_raw, bool) else None
                if left is not None and new_left is not None and new_left < left:
                    return "card_reset"
                if had_uses and unexpired and (left is None or new_left is None or cur_incomplete):
                    ambiguous = True
            elif had_uses and unexpired:
                if not cur_incomplete:
                    return "card_reset"
                ambiguous = True
        return "unverified" if ambiguous else None
    if provider != "codex" or not isinstance(prev_snap, dict) or not isinstance(cur_snap, dict):
        return None
    prev_cards = {c["id"]: c for c in (prev_snap.get("cards") or []) if isinstance(c, dict) and c.get("id")}
    cur_cards = {c["id"]: c for c in (cur_snap.get("cards") or []) if isinstance(c, dict) and c.get("id")}
    for cid, old_card in prev_cards.items():
        if old_card.get("status") in ("available", "redeeming"):
            new_card = cur_cards.get(cid)
            if new_card and new_card.get("status") in ("redeeming", "redeemed"):
                return "card_reset"
    for cid, new_card in cur_cards.items():
        if new_card.get("status") == "redeeming":
            return "card_reset"
        if new_card.get("status") == "redeemed" and prev_cards.get(cid, {}).get("status") != "redeemed":
            return "card_reset"

    prev_avail = {cid: c for cid, c in prev_cards.items() if c.get("status") == "available"}
    cur_avail = {cid: c for cid, c in cur_cards.items() if c.get("status") == "available"}
    prev_count = prev_snap.get("card_count")
    cur_count = cur_snap.get("card_count")
    prev_complete = isinstance(prev_count, int) and len(prev_avail) == prev_count
    cur_complete = isinstance(cur_count, int) and len(cur_avail) == cur_count

    if cur_complete:
        for cid, old_card in prev_avail.items():
            if cid not in cur_cards and (old_card.get("expires") is None or old_card["expires"] > at + 5):
                return "card_reset"

    if isinstance(prev_count, int) and isinstance(cur_count, int):
        newly_granted = sum(
            1 for cid, c in cur_avail.items()
            if cid not in prev_cards and isinstance(c.get("granted"), int)
            and prev_at is not None and c["granted"] >= prev_at - 5
        )
        listed_expired = sum(
            1 for c in prev_avail.values()
            if c.get("expires") and (prev_at or 0) < c["expires"] <= at + 5
        )
        if prev_complete:
            if prev_count + newly_granted - listed_expired > cur_count:
                return "card_reset"
            return None
        # `prev_snap` had a capped or omitted `credits` detail list (`len(prev_avail) < prev_count`).
        unlisted_prev = max(0, prev_count - len(prev_avail))
        if prev_count + newly_granted - (listed_expired + unlisted_prev) > cur_count:
            return "card_reset"
        if cur_count < prev_count or newly_granted > 0 or not cur_complete:
            return "unverified"
        if set(prev_avail) <= set(cur_avail):
            return "unverified" if prev_count > len(prev_avail) else None

    if prev_snap.get("card_details") is False or cur_snap.get("card_details") is False:
        if (prev_count or 0) > 0 or prev_count is None:
            return "unverified"
    return None


def is_card_redemption_reset(provider, prev_snap, cur_snap, prev_at, at, recent_scheduler_redeem=False):
    return classify_card_reset(provider, prev_snap, cur_snap, prev_at, at, recent_scheduler_redeem) == "card_reset"


def _canonical_plan_token(provider, raw_plan):
    raw = str(raw_plan or "").strip()
    if not raw or raw.casefold() == "unknown":
        return ""
    if provider == "antigravity":
        return normalize_plan_badge("antigravity", raw) or raw.casefold()
    return raw.casefold()


def is_plan_change_reset(provider, prev_snap, cur_snap, group_names=None):
    if not isinstance(prev_snap, dict) or not isinstance(cur_snap, dict):
        return False
    old_plan = _canonical_plan_token(provider, prev_snap.get("plan"))
    new_plan = _canonical_plan_token(provider, cur_snap.get("plan"))
    if old_plan and new_plan and old_plan != new_plan:
        return True
    if provider == "codex":
        prev_groups = prev_snap.get("groups") or {}
        cur_groups = cur_snap.get("groups") or {}
        names = group_names if group_names is not None else cur_groups.keys()
        for gname in names:
            gp_old = _canonical_plan_token("codex", (prev_groups.get(gname) or {}).get("plan"))
            gp_new = _canonical_plan_token("codex", (cur_groups.get(gname) or {}).get("plan"))
            if gp_old and gp_new and gp_old != gp_new:
                return True
    return False


def classify_transition_origin(provider, prev_snap, cur_snap, prev_at, at, group_names=None, recent_scheduler_redeem=False):
    """Classify local non-global reset origin ('card_reset', 'plan_change', 'unverified_reset', or '')."""
    card_cls = classify_card_reset(provider, prev_snap, cur_snap, prev_at, at, recent_scheduler_redeem)
    if card_cls == "card_reset":
        return "card_reset"
    if is_plan_change_reset(provider, prev_snap, cur_snap, group_names):
        return "plan_change"
    if card_cls == "unverified" or (provider == "antigravity" and isinstance(cur_snap, dict) and cur_snap.get("plan_unverified")):
        return "unverified_reset"
    return ""


def annotate_pending_advance_origins(provider, prev_snap, cur_snap, prev_at, at, obs_map, *, recent_scheduler_redeem=False):
    """Persist first-jump local origin classification on newly staged pending_advance entries."""
    if not isinstance(obs_map, dict) or not isinstance(prev_snap, dict) or not isinstance(cur_snap, dict):
        return
    prev_obs = prev_snap.get("window_obs") if isinstance(prev_snap.get("window_obs"), dict) else {}
    for gname, g_obs in obs_map.items():
        if not isinstance(g_obs, dict):
            continue
        pa_map = g_obs.get("pending_advance")
        if not isinstance(pa_map, dict) or not pa_map:
            continue
        prev_pa = (prev_obs.get(gname) or {}).get("pending_advance") if isinstance(prev_obs.get(gname), dict) else {}
        prev_pa = prev_pa if isinstance(prev_pa, dict) else {}
        new_keys = [k for k in pa_map if k not in prev_pa and isinstance(pa_map.get(k), dict)]
        if not new_keys:
            continue
        origin = classify_transition_origin(
            provider, prev_snap, cur_snap, prev_at, at, [gname], recent_scheduler_redeem=recent_scheduler_redeem,
        )
        if not origin:
            continue
        for k in new_keys:
            if not pa_map[k].get("origin_kind"):
                pa_map[k]["origin_kind"] = origin


def _nearing_expiry(group, at):
    deadlines = [group.get("blocked_until")]
    deadlines.extend(w.get("reset") for w in group.get("windows", {}).values() if not w.get("disabled"))
    return any(0 < (deadline or 0) <= at + EARLY_MARGIN_SECONDS for deadline in deadlines)


def _spend_limit_raised(old_group, cur_group):
    old_lim = (old_group.get("spend_limit") or {}).get("limit") if isinstance(old_group, dict) else None
    cur_lim = (cur_group.get("spend_limit") or {}).get("limit") if isinstance(cur_group, dict) else None
    return old_lim is not None and cur_lim is not None and str(old_lim) != str(cur_lim)


def _is_anchor_restore(prev_anchored, wkey, before, after, provider, cur_obs_at):
    """True when a window merely returned from a stale/reset-missing replica back to an already-confirmed anchor."""
    anc = prev_anchored.get(wkey) if isinstance(prev_anchored.get(wkey), dict) else None
    anc_rst = int(anc.get("reset") or 0) if anc else 0
    old_rst = before.get("reset") or None
    new_rst = after.get("reset") or None
    if not (anc_rst > cur_obs_at and new_rst is not None):
        return False
    if old_rst is not None and not (old_rst < anc_rst - RESET_JITTER_SECONDS):
        return False
    now_flt = is_floating_unstarted(provider, after, cur_obs_at)
    if now_flt:
        return abs(new_rst - anc_rst) <= ANCHOR_JITTER_SECONDS
    if old_rst is None:
        return abs(new_rst - anc_rst) <= RESET_JITTER_SECONDS
    return new_rst <= anc_rst + RESET_JITTER_SECONDS


def detect_unexpected_reset(
    provider, prev_snap, cur_snap, prev_at, at, *,
    recent_scheduler_redeem=False, permission_groups=None, permission_cur_groups=None,
    transition_result=None, covered_pending=None,
):
    """Deterministic detection of windows recovering before scheduled reset using official API fields."""
    if not isinstance(prev_snap, dict) or not isinstance(cur_snap, dict) or prev_at is None or at < prev_at:
        return None
    matched = []
    prev_groups = prev_snap.get("groups") or {}
    cur_groups = cur_snap.get("groups") or {}
    full_prev_groups = prev_groups if permission_groups is None else permission_groups
    full_cur_groups = cur_groups if permission_cur_groups is None else permission_cur_groups
    prev_obs = prev_snap.get("window_obs") if isinstance(prev_snap.get("window_obs"), dict) else {}
    cur_obs = cur_snap.get("window_obs") if isinstance(cur_snap.get("window_obs"), dict) else {}
    prev_obs_at = snapshot_observed_at(prev_snap, prev_at)
    cur_obs_at = snapshot_observed_at(cur_snap, at)
    if transition_result is not None:
        full_found, full_next_obs, full_meta = transition_result
    else:
        full_prev_snap = dict(prev_snap, groups=full_prev_groups)
        full_cur_snap = dict(cur_snap, groups=full_cur_groups)
        full_found, full_next_obs, full_meta = analyze_snapshot_transition(
            full_prev_snap, full_cur_snap, prev_at, at,
            provider=provider, covered_pending=covered_pending,
        )
    unmasked_supp_map = full_meta.get("unmasked_suppressed") or {}
    anchor_supp_meta = full_meta.get("anchor_suppressed") or {}
    pending_events_map = full_meta.get("pending_advance_events") or {}
    any_cap_edit = any(
        _spend_limit_raised((full_prev_groups or {}).get(g), (full_cur_groups or {}).get(g))
        for g in set(full_prev_groups or ()) | set(full_cur_groups or ())
    )
    def _group_suppressed_empty(gname, old_g, cur_g):
        if not isinstance(old_g, dict) or not isinstance(cur_g, dict) or old_g.get("spend_blocked"):
            return set()
        ow = old_g.get("windows") or {}
        cw = cur_g.get("windows") or {}
        found = {
            sk for sk, sw in ow.items()
            if isinstance(sw, dict) and not sw.get("disabled")
            and sw.get("unit") == "fraction"
            and sw.get("remaining") is not None and sw.get("remaining") <= 1e-6
            and isinstance(cw.get(sk), dict) and not cw[sk].get("disabled")
            and cw[sk].get("unit") == "fraction"
            and 0 < (cw[sk].get("remaining") or 0) < 0.5
        }
        # Include cross-poll suppressed_empty persisted on prev_snap/cur_snap window_obs.
        for obs_map in (prev_obs, cur_obs):
            g_obs = obs_map.get(gname) if isinstance(obs_map.get(gname), dict) else {}
            supp = g_obs.get("suppressed_empty") if isinstance(g_obs.get("suppressed_empty"), dict) else {}
            for sk, info in supp.items():
                if not isinstance(info, dict):
                    continue
                rst = info.get("reset") or None
                if rst is not None and cur_obs_at >= rst:
                    continue
                after_s = cw.get(sk)
                if (isinstance(after_s, dict) and not after_s.get("disabled")
                        and after_s.get("unit") == "fraction"
                        and 0 < (after_s.get("remaining") or 0) < 0.5):
                    found.add(sk)
        return found

    def _group_anchor_suppressed(gname, old_g, cur_g):
        sup = set(anchor_supp_meta.get(gname) or ())
        pg_obs_a = prev_obs.get(gname) if isinstance(prev_obs.get(gname), dict) else {}
        prev_anc = pg_obs_a.get("anchored") if isinstance(pg_obs_a.get("anchored"), dict) else {}
        if prev_anc and isinstance(cur_g, dict):
            ow = (old_g.get("windows") or {}) if isinstance(old_g, dict) else {}
            cw = cur_g.get("windows") or {}
            for wk, after_w in cw.items():
                if not isinstance(after_w, dict) or after_w.get("disabled"):
                    continue
                before_w = ow.get(wk) if isinstance(ow.get(wk), dict) else {}
                if _is_anchor_restore(prev_anc, wk, before_w, after_w, provider, cur_obs_at):
                    sup.add(wk)
        return sup

    def _group_vanished_depleted(gname, old_g, cur_g):
        if not isinstance(old_g, dict) or old_g.get("spend_blocked"):
            return set()
        ow = old_g.get("windows") or {}
        cw = (cur_g.get("windows") or {}) if isinstance(cur_g, dict) else {}
        old_blkd = bool(old_g.get("blocked"))
        pg_obs_v = prev_obs.get(gname) if isinstance(prev_obs.get(gname), dict) else {}
        p_supp_v = pg_obs_v.get("suppressed_empty") if isinstance(pg_obs_v.get("suppressed_empty"), dict) else {}
        out = set()
        for wk, w in ow.items():
            if wk in cw or not isinstance(w, dict) or w.get("disabled"):
                continue
            rem = w.get("remaining")
            if old_blkd or wk in p_supp_v or (rem is not None and rem <= 1e-6):
                out.add(wk)
        return out

    # Compute suppressed-empty, anchor-restored, vanished-depleted, and real empty-window recovery across ALL pools before scoped filtering.
    any_suppressed_empty = bool(full_meta.get("any_suppressed_empty")) or any(
        _group_suppressed_empty(gname, (full_prev_groups or {}).get(gname), cur_group)
        for gname, cur_group in (full_cur_groups or {}).items()
    )
    any_anchor_suppressed = bool(full_meta.get("any_anchor_suppressed")) or any(
        _group_anchor_suppressed(gname, (full_prev_groups or {}).get(gname), cur_group)
        for gname, cur_group in (full_cur_groups or {}).items()
    )
    any_empty_recovered = bool(full_meta.get("any_empty_recovered"))
    any_missing_win_returned = any(
        bool(set((cg.get("windows") or {})) - set((((full_prev_groups or {}).get(gn) or {}).get("windows") or {})))
        for gn, cg in (full_cur_groups or {}).items()
        if isinstance(cg, dict) and isinstance((full_prev_groups or {}).get(gn), dict)
    )
    any_missing_group_returned = bool((full_prev_groups or {}) and (set(full_cur_groups or ()) - set(full_prev_groups or ())))
    any_vanished_depleted_group = any(
        isinstance(og, dict) and not og.get("spend_blocked") and (
            bool(og.get("blocked"))
            or any(
                isinstance(ow, dict) and not ow.get("disabled")
                and ow.get("remaining") is not None and ow.get("remaining") <= 1e-6
                for ow in (og.get("windows") or {}).values()
            )
        )
        for gn, og in (full_prev_groups or {}).items()
        if gn not in (full_cur_groups or {})
    )
    any_vanished_depleted = (
        bool(full_meta.get("any_vanished_depleted"))
        or any_vanished_depleted_group
        or any(
            _group_vanished_depleted(gn, og, (full_cur_groups or {}).get(gn))
            for gn, og in (full_prev_groups or {}).items()
            if gn in (full_cur_groups or {})
        )
    )
    permission_restored = (
        prev_snap.get("allowed") is False
        and cur_snap.get("allowed") is True
        and not any_cap_edit
        and not any(_nearing_expiry(g, cur_obs_at) for g in (full_prev_groups or {}).values() if isinstance(g, dict))
    )
    for gname, cur_group in cur_groups.items():
        old_group = prev_groups.get(gname)
        if not old_group:
            continue
        old_wins = old_group.get("windows") or {}
        cur_wins = cur_group.get("windows") or {}
        spend_cleared = bool(old_group.get("spend_blocked")) and not bool(cur_group.get("spend_blocked"))
        group_suppressed = _group_suppressed_empty(gname, old_group, cur_group)
        group_anchor_supp = _group_anchor_suppressed(gname, old_group, cur_group)
        missing_win_returned = bool(set(cur_wins) - set(old_wins))
        vanished_depleted = _group_vanished_depleted(gname, old_group, cur_group)
        group_has_any_win_change = missing_win_returned or any(
            isinstance(old_wins.get(wk), dict) and isinstance(aw, dict) and (
                (old_wins[wk].get("disabled") != aw.get("disabled"))
                or (old_wins[wk].get("remaining") != aw.get("remaining"))
                or (
                    (old_wins[wk].get("reset") or None) != (aw.get("reset") or None)
                    and (
                        (old_wins[wk].get("reset") or None) is None
                        or (aw.get("reset") or None) is None
                        or abs(int(aw["reset"]) - int(old_wins[wk]["reset"])) > RESET_JITTER_SECONDS
                    )
                )
            )
            for wk, aw in cur_wins.items()
        )
        pg_obs = prev_obs.get(gname) if isinstance(prev_obs.get(gname), dict) else {}
        prev_masked = pg_obs.get("masked") if isinstance(pg_obs.get("masked"), dict) else {}
        prev_anchored = pg_obs.get("anchored") if isinstance(pg_obs.get("anchored"), dict) else {}
        group_pa_events = pending_events_map.get(gname) if isinstance(pending_events_map.get(gname), dict) else {}
        next_pending_g = (full_next_obs.get(gname) or {}).get("pending_advance") if isinstance(full_next_obs.get(gname), dict) else {}
        cur_pending_g = (cur_obs.get(gname) or {}).get("pending_advance") if isinstance(cur_obs.get(gname), dict) else {}
        active_pending_keys = set(next_pending_g or ()) | set(cur_pending_g or ())
        sibling_zero_masked = bool(group_suppressed) or any(
            isinstance(sw, dict) and not sw.get("disabled")
            and sw.get("unit") == "fraction"
            and sw.get("remaining") is not None and sw.get("remaining") <= 1e-6
            and not (
                isinstance(cur_wins.get(sk), dict)
                and not cur_wins[sk].get("disabled")
                and (cur_wins[sk].get("remaining") or 0) >= 0.5
            )
            for sk, sw in old_wins.items()
        )
        eff_permission_restored = permission_restored and (
            spend_cleared
            or (
                not any_suppressed_empty
                and not any_empty_recovered
                and not any_anchor_suppressed
                and not any_missing_win_returned
                and not any_missing_group_returned
                and not any_vanished_depleted
            )
        )
        unmasked_supp = set(unmasked_supp_map.get(gname) or ())
        group_found = set(full_found.get(gname) or ())
        # Propagate anchor suppression, missing-window-return, & vanished-depleted suppression into
        # group_unblocked_early so an unchanged sibling window cannot escalate to a global reset.
        group_unblocked_early = bool(
            not _spend_limit_raised(old_group, cur_group)
            and (
                eff_permission_restored
                or (
                    old_group.get("blocked")
                    and not cur_group.get("blocked")
                    and not _nearing_expiry(old_group, cur_obs_at)
                    and (
                        spend_cleared
                        or (not sibling_zero_masked and not group_anchor_supp and not missing_win_returned and not vanished_depleted)
                    )
                )
            )
        )
        for wkey, after in cur_wins.items():
            before = old_wins.get(wkey)
            if (not before or after.get("disabled") or before.get("unit") != after.get("unit")
                    or (before.get("minutes") is not None and after.get("minutes") is not None
                        and before["minutes"] != after["minutes"])):
                continue
            m_info = prev_masked.get(wkey) if isinstance(prev_masked.get(wkey), dict) else None
            has_mask_cause = bool(m_info and m_info.get("cause"))
            if before.get("disabled") and not after.get("disabled"):
                b_rst = before.get("reset") or None
                a_rst = after.get("reset") or None
                own_jumped = bool(b_rst and a_rst and a_rst > b_rst + RESET_JITTER_SECONDS)
                if (wkey in unmasked_supp
                        or (sibling_zero_masked and not own_jumped)
                        or (has_mask_cause and wkey not in group_found)):
                    continue
            # Consume explicit pending_advance state-machine outcomes from analyze_snapshot_transition().
            pa_ev = group_pa_events.get(wkey) if isinstance(group_pa_events.get(wkey), dict) else None
            if pa_ev and pa_ev.get("status") == "pending":
                continue
            if wkey in active_pending_keys and (not pa_ev or pa_ev.get("status") == "pending"):
                continue
            new_reset = after.get("reset")
            left = before.get("remaining")
            right = after.get("remaining")
            if right is None or right <= 0:
                continue
            now_floating = is_floating_unstarted(provider, after, cur_obs_at)
            if pa_ev and pa_ev.get("status") == "confirmed_early" and wkey not in group_anchor_supp:
                if pa_ev.get("covered"):
                    continue
                p_old = int(pa_ev.get("old_reset") or 0)
                p_since = int(pa_ev.get("since") or 0)
                if p_old > p_since + EARLY_MARGIN_SECONDS and cur_obs_at > p_since:
                    m_pa = {
                        "group": gname,
                        "window": wkey,
                        "before_remaining": left,
                        "after_remaining": right,
                        "expected_reset": p_old,
                        "after_reset": new_reset,
                        "transition": pa_ev.get("transition") or ("floating_placeholder" if now_floating else "deadline_advanced"),
                    }
                    if pa_ev.get("origin_kind"):
                        m_pa["_origin_kind"] = str(pa_ev["origin_kind"])
                    matched.append(m_pa)
                    continue
            if pa_ev and pa_ev.get("status") in ("naturally_expired", "ttl_expired", "covered"):
                continue
            old_reset = before.get("reset")
            if not old_reset or old_reset <= cur_obs_at + EARLY_MARGIN_SECONDS:
                continue
            is_frac = after.get("unit") == "fraction"
            full = is_frac and right >= 0.999999
            restored_to_full = bool(
                is_frac and left is not None and left <= 0.95 and right >= 0.98
            )
            recovered_from_zero = bool(
                left is not None and left <= 1e-6 and (right >= 0.5 or not is_frac)
            )
            timer_reset_jump = bool(
                new_reset and new_reset > old_reset + RESET_JITTER_SECONDS
                and left is not None and before.get("unit") == after.get("unit")
                and right > left + ADVANCE_RECOVERY_MIN_DELTA
            )
            amount_jump = bool(
                not is_frac and left is not None and before.get("unit") == after.get("unit") and right > left
            )
            reenabled = bool(
                before.get("disabled") and not after.get("disabled")
                and not sibling_zero_masked and not has_mask_cause and wkey not in unmasked_supp
            )
            cleared_timer = bool(full and new_reset is None and (left is None or left <= 0.95))
            was_floating = is_floating_unstarted(provider, before, prev_obs_at)
            if wkey in group_anchor_supp or _is_anchor_restore(prev_anchored, wkey, before, after, provider, cur_obs_at):
                # Returning from a stale old replica to an already-confirmed anchor is not a new reset.
                continue
            dur = inferred_window_seconds(after) or inferred_window_seconds(before) or 0
            full_active_reset = bool(
                provider in FLOATING_UNSTARTED_PROVIDERS
                and full
                and left is not None
                and not before.get("disabled")
                and not was_floating
                and new_reset and new_reset > old_reset + RESET_JITTER_SECONDS
                and (
                    now_floating
                    or (new_reset - old_reset) >= max(MIN_BLIND_RESET_ADVANCE_SECONDS, int(dur * 0.25))
                )
            )
            # Global reset evidence requires the affected window itself to show quota or timer change
            # whenever any window in the group changed/returned/was anchor-suppressed; only pure pool-level
            # early unblock (no missing/changed/suppressed windows) may match unchanged windows.
            window_own_changed = bool(
                (left is None and right is not None)
                or (left is not None and right is not None and right > left + 1e-9)
                or (new_reset is None and old_reset is not None)
                or (new_reset is not None and old_reset is not None and new_reset > old_reset + RESET_JITTER_SECONDS)
                or (before.get("disabled") and not after.get("disabled"))
            )
            pure_pool_unblock = bool(
                group_unblocked_early
                and not group_has_any_win_change
                and not missing_win_returned
                and not vanished_depleted
                and not group_anchor_supp
                and not any_anchor_suppressed
                and not any_missing_group_returned
                and not any_vanished_depleted
            )
            if (
                restored_to_full
                or recovered_from_zero
                or timer_reset_jump
                or amount_jump
                or reenabled
                or (group_unblocked_early and (window_own_changed or pure_pool_unblock))
                or cleared_timer
                or full_active_reset
            ):
                if cleared_timer:
                    transition = "timer_cleared"
                elif now_floating:
                    transition = "floating_placeholder"
                elif new_reset and new_reset > old_reset + RESET_JITTER_SECONDS:
                    transition = "deadline_advanced"
                elif reenabled:
                    transition = "reenabled"
                else:
                    transition = "quota_restored"
                matched.append({
                    "group": gname,
                    "window": wkey,
                    "before_remaining": left,
                    "after_remaining": right,
                    "expected_reset": old_reset,
                    "after_reset": new_reset,
                    "transition": transition,
                })
    if not matched:
        return None
    matched_groups = list(dict.fromkeys(m["group"] for m in matched))
    origin_kinds = [m.get("_origin_kind") for m in matched]
    clean_matched = [{k: v for k, v in m.items() if k != "_origin_kind"} for m in matched]
    card_cls = classify_card_reset(provider, prev_snap, cur_snap, prev_at, at, recent_scheduler_redeem)
    if card_cls == "card_reset":
        return {"kind": "card_reset", "windows": clean_matched}
    if is_plan_change_reset(provider, prev_snap, cur_snap, matched_groups):
        return {"kind": "plan_change", "windows": clean_matched}
    if card_cls == "unverified" or (provider == "antigravity" and cur_snap.get("plan_unverified")):
        return {"kind": "unverified_reset", "windows": clean_matched}
    if all(origin_kinds):
        if "card_reset" in origin_kinds:
            return {"kind": "card_reset", "windows": clean_matched}
        if "plan_change" in origin_kinds:
            return {"kind": "plan_change", "windows": clean_matched}
        return {"kind": "unverified_reset", "windows": clean_matched}
    if any(origin_kinds):
        clean_matched = [
            {k: v for k, v in m.items() if k != "_origin_kind"}
            for m in matched if not m.get("_origin_kind")
        ]
    return {"kind": "unexpected_reset", "windows": clean_matched}


def _infer_user_source(usr, email="", explicit_src=""):
    src = str(explicit_src or "").strip().casefold()
    if src in ("user_id", "email"):
        return src
    u = str(usr or "").strip().casefold()
    em = str(email or "").strip().casefold()
    if not u:
        return "unknown"
    if (em and u == em) or "@" in u:
        return "email"
    return "user_id"


def _account_workspace_info(
    provider, identity, snap=None, *, plan_tag="", ws_source="", ws_name="", email="", user_source="",
):
    ident = identity if isinstance(identity, dict) else {}
    snap = snap if isinstance(snap, dict) else {}
    raw_ident_ws = str(ident.get("workspace") or "").strip().casefold()
    raw_ws_name = str(ws_name or snap.get("workspace_name") or "").strip().casefold()
    plan_raw = str(snap.get("plan") or plan_tag or "").strip().casefold()
    plan = normalize_plan_badge(provider, snap.get("plan") or plan_tag)
    norm_email = str(email or snap.get("email") or "").strip().casefold()
    raw_usr = str(ident.get("user") or "").strip().casefold()
    usr = raw_usr or norm_email
    if not norm_email and "@" in usr:
        norm_email = usr
    usr_src = _infer_user_source(raw_usr or usr, norm_email, user_source or snap.get("user_source") or "")
    if provider != "codex":
        return raw_ident_ws or raw_ws_name, "other", raw_ws_name, plan, usr, norm_email, usr_src
    src = str(ws_source or snap.get("workspace_source") or "").strip().casefold()
    if src not in ("account_id", "workspace_name", "personal", "unknown"):
        if raw_ident_ws:
            if raw_ws_name and raw_ident_ws == raw_ws_name:
                src = "workspace_name"
            else:
                src = "account_id"
        elif raw_ws_name:
            src = "workspace_name"
            raw_ident_ws = raw_ws_name
        elif plan_raw in ("plus", "pro", "free", "go") or plan in ("Plus", "Pro", "Free", "Go"):
            src = "personal"
        else:
            src = "unknown"
    ws = raw_ident_ws or (raw_ws_name if src == "workspace_name" else "")
    return ws, src, raw_ws_name, plan, usr, norm_email, usr_src


def _workspaces_independent(
    provider, a_ws, a_src, a_name, a_usr, b_ws, b_src, b_name, b_usr, *,
    a_email="", a_usrc="", b_email="", b_usrc="",
):
    """True only when two accounts are proven to belong to independent scopes for global reset confirmation."""
    au_src = _infer_user_source(a_usr, a_email, a_usrc)
    bu_src = _infer_user_source(b_usr, b_email, b_usrc)
    ae = str(a_email or "").strip().casefold() or (a_usr if "@" in str(a_usr or "") else "")
    be = str(b_email or "").strip().casefold() or (b_usr if "@" in str(b_usr or "") else "")
    both_native_uid = bool(au_src == "user_id" and bu_src == "user_id" and a_usr and b_usr)
    if provider != "codex":
        if both_native_uid:
            return a_usr != b_usr
        if ae and be:
            return ae != be
        return bool(not a_usr or not b_usr or a_usr != b_usr)
    if a_src == "unknown" or b_src == "unknown":
        return False
    if a_src == "personal" or b_src == "personal":
        # Whenever `personal` participates, require comparable distinct native user IDs or distinct normalized emails.
        # Same email without distinct comparable native user IDs is treated as the same identity.
        if both_native_uid:
            return a_usr != b_usr
        if ae and be:
            return ae != be
        if au_src != bu_src and (au_src == "email" or bu_src == "email"):
            return False
        if a_src == "personal" and b_src == "personal":
            return bool(not a_usr or not b_usr or a_usr != b_usr)
        return bool(a_usr and b_usr and a_usr != b_usr)
    if a_ws and b_ws and a_ws == b_ws:
        return False
    if a_src == "account_id" and b_src == "account_id":
        return bool(a_ws and b_ws and a_ws != b_ws)
    if a_src == "workspace_name" and b_src == "workspace_name":
        return bool(a_ws and b_ws and a_ws != b_ws)
    id_name = a_name if a_src == "account_id" else b_name
    name_val = b_ws if a_src == "account_id" else a_ws
    if not id_name or not name_val:
        return False
    return id_name != name_val


def _workspaces_independent_info(provider, info_a, info_b):
    a_ws, a_src, a_name, a_usr, a_email, a_usrc = info_a
    b_ws, b_src, b_name, b_usr, b_email, b_usrc = info_b
    return _workspaces_independent(
        provider, a_ws, a_src, a_name, a_usr, b_ws, b_src, b_name, b_usr,
        a_email=a_email, a_usrc=a_usrc, b_email=b_email, b_usrc=b_usrc,
    )


def _workspaces_proven_same(
    provider, a_ws, a_src, a_name, a_usr, b_ws, b_src, b_name, b_usr, *,
    a_email="", a_usrc="", b_email="", b_usrc="",
):
    """True when two accounts are proven to belong to the same shared workspace (distinct users)."""
    if provider != "codex":
        return False
    if a_src in ("unknown", "personal") or b_src in ("unknown", "personal"):
        return False
    au_src = _infer_user_source(a_usr, a_email, a_usrc)
    bu_src = _infer_user_source(b_usr, b_email, b_usrc)
    ae = str(a_email or "").strip().casefold() or (a_usr if "@" in str(a_usr or "") else "")
    be = str(b_email or "").strip().casefold() or (b_usr if "@" in str(b_usr or "") else "")
    both_native_uid = bool(au_src == "user_id" and bu_src == "user_id" and a_usr and b_usr)
    if both_native_uid:
        if a_usr == b_usr:
            return False
    else:
        if ae and be and ae == be:
            return False
        if a_usr and b_usr and a_usr == b_usr:
            return False
    if a_ws and b_ws and a_ws == b_ws and a_src == b_src:
        return True
    if a_src != b_src:
        id_name = a_name if a_src == "account_id" else b_name
        name_val = b_ws if a_src == "account_id" else a_ws
        return bool(id_name and name_val and id_name == name_val)
    return False


def _workspaces_proven_same_info(provider, info_a, info_b):
    a_ws, a_src, a_name, a_usr, a_email, a_usrc = info_a
    b_ws, b_src, b_name, b_usr, b_email, b_usrc = info_b
    return _workspaces_proven_same(
        provider, a_ws, a_src, a_name, a_usr, b_ws, b_src, b_name, b_usr,
        a_email=a_email, a_usrc=a_usrc, b_email=b_email, b_usrc=b_usrc,
    )


def _ws_info_to_record(ws, src, wname, usr, email="", usr_src=""):
    rec = {"ws": ws, "src": src, "name": wname, "usr": usr}
    if email:
        rec["email"] = email
    if usr_src:
        rec["usr_src"] = usr_src
    return rec


def _ws_record_to_tuple(rec):
    if not isinstance(rec, dict):
        return "", "unknown", "", "", "", "unknown"
    ws = str(rec.get("ws") or "").strip().casefold()
    src = str(rec.get("src") or "").strip().casefold()
    wname = str(rec.get("name") or "").strip().casefold()
    usr = str(rec.get("usr") or "").strip().casefold()
    email = str(rec.get("email") or "").strip().casefold()
    if not email and "@" in usr:
        email = usr
    usrc = _infer_user_source(usr, email, rec.get("usr_src") or "")
    return ws, src, wname, usr, email, usrc


def _account_strata(provider, identity, snap):
    ws, _, _, plan, usr, _, _ = _account_workspace_info(provider, identity, snap)
    return ws, plan, usr


def _ensure_policy_row(db, provider):
    row = one(db, "SELECT * FROM probe_policies WHERE provider=%s", (provider,))
    if row is None:
        row = one(
            db,
            """INSERT INTO probe_policies(provider) VALUES(%s)
               ON CONFLICT(provider) DO UPDATE SET provider=EXCLUDED.provider RETURNING *""",
            (provider,),
        )
    return row


def _timestamp(value, default=0):
    return value if type(value) is int and 0 < value < 10**12 else default


def _panel_entry(raw, fallback_until=0):
    if isinstance(raw, list):
        ws = str(raw[0] if len(raw) > 0 else "").strip().casefold()
        plan = str(raw[1] if len(raw) > 1 else "")
        reset_at = _timestamp(raw[2] if len(raw) > 2 else 0, fallback_until)
        runner = str(raw[3] if len(raw) > 3 else "")
        usr = str(raw[4] if len(raw) > 4 else "").strip().casefold()
        return [ws, plan, reset_at, runner, usr]
    return ["", "", fallback_until, "", ""]


def _query_priority_candidates(db, provider, trigger, at, prio, *, trigger_ws="", trigger_plan="", exclude_names=(), limit=MAX_VERIFIERS):
    rows = db.execute(
        """SELECT a.name, COALESCE(a.identity->>'workspace','') AS ws, COALESCE(a.identity->>'user','') AS usr,
                  a.plan_tag, a.probe_priority, COALESCE(a.probe_reset_at, a.min_reset_at) AS min_reset_at,
                  a.runner, a.last_seen,
                  COALESCE(s.data->>'workspace_source','') AS ws_source,
                  COALESCE(s.data->>'workspace_name','') AS ws_name,
                  COALESCE(s.data->>'email','') AS email,
                  COALESCE(s.data->>'user_source','') AS user_source
           FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot
           WHERE a.enabled AND a.trashed_at IS NULL AND a.provider=%s AND a.name<>%s AND a.status IN ('ready','retry')
             AND a.probe_priority=%s AND COALESCE(a.probe_reset_at, a.min_reset_at)>%s
           ORDER BY (LOWER(COALESCE(a.identity->>'workspace',''))=%s), (COALESCE(a.plan_tag,'')=%s),
                    a.probe_priority, a.last_seen, a.name LIMIT %s""",
        (provider, trigger, prio, at + EARLY_MARGIN_SECONDS, trigger_ws, trigger_plan, limit + len(exclude_names) + 1),
    ).fetchall()
    skip = set(exclude_names or ())
    filtered = [r for r in rows if r["name"] not in skip]
    panel = {}
    meta = {}
    for row in filtered[:limit]:
        ws, ws_src, ws_name, plan_norm, usr, email_n, usr_src = _account_workspace_info(
            provider,
            {"workspace": row.get("ws"), "user": row.get("usr")},
            plan_tag=row.get("plan_tag") or "",
            ws_source=row.get("ws_source") or "",
            ws_name=row.get("ws_name") or "",
            email=row.get("email") or "",
            user_source=row.get("user_source") or "",
        )
        panel[row["name"]] = [
            ws,
            row.get("plan_tag") or plan_norm or "",
            _timestamp(row.get("min_reset_at"), at + DEFAULT_WAVE_HORIZON_SECONDS),
            row.get("runner") or "",
            usr,
        ]
        meta[row["name"]] = {
            "prio": int(row["probe_priority"]) if row.get("probe_priority") is not None else int(prio),
            "ws_source": ws_src,
            "ws_name": ws_name,
            "email": email_n,
            "usr_src": usr_src,
        }
    return panel, meta, len(filtered) <= limit


def _candidate_panel(db, provider, trigger, at, *, trigger_ws="", trigger_plan=""):
    """Freeze up to `MAX_VERIFIERS` verifier accounts, preferring consumed (`prio=0`) and falling back to full-active (`prio=1`)."""
    panel, _, census = _query_priority_candidates(
        db, provider, trigger, at, 0, trigger_ws=trigger_ws, trigger_plan=trigger_plan, limit=MAX_VERIFIERS,
    )
    if not panel:
        panel, _, census = _query_priority_candidates(
            db, provider, trigger, at, 1, trigger_ws=trigger_ws, trigger_plan=trigger_plan, limit=MAX_VERIFIERS,
        )
    return panel, census


def _refill_panel_with_full_active(db, provider, state, at):
    """Fallback to full-active (prio=1) candidates once initial prio=0 panel is excluded/expired."""
    if state.get("panel_tried_full"):
        return False
    state["panel_tried_full"] = True
    trig = state.get("trigger_account") or ""
    skip = (
        set(state.get("panel") or ())
        | set(state.get("excluded") or ())
        | set(state.get("positive_verifiers") or ())
        | set(state.get("passive_settled") or ())
        | ({trig} if trig else set())
    )
    live_now = len(_live_panel_candidates(state, at))
    cap = max(0, MAX_VERIFIERS - live_now)
    if cap <= 0:
        return False
    trig_ws, _, _, _, _, _ = _state_trigger_ws_info(provider, state)
    trig_plan = (state.get("plans") or [""])[0]
    add_panel, add_meta, add_census = _query_priority_candidates(
        db, provider, trig, at, 1, trigger_ws=trig_ws, trigger_plan=trig_plan, exclude_names=skip, limit=cap,
    )
    if not add_panel:
        return False
    panel = dict(state.get("panel") or {})
    order = list(state.get("panel_order") or [])
    p_meta = dict(state.get("panel_meta") or {})
    for n, val in add_panel.items():
        panel[n] = val
        if n not in order:
            order.append(n)
    p_meta.update(add_meta)
    state["panel"] = panel
    state["panel_order"] = order
    state["panel_meta"] = p_meta
    state["census"] = bool(state.get("census", True)) and add_census
    return True


def _has_unexcluded_peer(db, provider, trigger, excluded_names=()):
    excl = [n for n in dict.fromkeys(excluded_names or ()) if n and n != trigger]
    if excl:
        return bool(one(
            db,
            """SELECT 1 AS ok FROM accounts WHERE enabled AND trashed_at IS NULL
               AND provider=%s AND name<>%s AND status IN ('ready','retry')
               AND NOT (name=ANY(%s::text[])) LIMIT 1""",
            (provider, trigger, excl),
        ))
    return bool(one(
        db,
        """SELECT 1 AS ok FROM accounts WHERE enabled AND trashed_at IS NULL
           AND provider=%s AND name<>%s AND status IN ('ready','retry') LIMIT 1""",
        (provider, trigger),
    ))


def _load_panel_meta(db, provider, names):
    """Best-effort workspace provenance and priority metadata for panel members."""
    if not names:
        return {}
    try:
        rows = db.execute(
            """SELECT a.name, a.identity, a.plan_tag, a.probe_priority,
                      COALESCE(s.data->>'workspace_source','') AS ws_source,
                      COALESCE(s.data->>'workspace_name','') AS ws_name,
                      COALESCE(s.data->>'email','') AS email,
                      COALESCE(s.data->>'user_source','') AS user_source
               FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot
               WHERE a.provider=%s AND a.name=ANY(%s::text[])""",
            (provider, list(names)),
        ).fetchall() or ()
    except Exception:
        return {}
    meta = {}
    for row in rows:
        if not isinstance(row, dict) or not row.get("name"):
            continue
        _, ws_src, ws_name, _, _, email_n, usr_src = _account_workspace_info(
            provider, row.get("identity"),
            plan_tag=row.get("plan_tag") or "",
            ws_source=row.get("ws_source") or "",
            ws_name=row.get("ws_name") or "",
            email=row.get("email") or "",
            user_source=row.get("user_source") or "",
        )
        meta[row["name"]] = {
            "prio": int(row["probe_priority"]) if row.get("probe_priority") is not None else 0,
            "ws_source": ws_src,
            "ws_name": ws_name,
            "email": email_n,
            "usr_src": usr_src,
        }
    return meta


def _ensure_panel(db, state, provider, at):
    fallback_until = _timestamp(state.get("until"), at + DEFAULT_WAVE_HORIZON_SECONDS)
    if "panel" in state:
        state["panel"] = {n: _panel_entry(v, fallback_until) for n, v in state["panel"].items()}
        if "panel_order" not in state:
            state["panel_order"] = list(state["panel"])
        if not isinstance(state.get("panel_meta"), dict):
            state["panel_meta"] = {}
        return
    trig_ws = (state.get("workspaces") or [""])[0]
    trig_plan = (state.get("plans") or [""])[0]
    panel, census = _candidate_panel(
        db, provider, state["trigger_account"], at, trigger_ws=trig_ws, trigger_plan=trig_plan
    )
    enrolled = dict.fromkeys([
        *(state.get("positive_verifiers") or ()),
        *(state.get("neg_checked") or ()),
        state.get("verifier"),
    ])
    ordered = [name for name in dict.fromkeys([*enrolled, *panel]) if name and name != state["trigger_account"]]
    panel_meta = _load_panel_meta(db, provider, ordered[:MAX_VERIFIERS])
    state.update(
        panel={n: panel.get(n, ["", "", fallback_until, "", ""]) for n in ordered[:MAX_VERIFIERS]},
        panel_order=ordered[:MAX_VERIFIERS],
        panel_meta=panel_meta,
        census=census and len(ordered) <= MAX_VERIFIERS,
    )


def _live_panel_candidates(state, at):
    panel = state["panel"]
    excluded = set(state.get("positive_verifiers") or ()) | set(state.get("excluded") or ())
    return [
        n for n in state["panel_order"]
        if n in panel and n not in excluded and _timestamp(panel[n][2]) > at + EARLY_MARGIN_SECONDS
    ]


def _live_neg_checked(state, at):
    """Return neg_checked entries whose panel baseline is still unexpired at `at`."""
    panel = state.get("panel") or {}
    neg = state.get("neg_checked") or {}
    return {
        k: v for k, v in neg.items()
        if k in panel and _timestamp(panel[k][2]) > at + EARLY_MARGIN_SECONDS
    }


def _next_verifier(state, at, *, recheck_min_age=1):
    panel = state["panel"]
    neg = state.get("neg_checked") or {}
    full_chk = state.get("full_checked") or {}
    order = state["panel_order"]
    live = _live_panel_candidates(state, at - max(0, recheck_min_age))
    candidates = [
        n for n in live
        if max(neg.get(n, 0), full_chk.get(n, 0)) <= at - recheck_min_age
    ]
    if not candidates and live:
        candidates = live
    dispatched = state.get("dispatched") or {}
    seen_ws = set(state.get("workspaces") or ())
    seen_plans = set(state.get("plans") or ())
    return min(
        candidates,
        key=lambda n: (
            max(neg.get(n, 0), full_chk.get(n, 0), dispatched.get(n, 0)),
            bool(panel[n][0] and panel[n][0] in seen_ws),
            bool(panel[n][1] and panel[n][1] in seen_plans),
            order.index(n),
        ),
        default=None,
    )


def _state_trigger_ws_info(provider, state):
    trig_ws = str(state.get("trigger_workspace") or "").strip().casefold()
    trig_usr = str(state.get("trigger_user") or "").strip().casefold()
    trig_email = str(state.get("trigger_email") or "").strip().casefold()
    if not trig_email and "@" in trig_usr:
        trig_email = trig_usr
    trig_usrc = _infer_user_source(trig_usr, trig_email, state.get("trigger_user_source") or "")
    trig_name = str(state.get("trigger_workspace_name") or "").strip().casefold()
    trig_src = str(state.get("trigger_workspace_source") or "").strip().casefold()
    if provider != "codex":
        return trig_ws, "other", trig_name, trig_usr, trig_email, trig_usrc
    if trig_src not in ("account_id", "workspace_name", "personal", "unknown"):
        if trig_ws:
            trig_src = "workspace_name" if (trig_name and trig_ws == trig_name) else "account_id"
        else:
            plans = state.get("plans") or []
            p0 = str(plans[0] if plans else "").strip().casefold()
            trig_src = "personal" if p0 in ("plus", "pro", "free", "go") else "unknown"
    return trig_ws, trig_src, trig_name, trig_usr, trig_email, trig_usrc


def _panel_member_ws_info(provider, state, name):
    info = (state.get("panel") or {}).get(name) or ["", "", 0, "", ""]
    meta = (state.get("panel_meta") or {}).get(name) if isinstance(state.get("panel_meta"), dict) else None
    meta = meta if isinstance(meta, dict) else {}
    ws = str(info[0] or "").strip().casefold()
    plan = str(info[1] or "").strip().casefold()
    usr = str(info[4] or "").strip().casefold()
    email = str(meta.get("email") or "").strip().casefold()
    if not email and "@" in usr:
        email = usr
    usrc = _infer_user_source(usr, email, meta.get("usr_src") or "")
    wname = str(meta.get("ws_name") or "").strip().casefold()
    src = str(meta.get("ws_source") or "").strip().casefold()
    if provider != "codex":
        return ws, "other", wname, usr, email, usrc
    if src not in ("account_id", "workspace_name", "personal", "unknown"):
        if ws:
            src = "workspace_name" if (wname and ws == wname) else "account_id"
        elif plan in ("plus", "pro", "free", "go"):
            src = "personal"
        else:
            src = "unknown"
    return ws, src, wname, usr, email, usrc


def _positive_identity_infos(provider, state, pos_accounts):
    """Collect (account_name, (ws, src, wname, usr, email, usrc)) for trigger + all positive accounts."""
    stored = state.get("positive_identities") if isinstance(state.get("positive_identities"), dict) else {}
    trig = state.get("trigger_account") or ""
    trig_key = trig or "__trigger__"
    infos = []
    seen = {trig_key}
    if trig and isinstance(stored.get(trig), dict):
        infos.append((trig_key, _ws_record_to_tuple(stored[trig])))
    else:
        infos.append((trig_key, _state_trigger_ws_info(provider, state)))
    for n in pos_accounts or ():
        if not n or n in seen:
            continue
        seen.add(n)
        if isinstance(stored.get(n), dict):
            infos.append((n, _ws_record_to_tuple(stored[n])))
        else:
            infos.append((n, _panel_member_ws_info(provider, state, n)))
    return infos


def _verifier_source_tag(state, acct_name):
    if acct_name == state.get("trigger_account"):
        return "trigger"
    if acct_name in (state.get("positive_verifiers") or ()):
        return "panel"
    if acct_name in (state.get("passive_settled") or ()):
        return "passive"
    if acct_name in (state.get("catchup_positives") or ()):
        return "catchup"
    if acct_name in (state.get("panel") or ()):
        return "panel"
    return "catchup"


def _prove_corroboration_scope(provider, state, pos_accounts):
    """Return (scope, proof) where scope is 'global', 'workspace', or None."""
    if not pos_accounts:
        return None, None
    all_pos = _positive_identity_infos(provider, state, pos_accounts)
    if len(all_pos) < 2:
        return None, None
    # 1) Any verifiable independent pair across the entire positive set proves a global reset.
    for i in range(len(all_pos)):
        for j in range(i + 1, len(all_pos)):
            if _workspaces_independent_info(provider, all_pos[i][1], all_pos[j][1]):
                na, nb = all_pos[i][0], all_pos[j][0]
                return "global", {
                    "scope": "global",
                    "pair": [na, nb],
                    "sources": {na: _verifier_source_tag(state, na), nb: _verifier_source_tag(state, nb)},
                }
    if provider != "codex":
        return None, None
    # 2) Workspace-level confirmation requires proven same-workspace accounts (distinct users, never 'unknown')
    #    and no remaining unexcluded panel member independent from any positive account.
    panel = state.get("panel") or {}
    excluded = set(state.get("excluded") or ())
    pos_names = {n for n, _ in all_pos}
    other_ws_in_panel = any(
        _workspaces_independent_info(provider, p_info, _panel_member_ws_info(provider, state, m))
        for _, p_info in all_pos
        for m in panel
        if m not in excluded and m not in pos_names
    )
    same_pair = None
    for i in range(len(all_pos)):
        for j in range(i + 1, len(all_pos)):
            if _workspaces_proven_same_info(provider, all_pos[i][1], all_pos[j][1]):
                same_pair = (all_pos[i][0], all_pos[j][0])
                break
        if same_pair:
            break
    if not other_ws_in_panel and same_pair:
        na, nb = same_pair
        return "workspace", {
            "scope": "workspace",
            "pair": [na, nb],
            "sources": {na: _verifier_source_tag(state, na), nb: _verifier_source_tag(state, nb)},
        }
    return None, None


def _corroboration_scope(provider, state, pos_accounts):
    """Return 'global', 'workspace', or None via pairwise independence across all positive accounts."""
    scope, _ = _prove_corroboration_scope(provider, state, pos_accounts)
    return scope


def _has_independent_corroboration(provider, state, pos_accounts):
    return _corroboration_scope(provider, state, pos_accounts) is not None


def _request_verifier(db, provider, name, due):
    row = one(
        db,
        """SELECT due_at FROM accounts
           WHERE name=%s AND provider=%s AND trashed_at IS NULL
             AND enabled AND status IN ('ready','retry')""",
        (name, provider),
    )
    if row is None:
        return False
    if row.get("due_at") is None or row["due_at"] > due:
        db.execute(
            """UPDATE accounts SET due_at=LEAST(due_at,%s)
               WHERE name=%s AND provider=%s AND trashed_at IS NULL
                 AND enabled AND status IN ('ready','retry') AND due_at>%s""",
            (due, name, provider, due),
        )
        notify_wakeup(db)
    return True


def _normalize_baselines(db, provider, raw_baselines, fallback_until, at):
    if not isinstance(raw_baselines, dict) or not raw_baselines:
        return {}
    legacy_names = [k for k, v in raw_baselines.items() if not isinstance(v, dict)]
    legacy_rows = {}
    if legacy_names:
        rows = db.execute(
            "SELECT name,runner,COALESCE(probe_reset_at,min_reset_at) AS min_reset_at FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND name=ANY(%s::text[])",
            (provider, legacy_names),
        ).fetchall()
        legacy_rows = {r["name"]: r for r in rows}
    normalized = {}
    for name, val in raw_baselines.items():
        if isinstance(val, dict):
            rst = _timestamp(val.get("reset_at"), fallback_until)
            if rst > at + EARLY_MARGIN_SECONDS:
                normalized[name] = {
                    "runner": str(val.get("runner") or ""),
                    "reset_at": rst,
                    "checked_at": _timestamp(val.get("checked_at"), 0),
                }
        else:
            row = legacy_rows.get(name)
            rst = _timestamp(row.get("min_reset_at") if row else 0, fallback_until)
            if rst > at + EARLY_MARGIN_SECONDS:
                normalized[name] = {
                    "runner": str((row or {}).get("runner") or val or ""),
                    "reset_at": rst,
                    "checked_at": 0,
                }
    return normalized


def _snapshot_catchup_baselines(db, provider, settled_names, at, *, checked_times=None):
    checked_times = checked_times or {}
    rows = db.execute(
        """SELECT name,runner,COALESCE(probe_reset_at,min_reset_at) AS min_reset_at FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND status IN ('ready','retry')
           AND probe_priority IS NOT NULL AND COALESCE(probe_reset_at,min_reset_at)>%s AND NOT (name=ANY(%s::text[]))""",
        (provider, at + EARLY_MARGIN_SECONDS, list(settled_names)),
    ).fetchall()
    return {
        r["name"]: {
            "runner": r["runner"],
            "reset_at": _timestamp(r.get("min_reset_at"), at + DEFAULT_WAVE_HORIZON_SECONDS),
            "checked_at": _timestamp(checked_times.get(r["name"]), 0),
        }
        for r in rows
    }


def _next_laggard(baselines):
    if not baselines:
        return None
    return min(baselines, key=lambda n: (_timestamp(baselines[n].get("checked_at"), 0), n))


def _verification_meta(state, pos_accounts, neg_map, *, extra=None, proof=None):
    trig = state.get("trigger_account")
    pos_dedup = list(dict.fromkeys(n for n in (pos_accounts or ()) if n and n != trig))
    passive_set = set(state.get("passive_settled") or ())
    passive_ver = [n for n in pos_dedup if n in passive_set]
    checked = list(dict.fromkeys([*([trig] if trig else []), *pos_dedup, *neg_map]))
    meta = {
        "n_verifiers": len(pos_dedup) + len(neg_map),
        "k_positive": len(pos_dedup),
        "backoff_step": int(state.get("backoff_step") or 0),
        "positive_verifiers": pos_dedup,
        "checked_accounts": checked,
    }
    if passive_ver:
        meta["passive_verifiers"] = passive_ver
    if isinstance(proof, dict) and proof.get("pair"):
        meta["proof_pair"] = list(proof["pair"])
        if isinstance(proof.get("sources"), dict):
            meta["proof_sources"] = dict(proof["sources"])
    if extra:
        meta.update(extra)
    return meta


def _close_confirming(db, provider, state, at, *, forced_outcome=None):
    trig = state.get("trigger_account")
    if not trig:
        db.execute("UPDATE probe_policies SET state='{}'::jsonb WHERE provider=%s", (provider,))
        return
    _ensure_panel(db, state, provider, at)
    pos_accounts = list(dict.fromkeys(state.get("positive_verifiers") or []))
    passive_accounts = list(dict.fromkeys(state.get("passive_settled") or []))
    all_pos_accounts = list(dict.fromkeys([*pos_accounts, *passive_accounts]))
    settled = list(dict.fromkeys([trig, *all_pos_accounts]))
    neg_map = {k: _timestamp(v) for k, v in (state.get("neg_checked") or {}).items()}
    excluded = set(state.get("excluded") or ())
    unchecked = set(state["panel"]) - set(pos_accounts) - neg_map.keys() - excluded
    proof_for_close = None
    if forced_outcome:
        outcome = forced_outcome
    elif len(settled) > 1:
        all_infos = _positive_identity_infos(provider, state, all_pos_accounts)
        same_pair = None
        for i in range(len(all_infos)):
            for j in range(i + 1, len(all_infos)):
                if _workspaces_proven_same_info(provider, all_infos[i][1], all_infos[j][1]):
                    same_pair = (all_infos[i][0], all_infos[j][0])
                    break
            if same_pair:
                break
        if same_pair:
            outcome = "workspace_reset"
            na, nb = same_pair
            proof_for_close = {
                "scope": "workspace",
                "pair": [na, nb],
                "sources": {na: _verifier_source_tag(state, na), nb: _verifier_source_tag(state, nb)},
            }
        else:
            outcome = "unconfirmed_scope"
    elif not state["panel"]:
        outcome = "single_account_early_reset"
    elif unchecked or not neg_map:
        outcome = "confirmation_timeout"
    else:
        outcome = "isolated_single_account"
    last_verifier = next(reversed(all_pos_accounts or list(neg_map)), None)
    meta = _verification_meta(
        state,
        all_pos_accounts,
        neg_map,
        extra={"expired_after_seconds": max(0, at - _timestamp(state.get("triggered_at"), at))},
        proof=proof_for_close,
    )
    db.execute("UPDATE probe_policies SET state='{}'::jsonb, last_probe_at=%s WHERE provider=%s", (at, provider))
    db.execute(
        """INSERT INTO global_reset_events(provider,detected_at,confirmed_at,outcome,
           trigger_account,verifier_account,affected_accounts,detail)
           VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            provider,
            _timestamp(state.get("triggered_at"), at),
            at,
            outcome,
            trig,
            last_verifier,
            len(settled),
            Jsonb({
                "verification": meta,
                "sprt": meta,
                "settled_accounts": settled,
                "trigger_windows": state.get("windows") or [],
            }),
        ),
    )


def _confirm_wave(db, policy, state, verifier, settled, meta, at, *, outcome="confirmed_global_reset"):
    provider = policy["provider"]
    trig, triggered_at = state["trigger_account"], state["triggered_at"]
    excluded = list(dict.fromkeys(state.get("excluded") or []))
    neg_checked = state.get("neg_checked") or {}
    baselines = _snapshot_catchup_baselines(
        db, provider, [*settled, *excluded], at, checked_times=neg_checked
    )
    interval0 = policy_probe_interval(policy, 0)

    # Monitored accounts without an active consumed baseline get at most one gentle paced visit.
    once = db.execute(
        """WITH initial_checks AS (
               SELECT name, %s::bigint + row_number() OVER (PARTITION BY runner ORDER BY last_seen,name) - 1 AS deadline
               FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND status IN ('ready','retry')
                 AND ((wake AND targets IS DISTINCT FROM '{}'::jsonb) OR (provider='codex' AND redeem))
                 AND NOT (name=ANY(%s::text[])))
           UPDATE accounts a SET due_at=c.deadline FROM initial_checks c
           WHERE a.name=c.name AND a.due_at>c.deadline RETURNING a.name""",
        (at + interval0, provider, [*settled, *excluded, *baselines]),
    ).fetchall()
    if once:
        notify_wakeup(db)

    trig_ws, trig_src, trig_name, trig_usr, trig_email, trig_usrc = _state_trigger_ws_info(provider, state)
    ev_detail = {
        "verification": meta,
        "sprt": meta,
        "trigger_windows": state.get("windows") or [],
        "refreshed_accounts": [*baselines, *(row["name"] for row in once)],
        "settled_accounts": settled,
    }
    if outcome == "workspace_reset_confirmed":
        ev_detail["workspace_confirmed_at"] = at
        ev_detail["workspace_verifier_account"] = verifier
    else:
        ev_detail["global_confirmed_at"] = at
        ev_detail["global_verifier_account"] = verifier

    ev_row = one(
        db,
        """INSERT INTO global_reset_events(provider,detected_at,confirmed_at,outcome,
           trigger_account,verifier_account,affected_accounts,detail)
           VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
        (
            provider,
            triggered_at,
            at,
            outcome,
            trig,
            verifier,
            len(settled),
            Jsonb(ev_detail),
        ),
    )

    absorb_floor = at + max(SETTLED_ABSORB_MIN_SECONDS, policy["probe_seconds"] * 2)
    until = (
        max(absorb_floor, _wave_horizon(at, policy["probe_seconds"], [b["reset_at"] for b in baselines.values()]))
        if baselines else absorb_floor
    )
    nxt = _next_laggard(baselines)
    runner_due = {}
    next_probe_at = until
    while nxt is not None:
        immediate = _timestamp(baselines[nxt].get("checked_at"), 0) == 0
        cand_due = min(until, at + interval0)
        if _request_verifier(db, provider, nxt, 0 if immediate else cand_due):
            next_probe_at = cand_due
            target_runner = baselines[nxt]["runner"] or state.get("runner") or ""
            if target_runner:
                runner_due = {target_runner: next_probe_at}
            break
        baselines.pop(nxt, None)
        excluded.append(nxt)
        nxt = _next_laggard(baselines)

    pos_identities = {}
    for pname, pinfo in _positive_identity_infos(provider, state, [n for n in settled if n != trig]):
        pos_identities[pname] = _ws_info_to_record(*pinfo)
    catchup_state = {
        "stage": "catching_up",
        "event_id": ev_row["id"],
        "outcome": outcome,
        "trigger_account": trig,
        "trigger_workspace": trig_ws,
        "trigger_workspace_source": trig_src,
        "trigger_workspace_name": trig_name,
        "trigger_user": trig_usr,
        "trigger_email": trig_email,
        "trigger_user_source": trig_usrc,
        "positive_identities": pos_identities,
        "positive_verifiers": list(state.get("positive_verifiers") or ()),
        "passive_settled": list(state.get("passive_settled") or ()),
        "catchup_positives": [],
        "neg_checked": dict(neg_checked),
        "triggered_at": triggered_at,
        "confirmed_at": at,
        "last_positive_at": at,
        "runner": (baselines[nxt]["runner"] if nxt and baselines[nxt].get("runner") else state.get("runner")),
        "until": until,
        "backoff_step": 0,
        "verifier": nxt,
        "settled": settled,
        "baselines": baselines,
        "excluded": excluded,
        "runner_due": runner_due,
        "next_probe_at": next_probe_at,
    }
    if outcome == "workspace_reset_confirmed":
        catchup_state["workspace_confirmed_at"] = at
        catchup_state["workspace_verifier_account"] = verifier
    db.execute(
        "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
        (Jsonb(catchup_state), at, provider),
    )
    if outcome == "confirmed_global_reset":
        return {
            "provider": provider,
            "event_id": ev_row["id"] if ev_row else None,
            "affected_accounts": len(settled),
            "at": at,
        }
    return None


def _observe_verifier(db, policy, state, account, snap, signal, still_consumed, at, *, still_active_full=False, confirmed_out=None):
    provider, name = account["provider"], account["name"]
    trig, triggered_at = state["trigger_account"], state["triggered_at"]
    if name == trig:
        return
    _ensure_panel(db, state, provider, at)
    pos_accounts = list(dict.fromkeys(state.get("positive_verifiers") or []))
    excluded = list(dict.fromkeys(state.get("excluded") or []))
    if name in pos_accounts or name in excluded or name in (state.get("passive_settled") or ()):
        return

    is_pos = bool(signal and signal["kind"] == "unexpected_reset")
    local = bool(signal and signal["kind"] in ("card_reset", "plan_change", "unverified_reset"))
    ws, ws_src, ws_name, plan, usr, email_n, usr_src = _account_workspace_info(
        provider, account.get("identity"), snap, plan_tag=account.get("plan_tag") or "",
    )

    if name not in state["panel"]:
        if local:
            excluded.append(name)
            state["excluded"] = excluded
            db.execute("UPDATE probe_policies SET state=%s WHERE provider=%s", (Jsonb(state), provider))
            return
        if is_pos:
            passive = list(dict.fromkeys([*(state.get("passive_settled") or ()), name]))
            state["passive_settled"] = passive
            pos_id_map = dict(state.get("positive_identities") or {})
            pos_id_map[name] = _ws_info_to_record(ws, ws_src, ws_name, usr, email_n, usr_src)
            state["positive_identities"] = pos_id_map
            # An external account outside the frozen 12-verifier cap (or during passive confirming)
            # that independently proves a server-side reset also corroborates immediately.
            pseudo_panel = dict(state["panel"], **{name: [ws, plan, at + DEFAULT_WAVE_HORIZON_SECONDS, account.get("runner") or "", usr]})
            pseudo_meta = dict(state.get("panel_meta") or {}, **{name: {"prio": 1 if still_active_full else 0, "ws_source": ws_src, "ws_name": ws_name, "email": email_n, "usr_src": usr_src}})
            all_pos_names = list(dict.fromkeys([*pos_accounts, *passive]))
            corr_scope, corr_proof = _prove_corroboration_scope(provider, dict(state, panel=pseudo_panel, panel_meta=pseudo_meta), all_pos_names)
            if corr_scope is not None:
                neg_map = {k: _timestamp(v) for k, v in (state.get("neg_checked") or {}).items()}
                settled = list(dict.fromkeys([trig, *all_pos_names]))
                meta = _verification_meta(state, all_pos_names, neg_map, proof=corr_proof)
                out_kind = "confirmed_global_reset" if corr_scope == "global" else "workspace_reset_confirmed"
                conf = _confirm_wave(db, policy, state, name, settled, meta, at, outcome=out_kind)
                if conf and isinstance(confirmed_out, list):
                    confirmed_out.append(conf)
                return
            db.execute("UPDATE probe_policies SET state=%s WHERE provider=%s", (Jsonb(state), provider))
        return

    state["panel"][name][0] = ws or state["panel"][name][0]
    state["panel"][name][1] = plan or state["panel"][name][1]
    state["panel"][name][4] = usr or state["panel"][name][4]
    p_meta = dict(state.get("panel_meta") or {})
    cur_m = dict(p_meta.get(name) or {})
    cur_m["ws_source"] = ws_src
    if ws_name:
        cur_m["ws_name"] = ws_name
    if email_n:
        cur_m["email"] = email_n
    if usr_src:
        cur_m["usr_src"] = usr_src
    p_meta[name] = cur_m
    state["panel_meta"] = p_meta

    neg_map = {
        k: _timestamp(v) for k, v in (state.get("neg_checked") or {}).items()
        if k in state["panel"] and k not in pos_accounts and k not in excluded and k != trig
    }
    full_map = {
        k: _timestamp(v) for k, v in (state.get("full_checked") or {}).items()
        if k in state["panel"] and k not in pos_accounts and k not in excluded and k != trig
    }
    if at < max(neg_map.get(name, 0), full_map.get(name, 0)) or not (is_pos or local or still_consumed or still_active_full):
        return

    workspaces = list(dict.fromkeys([*(state.get("workspaces") or []), *([ws] if ws else [])]))
    plans = list(dict.fromkeys([*(state.get("plans") or []), *([plan] if plan else [])]))
    step = int(state.get("backoff_step") or 0)

    if local:
        neg_map.pop(name, None)
        full_map.pop(name, None)
        excluded.append(name)
    elif is_pos:
        neg_map.pop(name, None)
        full_map.pop(name, None)
        pos_accounts.append(name)
        pos_id_map = dict(state.get("positive_identities") or {})
        pos_id_map[name] = _ws_info_to_record(ws, ws_src, ws_name, usr, email_n, usr_src)
        state["positive_identities"] = pos_id_map
        step = 0
        state["last_positive_at"] = at
    elif still_consumed:
        neg_map[name] = at
        if state.get("verifier") in (None, name) or at >= _timestamp(state.get("next_probe_at"), at):
            step = min(16, step + 1)
    else:
        # Full-active (`prio=1`) verifier has not reset yet: rotate & back off without fabricating consumed negative proof.
        full_map[name] = at
        state.setdefault("dispatched", {})[name] = at
        if state.get("verifier") in (None, name) or at >= _timestamp(state.get("next_probe_at"), at):
            step = min(16, step + 1)

    state.update(
        neg_checked=neg_map,
        full_checked=full_map,
        excluded=excluded,
        positive_verifiers=pos_accounts,
        workspaces=workspaces,
        plans=plans,
        backoff_step=step,
    )
    all_pos_for_corr = list(dict.fromkeys([*pos_accounts, *(state.get("passive_settled") or [])]))
    settled = list(dict.fromkeys([trig, *all_pos_for_corr]))
    corr_scope, corr_proof = _prove_corroboration_scope(provider, state, all_pos_for_corr)
    meta = _verification_meta(state, all_pos_for_corr, neg_map, proof=corr_proof)
    if corr_scope is not None:
        out_kind = "confirmed_global_reset" if corr_scope == "global" else "workspace_reset_confirmed"
        conf = _confirm_wave(db, policy, state, pos_accounts[-1] if pos_accounts else all_pos_for_corr[-1], settled, meta, at, outcome=out_kind)
        if conf and isinstance(confirmed_out, list):
            confirmed_out.append(conf)
        return

    live_candidates = _live_panel_candidates(state, at)
    live_neg = _live_neg_checked(state, at)
    refilled_full = False
    if not live_candidates and not live_neg:
        refilled_full = _refill_panel_with_full_active(db, provider, state, at)
        live_candidates = _live_panel_candidates(state, at)
    if not live_candidates:
        if not live_neg and len(settled) <= 1:
            wave_cap = _timestamp(state.get("wave_until"), _wave_ceiling(triggered_at, policy["probe_seconds"]))
            passive_cap = min(wave_cap, triggered_at + min(1800, max(MIN_PROBE_SECONDS, int(policy["probe_seconds"])) * 3))
            if at < passive_cap and _has_unexcluded_peer(db, provider, trig, [*excluded, *settled, *neg_map]):
                state.update(
                    checked=meta["checked_accounts"],
                    n_verifiers=meta["n_verifiers"],
                    k_positive=meta["k_positive"],
                    verifier=None,
                    until=passive_cap,
                    wave_until=wave_cap,
                    next_probe_at=passive_cap,
                )
                db.execute("UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s", (Jsonb(state), at, provider))
                return
        forced = None if len(settled) > 1 else ("isolated_single_account" if neg_map else "confirmation_timeout")
        _close_confirming(db, provider, state, at, forced_outcome=forced)
        return

    ref_at = _timestamp(state.get("last_positive_at"), triggered_at)
    wave_until = _wave_ceiling(ref_at, policy["probe_seconds"])
    until = _wave_horizon(ref_at, policy["probe_seconds"], [state["panel"][n][2] for n in live_candidates])
    interval = policy_probe_interval(policy, step)
    cur_v = state.get("verifier")
    next_verifier = None
    immediate_chain = False
    next_probe_at = min(until, at + interval)
    first_choice = True
    while True:
        unchecked = set(_live_panel_candidates(state, at)) - neg_map.keys() - full_map.keys()
        if first_choice and is_pos and cur_v and cur_v != name and cur_v in unchecked:
            cand = cur_v
            cand_imm = False
            cand_due = min(until, _timestamp(state.get("next_probe_at"), at + interval))
        else:
            cand = _next_verifier(state, at + interval, recheck_min_age=interval)
            cand_imm = bool(cand and cand in unchecked and (is_pos or refilled_full))
            cand_due = min(until, at + interval)
            if not is_pos and not refilled_full and cur_v not in (None, name):
                cand_due = min(cand_due, _timestamp(state.get("next_probe_at"), cand_due))
        first_choice = False
        if not cand:
            if not _live_neg_checked(state, at) and _refill_panel_with_full_active(db, provider, state, at):
                refilled_full = True
                continue
            break
        if _request_verifier(db, provider, cand, 0 if cand_imm else cand_due):
            next_verifier, immediate_chain, next_probe_at = cand, cand_imm, cand_due
            break
        if cand not in excluded:
            excluded.append(cand)
        state["excluded"] = excluded
        neg_map.pop(cand, None)
        full_map.pop(cand, None)
        state["neg_checked"] = neg_map
        state["full_checked"] = full_map
    live_candidates = _live_panel_candidates(state, at)
    live_neg = _live_neg_checked(state, at)
    if not live_candidates:
        if not live_neg and len(settled) <= 1:
            wave_cap = _timestamp(state.get("wave_until"), _wave_ceiling(triggered_at, policy["probe_seconds"]))
            passive_cap = min(wave_cap, triggered_at + min(1800, max(MIN_PROBE_SECONDS, int(policy["probe_seconds"])) * 3))
            if at < passive_cap and _has_unexcluded_peer(db, provider, trig, [*excluded, *settled, *neg_map]):
                state.update(
                    checked=meta["checked_accounts"],
                    n_verifiers=meta["n_verifiers"],
                    k_positive=meta["k_positive"],
                    verifier=None,
                    until=passive_cap,
                    wave_until=wave_cap,
                    next_probe_at=passive_cap,
                )
                db.execute("UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s", (Jsonb(state), at, provider))
                return
        forced = None if len(settled) > 1 else ("isolated_single_account" if neg_map else "confirmation_timeout")
        _close_confirming(db, provider, state, at, forced_outcome=forced)
        return
    until = _wave_horizon(ref_at, policy["probe_seconds"], [state["panel"][n][2] for n in live_candidates])
    next_probe_at = min(until, next_probe_at)

    target_runner = (
        state["panel"][next_verifier][3]
        if next_verifier and state["panel"][next_verifier][3]
        else state.get("runner")
    )
    meta = _verification_meta(state, all_pos_for_corr, neg_map)
    state.update(
        checked=meta["checked_accounts"],
        n_verifiers=meta["n_verifiers"],
        k_positive=meta["k_positive"],
        verifier=next_verifier,
        runner=target_runner,
        until=until,
        wave_until=wave_until,
        next_probe_at=next_probe_at,
    )
    if immediate_chain:
        state.setdefault("dispatched", {})[next_verifier] = at
    db.execute("UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s", (Jsonb(state), at, provider))
    if next_verifier and next_verifier == name and not immediate_chain:
        return next_probe_at


def _try_extend_confirming_on_expiry(db, policy, state, at, *, current_account=None):
    """Before closing an expiring confirming wave whose prio=0 panel lapsed, try refilling prio=1 or bounded passive confirming."""
    provider = policy["provider"]
    trig = state.get("trigger_account") or ""
    started = _timestamp(state.get("triggered_at"))
    if not trig or started <= 0:
        return False
    ref_at = _timestamp(state.get("last_positive_at"), started)
    wave_until = _timestamp(state.get("wave_until"), _wave_ceiling(ref_at, policy["probe_seconds"]))
    if at >= wave_until:
        return False
    _ensure_panel(db, state, provider, at)
    neg_checked = state.get("neg_checked") or {}
    live_neg = _live_neg_checked(state, at)
    excluded = list(dict.fromkeys(state.get("excluded") or []))
    pos_accounts = list(dict.fromkeys(state.get("positive_verifiers") or []))
    passive_settled = list(dict.fromkeys(state.get("passive_settled") or []))
    step = int(state.get("backoff_step") or 0)
    interval = policy_probe_interval(policy, step)

    if not live_neg and not state.get("panel_tried_full"):
        if _refill_panel_with_full_active(db, provider, state, at):
            chosen = None
            while True:
                cand = _next_verifier(state, at)
                if not cand:
                    break
                if cand == current_account:
                    chosen = cand
                    break
                if _request_verifier(db, provider, cand, 0):
                    chosen = cand
                    break
                if cand not in excluded:
                    excluded.append(cand)
                state["excluded"] = excluded
            live = _live_panel_candidates(state, at)
            if live:
                new_until = min(
                    wave_until,
                    _wave_horizon(ref_at, policy["probe_seconds"], [state["panel"][n][2] for n in live]),
                )
                next_probe_at = min(new_until, at + interval)
                state["until"] = new_until
                state["wave_until"] = wave_until
                state["verifier"] = chosen
                state["next_probe_at"] = next_probe_at
                if chosen and state["panel"][chosen][3]:
                    state["runner"] = state["panel"][chosen][3]
                if chosen and chosen != current_account:
                    state.setdefault("dispatched", {})[chosen] = at
                db.execute(
                    "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
                    (Jsonb(state), at, provider),
                )
                return True

    if not live_neg and not pos_accounts and not passive_settled:
        passive_cap = min(wave_until, started + min(1800, max(MIN_PROBE_SECONDS, int(policy["probe_seconds"])) * 3))
        if at < passive_cap and _timestamp(state.get("until"), 0) < passive_cap and _has_unexcluded_peer(
            db, provider, trig, [*excluded, *neg_checked],
        ):
            state["until"] = passive_cap
            state["wave_until"] = wave_until
            state["verifier"] = None
            state["next_probe_at"] = passive_cap
            db.execute(
                "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
                (Jsonb(state), at, provider),
            )
            return True
    return False


def on_snapshot_recorded(
    db, account_row, prev_snap, cur_snap, prev_at, at, *,
    transition_result=None, covered_pending=None,
):
    """Record a reset observation and return this account's next accelerated deadline, if any."""
    provider = account_row["provider"]
    name = account_row["name"]
    gen = account_row.get("generation") or ""
    if provider not in PROVIDERS:
        return

    raw_cur_snap = cur_snap
    raw_prev_snap = prev_snap
    scope = account_row.get("targets"), account_row.get("wake", True), account_row.get("redeem", False)
    full_cur_groups = cur_snap.get("groups")
    permission_groups = (prev_snap or {}).get("groups")
    cur_snap = dict(cur_snap, groups=scoped_probe_groups(provider, cur_snap, *scope))
    if not cur_snap["groups"]:
        return
    if prev_snap is not None:
        prev_snap = dict(prev_snap, groups=scoped_probe_groups(provider, prev_snap, *scope))

    def _has_recent_redeem(start_ts, end_ts):
        if provider not in ("codex", "claude") or not gen:
            return False
        return bool(
            one(
                db,
                """SELECT 1 AS ok FROM actions WHERE account=%s AND generation=%s
                   AND kind='redeem' AND (state='dispatching' OR state='verify'
                       OR outcome IN ('reset','alreadyRedeemed','already_used','observed_redeemed'))
                   AND COALESCE(attempted_at,created_at) BETWEEN %s AND %s LIMIT 1""",
                (name, gen, start_ts, end_ts),
            )
        )

    # If pending_advance was newly staged on cur_snap without Cycle.read() stamping origin_kind,
    # stamp its first-jump local origin directly on raw_cur_snap['window_obs'] so follow-up polls retain it.
    if raw_prev_snap is not None and isinstance(raw_cur_snap.get("window_obs"), dict):
        recent_red_pa = prev_at is not None and _has_recent_redeem(prev_at - 60, at)
        annotate_pending_advance_origins(
            provider, raw_prev_snap, raw_cur_snap, prev_at, at, raw_cur_snap["window_obs"],
            recent_scheduler_redeem=recent_red_pa,
        )

    signal = detect_unexpected_reset(
        provider, prev_snap, cur_snap, prev_at, at,
        permission_groups=permission_groups, permission_cur_groups=full_cur_groups,
        transition_result=transition_result, covered_pending=covered_pending,
    )
    if signal and provider in ("codex", "claude") and signal["kind"] in ("unexpected_reset", "unverified_reset") and prev_at is not None and gen:
        if _has_recent_redeem(prev_at - 60, at):
            signal = {"kind": "card_reset", "windows": signal["windows"]}

    episodes = cur_snap.get("floating_episodes")
    repeated = False
    if signal and episodes:
        fresh = []
        for w in signal["windows"]:
            g_ep = episodes.get(w["group"])
            if isinstance(g_ep, dict) and isinstance(g_ep.get("start"), int):
                ep_item = g_ep
            elif isinstance(g_ep, dict):
                ep_item = g_ep.get(w["window"]) if isinstance(g_ep.get(w["window"]), dict) else None
            else:
                ep_item = None
            if not (ep_item and ep_item.get("reported")):
                fresh.append(w)
            elif (
                signal["kind"] == "unexpected_reset"
                and isinstance(ep_item.get("reappear_since"), int)
                and not isinstance(ep_item.get("reappear_since"), bool)
                and "pending_probe" not in ep_item
            ):
                # Stash deferred probe evidence with explicit expiry and generation binding.
                exp_rst = w.get("expected_reset")
                max_exp = int(at) + PENDING_PROBE_MAX_AGE_SECONDS
                if isinstance(exp_rst, int) and not isinstance(exp_rst, bool) and exp_rst > at:
                    expires_at = min(max_exp, exp_rst)
                else:
                    expires_at = max_exp
                ep_item["pending_probe"] = {
                    "at": int(at),
                    "expires_at": int(expires_at),
                    "expected_reset": exp_rst if isinstance(exp_rst, int) and not isinstance(exp_rst, bool) else None,
                    "generation": str(gen or ""),
                    "kind": signal["kind"],
                    "window": dict(w),
                }
        repeated = not fresh
        signal = dict(signal, windows=fresh) if fresh else None
        for w in fresh:
            g_ep = episodes.get(w["group"])
            if isinstance(g_ep, dict) and isinstance(g_ep.get("start"), int):
                g_ep["reported"] = True
            elif isinstance(g_ep, dict) and isinstance(g_ep.get(w["window"]), dict):
                g_ep[w["window"]]["reported"] = True

    # Emit any deferred probe candidate promoted onto a newly-unlocked independent episode,
    # re-validating expiry, sampling gap, generation, and local reset exclusions.
    if isinstance(episodes, dict):
        promoted_windows = []
        local_signal = bool(signal and signal["kind"] in ("card_reset", "plan_change", "unverified_reset"))
        for gname, g_ep in episodes.items():
            if gname not in cur_snap["groups"] or not isinstance(g_ep, dict):
                continue
            items = [g_ep] if isinstance(g_ep.get("start"), int) else [
                v for v in g_ep.values() if isinstance(v, dict)
            ]
            for ep_item in items:
                prom = ep_item.pop("promoted_probe", None)
                if not (isinstance(prom, dict) and prom.get("kind") == "unexpected_reset"
                        and isinstance(prom.get("window"), dict) and not ep_item.get("reported")):
                    continue
                if local_signal:
                    continue
                pp_at = _timestamp(prom.get("at"), 0)
                pp_exp = _timestamp(prom.get("expires_at"), pp_at + PENDING_PROBE_MAX_AGE_SECONDS if pp_at else 0)
                pp_orig_rst = prom.get("expected_reset")
                if pp_orig_rst is None:
                    pp_orig_rst = (prom.get("window") or {}).get("expected_reset")
                pp_gen = str(prom.get("generation") or "")
                if (pp_at <= 0 or at < pp_at or at > pp_exp
                        or (isinstance(pp_orig_rst, int) and not isinstance(pp_orig_rst, bool) and at >= pp_orig_rst)
                        or (pp_gen and gen and pp_gen != gen)
                        or (prev_at is not None and (at - prev_at) > PENDING_PROBE_MAX_AGE_SECONDS)):
                    continue
                red_start = min(pp_at, prev_at) - 60 if prev_at is not None else pp_at - 60
                prom_origin = classify_transition_origin(
                    provider, prev_snap, cur_snap, prev_at, at, [gname],
                    recent_scheduler_redeem=_has_recent_redeem(red_start, at),
                )
                if prom_origin:
                    continue
                ep_item["reported"] = True
                promoted_windows.append(dict(prom["window"]))
        if promoted_windows:
            if signal is None:
                signal = {"kind": "unexpected_reset", "windows": promoted_windows}
                repeated = False
            elif signal["kind"] == "unexpected_reset":
                existing_pairs = {(w.get("group"), w.get("window")) for w in signal["windows"]}
                extra = [pw for pw in promoted_windows if (pw.get("group"), pw.get("window")) not in existing_pairs]
                if extra:
                    signal = dict(signal, windows=[*signal["windows"], *extra])
                    repeated = False

    if signal is None:
        active_probe = one(
            db, "SELECT 1 AS c FROM probe_policies WHERE provider=%s AND state ? 'stage'", (provider,)
        )
        if not active_probe:
            return
        if is_plan_change_reset(provider, prev_snap, cur_snap):
            signal = {"kind": "plan_change", "windows": []}
        elif is_card_redemption_reset(provider, prev_snap, cur_snap, prev_at, at):
            signal = {"kind": "card_reset", "windows": []}

    prev_prio = None if repeated else window_probe_priority(
        prev_snap, at, provider=provider, observed_at=snapshot_observed_at(prev_snap, prev_at),
    )
    cur_prio = window_probe_priority(
        cur_snap, at, provider=provider, observed_at=snapshot_observed_at(cur_snap, at),
    )
    had_active_before = prev_prio == 0
    still_active_full = prev_prio == 1 and cur_prio == 1
    confirmed_events = []
    ret_val = None

    with db.transaction():
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 41))", ("probe:" + provider,))
        policy = _ensure_policy_row(db, provider)
        state = dict(policy["state"]) if isinstance(policy.get("state"), dict) else {}
        stage = state.get("stage")

        if not policy["enabled"]:
            return
        started = _timestamp(state.get("triggered_at"))
        if stage and at < started:
            if not signal or signal["kind"] != "unexpected_reset" or started - at > EARLY_MARGIN_SECONDS:
                return
            at = started

        handled_catchup = False
        if stage == "catching_up":
            until = _timestamp(state.get("until"))
            if at >= until:
                db.execute("UPDATE probe_policies SET state='{}'::jsonb WHERE provider=%s", (provider,))
                state, stage = {}, None
            else:
                settled = list(dict.fromkeys(state.get("settled") or []))
                excluded = list(dict.fromkeys(state.get("excluded") or []))
                baselines = _normalize_baselines(db, provider, state.get("baselines"), until, at)
                if name in excluded or name in settled:
                    return
                step = int(state.get("backoff_step") or 0)
                re_excited = False
                if signal and signal["kind"] == "unexpected_reset":
                    settled.append(name)
                    catchup_pos = list(dict.fromkeys([*(state.get("catchup_positives") or ()), name]))
                    state["catchup_positives"] = catchup_pos
                    baselines.pop(name, None)
                    step = 0
                    re_excited = True
                    state["last_positive_at"] = at
                    ev_row_cur = None
                    if state.get("event_id"):
                        ev_row_cur = one(
                            db,
                            "SELECT outcome, trigger_account, verifier_account, confirmed_at, detail FROM global_reset_events WHERE id=%s",
                            (state["event_id"],),
                        )
                        if ev_row_cur:
                            state.setdefault("outcome", ev_row_cur.get("outcome"))
                            if ev_row_cur.get("trigger_account"):
                                state.setdefault("trigger_account", ev_row_cur["trigger_account"])
                            if ev_row_cur.get("outcome") == "workspace_reset_confirmed":
                                state.setdefault("workspace_confirmed_at", ev_row_cur.get("confirmed_at"))
                                state.setdefault("workspace_verifier_account", ev_row_cur.get("verifier_account"))
                        trig_acct = state.get("trigger_account")
                        if trig_acct and ("trigger_workspace" not in state or "trigger_workspace_source" not in state):
                            ta_row = one(
                                db,
                                """SELECT a.identity, a.plan_tag, s.data AS snap
                                   FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot
                                   WHERE a.name=%s""",
                                (trig_acct,),
                            )
                            if ta_row:
                                t_ws, t_src, t_name, _, t_usr, t_email, t_usrc = _account_workspace_info(
                                    provider, ta_row.get("identity"), ta_row.get("snap"),
                                    plan_tag=ta_row.get("plan_tag") or "",
                                )
                                state.setdefault("trigger_workspace", t_ws)
                                state.setdefault("trigger_workspace_source", t_src)
                                state.setdefault("trigger_workspace_name", t_name)
                                state.setdefault("trigger_user", t_usr)
                                state.setdefault("trigger_email", t_email)
                                state.setdefault("trigger_user_source", t_usrc)
                    ws, ws_src, ws_name, _, usr, email_n, usr_src = _account_workspace_info(
                        provider, account_row.get("identity"), cur_snap, plan_tag=account_row.get("plan_tag") or "",
                    )
                    pos_id_map = dict(state.get("positive_identities") or {})
                    trig_acct_c = state.get("trigger_account")
                    if trig_acct_c and trig_acct_c not in pos_id_map:
                        pos_id_map[trig_acct_c] = _ws_info_to_record(*_state_trigger_ws_info(provider, state))
                    pos_id_map[name] = _ws_info_to_record(ws, ws_src, ws_name, usr, email_n, usr_src)
                    state["positive_identities"] = pos_id_map
                    pos_items = [(k, _ws_record_to_tuple(v)) for k, v in pos_id_map.items()]
                    upgrade_pair = None
                    if state.get("outcome") == "workspace_reset_confirmed":
                        for i in range(len(pos_items)):
                            for j in range(i + 1, len(pos_items)):
                                if _workspaces_independent_info(provider, pos_items[i][1], pos_items[j][1]):
                                    upgrade_pair = (pos_items[i][0], pos_items[j][0])
                                    break
                            if upgrade_pair:
                                break
                    upgraded = upgrade_pair is not None
                    cur_detail = dict((ev_row_cur or {}).get("detail") or {})
                    old_ver = dict(cur_detail.get("verification") or cur_detail.get("sprt") or {})
                    all_pos_ver = [
                        n for n in dict.fromkeys([
                            *(old_ver.get("positive_verifiers") or ()),
                            *(state.get("positive_verifiers") or ()),
                            *(state.get("passive_settled") or ()),
                            *catchup_pos,
                            *settled,
                        ])
                        if n and n != trig_acct_c
                    ]
                    neg_for_ver = {
                        k: v for k, v in (state.get("neg_checked") or {}).items()
                        if k and k != trig_acct_c and k not in all_pos_ver
                    }
                    for ck in (old_ver.get("checked_accounts") or ()):
                        if ck and ck != trig_acct_c and ck not in all_pos_ver and ck not in neg_for_ver:
                            neg_for_ver[ck] = 1
                    cur_detail["settled_accounts"] = settled
                    if upgraded:
                        ws_conf_at = (
                            cur_detail.get("workspace_confirmed_at")
                            or state.get("workspace_confirmed_at")
                            or (ev_row_cur or {}).get("confirmed_at")
                            or state.get("confirmed_at")
                        )
                        ws_verifier = (
                            cur_detail.get("workspace_verifier_account")
                            or state.get("workspace_verifier_account")
                            or (ev_row_cur or {}).get("verifier_account")
                        )
                        if ws_conf_at is not None:
                            cur_detail["workspace_confirmed_at"] = ws_conf_at
                        if ws_verifier:
                            cur_detail["workspace_verifier_account"] = ws_verifier
                        cur_detail["global_confirmed_at"] = at
                        cur_detail["global_verifier_account"] = name
                        cur_detail["global_verifier_workspace"] = ws
                        cur_detail["global_verifier_workspace_source"] = ws_src
                        cur_detail["global_verifier_windows"] = signal.get("windows") or []
                        ua, ub = upgrade_pair
                        proof_up = {
                            "scope": "global",
                            "pair": [ua, ub],
                            "sources": {
                                ua: _verifier_source_tag(state, ua),
                                ub: _verifier_source_tag(state, ub),
                            },
                        }
                        ver = _verification_meta(state, all_pos_ver, neg_for_ver, proof=proof_up)
                        cur_detail["verification"] = ver
                        cur_detail["sprt"] = dict(ver)
                        state["outcome"] = "confirmed_global_reset"
                        state["global_confirmed_at"] = at
                        state["global_verifier_account"] = name
                        db.execute(
                            """UPDATE global_reset_events SET outcome='confirmed_global_reset',
                               confirmed_at=%s, verifier_account=%s, affected_accounts=%s,
                               detail=%s WHERE id=%s""",
                            (at, name, len(settled), Jsonb(cur_detail), state["event_id"]),
                        )
                        confirmed_events.append({
                            "provider": provider,
                            "event_id": state.get("event_id"),
                            "affected_accounts": len(settled),
                            "at": at,
                        })
                    else:
                        keep_proof = None
                        if isinstance(old_ver.get("proof_pair"), list) and old_ver["proof_pair"]:
                            keep_proof = {
                                "pair": list(old_ver["proof_pair"]),
                                "sources": dict(old_ver.get("proof_sources") or {}),
                            }
                        ver = _verification_meta(state, all_pos_ver, neg_for_ver, proof=keep_proof)
                        cur_detail["verification"] = ver
                        cur_detail["sprt"] = dict(ver)
                        db.execute(
                            """UPDATE global_reset_events SET affected_accounts=%s,
                               detail=%s WHERE id=%s""",
                            (len(settled), Jsonb(cur_detail), state["event_id"]),
                        )
                elif signal:
                    baselines.pop(name, None)
                    excluded.append(name)
                elif name in baselines:
                    baselines[name]["checked_at"] = at
                    if state.get("verifier") in (None, name) or at >= _timestamp(state.get("next_probe_at"), at):
                        step = min(16, step + 1)
                else:
                    return

                if baselines and re_excited:
                    until = max(
                        until,
                        _wave_horizon(at, policy["probe_seconds"], [b["reset_at"] for b in baselines.values()]),
                    )
                interval = policy_probe_interval(policy, step)
                nxt = _next_laggard(baselines)
                runner_due = {}
                next_probe_at = until
                ret_due = None
                while nxt is not None:
                    last_chk = _timestamp(baselines[nxt].get("checked_at"), 0)
                    immediate = bool(re_excited and (last_chk == 0 or at - last_chk >= interval))
                    cand_due = min(until, at + interval)
                    if not re_excited and state.get("verifier") not in (None, name):
                        cand_due = min(cand_due, _timestamp(state.get("next_probe_at"), cand_due))
                    if _request_verifier(db, provider, nxt, 0 if immediate else cand_due):
                        next_probe_at = cand_due
                        tr = baselines[nxt].get("runner") or state.get("runner") or ""
                        if tr:
                            runner_due = {tr: next_probe_at}
                        if nxt == name and not immediate:
                            ret_due = next_probe_at
                        break
                    baselines.pop(nxt, None)
                    excluded.append(nxt)
                    nxt = _next_laggard(baselines)

                state.update(
                    until=until,
                    backoff_step=step,
                    verifier=nxt,
                    runner=(baselines[nxt]["runner"] if nxt and baselines[nxt].get("runner") else state.get("runner")),
                    settled=settled,
                    baselines=baselines,
                    excluded=excluded,
                    runner_due=runner_due,
                    next_probe_at=next_probe_at,
                )
                db.execute("UPDATE probe_policies SET state=%s WHERE provider=%s", (Jsonb(state), provider))
                ret_val = ret_due
                handled_catchup = True

        if not handled_catchup:
            confirm_until = _timestamp(state.get("until"), started + DEFAULT_WAVE_HORIZON_SECONDS if started else 0)
            confirming = (
                stage == "confirming"
                and state.get("trigger_account")
                and started > 0
                and at < confirm_until
            )
            if stage == "confirming" and not confirming and state.get("trigger_account") and started > 0:
                if _try_extend_confirming_on_expiry(db, policy, state, at, current_account=name):
                    confirming = True
            if state and not confirming:
                if stage == "confirming":
                    _close_confirming(db, provider, state, at)
                else:
                    db.execute("UPDATE probe_policies SET state='{}'::jsonb WHERE provider=%s", (provider,))
                state = {}
                confirming = False

            if confirming:
                ret_val = _observe_verifier(
                    db, policy, state, account_row, cur_snap, signal,
                    had_active_before and cur_prio == 0, at,
                    still_active_full=still_active_full,
                    confirmed_out=confirmed_events,
                )
            elif signal is None:
                return
            elif signal["kind"] in ("card_reset", "plan_change", "unverified_reset"):
                outcome_map = {
                    "card_reset": "card_reset_excluded",
                    "plan_change": "plan_change_excluded",
                    "unverified_reset": "unverified_reset_excluded",
                }
                db.execute(
                    """INSERT INTO global_reset_events(provider,detected_at,confirmed_at,outcome,
                       trigger_account,verifier_account,affected_accounts,detail)
                       VALUES(%s,%s,%s,%s,%s,NULL,1,%s)""",
                    (provider, at, at, outcome_map[signal["kind"]], name, Jsonb({"windows": signal["windows"]})),
                )
                return
            else:
                ws, ws_src, ws_name, plan, usr, email_n, usr_src = _account_workspace_info(
                    provider, account_row.get("identity"), cur_snap, plan_tag=account_row.get("plan_tag") or "",
                )
                panel, census = _candidate_panel(
                    db, provider, name, at, trigger_ws=ws, trigger_plan=plan,
                )
                panel_meta = _load_panel_meta(db, provider, list(panel)) if panel else {}
                panel_tried_full = bool(panel and panel_meta and all(
                    int((m or {}).get("prio") or 0) >= 1 for m in panel_meta.values()
                ))
                wave_until = _wave_ceiling(at, policy["probe_seconds"])
                if not panel:
                    has_peer = _has_unexcluded_peer(db, provider, name)
                    if not has_peer:
                        db.execute(
                            """INSERT INTO global_reset_events(provider,detected_at,confirmed_at,outcome,
                               trigger_account,verifier_account,affected_accounts,detail)
                               VALUES(%s,%s,%s,'single_account_early_reset',%s,NULL,1,%s)""",
                            (provider, at, at, name, Jsonb({"windows": signal["windows"]})),
                        )
                        return
                    passive_until = at + min(1800, max(MIN_PROBE_SECONDS, int(policy["probe_seconds"])) * 3)
                    passive_state = {
                        "stage": "confirming",
                        "trigger_account": name,
                        "trigger_workspace": ws,
                        "trigger_workspace_source": ws_src,
                        "trigger_workspace_name": ws_name,
                        "trigger_user": usr,
                        "trigger_email": email_n,
                        "trigger_user_source": usr_src,
                        "positive_identities": {name: _ws_info_to_record(ws, ws_src, ws_name, usr, email_n, usr_src)},
                        "triggered_at": at,
                        "last_positive_at": at,
                        "until": passive_until,
                        "wave_until": wave_until,
                        "backoff_step": 0,
                        "runner": account_row.get("runner"),
                        "panel": {},
                        "panel_order": [],
                        "panel_meta": {},
                        "panel_tried_full": True,
                        "census": True,
                        "checked": [name],
                        "neg_checked": {},
                        "full_checked": {},
                        "workspaces": [ws] if ws else [],
                        "plans": [plan] if plan else [],
                        "n_verifiers": 0,
                        "k_positive": 0,
                        "positive_verifiers": [],
                        "windows": signal["windows"],
                        "verifier": None,
                        "next_probe_at": passive_until,
                    }
                    db.execute(
                        "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
                        (Jsonb(passive_state), at, provider),
                    )
                    return

                until = _wave_horizon(at, policy["probe_seconds"], [info[2] for info in panel.values()])
                interval = policy_probe_interval(policy, 0)
                new_state = {
                    "stage": "confirming",
                    "trigger_account": name,
                    "trigger_workspace": ws,
                    "trigger_workspace_source": ws_src,
                    "trigger_workspace_name": ws_name,
                    "trigger_user": usr,
                    "trigger_email": email_n,
                    "trigger_user_source": usr_src,
                    "positive_identities": {name: _ws_info_to_record(ws, ws_src, ws_name, usr, email_n, usr_src)},
                    "triggered_at": at,
                    "last_positive_at": at,
                    "until": until,
                    "wave_until": wave_until,
                    "backoff_step": 0,
                    "runner": account_row.get("runner"),
                    "panel": panel,
                    "panel_order": list(panel),
                    "panel_meta": panel_meta,
                    "panel_tried_full": panel_tried_full,
                    "census": census,
                    "checked": [name],
                    "neg_checked": {},
                    "full_checked": {},
                    "workspaces": [ws] if ws else [],
                    "plans": [plan] if plan else [],
                    "n_verifiers": 0,
                    "k_positive": 0,
                    "positive_verifiers": [],
                    "windows": signal["windows"],
                    "next_probe_at": min(until, at + interval),
                }
                verifier = None
                excluded_init = []
                while True:
                    cand = _next_verifier(new_state, at)
                    if not cand:
                        if _refill_panel_with_full_active(db, provider, new_state, at):
                            continue
                        break
                    if _request_verifier(db, provider, cand, 0):
                        verifier = cand
                        break
                    excluded_init.append(cand)
                    new_state["excluded"] = excluded_init
                if not verifier:
                    if _has_unexcluded_peer(db, provider, name, excluded_init):
                        passive_until = at + min(1800, max(MIN_PROBE_SECONDS, int(policy["probe_seconds"])) * 3)
                        new_state.update(verifier=None, until=passive_until, next_probe_at=passive_until)
                        db.execute(
                            "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
                            (Jsonb(new_state), at, provider),
                        )
                        return
                    db.execute(
                        """INSERT INTO global_reset_events(provider,detected_at,confirmed_at,outcome,
                           trigger_account,verifier_account,affected_accounts,detail)
                           VALUES(%s,%s,%s,'single_account_early_reset',%s,NULL,1,%s)""",
                        (provider, at, at, name, Jsonb({"windows": signal["windows"]})),
                    )
                    return
                if excluded_init:
                    live_init = _live_panel_candidates(new_state, at)
                    if live_init:
                        new_until = _wave_horizon(at, policy["probe_seconds"], [new_state["panel"][n][2] for n in live_init])
                        new_state["until"] = new_until
                        new_state["next_probe_at"] = min(new_until, at + interval)
                new_state["verifier"] = verifier
                if new_state["panel"][verifier][3]:
                    new_state["runner"] = new_state["panel"][verifier][3]
                new_state["dispatched"] = {verifier: at}
                db.execute(
                    "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
                    (Jsonb(new_state), at, provider),
                )

        if confirmed_events:
            deferred = _DEFERRED_CONFIRMED_ALERTS.get()
            if deferred is not None:
                deferred.extend(confirmed_events)
            else:
                alerts_batch = list(confirmed_events)
                on_commit(db, lambda evs=alerts_batch: dispatch_confirmed_alerts(db, evs))
    return ret_val


def evaluate_canary_probes(db, runner, at):
    """Service a provider's wave clock once under its lock; accounts execute on their bound runners."""
    soonest = None
    policies = db.execute("SELECT provider FROM probe_policies WHERE enabled ORDER BY provider").fetchall()
    for policy in policies:
        provider = policy["provider"]
        with lock(db, "probe:" + provider) as acquired:
            if not acquired:
                wait = 1
            else:
                with db.transaction():
                    current = _ensure_policy_row(db, provider)
                    if not current["enabled"]:
                        continue
                    wait = _tick_policy(db, current, runner, at)
        if wait is not None:
            soonest = wait if soonest is None else min(soonest, wait)
    return soonest


def _tick_policy(db, policy, runner, at):
    provider = policy["provider"]
    state = dict(policy["state"]) if isinstance(policy.get("state"), dict) else {}
    stage = state.get("stage")
    if stage in ("confirming", "catching_up"):
        runner_due = state.get("runner_due") if stage == "catching_up" else None
        if not isinstance(runner_due, dict):
            runner_due = None
        owner = state.get("runner")
        started = _timestamp(state.get("triggered_at"))
        until = _timestamp(
            state.get("until"),
            started + DEFAULT_WAVE_HORIZON_SECONDS if started else 0,
        )
        expired = not started or at >= until or (stage == "confirming" and not state.get("trigger_account"))
        if owner and owner != runner and (runner_due is None or runner not in runner_due):
            if not expired or not one(
                db, "SELECT 1 FROM accounts WHERE enabled AND trashed_at IS NULL AND runner=%s AND provider=%s LIMIT 1", (runner, provider)
            ):
                return None
        if expired:
            if stage == "confirming":
                if _try_extend_confirming_on_expiry(db, policy, state, at):
                    return max(0, _timestamp(state.get("next_probe_at"), at) - at)
                _close_confirming(db, provider, state, at)
            else:
                db.execute("UPDATE probe_policies SET state='{}'::jsonb WHERE provider=%s", (provider,))
            return None

        clock = runner_due.get(runner, until) if runner_due is not None and runner_due else state.get("next_probe_at")
        due = min(until, _timestamp(clock, at))
        if at < due:
            return due - at

        step = min(16, int(state.get("backoff_step") or 0) + 1)
        if stage == "catching_up":
            baselines = _normalize_baselines(db, provider, state.get("baselines"), until, at)
            excluded = list(dict.fromkeys(state.get("excluded") or []))
            interval = policy_probe_interval(policy, step)
            nxt = _next_laggard(baselines)
            new_runner_due = {}
            while nxt is not None:
                if _request_verifier(db, provider, nxt, 0):
                    next_due = min(until, at + interval)
                    tr = baselines[nxt].get("runner") or runner
                    new_runner_due = {tr: next_due}
                    state["runner"] = tr
                    break
                baselines.pop(nxt, None)
                if nxt not in excluded:
                    excluded.append(nxt)
                nxt = _next_laggard(baselines)
            else:
                next_due = until
            state.update(
                baselines=baselines,
                excluded=excluded,
                backoff_step=step,
                verifier=nxt,
                runner_due=new_runner_due,
                next_probe_at=next_due,
            )
        else:
            _ensure_panel(db, state, provider, at)
            interval = policy_probe_interval(policy, step)
            excluded = list(dict.fromkeys(state.get("excluded") or []))
            neg_checked_t = state.get("neg_checked") or {}
            live_neg_t = _live_neg_checked(state, at)
            ref_at_t = _timestamp(state.get("last_positive_at"), started)
            wave_until_t = _timestamp(state.get("wave_until"), _wave_ceiling(ref_at_t, policy["probe_seconds"]))
            refilled_in_tick = False
            target = None
            while True:
                live = _live_panel_candidates(state, at)
                if not live:
                    if not live_neg_t and _refill_panel_with_full_active(db, provider, state, at):
                        live = _live_panel_candidates(state, at)
                        if live:
                            refilled_in_tick = True
                            until = min(
                                wave_until_t,
                                _wave_horizon(ref_at_t, policy["probe_seconds"], [state["panel"][n][2] for n in live]),
                            )
                            state["until"] = until
                            state["wave_until"] = wave_until_t
                if not live:
                    if not live_neg_t and not (state.get("positive_verifiers") or ()) and not (state.get("passive_settled") or ()):
                        passive_cap = min(wave_until_t, started + min(1800, max(MIN_PROBE_SECONDS, int(policy["probe_seconds"])) * 3))
                        if at < passive_cap and _has_unexcluded_peer(
                            db, provider, state.get("trigger_account") or "", [*excluded, *neg_checked_t],
                        ):
                            until = passive_cap
                            state["until"] = until
                            state["wave_until"] = wave_until_t
                            break
                    _close_confirming(db, provider, state, at)
                    return None
                cand = _next_verifier(state, at, recheck_min_age=interval)
                if not cand:
                    break
                if _request_verifier(db, provider, cand, 0):
                    target = cand
                    break
                if cand not in excluded:
                    excluded.append(cand)
                state["excluded"] = excluded
                state["panel"].pop(cand, None)
            if refilled_in_tick:
                live_after = _live_panel_candidates(state, at)
                if live_after:
                    until = min(
                        wave_until_t,
                        _wave_horizon(ref_at_t, policy["probe_seconds"], [state["panel"][n][2] for n in live_after]),
                    )
                    state["until"] = until
                    state["wave_until"] = wave_until_t
            next_due = min(until, at + interval) if target else until
            state["excluded"] = excluded
            state["backoff_step"] = step
            state["verifier"] = target
            if target:
                if state["panel"][target][3]:
                    state["runner"] = state["panel"][target][3]
                state.setdefault("dispatched", {})[target] = at
            state["next_probe_at"] = next_due

        db.execute(
            "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
            (Jsonb(state), at, provider),
        )
        return next_due - at

    summary = one(
        db,
        """SELECT MAX(last_seen) AS seen, MIN(due_at) AS due FROM accounts
           WHERE enabled AND trashed_at IS NULL AND runner=%s AND provider=%s AND status IN ('ready','retry')
             AND probe_priority IS NOT NULL AND COALESCE(probe_reset_at,min_reset_at)>%s""",
        (runner, provider, at + EARLY_MARGIN_SECONDS),
    )
    if summary["due"] is None:
        return None
    deadline = max(policy["last_probe_at"], summary["seen"] or 0) + policy["probe_seconds"]
    if summary["due"] <= deadline:
        return None
    if at < deadline:
        return deadline - at
    target = one(
        db,
        """SELECT name FROM accounts WHERE enabled AND trashed_at IS NULL AND runner=%s AND provider=%s
           AND status IN ('ready','retry') AND probe_priority IS NOT NULL AND COALESCE(probe_reset_at,min_reset_at)>%s
           ORDER BY probe_priority,last_seen,name LIMIT 1""",
        (runner, provider, at + EARLY_MARGIN_SECONDS),
    )
    if target:
        db.execute("UPDATE probe_policies SET last_probe_at=%s WHERE provider=%s", (at, provider))
        _request_verifier(db, provider, target["name"], 0)
        return 0.0
    return None
