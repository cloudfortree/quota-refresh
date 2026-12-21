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
from psycopg.types.json import Jsonb

from .db import (
    DEFAULT_ACCEL_RATIOS,
    DEFAULT_MIN_PROBE_SECONDS,
    DEFAULT_PROBE_SECONDS,
    lock,
    notify_wakeup,
    one,
    scoped_probe_groups,
)
from .profiles import normalize_plan_badge
from .providers import PROVIDERS
from .quota import ADVANCE_RECOVERY_MIN_DELTA, RESET_JITTER_SECONDS, analyze_snapshot_transition, is_floating_unstarted


MIN_PROBE_SECONDS = 1
MAX_PROBE_SECONDS = 18000
DEFAULT_WAVE_HORIZON_SECONDS = 21600
SETTLED_ABSORB_MIN_SECONDS = 1800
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


def _wave_horizon(at, base_probe_seconds, reset_deadlines):
    base = max(MIN_PROBE_SECONDS, int(base_probe_seconds or DEFAULT_PROBE_SECONDS))
    span = max(DEFAULT_WAVE_HORIZON_SECONDS, base * 6)
    valid = [int(r) for r in reset_deadlines if type(r) is int and r > at]
    ceiling = at + span
    return max(at + MIN_PROBE_SECONDS, min(max(valid), ceiling)) if valid else ceiling


def window_probe_priority(snap, at):
    """Return 0 if snapshot has consumed quota with a future deadline, 1 if active timer only, None if idle."""
    if not isinstance(snap, dict):
        return None
    best = None
    for group in (snap.get("groups") or {}).values():
        if (group.get("blocked") and not group.get("spend_blocked")
                and (group.get("blocked_until") or 0) > at + EARLY_MARGIN_SECONDS):
            return 0
        for win in (group.get("windows") or {}).values():
            if win.get("disabled"):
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


def _nearing_expiry(group, at):
    deadlines = [group.get("blocked_until")]
    deadlines.extend(w.get("reset") for w in group.get("windows", {}).values() if not w.get("disabled"))
    return any(0 < (deadline or 0) <= at + EARLY_MARGIN_SECONDS for deadline in deadlines)


def _spend_limit_raised(old_group, cur_group):
    old_lim = (old_group.get("spend_limit") or {}).get("limit") if isinstance(old_group, dict) else None
    cur_lim = (cur_group.get("spend_limit") or {}).get("limit") if isinstance(cur_group, dict) else None
    return old_lim is not None and cur_lim is not None and str(old_lim) != str(cur_lim)


def detect_unexpected_reset(
    provider, prev_snap, cur_snap, prev_at, at, *,
    recent_scheduler_redeem=False, permission_groups=None, permission_cur_groups=None,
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
    full_prev_snap = dict(prev_snap, groups=full_prev_groups)
    full_cur_snap = dict(cur_snap, groups=full_cur_groups)
    full_found, _, full_meta = analyze_snapshot_transition(
        full_prev_snap, full_cur_snap, prev_at, at, provider=provider,
    )
    unmasked_supp_map = full_meta.get("unmasked_suppressed") or {}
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
                if rst is not None and at >= rst:
                    continue
                after_s = cw.get(sk)
                if (isinstance(after_s, dict) and not after_s.get("disabled")
                        and after_s.get("unit") == "fraction"
                        and 0 < (after_s.get("remaining") or 0) < 0.5):
                    found.add(sk)
        return found

    # Compute suppressed-empty and real empty-window recovery across ALL pools before scoped filtering (P2-01 / P2-R2).
    any_suppressed_empty = bool(full_meta.get("any_suppressed_empty")) or any(
        _group_suppressed_empty(gname, (full_prev_groups or {}).get(gname), cur_group)
        for gname, cur_group in (full_cur_groups or {}).items()
    )
    any_empty_recovered = bool(full_meta.get("any_empty_recovered"))
    permission_restored = (
        prev_snap.get("allowed") is False
        and cur_snap.get("allowed") is True
        and not any_cap_edit
        and not any(_nearing_expiry(g, at) for g in (full_prev_groups or {}).values() if isinstance(g, dict))
    )
    for gname, cur_group in cur_groups.items():
        old_group = prev_groups.get(gname)
        if not old_group:
            continue
        old_wins = old_group.get("windows") or {}
        cur_wins = cur_group.get("windows") or {}
        spend_cleared = bool(old_group.get("spend_blocked")) and not bool(cur_group.get("spend_blocked"))
        group_suppressed = _group_suppressed_empty(gname, old_group, cur_group)
        pg_obs = prev_obs.get(gname) if isinstance(prev_obs.get(gname), dict) else {}
        prev_masked = pg_obs.get("masked") if isinstance(pg_obs.get("masked"), dict) else {}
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
            (not any_suppressed_empty and not any_empty_recovered) or spend_cleared
        )
        unmasked_supp = set(unmasked_supp_map.get(gname) or ())
        group_found = set(full_found.get(gname) or ())
        group_unblocked_early = bool(
            not _spend_limit_raised(old_group, cur_group)
            and (
                eff_permission_restored
                or (
                    old_group.get("blocked")
                    and not cur_group.get("blocked")
                    and not _nearing_expiry(old_group, at)
                    and (spend_cleared or not sibling_zero_masked)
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
            old_reset = before.get("reset")
            if not old_reset or old_reset <= at + EARLY_MARGIN_SECONDS:
                continue
            new_reset = after.get("reset")
            left = before.get("remaining")
            right = after.get("remaining")
            if right is None or right <= 0:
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
            if (
                restored_to_full
                or recovered_from_zero
                or timer_reset_jump
                or amount_jump
                or reenabled
                or group_unblocked_early
                or cleared_timer
            ):
                if cleared_timer:
                    transition = "timer_cleared"
                elif provider == "antigravity" and is_floating_unstarted(provider, after, at):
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
    card_cls = classify_card_reset(provider, prev_snap, cur_snap, prev_at, at, recent_scheduler_redeem)
    if card_cls == "card_reset":
        return {"kind": "card_reset", "windows": matched}
    if is_plan_change_reset(provider, prev_snap, cur_snap, matched_groups):
        return {"kind": "plan_change", "windows": matched}
    if card_cls == "unverified" or (provider == "antigravity" and cur_snap.get("plan_unverified")):
        return {"kind": "unverified_reset", "windows": matched}
    return {"kind": "unexpected_reset", "windows": matched}


def _account_strata(provider, identity, snap):
    ident = identity if isinstance(identity, dict) else {}
    snap = snap if isinstance(snap, dict) else {}
    ws = str(ident.get("workspace") or snap.get("workspace_name") or "").strip().casefold()
    usr = str(ident.get("user") or snap.get("email") or "").strip().casefold()
    plan = normalize_plan_badge(provider, snap.get("plan"))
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


def _candidate_panel(db, provider, trigger, at, *, trigger_ws="", trigger_plan=""):
    """Freeze up to `MAX_VERIFIERS` consumed accounts, prioritizing distinct workspaces and plans first."""
    rows = db.execute(
        """SELECT name, COALESCE(identity->>'workspace','') AS ws, COALESCE(identity->>'user','') AS usr,
                  plan_tag, probe_priority, min_reset_at, runner, last_seen
           FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND name<>%s AND status IN ('ready','retry')
             AND probe_priority=0 AND min_reset_at>%s
           ORDER BY (LOWER(COALESCE(identity->>'workspace',''))=%s), (COALESCE(plan_tag,'')=%s),
                    probe_priority, last_seen, name LIMIT %s""",
        (provider, trigger, at + EARLY_MARGIN_SECONDS, trigger_ws, trigger_plan, MAX_VERIFIERS + 1),
    ).fetchall()
    panel = {
        row["name"]: [
            (row.get("ws") or "").strip().casefold(),
            row.get("plan_tag") or "",
            _timestamp(row.get("min_reset_at"), at + DEFAULT_WAVE_HORIZON_SECONDS),
            row.get("runner") or "",
            (row.get("usr") or "").strip().casefold(),
        ]
        for row in rows[:MAX_VERIFIERS]
    }
    return panel, len(rows) <= MAX_VERIFIERS


def _ensure_panel(db, state, provider, at):
    fallback_until = _timestamp(state.get("until"), at + DEFAULT_WAVE_HORIZON_SECONDS)
    if "panel" in state:
        state["panel"] = {n: _panel_entry(v, fallback_until) for n, v in state["panel"].items()}
        if "panel_order" not in state:
            state["panel_order"] = list(state["panel"])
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
    state.update(
        panel={n: panel.get(n, ["", "", fallback_until, "", ""]) for n in ordered[:MAX_VERIFIERS]},
        panel_order=ordered[:MAX_VERIFIERS],
        census=census and len(ordered) <= MAX_VERIFIERS,
    )


def _live_panel_candidates(state, at):
    panel = state["panel"]
    excluded = set(state.get("positive_verifiers") or ()) | set(state.get("excluded") or ())
    return [
        n for n in state["panel_order"]
        if n in panel and n not in excluded and _timestamp(panel[n][2]) > at + EARLY_MARGIN_SECONDS
    ]


def _next_verifier(state, at, *, recheck_min_age=1):
    panel = state["panel"]
    neg = state.get("neg_checked") or {}
    order = state["panel_order"]
    live = _live_panel_candidates(state, at - max(0, recheck_min_age))
    candidates = [n for n in live if n not in neg or neg[n] <= at - recheck_min_age]
    if not candidates and live:
        candidates = live
    dispatched = state.get("dispatched") or {}
    seen_ws = set(state.get("workspaces") or ())
    seen_plans = set(state.get("plans") or ())
    return min(
        candidates,
        key=lambda n: (
            max(neg.get(n, 0), dispatched.get(n, 0)),
            bool(panel[n][0] and panel[n][0] in seen_ws),
            bool(panel[n][1] and panel[n][1] in seen_plans),
            order.index(n),
        ),
        default=None,
    )


def _corroboration_scope(provider, state, pos_accounts):
    """Return 'global', 'workspace', or None for the corroborated reset scope."""
    if not pos_accounts:
        return None
    trig_ws = str(state.get("trigger_workspace") or "").strip().casefold()
    trig_usr = str(state.get("trigger_user") or "").strip().casefold()
    panel = state.get("panel") or {}
    excluded = set(state.get("excluded") or ())
    if provider != "codex" or not trig_ws:
        if any(
            not trig_usr or not panel.get(n, ["", "", 0, "", ""])[4] or panel[n][4] != trig_usr
            for n in pos_accounts
        ):
            return "global"
        return None
    other_ws_in_panel = any(
        (info[0] or "") != trig_ws
        for n, info in panel.items()
        if n not in excluded
    )
    same_ws_other_user = False
    for n in pos_accounts:
        info = panel.get(n) or ["", "", 0, "", ""]
        ws, usr = info[0], info[4]
        if ws != trig_ws:
            return "global"
        if not other_ws_in_panel and (not trig_usr or not usr or usr != trig_usr):
            same_ws_other_user = True
    return "workspace" if same_ws_other_user else None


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
            "SELECT name,runner,min_reset_at FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND name=ANY(%s::text[])",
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
        """SELECT name,runner,min_reset_at FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND status IN ('ready','retry')
           AND probe_priority IS NOT NULL AND min_reset_at>%s AND NOT (name=ANY(%s::text[]))""",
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


def _verification_meta(state, pos_accounts, neg_map, *, extra=None):
    trig = state.get("trigger_account")
    checked = list(dict.fromkeys([*([trig] if trig else []), *pos_accounts, *neg_map]))
    meta = {
        "n_verifiers": len(pos_accounts) + len(neg_map),
        "k_positive": len(pos_accounts),
        "backoff_step": int(state.get("backoff_step") or 0),
        "positive_verifiers": pos_accounts,
        "checked_accounts": checked,
    }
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
    settled = list(dict.fromkeys([trig, *pos_accounts, *(state.get("passive_settled") or [])]))
    neg_map = {k: _timestamp(v) for k, v in (state.get("neg_checked") or {}).items()}
    excluded = set(state.get("excluded") or ())
    unchecked = set(state["panel"]) - set(pos_accounts) - neg_map.keys() - excluded
    if forced_outcome:
        outcome = forced_outcome
    elif len(settled) > 1:
        outcome = "workspace_reset"
    elif unchecked or not neg_map:
        outcome = "confirmation_timeout"
    else:
        outcome = "isolated_single_account"
    last_verifier = next(reversed(pos_accounts or list(neg_map)), None)
    meta = _verification_meta(
        state,
        pos_accounts,
        neg_map,
        extra={"expired_after_seconds": max(0, at - _timestamp(state.get("triggered_at"), at))},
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
            Jsonb({
                "verification": meta,
                "sprt": meta,
                "trigger_windows": state.get("windows") or [],
                "refreshed_accounts": [*baselines, *(row["name"] for row in once)],
                "settled_accounts": settled,
            }),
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

    catchup_state = {
        "stage": "catching_up",
        "event_id": ev_row["id"],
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


def _observe_verifier(db, policy, state, account, snap, signal, still_consumed, at, *, confirmed_out=None):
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
    ws, plan, usr = _account_strata(provider, account.get("identity"), snap)

    if name not in state["panel"]:
        if local:
            excluded.append(name)
            state["excluded"] = excluded
            db.execute("UPDATE probe_policies SET state=%s WHERE provider=%s", (Jsonb(state), provider))
            return
        if is_pos:
            passive = list(dict.fromkeys([*(state.get("passive_settled") or ()), name]))
            state["passive_settled"] = passive
            # An external account outside the frozen 12-verifier cap that independently
            # proves a server-side reset also corroborates a global reset immediately.
            pseudo_panel = dict(state["panel"], **{name: [ws, plan, at + DEFAULT_WAVE_HORIZON_SECONDS, account.get("runner") or "", usr]})
            corr_scope = _corroboration_scope(provider, dict(state, panel=pseudo_panel), [*pos_accounts, name])
            if corr_scope is not None:
                neg_map = {k: _timestamp(v) for k, v in (state.get("neg_checked") or {}).items()}
                settled = list(dict.fromkeys([trig, *pos_accounts, *passive]))
                meta = _verification_meta(state, [*pos_accounts, name], neg_map)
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

    neg_map = {
        k: _timestamp(v) for k, v in (state.get("neg_checked") or {}).items()
        if k in state["panel"] and k not in pos_accounts and k not in excluded and k != trig
    }
    if at < neg_map.get(name, 0) or not (is_pos or local or still_consumed):
        return

    workspaces = list(dict.fromkeys([*(state.get("workspaces") or []), *([ws] if ws else [])]))
    plans = list(dict.fromkeys([*(state.get("plans") or []), *([plan] if plan else [])]))
    step = int(state.get("backoff_step") or 0)

    if local:
        neg_map.pop(name, None)
        excluded.append(name)
    elif is_pos:
        neg_map.pop(name, None)
        pos_accounts.append(name)
        step = 0
        state["last_positive_at"] = at
    else:
        neg_map[name] = at
        if state.get("verifier") in (None, name) or at >= _timestamp(state.get("next_probe_at"), at):
            step = min(16, step + 1)

    state.update(
        neg_checked=neg_map,
        excluded=excluded,
        positive_verifiers=pos_accounts,
        workspaces=workspaces,
        plans=plans,
        backoff_step=step,
    )
    meta = _verification_meta(state, pos_accounts, neg_map)
    settled = list(dict.fromkeys([trig, *pos_accounts, *(state.get("passive_settled") or [])]))

    corr_scope = _corroboration_scope(provider, state, pos_accounts)
    if corr_scope is not None:
        out_kind = "confirmed_global_reset" if corr_scope == "global" else "workspace_reset_confirmed"
        conf = _confirm_wave(db, policy, state, pos_accounts[-1], settled, meta, at, outcome=out_kind)
        if conf and isinstance(confirmed_out, list):
            confirmed_out.append(conf)
        return

    live_candidates = _live_panel_candidates(state, at)
    if not live_candidates:
        forced = "workspace_reset" if len(settled) > 1 else ("isolated_single_account" if neg_map else "confirmation_timeout")
        _close_confirming(db, provider, state, at, forced_outcome=forced)
        return

    ref_at = _timestamp(state.get("last_positive_at"), triggered_at)
    until = _wave_horizon(ref_at, policy["probe_seconds"], [state["panel"][n][2] for n in live_candidates])
    interval = policy_probe_interval(policy, step)
    cur_v = state.get("verifier")
    next_verifier = None
    immediate_chain = False
    next_probe_at = min(until, at + interval)
    first_choice = True
    while True:
        unchecked = set(_live_panel_candidates(state, at)) - neg_map.keys()
        if first_choice and is_pos and cur_v and cur_v != name and cur_v in unchecked:
            cand = cur_v
            cand_imm = False
            cand_due = min(until, _timestamp(state.get("next_probe_at"), at + interval))
        else:
            cand = _next_verifier(state, at + interval, recheck_min_age=interval)
            cand_imm = bool(cand and cand in unchecked and is_pos)
            cand_due = min(until, at + interval)
            if not is_pos and cur_v not in (None, name):
                cand_due = min(cand_due, _timestamp(state.get("next_probe_at"), cand_due))
        first_choice = False
        if not cand:
            break
        if _request_verifier(db, provider, cand, 0 if cand_imm else cand_due):
            next_verifier, immediate_chain, next_probe_at = cand, cand_imm, cand_due
            break
        if cand not in excluded:
            excluded.append(cand)
        state["excluded"] = excluded
        neg_map.pop(cand, None)
        state["neg_checked"] = neg_map
    live_candidates = _live_panel_candidates(state, at)
    if not live_candidates:
        forced = "workspace_reset" if len(settled) > 1 else ("isolated_single_account" if neg_map else "confirmation_timeout")
        _close_confirming(db, provider, state, at, forced_outcome=forced)
        return
    until = _wave_horizon(ref_at, policy["probe_seconds"], [state["panel"][n][2] for n in live_candidates])
    next_probe_at = min(until, next_probe_at)

    target_runner = (
        state["panel"][next_verifier][3]
        if next_verifier and state["panel"][next_verifier][3]
        else state.get("runner")
    )
    meta = _verification_meta(state, pos_accounts, neg_map)
    state.update(
        checked=meta["checked_accounts"],
        n_verifiers=meta["n_verifiers"],
        k_positive=meta["k_positive"],
        verifier=next_verifier,
        runner=target_runner,
        until=until,
        next_probe_at=next_probe_at,
    )
    if immediate_chain:
        state.setdefault("dispatched", {})[next_verifier] = at
    db.execute("UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s", (Jsonb(state), at, provider))
    if next_verifier and next_verifier == name and not immediate_chain:
        return next_probe_at


def on_snapshot_recorded(db, account_row, prev_snap, cur_snap, prev_at, at):
    """Record a reset observation and return this account's next accelerated deadline, if any."""
    provider = account_row["provider"]
    name = account_row["name"]
    gen = account_row.get("generation") or ""
    if provider not in PROVIDERS:
        return

    scope = account_row.get("targets"), account_row.get("wake", True), account_row.get("redeem", False)
    full_cur_groups = cur_snap.get("groups")
    permission_groups = (prev_snap or {}).get("groups")
    cur_snap = dict(cur_snap, groups=scoped_probe_groups(provider, cur_snap, *scope))
    if not cur_snap["groups"]:
        return
    if prev_snap is not None:
        prev_snap = dict(prev_snap, groups=scoped_probe_groups(provider, prev_snap, *scope))
    signal = detect_unexpected_reset(
        provider, prev_snap, cur_snap, prev_at, at,
        permission_groups=permission_groups, permission_cur_groups=full_cur_groups,
    )
    episodes = cur_snap.get("floating_episodes")
    repeated = False
    if signal and episodes:
        fresh = [w for w in signal["windows"] if not episodes.get(w["group"], {}).get("reported")]
        repeated = not fresh
        signal = dict(signal, windows=fresh) if fresh else None
        for w in fresh:
            if w["group"] in episodes:
                episodes[w["group"]]["reported"] = True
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
    elif provider in ("codex", "claude") and signal["kind"] in ("unexpected_reset", "unverified_reset") and prev_at is not None and gen:
        recent_redeem = bool(
            one(
                db,
                """SELECT 1 AS ok FROM actions WHERE account=%s AND generation=%s
                   AND kind='redeem' AND (state='dispatching' OR state='verify'
                       OR outcome IN ('reset','alreadyRedeemed','already_used','observed_redeemed'))
                   AND COALESCE(attempted_at,created_at) BETWEEN %s AND %s LIMIT 1""",
                (name, gen, prev_at - 60, at),
            )
        )
        if recent_redeem:
            signal = {"kind": "card_reset", "windows": signal["windows"]}

    had_active_before = not repeated and window_probe_priority(prev_snap, at) == 0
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

        if stage == "catching_up":
            until = _timestamp(state.get("until"))
            if at >= until:
                db.execute("UPDATE probe_policies SET state='{}'::jsonb WHERE provider=%s", (provider,))
                state, stage = {}, None
            else:
                settled = list(dict.fromkeys(state.get("settled") or []))
                excluded = list(dict.fromkeys(state.get("excluded") or []))
                baselines = _normalize_baselines(db, provider, state.get("baselines"), until, at)
                if name in settled or name in excluded:
                    return
                step = int(state.get("backoff_step") or 0)
                re_excited = False
                if signal and signal["kind"] == "unexpected_reset":
                    settled.append(name)
                    baselines.pop(name, None)
                    step = 0
                    re_excited = True
                    state["last_positive_at"] = at
                    db.execute(
                        """UPDATE global_reset_events SET affected_accounts=%s,
                           detail=jsonb_set(detail,'{settled_accounts}',%s::jsonb,true) WHERE id=%s""",
                        (len(settled), Jsonb(settled), state["event_id"]),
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
                return ret_due

        confirm_until = _timestamp(state.get("until"), started + DEFAULT_WAVE_HORIZON_SECONDS if started else 0)
        confirming = (
            stage == "confirming"
            and state.get("trigger_account")
            and started > 0
            and at < confirm_until
        )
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
                had_active_before and window_probe_priority(cur_snap, at) == 0, at,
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
            ws, plan, usr = _account_strata(provider, account_row.get("identity"), cur_snap)
            panel, census = _candidate_panel(db, provider, name, at, trigger_ws=ws, trigger_plan=plan)
            if not panel:
                db.execute(
                    """INSERT INTO global_reset_events(provider,detected_at,confirmed_at,outcome,
                       trigger_account,verifier_account,affected_accounts,detail)
                       VALUES(%s,%s,%s,'single_account_early_reset',%s,NULL,1,%s)""",
                    (provider, at, at, name, Jsonb({"windows": signal["windows"]})),
                )
                return

            until = _wave_horizon(at, policy["probe_seconds"], [info[2] for info in panel.values()])
            interval = policy_probe_interval(policy, 0)
            new_state = {
                "stage": "confirming",
                "trigger_account": name,
                "trigger_workspace": ws,
                "trigger_user": usr,
                "triggered_at": at,
                "last_positive_at": at,
                "until": until,
                "backoff_step": 0,
                "runner": account_row.get("runner"),
                "panel": panel,
                "panel_order": list(panel),
                "census": census,
                "checked": [name],
                "neg_checked": {},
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
                    break
                if _request_verifier(db, provider, cand, 0):
                    verifier = cand
                    break
                excluded_init.append(cand)
                new_state["excluded"] = excluded_init
            if not verifier:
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
                    new_until = _wave_horizon(at, policy["probe_seconds"], [panel[n][2] for n in live_init])
                    new_state["until"] = new_until
                    new_state["next_probe_at"] = min(new_until, at + interval)
            new_state["verifier"] = verifier
            if panel[verifier][3]:
                new_state["runner"] = panel[verifier][3]
            new_state["dispatched"] = {verifier: at}
            db.execute(
                "UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s",
                (Jsonb(new_state), at, provider),
            )

    for conf in confirmed_events:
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
            target = None
            while True:
                live = _live_panel_candidates(state, at)
                if not live:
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
            next_due = min(until, at + interval)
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
             AND probe_priority IS NOT NULL AND min_reset_at>%s""",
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
           AND status IN ('ready','retry') AND probe_priority IS NOT NULL AND min_reset_at>%s
           ORDER BY probe_priority,last_seen,name LIMIT 1""",
        (runner, provider, at + EARLY_MARGIN_SECONDS),
    )
    if target:
        db.execute("UPDATE probe_policies SET last_probe_at=%s WHERE provider=%s", (at, provider))
        _request_verifier(db, provider, target["name"], 0)
        return 0.0
    return None
