"""Normalize native observations. Every recorded time is a UTC Unix second."""
import math
import re
from datetime import datetime


class ProviderError(Exception):
    """Safe to persist. Provider stderr and OAuth material stay out of the DB."""


class LoginRequired(ProviderError):
    pass


class IdentityChanged(ProviderError):
    pass


class AccountUnavailable(ProviderError):
    """Permanent or subscription-level unavailability that halts automatic retries."""

    def __init__(self, message, *, category="account_unavailable", error_code=None, http_status=None):
        super().__init__(message)
        self.category = category
        self.error_code = error_code
        self.http_status = http_status


def verified_identity(provider, snapshot, pinned, *, strict_identity=False):
    identity = dict(snapshot.get("identity") or {})
    email = str(snapshot.get("email") or "").strip()
    if provider == "antigravity" and email:
        identity["user"] = email
    if provider in ("codex", "claude") and not identity.get("user"):
        raise IdentityChanged(f"{'Codex' if provider == 'codex' else 'Claude'} 未返回可核实的用户身份")
    if provider == "antigravity" and strict_identity and not identity.get("user"):
        raise IdentityChanged("Antigravity 未返回可核实的邮箱身份")
    for key, expected in (pinned or {}).items():
        if not expected or identity.get(key) == expected:
            continue
        # Older Codex snapshots used the workspace name until an account ID was available.
        if (provider == "codex" and key == "workspace" and identity.get(key)
                and snapshot.get("workspace_name") == expected):
            continue
        raise IdentityChanged("身份或工作区与原绑定不一致")
    return identity


class AmbiguousSend(ProviderError):
    """A wake request was dispatched, then transport timed out or closed before completion."""


def epoch(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return int(value) if value > 0 else None
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return int(stamp.timestamp()) if stamp.tzinfo else None
        except (ValueError, OverflowError):
            return None
    return None


def number(value):
    if type(value) in (int, float) and math.isfinite(value) and value >= 0:
        return value
    return None


def codex_group_key(snap):
    groups = (snap or {}).get("groups") or {}
    reported = (snap or {}).get("reset_credit_group")
    if reported in groups:
        return reported
    for ordinary in ("codex", "codex_pro"):
        if ordinary in groups:
            return ordinary
    return next(iter(groups)) if len(groups) == 1 else None


def codex_snapshot(account, limits):
    identity = account.get("account") or {}
    if identity.get("type") != "chatgpt":
        raise LoginRequired("ChatGPT subscription login required")
    pools = dict(limits.get("rateLimitsByLimitId") or {})
    fallback = limits.get("rateLimits") or {}
    if fallback and (not pools or fallback.get("limitId")):
        pools.setdefault(fallback.get("limitId") or "codex", fallback)
    ordinary_allowed = limits.get("ordinaryUsageAllowed")
    def usage_based(plan):
        return str(plan or "").casefold().replace("_", "").endswith("usagebased")
    groups = {}
    for name, pool in pools.items():
        windows = {}
        for slot in ("primary", "secondary"):
            row = pool.get(slot)
            if row is None:
                continue
            used = number(row.get("usedPercent"))
            minutes = row.get("windowDurationMins")
            windows[slot] = {"label": f"{minutes} min" if minutes else slot, "minutes": minutes,
                             "remaining": max(0, 100 - used) / 100 if used is not None else None,
                             "unit": "fraction", "reset": epoch(row.get("resetsAt")), "disabled": False}
        cap = pool.get("individualLimit") or {}
        cap_rem = cap.get("remainingPercent")
        cap_exhausted = type(cap_rem) in (int, float) and math.isfinite(cap_rem) and cap_rem <= 0
        metered = usage_based(pool.get("planType")) or usage_based(identity.get("planType"))
        overage_exhausted = bool(pool.get("spendControlReached") or cap_exhausted)
        kind = pool.get("rateLimitReachedType")
        if isinstance(kind, dict):
            kind = kind.get("type") or "unknown"
        kind = str(kind or "").replace("_", "").casefold()
        window_reason = kind in ("ratelimitreached", "primary", "secondary")
        empty_window = any(w["remaining"] == 0 for w in windows.values())
        # An explicit workspace/member credit or spend restriction takes precedence
        # over coincident empty subscription windows. Unknown restriction kinds are conservative.
        try:
            zero_cap = float(cap.get("limit")) == 0
        except (ValueError, TypeError, OverflowError):
            zero_cap = False
        ordinary_rate_limit = window_reason or (not kind and empty_window and zero_cap)
        spend_blocked = bool((kind and not window_reason)
                             or (metered and (overage_exhausted or ordinary_allowed is False))
                             or (overage_exhausted and ordinary_allowed is not True and not ordinary_rate_limit))
        blocked = bool(kind or spend_blocked or empty_window)
        g_entry = {"windows": windows, "blocked": blocked, "spend_blocked": spend_blocked,
                   "blocked_until": epoch(cap.get("resetsAt")) if spend_blocked else None,
                   "plan": pool.get("planType"),
                   "spend_limit": {"limit": cap.get("limit"), "reset": epoch(cap.get("resetsAt"))} if cap else None,
                   "model": pool.get("normalModelSlug")}
        if kind in ("primary", "secondary"):
            g_entry["blocked_window"] = kind
        groups[name] = g_entry
    summary = limits.get("rateLimitResetCredits") or {}
    cards = [{"id": c["id"], "granted": epoch(c.get("grantedAt")), "expires": epoch(c.get("expiresAt")),
              "status": c.get("status"), "type": c.get("resetType")}
             for c in (summary.get("credits") or []) if c.get("id")]
    plan_tok = str(identity.get("planType") or "").strip().casefold()
    if limits.get("accountId"):
        ws_source = "account_id"
    elif identity.get("workspaceName"):
        ws_source = "workspace_name"
    elif plan_tok in ("plus", "pro", "free", "go"):
        ws_source = "personal"
    else:
        ws_source = "unknown"
    user_source = "user_id" if account.get("userId") else ("email" if identity.get("email") else "unknown")
    return {"groups": groups, "reset_credit_group": fallback.get("limitId"), "allowed": ordinary_allowed,
            "identity": {"user": account.get("userId") or identity.get("email"),
                         "workspace": limits.get("accountId") or identity.get("workspaceName")},
            "email": identity.get("email"), "user_source": user_source, "workspace_name": identity.get("workspaceName"),
            "workspace_source": ws_source,
            "plan": identity.get("planType"), "cards": cards, "card_count": summary.get("availableCount"),
            "card_details": isinstance(summary.get("credits"), list), "models": []}


def agy_snapshot(envelope, models=None):
    command = envelope.get("command") or {}
    data = command.get("data") or {}
    if (envelope.get("status") != "SUCCESS" or command.get("name", "").lstrip("/") not in ("quota", "usage")
            or not isinstance(data.get("groups"), list)):
        raise ProviderError("Antigravity returned no structured quota report")
    groups = {}
    for group in data["groups"]:
        name = group.get("name") or group.get("id")
        if not name or name in groups:
            raise ProviderError("Ambiguous Antigravity group name")
        windows = {}
        for row in group.get("buckets") or []:
            label = row.get("window") or row.get("name") or row.get("id")
            bucket = row.get("id") or row.get("name") or label
            if not label or not bucket:
                raise ProviderError("Unidentified Antigravity quota window")
            key = f"{bucket}/{label}"
            if key in windows:
                raise ProviderError("Ambiguous Antigravity quota window")
            fraction = number(row.get("remaining_fraction"))
            amount = number(row.get("remaining_amount"))
            remaining = fraction if fraction is not None else amount
            unit = "fraction" if fraction is not None else ("amount" if amount is not None else None)
            if remaining is None and row.get("exhausted") is True:
                remaining, unit = 0.0, "fraction"
            windows[key] = {"label": label, "minutes": None, "remaining": remaining, "unit": unit,
                            "reset": epoch(row.get("reset_time")), "disabled": bool(row.get("disabled"))}
        native_members = group.get("models") or group.get("model_ids") or []
        members = [m if isinstance(m,str) else m.get("id") or m.get("name")
                   for m in native_members if isinstance(m,(str,dict))]
        description = group.get("description") or ""
        if not members and description.lower().startswith("models within this group:"):
            members = [m.strip() for m in description.partition(":")[2].split(",")]
        groups[name] = {"windows": windows, "blocked": False, "blocked_until": None, "model": None,
                        "members":[m for m in members if m]}
    raw_plan = data.get("plan") or data.get("tier")
    return {"groups": groups, "allowed": True, "identity": {},
            "email": data.get("email"), "workspace_name": None,
            "plan": raw_plan, "plan_verified": bool(raw_plan),
            "cards": [], "card_count": None, "card_details": False,
            "models": list(models) if models else []}


def usable(snapshot, name, required=()):
    group = snapshot["groups"].get(name) or {}
    return (snapshot.get("allowed") is True and not group.get("blocked")
            and windows_ready(group.get("windows", {}), required))


def windows_ready(windows, required=()):
    active = [w for w in windows.values() if not w["disabled"]]
    return (bool(active) and set(required) <= windows.keys()
            and all(w["remaining"] is not None and w["remaining"] > 0 for w in active))


RESET_JITTER_SECONDS = 120
EVIDENCE_JITTER_SECONDS = 30
ANCHOR_JITTER_SECONDS = 12
SAME_WINDOW_RECOVERY_MIN_FRACTION = 0.10
ADVANCE_RECOVERY_MIN_DELTA = 0.05
MIN_BLIND_RESET_ADVANCE_SECONDS = 1800
WINDOW_OBS_TTL_SECONDS = 86400
KNOWN_WINDOWS_TTL_SECONDS = 86400
PENDING_ADVANCE_TTL_SECONDS = 7200
PENDING_ADVANCE_MIN_CONFIRM_SECONDS = 15
FULL_REMAINING_EPS = 1e-9


def snapshot_observed_at(snap, fallback_at=None):
    """Return the provider-read observation timestamp when captured, else fallback_at."""
    if isinstance(snap, dict):
        obs = snap.get("observed_at")
        if type(obs) is int and obs > 0:
            return obs
    return fallback_at


def _is_zero_remaining(window):
    return (
        isinstance(window, dict)
        and not window.get("disabled")
        and window.get("remaining") is not None
        and window.get("remaining") <= 1e-6
    )


def window_recovered(before, after, previous_at, now):
    right = after["remaining"]
    b_min = before.get("minutes") if before else None
    a_min = after.get("minutes")
    if (not before or previous_at > now or after["disabled"] or right is None or right <= 0
            or (b_min is not None and a_min is not None and b_min != a_min)):
        return False
    if before["disabled"]:
        return True
    # Treat 0 identically to None so sentinel zero timestamps never look like a real boundary advance.
    old_reset = before.get("reset") or None
    new_reset = after.get("reset") or None
    crossed = old_reset is not None and now >= old_reset
    # Ignore small provider reset-timestamp jitter (e.g. +-1-6s on Codex, +-4s on Antigravity).
    advanced = old_reset is not None and new_reset is not None and new_reset > old_reset + RESET_JITTER_SECONDS
    full = after["unit"] == "fraction" and right == 1
    cleared_early = old_reset is not None and old_reset > now + 60 and new_reset is None and full
    left = before["remaining"]
    if left is None:
        return crossed and (full or (advanced and new_reset > now))
    if before["unit"] != after["unit"]:
        return False
    substantial_early_reset = (
        old_reset is not None
        and old_reset > now
        and after["unit"] == "fraction"
        and right >= 0.98
        and left <= 0.95
    )
    # Within an unchanged active window, require a meaningful jump from 0 (upstream replicas can
    # oscillate by ~1-3%, clamping a near-empty bucket to 0 on one poll and bouncing back on the next).
    zero_recovery = (
        left == 0
        and after["unit"] == "fraction"
        and (crossed or right >= SAME_WINDOW_RECOVERY_MIN_FRACTION)
    )
    meaningful_advance = advanced and (crossed or right - left >= ADVANCE_RECOVERY_MIN_DELTA or after["unit"] != "fraction")
    if right > left and (
        after["unit"] == "amount"
        or zero_recovery
        or (full and left <= 0.95)
        or crossed
        or meaningful_advance
        or substantial_early_reset
    ):
        return True
    # A short turn can round to 0% used. The same elapsed boundary can appear
    # again when the next timestamp arrives. PostgreSQL claims that boundary once.
    return (full and crossed and (previous_at < old_reset or new_reset is None or (advanced and new_reset > now))) or cleared_early


def _merge_window_obs(base_obs, recent_obs):
    if not isinstance(base_obs, dict) and not isinstance(recent_obs, dict):
        return {}
    merged = {}
    for gname in set(base_obs or ()) | set(recent_obs or ()):
        bo = (base_obs or {}).get(gname)
        ro = (recent_obs or {}).get(gname)
        if not isinstance(bo, dict) and not isinstance(ro, dict):
            continue
        item = {}
        for section in ("masked", "suppressed_empty", "suppressed_unmask", "pending_advance", "unstarted_null", "known_windows"):
            bs = bo.get(section) if isinstance(bo, dict) and isinstance(bo.get(section), dict) else {}
            rs = ro.get(section) if isinstance(ro, dict) and isinstance(ro.get(section), dict) else {}
            comb = {**bs, **rs}
            if comb:
                item[section] = comb
        ba = bo.get("anchored") if isinstance(bo, dict) and isinstance(bo.get("anchored"), dict) else {}
        ra = ro.get("anchored") if isinstance(ro, dict) and isinstance(ro.get("anchored"), dict) else {}
        if ba or ra:
            anc_comb = {}
            for wk in set(ba) | set(ra):
                bv = ba.get(wk) if isinstance(ba.get(wk), dict) else None
                rv = ra.get(wk) if isinstance(ra.get(wk), dict) else None
                if bv and rv:
                    br, rr = int(bv.get("reset") or 0), int(rv.get("reset") or 0)
                    if rr > br + RESET_JITTER_SECONDS:
                        anc_comb[wk] = dict(rv)
                    elif br > rr + RESET_JITTER_SECONDS:
                        anc_comb[wk] = dict(bv)
                    else:
                        chosen = dict(rv if rv.get("source") == "wake" else bv)
                        if bv.get("consumed") or rv.get("consumed"):
                            chosen["consumed"] = True
                            chosen["consumed_at"] = max(int(bv.get("consumed_at") or 0), int(rv.get("consumed_at") or 0))
                            mins = [
                                float(x["min_remaining"]) for x in (bv, rv)
                                if isinstance(x.get("min_remaining"), (int, float)) and not isinstance(x.get("min_remaining"), bool)
                            ]
                            if mins:
                                chosen["min_remaining"] = min(mins)
                            s_vals = [
                                int(x["consumed_samples"])
                                if isinstance(x.get("consumed_samples"), int) and not isinstance(x.get("consumed_samples"), bool)
                                else (1 if x.get("consumed") else 0)
                                for x in (bv, rv)
                            ]
                            if max(s_vals) > 0:
                                chosen["consumed_samples"] = max(s_vals)
                        anc_comb[wk] = chosen
                elif rv:
                    anc_comb[wk] = dict(rv)
                elif bv:
                    anc_comb[wk] = dict(bv)
            if anc_comb:
                item["anchored"] = anc_comb
        ms_vals = [
            int(src["missing_since"])
            for src in (bo, ro)
            if isinstance(src, dict) and isinstance(src.get("missing_since"), int) and not isinstance(src.get("missing_since"), bool)
        ]
        if ms_vals:
            item["missing_since"] = min(ms_vals)
        if item:
            merged[gname] = item
    return merged


def _obs_entry_alive(info, now, ttl=WINDOW_OBS_TTL_SECONDS):
    if not isinstance(info, dict):
        return False
    rst = info.get("reset") or None
    if rst is not None:
        return now < rst
    since = info.get("since")
    return since is None or (now - int(since)) <= ttl


def analyze_snapshot_transition(
    previous, current, previous_at, now, *, provider=None, prev_obs_override=None, covered_pending=None,
):
    """Evaluate window recoveries and update compact cross-poll observation state (no DB schema required)."""
    found = {}
    next_obs = {}
    unmasked_suppressed = {}
    anchor_suppressed_map = {}
    pending_advance_events_map = {}
    prev_groups = (previous.get("groups") if isinstance(previous, dict) else None) or {}
    cur_groups = (current.get("groups") if isinstance(current, dict) else None) or {}
    raw_prev_obs = (previous.get("window_obs") if isinstance(previous, dict) else None) or {}
    prev_obs = _merge_window_obs(raw_prev_obs, prev_obs_override) if prev_obs_override else (raw_prev_obs if isinstance(raw_prev_obs, dict) else {})
    obs_now = snapshot_observed_at(current, now)
    raw_prev_obs_at = snapshot_observed_at(previous, previous_at) if previous_at is not None else None
    if (raw_prev_obs_at is not None and isinstance(previous, dict)
            and not (type(previous.get("observed_at")) is int and previous["observed_at"] > 0)
            and raw_prev_obs_at > obs_now):
        prev_obs_at = obs_now
    else:
        prev_obs_at = raw_prev_obs_at
    if previous_at is not None and (now < previous_at or (prev_obs_at is not None and obs_now < prev_obs_at)):
        return found, next_obs, {
            "unmasked_suppressed": unmasked_suppressed,
            "anchor_suppressed": anchor_suppressed_map,
            "pending_advance_events": pending_advance_events_map,
            "any_empty_recovered": False,
            "any_suppressed_empty": False,
            "any_anchor_suppressed": False,
        }
    prev_plan = str(previous.get("plan") or "").strip().casefold() if isinstance(previous, dict) else ""
    cur_plan = str(current.get("plan") or "").strip().casefold() if isinstance(current, dict) else ""
    top_plan_changed = bool(prev_plan and cur_plan and prev_plan != cur_plan)

    staged = []
    any_empty_recovered = False
    any_suppressed_empty = False
    any_anchor_suppressed = False
    for name, group in cur_groups.items():
        if not isinstance(group, dict):
            continue
        cur_wins = group.get("windows") or {}
        old = prev_groups.get(name) if isinstance(prev_groups.get(name), dict) else None
        old_wins = (old.get("windows") or {}) if old else {}
        pg_obs = prev_obs.get(name) if isinstance(prev_obs.get(name), dict) else {}
        prev_masked = pg_obs.get("masked") if isinstance(pg_obs.get("masked"), dict) else {}
        prev_supp = pg_obs.get("suppressed_empty") if isinstance(pg_obs.get("suppressed_empty"), dict) else {}
        prev_supp_unmask = pg_obs.get("suppressed_unmask") if isinstance(pg_obs.get("suppressed_unmask"), dict) else {}
        prev_pending = pg_obs.get("pending_advance") if isinstance(pg_obs.get("pending_advance"), dict) else {}
        prev_unstarted = pg_obs.get("unstarted_null") if isinstance(pg_obs.get("unstarted_null"), dict) else {}
        prev_known = pg_obs.get("known_windows") if isinstance(pg_obs.get("known_windows"), dict) else {}
        prev_anchored = pg_obs.get("anchored") if isinstance(pg_obs.get("anchored"), dict) else {}
        cov_map = covered_pending.get(name) if isinstance(covered_pending, dict) and isinstance(covered_pending.get(name), dict) else {}

        # Preserve structural window metadata for keys that are temporarily disabled or absent,
        # expiring absent entries after KNOWN_WINDOWS_TTL_SECONDS or on a detected plan change.
        old_gp = str(old.get("plan") or "").strip().casefold() if old else ""
        cur_gp = str(group.get("plan") or "").strip().casefold()
        group_plan_changed = top_plan_changed or bool(old_gp and cur_gp and old_gp != cur_gp)
        next_known = {}
        if not group_plan_changed:
            for k, meta in prev_known.items():
                cw = cur_wins.get(k)
                if isinstance(meta, dict) and (not isinstance(cw, dict) or cw.get("disabled")) and len(next_known) < 16:
                    since = meta.get("since")
                    has_since = isinstance(since, (int, float)) and not isinstance(since, bool)
                    if not isinstance(cw, dict) and has_since and (obs_now - int(since)) > KNOWN_WINDOWS_TTL_SECONDS:
                        continue
                    next_known[k] = {
                        "minutes": meta.get("minutes"),
                        "label": meta.get("label"),
                        "since": int(since) if has_since else int(obs_now),
                    }
            for k, ow in old_wins.items():
                cw = cur_wins.get(k)
                if isinstance(ow, dict) and (not isinstance(cw, dict) or cw.get("disabled")) and k not in next_known and len(next_known) < 16:
                    next_known[k] = {"minutes": ow.get("minutes"), "label": ow.get("label"), "since": int(obs_now)}

        old_empty = {k for k, w in old_wins.items() if _is_zero_remaining(w)}
        cur_empty = {k for k, w in cur_wins.items() if _is_zero_remaining(w)}
        eff_prev_obs = prev_obs_at if prev_obs_at is not None else obs_now
        raw_reasons = (
            [key for key, window in cur_wins.items() if window_recovered(old_wins.get(key), window, eff_prev_obs, obs_now)]
            if old else []
        )
        non_reenabled = [k for k in raw_reasons if not (old_wins.get(k) or {}).get("disabled")]
        non_reenabled_set = set(non_reenabled)

        # progressive recovery from a previously suppressed 0 -> tiny bounce (e.g. 0% -> 2.8% -> 65%).
        for k, info in prev_supp.items():
            if k in non_reenabled_set or not _obs_entry_alive(info, obs_now):
                continue
            cw = cur_wins.get(k)
            if not isinstance(cw, dict) or cw.get("disabled") or cw.get("unit") != "fraction":
                continue
            right = cw.get("remaining")
            if right is None or right <= 1e-6:
                continue
            ref_rst = info.get("reset") or None
            new_rst = cw.get("reset") or None
            advanced = ref_rst is not None and new_rst is not None and new_rst > ref_rst + RESET_JITTER_SECONDS
            if right >= SAME_WINDOW_RECOVERY_MIN_FRACTION or (advanced and right >= ADVANCE_RECOVERY_MIN_DELTA):
                non_reenabled.append(k)
                non_reenabled_set.add(k)
                if k not in raw_reasons:
                    raw_reasons.append(k)

        # explicit near-expiry pending_advance state machine
        # (pending / confirmed_early / reverted / naturally_expired / ttl_expired / covered).
        next_pending = {}
        group_pending_events = {}
        for k, info in prev_pending.items():
            if not isinstance(info, dict):
                continue
            old_rst_p = int(info.get("old_reset") or 0)
            since = int(info.get("since") or 0)
            target_rst = info.get("new_reset") or None
            was_full = bool(info.get("was_full"))
            origin_kind = str(info.get("origin_kind") or "")
            already_covered = bool(info.get("covered"))
            if not target_rst:
                continue

            def _pa_event(status, *, new_reset=None, transition=None):
                ev = {
                    "status": status,
                    "old_reset": old_rst_p,
                    "new_reset": int(target_rst if new_reset is None else new_reset),
                    "since": since,
                }
                if transition:
                    ev["transition"] = transition
                if origin_kind:
                    ev["origin_kind"] = origin_kind
                if already_covered or status == "covered":
                    ev["covered"] = True
                return ev

            if obs_now < since or obs_now - since > PENDING_ADVANCE_TTL_SECONDS:
                group_pending_events[k] = _pa_event("ttl_expired")
                continue
            naturally_expired = bool(old_rst_p and obs_now >= old_rst_p)
            dt_pa = obs_now - since
            cw = cur_wins.get(k)
            if not isinstance(cw, dict) or cw.get("disabled"):
                if obs_now == since:
                    next_pending[k] = dict(info)
                    group_pending_events[k] = _pa_event("pending")
                else:
                    group_pending_events[k] = _pa_event("naturally_expired" if naturally_expired else "reverted")
                continue
            cur_rst = cw.get("reset") or None
            cur_rem = cw.get("remaining")
            is_flt = is_floating_unstarted(provider, cw, obs_now)
            rst_matches = (
                cur_rst is not None
                and abs(int(cur_rst) - int(target_rst)) <= (6 if is_flt else RESET_JITTER_SECONDS)
            )
            stationary_confirmed = rst_matches and (dt_pa >= PENDING_ADVANCE_MIN_CONFIRM_SECONDS)
            cov_raw = cov_map.get(k)
            cov_vals = cov_raw if isinstance(cov_raw, (list, tuple, set)) else (() if cov_raw is None else (cov_raw,))
            matched_cov = already_covered or any(
                isinstance(cv, (int, float)) and not isinstance(cv, bool)
                and abs(int(cv) - int(target_rst)) <= RESET_JITTER_SECONDS
                for cv in cov_vals
            )
            if stationary_confirmed and matched_cov:
                # Already covered by a sent/uncertain wake on this same pool (including same-second/crashed after_wake).
                group_pending_events[k] = _pa_event("covered")
                continue
            if obs_now == since:
                kept_same = dict(info)
                if matched_cov:
                    kept_same["covered"] = True
                next_pending[k] = kept_same
                group_pending_events[k] = _pa_event("pending")
                continue
            if dt_pa < PENDING_ADVANCE_MIN_CONFIRM_SECONDS:
                if naturally_expired:
                    group_pending_events[k] = _pa_event("covered" if matched_cov else "naturally_expired")
                elif (cur_rst is not None and cur_rem is not None and cur_rem >= 0.95
                        and (
                            (not is_flt and abs(int(cur_rst) - int(target_rst)) <= RESET_JITTER_SECONDS)
                            or (is_flt and (abs(int(cur_rst) - int(target_rst)) <= ANCHOR_JITTER_SECONDS
                                            or int(cur_rst) > int(target_rst) + 6))
                        )):
                    # Enforce uniform >=15s minimum observation interval across floating AND non-floating candidates.
                    kept_early = dict(info)
                    if matched_cov:
                        kept_early["covered"] = True
                    next_pending[k] = kept_early
                    group_pending_events[k] = _pa_event("pending")
                else:
                    group_pending_events[k] = _pa_event("reverted")
                continue
            if is_flt:
                if stationary_confirmed:
                    if cur_rem is not None and cur_rem >= 0.95:
                        if not was_full and not matched_cov:
                            if k not in non_reenabled_set:
                                non_reenabled.append(k)
                                non_reenabled_set.add(k)
                            if k not in raw_reasons:
                                raw_reasons.append(k)
                        group_pending_events[k] = _pa_event(
                            "naturally_expired" if naturally_expired else "confirmed_early",
                            new_reset=int(cur_rst),
                            transition="deadline_advanced",
                        )
                    else:
                        group_pending_events[k] = _pa_event("naturally_expired" if naturally_expired else "reverted")
                elif (not naturally_expired
                        and cur_rst is not None and int(cur_rst) > int(target_rst) + 6
                        and cur_rem is not None and cur_rem >= 0.95):
                    # Confirmed early floating drift before natural expiry; drop pending so floating discovery handles wake.
                    group_pending_events[k] = _pa_event(
                        "covered" if matched_cov else "confirmed_early",
                        new_reset=int(cur_rst),
                        transition="floating_placeholder",
                    )
                else:
                    group_pending_events[k] = _pa_event("naturally_expired" if naturally_expired else "reverted")
                continue
            if stationary_confirmed and cur_rem is not None and cur_rem >= 0.95:
                if not was_full and not matched_cov:
                    if k not in non_reenabled_set:
                        non_reenabled.append(k)
                        non_reenabled_set.add(k)
                    if k not in raw_reasons:
                        raw_reasons.append(k)
                group_pending_events[k] = _pa_event(
                    "naturally_expired" if naturally_expired else "confirmed_early",
                    new_reset=int(cur_rst),
                    transition="deadline_advanced",
                )
            else:
                group_pending_events[k] = _pa_event("naturally_expired" if naturally_expired else "reverted")

        if old:
            for k, cw in cur_wins.items():
                if k in non_reenabled_set or k in prev_pending or not isinstance(cw, dict) or cw.get("disabled"):
                    continue
                pw = old_wins.get(k)
                if (not isinstance(pw, dict) or pw.get("disabled")
                        or pw.get("unit") != "fraction" or cw.get("unit") != "fraction"):
                    continue
                o_rst = pw.get("reset") or None
                n_rst = cw.get("reset") or None
                left = pw.get("remaining")
                right = cw.get("remaining")
                dur = inferred_window_seconds(cw) or inferred_window_seconds(pw) or 18000
                min_jump_partial = max(MIN_BLIND_RESET_ADVANCE_SECONDS, int(dur * 0.5))
                min_jump_full = max(MIN_BLIND_RESET_ADVANCE_SECONDS, int(dur * 0.25))
                near_expiry = bool(o_rst and n_rst and 0 < o_rst - obs_now <= RESET_JITTER_SECONDS)
                if not near_expiry or left is None or right is None or right < 0.99:
                    continue
                is_left_full = left >= 1.0 - FULL_REMAINING_EPS
                is_right_full = right >= 1.0 - FULL_REMAINING_EPS
                partial_to_full = bool(right > left + FULL_REMAINING_EPS and (n_rst - o_rst) >= min_jump_partial)
                full_to_full = bool(
                    provider in FLOATING_UNSTARTED_PROVIDERS
                    and is_left_full and is_right_full
                    and not is_floating_unstarted(provider, pw, eff_prev_obs)
                    and ((n_rst - o_rst) >= min_jump_full or is_floating_unstarted(provider, cw, obs_now))
                )
                if partial_to_full or full_to_full:
                    entry_pa = {"old_reset": o_rst, "new_reset": n_rst, "since": int(obs_now)}
                    if full_to_full and not partial_to_full:
                        entry_pa["was_full"] = True
                    if group_plan_changed:
                        entry_pa["origin_kind"] = "plan_change"
                    next_pending[k] = entry_pa
                    ev_new = {
                        "status": "pending",
                        "old_reset": int(o_rst),
                        "new_reset": int(n_rst),
                        "since": int(obs_now),
                    }
                    if group_plan_changed:
                        ev_new["origin_kind"] = "plan_change"
                    group_pending_events[k] = ev_new
        if group_pending_events:
            pending_advance_events_map[name] = group_pending_events

        # Build suppressed_empty map (same-poll 0 -> tiny bounce + carried-forward active jitter).
        next_supp = {}
        old_spend_blocked = bool(old and old.get("spend_blocked"))
        if not old_spend_blocked:
            for k in old_empty:
                if k in non_reenabled_set:
                    continue
                cw = cur_wins.get(k)
                if (isinstance(cw, dict) and not cw.get("disabled") and cw.get("unit") == "fraction"
                        and (cw.get("remaining") or 0) > 1e-6):
                    next_supp[k] = {
                        "reset": cw.get("reset") or old_wins[k].get("reset") or None,
                        "since": int(obs_now),
                    }
            for k, info in prev_supp.items():
                if k in next_supp or k in non_reenabled_set or k in cur_empty or not _obs_entry_alive(info, obs_now):
                    continue
                cw = cur_wins.get(k)
                if (isinstance(cw, dict) and not cw.get("disabled") and cw.get("unit") == "fraction"
                        and 1e-6 < (cw.get("remaining") or 0) < SAME_WINDOW_RECOVERY_MIN_FRACTION):
                    next_supp[k] = {
                        "reset": info.get("reset") or cw.get("reset") or None,
                        "since": int(info.get("since") or obs_now),
                    }
                elif not isinstance(cw, dict) or cw.get("disabled"):
                    next_supp[k] = {
                        "reset": info.get("reset") or None,
                        "since": int(info.get("since") or obs_now),
                    }

        # track sibling-masked disabled buckets across staggered polls.
        next_masked = {}
        for k, cw in cur_wins.items():
            if not isinstance(cw, dict) or not cw.get("disabled"):
                continue
            existing = prev_masked.get(k) if isinstance(prev_masked.get(k), dict) else None
            if existing:
                causes = [c for c in (existing.get("cause") or ()) if isinstance(c, str)]
                if not causes:
                    causes = sorted(sk for sk in (old_empty | cur_empty | set(next_supp)) if sk != k)
                cause_rec = bool(existing.get("cause_recovered")) or bool(set(causes) & non_reenabled_set)
                entry = {
                    "reset": existing.get("reset") or None,
                    "remaining": existing.get("remaining"),
                    "unit": existing.get("unit"),
                    "since": int(existing.get("since") or obs_now),
                    "cause": causes,
                }
                if cause_rec:
                    entry["cause_recovered"] = True
                next_masked[k] = entry
            else:
                causes = sorted(sk for sk in (old_empty | cur_empty | set(next_supp)) if sk != k)
                pw = old_wins.get(k) if isinstance(old_wins.get(k), dict) else {}
                ref_w = pw if (pw and not pw.get("disabled")) else cw
                next_masked[k] = {
                    "reset": ref_w.get("reset") or None,
                    "remaining": ref_w.get("remaining"),
                    "unit": ref_w.get("unit"),
                    "since": int(obs_now),
                    "cause": causes,
                }

        # Suppress disabled->enabled signals produced by sibling masking (sync or staggered, either order)
        # and suppress stale old-replica -> already-confirmed anchor recoveries.
        reasons = []
        suppressed_keys = set()
        anchor_suppressed = set()
        for key in raw_reasons:
            prev_w = old_wins.get(key) or {}
            cur_w = cur_wins.get(key) or {}
            anc = prev_anchored.get(key) if isinstance(prev_anchored.get(key), dict) else None
            if anc:
                anc_rst = int(anc.get("reset") or 0)
                old_rst_a = prev_w.get("reset") or None
                cur_rst_a = cur_w.get("reset") or None
                cur_flt_a = is_floating_unstarted(provider, cur_w, obs_now)
                old_missing_or_older = (
                    old_rst_a is None
                    or old_rst_a < anc_rst - RESET_JITTER_SECONDS
                )
                cur_matches_anchor = (
                    cur_rst_a is not None
                    and (
                        (not cur_flt_a and (
                            (old_rst_a is not None and cur_rst_a <= anc_rst + RESET_JITTER_SECONDS)
                            or (old_rst_a is None and abs(cur_rst_a - anc_rst) <= RESET_JITTER_SECONDS)
                        ))
                        or (cur_flt_a and abs(cur_rst_a - anc_rst) <= ANCHOR_JITTER_SECONDS)
                    )
                )
                if anc_rst > obs_now and old_missing_or_older and cur_matches_anchor:
                    anchor_suppressed.add(key)
                    continue
            if prev_w.get("disabled"):
                other_old_empty = old_empty - {key}
                sync_sibling_unrecovered = bool(other_old_empty) and not (other_old_empty & non_reenabled_set)
                cur_sibling_empty = bool((cur_empty | set(next_supp)) - {key})
                m_info = prev_masked.get(key) if isinstance(prev_masked.get(key), dict) else None
                causes = {c for c in (m_info.get("cause") or ()) if isinstance(c, str)} if m_info else set()
                cause_still_suppressed = bool(causes & (cur_empty | set(next_supp)))
                cause_recovered_earlier = bool(m_info and m_info.get("cause_recovered") and not (causes & non_reenabled_set))
                prior_unmask_suppressed = _obs_entry_alive(prev_supp_unmask.get(key), obs_now)
                masked_unrecovered = sync_sibling_unrecovered or cur_sibling_empty or prior_unmask_suppressed or (
                    bool(causes) and not (causes & non_reenabled_set) and (cause_still_suppressed or cause_recovered_earlier)
                )
                if masked_unrecovered:
                    ref_rst = (m_info.get("reset") if m_info else None) or prev_w.get("reset") or None
                    ref_rem = (
                        m_info.get("remaining")
                        if (m_info and m_info.get("remaining") is not None)
                        else prev_w.get("remaining")
                    )
                    ref_unit = (m_info.get("unit") if (m_info and m_info.get("unit")) else prev_w.get("unit"))
                    cur_unit = cur_w.get("unit")
                    cur_rem = cur_w.get("remaining")
                    n_rst = cur_w.get("reset") or None
                    own_crossed = ref_rst is not None and obs_now >= ref_rst
                    own_advanced = ref_rst is not None and n_rst is not None and n_rst > ref_rst + RESET_JITTER_SECONDS
                    if own_advanced and cur_unit == "fraction":
                        if ref_rem is not None and ref_unit == "fraction":
                            own_advanced = cur_rem is not None and (cur_rem - ref_rem) >= ADVANCE_RECOVERY_MIN_DELTA
                        else:
                            # Without a reliable pre-masking remaining value, ignore small reset-jitter tails.
                            dur = inferred_window_seconds(cur_w) or 0
                            own_advanced = (n_rst - ref_rst) >= max(MIN_BLIND_RESET_ADVANCE_SECONDS, int(dur * 0.5))
                    full_refill = (
                        cause_recovered_earlier and not cause_still_suppressed
                        and cur_unit == "fraction" and cur_rem == 1
                        and ref_rem is not None and ref_unit == "fraction" and ref_rem <= 0.95
                    )
                    if not (own_crossed or own_advanced or full_refill):
                        suppressed_keys.add(key)
                        continue
            reasons.append(key)
        # Also catch anchor restorations when an anomalous replica omitted the entire
        # window key (or the entire group) before returning to an unexpired trustworthy anchor.
        for key, cur_w in cur_wins.items():
            if key in anchor_suppressed or key in old_wins or not isinstance(cur_w, dict) or cur_w.get("disabled"):
                continue
            anc = prev_anchored.get(key) if isinstance(prev_anchored.get(key), dict) else None
            if not anc:
                continue
            anc_rst = int(anc.get("reset") or 0)
            cur_rst_a = cur_w.get("reset") or None
            if not (anc_rst > obs_now and cur_rst_a is not None):
                continue
            cur_flt_a = is_floating_unstarted(provider, cur_w, obs_now)
            tol_a = ANCHOR_JITTER_SECONDS if cur_flt_a else RESET_JITTER_SECONDS
            if abs(int(cur_rst_a) - anc_rst) <= tol_a:
                anchor_suppressed.add(key)

        if suppressed_keys:
            unmasked_suppressed[name] = sorted(suppressed_keys)
        if anchor_suppressed:
            anchor_suppressed_map[name] = sorted(anchor_suppressed)
            any_anchor_suppressed = True

        # Track confirmed non-floating window anchors; carry forward without downgrading to stale replicas.
        # Also backfill from a trustworthy previous fixed observation (e.g. legacy or reason='login' snapshot)
        # when previous had no persisted `anchored` map yet, and record consumption proof.
        next_anchored = {}
        if not group_plan_changed:
            for k, info in prev_anchored.items():
                if not isinstance(info, dict):
                    continue
                rst = int(info.get("reset") or 0)
                if rst > obs_now:
                    next_anchored[k] = dict(info)
            if old:
                for k, pw in old_wins.items():
                    if not isinstance(pw, dict) or pw.get("disabled") or k in prev_pending:
                        continue
                    old_rst = pw.get("reset") or None
                    if not old_rst or old_rst <= obs_now:
                        continue
                    if prev_obs_at is not None and is_floating_unstarted(provider, pw, prev_obs_at):
                        continue
                    pw_rem = pw.get("remaining")
                    pw_consumed = bool(
                        pw.get("unit") == "fraction" and pw_rem is not None and pw_rem < 1.0 - FULL_REMAINING_EPS
                    )
                    existing_anc = next_anchored.get(k)
                    if existing_anc is None or int(old_rst) > int(existing_anc.get("reset") or 0) + RESET_JITTER_SECONDS:
                        ent_a = {
                            "reset": int(old_rst),
                            "locked_at": int(prev_obs_at if prev_obs_at is not None else obs_now),
                            "dur": inferred_window_seconds(pw) or (int(existing_anc.get("dur") or 0) if existing_anc else 0),
                            "source": "active",
                        }
                        if pw_consumed:
                            ent_a["consumed"] = True
                            ent_a["consumed_at"] = int(prev_obs_at if prev_obs_at is not None else obs_now)
                            ent_a["min_remaining"] = float(pw_rem)
                            ent_a["consumed_samples"] = 1
                        next_anchored[k] = ent_a
                    elif pw_consumed and abs(int(old_rst) - int(existing_anc.get("reset") or 0)) <= RESET_JITTER_SECONDS:
                        ent_a = dict(existing_anc)
                        obs_ts_p = int(prev_obs_at if prev_obs_at is not None else obs_now)
                        prev_cat = int(ent_a.get("consumed_at") or 0)
                        prev_cnt = (
                            int(ent_a["consumed_samples"])
                            if isinstance(ent_a.get("consumed_samples"), int) and not isinstance(ent_a.get("consumed_samples"), bool)
                            else (1 if ent_a.get("consumed") else 0)
                        )
                        ent_a["consumed"] = True
                        ent_a["consumed_at"] = max(prev_cat, obs_ts_p)
                        ent_a["consumed_samples"] = (prev_cnt + 1) if obs_ts_p > prev_cat else max(1, prev_cnt)
                        prev_min = ent_a.get("min_remaining")
                        ent_a["min_remaining"] = min(float(prev_min), float(pw_rem)) if isinstance(prev_min, (int, float)) else float(pw_rem)
                        next_anchored[k] = ent_a
        for k, cw in cur_wins.items():
            if not isinstance(cw, dict) or cw.get("disabled") or k in next_pending:
                continue
            cur_rst = cw.get("reset") or None
            if not cur_rst or cur_rst <= obs_now or is_floating_unstarted(provider, cw, obs_now):
                continue
            cw_rem = cw.get("remaining")
            cw_consumed = bool(
                cw.get("unit") == "fraction" and cw_rem is not None and cw_rem < 1.0 - FULL_REMAINING_EPS
            )
            existing_anc = next_anchored.get(k)
            if existing_anc is None or int(cur_rst) > int(existing_anc.get("reset") or 0) + RESET_JITTER_SECONDS:
                ent_a = {
                    "reset": int(cur_rst),
                    "locked_at": int(obs_now),
                    "dur": inferred_window_seconds(cw) or (int(existing_anc.get("dur") or 0) if existing_anc else 0),
                    "source": "active",
                }
                if cw_consumed:
                    ent_a["consumed"] = True
                    ent_a["consumed_at"] = int(obs_now)
                    ent_a["min_remaining"] = float(cw_rem)
                    ent_a["consumed_samples"] = 1
                next_anchored[k] = ent_a
            elif cw_consumed and abs(int(cur_rst) - int(existing_anc.get("reset") or 0)) <= RESET_JITTER_SECONDS:
                ent_a = dict(existing_anc)
                obs_ts_c = int(obs_now)
                prev_cat = int(ent_a.get("consumed_at") or 0)
                prev_cnt = (
                    int(ent_a["consumed_samples"])
                    if isinstance(ent_a.get("consumed_samples"), int) and not isinstance(ent_a.get("consumed_samples"), bool)
                    else (1 if ent_a.get("consumed") else 0)
                )
                ent_a["consumed"] = True
                ent_a["consumed_at"] = max(prev_cat, obs_ts_c)
                ent_a["consumed_samples"] = (prev_cnt + 1) if obs_ts_c > prev_cat else max(1, prev_cnt)
                prev_min = ent_a.get("min_remaining")
                ent_a["min_remaining"] = min(float(prev_min), float(cw_rem)) if isinstance(prev_min, (int, float)) else float(cw_rem)
                next_anchored[k] = ent_a

        # Carry suppressed unmask records while the window remains enabled and unrecovered so a
        # baseline rollback across an interleaved manual_check cannot release the stale flip.
        next_supp_unmask = {}
        for k in suppressed_keys:
            cw = cur_wins.get(k) if isinstance(cur_wins.get(k), dict) else {}
            m_info = prev_masked.get(k) if isinstance(prev_masked.get(k), dict) else {}
            next_supp_unmask[k] = {
                "reset": cw.get("reset") or m_info.get("reset") or None,
                "since": int(obs_now),
            }
        for k, info in prev_supp_unmask.items():
            if k in next_supp_unmask or k in non_reenabled_set or not _obs_entry_alive(info, obs_now):
                continue
            cw = cur_wins.get(k)
            if isinstance(cw, dict) and not cw.get("disabled"):
                next_supp_unmask[k] = {
                    "reset": info.get("reset") or cw.get("reset") or None,
                    "since": int(info.get("since") or obs_now),
                }

        # track continuous unstarted missing-reset episodes for non-floating windows,
        # starting immediately on the recovery poll so the initial wake stays within episode budget.
        next_unstarted = {}
        reasons_set = set(reasons)
        for k, cw in cur_wins.items():
            if (isinstance(cw, dict) and not cw.get("disabled")
                    and cw.get("unit") == "fraction" and cw.get("remaining") == 1
                    and not (cw.get("reset") or None)):
                prev_ep = prev_unstarted.get(k) if isinstance(prev_unstarted.get(k), dict) else None
                start_ts = int(obs_now) if k in reasons_set else (
                    int(prev_ep["start"]) if (prev_ep and prev_ep.get("start") is not None) else int(obs_now)
                )
                next_unstarted[k] = {"start": start_ts}

        g_entry = {}
        if next_masked:
            g_entry["masked"] = next_masked
        if next_supp:
            g_entry["suppressed_empty"] = next_supp
        if next_supp_unmask:
            g_entry["suppressed_unmask"] = next_supp_unmask
        if next_pending:
            g_entry["pending_advance"] = next_pending
        if next_unstarted:
            g_entry["unstarted_null"] = next_unstarted
        if next_known:
            g_entry["known_windows"] = next_known
        if next_anchored:
            g_entry["anchored"] = next_anchored
        if g_entry:
            next_obs[name] = g_entry

        if not old:
            continue
        suppressed_empty = set(next_supp)
        if (old_empty | set(prev_supp)) & reasons_set:
            any_empty_recovered = True
        if suppressed_empty:
            any_suppressed_empty = True
        missing_win_returned = bool(set(cur_wins) - set(old_wins))
        vanished_depleted = {
            k for k in (set(old_wins) - set(cur_wins))
            if isinstance(old_wins.get(k), dict) and not old_wins[k].get("disabled")
            and (k in old_empty or k in prev_supp or (bool(old.get("blocked")) and not bool(old.get("spend_blocked"))))
        }
        staged.append((name, old, group, reasons, old_empty | set(prev_supp), suppressed_empty, anchor_suppressed, missing_win_returned, vanished_depleted))

    # Preserve bounded historical anchors/metadata for groups temporarily absent (e.g. groups={}),
    # invalidating automatically on plan change, TTL expiry, or deadline expiry.
    if not top_plan_changed:
        for name in sorted((set(prev_obs) | set(prev_groups)) - set(cur_groups)):
            pg_obs = prev_obs.get(name) if isinstance(prev_obs.get(name), dict) else {}
            old = prev_groups.get(name) if isinstance(prev_groups.get(name), dict) else None
            old_wins = (old.get("windows") or {}) if old else {}
            raw_ms = pg_obs.get("missing_since")
            missing_since = int(raw_ms) if isinstance(raw_ms, int) and not isinstance(raw_ms, bool) else int(obs_now)
            if obs_now - missing_since > WINDOW_OBS_TTL_SECONDS:
                continue
            prev_pending_m = pg_obs.get("pending_advance") if isinstance(pg_obs.get("pending_advance"), dict) else {}
            prev_anchored_m = pg_obs.get("anchored") if isinstance(pg_obs.get("anchored"), dict) else {}
            carry_anchored = {}
            for k, info in prev_anchored_m.items():
                if isinstance(info, dict) and int(info.get("reset") or 0) > obs_now:
                    carry_anchored[k] = dict(info)
            if old:
                for k, pw in old_wins.items():
                    if not isinstance(pw, dict) or pw.get("disabled") or k in prev_pending_m:
                        continue
                    old_rst = pw.get("reset") or None
                    if not old_rst or old_rst <= obs_now:
                        continue
                    if prev_obs_at is not None and is_floating_unstarted(provider, pw, prev_obs_at):
                        continue
                    pw_rem = pw.get("remaining")
                    pw_consumed = bool(
                        pw.get("unit") == "fraction" and pw_rem is not None and pw_rem < 1.0 - FULL_REMAINING_EPS
                    )
                    existing_anc = carry_anchored.get(k)
                    if existing_anc is None or int(old_rst) > int(existing_anc.get("reset") or 0) + RESET_JITTER_SECONDS:
                        ent_m = {
                            "reset": int(old_rst),
                            "locked_at": int(prev_obs_at if prev_obs_at is not None else obs_now),
                            "dur": inferred_window_seconds(pw) or (int(existing_anc.get("dur") or 0) if existing_anc else 0),
                            "source": "active",
                        }
                        if pw_consumed:
                            ent_m["consumed"] = True
                            ent_m["consumed_at"] = int(prev_obs_at if prev_obs_at is not None else obs_now)
                            ent_m["min_remaining"] = float(pw_rem)
                            ent_m["consumed_samples"] = 1
                        carry_anchored[k] = ent_m
                    elif pw_consumed and abs(int(old_rst) - int(existing_anc.get("reset") or 0)) <= RESET_JITTER_SECONDS:
                        ent_m = dict(existing_anc)
                        obs_ts_m = int(prev_obs_at if prev_obs_at is not None else obs_now)
                        prev_cat = int(ent_m.get("consumed_at") or 0)
                        prev_cnt = (
                            int(ent_m["consumed_samples"])
                            if isinstance(ent_m.get("consumed_samples"), int) and not isinstance(ent_m.get("consumed_samples"), bool)
                            else (1 if ent_m.get("consumed") else 0)
                        )
                        ent_m["consumed"] = True
                        ent_m["consumed_at"] = max(prev_cat, obs_ts_m)
                        ent_m["consumed_samples"] = (prev_cnt + 1) if obs_ts_m > prev_cat else max(1, prev_cnt)
                        prev_min = ent_m.get("min_remaining")
                        ent_m["min_remaining"] = min(float(prev_min), float(pw_rem)) if isinstance(prev_min, (int, float)) else float(pw_rem)
                        carry_anchored[k] = ent_m
            prev_known_m = pg_obs.get("known_windows") if isinstance(pg_obs.get("known_windows"), dict) else {}
            carry_known = {}
            for k, meta in prev_known_m.items():
                if isinstance(meta, dict) and len(carry_known) < 16:
                    since = meta.get("since")
                    has_since = isinstance(since, (int, float)) and not isinstance(since, bool)
                    if has_since and (obs_now - int(since)) > KNOWN_WINDOWS_TTL_SECONDS:
                        continue
                    carry_known[k] = {
                        "minutes": meta.get("minutes"),
                        "label": meta.get("label"),
                        "since": int(since) if has_since else int(obs_now),
                    }
            for k, ow in old_wins.items():
                if isinstance(ow, dict) and k not in carry_known and len(carry_known) < 16:
                    carry_known[k] = {"minutes": ow.get("minutes"), "label": ow.get("label"), "since": int(obs_now)}
            if carry_anchored or carry_known:
                g_carry = {"missing_since": missing_since}
                if carry_anchored:
                    g_carry["anchored"] = carry_anchored
                if carry_known:
                    g_carry["known_windows"] = carry_known
                next_obs[name] = g_carry

    any_window_recovered = any(bool(reasons) for _, _, _, reasons, _, _, _, _, _ in staged)
    any_missing_win_returned = any(mwr for _, _, _, _, _, _, _, mwr, _ in staged)
    any_missing_group_returned = bool(isinstance(previous, dict) and prev_groups and (set(cur_groups) - set(prev_groups)))
    any_vanished_depleted_group = any(
        isinstance(og, dict) and not og.get("spend_blocked") and (
            bool(og.get("blocked"))
            or any(_is_zero_remaining(ow) for ow in (og.get("windows") or {}).values())
        )
        for gn, og in prev_groups.items()
        if gn not in cur_groups
    )
    any_vanished_depleted = any(bool(vd) for _, _, _, _, _, _, _, _, vd in staged) or any_vanished_depleted_group
    global_unblocked = isinstance(previous, dict) and previous.get("allowed") is False and current.get("allowed") is True
    for name, old, group, reasons, empty_keys, suppressed_empty, anchor_suppressed, missing_win_returned, vanished_depleted in staged:
        pool_unblocked = bool(old.get("blocked") and not group.get("blocked"))
        if global_unblocked or pool_unblocked:
            spend_cleared = bool(old.get("spend_blocked")) and not bool(group.get("spend_blocked"))
            if (
                spend_cleared
                or (pool_unblocked and not reasons and not (empty_keys & set(reasons))
                    and not suppressed_empty and not anchor_suppressed
                    and not missing_win_returned and not vanished_depleted)
                or (global_unblocked and not any_window_recovered and not any_empty_recovered
                    and not any_suppressed_empty and not any_anchor_suppressed
                    and not any_missing_win_returned and not any_missing_group_returned
                    and not any_vanished_depleted)
            ):
                reasons.append("permission")
        if reasons:
            found[name] = reasons
    return found, next_obs, {
        "unmasked_suppressed": unmasked_suppressed,
        "anchor_suppressed": anchor_suppressed_map,
        "pending_advance_events": pending_advance_events_map,
        "any_empty_recovered": any_empty_recovered,
        "any_suppressed_empty": any_suppressed_empty,
        "any_anchor_suppressed": any_anchor_suppressed,
        "any_vanished_depleted": any_vanished_depleted,
    }


def recoveries(previous, current, previous_at, now, *, provider=None, prev_obs_override=None):
    """Time is a reason to re-read. The new observation must also show headroom."""
    found, _, _ = analyze_snapshot_transition(
        previous, current, previous_at, now, provider=provider, prev_obs_override=prev_obs_override,
    )
    return found


def inferred_window_seconds(window):
    if not isinstance(window, dict):
        return 0
    minutes = window.get("minutes")
    if type(minutes) in (int, float) and 0 < minutes <= 5259600:
        return int(round(float(minutes) * 60))
    label = str(window.get("label") or "").strip().casefold()
    if label in ("weekly", "week", "周", "周限额"):
        return 604800
    if label in ("daily", "day", "日", "日限额"):
        return 86400
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(min(?:utes?)?|m|h(?:ours?)?|d(?:ays?)?|w(?:eeks?)?|小时|分钟|天|周)", label)
    if match and len(match[1]) <= 12:
        unit = match[2]
        factor = 60 if unit.startswith("m") or unit == "分钟" else (
            3600 if unit.startswith("h") or unit == "小时" else 86400 if unit.startswith("d") or unit == "天" else 604800
        )
        return int(round(float(match[1]) * factor))
    return 0


FLOATING_UNSTARTED_PROVIDERS = ("antigravity", "codex")


def is_floating_unstarted(provider, window, at, *, tolerance=15):
    """True when an Antigravity or Codex full window still carries its unstarted `now + duration` placeholder."""
    if (provider not in FLOATING_UNSTARTED_PROVIDERS or at is None
            or not isinstance(window, dict) or window.get("disabled")):
        return False
    if window.get("unit") != "fraction" or window.get("remaining") != 1:
        return False
    reset = window.get("reset")
    dur = inferred_window_seconds(window)
    return bool(type(reset) is int and dur > 0 and abs((reset - int(at)) - dur) <= tolerance)


def unstarted_deadlines(provider, windows, at):
    """Expected end of a newly started floating window (including an omitted placeholder on Antigravity)."""
    deadlines = {}
    if provider in FLOATING_UNSTARTED_PROVIDERS and at is not None:
        for key, w in (windows or {}).items():
            if is_floating_unstarted(provider, w, at):
                deadlines[key] = w["reset"]
            elif (provider == "antigravity" and isinstance(w, dict) and not w.get("disabled")
                  and w.get("unit") == "fraction" and w.get("remaining") == 1 and not w.get("reset")):
                duration = inferred_window_seconds(w)
                if duration:
                    deadlines[key] = at + duration
    return deadlines


def window_evidence(before, after, now, *, provider=None):
    result = {}
    for key in dict.fromkeys([*before, *after]):
        a, b = before.get(key, {}), after.get(key, {})
        old, new = a.get("reset") or None, b.get("reset") or None
        if is_floating_unstarted(provider, b, now):
            observation = "floating"
        elif not a or not b or new is None:
            observation = "unknown"
        elif new > now and not old:
            observation = "started"
        elif new > now and new > old + EVIDENCE_JITTER_SECONDS:
            observation = "advanced"
        elif old == new or (old is not None and abs(new - old) <= EVIDENCE_JITTER_SECONDS):
            observation = "unchanged"
        else:
            observation = "changed"
        result[key] = {"label": b.get("label") or a.get("label"), "before": old, "after": new,
                       "observation": observation}
    return result
