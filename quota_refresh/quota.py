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
        groups[name] = {"windows": windows, "blocked": blocked, "spend_blocked": spend_blocked,
                        "blocked_until": epoch(cap.get("resetsAt")) if spend_blocked else None,
                        "plan": pool.get("planType"),
                        "spend_limit": {"limit": cap.get("limit"), "reset": epoch(cap.get("resetsAt"))} if cap else None,
                        "model": pool.get("normalModelSlug")}
    summary = limits.get("rateLimitResetCredits") or {}
    cards = [{"id": c["id"], "granted": epoch(c.get("grantedAt")), "expires": epoch(c.get("expiresAt")),
              "status": c.get("status"), "type": c.get("resetType")}
             for c in (summary.get("credits") or []) if c.get("id")]
    return {"groups": groups, "reset_credit_group": fallback.get("limitId"), "allowed": ordinary_allowed,
            "identity": {"user": account.get("userId") or identity.get("email"),
                         "workspace": limits.get("accountId") or identity.get("workspaceName")},
            "email": identity.get("email"), "workspace_name": identity.get("workspaceName"),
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
SAME_WINDOW_RECOVERY_MIN_FRACTION = 0.10
ADVANCE_RECOVERY_MIN_DELTA = 0.05
MIN_BLIND_RESET_ADVANCE_SECONDS = 1800
WINDOW_OBS_TTL_SECONDS = 86400
KNOWN_WINDOWS_TTL_SECONDS = 86400
PENDING_ADVANCE_TTL_SECONDS = 7200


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
    prev_groups = (previous.get("groups") if isinstance(previous, dict) else None) or {}
    cur_groups = (current.get("groups") if isinstance(current, dict) else None) or {}
    raw_prev_obs = (previous.get("window_obs") if isinstance(previous, dict) else None) or {}
    prev_obs = _merge_window_obs(raw_prev_obs, prev_obs_override) if prev_obs_override else (raw_prev_obs if isinstance(raw_prev_obs, dict) else {})
    if previous_at is not None and now < previous_at:
        return found, next_obs, {
            "unmasked_suppressed": unmasked_suppressed,
            "any_empty_recovered": False,
            "any_suppressed_empty": False,
        }
    prev_plan = str(previous.get("plan") or "").strip().casefold() if isinstance(previous, dict) else ""
    cur_plan = str(current.get("plan") or "").strip().casefold() if isinstance(current, dict) else ""
    top_plan_changed = bool(prev_plan and cur_plan and prev_plan != cur_plan)

    staged = []
    any_empty_recovered = False
    any_suppressed_empty = False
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
                    if not isinstance(cw, dict) and has_since and (now - int(since)) > KNOWN_WINDOWS_TTL_SECONDS:
                        continue
                    next_known[k] = {
                        "minutes": meta.get("minutes"),
                        "label": meta.get("label"),
                        "since": int(since) if has_since else int(now),
                    }
            for k, ow in old_wins.items():
                cw = cur_wins.get(k)
                if isinstance(ow, dict) and (not isinstance(cw, dict) or cw.get("disabled")) and k not in next_known and len(next_known) < 16:
                    next_known[k] = {"minutes": ow.get("minutes"), "label": ow.get("label"), "since": int(now)}

        old_empty = {k for k, w in old_wins.items() if _is_zero_remaining(w)}
        cur_empty = {k for k, w in cur_wins.items() if _is_zero_remaining(w)}
        raw_reasons = (
            [key for key, window in cur_wins.items() if window_recovered(old_wins.get(key), window, previous_at, now)]
            if old else []
        )
        non_reenabled = [k for k in raw_reasons if not (old_wins.get(k) or {}).get("disabled")]
        non_reenabled_set = set(non_reenabled)

        # P2-02 (B): progressive recovery from a previously suppressed 0 -> tiny bounce (e.g. 0% -> 2.8% -> 65%).
        for k, info in prev_supp.items():
            if k in non_reenabled_set or not _obs_entry_alive(info, now):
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

        # P2-02 (A): confirm a near-expiry full-window reset advance once the next read shows a stable deadline.
        next_pending = {}
        for k, info in prev_pending.items():
            if not isinstance(info, dict):
                continue
            since = int(info.get("since") or 0)
            target_rst = info.get("new_reset") or None
            if not target_rst or now < since or now - since > PENDING_ADVANCE_TTL_SECONDS:
                continue
            cw = cur_wins.get(k)
            if not isinstance(cw, dict) or cw.get("disabled"):
                if now == since:
                    next_pending[k] = dict(info)
                continue
            cur_rst = cw.get("reset") or None
            cov_raw = cov_map.get(k)
            cov_vals = cov_raw if isinstance(cov_raw, (list, tuple, set)) else (() if cov_raw is None else (cov_raw,))
            if (any(isinstance(cv, (int, float)) and not isinstance(cv, bool)
                    and abs(int(cv) - int(target_rst)) <= RESET_JITTER_SECONDS for cv in cov_vals)
                    and cur_rst and abs(int(cur_rst) - int(target_rst)) <= RESET_JITTER_SECONDS
                    and not is_floating_unstarted(provider, cw, now)):
                # Already covered by a sent/uncertain wake on this same pool (including same-second/crashed after_wake).
                continue
            if now == since:
                next_pending[k] = dict(info)
                continue
            if is_floating_unstarted(provider, cw, now):
                continue
            cur_rem = cw.get("remaining")
            if cur_rst and abs(cur_rst - target_rst) <= RESET_JITTER_SECONDS and cur_rem is not None and cur_rem >= 0.95:
                if k not in non_reenabled_set:
                    non_reenabled.append(k)
                    non_reenabled_set.add(k)
                if k not in raw_reasons:
                    raw_reasons.append(k)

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
                min_jump = max(MIN_BLIND_RESET_ADVANCE_SECONDS, int(dur * 0.5))
                if (o_rst and n_rst and 0 < o_rst - now <= RESET_JITTER_SECONDS
                        and n_rst - o_rst >= min_jump
                        and left is not None and right is not None and right > left and right >= 0.99):
                    next_pending[k] = {"old_reset": o_rst, "new_reset": n_rst, "since": int(now)}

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
                        "since": int(now),
                    }
            for k, info in prev_supp.items():
                if k in next_supp or k in non_reenabled_set or k in cur_empty or not _obs_entry_alive(info, now):
                    continue
                cw = cur_wins.get(k)
                if (isinstance(cw, dict) and not cw.get("disabled") and cw.get("unit") == "fraction"
                        and 1e-6 < (cw.get("remaining") or 0) < SAME_WINDOW_RECOVERY_MIN_FRACTION):
                    next_supp[k] = {
                        "reset": info.get("reset") or cw.get("reset") or None,
                        "since": int(info.get("since") or now),
                    }
                elif not isinstance(cw, dict) or cw.get("disabled"):
                    next_supp[k] = {
                        "reset": info.get("reset") or None,
                        "since": int(info.get("since") or now),
                    }

        # P1-01: track sibling-masked disabled buckets across staggered polls.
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
                    "since": int(existing.get("since") or now),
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
                    "since": int(now),
                    "cause": causes,
                }

        # Suppress disabled->enabled signals produced by sibling masking (sync or staggered, either order).
        reasons = []
        suppressed_keys = set()
        for key in raw_reasons:
            prev_w = old_wins.get(key) or {}
            if prev_w.get("disabled"):
                other_old_empty = old_empty - {key}
                sync_sibling_unrecovered = bool(other_old_empty) and not (other_old_empty & non_reenabled_set)
                cur_sibling_empty = bool((cur_empty | set(next_supp)) - {key})
                m_info = prev_masked.get(key) if isinstance(prev_masked.get(key), dict) else None
                causes = {c for c in (m_info.get("cause") or ()) if isinstance(c, str)} if m_info else set()
                cause_still_suppressed = bool(causes & (cur_empty | set(next_supp)))
                cause_recovered_earlier = bool(m_info and m_info.get("cause_recovered") and not (causes & non_reenabled_set))
                prior_unmask_suppressed = _obs_entry_alive(prev_supp_unmask.get(key), now)
                masked_unrecovered = sync_sibling_unrecovered or cur_sibling_empty or prior_unmask_suppressed or (
                    bool(causes) and not (causes & non_reenabled_set) and (cause_still_suppressed or cause_recovered_earlier)
                )
                if masked_unrecovered:
                    cur_w = cur_wins.get(key) or {}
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
                    own_crossed = ref_rst is not None and now >= ref_rst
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
        if suppressed_keys:
            unmasked_suppressed[name] = sorted(suppressed_keys)

        # Carry suppressed unmask records while the window remains enabled and unrecovered so a
        # baseline rollback across an interleaved manual_check (P2-2) cannot release the stale flip.
        next_supp_unmask = {}
        for k in suppressed_keys:
            cw = cur_wins.get(k) if isinstance(cur_wins.get(k), dict) else {}
            m_info = prev_masked.get(k) if isinstance(prev_masked.get(k), dict) else {}
            next_supp_unmask[k] = {
                "reset": cw.get("reset") or m_info.get("reset") or None,
                "since": int(now),
            }
        for k, info in prev_supp_unmask.items():
            if k in next_supp_unmask or k in non_reenabled_set or not _obs_entry_alive(info, now):
                continue
            cw = cur_wins.get(k)
            if isinstance(cw, dict) and not cw.get("disabled"):
                next_supp_unmask[k] = {
                    "reset": info.get("reset") or cw.get("reset") or None,
                    "since": int(info.get("since") or now),
                }

        # P1-03 (B): track continuous unstarted missing-reset episodes for non-floating windows,
        # starting immediately on the recovery poll so the initial wake stays within episode budget.
        next_unstarted = {}
        reasons_set = set(reasons)
        for k, cw in cur_wins.items():
            if (isinstance(cw, dict) and not cw.get("disabled")
                    and cw.get("unit") == "fraction" and cw.get("remaining") == 1
                    and not (cw.get("reset") or None)):
                prev_ep = prev_unstarted.get(k) if isinstance(prev_unstarted.get(k), dict) else None
                start_ts = int(now) if k in reasons_set else (
                    int(prev_ep["start"]) if (prev_ep and prev_ep.get("start") is not None) else int(now)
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
        if g_entry:
            next_obs[name] = g_entry

        if not old:
            continue
        suppressed_empty = set(next_supp)
        if (old_empty | set(prev_supp)) & reasons_set:
            any_empty_recovered = True
        if suppressed_empty:
            any_suppressed_empty = True
        staged.append((name, old, group, reasons, old_empty | set(prev_supp), suppressed_empty))

    global_unblocked = isinstance(previous, dict) and previous.get("allowed") is False and current.get("allowed") is True
    for name, old, group, reasons, empty_keys, suppressed_empty in staged:
        pool_unblocked = bool(old.get("blocked") and not group.get("blocked"))
        if global_unblocked or pool_unblocked:
            spend_cleared = bool(old.get("spend_blocked")) and not bool(group.get("spend_blocked"))
            if (
                spend_cleared
                or (pool_unblocked and not (empty_keys & set(reasons)) and not suppressed_empty)
                or (global_unblocked and not any_empty_recovered and not any_suppressed_empty)
            ):
                reasons.append("permission")
        if reasons:
            found[name] = reasons
    return found, next_obs, {
        "unmasked_suppressed": unmasked_suppressed,
        "any_empty_recovered": any_empty_recovered,
        "any_suppressed_empty": any_suppressed_empty,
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


def is_floating_unstarted(provider, window, at, *, tolerance=15):
    """True when an Antigravity full window still carries its unstarted `now + duration` placeholder."""
    if provider != "antigravity" or not isinstance(window, dict) or window.get("disabled"):
        return False
    if window.get("unit") != "fraction" or window.get("remaining") != 1:
        return False
    reset = window.get("reset")
    dur = inferred_window_seconds(window)
    return bool(type(reset) is int and dur > 0 and abs((reset - int(at)) - dur) <= tolerance)


def unstarted_deadlines(provider, windows, at):
    """Expected end of a newly started Antigravity window, including an omitted placeholder."""
    deadlines = {}
    if provider == "antigravity":
        for key, w in windows.items():
            if is_floating_unstarted(provider, w, at):
                deadlines[key] = w["reset"]
            elif not w.get("disabled") and w.get("unit") == "fraction" and w.get("remaining") == 1 and not w.get("reset"):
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
        elif new > now and new > old:
            observation = "advanced"
        elif old == new:
            observation = "unchanged"
        else:
            observation = "changed"
        result[key] = {"label": b.get("label") or a.get("label"), "before": old, "after": new,
                       "observation": observation}
    return result
