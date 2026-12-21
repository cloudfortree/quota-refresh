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
    notify_wakeup,
    now,
    one,
    recent_fingerprint_comparisons,
    reconcile_account_identity_key,
    record_probe_result,
    snapshot_summary_fields,
    strip_superseded_models,
    transition_account_generation,
    update_pool_probe_state,
)
from .errors import DEFAULT_MAX_RETRY_FAILURES, STOPPED_DUE_AT, redact_obj, redact_secrets
from .login import Busy, exclusive
from .probe import detect_unexpected_reset, is_card_redemption_reset, on_snapshot_recorded
from .profiles import RUNNER, Profile, format_account_display, is_pending_account_id
from .providers import PROVIDERS, detect_binary_version
from .quota import (
    AccountUnavailable, AmbiguousSend, IdentityChanged, LoginRequired, ProviderError, RESET_JITTER_SECONDS,
    analyze_snapshot_transition, codex_group_key as _codex_group_key, inferred_window_seconds,
    is_floating_unstarted, number, recoveries, unstarted_deadlines, usable, verified_identity, window_evidence,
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
        self._covered_pending = None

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
        pinned = self.a["identity"] or {}
        who = verified_identity(self.a["provider"], snap, pinned)
        self.last_read_identity = who
        self.last_read_email = snap.get("email") or ""
        attach_prices(self.a["provider"], snap, self.book)
        self.targets = target_groups(self.a["provider"], self.a["targets"], snap["groups"])
        with self.db.transaction():
            previous = one(self.db, "SELECT * FROM snapshots WHERE id=%s", (self.a["last_snapshot"],))
            old_sid = previous["id"] if previous else None
            old_had_models = bool(previous and isinstance(previous.get("data"), dict) and "models" in previous["data"])
            if self.gen != self.a["generation"]:
                previous = None
            prev_snap = previous["data"] if previous else None
            prev_at = previous["at"] if previous else None
            if (self.a["provider"] == "antigravity" and prev_snap is not None
                    and snap.get("plan_from_cache") and callable(getattr(self.client, "refresh_plan", None))):
                prelim = detect_unexpected_reset("antigravity", prev_snap, snap, prev_at, at)
                if prelim and prelim["kind"] == "unexpected_reset":
                    self.client.refresh_plan(snap)
            if self.a["provider"] == "antigravity" and self.a["wake"]:
                self.floating_episodes = self._floating_episodes(prev_snap or {}, snap, at)
                if self.floating_episodes:
                    snap["floating_episodes"] = self.floating_episodes
                if prev_snap:
                    until = self._replica_watch_deadline(prev_snap, snap, prev_at, at)
                    if until > at:
                        snap["replica_watch_until"] = until
            prev_obs_map = (prev_snap or {}).get("window_obs")
            covered_pending = _merge_covered_pending(mem_covered, self._load_covered_pending((prev_obs_map,)))
            prev_changes, next_obs, obs_meta = analyze_snapshot_transition(
                prev_snap or {}, snap, prev_at if prev_at is not None else at, at,
                provider=self.a["provider"], covered_pending=covered_pending,
            )
            self._unmasked_suppressed = dict(obs_meta.get("unmasked_suppressed") or {})
            if next_obs:
                snap["window_obs"] = next_obs
            # Prepare the wave before taking a row lock or publishing the new scalars.
            # Two simultaneous recoveries can both clear min_reset_at on the new pool.
            skip_probe = read_only and (
                not self.a.get("enabled")
                or self.a.get("status") in ("unavailable", "needs_login", "identity_mismatch")
            )
            self.probe_due = None if skip_probe else on_snapshot_recorded(
                self.db, dict(self.a, generation=self.gen, identity=who), prev_snap, snap, prev_at, at
            )
            self.split_brain = bool(snap.get("replica_watch_until", 0) > at)
            sid = one(self.db, """INSERT INTO snapshots(account,generation,at,reason,data)
                      VALUES(%s,%s,%s,%s,%s) RETURNING id""",
                      (self.name, self.gen, at, reason, Jsonb(snap)))["id"]
            if self.a["generation"] != self.gen:
                transition_account_generation(
                    self.db, self.name, self.a["provider"], self.a["generation"], self.gen, pinned=pinned, who=who,
                )
            plan_tag, prio, min_reset = snapshot_summary_fields(
                self.a["provider"], snap, at, targets=self.a["targets"], wake=self.a["wake"], redeem=self.a["redeem"]
            )
            orig_status = self.a.get("status")
            keep_halted = read_only and orig_status in ("unavailable", "needs_login", "identity_mismatch")
            if keep_halted:
                self.db.execute(
                    """UPDATE accounts SET status=%s,generation=%s,identity=%s,plan_tag=%s,probe_priority=NULL,
                       min_reset_at=%s,last_snapshot=%s,last_seen=%s WHERE name=%s""",
                    (orig_status, self.gen, Jsonb(who), plan_tag, min_reset, sid, at, self.name),
                )
            else:
                self.db.execute("""UPDATE accounts SET generation=%s,identity=%s,plan_tag=%s,probe_priority=%s,min_reset_at=%s,
                                last_snapshot=%s,last_seen=%s,status='ready',error=NULL,failures=0 WHERE name=%s""",
                                (self.gen, Jsonb(who), plan_tag, prio, min_reset, sid, at, self.name))
            if old_sid is not None and old_sid != sid and old_had_models:
                strip_superseded_models(self.db, old_sid)
            self.a.update(
                generation=self.gen, identity=who, plan_tag=plan_tag,
                probe_priority=None if keep_halted else prio,
                min_reset_at=min_reset, last_snapshot=sid, last_seen=at,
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
                if baseline and self.a["wake"]:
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
                            ent = dict(po)
                            for sec in ("suppressed_empty", "suppressed_unmask"):
                                ps = po.get(sec) if isinstance(po.get(sec), dict) else {}
                                ns = no.get(sec) if isinstance(no.get(sec), dict) else {}
                                if ps or ns:
                                    ent[sec] = {**ps, **ns}
                            if ent:
                                base_override[gname] = ent
                        base_changes, _, base_meta = analyze_snapshot_transition(
                            baseline["data"], snap, baseline["at"], at,
                            provider=self.a["provider"],
                            prev_obs_override=base_override or prev_obs_map,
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
                    for group, signals in changes.items():
                        if group in self.targets:
                            base_wins = ((baseline["data"].get("groups") or {}).get(group) or {}).get("windows") or {}
                            prev_wins = (((prev_snap or {}).get("groups") or {}).get(group) or {}).get("windows") or {}
                            old_windows = {**prev_wins, **base_wins}
                            for wk in base_wins.keys() & prev_wins.keys():
                                b_rst = (base_wins[wk] or {}).get("reset") or 0
                                p_rst = (prev_wins[wk] or {}).get("reset") or 0
                                if b_rst and p_rst and b_rst <= at and p_rst <= at and p_rst > b_rst + RESET_JITTER_SECONDS:
                                    old_windows[wk] = prev_wins[wk]
                            cur_windows = (snap["groups"].get(group) or {}).get("windows") or {}
                            g_obs = (snap.get("window_obs") or {}).get(group) or {}
                            known_wins = g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}
                            fb_wins = {**known_wins, **old_windows}
                            fresh = self.new_signals(group, signals, old_windows, at)
                            fresh = [k for k in fresh if k not in settled.get(group, ())]
                            fresh = wake_signals(
                                self.a.get("window_modes"), group, cur_windows, fresh, fallback_windows=fb_wins,
                            )
                            if fresh:
                                required = sorted(
                                    {k for k, w in old_windows.items() if not w["disabled"]}
                                    | {k for k, w in cur_windows.items() if not w["disabled"]}
                                )
                                self.queue_wake(group, fresh, required, sid, at, windows=cur_windows, known_windows=known_wins)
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
                    self.queue_unstarted_windows(snap, sid, at, is_initial=baseline is None)
                if self.a["provider"] == "claude":
                    self.queue_claude_grants(snap, at)
                else:
                    self.queue_cards(snap, at, sid=sid)
            if self.a["provider"] != "claude":
                self.verify_redemptions(snap, sid, at)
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

    def _floating_episodes(self, previous, current, at):
        episodes = {}
        for group in self.targets:
            old = previous.get("floating_episodes", {}).get(group, {})
            clear_since = old.get("clear_since")
            windows = current["groups"].get(group, {}).get("windows", {})
            if unstarted_deadlines("antigravity", windows, at):
                ongoing = clear_since is None or at - clear_since < 1800
                episodes[group] = dict(old) if old and ongoing else {"start": at}
                episodes[group].pop("clear_since", None)
            elif old and (clear_since is None or at - clear_since < 1800):
                episodes[group] = dict(old, clear_since=at if clear_since is None else clear_since)
        return episodes

    def _replica_watch_deadline(self, previous, snap, prev_at, at):
        until = previous.get("replica_watch_until", 0)
        for group in self.targets:
            old = (previous["groups"].get(group) or {}).get("windows", {})
            for key, win in (snap["groups"].get(group) or {}).get("windows", {}).items():
                before = old.get(key) or {}
                new_reset = win.get("reset") or 0
                old_reset = before.get("reset") or 0
                if win["disabled"] or before.get("disabled") or min(new_reset, old_reset) <= at:
                    continue
                regressed = new_reset + 300 < old_reset
                beyond_placeholder = (is_floating_unstarted("antigravity", before, prev_at)
                                      and new_reset > at + inferred_window_seconds(before) + 300)
                if regressed or beyond_placeholder:
                    episode = self.floating_episodes.get(group)
                    fast = _account_fast_poll(self.a)
                    deadline = episode["start"] + REPLICA_SYNC_WINDOW_SECONDS if episode else at + fast
                    until = max(until, deadline)
                    break
        return until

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

    def queue_unstarted_windows(self, snap, sid, at, *, is_initial=False):
        """Automatically kick off unstarted full quota windows on newly onboarded, idle, or floating-reset accounts."""
        cooldown_cutoff = at - max(300, int(self.a["poll_seconds"]))
        provider = self.a["provider"]
        unmasked_map = getattr(self, "_unmasked_suppressed", None) or {}
        for group in self.targets:
            cur_windows = (snap["groups"].get(group) or {}).get("windows") or {}
            g_obs = (snap.get("window_obs") or {}).get(group) or {}
            known_wins = g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}
            suppressed_siblings = set(g_obs.get("suppressed_empty") or ())
            unmasked_suppressed = set(unmasked_map.get(group) or ())
            idle_keys = sorted(
                k for k, w in cur_windows.items()
                if not w["disabled"]
                and w.get("unit") == "fraction"
                and w.get("remaining") == 1
                and k not in unmasked_suppressed
                and not (suppressed_siblings - {k})
                and (
                    not w.get("reset")
                    or is_floating_unstarted(provider, w, at)
                    or (is_initial and w.get("minutes") and abs((w["reset"] - at) - int(w["minutes"]) * 60) <= 10)
                )
            )
            idle_keys = wake_signals(
                self.a.get("window_modes"), group, cur_windows, idle_keys, fallback_windows=known_wins,
            )
            if not idle_keys:
                continue
            required = sorted(k for k, w in cur_windows.items() if not w["disabled"])
            if not usable(snap, group, required):
                continue
            if unstarted_deadlines(provider, cur_windows, at):
                self.queue_wake(group, idle_keys, required, sid, at, windows=cur_windows, known_windows=known_wins)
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
                self.queue_wake(group, idle_keys, required, sid, at, windows=cur_windows, known_windows=known_wins)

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

    def queue_wake(self, group, signals, required, sid, at, *, windows=None, known_windows=None):
        recent = one(self.db, """SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='wake'
                     AND target=%s AND state IN ('pending','dispatching','observe') ORDER BY id DESC LIMIT 1""",
                     (self.name, self.gen, group))
        if recent and recent["state"] != "pending":
            before = recent["context"].get("before", {})
            deadlines = [before.get(key, {}).get("reset") for key in signals]
            next_window = any(t and recent["attempted_at"] < t <= at for t in deadlines)
            if "redeemed" not in signals and not next_window:
                return
            recent = None
        context = dict(recent["context"]) if recent else {}
        context["signals"] = sorted(set(signals) | set(context.get("signals", ())))
        context["required"] = sorted(set(required) | set(context.get("required", ())))
        if known_windows:
            merged_kw = {**(context.get("known_windows") or {}), **known_windows}
            if merged_kw:
                context["known_windows"] = merged_kw
        floating = unstarted_deadlines(self.a["provider"], windows or {}, at)
        due = at
        episode = self.floating_episodes.get(group)
        if not recent and windows is not None and (floating or episode):
            # Both recovery and idle-window discovery share one budget. Re-reading old/new
            # replicas must not bypass it. Spread later attempts over the rollout interval.
            history = self.db.execute("""SELECT outcome,attempted_at FROM actions
                     WHERE account=%s AND generation=%s AND kind='wake' AND target=%s
                       AND context ? 'floating_windows' AND attempted_at >= %s
                     ORDER BY attempted_at DESC,id DESC LIMIT 3""", (self.name, self.gen, group, episode["start"] if episode else at - 1800)).fetchall()
            if (history and not floating) or len(history) == 3 or any(r["outcome"] != "unstarted_retry" for r in history):
                return
            if history:
                if len(history) == 2:
                    due = max(at, history[-1]["attempted_at"] + REPLICA_SYNC_WINDOW_SECONDS)
                context["retry_after"] = due
            if floating:
                context["floating_windows"] = floating
                context["floating_attempt"] = len(history) + 1
        if recent:
            due = max(at, context.get("retry_after", 0))
            self.db.execute("UPDATE actions SET context=%s,due_at=%s WHERE id=%s", (Jsonb(context), due, recent["id"]))
            return
        self.db.execute("""INSERT INTO actions(account,generation,kind,target,event_key,request_id,state,
                        due_at,created_at,context) VALUES(%s,%s,'wake',%s,%s,%s,'pending',%s,%s,%s)
                        ON CONFLICT DO NOTHING""",
                        (self.name, self.gen, group, f"{sid}:{group}", uuid.uuid4(), due, at, Jsonb(context)))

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
        provider = self.a["provider"]
        rows = self.db.execute("""SELECT * FROM actions WHERE account=%s AND generation=%s AND kind='wake'
                               AND state IN ('dispatching','observe')""", (self.name, self.gen)).fetchall()
        for row in rows:
            before = row["context"].get("before", {})
            after = snap["groups"].get(row["target"], {}).get("windows", {})
            evidence = window_evidence(before, after, at, provider=provider)
            outcome = row["outcome"] or "uncertain"
            attempted = row["attempted_at"] or row["created_at"]
            before_at = row["context"].get("before_at", attempted)
            idle_before = unstarted_deadlines(provider, before, before_at)
            signals = set(row["context"].get("signals") or ())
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
                     or (before.get(k, {}).get("reset") or 0) <= attempted)
            ]
            floating_pairs = [
                k for k in needs_advance
                if k in idle_before and is_floating_unstarted(provider, after.get(k), at)
            ]

            def _window_settled(key):
                if key in floating_pairs:
                    return False
                if key in idle_before:
                    reset = after.get(key, {}).get("reset") or 0
                    start = reset - inferred_window_seconds(before[key])
                    if reset > at and attempted - 30 <= start <= at + 15:
                        return True
                    evidence[key]["observation"] = "other_replica" if reset else "unknown"
                    return False
                obs = evidence.get(key, {}).get("observation")
                if obs in ("advanced", "started"):
                    return True
                # Sub-second wakes after a reset or card redemption can lock the new
                # deadline within the same Unix second captured in `before`.
                return (
                    obs == "unchanged"
                    and outcome == "sent"
                    and (before.get(key, {}).get("reset") or 0) > attempted + 60
                    and (after.get(key, {}).get("reset") or 0) > at
                )

            # A newly locked, rounded-to-full timer and a placeholder coincide in the
            # first seconds. Require an actual moving deadline before permitting a resend.
            floating_missed = outcome == "sent" and at > attempted + 30 and any(
                after[k]["reset"] > idle_before[k] + 3 for k in floating_pairs
            )
            timers_settled = expected_present and bool(active_after) and all(
                (w.get("reset") or 0) > at for w in active_after.values()
            ) and all(_window_settled(k) for k in needs_advance)
            timed_out = at >= attempted + 90
            # A read from the old shard is inconclusive. A future floating sample can
            # retry an acknowledged send within the same budget; ambiguous sends cannot.
            if floating_missed or (timed_out and not timers_settled and outcome == "sent"
                                   and row["context"].get("floating_windows")):
                outcome = "unstarted_limit" if row["context"].get("floating_attempt") == 3 else "unstarted_retry"
            if timers_settled:
                settled.setdefault(row["target"], set()).update(needs_advance, signals)
            if outcome in ("sent", "uncertain") and isinstance(row["context"].get("covered_pending"), dict):
                for pk, ptgt in row["context"]["covered_pending"].items():
                    if not isinstance(pk, str) or isinstance(ptgt, bool) or not isinstance(ptgt, (int, float)):
                        continue
                    aw = after.get(pk) or {}
                    a_rst = aw.get("reset") or 0
                    if (a_rst and abs(int(a_rst) - int(ptgt)) <= RESET_JITTER_SECONDS
                            and not is_floating_unstarted(provider, aw, at)):
                        settled.setdefault(row["target"], set()).add(pk)
            definite_failure = outcome in ("failed", "invalid_model")
            finished = definite_failure or floating_missed or timed_out or timers_settled
            state = "done" if finished else "observe"
            next_obs = at + 15 if floating_pairs and not finished else min(at + 20, attempted + 90)
            self.db.execute("""UPDATE actions SET state=%s,outcome=%s,evidence=%s,due_at=%s WHERE id=%s""",
                            (state, outcome, Jsonb(redact_obj(evidence)), min(next_obs, attempted + 90), row["id"]))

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
                self.db.execute("UPDATE actions SET state='closed',outcome='target_removed' WHERE id=%s", (row["id"],))
                continue
            context = row["context"]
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
                    self.db.execute("UPDATE actions SET state='closed',outcome='mode_filtered' WHERE id=%s", (row["id"],))
                    continue
                if allowed_sigs != sigs:
                    context = dict(context, signals=allowed_sigs)
            if context.get("retry_after", 0) > at:
                continue
            if "retry_after" in context:
                windows = self.snap["groups"].get(group, {}).get("windows", {})
                baseline = context["floating_windows"]
                idle = unstarted_deadlines(self.a["provider"], windows, self.a["last_seen"])
                if not baseline.keys() & idle.keys():
                    # Wait through an old-shard read. A fixed new deadline or a timed-out
                    # candidate needs no further dispatch.
                    old_shard = any(abs((windows.get(k, {}).get("reset") or 0) - reset) > 300
                                    for k, reset in baseline.items())
                    if old_shard and at < row["created_at"] + 1800:
                        fast = _account_fast_poll(self.a)
                        self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (at + fast, row["id"]))
                    else:
                        self.db.execute("UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s",
                                        ("closed", "retry_closed", at, row["id"]))
                    continue
            if not usable(self.snap, group, context["required"]):
                grp = self.snap["groups"].get(group, {})
                hints = [at + self.a["poll_seconds"]]
                if grp.get("blocked_until") and grp["blocked_until"] > at:
                    hints.append(grp["blocked_until"])
                for w in grp.get("windows", {}).values():
                    if not w.get("disabled") and (w.get("remaining") or 0) <= 0 and w.get("reset") and w["reset"] > at:
                        hints.append(w["reset"])
                self.db.execute("UPDATE actions SET due_at=%s WHERE id=%s", (min(hints), row["id"]))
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
                self.db.execute("UPDATE actions SET due_at=%s,outcome='waiting_model' WHERE id=%s",
                                (at + self.a["poll_seconds"], row["id"]))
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
            context.update(selection, prompt=stored_prompt, before_at=self.a["last_seen"], before=self.snap["groups"][group]["windows"])
            if use_probe:
                context["probe_template"] = pcfg["template"]
            floating = unstarted_deadlines(self.a["provider"], context["before"], context["before_at"])
            if floating:
                context["floating_windows"] = floating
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
        for gname, group in self.snap["groups"].items():
            track_wake = self.a["wake"] and gname in self.targets
            track_smart = (bool(plan) and self.snap.get("card_count") != 0 and gname == card_group
                           and not group.get("spend_blocked"))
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
            # any already-scheduled (or expiring) pending redemption and concurrent due_at tightening.
            floor_delay = min(max(1, int(self.a["poll_seconds"])), 60)
            next_due = max(at + floor_delay, min(deadlines))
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
    if isinstance(exc, AccountUnavailable):
        status = "unavailable"
        retry_at = STOPPED_DUE_AT
        db.execute(
            """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'account_unavailable')
               WHERE account=%s AND state IN ('pending','dispatching','observe','verify')""",
            (account["name"],),
        )
    elif isinstance(exc, (LoginRequired, IdentityChanged)):
        status = "needs_login" if isinstance(exc, LoginRequired) else "identity_mismatch"
        retry_at = STOPPED_DUE_AT
        db.execute(
            """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'auth_required')
               WHERE account=%s AND kind='wake' AND state='pending'""",
            (account["name"],),
        )
    elif limit > 0 and prev_failures + 1 >= limit:
        status = "unavailable"
        retry_at = STOPPED_DUE_AT
        if "[circuit_breaker]" not in msg:
            msg = f"{msg} [circuit_breaker]"
        db.execute(
            """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'account_unavailable')
               WHERE account=%s AND state IN ('pending','dispatching','observe','verify')""",
            (account["name"],),
        )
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
                    ctx = {
                        **(existing_pending["context"] if existing_pending else {}),
                        **selection,
                        "signals": merged_signals,
                        "required": merged_required,
                        "prompt": wake_prompt,
                        "before": before_win,
                        "before_at": cycle.a["last_seen"],
                    }
                    floating = unstarted_deadlines(a["provider"], before_win, ctx["before_at"])
                    if floating:
                        ctx["floating_windows"] = floating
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
                    wake_ctx = {
                        **old_ctx,
                        **selection,
                        "signals": merged_signals,
                        "required": merged_required,
                        "prompt": f"[probe:{tid}]",
                        "probe_template": tid,
                        "before": before_win,
                        "before_at": cycle.a["last_seen"],
                    }
                    floating = unstarted_deadlines(a["provider"], before_win, wake_ctx["before_at"])
                    if floating:
                        wake_ctx["floating_windows"] = floating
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
