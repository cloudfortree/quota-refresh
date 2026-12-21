"""Map native quota groups to the cheapest eligible synchronous wake request."""
import re
from decimal import Decimal, InvalidOperation

from .pricing import EFFORTS, SLUG_EFFORTS, model_family


WAKE_PROMPT = "Output OK only"
WAKE_PROMPT_PRESETS = ("Output OK only", "Reply OK only", "Reply 1")
HARD_UNAVAILABLE = {"retired", "removed", "shutdown", "disabled", "decommissioned"}
SOFT_UNAVAILABLE = {"retiring", "deprecated", "sunset", "legacy"}
UNAVAILABLE = HARD_UNAVAILABLE | SOFT_UNAVAILABLE
CAUTION_FLAGS = {"preview", "experimental", "beta", "alpha", "restricted", "limited availability", "early access"}
TIER_PRICE = {"default":"standard","standard":"standard","fast":"fast","priority":"fast",
              "flex":"flex","ultrafast":"ultrafast"}
SYNC_TIERS = ("standard", "flex", "fast", "ultrafast")


# Windows of at least one day count as the "weekly" class; shorter ones are session (5h-style) windows.
LONG_WINDOW_MINUTES = 1440
REFRESH_MODES = ("all", "weekly", "short")
DEFAULT_MODE_KEY = "*"
_UNIT_FACTORS = (("min", 1), ("m", 1), ("分钟", 1), ("h", 60), ("小时", 60), ("d", 1440), ("天", 1440), ("w", 10080), ("周", 10080))


def window_minutes(window):
    """Best-effort window length in minutes (None when unknown)."""
    minutes = (window or {}).get("minutes")
    if type(minutes) in (int, float) and 0 < minutes < float("inf"):
        return float(minutes)
    label = str((window or {}).get("label") or "").strip().casefold()
    if label in ("weekly", "week", "周", "周限额", "周额度"):
        return 10080.0
    if label in ("daily", "day", "日", "日限额"):
        return 1440.0
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([a-z\u4e00-\u9fff]+)", label)
    if match:
        unit = match[2]
        for prefix, factor in sorted(_UNIT_FACTORS, key=lambda x: -len(x[0])):
            if unit.startswith(prefix):
                return float(match[1]) * factor
    return None


def window_class(window):
    minutes = window_minutes(window)
    if minutes is None:
        return None
    return "long" if minutes >= LONG_WINDOW_MINUTES else "short"


def structural_windows(snap, group, *, fallback=None):
    """Merge temporarily absent/disabled known_windows metadata with a pool's live windows."""
    live = (((snap or {}).get("groups") or {}).get(group) or {}).get("windows")
    g_obs = ((snap or {}).get("window_obs") or {}).get(group)
    known = g_obs.get("known_windows") if isinstance(g_obs, dict) and isinstance(g_obs.get("known_windows"), dict) else {}
    merged = {}
    for src in (known, fallback or {}):
        if isinstance(src, dict):
            for k, v in src.items():
                if isinstance(v, dict):
                    merged[k] = v
    if isinstance(live, dict):
        for k, v in live.items():
            if isinstance(v, dict):
                merged[k] = v
    return merged


def structural_groups(snap):
    """Return a shallow groups mapping whose windows include persisted known_windows metadata."""
    raw = (snap or {}).get("groups")
    if not isinstance(raw, dict):
        return {}
    obs = (snap or {}).get("window_obs")
    if not isinstance(obs, dict) or not obs:
        return raw
    out = {}
    for gname, detail in raw.items():
        if not isinstance(detail, dict):
            out[gname] = detail
            continue
        g_obs = obs.get(gname)
        known = g_obs.get("known_windows") if isinstance(g_obs, dict) and isinstance(g_obs.get("known_windows"), dict) else None
        out[gname] = {**detail, "windows": structural_windows(snap, gname)} if known else detail
    return out


def pool_kind(windows, *, include_disabled=False):
    """Classify a quota pool: 'both' (5h + weekly), 'long' (weekly only), 'short' (session only) or 'other'."""
    classes = {
        window_class(w) for w in (windows or {}).values()
        if isinstance(w, dict) and (include_disabled or not w.get("disabled"))
    }
    classes.discard(None)
    if {"short", "long"} <= classes:
        return "both"
    if classes == {"long"}:
        return "long"
    if classes == {"short"}:
        return "short"
    return "other"


def refresh_mode(modes, group):
    """Per-pool mode; the "*" key is the account-wide default for pools without their own entry."""
    if not isinstance(modes, dict):
        return "all"
    value = modes.get(group, modes.get(DEFAULT_MODE_KEY))
    return value if value in REFRESH_MODES else "all"


def clean_modes(modes):
    """Keep only valid entries; drop per-pool entries equal to the account default."""
    if not isinstance(modes, dict):
        return None
    default = modes.get(DEFAULT_MODE_KEY) if modes.get(DEFAULT_MODE_KEY) in REFRESH_MODES else "all"
    out = {DEFAULT_MODE_KEY: default} if default != "all" else {}
    for key, value in modes.items():
        if key == DEFAULT_MODE_KEY or not isinstance(key, str) or not 0 < len(key) <= 220 or value not in REFRESH_MODES:
            continue
        if value != default:
            out[key] = value
    return out or None


def wake_signals(modes, group, windows, signals, *, fallback_windows=None):
    """Drop recoveries of the window class a dual pool does not renew ("weekly" or "short" only).

    Pools without both window classes ignore the setting, so a stale mode can never silence a pool.
    Temporarily disabled or missing windows still count toward structural pool kind so sibling
    masking cannot silently downgrade a dual pool to a single-window pool.
    """
    mode = refresh_mode(modes, group)
    struct_wins = {**(fallback_windows or {}), **(windows or {})}
    if mode == "all" or pool_kind(struct_wins, include_disabled=True) != "both":
        return list(signals)
    skip = "short" if mode == "weekly" else "long"
    has_skipped_win = any(k in struct_wins and window_class(struct_wins[k]) == skip for k in signals)
    has_kept_win = any(k in struct_wins and window_class(struct_wins[k]) != skip for k in signals)
    out = []
    for k in signals:
        if k in struct_wins and window_class(struct_wins[k]) == skip:
            continue
        if k == "permission" and has_skipped_win and not has_kept_win:
            continue
        out.append(k)
    return out


MODE_CLASSES = {"all": {"short", "long"}, "weekly": {"long"}, "short": {"short"}}


def pool_classes(provider, targets, modes, groups, group):
    """Window classes that currently renew for one pool (empty when the pool is switched off)."""
    if group not in target_groups(provider, targets, groups):
        return set()
    kind = pool_kind(((groups or {}).get(group) or {}).get("windows"), include_disabled=True)
    if kind == "both":
        return set(MODE_CLASSES[refresh_mode(modes, group)])
    return {kind} if kind in ("short", "long") else {"other"}


def normalize_targets(provider, targets, groups):
    """Collapse an explicit binding equal to the automatic default (all default pools, auto models) to None."""
    if targets is None:
        return None
    default = target_groups(provider, None, groups)
    if set(targets) == set(default) and not any(targets.values()):
        return None
    return targets


def set_pool(provider, targets, modes, groups, group, *, on=None, mode=None, model=None):
    """Return (targets, modes) after switching one pool and/or changing its mode or pinned model."""
    current = dict(target_groups(provider, targets, groups))
    new_modes = dict(modes or {})
    if on is True or (on is None and (mode is not None or model is not None)):
        current.setdefault(group, "")
    elif on is False:
        current.pop(group, None)
    if model is not None and group in current:
        current[group] = model
    if mode is not None:
        new_modes[group] = mode
    return normalize_targets(provider, current, groups), clean_modes(new_modes)


def set_window_class(provider, targets, modes, groups, cls, on):
    """Switch renewal of one window class ("short" = 5h-style, "long" = weekly) across every pool."""
    current = dict(target_groups(provider, targets, groups))
    new_modes = dict(modes or {})
    for group, detail in (groups or {}).items():
        kind = pool_kind((detail or {}).get("windows"), include_disabled=True)
        if kind not in ("both", "short", "long"):
            continue
        classes = pool_classes(provider, targets, modes, groups, group)
        if kind == "both" and group not in current and on:
            classes = set()
        classes = (classes | {cls}) if on else (classes - {cls})
        if kind != "both":
            classes &= {kind}
        if not classes:
            current.pop(group, None)
            continue
        current.setdefault(group, "")
        if kind == "both":
            new_modes[group] = next(m for m, c in MODE_CLASSES.items() if c == classes)
    return normalize_targets(provider, current, groups), clean_modes(new_modes)


def class_state(provider, targets, modes, groups, cls):
    """'on' / 'off' / 'partial' / None (no pool has this window class) for an account."""
    states = []
    for group, detail in (groups or {}).items():
        kind = pool_kind((detail or {}).get("windows"), include_disabled=True)
        if kind == "both" or kind == cls:
            states.append(cls in pool_classes(provider, targets, modes, groups, group))
    if not states:
        return None
    return "on" if all(states) else ("off" if not any(states) else "partial")


def target_groups(provider, configured, groups):
    if configured is not None:
        return configured
    if provider == "claude":
        # The 5-hour session and weekly windows start on any message; model-scoped weekly caps
        # (Opus/Sonnet) are tracked but never need their own wake.
        return {"Claude": ""} if (not groups or "Claude" in groups) else {}
    if provider in ("codex", "antigravity"):
        if groups:
            return dict.fromkeys(groups, "")
        return {"codex": ""} if provider == "codex" else {}
    return {}


def memberships(group):
    return {model_family(name) for name in (group or {}).get("members", [])}


def lowest_effort(provider, row):
    if provider == "codex":
        return next((e for e in EFFORTS if e in row.get("efforts", ())), None)
    tail = row["id"].rsplit("-", 1)[-1]
    return tail if tail in SLUG_EFFORTS else "low"


def split_model_binding(configured):
    """Split an optional 'model@effort' binding into (model, effort), preserving plain model IDs."""
    text = str(configured or "").strip()
    if "@" in text:
        base, _, eff = text.rpartition("@")
        if base and eff in EFFORTS:
            return base, eff
    return text, ""


def model_efforts(row):
    """Ordered unique supported reasoning efforts advertised on a model entry."""
    raw = (row or {}).get("efforts") or ()
    seen = []
    for eff in EFFORTS:
        if eff in raw and eff not in seen:
            seen.append(eff)
    return tuple(seen)


def is_model_available(row):
    """True when a model entry has an ID and is neither hidden nor retired/retiring."""
    if not isinstance(row, dict) or not row.get("id") or row.get("hidden"):
        return False
    return not (set(row.get("flags") or ()) & UNAVAILABLE)


def _rate_decimals(rate):
    if not isinstance(rate, dict):
        return None
    try:
        return Decimal(str(rate["input"])), Decimal(str(rate["output"]))
    except (KeyError, TypeError, ValueError, InvalidOperation):
        return None


_FRESH_PRICE_ORIGINS = frozenset({"official", "openrouter_api"})


def _price_origin_for_tier(row, api_tier):
    sources = (row or {}).get("price_sources")
    if isinstance(sources, dict) and api_tier and sources.get(api_tier):
        return str(sources[api_tier]).strip()
    return str((row or {}).get("price_origin") or "").strip()


def _attach_origin_freshness(api_price, row, api_tier):
    origin = _price_origin_for_tier(row, api_tier)
    if origin:
        api_price["origin"] = origin
        if origin not in _FRESH_PRICE_ORIGINS:
            api_price["stale"] = True
    return api_price


def default_model_price(provider, row):
    """Return the default synchronous reference API price dict for one model, or None."""
    prices = (row or {}).get("prices") or {}
    if not isinstance(prices, dict) or not prices:
        return None
    source = (row or {}).get("price_source") or ""
    if (pair := _rate_decimals(prices.get("standard"))) is not None:
        return _attach_origin_freshness(
            {"input": str(pair[0]), "output": str(pair[1]), "tier": "standard", "source": source}, row, "standard",
        )
    tiers = ["default", *(row.get("tiers") or ())] if provider == "codex" else ["default"]
    candidates = []
    for tier in tiers:
        api_tier = TIER_PRICE.get(tier)
        if api_tier and (pair := _rate_decimals(prices.get(api_tier))) is not None:
            inp, out = pair
            candidates.append((3 * inp + out, inp, out, api_tier))
    if not candidates:
        for api_tier in SYNC_TIERS:
            if (pair := _rate_decimals(prices.get(api_tier))) is not None:
                inp, out = pair
                candidates.append((3 * inp + out, inp, out, api_tier))
    if not candidates:
        return None
    _, inp, out, api_tier = min(candidates)
    return _attach_origin_freshness(
        {"input": str(inp), "output": str(out), "tier": api_tier, "source": source}, row, api_tier,
    )


def other_model_prices(row, default_tier=None):
    """Return [(tier, input, output), ...] for extra synchronous pricing tiers beyond default_tier."""
    prices = (row or {}).get("prices") or {}
    if not isinstance(prices, dict):
        return []
    out = []
    seen = set()
    for tier in (*SYNC_TIERS, *sorted(prices)):
        if tier in seen or tier == "batch" or tier == default_tier:
            continue
        seen.add(tier)
        if (pair := _rate_decimals(prices.get(tier))) is not None:
            out.append((tier, str(pair[0]), str(pair[1])))
    return out


def format_model_binding(provider, models, model_id, effort=""):
    """Normalize (model, effort) into a target string compatible with targets JSON and resolve_wake_model."""
    base, parsed_eff = split_model_binding(model_id)
    if not base:
        return ""
    chosen_eff = (effort or parsed_eff or "").strip()
    row = next((m for m in (models or ()) if isinstance(m, dict) and m.get("id") == base), None)
    if row:
        efforts = model_efforts(row)
        if len(efforts) > 1:
            low_eff = lowest_effort(provider, row) or efforts[0]
            if chosen_eff not in efforts:
                chosen_eff = low_eff
            return base if chosen_eff == low_eff else f"{base}@{chosen_eff}"
        return base
    if chosen_eff in EFFORTS and chosen_eff != "low":
        return f"{base}@{chosen_eff}"
    return base


def pool_models(provider, models, group_name=None, group=None):
    """Eligible non-hidden, non-unavailable models for one quota pool (or all pools when group is None)."""
    members = memberships(group) if group is not None else set()
    scoped = group is not None or bool(group_name)
    seen = set()
    eligible = []
    for idx, row in enumerate(models or ()):
        if not is_model_available(row):
            continue
        mid = row["id"]
        if mid in seen:
            continue
        if scoped and not _row_in_pool(provider, row, group_name, group, members):
            continue
        seen.add(mid)
        rate = default_model_price(provider, row)
        flags = set(row.get("flags") or ())
        if rate:
            inp, out = Decimal(rate["input"]), Decimal(rate["output"])
            eff = lowest_effort(provider, row) or "low"
            eff_idx = EFFORTS.index(eff) if eff in EFFORTS else len(EFFORTS)
            rank = (0, bool(flags), 3 * inp + out, eff_idx, inp, out, mid, idx)
        else:
            rank = (1, bool(flags), Decimal(0), 0, Decimal(0), Decimal(0), "", idx)
        eligible.append((rank, row))
    eligible.sort(key=lambda item: item[0])
    return [row for _, row in eligible]


def _antigravity_name_allows(group_name, model_id):
    """When an Antigravity pool temporarily omits its member list, guard against cross-family slugs."""
    g_low = str(group_name or "").casefold()
    b_low = str(model_id or "").casefold()
    if "gemini" in g_low and "claude" not in g_low and "gpt" not in g_low and "gemini" not in b_low:
        return False
    if ("claude" in g_low or "gpt" in g_low) and "gemini" not in g_low and "gemini" in b_low:
        return False
    return True


def claude_pool_family(group_name, group=None):
    """Return 'opus'/'sonnet'/'haiku' for a scoped Claude pool, or None for the shared pool."""
    scope = str((group or {}).get("scope_key") or "").casefold()
    text = f"{scope} {str(group_name or '').casefold()}"
    for fam in ("opus", "sonnet", "haiku"):
        if fam in text:
            return fam
    return None


def validate_pool_model(provider, model_id, models, group_name, group, *, configured=""):
    """Validate that an explicit model override is eligible for the target quota pool (P2-04)."""
    base = split_model_binding(model_id)[0]
    if not base:
        raise ValueError("模型标识不能为空")
    if provider == "claude":
        req_fam = claude_pool_family(group_name, group)
        if req_fam and req_fam not in base.casefold():
            raise ValueError(f"模型 {model_id} 不属于专属额度池 {group_name}（仅允许 {req_fam} 系列）")
        return
    members = memberships(group) if group is not None else set()
    if provider == "codex":
        scoped_model = (group or {}).get("model") if group_name != "codex" else None
        if scoped_model and base != scoped_model:
            raise ValueError(f"模型 {model_id} 不在额度池 {group_name} 的可用成员列表中（仅允许 {scoped_model}）")
        if models:
            base_row = next((m for m in models if isinstance(m, dict) and m.get("id") == base), None)
            if base_row is not None and not is_model_available(base_row):
                raise ValueError(f"模型 {model_id} 已被隐藏或不可用，无法在额度池 {group_name} 中使用")
            allowed_ids = {r["id"] for r in pool_models(provider, models, group_name, group) if isinstance(r, dict) and r.get("id")}
            if configured:
                cfg_base = split_model_binding(configured)[0]
                cfg_row = next((m for m in models if isinstance(m, dict) and m.get("id") == cfg_base), None)
                cfg_blocked = cfg_row is not None and not is_model_available(cfg_row)
                if (not scoped_model or cfg_base == scoped_model) and not cfg_blocked:
                    allowed_ids.add(cfg_base)
            if base not in allowed_ids:
                raise ValueError(f"模型 {model_id} 不在额度池 {group_name} 的可用成员列表中")
        return
    if provider == "antigravity":
        if members:
            row = next((m for m in (models or ()) if isinstance(m, dict) and m.get("id") == base), None)
            fams = {model_family(base)}
            if row and row.get("name"):
                fams.add(model_family(row["name"]))
            if not (fams & members):
                raise ValueError(f"模型 {model_id} 不在额度池 {group_name} 的可用成员列表中")
            if models:
                eligible = pool_models(provider, models, group_name, group)
                if not eligible and row is None:
                    raise ValueError(f"额度池 {group_name} 当前可用模型目录为空，请先刷新模型目录后重试")
                if row is not None and not is_model_available(row):
                    raise ValueError(f"模型 {model_id} 已被隐藏或不可用，无法在额度池 {group_name} 中使用")
            return
        # When Antigravity's pool member declaration is temporarily empty, avoid silently allowing cross-family slugs.
        if not _antigravity_name_allows(group_name, base):
            raise ValueError(f"额度池 {group_name} 成员目录暂为空，且模型 {model_id} 与池名称不匹配，请先刷新模型目录后重试")
        if models:
            eligible = pool_models(provider, models, group_name, group)
            if not eligible:
                raise ValueError(f"额度池 {group_name} 当前可用模型目录为空，请先刷新模型目录后重试")
            allowed_ids = {r["id"] for r in eligible if isinstance(r, dict) and r.get("id")}
            if base not in allowed_ids:
                raise ValueError(f"模型 {model_id} 不在额度池 {group_name} 的可用成员列表中")


def _row_in_pool(provider, row, group_name, group, members):
    if not isinstance(row, dict) or not row.get("id") or row.get("hidden"):
        return False
    mid = row["id"]
    if provider == "claude":
        req_fam = claude_pool_family(group_name, group)
        if req_fam and req_fam not in mid.casefold():
            return False
    elif provider == "antigravity":
        if members:
            if not ({model_family(mid), model_family(row.get("name", ""))} & members):
                return False
        elif group_name and not _antigravity_name_allows(group_name, mid):
            return False
    elif provider == "codex" and group_name != "codex" and (group or {}).get("model") and mid != group["model"]:
        return False
    return True


def _cost_tuple(selection):
    rate = (selection or {}).get("api_price")
    pair = _rate_decimals(rate)
    if pair is None:
        return None
    inp, out = pair
    eff = (selection or {}).get("effort") or "low"
    eff_idx = EFFORTS.index(eff) if eff in EFFORTS else len(EFFORTS)
    return (3 * inp + out, inp, out, eff_idx)


REJECTED_MODEL_TTL_SECONDS = 86400


def _active_rejected(prior_dict, *, now_ts=None, catalog_hash="", plan_tag=""):
    out = set()
    meta_map = prior_dict.get("rejected_meta") if isinstance(prior_dict.get("rejected_meta"), dict) else {}
    cur_hash = str(catalog_hash or "").strip()
    cur_plan = str(plan_tag or "").strip()
    for raw_m, meta in meta_map.items():
        m = str(raw_m or "").strip()
        if not m:
            continue
        if isinstance(meta, dict):
            m_hash = str(meta.get("catalog_hash") or "").strip()
            m_plan = str(meta.get("plan_tag") or "").strip()
            m_at = meta.get("at")
            if cur_hash and m_hash and m_hash != cur_hash:
                continue
            if cur_plan and m_plan and m_plan != cur_plan:
                continue
            if now_ts is not None and isinstance(m_at, (int, float)) and not isinstance(m_at, bool):
                if float(now_ts) - float(m_at) >= REJECTED_MODEL_TTL_SECONDS:
                    continue
        out.add(m)
    legacy_at = prior_dict.get("rejected_at")
    legacy_expired = (
        now_ts is not None
        and isinstance(legacy_at, (int, float))
        and not isinstance(legacy_at, bool)
        and float(now_ts) - float(legacy_at) >= REJECTED_MODEL_TTL_SECONDS
    )
    for raw_m in (prior_dict.get("rejected") or ()):
        if isinstance(raw_m, dict):
            m = str(raw_m.get("model") or "").strip()
        else:
            m = str(raw_m or "").strip()
        if not m or m in meta_map:
            continue
        if not legacy_expired:
            out.add(m)
    return out


def _is_strictly_cheaper(candidate, baseline):
    for sel in (candidate, baseline):
        ap = (sel or {}).get("api_price") or {}
        if ap.get("stale"):
            return False
        origin = str(ap.get("origin") or "").strip()
        if origin and origin not in _FRESH_PRICE_ORIGINS:
            return False
    cand_cost = _cost_tuple(candidate)
    base_cost = _cost_tuple(baseline)
    if cand_cost is None or base_cost is None:
        return False
    if cand_cost[0] < base_cost[0]:
        return True
    if cand_cost[0] == base_cost[0] and model_family(candidate["model"]) == model_family(baseline["model"]):
        return cand_cost[3] < base_cost[3]
    return False


def _pinned_advisory(row, model_id, models):
    if row is not None:
        flags = set(row.get("flags") or ())
        if flags & HARD_UNAVAILABLE:
            return {"code": "pinned_retired", "tone": "err", "model": row["id"], "flags": sorted(flags & HARD_UNAVAILABLE)}
        if flags & SOFT_UNAVAILABLE:
            return {"code": "pinned_retiring", "tone": "warn", "model": row["id"], "flags": sorted(flags & SOFT_UNAVAILABLE)}
        return None
    if models:
        return {"code": "pinned_missing", "tone": "warn", "model": model_id}
    return None


def _build_prior_selection(provider, prior_row, prior):
    effort = None
    prior_eff = (prior or {}).get("effort") or ""
    if provider == "codex":
        effs = model_efforts(prior_row)
        if prior_eff and prior_eff in effs:
            effort = prior_eff
        else:
            effort = lowest_effort(provider, prior_row)
    else:
        effort = lowest_effort(provider, prior_row)
    if not effort:
        return None
    prior_tier = (prior or {}).get("service_tier") or "default"
    allowed_tiers = ("default", *(prior_row.get("tiers") or ())) if provider == "codex" else ("default",)
    tier = prior_tier if prior_tier in allowed_tiers else "default"
    api_tier = TIER_PRICE.get(tier, "standard")
    prices = prior_row.get("prices") or {}
    rate_pair = _rate_decimals(prices.get(api_tier))
    if rate_pair is not None:
        api_price = _attach_origin_freshness(
            {
                "input": str(rate_pair[0]),
                "output": str(rate_pair[1]),
                "tier": api_tier,
                "source": prior_row.get("price_source") or "",
            },
            prior_row,
            api_tier,
        )
    else:
        api_price = default_model_price(provider, prior_row)
        if api_price is None and isinstance((prior or {}).get("api_price"), dict):
            api_price = dict(prior["api_price"], stale=True)
    result = {
        "model": prior_row["id"],
        "effort": effort,
        "service_tier": tier,
        "flags": sorted(set(prior_row.get("flags") or ())),
    }
    if api_price:
        result["api_price"] = api_price
    return result


def resolve_wake_model(provider, configured, models, group_name, group, *, prior=None, now_ts=None, catalog_hash="", plan_tag=""):
    model_id, explicit_effort = split_model_binding(configured)
    if provider == "claude":
        # Haiku is the lightest shared turn; scoped Opus/Sonnet pools default to their own family.
        if model_id:
            chosen = model_id
        else:
            chosen = claude_pool_family(group_name, group) or "haiku"
        row = next((m for m in (models or ()) if isinstance(m, dict) and m.get("id") == chosen), None)
        efforts = model_efforts(row) if row else ()
        if explicit_effort and (not efforts or explicit_effort in efforts):
            effort = explicit_effort
        elif efforts:
            effort = "low" if "low" in efforts else efforts[0]
        else:
            effort = "low"
        result = {"model": chosen, "effort": effort, "service_tier": "default"}
        if row and (rate := default_model_price(provider, row)):
            result["api_price"] = rate
        if model_id and (adv := _pinned_advisory(row, chosen, models)):
            result["advisory"] = adv
        return result
    if model_id:
        # A manual pin always keeps its model family. Some custom CLI slugs
        # are accepted even though they are not published in the native listing.
        exact = [m for m in models if isinstance(m, dict) and m.get("id") == model_id]
        matching = exact if exact else (
            [m for m in models if isinstance(m, dict) and model_family(m["id"]) == model_family(model_id)]
            if provider == "antigravity" else []
        )
        chosen_row = None
        if explicit_effort:
            for row in matching:
                effs = model_efforts(row)
                if (effs and explicit_effort in effs) or (not effs and lowest_effort(provider, row) == explicit_effort):
                    chosen_row, slug, effort = row, row["id"], explicit_effort
                    break
        if chosen_row is None:
            choices = [
                (EFFORTS.index(e), row["id"], e, row)
                for row in matching
                if (e := lowest_effort(provider, row)) and e in EFFORTS
            ]
            if choices:
                _, slug, effort, chosen_row = min(choices)
            elif matching:
                chosen_row = matching[0]
                slug, effort = chosen_row["id"], explicit_effort or "low"
            else:
                slug, effort = model_id, explicit_effort or "low"
        result = {"model": slug, "effort": effort, "service_tier": "default"}
        if chosen_row and (rate := default_model_price(provider, chosen_row)):
            result["api_price"] = rate
        if adv := _pinned_advisory(chosen_row, model_id, models):
            result["advisory"] = adv
        return result

    members = memberships(group)
    prior_dict = prior if isinstance(prior, dict) else {}
    prior_model = str(prior_dict.get("model") or "").strip()
    rejected = _active_rejected(prior_dict, now_ts=now_ts, catalog_hash=catalog_hash, plan_tag=plan_tag)
    catalog_pending = bool((group or {}).get("catalog_pending"))
    catalog_status = (group or {}).get("catalog_status") or ("unavailable" if catalog_pending else "fresh")
    catalog_fresh = (catalog_status in ("fresh", "api_primary")) and not catalog_pending
    catalog_errors = dict((group or {}).get("catalog_errors") or {})

    healthy_priced = []
    soft_priced = []
    healthy_unpriced = []
    soft_unpriced = []
    prior_row = None

    for row in models or ():
        if not _row_in_pool(provider, row, group_name, group, members):
            continue
        flags = set(row.get("flags") or ())
        if flags & HARD_UNAVAILABLE or row["id"] in rejected:
            continue
        if prior_model and row["id"] == prior_model:
            prior_row = row
        effort = lowest_effort(provider, row)
        if not effort or effort not in EFFORTS:
            continue
        is_soft = bool(flags & SOFT_UNAVAILABLE)
        # The CLI can execute only its own advertised synchronous service tiers.
        # A Batch price or an API-only tier cannot be used for a subscription turn.
        tiers = ["default", *row.get("tiers", ())] if provider == "codex" else ["default"]
        row_priced = False
        for tier in tiers:
            api_tier = TIER_PRICE.get(tier)
            pair = _rate_decimals((row.get("prices") or {}).get(api_tier))
            if pair is None:
                continue
            row_priced = True
            inp, out = pair
            api_price = _attach_origin_freshness(
                {"input": str(inp), "output": str(out), "tier": api_tier, "source": row.get("price_source") or ""},
                row,
                api_tier,
            )
            result = {"model": row["id"], "effort": effort, "service_tier": tier,
                      "api_price": api_price, "flags": sorted(flags)}
            # Reference workload: three uncached input tokens and one output token.
            # Actual native context overhead is account/client dependent.
            score = (bool(flags), 3 * inp + out, EFFORTS.index(effort), inp, out, tier != "default", row["id"], tier)
            if is_soft:
                soft_priced.append((score, result))
            else:
                healthy_priced.append((score, result))
        if not row_priced:
            unpriced_result = {"model": row["id"], "effort": effort, "service_tier": "default", "flags": sorted(flags)}
            unpriced_score = (bool(flags), EFFORTS.index(effort), row["id"])
            if is_soft:
                soft_unpriced.append((unpriced_score, unpriced_result))
            else:
                healthy_unpriced.append((unpriced_score, unpriced_result))

    best_healthy = min(healthy_priced, key=lambda x: x[0])[1] if healthy_priced else None
    best_soft = min(soft_priced, key=lambda x: x[0])[1] if soft_priced else None
    best_healthy_unpriced = min(healthy_unpriced, key=lambda x: x[0])[1] if healthy_unpriced else None
    best_soft_unpriced = min(soft_unpriced, key=lambda x: x[0])[1] if soft_unpriced else None

    # Decoupled sticky selection: if we have a live previously working model, auto-switch
    # ONLY when the fresh official catalog confirms a strictly cheaper healthy replacement.
    # In all other cases (catalog sync failure, retiring/deprecated notice, missing price,
    # or higher-cost candidate), keep using the previous model and emit a UI advisory.
    if prior_row is not None:
        prior_sel = _build_prior_selection(provider, prior_row, prior_dict)
        if prior_sel is not None:
            prior_flags = set(prior_sel.get("flags") or ())
            prior_is_soft = bool(prior_flags & SOFT_UNAVAILABLE)
            prior_sel_ap = prior_sel.get("api_price") or {}
            prior_has_fresh_price = bool(
                catalog_fresh and prior_row.get("prices")
                and not prior_sel_ap.get("stale")
                and (prior_sel_ap.get("origin") or "official") in _FRESH_PRICE_ORIGINS
            )
            if catalog_fresh and best_healthy is not None:
                if best_healthy["model"] == prior_sel["model"] and not prior_is_soft:
                    return prior_sel
                best_clean = not (set(best_healthy.get("flags") or ()) & (UNAVAILABLE | CAUTION_FLAGS))
                if (best_clean or bool(prior_flags)) and _is_strictly_cheaper(best_healthy, prior_sel):
                    chosen = dict(best_healthy)
                    chosen["decision"] = "auto_cheaper"
                    chosen["previous_model"] = prior_sel["model"]
                    return chosen

            advisory = None
            suggested = (
                {"model": best_healthy["model"], "api_price": best_healthy.get("api_price")}
                if best_healthy and best_healthy["model"] != prior_sel["model"] else None
            )
            if not catalog_fresh:
                advisory = {
                    "code": "catalog_degraded_sticky",
                    "tone": "warn",
                    "catalog_status": catalog_status,
                    "errors": catalog_errors,
                }
                if prior_is_soft:
                    advisory["flags"] = sorted(prior_flags & SOFT_UNAVAILABLE)
            elif prior_is_soft:
                advisory = {
                    "code": "prior_retiring",
                    "tone": "warn",
                    "flags": sorted(prior_flags & SOFT_UNAVAILABLE),
                }
            elif not prior_has_fresh_price:
                advisory = {"code": "prior_unpriced", "tone": "warn"}
            elif best_healthy is not None and best_healthy["model"] != prior_sel["model"] and bool(prior_flags):
                advisory = {"code": "model_change_sticky", "tone": "info", "flags": sorted(prior_flags)}

            chosen = dict(prior_sel)
            chosen["decision"] = "sticky"
            if advisory is not None:
                if suggested:
                    advisory["suggested"] = suggested
                chosen["advisory"] = advisory
            return chosen

    prior_lost = bool(prior_model)
    lost_extra = (
        {"previous_model": prior_model, "rejected": prior_model in rejected}
        if prior_lost else {}
    )
    degraded_extra = (
        {"catalog_status": catalog_status, "errors": catalog_errors}
        if not catalog_fresh else {}
    )

    if best_healthy is not None:
        chosen = dict(best_healthy)
        if catalog_fresh and not prior_lost:
            return chosen
        if catalog_fresh and prior_lost:
            chosen["decision"] = "auto_failover"
            chosen["advisory"] = {"code": "switched_after_prior_unavailable", "tone": "warn", **lost_extra}
            return chosen
        chosen["decision"] = "catalog_fallback"
        chosen["advisory"] = {"code": "catalog_fallback_selection", "tone": "warn", **degraded_extra, **lost_extra}
        return chosen

    if best_soft is not None:
        chosen = dict(best_soft)
        chosen["decision"] = "retiring_fallback"
        chosen["advisory"] = {
            "code": "only_retiring_available",
            "tone": "warn",
            "flags": sorted(set(chosen.get("flags") or ()) & SOFT_UNAVAILABLE),
            **degraded_extra,
            **lost_extra,
        }
        return chosen

    if best_healthy_unpriced is not None:
        chosen = dict(best_healthy_unpriced)
        chosen["decision"] = "unpriced_fallback"
        chosen["advisory"] = {
            "code": "unpriced_fallback",
            "tone": "warn",
            **degraded_extra,
            **lost_extra,
        }
        return chosen

    if best_soft_unpriced is not None:
        chosen = dict(best_soft_unpriced)
        chosen["decision"] = "retiring_unpriced_fallback"
        chosen["advisory"] = {
            "code": "only_retiring_unpriced",
            "tone": "warn",
            "flags": sorted(set(chosen.get("flags") or ()) & SOFT_UNAVAILABLE),
            **degraded_extra,
            **lost_extra,
        }
        return chosen

    return None


def effective_targets(provider, configured, snapshot, *, wake_models=None, now_ts=None, catalog_hash="", plan_tag=""):
    groups = snapshot.get("groups", {})
    models = snapshot.get("models", [])
    priors = wake_models if isinstance(wake_models, dict) else {}
    return {
        name: resolve_wake_model(
            provider, binding, models, name, groups.get(name),
            prior=priors.get(name), now_ts=now_ts, catalog_hash=catalog_hash, plan_tag=plan_tag,
        )
        for name, binding in target_groups(provider, configured, groups).items()
    }
