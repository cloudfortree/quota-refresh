"""Versioned public price books and per-account native catalog snapshots."""
import hashlib
import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from psycopg.types.json import Jsonb

from .bindings import SYNC_TIERS, UNAVAILABLE, memberships
from .db import lock, notify_wakeup, one
from .pricing import OPENROUTER, OPENROUTER_BRANDS, SOURCES, fetch_source, key, lifecycle, model_family
from .sentinel import trim_memory
from .settings import load_settings


_SYNC_MEMO = {}


def digest(value):
    data=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
    return hashlib.sha256(data).hexdigest()


@lru_cache(maxsize=1)
def app_release():
    root=Path(__file__).resolve().parent
    files=[*sorted(root.glob("*.py")),root/"schema.sql"]
    crlf, lf = b"\r\n", b"\n"
    entries = []
    for p in files:
        normalized = p.read_bytes().replace(crlf, lf)
        file_sha = hashlib.sha256(normalized).hexdigest()
        entries.append(f"{file_sha}  quota_refresh/{p.name}\n")
    lines = "".join(entries)
    return hashlib.sha256(lines.encode()).hexdigest()[:16]


def catalog_fingerprint(snap):
    models = sorted(
        [
            {
                "id": m["id"],
                "name": m.get("name") or "",
                "hidden": bool(m.get("hidden")),
                "efforts": list(m.get("efforts") or []),
                "tiers": list(m.get("tiers") or []),
            }
            for m in (snap.get("models") or [])
        ],
        key=lambda m: m["id"],
    )
    members = {name: sorted(g.get("members") or []) for name, g in snap["groups"].items()}
    pinned = {name: g.get("model") or "" for name, g in snap["groups"].items() if g.get("model")}
    return digest([models, members, pinned]) if pinned else digest([models, members])


SOURCE_BACKOFF_STEPS = (300, 600, 1800, 3600)


def _source_backoff(fail_count, doc_sync_sec):
    idx = max(0, min(int(fail_count) - 1, len(SOURCE_BACKOFF_STEPS) - 1))
    return min(max(300, int(doc_sync_sec)), SOURCE_BACKOFF_STEPS[idx])


def sync_prices(db, runner, versions):
    today=datetime.now(timezone.utc).date()
    at=int(time.time())
    doc_sync_hours = int(load_settings(db).get("price_doc_sync_hours", 24) or 24)
    doc_sync_sec = max(3600, doc_sync_hours * 3600)
    snap_marker = one(
        db,
        """SELECT COALESCE(MAX(last_snapshot), 0) AS m, COUNT(*) AS c
           FROM accounts WHERE enabled AND trashed_at IS NULL AND runner=%s
             AND status NOT IN ('unavailable','needs_login','identity_mismatch')""",
        (runner,),
    ) or {"m": 0, "c": 0}
    memo_key = (app_release(), today.isoformat(), doc_sync_hours, json.dumps(versions, sort_keys=True), snap_marker["m"], snap_marker["c"])
    prev = _SYNC_MEMO.get(runner)
    if prev and prev[0] == memo_key and at < prev[1]:
        return
    with lock(db,"prices:"+runner) as acquired:
        if not acquired:
            return
        hashes=db.execute("""SELECT DISTINCT s.data->>'catalog_hash' AS h FROM accounts a
                          JOIN snapshots s ON s.id=a.last_snapshot
                          WHERE a.enabled AND a.trashed_at IS NULL AND a.runner=%s
                            AND a.status NOT IN ('unavailable','needs_login','identity_mismatch')
                            AND s.data ? 'catalog_hash' ORDER BY h""",(runner,)).fetchall()
        revision=app_release()
        fingerprints = [r["h"] for r in hashes]
        wanted=digest([revision,versions,today.isoformat(),fingerprints])
        old=one(db,"SELECT * FROM price_catalogs WHERE runner=%s",(runner,)) or {}
        old_errors = dict(old.get("errors") or {})
        raw_old_sources = old.get("sources") or {}
        sources = {k: v for k, v in raw_old_sources.items() if k != "_meta"}
        meta = {k: dict(v) for k, v in (raw_old_sources.get("_meta") or {}).items() if isinstance(v, dict)}

        def _retry_ready(src_name, err_keys):
            if not any(k in old_errors for k in err_keys):
                return True
            rec = meta.get(src_name) or {}
            ra = int(rec.get("retry_after") or old.get("retry_at") or 0)
            return at >= ra

        or_stale = sources.get("openrouter", {}).get("stamp") != wanted
        or_needed = (or_stale or "openrouter" in old_errors) and _retry_ready("openrouter", ("openrouter",))
        docs_needed = []
        docs_backed_off = []
        for name in SOURCES:
            err_keys = (name, f"{name}:status")
            has_err = any(k in old_errors for k in err_keys)
            last_ok = int((meta.get(name) or {}).get("last_success_at") or (sources.get(name) or {}).get("fetched_at") or 0)
            due_refresh = (name not in sources) or (at - last_ok >= doc_sync_sec) or has_err
            if not due_refresh:
                continue
            if has_err and not _retry_ready(name, err_keys):
                docs_backed_off.append(name)
                continue
            docs_needed.append(name)

        if not or_needed and not docs_needed:
            next_retries = [
                int((meta.get(n) or {}).get("retry_after") or old.get("retry_at") or (at + 300))
                for n in ("openrouter", *docs_backed_off)
                if n in old_errors or f"{n}:status" in old_errors
            ]
            wake_memo = min(next_retries) if next_retries else at + 3600
            _SYNC_MEMO[runner] = (memo_key, max(at + 10, min(wake_memo, at + 3600)))
            return

        errors = {}
        changed_names = set()
        # 1. Primary structured pricing API: OpenRouter public JSON catalog.
        if or_needed:
            m_or = dict(meta.get("openrouter") or {})
            m_or["last_attempt_at"] = at
            try:
                old_or_brands = (sources.get("openrouter") or {}).get("brands") or {}
                fetched_or = dict(fetch_source("openrouter", today), stamp=wanted, fetched_at=at)
                new_or_brands = fetched_or.get("brands") or {}
                for brand in set(old_or_brands) | set(new_or_brands):
                    if new_or_brands.get(brand) != old_or_brands.get(brand):
                        changed_names.add(f"openrouter:{brand}")
                sources["openrouter"] = fetched_or
                m_or.update(last_success_at=at, fail_count=0, retry_after=0)
            except Exception as err:
                fails = int(m_or.get("fail_count") or 0) + 1
                m_or.update(fail_count=fails, retry_after=at + _source_backoff(fails, doc_sync_sec))
                errors["openrouter"] = type(err).__name__
                logging.warning("Primary JSON catalog openrouter: %s", type(err).__name__)
                # If the primary JSON API failed, also refresh any official doc not currently in backoff.
                for name in SOURCES:
                    if name not in docs_needed and name not in docs_backed_off and _retry_ready(name, (name, f"{name}:status")):
                        docs_needed.append(name)
            meta["openrouter"] = m_or
        elif "openrouter" in old_errors:
            errors["openrouter"] = old_errors["openrouter"]

        # 2. Periodic supplementary official vendor docs (full deprecation notices + extra tiers).
        if docs_needed:
            with ThreadPoolExecutor(max_workers=min(2, len(docs_needed))) as pool:
                futures={pool.submit(fetch_source,n,today):n for n in docs_needed}
                for fut in as_completed(futures):
                    name=futures[fut]
                    m_doc = dict(meta.get(name) or {})
                    m_doc["last_attempt_at"] = at
                    try:
                        fetched = dict(fut.result())
                        status_err = fetched.pop("status_error", None)
                        prev_doc = sources.get(name) or {}
                        if status_err:
                            prev_flags = dict(prev_doc.get("flags") or {})
                            prev_flags.update(fetched.get("flags") or {})
                            fetched["flags"] = prev_flags
                            fails = int(m_doc.get("fail_count") or 0) + 1
                            m_doc.update(last_success_at=at, fail_count=fails, retry_after=at + _source_backoff(fails, doc_sync_sec))
                            errors[f"{name}:status"] = status_err
                            logging.warning("Public catalog %s lifecycle: %s", name, status_err)
                        else:
                            m_doc.update(last_success_at=at, fail_count=0, retry_after=0)
                        if fetched.get("rates") != prev_doc.get("rates") or fetched.get("flags") != prev_doc.get("flags"):
                            changed_names.add(name)
                        sources[name]=dict(fetched,stamp=wanted,fetched_at=at)
                    except Exception as err:
                        fails = int(m_doc.get("fail_count") or 0) + 1
                        m_doc.update(fail_count=fails, retry_after=at + _source_backoff(fails, doc_sync_sec))
                        errors[name]=type(err).__name__
                        logging.warning("Public catalog %s: %s",name,type(err).__name__)
                    meta[name] = m_doc
        # Preserve still-unrecovered errors for sources currently in backoff.
        for name in docs_backed_off:
            for k in (name, f"{name}:status"):
                if k in old_errors:
                    errors[k] = old_errors[k]

        stored_sources = dict(sources)
        if meta:
            stored_sources["_meta"] = meta
        pending_retries = [int((meta.get(k.split(":", 1)[0]) or {}).get("retry_after") or (at + 300)) for k in errors]
        next_retry_at = min(pending_retries) if pending_retries else at + 300
        new_wanted = wanted if (or_needed or not old.get("wanted")) else old.get("wanted", wanted)
        with db.transaction():
            db.execute("""INSERT INTO price_catalogs(runner,release,wanted,day,checked_at,retry_at,catalog_hashes,sources,errors)
                       VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(runner) DO UPDATE SET
                       release=EXCLUDED.release,wanted=EXCLUDED.wanted,day=EXCLUDED.day,
                       checked_at=EXCLUDED.checked_at,retry_at=EXCLUDED.retry_at,sources=EXCLUDED.sources,
                       catalog_hashes=EXCLUDED.catalog_hashes,errors=EXCLUDED.errors""",
                       (runner,revision,new_wanted,today,at,next_retry_at,Jsonb(fingerprints),Jsonb(stored_sources),Jsonb(errors)))
            # Only wake active healthy accounts whose provider's source actually changed (or are waiting_model).
            release_changed = old.get("release") != revision and not errors
            if changed_names or release_changed:
                affected = ["antigravity", "claude", "codex"] if release_changed else sorted(_providers_for_sources(changed_names))
                db.execute("""UPDATE accounts SET due_at=0
                              WHERE enabled AND trashed_at IS NULL AND runner=%s
                                AND status IN ('ready','retry')
                                AND (
                                    EXISTS (SELECT 1 FROM actions act WHERE act.account=accounts.name
                                            AND act.kind='wake' AND act.state='pending' AND act.outcome='waiting_model')
                                    OR (provider = ANY(%s::text[])
                                        AND EXISTS (SELECT 1 FROM snapshots s WHERE s.id=accounts.last_snapshot
                                                    AND s.data->>'catalog_hash' = ANY(%s::text[])))
                                )""", (runner, affected, fingerprints or []))
                notify_wakeup(db)
            elif any(k not in errors for k in old_errors):
                # A previously failing source recovered; wake only accounts waiting on model pricing.
                db.execute("""UPDATE accounts SET due_at=0
                              WHERE enabled AND trashed_at IS NULL AND runner=%s
                                AND status IN ('ready','retry')
                                AND EXISTS (SELECT 1 FROM actions act WHERE act.account=accounts.name
                                            AND act.kind='wake' AND act.state='pending' AND act.outcome='waiting_model')""",
                           (runner,))
                notify_wakeup(db)
        _SYNC_MEMO[runner] = (memo_key, min(next_retry_at, at + 3600) if errors else at + 3600)
        if errors:
            failing = {}
            for err_key, err_val in errors.items():
                src_name = err_key.split(":", 1)[0]
                fails = int((meta.get(src_name) or {}).get("fail_count") or 0)
                if fails >= 3 and (src_name not in failing or fails > failing[src_name]["fail_count"]):
                    failing[src_name] = {"fail_count": fails, "error": err_val}
            if failing:
                try:
                    from .alerts import notify_price_sync_failed
                    notify_price_sync_failed(db, runner, failing, now_ts=at)
                except Exception as alert_err:
                    logging.warning("Price sync alert hook failed: %s", type(alert_err).__name__)
        trim_memory()


def _providers_for_sources(names):
    """Map changed pricing/lifecycle source names to the providers that consume them."""
    source_map = {
        "openai": ("codex", "antigravity"),
        "openrouter:openai": ("codex", "antigravity"),
        "google": ("antigravity",),
        "google_partner": ("antigravity",),
        "antigravity": ("antigravity",),
        "openrouter:google": ("antigravity",),
        "anthropic": ("claude", "antigravity"),
        "openrouter:anthropic": ("claude", "antigravity"),
    }
    affected = set()
    for name in names:
        affected.update(source_map.get(name, ("antigravity", "claude", "codex")))
    return affected


def _claude_rates_for_model(source, model_id):
    """Resolve reference API rates for a Claude model ID or CLI alias ('haiku'/'sonnet'/'opus')."""
    rates = (source or {}).get("rates") or {}
    flags = (source or {}).get("flags") or {}
    exact = key(model_id)
    family = model_family(model_id)
    direct = rates.get(exact) or rates.get(family)
    if direct:
        return direct, sorted(set(flags.get(exact, ())) | set(flags.get(family, ())))
    tier = exact if exact in ("haiku", "sonnet", "opus") else (family if family in ("haiku", "sonnet", "opus") else "")
    if not tier:
        return None, ()
    candidates = []
    fallback = []
    for idx, (k, tier_rates) in enumerate(rates.items()):
        if not isinstance(tier_rates, dict) or not any(t in tier_rates for t in SYNC_TIERS):
            continue
        norm_k = model_family(k)
        k_flags = set(flags.get(k, ())) | set(flags.get(norm_k, ()))
        is_avail = not bool(k_flags & UNAVAILABLE)
        m1 = re.fullmatch(rf"claude-{tier}(?:-([0-9]+(?:-[0-9]+)*))?", norm_k)
        m2 = re.fullmatch(rf"claude-([0-9]+(?:-[0-9]+)*)-{tier}(?:-[0-9]+)?", norm_k)
        match = m1 or m2
        if match:
            ver = tuple(int(p) for p in match.group(1).split("-")) if match.group(1) else ()
            candidates.append((is_avail, ver, -idx, tier_rates))
        elif norm_k.startswith(f"claude-{tier}-"):
            fallback.append((is_avail, (), -idx, tier_rates))
    pool = candidates or fallback
    if not pool:
        return None, ()
    return max(pool, key=lambda item: item[:3])[3], ()


def _model_brand(model_id, name=""):
    family = model_family(model_id or name)
    if family.startswith("claude-"):
        return "anthropic"
    if family.startswith("gemini-"):
        return "google"
    return "openai"


def _pool_models_for_scope(provider, models, group_name, group):
    members = memberships(group)
    out = []
    for m in models:
        if not isinstance(m, dict) or not m.get("id") or m.get("hidden"):
            continue
        if provider == "antigravity" and members:
            if not ({model_family(m["id"]), model_family(m.get("name", ""))} & members):
                continue
        elif provider == "codex" and group_name != "codex" and (group or {}).get("model") and m["id"] != group["model"]:
            continue
        out.append(m)
    return out


def pool_required_sources(provider, models, group_name, group):
    """Return the official price/lifecycle source names relevant to a single quota pool."""
    if provider == "claude":
        return set()
    if provider == "codex":
        return {"openai"}
    req = {"antigravity"}
    brands = set()
    for m in _pool_models_for_scope(provider, models, group_name, group):
        brands.add(_model_brand(m["id"], m.get("name", "")))
    if not brands:
        for fam in memberships(group):
            if fam.startswith("claude-"):
                brands.add("anthropic")
            elif fam.startswith("gemini-"):
                brands.add("google")
            elif fam.startswith(("gpt-", "o1-", "o3-", "o4-")):
                brands.add("openai")
    req |= brands or {"google", "anthropic"}
    return req


def attach_prices(provider, snap, book):
    if provider == "claude":
        # Subscription wakes use CLI aliases and never block on API price catalogs.
        for group in (snap.get("groups") or {}).values():
            group["catalog_pending"] = False
            group["catalog_status"] = "fresh"
            group.pop("catalog_errors", None)
        models = snap.get("models") or []
        if not models or not isinstance(book, dict):
            return
        all_sources = {k: v for k, v in (book.get("sources") or {}).items() if k != "_meta"}
        or_src = all_sources.get("openrouter") if isinstance(all_sources.get("openrouter"), dict) else None
        or_anth = (or_src.get("brands") or {}).get("anthropic") if isinstance(or_src, dict) else None
        off_anth = all_sources.get("anthropic") if isinstance(all_sources.get("anthropic"), dict) else None
        book_errors = dict((book or {}).get("errors") or {})
        today = datetime.now(timezone.utc).date()
        or_fresh_cl = bool(
            or_src and "openrouter" not in book_errors
            and book.get("release") == app_release()
            and book.get("day") == today
            and or_src.get("stamp") == book.get("wanted")
        )
        off_fresh_cl = bool(
            off_anth and "anthropic" not in book_errors and "anthropic:status" not in book_errors
            and book.get("release") == app_release()
            and book.get("day") == today
            and (
                off_anth.get("stamp") == book.get("wanted")
                or (isinstance(off_anth.get("fetched_at"), (int, float))
                    and time.time() - float(off_anth["fetched_at"]) < 7 * 86400 + 300)
            )
        )
        # Per-model fallback order: fresh OpenRouter API -> official Anthropic -> stale OpenRouter fallback (P3-C).
        claude_sources = []
        if isinstance(or_anth, dict) and or_anth.get("rates") and or_fresh_cl:
            claude_sources.append((or_anth, "openrouter_api"))
        if isinstance(off_anth, dict) and off_anth.get("rates"):
            claude_sources.append((off_anth, "official" if off_fresh_cl else "stale_cache"))
        if isinstance(or_anth, dict) and or_anth.get("rates") and not or_fresh_cl:
            claude_sources.append((or_anth, "openrouter_fallback"))
        if not claude_sources:
            return
        if book.get("release") == app_release() and book.get("day") == today:
            snap["price_catalog"] = {
                "release": book["release"],
                "checked_at": book.get("checked_at"),
                "errors": book.get("errors"),
            }
        for m in models:
            if not isinstance(m, dict) or not m.get("id"):
                continue
            chosen_rates, chosen_origin, chosen_urls = None, "", ()
            all_extra_flags = set()
            for src_obj, src_origin in claude_sources:
                rates, extra_flags = _claude_rates_for_model(src_obj, m["id"])
                if extra_flags:
                    all_extra_flags.update(extra_flags)
                if rates and chosen_rates is None:
                    chosen_rates = rates
                    chosen_origin = src_origin
                    chosen_urls = src_obj.get("urls") or ()
                    break
            if all_extra_flags and m["id"] not in ("haiku", "sonnet", "opus"):
                m["flags"] = sorted(
                    set(m.get("flags", ())) | all_extra_flags | set(lifecycle(m["id"] + " " + m.get("name", ""), today))
                )
            if chosen_rates:
                m["prices"] = chosen_rates
                m["price_origin"] = chosen_origin
                m["price_sources"] = dict.fromkeys(chosen_rates, chosen_origin)
                if chosen_urls:
                    m["price_source"] = chosen_urls[0]
        return
    models=snap.get("models") or []
    snap["catalog_hash"]=catalog_fingerprint(snap)
    today=datetime.now(timezone.utc).date()
    book_valid = isinstance(book, dict)
    book_errors = dict((book or {}).get("errors") or {})
    all_sources = {k: v for k, v in ((book or {}).get("sources") or {}).items() if k != "_meta"}
    wanted = (book or {}).get("wanted")
    book_fresh_meta = bool(
        book_valid and book.get("release") == app_release() and book.get("day") == today
        and snap["catalog_hash"] in (book.get("catalog_hashes") or ())
    )

    def _source_fresh(name):
        src = all_sources.get(name)
        if not (book_fresh_meta and isinstance(src, dict) and name not in book_errors and f"{name}:status" not in book_errors):
            return False
        if src.get("stamp") == wanted:
            return True
        fetched_at = src.get("fetched_at")
        return isinstance(fetched_at, (int, float)) and time.time() - float(fetched_at) < 7 * 86400 + 300

    if not book_valid or not all_sources:
        for group in snap["groups"].values():
            group["catalog_pending"] = True
            group["catalog_status"] = "unavailable"
            if book_errors:
                group["catalog_errors"] = book_errors
            else:
                group.pop("catalog_errors", None)
        return

    or_source = all_sources.get("openrouter") if isinstance(all_sources.get("openrouter"), dict) else None
    or_brands = (or_source.get("brands") or {}) if isinstance(or_source, dict) else {}
    or_fresh = bool(book_fresh_meta and or_source and or_source.get("stamp") == wanted and "openrouter" not in book_errors)
    snap["price_catalog"] = {
        "release": book.get("release"),
        "checked_at": book.get("checked_at"),
        "errors": book_errors,
        "stale": not book_fresh_meta,
        "primary_api": bool(or_source and or_fresh),
    }

    for m in models:
        if not isinstance(m, dict) or not m.get("id"):
            continue
        exact = key(m["id"])
        family = model_family(m["id"])
        brand = _model_brand(m["id"], m.get("name", ""))
        official = all_sources.get(brand) if isinstance(all_sources.get(brand), dict) else None
        official_fresh = _source_fresh(brand)
        or_brand = or_brands.get(brand) if isinstance(or_brands.get(brand), dict) else None

        flags = set(m.get("flags", ())) | set(lifecycle(m["id"] + " " + m.get("name", ""), today))
        if or_brand:
            rflags = or_brand.get("flags") or {}
            # Map third-party OpenRouter expiration flags into separate channel-scoped tags
            # so a third-party marketplace deprecation never blocks a live native subscription model.
            for rf in (*rflags.get(exact, ()), *rflags.get(family, ())):
                if rf == "retired":
                    flags.add("openrouter_expired")
                elif rf == "retiring":
                    flags.add("openrouter_expiring")
                else:
                    flags.add(rf)
        if official:
            oflags = official.get("flags") or {}
            flags.update(oflags.get(exact, ()))
            flags.update(oflags.get(family, ()))
        if provider == "antigravity":
            surface = all_sources.get("antigravity") if isinstance(all_sources.get("antigravity"), dict) else None
            if surface:
                sflags = surface.get("flags") or {}
                flags.update(sflags.get(exact, ()))
                flags.update(sflags.get(family, ()))
                flags.update(sflags.get(model_family(m.get("name", "")), ()))
        m["flags"] = sorted(flags)

        # OpenRouter public JSON API is primary when fresh; periodic official docs enrich
        # extra tiers (flex/fast/ultrafast/contributor) and serve when OpenRouter is absent.
        or_rates = (or_brand.get("rates") or {}).get(exact) or (or_brand.get("rates") or {}).get(family) if or_brand else None
        off_rates = (official.get("rates") or {}).get(exact) or (official.get("rates") or {}).get(family) if official else None
        partner_rates_hit = None
        partner_url = ""
        if provider == "antigravity":
            partner = all_sources.get("google_partner") if isinstance(all_sources.get("google_partner"), dict) else None
            if partner:
                prates = partner.get("rates") or {}
                partner_rates_hit = prates.get(exact) or prates.get(family)
                if partner_rates_hit:
                    partner_url = (partner.get("urls") or ("",))[0]

        rates = None
        chosen_url = ""
        origin = ""
        tier_sources = {}
        or_url = (or_brand.get("urls") or (OPENROUTER,))[0] if or_brand else OPENROUTER
        off_url = (official.get("urls") or ("",))[0] if official else ""
        if or_rates and or_fresh:
            merged = dict(or_rates)
            for t_name in or_rates:
                tier_sources[t_name] = "openrouter_api"
            if off_rates:
                # OpenRouter is primary for `standard` when fresh; enrich ONLY extra official tiers
                # (e.g. flex/fast/ultrafast/contributor) without overwriting OpenRouter's `standard` rate.
                for t_name, t_val in off_rates.items():
                    if t_name not in merged:
                        merged[t_name] = t_val
                        tier_sources[t_name] = "official" if official_fresh else "stale_cache"
            rates = merged
            chosen_url = or_url if "standard" in or_rates else (off_url or or_url)
            origin = tier_sources.get("standard") or (
                "openrouter_api" if or_rates else ("official" if (off_rates and official_fresh) else "stale_cache")
            )
            if off_rates and official_fresh and "standard" in or_rates and "standard" in off_rates and off_rates["standard"] != or_rates["standard"]:
                m["official_standard_price"] = off_rates["standard"]
        elif off_rates and official_fresh:
            rates = dict(off_rates)
            tier_sources = dict.fromkeys(off_rates, "official")
            chosen_url = off_url
            origin = "official"
        elif partner_rates_hit:
            rates = dict(partner_rates_hit)
            origin = "official" if _source_fresh("google_partner") else "stale_cache"
            tier_sources = dict.fromkeys(partner_rates_hit, origin)
            chosen_url = partner_url
        elif or_rates:
            merged = dict(or_rates)
            tier_sources = dict.fromkeys(or_rates, "stale_cache")
            if off_rates:
                for t_name, t_val in off_rates.items():
                    if t_name not in merged:
                        merged[t_name] = t_val
                        tier_sources[t_name] = "stale_cache"
            rates = merged
            chosen_url = or_url
            origin = "stale_cache"
        elif off_rates:
            rates = dict(off_rates)
            tier_sources = dict.fromkeys(off_rates, "stale_cache")
            chosen_url = off_url
            origin = "stale_cache"
        if rates:
            m["prices"] = rates
            m["price_source"] = chosen_url
            m["price_origin"] = origin
            if tier_sources:
                m["price_sources"] = tier_sources

    for gname, group in snap["groups"].items():
        req = pool_required_sources(provider, models, gname, group)
        price_brands = req & OPENROUTER_BRANDS
        pool_errors = {k: v for k, v in book_errors.items() if k in req or k.split(":", 1)[0] in req}
        official_ok = book_fresh_meta and all(_source_fresh(s) for s in req) and not pool_errors
        api_primary_ok = bool(or_fresh and price_brands and all(b in or_brands and (or_brands[b] or {}).get("rates") for b in price_brands))
        if official_ok:
            group["catalog_pending"] = False
            group["catalog_status"] = "fresh"
        elif api_primary_ok:
            # OpenRouter primary JSON API is fresh; supplementary official doc errors never block refresh.
            group["catalog_pending"] = False
            group["catalog_status"] = "api_primary"
        else:
            group["catalog_pending"] = True
            scoped = _pool_models_for_scope(provider, models, gname, group)
            origins = {m.get("price_origin") for m in scoped if m.get("prices")}
            if "openrouter_api" in origins:
                group["catalog_status"] = "api_primary"
            elif origins & {"stale_cache", "official"}:
                group["catalog_status"] = "stale"
            else:
                group["catalog_status"] = "unavailable"
        if pool_errors:
            group["catalog_errors"] = pool_errors
        else:
            group.pop("catalog_errors", None)
