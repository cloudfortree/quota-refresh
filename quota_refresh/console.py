import copy
import gzip
import hashlib
import json
import logging
import math
import os
import re
import socket
import ssl
import threading
import traceback
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import psycopg

from .auth import (
    COPY_CSP,
    COPY_PREVIEW_HOST_CSP,
    DEFAULT_CSP,
    PREVIEW_HOST_CSP,
    PROBE_PREVIEW_CSP,
    PROBE_PREVIEW_FULL_CSP,
    PublicListenerConfig,
    build_auth_backend,
    build_public_backend,
    build_tls_context,
    console_instance_id,
    console_key as console_key,
    extract_cookie as extract_cookie,
    list_admin_users,
    public_listener_config,
    record_auth_audit,
    sanitize_next_path,
)
from .bindings import (
    REFRESH_MODES,
    WAKE_PROMPT,
    class_state,
    default_model_price,
    effective_targets,
    format_model_binding,
    model_efforts,
    other_model_prices,
    pool_kind,
    pool_models,
    refresh_mode,
    resolve_wake_model,
    set_pool,
    set_window_class,
    split_model_binding,
    structural_groups,
    structural_windows,
    target_groups,
    window_class,
)
from .catalog import attach_prices, pool_required_sources
from .claude import WAKE_MODELS, plan_claude_grants
from .console_ui import (
    COPY_SCRIPT,
    LABELS,
    LIMIT_TITLES,
    PAGE,
    SNAPSHOT_REASONS,
    STYLE as STYLE,
    ZONE as ZONE,
    ViewContext,
    alert,
    badge,
    can,
    card,
    chip,
    confirm_modal,
    copy_btn,
    ctx,
    e,
    empty,
    field,
    fmt,
    fmt_ago,
    fmt_duration,
    fmt_full,
    fmt_rel,
    fmt_reset_html,
    fmt_short,
    form,
    humanize_window_label,
    icon,
    is_confirmed,
    kpi,
    label,
    link,
    modal_id,
    page,
    pages,
    plan_badge_html,
    prov_badge,
    qseg,
    qswitch,
    remaining_value,
    reset_context,
    seg,
    set_context,
    setting,
    seg_radio,
    sparkline,
    switch,
    table,
    tip,
    unstarted_full,
    workspace_badge_html,
)
from .db import (
    add_account,
    apply_new_account_defaults,
    connect,
    delete_probe_result,
    empty_trash,
    format_accel_ratios,
    lock as db_lock,
    notify_wakeup,
    now,
    one,
    policy,
    queue_manual_check,
    rebind_account,
    remove_account,
    resolve_redirect,
    restore_account,
    save_pool_probe_config,
    set_probe_policy,
    stop_account_tasks,
    trash_account,
)
from .device import DEFAULT_MODES, DeviceLogins, SlotCreationDenied
from .engine import (
    anchor_proves_new_cycle,
    plan_codex_redemptions,
    redeem_now,
    run_probe_now,
    wake_now,
    window_blocked_by_uncertain,
)
from .errors import ERROR_CATALOG, STOPPED_DUE_AT, describe_error, redact_obj, redact_secrets
from .imports import MAX_UPLOAD_BYTES, ImportJobs, parse_multipart, split_credential_entries
from .login import Busy, import_auth
from .pricing import EFFORTS
from . import probes
from .profiles import (
    RUNNER,
    account_primary_name,
    format_account_display,
    is_pending_account_id,
    normalize_plan_badge,
    provider_title,
    short_account_id,
)
from .providers import PROVIDERS
from .quota import ProviderError, snapshot_observed_at, unstarted_deadlines
from .sentinel import serve_console_sentinel, trim_memory
from .settings import (
    load_settings,
    load_wake_prompt,
    new_account_overrides,
    parse_settings_form,
    save_settings,
)
from .worker import remove_job, set_job
from . import auth as auth_module, console_pages, console_probes, login, settings

CARD_PROVIDERS = ("codex", "claude")
ATTENTION_STATUSES = ("unavailable", "needs_login", "identity_mismatch", "retry")
GZIP_MIN_BYTES = 512
GZIP_COMPRESS_LEVEL = 5
GZIP_CONTENT_TYPES = frozenset({
    "text/html",
    "application/json",
    "text/plain",
    "image/svg+xml",
    "text/javascript",
    "application/javascript",
})
ADMIN_PATHS = frozenset({
    "/add", "/remove-account", "/trash-empty", "/import-auth", "/rebind", "/job", "/remove-job",
    "/import-batch", "/import-cancel", "/slots-cleanup",
    "/settings/alerts", "/settings/alerts/test",
    "/security/create-admin", "/security/password", "/security/totp", "/security/totp-confirm",
    "/security/user-status", "/security/user-role", "/security/delete-user",
    "/security/revoke-session", "/security/revoke-others", "/security/revoke-ssh",
})
OPERATE_PATHS = frozenset({
    "/batch-login", "/login", "/login-callback", "/login-cancel",
    "/wake-now", "/redeem-now", "/check", "/run-schedule", "/policy", "/probe-policy",
    "/probe-config", "/probe-now", "/probe-delete",
    "/bulk", "/bulk-policy", "/settings/ui", "/quick", "/quick-all",
    "/trash-account", "/restore-account", "/trash-unavailable", "/stop-tasks",
})
AUDITED_PATHS = frozenset({
    "/add", "/remove-account", "/trash-account", "/restore-account", "/trash-empty", "/trash-unavailable",
    "/stop-tasks", "/import-auth", "/rebind", "/job", "/remove-job", "/batch-login", "/login", "/login-cancel",
    "/wake-now", "/redeem-now", "/check", "/run-schedule", "/policy", "/probe-policy",
    "/probe-config", "/probe-now", "/probe-delete",
    "/bulk", "/bulk-policy", "/settings/ui", "/settings/alerts", "/settings/alerts/test",
    "/slots-cleanup", "/import-cancel", "/quick", "/quick-all",
})
ACTION_TITLES = {
    "/add": "添加账号槽位", "/remove-account": "彻底删除账号", "/trash-account": "移入回收站",
    "/restore-account": "从回收站恢复", "/trash-empty": "清空回收站",
    "/trash-unavailable": "不可用账号一键移入回收站", "/stop-tasks": "停止账号全部任务",
    "/import-auth": "导入凭据", "/rebind": "重置身份绑定",
    "/job": "保存扩展任务", "/remove-job": "移除扩展任务", "/batch-login": "批量生成授权链接", "/login": "发起登录",
    "/login-cancel": "关闭授权链接",
    "/wake-now": "立即唤醒实测", "/redeem-now": "手动兑换重置卡", "/check": "立即检查额度", "/run-schedule": "立即执行完整调度", "/policy": "修改调度策略",
    "/probe-policy": "修改全球重置探测", "/probe-config": "修改测智与指纹频率", "/probe-now": "运行单次测智 / 指纹",
    "/probe-delete": "删除测智记录", "/bulk": "批量操作账号", "/bulk-policy": "批量应用调度策略",
    "/settings/ui": "修改界面偏好", "/settings/alerts": "修改告警通知配置", "/settings/alerts/test": "发送测试告警",
    "/slots-cleanup": "清理空闲槽位", "/import-cancel": "取消导入任务",
    "/import-batch": "批量导入凭据", "/quick": "快捷开关", "/quick-all": "全部账号快捷开关",
}

# Backwards-compatible aliases used by earlier modules and tests.
_plan_badge_html = plan_badge_html
_remaining = remaining_value
_unstarted_full = unstarted_full


def _status_badge_html(a):
    if a.get("trashed_at"):
        return "dot-muted", '<span class="badge badge-muted">回收站</span>'
    st = a.get("status") or "awaiting_login"
    if st == "unavailable":
        return "dot-err", '<span class="badge badge-err">不可用 · 已停重试</span>'
    if not a.get("enabled", True):
        return "dot-muted", '<span class="badge badge-muted">已暂停</span>'
    dot, cls = {
        "ready": ("dot-ok", "badge-ok"),
        "awaiting_login": ("dot-info", "badge-info"),
        "retry": ("dot-warn", "badge-amber"),
        "needs_login": ("dot-err", "badge-err"),
        "identity_mismatch": ("dot-err", "badge-err"),
    }.get(st, ("dot-muted", "badge-muted"))
    return dot, f'<span class="badge {cls}">{label(st)}</span>'


def _window_minutes(w):
    minutes = w.get("minutes")
    if type(minutes) in (int, float) and math.isfinite(minutes) and minutes > 0:
        return minutes
    lbl = str(w.get("label") or "").strip().casefold()
    if lbl in ("weekly", "week", "周", "周限额"):
        return 10080
    if lbl in ("daily", "day", "日", "日限额"):
        return 1440
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(min(?:utes?)?|m|h(?:ours?)?|d(?:ays?)?|w(?:eeks?)?|小时|分钟|天|周)", lbl)
    if match:
        unit = match[2]
        factor = 1 if unit.startswith("m") or unit == "分钟" else (
            60 if unit.startswith("h") or unit == "小时" else 1440 if unit.startswith("d") or unit == "天" else 10080)
        return float(match[1]) * factor
    return math.inf


def _window_priority(w):
    remaining = _remaining(w)
    urgency = (0 if remaining == 0 else 1 if not w.get("reset") and remaining is not None else
               2 if w.get("unit") == "fraction" and remaining is not None else 3 if remaining is not None else 4)
    ratio = remaining if w.get("unit") == "fraction" and remaining is not None else math.inf
    return bool(w.get("disabled")), _window_minutes(w), urgency, ratio


def _iter_flat_windows_with_ids(snap):
    groups = (snap or {}).get("groups") or {}
    multi_group = len(groups) > 1
    out = []
    for gname, detail in groups.items():
        for wid, w in ((detail or {}).get("windows") or {}).items():
            wlabel = humanize_window_label(w.get("label") or wid)
            title = f"{gname} · {wlabel}" if multi_group and gname.casefold() != wlabel.casefold() else (gname if wlabel == "quota" else wlabel)
            out.append((gname, str(wid), title, w))
    out.sort(key=lambda row: (*_window_priority(row[3]), str(row[0]), row[1], row[2]))
    return out


def _iter_flat_windows(snap):
    return [(gname, title, w) for gname, _wid, title, w in _iter_flat_windows_with_ids(snap)]


def _meter_html(w, *, small=False):
    sz = " sm" if small else ""
    if w.get("disabled"):
        return f'<div class="meter-wrap"><div class="meter{sz}"><span class="bar off" style="width:0%"></span></div><span class="pct muted">停用</span></div>'
    rem = _remaining(w)
    if rem is not None and w.get("unit") == "fraction":
        pct = max(0.0, min(100.0, float(rem) * 100.0))
        low = setting("low_quota_percent", 20) or 20
        tone = "ok" if pct >= 50.0 else ("warn" if pct >= float(low) else "crit")
        return (
            f'<div class="meter-wrap">'
            f'<div class="meter{sz}"><span class="bar {tone}" style="width:{pct:.1f}%"></span></div>'
            f'<strong class="pct {tone}-txt">{pct:.0f}%</strong></div>'
        )
    text = "未知" if rem is None else f"{rem:g}" + (" 次" if w.get("unit") == "amount" else "")
    return f'<span class="quota-value">{e(text)}</span>'


def _snap_obs_ts(a, snap, ref_ts):
    fallback = a.get("last_seen") if isinstance(a, dict) else None
    return snapshot_observed_at(snap, fallback if fallback is not None else ref_ts)


def _window_anchor(snap, group, wid):
    if not isinstance(snap, dict) or not group or not wid:
        return None
    g_obs = (snap.get("window_obs") or {}).get(group)
    if not isinstance(g_obs, dict):
        return None
    anc = (g_obs.get("anchored") or {}).get(wid) if isinstance(g_obs.get("anchored"), dict) else None
    return anc if isinstance(anc, dict) else None


def _is_window_unstarted(snap, group, wid, w, *, provider=None, observed_at=None):
    return _unstarted_full(
        w, provider=provider, observed_at=observed_at, anchor=_window_anchor(snap, group, wid),
    )


def _latest_pool_wakes(db, a):
    """Best-effort lookup of the latest wake action per pool for UI floating-state display."""
    if db is None or not isinstance(a, dict) or not a.get("name"):
        return {}
    try:
        gen = a.get("generation")
        if gen:
            rows = db.execute(
                """SELECT DISTINCT ON (target) target, state, outcome, attempts, due_at, attempted_at, context
                   FROM actions WHERE account=%s AND generation=%s AND kind='wake'
                   ORDER BY target, id DESC""",
                (a["name"], gen),
            ).fetchall()
        else:
            rows = db.execute(
                """SELECT DISTINCT ON (target) target, state, outcome, attempts, due_at, attempted_at, context
                   FROM actions WHERE account=%s AND kind='wake'
                   ORDER BY target, id DESC""",
                (a["name"],),
            ).fetchall()
        return {r["target"]: r for r in (rows or ()) if isinstance(r, dict) and r.get("target")}
    except Exception:
        return {}


def _fetch_latest_pool_wakes_map(db, rows):
    """Batch-load the latest wake action per (account, pool) for overview/rail/cards without N+1 queries."""
    if db is None or not rows:
        return {}
    names = [r["name"] for r in rows if isinstance(r, dict) and r.get("name")]
    if not names:
        return {}
    gens = {r["name"]: r.get("generation") for r in rows if isinstance(r, dict) and r.get("name")}
    try:
        act_rows = db.execute(
            """SELECT DISTINCT ON (account, generation, target)
                      account, generation, target, state, outcome, attempts, due_at, attempted_at, context
               FROM actions
               WHERE account = ANY(%s::text[]) AND kind='wake'
               ORDER BY account, generation, target, id DESC""",
            (names,),
        ).fetchall() or ()
    except Exception:
        return {}
    by_acct = {}
    for ar in act_rows:
        if not isinstance(ar, dict):
            continue
        aname = ar.get("account")
        tgt = ar.get("target")
        if not aname or not tgt:
            continue
        want_gen = gens.get(aname)
        if want_gen and ar.get("generation") and ar.get("generation") != want_gen:
            continue
        by_acct.setdefault(aname, {}).setdefault(tgt, ar)
    return by_acct


def _window_floating_episode(snap, group, wid):
    if not isinstance(snap, dict) or not group:
        return None
    g_ep = (snap.get("floating_episodes") or {}).get(group)
    if not isinstance(g_ep, dict):
        return None
    if isinstance(g_ep.get("start"), int) and not isinstance(g_ep.get("start"), bool):
        return g_ep
    item = g_ep.get(wid) if wid else None
    return item if isinstance(item, dict) else None


def _action_matches_window(action_row, wid):
    """True when a pool wake action covers `wid` (or has no per-window restriction)."""
    if not isinstance(action_row, dict):
        return False
    if not wid:
        return True
    ctx = action_row.get("context") if isinstance(action_row.get("context"), dict) else {}
    sigs = {s for s in (ctx.get("signals") or ()) if isinstance(s, str) and s not in ("manual", "redeemed", "permission")}
    flt = set((ctx.get("floating_windows") or {}).keys()) if isinstance(ctx.get("floating_windows"), dict) else set()
    cov = set((ctx.get("covered_windows") or {}).keys()) if isinstance(ctx.get("covered_windows"), dict) else set()
    w_out = set((ctx.get("window_outcomes") or {}).keys()) if isinstance(ctx.get("window_outcomes"), dict) else set()
    explicit = sigs | flt | cov | w_out
    return (not explicit) or (wid in explicit)


def _action_window_outcome(action_row, wid):
    if not isinstance(action_row, dict):
        return ""
    if wid:
        ctx = action_row.get("context") if isinstance(action_row.get("context"), dict) else {}
        w_out = ctx.get("window_outcomes")
        if isinstance(w_out, dict) and isinstance(w_out.get(wid), str) and w_out[wid]:
            val = w_out[wid]
            if val == "settled":
                return "sent"
            if val == "retry":
                return "unstarted_retry"
            if val == "limit":
                return "unstarted_limit"
            return val
    return action_row.get("outcome") or ""


def _resolve_floating_wake_status(
    latest_wake, ref_ts, *, wid=None, ep_info=None, snap=None, group=None, win_obj=None, obs_ts=None,
):
    """Unified per-window floating wake status resolver -> (badge_cls, badge_label, preview_text, event_text)."""
    matched_wake = latest_wake if (isinstance(latest_wake, dict) and _action_matches_window(latest_wake, wid)) else None
    if matched_wake is not None:
        st = matched_wake.get("state")
        out = matched_wake.get("outcome") or ""
        due_at = matched_wake.get("due_at")
        w_ctx = matched_wake.get("context") if isinstance(matched_wake.get("context"), dict) else {}
        retry_after = w_ctx.get("retry_after")
        wait_reason = str(w_ctx.get("wait_reason") or "")
        wait_until = w_ctx.get("wait_until")
        if st in ("dispatching", "observe"):
            return "badge-info", "等待锁定", "已发送唤醒 · 等待计时锁定", "等待锁定 · 核验计时中"
        if st == "pending":
            has_retry = isinstance(retry_after, int) and not isinstance(retry_after, bool) and retry_after > ref_ts
            has_due = isinstance(due_at, int) and not isinstance(due_at, bool) and due_at > ref_ts
            has_wu = isinstance(wait_until, int) and not isinstance(wait_until, bool) and wait_until > ref_ts
            wait_ts = max(wait_until if has_wu else 0, retry_after if has_retry else 0, due_at if has_due else 0)
            if wait_reason == "split_brain_retry" or has_retry:
                if wait_ts > ref_ts:
                    return (
                        "badge-amber",
                        "等待补发",
                        f"等待补发（{fmt(wait_ts)} · {fmt_rel(wait_ts, ref_ts)}）",
                        f"等待补发 · {fmt_rel(wait_ts, ref_ts)}",
                    )
                return "badge-amber", "等待补发", "等待补发 · 核验新周期", "等待补发"
            if wait_reason == "waiting_model" or (not wait_reason and out == "waiting_model"):
                if has_due:
                    return (
                        "badge-amber",
                        "等待可用模型",
                        f"等待可用模型（{fmt(due_at)} · {fmt_rel(due_at, ref_ts)}）",
                        f"等待可用模型 · {fmt_rel(due_at, ref_ts)}",
                    )
                return "badge-amber", "等待可用模型", "等待可用模型 · 暂未发送", "等待可用模型"
            if wait_reason == "quota_blocked":
                if has_due:
                    return (
                        "badge-amber",
                        "额度受阻等待",
                        f"同池额度受阻 · 等待额度恢复（{fmt(due_at)} · {fmt_rel(due_at, ref_ts)}）",
                        f"额度受阻等待 · {fmt_rel(due_at, ref_ts)}",
                    )
                return "badge-amber", "额度受阻等待", "同池额度受阻 · 等待额度恢复", "额度受阻等待"
            if wait_reason == "budget_limit":
                if wait_ts > ref_ts:
                    return (
                        "badge-amber",
                        "预算冷却等待",
                        f"滚动预算冷却等待（{fmt(wait_ts)} · {fmt_rel(wait_ts, ref_ts)}）",
                        f"预算冷却等待 · {fmt_rel(wait_ts, ref_ts)}",
                    )
                return "badge-amber", "预算冷却等待", "滚动预算冷却等待", "预算冷却等待"
            if has_due:
                return (
                    "badge-amber",
                    "排队等待",
                    f"排队等待唤醒（{fmt(due_at)} · {fmt_rel(due_at, ref_ts)}）",
                    f"排队等待 · {fmt_rel(due_at, ref_ts)}",
                )
            return "badge-amber", "排队唤醒", "待激活满额窗口 · 排队等待唤醒", "待唤醒 · 排队唤醒中"

    if isinstance(ep_info, dict):
        ep_wr = str(ep_info.get("wait_reason") or "")
        ep_wu = ep_info.get("wait_until")
        ep_has_wu = isinstance(ep_wu, int) and not isinstance(ep_wu, bool) and ep_wu > ref_ts
        if ep_wr == "uncertain_blocked":
            return "badge-amber", "结果待确认", "上次唤醒结果待确认 · 暂不自动重发", "结果待确认 · 暂不自动重发"
        if ep_wr == "limit_unsettled":
            return "badge-amber", "已达本轮上限", "已达本轮唤醒上限 · 等待远端同步或下次重置", "已达本轮上限 · 满额未计时"
        if ep_wr == "budget_limit" and ep_has_wu:
            return (
                "badge-amber",
                "预算冷却等待",
                f"滚动预算冷却等待（{fmt(ep_wu)} · {fmt_rel(ep_wu, ref_ts)}）",
                f"预算冷却等待 · {fmt_rel(ep_wu, ref_ts)}",
            )
        if ep_wr == "split_brain_retry" and ep_has_wu:
            return (
                "badge-amber",
                "等待补发",
                f"等待确认新浮空周期（{fmt(ep_wu)} · {fmt_rel(ep_wu, ref_ts)}）",
                f"等待补发 · {fmt_rel(ep_wu, ref_ts)}",
            )

    if matched_wake is not None:
        st = matched_wake.get("state")
        attempts = int(matched_wake.get("attempts") or 0)
        eff_out = _action_window_outcome(matched_wake, wid)
        att_ts = matched_wake.get("attempted_at")
        ep_newer = bool(
            isinstance(ep_info, dict)
            and isinstance(ep_info.get("start"), int) and not isinstance(ep_info.get("start"), bool)
            and isinstance(att_ts, int) and not isinstance(att_ts, bool)
            and ep_info["start"] > att_ts
        )
        if st == "done" and eff_out == "unstarted_limit" and not ep_newer:
            return "badge-amber", "已达本轮上限", "已达本轮唤醒上限 · 等待远端同步或下次重置", "已达本轮上限 · 满额未计时"
        closed_attempted = (
            st == "closed"
            and (
                eff_out in ("sent", "uncertain", "unstarted_limit")
                or (attempts > 0 and eff_out not in (
                    "unstarted_retry", "failed", "invalid_model",
                    "retry_closed", "mode_filtered", "target_removed", "disabled",
                ))
            )
        )
        if (st == "done" and eff_out == "uncertain") or closed_attempted:
            still_blocked = True
            if wid:
                eff_win = win_obj
                if eff_win is None and isinstance(snap, dict) and group:
                    eff_win = (((snap.get("groups") or {}).get(group) or {}).get("windows") or {}).get(wid)
                eff_anc = _window_anchor(snap, group, wid) if (isinstance(snap, dict) and group) else None
                if isinstance(eff_win, dict) or isinstance(eff_anc, dict):
                    eff_obs = obs_ts if obs_ts is not None else snapshot_observed_at(snap, ref_ts)
                    w_ctx_u = matched_wake.get("context") if isinstance(matched_wake.get("context"), dict) else {}
                    has_cov_meta = bool(
                        w_ctx_u.get("covered_windows")
                        or w_ctx_u.get("claimed_resets")
                        or w_ctx_u.get("logical_resets")
                        or w_ctx_u.get("floating_windows")
                        or w_ctx_u.get("before")
                    )
                    if has_cov_meta:
                        still_blocked = window_blocked_by_uncertain(
                            wid, eff_win, eff_obs, [matched_wake], ep_info,
                            is_floating=True, anchor_info=eff_anc,
                        )
                    elif isinstance(att_ts, int) and not isinstance(att_ts, bool) and anchor_proves_new_cycle(
                        eff_anc, eff_win, eff_obs, att=att_ts, is_floating=True,
                    ):
                        still_blocked = False
            if still_blocked:
                return "badge-amber", "结果待确认", "上次唤醒结果待确认 · 暂不自动重发", "结果待确认 · 暂不自动重发"
    return "badge-amber", "待激活计时", "待激活满额窗口 · 下次调度周期唤醒", "待唤醒 · 满额未计时"


def _floating_wake_phase(
    latest_wake, ref_ts, *, wid=None, ep_info=None, snap=None, group=None, win_obj=None, obs_ts=None,
):
    """Return (badge_cls, badge_label, preview_text) for a floating/unstarted renewing window."""
    cls, lbl, preview, _ev = _resolve_floating_wake_status(
        latest_wake, ref_ts, wid=wid, ep_info=ep_info,
        snap=snap, group=group, win_obj=win_obj, obs_ts=obs_ts,
    )
    return cls, lbl, preview


def _account_event(a, snap, ref_ts, *, latest_wakes=None):
    """One primary event, using the same snapshot, clock, and wake-state resolver in all views."""
    if a.get("trashed_at"):
        return "badge-muted", f"回收站 · {a.get('trash_reason') or '已停任务'}"
    if a.get("status") == "unavailable":
        info = describe_error(a.get("error"), account_status="unavailable")
        return "badge-err", f"{info['title']} · 已停重试" if info else "不可用 · 已停重试"
    if a.get("status") in ("needs_login", "identity_mismatch"):
        info = describe_error(a.get("error"), account_status=a.get("status"))
        return "badge-amber", f"{info['title']} · 已停重试" if info else "需要重新登录验证"
    _, cards = _available_cards(snap)
    warn_window = int(setting("expiry_warn_hours", 24) or 24) * 3600
    expiring = [c["expires"] for c in cards if c.get("expires") and ref_ts < c["expires"] <= ref_ts + warn_window]
    if expiring:
        return "badge-amber", f"重置卡 {fmt_rel(min(expiring), ref_ts)}到期"
    if not a.get("enabled", True):
        return "badge-muted", "调度已暂停"
    prov = a.get("provider")
    obs_ts = _snap_obs_ts(a, snap, ref_ts)
    targets = _renewal_targets(a, snap)
    monitored = [(g, wid, w) for g, wid, _, w in _iter_flat_windows_with_ids(snap) if not w.get("disabled")]
    monitored_in_targets = [(g, wid, w) for g, wid, w in monitored if g in targets]
    if monitored and not monitored_in_targets:
        return "badge-muted", "续订已关闭"
    renewing_triples = [(g, wid, w) for g, wid, w in monitored_in_targets if _window_renews(a, snap, g, w, targets)]
    unstarted_pairs = [
        (g, wid) for g, wid, w in renewing_triples
        if _is_window_unstarted(snap, g, wid, w, provider=prov, observed_at=obs_ts)
    ]
    if unstarted_pairs:
        wakes = (
            latest_wakes if isinstance(latest_wakes, dict)
            else (a.get("_latest_wakes") if isinstance(a.get("_latest_wakes"), dict) else {})
        )
        for ug, uwid in unstarted_pairs:
            lw = wakes.get(ug)
            ep_u = _window_floating_episode(snap, ug, uwid)
            cls, _lbl, _prev, ev_msg = _resolve_floating_wake_status(
                lw, ref_ts, wid=uwid, ep_info=ep_u, snap=snap, group=ug, obs_ts=obs_ts,
            )
            if ev_msg != "待唤醒 · 满额未计时":
                return cls, ev_msg
        return "badge-amber", "待唤醒 · 满额未计时"
    windows = [w for _, _, w in monitored_in_targets]
    exhausted = [w for w in windows if _remaining(w) == 0]
    if exhausted:
        resets = [w["reset"] for w in exhausted if w.get("reset")]
        return "badge-err", f"额度耗尽 · {fmt_rel(min(resets), ref_ts)}额度刷新" if resets else "额度耗尽 · 刷新时间未知"
    resets = [
        w["reset"] for g, wid, w in monitored_in_targets
        if w.get("reset") and not _is_window_unstarted(snap, g, wid, w, provider=prov, observed_at=obs_ts)
    ]
    if resets:
        future = [t for t in resets if t > ref_ts]
        return "badge-info", f"最近刷新 {fmt_short(min(future))}" if future else "刷新时间已到 · 待复查"
    if any(_is_window_unstarted(snap, g, wid, w, provider=prov, observed_at=obs_ts) for g, wid, w in monitored_in_targets):
        return "badge-muted", "满额未计时 · 按策略跳过"
    return "badge-muted", "额度状态未知" if windows else "等待额度快照"


def _event_badge(a, snap, ref_ts, *, latest_wakes=None):
    tone, message = _account_event(a, snap, ref_ts, latest_wakes=latest_wakes)
    return f'<span class="badge {tone}" title="{e(message)}">{e(message)}</span>'


def _renewal_targets(a, snap):
    if not a.get("wake") or not a.get("enabled", True):
        return {}
    return target_groups(a["provider"], a.get("targets"), (snap or {}).get("groups") or {})


MODE_TITLES = {"all": "5h + 周限", "weekly": "仅周限", "short": "仅 5 小时"}


def _skipped_class(a, snap, group):
    """Window class a dual pool does not renew ("short" for weekly-only, "long" for 5h-only), else None."""
    windows = structural_windows(snap, group)
    mode = refresh_mode(a.get("window_modes"), group)
    if mode == "all" or pool_kind(windows, include_disabled=True) != "both":
        return None
    return "short" if mode == "weekly" else "long"


def _weekly_only(a, snap, group):
    """Mode title when this pool renews only one window class (kept for older call sites), else None."""
    skipped = _skipped_class(a, snap, group)
    return None if skipped is None else MODE_TITLES["weekly" if skipped == "short" else "short"]


def _window_renews(a, snap, group, w, targets):
    if group not in targets:
        return False
    skipped = _skipped_class(a, snap, group)
    return not (skipped and window_class(w) == skipped)


def _renewal_marker(a, snap, group, w, targets):
    if group not in targets:
        return '<span class="renewal-off">已关闭</span>'
    skipped = _skipped_class(a, snap, group)
    if skipped and window_class(w) == skipped:
        title = _weekly_only(a, snap, group)
        return f'<span class="renewal-off" data-tip="该池设置为{e(title)}，此窗口刷新时跳过自动续订">{e(title)}</span>'
    return ""


def _available_cards(snap):
    if not isinstance(snap, dict):
        return 0, []
    cards = [c for c in (snap.get("cards") or []) if isinstance(c, dict)]
    avail = [c for c in cards if str(c.get("status") or "").lower() in ("available", "active", "ready", "unused") or not c.get("status")]
    raw_cnt = snap.get("card_count")
    count = int(raw_cnt) if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) else len(avail)
    avail.sort(key=lambda c: c.get("expires") or 10**18)
    return count, avail


def _claude_inventory_state(snap):
    """Return (confirmed_uses, has_unknown_uses, incomplete_list) for a Claude snapshot."""
    if not isinstance(snap, dict):
        return 0, False, False
    program = snap.get("reset_program")
    cards = [c for c in (snap.get("cards") or ()) if isinstance(c, dict) and c.get("type") == "claudeLimitReset"]
    raw_cnt = snap.get("card_count")
    confirmed = int(raw_cnt) if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) else 0
    has_unknown = any(
        c.get("status") != "used" and (c.get("uses_left") is None or isinstance(c.get("uses_left"), bool))
        for c in cards
    )
    incomplete = isinstance(program, dict) and (program.get("grants_present") is False or program.get("grants_complete") is False)
    return confirmed, has_unknown, incomplete


def _fetch_all_accounts(db, fallback_account=None):
    rows = db.execute(
        """SELECT a.*, s.data AS snap FROM accounts a LEFT JOIN snapshots s ON s.id=a.last_snapshot
           ORDER BY a.provider, a.name LIMIT 500"""
    ).fetchall()
    if not rows and fallback_account is not None:
        rows = [dict(fallback_account, snap=fallback_account.get("snap") or {})]
    active = [r for r in rows if not r.get("trashed_at")]
    trashed = [r for r in rows if r.get("trashed_at")]
    wakes_map = _fetch_latest_pool_wakes_map(db, active)
    if wakes_map:
        for r in active:
            if isinstance(r, dict) and r.get("name") in wakes_map:
                r["_latest_wakes"] = wakes_map[r["name"]]
    return active, trashed


def _fetch_rail_accounts(db, fallback_account=None):
    active, _ = _fetch_all_accounts(db, fallback_account=fallback_account)
    return active


def _plan_of(row):
    return normalize_plan_badge(row.get("provider"), (row.get("snap") or {}).get("plan")) or "未识别套餐"


def _is_stopped_due(due_at):
    return bool(due_at and int(due_at) >= STOPPED_DUE_AT // 2)


def _trash_confirm_modal(a, disp, csrf, *, back="/", scope="card", trigger_label="移入回收站", trigger_cls="btn-sm btn-danger"):
    name = a["name"]
    info = describe_error(a.get("error"), account_status=a.get("status"))
    default_reason = f"{info['title']} ({info['tag']})" if info else ""
    fid = f'f-{e(modal_id("trash", scope, name))}'
    body = (
        f"<p>确认停止账号 <strong>{e(disp)}</strong>（<code>{e(short_account_id(name))}</code>）的全部进行中/待执行任务，并将其移入<strong>回收站</strong>？</p>"
        "<p class='muted small'>移入后将立即停止定时采集、唤醒与重置卡操作；本机隔离凭据与历史记录仍保留在回收站中，可随时恢复或彻底删除。</p>"
        f'<label style="display:block;margin-top:8px">移入原因备注（选填）'
        f'<input name="reason" form="{fid}" maxlength="160" style="width:100%;margin-top:4px" '
        f'value="{e(default_reason)}" placeholder="如：工作区已停用 / 订阅到期 / 被移出团队"></label>'
    )
    confirm_form = (
        f'<form id="{fid}" method="post" action="/trash-account" class="inline-form">'
        + field("csrf", csrf) + field("name", name) + field("confirm", "on") + field("back", back)
        + f'<button type="submit" class="btn-sm btn-danger">{icon("trash")}确认停止任务并移入回收站</button></form>'
    )
    return confirm_modal(
        modal_id("trash", scope, name),
        trigger_label,
        "停止全部任务并移入回收站",
        body,
        confirm_form,
        trigger_cls=trigger_cls,
        trigger_ico="trash",
        trigger_tip="停止该账号所有排队/执行中任务并移入回收站（保留凭据，可随时恢复）",
        tone="warn",
    )


def _remove_confirm_modal(a, disp, csrf, *, back="/", scope="maint", trigger_label="彻底删除账号"):
    name = a["name"]
    body = (
        f"<p>确认<strong>永久删除</strong>账号 <strong>{e(disp)}</strong>（<code>{e(name)}</code>）？</p>"
        "<p class='crit-txt small'><strong>警告：此操作不可恢复！</strong>将同时擦除数据库中的额度快照、唤醒/兑换记录、重定向映射，并清理服务器上的隔离登录凭据。</p>"
        "<p class='muted small'>若仅因工作区停用或订阅到期暂不使用，建议优先选择「移入回收站」。</p>"
    )
    trashed_field = field("expected_trashed_at", str(a.get("trashed_at") or "")) if scope == "trash" and a.get("trashed_at") is not None else ""
    confirm_form = form(
        "/remove-account",
        field("confirm", "on") + field("back", back) + trashed_field
        + f'<button type="submit" class="btn-sm btn-danger">{icon("trash")}确认永久删除</button>',
        csrf,
        name,
        cls="inline-form",
    )
    return confirm_modal(
        modal_id("rm", scope, name),
        trigger_label,
        "彻底删除账号与隔离凭据",
        body,
        confirm_form,
        trigger_cls="btn-sm btn-danger",
        trigger_ico="trash",
        trigger_tip="永久删除数据库记录并擦除本机隔离凭据（不可撤销）",
        tone="danger",
    )


def _stop_tasks_confirm_modal(a, disp, csrf, *, back="/", scope="maint", trigger_label="停止全部任务并暂停"):
    name = a["name"]
    body = (
        f"<p>确认立即关闭账号 <strong>{e(disp)}</strong>（<code>{e(short_account_id(name))}</code>）的所有排队中唤醒/兑换任务，并暂停自动调度？</p>"
        "<p class='muted small'>账号仍留在主列表中，后续可随时重新打开「账号调度」开关恢复。</p>"
    )
    confirm_form = form(
        "/stop-tasks",
        field("confirm", "on") + field("back", back)
        + f'<button type="submit" class="btn-sm btn-danger">{icon("stop")}确认停止任务并暂停</button>',
        csrf,
        name,
        cls="inline-form",
    )
    return confirm_modal(
        modal_id("stop", scope, name),
        trigger_label,
        "停止账号全部任务并暂停调度",
        body,
        confirm_form,
        trigger_cls="btn-sm btn-sec",
        trigger_ico="stop",
        tone="warn",
    )


def _quota_window_summary(snap, ref_ts, *, provider=None, observed_at=None):
    """Extract readable (short_5h_text, weekly_text) from a snapshot for confirmation modals."""
    obs_ts = snapshot_observed_at(snap, observed_at if observed_at is not None else ref_ts)
    short_bits = []
    weekly_bits = []
    for group, wid, wtitle, w in _iter_flat_windows_with_ids(snap):
        if w.get("disabled"):
            continue
        rem = _remaining(w)
        if rem is not None and w.get("unit") == "fraction":
            pct_txt = f"{round(float(rem) * 100)}%"
        elif rem is not None:
            pct_txt = f"{rem:g}"
        else:
            pct_txt = "未知"
        rst = w.get("reset")
        if _is_window_unstarted(snap, group, wid, w, provider=provider, observed_at=obs_ts):
            rst_txt = "（满额待激活）"
        elif rst and rst > ref_ts:
            rst_txt = f"（{fmt_short(rst)} · {fmt_rel(rst, ref_ts)}刷新）"
        else:
            rst_txt = ""
        item = f"{pct_txt}{rst_txt}"
        mins = _window_minutes(w)
        wlbl = humanize_window_label(w.get("label") or wtitle)
        is_week = (mins != 10**9 and mins > 1440) or ("周" in wlbl)
        if is_week:
            weekly_bits.append((group, wlbl, item))
        else:
            short_bits.append((group, wlbl, item))

    def _fmt_bits(bits):
        if not bits:
            return "暂无快照数据"
        if len(bits) == 1:
            return bits[0][2]
        return "；".join(f"{g} {it}" for g, _wl, it in bits[:2])

    return _fmt_bits(short_bits), _fmt_bits(weekly_bits)


def _redeem_confirm_modal(
    a,
    snap,
    card_obj,
    csrf,
    ref_ts,
    *,
    scope,
    trigger_label,
    trigger_cls="btn-sm btn-sec",
    trigger_tip="",
    card_id_field=True,
):
    """Secondary confirmation modal for Codex reset card redemption / Claude limit reset usage."""
    name = a["name"]
    prov = a.get("provider")
    disp = format_account_display(a, snap)
    c = card_obj if isinstance(card_obj, dict) else {}
    cid_raw = str(c.get("id") or "").strip()
    cid_show = cid_raw or "最早到期可用卡（自动选择）"
    exp = c.get("expires")
    exp_txt = f"{fmt(exp)}（{fmt_rel(exp, ref_ts)}）" if exp else "无固定到期时间 / 未知"
    short_txt, weekly_txt = _quota_window_summary(snap, ref_ts, provider=prov, observed_at=_snap_obs_ts(a, snap, ref_ts))
    if prov == "claude":
        title = "确认使用限额重置"
        id_label = "权益 ID"
        what = "限额重置"
        confirm_lbl = "确认立即使用"
        clears = _claude_limits_text(c.get("clears")) if c.get("clears") else (
            {"session": "5h 会话", "weekly": "周额度", "full": "全部限额"}.get(c.get("reset_type"), "对应限额窗口")
        )
        grant_lbl = str(c.get("label") or "").strip()
        id_html = (f"<strong>{e(grant_lbl)}</strong> · <code>{e(cid_show)}</code>" if grant_lbl else f"<code>{e(cid_show)}</code>")
        effect_txt = f"立即消耗 1 次限额重置，预计重置：{clears}，随后刷新最新额度并按当前续订策略处理。"
    else:
        title = "确认提前兑换重置卡"
        id_label = "卡片 ID"
        what = "重置卡"
        confirm_lbl = "确认立即兑换"
        id_html = f"<code>{e(cid_show)}</code>"
        effect_txt = "立即消耗此重置卡，重置 5h 会话与周额度窗口，随后自动刷新最新额度并按当前续订策略激活新计时。"
    body = (
        f'<p class="crit-txt small" style="margin-bottom:10px"><strong>注意：</strong>{what}属于稀缺且不可逆权益，确认后将立即消耗且无法撤回。</p>'
        '<dl class="kv">'
        f'<dt>账号</dt><dd><strong>{e(disp)}</strong></dd>'
        f'<dt>{e(id_label)}</dt><dd>{id_html}</dd>'
        f'<dt>到期时间</dt><dd>{e(exp_txt)}</dd>'
        f'<dt>当前 5h 剩余</dt><dd>{e(short_txt)}</dd>'
        f'<dt>当前周额度剩余</dt><dd>{e(weekly_txt)}</dd>'
        f'<dt>预计效果</dt><dd>{e(effect_txt)}</dd>'
        '</dl>'
    )
    hidden = field("confirm", "on") + (field("card_id", cid_raw) if (card_id_field and cid_raw) else "")
    confirm_form = form(
        "/redeem-now",
        hidden + f'<button type="submit" class="btn-sm btn-danger">{icon("card")}{e(confirm_lbl)}</button>',
        csrf,
        name,
        cls="inline-form",
    )
    return confirm_modal(
        modal_id("redeem", scope, name, cid_raw or "next"),
        trigger_label,
        title,
        body,
        confirm_form,
        trigger_cls=trigger_cls,
        trigger_tip=trigger_tip,
        tone="danger",
    )


def _error_banner_html(a, csrf, *, compact=False, back="/", live=None):
    info = describe_error(a.get("error"), account_status=a.get("status"))
    if not info:
        return ""
    snap = a.get("snap") or {}
    disp = format_account_display(a, snap)
    stopped = (not info["retryable"]) or a.get("status") in ("unavailable", "needs_login", "identity_mismatch") or not a.get("enabled", True) or _is_stopped_due(a.get("due_at"))
    retry_badge = (
        '<span class="badge badge-err">已停止自动重试</span>'
        if stopped else
        f'<span class="badge badge-amber">退避重试中（第 {int(a.get("failures") or 1)} 次）</span>'
    )
    code_pill = f'<code title="错误码 / HTTP 状态">{e(info["tag"])}</code>' if info.get("tag") else ""
    btns = []
    if can("operate") and not a.get("trashed_at"):
        if info["severity"] == "auth":
            if live and live.get("status") == "waiting" and live.get("url"):
                target_attr = "" if live.get("auto_callback") else ' target="_blank" rel="noreferrer"'
                btns.append(f'<a class="btn-sm" href="{e(live["url"])}"{target_attr}>{icon("link")}打开官方授权页</a>')
            elif a.get("runner") == RUNNER:
                btns.append(form(
                    "/login",
                    field("mode", DEFAULT_MODES.get(a.get("provider"), "browser"))
                    + field("go", "1")
                    + f'<button class="btn-sm">{icon("key")}去重新授权</button>',
                    csrf,
                    a["name"],
                    cls="inline-form",
                ))
            else:
                btns.append(f'<a class="btn-sm btn-sec" href="/account?{e(urlencode({"name": a["name"]}))}#login">{icon("key")}去重新授权</a>')
        btns.append(_trash_confirm_modal(
            a, disp, csrf, back=back, scope="err-" + ("card" if compact else "top"),
            trigger_label="移入回收站", trigger_cls="btn-sm btn-sec" if info["severity"] != "terminal" else "btn-sm btn-danger",
        ))
    raw_html = ""
    if info.get("raw") and not compact:
        raw_html = f'<details><summary>原始错误摘要（已脱敏）</summary><code>{e(info["raw"])}</code></details>'
    return (
        f'<div class="err-banner tone-{e(info["tone"])}" style="margin-top:{"0" if compact else "10px"}">'
        f'<div class="err-banner-top">'
        f'<span class="err-banner-title">{icon("alert")}{e(info["title"])} {code_pill} {retry_badge}</span>'
        + (f'<span class="btn-row">{"".join(btns)}</span>' if btns else "")
        + f'</div><div class="err-banner-advice">{e(info["advice"])}</div>{raw_html}</div>'
    )


def _format_catalog_errors_html(errs):
    return "、".join(f"<code>{e(k)}</code> ({e(v)})" for k, v in sorted((errs or {}).items()))


def _format_catalog_errors_text(errs):
    return "、".join(f"{k} ({v})" for k, v in sorted((errs or {}).items()))


def _price_source_label(rate):
    origin = (rate or {}).get("origin") or ""
    if origin in ("openrouter_api", "openrouter_fallback"):
        return "公开 API 价表（OpenRouter）"
    if origin == "stale_cache":
        return "缓存官方价表（待更新）"
    return "官方价表"


def _describe_model_advisory(group, selection):
    """Return (tone, short_tag, plain_tip, html_msg) for a pool selection advisory, or None."""
    if not isinstance(selection, dict):
        return None
    adv = selection.get("advisory")
    if not isinstance(adv, dict) or not adv.get("code"):
        return None
    code = adv["code"]
    tone = adv.get("tone") or "warn"
    model = selection.get("model") or ""
    suggested = adv.get("suggested") if isinstance(adv.get("suggested"), dict) else None
    sug_html = ""
    sug_plain = ""
    if suggested and suggested.get("model"):
        sm = suggested["model"]
        sr = suggested.get("api_price") if isinstance(suggested.get("api_price"), dict) else None
        price_txt = f'（${sr["input"]}/${sr["output"]}）' if sr and sr.get("input") and sr.get("output") else ""
        sug_html = f'，组内可选替代 <code>{e(sm)}</code>{e(price_txt)}'
        sug_plain = f"，组内可选替代 {sm}{price_txt}"

    errs = adv.get("errors") if isinstance(adv.get("errors"), dict) else {}
    err_html = f"（{_format_catalog_errors_html(errs)}）" if errs else ""
    err_plain = f"（{_format_catalog_errors_text(errs)}）" if errs else ""
    flag_txt = " / ".join(adv.get("flags") or ())

    if code == "catalog_degraded_sticky":
        extra_h = f"（同时带有 {e(flag_txt)} 标记）" if flag_txt else ""
        extra_p = f"（同时带有 {flag_txt} 标记）" if flag_txt else ""
        return (
            tone,
            "沿用原模型",
            f"官方价表同步异常{err_plain}，已沿用上次可用模型 {model}{extra_p} 继续自动刷新；价表恢复后自动重新比价。",
            f"官方价表同步异常{err_html}，已沿用上次可用模型 <code>{e(model)}</code>{extra_h} 继续自动刷新，额度刷新不受影响；价表恢复后自动重新比价。",
        )
    if code == "prior_retiring":
        return (
            tone,
            "模型临期 · 沿用中",
            f"原唤醒模型 {model} 已进入临期/弃用状态（{flag_txt or 'retiring'}），暂无更低价替代；已先沿用原模型保证刷新不中断{sug_plain}。",
            f"原唤醒模型 <code>{e(model)}</code> 已进入临期/弃用状态（<code>{e(flag_txt or 'retiring')}</code>），暂无更低价替代；已先沿用原模型保证刷新继续{sug_html}，建议按需确认或切换。",
        )
    if code == "prior_unpriced":
        return (
            tone,
            "缺参考价 · 沿用中",
            f"原唤醒模型 {model} 暂未匹配到最新官方参考价，已先沿用原模型继续刷新{sug_plain}。",
            f"原唤醒模型 <code>{e(model)}</code> 暂未匹配到最新官方参考价，已先沿用原模型继续刷新{sug_html}，建议核对或手动指定。",
        )
    if code == "model_change_sticky":
        return (
            tone,
            "模型状态变更",
            f"原唤醒模型 {model} 的状态标签有变更（{flag_txt}），但未确认存在更低价替代；已先沿用原模型继续刷新{sug_plain}。",
            f"原唤醒模型 <code>{e(model)}</code> 的状态标签有变更（<code>{e(flag_txt)}</code>），但未确认存在更低价替代；已先沿用原模型继续刷新{sug_html}。",
        )
    if code == "switched_after_prior_unavailable":
        prev_m = adv.get("previous_model") or ""
        why = "被上游拒绝" if adv.get("rejected") else "已下线或移出列表"
        return (
            tone,
            "已自动切换",
            f"原唤醒模型 {prev_m} {why}，已自动切换为 {model} 继续刷新。",
            f"原唤醒模型 <code>{e(prev_m)}</code> {why}，已自动切换为 <code>{e(model)}</code> 继续刷新。",
        )
    if code == "catalog_fallback_selection":
        src_desc = "公开 JSON 价表（OpenRouter）" if adv.get("catalog_status") in ("fallback_json", "api_primary") else "缓存价表"
        return (
            tone,
            "使用备用价表",
            f"官方价表同步异常{err_plain}，当前依据{src_desc}选用 {model} 继续刷新；官方价表恢复后自动复核。",
            f"官方价表同步异常{err_html}，当前依据{src_desc}选用 <code>{e(model)}</code> 继续刷新；官方价表恢复后自动复核。",
        )
    if code in ("only_retiring_available", "only_retiring_unpriced"):
        return (
            tone,
            "仅余临期模型",
            f"该额度池目前仅剩临期/弃用模型，已暂选 {model} 保持自动刷新，请关注新模型替代。",
            f"该额度池目前仅剩临期/弃用模型，已暂选 <code>{e(model)}</code> 保持自动刷新，请关注替代模型并按需手动切换。",
        )
    if code == "unpriced_fallback":
        return (
            tone,
            "暂缺参考价",
            f"暂未匹配到该额度池的公开参考价，已暂选最低推理档 {model} 保持自动刷新，建议核对或手动指定。",
            f"暂未匹配到该额度池的公开参考价，已暂选最低推理档 <code>{e(model)}</code> 保持自动刷新，建议确认或手动指定模型。",
        )
    if code == "pinned_retired":
        return (
            "err",
            "固定模型已下线",
            f"手动固定的模型 {model} 在官方列表中已下线，建议尽快更换或切回自动选择。",
            f"手动固定的模型 <code>{e(model)}</code> 在官方列表中已下线，可能导致刷新失败，建议尽快更换或切回自动选择。",
        )
    if code == "pinned_retiring":
        return (
            "warn",
            "固定模型临期",
            f"手动固定的模型 {model} 已进入临期/弃用列表，目前仍按配置沿用，建议择机更换。",
            f"手动固定的模型 <code>{e(model)}</code> 已进入临期/弃用列表（<code>{e(flag_txt or 'retiring')}</code>），目前仍按配置沿用，建议择机更换。",
        )
    if code == "pinned_missing":
        return (
            "warn",
            "固定模型不在列表",
            f"手动固定的模型 {model} 当前未出现在账号模型列表中，已保留原配置，请核对是否可用。",
            f"手动固定的模型 <code>{e(model)}</code> 当前未出现在账号模型列表中，已保留原配置，建议核对或更换。",
        )
    return None


def _account_pool_advisories(a, snap):
    """Collect [(group, selection, advisory_tuple)] and waiting_groups for an account's renewing pools."""
    if a.get("trashed_at") or not a.get("enabled", True) or not a.get("wake"):
        return [], []
    if a.get("status") not in ("ready", None, ""):
        return [], []
    groups = (snap or {}).get("groups") or {}
    if not groups:
        return [], []
    resolved = effective_targets(
        a["provider"], a.get("targets"), snap, wake_models=a.get("wake_models"),
        now_ts=now(), catalog_hash=str((snap or {}).get("catalog_hash") or ""),
        plan_tag=str(a.get("plan_tag") or (snap or {}).get("plan") or ""),
    )
    advisories = []
    waiting = []
    for gname, sel in resolved.items():
        if sel is None:
            waiting.append(gname)
            continue
        desc = _describe_model_advisory(gname, sel)
        if desc:
            advisories.append((gname, sel, desc))
    return advisories, waiting


def _catalog_error_callout_html(db, rail_rows, *, account=None):
    """Warn clearly when official price/lifecycle catalog sync fails or models enter retiring/fallback states."""
    try:
        rows = db.execute("SELECT runner, errors FROM price_catalogs").fetchall()
    except Exception:
        rows = []
    err_by_runner = {
        r["runner"]: r["errors"]
        for r in (rows or ())
        if isinstance(r, dict) and r.get("runner") and isinstance(r.get("errors"), dict) and r["errors"]
    }
    if account is not None:
        prov = account.get("provider")
        if account.get("trashed_at") or not account.get("enabled", True):
            return ""
        snap = account.get("snap") or {}
        groups = snap.get("groups") or {}
        models = snap.get("models") or []
        advisories, waiting = _account_pool_advisories(account, snap)
        parts = []
        if prov != "claude":
            req = set()
            for gname, grp in groups.items():
                req |= pool_required_sources(prov, models, gname, grp)
            if not req:
                req = {"openai"} if prov == "codex" else {"antigravity", "google", "anthropic"}
            errs = err_by_runner.get(account.get("runner")) or (snap.get("price_catalog") or {}).get("errors") or {}
            blocking = {k: v for k, v in errs.items() if k in req or k.split(":", 1)[0] in req}
            pending_groups = [g for g, d in groups.items() if isinstance(d, dict) and d.get("catalog_pending")]
            if blocking or pending_groups:
                detail = _format_catalog_errors_html(blocking)
                reason = f"官方价表/生命周期同步异常：{detail}。" if detail else "官方价表同步尚未完成。"
                if waiting:
                    wait_txt = "、".join(f"<code>{e(g)}</code>" for g in waiting)
                    parts.append(alert(
                        f'<strong>自动选模暂缓中</strong>：{reason} 以下额度池暂无可用模型（{wait_txt}），'
                        '系统每 5 分钟自动重试；也可在下方「额度池与续订」中手动指定唤醒模型。',
                        "warn",
                    ))
                else:
                    sticky_desc = "；".join(
                        f"<strong>{e(g)}</strong> 使用 <code>{e(sel['model'])}</code>"
                        for g, sel, _ in advisories
                        if (sel.get("advisory") or {}).get("code") in ("catalog_degraded_sticky", "catalog_fallback_selection")
                    )
                    api_primary_active = (
                        "openrouter" not in errs
                        and not pending_groups
                        and any(
                            isinstance(d, dict) and d.get("catalog_status") == "api_primary"
                            for d in groups.values()
                        )
                    )
                    if api_primary_active and not sticky_desc:
                        parts.append(alert(
                            f'<strong>公开 API 价表正常运行中</strong>：官方补充文档（{detail}）暂未同步，'
                            '当前以公开 API 价表（OpenRouter）为主正常比价与自动刷新，系统将按周期自动重试补充校验。',
                            "info",
                        ))
                    else:
                        keep_txt = f"当前已自动延续刷新（{sticky_desc}），额度刷新不受影响；" if sticky_desc else "已沿用原有模型或公开 API 价表继续自动刷新，额度刷新不受影响；"
                        parts.append(alert(
                            f'<strong>价表同步异常</strong>：{reason} {keep_txt}系统每 5 分钟自动重试，恢复后自动重新比价。',
                            "warn",
                        ))
        non_cat_advisories = [
            (g, sel, desc) for g, sel, desc in advisories
            if (sel.get("advisory") or {}).get("code") not in ("catalog_degraded_sticky", "catalog_fallback_selection")
        ]
        if non_cat_advisories:
            tone = "err" if any(d[0] == "err" for _, _, d in non_cat_advisories) else "warn"
            lines = "".join(
                f'<li><strong>{e(g)}</strong>：{desc[3]}</li>'
                for g, _, desc in non_cat_advisories
            )
            parts.append(alert(
                f'<strong>唤醒模型变更与临期提示</strong>：<ul style="margin:6px 0 0 18px;padding:0">{lines}</ul>',
                tone,
            ))
        return "".join(parts)

    parts = []
    affected_providers = []
    blocking_details = {}
    any_waiting = False
    model_notices = []

    for prov in ("codex", "antigravity"):
        active_prov = [
            r for r in rail_rows
            if r.get("provider") == prov and r.get("enabled", True) and r.get("wake") and r.get("status") == "ready"
        ]
        if not active_prov:
            continue
        prov_errs = {}
        prov_affected = 0
        for r in active_prov:
            snap = r.get("snap") or {}
            groups = snap.get("groups") or {}
            models = snap.get("models") or []
            req = set()
            for gname, grp in groups.items():
                req |= pool_required_sources(prov, models, gname, grp)
            if not req:
                req = {"openai"} if prov == "codex" else {"antigravity", "google", "anthropic"}
            errs = err_by_runner.get(r.get("runner")) or (snap.get("price_catalog") or {}).get("errors") or {}
            matched = {k: v for k, v in errs.items() if k in req or k.split(":", 1)[0] in req}
            if matched:
                prov_affected += 1
                prov_errs.update(matched)
            _, waiting = _account_pool_advisories(r, snap)
            if waiting:
                any_waiting = True
        if prov_errs:
            affected_providers.append(f"{provider_title(prov)}（{prov_affected} 个账号）")
            blocking_details.update(prov_errs)

    if affected_providers:
        src_txt = _format_catalog_errors_html(blocking_details)
        openrouter_ok = not any("openrouter" in (e_map or {}) for e_map in err_by_runner.values())
        if any_waiting:
            tail = "部分缺少可用模型的额度池暂缓等待恢复，其余账号已沿用原模型或公开 API / 缓存价表继续自动刷新；系统每 5 分钟自动重试。"
            parts.append(alert(
                f'<strong>官方价表同步异常</strong>（{src_txt}）：涉及 {" / ".join(e(x) for x in affected_providers)}。{tail}',
                "warn",
            ))
        elif openrouter_ok:
            parts.append(alert(
                f'<strong>公开 API 价表正常运行中</strong>：官方补充文档（{src_txt}）暂未同步（涉及 {" / ".join(e(x) for x in affected_providers)}），'
                '当前以 OpenRouter 公开 API 价表为主正常比价，不影响自动刷新，系统将自动重试校验。',
                "info",
            ))
        else:
            tail = "受影响账号已沿用原模型或缓存价表继续自动刷新，额度刷新不受影响；系统每 5 分钟自动重试，恢复后自动重新比价。"
            parts.append(alert(
                f'<strong>官方价表同步异常</strong>（{src_txt}）：涉及 {" / ".join(e(x) for x in affected_providers)}。{tail}',
                "warn",
            ))

    for r in rail_rows:
        snap = r.get("snap") or {}
        advisories, _ = _account_pool_advisories(r, snap)
        non_cat = [
            (g, sel, desc) for g, sel, desc in advisories
            if (sel.get("advisory") or {}).get("code") not in ("catalog_degraded_sticky", "catalog_fallback_selection")
        ]
        if non_cat:
            disp = format_account_display(r, snap)
            href = "/account?" + urlencode({"name": r["name"]}) + "#quota"
            tags = "、".join(f"{g}（{desc[1]}）" for g, _, desc in non_cat)
            tone = "err" if any(desc[0] == "err" for _, _, desc in non_cat) else "warn"
            model_notices.append((tone, f'<a href="{e(href)}"><strong>{e(disp)}</strong></a>：{e(tags)}'))
    if model_notices:
        banner_tone = "err" if any(t == "err" for t, _ in model_notices) else "warn"
        shown = "；".join(txt for _, txt in model_notices[:5])
        more = f" 等 {len(model_notices)} 个账号" if len(model_notices) > 5 else ""
        parts.append(alert(
            f'<strong>唤醒模型变动提醒</strong>：{shown}{e(more)}。系统已优先沿用原有可用模型保持刷新，请点击对应账号确认或按需切换。',
            banner_tone,
        ))
    return "".join(parts)


def _reauth_callout_html(rail_rows, csrf, *, back="/", devices=None):
    """Top-level attention banner for needs_login / identity_mismatch accounts with one-click reauth."""
    reauth_rows = [
        r for r in rail_rows
        if r.get("status") in ("needs_login", "identity_mismatch") and not r.get("trashed_at")
    ]
    if not reauth_rows:
        return ""
    att_total = sum(1 for r in rail_rows if r.get("status") in ATTENTION_STATUSES and not r.get("trashed_at"))
    samples = []
    btns = []
    operate = can("operate")
    for idx, r in enumerate(reauth_rows):
        disp = format_account_display(r, r.get("snap") or {})
        short_disp = account_primary_name(r, r.get("snap") or {})
        st = r.get("status")
        reason_txt = "需重新授权登录" if st == "needs_login" else "身份或工作区变更待确认"
        if idx < 3:
            samples.append(f'<a href="/account?{e(urlencode({"name": r["name"]}))}"><strong>{e(disp)}</strong></a>（{reason_txt}）')
        if idx < 3:
            suffix = "" if len(reauth_rows) == 1 else f" · {short_disp}"
            if st == "identity_mismatch":
                btns.append(
                    f'<a class="btn-sm" href="/account?{e(urlencode({"name": r["name"]}))}#top">'
                    f'{icon("alert")}确认身份变更{e(suffix)}</a>'
                )
            elif operate:
                live = devices.current(r["name"]) if devices is not None else None
                if live and live.get("status") == "waiting" and live.get("url"):
                    target_attr = "" if live.get("auto_callback") else ' target="_blank" rel="noreferrer"'
                    btns.append(
                        f'<a class="btn-sm" href="{e(live["url"])}"{target_attr}>'
                        f'{icon("link")}打开授权页{e(suffix)}</a>'
                    )
                elif r.get("runner") == RUNNER:
                    btns.append(form(
                        "/login",
                        field("mode", DEFAULT_MODES.get(r.get("provider"), "browser"))
                        + field("go", "1")
                        + f'<button class="btn-sm">{icon("key")}去重新授权{e(suffix)}</button>',
                        csrf,
                        r["name"],
                        cls="inline-form",
                    ))
                else:
                    btns.append(
                        f'<a class="btn-sm" href="/account?{e(urlencode({"name": r["name"]}))}#login">'
                        f'{icon("key")}去重新授权{e(suffix)}</a>'
                    )
            else:
                btns.append(
                    f'<a class="btn-sm btn-sec" href="/account?{e(urlencode({"name": r["name"]}))}#login">'
                    f'{icon("key")}查看详情{e(suffix)}</a>'
                )
    more = f" 等 {len(reauth_rows)} 个账号" if len(reauth_rows) > 3 else ""
    btns.append(f'<a class="btn-sm btn-sec" href="/accounts?status=attention">查看全部需处理（{att_total}）</a>')
    return alert(
        f'检测到 {len(reauth_rows)} 个账号需要重新授权或确认身份：{", ".join(samples)}{e(more)}。'
        '系统已暂停其自动重试，重新授权后即可恢复调度。'
        f'<div class="btn-row" style="margin-top:8px">{"".join(btns)}</div>',
        "err",
        "key",
    )


def _unavailable_callout_html(rail_rows, csrf, *, back="/"):
    unavail = [r for r in rail_rows if r.get("status") == "unavailable" and not r.get("trashed_at")]
    if not unavail:
        return ""
    samples = []
    for r in unavail[:3]:
        disp = format_account_display(r, r.get("snap") or {})
        info = describe_error(r.get("error"), account_status="unavailable")
        samples.append(f"<strong>{e(disp)}</strong>（{e(info['title'] if info else '不可用')}）")
    more = f" 等 {len(unavail)} 个账号" if len(unavail) > 3 else ""
    btns = [f'<a class="btn-sm btn-sec" href="/accounts?status=unavailable">筛选查看（{len(unavail)}）</a>']
    if can("operate"):
        btns.append(confirm_modal(
            modal_id("trash-unavail"),
            f"一键移入回收站（{len(unavail)}）",
            f"将 {len(unavail)} 个不可用账号移入回收站",
            "<p>将当前所有标记为「不可用 · 已停重试」的账号（如工作区已停用、订阅到期、被移出团队或连续失败熔断）停止全部排队任务并移入回收站。</p>"
            "<p class='muted small'>隔离凭据保留在回收站内，后续可随时单独恢复或彻底清理。</p>",
            form("/trash-unavailable", field("confirm", "on") + field("back", back)
                 + f'<button class="btn-sm btn-danger">{icon("trash")}确认移入回收站</button>', csrf, cls="inline-form"),
            trigger_cls="btn-sm btn-danger",
            trigger_ico="trash",
            tone="warn",
        ))
    return alert(
        f'检测到 {len(unavail)} 个不可用账号：{", ".join(samples)}{e(more)}。系统已自动停止其重试与排队任务。'
        f'<div class="btn-row" style="margin-top:8px">{"".join(btns)}</div>',
        "err",
    )


def _render_workbench(rail_rows, stage_html, csrf, *, active_view="overview", active_account="", ref_ts=None, trashed_count=0):
    if ref_ts is None:
        ref_ts = now()
    ready_n = sum(1 for r in rail_rows if r.get("enabled", True) and r.get("status") == "ready")
    await_n = sum(1 for r in rail_rows if r.get("status") == "awaiting_login")
    total_cards = sum(_available_cards(r.get("snap"))[0] for r in rail_rows if r.get("provider") in CARD_PROVIDERS)

    ov_cls = "rail-overview active" if active_view == "overview" else "rail-overview"
    rail_parts = [
        f'<a class="{ov_cls}" href="/">'
        f'<span>全局调度总览</span>'
        f'<span class="badge badge-teal">{ready_n} 就绪 · {await_n} 待授权</span></a>',
        '<form method="get" action="/accounts" class="rail-search">'
        '<input type="search" name="q" placeholder="搜索邮箱 / 备注 / ID" aria-label="搜索账号">'
        '</form>',
    ]
    if total_cards:
        rail_parts.append(f'<div style="margin:0 2px 6px"><span class="badge badge-amber">{icon("card")}重置卡池共 {total_cards} 张</span></div>')

    for prov in PROVIDERS:
        group_items = [r for r in rail_rows if r.get("provider") == prov]
        if not group_items:
            continue
        rail_parts.append(
            f'<div class="rail-group-title"><span>{prov_badge(prov)}</span>'
            f'<a class="faint small" href="/accounts?provider={e(prov)}">{len(group_items)} 个账号</a></div>'
        )
        plans = {}
        for r in group_items:
            plans.setdefault(_plan_of(r), []).append(r)
        multi_plan = len(plans) > 1
        for plan_name in sorted(plans, key=lambda p: (p == "未识别套餐", p)):
            if multi_plan:
                rail_parts.append(f'<div class="rail-plan">{e(plan_name)} · {len(plans[plan_name])}</div>')
            for r in plans[plan_name]:
                rail_parts.append(_rail_item(r, prov, active_account, ref_ts))

    box_btns = []
    if can("operate"):
        box_btns.append(f'<a class="btn btn-sm" href="/connect">{icon("plus")}登录 / 导入账号</a>')
        box_btns.append(f'<a class="btn btn-sm btn-sec" href="/accounts?view=table">{icon("table")}批量管理</a>')
    trash_cls = "btn btn-sm " + ("btn-danger" if trashed_count and active_view != "trash" else "btn-sec")
    box_btns.append(f'<a class="{trash_cls}" href="/trash">{icon("trash")}回收站{f"（{trashed_count}）" if trashed_count else ""}</a>')
    rail_parts.append(f'<div class="rail-box">{"".join(box_btns)}</div>')
    toggle_lbl = f"切换账号（{len(rail_rows)}）"
    return (
        '<div class="workbench"><aside class="rail">'
        '<input type="checkbox" id="rail-toggle-cb" class="rail-toggle-cb sr-only">'
        f'<label for="rail-toggle-cb" class="rail-toggle"><span>{icon("users")} {e(toggle_lbl)}</span>'
        '<span class="rail-caret" aria-hidden="true">▾</span></label>'
        f'<div class="rail-body">{"".join(rail_parts)}</div>'
        f'</aside><div class="stage">{stage_html}</div></div>'
    )


def _rail_item(r, prov, active_account, ref_ts):
    rname = r["name"]
    snap = r.get("snap") or {}
    dot_cls, _ = _status_badge_html(r)
    disp = format_account_display(r, snap)
    primary = account_primary_name(r, snap)
    plan_pill = _plan_badge_html(prov, snap)
    ws_line = workspace_badge_html(r, snap, compact=True)
    item_cls = "rail-item active" if rname == active_account else "rail-item"
    wins = _iter_flat_windows(snap)[:int(setting("rail_window_count", 2) or 0)]
    mini = ""
    if wins:
        lines = []
        targets = _renewal_targets(r, snap)
        for group, wtitle, w in wins:
            prefix = f"{group} · "
            if wtitle.startswith(prefix):
                mini_label = f'<span class="mini-group">{e(group)}</span><span class="mini-period">{e(wtitle[len(prefix):])}</span>'
            else:
                mini_label = f'<span class="mini-group">{e(wtitle)}</span>'
            mini_label += _renewal_marker(r, snap, group, w, targets)
            lines.append(
                f'<div class="mini-line"><span class="mini-label" title="{e(wtitle)}">{mini_label}</span>'
                f'{_meter_html(w, small=True)}</div>'
            )
        mini = f'<div class="mini-bars">{"".join(lines)}</div>'
    card_cnt, _ = _available_cards(snap) if prov in CARD_PROVIDERS else (0, [])
    sub_badges = []
    if r.get("status") == "unavailable":
        sub_badges.append("不可用 · 已停重试")
    elif not r.get("enabled", True):
        sub_badges.append("已暂停")
    elif r.get("status") != "ready":
        sub_badges.append(LABELS.get(r.get("status"), r.get("status") or ""))
    if card_cnt:
        sub_badges.append(f"卡 ×{card_cnt}")
    sub_line = (
        f'<div class="rail-sub"><code>{e(short_account_id(rname))}</code>'
        f'<span>{e(" · ".join(x for x in sub_badges if x))}</span></div>'
        f'<div class="rail-event">{_event_badge(r, snap, ref_ts, latest_wakes=r.get("_latest_wakes"))}</div>'
    )
    return (
        f'<a class="{item_cls}" href="/account?{e(urlencode({"name": rname}))}">'
        f'<div class="rail-row-top"><span class="dot {dot_cls}"></span>'
        f'<span class="rail-title" title="{e(disp)}">{e(primary)}</span>{plan_pill}</div>'
        f'{ws_line}{mini}{sub_line}</a>'
    )


KIND_TITLES = {"both": "5h + 周限", "long": "仅周限", "short": "仅 5 小时", "other": "额度池"}
KIND_TIPS = {
    "both": "该额度池同时有 5 小时与周窗口，可选择两个都续订、仅周限或仅 5 小时",
    "long": "该额度池只有周窗口（如模型专属周上限），开启后在周窗口刷新或未计时时续订",
    "short": "该额度池只有 5 小时级窗口，开启后每次窗口刷新都会续订",
    "other": "无法识别窗口长度的额度池",
}
MODE_OPTIONS = (
    ("all", "5h+周", "任一窗口刷新都续订（默认）"),
    ("weekly", "仅周", "只在周窗口刷新或未计时时续订，5 小时刷新不单独续订"),
    ("short", "仅5h", "只在 5 小时窗口刷新时续订，周窗口刷新不单独续订"),
)
CLASS_TIPS = {
    "short": "一键开关该账号所有额度池的 5 小时窗口续订（同时含周窗口的池会切换为仅周限 / 两者）",
    "long": "一键开关该账号所有额度池的周窗口续订（同时含 5 小时窗口的池会切换为仅 5 小时 / 两者）",
}
FLAG_TIPS = {
    "enabled": "关闭后暂停该账号的采集、唤醒与兑换，凭据保留",
    "wake": "总开关：额度刷新后发送一条极简请求启动新窗口计时；各额度池可单独开关",
    "redeem": "Codex「重置卡」与 Claude「限额重置」对应同一类重置额度能力；开启后会在到期前按「临期提前量」自动使用，避免过期浪费",
    "smart_redeem": "Codex「重置卡」与 Claude「限额重置」对应同一类能力；被长时间封锁时提前使用最早到期的重置权益（Codex 方案 A / Claude 智能使用）",
}


def _pool_windows(snap, group):
    wins = ((((snap or {}).get("groups") or {}).get(group) or {}).get("windows") or {})
    rows = [(wid, w) for wid, w in wins.items() if isinstance(w, dict)]
    if not setting("show_disabled_windows", True):
        rows = [(wid, w) for wid, w in rows if not w.get("disabled")]
    return sorted(rows, key=lambda kv: (_window_minutes(kv[1]), str(kv[0])))


def _class_switches(a, snap, csrf, back, *, compact=False):
    groups = structural_groups(snap)
    out = []
    for cls, title in (("short", "5 小时续订"), ("long", "周续订")):
        state = class_state(a["provider"], a.get("targets"), a.get("window_modes"), groups, cls)
        if state is None:
            continue
        if not a.get("wake"):
            state = "off"
        out.append(qswitch(csrf, a["name"], "class", cls, state, title, tip_text=CLASS_TIPS[cls], back=back))
    return out


def _flag_switch(a, csrf, key, title, back):
    return qswitch(csrf, a["name"], "flag", key, "on" if a.get(key) else "off", title, tip_text=FLAG_TIPS[key], back=back)


def _card_display_title(a, snap):
    """Primary account title; plan pill and workspace chip are rendered distinctly beside it."""
    return account_primary_name(a, snap)


def _account_control_modal(a, snap, csrf, ref_ts, back, ctl_id, *, card_title, plan_pill):
    """Zero-script Top-Layer Popover dialog for fine-grained account switches, pool cadences & actions."""
    name = a["name"]
    prov = a["provider"]
    detail_href = "/account?" + urlencode({"name": name})
    groups = (snap.get("groups") or {})
    configured_targets = target_groups(prov, a.get("targets"), groups)
    lead_s = int(a.get("lead_seconds") or 300)
    fid = f"f-{ctl_id}"

    flag_switches = [
        switch("enabled", "账号调度", bool(a.get("enabled", True)), hint="开启采集与自动任务"),
        switch("wake", "自动唤醒", bool(a.get("wake")), hint="额度刷新后自动续订"),
    ]
    if prov in CARD_PROVIDERS:
        flag_switches.append(switch(
            "redeem",
            "临期自动兑换" if prov == "codex" else "临期自动使用",
            bool(a.get("redeem")),
            hint=f"到期前 {lead_s}s 自动使用",
        ))
        flag_switches.append(switch(
            "smart_redeem",
            "智能提前兑换" if prov == "codex" else "智能提前使用",
            bool(a.get("smart_redeem")),
            hint="长封锁时提前使用",
        ))

    pool_rows = []
    for idx, group in enumerate(groups):
        kind = pool_kind(structural_windows(snap, group), include_disabled=True)
        cur_mode = refresh_mode(a.get("window_modes"), group)
        pinned_model = configured_targets.get(group, "") if isinstance(configured_targets, dict) else ""
        hidden_row = field(f"group{idx}", group) + (field(f"model{idx}", pinned_model) if pinned_model else "")
        mode_picker = (
            seg_radio(f"mode{idx}", (("all", "5h+周"), ("weekly", "仅周"), ("short", "仅5h")), cur_mode, aria=f"{group} 刷新节奏")
            if kind == "both" else ""
        )
        pool_rows.append(
            f'<div class="ctl-pool-row">{hidden_row}'
            f'<div class="ctl-pool-info">{switch(f"use{idx}", group, group in configured_targets)}'
            f'<span class="pool-kind {kind}">{e(KIND_TITLES[kind])}</span></div>'
            f'{mode_picker}</div>'
        )

    hidden_form = (
        field("csrf", csrf)
        + field("name", name)
        + field("flags", "1")
        + field("back", back)
        + field("binding_mode", "auto" if a.get("targets") is None else "custom")
        + (field("previous_smart", "on" if a.get("smart_redeem") else "off") if prov in CARD_PROVIDERS else "")
    )
    policy_form_html = (
        f'<form id="{e(fid)}" method="post" action="/policy">{hidden_form}'
        f'<div class="ctl-sec"><div class="ctl-sec-title">账号总开关</div>'
        f'<div class="switch-grid">{"".join(flag_switches)}</div></div>'
        + (
            f'<div class="ctl-sec"><div class="ctl-sec-title">额度池与刷新节奏</div>'
            f'<div class="ctl-pools">{"".join(pool_rows)}</div></div>'
            if pool_rows else ""
        )
        + '</form>'
    )

    card_bar = ""
    if prov in CARD_PROVIDERS and (prov == "codex" or snap.get("reset_program") is not None):
        uses, avail_cards = _available_cards(snap)
        earliest = next((c.get("expires") for c in avail_cards if c.get("expires")), None)
        if prov == "codex":
            codex_usable = [
                c for c in avail_cards
                if c.get("type") in (None, "", "codexRateLimits") and (not c.get("expires") or c["expires"] > ref_ts)
            ]
            usable = codex_usable or avail_cards
            what, unit, act = "重置卡", "张", "提前兑卡"
        else:
            prog = snap.get("reset_program") or {}
            next_id = prog.get("next_grant_id")
            claude_usable = [
                c for c in avail_cards
                if c.get("usable_now") and (not next_id or c.get("id") == next_id)
                and (not c.get("expires") or c["expires"] > ref_ts)
            ]
            usable = claude_usable or [c for c in avail_cards if c.get("usable_now")]
            what, unit, act = "限额重置", "次", "立即使用"
        exp_txt = f" · 最近到期 {fmt_rel(earliest, ref_ts)}" if earliest else ""
        redeem_btn = (
            _redeem_confirm_modal(
                a, snap, usable[0], csrf, ref_ts,
                scope="ctl",
                trigger_label=act,
                trigger_cls="btn-sm btn-sec",
                trigger_tip=f"核对卡片与当前额度后{act}",
                card_id_field=bool(usable[0].get("id")),
            )
            if usable and a.get("runner") == RUNNER and a.get("status") == "ready" else ""
        )
        if prov == "claude":
            conf, has_unk, incomp = _claude_inventory_state(snap)
            if has_unk or incomp:
                bar_txt = f'已确认 <strong>{conf}</strong> {unit}可用{e(exp_txt)}' if conf > 0 else '剩余次数未知'
            else:
                bar_txt = f'<strong>{uses or 0}</strong> {unit}可用{e(exp_txt)}'
        else:
            bar_txt = f'<strong>{uses or 0}</strong> {unit}可用{e(exp_txt)}'
        card_bar = (
            f'<div class="ctl-sec"><div class="ctl-sec-title">{what}</div>'
            f'<div class="ctl-card-bar"><span>{icon("card")} {bar_txt}</span>'
            f'<div class="btn-row">{redeem_btn}<a class="btn-sm btn-sec" href="{e(detail_href)}#cards">管理明细</a></div></div></div>'
        )

    extra_ops = [
        form("/check", field("back", back) + f'<button class="btn-sm btn-sec">{icon("refresh")}检查</button>', csrf, name, cls="inline-form"),
    ]
    if a.get("runner") == RUNNER and a.get("status") == "ready":
        extra_ops.append(form("/wake-now", f'<button class="btn-sm btn-sec">{icon("zap")}唤醒实测</button>', csrf, name, cls="inline-form"))
    extra_ops.append(f'<a class="btn-sm btn-sec" href="{e(detail_href)}">完整详情</a>')

    ws_chip = workspace_badge_html(a, snap)
    return (
        f'<div id="{e(ctl_id)}" popover="auto" class="modal-dialog ctl-dialog tone-info" role="dialog" aria-labelledby="{e(ctl_id)}-t">'
        f'<div class="modal-head">{prov_badge(prov)}<h3 id="{e(ctl_id)}-t" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{e(card_title)}</h3>'
        f'{plan_pill}{ws_chip}<button type="button" class="icon-btn modal-close" popovertarget="{e(ctl_id)}" popovertargetaction="hide" aria-label="关闭弹窗">{icon("x")}</button></div>'
        f'<div class="modal-body">{policy_form_html}{card_bar}</div>'
        f'<div class="modal-foot"><div class="ctl-actions">{"".join(extra_ops)}</div>'
        f'<button type="button" class="btn-sec btn-sm" popovertarget="{e(ctl_id)}" popovertargetaction="hide">取消</button>'
        f'<button type="submit" form="{e(fid)}" class="btn-sm">保存策略</button></div></div>'
    )


def _account_overview_card(a, csrf, ref_ts, *, devices=None):
    name = a["name"]
    prov = a["provider"]
    snap = a.get("snap") or {}
    disp = format_account_display(a, snap)
    card_title = _card_display_title(a, snap)
    plan_pill = _plan_badge_html(prov, snap)
    dot_cls, status_pill = _status_badge_html(a)
    detail_href = "/account?" + urlencode({"name": name})
    back = ctx().path or "/"
    operate = can("operate")
    quick_on = operate and setting("card_quick_controls", True)
    live = devices.current(name) if devices is not None else None
    ctl_id = modal_id("ctl", name)
    has_ctl = quick_on and a.get("status") != "awaiting_login"

    tools = []
    if operate:
        tools.append(form("/check", f'<button class="icon-btn" data-tip="立即检查额度（只读采集）" aria-label="立即检查额度">{icon("refresh")}</button>'
                          + field("back", back), csrf, name, cls="qs-form"))
    needs_login = a.get("status") in ("awaiting_login", "needs_login")
    if needs_login and operate and live and live.get("status") == "waiting" and live.get("url"):
        target_attr = "" if live.get("auto_callback") else ' target="_blank" rel="noreferrer"'
        tools.append(f'<a class="icon-btn" href="{e(live["url"])}"{target_attr} data-tip="打开官方授权链接" aria-label="打开官方授权页">{icon("link")}打开授权</a>')
    elif needs_login and operate and a.get("runner") == RUNNER:
        tools.append(form(
            "/login",
            field("mode", DEFAULT_MODES.get(prov, "browser"))
            + field("go", "1")
            + f'<button class="icon-btn" data-tip="立即发起官方网页授权" aria-label="去授权登录">{icon("key")}去授权</button>',
            csrf,
            name,
            cls="qs-form",
        ))
    else:
        tools.append(f'<a class="icon-btn" href="{e(detail_href)}{"#login" if needs_login else ""}" data-tip="{"去授权登录" if needs_login else "详情与全部设置"}" '
                     f'aria-label="详情与设置">{icon("key" if needs_login else "settings")}{"去授权" if needs_login else ""}</a>')

    groups = (snap.get("groups") or {})
    targets = _renewal_targets(a, snap)
    configured_map = target_groups(prov, a.get("targets"), groups)
    card_resolved = (
        effective_targets(
            prov, a.get("targets"), snap, wake_models=a.get("wake_models"),
            now_ts=ref_ts, catalog_hash=str((snap or {}).get("catalog_hash") or ""),
            plan_tag=str(a.get("plan_tag") or (snap or {}).get("plan") or ""),
        )
        if targets and a.get("status") == "ready" else {}
    )
    limit = int(setting("card_window_limit", 0) or 0)
    pool_html, shown = [], 0
    for group in groups:
        wins = _pool_windows(snap, group)
        if limit and shown >= limit:
            break
        if limit:
            wins = wins[:max(0, limit - shown)]
        shown += len(wins)
        kind = pool_kind(structural_windows(snap, group), include_disabled=True)
        on = group in targets
        configured_on = group in configured_map
        cur_mode = refresh_mode(a.get("window_modes"), group)
        act_bits = []
        pool_adv = _describe_model_advisory(group, card_resolved.get(group)) if on else None
        if pool_adv:
            adv_cls = "badge-err" if pool_adv[0] == "err" else ("badge-amber" if pool_adv[0] == "warn" else "badge-info")
            act_bits.append(
                f'<a class="badge {adv_cls}" href="{e(detail_href)}#quota" data-tip="{e(pool_adv[2])}">{e(pool_adv[1])}</a>'
            )
        if not on:
            act_bits.append('<span class="renewal-off">已关闭</span>')
        if quick_on and a.get("status") == "ready":
            if kind == "both" and configured_on:
                mode_lbl = {"all": "5h+周", "weekly": "仅周限", "short": "仅 5h"}.get(cur_mode, "5h+周")
                act_bits.append(
                    f'<button type="button" class="chip-btn" popovertarget="{e(ctl_id)}" '
                    f'data-tip="点击打开精细控制弹窗调整续订节奏与开关">{e(mode_lbl)} ▾</button>'
                )
            act_bits.append(qswitch(
                csrf, name, "pool", group, "on" if configured_on else "off", "",
                tip_text=f"一键开关「{group}」自动续订" + ("（当前自动唤醒总开关已关闭）" if not a.get("wake") else ""),
                back=back,
                aria_label=f"开关 {group} 自动续订",
            ))
        elif on and kind == "both" and cur_mode != "all":
            act_bits.append(f'<span class="renewal-off">{e(MODE_TITLES[cur_mode])}</span>')
        rows = []
        obs_ts_card = _snap_obs_ts(a, snap, ref_ts)
        for wid, w in wins:
            marker = _renewal_marker(a, snap, group, w, targets) if on else ""
            rows.append(
                f'<div class="ac-win"><span class="lbl" title="{e(humanize_window_label(w.get("label") or wid))}">'
                f'{e(humanize_window_label(w.get("label") or wid))}</span>{_meter_html(w, small=True)}'
                f'<span class="reset">{fmt_reset_html(w.get("reset"), disabled=bool(w.get("disabled")), ref_ts=ref_ts, window=w, renewing=_window_renews(a, snap, group, w, targets), compact=True, provider=prov, observed_at=obs_ts_card, anchor=_window_anchor(snap, group, wid))}{marker}</span></div>'
            )
        pool_html.append(
            f'<div class="ac-pool{"" if on else " off"}">'
            f'<div class="ac-pool-head"><span class="ac-pool-name" title="{e(group)}">{e(group)}</span>'
            f'<div class="ac-pool-act">{"".join(act_bits)}</div></div>{"".join(rows)}</div>'
        )
    if pool_html:
        pools_block = f'<div class="ac-pools">{"".join(pool_html)}</div>'
    else:
        hint = "尚未完成登录授权，点击右上角「去授权」或在「登录与导入」中生成链接。" if a.get("status") == "awaiting_login" else "等待首次额度快照采集…"
        pools_block = f'<div class="ac-pools"><small class="muted">{e(hint)}</small></div>'

    foot_meta = []
    if prov in CARD_PROVIDERS and a.get("status") != "awaiting_login" and (prov == "codex" or snap.get("reset_program") is not None):
        uses, avail_cards = _available_cards(snap)
        earliest = next((c.get("expires") for c in avail_cards if c.get("expires")), None)
        what, unit = ("重置卡", "张") if prov == "codex" else ("限额重置", "次")
        exp_txt = f" · {fmt_rel(earliest, ref_ts)}到期" if earliest else ""
        lead_s = int(a.get("lead_seconds") or 300)
        if prov == "claude":
            conf, has_unk, incomp = _claude_inventory_state(snap)
            if has_unk or incomp:
                foot_txt = f'{what} 已确认 <strong>{conf}</strong> {unit}{e(exp_txt)}' if conf > 0 else f'{what} 未知'
            else:
                foot_txt = f'{what} <strong>{uses or 0}</strong> {unit}{e(exp_txt)}'
        else:
            foot_txt = f'{what} <strong>{uses or 0}</strong> {unit}{e(exp_txt)}'
        foot_meta.append(f'<span>{icon("card")} {foot_txt}</span>')
        if prov == "claude" and not (snap.get("reset_program") or {}).get("eligible"):
            foot_meta.append('<span class="badge badge-muted">未开放</span>')
        elif a.get("redeem"):
            label_txt = "临期自动兑换" if prov == "codex" else "临期自动使用"
            foot_meta.append(
                f'<span class="badge badge-teal" data-tip="到期前 {lead_s} 秒自动使用；智能模式会在长封锁时提前使用">'
                f'{label_txt} · {"智能兑换" if a.get("smart_redeem") else f"提前 {lead_s}s"}</span>'
            )
        else:
            foot_meta.append('<span class="badge badge-muted">自动兑换关</span>')
    else:
        if not a.get("enabled", True) and a.get("status") != "unavailable":
            foot_meta.append('<span class="badge badge-muted">调度已暂停</span>')
        elif not a.get("wake"):
            foot_meta.append('<span class="badge badge-muted">自动唤醒已关</span>')
        elif a.get("status") == "ready" and groups:
            foot_meta.append(f'<span>自动续订 {len(targets)}/{len(groups)} 组</span>')

    foot_right = []
    if has_ctl:
        foot_right.append(
            f'<button type="button" class="chip-btn" popovertarget="{e(ctl_id)}" '
            f'data-tip="打开弹窗调整账号开关、各额度池节奏与重置卡">{icon("sliders")}精细控制</button>'
        )
    elif prov in CARD_PROVIDERS and a.get("status") == "ready":
        foot_right.append(f'<a class="chip-btn" href="{e(detail_href)}#cards">{icon("card")}管理</a>')

    foot_block = (
        f'<div class="ac-foot"><div class="ac-foot-meta">{"".join(foot_meta)}</div>'
        f'<div class="btn-row" style="flex:none">{"".join(foot_right)}</div></div>'
        if (foot_meta or foot_right) else ""
    )
    modal_html = (
        _account_control_modal(a, snap, csrf, ref_ts, back, ctl_id, card_title=card_title, plan_pill=plan_pill)
        if has_ctl else ""
    )

    err_line = _error_banner_html(a, csrf, compact=True, back=back, live=live)
    due_val = a.get("due_at")
    if not a.get("enabled", True) and a.get("status") != "unavailable":
        next_due_txt = "已暂停"
    elif _is_stopped_due(due_val) or a.get("status") in ("unavailable", "needs_login", "identity_mismatch"):
        next_due_txt = "已停重试"
    else:
        next_due_txt = fmt_short(due_val) if due_val else "立即"
    ws_chip = workspace_badge_html(a, snap)
    show_status_pill = (a.get("status") != "ready") or (not a.get("enabled", True)) or bool(a.get("trashed_at"))
    clickable = bool(setting("card_click", True))
    link_html = f'<a class="card-link" href="{e(detail_href)}" aria-label="打开 {e(disp)} 的详情与设置" tabindex="-1"></a>' if clickable else ""
    return (
        f'<div class="acct-card{" clickable" if clickable else ""}">{link_html}'
        f'<div class="ac-head"><div class="ac-title"><span class="dot {dot_cls}" title="{e(label(a.get("status")))}"></span>'
        f'<a class="ac-name" href="{e(detail_href)}" title="{e(disp)}">{e(card_title)}</a>{plan_pill}</div>'
        f'<div class="ac-tools">{"".join(tools)}</div></div>'
        f'<div class="ac-sub"><div class="ac-sub-left">{prov_badge(prov)}{ws_chip}'
        f'{status_pill if show_status_pill else ""}'
        f'<span data-tip="标识 {e(short_account_id(name))} · 下次采集 {e(next_due_txt)}">采集 {e(fmt_ago(a.get("last_seen"), ref_ts))}</span></div>'
        f'{_event_badge(a, snap, ref_ts, latest_wakes=a.get("_latest_wakes"))}</div>'
        f'{err_line}{pools_block}{foot_block}{modal_html}</div>'
    )


def _global_quick_bar(rail_rows, csrf, *, provider=""):
    """Account-wide window-class switches (all accounts, or one provider) shown above the card grid."""
    if not can("operate"):
        return ""
    back = ctx().path or "/"
    parts = []
    for cls, title in (("short", "全部 5 小时续订"), ("long", "全部周续订")):
        states = []
        for r in rail_rows:
            if provider and r.get("provider") != provider:
                continue
            if r.get("trashed_at") or not r.get("enabled") or r.get("status") != "ready":
                continue
            st = class_state(r["provider"], r.get("targets"), r.get("window_modes"), structural_groups(r.get("snap")), cls)
            if st is not None:
                states.append("off" if not r.get("wake") else st)
        if not states:
            continue
        agg = "on" if all(s == "on" for s in states) else ("off" if all(s == "off" for s in states) else "partial")
        n_on = sum(1 for s in states if s == "on")
        parts.append(qswitch(csrf, "", "class", cls, agg, f"{title}（{n_on}/{len(states)}）", path="/quick-all", back=back,
                             tip_text=f"一键切换{('该厂商' if provider else '所有')}已就绪账号的{'5 小时' if cls == 'short' else '周'}窗口续订；部分开启时点击会全部打开",
                             extra={"provider": provider} if provider else None))
    if not parts:
        return ""
    return f'<div class="quick-bar"><span class="q-title">{icon("zap")} 批量快捷</span>{"".join(parts)}{tip("这些开关立即生效，等同于在每个账号的额度池里逐个切换；更细的模型与参数请进入账号详情。")}</div>'


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------


def _group_summary(rail_rows):
    """Aggregate (provider, quota group) -> window stats across accounts."""
    summary = {}
    for r in rail_rows:
        if not r.get("enabled", True) or r.get("status") != "ready":
            continue
        snap = r.get("snap") or {}
        for gname, detail in ((snap.get("groups") or {}).items()):
            key = (r["provider"], gname)
            entry = summary.setdefault(key, {"accounts": set(), "windows": {}})
            entry["accounts"].add(r["name"])
            for wid, w in ((detail or {}).get("windows") or {}).items():
                if w.get("disabled"):
                    continue
                wl = humanize_window_label(w.get("label") or wid)
                stat = entry["windows"].setdefault(wl, {"values": [], "exhausted": 0, "resets": [], "minutes": _window_minutes(w)})
                rem = _remaining(w)
                if rem is not None and w.get("unit") == "fraction":
                    stat["values"].append(float(rem))
                    if rem == 0:
                        stat["exhausted"] += 1
                if w.get("reset"):
                    stat["resets"].append(w["reset"])
    return summary


def _group_summary_html(rail_rows, ref_ts):
    summary = _group_summary(rail_rows)
    if not summary:
        return empty("暂无已就绪账号的额度数据", "layers")
    rows = []
    for (prov, gname), entry in sorted(summary.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        parts = []
        next_reset = None
        for wl, stat in sorted(entry["windows"].items(), key=lambda kv: kv[1]["minutes"]):
            vals = stat["values"]
            if vals:
                avg = sum(vals) / len(vals)
                meter = _meter_html({"remaining": avg, "unit": "fraction"}, small=True)
            else:
                meter = '<span class="quota-value">未知</span>'
            ex = f'<span class="badge badge-err">{stat["exhausted"]} 耗尽</span>' if stat["exhausted"] else ""
            parts.append(f'<div class="mini-line"><span class="mini-label"><span class="mini-group">{e(wl)}</span>{ex}</span>{meter}</div>')
            future = [t for t in stat["resets"] if t > ref_ts]
            if future and (next_reset is None or min(future) < next_reset):
                next_reset = min(future)
        rows.append((
            f'<div class="nowrap">{prov_badge(prov)}</div>'
            f'<a href="/accounts?{e(urlencode({"provider": prov, "group": gname, "view": "matrix"}))}"><strong>{e(gname)}</strong></a>'
            f'<div class="muted small">{len(entry["accounts"])} 个就绪账号</div>',
            f'<div class="mini-bars" style="min-width:150px">{"".join(parts)}</div>',
            (f'<span class="nowrap">{e(fmt_short(next_reset))}</span><br><small class="muted nowrap">{e(fmt_rel(next_reset, ref_ts))}</small>'
             if next_reset else '<span class="muted">—</span>'),
        ))
    return table(("额度组", "窗口平均剩余", "最近刷新"), rows)


def _upcoming_events(db, rail_rows, ref_ts, limit=None):
    limit = int(limit or setting("timeline_limit", 10) or 10)
    names = {r["name"]: format_account_display(r, r.get("snap") or {}) for r in rail_rows}
    events = []
    horizon = ref_ts + int(setting("timeline_hours", 72) or 72) * 3600
    for r in rail_rows:
        if not r.get("enabled", True) or r.get("status") in ("unavailable", "needs_login", "identity_mismatch"):
            continue
        snap = r.get("snap") or {}
        disp = names.get(r["name"], r["name"])
        obs_ts_up = _snap_obs_ts(r, snap, ref_ts)
        for group, wid, wtitle, w in _iter_flat_windows_with_ids(snap):
            reset = w.get("reset")
            if (reset and ref_ts < reset <= horizon and not w.get("disabled")
                    and not _is_window_unstarted(snap, group, wid, w, provider=r.get("provider"), observed_at=obs_ts_up)):
                rem = _remaining(w)
                tone = "crit" if rem == 0 else "info"
                events.append((reset, tone, f"{wtitle} 额度刷新", disp, r["name"]))
        if r.get("provider") in CARD_PROVIDERS:
            for c in _available_cards(snap)[1]:
                exp = c.get("expires")
                if exp and ref_ts < exp <= horizon:
                    events.append((exp, "warn", "重置卡到期", disp, r["name"]))
    try:
        acts = db.execute(
            """SELECT account, kind, target, state, due_at FROM actions
               WHERE state IN ('pending','dispatching','observe','verify') AND due_at<=%s
               ORDER BY due_at LIMIT 30""",
            (horizon,),
        ).fetchall()
    except Exception:
        acts = []
    for act in acts or ():
        if not isinstance(act, dict) or "kind" not in act:
            continue
        kind = LABELS.get(act.get("kind"), act.get("kind"))
        when = max(ref_ts, int(act.get("due_at") or ref_ts))
        events.append((when, "ok" if act.get("kind") == "wake" else "warn",
                       f"计划{kind} · {act.get('target') or ''}（{LABELS.get(act.get('state'), act.get('state'))}）",
                       names.get(act.get("account"), act.get("account")), act.get("account")))
    events.sort(key=lambda ev: ev[0])
    return events[:limit]


def _timeline_html(events, ref_ts):
    if not events:
        return empty(f"未来 {int(setting('timeline_hours', 72) or 72)} 小时内没有待刷新窗口、临期卡或计划任务", "clock")
    items = []
    for when, tone, title, who, name in events:
        who_html = f'<a href="/account?{e(urlencode({"name": name}))}">{e(who)}</a>' if name else e(who)
        items.append(
            f'<li><div class="t-when"><b>{e(fmt_rel(when, ref_ts))}</b>{e(fmt_short(when))}</div>'
            f'<span class="t-dot {tone}"></span>'
            f'<div class="t-body"><div class="t-title">{e(title)}</div><div class="t-sub">{who_html}</div></div></li>'
        )
    return f'<ul class="timeline">{"".join(items)}</ul>'


def _overview_attention_rank(r):
    st = r.get("status")
    if st in ("needs_login", "identity_mismatch"):
        return 0
    if st == "unavailable":
        return 1
    if st == "retry":
        return 2
    return 3


def _onboarding_checklist_html(db, *, online_runners, runners_total, settings_dict, slots=()):
    """Guide first authorization even after the installer has seeded slots."""
    current = ctx()
    public_cfg = current.public
    if public_cfg is None:
        try:
            public_cfg = public_listener_config()
        except ValueError:
            public_cfg = None
    public_enabled = bool(public_cfg is not None and public_cfg.enabled and not public_cfg.blocking())

    admin_users = []
    try:
        admin_users = list_admin_users(db)
    except Exception:
        admin_users = []
    has_totp_admin = any(
        isinstance(u, dict) and not u.get("disabled") and u.get("role") == "admin" and u.get("has_totp")
        for u in (admin_users or ())
    )
    alert_on = bool((settings_dict or {}).get("alert_enabled", False))
    runner_ok = online_runners > 0
    step3_done = has_totp_admin
    step3_opt = not public_enabled

    slot_links = "".join(
        f'<a class="btn btn-sm" href="/account?{e(urlencode({"name": a["name"]}))}#login">'
        f'登录 {e(a["name"])}</a>' for a in slots[:3]
    )
    steps = [
        (
            1,
            False,
            False,
            "登录已有槽位" if slots else "添加第一个账号",
            badge("待完成", "info"),
            "支持 Codex、Antigravity 与 Claude 订阅账号，提供网页 OAuth、凭据批量导入与本机会话同步。",
            (slot_links + f'<a class="btn btn-sm" href="/connect">{icon("plus")}前往登录与导入</a>'
             if can("operate") else '<span class="muted small">需要运维或管理员权限</span>'),
        ),
        (
            2,
            runner_ok,
            False,
            "确认运行器在线与 CLI 可用",
            badge(f"已在线（{online_runners}/{max(runners_total, online_runners)}）", "ok", ico="check")
            if runner_ok else badge("未检测到在线运行器", "amber"),
            "运行器负责低内存定时采集与按需唤醒，并核验 Codex / Antigravity / Claude CLI 可用性；可在服务器执行 quota-refresh doctor 全面自检。",
            '<a class="btn btn-sm btn-sec" href="#runner-status">查看运行器状态</a>',
        ),
        (
            3,
            step3_done,
            step3_opt and not step3_done,
            "若已开启公网入口，创建带 TOTP 的管理员",
            (badge("已配置 TOTP 管理员", "ok", ico="check") if step3_done
             else (badge("当前仅 SSH 本地访问，可选", "muted") if step3_opt else badge("待完成 · 公网必选", "err", ico="alert"))),
            ("公网入口已开启且默认强制离线 TOTP 双因素认证，请至少创建一个已绑定 TOTP 的管理员账号。"
             if public_enabled else
             "当前未开启公网入口（仅 SSH 本地隧道访问），暂无需创建公网管理员；如需手机远程访问可随时开启。"),
            (f'<a class="btn btn-sm{" " if public_enabled and not step3_done else " btn-sec"}" href="/security">{"前往安全页配置" if public_enabled else "管理安全与管理员"}</a>'
             if can("admin") else '<a class="btn btn-sm btn-sec" href="/settings?tab=access">查看访问方式</a>'),
        ),
        (
            4,
            alert_on,
            False,
            "配置外发告警通知",
            badge("已启用", "ok", ico="check") if alert_on else badge("未开启（推荐）", "muted"),
            "支持 Webhook / Telegram / Bark / ntfy / 企业微信 / 飞书，账号掉线、重置卡临期或运行器离线时主动通知（正文自动脱敏）。",
            (f'<a class="btn btn-sm btn-sec" href="/settings?tab=alerts">{icon("bell")}配置告警通知</a>'
             if can("admin") else '<span class="muted small">需要管理员权限配置</span>'),
        ),
    ]
    done_cnt = sum(1 for _n, done, opt, *_rest in steps if done or opt)
    items_html = []
    for num, done, opt, title, st_badge, desc, act in steps:
        cls = "onboard-step done" if done else ("onboard-step opt" if opt else "onboard-step")
        mark = icon("check") if done else str(num)
        items_html.append(
            f'<li class="{cls}">'
            f'<span class="onboard-mark" aria-hidden="true">{mark}</span>'
            f'<div><div class="onboard-title"><span class="onboard-title-txt">{e(title)}</span>{st_badge}</div>'
            f'<div class="onboard-desc">{e(desc)}</div></div>'
            f'<div class="onboard-act">{act}</div></li>'
        )
    return (
        '<div class="onboard-head">'
        '<div><strong>首次使用引导清单</strong> <span class="muted small">按顺序完成以下 4 步即可开始无人值守自动刷新</span></div>'
        f'<span class="badge badge-teal">进度 {done_cnt} / 4</span></div>'
        f'<ol class="onboard-list">{"".join(items_html)}</ol>'
    )


def dashboard(db, csrf, offset, *, auth_badge="", principal=None, devices=None, notice=""):
    ref_ts = now()
    page_size = int(setting("page_size", PAGE) or PAGE)
    rail_rows, trashed_rows = _fetch_all_accounts(db)
    acc = list(rail_rows)
    if setting("hide_disabled", False):
        acc = [r for r in acc if r.get("enabled", True)]
    acc.sort(key=_overview_attention_rank)
    page_rows = acc[offset:offset + page_size + 1]

    ready_cnt = sum(1 for r in rail_rows if r.get("enabled", True) and r.get("status") == "ready")
    enabled_cnt = sum(1 for r in rail_rows if r.get("enabled", True))
    await_cnt = sum(1 for r in rail_rows if r.get("status") == "awaiting_login")
    attention = sum(1 for r in rail_rows if r.get("status") in ATTENTION_STATUSES)
    total_cards = 0
    earliest_card_exp = None
    total_windows = exhausted_windows = 0
    for r in rail_rows:
        snap = r.get("snap") or {}
        if r.get("provider") in CARD_PROVIDERS:
            cnt, avail = _available_cards(snap)
            total_cards += cnt
            if avail and avail[0].get("expires"):
                exp = avail[0]["expires"]
                if earliest_card_exp is None or exp < earliest_card_exp:
                    earliest_card_exp = exp
        if r.get("status") == "ready" and r.get("enabled", True):
            for _g, _t, w in _iter_flat_windows(snap):
                if w.get("disabled") or w.get("unit") != "fraction":
                    continue
                total_windows += 1
                if _remaining(w) == 0:
                    exhausted_windows += 1

    probes = db.execute("SELECT * FROM probe_policies ORDER BY provider").fetchall()
    runners = db.execute("SELECT * FROM runners ORDER BY name").fetchall()
    online_runners = sum(1 for r in runners if ref_ts - (r.get("last_seen") or 0) < 180)
    active_probes = sum(1 for p in probes if p.get("enabled"))

    attention_link = (
        f' · <a class="crit-txt" href="/accounts?status=attention" style="font-weight:650">{attention} 个需处理 →</a>'
        if attention else ""
    )
    kpi_html = (
        '<div class="kpi-grid">'
        + kpi("在线就绪账号", f'{ready_cnt} <small class="muted">/ {enabled_cnt} 启用</small>',
              f'{await_cnt} 个待授权{attention_link}',
              tone="ok" if ready_cnt and not attention else ("warn" if attention else ""), ico="users")
        + kpi("额度窗口", f'{total_windows - exhausted_windows} <small class="muted">/ {total_windows} 可用</small>',
              f'{exhausted_windows} 个已耗尽，额度刷新后自动续订' if exhausted_windows else "全部窗口均有余量",
              tone="crit" if exhausted_windows else "ok", ico="layers")
        + kpi("可用重置卡（Codex / Claude）", f'{total_cards} <small class="muted">张</small>',
              ("最近到期 " + e(fmt(earliest_card_exp)) + "（" + e(fmt_rel(earliest_card_exp, ref_ts)) + "）") if earliest_card_exp else "Codex 重置卡 / Claude 限额重置合计",
              tone="warn" if earliest_card_exp and earliest_card_exp - ref_ts < 86400 else "info", ico="card")
        + kpi("运行器与重置探测", f'{online_runners} 在线 · {active_probes} 探测',
              "常驻低内存监听 · 按需唤醒子进程", tone="ok" if online_runners else "crit", ico="server")
        + '</div>'
    )

    flash = ""
    if notice == "checked":
        flash = alert("已同步采集最新额度。", "ok")
    elif notice == "check_failed":
        flash = alert("立即检查未成功完成，请进入对应账号查看错误详情。", "err")
    elif notice == "checking":
        flash = alert("已触发立即检查，页面将在 3 秒后自动刷新最新额度…", "info")
    upcoming = _upcoming_events(db, rail_rows, ref_ts)
    stage = (
        flash
        + _catalog_error_callout_html(db, rail_rows)
        + _reauth_callout_html(rail_rows, csrf, back="/", devices=devices)
        + _unavailable_callout_html(rail_rows, csrf, back="/")
        + kpi_html
        + (
            '<div class="grid-2">'
            + card("即将发生", _timeline_html(upcoming, ref_ts), ico="clock",
                   actions='<a class="btn btn-sm btn-sec" href="/activity">查看进度</a>')
            + card("额度组总览", _group_summary_html(rail_rows, ref_ts), ico="layers",
                   actions='<a class="btn btn-sm btn-sec" href="/accounts?view=matrix">额度矩阵</a>')
            + '</div>'
        )
    )

    cards_html = ""
    authorized = any(a.get("status") == "ready" or a.get("identity") or a.get("last_snapshot") for a in rail_rows)
    if not authorized and len(rail_rows) + len(trashed_rows) >= 500:
        authorized = one(db, """SELECT 1 AS ok FROM accounts WHERE trashed_at IS NULL AND
                         (status='ready' OR identity <> '{}'::jsonb OR last_snapshot IS NOT NULL) LIMIT 1""")
    if not authorized:
        cards_html = _onboarding_checklist_html(
            db, online_runners=online_runners, runners_total=len(runners), settings_dict=ctx().settings,
            slots=[a for a in rail_rows if a.get("status") == "awaiting_login" and a.get("runner") == RUNNER],
        )
    if page_rows:
        cards_html += (
            _global_quick_bar(rail_rows, csrf)
            + '<div class="acct-grid">' + "".join(_account_overview_card(a, csrf, ref_ts, devices=devices) for a in page_rows[:page_size]) + "</div>"
        )
    elif rail_rows:
        cards_html += empty("当前页面无符合显示条件的账号（可在「账号与配额」或界面偏好中调整筛选）", "users")
    stage += card(
        "账号与实时额度检视",
        cards_html + pages("/", offset, len(page_rows) > page_size, page_size=page_size),
        ico="users",
        actions=('<a class="btn btn-sm btn-sec" href="/accounts">筛选与批量管理</a>'
                 + ('<a class="btn btn-sm" href="/connect">登录 / 导入</a>' if can("operate") else "")),
    )

    recent = console_pages.collect_activity(
        db, limit=8, window_hours=72, principal=principal, accounts_rows=rail_rows,
    )
    probe_rows = []
    for p in probes:
        st = p.get("state") if isinstance(p.get("state"), dict) else {}
        stage_txt = console_pages.probe_stage_text(p, st)
        probe_rows.append((prov_badge(p["provider"]), e(fmt_ago(p.get("last_probe_at"), ref_ts)), stage_txt))
    runner_rows = [
        (e(r["name"]), e(r.get("architecture")),
         ('<span class="badge badge-ok">在线</span>' if ref_ts - (r.get("last_seen") or 0) < 180 else '<span class="badge badge-err">已离线</span>')
         + f' <small class="muted">{e(fmt_ago(r.get("last_seen"), ref_ts))}</small>')
        for r in runners
    ]
    has_probe_wave = any(isinstance(p.get("state"), dict) and p["state"].get("stage") for p in probes)
    status_open = (bool(runners) and online_runners < len(runners)) or has_probe_wave
    status_hint = (
        "存在离线运行器或活跃核验波次" if status_open
        else f"{online_runners} 在线 · {active_probes} 项核验已启用"
    )
    stage += (
        '<div class="grid-2">'
        + '<details class="layer"><summary>' + icon("activity") + '最近动态'
        + f'<small>最近 {len(recent)} 条</small></summary><div class="layer-body">'
        + console_pages.activity_list_html(recent, ref_ts, compact=True)
        + '<div class="btn-row" style="margin-top:8px"><a class="btn btn-sm btn-sec" href="/activity">全部日志</a></div></div></details>'
        + f'<details class="layer" id="runner-status"{" open" if status_open else ""}><summary>' + icon("server") + '运行器与探测状态'
        + f'<small>{e(status_hint)}</small></summary><div class="layer-body">'
        + '<h3>跨账号提前重置核验与分批追踪</h3>' + table(("厂商", "最近核验", "当前状态"), probe_rows)
        + '<h3>运行器</h3>' + table(("名称", "架构", "心跳"), runner_rows)
        + console_pages.connection_summary_html()
        + '<div class="btn-row" style="margin-top:8px"><a class="btn btn-sm btn-sec" href="/settings">设置</a></div></div></details>'
        + '</div>'
    )

    wb = _render_workbench(rail_rows, stage, csrf, active_view="overview", ref_ts=ref_ts, trashed_count=len(trashed_rows))
    sub_extra = f" · 回收站 {len(trashed_rows)} 个" if trashed_rows else ""
    auto_ref = int(setting("auto_refresh", 0) or 0)
    if notice == "checking":
        ref_sec, ref_url = 3, ("/" if not offset else "/?" + urlencode({"offset": offset}))
    else:
        ref_sec, ref_url = (auto_ref if auto_ref >= 5 else 0), ""
    return page("调度总览", wb, auth_badge=auth_badge, wide=True, active="overview",
                refresh=ref_sec, refresh_url=ref_url,
                subtitle=f"{len(rail_rows)} 个账号{sub_extra} · 刷新于 {e(fmt(ref_ts))}",
                actions=(f'<a class="btn btn-sec btn-sm" href="/trash">{icon("trash")}回收站（{len(trashed_rows)}）</a>' if trashed_rows else "")
                + f'<a class="btn btn-sec btn-sm" href="/">{icon("refresh")}刷新</a>')


# ---------------------------------------------------------------------------
# Accounts & quotas (filters, views, bulk actions)
# ---------------------------------------------------------------------------

STATUS_FILTERS = {
    "": "全部状态",
    "ready": "就绪",
    "attention": "需处理",
    "unavailable": "不可用（已停重试）",
    "awaiting_login": "待授权",
    "paused": "已暂停",
    "exhausted": "有窗口耗尽",
}


def _row_matches_status(r, status):
    if not status:
        return True
    if status == "unavailable":
        return r.get("status") == "unavailable"
    if status == "paused":
        return not r.get("enabled", True) and r.get("status") != "unavailable"
    if status == "attention":
        return r.get("status") in ATTENTION_STATUSES
    if status == "exhausted":
        return any(_remaining(w) == 0 and not w.get("disabled") for _, _, w in _iter_flat_windows(r.get("snap") or {}))
    return r.get("status") == status and r.get("enabled", True)


def _row_sort_key(r, sort, ref_ts):
    snap = r.get("snap") or {}
    wins = [w for _, _, w in _iter_flat_windows(snap) if not w.get("disabled")]
    if sort == "reset":
        resets = [w["reset"] for w in wins if w.get("reset") and w["reset"] > ref_ts]
        return (min(resets) if resets else 10**18, r["name"])
    if sort == "remaining":
        vals = [_remaining(w) for w in wins if w.get("unit") == "fraction" and _remaining(w) is not None]
        return (min(vals) if vals else 2.0, r["name"])
    if sort == "cards":
        avail = _available_cards(snap)[1]
        exp = [c["expires"] for c in avail if c.get("expires")]
        return (min(exp) if exp else 10**18, r["name"])
    if sort == "status":
        order = {"unavailable": 0, "needs_login": 1, "identity_mismatch": 1, "retry": 2, "awaiting_login": 3, "ready": 4}
        return (order.get(r.get("status"), 5), not r.get("enabled", True), r["name"])
    return (r.get("provider") or "", _plan_of(r), format_account_display(r, snap).casefold())


def _matches_query(r, q):
    if not q:
        return True
    needle = q.casefold()
    snap = r.get("snap") or {}
    hay = [r.get("name") or "", r.get("label") or "", str(snap.get("email") or ""),
           format_account_display(r, snap), str(snap.get("workspace_name") or "")]
    return any(needle in h.casefold() for h in hay if h)


def _accounts_href(params, **changes):
    merged = {k: v for k, v in params.items() if v}
    for k, v in changes.items():
        if v in (None, ""):
            merged.pop(k, None)
        else:
            merged[k] = v
    merged.pop("offset", None)
    return "/accounts" + ("?" + urlencode(merged) if merged else "")


def _matrix_cell(snap, group, ref_ts, targets, a=None):
    detail = ((snap or {}).get("groups") or {}).get(group)
    if not detail:
        return '<span class="na">—</span>'
    lines = []
    wins = sorted(((detail.get("windows") or {}).items()), key=lambda kv: _window_minutes(kv[1]))
    for wid, w in wins:
        wl = humanize_window_label(w.get("label") or wid)
        if w.get("disabled"):
            meter = '<span class="muted">停用</span>'
            pct = ""
        elif _remaining(w) is not None and w.get("unit") == "fraction":
            val = max(0.0, min(100.0, float(_remaining(w)) * 100))
            low = float(setting("low_quota_percent", 20) or 20)
            tone = "ok" if val >= 50 else ("warn" if val >= low else "crit")
            meter = f'<div class="meter sm"><span class="bar {tone}" style="width:{val:.1f}%"></span></div>'
            pct = f'<span class="pct {tone}-txt">{val:.0f}%</span>'
        else:
            rem = _remaining(w)
            meter = f'<span class="quota-value">{e("未知" if rem is None else f"{rem:g}")}</span>'
            pct = ""
        reset = w.get("reset")
        title = f"{wl} · " + (f"{fmt(reset)} 额度刷新" if reset else "刷新时间未知")
        lines.append(f'<div class="cell-line" title="{e(title)}"><span>{e(wl)}</span>{meter}{pct}</div>')
    prov_m = a.get("provider") if isinstance(a, dict) else None
    obs_ts_m = _snap_obs_ts(a, snap, ref_ts) if isinstance(a, dict) else snapshot_observed_at(snap, ref_ts)
    resets = [
        w.get("reset") for wid, w in (detail.get("windows") or {}).items()
        if w.get("reset") and w.get("reset") > ref_ts
        and not _is_window_unstarted(snap, group, wid, w, provider=prov_m, observed_at=obs_ts_m)
    ]
    foot = f'<small class="muted">{e(fmt_rel(min(resets), ref_ts))}刷新</small>' if resets else ""
    off = '' if group in targets else '<span class="renewal-off">已关闭</span>'
    if not off and a is not None and _weekly_only(a, snap, group):
        off = f'<span class="renewal-off">{e(_weekly_only(a, snap, group))}刷新</span>'
    return f'<div class="cell">{"".join(lines)}<div>{foot} {off}</div></div>'


def _error_catalog_panel(rows, params):
    cat_counts = {}
    for r in rows:
        info = describe_error(r.get("error"), account_status=r.get("status"))
        if info:
            cat_counts[info["category"]] = cat_counts.get(info["category"], 0) + 1
    ref_rows = []
    for key, meta in ERROR_CATALOG.items():
        cnt = cat_counts.get(key, 0)
        codes_html = " ".join(f"<code>{e(c)}</code>" for c in meta["codes"][:4])
        policy_badge = (
            '<span class="badge badge-amber">指数退避自动重试</span>'
            if meta["retryable"] else
            '<span class="badge badge-err">立即停止重试 · 关闭排队任务</span>'
            if meta["severity"] == "terminal" else
            '<span class="badge badge-info">暂停自动重试 · 待人工确认</span>'
            if meta["severity"] == "auth" else
            '<span class="badge badge-muted">单次动作跳过 · 不影响采集</span>'
        )
        cnt_html = (
            f'<a class="badge badge-err" href="{e(_accounts_href(params, err_cat=key, status=None))}">{cnt} 个命中</a>'
            if cnt else '<span class="muted">0</span>'
        )
        ref_rows.append((f'<strong>{e(meta["title"])}</strong>', codes_html, policy_badge, e(meta["advice"]), cnt_html))
    return (
        '<details class="panel" style="margin-bottom:14px">'
        f'<summary>{icon("info")} 续订与采集错误原因 / 错误码分类说明（错误原因与重试策略）</summary>'
        '<div style="margin-top:8px">'
        + table(("错误分类", "典型 HTTP / 上游错误码", "重试与任务处置策略", "原因与建议", "当前账号"), ref_rows)
        + '</div></details>'
    )


def accounts_page(db, csrf, params, *, principal=None, devices=None):
    ref_ts = now()
    rail_rows, trashed_rows = _fetch_all_accounts(db)
    page_size = int(setting("page_size", PAGE) or PAGE)
    provider = params.get("provider", "")
    plan = params.get("plan", "")
    status = params.get("status", "")
    err_cat = params.get("err_cat", "")
    group = params.get("group", "")
    q = params.get("q", "").strip()[:80]
    sort = params.get("sort") or setting("accounts_sort", "provider")
    view = params.get("view") or setting("accounts_view", "cards")
    offset = max(0, int(params.get("offset") or 0)) if str(params.get("offset") or "0").isdigit() else 0
    if view not in ("cards", "table", "matrix"):
        view = "cards"

    base = [r for r in rail_rows if not (setting("hide_disabled", False) and not r.get("enabled", True) and status not in ("paused", "unavailable"))]
    by_provider = [r for r in base if not provider or r.get("provider") == provider]
    plan_counts = {}
    for r in by_provider:
        plan_counts[_plan_of(r)] = plan_counts.get(_plan_of(r), 0) + 1
    by_plan = [r for r in by_provider if not plan or _plan_of(r) == plan]
    groups_count = {}
    err_counts = {}
    for r in by_plan:
        for g in ((r.get("snap") or {}).get("groups") or {}):
            groups_count[g] = groups_count.get(g, 0) + 1
        info = describe_error(r.get("error"), account_status=r.get("status"))
        if info:
            err_counts[info["category"]] = err_counts.get(info["category"], 0) + 1
    filtered = [r for r in by_plan
                if _row_matches_status(r, status)
                and (not err_cat or (describe_error(r.get("error"), account_status=r.get("status")) or {}).get("category") == err_cat)
                and (not group or group in ((r.get("snap") or {}).get("groups") or {}))
                and _matches_query(r, q)]
    filtered.sort(key=lambda r: _row_sort_key(r, sort, ref_ts))
    shown = filtered[offset:offset + page_size + 1]

    prov_counts = {p: sum(1 for r in base if r.get("provider") == p) for p in PROVIDERS}
    chips_provider = [chip(_accounts_href(params, provider=None, plan=None, group=None), "全部厂商", active=not provider, count=len(base))]
    chips_provider += [chip(_accounts_href(params, provider=p, plan=None, group=None), provider_title(p), active=provider == p, count=prov_counts[p])
                       for p in PROVIDERS if prov_counts.get(p)]
    chips_plan = [chip(_accounts_href(params, plan=None), "全部套餐", active=not plan, count=len(by_provider))]
    chips_plan += [chip(_accounts_href(params, plan=pl), pl, active=plan == pl, count=n)
                   for pl, n in sorted(plan_counts.items(), key=lambda kv: (kv[0] == "未识别套餐", kv[0]))]
    status_counts = {k: sum(1 for r in by_plan if _row_matches_status(r, k)) for k in STATUS_FILTERS if k}
    chips_status = [
        chip(_accounts_href(params, status=k or None), v, active=status == k,
             count=status_counts.get(k) if k else len(by_plan))
        for k, v in STATUS_FILTERS.items()
    ]
    chips_group = [chip(_accounts_href(params, group=None), "全部额度组", active=not group)]
    chips_group += [chip(_accounts_href(params, group=g), g, active=group == g, count=n)
                    for g, n in sorted(groups_count.items(), key=lambda kv: (-kv[1], kv[0]))[:14]]
    err_row_html = ""
    if err_counts or err_cat:
        chips_err = [chip(_accounts_href(params, err_cat=None), "全部错误原因", active=not err_cat)]
        for k, meta in ERROR_CATALOG.items():
            if err_counts.get(k) or err_cat == k:
                chips_err.append(chip(_accounts_href(params, err_cat=k), meta["title"], active=err_cat == k, count=err_counts.get(k, 0)))
        err_row_html = f'<div class="filter-row"><span class="chip-label">错误分类</span>{"".join(chips_err)}</div>'

    hidden_keep = "".join(field(k, params[k]) for k in ("provider", "plan", "status", "err_cat", "group", "view") if params.get(k))
    sort_opts = "".join(
        f'<option value="{k}"{" selected" if sort == k else ""}>{e(v)}</option>'
        for k, v in (("provider", "厂商 / 名称"), ("reset", "最近刷新优先"), ("remaining", "剩余额度最少优先"),
                     ("cards", "重置卡临期优先"), ("status", "需要处理优先"))
    )
    filter_html = (
        '<section class="card filter-bar">'
        f'<div class="filter-row"><span class="chip-label">厂商</span>{"".join(chips_provider)}</div>'
        f'<div class="filter-row"><span class="chip-label">账号类型</span>{"".join(chips_plan)}</div>'
        f'<div class="filter-row"><span class="chip-label">额度组</span>{"".join(chips_group)}</div>'
        f'<div class="filter-row"><span class="chip-label">状态</span>{"".join(chips_status)}</div>'
        f'{err_row_html}'
        '<div class="filter-row" style="justify-content:space-between">'
        f'<form method="get" action="/accounts" class="filter-row">{hidden_keep}'
        f'<input type="search" name="q" value="{e(q)}" placeholder="搜索邮箱、备注、工作区或 ID">'
        f'<select name="sort" aria-label="排序">{sort_opts}</select>'
        f'<button class="btn-sm btn-sec">{icon("search")}应用</button></form>'
        + seg((("cards", "卡片", _accounts_href(params, view="cards"), "grid"),
               ("table", "表格", _accounts_href(params, view="table"), "table"),
               ("matrix", "额度矩阵", _accounts_href(params, view="matrix"), "layers")), view)
        + '</div></section>'
    )

    summary_line = (f'<div class="stat-inline" style="margin:0 2px 12px">'
                    f'<span>筛选结果 <b>{len(filtered)}</b> 个</span>'
                    f'<span>就绪 <b>{sum(1 for r in filtered if r.get("status") == "ready" and r.get("enabled", True))}</b></span>'
                    f'<span>不可用 <b>{sum(1 for r in filtered if r.get("status") == "unavailable")}</b></span>'
                    f'<span>待授权 <b>{sum(1 for r in filtered if r.get("status") == "awaiting_login")}</b></span>'
                    f'<span>重置卡 <b>{sum(_available_cards(r.get("snap"))[0] for r in filtered if r.get("provider") in CARD_PROVIDERS)}</b> 张</span></div>')

    if not shown:
        body = empty("没有符合条件的账号", "search")
    elif view == "cards":
        body = (_global_quick_bar(rail_rows, csrf, provider=provider)
                + '<div class="acct-grid">' + "".join(_account_overview_card(a, csrf, ref_ts, devices=devices) for a in shown[:page_size]) + "</div>")
    elif view == "table":
        body = _accounts_table(shown[:page_size], csrf, ref_ts, params)
    else:
        body = _accounts_matrix(shown[:page_size], ref_ts, group)
    body += pages("/accounts", offset, len(shown) > page_size, {k: v for k, v in params.items() if v and k != "offset"},
                  page_size=page_size)

    back_here = _accounts_href(params)
    notice = params.get("notice", "")
    flash = (alert("已同步采集最新额度。", "ok") if notice == "checked" else
             alert("立即检查未成功完成，请进入对应账号查看错误详情。", "err") if notice == "check_failed" else
             alert("已触发立即检查，页面将在 3 秒后自动刷新…", "info") if notice == "checking" else "")
    stage = (
        flash
        + _catalog_error_callout_html(db, filtered)
        + _reauth_callout_html(rail_rows, csrf, back=back_here, devices=devices)
        + _unavailable_callout_html(rail_rows, csrf, back=back_here)
        + filter_html
        + _error_catalog_panel(rail_rows, params)
        + summary_line
        + body
    )
    actions = (
        f'<a class="btn btn-sm btn-sec" href="/trash">{icon("trash")}回收站（{len(trashed_rows)}）</a>'
        + (f'<a class="btn btn-sm" href="/connect">{icon("plus")}登录 / 导入</a>' if can("operate") else "")
    )
    auto_ref = int(setting("auto_refresh", 0) or 0)
    if notice == "checking":
        clean_params = {k: v for k, v in params.items() if k != "notice" and v}
        ref_sec = 3
        ref_url = "/accounts" + ("?" + urlencode(clean_params) if clean_params else "")
    else:
        ref_sec = auto_ref if (auto_ref >= 5 and view != "table") else 0
        ref_url = ""
    return page("账号与配额", stage, wide=True, active="accounts", refresh=ref_sec, refresh_url=ref_url,
                subtitle="按厂商、账号类型、额度组、状态与错误原因筛选；表格视图支持批量停止任务与移入回收站。", actions=actions)


def _target_version(account):
    fields = ("name", "provider", "runner", "identity", "generation", "status", "enabled", "wake", "trashed_at")
    data = json.dumps([account.get(k) for k in fields], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()[:32]


def _check_target(row, expected):
    if not row or row.get("trashed_at") is not None or _target_version(row) != expected:
        raise ValueError("目标账号身份或状态已变化，请刷新页面后重新确认")


def _accounts_table(rows, csrf, ref_ts, params):
    can_operate = can("operate")
    body_rows = []
    for r in rows:
        snap = r.get("snap") or {}
        disp = format_account_display(r, snap)
        primary = account_primary_name(r, snap)
        ws_chip = workspace_badge_html(r, snap)
        _dot, status_pill = _status_badge_html(r)
        wins_with_ids = _iter_flat_windows_with_ids(snap)
        win_html = "".join(
            f'<div class="mini-line"><span class="mini-label" title="{e(t)}"><span class="mini-group">{e(t)}</span></span>{_meter_html(w, small=True)}</div>'
            for _g, _wid, t, w in wins_with_ids[:4]
        ) or '<span class="muted small">无快照</span>'
        obs_ts_tbl = _snap_obs_ts(r, snap, ref_ts)
        resets = [
            w["reset"] for g, wid, _, w in wins_with_ids
            if w.get("reset") and w["reset"] > ref_ts and not w.get("disabled")
            and not _is_window_unstarted(snap, g, wid, w, provider=r.get("provider"), observed_at=obs_ts_tbl)
        ]
        cnt = _available_cards(snap)[0] if r.get("provider") in CARD_PROVIDERS else None
        sel = f'<input type="checkbox" name="sel" value="{e(r["name"])}" aria-label="选择 {e(disp)}">' if can_operate else ""
        if can_operate:
            sel += field("expected_" + r["name"], _target_version(r))
        err_info = describe_error(r.get("error"), account_status=r.get("status"))
        err_tag = f' <code title="{e(err_info["title"])}">{e(err_info["tag"])}</code>' if err_info else ""
        body_rows.append((
            sel,
            f'<div class="ident-row">{link(r["name"], primary)}{ws_chip}</div><div class="acct-meta"><code>{e(short_account_id(r["name"]))}</code>{_event_badge(r, snap, ref_ts, latest_wakes=r.get("_latest_wakes"))}</div>',
            prov_badge(r["provider"]) + " " + (_plan_badge_html(r["provider"], snap) or '<span class="badge badge-outline">未识别</span>'),
            status_pill + err_tag + ("" if r.get("wake") else ' <span class="renewal-off">唤醒关</span>'),
            f'<div class="mini-bars" style="min-width:210px">{win_html}</div>',
            (f'{e(fmt_short(min(resets)))}<br><small class="muted">{e(fmt_rel(min(resets), ref_ts))}</small>' if resets else '<span class="muted">—</span>'),
            ("—" if cnt is None else f'<span class="num">{cnt}</span>'),
            f'<small>{e(fmt_ago(r.get("last_seen"), ref_ts))}</small>',
        ))
    tbl = table(("", "账号", "厂商 / 类型", "状态", "额度窗口", "最近刷新", "重置卡", "采集"), body_rows)
    if not can_operate:
        return card("", tbl)
    back = "/accounts" + ("?" + urlencode({k: v for k, v in params.items() if v}) if params else "")
    bulk_modals = (
        confirm_modal(
            modal_id("bulk-stop"),
            "停止任务并暂停",
            "批量停止任务并暂停调度",
            "<p>确认对所勾选的账号立即关闭全部排队中的唤醒/兑换任务，并暂停自动采集调度？</p>",
            f'<button type="submit" form="bulk-accounts-form" formaction="/bulk?action=stop_tasks" name="confirm" value="on" class="btn-sm btn-danger">{icon("stop")}确认批量停止</button>',
            trigger_cls="btn-sm btn-sec",
            trigger_ico="stop",
            tone="warn",
        )
        + confirm_modal(
            modal_id("bulk-trash"),
            "移入回收站",
            "批量停止任务并移入回收站",
            "<p>确认将所勾选的账号立即停止全部任务并移入<strong>回收站</strong>？隔离凭据与历史记录仍会保留，可随时恢复。</p>",
            f'<button type="submit" form="bulk-accounts-form" formaction="/bulk?action=trash" name="confirm" value="on" class="btn-sm btn-danger">{icon("trash")}确认移入回收站</button>',
            trigger_cls="btn-sm btn-danger",
            trigger_ico="trash",
            tone="warn",
        )
    )
    bulk = (
        '<div class="form-actions" style="margin:0 0 10px">'
        '<span class="muted small">对勾选账号：</span>'
        f'<button class="btn-sm" name="action" value="check">{icon("refresh")}立即检查</button>'
        f'<button class="btn-sm btn-sec" name="action" value="pause">{icon("pause")}暂停调度</button>'
        f'<button class="btn-sm btn-sec" name="action" value="resume">{icon("play")}恢复调度</button>'
        f'<button class="btn-sm btn-sec" name="action" value="wake_on">{icon("zap")}开启自动续订</button>'
        '<button class="btn-sm btn-sec" name="action" value="wake_off">关闭唤醒</button>'
        + bulk_modals +
        '</div>'
    )
    inner = field("csrf", csrf) + field("back", back) + bulk + tbl
    return card("", f'<form id="bulk-accounts-form" method="post" action="/bulk">{inner}</form>')


def trash_page(db, csrf, params, *, auth_badge="", principal=None):
    ref_ts = now()
    rail_rows, trashed_rows = _fetch_all_accounts(db)
    trashed_rows.sort(key=lambda r: int(r.get("trashed_at") or 0), reverse=True)
    operate = principal is None or principal.can("operate")
    admin = principal is None or principal.can("admin")

    flash = ""
    if params.get("trashed"):
        flash += alert("已停止对应账号的全部任务并移入回收站。", "ok")
    if params.get("restored"):
        flash += alert("账号已从回收站恢复。", "ok")
    if params.get("removed"):
        flash += alert("已彻底删除该账号并擦除本机隔离凭据。", "ok")
    if params.get("emptied") is not None and str(params.get("emptied", "")) != "":
        flash += alert(f"已清空回收站，共彻底删除 {e(params.get('emptied'))} 个账号及其隔离凭据。", "ok")

    empty_btn = ""
    if trashed_rows and admin:
        empty_btn = confirm_modal(
            modal_id("trash-empty-all"),
            f"清空回收站（{len(trashed_rows)}）",
            "清空回收站并永久擦除凭据",
            f"<p>确认永久删除回收站中的全部 <strong>{len(trashed_rows)}</strong> 个账号？</p>"
            "<p class='crit-txt small'><strong>警告：此操作不可恢复！</strong>所有回收站账号的数据库快照、执行历史与本机隔离 OAuth 凭据将被彻底擦除。</p>",
            form("/trash-empty", field("confirm", "on") + f'<button class="btn-sm btn-danger">{icon("trash")}确认永久清空</button>',
                 csrf, cls="inline-form"),
            trigger_cls="btn-sm btn-danger",
            trigger_ico="trash",
            tone="danger",
        )

    rows_html = []
    for r in trashed_rows:
        name = r["name"]
        snap = r.get("snap") or {}
        disp = format_account_display(r, snap)
        err_info = describe_error(r.get("error"), account_status=r.get("status"))
        reason_bits = [f'<strong>{e(r.get("trash_reason") or "已移入回收站")}</strong>']
        if err_info:
            reason_bits.append(
                f'<div><span class="badge badge-{e(err_info["tone"])}">{e(err_info["title"])}</span> '
                f'<code>{e(err_info["tag"])}</code></div>'
            )
        ops = []
        if operate:
            ops.append(confirm_modal(
                modal_id("restore-pause", name),
                "恢复（保持暂停）",
                "从回收站恢复账号",
                f"<p>将账号 <strong>{e(disp)}</strong> 移回主列表，但保持<strong>已暂停</strong>状态，不会自动发起采集或重试。</p>",
                form("/restore-account", field("confirm", "on") + field("enable", "0") + field("back", "/trash?restored=1")
                     + f'<button class="btn-sm">{icon("undo")}确认恢复</button>', csrf, name, cls="inline-form"),
                trigger_cls="btn-sm btn-sec",
                trigger_ico="undo",
                tone="info",
            ))
            ops.append(confirm_modal(
                modal_id("restore-enable", name),
                "恢复并检查",
                "恢复账号并立即核验额度",
                f"<p>将账号 <strong>{e(disp)}</strong> 移回主列表、重新启用自动调度并立即执行一次只读采集核验。</p>"
                "<p class='muted small'>适用于已重新续费、恢复工作区席位或排查完网络异常的账号。</p>",
                form("/restore-account", field("confirm", "on") + field("enable", "1") + field("back", "/trash?restored=1")
                     + f'<button class="btn-sm">{icon("refresh")}恢复并立即检查</button>', csrf, name, cls="inline-form"),
                trigger_cls="btn-sm",
                trigger_ico="refresh",
                tone="warn",
            ))
        if admin:
            ops.append(_remove_confirm_modal(r, disp, csrf, back="/trash?removed=1", scope="trash", trigger_label="彻底删除"))
        rows_html.append((
            f'<div class="ident-row">{link(name, account_primary_name(r, snap))}{workspace_badge_html(r, snap)}</div><div class="acct-meta"><code>{e(name)}</code></div>',
            prov_badge(r["provider"]) + " " + (_plan_badge_html(r["provider"], snap) or '<span class="badge badge-outline">未识别</span>'),
            "".join(reason_bits),
            f'{e(fmt(r.get("trashed_at")))}<br><small class="muted">{e(fmt_ago(r.get("trashed_at"), ref_ts))}</small>',
            f'<div class="btn-row">{"".join(ops)}</div>' if ops else '<span class="muted">只读</span>',
        ))

    stage = (
        flash
        + _unavailable_callout_html(rail_rows, csrf, back="/trash")
        + card(
            f"回收站账号（{len(trashed_rows)}）",
            (table(("账号", "厂商 / 套餐", "移入原因与错误码", "移入时间", "操作"), rows_html)
             if rows_html else empty("回收站为空 — 工作区已停用、订阅到期或被移出团队的账号移入此处后将停止全部任务并保留凭据", "trash")),
            ico="trash",
            actions=empty_btn,
            sub="回收站内的账号不会参与任何定时采集、全球重置探测、唤醒或兑卡任务；凭据仍安全保留在隔离目录中，可随时恢复或彻底擦除。",
        )
    )
    wb = _render_workbench(rail_rows, stage, csrf, active_view="trash", ref_ts=ref_ts, trashed_count=len(trashed_rows))
    return page("回收站", wb, auth_badge=auth_badge, wide=True, active="trash",
                subtitle="集中收纳已停用工作区、到期订阅或暂不使用的账号；所有删除与恢复动作均需二次确认。",
                actions='<a class="btn btn-sm btn-sec" href="/accounts">返回账号列表</a>')


def _accounts_matrix(rows, ref_ts, focus_group=""):
    counts = {}
    for r in rows:
        for g in ((r.get("snap") or {}).get("groups") or {}):
            counts[g] = counts.get(g, 0) + 1
    groups = [focus_group] if focus_group else [g for g, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))][:8]
    if not groups:
        return empty("当前筛选结果没有额度组数据", "layers")
    header = ("账号", *groups)
    body_rows = []
    for r in rows:
        snap = r.get("snap") or {}
        targets = _renewal_targets(r, snap)
        primary = account_primary_name(r, snap)
        ws_chip = workspace_badge_html(r, snap)
        body_rows.append((
            f'{link(r["name"], primary)}<div class="acct-meta">{prov_badge(r["provider"])}{_plan_badge_html(r["provider"], snap)}{ws_chip}</div>',
            *(_matrix_cell(snap, g, ref_ts, targets, r) for g in groups),
        ))
    note = '<p class="card-sub">每格显示该额度组下各窗口（5h / 周额度等）的剩余比例与最近刷新时间；悬停可查看精确刷新时刻。</p>'
    return card("", note + table(header, body_rows, cls="matrix"))


# ---------------------------------------------------------------------------
# Account detail
# ---------------------------------------------------------------------------


def _connection_kind():
    return (ctx().conn or {}).get("kind") or "ssh"


def _login_section(a, csrf, devices):
    name, provider = a["name"], a["provider"]
    if a["runner"] != RUNNER:
        setup = console_pages.google_setup_notice() if provider == "antigravity" and not login.google_oauth_configured() else ""
        return (
            f'<section id="login"><h2>账号登录与凭据导入</h2>{setup}<p>请在该账号绑定的运行器 <code>{e(a["runner"])}</code> 上执行 '
            f'<code>sudo -u qrefresh -H /usr/local/bin/quota-refresh login {e(name)}</code> 或 '
            f'<code>sudo -u qrefresh -H /usr/local/bin/quota-refresh import-auth {e(name)}</code>。</p></section>'
        )
    live = devices.current(name)
    status = live.get("status")
    mode = live.get("mode")
    detail = f"（{e(live['detail'])}）" if live.get("detail") else ""
    banner = {
        "starting": ("info", "正在生成官方授权会话，页面将自动刷新…"),
        "verifying": ("info", "正在校验授权并读取最新额度，页面将自动刷新…"),
        "success": ("ok", "授权校验通过，最新额度已同步刷新。"),
        "busy": ("warn", "该账号当前正在执行采集或登录，请几秒后重试。"),
        "cancelled": ("info", "已取消上一次登录会话。"),
        "failed": ("err", "上一次登录会话未完成，可重新发起" + detail + "。"),
    }.get(status)
    via_public = _connection_kind() == "public"
    parts = ['<section id="login"><div class="card-head"><h2>' + icon("key") + '账号登录与凭据导入</h2>'
             f'<span class="badge badge-{"info" if via_public else "teal"}">{"公网直连 · 手动粘贴回调" if via_public else "SSH 隧道 · 自动回调"}</span></div>']
    if banner:
        parts.append(alert(banner[1], banner[0]))
    if provider == "antigravity" and not login.google_oauth_configured():
        parts.append(console_pages.google_setup_notice())
    elif status == "waiting":
        auto_cb = bool(live.get("auto_callback"))
        dismiss_self = form(
            "/login-cancel",
            f'<button class="icon-btn dismiss-btn" data-tip="关闭当前授权链接" aria-label="关闭当前授权链接">{icon("x")}</button>',
            csrf,
            name,
            cls="qs-form dismiss-form",
        )
        if mode == "browser":
            port = live.get("callback_port") or 1455
            paste_form = form(
                "/login-callback",
                '<label style="display:block">回调链接 <input name="callback" style="width:100%" required '
                f'placeholder="http://127.0.0.1:{e(port)}/auth/callback?code=...&amp;state=..."></label>'
                "<button>提交回调完成登录</button>",
                csrf,
                name,
            )
            if auto_cb:
                parts.append(
                    '<div class="link-row" style="margin:8px 0">'
                    f'<a class="btn" href="{e(live["url"])}">{icon("link")}打开 OpenAI 授权页</a>'
                    f'{copy_btn(live["url"])}'
                    f'<a class="btn btn-sec btn-sm" href="{e(live["url"])}" target="_blank" rel="noreferrer">新标签页</a>'
                    f'{dismiss_self}</div>'
                    f'<p class="muted small">当前通过管理台 SSH 隧道（<code>127.0.0.1:{e(port)}</code>）接收自动回调；也可点击「复制链接」粘贴到其他浏览器配置文件或无痕窗口完成登录。</p>'
                    '<details class="panel"><summary>手动粘贴回调 / 查看链接</summary>'
                    f'<input type="text" readonly class="copy-url" value="{e(live["url"])}" aria-label="完整授权链接">{paste_form}</details>'
                )
            else:
                auto_hint = (
                    f'当前通过公网访问，浏览器授权后会跳转到 <code>http://127.0.0.1:{e(port)}/auth/callback?...</code> 并显示无法连接，这是正常现象，'
                    '请复制地址栏完整链接粘贴到下方：' if via_public else
                    f'若浏览器跳转到 <code>http://127.0.0.1:{e(port)}/auth/callback?...</code> 未自动完成，请直接复制地址栏完整链接粘贴到下方：'
                )
                parts.append(
                    '<ol class="step-list">'
                    f'<li><div class="link-row"><a class="btn" href="{e(live["url"])}" target="_blank" rel="noreferrer">{icon("link")}打开 OpenAI 官方网页授权</a>'
                    f'{copy_btn(live["url"])}{dismiss_self}</div>'
                    f'<input type="text" readonly class="copy-url" value="{e(live["url"])}" aria-label="完整授权链接"></li>'
                    f'<li>{auto_hint}{paste_form}</li></ol>'
                )
        elif mode == "google":
            port = live.get("callback_port")
            paste_form = form(
                "/login-callback",
                '<label style="display:block">授权码或回调链接 <input type="password" name="callback" style="width:100%" autocomplete="off" required '
                'placeholder="粘贴一次性授权码或回调链接（code=...&amp;state=...）"></label>'
                "<button>提交授权码</button>",
                csrf,
                name,
            )
            if auto_cb:
                parts.append(
                    '<div class="link-row" style="margin:8px 0">'
                    f'<a class="btn" href="{e(live["url"])}">{icon("link")}打开 Google 授权页</a>'
                    f'{copy_btn(live["url"])}'
                    f'<a class="btn btn-sec btn-sm" href="{e(live["url"])}" target="_blank" rel="noreferrer">新标签页</a>'
                    f'{dismiss_self}</div>'
                    f'<p class="muted small">当前通过管理台 SSH 隧道（<code>127.0.0.1:{e(port)}</code>）接收自动回调；也可点击「复制链接」粘贴到其他 Chrome 配置文件或无痕窗口完成登录。</p>'
                    '<details class="panel"><summary>手动粘贴回调 / 查看链接</summary>'
                    f'<input type="text" readonly class="copy-url" value="{e(live["url"])}" aria-label="完整授权链接">{paste_form}</details>'
                )
            else:
                parts.append(
                    '<ol class="step-list">'
                    f'<li><div class="link-row"><a class="btn" href="{e(live["url"])}" target="_blank" rel="noreferrer">{icon("link")}打开 Google 官方授权页面</a>'
                    f'{copy_btn(live["url"])}{dismiss_self}</div>'
                    f'<input type="text" readonly class="copy-url" value="{e(live["url"])}" aria-label="完整授权链接"></li>'
                    '<li>完成授权后，将页面显示的一次性授权码或完整回调地址粘贴到下方，系统将通过 PKCE 换取凭据并运行只读 <code>/usage</code> 核验后原子激活：'
                    f'{paste_form}</li></ol>'
                )
        elif mode == "claude":
            parts.append(
                '<ol class="step-list">'
                f'<li><div class="link-row"><a class="btn" href="{e(live["url"])}" target="_blank" rel="noreferrer">{icon("link")}打开 Claude 官方授权页面</a>'
                f'{copy_btn(live["url"])}{dismiss_self}</div>'
                f'<input type="text" readonly class="copy-url" value="{e(live["url"])}" aria-label="完整授权链接"></li>'
                '<li>使用要接入的 Claude 账号登录并点击 Authorize，页面会显示一段 <code>授权码#state</code>，'
                '复制整段（或完整回调地址）粘贴到下方；系统通过 PKCE 换取凭据，并以只读 <code>/api/oauth/usage</code> 核验后原子激活：'
                + form(
                    "/login-callback",
                    '<label style="display:block">授权码或回调链接 <input type="password" name="callback" style="width:100%" autocomplete="off" required '
                    'placeholder="粘贴 code#state 或 https://platform.claude.com/oauth/code/callback?code=...&amp;state=..."></label>'
                    "<button>提交授权码</button>",
                    csrf,
                    name,
                )
                + '</li></ol>'
            )
        elif mode == "device":
            parts.append(
                f'<div class="link-row" style="margin:8px 0"><span>在官方验证页面输入设备码 <strong class="mono" style="font-size:1.1rem">{e(live.get("code"))}</strong></span>'
                f'{copy_btn(live.get("code") or "", "复制设备码", tip_text="复制设备码到剪贴板")}'
                f'<a class="btn btn-sm" href="{e(live["url"])}" target="_blank" rel="noreferrer">打开设备验证页面</a>'
                f'{copy_btn(live["url"])}{dismiss_self}</div>'
            )
    elif status in ("starting", "verifying"):
        parts.append(
            f'<div class="link-row"><a class="btn btn-sm" href="/account?{e(urlencode({"name": name}))}">刷新状态</a>'
            + form("/login-cancel", f'<button class="icon-btn dismiss-btn" data-tip="取消当前登录会话" aria-label="取消当前登录会话">{icon("x")}</button>',
                   csrf, name, cls="qs-form dismiss-form")
            + '</div>'
        )
    else:
        if provider == "codex":
            parts.append(
                form("/login", field("mode", "browser") + field("go", "1") + f"<button>{icon('globe')}发起 ChatGPT 网页授权（推荐）</button>", csrf, name)
                + '<small class="muted">使用官方 OAuth + PKCE 网页授权，无需开启设备代码；SSH 隧道下自动回调，公网访问支持手动粘贴回调地址。</small>'
            )
        elif provider == "claude":
            parts.append(
                form("/login", field("mode", "claude") + f"<button>{icon('globe')}发起 Claude 网页授权（推荐）</button>", csrf, name)
                + '<small class="muted">与 Claude Code <code>claude auth login</code> 相同的官方订阅授权（Pro / Max / Team / Enterprise）；'
                f'也可在运行器终端执行 <code>sudo -u qrefresh -H /usr/local/bin/quota-refresh login {e(name)}</code>。</small>'
            )
        else:
            parts.append(
                form("/login", field("mode", "google") + field("go", "1") + f"<button>{icon('globe')}发起 Google 网页授权（推荐）</button>", csrf, name)
                + f'<small class="muted">使用官方 Google OAuth + PKCE 网页授权，SSH 隧道下自动回调；也可在运行器终端执行 <code>sudo -u qrefresh -H /usr/local/bin/quota-refresh login {e(name)}</code>。</small>'
            )
    hint = {
        "codex": "支持粘贴官方 auth.json、单账号导出 JSON，或单独的 ChatGPT OAuth refresh_token（自动换取完整凭据并通过 account/read 实测，失败自动回滚原凭据）。",
        "claude": "支持粘贴 Claude Code 的 ~/.claude/.credentials.json（claudeAiOauth）、Cockpit 单账号导出 JSON，或单独的 OAuth refresh_token"
                  "（sk-ant-ort01-...，自动刷新并通过只读 /api/oauth/usage 核验后原子激活）。"
                  "claude setup-token 生成的 sk-ant-oat 长期令牌只有推理权限、无法读取额度，API Key 不属于订阅额度，二者均会被拒绝。",
    }.get(provider, "支持粘贴单账号导出 JSON、antigravity-oauth-token JSON，或单独的 Google refresh_token（1//...，自动刷新并通过只读 /usage 核验后原子激活）。")
    if can("admin"):
        parts.append(
            f'<details class="panel"><summary>导入已有凭据（单账号 JSON / refresh_token）</summary><p><small class="muted">{e(hint)}'
            ' 多账号导出文件请使用「登录与导入 → 批量导入」，或在本机运行 <code>quota-refresh.ps1</code> / <code>quota-refresh.sh import-auth</code> 按筛选条件裁剪后上传。</small></p>'
            + form(
                "/import-auth",
                '<p><textarea name="credential" rows="4" required '
                'placeholder="粘贴单账号凭据 JSON 或 refresh_token（不会在页面回显或写入日志）"></textarea></p>'
                "<button>验证并导入凭据</button>",
                csrf,
                name,
            )
            + "</details>"
        )
    if provider == "codex" and status not in ("waiting", "starting", "verifying"):
        parts.append(
            '<details class="panel"><summary>备选：使用设备代码登录（需先在 ChatGPT 安全设置开启，不推荐）</summary>'
            '<p><small class="muted">设备代码存在钓鱼风险，仅在无法使用标准网页 OAuth 或凭据导入时临时启用，登录完成后建议关闭该开关。</small></p>'
            + form("/login", field("mode", "device") + '<button class="btn-sec btn-sm">使用设备代码登录</button>', csrf, name)
            + "</details>"
        )
    parts.append("</section>")
    return "".join(parts)


def _history_section(db, name, ref_ts):
    try:
        rows = db.execute(
            "SELECT id, at, reason, data->'groups' AS groups FROM snapshots WHERE account=%s ORDER BY id DESC LIMIT 60", (name,)
        ).fetchall()
    except Exception:
        rows = []
    norm_rows = []
    for r in (rows or []):
        if not isinstance(r, dict) or not r.get("at"):
            continue
        grp = r.get("groups")
        if not isinstance(grp, dict) and isinstance(r.get("data"), dict):
            grp = r["data"].get("groups")
        if isinstance(grp, dict):
            norm_rows.append({"id": r.get("id"), "at": r["at"], "reason": r.get("reason"), "groups": grp})
    rows = norm_rows
    if not rows:
        return ""
    series = {}
    series_weekly = {}
    for r in rows:
        for gname, detail in (r["groups"].items()):
            for wid, w in ((detail or {}).get("windows") or {}).items():
                rem = _remaining(w)
                if rem is None or w.get("unit") != "fraction" or w.get("disabled"):
                    continue
                wlbl = humanize_window_label(w.get("label") or wid)
                key = f"{gname} · {wlbl}"
                series.setdefault(key, []).append((r["at"], float(rem)))
                mins = _window_minutes(w)
                if (mins != 10**9 and mins > 1440) or ("周" in wlbl):
                    series_weekly[key] = True
                else:
                    series_weekly.setdefault(key, False)
    short_palette = ("--brand", "--ok", "--info")
    weekly_palette = ("--warn", "--purple", "--crit")
    keys = sorted(series, key=lambda k: -len(series[k]))[:6]
    chart_items = []
    legend_parts = []
    s_idx = 0
    w_idx = 0
    for k in keys:
        is_week = bool(series_weekly.get(k))
        if is_week:
            color = weekly_palette[w_idx % len(weekly_palette)]
            w_idx += 1
            dash = "6 3"
            swatch = f'<i class="leg-dash" style="border-top-color:var({color})" aria-hidden="true"></i>'
            lbl_suffix = "（虚线）"
        else:
            color = short_palette[s_idx % len(short_palette)]
            s_idx += 1
            dash = ""
            swatch = f'<i style="background:var({color})" aria-hidden="true"></i>'
            lbl_suffix = ""
        chart_items.append((color, series[k], dash))
        legend_parts.append(f'<span>{swatch}{e(k)}{lbl_suffix}</span>')
    chart = sparkline(chart_items, height=70)
    legend = "".join(legend_parts)
    log_rows = []
    for r in rows[:12]:
        wins = _iter_flat_windows({"groups": r["groups"]})
        brief = " · ".join(
            f"{t} {round(_remaining(w) * 100)}%" for _g, t, w in wins[:3]
            if _remaining(w) is not None and w.get("unit") == "fraction"
        )
        log_rows.append((e(fmt(r["at"])), e(SNAPSHOT_REASONS.get(r.get("reason"), r.get("reason"))), f'<small>{e(brief or "—")}</small>'))
    span_txt = f"{fmt_short(rows[-1]['at'])} → {fmt_short(rows[0]['at'])}"
    return (
        '<section id="history"><div class="card-head"><h2>' + icon("activity") + '额度趋势与采集记录</h2>'
        f'<span class="muted small">最近 {len(rows)} 次采集 · {e(span_txt)}</span></div>'
        + (chart + f'<div class="legend">{legend}</div>' if chart else "")
        + '<h3>最近采集</h3>' + table(("时间", "原因", "窗口剩余"), log_rows)
        + '</section>'
    )


def _claude_program_hint(snap):
    program = (snap or {}).get("reset_program")
    if program is None:
        return "未返回限额重置信息"
    _, has_unk, incomp = _claude_inventory_state(snap)
    if incomp:
        return "本次额度信息不完整"
    if has_unk:
        return "剩余次数未知"
    if not program.get("eligible"):
        return "不符合条件" + (f"（{program['ineligible_reason']}）" if program.get("ineligible_reason") else "")
    return "暂无可用重置"


def _claude_limits_text(keys):
    return "、".join(LIMIT_TITLES.get(k, k) for k in keys or ()) or "—"


def _claude_reset_section(a, snap, csrf, ref_ts, *, can_use):
    program = snap.get("reset_program")
    name = a["name"]
    if a.get("redeem"):
        note = f'<span class="badge badge-teal">自动使用已开启（到期前 {int(a.get("lead_seconds") or 300)} 秒）</span>'
        note += ('　<span class="badge badge-info">智能提前使用已开启</span>' if a.get("smart_redeem")
                 else '　<span class="badge badge-muted">智能提前使用未开启</span>')
    else:
        note = '<span class="badge badge-muted">自动使用未开启</span>'
    count, _ = _available_cards(snap)
    confirmed, has_unk, incomp = _claude_inventory_state(snap)
    if program is None or has_unk or incomp:
        if program is not None and confirmed > 0:
            summary_badge = f'<span class="badge badge-amber">已确认可用 {e(confirmed)} 次</span>'
        else:
            summary_badge = '<span class="badge badge-muted">剩余次数未知</span>'
    else:
        summary_badge = f'<span class="badge badge-amber">剩余 {e(count or 0)} 次</span>'
    out = f'<h3>限额重置（Limit reset）　{summary_badge}　{note}</h3>'
    if program is None:
        return out + '<p class="muted">官方用量接口未返回限额重置计划（该账号可能尚未获得重置资格）。</p>'
    facts = []
    if incomp:
        facts.append('<span class="badge badge-amber">本次额度信息不完整</span>')
    if not program.get("eligible"):
        facts.append(f'<span class="badge badge-muted">不符合条件{("：" + e(program["ineligible_reason"])) if program.get("ineligible_reason") else ""}</span>')
    if program.get("at_limit"):
        facts.append('<span class="badge badge-err">当前已触及限额</span>')
    if program.get("exhausted"):
        facts.append(f'<span class="badge badge-amber">已耗尽：{e(_claude_limits_text(program["exhausted"]))}</span>')
    if program.get("cooldown_until") and program["cooldown_until"] > ref_ts:
        facts.append(f'<span class="badge badge-info">冷却至 {e(fmt(program["cooldown_until"]))}</span>')
    if program.get("weekly_resets_at"):
        facts.append(f'<span class="badge badge-muted">周额度刷新 {e(fmt(program["weekly_resets_at"]))}</span>')
    if facts:
        out += '<div class="btn-row" style="margin:6px 0 10px">' + "".join(facts) + "</div>"
    cards = [c for c in snap.get("cards") or () if isinstance(c, dict) and c.get("type") == "claudeLimitReset"]
    if not cards:
        if incomp:
            return out + '<p class="muted">本次额度信息不完整，部分限额重置条目未能解析，请稍后重新采集。</p>'
        return out + '<p class="muted">暂无已发放的限额重置。Anthropic 会按活动向订阅账号发放，发放后此处自动出现。</p>'
    next_id = program.get("next_grant_id")
    rows = []
    for c in sorted(cards, key=lambda c: c.get("expires") or 10**18):
        if c.get("status") == "available" and c.get("usable_now") and (not next_id or next_id == c["id"]):
            state = '<span class="badge badge-ok">现在可用</span>'
        elif c.get("status") != "available":
            state = f'<span class="badge badge-muted">{label(c.get("status"))}</span>'
        else:
            why = c.get("unavailable_reason") or ("needs_limit" if c.get("use_requires_limit") else "unavailable")
            state = f'<span class="badge badge-amber">{label(why)}</span>'
        if next_id == c["id"]:
            state += ' <span class="badge badge-info">下一张</span>'
        kind = {"session": "5h 会话", "weekly": "周额度", "full": "全部限额"}.get(c.get("reset_type"), "")
        if c.get("kind") == "fable":
            kind = (kind + " · " if kind else "") + "返还周额度"
        if not c.get("use_requires_limit"):
            kind = (kind + " · " if kind else "") + "无需触及限额"
        action = "—"
        if can_use and c.get("status") == "available" and c.get("usable_now") and (not next_id or next_id == c["id"]) \
                and (not c.get("expires") or c["expires"] > ref_ts):
            action = _redeem_confirm_modal(
                a, snap, c, csrf, ref_ts,
                scope="claude-tbl",
                trigger_label="立即使用并刷新",
                trigger_cls="btn-sm btn-sec",
                trigger_tip="打开确认弹窗，核对限额重置权益与当前额度后再执行",
            )
        rows.append((
            f'<strong>{e(c.get("label") or "限额重置")}</strong><br><small class="muted mono">{e(c["id"])}</small>',
            e(kind or "—"),
            e(_claude_limits_text(c.get("clears"))),
            f'{e("?" if c.get("uses_left") is None else c.get("uses_left"))} / {e("?" if c.get("uses_total") is None else c.get("uses_total"))}',
            f'{e(fmt(c.get("expires")))} <small class="muted">（{e(fmt_rel(c.get("expires"), ref_ts))}）</small>' if c.get("expires") else "—",
            state,
            action,
        ))
    return out + table(("名称 / ID", "类型", "可重置的限额", "剩余次数", "到期时间（倒计时）", "状态", "手动操作"), rows)


def _display_snapshot(db, a, snap):
    """Return a copy of snap enriched with Claude aliases and cached price-book rates when missing."""
    base = snap if isinstance(snap, dict) else {}
    models = base.get("models")
    need_claude_models = a.get("provider") == "claude" and not models
    if not models and not need_claude_models:
        return base
    candidate_models = models or WAKE_MODELS
    needs_prices = any(isinstance(m, dict) and not m.get("prices") for m in candidate_models)
    book = None
    if needs_prices:
        try:
            book = one(db, "SELECT * FROM price_catalogs WHERE runner=%s", (a["runner"],))
        except Exception:
            book = None
    if not need_claude_models and not book:
        return base
    enriched = copy.deepcopy(base)
    if need_claude_models:
        enriched["models"] = [dict(m) for m in WAKE_MODELS]
    if book:
        enriched.setdefault("groups", {})
        attach_prices(a["provider"], enriched, book)
    return enriched


def _model_option_label(provider, m, rate):
    mid = m["id"]
    base = f"Claude {mid.capitalize()} ({mid})" if provider == "claude" and mid in ("haiku", "sonnet", "opus") else mid
    return f'{base} · ${rate["input"]}/${rate["output"]}' if rate else base


def _model_option_title(provider, m, rate):
    parts = []
    name = str(m.get("name") or "").strip()
    if name and name != m["id"]:
        parts.append(name)
    efforts = model_efforts(m)
    if len(efforts) > 1:
        parts.append("推理档位：" + "/".join(efforts))
    if rate:
        tier_lbl = {"standard": "标准", "flex": "Flex", "fast": "Fast", "ultrafast": "Ultrafast"}.get(rate["tier"], rate["tier"])
        note = "（订阅不按此计费，仅作对比）" if provider == "claude" else ""
        parts.append(f'{tier_lbl}参考价：输入 ${rate["input"]} / 输出 ${rate["output"]} 每百万文本 token{note}')
        extras = other_model_prices(m, rate["tier"])
        if extras:
            parts.append("其他档位：" + "，".join(f"{t} ${inp}/${out}" for t, inp, out in extras))
        if rate.get("source"):
            parts.append("价表：" + rate["source"])
    flags = [str(x) for x in (m.get("flags") or ()) if x]
    if flags:
        parts.append("标记：" + ", ".join(flags))
    return " · ".join(parts)


def _model_select_html(field_name, provider, models, raw_models=(), *, pinned_model="", auto_label="自动（组内最低成本）",
                       aria_label="", data_tip=""):
    opts = [f'<option value=""{" selected" if not pinned_model else ""}>{e(auto_label)}</option>']
    found = False
    for m in models:
        mid = m["id"]
        rate = default_model_price(provider, m)
        lbl = _model_option_label(provider, m, rate)
        title_txt = _model_option_title(provider, m, rate)
        sel = " selected" if pinned_model == mid else ""
        if sel:
            found = True
        title_attr = f' title="{e(title_txt)}"' if title_txt else ""
        opts.append(f'<option value="{e(mid)}"{sel}{title_attr}>{e(lbl)}</option>')
    if pinned_model and not found:
        raw_match = next((m for m in (raw_models or ()) if isinstance(m, dict) and m.get("id") == pinned_model), None)
        miss_tip = ("当前快照中该模型已隐藏或标记为下线/停用，保留原固定配置以免丢失"
                    if raw_match else "当前快照列表中暂未包含该模型，保留原固定配置以免丢失")
        opts.append(f'<option value="{e(pinned_model)}" selected title="{e(miss_tip)}">已固定：{e(pinned_model)}（当前列表暂无）</option>')
    aria_attr = f' aria-label="{e(aria_label)}"' if aria_label else ""
    tip_attr = f' data-tip="{e(data_tip)}"' if data_tip else ""
    return f'<select name="{e(field_name)}"{aria_attr}{tip_attr}>{"".join(opts)}</select>'


def _pool_effort_choices(avail_models, pinned_model, pinned_effort, selection):
    if pinned_model:
        row = next((m for m in avail_models if m["id"] == pinned_model), None)
        if row:
            effs = list(model_efforts(row))
            if len(effs) <= 1 and not pinned_effort:
                return (), ""
            if pinned_effort and pinned_effort not in effs:
                effs.append(pinned_effort)
            if not effs:
                effs = ["low"]
            cur = pinned_effort or (selection["effort"] if selection else ("low" if "low" in effs else effs[0]))
            return effs, cur
        if pinned_effort:
            effs = [x for x in EFFORTS if x in ("low", pinned_effort)] or [pinned_effort]
            return effs, pinned_effort
        return (), ""
    union = {x for m in avail_models if len(effs := model_efforts(m)) > 1 for x in effs}
    effs = [x for x in EFFORTS if x in union]
    if len(effs) <= 1:
        return (), ""
    return effs, ("low" if "low" in effs else effs[0])


def _effort_select_html(field_name, efforts, current, *, cls="", aria_label=""):
    if not efforts:
        return ""
    opts = "".join(f'<option value="{e(x)}"{" selected" if x == current else ""}>{e(x)}</option>' for x in efforts)
    cls_attr = f' class="{e(cls)}"' if cls else ""
    aria_attr = f' aria-label="{e(aria_label)}"' if aria_label else ""
    return f'<select name="{e(field_name)}"{cls_attr}{aria_attr} title="推理等级（支持多档推理的模型生效，默认 low）">{opts}</select>'


def account_page(db, name, offset, csrf, devices, *, auth_badge="", principal=None, notice="", probe_runner=None):
    ref_ts = now()
    a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
    if not a:
        raise ValueError("找不到该账号")
    s = one(db, "SELECT data FROM snapshots WHERE id=%s", (a.get("last_snapshot"),))
    snap = s["data"] if s else {}
    rail_rows, trashed_rows = _fetch_all_accounts(db, fallback_account={**a, "snap": snap})

    groups = snap.get("groups", {})
    _dot, status_pill = _status_badge_html(a)
    plan_pill = _plan_badge_html(a["provider"], snap)
    display_title = format_account_display(a, snap)
    can_operate_role = principal is None or principal.can("operate")
    operate = can_operate_role and not a.get("trashed_at")
    admin = principal is None or principal.can("admin")
    live_login = devices.current(name) if devices is not None else {}

    back = "/account?" + urlencode({"name": name})
    top_btns = []
    if operate and not a.get("trashed_at"):
        top_btns.append(form("/check", f'<button data-tip="只读采集一次最新额度，不消耗额度">{icon("refresh")}立即检查额度</button>', csrf, name, cls="inline-form"))
        if a["runner"] == RUNNER:
            top_btns.append(form("/wake-now", f'<button class="btn-sec" data-tip="立即向已开启的额度池发送续订请求，并核对窗口计时是否推进">{icon("zap")}立即唤醒实测</button>', csrf, name, cls="inline-form"))
    err_alert = _error_banner_html(a, csrf, compact=False, back=back, live=live_login)
    notice_map = {
        "auth_ok": ("ok", "授权校验通过并已激活，最新额度已同步刷新。"),
        "checked": ("ok", "已完成只读额度采集，当前数据已更新。"),
        "check_failed": ("err", "立即检查未成功完成，请查看下方错误详情或稍后重试。"),
        "checking": ("info", "已触发立即检查，页面将在 2 秒后自动刷新最新额度…"),
        "woken": ("ok", "已完成立即唤醒实测，请核对下方窗口计时与执行记录。"),
        "redeemed": ("ok", "已完成重置卡 / 限额重置操作，请核对下方执行记录。"),
        "scheduled": ("info", "已将账号排入完整调度队列（将按当前策略采集并执行），请稍候刷新查看。"),
        "policy_saved": ("ok", "调度参数已保存并立即生效。"),
        "rebound": ("info", "身份绑定已重置，请重新发起授权或导入新凭据。"),
        "stopped": ("ok", "已停止该账号的全部排队任务并暂停自动调度。"),
        "probing": ("info", "已启动测智 / 模型指纹测试，页面将自动刷新显示结果…"),
        "probe_busy": ("warn", "该账号已有正在运行或排队中的测智任务，请等待当前任务完成后再试。"),
        "probe_saved": ("ok", "该额度池的定时测智策略已保存。"),
        "probe_deleted": ("ok", "已删除指定的测智记录。"),
    }
    notice_html = alert(notice_map[notice][1], notice_map[notice][0]) if notice in notice_map else ""
    trash_banner = ""
    if a.get("trashed_at"):
        t_btns = []
        if can_operate_role:
            t_btns.append(confirm_modal(
                modal_id("acct-restore", name),
                "从回收站恢复（保持暂停）",
                "从回收站恢复账号",
                f"<p>将账号 <strong>{e(display_title)}</strong> 移回主列表（保持暂停状态）。</p>",
                form("/restore-account", field("confirm", "on") + field("enable", "0") + field("back", back)
                     + f'<button class="btn-sm">{icon("undo")}确认恢复</button>', csrf, name, cls="inline-form"),
                trigger_cls="btn-sm btn-sec",
                trigger_ico="undo",
                tone="info",
            ))
            t_btns.append(confirm_modal(
                modal_id("acct-restore-on", name),
                "恢复并立即检查",
                "恢复账号并立即检查额度",
                f"<p>将账号 <strong>{e(display_title)}</strong> 移回主列表、启用调度并立即采集一次最新额度。</p>",
                form("/restore-account", field("confirm", "on") + field("enable", "1") + field("back", back)
                     + f'<button class="btn-sm">{icon("refresh")}确认恢复并检查</button>', csrf, name, cls="inline-form"),
                trigger_cls="btn-sm",
                trigger_ico="refresh",
                tone="warn",
            ))
        if admin:
            t_btns.append(_remove_confirm_modal(a, display_title, csrf, back="/trash?removed=1", scope="acct-top"))
        trash_banner = alert(
            f'<strong>该账号当前位于回收站</strong>（移入于 {e(fmt_full(a.get("trashed_at")))} · 原因：{e(a.get("trash_reason") or "手动移入")}）。'
            '全部定时采集、唤醒与兑卡任务均已停止，隔离凭据仍保留。'
            + (f'<div class="btn-row" style="margin-top:8px">{"".join(t_btns)}</div>' if t_btns else ""),
            "warn",
            "trash",
        )
    card_cnt, avail_cards = _available_cards(snap)
    wins_all = _iter_flat_windows(snap)
    exhausted = sum(1 for _, _, w in wins_all if _remaining(w) == 0 and not w.get("disabled"))

    hero_quick = []
    if operate and not a.get("trashed_at"):
        hero_quick.append(_flag_switch(a, csrf, "enabled", "账号调度", back + "#top"))
        hero_quick.append(_flag_switch(a, csrf, "wake", "自动唤醒", back + "#top"))
        hero_quick += _class_switches(a, snap, csrf, back + "#top")
        if a["provider"] in CARD_PROVIDERS:
            hero_quick.append(_flag_switch(a, csrf, "redeem", "临期兑换重置卡" if a["provider"] == "codex" else "自动使用限额重置", back + "#top"))
            hero_quick.append(_flag_switch(a, csrf, "smart_redeem", "智能兑换（方案 A）" if a["provider"] == "codex" else "智能提前使用", back + "#top"))
    hero_quick_html = (f'<div class="acct-hero-quick"><span class="q-title">常用开关</span>{"".join(hero_quick)}'
                       f'{tip("立即生效。5 小时 / 周续订会同时作用于下面所有额度池；单个额度池的开关与节奏在「额度池与续订」中调整。")}</div>'
                       if hero_quick else "")
    if a["provider"] == "codex":
        card_kpi = kpi("重置卡", f'{card_cnt} <small class="muted">张</small>',
                       ("最近到期 " + e(fmt_rel(avail_cards[0]["expires"], ref_ts))) if avail_cards and avail_cards[0].get("expires") else "无临期卡",
                       tone="warn" if avail_cards else "", ico="card")
    elif a["provider"] == "claude":
        conf, has_unk, incomp = _claude_inventory_state(snap)
        prog_missing = snap.get("reset_program") is None
        if prog_missing or has_unk or incomp:
            kpi_val = f'{conf} <small class="muted">次（已确认）</small>' if (not prog_missing and conf > 0) else '未知'
        else:
            kpi_val = f'{card_cnt or 0} <small class="muted">次</small>'
        card_kpi = kpi("限额重置", kpi_val,
                       ("最近到期 " + e(fmt_rel(avail_cards[0]["expires"], ref_ts))) if avail_cards and avail_cards[0].get("expires") else
                       _claude_program_hint(snap), tone="warn" if avail_cards else "", ico="card")
    else:
        card_kpi = kpi("调度周期", e(fmt_duration(a.get("poll_seconds"))), f'加速下限 {e(fmt_duration(a.get("min_poll_seconds", 60)))}', ico="clock")
    if a.get("trashed_at"):
        next_kpi = kpi("下次检查", "位于回收站", "已停止全部自动任务", ico="trash")
    elif not a.get("enabled", True) and a.get("status") != "unavailable":
        next_kpi = kpi("下次检查", "已暂停", "打开「账号调度」后恢复", ico="pause")
    elif _is_stopped_due(a.get("due_at")) or a.get("status") in ("unavailable", "needs_login", "identity_mismatch"):
        next_kpi = kpi("下次检查", "已停止重试", "手动点击「立即检查额度」可单次核验", tone="warn", ico="refresh")
    else:
        next_kpi = kpi("下次检查", e(fmt_rel(a.get("due_at"), ref_ts) or "立即"), e(fmt(a.get("due_at"))), ico="refresh")
    ws_chip = workspace_badge_html(a, snap)
    obs_ts_detail = _snap_obs_ts(a, snap, ref_ts)
    latest_wakes = _latest_pool_wakes(db, a)
    display_snap = _display_snapshot(db, a, snap)
    catalog_alert = _catalog_error_callout_html(db, rail_rows, account={**a, "snap": display_snap})
    header_card = (
        notice_html
        + catalog_alert
        + trash_banner
        + '<section id="top">'
        '<div class="acct-card-head">'
        '<div class="acct-ident">'
        f'<div class="acct-name">{prov_badge(a["provider"])} {plan_pill} {ws_chip} {status_pill} {_event_badge(a, snap, ref_ts, latest_wakes=latest_wakes)}</div>'
        f'<div class="acct-meta" style="margin-top:6px"><code>{e(a["name"])}</code>'
        f'<span>运行器 {e(a["runner"])}</span>'
        + (f'<span>备注 {e(a.get("label"))}</span>' if a.get("label") else "")
        + '</div></div>'
        f'<div class="btn-row">{"".join(top_btns)}</div>'
        '</div>'
        '<div class="kpi-grid" style="margin:14px 0 0">'
        + kpi("最近采集", e(fmt_ago(a.get("last_seen"), ref_ts)), e(fmt(a.get("last_seen"))), ico="clock")
        + next_kpi
        + kpi("额度窗口", f'{len(wins_all)} <small class="muted">个</small>',
              f'{exhausted} 个耗尽' if exhausted else "全部有余量", tone="crit" if exhausted else "ok", ico="layers")
        + card_kpi
        + '</div>'
        f'{hero_quick_html}{err_alert}</section>'
    )

    nav = (
        '<nav class="anchor-nav"><a href="#quota">额度池与续订</a>'
        + ('<a href="#cards">重置卡</a>' if a["provider"] in CARD_PROVIDERS else "")
        + '<a href="#probes">测智与指纹</a><a href="#login">登录与凭据</a><a href="#policy">调度参数</a><a href="#history">额度趋势</a>'
        '<a href="#records">执行记录</a><a href="#maint">回收站与维护</a></nav>'
    )

    mismatch_html = ""
    if a.get("status") == "identity_mismatch":
        mismatch_html = (
            '<section class="alert-warn"><h2>身份或工作区变更确认</h2>'
            "<p>检测到当前登录的账号或工作区与先前绑定不同。若这是有意切换，可接受新身份并建立新基线。</p>"
            + confirm_modal(
                modal_id("rebind-mismatch", name),
                "接受当前身份并重新绑定",
                "确认接受新身份并重新绑定",
                f"<p>确认将槽位 <code>{e(name)}</code> 切换绑定到当前磁盘上的新账号/工作区身份，并关闭旧基线下的待执行任务？</p>",
                form("/rebind", field("confirm", "on") + field("expected", _target_version(a)) + '<button class="btn-sm">确认重新绑定</button>', csrf, name, cls="inline-form"),
                trigger_cls="btn",
                tone="warn",
            )
            + "</section>"
        )

    login_html = _login_section(a, csrf, devices) if operate else ""

    # ---- Layer 2: pools (status + one-click switches) with layer 3 (model / request) folded inside ----
    display_groups = display_snap.get("groups", {})
    raw_models = display_snap.get("models") or []
    renewing = _renewal_targets(a, snap)
    bindings = target_groups(a["provider"], a.get("targets"), groups)
    wake_models_map = a.get("wake_models") if isinstance(a.get("wake_models"), dict) else {}
    snap_cat_hash = str((display_snap or {}).get("catalog_hash") or (snap or {}).get("catalog_hash") or "")
    acct_plan_tag = str(a.get("plan_tag") or (display_snap or {}).get("plan") or (snap or {}).get("plan") or "")
    resolved = effective_targets(
        a["provider"], a.get("targets"), display_snap, wake_models=wake_models_map,
        now_ts=ref_ts, catalog_hash=snap_cat_hash, plan_tag=acct_plan_tag,
    )
    active_prompt = (ctx().settings or {}).get("wake_prompt") or load_wake_prompt(db)
    prompt_tip = (
        "默认「Output OK only」（实测将动作词 Reply 改为纯输出词 Output 可更好避开短信/通知类工具，且避开 Echo/Print 在编码 Agent 中诱导调用 Shell 的风险），"
        "且最低唤醒档自动开启关闭思考、最小输出与极简系统提示；"
        "可在「设置 → 调度与探测」切换预设，或在下方「测智与模型指纹」运行单次/按频率测智与 dubias 指纹检测。"
    )
    panels = []
    for group in sorted(set(groups) | set(bindings)):
        kind = pool_kind(structural_windows(snap, group), include_disabled=True)
        configured_on = group in bindings
        live = group in renewing
        head = [f'<span class="pp-name">{e(group)}</span>',
                f'<span class="pool-kind {kind}" data-tip="{e(KIND_TIPS[kind])}">{e(KIND_TITLES[kind])}</span>',
                '<span class="grow"></span>']
        if operate:
            if kind == "both" and configured_on:
                head.append(qseg(csrf, name, group, refresh_mode(a.get("window_modes"), group), MODE_OPTIONS,
                                 back=back + "#quota", aria=f"{group} 刷新节奏"))
            head.append(qswitch(csrf, name, "pool", group, "on" if configured_on else "off", "续订",
                                tip_text=f"开关「{group}」额度池的自动续订（窗口刷新后发送一条极简请求开始新计时）", back=back + "#quota"))
        rows = []
        pool_latest_wake = latest_wakes.get(group)
        for wid, w in _pool_windows(snap, group):
            win_renews = _window_renews(a, snap, group, w, renewing)
            win_anc = _window_anchor(snap, group, wid)
            is_unstarted_win = _is_window_unstarted(snap, group, wid, w, provider=a["provider"], observed_at=obs_ts_detail)
            if not live:
                state_badge = '<span class="badge badge-muted">续订已关闭</span>'
            elif not win_renews:
                state_badge = f'<span class="badge badge-muted">{e(_weekly_only(a, snap, group))} · 跳过此窗口</span>'
            elif w.get("disabled"):
                state_badge = '<span class="badge badge-muted">停用</span>'
            elif is_unstarted_win:
                b_cls, b_lbl, b_tip = _floating_wake_phase(
                    pool_latest_wake, ref_ts, wid=wid, ep_info=_window_floating_episode(snap, group, wid),
                    snap=snap, group=group, win_obj=w, obs_ts=obs_ts_detail,
                )
                state_badge = f'<span class="badge {b_cls}" data-tip="{e(b_tip)}">{e(b_lbl)}</span>'
            else:
                state_badge = ""
            rows.append(
                f'<div class="pp-win"><span class="lbl">{e(humanize_window_label(w.get("label") or wid))}</span>{_meter_html(w)}'
                f'<span class="reset">{fmt_reset_html(w.get("reset"), disabled=bool(w.get("disabled")), ref_ts=ref_ts, window=w, renewing=win_renews, provider=a["provider"], observed_at=obs_ts_detail, anchor=win_anc)}</span>'
                + (f'<span class="state">{state_badge}</span>' if state_badge else "") + '</div>'
            )
        group_obj = display_groups.get(group)
        avail_models = pool_models(a["provider"], raw_models, group, group_obj)
        pinned = bindings.get(group, "") if configured_on else ""
        pinned_model, pinned_effort = split_model_binding(pinned)
        pool_prior = wake_models_map.get(group)
        auto_selection = resolve_wake_model(
            a["provider"], "", raw_models, group, group_obj, prior=pool_prior,
            now_ts=ref_ts, catalog_hash=snap_cat_hash, plan_tag=acct_plan_tag,
        )
        selection = resolved.get(group) if configured_on else None
        pool_adv = _describe_model_advisory(group, selection) if configured_on else None
        avail_sources = list(dict.fromkeys(
            (r["source"], _price_source_label(r))
            for m in avail_models
            if (r := default_model_price(a["provider"], m)) and r.get("source")
        ))
        if selection:
            detail = f'实际使用 <b>{e(selection["model"])}</b> · 推理等级 {e(selection["effort"])}'
            if rate := selection.get("api_price"):
                note = "（订阅不按此计费，仅作对比）" if a["provider"] == "claude" else ""
                detail += f' · 参考 API 价 输入 ${e(rate["input"])} / 输出 ${e(rate["output"])} 每百万文本 token{note}'
                chosen_row = next((m for m in raw_models if isinstance(m, dict) and m.get("id") == selection["model"]), None)
                extras = other_model_prices(chosen_row, rate.get("tier")) if chosen_row else []
                if extras:
                    extra_txt = " · ".join(f"{t} ${inp}/${out}" for t, inp, out in extras)
                    detail += f' · 其他档位 {e(extra_txt)}'
                if rate.get("source"):
                    detail += f' · <a href="{e(rate["source"])}" target="_blank" rel="noreferrer">{e(_price_source_label(rate))}</a>'
            elif avail_sources:
                detail += f' · <a href="{e(avail_sources[0][0])}" target="_blank" rel="noreferrer">{e(avail_sources[0][1])}</a>'
            if pinned_model and not any(m["id"] == pinned_model for m in avail_models):
                detail += ' · <span class="warn-txt">当前列表未返回该固定模型，已保留配置</span>'
        elif configured_on:
            detail = "等待可比价格和可用模型"
            if avail_sources:
                detail += f' · <a href="{e(avail_sources[0][0])}" target="_blank" rel="noreferrer">{e(avail_sources[0][1])}</a>'
        else:
            detail = "续订已关闭，打开开关后按下面的模型发送请求"
            if auto_selection:
                detail += f'（自动将使用 {e(auto_selection["model"])}）'
        auto_label = "自动（最低消耗" if a["provider"] == "claude" else "自动（组内最低成本"
        if auto_selection:
            auto_txt = auto_selection["model"]
            if auto_rate := auto_selection.get("api_price"):
                auto_txt += f' ${auto_rate["input"]}/${auto_rate["output"]}'
            auto_label += f" · 当前：{auto_txt}"
        auto_label += "）"
        effort_choices, current_effort = _pool_effort_choices(avail_models, pinned_model, pinned_effort, selection)
        model_form = ""
        if operate and configured_on:
            model_select = _model_select_html(
                "value", a["provider"], avail_models, raw_models,
                pinned_model=pinned_model, auto_label=auto_label, aria_label=f"{group} 唤醒模型",
            )
            effort_select = _effort_select_html(
                "effort", effort_choices, current_effort, cls="pp-effort", aria_label=f"{group} 推理等级",
            )
            model_form = form(
                "/quick",
                field("op", "model") + field("key", group) + field("back", back + "#quota")
                + f'<div class="pp-model">{model_select}{effort_select}'
                '<button class="btn-sm btn-sec" data-tip="保存后立即生效；选「自动」并保存即恢复组内自动比价">保存模型</button></div>',
                csrf, name)
        elif operate:
            model_form = '<div class="pp-detail muted">请先开启该额度池的「续订」开关后再配置固定模型。</div>'
        adv_html = alert(pool_adv[3], pool_adv[0]) if pool_adv else ""
        details_open = " open" if pool_adv else ""
        advanced = (
            f'{adv_html}<details{details_open}><summary>唤醒模型与请求（高级）</summary>'
            f'{model_form}<div class="pp-detail" style="margin-top:6px">{detail}</div>'
            f'<div class="pp-detail">请求内容：<code>{e(active_prompt)}</code>{tip(prompt_tip)}'
            + (' <a href="/settings?tab=schedule">切换预设</a>' if operate else "")
            + '</div></details>'
        )
        panels.append(
            f'<div class="pool-panel {"on" if configured_on else "off"}"><div class="pp-head">{"".join(head)}</div>'
            + ("".join(rows) or '<div class="pp-detail">尚无该池的窗口数据</div>')
            + advanced + '</div>'
        )
    wake_note = (alert("「自动唤醒」总开关已关闭：各额度池的设置会保留，但在打开总开关前不会续订。", "warn")
                 if not a.get("wake") else "")
    preview_rows = []
    halted_status = a.get("status") in ("unavailable", "needs_login", "identity_mismatch")
    mode_titles = {"all": "5h + 周", "weekly": "仅周", "short": "仅 5h"}
    for group in sorted(set(groups) | set(bindings)):
        gwins = ((groups.get(group) or {}).get("windows") or {})
        kind = pool_kind(structural_windows(snap, group), include_disabled=True)
        configured_on = group in bindings
        rmode = refresh_mode(a.get("window_modes"), group)
        win_bits = []
        for wid, w in _pool_windows(snap, group):
            if w.get("disabled"):
                continue
            rem = _remaining(w)
            rem_txt = f"{round(rem * 100)}%" if (rem is not None and w.get("unit") == "fraction") else (str(rem) if rem is not None else "—")
            rst = w.get("reset")
            if _is_window_unstarted(snap, group, wid, w, provider=a["provider"], observed_at=obs_ts_detail):
                rst_txt = "待激活"
            elif rst and rst > ref_ts:
                rst_txt = fmt(rst)
            else:
                rst_txt = "—"
            win_bits.append(f"{humanize_window_label(w.get('label') or wid)} {rem_txt}（{rst_txt}）")
        if a.get("trashed_at"):
            trigger_txt = "跳过 · 已移入回收站"
        elif not a.get("enabled"):
            trigger_txt = "跳过 · 账号已暂停"
        elif halted_status:
            trigger_txt = f"跳过 · {label(a.get('status'))}"
        elif not a.get("wake"):
            trigger_txt = "跳过 · 自动唤醒已关闭"
        elif not configured_on:
            trigger_txt = "跳过 · 该池续订已关闭"
        else:
            unstarted_wids = [
                wid for wid, w in _pool_windows(snap, group)
                if not w.get("disabled")
                and _window_renews(a, snap, group, w, renewing)
                and _is_window_unstarted(snap, group, wid, w, provider=a["provider"], observed_at=obs_ts_detail)
            ]
            if unstarted_wids:
                chosen_prev = None
                for uwid in unstarted_wids:
                    _, _, cand_prev = _floating_wake_phase(
                        latest_wakes.get(group), ref_ts, wid=uwid, ep_info=_window_floating_episode(snap, group, uwid),
                        snap=snap, group=group, obs_ts=obs_ts_detail,
                    )
                    if chosen_prev is None or cand_prev != "待激活满额窗口 · 下次调度周期唤醒":
                        chosen_prev = cand_prev
                        if cand_prev != "待激活满额窗口 · 下次调度周期唤醒":
                            break
                trigger_txt = chosen_prev or "待激活满额窗口 · 下次调度周期唤醒"
            else:
                resets = [
                    w["reset"] for wid, w in _pool_windows(snap, group)
                    if not w.get("disabled") and w.get("reset") and w["reset"] > ref_ts
                    and not _is_window_unstarted(snap, group, wid, w, provider=a["provider"], observed_at=obs_ts_detail)
                    and _window_renews(a, snap, group, w, renewing)
                ]
                if resets:
                    nxt_r = min(resets)
                    trigger_txt = f"{fmt(nxt_r)} 后（{fmt_rel(nxt_r, ref_ts)}）"
                else:
                    trigger_txt = "等待窗口进入刷新周期"
        sel = resolved.get(group) if configured_on else None
        pinned_raw = bindings.get(group, "") if configured_on else ""
        if sel and sel.get("model"):
            dec = sel.get("decision") or ""
            adv_code = (sel.get("advisory") or {}).get("code") or ""
            if pinned_raw:
                reason_tag = "手动固定"
            elif dec == "auto_cheaper":
                reason_tag = "自动切换更低价"
            elif "sticky" in adv_code:
                reason_tag = "沿用原模型"
            elif adv_code == "catalog_fallback_selection":
                reason_tag = "备用/API 价表"
            else:
                reason_tag = "自动选模"
            model_txt = f'<code>{e(sel["model"])}</code>' + (f' · <small class="muted">{e(sel.get("effort"))}</small>' if sel.get("effort") else "") + f'<br><small class="muted">{e(reason_tag)}</small>'
        elif configured_on:
            model_txt = '<span class="muted">等待可用模型</span>'
        else:
            model_txt = '<span class="muted">—</span>'
        pcfg = probes.pool_probe_config(a.get("probe_configs"), group)
        probe_txt = (
            "关闭（仅手动）" if pcfg["frequency"] == "none" or pcfg["template"] == "minimal"
            else f"{probes.template_short_label(pcfg['template'])} · {probes.frequency_label(pcfg['frequency'])}"
        )
        preview_rows.append((
            f"<strong>{e(group)}</strong>",
            "<br>".join(e(b) for b in win_bits) or "—",
            e(mode_titles.get(rmode, rmode) if (kind == "both" and configured_on) else ("开启" if configured_on else "关闭")),
            e(trigger_txt),
            model_txt,
            e(probe_txt),
        ))
    due_val = a.get("due_at")
    if a.get("trashed_at") or not a.get("enabled") or halted_status or (isinstance(due_val, (int, float)) and due_val >= STOPPED_DUE_AT):
        next_check_txt = "已停止自动采集"
    elif due_val:
        next_check_txt = f"{fmt(due_val)}（{fmt_rel(due_val, ref_ts)}）" if due_val > ref_ts else "即将采集"
    else:
        next_check_txt = "待调度"
    card_plan_note = ""
    if a["provider"] == "codex" and a.get("redeem"):
        cplan = plan_codex_redemptions(snap, ref_ts, lead_seconds=int(a.get("lead_seconds") or 300), smart=bool(a.get("smart_redeem")))
        if cplan:
            cid, citem = min(cplan.items(), key=lambda kv: kv[1].get("due_at") or STOPPED_DUE_AT)
            why = label(citem["smart_reason"]) if citem.get("smart_reason") else "临期自动兑换"
            card_plan_note = f' · 下一张重置卡 <code>{e(cid)}</code> 预计 {e(fmt(citem["due_at"]))}（{e(why)}）'
    elif a["provider"] == "claude" and a.get("redeem"):
        gplan = plan_claude_grants(snap, ref_ts, lead_seconds=int(a.get("lead_seconds") or 300), smart=bool(a.get("smart_redeem")))
        if gplan:
            gid, gitem = min(gplan.items(), key=lambda kv: kv[1].get("due_at") or STOPPED_DUE_AT)
            why = label(gitem["reason"]) if gitem.get("reason") else "等待可用/临期"
            card_plan_note = f' · 下一张限额重置 <code>{e(gid)}</code> 预计 {e(fmt(gitem["due_at"]))}（{e(why)}）'
    decision_preview_html = (
        f'<details class="layer" id="decision-preview"{" open" if (preview_rows and a.get("status") == "ready") else ""}>'
        f'<summary>{icon("clock")}下一次调度决策预览<small>只读推演，不消耗额度 · 下次采集：{e(next_check_txt)}</small></summary>'
        f'<div class="layer-body"><p class="hint" style="margin-top:0">下次常规采集：{e(next_check_txt)}{card_plan_note}</p>'
        + table(("额度池", "当前窗口", "刷新节奏", "预计下次自动唤醒", "选用模型与依据", "定时测智"), preview_rows)
        + '</div></details>'
    ) if preview_rows else ""

    quota_section = (
        '<section id="quota"><div class="card-head"><h2>' + icon("layers") + '额度池、窗口与续订'
        + tip("每个额度池可单独开关续订；同时含 5 小时与周窗口的池可选「5h+周 / 仅周 / 仅5h」。切换立即生效，无需保存。")
        + '</h2>'
        + f'<span class="muted small">{"自动接入全部额度组（含未来新增组）" if a.get("targets") is None else "仅续订已打开的额度池"}</span></div>'
        + wake_note
        + (f'<div class="pool-panels">{"".join(panels)}</div>' if panels else empty("等待首次额度快照", "layers"))
        + decision_preview_html
        + '</section>'
    )

    cards_section = ""
    if a["provider"] == "codex":
        if a.get("redeem"):
            redeem_note = f'<span class="badge badge-teal">临期自动兑换已开启（到期前 {int(a.get("lead_seconds") or 300)} 秒）</span>'
            smart_note = ('　<span class="badge badge-info">智能兑换已开启（方案 A）</span>' if a.get("smart_redeem")
                          else '　<span class="badge badge-muted">智能兑换未开启</span>')
        else:
            redeem_note = '<span class="badge badge-muted">临期自动兑换未开启</span>'
            smart_note = ('　<span class="badge badge-amber">智能兑换待生效（需同时开启临期兑换）</span>' if a.get("smart_redeem") else "")
        body = f'<p class="btn-row" style="margin:0 0 8px"><span class="badge badge-amber">可用 {e(card_cnt)} 张</span>{redeem_note}{smart_note}</p>'
        if operate:
            body += ('<div class="acct-hero-quick" style="margin:0 0 10px">'
                     + _flag_switch(a, csrf, "redeem", "临期兑换", back + "#cards")
                     + _flag_switch(a, csrf, "smart_redeem", "智能兑换", back + "#cards")
                     + f'<span class="muted small">临期提前量 {e(fmt_duration(a.get("lead_seconds") or 300))}（在「调度参数」中修改）</span></div>')
        if snap.get("cards"):
            can_redeem_now = a["runner"] == RUNNER and operate
            body += table(
                ("卡片 ID", "到期时间（倒计时）", "状态", "手动操作"),
                (
                    (
                        f'<code>{e(c["id"])}</code>',
                        f'{e(fmt(c.get("expires")))} <small class="muted">（{e(fmt_rel(c.get("expires"), ref_ts))}）</small>' if c.get("expires") else "—",
                        label(c.get("status")),
                        _redeem_confirm_modal(
                            a, snap, c, csrf, ref_ts,
                            scope="codex-tbl",
                            trigger_label="提前兑换并刷新",
                            trigger_cls="btn-sm btn-sec",
                            trigger_tip="打开二次确认弹窗，核对卡片与当前额度后再兑换并刷新",
                        )
                        if (can_redeem_now and c.get("status") == "available" and c.get("type") == "codexRateLimits"
                            and (not c.get("expires") or c["expires"] > ref_ts))
                        else "—",
                    )
                    for c in snap["cards"]
                ),
            )
        elif snap.get("card_count"):
            body += "<p class='muted'>等待厂商返回卡片 ID 和到期明细。</p>"
        cards_section = ('<section id="cards"><div class="card-head"><h2>' + icon("card") + '重置卡管理'
                         + tip("Codex 重置卡（与 Claude 限额重置对应同一类重置额度能力）可立即重置 5 小时与周额度。默认在到期前自动兑换；智能兑换会在长时间封锁时提前兑换最早到期的卡。")
                         + '</h2></div>' + body + '</section>')
    elif a["provider"] == "claude":
        body = _claude_reset_section(a, snap, csrf, ref_ts, can_use=a["runner"] == RUNNER and operate)
        if operate:
            body = ('<div class="acct-hero-quick" style="margin:0 0 10px">'
                    + _flag_switch(a, csrf, "redeem", "自动使用限额重置", back + "#cards")
                    + _flag_switch(a, csrf, "smart_redeem", "智能提前使用", back + "#cards") + '</div>' + body)
        cards_section = ('<section id="cards"><div class="card-head"><h2>' + icon("card") + '限额重置管理'
                         + tip("Anthropic 按活动发放的限额重置（Limit reset，与 Codex 重置卡对应同一类重置额度能力）。只在服务端标记可用且为下一张时使用。")
                         + '</h2></div>' + body + '</section>')

    active_probe_jobs = probe_runner.active_list(account=name) if probe_runner is not None else []
    probe_section = console_probes.account_probe_section(
        db, a, display_snap, csrf, operate=operate, back=back, active_jobs=active_probe_jobs,
    )

    login_block = login_html
    if login_html and a.get("status") == "ready" and live_login.get("status") not in ("starting", "waiting", "verifying"):
        inner_login = login_html.replace('<section id="login">', '<div class="flat">', 1)
        if inner_login.endswith("</section>"):
            inner_login = inner_login[:-len("</section>")] + "</div>"
        login_block = (
            '<details class="layer" id="login"><summary>' + icon("key") + '账号登录与凭据导入'
            '<small>当前账号已就绪，点击展开重新授权或导入凭据</small></summary>'
            f'<div class="layer-body">{inner_login}</div></details>'
        )

    stage = header_card + nav + mismatch_html
    if a.get("status") != "ready":
        stage += login_block + quota_section + cards_section + probe_section
    else:
        stage += quota_section + cards_section + probe_section + login_block

    # ---- Layer 3: scheduling parameters (folded) ----
    ratio_txt = f"{float(a.get('accel_ratio', 0.25)):g}"
    auto = a.get("targets") is None

    def lbl(title, tip_text):
        return f'{e(title)}{tip(tip_text)}'

    controls = '<div class="form-grid">'
    controls += f'<label>{lbl("备注标签", "只用于界面展示，帮助区分同邮箱的多个工作区")}<input name="label" maxlength="80" value="{e(a.get("label") or "")}" placeholder="选填"></label>'
    controls += f'<label>{lbl("查询间隔（秒）", "常规只读采集周期，越短越及时但请求越多")}<input type="number" name="poll" min="10" max="86400" value="{a["poll_seconds"]}"></label>'
    controls += f'<label>{lbl("加速下限（秒）", "临近窗口刷新时自动加快采集，最短不低于此间隔")}<input type="number" name="min_poll" min="10" max="86400" value="{a.get("min_poll_seconds", 60)}"></label>'
    controls += f'<label>{lbl("加速比例", "距刷新剩余时间按此比例缩短采集间隔，支持 0.25 或 25%")}<input name="accel_ratio" value="{e(ratio_txt)}" placeholder="0.25"></label>'
    if a["provider"] in CARD_PROVIDERS:
        controls += f'<label>{lbl("临期提前量（秒）", "重置卡 / 限额重置到期前多久自动使用")}<input type="number" name="lead" min="15" max="2592000" value="{a["lead_seconds"]}"></label>'
    controls += (f'<label>{lbl("续订范围", "自动：接入全部额度组（含厂商未来新增组）并自动选模；自定义：只续订你打开的额度池")}'
                 f'<select name="binding_mode"><option value="{"auto" if auto else "all"}" {"selected" if auto else ""}>自动接入全部额度组</option>'
                 f'<option value="custom" {"" if auto else "selected"}>仅续订已打开的额度池</option></select></label>')
    controls += '</div>'
    extra_models = pool_models(a["provider"], raw_models, None, None)
    extra_efforts, extra_default_effort = _pool_effort_choices(extra_models, "", "", None)
    extra_model_select = _model_select_html(
        "extra_model", a["provider"], extra_models, raw_models,
        auto_label="自动（组内最低成本）", aria_label="该组唤醒模型",
    )
    extra_effort_html = (
        f'<label>{lbl("该组推理等级", "所选模型支持多档推理时生效，默认 low")}'
        + _effort_select_html("extra_effort", extra_efforts, extra_default_effort, aria_label="该组推理等级")
        + '</label>'
        if extra_efforts else ""
    )
    controls += (f'<div class="form-grid" style="margin-top:10px"><label>{lbl("另加额度组", "厂商新增了额度组但尚未出现在快照中时，可手动接入")}'
                 '<input name="extra_group" placeholder="组名（选填）"></label>'
                 f'<label>{lbl("该组唤醒模型", "默认按组内最低成本自动选择；也可从模型列表固定")}{extra_model_select}</label>'
                 f'{extra_effort_html}</div>')
    if operate:
        controls += '<div class="form-actions"><button>保存调度参数</button></div>'
        stage += ('<details class="layer" id="policy"><summary>' + icon("settings") + '调度参数（高级）'
                  + f'<small>查询 {e(fmt_duration(a["poll_seconds"]))} · 加速下限 {e(fmt_duration(a.get("min_poll_seconds", 60)))} · 比例 {e(ratio_txt)}'
                  + (f' · 临期 {e(fmt_duration(a["lead_seconds"]))}' if a["provider"] in CARD_PROVIDERS else "") + '</small></summary>'
                  + '<div class="layer-body">' + form("/policy", controls, csrf, name) + '</div></details>')
    else:
        stage += '<section id="policy"><h2>调度参数</h2><p class="muted">当前角色为只读，无法修改策略。</p></section>'

    stage += _history_section(db, name, ref_ts)

    actions = db.execute(
        "SELECT * FROM actions WHERE account=%s ORDER BY id DESC LIMIT %s OFFSET %s",
        (name, PAGE + 1, offset),
    ).fetchall()

    def evidence(row):
        return "<br>".join(
            f'{e(redact_secrets(v.get("label") or ""))} · {label(v.get("observation"))} · {e(fmt(v.get("before")))} → {e(fmt(v.get("after")))}'
            for v in (row.get("evidence") or {}).values() if isinstance(v, dict)
        )

    def _action_strategy(row):
        ctx_data = row.get("context") or {}
        if row.get("kind") == "redeem" and ctx_data.get("program") == "cedar_ember":
            if ctx_data.get("manual"):
                return "手动使用限额重置"
            return label(ctx_data["reason"]) if ctx_data.get("reason") else "等待限额重置可用"
        if row.get("kind") == "redeem":
            if ctx_data.get("manual") or ctx_data.get("manual_early"):
                return "手动提前兑换"
            if ctx_data.get("smart_reason"):
                return label(ctx_data["smart_reason"])
            return "临期自动兑换" if (row.get("attempts") or 0) > 0 else None
        base_txt = " · ".join(v for v in (ctx_data.get("model"), ctx_data.get("effort")) if v) or None
        if base_txt and ctx_data.get("fallback_from"):
            return f'{base_txt}（由 {ctx_data["fallback_from"]} 自动切换）'
        return base_txt

    def _action_outcome_html(row):
        out_val = row.get("outcome")
        if not out_val:
            return "—"
        desc = describe_error("", action_outcome=out_val)
        if desc:
            return f'<span class="badge badge-{e(desc["tone"])}" title="{e(desc["advice"])}">{label(out_val)}</span> <code>{e(desc["code"])}</code>'
        if out_val in ("account_trashed", "account_unavailable", "stopped_by_operator", "auth_required", "failed", "timeout"):
            tone = "err" if out_val in ("failed", "timeout", "account_unavailable") else "amber"
            return f'<span class="badge badge-{tone}">{label(out_val)}</span>'
        return label(out_val)

    stage += '<section id="records"><div class="card-head"><h2>' + icon("list") + '执行记录</h2></div>' + table(
        ("时间", "操作", "目标", "模型 / 触发策略", "状态", "结果", "窗口复查"),
        (
            (
                e(fmt(x.get("attempted_at") or x.get("created_at"))),
                label(x.get("kind")),
                e(x.get("target")),
                _action_strategy(x) if (x.get("context") or {}).get("smart_reason") else e(_action_strategy(x)),
                label(x.get("state")),
                _action_outcome_html(x),
                evidence(x),
            )
            for x in actions[:PAGE]
        ),
    ) + pages("/account", offset, len(actions) > PAGE, {"name": name}) + "</section>"

    maint_cards = []
    if operate:
        if a.get("trashed_at"):
            maint_cards.append(
                '<div class="card flat"><h3>从回收站恢复</h3>'
                '<p class="hint">该账号已停止全部任务并处于回收站中，可恢复为暂停状态或立即恢复调度检查。</p>'
                '<div class="btn-row">'
                + confirm_modal(
                    modal_id("maint-restore", name),
                    "恢复（保持暂停）",
                    "从回收站恢复账号",
                    f"<p>确认将账号 <strong>{e(display_title)}</strong> 移回主列表（保持暂停）？</p>",
                    form("/restore-account", field("confirm", "on") + field("enable", "0") + field("back", back)
                         + f'<button class="btn-sm">{icon("undo")}确认恢复</button>', csrf, name, cls="inline-form"),
                    trigger_cls="btn-sm btn-sec",
                    trigger_ico="undo",
                    tone="info",
                )
                + confirm_modal(
                    modal_id("maint-restore-on", name),
                    "恢复并立即检查",
                    "恢复账号并立即检查额度",
                    f"<p>确认将账号 <strong>{e(display_title)}</strong> 移回主列表并立即执行额度采集？</p>",
                    form("/restore-account", field("confirm", "on") + field("enable", "1") + field("back", back)
                         + f'<button class="btn-sm">{icon("refresh")}恢复并检查</button>', csrf, name, cls="inline-form"),
                    trigger_cls="btn-sm",
                    trigger_ico="refresh",
                    tone="warn",
                )
                + '</div></div>'
            )
        else:
            maint_cards.append(
                '<div class="card flat"><h3>停止任务与回收站</h3>'
                '<p class="hint">工作区已停用、订阅到期或被移出团队时，可一键停止所有排队任务并移入回收站（保留凭据，不再重试）。</p>'
                '<div class="btn-row">'
                + form("/run-schedule", field("back", back) + f'<button class="btn-sm btn-sec" data-tip="立即触发一次完整调度周期（采集并按策略执行）">{icon("play")}立即执行调度</button>', csrf, name, cls="inline-form")
                + _stop_tasks_confirm_modal(a, display_title, csrf, back=back + "#maint", scope="maint")
                + _trash_confirm_modal(a, display_title, csrf, back="/trash?trashed=1", scope="maint")
                + '</div></div>'
            )
    if admin:
        maint_cards.append(
            '<div class="card flat"><h3>重置身份绑定</h3>'
            '<p class="hint">清空已绑定身份并回到待授权状态，用于有意切换登录其它账号或工作区。</p>'
            + confirm_modal(
                modal_id("rebind-maint", name),
                "重置身份绑定",
                "重置账号身份绑定",
                f"<p>确认清空账号 <strong>{e(display_title)}</strong>（<code>{e(name)}</code>）的已绑定身份并关闭当前排队任务？重置后需重新授权或导入凭据。</p>",
                form("/rebind", field("confirm", "on") + field("expected", _target_version(a)) + f'<button class="btn-sm btn-danger">{icon("refresh")}确认重置绑定</button>', csrf, name, cls="inline-form"),
                trigger_cls="btn-sec btn-sm",
                tone="warn",
            )
            + '</div>'
        )
        maint_cards.append(
            '<div class="card flat"><h3>彻底删除账号</h3>'
            '<p class="hint">永久删除调度记录、快照历史并按官方流程擦除本机隔离凭据（不可恢复）。</p>'
            + _remove_confirm_modal(a, display_title, csrf, back="/trash?removed=1" if a.get("trashed_at") else "/", scope="maint")
            + '</div>'
        )
    if maint_cards:
        grid_cls = "grid-3" if len(maint_cards) >= 3 else "grid-2"
        maint_open = " open" if a.get("trashed_at") else ""
        stage += (
            f'<details class="layer" id="maint"{maint_open}><summary>{icon("trash")}账号维护与回收站'
            '<small>立即执行调度、停止任务、移入回收站、重置绑定或彻底删除</small></summary>'
            f'<div class="layer-body"><div class="{grid_cls}">{"".join(maint_cards)}</div></div></details>'
        )

    wb = _render_workbench(rail_rows, stage, csrf, active_view="account", active_account=name, ref_ts=ref_ts, trashed_count=len(trashed_rows))
    live_st = live_login.get("status")
    has_inflight_action = any(
        isinstance(x, dict) and x.get("state") in ("dispatching", "verify", "observe")
        for x in actions[:PAGE]
    )
    auto_ref = int(setting("auto_refresh", 0) or 0)
    clean_self = "/account?" + urlencode({"name": name} if not offset else {"name": name, "offset": offset})
    has_running_probe = any(j.get("status") in ("queued", "running") for j in active_probe_jobs)
    if live_st in ("starting", "verifying"):
        ref_sec, ref_url = 2, clean_self
    elif notice == "checking":
        ref_sec, ref_url = 2, clean_self
    elif notice == "probing" or has_running_probe:
        ref_sec, ref_url = 4, clean_self + "#probes"
    elif notice in ("woken", "redeemed") or has_inflight_action:
        ref_sec, ref_url = 3, clean_self
    elif live_st == "waiting" and live_login.get("mode") == "device":
        ref_sec, ref_url = 4, clean_self
    elif live_st == "waiting":
        ref_sec, ref_url = 0, ""
    else:
        ref_sec, ref_url = (auto_ref if auto_ref >= 5 else 0), ""
    return page(account_primary_name(a, snap), wb, auth_badge=auth_badge, wide=True, active="accounts",
                refresh=ref_sec, refresh_url=ref_url,
                crumbs=(("账号与配额", "/accounts"), (provider_title(a["provider"]), f"/accounts?provider={a['provider']}"), (short_account_id(name), None)))


def batch_login_page(db, slots, csrf, devices, *, auth_badge="", principal=None, notice=""):
    rail_rows, trashed_rows = _fetch_all_accounts(db)
    slot_list = list(slots[:20])
    total = len(slot_list)
    refresh_href = "/batch-login?" + urlencode({"slots": ",".join(slot_list)})
    rows_html = []
    done_slots = []
    pending_slots = []
    verifying_n = 0
    auto_cb_any = False
    redirect_map = {}
    acct_map = {}
    if slot_list:
        for r in db.execute(
            "SELECT old_name, new_name FROM account_redirects WHERE old_name = ANY(%s)", (slot_list,)
        ).fetchall() or ():
            if isinstance(r, dict) and r.get("old_name") and r.get("new_name"):
                redirect_map[r["old_name"]] = r["new_name"]
        resolved_slots = list(dict.fromkeys(redirect_map.get(s, s) for s in slot_list))
        for r in db.execute(
            "SELECT a.*, s.data AS snap FROM accounts a LEFT JOIN snapshots s ON s.id=a.last_snapshot WHERE a.name = ANY(%s)",
            (resolved_slots,),
        ).fetchall() or ():
            if isinstance(r, dict) and r.get("name"):
                acct_map[r["name"]] = r
    for idx, raw_slot in enumerate(slot_list, 1):
        slot = redirect_map.get(raw_slot, raw_slot)
        acct = acct_map.get(slot)
        live = devices.current(raw_slot) or devices.current(slot)
        if (acct and acct.get("status") == "ready") or live.get("status") == "success":
            done_slots.append(raw_slot)
            snap_d = (acct.get("snap") or {}) if acct and isinstance(acct.get("snap"), dict) else {}
            if acct:
                ident_cell = (
                    f'<div class="ident-row">{link(slot, account_primary_name(acct, snap_d))}'
                    f'{_plan_badge_html(acct["provider"], snap_d)}{workspace_badge_html(acct, snap_d)}</div>'
                )
            else:
                ident_cell = link(slot)
            rows_html.append((
                f"#{idx}",
                ident_cell,
                '<span class="badge badge-ok">已授权并激活</span>',
                f'已完成身份归并并同步最新额度 · <a href="/account?{e(urlencode({"name": slot}))}">查看账号</a>',
            ))
            continue
        pending_slots.append(raw_slot)
        remaining_slots = [s for s in slot_list if s != raw_slot]
        dismiss_back = (
            "/batch-login?" + urlencode({"slots": ",".join(remaining_slots), "notice": "dismissed"})
            if remaining_slots else "/connect?dismissed=1"
        )
        dismiss_btn = form(
            "/login-cancel",
            field("drop_pending", "1") + field("back", dismiss_back)
            + f'<button class="icon-btn dismiss-btn" data-tip="关闭此链接并移除未使用的临时槽位" aria-label="关闭此授权链接">{icon("x")}</button>',
            csrf,
            raw_slot,
            cls="qs-form dismiss-form",
        )
        st = live.get("status") or "awaiting_login"
        if st in ("starting", "verifying"):
            verifying_n += 1
        url = live.get("url") or ""
        auto_cb = bool(live.get("auto_callback"))
        if auto_cb:
            auto_cb_any = True
        if st == "waiting" and url:
            paste_form = form(
                "/login-callback",
                field("back", refresh_href)
                + '<input name="callback" style="width:100%" required placeholder="若未自动回调，粘贴完整回调链接或一次性授权码">'
                '<button class="btn-sm">提交回调</button>',
                csrf,
                raw_slot,
            )
            if auto_cb:
                action_cell = (
                    f'<div class="link-row" style="margin:0 0 6px">'
                    f'<a class="btn btn-sm" href="{e(url)}">{icon("link")}打开授权页</a>'
                    f'{copy_btn(url)}'
                    f'<a class="btn btn-sm btn-sec" href="{e(url)}" target="_blank" rel="noreferrer">新标签页</a>'
                    f'{dismiss_btn}</div>'
                    f'<details><summary class="small">手动粘贴回调 / 查看链接</summary>'
                    f'<input type="text" readonly class="copy-url" value="{e(url)}" aria-label="完整授权链接">{paste_form}</details>'
                )
            else:
                action_cell = (
                    f'<div class="link-row" style="margin:0 0 6px">'
                    f'<a class="btn btn-sm" href="{e(url)}" target="_blank" rel="noreferrer">{icon("link")}打开授权页</a>'
                    f'{copy_btn(url)}'
                    f'{dismiss_btn}</div>'
                    f'<details><summary class="small">查看完整链接</summary>'
                    f'<input type="text" readonly class="copy-url" value="{e(url)}" aria-label="完整授权链接"></details>'
                    + paste_form
                )
        elif st == "verifying":
            action_cell = f'<div class="link-row"><span class="muted">正在核验授权并读取额度，页面将自动刷新…</span>{dismiss_btn}</div>'
        else:
            regen_btn = (
                form("/login", field("back", refresh_href) + '<button class="btn-sm btn-sec">重新生成链接</button>',
                     csrf, slot, cls="inline-form")
                if acct and acct.get("runner") == RUNNER and can("operate") else ""
            )
            action_cell = (
                f'<div class="link-row"><span class="muted">{e(live.get("detail") or LABELS.get(st, st))}</span>'
                f'{regen_btn}{dismiss_btn}</div>'
            )
        tone = {"success": "ok", "failed": "err", "verifying": "info", "waiting": "info"}.get(st, "muted")
        slot_cell = (
            f'{link(slot, f"待授权槽位 #{idx}")}<div class="slot-meta"><code>{e(short_account_id(slot))}</code></div>'
            if is_pending_account_id(slot) else link(slot)
        )
        rows_html.append((f"#{idx}", slot_cell, f'<span class="badge badge-{tone}">{label(st)}</span>', action_cell))

    done_n = len(done_slots)
    single_mode = total == 1
    via_public = _connection_kind() == "public"
    if auto_cb_any:
        tip_txt = (
            "当前通过 SSH 隧道自动接收回调：点击「打开授权页」直接登录，或点击「复制链接」到其他浏览器 / 无痕窗口打开；授权完成后将自动核验额度并刷新状态。"
            if single_mode else
            "当前通过 SSH 隧道自动接收回调：每条链接均可直接打开或一键复制到其他浏览器登录，完成后自动返回本页继续下一条；不需要的链接点右侧「×」关闭。"
        )
    elif via_public:
        tip_txt = "公网直连时，打开或复制链接完成登录后，将回调链接或授权码粘贴到对应输入框；不需要的链接可点右侧「×」关闭。"
    else:
        tip_txt = "打开或复制链接完成登录后，将回调链接或一次性授权码（Claude 为 code#state）粘贴到对应输入框；不需要的链接可点右侧「×」关闭。"

    flash = ""
    if total > 0 and done_n == total:
        if single_mode:
            done_slot = resolve_redirect(db, done_slots[0]) or done_slots[0]
            flash = alert(
                '<strong>授权已完成核验并激活！</strong> 账号已归并并同步最新额度。'
                '<div class="btn-row" style="margin-top:8px">'
                f'<a class="btn btn-sm" href="/account?{e(urlencode({"name": done_slot}))}">查看该账号</a>'
                '<a class="btn btn-sm btn-sec" href="/">返回调度总览</a>'
                '<a class="btn btn-sm btn-sec" href="/connect">继续添加账号</a></div>',
                "ok",
                "check",
            )
        else:
            flash = alert(
                f'<strong>本批全部 {total} 个授权链接已完成核验并激活！</strong> 所有账号已归并并同步最新额度。'
                '<div class="btn-row" style="margin-top:8px">'
                '<a class="btn btn-sm" href="/accounts">查看账号列表</a>'
                '<a class="btn btn-sm btn-sec" href="/">返回调度总览</a>'
                '<a class="btn btn-sm btn-sec" href="/connect">继续添加更多账号</a></div>',
                "ok",
                "check",
            )
    elif notice == "auth_ok":
        remaining = max(0, total - done_n)
        flash = alert(f"已完成 1 条授权并同步最新额度，剩余 {remaining} 条链接可继续在本页完成。", "ok")
    elif notice == "dismissed":
        flash = alert("已关闭不需要的授权链接。", "ok")

    status_hint = (
        "正在核验中，每 2 秒自动刷新…"
        if verifying_n > 0 else
        "全部已完成" if (total > 0 and done_n == total) else
        "授权完成后自动更新进度"
    )
    close_unused_btn = (
        form(
            "/login-cancel",
            field("names", ",".join(pending_slots)) + field("drop_pending", "1")
            + field("back", "/batch-login?" + urlencode({"slots": ",".join(done_slots), "notice": "dismissed"}))
            + f'<button class="btn-sm btn-sec dismiss-btn" data-tip="关闭其余 {len(pending_slots)} 个未使用的链接并结束本批授权">{icon("x")}关闭剩余未用（{len(pending_slots)}）</button>',
            csrf,
            cls="inline-form",
        )
        if done_slots and pending_slots else ""
    )
    card_title = "网页授权链接" if single_mode else "批量网页授权"
    page_title = "网页授权" if single_mode else "批量登录授权"
    crumb_title = "网页授权" if single_mode else "批量授权进度"
    stage = (
        flash
        + card("", f'<div class="stat-inline"><span>进度 <b>{done_n}</b> / {total} 已激活</span><span>{e(status_hint)}</span></div>'
               f'<div style="margin-top:8px">{icon("info")} <small class="muted">{e(tip_txt)}</small></div>')
        + card(card_title,
               table(("序号", "槽位 / 账号", "状态", "授权链接与回调"), rows_html, cls="batch-tbl")
               if rows_html else empty("未指定授权槽位，请前往「登录与导入」重新生成。", "key"),
               ico="key",
               actions=close_unused_btn
                       + f'<a class="btn btn-sm btn-sec" href="{e(refresh_href)}">{icon("refresh")}刷新进度</a>'
                       '<a class="btn btn-sec btn-sm" href="/connect">返回登录与导入</a>')
    )
    wb = _render_workbench(rail_rows, stage, csrf, active_view="batch", trashed_count=len(trashed_rows))
    return page(page_title, wb, auth_badge=auth_badge, wide=True, active="connect",
                refresh=2 if verifying_n > 0 else 0,
                refresh_url=refresh_href if verifying_n > 0 else "",
                crumbs=(("登录与导入", "/connect"), (crumb_title, None)))


# ---------------------------------------------------------------------------
# HTTP server (one server per listener, sharing login sessions and import jobs)
# ---------------------------------------------------------------------------


class _BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    tls_context = None

    def __init__(self, server_address, handler_class, bind_and_activate=True):
        super().__init__(server_address, handler_class, bind_and_activate=bind_and_activate)
        self._conn_sem = threading.BoundedSemaphore(32)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except (OSError, AttributeError):
                pass
        super().server_bind()

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            self.close_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def finish_request(self, request, client_address):
        # TLS handshakes run on the per-connection thread so slow clients never stall accept().
        if self.tls_context is None:
            return super().finish_request(request, client_address)
        try:
            request.settimeout(10)
            tls_sock = self.tls_context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError, ValueError):
            return None
        try:
            return super().finish_request(tls_sock, client_address)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass


class _BoundedHTTPServer6(_BoundedHTTPServer):
    address_family = socket.AF_INET6


class _InheritedHTTPServer(_BoundedHTTPServer):
    def __init__(self, server_address, handler_class, inherited_fd):
        super().__init__(server_address, handler_class, bind_and_activate=False)
        self.socket.close()
        self.socket = socket.fromfd(inherited_fd, self.address_family, self.socket_type)
        if inherited_fd != self.socket.fileno():
            try:
                os.close(inherited_fd)
            except OSError:
                pass
        self.socket.setblocking(True)
        self.server_address = self.socket.getsockname()

    def server_close(self):
        # Close only this child's dup'd descriptor; parent sentinel keeps the listening socket open.
        try:
            self.socket.close()
        except OSError:
            pass


class _InheritedHTTPServer6(_InheritedHTTPServer):
    address_family = socket.AF_INET6


def _audit(db, principal, client_ip, path, detail=None):
    if principal is None:
        return
    payload = {"action": path, "title": ACTION_TITLES.get(path, path)}
    payload.update(detail or {})
    try:
        record_auth_audit(db, principal.subject, "console_action", client_ip, redact_obj(payload))
    except Exception:
        pass


QUICK_FLAGS = ("enabled", "wake", "redeem", "smart_redeem")
MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")


def _snapshot_data(db, a):
    row = one(db, "SELECT data FROM snapshots WHERE id=%s", (a.get("last_snapshot"),)) if a.get("last_snapshot") else None
    data = (row or {}).get("data")
    return data if isinstance(data, dict) else {}


def _snapshot_groups(db, a):
    return _snapshot_data(db, a).get("groups") or {}


def _parse_model_binding(provider, snap, raw_model, raw_effort=""):
    model = (raw_model or "").strip()
    effort = (raw_effort or "").strip()
    if model and (not MODEL_RE.match(model) or model.startswith("-")):
        raise ValueError("模型名称只能包含字母、数字与 . _ : / @ + -")
    if effort and effort not in EFFORTS:
        raise ValueError("不支持的推理等级")
    return format_model_binding(provider, (snap or {}).get("models") or [], model, effort) if model else ""


def _quick_pool_change(db, a, targets, modes, *, turning_on):
    kwargs = {"targets": targets, "defaults": targets is None, "window_modes": modes or {}}
    if turning_on and not a.get("wake"):
        kwargs["wake"] = True
    policy(db, a["name"], **kwargs)


def _quick(db, name, f):
    """One-click switches used beside cards: account flags, pool on/off, pool mode, pinned model, window class."""
    a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
    if not a:
        raise ValueError("找不到该账号")
    if a.get("trashed_at") is not None:
        raise ValueError("回收站中的账号无法执行快捷操作，请先从回收站恢复")
    op, key, value = f.get("op", ""), f.get("key", ""), f.get("value", "").strip()
    if op == "flag":
        if key not in QUICK_FLAGS or value not in ("on", "off"):
            raise ValueError("未知的开关")
        if key in ("redeem", "smart_redeem") and a["provider"] not in CARD_PROVIDERS:
            raise ValueError("该厂商没有重置卡")
        policy(db, name, **{key: value == "on"})
        return
    snap = _snapshot_data(db, a)
    groups = snap.get("groups") or {}
    provider, targets, modes = a["provider"], a.get("targets"), a.get("window_modes")
    if op == "pool":
        if value not in ("on", "off") or not key:
            raise ValueError("未知的额度池开关")
        new_targets, new_modes = set_pool(provider, targets, modes, groups, key, on=value == "on")
        _quick_pool_change(db, a, new_targets, new_modes, turning_on=value == "on")
    elif op == "mode":
        if value not in REFRESH_MODES or not key:
            raise ValueError("未知的刷新节奏")
        new_modes = dict(modes or {})
        new_modes[key] = value
        from .bindings import clean_modes as _clean_modes
        policy(db, name, window_modes=_clean_modes(new_modes) or {})
    elif op == "model":
        if not key:
            raise ValueError("缺少额度池名称")
        cur_targets = dict(target_groups(provider, targets, groups))
        if key not in cur_targets:
            raise ValueError("该额度池当前已关闭，请先开启续订后再保存唤醒模型")
        binding = _parse_model_binding(provider, snap, value, f.get("effort", ""))
        new_targets, new_modes = set_pool(provider, targets, modes, groups, key, on=True, model=binding)
        _quick_pool_change(db, a, new_targets, new_modes, turning_on=False)
    elif op == "class":
        if key not in ("short", "long") or value not in ("on", "off"):
            raise ValueError("未知的窗口类别")
        new_targets, new_modes = set_window_class(provider, targets, modes, structural_groups(snap), key, value == "on")
        _quick_pool_change(db, a, new_targets, new_modes, turning_on=value == "on")
    else:
        raise ValueError("未知的快捷操作")


def _quick_all(db, f):
    """Apply one window-class switch to every account (optionally one provider)."""
    key, value, scope = f.get("key", ""), f.get("value", ""), f.get("provider", "")
    if f.get("op") != "class" or key not in ("short", "long") or value not in ("on", "off"):
        raise ValueError("未知的批量快捷操作")
    rows = db.execute("""SELECT a.*, s.data AS snap FROM accounts a LEFT JOIN snapshots s ON s.id=a.last_snapshot
                         ORDER BY a.name""").fetchall()
    count = 0
    for r in rows:
        if r.get("trashed_at") or not r.get("enabled") or r.get("status") != "ready":
            continue
        if scope and r.get("provider") != scope:
            continue
        groups = structural_groups(r.get("snap"))
        if class_state(r["provider"], r.get("targets"), r.get("window_modes"), groups, key) is None:
            continue
        targets, modes = set_window_class(r["provider"], r.get("targets"), r.get("window_modes"), groups, key, value == "on")
        _quick_pool_change(db, r, targets, modes, turning_on=value == "on")
        count += 1
    return count


ALLOWED_OAUTH_LAUNCH_HOSTS = frozenset({
    "auth.openai.com",
    "accounts.google.com",
    "claude.ai",
    "platform.claude.com",
})


def _safe_oauth_launch_url(raw_url):
    text = (raw_url or "").strip()
    if not text:
        return ""
    parsed = urlsplit(text)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_OAUTH_LAUNCH_HOSTS:
        return ""
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        return ""
    return text


def _append_query_param(path, key, value):
    if not path or not key or value in (None, ""):
        return path
    parsed = urlsplit(path)
    items = [(k, v) for k, vals in parse_qs(parsed.query, keep_blank_values=True).items() for v in vals if k != key]
    items.append((key, str(value)))
    query = urlencode(items)
    frag = f"#{parsed.fragment}" if parsed.fragment else ""
    base = parsed.path or "/"
    return f"{base}?{query}{frag}"


def _accepts_gzip(headers):
    """Return True if Accept-Encoding permits gzip with non-zero quality factor (RFC 9110)."""
    values = headers.get_all("Accept-Encoding", []) if hasattr(headers, "get_all") else [
        value for key, value in (headers or {}).items() if key.lower() == "accept-encoding"
    ]
    explicit, wildcard = [], []
    for part in ",".join(values).lower().split(","):
        coding, *params = (s.strip() for s in part.split(";"))
        if coding not in ("gzip", "x-gzip", "*"):
            continue
        q = 1.0
        for param in params:
            key, _, value = param.partition("=")
            if key.strip() == "q":
                q = float(value) if re.fullmatch(r"(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?|\.\d{1,3})", value.strip()) else 0
        (wildcard if coding == "*" else explicit).append(q)
    # A specific coding takes precedence. Honor an explicit veto even on duplicate fields.
    return min(explicit or wildcard or [0]) > 0


def _maybe_gzip_payload(payload, content_type, req_headers, resp_headers, *, allow_gzip=True):
    """Compress payload with stdlib gzip when appropriate; returns (bytes_to_send, is_gzipped)."""
    if not allow_gzip or len(payload) < GZIP_MIN_BYTES:
        return payload, False
    base_ct = (content_type or "").split(";", 1)[0].strip().lower()
    if base_ct not in GZIP_CONTENT_TYPES:
        return payload, False
    if any(k.lower() == "content-encoding" for k in (resp_headers or {})):
        return payload, False
    if not _accepts_gzip(req_headers):
        return payload, False
    compressed = gzip.compress(payload, compresslevel=GZIP_COMPRESS_LEVEL)
    if len(compressed) >= len(payload):
        return payload, False
    return compressed, True


def _safe_referer_path(headers, fallback="/"):
    """Extract a same-origin relative path+query from Referer for zero-JS back/refresh links."""
    raw = (headers.get("Referer") or "").strip() if headers is not None else ""
    if not raw:
        return fallback
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return fallback
    host = (headers.get("Host") or "").strip().lower() if headers is not None else ""
    if parsed.netloc and parsed.netloc.lower() != host:
        return fallback
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        return fallback
    candidate = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
    return sanitize_next_path(candidate)


def _wants_json_response(path, headers, form_data=None):
    """True when the endpoint or request expects JSON rather than HTML."""
    if path == "/auth/status":
        return True
    if isinstance(form_data, dict) and form_data.get("format") == "json":
        return True
    accept = ((headers.get("Accept") or "") if headers is not None else "").lower()
    return "application/json" in accept and "text/html" not in accept


def _render_error_page(
    status_code,
    title,
    reason,
    *,
    detail="",
    refresh_href="/",
    back_href="/",
    auth_mode="",
    auth_badge="",
    show_ssh_hint=False,
):
    """Unified friendly HTML error page (zero JS, strict DEFAULT_CSP compatible)."""
    safe_refresh = sanitize_next_path(refresh_href or "/")
    safe_back = sanitize_next_path(back_href or "/")
    detail_html = f'<p class="muted small" style="margin:8px 0 0">{e(detail)}</p>' if detail else ""
    ssh_html = ""
    if show_ssh_hint or auth_mode == "ssh":
        ssh_html = (
            '<div class="card flat" style="margin:12px 0 0">'
            '<p class="small" style="margin:0 0 6px"><strong>通过 SSH 隧道重新打开面板：</strong>'
            '如果服务刚刚更新或重启，请在本地终端重新执行以下命令建立新会话：</p>'
            '<pre class="cmd-box" style="margin:0">quota-refresh console</pre>'
            '<p class="hint" style="margin:6px 0 0">或直接运行 <code>quota-refresh.ps1 console</code>（Windows） / '
            '<code>quota-refresh.sh console</code>（Linux / macOS）。</p></div>'
        )
    btns = [
        f'<a class="btn btn-sm" href="{e(safe_refresh)}">{icon("refresh")}刷新当前页</a>',
        f'<a class="btn btn-sm btn-sec" href="{e(safe_back)}">{icon("undo")}返回上一页</a>',
        f'<a class="btn btn-sm btn-sec" href="/">{icon("home")}返回总览</a>',
    ]
    body = (
        '<section class="card err-page-card">'
        f'<div class="card-head"><h2>{icon("alert")}{e(title)}</h2>'
        f'<span class="err-code">HTTP {int(status_code)}</span></div>'
        + alert(e(reason), "err")
        + detail_html
        + ssh_html
        + f'<div class="btn-row" style="margin-top:14px">{"".join(btns)}</div>'
        '</section>'
    )
    return page(title, body, auth_badge=auth_badge)


def _add_with_defaults(settings):
    def add(db, name=None, provider="", runner=RUNNER, *, label=""):
        created = add_account(db, name, provider, runner, label=label)
        apply_new_account_defaults(db, created, new_account_overrides(settings, provider))
        return created
    return add


def build_http_server(port, bind="127.0.0.1", *, inherited_fd=None, on_activity=None, auth_backend=None,
                      tls_cert=None, tls_key=None, devices=None, imports=None, probe_runner=None, listeners=None):
    auth = auth_backend or build_auth_backend(port)
    if devices is None and imports is None:
        slot_lock = threading.RLock()
        devices = DeviceLogins(slot_lock=slot_lock)
        imports = ImportJobs(slot_lock=slot_lock)
    elif devices is None:
        devices = DeviceLogins(slot_lock=getattr(imports, "lock", None))
    elif imports is None:
        imports = ImportJobs(slot_lock=getattr(devices, "lock", None))
    owns_probe_runner = probe_runner is None
    probe_runner = probe_runner if probe_runner is not None else console_probes.ProbeRunner()
    cert_file = (tls_cert or "").strip()
    key_file = (tls_key or "").strip()
    ssl_ctx = build_tls_context(cert_file, key_file) if (cert_file and key_file) else None
    listener_info = listeners if listeners is not None else [
        {"name": auth.listener, "bind": bind, "port": port, "tls": ssl_ctx is not None, "mode": auth.mode}]
    request_lock = threading.Lock()
    active_requests = [0]

    def busy():
        with request_lock:
            return bool(active_requests[0]) or auth.keep_alive() or devices.has_active() or imports.has_active() or probe_runner.has_active()

    class Handler(BaseHTTPRequestHandler):
        server_version = "QuotaRefresh"
        sys_version = ""

        def setup(self):
            self.request.settimeout(15)
            super().setup()

        def handle(self):
            with request_lock:
                active_requests[0] += 1
            try:
                super().handle()
            finally:
                with request_lock:
                    active_requests[0] -= 1
                if on_activity:
                    on_activity()

        def log_message(self, *args):
            pass

        def _is_tls(self):
            return isinstance(self.connection, ssl.SSLSocket)

        def _send_bytes(self, code, payload, content_type, headers, *, extra_headers=(), allow_gzip=True):
            response_headers = {**headers, **dict(extra_headers)}
            final_payload, is_gzipped = _maybe_gzip_payload(
                payload, content_type, self.headers, response_headers, allow_gzip=allow_gzip,
            )
            self.send_response(code)
            pending_cookie = getattr(self, "_pending_cookie", "")
            self._pending_cookie = ""
            has_ct = False
            has_set_cookie = False
            vary_val = None
            for k, v in headers.items():
                kl = k.lower()
                if kl == "content-type":
                    has_ct = True
                elif kl == "set-cookie":
                    has_set_cookie = True
                elif kl == "vary":
                    vary_val = v
                    continue
                self.send_header(k, v)
            if pending_cookie and not has_set_cookie:
                self.send_header("Set-Cookie", pending_cookie)
            if not has_ct:
                self.send_header("Content-Type", content_type)
            for k, v in extra_headers:
                self.send_header(k, v)
            if is_gzipped:
                self.send_header("Content-Encoding", "gzip")
            if allow_gzip and content_type.partition(";")[0].strip().lower() in GZIP_CONTENT_TYPES and not any(
                key.lower() == "content-encoding" for key in response_headers
            ):
                if vary_val:
                    tokens = [t.strip().lower() for t in vary_val.split(",")]
                    merged_vary = vary_val if "accept-encoding" in tokens or "*" in tokens else f"{vary_val}, Accept-Encoding"
                    self.send_header("Vary", merged_vary)
                else:
                    self.send_header("Vary", "Accept-Encoding")
            elif vary_val:
                self.send_header("Vary", vary_val)
            self.send_header("Content-Length", str(len(final_payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(final_payload)

        def reply(self, code, body="", *, csp=DEFAULT_CSP, frame_options="DENY",
                  content_type="text/html; charset=utf-8", allow_gzip=True, **headers):
            if on_activity is not None:
                on_activity()
            content = body.encode("utf-8") if isinstance(body, str) else bytes(body)
            eff_ct = next((v for k, v in headers.items() if k.lower() == "content-type"), content_type)
            extra = [
                ("Cache-Control", "no-store"),
                ("Referrer-Policy", "same-origin"),
                ("Content-Security-Policy", csp or DEFAULT_CSP),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", frame_options or "DENY"),
                ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
            ]
            if self._is_tls() or auth.is_https(self.headers, False, peer=self._peer_ip()):
                extra.append(("Strict-Transport-Security", "max-age=31536000"))
            self._send_bytes(code, content, eff_ct, headers, extra_headers=extra, allow_gzip=allow_gzip)

        def reply_json(self, code, obj, *, allow_gzip=True, **headers):
            if on_activity is not None:
                on_activity()
            payload = (obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)).encode("utf-8")
            extra = [
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ]
            self._send_bytes(
                code, payload, "application/json; charset=utf-8", headers,
                extra_headers=extra, allow_gzip=allow_gzip,
            )

        def _send_auth_response(self, resp):
            if resp.is_json:
                return self.reply_json(resp.status, resp.body, **resp.headers)
            if resp.status == 403 and resp.bootstrap_closed:
                self._pending_cookie = ""
                return self._reply_error_page(403, "首次初始化已关闭", "管理员已存在，请使用已有管理员账号登录。", is_post=True)
            if resp.status == 403 and not resp.body:
                return self._reply_error_page(
                    403,
                    "会话已过期或表单校验已过期",
                    "会话已过期或服务已更新，请刷新页面或重新登录后重试。",
                    detail="若您刚才已退出登录或服务刚刚更新，直接刷新页面即可返回登录页。",
                    is_post=self.command == "POST",
                    show_ssh_hint=getattr(auth, "mode", "") == "ssh",
                    **resp.headers,
                )
            return self.reply(resp.status, resp.body, csp=resp.csp or DEFAULT_CSP, **resp.headers)

        def _peer_ip(self):
            return self.client_address[0] if self.client_address else "127.0.0.1"

        def _client_ip(self):
            return auth.client_ip(self._peer_ip(), self.headers)

        def _error_links(self, *, is_post=False, form_data=None):
            ref_path = _safe_referer_path(self.headers, "/")
            back_raw = (form_data.get("back") or "").strip() if isinstance(form_data, dict) else ""
            safe_back = sanitize_next_path(back_raw) if back_raw else ref_path
            if is_post:
                return safe_back or "/", safe_back or "/"
            cur_path = sanitize_next_path(self.path or "/")
            return cur_path, (ref_path if ref_path != cur_path else "/")

        def _reply_error_page(self, code, title, reason, *, detail="", is_post=False, form_data=None, show_ssh_hint=False, **headers):
            refresh_href, back_href = self._error_links(is_post=is_post, form_data=form_data)
            html = _render_error_page(
                code,
                title,
                reason,
                detail=detail,
                refresh_href=refresh_href,
                back_href=back_href,
                auth_mode=getattr(auth, "mode", ""),
                auth_badge=getattr(auth, "mode_badge", ""),
                show_ssh_hint=show_ssh_hint,
            )
            return self.reply(code, html, **headers)

        def _record_internal_error_audit(self, method, path, exc, principal=None):
            try:
                safe_path = urlsplit(str(path or "/")).path[:120] or "/"
                actor = getattr(principal, "subject", None) or "system"
                client_ip = self._client_ip()
                with connect() as db:
                    record_auth_audit(
                        db,
                        actor,
                        "console_error",
                        client_ip,
                        {"status": 500, "method": method, "path": safe_path, "error_type": type(exc).__name__},
                    )
            except Exception:
                pass

        def _reply_internal_error(self, method, path, exc, *, is_post=False, form_data=None, principal=None):
            safe_path = urlsplit(str(path or "/")).path[:120] or "/"
            trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            logging.error("Unhandled console %s error on %s\n%s", method, redact_secrets(safe_path), redact_secrets(trace))
            self._record_internal_error_audit(method, safe_path, exc, principal=principal)
            if safe_path == "/health":
                return self.reply(500, "internal error", allow_gzip=False)
            if _wants_json_response(safe_path, self.headers, form_data):
                return self.reply_json(500, {"error": "internal_error"})
            return self._reply_error_page(
                500,
                "服务暂时发生异常",
                "处理本次请求时发生内部错误，请刷新页面或稍后重试。",
                detail="服务端已记录脱敏诊断日志；为保护安全，浏览器页面不展示内部堆栈或敏感信息。",
                is_post=is_post,
                form_data=form_data,
            )

        def _reject_origin(self):
            return self._reply_error_page(
                403,
                "请求来源校验未通过",
                "当前访问地址（Host）或提交来源（Origin）不在允许列表中。",
                detail="请使用已配置的域名、公网 IP 或 SSH 隧道地址访问，并从控制台页面内直接提交表单。",
                is_post=self.command == "POST",
                show_ssh_hint=getattr(auth, "mode", "") == "ssh",
            )

        def _make_ctx(self, principal, db=None):
            try:
                public_cfg = public_listener_config()
            except ValueError:
                public_cfg = None
            view = ViewContext(
                principal=principal,
                auth=auth,
                conn=auth.connection_info(self.headers, self._is_tls(), peer=self._peer_ip()),
                settings=load_settings(db),
                path=self.path,
                public=public_cfg,
                listeners=listener_info,
            )
            return view

        def _callback_origins(self):
            """Return (callback_origin, return_origin) for SSH loopback auto-callback, else ('', '')."""
            if getattr(auth, "mode", "") != "ssh":
                return "", ""
            host = (self.headers.get("Host") or "").strip()
            m = re.fullmatch(r"(127\.0\.0\.1|localhost):([0-9]{1,5})", host, re.I)
            if not m:
                return "", ""
            raw_host, raw_port = m.group(1).lower(), int(m.group(2))
            if not 1 <= raw_port <= 65535:
                return "", ""
            return f"http://127.0.0.1:{raw_port}", f"http://{raw_host}:{raw_port}"

        def _handle_console_oauth_callback(self, is_tls):
            res = devices.handle_console_callback(self.path)
            if res is None:
                return self.reply(404, page("页面不存在", '<p>未找到该页面。<a href="/">返回总览</a></p>'))
            token = set_context(ViewContext(auth=auth, conn=auth.connection_info(self.headers, is_tls, peer=self._peer_ip())))
            try:
                raw_dest = sanitize_next_path(res.get("redirect") or "/")
                ret_origin = (res.get("return_origin") or "").strip()
                cur_host = (self.headers.get("Host") or "").strip().lower()
                same_origin = not ret_origin or ret_origin.lower() == f"http://{cur_host}"
                if res.get("ok"):
                    dest_path = _append_query_param(raw_dest, "notice", "auth_ok")
                    target_url = dest_path if same_origin else f"{ret_origin}{dest_path}"
                    if res.get("replayed"):
                        body = card(
                            "授权已完成",
                            alert("该授权回调已完成核验并激活，无需重复操作。", "ok")
                            + f'<div class="btn-row"><a class="btn" href="{e(target_url)}">前往控制台查看</a>'
                            '<a class="btn btn-sec" href="/">返回调度总览</a></div>',
                            ico="check",
                        )
                        return self.reply(200, page("授权已完成", body, auth_badge=auth.mode_badge))
                    body = card(
                        "授权校验通过",
                        alert("已同步核验凭据并刷新最新额度，正在返回控制台…", "ok")
                        + f'<div class="btn-row"><a class="btn" href="{e(target_url)}">若未自动跳转，点此继续</a>'
                        '<a class="btn btn-sec" href="/">返回调度总览</a></div>',
                        ico="check",
                    )
                    return self.reply(200, page("授权成功", body, auth_badge=auth.mode_badge, refresh=0, refresh_url=target_url))
                dest_url = raw_dest if same_origin else f"{ret_origin}{raw_dest}"
                err_msg = redact_secrets(res.get("error") or "授权回调未完成，请重新发起授权")
                body = card(
                    "授权未完成",
                    alert(e(err_msg), "err")
                    + f'<div class="btn-row"><a class="btn" href="{e(dest_url)}">返回重试</a>'
                    '<a class="btn btn-sec" href="/connect">登录与导入</a>'
                    '<a class="btn btn-sec" href="/">返回总览</a></div>',
                    ico="alert",
                )
                return self.reply(400, page("授权未完成", body, auth_badge=auth.mode_badge))
            finally:
                reset_context(token)

        def _reply_js(self, script_text):
            if on_activity is not None:
                on_activity()
            payload = script_text.encode("utf-8")
            extra = [
                ("Cache-Control", "public, max-age=3600"),
                ("Content-Security-Policy", DEFAULT_CSP),
                ("X-Content-Type-Options", "nosniff"),
            ]
            self._send_bytes(200, payload, "text/javascript; charset=utf-8", {}, extra_headers=extra, allow_gzip=True)

        def do_HEAD(self):
            path = urlsplit(self.path).path
            if path in ("/auth/ssh", "/auth/callback", "/login-launch"):
                return self.reply(405, "", allow_gzip=False, Allow="GET")
            return self.do_GET()

        def do_GET(self):
            self._pending_cookie = ""
            url = urlsplit(self.path)
            principal = None
            try:
                if not auth.allowed_request(self.headers):
                    return self._reject_origin()
                is_tls = self._is_tls()
                if url.path != "/health" and not auth.allowed_transport(self.headers, is_tls=is_tls, peer=self._peer_ip()):
                    return self._reply_error_page(
                        403,
                        "拒绝明文访问",
                        "公网入口仅接受 HTTPS 或来自受信任反向代理的 HTTPS 请求。",
                        detail="请改用 https:// 访问，或通过 SSH 端口转发隧道打开控制台。",
                    )
                if url.path == "/health":
                    try:
                        with connect() as db:
                            db.execute("SELECT 1 FROM accounts LIMIT 1")
                        extra = {}
                        if not getattr(auth, "public", False):
                            extra["X-QR-Instance"] = console_instance_id(getattr(auth, "key", None))
                        return self.reply(200, "ok", allow_gzip=False, **extra)
                    except psycopg.Error:
                        return self.reply(503, "database unavailable", allow_gzip=False)
                if url.path == "/assets/copy.js":
                    return self._reply_js(COPY_SCRIPT)
                if url.path == "/auth/callback" and getattr(auth, "mode", "") == "ssh":
                    return self._handle_console_oauth_callback(is_tls)
                params = parse_qs(url.query)
                token = set_context(ViewContext(auth=auth, conn=auth.connection_info(self.headers, is_tls, peer=self._peer_ip())))
                try:
                    auth_resp = auth.handle_auth_get(url.path, params, self.headers, page, e, is_tls=is_tls, peer=self._peer_ip())
                    if auth_resp is not None:
                        return self._send_auth_response(auth_resp)
                    principal = auth.authenticate(self.headers)
                    if principal is None or not principal.can("read"):
                        return self.reply(
                            200,
                            auth.render_login_page(page, e, next_path=self.path, is_tls=is_tls, headers=self.headers, peer=self._peer_ip()),
                            csp=auth.login_csp(),
                        )
                    if getattr(principal, "refresh_cookie", ""):
                        self._pending_cookie = principal.refresh_cookie
                finally:
                    reset_context(token)
                try:
                    offset = max(0, int(params.get("offset", [0])[0]))
                except ValueError:
                    offset = 0
                flat = {k: v[-1] for k, v in params.items()}
                csrf = principal.csrf_token
                try:
                    with connect() as db:
                        token = set_context(self._make_ctx(principal, db))
                        try:
                            body = self._route_get(db, url.path, params, flat, offset, csrf, principal, is_tls)
                        finally:
                            reset_context(token)
                    if body is None:
                        return None
                    has_copy = 'src="/assets/copy.js"' in body
                    has_preview = 'src="/probe-preview?' in body
                    csp = (
                        COPY_PREVIEW_HOST_CSP if (has_copy and has_preview) else
                        PREVIEW_HOST_CSP if has_preview else
                        COPY_CSP if has_copy else DEFAULT_CSP
                    )
                    self.reply(200, body, csp=csp)
                except PermissionError as exc:
                    self._reply_error_page(
                        403,
                        "权限不足",
                        redact_secrets(str(exc)) or "当前角色无权访问该页面。",
                        detail="如需执行此操作，请使用具备更高权限的管理员账号登录，或通过 SSH 隧道访问。",
                    )
                except (ValueError, KeyError) as exc:
                    self.reply(400, page("请求有误", e(redact_secrets(str(exc)))))
                except psycopg.Error:
                    self.reply(503, "Database unavailable")
            except Exception as exc:
                self._reply_internal_error("GET", url.path, exc, is_post=False, principal=principal)

        def _route_get(self, db, path, params, flat, offset, csrf, principal, is_tls):
            if path == "/":
                return dashboard(db, csrf, offset, auth_badge=auth.mode_badge, principal=principal, devices=devices,
                                 notice=flat.get("notice", ""))
            if path == "/accounts":
                return accounts_page(db, csrf, flat, principal=principal, devices=devices)
            if path == "/trash":
                return trash_page(db, csrf, flat, auth_badge=auth.mode_badge, principal=principal)
            if path == "/probes":
                return console_probes.probes_hub_page(
                    db, csrf, flat, auth_badge=auth.mode_badge, principal=principal, probe_runner=probe_runner,
                )
            if path == "/probes/compare":
                return console_probes.probes_compare_page(
                    db, csrf, flat, params, auth_badge=auth.mode_badge, principal=principal,
                )
            if path == "/probe":
                raw_id = (flat.get("id") or "").strip()
                if not raw_id.isdigit():
                    self.reply(404, "Not found")
                    return None
                detail_body = console_probes.probe_detail_page(
                    db, int(raw_id), csrf, auth_badge=auth.mode_badge, principal=principal,
                )
                if detail_body is None:
                    self.reply(404, "Not found")
                    return None
                return detail_body
            if path == "/probe-preview":
                raw_id = (flat.get("id") or "").strip()
                if not raw_id.isdigit():
                    self.reply(404, "Not found")
                    return None
                preview_mode = (flat.get("mode") or "full").strip().lower()
                allow_scripts = preview_mode != "static"
                row = one(db, "SELECT reply, has_html, analysis FROM probe_results WHERE id=%s", (int(raw_id),))
                if row and isinstance(row.get("analysis"), dict) and row["analysis"].get("reply_truncated"):
                    allow_scripts = False
                preview, eff_scripts = (
                    probes.extract_preview_document(row.get("reply") or "", allow_scripts=allow_scripts)
                    if row else (None, False)
                )
                if not preview:
                    self.reply(404, "No preview available")
                    return None
                extra_headers = {"Cross-Origin-Opener-Policy": "same-origin"}
                self.reply(
                    200,
                    preview,
                    csp=PROBE_PREVIEW_FULL_CSP if eff_scripts else PROBE_PREVIEW_CSP,
                    frame_options="SAMEORIGIN",
                    **extra_headers,
                )
                return None
            if path == "/login-launch":
                if not principal.can("operate"):
                    raise PermissionError
                req_name = flat.get("name", "")
                launch_url = _safe_oauth_launch_url(devices.consume_launch(req_name))
                fallback = "/account?" + urlencode({"name": resolve_redirect(db, req_name) or req_name}) + "#login"
                if not launch_url:
                    self.reply(HTTPStatus.SEE_OTHER, Location=fallback)
                    return None
                body = card(
                    "正在前往官方授权页",
                    alert("已生成单次 OAuth + PKCE 授权链接，正在自动跳转… 完成登录后将自动返回控制台并刷新额度。", "info")
                    + f'<div class="btn-row"><a class="btn" href="{e(launch_url)}">{icon("link")}立即前往官方授权页</a>'
                    f'<a class="btn btn-sec" href="{e(fallback)}">返回账号页</a></div>',
                    ico="key",
                )
                return page("前往官方授权", body, auth_badge=auth.mode_badge, refresh=0, refresh_url=launch_url)
            if path == "/account":
                req_name = flat.get("name", "")
                if not one(db, "SELECT 1 AS ok FROM accounts WHERE name=%s", (req_name,)):
                    promoted = resolve_redirect(db, req_name)
                    if promoted:
                        redir = "/account?" + urlencode({"name": promoted})
                        if flat.get("notice"):
                            redir = _append_query_param(redir, "notice", flat["notice"])
                        self.reply(HTTPStatus.SEE_OTHER, Location=redir)
                        return None
                return account_page(db, req_name, offset, csrf, devices, auth_badge=auth.mode_badge, principal=principal,
                                    notice=flat.get("notice", ""), probe_runner=probe_runner)
            if path == "/batch-login":
                if not principal.can("operate"):
                    raise PermissionError
                raw_slots = [s.strip() for s in flat.get("slots", "").split(",") if s.strip()]
                return batch_login_page(db, raw_slots, csrf, devices, auth_badge=auth.mode_badge, principal=principal,
                                        notice=flat.get("notice", ""))
            if path == "/connect":
                if not principal.can("operate"):
                    raise PermissionError
                return console_pages.connect_page(db, csrf, flat, devices=devices, imports=imports, principal=principal,
                                                  fetch_rows=_fetch_rail_accounts)
            if path == "/import-job":
                if not principal.can("operate"):
                    raise PermissionError
                return console_pages.import_job_page(imports.get(flat.get("id", "")), csrf, principal=principal)
            if path == "/activity":
                return console_pages.activity_page(db, csrf, flat, devices=devices, imports=imports, principal=principal)
            if path == "/settings":
                return console_pages.settings_page(db, csrf, flat, principal=principal)
            if path == "/security":
                if not principal.can("admin"):
                    raise PermissionError
                return console_pages.security_page(db, csrf, principal=principal)
            self.reply(404, page("页面不存在", '<p>未找到该页面。<a href="/">返回总览</a></p>'))
            return None

        def do_POST(self):
            self._pending_cookie = ""
            url = urlsplit(self.path)
            try:
                if not auth.allowed_request(self.headers) or self.headers.get("Sec-Fetch-Site", "").strip().lower() == "cross-site":
                    return self._reject_origin()
                is_tls = self._is_tls()
                if not auth.allowed_transport(self.headers, is_tls=is_tls, peer=self._peer_ip()):
                    return self._reply_error_page(
                        403,
                        "拒绝明文访问",
                        "公网入口仅接受 HTTPS 或来自受信任反向代理的 HTTPS 请求。",
                        detail="请改用 https:// 访问，或通过 SSH 端口转发隧道提交操作。",
                        is_post=True,
                    )
                token = set_context(ViewContext(auth=auth, conn=auth.connection_info(self.headers, is_tls, peer=self._peer_ip())))
                try:
                    self._do_post(url, is_tls)
                finally:
                    reset_context(token)
            except Exception as exc:
                self._reply_internal_error("POST", url.path, exc, is_post=True)

        def _read_form(self, url):
            try:
                size = int(self.headers.get("Content-Length", 0))
            except ValueError:
                size = -1
            ctype = self.headers.get("Content-Type", "") or ""
            limit = MAX_UPLOAD_BYTES if url.path == "/import-batch" else 65536
            if not 0 < size <= limit:
                return None, None, None
            raw = self.rfile.read(size)
            if url.path == "/import-batch" and "multipart/form-data" in ctype.lower():
                fields, files = parse_multipart(ctype, raw)
                values = {k: [v] for k, v in fields.items()}
                return {k: v for k, v in fields.items()}, values, files
            values = parse_qs(raw.decode("utf-8"), keep_blank_values=True, max_num_fields=600)
            if url.path == "/bulk" and url.query in ("action=stop_tasks", "action=trash"):
                values["action"] = [url.query.split("=")[1]]
            return {k: v[-1] for k, v in values.items()}, values, []

        def _do_post(self, url, is_tls):
            f = {}
            principal = None
            try:
                if url.path == "/import-batch":
                    # Large uploads are only read after the caller is known to be an administrator.
                    early = auth.authenticate(self.headers)
                    if early is None:
                        return self._reply_error_page(
                            403,
                            "会话已过期或未登录",
                            "会话已过期或服务已更新，请刷新页面或重新登录后重试。",
                            detail="批量导入凭据仅限已登录的管理员执行。",
                            is_post=True,
                            show_ssh_hint=getattr(auth, "mode", "") == "ssh",
                        )
                    if not early.can("admin"):
                        return self._reply_error_page(
                            403,
                            "权限不足",
                            "当前角色无权执行批量凭据导入（需要管理员权限）。",
                            is_post=True,
                        )
                try:
                    f, values, files = self._read_form(url)
                except ValueError as exc:
                    return self.reply(400, page("上传内容有误", e(redact_secrets(str(exc)))))
                if f is None:
                    limit_kb = (MAX_UPLOAD_BYTES // 1024) if url.path == "/import-batch" else 64
                    self.close_connection = True
                    self._reply_error_page(
                        413,
                        "请求内容过大或为空",
                        f"提交的数据超过允许大小上限（当前接口上限约 {limit_kb} KB）或请求体为空。",
                        detail="如正在批量导入凭据，请减少单次上传的文件数量或分批导入。",
                        is_post=True,
                        Connection="close",
                    )
                    try:
                        self.wfile.flush()
                        self.connection.shutdown(socket.SHUT_WR)
                        self.connection.settimeout(0.2)
                        drained = 0
                        while drained < 262144:
                            chunk = self.connection.recv(16384)
                            if not chunk:
                                break
                            drained += len(chunk)
                    except OSError:
                        pass
                    return None
                client_ip = self._client_ip()
                auth_resp = auth.handle_auth_post(url.path, f, self.headers, client_ip, page, e, is_tls=is_tls, peer=self._peer_ip())
                if auth_resp is not None:
                    return self._send_auth_response(auth_resp)

                principal = auth.authenticate(self.headers)
                if principal is None:
                    return self._reply_error_page(
                        403,
                        "会话已过期或未登录",
                        "会话已过期或服务已更新，请刷新页面或重新登录后重试。",
                        detail="服务重启、升级部署或在另一台设备退出登录都会使旧会话失效。",
                        is_post=True,
                        form_data=f,
                        show_ssh_hint=getattr(auth, "mode", "") == "ssh",
                    )
                if not auth.verify_csrf(principal, f):
                    return self._reply_error_page(
                        403,
                        "表单校验已过期",
                        "会话已过期或服务已更新，请刷新页面或重新登录后重试。",
                        detail="为防止跨站请求伪造，表单安全令牌已失效。刷新页面获取最新令牌后即可继续操作。",
                        is_post=True,
                        form_data=f,
                        show_ssh_hint=getattr(auth, "mode", "") == "ssh",
                    )
                if getattr(principal, "refresh_cookie", ""):
                    self._pending_cookie = principal.refresh_cookie
                if url.path in ADMIN_PATHS and not principal.can("admin"):
                    return self._reply_error_page(
                        403,
                        "权限不足",
                        "当前角色无权执行该操作（需要管理员权限）。",
                        is_post=True,
                        form_data=f,
                    )
                if url.path in OPERATE_PATHS and not principal.can("operate"):
                    return self._reply_error_page(
                        403,
                        "权限不足",
                        "当前角色为只读权限，无法修改配置或执行操作。",
                        is_post=True,
                        form_data=f,
                    )

                with connect() as db:
                    set_context(self._make_ctx(principal, db))
                    result = self._route_post(db, url.path, f, values, files, principal, client_ip, is_tls)
                    if url.path in AUDITED_PATHS:
                        _audit(db, principal, client_ip, url.path,
                               {k: f[k] for k in ("name", "provider", "mode", "action", "count", "op", "key", "value") if k in f})
                if result is not None:
                    return result
            except login.GoogleOAuthNotConfigured:
                if _wants_json_response(url.path, self.headers, f):
                    return self.reply_json(400, {"error": login.GOOGLE_OAUTH_SETUP_HINT})
                return self.reply(400, page("Google 网页授权尚未配置", console_pages.google_setup_notice()
                                  + '<a class="btn" href="/connect?provider=antigravity#import">凭据导入 / CLI 登录</a>'))
            except SlotCreationDenied as exc:
                self._reply_error_page(
                    403, "权限不足", redact_secrets(str(exc)) or "当前角色无权创建新账号槽位。",
                    is_post=True, form_data=f,
                )
            except PermissionError as exc:
                self._reply_error_page(
                    403, "权限不足", redact_secrets(str(exc)) or "当前角色无权执行该操作。",
                    is_post=True, form_data=f,
                )
            except (ValueError, KeyError, OSError, Busy, ProviderError) as exc:
                btns = []
                if isinstance(f, dict):
                    back_raw = (f.get("back") or "").strip()
                    if back_raw:
                        btns.append(f'<a class="btn" href="{e(sanitize_next_path(back_raw))}">返回上一页</a>')
                    acct_raw = (f.get("name") or "").strip()
                    if acct_raw:
                        cls = "btn btn-sec" if btns else "btn"
                        btns.append(f'<a class="{cls}" href="/account?{e(urlencode({"name": acct_raw}))}">返回账号详情</a>')
                btns.append(f'<a class="{"btn btn-sec" if btns else "btn"}" href="/">返回总览</a>')
                btns.append('<a class="btn btn-sec" href="/connect">登录与导入</a>')
                self.reply(400, page("请核对输入", alert(e(redact_secrets(str(exc))), "err") + f'<div class="btn-row">{"".join(btns)}</div>'))
            except psycopg.Error:
                self.reply(503, "Database unavailable")
            except Exception as exc:
                self._reply_internal_error("POST", url.path, exc, is_post=True, form_data=f, principal=principal)

        def _route_post(self, db, path, f, values, files, principal, client_ip, is_tls):
            if path.startswith("/security/"):
                html = console_pages.handle_security_post(db, path, f, principal=principal, client_ip=client_ip, auth=auth)
                if html is None:
                    return self.reply(HTTPStatus.SEE_OTHER, Location="/security")
                return self.reply(200, html)
            if path == "/batch-login":
                cb_origin, ret_origin = self._callback_origins()
                items = devices.start_batch(
                    db, f["provider"], int(f.get("count", 2)), runner=f.get("runner") or RUNNER,
                    allow_create=principal.can("admin"),
                    callback_origin=cb_origin, return_origin=ret_origin,
                    extra_busy=imports.busy_slots,
                )
                overrides = new_account_overrides(ctx().settings, f["provider"])
                for item in items:
                    apply_new_account_defaults(db, item["slot"], overrides)
                if "application/json" in (self.headers.get("Accept") or "") or f.get("format") == "json":
                    return self.reply_json(200, {"items": items})
                slot_csv = ",".join(item["slot"] for item in items)
                return self.reply(HTTPStatus.SEE_OTHER, Location="/batch-login?" + urlencode({"slots": slot_csv}))
            if path == "/add":
                if f.get("then") == "login" and f.get("provider") == "antigravity" and not login.google_oauth_configured():
                    raise login.GoogleOAuthNotConfigured(login.GOOGLE_OAUTH_SETUP_HINT)
                created_id = add_account(db, f.get("name") or None, f["provider"], f.get("runner") or RUNNER, label=f.get("label", ""))
                apply_new_account_defaults(db, created_id, new_account_overrides(ctx().settings, f["provider"]))
                if f.get("then") == "login":
                    a = one(db, "SELECT provider FROM accounts WHERE name=%s", (created_id,)) or {"provider": f["provider"]}
                    cb_origin, ret_origin = self._callback_origins()
                    devices.start(
                        created_id, mode=DEFAULT_MODES[a["provider"]], provider=a["provider"],
                        callback_origin=cb_origin, return_origin=ret_origin,
                    )
                    if f.get("view") == "auth":
                        return self.reply(HTTPStatus.SEE_OTHER, Location="/batch-login?" + urlencode({"slots": created_id}))
                    cur = devices.current(created_id)
                    if f.get("go") == "1" and cur.get("auto_callback") and _safe_oauth_launch_url(cur.get("url")):
                        return self.reply(HTTPStatus.SEE_OTHER, Location="/login-launch?" + urlencode({"name": created_id}))
                return self.reply(HTTPStatus.SEE_OTHER, Location="/account?" + urlencode({"name": created_id}) + "#login")
            if path == "/probe-policy":
                set_probe_policy(
                    db,
                    f["provider"],
                    enabled="enabled" in f,
                    probe_seconds=int(f["probe_seconds"]),
                    min_probe_seconds=int(f["min_probe_seconds"]) if "min_probe_seconds" in f else None,
                    accel_ratios=f["accel_ratios"] if "accel_ratios" in f else None,
                )
                return self.reply(HTTPStatus.SEE_OTHER, Location=sanitize_next_path(f.get("back") or "/settings?tab=schedule"))
            if path == "/probe-delete":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认永久删除测智记录")
                raw_id = (f.get("id") or "").strip()
                if not raw_id.isdigit():
                    raise ValueError("缺少测试记录 ID")
                delete_probe_result(db, int(raw_id))
                back_raw = (f.get("back") or "").strip()
                loc = sanitize_next_path(back_raw) if back_raw else "/probes"
                loc = _append_query_param(loc, "notice", "probe_deleted" if loc.startswith("/account") else "deleted")
                return self.reply(HTTPStatus.SEE_OTHER, Location=loc)
            if path == "/probe-config":
                acct_name = (f.get("name") or "").strip()
                pool_name = (f.get("pool") or "").strip()
                if not acct_name or not pool_name:
                    raise ValueError("缺少账号或额度池名称")
                sh_raw = (f.get("save_history") or "inherit").strip()
                sh_val = True if sh_raw == "on" else (False if sh_raw == "off" else None)
                save_pool_probe_config(db, acct_name, pool_name, {
                    "template": f.get("template") or "minimal",
                    "frequency": f.get("frequency") or "none",
                    "save_history": sh_val,
                    "custom_prompt": f.get("custom_prompt") or "",
                    "custom_keyword": f.get("custom_keyword") or "",
                })
                back_raw = (f.get("back") or "").strip()
                loc = sanitize_next_path(back_raw) if back_raw else ("/account?" + urlencode({"name": acct_name}) + "#probes")
                return self.reply(HTTPStatus.SEE_OTHER, Location=_append_query_param(loc, "notice", "probe_saved"))
            if path == "/probe-now":
                acct_name = (f.get("name") or "").strip()
                acct = one(db, "SELECT name, runner, trashed_at FROM accounts WHERE name=%s", (acct_name,))
                if not acct:
                    raise ValueError("找不到该账号")
                if acct.get("trashed_at"):
                    raise ValueError("回收站中的账号无法执行测试")
                if acct.get("runner") != RUNNER:
                    raise ValueError("请在该账号绑定的运行器上执行测智：" + str(acct.get("runner") or ""))
                tpl = (f.get("template") or "dubias").strip()
                if tpl not in probes.PROBE_TEMPLATE_MAP:
                    raise ValueError("未知的测试模板")
                c_prompt = (f.get("custom_prompt") or "").strip()
                if tpl == "custom" and not c_prompt:
                    raise ValueError("选择「自定义提示词」时请填写测试内容")
                save_hist = ("save_history" in f) if "save_history_present" in f else None
                model_ovr = (f.get("model_custom") or "").strip() or (f.get("model") or "").strip()
                back_raw = (f.get("back") or "").strip()
                loc = sanitize_next_path(back_raw) if back_raw else "/probes"
                try:
                    jid = probe_runner.start(
                        connect,
                        run_probe_now,
                        account=acct_name,
                        pool=(f.get("pool") or "").strip(),
                        template=tpl,
                        model_override=model_ovr,
                        effort_override=(f.get("effort") or "").strip(),
                        custom_prompt=c_prompt,
                        custom_keyword=(f.get("custom_keyword") or "").strip(),
                        save_history=save_hist,
                    )
                except ValueError as exc:
                    if "正在运行或排队" in str(exc):
                        return self.reply(HTTPStatus.SEE_OTHER, Location=_append_query_param(loc, "notice", "probe_busy"))
                    raise
                if loc == "/probes":
                    loc = _append_query_param(loc, "job", jid)
                return self.reply(HTTPStatus.SEE_OTHER, Location=_append_query_param(loc, "notice", "probing"))
            if path == "/import-batch":
                provider = f.get("provider", "")
                entries = split_credential_entries(provider, f.get("credentials", ""), files)
                job_id = imports.start(
                    provider, entries, runner=RUNNER, connect_fn=connect, import_fn=import_auth,
                    add_fn=_add_with_defaults(ctx().settings), remove_fn=remove_account, devices=devices,
                    allow_create=principal.can("admin"), label=f.get("label", "").strip()[:60], actor=principal.subject,
                    audit_fn=lambda summary: _audit_import(principal, client_ip, summary),
                )
                _audit(db, principal, client_ip, "/import-batch", {"provider": provider, "count": len(entries)})
                return self.reply(HTTPStatus.SEE_OTHER, Location="/import-job?" + urlencode({"id": job_id}))
            if path == "/import-cancel":
                imports.cancel(f.get("id", ""))
                return self.reply(HTTPStatus.SEE_OTHER, Location="/import-job?" + urlencode({"id": f.get("id", "")}))
            if path == "/bulk":
                return self._bulk(db, f, values)
            if path == "/bulk-policy":
                count = console_pages.apply_bulk_policy(db, f)
                return self.reply(HTTPStatus.SEE_OTHER, Location="/settings?" + urlencode({"tab": "schedule", "applied": count}))
            if path == "/quick-all":
                count = _quick_all(db, f)
                return self.reply(HTTPStatus.SEE_OTHER, Location=sanitize_next_path(f.get("back") or "/"))
            if path == "/settings/ui":
                save_settings(db, parse_settings_form(f, allow_alerts=False), actor=principal.subject)
                return self.reply(HTTPStatus.SEE_OTHER, Location=sanitize_next_path(f.get("back") or "/settings?tab=ui&saved=1"))
            if path == "/settings/alerts":
                parsed_alerts = save_settings(
                    db, f, actor=principal.subject, alert_form=True, require_target_version=True,
                )
                changes = settings.alert_form_changes(parsed_alerts)
                summary = [k for k in ("target", "channel") if changes[k + "_changed"]] + changes["auto_cleared"]
                try:
                    record_auth_audit(
                        db,
                        principal.subject,
                        "settings_changed",
                        client_ip,
                        {
                            "section": "alerts",
                            "enabled": bool(parsed_alerts.get("alert_enabled")),
                            "channel": str(parsed_alerts.get("alert_channel") or "webhook"),
                        },
                    )
                except Exception:
                    pass
                loc = "/settings?tab=alerts&saved=1"
                return self.reply(HTTPStatus.SEE_OTHER, Location=_append_query_param(loc, "changes", ",".join(summary)))
            if path == "/settings/alerts/test":
                from .alerts import send_test_alert
                try:
                    result = send_test_alert(db, actor=principal.subject)
                    if not result.get("sent"):
                        raise ValueError("请检查渠道、目标地址和凭据")
                except ValueError as exc:
                    return self.reply(400, page("测试告警发送失败", alert(e(redact_secrets(str(exc))), "err")
                                      + '<a href="/settings?tab=alerts">返回告警设置</a>'))
                loc = _append_query_param("/settings?tab=alerts&tested=1", "http", str(result["status_code"]))
                return self.reply(HTTPStatus.SEE_OTHER, Location=loc)
            if path == "/slots-cleanup":
                removed = console_pages.cleanup_idle_slots(db, devices=devices, imports=imports, remove_fn=remove_account,
                                                           provider=f.get("provider") or None)
                return self.reply(HTTPStatus.SEE_OTHER, Location="/connect?" + urlencode({"cleaned": removed}))
            if path == "/job":
                set_job(db, f["name"], f["entry"], int(f["period"]), f["runner"], "enabled" in f)
                return self.reply(HTTPStatus.SEE_OTHER, Location="/settings?tab=jobs")
            if path == "/remove-job":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认移除任务")
                remove_job(db, f["name"])
                return self.reply(HTTPStatus.SEE_OTHER, Location="/settings?tab=jobs")
            if path == "/trash-empty":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认清空回收站")
                trashed_names = [r["name"] for r in db.execute("SELECT name FROM accounts WHERE trashed_at IS NOT NULL").fetchall()]
                for tname in trashed_names:
                    devices.cancel(tname)
                removed_n = empty_trash(db)
                return self.reply(HTTPStatus.SEE_OTHER, Location="/trash?" + urlencode({"emptied": removed_n}))
            if path == "/trash-unavailable":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认移入回收站")
                unavail_rows = db.execute("SELECT name FROM accounts WHERE status='unavailable' AND trashed_at IS NULL ORDER BY name").fetchall()
                for row in unavail_rows:
                    devices.cancel(row["name"])
                    trash_account(db, row["name"])
                return self.reply(HTTPStatus.SEE_OTHER, Location="/trash?trashed=1")
            if path == "/login-cancel":
                raw_targets = []
                if f.get("name"):
                    raw_targets.append(f["name"].strip())
                if f.get("names"):
                    raw_targets.extend(s.strip() for s in f["names"].split(",") if s.strip())
                targets = list(dict.fromkeys(raw_targets))[:25]
                if not targets:
                    raise ValueError("缺少要关闭的授权槽位")
                drop_pending = f.get("drop_pending") == "1" and principal.can("admin")
                for slot in targets:
                    devices.cancel(slot)
                    if drop_pending and is_pending_account_id(slot):
                        acct = one(db, "SELECT status, identity, last_snapshot FROM accounts WHERE name=%s", (slot,))
                        if (acct and acct.get("status") == "awaiting_login"
                                and not acct.get("identity") and acct.get("last_snapshot") is None):
                            remove_account(db, slot)
                back_raw = (f.get("back") or "").strip()
                if back_raw:
                    loc = sanitize_next_path(back_raw)
                elif len(targets) == 1:
                    loc = "/account?" + urlencode({"name": targets[0]}) + "#login"
                else:
                    loc = "/connect?dismissed=1"
                return self.reply(HTTPStatus.SEE_OTHER, Location=loc)

            name = f["name"]
            location = "/account?" + urlencode({"name": name})
            if path == "/login":
                a = one(db, "SELECT provider,runner,trashed_at FROM accounts WHERE name=%s", (name,))
                if not a or a["runner"] != RUNNER:
                    raise ValueError("请在该账号绑定的运行器上登录")
                if a.get("trashed_at") is not None:
                    raise ValueError("回收站中的账号无法发起授权，请先恢复")
                default_mode = DEFAULT_MODES[a["provider"]]
                cb_origin, ret_origin = self._callback_origins()
                back_raw = (f.get("back") or "").strip()
                ret_to = sanitize_next_path(back_raw) if back_raw else ""
                devices.start(
                    name, mode=f.get("mode") or default_mode, provider=a["provider"],
                    callback_origin=cb_origin, return_to=ret_to, return_origin=ret_origin,
                )
                cur = devices.current(name)
                if back_raw:
                    location = ret_to
                elif f.get("go") == "1" and cur.get("auto_callback") and _safe_oauth_launch_url(cur.get("url")):
                    location = "/login-launch?" + urlencode({"name": name})
                else:
                    location += "#login"
            elif path == "/login-callback":
                resolved_req = resolve_redirect(db, name) or name
                a = one(db, "SELECT provider,runner,status FROM accounts WHERE name=%s", (resolved_req,))
                if not a or a["runner"] != RUNNER:
                    raise ValueError("请在该账号绑定的运行器上提交回调")
                back = (f.get("back") or "").strip()
                if hasattr(db, "commit"):
                    db.commit()
                raw_cb = f.get("callback", "")
                try:
                    res = devices.submit_callback(name, raw_cb, wait_seconds=8.0)
                except ValueError:
                    # Idempotent handling ONLY when the submitted callback carries the exact state
                    # of a recently completed OAuth session (never blindly for an already-ready account).
                    completed_final = devices.was_callback_completed(name, raw_cb)
                    if completed_final:
                        res = {"status": "success", "final_name": completed_final, "detail": ""}
                    else:
                        raise
                final_raw = res.get("final_name") or resolved_req
                final_name = resolve_redirect(db, final_raw) or final_raw
                if back:
                    base_back = sanitize_next_path(back)
                    location = _append_query_param(base_back, "notice", "auth_ok") if res.get("status") == "success" else base_back
                elif res.get("status") == "success":
                    location = "/account?" + urlencode({"name": final_name, "notice": "auth_ok"})
                else:
                    location = "/account?" + urlencode({"name": final_name}) + "#login"
            elif path == "/import-auth":
                a = one(db, "SELECT provider,runner,trashed_at FROM accounts WHERE name=%s", (name,))
                if not a or a["runner"] != RUNNER:
                    raise ValueError("请在该账号绑定的运行器上导入凭据")
                if a.get("trashed_at") is not None:
                    raise ValueError("回收站中的账号无法导入凭据，请先恢复")
                devices.cancel(name)
                final_raw = import_auth(name, a["provider"], f.get("credential", ""), allow_multi=False, db=db) or name
                final_name = resolve_redirect(db, final_raw) or final_raw
                location = "/account?" + urlencode({"name": final_name, "notice": "auth_ok"})
            elif path == "/wake-now":
                wake_now(db, name, f.get("group") or None)
                location = "/account?" + urlencode({"name": name, "notice": "woken"}) + "#records"
            elif path == "/redeem-now":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认兑换重置卡 / 使用限额重置")
                redeem_now(db, name, f.get("card_id") or None)
                location = "/account?" + urlencode({"name": name, "notice": "redeemed"}) + "#cards"
            elif path == "/check":
                acct = queue_manual_check(db, name)
                before_sid = acct.get("last_snapshot")
                check_ts = now()
                checked = False
                check_failed = False
                if hasattr(db, "commit"):
                    db.commit()
                    try:
                        runner_row = one(db, "SELECT last_seen FROM runners WHERE name=%s", (acct.get("runner") or RUNNER,))
                    except Exception:
                        runner_row = None
                    runner_online = bool(runner_row and (check_ts - int(runner_row.get("last_seen") or 0) < 180))
                    if runner_online:
                        deadline = time.monotonic() + 3.0
                        while time.monotonic() < deadline:
                            time.sleep(0.2)
                            fresh = one(db, "SELECT last_snapshot, check_only FROM accounts WHERE name=%s", (name,))
                            if not fresh:
                                break
                            if fresh.get("last_snapshot") != before_sid:
                                checked = True
                                break
                            if fresh.get("check_only") is False:
                                check_failed = True
                                break
                back = f.get("back")
                base_loc = sanitize_next_path(back) if back else location
                notice_val = "checked" if checked else ("check_failed" if check_failed else "checking")
                location = _append_query_param(base_loc, "notice", notice_val)
            elif path == "/run-schedule":
                with db_lock(db, name, wait=True), db.transaction():
                    acct = one(db, "SELECT trashed_at, enabled, status FROM accounts WHERE name=%s FOR UPDATE", (name,))
                    if not acct:
                        raise ValueError("找不到该账号")
                    if acct.get("trashed_at") is not None:
                        raise ValueError("回收站中的账号无法执行调度，请先恢复")
                    if not acct.get("enabled"):
                        raise ValueError("账号已暂停，请先启用后再执行完整调度")
                    if acct.get("status") in ("needs_login", "identity_mismatch"):
                        raise ValueError("账号需要先重新授权或解决身份冲突后才能执行调度")
                    db.execute("UPDATE accounts SET check_only=FALSE, status=CASE WHEN status='unavailable' THEN 'retry' ELSE status END, due_at=0 WHERE name=%s", (name,))
                    notify_wakeup(db)
                location = "/account?" + urlencode({"name": name, "notice": "scheduled"})
            elif path == "/stop-tasks":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认停止任务")
                devices.cancel(name)
                stop_account_tasks(db, name, pause=True)
                back = f.get("back")
                base_loc = sanitize_next_path(back) if back else (location + "#maint")
                location = _append_query_param(base_loc, "notice", "stopped")
            elif path == "/trash-account":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认移入回收站")
                devices.cancel(name)
                trash_account(db, name, reason=f.get("reason", ""))
                location = sanitize_next_path(f.get("back") or "/trash?trashed=1")
            elif path == "/restore-account":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认恢复账号")
                restore_account(db, name, enable=f.get("enable") == "1")
                location = sanitize_next_path(f.get("back") or "/trash?restored=1")
            elif path == "/rebind":
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认重置绑定")
                with db_lock(db, name, wait=True):
                    _check_target(one(db, "SELECT * FROM accounts WHERE name=%s", (name,)), f.get("expected"))
                    new_name = rebind_account(db, name) or name
                location = "/account?" + urlencode({"name": new_name, "notice": "rebound"}) + "#login"
            elif path == "/remove-account":
                if not is_confirmed(f):
                    raise ValueError("请先勾选确认移除")
                devices.cancel(name)
                exp_ts = (f.get("expected_trashed_at") or "").strip() or None
                if exp_ts is not None:
                    remove_account(db, name, expected_trashed_at=exp_ts)
                else:
                    remove_account(db, name)
                location = sanitize_next_path(f.get("back") or "/")
            elif path == "/quick":
                _quick(db, name, f)
                location = sanitize_next_path(f.get("back") or location)
            elif path == "/policy":
                a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
                if not a:
                    raise ValueError("找不到该账号")
                indices = [k[5:] for k in f if k.startswith("group") and k[5:].isdigit()]
                mode = f.get("binding_mode")
                extra = f.get("extra_group", "").strip()
                extra_model = f.get("extra_model", "").strip()
                extra_effort = f.get("extra_effort", "").strip()
                if extra_model and not extra:
                    raise ValueError("请为新增模型填写对应的额度组")
                snap = _snapshot_data(db, a) if (extra or (not indices and mode == "custom")) else {}
                extra_binding = _parse_model_binding(a["provider"], snap, extra_model, extra_effort) if extra else ""
                kwargs = {}
                if indices:
                    # Full / popover form: one row per pool with use/model/mode fields.
                    targets = {f["group" + i]: f.get("model" + i, "").strip() for i in indices if "use" + i in f}
                    if extra:
                        targets[extra] = extra_binding
                    snap_groups = _snapshot_groups(db, a) if not snap else (snap.get("groups") or {})
                    default_groups = set(target_groups(a["provider"], None, snap_groups)) if snap_groups else {f["group" + i] for i in indices}
                    matches_default = not extra and all(
                        (f["group" + i] in default_groups) == ("use" + i in f) and not f.get("model" + i, "").strip()
                        for i in indices
                    )
                    modes = dict(a.get("window_modes") or {})
                    modes.update({f["group" + i]: f["mode" + i] for i in indices if f.get("mode" + i) in REFRESH_MODES})
                    kwargs.update(targets=targets, window_modes=modes, defaults=mode == "all" or (mode == "auto" and matches_default))
                elif mode in ("auto", "all") and a.get("targets") is not None and not extra:
                    kwargs.update(defaults=True)
                elif mode == "custom" or extra:
                    groups = snap.get("groups") or {}
                    targets = dict(target_groups(a["provider"], a.get("targets"), groups))
                    if extra:
                        targets[extra] = extra_binding
                    kwargs.update(targets=targets)
                if any(k in f for k in ("enabled", "wake", "redeem", "smart_redeem", "previous_smart", "flags")):
                    want_smart = "smart_redeem" in f
                    kwargs.update(
                        enabled="enabled" in f, wake="wake" in f,
                        redeem="redeem" in f or (want_smart and f.get("previous_smart") == "off"), smart_redeem=want_smart,
                        legacy_smart_toggle=want_smart and "previous_smart" not in f,
                    )
                for key, field_name in (("poll", "poll"), ("min_poll", "min_poll"), ("lead", "lead")):
                    if str(f.get(field_name, "")).strip():
                        kwargs[key] = int(f[field_name])
                if str(f.get("accel_ratio", "")).strip():
                    kwargs["accel_ratio"] = f["accel_ratio"]
                if "label" in f:
                    kwargs["label"] = f.get("label", "")
                policy(db, name, **kwargs)
                back = f.get("back")
                if back:
                    location = sanitize_next_path(back)
                else:
                    location = "/account?" + urlencode({"name": name, "notice": "policy_saved"}) + "#policy"
            else:
                return self._reply_error_page(404, "操作地址不存在", "未找到对应的控制台操作接口。", is_post=True, form_data=f)
            return self.reply(HTTPStatus.SEE_OTHER, Location=location)

        def _bulk(self, db, f, values):
            names = list(dict.fromkeys(n for n in (values.get("sel") or []) if n))
            if len(names) > 200:
                raise ValueError("请每次最多选择 200 个账号")
            action = f.get("action", "")
            back = sanitize_next_path(f.get("back") or "/accounts")
            if not names:
                raise ValueError("请先勾选至少一个账号")
            if action not in ("check", "pause", "resume", "wake_on", "wake_off", "stop_tasks", "trash"):
                raise ValueError("未知的批量操作")
            if action in ("stop_tasks", "trash"):
                if not is_confirmed(f):
                    raise ValueError("请先在弹窗中确认批量操作")
                with db.transaction():
                    # Take the same advisory locks as stop/trash before any row lock or side effect.
                    for name in sorted(names):
                        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 41))", (name,))
                    for name in names:
                        row = one(db, "SELECT * FROM accounts WHERE name=%s FOR UPDATE", (name,))
                        _check_target(row, f.get("expected_" + name))
                    for name in names:
                        devices.cancel(name)
                        if action == "stop_tasks":
                            stop_account_tasks(db, name, pause=True)
                        else:
                            trash_account(db, name)
                    notify_wakeup(db)
                return self.reply(HTTPStatus.SEE_OTHER, Location="/trash?trashed=1" if action == "trash" else back)
            queued_checks = 0
            for name in names:
                if action == "check":
                    try:
                        queue_manual_check(db, name)
                        queued_checks += 1
                    except ValueError:
                        continue
                elif action in ("pause", "resume"):
                    policy(db, name, enabled=action == "resume")
                elif action in ("wake_on", "wake_off"):
                    policy(db, name, wake=action == "wake_on")
            if action == "check" and not queued_checks:
                raise ValueError("所选账号均无法执行立即检查（已移入回收站或不存在）")
            notify_wakeup(db)
            if action == "check":
                return self.reply(HTTPStatus.SEE_OTHER, Location=_append_query_param(back, "notice", "checking"))
            return self.reply(HTTPStatus.SEE_OTHER, Location=back)

    def _audit_import(principal, client_ip, summary):
        with connect() as db:
            record_auth_audit(db, principal.subject, "credential_import", client_ip, summary)

    if inherited_fd is not None:
        cls = _InheritedHTTPServer6 if ":" in bind else _InheritedHTTPServer
        server = cls((bind, port), Handler, inherited_fd)
    else:
        cls = _BoundedHTTPServer6 if ":" in bind else _BoundedHTTPServer
        server = cls((bind, port), Handler)
    server.tls_context = ssl_ctx
    server.has_active_work = busy
    server.auth_backend = auth
    server._probe_runner = probe_runner
    original_close = server.server_close

    def close():
        devices.close()
        if owns_probe_runner:
            probe_runner.shutdown(wait=False)
        original_close()

    server.server_close = close
    return server, devices


class _RejectAllBackend:
    mode = "disabled"
    mode_badge = ""
    listener = "disabled"
    captcha_mode = "off"

    def allowed_request(self, headers):
        return False

    def keep_alive(self):
        return False

    def is_https(self, headers, is_tls=False, peer=None):
        return False

    def client_ip(self, peer, headers):
        return peer

    def connection_info(self, headers, is_tls=False, peer=None):
        return {}


def build_console_servers(port, bind="127.0.0.1", *, inherited_fd=None, public_fd=None, on_activity=None,
                          mode=None, public_config=None):
    """Main (SSH or legacy full) listener plus the optional public listener, sharing state."""
    slot_lock = threading.RLock()
    devices = DeviceLogins(slot_lock=slot_lock)
    imports = ImportJobs(slot_lock=slot_lock)
    probe_runner = console_probes.ProbeRunner()
    if public_config is not None:
        cfg = public_config
    else:
        try:
            cfg = public_listener_config()
        except ValueError as exc:
            import logging
            logging.error("Public console disabled: %s", redact_secrets(str(exc)))
            cfg = PublicListenerConfig()
    selected = (mode or os.environ.get("QR_AUTH_MODE") or "ssh").strip().lower()
    main_tls = (cfg.tls_cert, cfg.tls_key) if (selected == "full" and not cfg.enabled and cfg.tls) else ("", "")
    listeners = []
    servers = []
    if port > 0 or inherited_fd is not None:
        listeners.append({"name": "ssh" if selected in ("ssh", "hybrid") else "main", "bind": bind, "port": port,
                          "tls": bool(main_tls[0]), "mode": "ssh" if selected in ("ssh", "hybrid") else "full"})
    public_ok = cfg.enabled and not cfg.blocking()
    if public_ok:
        listeners.append({"name": "public", "bind": cfg.bind, "port": cfg.port, "tls": cfg.tls, "mode": "full",
                          "proxy": cfg.trust_proxy and not cfg.tls, "origins": list(cfg.origins)})
    if port > 0 or inherited_fd is not None:
        main_server, _ = build_http_server(
            port, bind, inherited_fd=inherited_fd, on_activity=on_activity,
            auth_backend=build_auth_backend(port, mode=selected), tls_cert=main_tls[0], tls_key=main_tls[1],
            devices=devices, imports=imports, probe_runner=probe_runner, listeners=listeners,
        )
        servers.append(main_server)
    if public_ok and (public_fd is not None or inherited_fd is None):
        public_server, _ = build_http_server(
            cfg.port, cfg.bind, inherited_fd=public_fd, on_activity=on_activity,
            auth_backend=build_public_backend(cfg), tls_cert=cfg.tls_cert, tls_key=cfg.tls_key,
            devices=devices, imports=imports, probe_runner=probe_runner, listeners=listeners,
        )
        servers.append(public_server)
    elif public_fd is not None:
        # The sentinel handed over a socket we refuse to serve: answer 403 instead of leaving it pending.
        reject_server, _ = build_http_server(
            0, cfg.bind, inherited_fd=public_fd, on_activity=on_activity, auth_backend=_RejectAllBackend(),
            devices=devices, imports=imports, listeners=listeners,
        )
        servers.append(reject_server)
    return servers, devices


def serve(port, bind="127.0.0.1", *, child_mode=False):
    if not child_mode and "QR_HTTP_FD" not in os.environ:
        if serve_console_sentinel(port, bind):
            return
    raw_fd = os.environ.pop("QR_HTTP_FD", None)
    raw_public = os.environ.pop("QR_PUBLIC_HTTP_FD", None)
    inherited_fd = int(raw_fd) if raw_fd is not None else None
    public_fd = int(raw_public) if raw_public is not None else None
    last_active = [time.monotonic()]

    def touch():
        last_active[0] = time.monotonic()

    try:
        with connect() as _db:
            auth_module.require_console_key_verified(_db, blocking=True, context="console")
            console_probes.ProbeRunner.reap_stale_jobs(_db)
    except auth_module.ConsoleKeyRotationPending:
        raise
    except Exception:
        pass
    servers, devices = build_console_servers(port, bind, inherited_fd=inherited_fd, public_fd=public_fd, on_activity=touch)
    trim_memory()
    threads = []
    for srv in servers:
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
        thread.start()
        threads.append(thread)
    try:
        while True:
            time.sleep(1.0)
            idle = time.monotonic() - last_active[0] >= 15.0
            if child_mode and idle and not any(s.has_active_work() for s in servers):
                break
    except KeyboardInterrupt:
        pass
    finally:
        seen_runners = set()
        for srv in servers:
            srv.shutdown()
            srv.server_close()
            runner_obj = getattr(srv, "_probe_runner", None)
            if runner_obj is not None and id(runner_obj) not in seen_runners:
                seen_runners.add(id(runner_obj))
                runner_obj.shutdown(wait=False)
        for thread in threads:
            thread.join(timeout=3)
