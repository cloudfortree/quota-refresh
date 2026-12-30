"""Shared presentation layer for the console: design tokens, page shell, components and formatters.

The console ships with a strict `default-src 'none'` CSP, so everything here is plain HTML + CSS:
interactions use links, forms, `<details>` and `<meta http-equiv="refresh">`; icons are inline SVG.
"""
import contextvars
import hashlib
import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from html import escape
from urllib.parse import urlencode
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import __version__ as APP_VERSION
from .profiles import normalize_plan_badge, provider_title, workspace_display_name
from .quota import ANCHOR_JITTER_SECONDS, is_floating_unstarted

ZONE = ZoneInfo(os.environ.get("QR_TZ", "UTC"))
PAGE = 25

LABELS = {
    "awaiting_login": "待授权", "needs_login": "需要重新登录", "ready": "已连接", "retry": "等待重试",
    "identity_mismatch": "身份或工作区有变化", "pending": "待执行", "dispatching": "已提交，等待核对",
    "observe": "复查中", "verify": "核对额度中", "done": "已结束", "closed": "已关闭", "expired": "已过期",
    "available": "可用", "redeemed": "已兑换",
    "wake": "唤醒", "redeem": "兑换", "sent": "发送成功", "failed": "发送失败",
    "invalid_model": "模型不可用或名称有误", "waiting_model": "等待可用模型", "uncertain": "结果待确认",
    "profile_replaced": "登录已替换", "observed_redeemed": "服务端已兑换", "target_removed": "额度组已取消",
    "disabled": "已停用", "ok": "执行成功", "claimed": "已领取", "running": "执行中",
    "skipped_busy": "忙碌跳过", "timeout": "执行超时", "advanced": "已推进", "started": "已开始",
    "unchanged": "时间相同", "unknown": "未知", "changed": "时间有变", "nothingToReset": "暂无可重置用量",
    "reset": "已兑换", "alreadyRedeemed": "已确认先前兑换", "noCredit": "没有可用卡片",
    "floating": "满额浮动计时", "unstarted_retry": "仍待确认激活", "retry_closed": "补发已结束",
    "other_replica": "与本次唤醒的计时不符", "unstarted_limit": "已达本轮唤醒上限", "limited_rollout": "部分账号提前刷新",
    "confirmation_timeout": "抽检到期 · 待核验样本不足",
    "confirmed_global_reset": "已确认跨账号重置",
    "workspace_reset_confirmed": "同工作区已确认，全球范围待证实",
    "workspace_reset": "同工作区提前重置",
    "unconfirmed_scope": "多账号提前重置 · 范围未证实",
    "isolated_single_account": "局部事件 · 已收敛停止",
    "card_reset_excluded": "重置卡兑换 · 已排除",
    "plan_change_excluded": "套餐变更 · 已排除",
    "unverified_reset_excluded": "范围待确认 · 仅续订本账号",
    "single_account_early_reset": "单活跃账号提前刷新",
    "confirming": "官方证据核验中",
    "catching_up": "分批重置低耗追踪中",
    "weekly_exhausted_past_expiry": "智能提前兑换 · 周额度耗尽且晚于卡到期",
    "short_exhausted_past_expiry": "智能提前兑换 · 5h耗尽且晚于卡到期",
    "dual_pool_locked_past_expiry": "智能提前兑换 · 5h封锁跨周刷新",
    "natural_reset_noop_deadzone": "智能提前兑换 · 避开自然刷新临近段",
    "micro_tail_below_cycle_cost": "智能提前兑换 · 剩余时间较短",
    "multi_card_collision_guard": "智能提前兑换 · 多卡错峰调度",
    "cancelled": "已取消", "queued": "排队中", "success": "成功", "waiting": "等待授权", "verifying": "校验中",
    "starting": "生成中", "busy": "忙碌",
    "already_used": "已使用过", "not_limited": "尚未触及限额", "cooldown": "冷却中", "ineligible": "不符合条件",
    "unavailable": "暂不可用", "paused": "已暂停", "used": "已用完",
    "limit_outlasts_grant": "限额刷新晚于重置卡到期 · 立即使用",
    "expiry_fallback": "临期自动使用",
    "weekly_block_long": "智能使用 · 周额度长时间封锁",
    "session_block_long": "智能使用 · 5h 长时间封锁",
    "manual": "手动使用",
    "needs_limit": "需触及对应限额后才能使用",
    "blocked_five_hour": "5h 限额触及中，此卡不覆盖", "blocked_seven_day": "周限额触及中，此卡不覆盖",
    "blocked_opus": "Opus 周限额触及中", "blocked_sonnet": "Sonnet 周限额触及中", "blocked_other": "受其他限额阻塞",
    "cannot_clear": "不能重置当前触及的限额",
    "account_trashed": "已移入回收站", "account_unavailable": "账号不可用 · 自动停止",
    "stopped_by_operator": "手动停止任务", "auth_required": "待重新登录 · 已停排队",
    "circuit_breaker": "连续失败自动熔断",
    "mode_filtered": "刷新节奏过滤",
}

SNAPSHOT_REASONS = {
    "poll": "定时采集", "manual_check": "手动检查", "manual_wake_check": "手动唤醒前核对", "after_wake": "唤醒后复查", "after_redeem": "兑换后复查",
    "manual_redeem_check": "手动兑换前核对", "manual_probe": "手动测智前采集", "after_probe": "测智后复查",
    "login": "登录核验", "probe": "跨账号提前重置核验",
}

AUDIT_EVENTS = {
    "login_ok": "登录成功", "login_failed": "登录失败", "login_throttled": "登录被限流",
    "login_blocked_no_totp": "公网登录被拒（未绑定 TOTP）", "totp_decrypt_failed": "TOTP 密钥解密失败",
    "admin_created": "创建管理员", "admin_deleted": "删除管理员", "password_changed": "修改密码",
    "totp_rotated": "启用 / 重置 TOTP", "totp_disabled": "关闭 TOTP",
    "console_key_rotated": "轮换主密钥", "console_key_rotate_rolled_back": "主密钥轮换回滚",
    "bootstrap_token_issued": "签发初始化令牌",
    "user_disabled": "停用管理员", "user_updated": "更新管理员", "session_revoked": "踢下线", "bulk_sessions_revoked": "批量吊销会话",
    "ssh_sessions_revoked": "吊销 SSH 会话", "console_action": "控制台操作", "credential_import": "批量导入凭据",
    "settings_changed": "修改设置", "logout": "退出登录", "console_error": "控制台内部异常",
}

PROVIDER_COLORS = {"codex": "codex", "antigravity": "agy", "claude": "claude"}
LIMIT_TITLES = {
    "five_hour": "5h 会话", "seven_day": "周额度", "seven_day_opus": "Opus 周额度", "seven_day_sonnet": "Sonnet 周额度",
    "seven_day_overage_included": "周额度（含超额）", "seven_day_oauth_apps": "OAuth 应用周额度", "seven_day_cowork": "Cowork 周额度",
}

_CTX = contextvars.ContextVar("qr_view_ctx", default=None)


@dataclass
class ViewContext:
    principal: object = None
    auth: object = None
    conn: dict = field(default_factory=dict)
    settings: dict = field(default_factory=dict)
    zone: object = None
    path: str = "/"
    public: object = None
    listeners: list = field(default_factory=list)


def set_context(ctx):
    return _CTX.set(ctx)


def reset_context(token):
    try:
        _CTX.reset(token)
    except (ValueError, LookupError):
        pass


def ctx():
    current = _CTX.get()
    return current if current is not None else ViewContext()


def setting(key, default=None):
    return (ctx().settings or {}).get(key, default)


def zone():
    current = ctx()
    if current.zone is not None:
        return current.zone
    tz_name = (current.settings or {}).get("timezone")
    if tz_name:
        try:
            current.zone = ZoneInfo(tz_name)
            return current.zone
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return ZONE


def can(scope):
    principal = ctx().principal
    return principal is None or principal.can(scope)


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------


def e(value):
    return escape(str(value if value is not None else "—"), quote=True)


def label(value):
    return e(LABELS.get(value, value))


def fmt(stamp):
    return datetime.fromtimestamp(stamp, zone()).strftime("%m-%d %H:%M:%S") if stamp else "—"


def fmt_short(stamp):
    return datetime.fromtimestamp(stamp, zone()).strftime("%m-%d %H:%M") if stamp else "—"


def fmt_full(stamp):
    return datetime.fromtimestamp(stamp, zone()).strftime("%Y-%m-%d %H:%M:%S") if stamp else "—"


def fmt_rel(stamp, ref_ts=None):
    if not stamp:
        return ""
    ref = int(time.time()) if ref_ts is None else int(ref_ts)
    diff = int(stamp) - ref
    if diff <= 0:
        return "即将刷新"
    if diff < 60:
        return f"{diff}秒后"
    if diff < 3600:
        return f"{diff // 60}分{diff % 60:02d}秒后"
    if diff < 86400:
        return f"{diff // 3600}小时{(diff % 3600) // 60}分后"
    return f"{diff // 86400}天{(diff % 86400) // 3600}小时后"


def fmt_ago(stamp, ref_ts=None):
    if not stamp:
        return "从未"
    ref = int(time.time()) if ref_ts is None else int(ref_ts)
    diff = ref - int(stamp)
    if diff < 0:
        return fmt_rel(stamp, ref)
    if diff < 60:
        return "刚刚"
    if diff < 3600:
        return f"{diff // 60} 分钟前"
    if diff < 86400:
        return f"{diff // 3600} 小时前"
    return f"{diff // 86400} 天前"


def fmt_duration(seconds):
    seconds = int(seconds or 0)
    if seconds <= 0:
        return "0 秒"
    if seconds % 86400 == 0 and seconds >= 86400:
        return f"{seconds // 86400} 天"
    if seconds % 3600 == 0 and seconds >= 3600:
        return f"{seconds // 3600} 小时"
    if seconds % 60 == 0 and seconds >= 60:
        return f"{seconds // 60} 分钟"
    if seconds < 60:
        return f"{seconds} 秒"
    return f"{seconds // 60} 分 {seconds % 60} 秒"


def humanize_window_label(raw):
    text = str(raw or "").strip()
    lowered = text.casefold()
    if lowered in ("weekly", "week"):
        return "周额度"
    if lowered in ("daily", "day"):
        return "日额度"
    match = re.fullmatch(r"(\d+)\s*min", text)
    if not match:
        return text
    minutes = int(match.group(1))
    if minutes == 10080:
        return "周额度"
    if minutes == 1440:
        return "日额度"
    if minutes % 60 == 0:
        return f"{minutes // 60}h"
    return f"{minutes}min"


def fmt_reset_html(stamp, *, disabled=False, ref_ts=None, window=None, renewing=True, compact=False,
                   provider=None, observed_at=None, anchor=None):
    if disabled:
        return '<span class="badge badge-muted">已停用</span>'
    is_unstarted = window is not None and unstarted_full(
        window, provider=provider, observed_at=observed_at, anchor=anchor,
    )
    if not stamp or is_unstarted:
        if window is not None and not is_unstarted:
            return '<span class="badge badge-muted">刷新时间未知</span>'
        if not renewing:
            return '<span class="badge badge-muted">未开始计时</span>'
        return '<span class="badge badge-amber">待激活计时</span>'
    rel = fmt_rel(stamp, ref_ts)
    style = setting("reset_format", "both")
    if style == "relative":
        return f'<span title="{e(fmt_full(stamp))}">{e(rel)}</span>'
    if compact:
        ref = ref_ts if ref_ts is not None else int(time.time())
        dt = datetime.fromtimestamp(stamp, zone())
        same_day = dt.date() == datetime.fromtimestamp(ref, zone()).date()
        abs_txt = dt.strftime("%H:%M") if same_day else dt.strftime("%m-%d %H:%M")
        if style == "absolute":
            return f'<span title="{e(fmt_full(stamp))} · {e(rel)}">{e(abs_txt)}</span>'
        return f'<span title="{e(fmt_full(stamp))}">{e(abs_txt)}</span> <small class="muted">· {e(rel)}</small>'
    if style == "absolute":
        return f'<span title="{e(rel)}">{e(fmt(stamp))}</span>'
    return f'<span>{e(fmt(stamp))}</span> <small class="muted">（{e(rel)}）</small>'


def remaining_value(w):
    value = w.get("remaining")
    return value if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None


def unstarted_full(w, *, provider=None, observed_at=None, anchor=None):
    remaining = remaining_value(w)
    if w.get("disabled") or w.get("unit") != "fraction" or remaining is None or remaining < 1:
        return False
    if not w.get("reset"):
        return True
    if not (provider and observed_at is not None and is_floating_unstarted(provider, w, observed_at)):
        return False
    # Respect wake-confirmed anchors within ANCHOR_JITTER_SECONDS so +-6s provider jitter
    # after a locked wake is not mislabeled as unstarted/pending activation.
    if isinstance(anchor, dict) and anchor.get("source") == "wake":
        anc_rst = int(anchor.get("reset") or 0)
        cur_rst = w.get("reset")
        if observed_at < anc_rst and type(cur_rst) is int and abs(cur_rst - anc_rst) <= ANCHOR_JITTER_SECONDS:
            return False
    return True


# ---------------------------------------------------------------------------
# Icons (inline SVG, CSP friendly)
# ---------------------------------------------------------------------------

_ICON_PATHS = {
    "home": '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V21h14V9.5"/><path d="M10 21v-6h4v6"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.3-5.5 6.5-5.5s5.9 1.9 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8"/><path d="M18 14.8c2 .7 3.2 2.4 3.5 5.2"/>',
    "key": '<circle cx="7.5" cy="15.5" r="4"/><path d="m10.5 12.5 9-9"/><path d="m16 7 3 3"/><path d="m14 9 2 2"/>',
    "activity": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/>',
    "shield": '<path d="M12 3 4 6v6c0 5 3.4 8.3 8 9 4.6-.7 8-4 8-9V6l-8-3Z"/><path d="m9 12 2 2 4-4"/>',
    "refresh": '<path d="M20 11a8 8 0 0 0-14.6-4.5L4 8"/><path d="M4 3v5h5"/><path d="M4 13a8 8 0 0 0 14.6 4.5L20 16"/><path d="M20 21v-5h-5"/>',
    "zap": '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z"/>',
    "card": '<rect x="2.5" y="5" width="19" height="14" rx="2"/><path d="M2.5 10h19"/><path d="M6.5 15h4"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/>',
    "terminal": '<rect x="2.5" y="4" width="19" height="16" rx="2"/><path d="m7 9 3 3-3 3"/><path d="M13 15h4"/>',
    "upload": '<path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>',
    "check": '<path d="m5 12.5 4.5 4.5L19 7"/>',
    "x": '<path d="M6 6l12 12"/><path d="M18 6 6 18"/>',
    "alert": '<path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4"/><path d="M12 17.5v.01"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    "logout": '<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 17l5-5-5-5"/><path d="M15 12H4"/>',
    "plus": '<path d="M12 5v14"/><path d="M5 12h14"/>',
    "list": '<path d="M8 6h13"/><path d="M8 12h13"/><path d="M8 18h13"/><path d="M3 6h.01"/><path d="M3 12h.01"/><path d="M3 18h.01"/>',
    "grid": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    "table": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18"/><path d="M9 4v16"/>',
    "server": '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01"/><path d="M7 16.5h.01"/>',
    "lock": '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    "file": '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z"/><path d="M14 3v6h6"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v6"/><path d="M12 7.5v.01"/>',
    "pause": '<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>',
    "play": '<path d="M7 4.5v15l12-7.5-12-7.5Z"/>',
    "trash": '<path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/>',
    "undo": '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
    "stop": '<circle cx="12" cy="12" r="9"/><rect x="9" y="9" width="6" height="6" rx="1"/>',
    "layers": '<path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 13 9 5 9-5"/>',
    "monitor": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/><path d="M12 16v4"/>',
    "sliders": '<path d="M4 21v-7"/><path d="M4 10V3"/><path d="M12 21v-9"/><path d="M12 8V3"/><path d="M20 21v-5"/><path d="M20 12V3"/><path d="M2 14h4"/><path d="M10 8h4"/><path d="M18 16h4"/>',
    "copy": '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    "building": '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h.01"/><path d="M15 7h.01"/><path d="M9 11h.01"/><path d="M15 11h.01"/><path d="M9 15h.01"/><path d="M15 15h.01"/><path d="M10 21v-3h4v3"/>',
    "flask": '<path d="M9 3h6"/><path d="M10 3v5.6L5.1 17.5A2 2 0 0 0 6.8 20.5h10.4a2 2 0 0 0 1.7-3L14 8.6V3"/><path d="M8.5 14h7"/>',
    "compare": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M12 4v16"/><path d="m8.5 9.5-2.5 2.5 2.5 2.5"/><path d="m15.5 9.5 2.5 2.5-2.5 2.5"/>',
    "bell": '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
}

COPY_SCRIPT = (
    'document.addEventListener("click",function(ev){'
    'var b=ev.target&&ev.target.closest?ev.target.closest("[data-copy]"):null;'
    'if(!b)return;var t=b.getAttribute("data-copy")||"";if(!t)return;'
    'var done=function(){'
    'var lbl=b.querySelector(".copy-lbl");'
    'if(!b.hasAttribute("data-copy-orig"))b.setAttribute("data-copy-orig",lbl?lbl.textContent:b.textContent);'
    'b.classList.add("copied");'
    'if(lbl){lbl.textContent="已复制";}else{b.setAttribute("data-tip","已复制到剪贴板");}'
    'clearTimeout(b._qrt);'
    'b._qrt=setTimeout(function(){'
    'b.classList.remove("copied");'
    'var orig=b.getAttribute("data-copy-orig")||"";'
    'if(lbl&&orig)lbl.textContent=orig;'
    '},1800);};'
    'var fb=function(){'
    'var ta=document.createElement("textarea");ta.value=t;ta.setAttribute("readonly","");'
    'ta.style.cssText="position:fixed;opacity:0;pointer-events:none;left:-9999px";'
    'document.body.appendChild(ta);ta.select();'
    'try{if(document.execCommand("copy"))done();}finally{ta.remove();}'
    '};'
    'if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(done,fb);}else{fb();}'
    '});\n'
)


def icon(name, cls=""):
    body = _ICON_PATHS.get(name, _ICON_PATHS["info"])
    extra = f" {cls}" if cls else ""
    return (f'<svg class="ico{extra}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{body}</svg>')


# ---------------------------------------------------------------------------
# Design tokens + component styles
# ---------------------------------------------------------------------------

_LIGHT = """
  --bg:#f3f6f8;--bg-grad:linear-gradient(180deg,#eef3f6 0,#f5f7f9 260px);--panel:#ffffff;--panel-alt:#f7fafb;--panel-sunk:#eef3f5;
  --line:#dde5ea;--line-soft:#e9eff2;--field-line:#82929c;--ink:#14232b;--ink-2:#334650;--muted:#5b6c75;--faint:#63747d;
  --brand:#0f6e74;--brand-strong:#0a4f55;--brand-soft:#e2f3f2;--on-brand:#ffffff;--accent:#127a80;--focus:#0f6e74;
  --ok:#137a4f;--ok-bg:#e3f5ec;--warn:#9a5a05;--warn-bg:#fdf2dc;--crit:#b42c2c;--crit-bg:#fdeaea;--on-crit:#ffffff;
  --info:#1d5fcc;--info-bg:#e7efff;--purple:#6537e0;--purple-bg:#efeafd;--neutral-bg:#eaeff2;--neutral:#4d5f68;
  --codex:#08735a;--codex-bg:#e1f4ee;--agy:#215cc9;--agy-bg:#e5eeff;--claude:#a44c2c;--claude-bg:#fbebe4;
  --topbar:#0d2f35;--topbar-ink:#e6f3f3;--topbar-muted:#9fc2c4;--shadow:0 1px 2px rgba(16,40,48,.06),0 4px 14px rgba(16,40,48,.05);
  --code-bg:#11272c;--code-ink:#dff1ef;--track:#c5d2da;
"""
_DARK = """
  --bg:#0d1417;--bg-grad:linear-gradient(180deg,#0f1a1e 0,#0d1417 260px);--panel:#141e22;--panel-alt:#18242a;--panel-sunk:#10191c;
  --line:#26343a;--line-soft:#1f2c31;--field-line:#5e7682;--ink:#e3ecef;--ink-2:#c3d0d5;--muted:#99abb2;--faint:#8fa3ab;
  --brand:#3cc2c4;--brand-strong:#7fdcdc;--brand-soft:#123236;--on-brand:#061c20;--accent:#3cbcc0;--focus:#52d1d4;
  --ok:#43c88b;--ok-bg:#13301f;--warn:#e9a540;--warn-bg:#33260f;--crit:#f07474;--crit-bg:#3a1717;--on-crit:#2b0808;
  --info:#7aa7ff;--info-bg:#16264a;--purple:#ad92ff;--purple-bg:#271c47;--neutral-bg:#1f2b30;--neutral:#a9b8be;
  --codex:#3fd0a6;--codex-bg:#0f2f27;--agy:#7aa7ff;--agy-bg:#142545;--claude:#f0997a;--claude-bg:#3a2118;
  --topbar:#081114;--topbar-ink:#e3f0f0;--topbar-muted:#86a6a8;--shadow:0 1px 2px rgba(0,0,0,.35),0 6px 18px rgba(0,0,0,.25);
  --code-bg:#081114;--code-ink:#d9eeec;--track:#24333a;
"""

STYLE = (
    ":root{" + _LIGHT + "color-scheme:light;}"
    "[data-theme=dark]{" + _DARK + "color-scheme:dark;}"
    "@media (prefers-color-scheme:dark){[data-theme=auto]{" + _DARK + "color-scheme:dark;}}"
    """
*{box-sizing:border-box}
html{font:14.5px/1.55 'Segoe UI Variable','Segoe UI','PingFang SC','Microsoft YaHei',system-ui,-apple-system,sans-serif;color:var(--ink);background:var(--bg)}
body{margin:0;background:var(--bg-grad);min-height:100vh;display:flex;flex-direction:column}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible,.btn:focus-visible,summary:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.skip-link{position:absolute;left:12px;top:-52px;z-index:100;background:var(--brand);color:var(--on-brand);padding:8px 14px;border-radius:9px;font-weight:700;font-size:.86rem;box-shadow:var(--shadow);transition:top .12s}
.skip-link:focus,.skip-link:focus-visible{top:10px;outline:2px solid var(--focus);outline-offset:2px;text-decoration:none}
code,pre,.mono{font-family:'Cascadia Mono','JetBrains Mono',Consolas,ui-monospace,monospace;font-size:.86em;overflow-wrap:anywhere}
code{background:var(--panel-sunk);border:1px solid var(--line-soft);padding:0 5px;border-radius:5px}
small,.small{font-size:.82rem}.muted{color:var(--muted)}.faint{color:var(--faint)}
.ico{width:16px;height:16px;flex:none;vertical-align:-3px}
h1{font-size:1.5rem;line-height:1.25;margin:0;letter-spacing:-.01em}
h2{font-size:1.04rem;margin:0;color:var(--ink)}
h3{font-size:.93rem;margin:14px 0 8px;color:var(--ink-2)}
p{margin:6px 0 10px}
/* top bar */
.topbar{background:var(--topbar);color:var(--topbar-ink);position:sticky;top:0;z-index:20;border-bottom:1px solid rgba(255,255,255,.06)}
.topbar-inner{max-width:1480px;margin:auto;padding:0 20px;display:flex;align-items:center;gap:18px;min-height:56px}
.brand{color:#fff;font-weight:700;font-size:1.02rem;display:inline-flex;align-items:center;gap:9px;white-space:nowrap}
.brand:hover{text-decoration:none}
.logo,.auth-logo{display:inline-grid;place-items:center;width:30px;height:30px;border-radius:9px;background:linear-gradient(135deg,#25b7b4,#0f6e74);color:#fff;font-size:.78rem;font-weight:800;letter-spacing:.02em}
.mainnav{display:flex;gap:2px;flex:1;overflow-x:auto;scrollbar-width:none;scroll-padding-inline:18px;background:linear-gradient(90deg,var(--topbar) 30%,transparent) left center/28px 100% no-repeat local,linear-gradient(270deg,var(--topbar) 30%,transparent) right center/28px 100% no-repeat local,radial-gradient(farthest-side at 0 50%,rgba(255,255,255,.26),transparent) left center/14px 100% no-repeat scroll,radial-gradient(farthest-side at 100% 50%,rgba(255,255,255,.26),transparent) right center/14px 100% no-repeat scroll}
.mainnav::-webkit-scrollbar{display:none}
.navlink{display:inline-flex;align-items:center;gap:7px;color:var(--topbar-muted);padding:8px 12px;border-radius:9px;font-weight:600;font-size:.88rem;white-space:nowrap}
.navlink:hover{color:#fff;background:rgba(255,255,255,.07);text-decoration:none}
.navlink.active{color:#fff;background:rgba(255,255,255,.13)}
.top-right{display:flex;align-items:center;gap:8px;white-space:nowrap}
.conn-chip,.user-chip{display:inline-flex;align-items:center;gap:6px;font-size:.78rem;padding:4px 10px;border-radius:999px;background:rgba(255,255,255,.09);color:var(--topbar-ink);border:1px solid rgba(255,255,255,.1)}
.conn-chip.secure{background:rgba(67,200,139,.16);border-color:rgba(67,200,139,.35)}
.conn-chip.insecure{background:rgba(233,165,64,.18);border-color:rgba(233,165,64,.4)}
.inline-form{display:inline;margin:0}
.btn-ghost{background:transparent;color:var(--topbar-ink);border:1px solid rgba(255,255,255,.22);padding:4px 10px;border-radius:8px;cursor:pointer;font-size:.8rem;display:inline-flex;align-items:center;gap:5px;margin:0}
.btn-ghost:hover{background:rgba(255,255,255,.12)}
@media(max-width:1100px){.top-right .conn-chip span.long{display:none}}
@media(max-width:860px){.topbar-inner{flex-wrap:wrap;padding:8px 14px;gap:8px}.mainnav{order:3;flex-basis:100%;padding-right:26px;-webkit-mask-image:linear-gradient(90deg,#000 0,#000 calc(100% - 28px),transparent 100%);mask-image:linear-gradient(90deg,#000 0,#000 calc(100% - 28px),transparent 100%)}}
/* layout */
main{max-width:1180px;width:100%;margin:0 auto;padding:22px 22px 40px;flex:1}
main.wide{max-width:1480px}
@media(max-width:640px){main{padding:12px 10px 28px}}
.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:14px;flex-wrap:wrap;margin:2px 0 18px}
.crumbs{font-size:.8rem;color:var(--muted);margin-bottom:4px;display:flex;gap:6px;align-items:center}
.subtitle{color:var(--muted);margin:4px 0 0;font-size:.9rem}
.head-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.foot{max-width:1480px;width:100%;margin:0 auto;padding:14px 22px 22px;color:var(--faint);font-size:.78rem;display:flex;gap:14px;flex-wrap:wrap;justify-content:space-between}
/* cards */
section,.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin:0 0 16px;box-shadow:var(--shadow);min-width:0}
section>h2:first-child,.card>h2:first-child{margin-bottom:12px}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin:-2px 0 12px}
.card-head h2{display:flex;align-items:center;gap:8px}
.card-head .ico{color:var(--brand)}
.card-sub{color:var(--muted);font-size:.84rem;margin:-6px 0 12px}
.card.flat{box-shadow:none;background:var(--panel-alt)}
.section-title{font-size:.78rem;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin:22px 2px 10px}
.grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.grid-3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
.grid-2>section,.grid-3>section,.grid-2>.card,.grid-3>.card{margin:0}
@media(max-width:1000px){.grid-3{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:820px){.grid-2,.grid-3{grid-template-columns:1fr}}
.stack{display:flex;flex-direction:column;gap:16px}
/* workbench (left rail + stage) */
.workbench{display:grid;grid-template-columns:336px minmax(0,1fr);gap:18px;align-items:start}
@media(max-width:1020px){.workbench{grid-template-columns:1fr}}
.stage{min-width:0}
.rail{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:12px;position:sticky;top:72px;max-height:calc(100vh - 88px);overflow-y:auto;box-shadow:var(--shadow)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.rail-toggle{display:none;align-items:center;justify-content:space-between;gap:8px;width:100%;margin:0;padding:8px 10px;border-radius:10px;border:1px solid var(--line-soft);background:var(--panel-alt);color:var(--ink);font-weight:650;font-size:.86rem;cursor:pointer}
.rail-toggle-cb:focus-visible+.rail-toggle{outline:2px solid var(--focus);outline-offset:2px}
@media(max-width:1020px){.rail{position:static;max-height:none}.rail-toggle{display:flex}.rail-toggle-cb:not(:checked)~.rail-body{display:none}.rail-toggle-cb:checked~.rail-body{margin-top:8px}.rail-toggle-cb:checked+.rail-toggle .rail-caret{transform:rotate(180deg)}}
.rail-overview{display:flex;align-items:center;justify-content:space-between;padding:9px 11px;border-radius:10px;border:1px solid var(--line-soft);background:var(--panel-alt);color:var(--ink);font-weight:650;margin-bottom:8px}
.rail-overview:hover{text-decoration:none;border-color:var(--line)}
.rail-overview.active{background:var(--brand-soft);border-color:var(--brand);color:var(--brand-strong)}
.rail-search{display:flex;gap:6px;margin:0 0 6px}
.rail-search input{flex:1;margin:0}
.rail-group-title{font-size:.72rem;font-weight:750;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:14px 4px 6px;display:flex;justify-content:space-between;align-items:center}
.rail-plan{font-size:.7rem;color:var(--faint);margin:8px 6px 4px;font-weight:650}
.rail-item{display:block;padding:9px 10px;border-radius:10px;border:1px solid transparent;margin-bottom:4px;color:var(--ink)}
.rail-item:hover{background:var(--panel-alt);border-color:var(--line-soft);text-decoration:none}
.rail-item.active{background:var(--brand-soft);border-color:var(--brand)}
.rail-row-top{display:flex;align-items:center;gap:7px;justify-content:space-between}
.rail-title{font-weight:620;font-size:.86rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0}
.rail-sub{display:flex;align-items:center;justify-content:space-between;gap:6px;margin-top:5px;font-size:.75rem;color:var(--muted)}
.rail-event .badge{white-space:normal;margin-top:6px}
.rail-box{margin-top:12px;border-top:1px solid var(--line-soft);padding-top:8px;font-size:.85rem}
.mini-bars{display:flex;flex-direction:column;gap:4px;margin-top:6px}
.mini-line{display:grid;grid-template-columns:minmax(88px,46%) minmax(0,1fr);align-items:center;gap:6px;font-size:.73rem;color:var(--muted)}
.mini-label,.win-title{display:flex;align-items:center;gap:4px;min-width:0}
.mini-group{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mini-period,.renewal-off{flex:none;white-space:nowrap;font-variant-numeric:tabular-nums}
.renewal-off{background:var(--neutral-bg);color:var(--neutral);font-weight:550;font-size:.7rem;padding:0 5px;border-radius:5px}
.mini-line .meter-wrap{grid-template-columns:minmax(0,1fr) 4ch;gap:4px}
.mini-line .pct{font-size:inherit}
.mini-line .quota-value,.win-row .quota-value{text-align:right}
.quota-value{font-variant-numeric:tabular-nums;color:var(--muted)}
/* dots, badges, chips */
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}
.dot-ok{background:var(--ok)}.dot-warn{background:var(--warn)}.dot-err{background:var(--crit)}.dot-info{background:var(--info)}.dot-muted{background:var(--faint)}
.badge{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;font-size:.74rem;font-weight:650;white-space:nowrap;line-height:1.5;border:1px solid transparent}
.badge .ico{width:12px;height:12px}
.badge-teal{background:var(--brand-soft);color:var(--brand-strong)}
.badge-ok{background:var(--ok-bg);color:var(--ok)}
.badge-amber{background:var(--warn-bg);color:var(--warn)}
.badge-err{background:var(--crit-bg);color:var(--crit)}
.badge-info{background:var(--info-bg);color:var(--info)}
.badge-purple{background:var(--purple-bg);color:var(--purple)}
.badge-muted{background:var(--neutral-bg);color:var(--neutral)}
.badge-outline{background:transparent;border-color:var(--line);color:var(--muted)}
.badge-plan{font-size:.7rem;font-weight:750;letter-spacing:.04em;text-transform:uppercase;padding:1px 7px;border-color:color-mix(in srgb,currentColor 20%,transparent)}
.ws-chip{display:inline-flex;align-items:center;border-radius:6px;border:1px solid var(--line);background:var(--panel-alt);font-size:.72rem;line-height:1.4;overflow:hidden;max-width:100%;vertical-align:middle}
.ws-chip .ws-k{padding:1px 6px;background:var(--panel-sunk);color:var(--muted);font-weight:650;border-right:1px solid var(--line-soft);white-space:nowrap}
.ws-chip .ws-v{padding:1px 7px;color:var(--ink-2);font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:14em}
.rail-ws{font-size:.71rem;color:var(--muted);margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rail-ws b{font-weight:600;color:var(--ink-2)}
.ident-row{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0}
.copy-btn.copied,[data-theme=dark] .copy-btn.copied{background:var(--ok-bg);border-color:color-mix(in srgb,var(--ok) 45%,var(--line));color:var(--ok)}
.copy-url{width:100%;font-family:'Cascadia Mono','JetBrains Mono',Consolas,ui-monospace,monospace;font-size:.76rem;color:var(--ink-2);background:var(--panel-alt);padding:5px 8px;margin:4px 0 6px}
.auth-mode-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:14px;margin-bottom:14px}
@media(max-width:860px){.auth-mode-grid{grid-template-columns:1fr}}
.auth-mode-card{border:1px solid var(--line);border-radius:12px;padding:14px 16px;background:var(--panel-alt);display:flex;flex-direction:column;gap:8px}
.auth-mode-card.primary{background:var(--panel);border-color:color-mix(in srgb,var(--brand) 38%,var(--line));box-shadow:0 1px 3px rgba(15,110,116,.06)}
.auth-mode-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.auth-mode-head h3{margin:0;font-size:.94rem;color:var(--ink)}
.prov{display:inline-flex;align-items:center;gap:6px;font-weight:650;font-size:.8rem;padding:2px 9px 2px 7px;border-radius:999px}
.prov::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.prov-codex{background:var(--codex-bg);color:var(--codex)}.prov-agy{background:var(--agy-bg);color:var(--agy)}.prov-claude{background:var(--claude-bg);color:var(--claude)}
.chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.chip{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;border:1px solid var(--line);background:var(--panel);color:var(--ink-2);font-size:.8rem;font-weight:600}
.chip:hover{text-decoration:none;border-color:var(--brand);color:var(--brand-strong)}
.chip.active{background:var(--brand);border-color:var(--brand);color:var(--on-brand)}
.chip .count{font-size:.72rem;opacity:.8;font-variant-numeric:tabular-nums}
.chip-label{font-size:.75rem;color:var(--muted);font-weight:650;margin-right:2px;min-width:52px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:var(--panel)}
.seg a{padding:6px 12px;font-size:.8rem;color:var(--ink-2);font-weight:600;display:inline-flex;gap:6px;align-items:center;border-right:1px solid var(--line)}
.seg a:last-child{border-right:0}
.seg a:hover{background:var(--panel-alt);text-decoration:none}
.seg a.active{background:var(--brand-soft);color:var(--brand-strong)}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:0 0 16px;overflow-x:auto;overflow-y:hidden;scrollbar-width:none;scroll-padding-inline:18px;background:linear-gradient(90deg,var(--bg) 30%,transparent) left center/28px 100% no-repeat local,linear-gradient(270deg,var(--bg) 30%,transparent) right center/28px 100% no-repeat local,radial-gradient(farthest-side at 0 50%,rgba(16,40,48,.16),transparent) left center/14px 100% no-repeat scroll,radial-gradient(farthest-side at 100% 50%,rgba(16,40,48,.16),transparent) right center/14px 100% no-repeat scroll}
.tabs::-webkit-scrollbar{display:none}
@media(max-width:860px){.tabs{padding-right:26px;-webkit-mask-image:linear-gradient(90deg,#000 0,#000 calc(100% - 28px),transparent 100%);mask-image:linear-gradient(90deg,#000 0,#000 calc(100% - 28px),transparent 100%)}}
.tab{padding:9px 14px 8px;color:var(--muted);font-weight:650;font-size:.88rem;border-bottom:2px solid transparent;white-space:nowrap;display:inline-flex;gap:7px;align-items:center}
.tab:hover{color:var(--ink);text-decoration:none}
.tab.active{color:var(--brand-strong);border-bottom-color:var(--brand)}
/* KPI */
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:16px}
@media(max-width:1100px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:560px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.kpi{padding:10px 12px}.kpi-val{font-size:1.28rem}.kpi-foot{font-size:.73rem}}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 16px;box-shadow:var(--shadow);position:relative;overflow:hidden;min-width:0}
.kpi::after{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:var(--brand)}
.kpi.tone-ok::after{background:var(--ok)}.kpi.tone-warn::after{background:var(--warn)}.kpi.tone-crit::after{background:var(--crit)}.kpi.tone-info::after{background:var(--info)}
.kpi-label{font-size:.78rem;color:var(--muted);font-weight:650;display:flex;align-items:center;gap:6px}
.kpi-val{font-size:1.55rem;font-weight:750;color:var(--ink);margin:4px 0 2px;font-variant-numeric:tabular-nums;letter-spacing:-.01em}
.kpi-val small{font-size:.8rem;font-weight:600}
.kpi-foot{font-size:.77rem;color:var(--muted)}
/* account cards */
.acct-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));gap:14px}
@media(max-width:560px){.acct-grid{grid-template-columns:1fr}}
.acct-card{border:1px solid var(--line);border-radius:14px;padding:14px 16px;background:var(--panel);display:flex;flex-direction:column;gap:10px;min-width:0;box-shadow:var(--shadow)}
.acct-card:hover{border-color:var(--faint)}
.acct-card-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}
.acct-card-head>.btn-row{flex:0 1 auto}
.acct-ident{flex:1 1 280px;min-width:min(100%,280px)}
.acct-name{font-size:.96rem;font-weight:700;display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.acct-name a{color:var(--ink)}
.acct-meta{font-size:.77rem;color:var(--muted);margin-top:3px;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.acct-meta code{word-break:break-all;overflow-wrap:anywhere}
.btn-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.win-list{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(72px,1fr) max-content;gap:7px 10px;align-items:center;border-top:1px solid var(--line-soft);padding-top:10px}
.win-list>small{grid-column:1/-1}
.win-row{display:contents;font-size:.83rem}
.win-title{font-weight:620;flex-wrap:wrap;overflow-wrap:anywhere}
.win-reset{display:grid;justify-items:end;text-align:right;white-space:nowrap;font-size:.78rem;color:var(--muted);font-variant-numeric:tabular-nums}
.meter-wrap{display:grid;grid-template-columns:minmax(0,1fr) 4.5ch;align-items:center;gap:7px;min-width:0}
.meter{height:8px;background:var(--track);border-radius:999px;overflow:hidden;min-width:0}
.meter.sm{height:5px}
.bar{display:block;height:100%;border-radius:999px}
.bar.ok{background:var(--ok)}.bar.warn{background:#d98a0b}.bar.crit{background:var(--crit)}.bar.off{background:var(--faint)}.bar.info{background:var(--info)}
.pct{font-variant-numeric:tabular-nums;font-size:.82rem;text-align:right}
.ok-txt{color:var(--ok)}.warn-txt{color:var(--warn)}.crit-txt{color:var(--crit)}.info-txt{color:var(--info)}
.card-strip{background:var(--panel-alt);border:1px solid var(--line-soft);border-radius:10px;padding:8px 11px;font-size:.8rem;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
/* tables */
table{width:100%;border-collapse:collapse}
.table-wrap{overflow-x:auto;margin:0 -2px}
th,td{text-align:left;border-bottom:1px solid var(--line-soft);padding:9px 10px;vertical-align:top;font-size:.86rem}
th{font-size:.75rem;color:var(--muted);font-weight:700;background:var(--panel-alt);text-transform:none;letter-spacing:.02em;white-space:nowrap}
tbody tr:hover td{background:var(--panel-alt)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.binding-table{overflow-x:auto}
.binding-table .table-wrap{overflow:visible;margin:0}
.binding-table table{table-layout:fixed;min-width:30rem}
.binding-table th:nth-child(1){width:30%}
.binding-table th:nth-child(2){width:31%}
.binding-table td{vertical-align:middle;overflow-wrap:anywhere}
.binding-table td input:not([type=checkbox]){width:100%;margin:0}
.binding-table td label{display:flex;align-items:baseline;gap:5px;margin:0}
.matrix td{vertical-align:middle}
.matrix .cell{display:flex;flex-direction:column;gap:4px;min-width:140px}
.matrix .cell-line{display:grid;grid-template-columns:44px minmax(60px,1fr) 4ch;gap:6px;align-items:center;font-size:.74rem;color:var(--muted)}
.matrix .cell-line .pct{font-size:.74rem}
.matrix .na{color:var(--faint);font-size:.78rem}
/* forms */
input,select,textarea,button{font:inherit;color:var(--ink)}
input,select,textarea{padding:7px 10px;margin:3px 4px 3px 0;max-width:100%;border:1px solid var(--field-line);border-radius:9px;background:var(--panel);transition:border-color .12s,box-shadow .12s}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--focus);box-shadow:0 0 0 3px color-mix(in srgb,var(--focus) 22%,transparent)}
input[type=checkbox],input[type=radio]{width:auto;margin:0 6px 0 0;accent-color:var(--brand);vertical-align:-2px}
textarea{width:100%;font-family:'Cascadia Mono',Consolas,ui-monospace,monospace;font-size:.84rem;resize:vertical}
input[type=file]{padding:6px;background:var(--panel-alt)}
button,.btn{background:var(--brand);color:var(--on-brand);border:1px solid transparent;border-radius:9px;padding:7px 14px;cursor:pointer;font-weight:650;font-size:.85rem;display:inline-flex;align-items:center;gap:6px;margin:3px 4px 3px 0;line-height:1.35;white-space:nowrap}
button:hover,.btn:hover{background:var(--brand-strong);text-decoration:none;color:var(--on-brand)}
button.btn-sm,.btn-sm{padding:4px 10px;font-size:.78rem;border-radius:8px}
button.btn-sec,.btn-sec{background:var(--panel);color:var(--ink-2);border-color:var(--line)}
button.btn-sec:hover,.btn-sec:hover{background:var(--panel-alt);border-color:var(--faint);color:var(--ink)}
button.btn-danger,.btn-danger{background:var(--crit);color:var(--on-crit)}
button.btn-danger:hover{background:color-mix(in srgb,var(--crit) 84%,#000);color:var(--on-crit)}
.btn-block{width:100%;justify-content:center;padding:10px 14px;margin:8px 0 0}
label{display:inline-block;margin-right:10px;font-size:.86rem;color:var(--ink-2)}
label.check{display:flex;align-items:center;gap:2px;margin:6px 0}
.stack-form label{display:block;margin:10px 0}
.stack-form input:not([type=checkbox]),.stack-form select{display:block;width:100%;margin-top:5px}
.form-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px 16px;align-items:end}
.form-grid label{display:flex;flex-direction:column;gap:3px;margin:0;font-size:.8rem;color:var(--muted);font-weight:600}
.form-grid input,.form-grid select{margin:0;width:100%}
.form-grid input[type=checkbox],.form-grid input[type=radio]{width:auto;margin:0 6px 0 0}
.form-grid label.check{flex-direction:row;align-items:center;color:var(--ink-2);font-weight:550;font-size:.85rem;align-self:center}
.inline-check{display:inline-flex;align-items:center;gap:2px;margin:0 6px 0 4px;font-size:.78rem;color:var(--muted);vertical-align:middle}
.inline-check input{margin:0 3px 0 0}
/* tooltips */
.tip{display:inline-flex;align-items:center;justify-content:center;min-width:18px;min-height:18px;width:18px;height:18px;border-radius:50%;background:var(--neutral-bg);color:var(--muted);font-size:.68rem;font-weight:800;cursor:help;vertical-align:middle;margin-left:5px;flex:none;line-height:1}
.tip:hover,.tip:focus-visible{background:var(--brand-soft);color:var(--brand-strong);outline:none}
[data-tip]{position:relative}
[data-tip]:hover::after,[data-tip]:focus-visible::after{content:attr(data-tip);position:absolute;left:50%;bottom:calc(100% + 7px);transform:translateX(-50%);z-index:80;width:max-content;max-width:min(290px,72vw);padding:7px 10px;border-radius:8px;background:#10262b;color:#e6f2f1;font-size:.74rem;font-weight:500;line-height:1.45;white-space:normal;text-align:left;letter-spacing:0;box-shadow:0 6px 18px rgba(0,0,0,.28);pointer-events:none}
.form-grid label:has(>.tip){display:grid;grid-template-columns:max-content 1fr;align-items:center;column-gap:2px;row-gap:3px}
.form-grid label:has(>.tip)>.tip{justify-self:start}
.form-grid label:has(>.tip)>:is(input,select,textarea,.hint){grid-column:1/-1}
/* one-click switches and segmented choices */
.qs-form{display:inline-flex;margin:0}
button.sw-btn{background:transparent;border:0;color:var(--ink-2);padding:4px 4px;min-height:36px;margin:0;gap:7px;font-weight:600;font-size:.78rem;border-radius:6px}
button.sw-btn:hover,[data-theme=dark] button.sw-btn:hover{background:var(--panel-alt);color:var(--ink)}
.sw-btn .track{width:32px;height:18px;border-radius:999px;background:var(--track);border:1px solid var(--line);position:relative;flex:none;transition:background .15s,border-color .15s}
.sw-btn .track::after{content:"";position:absolute;top:2px;left:2px;width:12px;height:12px;border-radius:50%;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.3);transition:transform .15s}
.sw-btn.on .track{background:var(--brand);border-color:var(--brand)}
.sw-btn.on .track::after{transform:translateX(14px)}
.sw-btn.partial .track{background:color-mix(in srgb,var(--brand) 40%,var(--track));border-color:var(--brand)}
.sw-btn.partial .track::after{transform:translateX(7px)}
button.sw-btn:disabled{opacity:.45;cursor:not-allowed;background:transparent}
.qseg{display:inline-flex;border:1px solid var(--line);border-radius:8px;margin:0;background:var(--panel)}
.qseg button{background:transparent;color:var(--ink-2);border:0;border-radius:0;padding:4px 8px;min-height:36px;font-size:.72rem;font-weight:600;margin:0;line-height:1.5}
.qseg button:first-of-type{border-radius:7px 0 0 7px}.qseg button:last-of-type{border-radius:0 7px 7px 0}
.qseg button+button{border-left:1px solid var(--line)}
.qseg button.active{background:var(--brand-soft);color:var(--brand-strong);font-weight:750}
.qseg button:hover,[data-theme=dark] .qseg button:hover{background:var(--panel-alt);color:var(--ink)}
button.icon-btn,a.icon-btn{background:var(--panel);color:var(--ink-2);border:1px solid var(--line);padding:5px 7px;border-radius:8px;margin:0;line-height:1;display:inline-flex;align-items:center;gap:5px;font-size:.76rem;font-weight:600}
button.icon-btn:hover,a.icon-btn:hover,[data-theme=dark] button.icon-btn:hover,[data-theme=dark] a.icon-btn:hover{background:var(--panel-alt);color:var(--ink);text-decoration:none}
.icon-btn .ico{width:15px;height:15px}
button.dismiss-btn{color:var(--muted)}
button.dismiss-btn:hover,[data-theme=dark] button.dismiss-btn:hover{background:var(--crit-bg);border-color:color-mix(in srgb,var(--crit) 38%,var(--line));color:var(--crit)}
.link-row{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.link-row .dismiss-form{margin-left:auto}
.split-pill{display:inline-flex;align-items:stretch;border-radius:9px;overflow:hidden;border:1px solid var(--line);background:var(--panel)}
.split-pill>a.btn{border-radius:0;border:0;margin:0}
.split-pill .qs-form{display:inline-flex}
.split-pill button.copy-btn,.split-pill button.dismiss-btn{border:0;border-left:1px solid var(--line);border-radius:0;padding:4px 7px;background:var(--panel)}
.split-pill button.dismiss-btn:hover,[data-theme=dark] .split-pill button.dismiss-btn:hover{background:var(--crit-bg);color:var(--crit)}
.batch-tbl td{vertical-align:middle}
.batch-tbl th:first-child,.batch-tbl td:first-child{width:54px;color:var(--muted);font-variant-numeric:tabular-nums}
.batch-tbl th:nth-child(3),.batch-tbl td:nth-child(3){width:124px;white-space:nowrap}
.batch-tbl .slot-meta{font-size:.74rem;color:var(--muted);margin-top:2px}
/* clickable overview cards */
.acct-card{position:relative}
.card-link{position:absolute;inset:0;z-index:0;border-radius:inherit}
.card-link:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.acct-card.clickable{cursor:pointer;transition:border-color .15s,box-shadow .15s,transform .15s}
.acct-card.clickable:hover{border-color:color-mix(in srgb,var(--brand) 45%,var(--line));box-shadow:0 2px 4px rgba(16,40,48,.08),0 10px 24px rgba(16,40,48,.09)}
.acct-card.clickable>*:not(.card-link){position:relative;z-index:1;pointer-events:none}
.acct-card.clickable a,.acct-card.clickable button,.acct-card.clickable form,.acct-card.clickable input,.acct-card.clickable select,.acct-card.clickable label,.acct-card.clickable summary,.acct-card.clickable [data-tip],.acct-card.clickable code,.acct-card.clickable [popover],.acct-card.clickable [popover] *{pointer-events:auto}
.ac-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.ac-title{display:flex;align-items:center;gap:7px;min-width:0;flex:1}
.ac-name{font-weight:720;font-size:.93rem;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.ac-tools{display:flex;gap:4px;flex:none;align-items:center}
.ac-sub{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:.75rem;color:var(--muted)}
.ac-sub-left{display:inline-flex;align-items:center;gap:6px;min-width:0;flex-wrap:wrap}
.ac-sub .prov{font-size:.73rem;padding:1px 8px 1px 6px}
.ac-badges{display:flex;gap:5px;flex-wrap:wrap;align-items:center}
.ac-meta{font-size:.75rem;color:var(--muted);display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.ac-pools{display:flex;flex-direction:column;gap:9px;border-top:1px solid var(--line-soft);padding-top:10px;flex:1}
.ac-pool{display:flex;flex-direction:column;gap:6px;min-width:0}
.ac-pool+.ac-pool{padding-top:9px;border-top:1px solid var(--line-soft)}
.ac-pool-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:nowrap;min-height:22px}
.ac-pool-name{font-weight:700;font-size:.82rem;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;flex:1}
.ac-pool-act{display:inline-flex;align-items:center;gap:6px;flex:none}
.chip-btn{background:var(--panel-alt);color:var(--ink-2);border:1px solid var(--line);border-radius:999px;padding:1px 8px;font-size:.71rem;font-weight:650;line-height:1.55;margin:0;display:inline-flex;align-items:center;gap:4px;cursor:pointer;white-space:nowrap}
.chip-btn:hover,[data-theme=dark] .chip-btn:hover{background:var(--brand-soft);border-color:color-mix(in srgb,var(--brand) 45%,var(--line));color:var(--brand-strong)}
.chip-btn .ico{width:12px;height:12px}
.ac-win{display:grid;grid-template-columns:46px minmax(72px,1fr) auto;gap:8px;align-items:center;font-size:.8rem}
.ac-win .lbl{color:var(--ink-2);font-weight:600;white-space:nowrap}
.ac-win .reset{font-size:.74rem;color:var(--muted);text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.ac-pool.off .ac-win{opacity:.52}
.ac-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;padding-top:9px;margin-top:auto;border-top:1px solid var(--line-soft);font-size:.76rem;color:var(--muted)}
.ac-foot-meta{display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0}
.ac-foot-meta .ico{width:14px;height:14px;color:var(--brand)}
.ctl-dialog{width:min(520px,calc(100vw - 28px))}
.ctl-dialog .switch-grid{grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px 10px}
.ctl-sec{margin:0 0 14px}
.ctl-sec:last-child{margin-bottom:0}
.ctl-sec-title{font-size:.74rem;font-weight:750;letter-spacing:.04em;color:var(--muted);margin:0 0 8px}
.ctl-pools{display:flex;flex-direction:column;gap:8px}
.ctl-pool-row{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:8px 11px;border:1px solid var(--line-soft);border-radius:10px;background:var(--panel-alt)}
.ctl-pool-info{display:flex;align-items:center;gap:7px;min-width:0;flex:1}
.ctl-pool-info .switch{margin:0}
.ctl-card-bar{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:9px 11px;border-radius:10px;background:var(--panel-alt);border:1px solid var(--line-soft);font-size:.82rem}
.ctl-actions{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-right:auto}
.ac-quick{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:center;padding-top:8px;border-top:1px dashed var(--line)}
.ac-quick .q-title{font-size:.72rem;color:var(--faint);font-weight:700;margin-right:2px}
.quick-bar{display:flex;flex-wrap:wrap;align-items:center;gap:6px 16px;padding:9px 12px;margin-bottom:12px;border:1px solid var(--line-soft);border-radius:10px;background:var(--panel-alt);font-size:.8rem}
.quick-bar .q-title{font-weight:700;color:var(--ink-2)}
/* account page layers */
.acct-hero-quick{display:flex;flex-wrap:wrap;gap:4px 14px;align-items:center;margin-top:12px;padding:9px 12px;border-radius:10px;background:var(--panel-alt);border:1px solid var(--line-soft)}
.acct-hero-quick .q-title{font-size:.74rem;color:var(--muted);font-weight:700}
.pool-panels{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:12px;margin-top:6px}
.pool-panel{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--panel);display:flex;flex-direction:column;gap:9px;min-width:0}
.pool-panel.on{border-color:color-mix(in srgb,var(--brand) 40%,var(--line))}
.pool-panel.off{background:var(--panel-alt)}
.pool-panel .pp-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.pool-panel .pp-name{font-weight:750;font-size:.92rem;color:var(--ink)}
.pool-panel .pp-head .grow{flex:1}
.pp-win{display:grid;grid-template-columns:58px minmax(80px,1fr) minmax(0,auto);gap:10px;align-items:center;font-size:.82rem}
.pp-win .lbl{font-weight:650;color:var(--ink-2)}
.pp-win .reset{font-size:.78rem;text-align:right}
.pp-win .state{grid-column:2/-1;margin-top:-4px}
.pool-panel details{border-top:1px dashed var(--line);padding-top:8px}
.pool-panel details summary{font-size:.8rem;color:var(--muted);font-weight:650;cursor:pointer}
.pool-panel details[open] summary{margin-bottom:8px}
.pp-model{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.pp-model input,.pp-model select{flex:1;min-width:160px;margin:0}
.pp-model select.pp-effort{flex:0 0 auto;min-width:88px;width:auto}
.pp-model button{margin:0}
.pp-detail{font-size:.76rem;color:var(--muted);overflow-wrap:anywhere}
details.layer{border:1px solid var(--line);border-radius:12px;background:var(--panel);margin-top:12px}
details.layer>summary{padding:11px 14px;font-weight:700;cursor:pointer;display:flex;align-items:center;flex-wrap:wrap;gap:4px 8px;list-style:none}
details.layer>summary::-webkit-details-marker{display:none}
details.layer>summary::before{content:"▸";color:var(--muted);transition:transform .15s}
details.layer[open]>summary::before{transform:rotate(90deg)}
details.layer>summary small{font-weight:500;color:var(--muted)}
@media(max-width:640px){details.layer>summary{row-gap:3px}details.layer>summary small{flex-basis:100%;padding-left:18px;line-height:1.4}}
details.layer>.layer-body{padding:0 14px 14px}
.kv-inline{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:.78rem;color:var(--muted)}
.kv-inline b{color:var(--ink-2);font-weight:650}
/* toggle switches (pure CSS, no script) */
.switch{display:flex;align-items:center;gap:10px;margin:4px 0;cursor:pointer;user-select:none;color:var(--ink-2);font-size:.86rem;font-weight:550;position:relative}
.form-grid label.switch{flex-direction:row;align-items:center;gap:10px;color:var(--ink-2);font-size:.86rem;font-weight:550;align-self:center}
.switch input{position:absolute;opacity:0;width:1px;height:1px;margin:0;pointer-events:none}
.switch .track{flex:none;width:40px;height:22px;border-radius:999px;background:var(--track);border:1px solid var(--line);position:relative;transition:background .15s,border-color .15s}
.switch .track::after{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.28);transition:transform .15s}
.switch input:checked+.track{background:var(--brand);border-color:var(--brand)}
.switch input:checked+.track::after{transform:translateX(18px)}
.switch input:focus-visible+.track{outline:2px solid var(--focus);outline-offset:2px}
.switch input:disabled+.track{opacity:.45}
.switch .sw-text{display:flex;flex-direction:column;gap:1px;line-height:1.3}
.switch .sw-text small{color:var(--muted);font-weight:450;font-size:.75rem}
.switch-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:8px 18px;margin:4px 0 6px}
.switch-grid .switch{padding:8px 10px;border:1px solid var(--line-soft);border-radius:10px;background:var(--panel-alt);margin:0}
/* segmented radio */
.seg-radio{display:inline-flex;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:var(--panel)}
.seg-radio label{position:relative;margin:0;cursor:pointer}
.seg-radio input{position:absolute;opacity:0;width:1px;height:1px;margin:0}
.seg-radio span{display:block;padding:4px 11px;font-size:.78rem;color:var(--ink-2);white-space:nowrap}
.seg-radio label+label span{border-left:1px solid var(--line)}
.seg-radio input:checked+span{background:var(--brand-soft);color:var(--brand-strong);font-weight:700}
.seg-radio input:focus-visible+span{outline:2px solid var(--focus);outline-offset:-2px}
/* per-pool renewal cards */
.sub-h{font-size:.8rem;color:var(--muted);font-weight:700;margin:16px 0 8px;letter-spacing:.03em}
.sub-h:first-child{margin-top:2px}
.pool-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px;margin:8px 0}
.pool-card{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--panel);display:flex;flex-direction:column;gap:9px;transition:opacity .15s,border-color .15s}
.pool-card.on{border-color:color-mix(in srgb,var(--brand) 45%,var(--line))}
.pool-card:has(.pool-head input:not(:checked)){opacity:.62;border-color:var(--line)}
.pool-card:has(.pool-head input:checked){opacity:1;border-color:color-mix(in srgb,var(--brand) 45%,var(--line))}
.pool-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.pool-head .switch{margin:0;font-weight:700;color:var(--ink)}
.pool-kind{font-size:.72rem;padding:2px 8px;border-radius:999px;background:var(--neutral-bg);color:var(--neutral);white-space:nowrap;font-weight:650}
.pool-kind.both{background:var(--info-bg);color:var(--info)}.pool-kind.long{background:var(--purple-bg);color:var(--purple)}.pool-kind.short{background:var(--warn-bg);color:var(--warn)}
.pool-wins{display:flex;flex-direction:column;gap:4px}
.pool-win{display:grid;grid-template-columns:56px 1fr;gap:8px;align-items:center;font-size:.76rem;color:var(--muted)}
.pool-row{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:.78rem;color:var(--muted)}
.pool-card input[type=text],.pool-card input:not([type]){width:100%;margin:0}
.pool-detail{font-size:.75rem;color:var(--muted);overflow-wrap:anywhere}
.pool-extra{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:4px}
.pool-extra input{width:100%;margin:0}
.nowrap{white-space:nowrap}
.form-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px}
.hint{font-size:.78rem;color:var(--muted);font-weight:450}
.filter-bar{display:flex;flex-direction:column;gap:10px;padding:12px 14px}
.filter-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.filter-row input[type=search]{min-width:280px}
/* alerts */
.alert{padding:10px 14px;border-radius:10px;margin-bottom:14px;font-size:.88rem;display:flex;gap:9px;align-items:flex-start;border:1px solid transparent}
.alert .ico{margin-top:2px}
.alert-err{background:var(--crit-bg);color:var(--crit);border-color:color-mix(in srgb,var(--crit) 25%,transparent)}
.alert-warn{background:var(--warn-bg);color:var(--warn);border-color:color-mix(in srgb,var(--warn) 25%,transparent)}
.alert-ok{background:var(--ok-bg);color:var(--ok);border-color:color-mix(in srgb,var(--ok) 25%,transparent)}
.alert-info{background:var(--info-bg);color:var(--info);border-color:color-mix(in srgb,var(--info) 25%,transparent)}
.alert>div{min-width:0;flex:1}
details{margin-top:8px}
summary{cursor:pointer;font-weight:650;color:var(--brand);padding:3px 0}
details.panel{border:1px solid var(--line-soft);border-radius:10px;padding:8px 12px;background:var(--panel-alt)}
details.panel[open]{background:var(--panel)}
.cmd-box{background:var(--code-bg);color:var(--code-ink);padding:10px 13px;border-radius:9px;margin:8px 0;overflow-x:auto;font-size:.82rem;line-height:1.5;white-space:pre-wrap;word-break:break-all}
.empty{padding:26px 10px;text-align:center;color:var(--muted)}
.empty .ico{width:28px;height:28px;color:var(--faint);display:block;margin:0 auto 8px}
/* key-value + timeline + logs */
.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:7px 16px;font-size:.86rem}
.kv dt{color:var(--muted);font-weight:600}.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
.timeline{list-style:none;margin:0;padding:0}
.timeline li{display:grid;grid-template-columns:118px 18px minmax(0,1fr);gap:8px;align-items:start;padding:7px 0;border-bottom:1px dashed var(--line-soft);font-size:.85rem}
.timeline li:last-child{border-bottom:0}
.timeline .t-when{color:var(--muted);font-variant-numeric:tabular-nums;font-size:.8rem}
.timeline .t-when b{display:block;color:var(--ink);font-weight:650}
.timeline .t-dot{width:10px;height:10px;border-radius:50%;margin-top:5px;background:var(--brand);box-shadow:0 0 0 3px var(--brand-soft)}
.t-dot.ok{background:var(--ok);box-shadow:0 0 0 3px var(--ok-bg)}.t-dot.warn{background:var(--warn);box-shadow:0 0 0 3px var(--warn-bg)}
.t-dot.crit{background:var(--crit);box-shadow:0 0 0 3px var(--crit-bg)}.t-dot.info{background:var(--info);box-shadow:0 0 0 3px var(--info-bg)}
.t-dot.muted{background:var(--faint);box-shadow:0 0 0 3px var(--neutral-bg)}
.t-body{min-width:0}.t-title{font-weight:620}.t-sub{color:var(--muted);font-size:.8rem;overflow-wrap:anywhere}
.log-kind{display:inline-flex;align-items:center;gap:5px;font-weight:650;font-size:.78rem;white-space:nowrap}
.progress{height:10px;border-radius:999px;background:var(--track);overflow:hidden;display:flex}
.progress>span{display:block;height:100%}
.progress .p-ok{background:var(--ok)}.progress .p-err{background:var(--crit)}.progress .p-run{background:var(--info)}
.stat-inline{display:flex;gap:16px;flex-wrap:wrap;font-size:.82rem;color:var(--muted)}
.stat-inline b{color:var(--ink);font-variant-numeric:tabular-nums}
/* login methods */
.method-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}
.method-card{border:1px solid var(--line);border-radius:12px;padding:13px 14px;background:var(--panel);display:flex;flex-direction:column;gap:7px;color:var(--ink)}
a.method-card{cursor:pointer;transition:border-color .15s,box-shadow .15s,transform .12s}
a.method-card:hover{border-color:var(--brand);text-decoration:none;box-shadow:var(--shadow);transform:translateY(-1px)}
.method-card.disabled{opacity:.72;background:var(--panel-alt)}
.method-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:2px}
.method-go{font-size:.75rem;font-weight:650;color:var(--brand);white-space:nowrap}
.method-card.disabled .method-go{color:var(--muted)}
.method-top{display:flex;align-items:center;gap:9px}
.method-ico{display:grid;place-items:center;width:32px;height:32px;border-radius:9px;background:var(--brand-soft);color:var(--brand-strong)}
.method-ico .ico{width:17px;height:17px}
.method-name{font-weight:700;font-size:.9rem}
.method-desc{font-size:.8rem;color:var(--muted);flex:1}
.method-tags{display:flex;gap:5px;flex-wrap:wrap}
.step-list{counter-reset:step;list-style:none;padding:0;margin:8px 0}
.step-list li{counter-increment:step;position:relative;padding:4px 0 8px 32px;font-size:.86rem}
.step-list li::before{content:counter(step);position:absolute;left:0;top:3px;width:22px;height:22px;border-radius:50%;display:grid;place-items:center;background:var(--brand-soft);color:var(--brand-strong);font-weight:700;font-size:.75rem}
/* auth pages */
.auth-shell{display:flex;justify-content:center;padding:28px 0 10px}
.auth-card{width:100%;max-width:580px;background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:24px 26px;box-shadow:var(--shadow)}
.auth-brand{display:flex;gap:12px;align-items:center}
.auth-logo{width:40px;height:40px;border-radius:12px;font-size:.9rem}
.auth-eyebrow{font-size:.74rem;color:var(--muted);font-weight:650;letter-spacing:.04em}
.auth-title{font-size:1.25rem;margin:0}
.auth-sub{color:var(--muted);font-size:.86rem;margin:12px 0}
.auth-step{box-shadow:none;background:var(--panel-alt);border-radius:12px;padding:14px 16px;margin:12px 0 0}
.auth-step.auth-warn{background:var(--warn-bg);border-color:color-mix(in srgb,var(--warn) 30%,transparent)}
.auth-step-head{display:flex;gap:9px;align-items:center}
.auth-step-head h3{margin:0}
.step-no{display:grid;place-items:center;width:22px;height:22px;border-radius:50%;background:var(--brand);color:var(--on-brand);font-size:.75rem;font-weight:700}
.auth-alt{margin-top:14px;padding-top:12px;border-top:1px solid var(--line-soft);font-size:.82rem}
.pill-row{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px}
.turnstile-box{margin:10px 0}
.sparkline{width:100%;height:46px;display:block}
.sparkline .sl-line{fill:none;stroke-width:1.8}
.legend{display:flex;gap:12px;flex-wrap:wrap;font-size:.75rem;color:var(--muted);margin-top:4px}
.legend span{display:inline-flex;align-items:center;gap:5px}
.legend i{display:inline-block;width:14px;height:3px;border-radius:2px;vertical-align:middle}
.legend i.leg-dash{background:none!important;height:0;border-top:2.5px dashed;border-radius:0;width:16px}
.audit-summary{color:var(--ink);line-height:1.45}
.audit-raw{margin-top:4px}
.audit-raw summary{font-size:.74rem;color:var(--muted);padding:0;font-weight:600}
.audit-json{margin:4px 0 0;padding:7px 9px;border-radius:8px;background:var(--panel-sunk);border:1px solid var(--line-soft);font-size:.74rem;white-space:pre-wrap;word-break:break-all;max-height:180px;overflow:auto}
.onboard-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.onboard-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px}
.onboard-step{display:grid;grid-template-columns:28px minmax(0,1fr) auto;gap:12px;align-items:center;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:var(--panel-alt)}
.onboard-step.done{border-color:color-mix(in srgb,var(--ok) 35%,var(--line));background:color-mix(in srgb,var(--ok-bg) 45%,var(--panel))}
.onboard-step.opt{border-style:dashed}
.onboard-mark{display:grid;place-items:center;width:26px;height:26px;border-radius:50%;background:var(--brand-soft);color:var(--brand-strong);font-weight:750;font-size:.78rem;flex:none}
.onboard-step.done .onboard-mark{background:var(--ok);color:#fff}
.onboard-step.opt .onboard-mark{background:var(--neutral-bg);color:var(--neutral)}
.onboard-title{font-weight:700;font-size:.9rem;color:var(--ink);display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.onboard-step.done .onboard-title-txt{text-decoration:line-through;color:var(--muted)}
.onboard-desc{font-size:.8rem;color:var(--muted);margin-top:3px;line-height:1.45}
@media(max-width:640px){.onboard-step{grid-template-columns:26px minmax(0,1fr);align-items:start}.onboard-act{grid-column:2/-1}}
.err-page-card{max-width:640px;margin:28px auto}
.err-code{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-size:.74rem;font-weight:750;background:var(--crit-bg);color:var(--crit);font-variant-numeric:tabular-nums}
.anchor-nav{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 14px}
.anchor-nav a{font-size:.8rem;padding:5px 11px;border-radius:999px;background:var(--panel);border:1px solid var(--line);color:var(--ink-2);font-weight:600}
.anchor-nav a:hover{border-color:var(--brand);text-decoration:none}
.density-compact section,.density-compact .card{padding:12px 14px;margin-bottom:12px}
.density-compact th,.density-compact td{padding:6px 8px}
.density-compact .acct-card{padding:10px 12px;gap:7px}
.density-compact .kpi{padding:10px 12px}
/* anchor jump offset and subtle focus highlight */
section[id],details[id]{scroll-margin-top:72px}
section:target,details:target{border-color:color-mix(in srgb,var(--brand) 55%,var(--line));box-shadow:0 0 0 3px color-mix(in srgb,var(--brand) 14%,transparent)}
/* structured error banner */
.err-banner{border-radius:11px;padding:10px 13px;border:1px solid color-mix(in srgb,var(--crit) 28%,transparent);background:var(--crit-bg);color:var(--ink);display:flex;flex-direction:column;gap:6px;font-size:.83rem}
.err-banner.tone-warn,.err-banner.tone-amber{border-color:color-mix(in srgb,var(--warn) 32%,transparent);background:var(--warn-bg)}
.err-banner.tone-info{border-color:color-mix(in srgb,var(--info) 30%,transparent);background:var(--info-bg)}
.err-banner-top{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.err-banner-title{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-weight:700;color:var(--crit)}
.err-banner.tone-warn .err-banner-title,.err-banner.tone-amber .err-banner-title{color:var(--warn)}
.err-banner.tone-info .err-banner-title{color:var(--info)}
.err-banner-advice{color:var(--ink-2);line-height:1.45}
.err-banner details{margin:2px 0 0}
.err-banner details summary{font-size:.76rem;color:var(--muted);padding:0}
/* zero-script Top-Layer confirmation modals (HTML5 Popover API) */
.modal-dialog{border:1px solid var(--line);border-radius:16px;padding:0;background:var(--panel);color:var(--ink);width:min(460px,calc(100vw - 28px));max-height:calc(100vh - 40px);overflow:auto;box-shadow:0 20px 50px rgba(0,0,0,.34);margin:auto;pointer-events:auto}
.modal-dialog *{pointer-events:auto}
.modal-dialog::backdrop{background:rgba(10,20,24,.52);backdrop-filter:blur(2px)}
.modal-head{display:flex;align-items:center;gap:10px;padding:15px 18px 11px;border-bottom:1px solid var(--line-soft)}
.modal-head h3{margin:0;font-size:1.02rem;color:var(--ink);flex:1}
.modal-ico{display:inline-grid;place-items:center;width:30px;height:30px;border-radius:9px;background:var(--crit-bg);color:var(--crit);flex:none}
.modal-dialog.tone-warn .modal-ico{background:var(--warn-bg);color:var(--warn)}
.modal-dialog.tone-info .modal-ico{background:var(--info-bg);color:var(--info)}
.modal-close{margin-left:auto}
.modal-body{padding:14px 18px;font-size:.87rem;color:var(--ink-2);line-height:1.55}
.modal-body p{margin:0 0 8px}
.modal-body p:last-child{margin-bottom:0}
.modal-foot{display:flex;justify-content:flex-end;align-items:center;gap:8px;flex-wrap:wrap;padding:11px 18px 15px;border-top:1px solid var(--line-soft);background:var(--panel-alt)}
.modal-foot button,.modal-foot .btn{margin:0}
/* probes, dubias fingerprints & side-by-side comparison */
.probe-quick-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px;margin:0 0 16px}
.probe-quick-card{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--panel);color:var(--ink);display:flex;flex-direction:column;gap:6px;box-shadow:var(--shadow);transition:border-color .15s,transform .12s}
.probe-quick-card:hover{border-color:var(--brand);text-decoration:none;transform:translateY(-1px)}
.probe-quick-top{display:flex;align-items:center;justify-content:space-between;gap:8px;font-weight:700;font-size:.9rem}
.probe-quick-desc{font-size:.78rem;color:var(--muted);line-height:1.45;flex:1}
.probe-quick-foot{font-size:.76rem;color:var(--brand);font-weight:650;display:flex;align-items:center;justify-content:space-between;gap:6px}
.cmp-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:14px;align-items:start}
.cmp-card{border:1px solid var(--line);border-radius:13px;background:var(--panel);box-shadow:var(--shadow);overflow:hidden;display:flex;flex-direction:column}
.cmp-head{padding:11px 14px;border-bottom:1px solid var(--line-soft);background:var(--panel-alt);display:flex;flex-direction:column;gap:5px}
.cmp-head-row{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.cmp-body{padding:12px 14px;display:flex;flex-direction:column;gap:10px}
.preview-frame{width:100%;height:340px;border:1px solid var(--line);border-radius:10px;background:#fff;display:block}
.reply-box{max-height:400px;overflow:auto;white-space:pre-wrap;word-break:break-word;background:var(--panel-alt);border:1px solid var(--line-soft);border-radius:9px;padding:10px 12px;font-size:.82rem;line-height:1.55;margin:0}
.fp-bar-list{display:flex;flex-direction:column;gap:5px}
.fp-bar-row{display:grid;grid-template-columns:minmax(110px,1.2fr) 1fr auto;gap:8px;align-items:center;font-size:.78rem}
.fp-bar-track{height:8px;border-radius:999px;background:var(--track);overflow:hidden}
.fp-bar-fill{display:block;height:100%;border-radius:999px;background:var(--brand)}
.fp-digits-svg{width:100%;height:72px;display:block}
.sim-high{background:var(--ok-bg);color:var(--ok);font-weight:700}
.sim-mid{background:var(--warn-bg);color:var(--warn);font-weight:650}
.sim-low{background:var(--crit-bg);color:var(--crit);font-weight:700}
.check-pills{display:flex;flex-wrap:wrap;gap:5px}
.probe-pool-row{border:1px solid var(--line-soft);border-radius:11px;padding:11px 13px;background:var(--panel-alt);margin-bottom:10px}
.probe-pool-row:last-child{margin-bottom:0}
/* TOTP QR code and two-phase binding panel */
.totp-bind-grid{display:grid;grid-template-columns:216px minmax(0,1fr);gap:16px;align-items:start;margin-top:10px}
@media(max-width:680px){.totp-bind-grid{grid-template-columns:1fr}}
.totp-qr-wrap{display:inline-flex;padding:8px;background:#fff;border:1px solid var(--line);border-radius:12px;margin:8px 0;box-shadow:var(--shadow)}
.totp-qr{display:block;width:196px;height:196px;image-rendering:pixelated}
.totp-warn-cell{background:var(--crit-bg);border-radius:8px;padding:4px 8px;display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}
@media(pointer:coarse){button.sw-btn,.qseg button,.btn-sm,.icon-btn,.chip{min-height:44px}.tip{min-width:36px;min-height:36px;width:36px;height:36px;font-size:.78rem}}
"""
)


# ---------------------------------------------------------------------------
# Components
# ---------------------------------------------------------------------------


def badge(text, tone="muted", *, ico=None, title=None):
    title_attr = f' title="{e(title)}"' if title else ""
    return f'<span class="badge badge-{tone}"{title_attr}>{icon(ico) if ico else ""}{e(text)}</span>'


def prov_badge(provider):
    cls = PROVIDER_COLORS.get(provider, "codex")
    return f'<span class="prov prov-{cls}">{e(provider_title(provider))}</span>'


def plan_badge_html(provider, snap):
    badge_txt = normalize_plan_badge(provider, (snap or {}).get("plan"))
    if not badge_txt:
        return ""
    cls = {
        "ULTRA": "badge-purple",
        "MAX 20x": "badge-purple",
        "MAX 5x": "badge-purple",
        "MAX": "badge-purple",
        "TEAM": "badge-purple",
        "ENTERPRISE": "badge-info",
        "CODEX SEAT": "badge-info",
        "PRO": "badge-teal",
        "PLUS": "badge-ok",
    }.get(badge_txt, "badge-muted")
    return f'<span class="badge badge-plan {cls}" title="套餐类型：{e(badge_txt)}">{e(badge_txt)}</span>'


def workspace_badge_html(account, snap=None, *, compact=False):
    ws = workspace_display_name(account, snap)
    if not ws:
        return ""
    if compact:
        return f'<div class="rail-ws" title="工作区名称：{e(ws)}">工作区：<b>{e(ws)}</b></div>'
    return (
        f'<span class="ws-chip" title="工作区名称：{e(ws)}">'
        f'<span class="ws-k">工作区</span><span class="ws-v">{e(ws)}</span></span>'
    )


def copy_btn(text, label_txt="复制链接", *, cls="btn-sm btn-sec copy-btn", tip_text="复制授权链接到剪贴板", icon_only=False):
    if not text:
        return ""
    lbl = "" if icon_only else f'<span class="copy-lbl">{e(label_txt)}</span>'
    return (
        f'<button type="button" class="{e(cls)}" data-copy="{e(text)}" '
        f'data-tip="{e(tip_text)}" aria-label="{e(label_txt)}">{icon("copy")}{lbl}</button>'
    )


def table(headers, rows, *, cls=""):
    rows = list(rows)
    if not rows:
        return "<p class='muted'>暂无记录</p>"
    headings = "".join(f"<th>{e(x)}</th>" for x in headers)
    body = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows)
    cls_attr = f' class="{cls}"' if cls else ""
    return f'<div class="table-wrap"><table{cls_attr}><thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table></div>'


def field(key, value):
    return f'<input type="hidden" name="{e(key)}" value="{e(value)}">'


def switch(name, title, checked=False, *, hint="", disabled=False, aria=None):
    """Accessible toggle switch backed by a real checkbox (submits `name=on` like before)."""
    attrs = (" checked" if checked else "") + (" disabled" if disabled else "")
    aria_attr = f' aria-label="{e(aria)}"' if aria else ""
    hint_html = f"<small>{e(hint)}</small>" if hint else ""
    return (f'<label class="switch"><input type="checkbox" role="switch" name="{e(name)}"{attrs}{aria_attr}>'
            f'<span class="track" aria-hidden="true"></span><span class="sw-text"><span>{e(title)}</span>{hint_html}</span></label>')


def tip(text):
    """Small (?) marker whose hover / focus bubble explains the control next to it."""
    return f'<span class="tip" tabindex="0" role="note" data-tip="{e(text)}" aria-label="{e(text)}">?</span>'


def qswitch(csrf, name, op, key, state, title, *, tip_text="", back="", path="/quick", disabled=False, extra=None, aria_label=""):
    """One-click switch (no script): a tiny POST form whose button shows the current state and flips it."""
    on = state == "on"
    hidden = (field("csrf", csrf) + (field("name", name) if name else "") + field("op", op) + field("key", key)
              + field("value", "off" if on else "on") + (field("back", back) if back else "")
              + "".join(field(k, v) for k, v in (extra or {}).items()))
    cls = "on" if on else ("partial" if state == "partial" else "off")
    aria = "true" if on else ("mixed" if state == "partial" else "false")
    tip_attr = f' data-tip="{e(tip_text)}"' if tip_text else ""
    aria_lbl_attr = f' aria-label="{e(aria_label)}"' if aria_label else ""
    lbl_html = f'<span class="sw-label">{e(title)}</span>' if title else ""
    role_attr = "checkbox" if state == "partial" else "switch"
    return (f'<form method="post" action="{path}" class="qs-form">{hidden}'
            f'<button type="submit" class="sw-btn {cls}" role="{role_attr}" aria-checked="{aria}"{aria_lbl_attr}{tip_attr}'
            f'{" disabled" if disabled else ""}><span class="track" aria-hidden="true"></span>'
            f'{lbl_html}</button></form>')


def qseg(csrf, name, key, current, options, *, back="", op="mode", aria=""):
    """Segmented one-click choice: options = [(value, text, tip), ...]."""
    buttons = "".join(
        f'<button type="submit" name="value" value="{e(v)}" class="{"active" if v == current else ""}"'
        f'{f" data-tip={chr(34)}{e(t)}{chr(34)}" if t else ""} aria-pressed="{"true" if v == current else "false"}">{e(text)}</button>'
        for v, text, t in options
    )
    hidden = field("csrf", csrf) + field("name", name) + field("op", op) + field("key", key) + (field("back", back) if back else "")
    return f'<form method="post" action="/quick" class="qseg" role="group" aria-label="{e(aria)}">{hidden}{buttons}</form>'


def seg_radio(name, options, current, *, aria=""):
    """Segmented single choice (radio group) without script. options: [(value, text), ...]."""
    items = "".join(
        f'<label><input type="radio" name="{e(name)}" value="{e(v)}"{" checked" if v == current else ""}><span>{e(t)}</span></label>'
        for v, t in options
    )
    return f'<div class="seg-radio" role="radiogroup" aria-label="{e(aria)}">{items}</div>'


def form(path, content, csrf, name=None, *, cls="", enctype=""):
    hidden = field("csrf", csrf) + (field("name", name) if name else "")
    cls_attr = f' class="{e(cls)}"' if cls else ""
    enc_attr = f' enctype="{e(enctype)}"' if enctype else ""
    return f'<form method="post" action="{path}"{cls_attr}{enc_attr}>{hidden}{content}</form>'


def link(name, display=None):
    shown = display if display else name
    return '<a href="/account?' + e(urlencode({"name": name})) + '"><strong>' + e(shown) + "</strong></a>"


def pages(path, offset, more, args=None, page_size=None):
    args = args or {}
    size = page_size or PAGE

    def item(n, text):
        return f'<a class="btn btn-sec btn-sm" href="{path}?{e(urlencode(dict(args, offset=n)))}">{text}</a>'

    nav = ([item(max(0, offset - size), "上一页")] if offset else []) + ([item(offset + size, "下一页")] if more else [])
    return f'<div class="btn-row" style="margin-top:10px">{"".join(nav)}</div>' if nav else ""


def card(title, body, *, ico=None, actions="", sub="", id_=None, cls=""):
    id_attr = f' id="{e(id_)}"' if id_ else ""
    cls_attr = f" {cls}" if cls else ""
    head = (f'<div class="card-head"><h2>{icon(ico) if ico else ""}{e(title)}</h2>'
            f'<div class="btn-row">{actions}</div></div>') if title else ""
    sub_html = f'<p class="card-sub">{sub}</p>' if sub else ""
    return f'<section class="card{cls_attr}"{id_attr}>{head}{sub_html}{body}</section>'


def kpi(label_txt, value, foot="", *, tone="", ico=None):
    tone_cls = f" tone-{tone}" if tone else ""
    return (f'<div class="kpi{tone_cls}"><div class="kpi-label">{icon(ico) if ico else ""}{e(label_txt)}</div>'
            f'<div class="kpi-val">{value}</div><div class="kpi-foot">{foot}</div></div>')


def alert(message_html, tone="info", ico=None):
    default_icons = {"err": "alert", "warn": "alert", "ok": "check", "info": "info"}
    role = "alert" if tone in ("err", "warn") else "status"
    return f'<div class="alert alert-{tone}" role="{role}">{icon(ico or default_icons.get(tone, "info"))}<div>{message_html}</div></div>'


def empty(message, ico="info"):
    return f'<div class="empty">{icon(ico)}{e(message)}</div>'


def is_confirmed(form_data):
    """Return True only when a secondary-confirmation form submits an explicit truthy value."""
    return isinstance(form_data, dict) and (form_data.get("confirm") or "").strip().lower() in ("on", "1", "true", "yes")


def modal_id(*parts):
    raw = "-".join(str(p) for p in parts if p is not None and str(p) != "")
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", raw).strip("-")
    encoded = json.dumps(parts, ensure_ascii=False, separators=(",", ":"), default=str)
    suffix = hashlib.sha256(encoded.encode()).hexdigest()[:12]
    return f"cfm-{cleaned or 'dialog'}-{suffix}"


def confirm_modal(
    mid,
    trigger_label,
    title,
    body_html,
    confirm_html,
    *,
    trigger_cls="btn-sm btn-danger",
    trigger_ico=None,
    trigger_tip="",
    tone="danger",
):
    """Zero-script secondary confirmation dialog rendered in the browser Top Layer via HTML5 Popover."""
    tip_attr = f' data-tip="{e(trigger_tip)}"' if trigger_tip else ""
    ico_html = icon(trigger_ico) if trigger_ico else ""
    head_ico = "alert" if tone in ("danger", "warn") else "info"
    return (
        f'<button type="button" class="{e(trigger_cls)}" popovertarget="{e(mid)}"{tip_attr}>{ico_html}{e(trigger_label)}</button>'
        f'<div id="{e(mid)}" popover="auto" class="modal-dialog tone-{e(tone)}" role="dialog" aria-labelledby="{e(mid)}-t">'
        f'<div class="modal-head"><span class="modal-ico">{icon(head_ico)}</span>'
        f'<h3 id="{e(mid)}-t">{e(title)}</h3>'
        f'<button type="button" class="icon-btn modal-close" popovertarget="{e(mid)}" popovertargetaction="hide" aria-label="关闭弹窗">{icon("x")}</button></div>'
        f'<div class="modal-body">{body_html}</div>'
        f'<div class="modal-foot">'
        f'<button type="button" class="btn-sec btn-sm" popovertarget="{e(mid)}" popovertargetaction="hide">取消</button>'
        f'{confirm_html}</div></div>'
    )


def chip(href, text, *, active=False, count=None):
    cnt = f'<span class="count">{e(count)}</span>' if count is not None else ""
    return f'<a class="chip{" active" if active else ""}" href="{e(href)}">{e(text)}{cnt}</a>'


def seg(items, active):
    out = []
    for key, text, href, ico_name in items:
        cls = ' class="active"' if key == active else ""
        out.append(f'<a{cls} href="{e(href)}">{icon(ico_name) if ico_name else ""}{e(text)}</a>')
    return f'<div class="seg">{"".join(out)}</div>'


def tabs(items, active):
    out = []
    for key, text, href, ico_name in items:
        cls = "tab active" if key == active else "tab"
        out.append(f'<a class="{cls}" href="{e(href)}">{icon(ico_name) if ico_name else ""}{e(text)}</a>')
    return f'<nav class="tabs">{"".join(out)}</nav>'


def progress_bar(ok, failed, running, total):
    total = max(1, int(total or 0))

    def pct(n):
        return max(0.0, min(100.0, 100.0 * n / total))

    return (f'<div class="progress"><span class="p-ok" style="width:{pct(ok):.1f}%"></span>'
            f'<span class="p-err" style="width:{pct(failed):.1f}%"></span>'
            f'<span class="p-run" style="width:{pct(running):.1f}%"></span></div>')


def sparkline(series, *, height=46, width=320):
    """series: list of (color_var, [(t, value 0..1)]) or (color_var, pts, dasharray) -> inline SVG."""
    normalized = []
    for item in series:
        if len(item) >= 3:
            normalized.append((item[0], item[1], item[2] or ""))
        else:
            normalized.append((item[0], item[1], ""))
    points_all = [pt for _, pts, _ in normalized for pt in pts]
    if len(points_all) < 2:
        return ""
    t0 = min(p[0] for p in points_all)
    t1 = max(p[0] for p in points_all)
    span = max(1, t1 - t0)
    paths = []
    for color, pts, dash in normalized:
        if len(pts) < 2:
            continue
        coords = " ".join(
            f"{(p[0] - t0) / span * (width - 4) + 2:.1f},{(1 - max(0.0, min(1.0, p[1]))) * (height - 6) + 3:.1f}"
            for p in sorted(pts)
        )
        style_str = f"stroke:var({color})" + (f";stroke-dasharray:{dash}" if dash else "")
        paths.append(f'<polyline class="sl-line" points="{coords}" style="{style_str}"/>')
    grid = (f'<line x1="0" y1="{height / 2:.1f}" x2="{width}" y2="{height / 2:.1f}" '
            'style="stroke:var(--line-soft);stroke-dasharray:3 4"/>')
    return (f'<svg class="sparkline" viewBox="0 0 {width} {height}" preserveAspectRatio="none" role="img" '
            f'aria-label="额度趋势">{grid}{"".join(paths)}</svg>')


NAV_ITEMS = (
    ("overview", "总览", "/", "home", "read"),
    ("accounts", "账号与配额", "/accounts", "users", "read"),
    ("probes", "测智与指纹", "/probes", "flask", "read"),
    ("connect", "登录与导入", "/connect", "key", "operate"),
    ("activity", "动态与日志", "/activity", "activity", "read"),
    ("trash", "回收站", "/trash", "trash", "read"),
    ("settings", "设置", "/settings", "settings", "read"),
    ("security", "安全", "/security", "shield", "admin"),
)


def _conn_chip(current):
    conn = current.conn or {}
    kind = conn.get("kind")
    if not kind:
        return ""
    host_kind = conn.get("host_kind")
    if kind == "ssh":
        return f'<span class="conn-chip secure" title="SSH 端口转发直连">{icon("terminal")}<span class="long">SSH 隧道</span></span>'
    https = conn.get("https")
    where = {"ip": "公网 IP", "domain": "域名", "loopback": "本机"}.get(host_kind, "直连")
    if https:
        return (f'<span class="conn-chip secure" title="HTTPS 加密连接">{icon("lock")}'
                f'<span class="long">{e(where)} · HTTPS</span></span>')
    return f'<span class="conn-chip insecure" title="未加密连接">{icon("alert")}<span class="long">{e(where)} · HTTP</span></span>'


def page(title, content, *, auth_badge="", logout_csrf="", wide=False, active=None, subtitle="", actions="",
         refresh=0, refresh_url="", crumbs=None, copy_js=False):
    current = ctx()
    principal = current.principal
    theme = (current.settings or {}).get("theme", "auto")
    density = (current.settings or {}).get("density", "comfortable")
    nav_html = ""
    right = []
    if principal is not None:
        links = []
        for key, text, href, ico_name, scope in NAV_ITEMS:
            if not principal.can(scope):
                continue
            cls = "navlink active" if key == active else "navlink"
            links.append(f'<a class="{cls}" href="{href}">{icon(ico_name)}{e(text)}</a>')
        nav_html = f'<nav class="mainnav">{"".join(links)}</nav>'
        right.append(_conn_chip(current))
        role_txt = {"admin": "管理员", "operator": "运维", "viewer": "只读"}.get(principal.role, principal.role)
        subject = "SSH 操作员" if principal.subject == "ssh-operator" else principal.subject
        right.append(f'<span class="user-chip" title="当前身份">{icon("users")}{e(subject)} · {e(role_txt)}</span>')
        csrf_val = logout_csrf or ("" if principal.via_api_key else principal.csrf_token)
        if csrf_val and not principal.via_api_key:
            right.append(
                '<form method="post" action="/auth/logout" class="inline-form">'
                f'<input type="hidden" name="csrf" value="{e(csrf_val)}">'
                f'<button type="submit" class="btn-ghost">{icon("logout")}退出</button></form>'
            )
    else:
        if auth_badge:
            right.append(f'<span class="conn-chip">{e(auth_badge)}</span>')
        if logout_csrf:
            right.append(
                f'<form method="post" action="/auth/logout" class="inline-form">'
                f'<input type="hidden" name="csrf" value="{e(logout_csrf)}">'
                '<button type="submit" class="btn-ghost">退出会话</button></form>'
            )
    main_cls = ' class="wide"' if wide else ""
    refresh_sec = int(refresh or 0)
    if refresh_sec >= 2 or (refresh_sec == 0 and refresh_url):
        meta_content = f"{refresh_sec};url={e(refresh_url)}" if refresh_url else str(refresh_sec)
        refresh_meta = f'<meta http-equiv="refresh" content="{meta_content}">'
    else:
        refresh_meta = ""
    crumbs_html = ""
    if crumbs:
        parts = [f'<a href="{e(href)}">{e(text)}</a>' if href else e(text) for text, href in crumbs]
        crumbs_html = f'<div class="crumbs">{" / ".join(parts)}</div>'
    head = ""
    if principal is not None or subtitle or actions:
        sub_html = f'<p class="subtitle">{subtitle}</p>' if subtitle else ""
        head = (f'<div class="page-head"><div>{crumbs_html}<h1>{e(title)}</h1>{sub_html}</div>'
                f'<div class="head-actions">{actions}</div></div>')
    foot = ""
    if principal is not None:
        conn = current.conn or {}
        foot = (f'<footer class="foot"><span>Quota Refresh · {e(APP_VERSION)}</span>'
                f'<span>时区 {e(getattr(zone(), "key", str(zone())))} · 页面生成于 {e(fmt_full(int(time.time())))}'
                f'{" · 每 " + e(refresh_sec) + " 秒自动刷新" if refresh_sec >= 2 else ""}</span>'
                f'<span>连接：{e(conn.get("host") or "—")}</span></footer>')
    need_copy_js = bool(copy_js) or ('data-copy="' in (content or ""))
    script_tag = '<script src="/assets/copy.js" defer></script>' if need_copy_js else ""
    return (
        f'<!doctype html><html lang="zh-CN" data-theme="{e(theme)}"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<meta name="color-scheme" content="light dark">{refresh_meta}'
        f'<title>{e(title)} · 额度调度</title><style>{STYLE}</style>{script_tag}</head>'
        f'<body class="density-{e(density)}">'
        f'<a class="skip-link" href="#main-content">跳到主内容</a>'
        f'<header class="topbar"><div class="topbar-inner">'
        f'<a class="brand" href="/"><span class="logo">QR</span><span>额度调度</span></a>'
        f'{nav_html}<div class="top-right">{"".join(right)}</div>'
        f'</div></header>'
        f'<main id="main-content"{main_cls} tabindex="-1">{head}{content}</main>{foot}</body></html>'
    )
