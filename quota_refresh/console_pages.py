"""Secondary console pages: login & import hub, activity & logs, settings and security.

Only depends on `console_ui`, the database helpers and auth helpers so `console` can import it freely.
"""
from collections import Counter
import json
import logging
import os
import re
from urllib.parse import urlencode

from . import login
from .alerts import ALERT_CHANNELS, ALERT_EVENT_TYPES, mask_alert_url, mask_secret
from .auth import (
    FullAuthBackend,
    PENDING_TOTP_TTL,
    ROLE_SCOPES,
    ROLE_TITLES,
    certificate_info,
    commit_admin_totp,
    configure_admin_totp,
    consume_pending_totp_nonce,
    create_admin_user,
    create_pending_totp_token,
    delete_admin_user,
    format_totp_secret,
    generate_totp_secret,
    inspect_pending_totp_token,
    list_active_sessions,
    list_admin_users,
    public_require_totp,
    revoke_other_sessions,
    revoke_session_prefix,
    revoke_ssh_sessions,
    set_admin_password,
    set_admin_status,
    totp_provisioning_uri,
    validate_username,
    verify_totp_code,
)
from .qr_svg import qr_svg_data_uri
from .bindings import REFRESH_MODES, WAKE_PROMPT, pool_kind, structural_windows
from .console_ui import (
    AUDIT_EVENTS,
    LABELS,
    SNAPSHOT_REASONS,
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
    fmt_short,
    form,
    icon,
    is_confirmed,
    kpi,
    label,
    modal_id,
    page,
    progress_bar,
    prov_badge,
    seg,
    setting,
    switch,
    table,
    tabs,
    tip,
)
from .db import format_accel_ratios, now, policy
from .errors import DEFAULT_MAX_RETRY_FAILURES, describe_error, redact_secrets
from .profiles import RUNNER, format_account_display, is_pending_account_id, normalize_plan_badge, provider_title, short_account_id
from .providers import PROVIDERS
from .settings import (
    ACCOUNT_SORTS,
    ACCOUNT_VIEWS,
    COMMON_ZONES,
    DENSITIES,
    LoadedSettings,
    REFRESH_MODE_TITLES,
    RESET_FORMATS,
    THEMES,
    WAKE_PROMPTS,
    alert_target_version,
)

LOG_KINDS = {
    "wake": ("唤醒", "zap", "ok"),
    "redeem": ("兑换", "card", "warn"),
    "reset": ("全球重置", "globe", "info"),
    "collect": ("采集", "refresh", "muted"),
    "job": ("任务", "server", "muted"),
    "op": ("操作", "settings", "info"),
    "auth": ("安全", "shield", "crit"),
}
WINDOWS = ((1, "1 小时"), (6, "6 小时"), (24, "24 小时"), (72, "3 天"), (168, "7 天"), (720, "30 天"))


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _safe_rows(db, sql, args=()):
    try:
        rows = db.execute(sql, args).fetchall()
    except Exception as err:
        logging.warning("Console query failed: %s", redact_secrets(str(err)))
        return []
    return [r for r in (rows or []) if isinstance(r, dict)]


def _account_names(db):
    rows = _safe_rows(db, """SELECT a.name, a.provider, a.label, a.identity, s.data AS snap
                             FROM accounts a LEFT JOIN snapshots s ON s.id=a.last_snapshot""")
    out = {}
    for r in rows:
        if r.get("name"):
            out[r["name"]] = (format_account_display(r, r.get("snap") or {}), r.get("provider"))
    return out


def _acct_link(name, names):
    if not name:
        return "—"
    disp, _prov = names.get(name, (name, None))
    return f'<a href="/account?{e(urlencode({"name": name}))}">{e(disp)}</a>'


def probe_stage_text(p, st):
    if st.get("stage") == "confirming":
        return (f'<span class="badge badge-info">{label("confirming")}</span> '
                f'<small class="muted">已核验 {e(st.get("n_verifiers", 0))} · 命中 {e(st.get("k_positive", 0))} · 退避步 {e(st.get("backoff_step", 0))}</small>')
    if st.get("stage") == "catching_up":
        pending_cnt = len(st.get("baselines") or {})
        settled_cnt = len(st.get("settled") or ())
        return (f'<span class="badge badge-amber">{label("catching_up")}</span> '
                f'<small class="muted">已观测重置 {e(settled_cnt)} · ' + (f'待到账 {e(pending_cnt)}' if pending_cnt else "本轮追赶已补齐") + '</small>')
    return '<span class="badge badge-ok">空闲就绪</span>' if p.get("enabled") else '<span class="badge badge-muted">已停用</span>'


def connection_summary_html():
    current = ctx()
    listeners = current.listeners or []
    if not listeners:
        return ""
    rows = []
    for item in listeners:
        name = item.get("name")
        title = {"ssh": "SSH 隧道入口", "public": "公网登录入口", "main": "主入口（完整登录）"}.get(name, name)
        transport = "TLS" if item.get("tls") else ("反向代理 HTTPS" if item.get("proxy") else ("回环 HTTP" if name == "ssh" else "HTTP"))
        here = (current.conn or {}).get("kind") == name
        rows.append((
            f'{e(title)}' + (' <span class="badge badge-ok">当前</span>' if here else ""),
            f'<code>{e(item.get("bind"))}:{e(item.get("port"))}</code>',
            e(transport),
        ))
    public = current.public
    if public is not None and not any(i.get("name") == "public" for i in listeners):
        rows.append(("公网登录入口", '<span class="muted">未启用</span>',
                     '<a href="/settings?tab=access">查看开启方法</a>' if can("read") else "—"))
    return '<h3>连接方式</h3>' + table(("入口", "监听", "传输"), rows)


# ---------------------------------------------------------------------------
# Activity feed
# ---------------------------------------------------------------------------


_LOGIN_FAIL_REASONS = {
    "unknown_or_disabled": "账号不存在或已停用",
    "bad_password": "密码错误",
    "bad_or_replayed_totp": "TOTP 动态口令错误或已使用",
    "totp_race_replay": "检测到并发重放 TOTP 动态口令",
}
_LISTENER_TITLES = {
    "public": "公网入口",
    "ssh": "SSH 隧道入口",
    "main": "主入口",
}


def format_audit_summary(event, detail=None, *, username=""):
    """Render an auth_audit_log event into a natural, human-readable Chinese sentence."""
    ev = str(event or "").strip()
    d = detail if isinstance(detail, dict) else {}
    target = str(d.get("target") or "").strip()
    listener = _LISTENER_TITLES.get(str(d.get("listener") or "").strip(), str(d.get("listener") or "").strip())
    role_val = str(d.get("role") or "").strip()
    role_cn = ROLE_TITLES.get(role_val, role_val)

    if ev == "login_ok":
        where = f"经{listener}" if listener else ""
        totp_part = "（已通过 TOTP 校验）" if d.get("totp") else ("（未启用 TOTP）" if "totp" in d else "")
        role_part = f" · 角色 {role_cn}" if role_cn else ""
        return f"{where}登录成功{totp_part}{role_part}"
    if ev == "login_failed":
        raw_reason = str(d.get("reason") or "").strip()
        reason_cn = _LOGIN_FAIL_REASONS.get(raw_reason, raw_reason or "凭据校验未通过")
        return f"登录失败：{reason_cn}"
    if ev == "login_throttled":
        return "触发持久化登录限流，请求已被暂时拒绝"
    if ev == "login_blocked_no_totp":
        where = listener or "公网入口"
        return f"{where}拒绝登录：该账号尚未绑定离线 TOTP 双因素认证"
    if ev == "totp_decrypt_failed":
        where = f"（{listener}）" if listener else ""
        return f"TOTP 密钥解密失败{where}，请核对主密钥 console.key 是否被替换或已轮换"
    if ev == "admin_created":
        totp_cn = "已开启 TOTP" if d.get("totp") else "未开启 TOTP"
        who = target or username or "新账号"
        return f"创建管理员账号 {who}（角色：{role_cn or '管理员'}，{totp_cn}）"
    if ev == "admin_deleted":
        return f"永久删除管理员账号 {target or '—'} 并注销其活跃会话"
    if ev == "password_changed":
        return f"更新账号 {target or username or '—'} 的登录密码，并注销其他设备会话"
    if ev == "totp_rotated":
        who = target or username or "—"
        if d.get("verified") is True:
            return f"完成账号 {who} 的两阶段 TOTP 校验绑定，并注销其他设备会话"
        return f"启用或重置账号 {who} 的离线 TOTP 密钥，并注销其他设备会话"
    if ev == "totp_disabled":
        return f"关闭账号 {target or username or '—'} 的离线 TOTP 双因素认证，并注销其他设备会话"
    if ev == "console_key_rotated":
        cnt = d.get("reencrypted_totp_users")
        suffix = f"（同步重加密 {cnt} 个管理员 TOTP 密钥）" if cnt is not None else ""
        return f"原子轮换主密钥 console.key 并吊销旧 SSH 会话{suffix}"
    if ev == "console_key_rotate_rolled_back":
        cnt = d.get("reencrypted_totp_users")
        suffix = f"（恢复 {cnt} 个 TOTP 密文）" if cnt is not None else ""
        return f"主密钥轮换落盘失败，已自动回滚数据库 TOTP 密文{suffix}"
    if ev == "bootstrap_token_issued":
        ttl = d.get("ttl")
        ttl_txt = f"（有效期 {fmt_duration(ttl)}）" if isinstance(ttl, (int, float)) and ttl > 0 else ""
        return f"签发一次性公网初始化令牌{ttl_txt}"
    if ev == "user_disabled":
        return f"停用管理员账号 {target or '—'} 并注销其活跃会话"
    if ev == "user_updated":
        parts = []
        if role_cn:
            parts.append(f"角色设为 {role_cn}")
        if d.get("disabled") is False:
            parts.append("恢复启用")
        elif d.get("disabled") is True:
            parts.append("设为停用")
        tail = "，".join(parts)
        return f"更新管理员账号 {target or '—'}" + (f"（{tail}）" if tail else "")
    if ev == "session_revoked":
        prefix = str(d.get("prefix") or "").strip()
        cnt = d.get("count")
        bits = []
        if prefix:
            bits.append(f"会话前缀 {prefix}")
        if cnt is not None:
            bits.append(f"共 {cnt} 条")
        return "踢出指定登录会话" + (f"（{'，'.join(bits)}）" if bits else "")
    if ev == "bulk_sessions_revoked":
        cnt = d.get("count")
        return f"批量吊销其他设备登录会话（共 {cnt} 条）" if cnt is not None else "批量吊销其他设备登录会话"
    if ev == "ssh_sessions_revoked":
        return "吊销全部 SSH 隧道会话，所有隧道需重新打开登录"
    if ev == "logout":
        return "退出登录并注销当前会话"
    if ev == "credential_import":
        prov = provider_title(d.get("provider")) if d.get("provider") else ""
        total = d.get("total")
        ok = d.get("ok")
        failed = d.get("failed")
        prefix = f"批量导入 {prov} 凭据" if prov else "批量导入凭据"
        if total is not None:
            return f"{prefix}：共 {total} 条，成功 {ok or 0} 条，失败 {failed or 0} 条"
        return prefix
    if ev == "settings_changed":
        section = str(d.get("section") or "").strip()
        if section == "alerts":
            st_txt = "已启用" if d.get("enabled") else "已关闭"
            ch_key = str(d.get("channel") or "").strip()
            ch_txt = ALERT_CHANNELS.get(ch_key, ch_key) if ch_key else ""
            extra = f"（状态：{st_txt}" + (f"，通道：{ch_txt}" if ch_txt else "") + "）"
            return f"修改外发告警配置{extra}"
        return "修改系统设置"
    if ev == "console_error":
        method = str(d.get("method") or "HTTP").strip()
        path = str(d.get("path") or "/").strip()
        err_type = str(d.get("error_type") or "Exception").strip()
        return f"处理 {method} {path} 时发生服务端内部异常（{err_type}）"
    if ev == "console_action":
        title = str(d.get("title") or "").strip()
        action = str(d.get("action") or "").strip()
        if action == "/settings/alerts":
            return "修改外发告警通知配置"
        if action == "/settings/alerts/test":
            return "发送测试外发告警"
        head = title or action or "执行控制台操作"
        bits = []
        if d.get("name"):
            bits.append(f"账号 {short_account_id(str(d['name']))}")
        if d.get("provider"):
            bits.append(f"厂商 {provider_title(d['provider'])}")
        if d.get("count") not in (None, ""):
            bits.append(f"数量 {d['count']}")
        if d.get("mode"):
            bits.append(f"模式 {d['mode']}")
        if d.get("op") and d.get("key"):
            val_txt = f"={d['value']}" if d.get("value") not in (None, "") else ""
            bits.append(f"切换 {d['key']}{val_txt}")
        return head + (f"（{' · '.join(bits)}）" if bits else "")

    base = str(d.get("title") or AUDIT_EVENTS.get(ev, ev) or "安全审计事件")
    if target:
        return f"{base}（目标：{target}）"
    return base


def format_audit_detail_html(event, detail=None, *, username=""):
    """Render humanized Chinese summary plus collapsible sanitized JSON details."""
    d = detail if isinstance(detail, dict) else {}
    summary = format_audit_summary(event, d, username=username)
    out = f'<div class="audit-summary">{e(summary)}</div>'
    if d:
        raw_json = redact_secrets(json.dumps(d, ensure_ascii=False, indent=2))
        out += (
            '<details class="audit-raw"><summary>原始记录（JSON）</summary>'
            f'<pre class="audit-json">{e(raw_json)}</pre></details>'
        )
    return out


def collect_activity(db, *, limit=100, window_hours=24, principal=None, kinds=None, provider=None, account=None,
                     names=None, accounts_rows=None, offset=0):
    ref_ts = now()
    since = ref_ts - int(window_hours) * 3600
    cap = max(50, limit + offset)
    if names is None:
        if accounts_rows is not None:
            names = {
                r["name"]: (format_account_display(r, r.get("snap") or {}), r.get("provider"))
                for r in accounts_rows if isinstance(r, dict) and r.get("name")
            }
        else:
            names = _account_names(db)
    wanted = set(kinds) if kinds else set(LOG_KINDS) - {"collect"}
    show_auth = principal is None or principal.can("admin")
    show_ops = principal is None or principal.can("read")
    items = []

    def keep(acct):
        if account and acct != account:
            return False
        if provider and names.get(acct, (None, None))[1] != provider:
            return False
        return True

    if wanted & {"wake", "redeem"}:
        if account:
            act_sql = """SELECT id, account, kind, target, state, outcome, attempts, attempted_at, created_at, context
                         FROM actions WHERE COALESCE(attempted_at, created_at)>=%s AND account=%s
                         ORDER BY id DESC LIMIT %s"""
            act_args = (since, account, cap)
        else:
            act_sql = """SELECT id, account, kind, target, state, outcome, attempts, attempted_at, created_at, context
                         FROM actions WHERE COALESCE(attempted_at, created_at)>=%s
                         ORDER BY id DESC LIMIT %s"""
            act_args = (since, cap)
        for r in _safe_rows(db, act_sql, act_args):
            kind = r.get("kind")
            if kind not in wanted or not keep(r.get("account")):
                continue
            at = r.get("attempted_at") or r.get("created_at") or 0
            context = r.get("context") if isinstance(r.get("context"), dict) else {}
            outcome = r.get("outcome")
            tone = "crit" if outcome in ("failed", "invalid_model", "noCredit", "timeout", "account_unavailable") else (
                "warn" if outcome in ("account_trashed", "stopped_by_operator", "auth_required") else
                ("ok" if outcome in ("sent", "advanced", "reset", "ok", "alreadyRedeemed", "observed_redeemed") else "info"))
            reason = ""
            if kind == "redeem" and context.get("program") == "cedar_ember":
                reason = "Claude 限额重置 · " + ("手动使用" if context.get("manual") else LABELS.get(context.get("reason"), "等待可用"))
            elif kind == "redeem":
                reason = (LABELS.get(context.get("smart_reason"), "") if context.get("smart_reason")
                          else ("手动提前兑换" if context.get("manual") or context.get("manual_early") else "临期自动兑换"))
            elif context.get("model"):
                reason = " · ".join(str(v) for v in (context.get("model"), context.get("effort")) if v)
            items.append({
                "at": at, "kind": kind, "tone": tone, "account": r.get("account"),
                "title": f'{LABELS.get(kind, kind)} · {r.get("target") or ""}',
                "detail": " · ".join(x for x in (LABELS.get(r.get("state"), r.get("state")),
                                                 LABELS.get(outcome, outcome) if outcome else "", reason) if x),
            })
    if "collect" in wanted:
        if account:
            snap_sql = """SELECT id, account, at, reason FROM snapshots WHERE at>=%s AND account=%s
                          ORDER BY id DESC LIMIT %s"""
            snap_args = (since, account, cap)
        else:
            snap_sql = """SELECT id, account, at, reason FROM snapshots WHERE at>=%s
                          ORDER BY id DESC LIMIT %s"""
            snap_args = (since, cap)
        for r in _safe_rows(db, snap_sql, snap_args):
            if not keep(r.get("account")):
                continue
            items.append({"at": r.get("at") or 0, "kind": "collect", "tone": "muted", "account": r.get("account"),
                          "title": SNAPSHOT_REASONS.get(r.get("reason"), r.get("reason") or "采集"), "detail": "额度快照已更新"})
    if "reset" in wanted:
        if account:
            rst_sql = """SELECT * FROM global_reset_events
                         WHERE detected_at>=%s AND (
                             trigger_account=%s
                             OR verifier_account=%s
                             OR detail->>'workspace_verifier_account'=%s
                             OR detail->>'global_verifier_account'=%s
                             OR COALESCE(detail->'settled_accounts', '[]'::jsonb) ? %s
                         )
                         ORDER BY id DESC LIMIT %s"""
            rst_args = (since, account, account, account, account, account, cap)
        else:
            rst_sql = """SELECT * FROM global_reset_events WHERE detected_at>=%s
                         ORDER BY id DESC LIMIT %s"""
            rst_args = (since, cap)
        for r in _safe_rows(db, rst_sql, rst_args):
            if provider and r.get("provider") != provider:
                continue
            detail = r.get("detail") if isinstance(r.get("detail"), dict) else {}
            settled_list = detail.get("settled_accounts") if isinstance(detail.get("settled_accounts"), list) else []
            if account:
                related = {
                    r.get("trigger_account"),
                    r.get("verifier_account"),
                    detail.get("workspace_verifier_account"),
                    detail.get("global_verifier_account"),
                    *settled_list,
                }
                if account not in related:
                    continue
            settled = len(settled_list) if "settled_accounts" in detail else r.get("affected_accounts")
            outcome = r.get("outcome")
            bits = [
                f"已观测重置 {settled or 0}",
                f"已安排巡检 {len(detail.get('refreshed_accounts') or [])}",
            ]
            ws_at = detail.get("workspace_confirmed_at")
            ws_ver = detail.get("workspace_verifier_account")
            gl_at = detail.get("global_confirmed_at")
            gl_ver = detail.get("global_verifier_account")
            if ws_at:
                bits.append(f"工作区确认 {fmt(ws_at)}" + (f"（{ws_ver}）" if ws_ver else ""))
            if gl_at and (ws_at or gl_ver):
                bits.append(f"全球确认 {fmt(gl_at)}" + (f"（{gl_ver}）" if gl_ver else ""))
            items.append({
                "at": r.get("confirmed_at") or r.get("detected_at") or 0, "kind": "reset",
                "tone": "ok" if outcome == "confirmed_global_reset" else ("warn" if outcome in ("workspace_reset_confirmed", "unconfirmed_scope") else "info"),
                "account": r.get("trigger_account"),
                "title": f'{provider_title(r.get("provider"))} · {LABELS.get(outcome, outcome)}',
                "detail": " · ".join(bits),
            })
    if "job" in wanted and not account and not provider:
        for r in _safe_rows(db, "SELECT * FROM job_runs WHERE started_at>=%s ORDER BY id DESC LIMIT %s", (since, cap)):
            res = r.get("result")
            items.append({"at": r.get("started_at") or 0, "kind": "job", "tone": "crit" if res in ("failed", "timeout") else "muted",
                          "account": None, "title": f'扩展任务 · {r.get("job")}', "detail": LABELS.get(res, res) or ""})
    if wanted & {"op", "auth"} and (show_ops or show_auth):
        if account:
            aud_sql = """SELECT * FROM auth_audit_log WHERE at>=%s AND detail->>'name'=%s
                         ORDER BY id DESC LIMIT %s"""
            aud_args = (since, account, cap)
        else:
            aud_sql = "SELECT * FROM auth_audit_log WHERE at>=%s ORDER BY id DESC LIMIT %s"
            aud_args = (since, cap)
        for r in _safe_rows(db, aud_sql, aud_args):
            event = r.get("event") or ""
            detail = r.get("detail") if isinstance(r.get("detail"), dict) else {}
            is_op = event in ("console_action", "credential_import")
            kind = "op" if is_op else "auth"
            if kind not in wanted or (kind == "auth" and not show_auth):
                continue
            target_acct = detail.get("name")
            if (account or provider) and not (target_acct and keep(target_acct)):
                if not (provider and detail.get("provider") == provider and not account):
                    continue
            if event == "console_action":
                title = detail.get("title") or detail.get("action") or "控制台操作"
            else:
                title = AUDIT_EVENTS.get(event, event)
            human_desc = format_audit_summary(event, detail, username=r.get("username") or "")
            items.append({
                "at": r.get("at") or 0, "kind": kind,
                "tone": "crit" if event in ("login_failed", "login_throttled", "login_blocked_no_totp", "totp_decrypt_failed", "console_error") else ("ok" if event == "login_ok" else "info"),
                "account": target_acct, "title": title,
                "detail": f'{r.get("username") or "—"} · {r.get("client_ip") or "—"} · {human_desc}',
            })
    items.sort(key=lambda it: it["at"], reverse=True)
    return items[offset:offset + limit]


def activity_list_html(items, ref_ts, *, compact=False, names=None):
    if not items:
        return empty("所选时间范围内暂无动态", "activity")
    names = names or {}
    lis = []
    for it in items:
        kind_title, kind_icon, _tone = LOG_KINDS.get(it["kind"], ("事件", "info", "info"))
        who = _acct_link(it.get("account"), names) if it.get("account") and names else (
            f'<a href="/account?{e(urlencode({"name": it["account"]}))}">{e(it["account"])}</a>' if it.get("account") else "")
        sub = " · ".join(x for x in (who, e(it.get("detail") or "")) if x)
        lis.append(
            f'<li><div class="t-when"><b>{e(fmt_ago(it["at"], ref_ts))}</b>{e(fmt_short(it["at"]))}</div>'
            f'<span class="t-dot {e(it.get("tone") or "info")}"></span>'
            f'<div class="t-body"><div class="t-title"><span class="log-kind">{icon(kind_icon)}{e(kind_title)}</span> {e(it["title"])}</div>'
            f'<div class="t-sub">{sub}</div></div></li>'
        )
    return f'<ul class="timeline">{"".join(lis)}</ul>'


def activity_page(db, csrf, params, *, devices, imports, principal=None):
    ref_ts = now()
    names = _account_names(db)
    raw_kinds = [k for k in (params.get("kinds") or "").split(",") if k in LOG_KINDS]
    provider = params.get("provider") if params.get("provider") in PROVIDERS else ""
    account = (params.get("account") or "").strip()[:80]
    try:
        hours = int(params.get("hours") or setting("log_window_hours", 24) or 24)
    except ValueError:
        hours = 24
    hours = max(1, min(hours, 720))
    try:
        offset = max(0, int(params.get("offset") or 0))
    except ValueError:
        offset = 0
    try:
        refresh = int(params.get("refresh") if params.get("refresh") is not None else (setting("auto_refresh", 0) or 0))
    except ValueError:
        refresh = 0
    size = 60
    items = collect_activity(db, limit=size + 1, window_hours=hours, principal=principal, kinds=raw_kinds or None,
                             provider=provider or None, account=account or None, names=names, offset=offset)

    base = {"kinds": ",".join(raw_kinds), "provider": provider, "account": account, "hours": hours,
            "refresh": params.get("refresh", "")}

    def href(**changes):
        merged = {k: v for k, v in base.items() if v not in ("", None)}
        for k, v in changes.items():
            if v in ("", None):
                merged.pop(k, None)
            else:
                merged[k] = v
        return "/activity?" + urlencode(merged)

    visible_kinds = [k for k in LOG_KINDS if k != "auth" or (principal is None or principal.can("admin"))]
    kind_chips = [chip(href(kinds=None), "重要事件（不含采集）", active=not raw_kinds)]
    for k in visible_kinds:
        on = k in raw_kinds
        nxt = [x for x in raw_kinds if x != k] if on else raw_kinds + [k]
        kind_chips.append(chip(href(kinds=",".join(nxt) or None), LOG_KINDS[k][0], active=on))
    kind_chips.append(chip(href(kinds=",".join(LOG_KINDS)), "全部（含采集）", active=set(raw_kinds) >= set(LOG_KINDS) - {"auth"} and len(raw_kinds) >= 6))
    prov_chips = [chip(href(provider=None), "全部厂商", active=not provider)] + [
        chip(href(provider=p), provider_title(p), active=provider == p) for p in PROVIDERS]
    win_chips = [chip(href(hours=h), t, active=hours == h) for h, t in WINDOWS]
    refresh_chips = [chip(href(refresh=0), "手动", active=refresh == 0)] + [
        chip(href(refresh=s), f"{s} 秒", active=refresh == s) for s in (10, 30, 60)]
    account_note = ""
    if account:
        account_note = (f'<div class="filter-row"><span class="chip-label">账号</span>{_acct_link(account, names)}'
                        f'<a class="chip" href="{e(href(account=None))}">清除账号筛选 ✕</a></div>')
    filters = (
        '<section class="card filter-bar">'
        f'<div class="filter-row"><span class="chip-label">类型</span>{"".join(kind_chips)}</div>'
        f'<div class="filter-row"><span class="chip-label">厂商</span>{"".join(prov_chips)}</div>'
        f'<div class="filter-row"><span class="chip-label">时间</span>{"".join(win_chips)}</div>'
        f'<div class="filter-row"><span class="chip-label">自动刷新</span>{"".join(refresh_chips)}</div>'
        f'{account_note}</section>'
    )

    # In-progress panel
    pending = _safe_rows(db, """SELECT account, kind, target, state, due_at, attempts, outcome FROM actions
                                WHERE state IN ('pending','dispatching','observe','verify')
                                ORDER BY due_at LIMIT 40""")
    pending_rows = [(
        _acct_link(r.get("account"), names), label(r.get("kind")), e(r.get("target")),
        f'<span class="badge badge-{"info" if r.get("state") in ("dispatching", "verify") else "muted"}">{label(r.get("state"))}</span>',
        f'{e(fmt_short(r.get("due_at")))}<br><small class="muted">{e(fmt_rel(r.get("due_at"), ref_ts) if (r.get("due_at") or 0) > ref_ts else "到期执行中")}</small>',
    ) for r in pending if "kind" in r]
    due_rows = _safe_rows(db, """SELECT name, provider, status, due_at, last_seen, enabled, trashed_at FROM accounts
                                 WHERE enabled AND trashed_at IS NULL ORDER BY due_at LIMIT 8""")
    next_checks = [(
        _acct_link(r.get("name"), names), prov_badge(r.get("provider")),
        f'<span class="nowrap">{e(fmt_rel(r.get("due_at"), ref_ts) or "立即")}</span><br><small class="muted nowrap">{e(fmt_short(r.get("due_at")))}</small>',
        f'<small class="nowrap">{e(fmt_ago(r.get("last_seen"), ref_ts))}</small>',
    ) for r in due_rows if r.get("name") and not r.get("trashed_at")]
    sessions = []
    with devices.lock:
        snapshot = {k: dict(v) for k, v in devices.sessions.items()}
    for slot, entry in snapshot.items():
        st = entry.get("status")
        if st not in ("starting", "waiting", "verifying", "success", "failed"):
            continue
        sessions.append((_acct_link(slot, names), e({"browser": "ChatGPT OAuth", "google": "Google OAuth", "device": "设备码"}.get(entry.get("mode"), entry.get("mode") or "—")),
                         f'<span class="badge badge-{"ok" if st == "success" else "err" if st == "failed" else "info"}">{label(st)}</span>',
                         e(entry.get("detail") or "")))
    jobs = imports.recent()
    job_rows = [(
        f'<a href="/import-job?id={e(j["id"])}">#{e(j["id"])}</a>', prov_badge(j["provider"]),
        progress_bar(j["ok"], j["failed"], 0, j["total"]) + f'<small class="muted">{j["done"]}/{j["total"]} · 成功 {j["ok"]} · 失败 {j["failed"]}</small>',
        label(j["status"]),
    ) for j in jobs]
    probes = _safe_rows(db, "SELECT * FROM probe_policies ORDER BY provider")
    probe_rows = [(prov_badge(p.get("provider")), f'<span class="nowrap">{e(fmt_ago(p.get("last_probe_at"), ref_ts))}</span>',
                   probe_stage_text(p, p.get("state") if isinstance(p.get("state"), dict) else {})) for p in probes if p.get("provider")]

    progress_html = (
        '<div class="grid-2">'
        + card(f"进行中的调度任务（{len(pending_rows)}）",
               table(("账号", "操作", "目标", "状态", "计划时间"), pending_rows) if pending_rows else empty("没有排队中的唤醒或兑换任务", "check"),
               ico="zap")
        + card("即将进行的额度检查", table(("账号", "厂商", "下次检查", "上次采集"), next_checks) if next_checks else empty("暂无启用的账号", "clock"),
               ico="clock")
        + '</div><div class="grid-3">'
        + card("登录会话", table(("槽位", "方式", "状态", "说明"), sessions) if sessions else empty("当前没有进行中的登录会话", "key"), ico="key")
        + card("批量导入任务", table(("任务", "厂商", "进度", "状态"), job_rows) if job_rows else empty("本进程暂无导入任务", "upload"), ico="upload")
        + card("全球重置探测", table(("厂商", "最近探测", "阶段"), probe_rows) if probe_rows else empty("暂无探测策略", "globe"), ico="globe")
        + '</div>'
    )
    log_html = activity_list_html(items[:size], ref_ts, names=names)
    nav = []
    if offset:
        nav.append(f'<a class="btn btn-sec btn-sm" href="{e(href(offset=max(0, offset - size)))}">较新</a>')
    if len(items) > size:
        nav.append(f'<a class="btn btn-sec btn-sm" href="{e(href(offset=offset + size))}">更早</a>')
    log_card = card(f"日志（最近 {dict(WINDOWS).get(hours, str(hours) + ' 小时')}）", log_html
                    + (f'<div class="btn-row" style="margin-top:10px">{"".join(nav)}</div>' if nav else ""),
                    ico="list", sub="合并展示唤醒、兑换、全球重置判定、额度采集、扩展任务、控制台操作与安全审计事件。")
    stage = '<div class="section-title">最近的更新进度</div>' + progress_html + '<div class="section-title">日志</div>' + filters + log_card
    return page("动态与日志", stage, wide=True, active="activity", refresh=refresh,
                subtitle="实时查看调度进度、登录与导入任务以及完整的运行与审计日志。",
                actions=f'<a class="btn btn-sm btn-sec" href="{e(href())}">{icon("refresh")}刷新</a>')


# ---------------------------------------------------------------------------
# Login & import hub
# ---------------------------------------------------------------------------


def _method_card(anchor, ico_name, title, desc, tags, *, disabled=False):
    tag_html = "".join(badge(t, tone) for t, tone in tags)
    href = f' href="#{e(anchor)}"' if anchor else ""
    tag_name = "a" if anchor else "div"
    go_txt = "查看说明 →" if disabled else "前往配置 →"
    go_html = f'<span class="method-go">{go_txt}</span>' if anchor else ""
    aria_dis = ' aria-disabled="true"' if disabled else ""
    return (f'<{tag_name} class="method-card{" disabled" if disabled else ""}"{href}{aria_dis}>'
            f'<div class="method-top"><span class="method-ico">{icon(ico_name)}</span><span class="method-name">{e(title)}</span></div>'
            f'<div class="method-desc">{e(desc)}</div>'
            f'<div class="method-foot"><div class="method-tags">{tag_html}</div>{go_html}</div></{tag_name}>')


def _cockpit_matrix(provider):
    yes, no = '<span class="ok-txt">✓</span>', '<span class="crit-txt">✗</span>'
    cli = "/usr/local/bin/quota-refresh"
    if provider == "codex":
        rows = (
            ("官方登录（临时官方客户端）", yes, f"网页 OAuth（官方 client_id + PKCE）；运行器终端 <code>{cli} login --browser</code>"),
            ("OAuth 授权", yes, f"{yes} 单个 / 批量（单次最多 20 个，共享回调端口按 state 路由）"),
            ("Token 导入", yes, f"{yes} refresh_token / auth.json，单个与批量（逐个核验，失败自动回滚）"),
            ("本地导入（本机客户端 / 多实例）", yes, f"{yes} 经 SSH：<code>quota-refresh.ps1</code> / <code>quota-refresh.sh sync-local</code> 或 <code>import-auth</code>"),
            ("文件导入", yes, f"{yes} 网页多文件上传（auth.json、Cockpit 导出等）"),
            ("设备码登录", "—", f"{yes} 备选（需在 ChatGPT 安全设置开启）"),
            ("API Key", yes, f"{no} API Key 没有订阅额度窗口，无法用于额度调度"),
        )
    elif provider == "claude":
        rows = (
            ("OAuth 授权", yes, f"{yes} 单个 / 批量（Claude 官方 client_id + PKCE，授权后粘贴 <code>code#state</code>）"),
            ("Claude Code CLI 本地同步", yes, f"{yes} 经 SSH：<code>quota-refresh.ps1</code> / <code>quota-refresh.sh sync-local</code>（读取 <code>~/.claude/.credentials.json</code>）"),
            ("JSON / 文件导入", yes, f"{yes} <code>.credentials.json</code>、Cockpit 导出账号数组、每行一个 <code>sk-ant-ort01-</code> refresh_token，支持多文件"),
            ("运行器终端登录", "—", f"{yes} <code>{cli} login</code> 调用官方 <code>claude auth login</code>"),
            ("桌面端登录（Claude Desktop Cookie 快照）", yes, f"{no} 网页 Cookie 不是 OAuth 凭据、无法读取订阅额度接口，请改用网页 OAuth"),
            ("setup-token 长期令牌", "—", f"{no} <code>sk-ant-oat</code> 只有推理权限，无法读取额度与限额重置"),
            ("API Key / 第三方网关", yes, f"{no} 按用量计费，没有 5h / 周额度窗口与限额重置"),
        )
    else:
        rows = (
            ("OAuth 授权", yes, f"{yes} 单个 / 批量（Google 官方 PKCE，SSH 隧道自动回调）"),
            ("刷新令牌（批量）", yes, f"{yes} 每行一个 <code>1//...</code> 或 <code>[{{email, refresh_token}}]</code>"),
            ("导入本地 IDE 客户端", yes, f"{yes} 经 SSH：<code>quota-refresh.ps1</code> / <code>quota-refresh.sh sync-local</code>"),
            ("导入 Antigravity Tools", yes, f"{yes} 上传 <code>~/.antigravity_tools/accounts/*.json</code>"),
            ("从插件导入（Cockpit 扩展）", yes, f"{yes} 上传 / 粘贴导出的账号 JSON"),
            ("从本地文件导入", yes, f"{yes} 网页多文件上传（单次最多 20 个文件、50 个账号）"),
            ("JSON 粘贴", yes, f"{yes} antigravity-oauth-token / 单账号或多账号 JSON"),
        )
    return table(("登录方式", "Cockpit", "本工具"), rows)


def google_setup_notice():
    return alert(e(login.GOOGLE_OAUTH_SETUP_HINT)
                 + ' 可使用下方凭据导入（刷新 Google 令牌仍需配置客户端），或通过运行器 CLI 登录。', "warn")


def connect_page(db, csrf, params, *, devices, imports, principal=None, fetch_rows=None):
    ref_ts = now()
    provider = params.get("provider") if params.get("provider") in PROVIDERS else "codex"
    is_admin = principal is None or principal.can("admin")
    via_public = (ctx().conn or {}).get("kind") == "public"
    title = provider_title(provider)
    rows = fetch_rows(db) if fetch_rows else []
    slots = [r for r in rows if r.get("provider") == provider and r.get("status") == "awaiting_login" and not r.get("trashed_at")]
    with devices.lock:
        live = {k: dict(v) for k, v in devices.sessions.items()}

    notices = ""
    if params.get("cleaned"):
        notices += alert(f"已清理 {e(params.get('cleaned'))} 个空闲待授权槽位。", "ok")
    if params.get("dismissed"):
        notices += alert("已关闭不需要的授权链接。", "ok")
    conn_note = (
        alert("当前通过<b>公网入口</b>访问：网页 OAuth 授权完成后，浏览器会跳转到本机回调地址（127.0.0.1:1455）并显示无法连接，这是正常的，"
              "复制地址栏完整链接粘贴回本页即可完成登录；本机会话同步需在已配置 SSH 的电脑上执行。", "info")
        if via_public else
        alert("当前通过<b>SSH 隧道</b>访问：Codex 与 Antigravity 网页授权将复用当前管理台回环端口自动完成回调，"
              "自动核验额度并直接跳回账号页或批量进度页；Claude 授权后粘贴 <code>code#state</code> 即可。", "ok")
    )
    active_sessions = devices.active_waiting_groups() if hasattr(devices, "active_waiting_groups") else []
    active_banner = ""
    if active_sessions:
        batch_groups = {}
        singles = []
        for s_item in active_sessions:
            ret = s_item.get("return_to") or ""
            if ret.startswith("/batch-login?"):
                batch_groups.setdefault(ret, []).append(s_item)
            else:
                singles.append(s_item)
        resume_bits = []
        back_connect = f"/connect?provider={provider}&dismissed=1"
        for ret_url, grp in batch_groups.items():
            prov_label = provider_title(grp[0].get("provider") or provider)
            grp_slots = ",".join(it["slot"] for it in grp if it.get("slot"))
            dismiss_form = form(
                "/login-cancel",
                field("names", grp_slots) + field("drop_pending", "1") + field("back", back_connect)
                + f'<button class="icon-btn dismiss-btn" data-tip="关闭这组未完成的授权链接" aria-label="关闭这组授权链接">{icon("x")}</button>',
                csrf,
                cls="qs-form",
            )
            resume_bits.append(
                f'<span class="split-pill"><a class="btn btn-sm" href="{e(ret_url)}">{icon("link")}继续 {e(prov_label)} 批量授权（剩余 {len(grp)} 个）</a>'
                f'{dismiss_form}</span>'
            )
        for s_item in singles[:5]:
            s_url = s_item.get("url") or ""
            s_slot = s_item.get("slot") or ""
            dismiss_form = form(
                "/login-cancel",
                field("drop_pending", "1") + field("back", back_connect)
                + f'<button class="icon-btn dismiss-btn" data-tip="关闭此授权链接" aria-label="关闭此授权链接">{icon("x")}</button>',
                csrf,
                s_slot,
                cls="qs-form",
            )
            if s_url:
                target_attr = "" if s_item.get("auto_callback") else ' target="_blank" rel="noreferrer"'
                copy_el = copy_btn(s_url, "复制链接", cls="icon-btn copy-btn", tip_text="复制授权链接到剪贴板", icon_only=True)
                resume_bits.append(
                    f'<span class="split-pill"><a class="btn btn-sm btn-sec" href="{e(s_url)}"{target_attr}>{icon("link")}继续授权 <code>{e(short_account_id(s_slot))}</code></a>'
                    f'{copy_el}{dismiss_form}</span>'
                )
            else:
                resume_bits.append(
                    f'<span class="split-pill"><a class="btn btn-sm btn-sec" href="/account?{e(urlencode({"name": s_slot}))}#login">查看 <code>{e(short_account_id(s_slot))}</code></a>'
                    f'{dismiss_form}</span>'
                )
        active_banner = alert(
            f'<strong>当前有 {len(active_sessions)} 个进行中的授权链接尚未用完</strong>，可直接继续完成，无需重新生成：'
            f'<div class="btn-row" style="margin-top:8px">{"".join(resume_bits)}</div>',
            "info",
            "key",
        )
    provider_tabs = tabs(tuple((p, provider_title(p), f"/connect?provider={p}", None) for p in PROVIDERS), provider)

    if provider == "codex":
        methods = [
            _method_card("oauth", "globe", "ChatGPT 网页授权", "官方 OAuth + PKCE 网页授权；支持单个与批量（最多 20 个）。",
                         [("推荐", "ok"), ("批量", "info"), ("SSH / 公网", "muted")]),
            _method_card("import", "upload", "凭据批量导入", "粘贴 refresh_token、auth.json、Cockpit 导出，或上传多个 JSON 文件。",
                         [("批量", "info"), ("快捷导入", "teal")]),
            _method_card("sync", "monitor", "本机会话同步", "把本机 Codex 客户端已登录的会话经 SSH 安全同步到服务器。",
                         [("SSH", "muted"), ("零操作", "teal")]),
            _method_card("cli", "terminal", "运行器终端 / 设备码", "在服务器终端调用官方 CLI 登录，或使用设备码作为最后备选。",
                         [("备选", "amber")]),
            _method_card("unsupported", "x", "API Key", "API Key 没有订阅 5h / 周额度窗口，不适用于额度调度。",
                         [("不支持", "err")], disabled=True),
        ]
    elif provider == "claude":
        methods = [
            _method_card("oauth", "globe", "Claude 网页授权", "官方 OAuth + PKCE（与 claude auth login 相同），授权后粘贴 code#state；支持批量。",
                         [("推荐", "ok"), ("批量", "info"), ("SSH / 公网", "muted")]),
            _method_card("import", "upload", "凭据 / 文件导入", "粘贴 .credentials.json、Cockpit 导出或 sk-ant-ort01- 刷新令牌，可多文件上传。",
                         [("批量", "info"), ("快捷导入", "teal")]),
            _method_card("sync", "monitor", "Claude Code 本机同步", "读取本机 ~/.claude/.credentials.json 并经 SSH 同步到服务器。",
                         [("SSH", "muted"), ("零操作", "teal")]),
            _method_card("cli", "terminal", "运行器终端登录", "在服务器终端执行官方 claude auth login。", [("备选", "amber")]),
            _method_card("unsupported", "x", "API Key / setup-token", "按量计费或仅推理权限的令牌无法读取订阅额度与限额重置。",
                         [("不支持", "err")], disabled=True),
        ]
    else:
        methods = [
            _method_card("oauth", "globe", "Google 网页授权", "官方 OAuth + PKCE，SSH 隧道下自动回调完成；支持批量。",
                         [("推荐", "ok"), ("批量", "info"), ("SSH / 公网", "muted")]),
            _method_card("import", "upload", "刷新令牌 / 文件导入", "每行一个 1//... 令牌，或上传 Antigravity Tools、Cockpit 导出的 JSON。",
                         [("批量", "info"), ("快捷导入", "teal")]),
            _method_card("sync", "monitor", "本机客户端同步", "读取本机 Antigravity IDE / CLI 登录会话并经 SSH 同步。",
                         [("SSH", "muted"), ("零操作", "teal")]),
            _method_card("cli", "terminal", "运行器终端登录", "在服务器终端执行官方 agy 登录流程。", [("备选", "amber")]),
        ]
    google_missing = provider == "antigravity" and not login.google_oauth_configured()
    if google_missing:
        methods[0] = _method_card("oauth", "globe", "Google 网页授权", "请先配置 Google OAuth 客户端。",
                                  [("未配置", "amber")], disabled=True)
    method_grid = card("选择登录方式", f'<div class="method-grid">{"".join(methods)}</div>', ico="key",
                       sub=f"{e(title)} 支持以下方式，均通过官方接口核验额度后才激活；凭据仅保存在服务器隔离目录，不会回显。")

    batch_default = int(setting("batch_count", 2) or 2)
    single_card_body = (
        form(
            "/add",
            field("provider", provider) + field("runner", RUNNER) + field("then", "login") + field("view", "auth")
            + '<div class="form-grid"><label>备注标签（选填）<input name="label" maxlength="80" placeholder="如：主力 / 个人 / 工作区备注"></label></div>'
            + f'<div class="form-actions"><button>{icon("link")}生成 {e(title)} 授权链接</button></div>',
            csrf,
        )
        if is_admin else
        form(
            "/batch-login",
            field("provider", provider) + field("runner", RUNNER) + field("count", "1")
            + '<p class="hint">运维角色将优先复用空闲待授权槽位（新增槽位需管理员权限）。</p>'
            + f'<div class="form-actions"><button>{icon("link")}生成 {e(title)} 授权链接</button></div>',
            csrf,
        )
    )
    oauth_body = (
        '<div class="auth-mode-grid">'
        '<div class="auth-mode-card primary">'
        '<div class="auth-mode-head"><h3>单个账号授权</h3><span class="badge badge-teal">默认</span></div>'
        '<p class="hint" style="margin:0">生成单条授权链接，可直接点击打开或一键复制到其他浏览器 / 无痕窗口完成登录。</p>'
        + single_card_body
        + '</div>'
        '<div class="auth-mode-card">'
        '<div class="auth-mode-head"><h3>批量生成多条链接</h3><span class="badge badge-muted">可选 · 多账号</span></div>'
        f'<p class="hint" style="margin:0">一次生成多条授权链接（默认 {batch_default} 条，支持 1–20 条），每条均可快捷打开、复制或点「×」关闭。</p>'
        + form("/batch-login",
               field("provider", provider) + field("runner", RUNNER)
               + f'<div class="form-grid"><label>生成数量（1–20）<input type="number" name="count" min="1" max="20" value="{batch_default}" required></label></div>'
               f'<div class="form-actions"><button class="btn-sec">{icon("layers")}批量生成 {e(title)} 授权链接</button></div>', csrf)
        + '</div></div>'
        + '<ol class="step-list">'
        + ('<li>点击生成授权链接后，可在链接旁直接点击「打开授权页」或「复制链接」到其他浏览器配置文件 / 无痕窗口登录。</li>'
           '<li>SSH 隧道下复用管理台回环端口自动完成回调并返回刷新后的页面；公网访问时复制浏览器跳转的 <code>http://127.0.0.1:1455/auth/callback?...</code> 粘贴回对应输入框。</li>'
           '<li>服务端通过 PKCE 换取令牌并调用 <code>account/read</code> 只读核验，成功后立即写入最新额度并激活。</li>'
           if provider == "codex" else
           '<li>点击生成授权链接后，可直接打开或复制链接在目标浏览器登录 Claude 并点击 Authorize。</li>'
           '<li>页面会显示 <code>授权码#state</code>，整段复制后粘贴回对应输入框即可。</li>'
           '<li>服务端通过 PKCE 换取令牌并调用只读 <code>/api/oauth/usage</code> 核验后立即写入最新额度并激活。</li>'
           if provider == "claude" else
           '<li>点击生成授权链接后，可在链接旁直接点击「打开授权页」或「复制链接」到其他 Chrome 配置文件 / 无痕窗口登录。</li>'
           '<li>SSH 隧道下复用管理台回环端口自动完成回调并返回刷新后的页面；公网访问时复制页面一次性授权码或回调链接粘贴回对应输入框。</li>'
           '<li>服务端换取 refresh_token 并通过只读 <code>/usage</code> 核验后立即写入最新额度并激活。</li>')
        + '</ol>'
    )
    if google_missing:
        oauth_body = google_setup_notice()
    oauth_card = card(f"{title} 网页授权", oauth_body, ico="globe", id_="oauth")

    if is_admin:
        fmt_hint = (
            "支持：每行一个 ChatGPT OAuth refresh_token；官方 <code>~/.codex/auth.json</code>；Cockpit 导出的账号数组 "
            "<code>[{...}]</code> 或 <code>{\"accounts\": [...]}</code>；JSON Lines。"
            if provider == "codex" else
            "支持：每行一个 Claude OAuth refresh_token（<code>sk-ant-ort01-...</code>）；Claude Code 的 <code>~/.claude/.credentials.json</code>；"
            "Cockpit 导出的账号数组 <code>[{...}]</code>；JSON Lines。<code>sk-ant-oat</code>（setup-token）与 API Key 会被识别并拒绝。"
            if provider == "claude" else
            "支持：每行一个 Google refresh_token（<code>1//...</code>）；<code>[{\"email\":\"...\",\"refresh_token\":\"1//...\"}]</code>；"
            "<code>antigravity-oauth-token</code>；Antigravity Tools 的 <code>accounts/*.json</code>；Cockpit 插件导出 JSON。"
        )
        import_body = (
            f'<p class="hint">{fmt_hint} 单次最多 50 个账号 / 20 个文件；内容只在服务器内存中解析，逐个核验并写入隔离目录，失败条目自动回滚。</p>'
            + form(
                "/import-batch",
                field("provider", provider)
                + '<label style="display:block">粘贴凭据<textarea name="credentials" rows="6" '
                'placeholder="每行一个 refresh_token，或粘贴 JSON（不会回显、不写日志）"></textarea></label>'
                '<div class="form-grid" style="margin-top:8px">'
                '<label>或上传文件（可多选 .json / .txt）<input type="file" name="files" multiple accept=".json,.txt,application/json,text/plain"></label>'
                '<label>新建槽位备注（选填）<input name="label" maxlength="60" placeholder="如：批量导入-12月"></label>'
                '</div>'
                f'<div class="form-actions"><button>{icon("upload")}开始批量导入</button>'
                '<span class="hint">提交后跳转到进度页，可随时取消剩余条目。</span></div>',
                csrf,
                enctype="multipart/form-data",
            )
        )
    else:
        import_body = '<p class="muted">导入凭据会写入新的账号凭据，需要管理员权限。</p>'
    import_card = card("凭据批量导入", import_body, ico="upload", id_="import")

    sync_cmds = (
        "# 任意终端直接运行（已安装 ~/.local/bin/quota-refresh 启动器）\n"
        "quota-refresh list-local\n"
        f"quota-refresh sync-local -Provider {provider}   # Linux/macOS 用 --provider {provider}\n\n"
        "# Windows 完整绝对路径（PowerShell 与 CMD 均可直接执行）\n"
        f'pwsh -NoProfile -File "$env:LOCALAPPDATA\\QuotaRefresh\\quota-refresh.ps1" import-auth -Account {provider} -CredentialFile <绝对路径> -Select <邮箱或#序号>\n\n'
        "# Linux / macOS 完整绝对路径\n"
        f'"$HOME/.local/bin/quota-refresh.sh" import-auth --account {provider} --credential-file <绝对路径> --select <邮箱或#序号>'
    )
    sync_card = card("本机会话同步（SSH）",
                     '<p class="hint">在已配置 SSH 的电脑上执行。脚本只读取本机凭据并在本地裁剪无关字段，经 SSH 管道传输，'
                     '服务器端核验额度后激活；多账号文件可用 <code>-Select</code> / <code>--select</code> 只上传选中的账号。</p>'
                     f'<pre class="cmd-box">{e(sync_cmds)}</pre>', ico="monitor", id_="sync")

    local_slot = next((r["name"] for r in slots if r.get("runner") == RUNNER), None)
    cli_body = (
        '<p class="hint">在运行器终端登录。优先使用下方已有槽位的完整 ID，新增账号时再创建槽位。</p>'
        f'<pre class="cmd-box">sudo -u qrefresh -H /usr/local/bin/quota-refresh status\n'
        f'sudo -u qrefresh -H /usr/local/bin/quota-refresh login {e(local_slot or "SLOT_ID")}{" --browser" if provider == "codex" else ""}</pre>'
    )
    if provider == "codex":
        cli_body += ('<p class="hint">设备码登录需先在 ChatGPT「安全设置」开启设备代码授权（存在钓鱼风险，用完建议关闭），'
                     '可在账号详情页「登录与凭据」中发起。</p>')
    cli_card = card("运行器终端登录", cli_body, ico="terminal", id_="cli")

    slot_rows = []
    back_connect = f"/connect?provider={provider}&dismissed=1"
    for r in slots:
        entry = live.get(r["name"]) or {}
        st = entry.get("status")
        dismiss_btn = (
            form(
                "/login-cancel",
                field("drop_pending", "1") + field("back", back_connect)
                + f'<button class="icon-btn dismiss-btn" data-tip="关闭授权链接并移除未使用的临时槽位" aria-label="关闭此槽位">{icon("x")}</button>',
                csrf,
                r["name"],
                cls="qs-form dismiss-form",
            )
            if (is_admin or st in ("waiting", "starting", "verifying")) else ""
        )
        if google_missing:
            op_html = f'<div class="link-row"><a class="btn btn-sm btn-sec" href="#cli">改用 CLI 登录</a>{dismiss_btn}</div>'
        elif st == "waiting" and entry.get("url"):
            target_attr = "" if entry.get("auto_callback") else ' target="_blank" rel="noreferrer"'
            op_html = (
                f'<div class="link-row"><a class="btn btn-sm" href="{e(entry["url"])}"{target_attr}>{icon("link")}打开授权页</a>'
                f'{copy_btn(entry["url"])}'
                f'<a class="btn btn-sm btn-sec" href="/account?{e(urlencode({"name": r["name"]}))}#login">详情</a>{dismiss_btn}</div>'
            )
        elif r.get("runner") == RUNNER:
            op_html = (
                '<div class="link-row">'
                + form("/login", field("back", f"/connect?provider={provider}") + f'<button class="btn-sm">{icon("link")}生成链接</button>',
                       csrf, r["name"], cls="inline-form")
                + dismiss_btn + '</div>'
            )
        else:
            op_html = f'<div class="link-row"><a class="btn btn-sm btn-sec" href="/account?{e(urlencode({"name": r["name"]}))}#login">去授权</a>{dismiss_btn}</div>'
        slot_rows.append((
            f'<a href="/account?{e(urlencode({"name": r["name"]}))}"><code>{e(short_account_id(r["name"]))}</code></a>'
            + (f' <span class="muted small">{e(r.get("label"))}</span>' if r.get("label") else ""),
            f'<span class="badge badge-{"info" if st in ("waiting", "verifying") else "muted"}">{label(st or "awaiting_login")}</span>',
            op_html,
        ))
    cleanup = (
        confirm_modal(
            modal_id("slots-cleanup", provider),
            "清理空闲槽位",
            f"清理 {title} 空闲待授权槽位",
            f"<p>将彻底移除当前厂商下所有尚未完成登录、且无进行中授权或导入任务的空闲 <code>pending_</code> 槽位。</p>"
            "<p class='muted small'>正在等待回调或已绑定身份的账号不会受影响。</p>",
            form("/slots-cleanup", field("provider", provider) + f'<button class="btn-sm btn-danger">{icon("trash")}确认清理</button>', csrf, cls="inline-form"),
            trigger_cls="btn-sm btn-sec",
            trigger_ico="trash",
            tone="warn",
        )
        if is_admin and slots else ""
    )
    slots_card = card(f"待授权槽位（{len(slots)}）",
                      table(("槽位", "状态", "操作"), slot_rows) if slot_rows else empty("没有待授权槽位", "check"),
                      ico="list", actions=cleanup)
    jobs = [j for j in imports.recent() if j["provider"] == provider]
    job_rows = [(
        f'<a href="/import-job?id={e(j["id"])}">#{e(j["id"])}</a>',
        progress_bar(j["ok"], j["failed"], 0, j["total"]),
        f'<small>{j["done"]}/{j["total"]} · 成功 {j["ok"]} · 失败 {j["failed"]}</small>',
        label(j["status"]),
    ) for j in jobs]
    jobs_card = card("最近导入任务", table(("任务", "进度", "统计", "状态"), job_rows) if job_rows else empty("暂无导入任务", "upload"), ico="upload")

    unsupported = ""
    if provider == "claude":
        unsupported = card("不支持的方式", '<p class="hint"><b>API Key</b>、第三方 API 网关按调用量计费；<code>claude setup-token</code> 生成的长期令牌只有推理权限；'
                           'Claude Desktop 的网页 Cookie 快照也不是 OAuth 凭据。它们都无法读取订阅的 5h / 周额度与限额重置，导入时会被识别并拒绝。</p>',
                           ico="x", id_="unsupported")
    if provider == "codex":
        unsupported = card("不支持的方式", '<p class="hint">Cockpit 支持的 <b>API Key</b> 账号按调用量计费，没有 ChatGPT 订阅的 5 小时 / 周额度窗口与重置卡，'
                           '因此无法被本工具调度；导入时会被自动识别并拒绝。</p>', ico="x", id_="unsupported")
    compare = card("与 Cockpit 登录方式对照",
                   f'<details class="panel"><summary>展开对照表</summary>{_cockpit_matrix(provider)}</details>', ico="layers")

    stage = (
        provider_tabs + notices + active_banner + conn_note + method_grid
        + oauth_card
        + '<div class="grid-2">' + import_card + '<div class="stack">' + slots_card + jobs_card + '</div></div>'
        + '<div class="grid-2">' + sync_card + cli_card + '</div>'
        + unsupported + compare
    )
    return page("登录与导入", stage, wide=True, active="connect",
                subtitle="网页 OAuth、批量凭据导入、本机会话同步与终端登录，覆盖 Cockpit 的全部订阅账号登录方式。")


def import_job_page(job, csrf, *, principal=None):
    if not job:
        body = card("", empty("导入任务不存在或已过期（控制台进程重启后进度不保留，结果已写入账号与审计日志）", "upload")
                    + '<p><a class="btn" href="/connect">返回登录与导入</a> <a class="btn btn-sec" href="/activity?kinds=op">查看操作日志</a></p>')
        return page("导入任务", body, active="connect", crumbs=(("登录与导入", "/connect"), ("导入任务", None)))
    running = sum(1 for r in job["results"] if r["status"] == "running")
    rows = []
    for r in job["results"]:
        tone = {"ok": "ok", "failed": "err", "running": "info", "cancelled": "muted"}.get(r["status"], "muted")
        slot_html = (f'<a href="/account?{e(urlencode({"name": r["slot"]}))}"><code>{e(r["slot"])}</code></a>' if r.get("slot") else "—")
        rows.append((e(r["description"]), e(r["source"]), f'<span class="badge badge-{tone}">{label(r["status"])}</span>',
                     slot_html, f'<small>{e(r.get("detail") or "")}</small>'))
    actions = ""
    if job["status"] == "running" and (principal is None or principal.can("admin")):
        actions = confirm_modal(
            modal_id("import-cancel", job["id"]),
            "取消剩余条目",
            f"取消批量导入任务 #{job['id']}",
            "<p>将停止尚未开始验证的剩余凭据条目；已完成激活的账号保持不变。</p>",
            form("/import-cancel", field("id", job["id"]) + '<button class="btn-sm btn-danger">确认取消</button>', csrf, cls="inline-form"),
            trigger_cls="btn-sm btn-danger",
            tone="warn",
        )
    summary = (
        f'<div class="stat-inline"><span>任务 <b>#{e(job["id"])}</b></span><span>{prov_badge(job["provider"])}</span>'
        f'<span>进度 <b>{job["done"]}</b>/{job["total"]}</span><span>成功 <b class="ok-txt">{job["ok"]}</b></span>'
        f'<span>失败 <b class="crit-txt">{job["failed"]}</b></span><span>状态 <b>{label(job["status"])}</b></span></div>'
        f'<div style="margin-top:10px">{progress_bar(job["ok"], job["failed"], running, job["total"])}</div>'
    )
    stage = (card("导入进度", summary, ico="upload", actions=actions)
             + card("逐条结果", table(("条目", "来源", "状态", "槽位", "说明"), rows), ico="list")
             + '<p><a class="btn btn-sec" href="/connect">返回登录与导入</a> <a class="btn btn-sec" href="/accounts">查看账号</a></p>')
    return page("批量导入进度", stage, active="connect", refresh=2 if job["status"] == "running" else 0,
                crumbs=(("登录与导入", "/connect"), (f"导入任务 #{job['id']}", None)))


def cleanup_idle_slots(db, *, devices, imports, remove_fn, provider=None):
    locks = sorted({id(devices.lock): devices.lock, id(imports.lock): imports.lock}.items())
    with locks[0][1]:
        if len(locks) > 1:
            locks[1][1].acquire()
        try:
            rows = _safe_rows(db, """SELECT name, provider, status, last_snapshot, trashed_at FROM accounts
                                     WHERE status='awaiting_login' AND last_snapshot IS NULL AND trashed_at IS NULL""")
            busy = {k for k, v in devices.sessions.items() if v.get("status") in ("starting", "waiting", "verifying")}
            busy |= imports.busy_slots()
            removed = 0
            for r in rows:
                name = r.get("name")
                if not name or r.get("trashed_at") or name in busy or not is_pending_account_id(name):
                    continue
                if provider and r.get("provider") != provider:
                    continue
                devices.cancel(name)
                remove_fn(db, name)
                removed += 1
            return removed
        finally:
            if len(locks) > 1:
                locks[1][1].release()


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def apply_bulk_policy(db, f):
    if not is_confirmed(f):
        raise ValueError("请先在弹窗中确认批量应用调度策略")
    scope_provider = f.get("scope_provider") or ""
    scope_plan = f.get("scope_plan") or ""
    rows = _safe_rows(db, """SELECT a.name, a.provider, a.window_modes, a.trashed_at, s.data AS snap FROM accounts a
                             LEFT JOIN snapshots s ON s.id=a.last_snapshot ORDER BY a.name""")
    changes = {}
    for key in ("poll", "min_poll", "lead"):
        raw = (f.get(key) or "").strip()
        if raw:
            changes[key] = int(raw)
    if (f.get("accel_ratio") or "").strip():
        changes["accel_ratio"] = f["accel_ratio"].strip()
    toggles = {}
    for key in ("enabled", "wake", "redeem", "smart_redeem"):
        val = f.get(key, "keep")
        if val in ("on", "off"):
            toggles[key] = val == "on"
    refresh = f.get("refresh_mode", "keep")
    refresh = refresh if refresh in REFRESH_MODES else None
    if not changes and not toggles and not refresh:
        raise ValueError("请至少修改一项策略再批量应用")
    count = 0
    for r in rows:
        if r.get("trashed_at"):
            continue
        if scope_provider and r.get("provider") != scope_provider:
            continue
        plan = normalize_plan_badge(r.get("provider"), (r.get("snap") or {}).get("plan")) or "未识别套餐"
        if scope_plan and plan != scope_plan:
            continue
        kwargs = dict(changes)
        for key, val in toggles.items():
            if key in ("redeem", "smart_redeem") and r.get("provider") not in ("codex", "claude"):
                continue
            kwargs[key] = val
        if refresh:
            snap_r = r.get("snap")
            groups = (snap_r or {}).get("groups") or {}
            dual = {g for g in groups if pool_kind(structural_windows(snap_r, g), include_disabled=True) == "both"}
            current = dict(r.get("window_modes") or {})
            if refresh in ("weekly", "short"):
                current.update(dict.fromkeys(dual, refresh))
            else:
                # Explicitly write "all" when "*" is non-default so clean_modes keeps the override instead of reverting to "*".
                if current.get("*") in ("weekly", "short"):
                    current.update(dict.fromkeys(dual, "all"))
                else:
                    for g in dual:
                        current.pop(g, None)
            if dual:
                kwargs["window_modes"] = current
        if not kwargs:
            continue
        policy(db, r["name"], **kwargs)
        count += 1
    return count


def _opt(mapping, current):
    return "".join(f'<option value="{e(k)}"{" selected" if k == current else ""}>{e(v)}</option>' for k, v in mapping.items())


def _num(name, title, tip_text, value, lo, hi, *, step=None):
    step_attr = f' step="{step}"' if step else ""
    return (f'<label>{e(title)}{tip(tip_text)}<input type="number" name="{name}" min="{lo}" max="{hi}"{step_attr} '
            f'value="{e(value)}"></label>')


def _settings_ui(csrf, saved):
    s = ctx().settings or {}
    zone_opts = '<option value="">跟随服务器（QR_TZ）</option>' + "".join(
        f'<option value="{e(z)}"{" selected" if z == s.get("timezone") else ""}>{e(z)}</option>' for z in COMMON_ZONES)
    if s.get("timezone") and s.get("timezone") not in COMMON_ZONES:
        zone_opts += f'<option value="{e(s["timezone"])}" selected>{e(s["timezone"])}</option>'
    bools = ("hide_disabled", "show_disabled_windows", "card_click", "card_quick_controls")
    body = (
        (alert("界面偏好已保存。", "ok") if saved else "")
        + form("/settings/ui", field("bool_keys", ",".join(bools)) + field("nullable_keys", "timezone") + (
            '<h3>外观</h3><div class="form-grid">'
            f'<label>主题{tip("跟随系统会随操作系统的深浅色自动切换")}<select name="theme">{_opt(THEMES, s.get("theme"))}</select></label>'
            f'<label>界面密度{tip("紧凑模式缩小卡片内边距，适合账号较多时")}<select name="density">{_opt(DENSITIES, s.get("density"))}</select></label>'
            f'<label>显示时区{tip("所有时刻按该时区显示，不影响调度")}<select name="timezone">{zone_opts}</select></label>'
            f'<label>刷新时间格式{tip("窗口刷新时刻的显示方式；另一种信息在悬停时显示")}<select name="reset_format">{_opt(RESET_FORMATS, s.get("reset_format"))}</select></label>'
            '</div><h3>总览与账号卡片</h3><div class="form-grid">'
            + _num("timeline_hours", "「即将发生」时间范围（小时）", "总览时间线展示未来多久内的额度刷新、临期卡与计划任务", s.get("timeline_hours"), 12, 336)
            + _num("timeline_limit", "时间线最多条目", "总览「即将发生」最多显示的事件数", s.get("timeline_limit"), 5, 50)
            + _num("card_window_limit", "卡片最多窗口数（0=全部）", "账号卡片里最多显示的窗口行数，超出部分在详情页查看", s.get("card_window_limit"), 0, 12)
            + _num("rail_window_count", "侧栏每账号窗口数", "左侧账号列表每个账号显示几条额度条（0 = 不显示）", s.get("rail_window_count"), 0, 6)
            + '</div><div class="switch-grid" style="margin-top:10px">'
            + switch("card_click", "点击卡片空白进入详情", bool(s.get("card_click")), hint="卡片内的按钮和开关仍各自生效")
            + switch("card_quick_controls", "卡片显示快捷开关", bool(s.get("card_quick_controls")), hint="额度池续订、5 小时 / 周续订、自动兑卡等")
            + switch("show_disabled_windows", "显示已停用的窗口", bool(s.get("show_disabled_windows")), hint="厂商停用的窗口以灰色显示")
            + switch("hide_disabled", "隐藏已暂停的账号", bool(s.get("hide_disabled")), hint="账号列表与侧栏不显示已暂停账号")
            + '</div><h3>账号列表</h3><div class="form-grid">'
            f'<label>默认视图<select name="accounts_view">{_opt(ACCOUNT_VIEWS, s.get("accounts_view"))}</select></label>'
            f'<label>默认排序<select name="accounts_sort">{_opt(ACCOUNT_SORTS, s.get("accounts_sort"))}</select></label>'
            + _num("page_size", "每页数量", "总览与账号列表每页显示的账号数", s.get("page_size"), 10, 100)
            + '</div><h3>提醒阈值</h3><div class="form-grid">'
            + _num("low_quota_percent", "低额度阈值（%）", "剩余低于该比例的额度条显示为红色", s.get("low_quota_percent"), 1, 90)
            + _num("expiry_warn_hours", "重置卡临期提醒（小时）", "到期时间在此范围内的重置卡会在卡片上高亮", s.get("expiry_warn_hours"), 1, 336)
            + '</div><h3>动态与登录</h3><div class="form-grid">'
            + _num("log_window_hours", "日志默认时间范围（小时）", "「动态与日志」默认显示最近多久的记录", s.get("log_window_hours"), 1, 720)
            + _num("auto_refresh", "页面自动刷新（秒，0=关闭）", "总览、账号列表与动态页定时刷新间隔，最短 5 秒", s.get("auto_refresh"), 0, 3600)
            + _num("batch_count", "批量授权默认数量", "「登录与导入」批量选项的默认链接数（默认 2）", s.get("batch_count"), 1, 20)
            + '</div>'
            + ('<div class="form-actions"><button>保存界面偏好</button><span class="hint">对所有操作员生效，保存在数据库中。</span></div>'
               if can("operate") else '<p class="muted">只读角色无法修改设置。</p>')
        ), csrf)
    )
    return card("界面偏好", body, ico="monitor")


def _new_account_defaults_card(csrf, saved):
    s = ctx().settings or {}
    bools = ("new_wake", "new_redeem", "new_smart_redeem")
    body = (
        (alert("新账号默认策略已保存。", "ok") if saved else "")
        + '<p class="hint">新建的账号槽位（单个添加、批量授权、批量导入）会使用这些默认值；已有账号不受影响，可用下方「批量应用调度策略」修改。</p>'
        + form("/settings/ui", field("bool_keys", ",".join(bools)) + field("back", "/settings?tab=schedule&defaults_saved=1") + (
            '<div class="form-grid">'
            + _num("new_poll_seconds", "查询间隔（秒）", "常规只读采集周期", s.get("new_poll_seconds"), 10, 86400)
            + _num("new_min_poll_seconds", "加速下限（秒）", "临近刷新时采集的最短间隔", s.get("new_min_poll_seconds"), 10, 86400)
            + f'<label>加速比例{tip("距刷新剩余时间按此比例缩短采集间隔，支持 0.25 或 25%")}<input name="new_accel_ratio" value="{e(s.get("new_accel_ratio"))}"></label>'
            + _num("new_lead_seconds", "临期提前量（秒）", "重置卡 / 限额重置到期前多久自动使用", s.get("new_lead_seconds"), 15, 2592000)
            + f'<label>默认刷新节奏{tip("同时含 5 小时与周窗口的额度池默认怎样续订；每个池仍可单独修改")}'
              f'<select name="new_refresh_mode">{_opt(REFRESH_MODE_TITLES, s.get("new_refresh_mode"))}</select></label>'
            + '</div><div class="switch-grid" style="margin-top:10px">'
            + switch("new_wake", "额度刷新后自动续订", bool(s.get("new_wake")))
            + switch("new_redeem", "临期兑换（Codex / Claude）", bool(s.get("new_redeem")))
            + switch("new_smart_redeem", "智能提前兑换（Codex / Claude）", bool(s.get("new_smart_redeem")))
            + '</div>'
            + ('<div class="form-actions"><button>保存默认策略</button></div>' if can("operate") else "")
        ), csrf)
    )
    return card("新账号默认策略", body, ico="plus")


def _wake_prompt_card(csrf, saved):
    s = ctx().settings or {}
    cur = s.get("wake_prompt", WAKE_PROMPT)
    max_fail = s.get("max_retry_failures", DEFAULT_MAX_RETRY_FAILURES)
    doc_hours = s.get("price_doc_sync_hours", 24)
    retention_days = s.get("probe_retention_days", 90)
    daily_limit = s.get("probe_daily_limit", 20)
    save_fp = bool(s.get("save_fingerprint_history", True))
    tip_txt = (
        "默认「Output OK only」：实测将动作词 Reply 改为纯输出词 Output 可更好避开短信/通知类工具，且避免 Echo/Print 在编码 Agent 中诱导调用 Shell；"
        "「Reply 1」作为超短实验预设保留，供无消息类工具的环境按需切换。"
    )
    breaker_tip = (
        "针对网络波动或未识别错误，连续采集失败达到此阈值后自动标记为「不可用 · 已停重试」并关闭排队任务，"
        "避免异常账号持续重试（设为 0 表示不限制；工作区停用、订阅到期、登录失效等明确异常会立即停止）。"
    )
    doc_tip = (
        "参考价格优先读取 OpenRouter 公开 JSON API；各厂商官方定价与退役说明文档按此周期定期补充校验，默认每 24 小时一次。"
    )
    ret_tip = "定时清理任务（prune）会保留此天数内的测智与模型指纹历史记录。"
    body = (
        (alert("最低唤醒提示词设置已保存（含价表校验与测智全局设置）。", "ok") if saved else "")
        + '<p class="hint">常规自动续订统一使用下方最低唤醒档（关闭思考、限制额外输出与极简系统提示）；如需定时测智或检测模型指纹，可在「测智与指纹」或账号详情页按额度池单独开启（默认关闭）。</p>'
        + form(
            "/settings/ui",
            field("back", "/settings?tab=schedule&wake_saved=1")
            + field("bool_keys", "save_fingerprint_history")
            + '<div class="form-grid">'
            + f'<label>最低唤醒提示词{tip(tip_txt)}<select name="wake_prompt">{_opt(WAKE_PROMPTS, cur)}</select></label>'
            + _num("max_retry_failures", "连续失败自动熔断次数（0=不熔断）", breaker_tip, max_fail, 0, 200)
            + _num("price_doc_sync_hours", "官方文档定期校验周期（小时）", doc_tip, doc_hours, 1, 168)
            + _num("probe_retention_days", "测智与指纹记录保留天数", ret_tip, retention_days, 1, 3650)
            + _num("probe_daily_limit", "单账号每日测智上限（0=不限）",
                   "按服务端时区限制单个账号每日定时与手动测智总次数，避免误配频率导致过度消耗配额。",
                   daily_limit, 0, 500)
            + '</div><div class="switch-grid" style="margin-top:10px">'
            + switch("save_fingerprint_history", "默认保存模型指纹历史向量", save_fp,
                     hint="用于同账号历史偏移核对与跨账号同模型相似度矩阵；关闭后仅保留识别结果，不保存分布向量")
            + '</div>'
            + ('<div class="form-actions"><button>保存全局设置</button></div>' if can("operate") else ""),
            csrf,
        )
    )
    return card("全局唤醒设置", body, ico="zap")


def _settings_schedule(db, csrf, applied, defaults_saved=False, *, wake_saved=False):
    probes = _safe_rows(db, "SELECT * FROM probe_policies ORDER BY provider")
    operate = can("operate")
    probe_rows = []
    for p in probes:
        if not p.get("provider"):
            continue
        st = p.get("state") if isinstance(p.get("state"), dict) else {}
        ctrl = form(
            "/probe-policy",
            field("provider", p["provider"]) + field("back", "/settings?tab=schedule")
            + '<div class="form-grid">'
            + switch("enabled", "启用探测", bool(p.get("enabled")))
            + f'<label>低频基准（秒）<input type="number" name="probe_seconds" min="1" max="18000" value="{e(p.get("probe_seconds"))}" required></label>'
            + f'<label>加速下限（秒）<input type="number" name="min_probe_seconds" min="1" max="18000" value="{e(p.get("min_probe_seconds", 60))}" required></label>'
            + f'<label>加速比例档位<input name="accel_ratios" value="{e(format_accel_ratios(p.get("accel_ratios")))}" placeholder="0.25, 0.5" required></label>'
            + '</div>' + ('<div class="form-actions"><button class="btn-sm">保存</button></div>' if operate else ""),
            csrf,
        )
        probe_rows.append((prov_badge(p["provider"]), e(fmt_ago(p.get("last_probe_at"))), probe_stage_text(p, st), ctrl))
    probe_card = card(
        "全球提前重置探测", table(("厂商", "最近探测", "当前状态", "探测策略"), probe_rows), ico="globe",
        sub="默认低频基准 600s、下限 60s，加速比例 0.25, 0.5（即 25% → 50% → 100% 基准速率，支持小数或百分比）。"
            "首个账号提前刷新时立即续订自身，并依官方窗口时间、重置卡守恒与套餐字段排除局部原因。",
    )
    rows = _safe_rows(db, """SELECT a.name, a.provider, s.data AS snap FROM accounts a
                             LEFT JOIN snapshots s ON s.id=a.last_snapshot WHERE a.trashed_at IS NULL""")
    counts = Counter((r["provider"], normalize_plan_badge(r["provider"], (r.get("snap") or {}).get("plan"))
                      or "未识别套餐") for r in rows)
    plans = sorted({plan for _, plan in counts})
    prov_opts = '<option value="">全部厂商</option>' + "".join(f'<option value="{p}">{e(provider_title(p))}</option>' for p in PROVIDERS)
    plan_opts = '<option value="">全部账号类型</option>' + "".join(f'<option value="{e(p)}">{e(p)}</option>' for p in plans)

    def tri(name, text):
        return (f'<label>{e(text)}<select name="{name}"><option value="keep">保持不变</option>'
                f'<option value="on">开启</option><option value="off">关闭</option></select></label>')

    confirm_policy = confirm_modal(
        modal_id("bulk-policy"), "批量应用", "确认批量应用调度策略",
        f"<p>请核对已选厂商和账号类型。全部范围共 <strong>{len(rows)}</strong> 个未回收账号，"
        "各范围的账号数量如下。匹配账号会立即重新排程，自动唤醒可能消耗额度，自动兑换会使用重置权益。</p>"
        + table(("厂商", "账号类型", "账号数"),
                [(e(provider_title(provider)), e(plan), str(count))
                 for (provider, plan), count in sorted(counts.items())]),
        '<button type="submit" name="confirm" value="on" class="btn-sm btn-danger">确认批量应用</button>',
        trigger_cls="btn", tone="warn",
    ) if operate else ""
    bulk_body = (
        (alert(f"已批量更新 {e(applied)} 个账号的调度策略。", "ok") if applied not in (None, "") else "")
        + '<p class="hint">留空或「保持不变」的项不会修改；临期兑换与智能兑换只作用于 Codex（重置卡）与 Claude（限额重置）账号。保存后受影响账号会立即重新排程。</p>'
        + form("/bulk-policy", (
            '<h3>作用范围</h3><div class="form-grid">'
            f'<label>厂商<select name="scope_provider">{prov_opts}</select></label>'
            f'<label>账号类型<select name="scope_plan">{plan_opts}</select></label></div>'
            '<h3>开关</h3><div class="form-grid">'
            + tri("enabled", "账号调度") + tri("wake", "刷新后自动续订") + tri("redeem", "临期兑换（Codex / Claude）") + tri("smart_redeem", "智能兑换（Codex / Claude）")
            + '<label>刷新节奏（5h + 周限的池）<select name="refresh_mode"><option value="keep">保持不变</option>'
              '<option value="all">5h + 周限：任一窗口刷新都续订</option><option value="weekly">仅周限：只在周窗口刷新时续订</option>'
              '<option value="short">仅 5 小时：只在 5 小时窗口刷新时续订</option></select></label>'
            + '</div><h3>周期参数（秒）</h3><div class="form-grid">'
            '<label>查询间隔<input type="number" name="poll" min="10" max="86400" placeholder="保持不变"></label>'
            '<label>加速下限<input type="number" name="min_poll" min="10" max="86400" placeholder="保持不变"></label>'
            '<label>加速比例<input name="accel_ratio" placeholder="保持不变，如 0.25 或 25%"></label>'
            '<label>临期提前量<input type="number" name="lead" min="15" max="2592000" placeholder="保持不变"></label>'
            '</div><div class="form-actions">' + confirm_policy + '</div>'
        ), csrf)
    )
    return (
        probe_card
        + _wake_prompt_card(csrf, wake_saved)
        + _new_account_defaults_card(csrf, defaults_saved)
        + card("批量应用调度策略", bulk_body, ico="layers")
    )


def _guess_public_ips():
    ips = []
    for env_key in ("QR_PUBLIC_IP", "QR_PUBLIC_HOST"):
        if os.environ.get(env_key):
            ips.extend(x.strip() for x in os.environ[env_key].split(",") if x.strip())
    return ips


def _settings_access():
    current = ctx()
    cfg = current.public
    conn = current.conn or {}
    listeners = current.listeners or []
    here = {"ssh": "SSH 隧道", "public": "公网入口", "main": "主入口"}.get(conn.get("kind"), "—")
    req_totp = bool(cfg.require_totp) if cfg is not None else public_require_totp()
    totp_mode_txt = "管理员账号 + 密码 + 离线 TOTP（默认强制）" if req_totp else "管理员账号 + 密码 + 离线 TOTP（已放宽：QR_PUBLIC_REQUIRE_TOTP=0）"
    conn_kv = (
        '<dl class="kv">'
        f'<dt>当前连接</dt><dd>{e(here)} · <code>{e(conn.get("host"))}</code></dd>'
        f'<dt>传输加密</dt><dd>{badge("HTTPS", "ok", ico="lock") if conn.get("https") else (badge("SSH 隧道加密", "ok", ico="terminal") if conn.get("kind") == "ssh" else badge("未加密 HTTP", "amber", ico="alert"))}</dd>'
        f'<dt>认证方式</dt><dd>{"一次性 SSH 票据 / 管理密钥" if conn.get("kind") == "ssh" else e(totp_mode_txt)}'
        f'{" + Cloudflare Turnstile" if conn.get("captcha") == "turnstile" else ""}</dd>'
        '</dl>'
    )
    rows = []
    for item in listeners:
        name = item.get("name")
        auth_desc = "SSH 票据 / 管理密钥" if item.get("mode") == "ssh" else (
            "账号 + 密码 + 强制 TOTP" if (name == "public" and req_totp) else "账号 + 密码 + TOTP"
        )
        rows.append((
            e({"ssh": "SSH 隧道入口", "public": "公网登录入口", "main": "主入口（完整登录）"}.get(name, name)),
            f'<code>{e(item.get("bind"))}:{e(item.get("port"))}</code>',
            e(auth_desc),
            e("内置 TLS" if item.get("tls") else ("反向代理 / 隧道 HTTPS" if item.get("proxy") else ("回环 HTTP（经 SSH 加密）" if name == "ssh" else "HTTP"))),
            ", ".join(f"<code>{e(o)}</code>" for o in item.get("origins") or []) or '<span class="muted">裸 IP</span>' if name == "public" else "—",
        ))
    listener_html = table(("入口", "监听地址", "认证", "传输", "允许的域名"), rows)
    problems = cfg.problems() if cfg is not None else []
    public_state = ""
    if cfg is None:
        public_state = alert("公网入口配置无效（QR_PUBLIC_* 环境变量格式错误），已拒绝启动。", "err")
    elif not cfg.enabled:
        public_state = alert("公网入口未启用：目前只能通过 SSH 隧道访问。按下方任一方案配置后重启服务即可同时支持两种连接方式。", "info")
    elif problems:
        public_state = "".join(alert(e(p), "warn") for p in problems)
    else:
        urls = cfg.access_urls(_guess_public_ips())
        public_state = alert("公网入口已启用：" + (", ".join(f"<code>{e(u)}</code>" for u in urls) or f"端口 {e(cfg.port)}"), "ok")
    cert_html = ""
    if cfg is not None and cfg.tls:
        info = certificate_info(cfg.tls_cert) or {}
        if info:
            exp = info.get("expires_at")
            cert_html = (
                '<h3>TLS 证书</h3><dl class="kv">'
                f'<dt>文件</dt><dd><code>{e(info.get("path"))}</code></dd>'
                f'<dt>类型</dt><dd>{"自签证书（首次访问需在浏览器确认指纹）" if info.get("self_signed") else e(info.get("issuer") or "CA 签发")}</dd>'
                f'<dt>SHA-256 指纹</dt><dd><code>{e(info.get("sha256_fingerprint"))}</code></dd>'
                f'<dt>到期</dt><dd>{e(fmt_full(exp)) if exp else e(info.get("not_after"))}'
                + (f' <small class="muted">（{e(fmt_rel(exp))}）</small>' if exp else "") + '</dd>'
                f'<dt>主体备用名</dt><dd>{e(", ".join(info.get("san") or []) or "—")}</dd></dl>'
            )
        else:
            cert_html = alert(f"无法读取证书文件 <code>{e(cfg.tls_cert)}</code>。", "warn")

    recipe_ip = (
        "# 1) 生成含公网 IP 的 10 年期自签证书\n"
        "sudo -u qrefresh -H /usr/local/bin/quota-refresh gen-tls --ip <公网IP>\n"
        "# 2) 创建带离线 TOTP 的管理员（也可在本页「安全」中创建）\n"
        "sudo -u qrefresh -H /usr/local/bin/quota-refresh admin create admin --totp\n"
        "# 3) 追加配置（SSH 入口保持不变，同时开启公网入口）\n"
        "sudo tee -a /etc/quota-refresh/env >/dev/null <<'EOF'\n"
        "QR_PUBLIC_PORT=9443\nQR_PUBLIC_BIND=0.0.0.0\n"
        "QR_TLS_CERT=/var/lib/quota-refresh/tls/console.crt\nQR_TLS_KEY=/var/lib/quota-refresh/tls/console.key\nEOF\n"
        "# 4) 查看适用于当前端口的 ufw / firewalld / iptables / nftables 放行命令：\n"
        "sudo -u qrefresh -H /usr/local/bin/quota-refresh access --firewall-hint\n"
        "# 并在云安全组放行对应 TCP 端口后重启服务：\n"
        "sudo systemctl restart quota-refresh-worker"
    )
    recipe_domain = (
        "# A. Caddy 自动申请 Let's Encrypt 证书并反代到本机（推荐）\n"
        "#   /etc/caddy/Caddyfile:\n"
        "#   quota.example.com {\n#       reverse_proxy 127.0.0.1:9443\n#   }\n"
        "sudo tee -a /etc/quota-refresh/env >/dev/null <<'EOF'\n"
        "QR_PUBLIC_PORT=9443\nQR_PUBLIC_BIND=127.0.0.1\nQR_TRUST_PROXY=1\n"
        "QR_PUBLIC_ORIGINS=https://quota.example.com\nEOF\n"
        "# 放行 80/443 给 Caddy；9443 只监听本机，无需放行\n\n"
        "# B. 直接使用域名证书（certbot 等），由内置 TLS 提供 HTTPS\n"
        "QR_PUBLIC_PORT=9443\nQR_PUBLIC_ORIGINS=https://quota.example.com:9443\n"
        "QR_TLS_CERT=/var/lib/quota-refresh/tls/fullchain.pem\nQR_TLS_KEY=/var/lib/quota-refresh/tls/privkey.pem\n"
        "# certbot 续期后用 deploy-hook 复制证书到上述路径并 chown qrefresh"
    )
    recipe_tunnel = (
        "# 无需开放任何入站端口：cloudflared 主动出站连接 Cloudflare（免费）\n"
        "cloudflared tunnel create quota\n"
        "cloudflared tunnel route dns quota quota.example.com\n"
        "#   ~/.cloudflared/config.yml → ingress: - hostname: quota.example.com\n"
        "#                                          service: http://127.0.0.1:9443\n"
        "sudo tee -a /etc/quota-refresh/env >/dev/null <<'EOF'\n"
        "QR_PUBLIC_PORT=9443\nQR_PUBLIC_BIND=127.0.0.1\nQR_TRUST_PROXY=1\n"
        "QR_PUBLIC_ORIGINS=https://quota.example.com\nEOF\n"
        "# 可选：Cloudflare Turnstile 免费人机验证\n"
        "# QR_TURNSTILE_SITE_KEY=...  QR_TURNSTILE_SECRET_KEY=..."
    )
    recipe_ssh = (
        "# 任意终端（PowerShell / CMD / Linux / macOS，默认转发 8765；如需转发 1455 可加 -OAuthForward / --oauth-forward）\n"
        "quota-refresh console\n\n"
        "# Windows 完整绝对路径（PowerShell / CMD 直接可跑）：\n"
        'pwsh -NoProfile -File "$env:LOCALAPPDATA\\QuotaRefresh\\quota-refresh.ps1" console\n\n'
        "# Linux / macOS 完整绝对路径：\n"
        '"$HOME/.local/bin/quota-refresh.sh" console\n\n'
        "# 无本地脚本（系统原生 ssh，规范隔离 Agent/X11 与本地配置转发）：\n"
        "ssh -N -o ExitOnForwardFailure=yes -o ForwardAgent=no -o ForwardX11=no -L 127.0.0.1:8765:127.0.0.1:8765 -- <user@server>\n"
        'ssh -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -- <user@server> "sudo -u qrefresh -H /usr/local/bin/quota-refresh console-url --origin http://127.0.0.1:8765"'
    )
    firewall = table(("方向", "端口", "协议", "用途", "是否需要"), (
        ("入站", "22", "TCP", "SSH 运维与隧道", "必需（建议限制来源 IP）"),
        ("入站", "9443（可自定义）", "TCP", "公网 IP 直连 HTTPS 入口", "仅「公网 IP + 内置 TLS」方案"),
        ("入站", "80 / 443", "TCP", "Caddy 申请证书与域名 HTTPS", "仅「域名 + Caddy」方案"),
        ("入站", "8765 / 1455 / 5432", "TCP", "SSH 入口、OAuth 回调、数据库", "禁止对公网开放"),
        ("出站", "443", "TCP", "OpenAI / Google 接口、价表、Turnstile、Cloudflare Tunnel", "必需"),
        ("出站", "53", "UDP/TCP", "DNS 解析", "必需"),
    ))
    guide = (
        '<details class="panel" open><summary>方案一 · 公网 IP + 内置自签 TLS（零成本、无需域名）</summary>'
        f'<pre class="cmd-box">{e(recipe_ip)}</pre><p class="hint">浏览器首次访问会提示证书不受信任，核对上方 SHA-256 指纹一致后继续即可；'
        '公网入口默认强制要求账号绑定离线 TOTP（<code>QR_PUBLIC_REQUIRE_TOTP=1</code>），与 scrypt 密码及登录频率限制共同保障安全。</p></details>'
        '<details class="panel"><summary>方案二 · 域名 + HTTPS（Caddy 自动证书或自备证书）</summary>'
        f'<pre class="cmd-box">{e(recipe_domain)}</pre><p class="hint">配置 <code>QR_PUBLIC_ORIGINS</code> 后会严格校验访问域名与来源；'
        '如仍需裸 IP 访问可设置 <code>QR_ALLOW_BARE_IP=1</code>。</p></details>'
        '<details class="panel"><summary>方案三 · Cloudflare Tunnel（零入站端口）</summary>'
        f'<pre class="cmd-box">{e(recipe_tunnel)}</pre></details>'
        '<details class="panel"><summary>SSH 隧道直连（始终可用）</summary>'
        f'<pre class="cmd-box">{e(recipe_ssh)}</pre></details>'
    )
    return (
        '<div class="grid-2">'
        + card("当前连接", conn_kv + connection_summary_html(), ico="link")
        + card("公网入口状态", public_state + cert_html, ico="globe")
        + '</div>'
        + card("监听入口", listener_html, ico="server",
               sub="两种连接方式可同时运行：SSH 入口只监听本机回环，公网入口独立端口、独立认证，共享同一套账号与登录会话。")
        + card("开启公网 IP / 域名访问", guide, ico="globe")
        + card("实例出入站规则", firewall, ico="shield",
               sub="同时检查云厂商安全组 / 网络防火墙与服务器本机防火墙（ufw、firewalld 或 iptables；若默认 INPUT 链末尾带 REJECT 规则，放行条目需插在其之前）。")
    )


def _settings_jobs(db, csrf):
    ref_ts = now()
    admin = can("admin")
    jobs = _safe_rows(db, "SELECT * FROM jobs ORDER BY name LIMIT 100")
    runs = _safe_rows(db, "SELECT * FROM job_runs ORDER BY id DESC LIMIT 15")
    runners = _safe_rows(db, "SELECT * FROM runners ORDER BY name")
    job_rows = [(
        e(j.get("name")), f'<code>{e(j.get("entry"))}</code>', e(j.get("runner")), e(fmt_duration(j.get("period"))),
        e(fmt(j.get("due_at"))) if j.get("enabled") else '<span class="badge badge-muted">已暂停</span>',
        "—" if j.get("name") in ("prune-history", "daily-doctor") or not admin else confirm_modal(
            modal_id("rm-job", j.get("name")),
            "移除",
            f"移除扩展任务 {j.get('name')}",
            f"<p>确认从调度器移除周期任务 <code>{e(j.get('name'))}</code>（入口 <code>{e(j.get('entry'))}</code>）？历史执行记录也会一并清理。</p>",
            form("/remove-job", field("confirm", "on") + '<button class="btn-sm btn-danger">确认移除</button>', csrf, j.get("name"), cls="inline-form"),
        ),
    ) for j in jobs]
    add_form = form(
        "/job",
        '<div class="form-grid">'
        '<label>任务名<input name="name" required></label>'
        '<label>已安装的入口<input name="entry" required></label>'
        f'<label>运行器<input name="runner" value="{e(RUNNER)}" required></label>'
        '<label>执行间隔（秒）<input type="number" name="period" min="10" value="3600" required></label>'
        + switch("enabled", "启用", True) +
        '</div><div class="form-actions"><button class="btn-sm">保存任务</button></div>',
        csrf,
    ) if admin else ""
    runner_rows = [(
        e(r.get("name")), e(r.get("architecture")),
        "<br>".join(e(f"{k} {v}") for k, v in (r.get("clients") or {}).items()),
        ('<span class="badge badge-ok">在线</span> ' if ref_ts - (r.get("last_seen") or 0) < 180 else '<span class="badge badge-err">已离线</span> ')
        + f'<small class="muted">{e(fmt_ago(r.get("last_seen"), ref_ts))}</small>',
    ) for r in runners]
    return (
        card("扩展任务", table(("任务", "入口", "运行器", "间隔", "下次执行", "操作"), job_rows) + add_form
             + '<details class="panel"><summary>最近任务执行记录</summary>'
             + table(("最近执行", "任务", "结果"), ((e(fmt(x.get("started_at"))), e(x.get("job")), label(x.get("result"))) for x in runs))
             + '</details>', ico="server")
        + card("运行器", table(("名称", "架构", "客户端版本", "心跳状态"), runner_rows), ico="server",
               sub="扩展第二台运行器：在其 /etc/quota-refresh/env 配置唯一的 QR_RUNNER 与共享数据库后执行 install.sh --worker-only。")
    )


def _settings_alerts(db, csrf, *, saved=False, tested=False, changes=(), http_status=""):
    if not can("admin"):
        raise PermissionError("仅管理员可查看和配置外发告警通知")
    s = ctx().settings or {}
    if bool(getattr(s, "load_error", False)):
        return card(
            "告警通知（仅管理员）",
            alert(
                "无法读取当前告警配置，为防止基于默认空目标误覆盖或绑定凭据，已暂停保存与测试。请检查数据库连接后重新加载。",
                "err",
            )
            + '<div class="form-actions"><a class="btn" href="/settings?tab=alerts">重新加载配置</a></div>',
            ico="bell",
        )
    target_version = str(s.alert_target_version or "") if isinstance(s, LoadedSettings) else alert_target_version(s)
    if not target_version:
        return card(
            "告警通知（仅管理员）",
            alert("当前告警配置版本不可用，已暂停保存与测试。请刷新页面重试。", "err")
            + '<div class="form-actions"><a class="btn" href="/settings?tab=alerts">重新加载配置</a></div>',
            ico="bell",
        )
    enabled = bool(s.get("alert_enabled", False))
    channel = str(s.get("alert_channel") or "webhook")
    masked_url = mask_alert_url(s.get("alert_url") or "")
    masked_sec = mask_secret(s.get("alert_secret") or "")
    has_chat = bool(str(s.get("alert_chat_id") or "").strip())
    cooldown = int(s.get("alert_cooldown_minutes", 60) or 60)

    url_hint = f"已保存：{masked_url}（留空保持不变）" if masked_url else "https://example.com/webhook（仅支持 http:// 或 https://）"
    sec_hint = f"{masked_sec}（目标与渠道不变时留空保留）" if masked_sec else "可选：Bearer Token / 自定义请求头 Name: Value / 飞书签名密钥 / Telegram Bot Token"
    chat_hint = "已保存（渠道及地址不变时留空保留）" if has_chat else "可选：Telegram Chat ID / Bark device_key / ntfy Topic"

    status_banner = ""
    if s.get("alert_target_invalid"):
        status_banner += alert("保存的告警目标不符合当前策略，已停止投递。请重新填写渠道、URL、目标标识和凭据。", "err")
    if saved:
        status_banner += alert("告警通知配置已保存。", "ok", "check")
    for code, message in (
        ("target", "告警目标 URL 已变更。"),
        ("channel", "告警渠道已切换。"),
        ("alert_url", "原渠道 URL 已自动清空。"),
        ("alert_secret", "原 Secret / Token 已自动清空。如新目标需要认证，请重新填写。"),
        ("alert_chat_id", "原 Chat ID / Target 已自动清空，请按新渠道重新填写。"),
    ):
        if code in changes:
            status_banner += alert(message, "warn" if code.startswith("alert_") else "info")
    if tested:
        status = f"（HTTP {http_status}）" if re.fullmatch(r"2[0-9]{2}", str(http_status)) else ""
        status_banner += alert(f"测试告警已成功发送{status}，请检查目标通知渠道。", "ok", "bell")
    if not enabled:
        status_banner += alert("主动外发告警当前已关闭。配置渠道并打开总开关后，账号失效、临期重置卡、运行器离线与每日自检失败会自动推送通知。", "info", "bell")

    clear_opts = []
    if masked_url or s.get("alert_target_invalid"):
        clear_opts.append(switch("clear_alert_url", "清除已保存的 Webhook URL", False))
    if masked_sec or s.get("alert_target_invalid"):
        clear_opts.append(switch("clear_alert_secret", "清除已保存的 Secret / Token", False))
    if has_chat or s.get("alert_target_invalid"):
        clear_opts.append(switch("clear_alert_chat_id", "清除已保存的 Chat ID / Target", False))
    clear_block = (
        '<div class="switch-grid" style="margin-top:8px">' + "".join(clear_opts) + '</div>'
        if clear_opts else ""
    )

    event_switches = "".join(
        switch(setting_key, title_txt, bool(s.get(setting_key, True)))
        for setting_key, title_txt in ALERT_EVENT_TYPES.values()
    )

    cfg_form = form(
        "/settings/alerts",
        field("back", "/settings?tab=alerts&saved=1")
        + field("expected_target_version", target_version)
        + '<div class="switch-grid">'
        + switch("alert_enabled", "启用主动外发告警", enabled, hint="默认关闭；所有外发正文均自动脱敏，不包含完整邮箱、令牌或密钥")
        + '</div>'
        + '<p class="hint">切换渠道会清空旧 URL。更换渠道或地址会清空旧目标标识。更改投递目标（含 Topic）会清空旧凭据。更换 Telegram Bot 时请同时填写 Chat ID。</p>'
        + '<h3>通知渠道</h3><div class="form-grid">'
        + f'<label>渠道预设<select name="alert_channel">{_opt(ALERT_CHANNELS, channel)}</select></label>'
        + _num("alert_cooldown_minutes", "同类告警冷却时间（分钟）", "按（事件类型 + 范围）去重，冷却期内不重复发送", cooldown, 1, 10080)
        + f'<label>Webhook URL{tip("仅允许 http:// 或 https://，已保存值不会在页面回填明文")}'
          f'<input type="url" name="alert_url" value="" autocomplete="off" placeholder="{e(url_hint)}">'
          f'<small class="muted">当前状态：{e(masked_url) if masked_url else "未配置"}</small></label>'
        + f'<label>可选 Secret / Token / 认证头{tip("Webhook 默认作 Bearer（支持 Header: Value）；Telegram 作 Bot Token；飞书作签名密钥")}'
          f'<input type="password" name="alert_secret" value="" autocomplete="new-password" placeholder="{e(sec_hint)}">'
          f'<small class="muted">当前状态：{e(masked_sec) if masked_sec else "未配置"}</small></label>'
        + f'<label>可选 Chat ID / 目标标识{tip("Telegram 必填 Chat ID；Bark 可填 device_key；ntfy 可填 topic")}'
          f'<input type="text" name="alert_chat_id" value="" autocomplete="off" placeholder="{e(chat_hint)}">'
          f'<small class="muted">当前状态：{"已配置（已脱敏）" if has_chat else "未配置"}</small></label>'
        + '</div>'
        + clear_block
        + '<h3>触发事件</h3><div class="switch-grid">'
        + event_switches
        + '</div>'
        + '<div class="form-actions"><button>保存告警配置</button>'
        + '<span class="hint">仅管理员可见与修改；发信异常绝不中断调度主循环。</span></div>',
        csrf,
    )

    test_card = card(
        "通道连通性测试",
        '<p class="hint">立即向当前已保存的告警渠道发送一条脱敏测试消息（不受冷却期与总开关限制，便于启用前验证）。</p>'
        + form(
            "/settings/alerts/test",
            field("back", "/settings?tab=alerts&tested=1")
            + '<div class="form-actions"><button class="btn-sec">发送测试告警</button></div>',
            csrf,
        ),
        ico="bell",
    )

    deliveries = _safe_rows(
        db,
        "SELECT event_type, scope_key, last_sent_at, last_status, last_detail FROM alert_deliveries ORDER BY last_sent_at DESC LIMIT 20",
    )
    history_rows = [
        (
            e(fmt(r.get("last_sent_at"))),
            e(ALERT_EVENT_TYPES.get(r.get("event_type"), ("", r.get("event_type")))[1]),
            f'<code>{e(r.get("scope_key"))}</code>',
            badge("成功" if r.get("last_status") == "ok" else str(r.get("last_status") or "—"),
                  "ok" if r.get("last_status") == "ok" else "err"),
            e(r.get("last_detail") or "—"),
        )
        for r in deliveries
    ]
    history_card = card(
        "最近告警发送与冷却记录",
        table(("最近发送", "事件类型", "去重范围", "状态", "通道详情"), history_rows)
        if history_rows else '<p class="muted">暂无告警发送记录。</p>',
        ico="list",
    )

    return card("告警通知（仅管理员）", status_banner + cfg_form, ico="bell") + test_card + history_card


def settings_page(db, csrf, params, *, principal=None):
    is_admin = can("admin")
    tab = params.get("tab") or "ui"
    if tab == "alerts" and not is_admin:
        raise PermissionError("仅管理员可访问告警通知配置")
    valid_tabs = ("ui", "schedule", "access", "jobs", "alerts") if is_admin else ("ui", "schedule", "access", "jobs")
    if tab not in valid_tabs:
        tab = "ui"
    tab_items = [
        ("ui", "界面偏好", "/settings?tab=ui", "monitor"),
        ("schedule", "调度与探测", "/settings?tab=schedule", "clock"),
        ("access", "访问与连接", "/settings?tab=access", "globe"),
        ("jobs", "任务与运行器", "/settings?tab=jobs", "server"),
    ]
    if is_admin:
        tab_items.append(("alerts", "告警通知", "/settings?tab=alerts", "bell"))
    nav = tabs(tab_items, tab)
    if tab == "ui":
        body = _settings_ui(csrf, params.get("saved"))
    elif tab == "schedule":
        body = _settings_schedule(db, csrf, params.get("applied"), bool(params.get("defaults_saved")),
                                  wake_saved=bool(params.get("wake_saved")))
    elif tab == "access":
        body = _settings_access()
    elif tab == "alerts":
        body = _settings_alerts(db, csrf, saved=bool(params.get("saved")), tested=params.get("tested") == "1",
                                changes=(params.get("changes") or "").split(","), http_status=params.get("http"))
    else:
        body = _settings_jobs(db, csrf)
    return page("设置", nav + body, wide=True, active="settings",
                subtitle="界面偏好、批量调度策略、全球重置探测、访问方式、告警通知与扩展任务。")


# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------


def _totp_flash(username, secret, uri, prefix):
    qr_uri = qr_svg_data_uri(uri)
    return alert(
        f'{prefix} <strong>{e(username)}</strong>。<br><strong>请立即在验证器中扫码或保存离线 TOTP 密钥（仅显示一次）：</strong>'
        '<div class="totp-bind-grid">'
        f'<div class="totp-qr-wrap"><img class="totp-qr" src="{e(qr_uri)}" width="196" height="196" alt="TOTP 二维码"></div>'
        '<div>'
        f'<pre class="cmd-box">{e(format_totp_secret(secret))}</pre>'
        f'<small>URI：<code>{e(uri)}</code></small>'
        '</div></div>',
        "warn",
        "key",
    )


def _totp_pending_card(csrf, username, secret, uri, pending_token, *, error_msg="", had_totp=False):
    qr_uri = qr_svg_data_uri(uri)
    status_alert = (
        alert(e(error_msg), "err", "alert")
        if error_msg else
        alert(
            f'正在为 <strong>{e(username)}</strong> {"重置" if had_totp else "启用"}离线 TOTP（待确认状态，15 分钟内有效）。'
            "完成下方 6 位动态口令验证前，数据库中原有 TOTP 配置不会被修改。",
            "warn",
            "key",
        )
    )
    verify_form = form(
        "/security/totp-confirm",
        field("username", username)
        + field("pending_token", pending_token)
        + field("back", "/security")
        + '<div class="form-grid">'
        + '<label>验证器 6 位动态口令<input name="otp" inputmode="numeric" pattern="[0-9\\s]{6,10}" maxlength="10" '
        + 'autocomplete="one-time-code" required placeholder="输入 6 位动态验证码"></label>'
        + '</div><div class="form-actions">'
        + '<button class="btn-sm">验证并生效</button>'
        + '<a class="btn btn-sm btn-sec" href="/security">取消配置</a>'
        + '<span class="hint">校验通过后才正式写入数据库，并注销该账号其他活跃会话。</span></div>',
        csrf,
    )
    body = (
        status_alert
        + '<div class="totp-bind-grid">'
        + f'<div class="totp-qr-wrap"><img class="totp-qr" src="{e(qr_uri)}" width="196" height="196" alt="TOTP 二维码"></div>'
        + '<div>'
        + '<p class="hint" style="margin-top:0">步骤 1：使用 Google Authenticator / 1Password / Bitwarden 等验证器扫描左侧二维码，或手动录入下方 Base32 密钥：</p>'
        + f'<pre class="cmd-box">{e(format_totp_secret(secret))}</pre>'
        + f'<p class="hint">标准 URI：<code>{e(uri)}</code></p>'
        + '<p class="hint">步骤 2：输入验证器当前显示的 6 位动态口令完成校验并正式生效：</p>'
        + verify_form
        + '</div></div>'
    )
    return card(f"两阶段绑定 TOTP · {username}", body, ico="key")


def security_page(db, csrf, *, principal=None, flash_html=""):
    ref_ts = now()
    try:
        FullAuthBackend.ensure_schema(db)
    except Exception:
        pass
    users = []
    sessions = []
    audits = []
    try:
        users = list_admin_users(db)
        sessions = list_active_sessions(db, current_hash=getattr(principal, "session_hash", ""))
        audits = _safe_rows(db, "SELECT * FROM auth_audit_log WHERE event<>'console_action' ORDER BY id DESC LIMIT 30")
    except Exception:
        flash_html += alert("无法读取管理员数据表，请先执行 <code>/usr/local/bin/quota-refresh init</code>。", "err")
    current = ctx()
    cfg = current.public
    public_enabled = bool(cfg is not None and cfg.enabled and not cfg.blocking())
    require_totp = bool(cfg.require_totp) if cfg is not None else public_require_totp()
    via_public = (current.conn or {}).get("kind") == "public"
    active_users = [u for u in users if not u.get("disabled")]
    totp_users = [u for u in active_users if u.get("has_totp")]
    no_totp_active = [u for u in active_users if not u.get("has_totp")]
    failed_24h = sum(1 for a in audits if a.get("event") == "login_failed" and (a.get("at") or 0) > ref_ts - 86400)

    top_alerts = ""
    if public_enabled and no_totp_active:
        names_html = "、".join(f'<strong>{e(u["username"])}</strong>' for u in no_totp_active)
        if require_totp:
            top_alerts += alert(
                f'<strong>公网登录已启用默认强制 TOTP，存在 {len(no_totp_active)} 个活跃账号尚未绑定 TOTP：</strong>'
                f'{names_html}。这些账号当前无法通过公网入口登录，请立即点击下方对应账号的「开启 TOTP」完成两阶段验证绑定'
                '（或在服务器执行 <code>sudo -u qrefresh -H /usr/local/bin/quota-refresh admin totp &lt;用户名&gt;</code>）。',
                "err",
                "shield",
            )
        else:
            top_alerts += alert(
                f'<strong>公网登录已启用，但存在 {len(no_totp_active)} 个活跃账号尚未绑定 TOTP（已通过 QR_PUBLIC_REQUIRE_TOTP=0 放宽）：</strong>'
                f'{names_html}。建议尽快为其绑定离线 TOTP 以提升公网访问安全性。',
                "err",
                "shield",
            )

    admin_kpi_tone = (
        "crit" if (public_enabled and no_totp_active) else
        ("warn" if active_users and len(totp_users) < len(active_users) else "ok")
    )
    admin_kpi_foot = (
        f'{len(totp_users)} 个已绑定 · {len(no_totp_active)} 个未绑定（公网拒登）'
        if (public_enabled and require_totp and no_totp_active)
        else f'{len(totp_users)} 个已开启 TOTP'
    )
    kpis = (
        '<div class="kpi-grid">'
        + kpi("公网登录入口", "已启用" if public_enabled else "未启用",
              (f"端口 {e(cfg.port)} · " + ("内置 TLS" if cfg.tls else "反向代理 HTTPS" if cfg.trust_proxy else "HTTP")
               + (" · 强制 TOTP" if require_totp else " · TOTP 可选")) if cfg is not None and cfg.enabled else "仅 SSH 隧道可访问",
              tone="ok" if public_enabled else "", ico="globe")
        + kpi("管理员账号", f'{len(active_users)} <small class="muted">启用</small>',
              admin_kpi_foot, tone=admin_kpi_tone, ico="users")
        + kpi("活跃登录会话", str(len(sessions)), "公网 / 完整登录设备", ico="monitor")
        + kpi("24 小时登录失败", str(failed_24h), "持久化限流：单 IP 10 次 / 15 分钟", tone="crit" if failed_24h >= 10 else "", ico="alert")
        + '</div>'
    )
    if not any(user.get("role") == "admin" for user in active_users):
        policy_hint = "请完成 TOTP 绑定。" if require_totp else "当前策略允许仅凭密码登录，建议绑定 TOTP。"
        top_alerts += alert("没有活跃管理员。请创建或启用管理员。" + policy_hint, "warn")

    sess_rows = []
    for s in sessions:
        cur_tag = ' <span class="badge badge-ok">当前会话</span>' if s["is_current"] else ""
        kick_btn = "—" if s["is_current"] else confirm_modal(
            modal_id("kick-sess", s["session_prefix"]),
            "踢下线",
            f"踢出管理员会话 {s['session_prefix']}",
            f"<p>确认立即终止用户 <strong>{e(s['username'])}</strong>（来源 <code>{e(s['client_ip'] or '—')}</code>）的当前登录会话？</p>",
            form("/security/revoke-session", field("prefix", s["session_prefix"]) + field("confirm", "on")
                 + '<button class="btn-sm btn-danger">确认踢下线</button>',
                 csrf, cls="inline-form"),
        )
        sess_rows.append((
            f'<code>{e(s["session_prefix"])}</code>{cur_tag}<br>'
            f'<small>{e(s.get("auth_listener", "unknown"))} · {"已验证 MFA" if s.get("mfa_verified") else "未验证 MFA"} · v{e(s.get("auth_version", 0))}</small>',
            f'<strong>{e(s["username"])}</strong> {badge(ROLE_TITLES.get(s["role"], s["role"]), "muted")}',
            e(s["client_ip"] or "—"),
            f'<small>{e((s["user_agent"] or "—")[:80])}</small>',
            e(fmt_short(s["issued_at"])),
            e(fmt_short(s["expires_at"])),
            kick_btn,
        ))
    revoke_others_btn = (
        confirm_modal(
            modal_id("revoke-others"),
            "吊销其他全部设备会话",
            "吊销其他全部设备会话",
            "<p>除你当前正在使用的浏览器外，其他所有公网 / 完整登录设备会话将立即失效并需重新登录。</p>",
            form("/security/revoke-others", field("confirm", "on") + '<button class="btn-sm btn-danger">确认吊销</button>', csrf, cls="inline-form"),
            trigger_cls="btn-sm btn-sec",
            tone="warn",
        )
        if len(sessions) > 1 or (sessions and not via_public) else ""
    )
    ssh_btn = confirm_modal(
        modal_id("revoke-ssh"),
        "吊销全部 SSH 隧道会话",
        "吊销全部 SSH 隧道会话",
        "<p>将轮换 SSH 会话盐值，所有已通过 SSH 隧道打开的浏览器需要重新运行 <code>quota-refresh.ps1 console</code> 或 <code>quota-refresh.sh console</code> 登录。</p>",
        form("/security/revoke-ssh", field("confirm", "on") + '<button class="btn-sm btn-danger">确认吊销 SSH 会话</button>', csrf, cls="inline-form"),
        trigger_cls="btn-sm btn-sec",
        tone="warn",
    )
    sessions_card = card("活跃登录会话",
                         table(("会话", "账号", "来源 IP", "终端", "登录时间", "过期时间", "操作"), sess_rows) if sess_rows else empty("当前没有完整登录会话", "monitor"),
                         ico="monitor", actions=revoke_others_btn + ssh_btn,
                         sub="SSH 隧道会话由一次性票据签发（12 小时空闲 / 7 天绝对上限），吊销后所有隧道浏览器需重新签发单次链接或执行 quota-refresh 脚本登录。")

    ordered_users = sorted(
        users,
        key=lambda u: (0 if (public_enabled and not u.get("disabled") and not u.get("has_totp")) else 1, u.get("id") or 0),
    )
    user_rows = []
    for u in ordered_users:
        uname = u["username"]
        uid = u.get("id") or uname
        missing_public_totp = public_enabled and not u["disabled"] and not u["has_totp"]
        totp_trigger = "重置 TOTP" if u["has_totp"] else "开启 TOTP"
        ops = [
            confirm_modal(
                modal_id("totp-start", uid),
                totp_trigger,
                f"确认{totp_trigger} · {uname}",
                f"<p>将为账号 <strong>{e(uname)}</strong> 生成新的待生效离线 TOTP 密钥与二维码。</p>"
                "<p class='muted small'>此操作采用两阶段绑定：在您扫码并输入 6 位动态口令校验通过前，当前生效中的 TOTP 配置不会被覆盖；生效后将自动注销该账号其他活跃会话。</p>",
                form("/security/totp", field("username", uname) + field("action", "rotate") + field("confirm", "on")
                     + f'<button class="btn-sm">{"确认生成待验证密钥" if u["has_totp"] else "确认开始绑定"}</button>', csrf, cls="inline-form"),
                trigger_cls="btn-sm btn-sec",
                tone="warn" if u["has_totp"] else "info",
            )
        ]
        if u["has_totp"]:
            off_warn = (
                "<p class='crit-txt small'><strong>警告：</strong>公网入口已启用默认强制 TOTP，关闭后该账号将无法从公网登录，直至重新绑定。</p>"
                if (public_enabled and require_totp)
                else "<p class='muted small'>关闭后将注销该账号其他活跃设备会话，公网登录安全性会降低。</p>"
            )
            ops.append(
                confirm_modal(
                    modal_id("totp-off", uid),
                    "关闭 TOTP",
                    f"关闭 {uname} 的 TOTP 双因素认证",
                    f"<p>确认关闭账号 <strong>{e(uname)}</strong> 的离线 TOTP 双因素认证？</p>{off_warn}",
                    form("/security/totp", field("username", uname) + field("action", "disable") + field("confirm", "on")
                         + '<button class="btn-sm btn-danger">确认关闭 TOTP</button>', csrf, cls="inline-form"),
                    trigger_cls="btn-sm btn-sec",
                    tone="danger",
                )
            )
        if uname != getattr(principal, "subject", None):
            role_opts = "".join(f'<option value="{r}"{" selected" if r == u["role"] else ""}>{e(ROLE_TITLES[r])}</option>' for r in ROLE_SCOPES)
            ops.append(form("/security/user-role", field("username", uname)
                            + f'<select name="role" aria-label="角色">{role_opts}</select><button class="btn-sm btn-sec">改角色</button>',
                            csrf, cls="inline-form"))
            if u["disabled"]:
                ops.append(form("/security/user-status", field("username", uname) + field("action", "enable")
                                + '<button class="btn-sm btn-sec">启用</button>', csrf, cls="inline-form"))
            else:
                ops.append(
                    confirm_modal(
                        modal_id("disable-user", uid),
                        "停用",
                        f"停用管理员账号 {uname}",
                        f"<p>确认停用管理员账号 <strong>{e(uname)}</strong> 并立即注销其全部活跃会话？</p>"
                        "<p class='muted small'>停用后该账号将无法登录，后续可随时重新启用。</p>",
                        form("/security/user-status", field("username", uname) + field("action", "disable") + field("confirm", "on")
                             + '<button class="btn-sm btn-danger">确认停用</button>', csrf, cls="inline-form"),
                        trigger_cls="btn-sm btn-danger",
                        tone="danger",
                    )
                )
            ops.append(
                confirm_modal(
                    modal_id("del-user", uid),
                    "删除",
                    f"删除管理员账号 {uname}",
                    f"<p>确认永久删除管理员账号 <strong>{e(uname)}</strong> 并立即注销其全部活跃会话？此操作不可撤销。</p>",
                    form("/security/delete-user", field("username", uname) + field("confirm", "on")
                         + '<button class="btn-sm btn-danger">确认删除</button>', csrf, cls="inline-form"),
                )
            )
        if missing_public_totp:
            name_cell = f'<span class="totp-warn-cell"><strong class="crit-txt">{e(uname)}</strong>{badge("需绑定 TOTP", "err", ico="alert")}</span>'
            totp_cell = badge("未绑定 · 公网拒登" if require_totp else "未启用 · 高风险", "err", ico="alert")
        else:
            name_cell = f"<strong>{e(uname)}</strong>"
            totp_cell = badge("已启用 TOTP", "ok", ico="check") if u["has_totp"] else badge("未启用", "amber")
        user_rows.append((
            name_cell,
            badge(ROLE_TITLES.get(u["role"], u["role"]), "info"),
            totp_cell,
            badge("已停用", "err") if u["disabled"] else badge("正常", "ok"),
            e(fmt_ago(u.get("last_login_at"), ref_ts)),
            '<div class="btn-row">' + "".join(ops) + "</div>",
        ))
    role_select = "".join(f'<option value="{r}">{e(ROLE_TITLES[r])}（{r}）</option>' for r in ("admin", "operator", "viewer"))
    users_card = card(
        "管理员账号与离线双因素（TOTP）",
        (table(("用户名", "角色", "双因素", "状态", "最近登录", "操作"), user_rows) if user_rows else empty("还没有管理员账号", "users"))
        + '<div class="grid-2" style="margin-top:14px"><div class="card flat"><h3>新增管理员 / 子账号</h3>'
        + form("/security/create-admin",
               '<div class="form-grid">'
               '<label>用户名<input name="username" maxlength="48" required placeholder="2–48 位字母数字 _ . -"></label>'
               f'<label>角色<select name="role">{role_select}</select></label>'
               '<label>初始密码（≥10 位）<input type="password" name="password" minlength="10" autocomplete="new-password" required></label>'
               '</div>' + switch("enable_totp", "开启离线 TOTP 双因素", True, hint="公网入口默认强制要求 TOTP，未绑定将无法从公网登录") +
               '<div class="form-actions"><button class="btn-sm">创建账号</button></div>', csrf)
        + '</div><div class="card flat"><h3>修改登录密码</h3>'
        + form("/security/password",
               '<div class="form-grid">'
               f'<label>目标用户名<input name="username" value="{e(principal.subject if principal and principal.user_id else (users[0]["username"] if users else "admin"))}" maxlength="48" required></label>'
               '<label>新密码（≥10 位）<input type="password" name="password" minlength="10" autocomplete="new-password" required></label>'
               '</div><div class="form-actions"><button class="btn-sm btn-sec">更新密码</button>'
               '<span class="hint">修改后该账号的其他设备会话会被注销。</span></div>', csrf)
        + '</div></div>'
        + '<p class="hint">角色权限：<b>管理员</b> 全部功能；<b>运维操作</b> 检查、唤醒、兑换、授权已有槽位、修改策略；<b>只读查看</b> 仅浏览额度与日志。</p>',
        ico="users",
    )
    audit_rows = []
    for ev in audits:
        detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
        ev_name = ev.get("event")
        tone = (
            "err" if ev_name in ("login_failed", "login_throttled", "login_blocked_no_totp", "totp_decrypt_failed", "console_error", "console_key_rotate_rolled_back")
            else ("ok" if ev_name in ("login_ok", "totp_rotated", "console_key_rotated") else "muted")
        )
        audit_rows.append((
            e(fmt(ev.get("at"))),
            e(ev.get("username") or "—"),
            badge(AUDIT_EVENTS.get(ev_name, ev_name), tone),
            e(ev.get("client_ip") or "—"),
            format_audit_detail_html(ev_name, detail, username=ev.get("username") or ""),
        ))
    audit_card = card("最近安全审计日志", table(("时间", "用户名", "事件", "来源 IP", "详情"), audit_rows) if audit_rows else empty("暂无审计记录", "shield"),
                      ico="shield", actions='<a class="btn btn-sm btn-sec" href="/activity?kinds=auth,op&hours=168">在日志中查看</a>')
    stage = top_alerts + flash_html + kpis + users_card + sessions_card + audit_card
    return page("安全与会话", stage, wide=True, active="security",
                subtitle="管理公网登录使用的管理员账号、双因素、活跃会话与审计日志；SSH 隧道入口不受影响。")


def handle_security_post(db, path, f, *, principal, client_ip, auth=None):
    try:
        FullAuthBackend.ensure_schema(db)
    except Exception:
        pass
    actor = principal.subject
    csrf = principal.csrf_token
    active_key = getattr(auth, "key", None)
    if path == "/security/create-admin":
        created = create_admin_user(db, f.get("username", ""), f.get("password", ""), role=f.get("role", "admin"),
                                    enable_totp="enable_totp" in f, actor=actor, client_ip=client_ip)
        if created.get("totp_secret"):
            flash = _totp_flash(created["username"], created["totp_secret"], created["totp_uri"],
                                f'已创建{e(ROLE_TITLES.get(created["role"], created["role"]))}账号')
        else:
            cfg = ctx().public
            req_totp = bool(cfg.require_totp) if cfg is not None else public_require_totp()
            if cfg is not None and cfg.enabled and not cfg.blocking() and req_totp:
                flash = alert(
                    f'已创建账号 <strong>{e(created["username"])}</strong>（未开启 TOTP）。'
                    '公网入口已开启默认强制 TOTP，请点击下方「开启 TOTP」完成两阶段绑定后再从公网登录。',
                    "warn",
                )
            else:
                flash = alert(f'已创建账号 <strong>{e(created["username"])}</strong>（未开启 TOTP）。', "ok")
        return security_page(db, csrf, principal=principal, flash_html=flash)
    if path == "/security/password":
        target = f.get("username", "")
        keep = principal.session_hash if target == principal.subject else ""
        set_admin_password(db, target, f.get("password", ""), client_ip=client_ip, actor=actor, keep_hash=keep)
        return security_page(db, csrf, principal=principal,
                             flash_html=alert(f'已更新账号 <strong>{e(target)}</strong> 的登录密码，其他设备会话已注销。', "ok"))
    if path == "/security/totp":
        target = validate_username(f.get("username", ""))
        action = (f.get("action") or "rotate").strip().lower()
        keep = principal.session_hash if target == principal.subject else ""
        if action == "disable":
            if not is_confirmed(f):
                raise ValueError("请先在确认弹窗中确认关闭 TOTP")
            res = configure_admin_totp(db, target, enable=False, client_ip=client_ip, actor=actor, keep_hash=keep)
            flash = alert(f'已关闭 <strong>{e(res["username"])}</strong> 的 TOTP 双因素认证，其他设备会话已注销。', "warn")
            return security_page(db, csrf, principal=principal, flash_html=flash)
        if action not in ("rotate", "start", "enable"):
            raise ValueError("未知的 TOTP 操作")
        if not is_confirmed(f):
            raise ValueError("请先在确认弹窗中确认开启或重置 TOTP")
        # Stage 1 of two-phase TOTP binding: NEVER overwrite existing admin_users.totp_secret yet!
        row = db.execute(
            "SELECT id, username, (totp_secret IS NOT NULL) AS has_totp FROM admin_users WHERE username=%s",
            (target,),
        ).fetchone()
        if not row:
            raise ValueError("找不到该管理员账号")
        raw_totp = generate_totp_secret()
        uri = totp_provisioning_uri(target, raw_totp)
        pending_token = create_pending_totp_token(target, raw_totp, actor=actor, ttl=PENDING_TOTP_TTL, key=active_key)
        panel = _totp_pending_card(csrf, target, raw_totp, uri, pending_token, had_totp=bool(row.get("has_totp")))
        return security_page(db, csrf, principal=principal, flash_html=panel)
    if path == "/security/totp-confirm":
        # Stage 2 of two-phase TOTP binding: verify 6-digit OTP before persisting to DB.
        target = validate_username(f.get("username", ""))
        pending_token = (f.get("pending_token") or "").strip()
        otp = (f.get("otp") or "").strip()
        pending = inspect_pending_totp_token(
            pending_token,
            expected_username=target,
            expected_actor=actor,
            key=active_key,
        )
        row = db.execute(
            "SELECT id, username, (totp_secret IS NOT NULL) AS has_totp FROM admin_users WHERE username=%s",
            (target,),
        ).fetchone()
        if not row:
            raise ValueError("找不到该管理员账号")
        matched_step = verify_totp_code(pending["secret"], otp, last_step=0)
        if matched_step is None:
            uri = totp_provisioning_uri(target, pending["secret"])
            panel = _totp_pending_card(
                csrf,
                target,
                pending["secret"],
                uri,
                pending_token,
                error_msg="6 位动态口令校验未通过，请核对验证器时间或重新输入；原有 TOTP 设置未受影响。",
                had_totp=bool(row.get("has_totp")),
            )
            return security_page(db, csrf, principal=principal, flash_html=panel)
        if not consume_pending_totp_nonce(pending["nonce"], pending["exp"]):
            raise ValueError("该 TOTP 绑定会话已生效或已失效，请勿重复提交。")
        keep = principal.session_hash if target == principal.subject else ""
        commit_admin_totp(
            db,
            target,
            pending["secret"],
            matched_step,
            client_ip=client_ip,
            actor=actor,
            keep_hash=keep,
            key=active_key,
        )
        flash = alert(f'已验证并生效 <strong>{e(target)}</strong> 的离线 TOTP 双因素认证，其他设备会话已注销。', "ok", "check")
        return security_page(db, csrf, principal=principal, flash_html=flash)
    if path == "/security/user-status":
        target = f.get("username", "")
        if target == principal.subject:
            raise ValueError("不能停用当前正在登录的自身账号")
        disabling = f.get("action") == "disable"
        if disabling and not is_confirmed(f):
            raise ValueError("请先在确认弹窗中确认停用该账号")
        set_admin_status(db, target, disabled=disabling, client_ip=client_ip, actor=actor)
        return None
    if path == "/security/user-role":
        target = f.get("username", "")
        if target == principal.subject:
            raise ValueError("不能修改当前登录账号自身的角色")
        current = db.execute("SELECT disabled FROM admin_users WHERE username=%s", (target,)).fetchone()
        set_admin_status(db, target, disabled=bool(current and current.get("disabled")), role=f.get("role"),
                         client_ip=client_ip, actor=actor)
        return None
    if path == "/security/delete-user":
        target = f.get("username", "")
        if target == principal.subject:
            raise ValueError("不能删除当前正在登录的自身账号")
        if not is_confirmed(f):
            raise ValueError("请先勾选确认删除")
        delete_admin_user(db, target, client_ip=client_ip, actor=actor)
        return None
    if path in ("/security/revoke-session", "/security/revoke-others", "/security/revoke-ssh") and not is_confirmed(f):
        raise ValueError("请先在弹窗中确认吊销会话")
    if path == "/security/revoke-session":
        revoke_session_prefix(db, f.get("prefix", ""), client_ip=client_ip, actor=actor)
        return None
    if path == "/security/revoke-others":
        revoke_other_sessions(db, keep_hash=principal.session_hash, client_ip=client_ip, actor=actor)
        return None
    if path == "/security/revoke-ssh":
        revoke_ssh_sessions()
        from .auth import record_auth_audit
        try:
            record_auth_audit(db, actor, "ssh_sessions_revoked", client_ip)
        except Exception:
            pass
        return None
    raise ValueError("未知的安全操作")
