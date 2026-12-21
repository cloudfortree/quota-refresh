"""Console-wide UI preferences persisted in PostgreSQL (`console_settings`)."""
from contextlib import nullcontext
import hashlib
import json
import re
import time
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .bindings import WAKE_PROMPT
from .errors import DEFAULT_MAX_RETRY_FAILURES

SETTINGS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS console_settings (
    key text PRIMARY KEY,
    value jsonb NOT NULL,
    updated_at bigint NOT NULL,
    updated_by text NOT NULL DEFAULT ''
);
"""

THEMES = {"auto": "跟随系统", "light": "浅色", "dark": "深色"}
DENSITIES = {"comfortable": "舒适", "compact": "紧凑"}
ACCOUNT_VIEWS = {"cards": "卡片", "table": "表格", "matrix": "额度矩阵"}
ACCOUNT_SORTS = {
    "provider": "厂商 / 名称",
    "reset": "最近刷新优先",
    "remaining": "剩余额度最少优先",
    "cards": "重置卡临期优先",
    "status": "需要处理优先",
}
RESET_FORMATS = {"both": "时刻 + 倒计时", "relative": "仅倒计时", "absolute": "仅时刻"}
REFRESH_MODE_TITLES = {"all": "5h + 周限", "weekly": "仅周限", "short": "仅 5 小时"}
WAKE_PROMPTS = {
    "Output OK only": "Output OK only（默认 · 约 3 输入 + 1 输出 Token，纯输出词降低误触发消息与 Shell 工具风险）",
    "Reply OK only": "Reply OK only（兼容预设 · 约 3 输入 + 1 输出 Token）",
    "Reply 1": "Reply 1（超短实验预设 · 约 2 输入 + 1 输出 Token）",
}
COMMON_ZONES = ("Asia/Shanghai", "Asia/Hong_Kong", "Asia/Tokyo", "Asia/Singapore", "UTC",
                "Europe/London", "Europe/Berlin", "America/Los_Angeles", "America/New_York")

DEFAULTS = {
    "theme": "auto",
    "density": "comfortable",
    "timezone": "",
    "auto_refresh": 0,
    "page_size": 25,
    "accounts_view": "cards",
    "accounts_sort": "provider",
    "hide_disabled": False,
    "batch_count": 2,
    "log_window_hours": 24,
    "expiry_warn_hours": 24,
    "low_quota_percent": 20,
    # Display
    "timeline_hours": 72,
    "timeline_limit": 10,
    "card_window_limit": 0,
    "rail_window_count": 2,
    "reset_format": "both",
    "show_disabled_windows": True,
    "card_click": True,
    "card_quick_controls": True,
    # Defaults applied to newly created account slots
    "new_poll_seconds": 600,
    "new_min_poll_seconds": 60,
    "new_accel_ratio": 0.25,
    "new_lead_seconds": 300,
    "new_wake": True,
    "new_redeem": True,
    "new_smart_redeem": False,
    "new_refresh_mode": "all",
    "wake_prompt": WAKE_PROMPT,
    "max_retry_failures": DEFAULT_MAX_RETRY_FAILURES,
    "price_doc_sync_hours": 24,
    "save_fingerprint_history": True,
    "probe_retention_days": 90,
    "probe_daily_limit": 20,
    # Outbound alerts (admin-only configuration, strictly OFF by default)
    "alert_enabled": False,
    "alert_channel": "webhook",
    "alert_url": "",
    "alert_secret": "",
    "alert_chat_id": "",
    "alert_cooldown_minutes": 60,
    "alert_on_account_error": True,
    "alert_on_card_expiry": True,
    "alert_on_runner_offline": True,
    "alert_on_price_failure": True,
    "alert_on_global_reset": True,
    "alert_on_doctor_fail": True,
}
ALERT_SETTING_KEYS = frozenset({
    "alert_enabled",
    "alert_channel",
    "alert_url",
    "alert_secret",
    "alert_chat_id",
    "alert_cooldown_minutes",
    "alert_on_account_error",
    "alert_on_card_expiry",
    "alert_on_runner_offline",
    "alert_on_price_failure",
    "alert_on_global_reset",
    "alert_on_doctor_fail",
})
BOOL_KEYS = frozenset(k for k, v in DEFAULTS.items() if isinstance(v, bool))
NEW_ACCOUNT_COLUMNS = {
    "new_poll_seconds": "poll_seconds", "new_min_poll_seconds": "min_poll_seconds", "new_accel_ratio": "accel_ratio",
    "new_lead_seconds": "lead_seconds", "new_wake": "wake", "new_redeem": "redeem", "new_smart_redeem": "smart_redeem",
}


def _validate(key, value):
    if key == "theme":
        if value not in THEMES:
            raise ValueError("主题取值无效")
        return value
    if key == "density":
        if value not in DENSITIES:
            raise ValueError("界面密度取值无效")
        return value
    if key == "timezone":
        text = str(value or "").strip()
        if not text:
            return ""
        if len(text) > 64:
            raise ValueError("时区名称过长")
        try:
            ZoneInfo(text)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError(f"未知时区：{text}") from None
        return text
    if key == "accounts_view":
        if value not in ACCOUNT_VIEWS:
            raise ValueError("账号视图取值无效")
        return value
    if key == "accounts_sort":
        if value not in ACCOUNT_SORTS:
            raise ValueError("排序方式取值无效")
        return value
    if key in BOOL_KEYS:
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "on", "yes")
        return bool(value)
    if key == "reset_format":
        if value not in RESET_FORMATS:
            raise ValueError("刷新时间显示格式取值无效")
        return value
    if key == "new_refresh_mode":
        if value not in REFRESH_MODE_TITLES:
            raise ValueError("默认刷新节奏取值无效")
        return value
    if key == "wake_prompt":
        if value not in WAKE_PROMPTS:
            raise ValueError("最低唤醒提示词预设无效")
        return value
    if key == "alert_channel":
        from .alerts import ALERT_CHANNELS
        chan = str(value or "").strip().lower()
        if chan not in ALERT_CHANNELS:
            raise ValueError("告警渠道取值无效")
        return chan
    if key == "alert_url":
        from .alerts import validate_alert_url
        return validate_alert_url(value)
    if key == "alert_secret":
        from .alerts import validate_alert_text_field
        return validate_alert_text_field(value, max_len=512, label="Secret / Token")
    if key == "alert_chat_id":
        from .alerts import validate_alert_text_field
        return validate_alert_text_field(value, max_len=128, label="Chat ID / Target")
    if key == "new_accel_ratio":
        text = str(value).strip()
        try:
            num = float(text[:-1]) / 100 if text.endswith("%") else float(text)
        except ValueError:
            raise ValueError("加速比例需为小数或百分比") from None
        if not 0 < num <= 1:
            raise ValueError("加速比例需在 (0, 1] 之间")
        return round(num, 4)
    ranges = {
        "auto_refresh": (0, 3600),
        "page_size": (10, 100),
        "batch_count": (1, 20),
        "log_window_hours": (1, 24 * 30),
        "expiry_warn_hours": (1, 24 * 14),
        "low_quota_percent": (1, 90),
        "timeline_hours": (12, 24 * 14),
        "timeline_limit": (5, 50),
        "card_window_limit": (0, 12),
        "rail_window_count": (0, 6),
        "new_poll_seconds": (10, 86400),
        "new_min_poll_seconds": (10, 86400),
        "new_lead_seconds": (15, 2592000),
        "max_retry_failures": (0, 200),
        "price_doc_sync_hours": (1, 24 * 7),
        "probe_retention_days": (1, 3650),
        "probe_daily_limit": (0, 500),
        "alert_cooldown_minutes": (1, 10080),
    }
    if key in ranges:
        lo, hi = ranges[key]
        try:
            num = int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{key} 需为整数") from None
        if key == "auto_refresh" and num and num < 5:
            raise ValueError("自动刷新间隔至少 5 秒（0 表示关闭）")
        if not lo <= num <= hi:
            raise ValueError(f"{key} 需在 {lo}–{hi} 之间")
        return num
    raise ValueError(f"未知设置项：{key}")


def ensure_schema(db):
    db.execute(SETTINGS_SCHEMA_SQL)


ALERT_TARGET_FIELDS = ("alert_channel", "alert_url", "alert_chat_id", "alert_secret")


class LoadedSettings(dict):
    """`load_settings()` result: plain settings dict plus snapshot metadata from the same DB read."""

    alert_target_version = ""
    load_error = False


def alert_target_version(current):
    """Stable opaque digest of the saved alert destination group for optimistic concurrency."""
    cur = current if isinstance(current, dict) else {}
    raw_channel = str(cur.get("alert_channel") or "webhook").strip().lower()
    raw_url = normalize_alert_target(cur.get("alert_url") or "")
    raw_chat = str(cur.get("alert_chat_id") or "").strip()
    raw_secret = str(cur.get("alert_secret") or "").strip()
    payload = json.dumps([raw_channel, raw_url, raw_chat, raw_secret], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def current_alert_target_version(db):
    """Read raw persisted alert destination fields and return their optimistic-lock digest."""
    if db is None:
        return alert_target_version({})
    info = getattr(db, "info", None)
    in_tx = getattr(info, "transaction_status", 0) == 2
    tx = getattr(db, "transaction", None)
    try:
        if in_tx and callable(tx):
            with tx():
                rows = db.execute("SELECT key, value FROM console_settings").fetchall()
        else:
            rows = db.execute("SELECT key, value FROM console_settings").fetchall()
    except Exception:
        return ""
    raw = {r["key"]: r["value"] for r in (rows or ()) if r.get("key") in ALERT_TARGET_FIELDS}
    return alert_target_version(raw)


def load_settings(db):
    """Return merged settings; any database problem falls back to defaults (UI must still render)."""
    merged = LoadedSettings(DEFAULTS)
    if db is None:
        merged.alert_target_version = alert_target_version({})
        merged.load_error = False
        return merged
    info = getattr(db, "info", None)
    in_tx = getattr(info, "transaction_status", 0) == 2  # PQTRANS_INTRANS
    tx = getattr(db, "transaction", None)
    try:
        if in_tx and callable(tx):
            with tx():
                rows = db.execute("SELECT key, value FROM console_settings").fetchall()
        else:
            rows = db.execute("SELECT key, value FROM console_settings").fetchall()
    except Exception:
        merged.alert_target_version = ""
        merged.load_error = True
        return merged
    target = {}
    for row in rows or ():
        try:
            key = row["key"]
            if key in ALERT_TARGET_FIELDS:
                target[key] = row["value"]
            elif key in DEFAULTS:
                merged[key] = _validate(key, row["value"])
        except (KeyError, TypeError, ValueError):
            continue
    merged.alert_target_version = alert_target_version(target)
    merged.load_error = False
    # Never mix a default endpoint with credentials for a rejected saved endpoint.
    try:
        if any(not isinstance(v, str) for v in target.values()):
            raise ValueError("告警目标字段格式无效")
        validated = {k: _validate(k, v) for k, v in target.items()}
    except (TypeError, ValueError):
        merged["alert_target_invalid"] = True
        from .alerts import ALERT_CHANNELS
        if isinstance(target.get("alert_channel"), str) and target["alert_channel"] in ALERT_CHANNELS:
            merged["alert_channel"] = target["alert_channel"]
    else:
        merged.update(validated)
    return merged


def load_wake_prompt(db):
    """Return the configured minimal wake prompt, falling back safely to the default."""
    return load_settings(db).get("wake_prompt", WAKE_PROMPT)


def save_settings(db, values, *, actor="", alert_form=False, require_target_version=False):
    """Validate then persist all keys in ONE transaction (readers never see half-applied groups)."""
    from psycopg.types.json import Jsonb

    at = int(time.time())
    tx = getattr(db, "transaction", None)
    with (tx() if callable(tx) else nullcontext()):
        ensure_schema(db)
        if alert_form or any(k in values for k in ALERT_TARGET_FIELDS):
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('qr-alert-settings', 41))")
            # Read the raw saved group under lock. UI defaults can hide rejected destinations.
            rows = db.execute("SELECT key, value FROM console_settings").fetchall()
            current = {r["key"]: r["value"] for r in rows}
            expected_version = str(values.get("expected_target_version") or "").strip()
            if require_target_version or expected_version:
                if not expected_version or expected_version != alert_target_version(current):
                    raise ValueError("告警目标配置已在其他页面变更，请刷新告警设置页核对目标后再保存")
            if alert_form:
                values = parse_alerts_form(values, current)
            else:
                values = _bind_alert_target(AlertFormResult(values), current)
        clean = {k: _validate(k, v) for k, v in values.items() if k in DEFAULTS}
        for key, value in clean.items():
            db.execute(
                """INSERT INTO console_settings(key, value, updated_at, updated_by) VALUES(%s, %s, %s, %s)
                   ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at,
                   updated_by=EXCLUDED.updated_by""",
                (key, Jsonb(value), at, (actor or "")[:64]),
            )
    if alert_form:
        values.update(clean)
        return values
    return clean


NULLABLE_KEYS = frozenset({"timezone"})


def parse_settings_form(form, *, allow_alerts=False):
    """Map an HTML form (checkbox semantics) onto the settings dictionary."""
    out = {}
    present = set(str(form.get("bool_keys", "")).split(","))
    nullable = set(str(form.get("nullable_keys", "")).split(",")) & NULLABLE_KEYS
    for key in DEFAULTS:
        if not allow_alerts and key in ALERT_SETTING_KEYS:
            continue
        if key in BOOL_KEYS:
            if f"{key}__present" in form or key in present:
                out[key] = key in form
            continue
        if key in form:
            if str(form[key]).strip() != "":
                out[key] = form[key]
            elif key in nullable or f"{key}__present" in form:
                out[key] = ""
    return out


class AlertFormResult(dict):
    """`parse_alerts_form()` result: a plain settings dict plus structured change markers.

    Attributes: `target_changed`, `channel_changed`, `auto_cleared` (keys wiped because the stored
    credential no longer matches the new target/channel) and `notices` (human-readable hints).
    """

    target_changed = False
    channel_changed = False
    auto_cleared = ()
    notices = ()


def normalize_alert_target(url):
    """Canonical comparison form of an alert URL (scheme/host case, default port, empty path)."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return text
    scheme = (parsed.scheme or "").lower()
    port_part = "" if port in (None, {"http": 80, "https": 443}.get(scheme)) else f":{port}"
    host_part = f"[{host}]" if ":" in host else host
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{host_part}{port_part}{parsed.path or '/'}{query}"


def alert_form_changes(result):
    """Structured change summary for UI notices (safe on plain dicts too)."""
    return {
        "target_changed": bool(getattr(result, "target_changed", False)),
        "channel_changed": bool(getattr(result, "channel_changed", False)),
        "auto_cleared": list(getattr(result, "auto_cleared", ()) or ()),
        "notices": list(getattr(result, "notices", ()) or ()),
    }


def parse_alerts_form(form, current=None):
    """Preserve blank credentials only for the same channel, URL source and recipient."""
    cur = dict(DEFAULTS)
    if isinstance(current, dict):
        cur.update(current)
    old_channel = str(cur.get("alert_channel") or "webhook").strip().lower()
    new_channel = str(form.get("alert_channel") or old_channel or "webhook").strip().lower()
    out = AlertFormResult({
        "alert_enabled": "alert_enabled" in form,
        "alert_channel": new_channel,
        "alert_on_account_error": "alert_on_account_error" in form,
        "alert_on_card_expiry": "alert_on_card_expiry" in form,
        "alert_on_runner_offline": "alert_on_runner_offline" in form,
        "alert_on_price_failure": "alert_on_price_failure" in form,
        "alert_on_global_reset": "alert_on_global_reset" in form,
        "alert_on_doctor_fail": "alert_on_doctor_fail" in form,
    })
    if str(form.get("alert_cooldown_minutes", "")).strip() != "":
        out["alert_cooldown_minutes"] = form["alert_cooldown_minutes"]
    for key, clear_field in (
        ("alert_url", "clear_alert_url"),
        ("alert_secret", "clear_alert_secret"),
        ("alert_chat_id", "clear_alert_chat_id"),
    ):
        if clear_field in form:
            out[key] = ""
        elif str(form.get(key, "")).strip() != "":
            out[key] = str(form[key]).strip()
        # Blank without explicit clear flag -> candidate to keep the stored value (checked below).
    return _bind_alert_target(out, cur)


def _bind_alert_target(out, cur):
    """Apply changes against the saved group, including non-form settings writes."""
    old_channel = str(cur.get("alert_channel") or "webhook").strip().lower()
    new_channel = str(out.get("alert_channel", old_channel)).strip().lower()
    auto_cleared, notices = [], []

    def clear_inherited(key, label):
        if key not in out and cur.get(key):
            out[key] = ""
            auto_cleared.append(key)
            notices.append(f"告警目标已变更，原 {label} 已自动清空。")

    channel_changed = new_channel != old_channel
    old_url = str(cur.get("alert_url") or "").strip()
    old_chat = str(cur.get("alert_chat_id") or "").strip()
    if channel_changed:
        clear_inherited("alert_url", "URL")
    chat_changed = out.get("alert_chat_id", old_chat) != old_chat
    old_secret = str(cur.get("alert_secret") or "").strip()
    bot_changed = new_channel == "telegram" and out.get("alert_secret", old_secret) != old_secret
    if new_channel == old_channel == "telegram" and (chat_changed or bot_changed) and "alert_url" not in out:
        # A bot URL can itself carry credentials, even when alert_secret is empty.
        if re.search(r"/(?:bot[^/]+|sendmessage)(?:/|$)", urlsplit(old_url).path, re.I):
            raise ValueError("Telegram URL 已含 Bot 凭据。请显式填写新 URL，或勾选清除 URL 使用官方地址。")
    new_url = out.get("alert_url", old_url)
    url_changed = normalize_alert_target(new_url) != normalize_alert_target(old_url)
    if channel_changed or url_changed or bot_changed:
        clear_inherited("alert_chat_id", "Chat ID / Target")
    target_changed = url_changed or bot_changed or (new_channel in {"ntfy", "telegram", "bark"} and chat_changed)
    if channel_changed or target_changed:
        clear_inherited("alert_secret", "Secret / Token")
    out.target_changed = target_changed
    out.channel_changed = channel_changed
    out.auto_cleared = tuple(auto_cleared)
    out.notices = tuple(notices)
    return out


def new_account_overrides(settings, provider):
    """Column values for a freshly created slot that differ from the schema defaults (empty -> no SQL)."""
    values = {}
    for key, column in NEW_ACCOUNT_COLUMNS.items():
        value = (settings or {}).get(key, DEFAULTS[key])
        if column in ("redeem", "smart_redeem") and provider not in ("codex", "claude"):
            continue
        baseline = DEFAULTS[key] if column != "redeem" else provider in ("codex", "claude")
        if value != baseline:
            values[column] = value
    mode = (settings or {}).get("new_refresh_mode", "all")
    if mode in ("weekly", "short"):
        values["window_modes"] = {"*": mode}
    return values
