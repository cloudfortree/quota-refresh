"""Batch credential import: multi-account parsing, multipart uploads and background jobs.

Supported inputs (aligned with Cockpit-Tools import sources):
- One `refresh_token` per line (Google `1//...` tokens or ChatGPT OAuth refresh tokens).
- Codex `auth.json`, Cockpit exports (`[{...}]` or `{"accounts": [...]}`), JSON Lines.
- Antigravity `antigravity-oauth-token`, Antigravity Tools account files, Cockpit `[{email, refresh_token}]`.
- Multiple uploaded `.json` / `.txt` files in one request.

Every entry is verified independently through `login.import_auth` (token refresh + read-only usage probe)
into its own slot; failures roll back the slot they created. Secrets never leave this process and are
never rendered back: results only expose masked e-mails and short reasons.
"""
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import HTTP

from .errors import redact_secrets
from .login import _describe_candidate, _pick_str, validate_provider_credential_shape

MAX_ENTRIES = 50
MAX_FILES = 20
MAX_FILE_BYTES = 256 * 1024
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
JOB_TTL_SECONDS = 3600


@dataclass
class CredentialEntry:
    source: str
    index: int
    raw: str
    description: str
    fingerprint: str


def _refresh_token_of(item):
    if not isinstance(item, dict):
        return ""
    if isinstance(item.get("claudeAiOauth"), dict):
        item = item["claudeAiOauth"]
    for nested_key in ("tokens", "token"):
        nested = item.get(nested_key)
        if isinstance(nested, dict):
            value = _pick_str(nested, "refresh_token", "refreshToken")
            if value:
                return value
    return _pick_str(item, "refresh_token", "refreshToken")


_OUTER_SAFE_VENDOR_KEYS = (
    "auth_mode", "authMode", "auth_method", "authMethod",
    "subscriptionType", "rateLimitTier", "oauth_provenance",
)


def _inherit_outer_markers(outer, items):
    inherited = {k: outer[k] for k in _OUTER_SAFE_VENDOR_KEYS if k in outer and outer[k] is not None}
    if not inherited:
        return items
    out = []
    for item in items:
        if isinstance(item, dict):
            merged = dict(item)
            for k, v in inherited.items():
                merged.setdefault(k, v)
            out.append(merged)
        else:
            out.append(item)
    return out


def _validate_outer(provider, parsed, source):
    if isinstance(parsed, dict) and isinstance(parsed.get("accounts"), (list, dict)):
        outer = {k: v for k, v in parsed.items() if k != "accounts"}
        validate_provider_credential_shape(
            provider,
            obj=outer,
            refresh=_pick_str(outer, "refresh_token", "refreshToken"),
            prefix=f"{source}：",
        )


def _flatten(parsed):
    if isinstance(parsed, dict):
        accounts = parsed.get("accounts")
        if isinstance(accounts, list):
            for item in accounts:
                if not isinstance(item, (dict, str)):
                    raise ValueError("JSON accounts 数组只能包含账号对象或 refresh_token 字符串")
            return _inherit_outer_markers(parsed, list(accounts))
        if isinstance(accounts, dict):
            return _inherit_outer_markers(parsed, [v for v in accounts.values() if isinstance(v, dict)])
        return [parsed]
    if isinstance(parsed, list):
        out = []
        for item in parsed:
            if isinstance(item, (dict, str)):
                out.append(item)
            else:
                raise ValueError("JSON 数组只能包含账号对象或 refresh_token 字符串")
        return out
    raise ValueError("JSON 顶层必须是对象或数组")


def _token_line_ok(token):
    return token and len(token) <= 4096 and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in '{}[]":,'
                                                    for ch in token)


def _describe_token(token, index):
    tail = token[-4:] if len(token) > 12 else ""
    kind = "Google refresh_token" if token.startswith("1//") else (
        "Claude refresh_token" if token.startswith("sk-ant-ort") else "refresh_token")
    return f"#{index} {kind}" + (f"（…{tail}）" if tail else "")


def split_credential_entries(provider, text="", files=()):
    """Return de-duplicated `CredentialEntry` objects; raises ValueError with a readable reason."""
    if provider not in ("codex", "antigravity", "claude"):
        raise ValueError("Unsupported provider")
    blobs = []
    if text and text.strip():
        blobs.append(("粘贴内容", text))
    for name, content in files or ():
        if content and content.strip():
            blobs.append((name or "上传文件", content))
    if not blobs:
        raise ValueError("请粘贴凭据内容或选择要上传的文件")
    entries, seen = [], set()
    counter = 0
    for source, blob in blobs:
        body = blob.lstrip("\ufeff").strip()
        items = []
        if body[:1] in ("{", "["):
            try:
                parsed_docs = [json.loads(body)]
            except ValueError as first_error:
                lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
                try:
                    parsed_docs = [json.loads(ln) for ln in lines]
                except ValueError:
                    raise ValueError(f"{source}：JSON 格式无效（{first_error}）") from None
            for parsed in parsed_docs:
                _validate_outer(provider, parsed, source)
                items.extend(_flatten(parsed))
        else:
            for line in body.splitlines():
                token = line.strip()
                if not token or token.startswith("#"):
                    continue
                if not _token_line_ok(token):
                    raise ValueError(f"{source}：每行只能包含一个 refresh_token（不能含空格或 JSON 符号）")
                items.append(token)
        for item in items:
            counter += 1
            if isinstance(item, str):
                token = item.strip()
                if not _token_line_ok(token):
                    raise ValueError(f"{source}：第 {counter} 项 refresh_token 格式无效")
                validate_provider_credential_shape(provider, token=token, prefix=f"{source}：第 {counter} 项")
                raw, fingerprint_src, desc = token, token, _describe_token(token, counter)
            else:
                refresh = _refresh_token_of(item)
                validate_provider_credential_shape(provider, obj=item, refresh=refresh, prefix=f"{source}：第 {counter} 项")
                raw = json.dumps(item, ensure_ascii=False)
                fingerprint_src = refresh or raw
                desc = _describe_candidate(item, counter)
            fp = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()[:16]
            if fp in seen:
                continue
            seen.add(fp)
            entries.append(CredentialEntry(source=source, index=counter, raw=raw, description=desc, fingerprint=fp))
            if len(entries) > MAX_ENTRIES:
                raise ValueError(f"单次最多导入 {MAX_ENTRIES} 个账号，请分批导入")
    if not entries:
        raise ValueError("没有找到可导入的凭据条目")
    return entries


def parse_multipart(content_type, body):
    """Parse multipart/form-data into (fields, files) with strict size limits."""
    if len(body) > MAX_UPLOAD_BYTES:
        raise ValueError("上传内容过大（上限 2 MiB）")
    if "multipart/form-data" not in (content_type or "").lower() or "boundary=" not in content_type:
        raise ValueError("Unsupported upload encoding")
    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1", "replace")
    msg = BytesParser(policy=HTTP).parsebytes(header + body)
    if not msg.is_multipart():
        raise ValueError("Malformed multipart body")
    fields, files = {}, []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name or len(name) > 64:
            continue
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename is not None:
            if not payload:
                continue
            if len(files) >= MAX_FILES:
                raise ValueError(f"单次最多上传 {MAX_FILES} 个文件")
            if len(payload) > MAX_FILE_BYTES:
                raise ValueError(f"文件 {filename[:60]} 超过 256 KiB")
            try:
                text = payload.decode("utf-8-sig")
            except UnicodeDecodeError:
                raise ValueError(f"文件 {filename[:60]} 不是 UTF-8 文本") from None
            safe_name = "".join(ch for ch in filename[-80:] if ch.isprintable() and ch not in "\\/")
            files.append((safe_name or "upload.json", text))
        else:
            try:
                fields[name] = payload.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError("表单字段编码无效") from None
    return fields, files


class ImportJobs:
    """In-process registry of background batch imports (kept alive while running)."""

    def __init__(self, *, slot_lock=None):
        self.lock = slot_lock if slot_lock is not None else threading.RLock()
        self.jobs = {}

    def _prune(self):
        cutoff = time.time() - JOB_TTL_SECONDS
        self.jobs = {k: v for k, v in self.jobs.items() if v["status"] == "running" or v["updated"] > cutoff}

    def has_active(self):
        with self.lock:
            return any(job["status"] == "running" for job in self.jobs.values())

    def get(self, job_id):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return None
            return {k: (list(v) if isinstance(v, list) else v) for k, v in job.items() if not k.startswith("_")}

    def recent(self, limit=6):
        with self.lock:
            self._prune()
            rows = sorted(self.jobs.values(), key=lambda j: j["created"], reverse=True)[:limit]
            return [{k: v for k, v in j.items() if not k.startswith("_")} for j in rows]

    def busy_slots(self):
        with self.lock:
            return {r["slot"] for j in self.jobs.values() if j["status"] == "running"
                    for r in j["results"] if r.get("slot")} | {
                s for j in self.jobs.values() if j["status"] == "running" for s in j["_reserved"]}

    def cancel(self, job_id):
        with self.lock:
            job = self.jobs.get(job_id)
            if job and job["status"] == "running":
                job["_cancel"].set()
                return True
        return False

    def start(self, provider, entries, *, runner, connect_fn, import_fn, add_fn, remove_fn, devices=None,
              allow_create=True, label="", actor="", audit_fn=None):
        job_id = secrets.token_hex(6)
        job = {
            "id": job_id,
            "provider": provider,
            "status": "running",
            "total": len(entries),
            "done": 0,
            "ok": 0,
            "failed": 0,
            "created": time.time(),
            "updated": time.time(),
            "actor": actor,
            "results": [{"index": e.index, "source": e.source, "description": e.description,
                         "status": "queued", "detail": "", "slot": ""} for e in entries],
            "_cancel": threading.Event(),
            "_reserved": set(),
        }
        with self.lock:
            self._prune()
            self.jobs[job_id] = job
        thread = threading.Thread(
            target=self._run,
            args=(job, entries),
            kwargs=dict(provider=provider, runner=runner, connect_fn=connect_fn, import_fn=import_fn, add_fn=add_fn,
                        remove_fn=remove_fn, devices=devices, allow_create=allow_create, label=label,
                        audit_fn=audit_fn),
            daemon=True,
        )
        thread.start()
        return job_id

    def _pick_slot(self, db, provider, runner, devices, allow_create, label, add_fn):
        rows = db.execute(
            """SELECT name FROM accounts WHERE provider=%s AND runner=%s AND status='awaiting_login'
               AND trashed_at IS NULL ORDER BY name""",
            (provider, runner),
        ).fetchall()
        busy = self.busy_slots()
        if devices is not None:
            with devices.lock:
                busy |= {k for k, v in devices.sessions.items() if v.get("status") in ("starting", "waiting", "verifying")}
        for row in rows:
            if row["name"] not in busy:
                return row["name"], False
        if not allow_create:
            raise PermissionError("空闲待授权槽位不足，新增槽位需要管理员权限")
        return add_fn(db, None, provider, runner, label=label), True

    def _run(self, job, entries, *, provider, runner, connect_fn, import_fn, add_fn, remove_fn, devices,
             allow_create, label, audit_fn):
        cancel = job["_cancel"]
        for pos, entry in enumerate(entries):
            result = job["results"][pos]
            if cancel.is_set():
                with self.lock:
                    result.update(status="cancelled", detail="已取消")
                continue
            with self.lock:
                result["status"] = "running"
                job["updated"] = time.time()
            slot, created = "", False
            try:
                with connect_fn() as db:
                    other_lock = getattr(devices, "lock", None)
                    locks = sorted({id(l): l for l in (self.lock, other_lock) if l is not None}.items())
                    with locks[0][1]:
                        if len(locks) > 1:
                            locks[1][1].acquire()
                        try:
                            slot, created = self._pick_slot(db, provider, runner, devices, allow_create, label, add_fn)
                            job["_reserved"].add(slot)
                            result["slot"] = slot
                        finally:
                            if len(locks) > 1:
                                locks[1][1].release()
                import_fn(slot, provider, entry.raw, allow_multi=False)
                with self.lock:
                    result.update(status="ok", detail="已验证并激活，调度器即将采集额度")
                    job["ok"] += 1
            except Exception as exc:  # noqa: BLE001 - every failure is reported per entry
                reason = redact_secrets(str(exc).strip()) or type(exc).__name__
                with self.lock:
                    result.update(status="failed", detail=reason[:200])
                    job["failed"] += 1
                if created and slot:
                    try:
                        with connect_fn() as db:
                            remove_fn(db, slot)
                        with self.lock:
                            result["slot"] = ""
                    except Exception:  # noqa: BLE001 - leave the empty slot for manual cleanup
                        pass
            finally:
                with self.lock:
                    job["done"] += 1
                    job["updated"] = time.time()
                    job["_reserved"].discard(slot)
        with self.lock:
            job["status"] = "cancelled" if cancel.is_set() else "done"
            job["updated"] = time.time()
        if audit_fn is not None:
            try:
                audit_fn({"provider": provider, "total": job["total"], "ok": job["ok"], "failed": job["failed"]})
            except Exception:  # noqa: BLE001 - audit is best effort
                pass
