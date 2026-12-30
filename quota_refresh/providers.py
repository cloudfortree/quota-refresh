import base64
import copy
import json
import logging
import math
import os
import queue
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import ExitStack, contextmanager
from pathlib import Path

from . import profiles
from .bindings import WAKE_PROMPT as PROMPT
from .errors import build_classified_error, detect_error_category, redact_secrets
from .profiles import BIN
from .quota import AccountUnavailable, AmbiguousSend, LoginRequired, ProviderError, agy_snapshot, codex_snapshot


_BIN_VERSION_CACHE = {}
_AGY_MODELS_CACHE = {}
_CODEX_MODELS_CACHE = {}
_AGY_MODELS_TTL = 21600.0
_AGY_META_TTL = 86400.0
_CACHE_LOCK = threading.RLock()
_VERSION = re.compile(r"(?:(?P<label>codex-cli|codex|agy|antigravity(?: cli)?)\s+)?v?(?P<major>[0-9]{1,7})\.(?P<minor>[0-9]{1,7})\.(?P<patch>[0-9]{1,7})(?:[-+][0-9A-Za-z.+-]+)?(?:\s+\(Claude Code\))?", re.I)
NATIVE_CLIENTS = ("codex", "agy", "claude")


def _read_cache(path):
    try:
        with path.open(encoding="utf-8") as handle:
            doc = json.load(handle)
        if isinstance(doc, dict):
            return doc
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return {}


def _write_cache(path, doc):
    tmp = None
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            tmp = Path(handle.name)  # mkstemp creates mode 0600, even when replacing an old cache.
            json.dump(doc, handle)
        os.replace(tmp, path)
    except OSError:
        pass
    finally:
        if tmp is not None and tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


@contextmanager
def _version_file_lock(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, "r+b") as handle:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield handle  # Closing the descriptor releases the lock on both platforms.


def _version_match(name, value):
    if not isinstance(value, str) or len(value) > 96:
        return None
    match = _VERSION.fullmatch(value)
    if match and name == "claude" and match["label"]:
        return None
    if match and match["label"]:
        labels = ("codex-cli", "codex") if name == "codex" else ("agy", "antigravity", "antigravity cli")
        if match["label"].lower() not in labels:
            return None
    return match


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()
        raise urllib.error.HTTPError(req.full_url, code, "Unexpected credentialed HTTP redirect", headers, None)


def no_redirect_open(request, *, timeout=25):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(request, timeout=timeout)


def detect_binary_version(name, timeout=10):
    if name not in NATIVE_CLIENTS:
        raise ValueError("Unsupported native client")
    binary = profiles.BIN / name
    st = binary.stat()
    stamp = [str(binary), st.st_ino, st.st_size, st.st_mtime_ns]
    with _CACHE_LOCK:
        mem = _BIN_VERSION_CACHE.get(name)
        if mem and mem[0] == stamp:
            return mem[1]
    path = profiles.STATE / ".binary-versions.json"
    disk = _read_cache(path).get(name)
    if isinstance(disk, dict) and disk.get("stamp") == stamp and _version_match(name, disk.get("version")):
        with _CACHE_LOCK:
            _BIN_VERSION_CACHE[name] = (stamp, disk["version"])
        return disk["version"]
    with tempfile.TemporaryDirectory(prefix="qr-ver-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        version = subprocess.check_output(
            [str(binary), "--version"],
            timeout=timeout,
            text=True,
            stderr=subprocess.DEVNULL,
            cwd=tmp_dir,
            env=profiles.clean_cli_env(tmp_root),
        ).rstrip("\r\n")
    if not _version_match(name, version):
        raise ProviderError("Invalid native client version")
    with _CACHE_LOCK:
        _BIN_VERSION_CACHE[name] = (stamp, version)
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with _version_file_lock(path.with_suffix(".lock")):
                doc = _read_cache(path)
                doc[name] = {"stamp": stamp, "version": version}
                _write_cache(path, doc)
        except OSError:
            pass  # The read-only heartbeat can continue if this cache cannot be persisted.
    return version


def _model_catalog(home, binary, memory, load):
    try:
        st = binary.stat()
    except OSError:
        return load()
    stamp = [str(binary), st.st_ino, st.st_size, st.st_mtime_ns]
    key = str(home)
    path = home / ".models-cache.json"
    with _CACHE_LOCK:
        entry = memory.get(key)
        if entry and entry[0] == stamp and 0 <= time.monotonic() - entry[1] < _AGY_MODELS_TTL:
            return copy.deepcopy(entry[2])
    doc = _read_cache(path)
    ts = doc.get("ts")
    now_ts = time.time()
    age = now_ts - ts if type(ts) in (float, int) and 0 < ts <= now_ts else _AGY_MODELS_TTL
    models = doc.get("models")
    if not (doc.get("stamp") == stamp and 0 <= age < _AGY_MODELS_TTL and isinstance(models, list) and models
            and all(isinstance(m, dict) and isinstance(m.get("id"), str) and m["id"] for m in models)):
        models = load()
        if not models:
            return models
        _write_cache(path, {"stamp": stamp, "ts": time.time(), "models": models})
        age = 0
    with _CACHE_LOCK:
        if len(memory) >= 64 and key not in memory:
            memory.pop(next(iter(memory)))
        memory[key] = (stamp, time.monotonic() - age, copy.deepcopy(models))
    return models


def is_model_error(message):
    if getattr(message, "category", None) == "invalid_model":
        return True
    cat, _, _ = detect_error_category(message)
    return cat == "invalid_model"


def classify(message, operation):
    return build_classified_error(message, operation)


def _pgid_alive(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_tree(proc):
    if hasattr(os, "killpg"):
        pgid = proc.pid
        deadline = time.monotonic() + 2.0
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=max(0.05, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass
        while _pgid_alive(pgid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if _pgid_alive(pgid) or proc.poll() is None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        proc.wait()
    else:  # pragma: no cover - Windows test compatibility
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextmanager
def process(args, profile, *, pipe=False, stderr=subprocess.PIPE):
    proc = subprocess.Popen(args, cwd=profile.work, env=profile.env, start_new_session=True,
                            stdin=subprocess.PIPE if pipe else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=stderr, text=True,
                            encoding="utf-8", errors="replace", bufsize=1)
    try:
        yield proc
    finally:
        # CLI helpers may outlive their launcher or still hold a pipe open.
        try:
            _terminate_tree(proc)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream:
                    stream.close()


class Rpc:
    def __init__(self, proc):
        self.proc = proc
        self.messages = queue.Queue()
        self.completed = {}
        self.replies = {}
        self.serial = 0
        self.eof = False
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    self.messages.put(json.loads(line))
                except ValueError:
                    continue
        except (OSError, ValueError):
            pass
        finally:
            self.messages.put(None)

    def send(self, message):
        try:
            self.proc.stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as error:
            raise ProviderError("Codex RPC closed during write") from error

    def receive(self, deadline):
        if self.eof:
            raise ProviderError("Codex RPC stream ended")
        try:
            msg = self.messages.get(timeout=max(0, deadline - time.monotonic()))
        except queue.Empty as error:
            raise ProviderError("Codex RPC timed out") from error
        if msg is None:
            self.eof = True
            raise ProviderError("Codex RPC stream ended")
        if not isinstance(msg, dict):
            return {}
        if "method" in msg and "id" in msg:
            self.send({"id": msg["id"], "error": {"code": -32601, "message": "No interactive tools"}})
        if msg.get("method") == "item/agentMessage/delta":
            params = msg.get("params") or {}
            tid, turn_id, delta = params.get("threadId"), params.get("turnId"), params.get("delta")
            if tid and turn_id and isinstance(delta, str):
                bucket = self.replies.setdefault((tid, turn_id), {"deltas": [], "final": ""})
                bucket["deltas"].append(delta)
        elif msg.get("method") == "item/completed":
            params = msg.get("params") or {}
            item = params.get("item") or {}
            if item.get("type") in ("agentMessage", "agent_message") and isinstance(item.get("text"), str):
                tid, turn_id = params.get("threadId"), params.get("turnId")
                if tid and turn_id:
                    bucket = self.replies.setdefault((tid, turn_id), {"deltas": [], "final": ""})
                    bucket["final"] = item["text"]
        elif msg.get("method") == "turn/completed":
            params = msg.get("params") or {}
            turn = params.get("turn") or {}
            if params.get("threadId") and turn.get("id"):
                self.completed[params["threadId"], turn["id"]] = turn
        return msg

    def call(self, method, params, timeout=45):
        self.serial += 1
        request_id = self.serial
        self.send({"id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self.receive(deadline)
            if "method" in msg or msg.get("id") != request_id:
                continue
            if "error" in msg:
                raise classify(msg["error"], method)
            return msg["result"]
        raise ProviderError(f"{method}: response timed out")


class Codex:
    def __init__(self, profile):
        self.profile = profile.active_codex_profile()
        self._scope = threading.local()
        self.last_wake_result = None

    @contextmanager
    def session(self):
        # A single caller owns the JSON-RPC stream. Nested scopes reuse it;
        # concurrent callers on the same adapter keep independent streams.
        if getattr(self._scope, "stack", None) is not None:
            yield self
            return
        with ExitStack() as stack:
            self._scope.stack = stack
            self._scope.rpc = None
            try:
                yield self
            finally:
                self._scope.stack = self._scope.rpc = None

    @contextmanager
    def _borrow_rpc(self):
        stack = getattr(self._scope, "stack", None)
        if stack is None:
            with self.rpc() as rpc:
                yield rpc
            return
        rpc = self._scope.rpc
        if rpc is not None and rpc.proc.poll() is not None:
            self._scope.rpc = None
            stack.close()
        if self._scope.rpc is None:
            self._scope.rpc = stack.enter_context(self.rpc())
        try:
            yield self._scope.rpc
        except BaseException:
            self._scope.rpc = None
            stack.__exit__(*sys.exc_info())
            raise

    @contextmanager
    def rpc(self):
        args = [str(BIN / "codex"), "-c", 'cli_auth_credentials_store="file"', "app-server"]
        rpc = None
        try:
            with process(args, self.profile, pipe=True, stderr=subprocess.DEVNULL) as proc:
                rpc = Rpc(proc)
                rpc.call("initialize", {"clientInfo": {"name": "quota_refresh", "version": "1.0"},
                                        "capabilities": {"experimentalApi": False}})
                rpc.send({"method": "initialized"})
                yield rpc
        finally:
            if rpc is not None:
                rpc.reader.join(timeout=2)

    @staticmethod
    def models(rpc):
        params = {"limit": 100, "includeHidden": True}
        models = []
        seen = set()
        while True:
            page = rpc.call("model/list", params)
            for model in page["data"]:
                slug = model["model"]
                models.append({"id": slug, "name": model.get("displayName") or slug,
                               "hidden": bool(model.get("hidden")),
                               "flags": ["upgrade_recommended"] if model.get("upgrade") else [],
                               "tiers": [t["id"] for t in (model.get("serviceTiers") or []) if t.get("id")],
                               "efforts": [e["reasoningEffort"] for e in model["supportedReasoningEfforts"]]})
            cursor = page.get("nextCursor")
            if not cursor:
                return models
            if cursor in seen:
                raise ProviderError("Codex returned a repeated model list cursor")
            seen.add(cursor)
            params = dict(params, cursor=cursor)

    def _cached_models(self, rpc):
        return _model_catalog(self.profile.home, BIN / "codex", _CODEX_MODELS_CACHE, lambda: self.models(rpc))

    def read(self):
        with self._borrow_rpc() as rpc:
            # Each rateLimits/read issues a backend usage request (including the
            # detailed credit query). Only model catalogs are cached locally.
            rate_params = {"supportsLunaReserve": False, "excludeResetCreditDetails": False}
            for refresh in (False, True):
                try:
                    account = rpc.call("account/read", {"refreshToken": refresh})
                    if (account.get("account") or {}).get("type") != "chatgpt":
                        raise LoginRequired("ChatGPT subscription login required")
                    limits = rpc.call("account/rateLimits/read", rate_params)
                    break
                except LoginRequired:
                    if refresh:
                        raise
            snapshot = codex_snapshot(account, limits)
            snapshot["observed_at"] = int(time.time())
            try:
                snapshot["models"] = self._cached_models(rpc)
            except (ProviderError, OSError, KeyError, TypeError):
                # Quota and reset-credit observations remain useful during a catalog outage.
                pass
            return snapshot

    def consume(self, card_id, request_id):
        with self._borrow_rpc() as rpc:
            return self._call_with_refresh(rpc, "account/rateLimitResetCredit/consume",
                                           {"creditId": card_id, "idempotencyKey": request_id})["outcome"]

    @staticmethod
    def _call_with_refresh(rpc, method, params):
        """For idempotent consume or pre-turn setup only. Never retry turn submission."""
        try:
            return rpc.call(method, params)
        except LoginRequired:
            account = rpc.call("account/read", {"refreshToken": True})
            if (account.get("account") or {}).get("type") != "chatgpt":
                raise LoginRequired("ChatGPT subscription login required") from None
            return rpc.call(method, params)

    def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
        if not model:
            raise ProviderError("Codex wake requires a resolved model")
        self.last_wake_result = None
        started = time.monotonic()
        text = prompt or PROMPT
        with self._borrow_rpc() as rpc:
            params = {"ephemeral": True, "approvalPolicy": "never", "sandbox": "read-only",
                      "cwd": str(self.profile.work), "developerInstructions": "Do not use tools.",
                      "model": model, "config": {"model_reasoning_effort": effort}}
            turn_params = {"model": model, "effort": effort, "serviceTierForTurn": service_tier,
                           "input": [{"type": "text", "text": text}]}
            if minimal:
                params["baseInstructions"] = "Reply with the exact token requested only."
                turn_params["summary"] = "none"
            thread = self._call_with_refresh(rpc, "thread/start", params)["thread"]["id"]
            key = None
            try:
                turn_params["threadId"] = thread
                turn = rpc.call("turn/start", turn_params)
                key = (thread, turn["turn"]["id"])
                deadline = time.monotonic() + (90 if minimal else 180)
                while key not in rpc.completed and time.monotonic() < deadline:
                    rpc.receive(deadline)
            except (LoginRequired, AccountUnavailable):
                if key is not None:
                    rpc.replies.pop(key, None)
                raise
            except ProviderError as error:
                if key is not None:
                    rpc.replies.pop(key, None)
                if is_model_error(error):
                    return "invalid_model"
                raise AmbiguousSend("Codex turn completion uncertain") from error
            if key not in rpc.completed:
                rpc.replies.pop(key, None)
                raise AmbiguousSend("Codex turn completion timed out")
            finished = rpc.completed.pop(key)
            bucket = rpc.replies.pop(key, None) or {}
            if finished.get("status") == "completed":
                reply_text = bucket.get("final") or "".join(bucket.get("deltas") or ())
                self.last_wake_result = {
                    "reply": reply_text,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                }
                return "sent"
            err_info = finished.get("error") or ""
            classified = classify(err_info, "turn/completed")
            if isinstance(classified, (LoginRequired, AccountUnavailable)):
                raise classified
            return "invalid_model" if is_model_error(err_info) else "failed"


def _extract_agy_reply(doc):
    """Best-effort text extraction from Antigravity CLI JSON responses."""
    if not isinstance(doc, dict):
        return ""

    def _from_val(val):
        if isinstance(val, str):
            return val
        if isinstance(val, list):
            parts = []
            for item in val:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict):
                    txt = item.get("text") or item.get("content")
                    if isinstance(txt, str):
                        parts.append(txt)
            return "".join(parts)
        if isinstance(val, dict):
            for sub in ("text", "content", "response", "result", "output", "message"):
                if sub in val:
                    got = _from_val(val[sub])
                    if got:
                        return got
        return ""

    for key in ("response", "result", "output", "text", "content", "reply", "answer", "message"):
        if key in doc:
            got = _from_val(doc[key])
            if got:
                return got
    msgs = doc.get("messages")
    if isinstance(msgs, list):
        for item in reversed(msgs):
            if isinstance(item, dict) and item.get("role") in ("assistant", "model", None):
                got = _from_val(item)
                if got:
                    return got
    return ""


_AGY_MINIMAL_AGENT = "qr-minimal"
_AGY_MINIMAL_AGENT_MD = (
    "---\n"
    "name: qr-minimal\n"
    "description: Minimal single-token reply without default prompt sections or tools.\n"
    "tools: []\n"
    "excludeDefaultComponents: true\n"
    "mainAgent: true\n"
    "subagent: false\n"
    "---\n"
    "Reply with the exact requested token only. Do not call tools.\n"
)


_AGY_FLAG_RE = re.compile(
    r"(?:unknown flag:\s*--?agent|flag provided but not defined:\s*--?agent)(?![\w.-])"
)
_AGY_EXEC_JSON_KEY_RE = re.compile(
    r'"(?:num_turns|input_tokens|output_tokens|thinking_tokens|cache_read_tokens|'
    r'cache_creation_tokens|cached_tokens|total_tokens|prompt_tokens|completion_tokens|'
    r'conversation_id|session_id|response|result|output|text|content|reply|answer|'
    r'message|messages|usage|stats|status)"\s*:',
    re.IGNORECASE,
)
_AGY_EXEC_KV_RE = re.compile(
    r"\b(?:"
    r"(?:num_turns|input_tokens|output_tokens|thinking_tokens|cache_read_tokens|"
    r"cache_creation_tokens|cached_tokens|total_tokens|prompt_tokens|completion_tokens)"
    r"\s*[:=]\s*(?!(?:0+(?:\.0+)?|\"\"|''|null|none)(?:[\s,}\]]|$))[^\s,}\]]+"
    r"|(?:conversation_id|session_id|response|result|output|text|content|reply|answer|messages)"
    r"\s*[:=]\s*(?!(?:\"\"|'')(?:[\s,}\]]|$))[^\s,}\]]+"
    r"|status\s*[:=]\s*[\"']?(?:success|ok|completed)[\"']?(?![\w.-])"
    r")",
    re.IGNORECASE,
)
_AGY_TOP_TOKEN_KEYS = (
    "input_tokens", "output_tokens", "thinking_tokens", "cache_read_tokens",
    "cache_creation_tokens", "cached_tokens", "total_tokens", "prompt_tokens", "completion_tokens",
)


_AGY_EVIDENCE_KEYS = frozenset({
    "num_turns", "input_tokens", "output_tokens", "thinking_tokens", "cache_read_tokens",
    "cache_creation_tokens", "cached_tokens", "total_tokens", "prompt_tokens", "completion_tokens",
    "conversation_id", "session_id", "response", "result", "output", "text", "content", "reply",
    "answer", "message", "messages", "usage", "stats", "status",
})


def _has_agy_value_evidence(val, _depth=0):
    """Recursively inspect raw decoded values so JSON escaping (e.g. \\n) cannot mask execution evidence."""
    if _depth > 8:
        return True
    if isinstance(val, str):
        return _has_agy_exec_evidence(val)
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str) or k.lower() in _AGY_EVIDENCE_KEYS:
                return True
            if _has_agy_value_evidence(v, _depth + 1):
                return True
        return False
    if isinstance(val, (list, tuple)):
        return any(_has_agy_value_evidence(v, _depth + 1) for v in val)
    return False


def _has_positive_usage(usage, _depth=0):
    if _depth > 8:
        return True
    if isinstance(usage, dict):
        return any(_has_positive_usage(v, _depth + 1) for v in usage.values())
    if isinstance(usage, (list, tuple)):
        return any(_has_positive_usage(v, _depth + 1) for v in usage)
    if isinstance(usage, bool) or usage is None:
        return False
    if isinstance(usage, (int, float)):
        return math.isfinite(usage) and usage > 0
    if isinstance(usage, str):
        s = usage.strip()
        if not s:
            return False
        try:
            val = float(s)
        except ValueError:
            return _has_agy_exec_evidence(usage)
        return math.isfinite(val) and val > 0
    return False


def _matches_agy_agent_error(text_low, agent_name=None):
    if _AGY_FLAG_RE.search(text_low):
        return True
    if agent_name:
        target = re.escape(str(agent_name).lower())
        if re.search(rf'unknown agent\s+(?:["\']{target}["\']|{target}(?![\w.-]|[:/]\S))', text_low):
            return True
    return False


def _has_agy_exec_evidence(text):
    return bool(text and (_AGY_EXEC_JSON_KEY_RE.search(text) or _AGY_EXEC_KV_RE.search(text)))


def _is_unsupported_agy_agent(rc, parsed, out, err, agent_name=None):
    """Return True only when agy clearly rejected `--agent <agent_name>` before any execution."""
    if not rc:
        return False
    raw_err = str(err or "")
    if isinstance(parsed, dict):
        status = str(parsed.get("status") or "").strip().lower()
        if status in ("success", "ok", "completed"):
            return False
        turns = parsed.get("num_turns")
        if turns is not None and (isinstance(turns, bool) or turns != 0):
            return False
        if parsed.get("conversation_id") or parsed.get("session_id"):
            return False
        # Reject fallback whenever any positive usage, reply, or stderr execution evidence is present.
        if (_has_positive_usage(parsed.get("usage"))
                or _has_positive_usage(parsed.get("stats"))
                or _has_positive_usage({k: parsed[k] for k in _AGY_TOP_TOKEN_KEYS if k in parsed})):
            return False
        if _extract_agy_reply(parsed).strip():
            return False
        if _has_agy_exec_evidence(raw_err):
            return False
        err_val = parsed.get("error")
        if isinstance(err_val, dict):
            err_status = str(err_val.get("status") or "").strip().lower()
            if err_status in ("success", "ok", "completed"):
                return False
            err_turns = err_val.get("num_turns")
            if err_turns is not None and (isinstance(err_turns, bool) or err_turns != 0):
                return False
            if err_val.get("conversation_id") or err_val.get("session_id"):
                return False
            if (_has_positive_usage(err_val.get("usage"))
                    or _has_positive_usage(err_val.get("stats"))
                    or _has_positive_usage({k: err_val[k] for k in _AGY_TOP_TOKEN_KEYS if k in err_val})):
                return False
            if _extract_agy_reply({k: v for k, v in err_val.items() if k != "message"}).strip():
                return False
            msg_parts = []
            for mk in ("message", "detail", "error", "reason"):
                if mk in err_val and err_val[mk] is not None:
                    if not isinstance(err_val[mk], str):
                        return False
                    if err_val[mk].strip():
                        msg_parts.append(err_val[mk].strip())
            checked_keys = ("message", "detail", "error", "reason", "status", "num_turns", "usage", "stats", *_AGY_TOP_TOKEN_KEYS)
            extra_err = {k: v for k, v in err_val.items() if k not in checked_keys}
            if extra_err and _has_agy_value_evidence(extra_err):
                return False
            raw_detail = "\n".join(msg_parts)
            if _has_agy_exec_evidence(raw_detail):
                return False
        elif err_val is not None:
            raw_detail = str(err_val).strip()
            if _has_agy_exec_evidence(raw_detail):
                return False
        else:
            raw_detail = ""
        detail = raw_detail or raw_err.strip()
        return _matches_agy_agent_error(detail.lower(), agent_name)
    raw_out = str(out or "")
    # Non-JSON output must be a clean CLI startup/flag error with no partial JSON, reply, or execution evidence.
    if "{" in raw_out or "}" in raw_out:
        return False
    if _has_agy_exec_evidence(raw_out) or _has_agy_exec_evidence(raw_err):
        return False
    out_lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()]
    if out_lines:
        if len(out_lines) > 3 or not _matches_agy_agent_error(raw_out.lower(), agent_name):
            return False
        if not all(_matches_agy_agent_error(ln.lower(), agent_name) or ln.lower().startswith(("error:", "usage:"))
                   for ln in out_lines):
            return False
    return _matches_agy_agent_error(f"{raw_err}\n{raw_out}".lower(), agent_name)


class Antigravity:
    def __init__(self, profile):
        self.profile = profile.active_google_profile()
        self.last_wake_result = None

    def exec_raw(self, args, timeout):
        with process([str(BIN / "agy"), *args], self.profile) as proc:
            try:
                out, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired as error:
                raise ProviderError("Antigravity timed out") from error
            return proc.returncode, out, err

    def run(self, args, timeout):
        rc, out, err = self.exec_raw(args, timeout)
        if rc:
            raise classify(err + out, "Antigravity")
        return out

    def _ensure_version(self):
        version = detect_binary_version("agy")
        match = _version_match("agy", version)
        if tuple(int(match[k]) for k in ("major", "minor", "patch")) < (1, 1, 11):
            raise ProviderError("Antigravity 1.1.11 or later required for read-only /usage")

    def models(self):
        rc, out, _ = self.exec_raw(["models"], 10)
        if rc:
            return []
        found = []
        for raw in out.splitlines():
            line = raw.strip()
            match = re.match(r"^([a-z0-9][a-z0-9._-]{1,120})(?:\s+(.*\S))?$", line)
            if match:
                slug, title = match.group(1), match.group(2)
                found.append({"id": slug, "name": title or slug})
        return found

    def report(self, args, settings='{"useG1Credits":false}'):
        # Both query and inference use personal plan quota with credit fallback off.
        rc, out, err = self.exec_raw([*args, "--settings", settings, "--output-format", "json",
                                      "--print-timeout", "70s"], 85)
        try:
            result = json.loads(out)
        except ValueError as error:
            if rc:
                raise classify(err + out, "Antigravity") from error
            raise ProviderError("Antigravity returned invalid JSON") from error
        if not isinstance(result, dict):
            raise ProviderError("Antigravity returned unexpected JSON payload")
        if result.get("status") == "ERROR" or rc:
            raise classify(result.get("error", "") or err or out, "Antigravity")
        return result

    def read_usage(self, *, verify_identity=False):
        self._ensure_version()
        snapshot = agy_snapshot(self.report(["-p", "/usage"]))
        snapshot["observed_at"] = int(time.time())
        if verify_identity and not str(snapshot.get("email") or "").strip():
            meta = self._read_account_meta(force=True)
            live_email = str(meta.get("email") or "").strip() if meta.get("live_email") is True else ""
            if live_email:
                snapshot["email"] = live_email
                snapshot["identity"] = {"user": live_email}
        return snapshot

    def _cached_models(self):
        return _model_catalog(self.profile.home, BIN / "agy", _AGY_MODELS_CACHE, self.models)

    def _read_account_meta(self, *, force=False):
        meta_path = self.profile.home / ".account-meta.json"
        now_ts = int(time.time())
        cached = {}
        try:
            if meta_path.is_file():
                doc = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    cached = doc
                if (not force and cached.get("email") and cached.get("plan")
                        and now_ts - int(cached.get("fetched_at") or 0) < _AGY_META_TTL):
                    return cached
        except (OSError, ValueError, TypeError):
            cached = {}

        tok_doc = None
        for rel in (".gemini/antigravity-cli/antigravity-oauth-token", ".gemini/jetski-standalone-oauth-token"):
            candidate = self.profile.home / rel
            if candidate.is_file():
                try:
                    tok_doc = json.loads(candidate.read_text(encoding="utf-8"))
                    if isinstance(tok_doc, dict):
                        break
                except (OSError, ValueError):
                    tok_doc = None
        if not isinstance(tok_doc, dict):
            return {} if force else cached

        fallback_email = str(tok_doc.get("id_token_email") or ("" if force else cached.get("email")) or "").strip()
        if not fallback_email and isinstance(tok_doc.get("id_token"), str) and tok_doc["id_token"].count(".") == 2:
            try:
                part = tok_doc["id_token"].split(".")[1]
                claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8"))
                if isinstance(claims, dict) and isinstance(claims.get("email"), str):
                    fallback_email = claims["email"].strip()
            except (ValueError, UnicodeDecodeError):
                pass
        email = "" if force else fallback_email

        access_token = str(((tok_doc.get("token") or {}) if isinstance(tok_doc.get("token"), dict) else {}).get("access_token") or "").strip()
        plan = ""
        live_plan = False
        live_email = False
        if access_token:
            headers = {"Authorization": f"Bearer {access_token}", "User-Agent": "antigravity/1.5.20"}
            if force or not email:
                try:
                    req = urllib.request.Request("https://www.googleapis.com/oauth2/v2/userinfo", headers=headers)
                    with no_redirect_open(req, timeout=8) as resp:
                        uinfo = json.loads(resp.read(65536).decode("utf-8"))
                        if isinstance(uinfo, dict) and isinstance(uinfo.get("email"), str) and uinfo["email"].strip():
                            email = uinfo["email"].strip()
                            live_email = True
                except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                    pass
            try:
                body = b'{"metadata":{"ideType":"ANTIGRAVITY","platform":"PLATFORM_UNSPECIFIED","pluginType":"GEMINI"}}'
                req = urllib.request.Request(
                    "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
                    data=body,
                    headers={**headers, "Content-Type": "application/json"},
                    method="POST",
                )
                with no_redirect_open(req, timeout=8) as resp:
                    tier_doc = json.loads(resp.read(131072).decode("utf-8"))
                    if isinstance(tier_doc, dict):
                        paid = tier_doc.get("paidTier") if isinstance(tier_doc.get("paidTier"), dict) else {}
                        curr = tier_doc.get("currentTier") if isinstance(tier_doc.get("currentTier"), dict) else {}
                        plan = str(paid.get("id") or paid.get("name") or curr.get("id") or curr.get("name") or "").strip()
                        live_plan = bool(plan)
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                pass

        if not email:
            email = fallback_email
        result = {"email": email or None, "plan": plan or (None if force else cached.get("plan")), "fetched_at": now_ts}
        if email or plan:
            try:
                fd = os.open(meta_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump({"email": email or None, "plan": plan or cached.get("plan") or None, "fetched_at": now_ts}, handle)
            except OSError:
                pass
        return {**result, "live_plan": live_plan, "live_email": live_email}

    def refresh_plan(self, snapshot):
        meta = self._read_account_meta(force=True)
        snapshot.pop("plan_from_cache", None)
        if meta.get("live_plan") and meta.get("plan"):
            snapshot["plan"] = meta["plan"]
            snapshot["plan_verified"] = True
            snapshot.pop("plan_unverified", None)
        else:
            snapshot["plan_unverified"] = True
        return snapshot

    def read(self):
        snapshot = self.read_usage()
        meta = self._read_account_meta()
        if meta.get("email") and not snapshot.get("email"):
            snapshot["email"] = meta["email"]
        if meta.get("plan") and not snapshot.get("plan"):
            snapshot["plan"] = meta["plan"]
            snapshot["plan_verified"] = bool(meta.get("live_plan"))
            if not meta.get("live_plan"):
                snapshot["plan_from_cache"] = True
        if snapshot.get("email") and not (snapshot.get("identity") or {}).get("user"):
            snapshot["identity"] = {"user": snapshot["email"]}
        try:
            snapshot["models"] = self._cached_models()
        except (ProviderError, OSError):
            pass
        return snapshot

    def _ensure_minimal_agent(self):
        home = getattr(getattr(self, "profile", None), "home", None)
        if not home:
            return None
        path = home
        tmp_path = None
        try:
            path = Path(home) / ".gemini" / "config" / "agents" / f"{_AGY_MINIMAL_AGENT}.md"
            raw_bytes = _AGY_MINIMAL_AGENT_MD.encode("utf-8")
            if path.is_file() and not path.is_symlink() and path.read_bytes() == raw_bytes:
                if os.name != "nt" and (path.stat().st_mode & 0o777) != 0o600:
                    os.chmod(path, 0o600)
                return _AGY_MINIMAL_AGENT
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, tmp_str = tempfile.mkstemp(prefix=f".{_AGY_MINIMAL_AGENT}.", suffix=".tmp", dir=str(path.parent))
            tmp_path = Path(tmp_str)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(_AGY_MINIMAL_AGENT_MD)
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
            tmp_path = None
            return _AGY_MINIMAL_AGENT
        except (OSError, TypeError, ValueError) as err:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            logging.warning("Failed to provision Antigravity minimal agent at %s: %s",
                            redact_secrets(path), redact_secrets(err))
            return None

    def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
        if not model:
            raise ProviderError("Select an Antigravity model for this quota group")
        if service_tier != "default":
            raise ProviderError("Antigravity CLI supports only its standard subscription tier")
        self.last_wake_result = None
        started = time.monotonic()
        text = prompt or PROMPT
        settings = '{"useG1Credits":false,"toolPermission":"strict"}'
        print_timeout = "70s" if minimal else "160s"
        exec_timeout = 85 if minimal else 180

        def _build_args(agent):
            cmd = ["--model", model, "--effort", effort or "low", "--mode", "plan"]
            if minimal:
                cmd.append("--disable-slash-commands")
            if agent:
                cmd.extend(["--agent", agent])
            cmd.extend(["-p", text, "--settings", settings, "--output-format", "json", "--print-timeout", print_timeout])
            return cmd

        def _exec_and_parse(agent):
            try:
                rc_val, out_txt, err_txt = self.exec_raw(_build_args(agent), exec_timeout)
            except ProviderError as error:
                raise AmbiguousSend(str(error)) from error
            try:
                return rc_val, out_txt, err_txt, json.loads(out_txt), None
            except ValueError as error:
                return rc_val, out_txt, err_txt, None, error

        agent_name = self._ensure_minimal_agent() if minimal else None
        rc, out, err, response, parse_err = _exec_and_parse(agent_name)
        if agent_name and _is_unsupported_agy_agent(rc, response, out, err, agent_name=agent_name):
            logging.warning("Antigravity CLI rejected --agent %s before execution; retrying once without --agent", agent_name)
            agent_name = None
            rc, out, err, response, parse_err = _exec_and_parse(None)
        if parse_err is not None:
            if rc:
                classified = classify(err + out, "Antigravity")
                if isinstance(classified, (LoginRequired, AccountUnavailable)):
                    raise classified from parse_err
                if is_model_error(classified):
                    return "invalid_model"
            raise AmbiguousSend("Antigravity returned non-JSON wake response") from parse_err
        if not isinstance(response, dict):
            raise AmbiguousSend("Antigravity returned unexpected wake payload")
        if response.get("status") == "SUCCESS" and not rc:
            usage = response.get("usage") if isinstance(response.get("usage"), dict) else None
            self.last_wake_result = {
                "reply": _extract_agy_reply(response),
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                **({"usage": usage} if usage else {}),
                **({"agent": agent_name} if agent_name else {}),
            }
            return "sent"
        detail = response.get("error", "") or err
        classified = classify(detail, "Antigravity")
        if isinstance(classified, (LoginRequired, AccountUnavailable)):
            raise classified
        if is_model_error(detail) or is_model_error(classified):
            return "invalid_model"
        return "failed"


PROVIDERS = {"codex": Codex, "antigravity": Antigravity}

from .claude import Claude  # noqa: E402  (claude.py only needs helpers defined above)

PROVIDERS["claude"] = Claude
