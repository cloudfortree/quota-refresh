"""Instant zero-subprocess PKCE OAuth and fallback device sessions held in the console process.

Optimization highlights:
- Both Codex (`mode="browser"`) and Antigravity (`mode="google"`) construct RFC 7636 S256 PKCE
  authorization URLs synchronously in < 0.2 ms without spawning `codex` or `agy` CLI processes.
- Codex browser sessions share a single `127.0.0.1:1455` HTTP callback listener multiplexed by
  cryptographic `state`, allowing arbitrary batch concurrency over one SSH tunnel port.
- `start_batch` reuses idle `pending_` slots and returns N ready URLs in a single call.
"""
import base64
import hashlib
from html import escape as _html_escape
import json
import secrets
import shutil
import threading
import time
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import psycopg

from .db import add_account
from .errors import redact_secrets
from .login import (
    CODEX_CLIENT_ID,
    CODEX_TOKEN_URL,
    GOOGLE_OAUTH_UA,
    GOOGLE_TOKEN_URL,
    Busy,
    GoogleOAuthNotConfigured,
    _post_token_request,
    _reconcile_after_activation,
    activate_verified,
    exclusive,
    google_oauth_client_config,
    import_auth,
)
from .profiles import RUNNER, Profile
from .providers import Codex, _terminate_tree
from .quota import IdentityChanged, ProviderError
from . import claude as claude_api

LOGIN_MODES = {"codex": ("browser", "device"), "antigravity": ("google",), "claude": ("claude",)}
DEFAULT_MODES = {"codex": "browser", "antigravity": "google", "claude": "claude"}


GOOGLE_REDIRECT_URI = "https://antigravity.google/oauth-callback"
GOOGLE_SCOPES = " ".join((
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/cclog",
    "https://www.googleapis.com/auth/experimentsandconfigs",
    "https://www.googleapis.com/auth/aicode",
    "openid",
))


def _valid_openai_auth_host(hostname):
    host = (hostname or "").lower()
    return host in ("auth.openai.com", "chatgpt.com") or host.endswith(".openai.com")


def _has_control_chars(value):
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _extract_codex_redirect_meta(auth_url):
    parsed = urlsplit(auth_url)
    if parsed.scheme != "https" or not _valid_openai_auth_host(parsed.hostname):
        raise ProviderError("Invalid native authorization URL")
    outer_qs = parse_qs(parsed.query)
    inner = outer_qs.get("authorize_url", [None])[0]
    if inner:
        inner_parsed = urlsplit(inner)
        if inner_parsed.scheme != "https" or not _valid_openai_auth_host(inner_parsed.hostname):
            raise ProviderError("Invalid wrapped native authorization URL")
        target_qs = parse_qs(inner_parsed.query)
    else:
        target_qs = outer_qs
    redirect_raw = (target_qs.get("redirect_uri") or [None])[0]
    state = (target_qs.get("state") or [""])[0].strip()
    challenge = (target_qs.get("code_challenge") or [""])[0].strip()
    if not redirect_raw or not state or not challenge:
        raise ProviderError("Native authorization URL is missing PKCE or state parameters")
    redirect = urlsplit(redirect_raw)
    if redirect.scheme != "http" or redirect.hostname not in ("localhost", "127.0.0.1", "::1") or not redirect.port:
        raise ProviderError("Unexpected native OAuth callback address")
    path = redirect.path or "/auth/callback"
    if not path.startswith("/"):
        raise ProviderError("Invalid native OAuth callback path")
    return redirect.port, path, state


def _parse_codex_callback_input(raw_input, port, default_path, expected_state):
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("请粘贴浏览器地址栏的完整回调链接")
    if not expected_state:
        raise ValueError("当前登录会话缺少 state 参数，请重新发起授权")
    if text.startswith(("http://", "https://")):
        parsed = urlsplit(text)
    elif text.startswith("/"):
        parsed = urlsplit(f"http://localhost:{port}{text}")
    else:
        parsed = urlsplit(f"http://localhost:{port}{default_path}?{text.lstrip('?')}")
    if (parsed.scheme != "http" or parsed.hostname not in ("localhost", "127.0.0.1", "::1")
            or parsed.port != port or parsed.username or parsed.password or parsed.fragment
            or _has_control_chars(text) or parsed.path != default_path):
        raise ValueError(f"回调路径必须为 {default_path}")
    params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
    if len(params.get("code", [])) != 1 or len(params.get("state", [])) != 1:
        raise ValueError("回调 code/state 参数必须唯一")
    code = (params.get("code") or [""])[0].strip()
    state = (params.get("state") or [""])[0].strip()
    if not code or _has_control_chars(code):
        raise ValueError("回调链接中缺少有效的 code 参数")
    if not secrets.compare_digest(state.encode("utf-8"), expected_state.encode("utf-8")):
        raise ValueError("回调 state 校验不匹配，请确认粘贴的是当前登录会话生成的回调链接")
    return code, state


def _parse_google_code_input(raw_input, expected_state="", *, expected_redirect_uri=GOOGLE_REDIRECT_URI):
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("请粘贴 Google 返回的一次性授权码或回调链接")
    if text.startswith(("http://", "https://")) or "code=" in text or "state=" in text:
        parsed = urlsplit(text if "://" in text else expected_redirect_uri + "?" + text.lstrip("?"))
        exp = urlsplit(expected_redirect_uri or GOOGLE_REDIRECT_URI)
        is_hosted = (parsed.scheme == "https" and parsed.netloc == "antigravity.google" and parsed.path == "/oauth-callback")
        is_loopback = (
            exp.scheme == "http"
            and parsed.scheme == "http"
            and parsed.hostname in ("127.0.0.1", "localhost", "::1")
            and parsed.port == exp.port
            and parsed.path == (exp.path or "/auth/callback")
        )
        if not (is_hosted or is_loopback) or parsed.fragment or _has_control_chars(text):
            raise ValueError("Google 回调地址无效")
        params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
        if len(params.get("code", [])) != 1 or len(params.get("state", [])) != 1:
            raise ValueError("Google code/state 参数必须唯一")
        code = (params.get("code") or [""])[0].strip()
        state = (params.get("state") or [""])[0].strip()
        if not code or _has_control_chars(code):
            raise ValueError("回调链接中缺少有效的授权码 code 参数")
        if not expected_state or not secrets.compare_digest(state.encode("utf-8"), expected_state.encode("utf-8")):
            raise ValueError("Google OAuth state 校验不匹配或缺失，请使用当前授权链接重新操作")
        return code
    if _has_control_chars(text) or any(ch.isspace() for ch in text):
        raise ValueError("授权码格式无效")
    return text


def _pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def _parse_claude_code_input(raw_input, expected_state):
    """Claude's manual redirect page shows `code#state`; the callback URL form is accepted too."""
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("请粘贴 Claude 授权页显示的授权码（code#state）或完整回调链接")
    if _has_control_chars(text) or any(ch.isspace() for ch in text) or len(text) > 4096:
        raise ValueError("授权码格式无效")
    if text.startswith("https://"):
        parsed = urlsplit(text)
        if parsed.netloc != "platform.claude.com" or parsed.path != "/oauth/code/callback":
            raise ValueError("Claude 回调地址无效")
        params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
        if len(params.get("code", [])) != 1 or len(params.get("state", [])) > 1:
            raise ValueError("Claude code/state 参数必须唯一")
        code = params["code"][0]
        state = (params.get("state") or [""])[0] or parsed.fragment
    else:
        code, sep, state = text.partition("#")
        if not sep:
            state = expected_state
    if not code:
        raise ValueError("缺少有效的授权码")
    if not expected_state or not secrets.compare_digest(state.encode("utf-8"), expected_state.encode("utf-8")):
        raise ValueError("Claude OAuth state 校验不匹配，请使用当前授权链接重新操作")
    return code


class SlotCreationDenied(PermissionError):
    """An operator can authorize existing slots; provisioning requires admin."""


class _BoundedCallbackServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler_class):
        super().__init__(server_address, handler_class)
        self._conn_sem = threading.BoundedSemaphore(32)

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


class DeviceLogins:
    def __init__(self, *, slot_lock=None):
        self.lock = slot_lock if slot_lock is not None else threading.RLock()
        self.sessions = {}
        self._completed_states = {}
        self._pkce_server = None
        self._pkce_port = None

    def _expire_waiting(self):
        for entry in self.sessions.values():
            if entry.get("status") in ("starting", "waiting") and entry["until"] <= time.monotonic():
                entry["_cancel"].set()
                if not entry.get("_proc"):
                    self._finish_entry(entry, "expired")

    def current(self, name):
        with self.lock:
            self._expire_waiting()
            entry = self.sessions.get(name)
            if entry and (entry.get("status") == "verifying" or entry["until"] > time.monotonic()):
                return {k: v for k, v in entry.items() if not k.startswith("_")}
            return {}

    def has_active(self):
        with self.lock:
            self._expire_waiting()
            active = any(
                v.get("status") in ("starting", "waiting", "verifying")
                for v in self.sessions.values()
            )
            self._stop_pkce_listener(if_idle=True)
        return active

    def _ensure_pkce_listener(self):
        with self.lock:
            if self._pkce_server is not None:
                return self._pkce_port
            parent = self

            class _PkceHandler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def _send_html(self, code, html_body):
                    payload = html_body.encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def do_GET(self):
                    parsed = urlsplit(self.path)
                    if parsed.path != "/auth/callback":
                        return self._send_html(404, "<!doctype html><meta charset=utf-8><p>Not found</p>")
                    try:
                        qs = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
                        state_val = (qs.get("state") or [""])[0]
                        code_val, _ = _parse_codex_callback_input(self.path, parent._pkce_port, "/auth/callback", state_val)
                    except ValueError:
                        return self._send_html(400, "<!doctype html><meta charset=utf-8><h2>回调缺少授权参数</h2>")
                    host = self.headers.get("Host", "")
                    if host not in (f"127.0.0.1:{parent._pkce_port}", f"localhost:{parent._pkce_port}"):
                        return self._send_html(403, "Invalid callback host")
                    matched = parent._claim_browser_state(state_val)
                    if matched is None:
                        return self._send_html(400, "<!doctype html><meta charset=utf-8><h2>登录会话已失效或 state 不匹配</h2>")
                    acct_name, sess_entry = matched
                    parent._exchange_codex_pkce(acct_name, sess_entry, code_val)
                    st = sess_entry.get("status")
                    if st == "success":
                        return self._send_html(
                            200,
                            "<!doctype html><html lang=zh-CN><meta charset=utf-8>"
                            "<body style='font-family:system-ui,sans-serif;text-align:center;padding:64px'>"
                            "<h2>Signed in to Codex</h2><p>授权校验通过，最新额度已同步刷新，现在可以关闭此页面并返回管理台。</p></body></html>",
                        )
                    detail_txt = _html_escape(redact_secrets(sess_entry.get("detail") or "登录校验失败，请返回管理台重试"))
                    return self._send_html(
                        200,
                        "<!doctype html><html lang=zh-CN><meta charset=utf-8>"
                        "<body style='font-family:system-ui,sans-serif;text-align:center;padding:64px'>"
                        f"<h2>Signed in to Codex（核验未通过）</h2><p>{detail_txt}</p></body></html>",
                    )

            for candidate_port in (1455, *range(1456, 1466), 0):
                try:
                    srv = _BoundedCallbackServer(("127.0.0.1", candidate_port), _PkceHandler)
                    actual_port = srv.server_address[1]
                    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True).start()
                    self._pkce_server = srv
                    self._pkce_port = actual_port
                    return actual_port
                except OSError:
                    continue
            raise ProviderError("Could not bind local OAuth callback listener")

    def _stop_pkce_listener(self, *, if_idle=False):
        with self.lock:
            if if_idle and any(v.get("mode") == "browser" and v.get("status") in ("starting", "waiting", "verifying")
                               for v in self.sessions.values()):
                return
            srv = self._pkce_server
            self._pkce_server = None
            self._pkce_port = None
        if srv is not None:
            threading.Thread(target=lambda: (srv.shutdown(), srv.server_close()), daemon=True).start()

    def _claim_browser_state(self, state_val, name=None):
        return self._claim_state(state_val, name=name, modes=("browser",))

    def _claim_state(self, state_val, *, name=None, modes=("browser", "google"), via_console_only=False):
        with self.lock:
            now_mono = time.monotonic()
            for acct_name, entry in self.sessions.items():
                if (
                    entry.get("mode") in modes
                    and (not via_console_only or entry.get("_via_console"))
                    and (name is None or name == acct_name)
                    and entry.get("status") == "waiting"
                    and entry.get("until", 0) > now_mono
                    and entry.get("_state")
                    and secrets.compare_digest(entry["_state"].encode(), state_val.encode())
                ):
                    entry["status"] = "verifying"
                    return acct_name, entry
        return None

    def _exchange_codex_pkce(self, name, entry, code):
        cancel_ev = entry.get("_cancel") or threading.Event()
        verifier = entry.get("_verifier", "")
        redirect_uri = entry.get("_redirect_uri", "")
        status, detail, final_name = "failed", "", name
        try:
            if cancel_ev.is_set():
                status = "cancelled"
                return
            token_resp = _post_token_request(
                CODEX_TOKEN_URL,
                {
                    "grant_type": "authorization_code",
                    "client_id": CODEX_CLIENT_ID,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
                {"User-Agent": "codex-cli/0.172.0"},
                form_encoded=True,
            )
            if cancel_ev.is_set():
                status = "cancelled"
                return
            resolved = import_auth(name, "codex", json.dumps({"auth_mode": "chatgpt", "tokens": token_resp}), allow_multi=False,
                                   guard=self._activation_guard(cancel_ev), external_import=False)
            final_name = resolved or name
            status = "success"
        except Busy:
            status = "busy"
        except IdentityChanged as err:
            detail = str(err)
        except (OSError, ProviderError, ValueError, psycopg.Error):
            if cancel_ev.is_set():
                status = "cancelled"
            else:
                detail = "登录校验失败，请重新授权"
        finally:
            self._finish_entry(entry, status, detail, final_name=final_name)
            self.has_active()

    def _exchange_claude_pkce(self, name, entry, code):
        cancel_ev = entry.get("_cancel") or threading.Event()
        verifier = entry.get("_verifier", "")
        state = entry.get("_state", "")
        status, detail, final_name = "failed", "", name
        try:
            if cancel_ev.is_set():
                status = "cancelled"
                return
            oauth = claude_api.exchange_code(code, verifier, state)
            if cancel_ev.is_set():
                status = "cancelled"
                return
            resolved = import_auth(name, "claude", oauth, allow_multi=False, guard=self._activation_guard(cancel_ev),
                                   external_import=False)
            final_name = resolved or name
            status = "success"
        except Busy:
            status = "busy"
        except IdentityChanged as err:
            detail = str(err)
        except (OSError, ProviderError, ValueError, psycopg.Error):
            if cancel_ev.is_set():
                status = "cancelled"
            else:
                detail = "登录校验失败，请重新授权"
        finally:
            self._finish_entry(entry, status, detail, final_name=final_name)

    def _exchange_google_pkce(self, name, entry, code):
        cancel_ev = entry.get("_cancel") or threading.Event()
        verifier = entry.get("_verifier", "")
        redirect_uri = entry.get("_redirect_uri") or GOOGLE_REDIRECT_URI
        status, detail, final_name = "failed", "", name
        try:
            if cancel_ev.is_set():
                status = "cancelled"
                return
            client_id, client_secret = google_oauth_client_config()
            if entry.get("_client_id") and entry.get("_client_id") != client_id:
                raise GoogleOAuthNotConfigured("Google OAuth 客户端配置在授权期间已变更，请重新发起登录")
            token_resp = _post_token_request(
                GOOGLE_TOKEN_URL,
                {
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "code_verifier": verifier,
                    "grant_type": "authorization_code",
                    "redirect_uri": redirect_uri,
                },
                {"User-Agent": GOOGLE_OAUTH_UA},
                form_encoded=True,
            )
            if cancel_ev.is_set():
                status = "cancelled"
                return
            resolved = import_auth(name, "antigravity", json.dumps({"token": token_resp, "id_token": token_resp.get("id_token")}), allow_multi=False,
                                   guard=self._activation_guard(cancel_ev), external_import=False)
            final_name = resolved or name
            status = "success"
        except Busy:
            status = "busy"
        except IdentityChanged as err:
            detail = str(err)
        except GoogleOAuthNotConfigured as err:
            detail = str(err)
        except (OSError, ProviderError, ValueError, psycopg.Error):
            if cancel_ev.is_set():
                status = "cancelled"
            else:
                detail = "登录校验失败，请重新授权"
        finally:
            self._finish_entry(entry, status, detail, final_name=final_name)

    def start(self, name, mode="device", provider="codex", *, callback_origin="", return_to="", return_origin=""):
        with self.lock:
            self._expire_waiting()
            try:
                return self._start(name, mode, provider, callback_origin=callback_origin,
                                   return_to=return_to, return_origin=return_origin)
            except Exception:
                entry = self.sessions.get(name)
                if entry and entry.get("status") == "starting":
                    self._finish_entry(entry, "failed")
                raise

    @staticmethod
    def _clean_loopback_origin(raw):
        text = (raw or "").strip().rstrip("/")
        if not text:
            return ""
        parsed = urlsplit(text)
        if (parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost")
                and parsed.port and 1 <= parsed.port <= 65535 and not parsed.path and not parsed.query):
            return f"http://127.0.0.1:{parsed.port}"
        return ""

    def _start(self, name, mode, provider, *, callback_origin="", return_to="", return_origin=""):
        if provider not in LOGIN_MODES:
            raise ValueError("Unsupported provider")
        if mode not in LOGIN_MODES[provider]:
            raise ValueError(f"Unsupported {provider} login mode")
        google_client_id = ""
        if provider == "antigravity" and mode == "google":
            # Fail before registering a session when no deployer OAuth client is configured.
            google_client_id = google_oauth_client_config()[0]
        clean_cb_origin = self._clean_loopback_origin(callback_origin)
        with self.lock:
            now_mono = time.monotonic()
            existing = self.sessions.get(name)
            if existing and existing.get("status") in ("starting", "waiting", "verifying"):
                if existing.get("mode") == mode:
                    if return_to:
                        existing["return_to"] = return_to
                    if return_origin:
                        existing["_return_origin"] = return_origin
                    return
                raise ValueError("当前账号已有进行中的登录会话，请先完成或取消")
            self.sessions = {k: v for k, v in self.sessions.items() if v["until"] > now_mono or v.get("status") == "verifying"}
            cancel_event = threading.Event()
            ttl = 900
            entry = {
                "status": "starting",
                "_account": name,
                "mode": mode,
                "provider": provider,
                "until": now_mono + ttl,
                "return_to": return_to or "",
                "_return_origin": return_origin or "",
                "_cancel": cancel_event,
                "_done": threading.Event(),
            }
            self.sessions[name] = entry

        if provider == "codex" and mode == "browser":
            if clean_cb_origin:
                port = urlsplit(clean_cb_origin).port
                redirect_uri = f"{clean_cb_origin}/auth/callback"
                via_console = True
            else:
                port = self._ensure_pkce_listener()
                redirect_uri = f"http://127.0.0.1:{port}/auth/callback"
                via_console = False
            verifier, challenge = _pkce_pair()
            state_token = secrets.token_urlsafe(32)
            auth_url = "https://auth.openai.com/oauth/authorize?" + urlencode({
                "response_type": "code",
                "client_id": CODEX_CLIENT_ID,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state_token,
                "scope": "openid profile email offline_access api.connectors.read api.connectors.invoke",
                "id_token_add_organizations": "true",
                "codex_cli_simplified_flow": "true",
                "originator": "quota_refresh",
            })
            with self.lock:
                entry.update(
                    status="waiting",
                    mode="browser",
                    url=auth_url,
                    callback_port=port,
                    auto_callback=via_console,
                    _via_console=via_console,
                    _callback_path="/auth/callback",
                    _state=state_token,
                    _verifier=verifier,
                    _redirect_uri=redirect_uri,
                )
            return

        if provider == "antigravity" and mode == "google":
            if clean_cb_origin:
                port = urlsplit(clean_cb_origin).port
                redirect_uri = f"{clean_cb_origin}/auth/callback"
                via_console = True
            else:
                port = None
                redirect_uri = GOOGLE_REDIRECT_URI
                via_console = False
            verifier, challenge = _pkce_pair()
            state_token = secrets.token_urlsafe(18)
            auth_url = "https://accounts.google.com/o/oauth2/auth?" + urlencode({
                "access_type": "offline",
                "client_id": google_client_id,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "prompt": "consent",
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": GOOGLE_SCOPES,
                "state": state_token,
            })
            with self.lock:
                entry.update(
                    status="waiting",
                    mode="google",
                    url=auth_url,
                    callback_port=port,
                    auto_callback=via_console,
                    _via_console=via_console,
                    _callback_path="/auth/callback" if via_console else "/oauth-callback",
                    _state=state_token,
                    _verifier=verifier,
                    _redirect_uri=redirect_uri,
                    _client_id=google_client_id,
                )
            return

        if provider == "claude" and mode == "claude":
            verifier, challenge = _pkce_pair()
            state_token = secrets.token_urlsafe(32)
            auth_url = claude_api.AUTHORIZE_URL + "?" + urlencode({
                "code": "true",
                "client_id": claude_api.CLIENT_ID,
                "response_type": "code",
                "redirect_uri": claude_api.MANUAL_REDIRECT_URL,
                "scope": " ".join(claude_api.LOGIN_SCOPES),
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state_token,
            })
            with self.lock:
                entry.update(status="waiting", mode="claude", url=auth_url, auto_callback=False,
                             _state=state_token, _verifier=verifier)
            return

        threading.Thread(target=self._run_device, args=(name, entry), daemon=True).start()

    def start_batch(self, db, provider, count, runner=RUNNER, *, allow_create=True, callback_origin="", return_origin="", extra_busy=None):
        if runner != RUNNER:
            raise ValueError("请在该账号绑定的运行器上登录")
        other_lock = getattr(getattr(extra_busy, "__self__", None), "lock", None) if callable(extra_busy) else None
        locks = sorted({id(l): l for l in (self.lock, other_lock) if l is not None}.items())
        with locks[0][1]:
            if len(locks) > 1:
                locks[1][1].acquire()
            try:
                return self._start_batch(db, provider, count, runner, allow_create,
                                         callback_origin=callback_origin, return_origin=return_origin,
                                         extra_busy=extra_busy)
            finally:
                if len(locks) > 1:
                    locks[1][1].release()

    def _start_batch(self, db, provider, count, runner, allow_create, *, callback_origin="", return_origin="", extra_busy=None):
        if provider not in LOGIN_MODES:
            raise ValueError("Unsupported provider")
        if not 1 <= int(count) <= 20:
            raise ValueError("Batch count must be between 1 and 20")
        count = int(count)
        mode = DEFAULT_MODES[provider]
        if provider == "antigravity" and mode == "google":
            google_oauth_client_config()  # Refuse before creating any slot when OAuth is unconfigured.

        rows = db.execute(
            """SELECT name FROM accounts
               WHERE provider=%s AND runner=%s AND status='awaiting_login' AND trashed_at IS NULL
               ORDER BY name""",
            (provider, runner),
        ).fetchall()
        self._expire_waiting()
        busy_slots = {k for k, v in self.sessions.items() if v.get("status") in ("starting", "waiting", "verifying")}
        if extra_busy:
            resolved = extra_busy() if callable(extra_busy) else extra_busy
            if resolved:
                busy_slots |= set(resolved)
        reusable = [r["name"] for r in rows if r["name"] not in busy_slots]
        slots = reusable[:count]
        if len(slots) < count and not allow_create:
            raise SlotCreationDenied("空闲待授权槽位不足，新增槽位需要管理员权限")
        while len(slots) < count:
            slots.append(add_account(db, None, provider, runner))

        batch_return = "/batch-login?" + urlencode({"slots": ",".join(slots)})
        items = []
        for slot in slots:
            self.start(slot, mode=mode, provider=provider, callback_origin=callback_origin,
                       return_to=batch_return, return_origin=return_origin)
            cur = self.current(slot)
            items.append({
                "slot": slot,
                "provider": provider,
                "mode": mode,
                "callback_port": cur.get("callback_port"),
                "auto_callback": bool(cur.get("auto_callback")),
                "url": cur["url"],
            })
        return items

    def handle_console_callback(self, raw_path):
        """Handle automatic loopback OAuth callback directly on the console's own port."""
        parsed = urlsplit(raw_path or "")
        if parsed.path != "/auth/callback":
            return None
        params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
        state_vals = params.get("state") or []
        if len(state_vals) != 1:
            return {"ok": False, "error": "回调 state 参数必须唯一", "redirect": "/", "return_origin": ""}
        state_val = state_vals[0].strip()
        if not state_val:
            return {"ok": False, "error": "回调缺少 state 参数", "redirect": "/", "return_origin": ""}
        matched = self._claim_state(state_val, modes=("browser", "google"), via_console_only=True)
        if matched is None:
            state_key = hashlib.sha256(state_val.encode("utf-8")).hexdigest()
            with self.lock:
                now_m = time.monotonic()
                self._completed_states = {k: v for k, v in self._completed_states.items() if v[0] > now_m}
                done_rec = self._completed_states.get(state_key)
            if done_rec is not None:
                dest, ret_origin, final_acct = done_rec[1], done_rec[2], done_rec[3]
                return {
                    "ok": True,
                    "replayed": True,
                    "error": "",
                    "redirect": dest,
                    "return_origin": ret_origin,
                    "account": final_acct,
                }
            return {"ok": False, "error": "登录会话已失效、已完成或 state 不匹配", "redirect": "/", "return_origin": ""}
        acct_name, sess_entry = matched
        mode = sess_entry.get("mode")
        return_to = sess_entry.get("return_to") or ""
        return_origin = sess_entry.get("_return_origin") or ""
        oauth_err = (params.get("error") or [""])[0].strip()
        if oauth_err:
            err_desc = (params.get("error_description") or [""])[0].strip()
            detail = redact_secrets(f"授权未完成（{oauth_err}{': ' + err_desc if err_desc else ''}）")
            self._finish_entry(sess_entry, "failed", detail, final_name=acct_name)
            dest = return_to or ("/account?" + urlencode({"name": acct_name}) + "#login")
            return {"ok": False, "error": detail, "redirect": dest, "return_origin": return_origin, "account": acct_name}
        code_val = (params.get("code") or [""])[0].strip()
        if not code_val or _has_control_chars(code_val) or len(params.get("code", [])) != 1:
            detail = "回调链接中缺少有效的授权码 code 参数"
            self._finish_entry(sess_entry, "failed", detail, final_name=acct_name)
            dest = return_to or ("/account?" + urlencode({"name": acct_name}) + "#login")
            return {"ok": False, "error": detail, "redirect": dest, "return_origin": return_origin, "account": acct_name}
        if mode == "browser":
            self._exchange_codex_pkce(acct_name, sess_entry, code_val)
        else:
            self._exchange_google_pkce(acct_name, sess_entry, code_val)
        ok = sess_entry.get("status") == "success"
        final_name = sess_entry.get("final_name") or acct_name
        if return_to:
            dest = return_to
        else:
            dest = "/account?" + urlencode({"name": final_name}) + ("" if ok else "#login")
        if ok:
            self._record_completed_state(state_val, acct_name, final_name, dest=dest, ret_origin=return_origin)
        return {
            "ok": ok,
            "replayed": False,
            "error": sess_entry.get("detail") or "",
            "redirect": dest,
            "return_origin": return_origin,
            "account": final_name,
        }

    def consume_launch(self, name):
        """Consume a one-shot direct-launch authorization URL so browser Back never traps in a loop."""
        with self.lock:
            self._expire_waiting()
            entry = self.sessions.get(name)
            if not entry or entry.get("status") != "waiting" or entry.get("_launched"):
                return ""
            url = entry.get("url") or ""
            if not url:
                return ""
            entry["_launched"] = True
            return url

    def active_waiting_groups(self):
        """Return currently active waiting/verifying sessions grouped by provider and batch return URL."""
        with self.lock:
            self._expire_waiting()
            out = []
            for slot, entry in self.sessions.items():
                st = entry.get("status")
                if st in ("starting", "waiting", "verifying"):
                    out.append({
                        "slot": slot,
                        "provider": entry.get("provider") or "",
                        "mode": entry.get("mode") or "",
                        "status": st,
                        "url": entry.get("url") or "",
                        "return_to": entry.get("return_to") or "",
                        "auto_callback": bool(entry.get("auto_callback")),
                    })
            return out

    def cancel(self, name):
        with self.lock:
            entry = self.sessions.get(name)
            if not entry or entry["status"] not in ("starting", "waiting", "verifying"):
                return
            cancel_ev = entry.get("_cancel")
            if cancel_ev:
                cancel_ev.set()
            proc = entry.get("_proc")
            if entry.get("mode") in ("browser", "google", "claude") and entry["status"] == "waiting":
                entry.clear()
                entry.update(status="cancelled", detail="", until=time.monotonic() + 120)
        if cancel_ev:
            cancel_ev.set()
        if proc is not None:
            try:
                _terminate_tree(proc)
            except OSError:
                pass
        self.has_active()

    def submit_callback(self, name, raw_input, *, wait_seconds=0.0):
        with self.lock:
            entry = self.sessions.get(name)
            if entry and entry.get("status") == "success":
                matched_final = self.was_callback_completed(name, raw_input)
                if matched_final:
                    return {
                        "status": "success",
                        "final_name": matched_final,
                        "detail": "",
                    }
                raise ValueError("该授权链接对应的登录会话已结束或 state 不匹配，请重新发起授权")
            if entry and entry.get("status") == "verifying":
                done_ev = entry.get("_done")
            else:
                done_ev = None
        if done_ev is not None:
            if wait_seconds and wait_seconds > 0:
                done_ev.wait(timeout=float(wait_seconds))
            with self.lock:
                cur = self.sessions.get(name) or {}
                return {
                    "status": cur.get("status", "verifying"),
                    "final_name": cur.get("final_name") or name,
                    "detail": cur.get("detail") or "",
                }
        with self.lock:
            entry = self.sessions.get(name)
            if not entry or entry["status"] != "waiting" or entry["until"] <= time.monotonic():
                raise ValueError("当前没有等待回调的登录会话，请重新发起授权")
            mode = entry.get("mode")
            port = entry.get("callback_port")
            path = entry.get("_callback_path", "/auth/callback")
            expected_state = entry.get("_state", "")
            expected_redirect = entry.get("_redirect_uri") or GOOGLE_REDIRECT_URI
        worker_thread = None
        sess_entry = entry
        if mode == "browser":
            code, state = _parse_codex_callback_input(raw_input, port, path, expected_state)
            claimed = self._claim_browser_state(state, name)
            if claimed is None:
                raise ValueError("当前登录会话已完成或已失效，请刷新页面")
            acct_name, sess_entry = claimed
            worker_thread = threading.Thread(
                target=self._exchange_codex_pkce, args=(acct_name, sess_entry, code), daemon=True
            )
            worker_thread.start()
        elif mode == "google":
            code = _parse_google_code_input(raw_input, expected_state, expected_redirect_uri=expected_redirect)
            with self.lock:
                if self.sessions.get(name) is not entry or entry["status"] != "waiting":
                    raise ValueError("Google 登录会话已结束，请重新发起")
                entry["status"] = "verifying"
            worker_thread = threading.Thread(
                target=self._exchange_google_pkce, args=(name, entry, code), daemon=True
            )
            worker_thread.start()
        elif mode == "claude":
            code = _parse_claude_code_input(raw_input, expected_state)
            with self.lock:
                if self.sessions.get(name) is not entry or entry["status"] != "waiting":
                    raise ValueError("Claude 登录会话已结束，请重新发起")
                entry["status"] = "verifying"
            worker_thread = threading.Thread(target=self._exchange_claude_pkce, args=(name, entry, code), daemon=True)
            worker_thread.start()
        else:
            raise ValueError("当前登录模式不支持手动提交回调")
        if wait_seconds and wait_seconds > 0 and worker_thread is not None:
            worker_thread.join(timeout=float(wait_seconds))
        with self.lock:
            return {
                "status": sess_entry.get("status", "verifying"),
                "final_name": sess_entry.get("final_name") or name,
                "detail": sess_entry.get("detail") or "",
            }

    def was_callback_completed(self, name, raw_input):
        """Return the final account name ONLY if raw_input carries the exact state of a recently completed OAuth session."""
        text = str(raw_input or "").strip()
        if not text:
            return None
        state_val = ""
        if "state=" in text:
            try:
                parsed = urlsplit(text if "://" in text or text.startswith("/") else f"http://localhost/auth/callback?{text.lstrip('?')}")
                sv = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20).get("state") or []
                if len(sv) == 1:
                    state_val = sv[0].strip()
            except ValueError:
                return None
        elif "#" in text:
            _code, _, st_part = text.partition("#")
            if "#" not in st_part:
                state_val = st_part.strip()
        if not state_val:
            return None
        state_key = hashlib.sha256(state_val.encode("utf-8")).hexdigest()
        with self.lock:
            now_m = time.monotonic()
            self._completed_states = {k: v for k, v in self._completed_states.items() if v[0] > now_m}
            rec = self._completed_states.get(state_key)
            if rec is None:
                return None
            # rec = (exp, dest, ret_origin, final_acct[, orig_name])
            final_acct = rec[3]
            orig_name = rec[4] if len(rec) > 4 else ""
            if name in (final_acct, orig_name) or not orig_name:
                return final_acct or name
            return None

    def _record_completed_state(self, state_val, acct_name, final_name, *, dest="", ret_origin=""):
        if not state_val:
            return
        state_key = hashlib.sha256(str(state_val).encode("utf-8")).hexdigest()
        with self.lock:
            now_m = time.monotonic()
            self._completed_states = {k: v for k, v in self._completed_states.items() if v[0] > now_m}
            self._completed_states[state_key] = (
                now_m + 180,
                dest or ("/account?" + urlencode({"name": final_name or acct_name})),
                ret_origin or "",
                final_name or acct_name,
                acct_name,
            )

    def _finish_entry(self, entry, status, detail="", *, final_name=None):
        with self.lock:
            done_ev = entry.get("_done")
            prev_return = entry.get("return_to") or ""
            prev_origin = entry.get("_return_origin") or ""
            prev_state = entry.get("_state") or ""
            prev_acct = entry.get("_account") or entry.get("account") or ""
            if status == "success" and prev_state:
                state_key = hashlib.sha256(str(prev_state).encode("utf-8")).hexdigest()
                now_m = time.monotonic()
                self._completed_states = {k: v for k, v in self._completed_states.items() if v[0] > now_m}
                dest = prev_return or ("/account?" + urlencode({"name": final_name or prev_acct}))
                self._completed_states[state_key] = (now_m + 180, dest, prev_origin, final_name or prev_acct, prev_acct)
            entry.clear()
            entry.update(
                status=status,
                detail=detail,
                final_name=final_name or "",
                return_to=prev_return,
                _return_origin=prev_origin,
                until=time.monotonic() + 120,
            )
            if done_ev is not None:
                entry["_done"] = done_ev
                done_ev.set()

    def close(self):
        with self.lock:
            names = list(self.sessions)
        for name in names:
            self.cancel(name)
        self._stop_pkce_listener()

    @contextmanager
    def _activation_guard(self, cancel_ev):
        with self.lock:
            if cancel_ev.is_set():
                raise ProviderError("登录已取消")
            yield

    def _run_device(self, name, entry):
        cancel_ev = entry.get("_cancel") or threading.Event()
        profile = Profile(name)
        status, detail, final_name = "failed", "", name
        who, email, snapshot = None, "", None
        try:
            with exclusive(profile):
                if cancel_ev.is_set():
                    status = "cancelled"
                    return
                session = uuid.uuid4()
                candidate = Profile(name, codex_session=session)
                generation = f"codex:{session}"
                try:
                    login_ok = False
                    with Codex(candidate).rpc() as rpc:
                        with self.lock:
                            entry["_proc"] = rpc.proc
                        result = rpc.call("account/login/start", {"type": "chatgptDeviceCode"})
                        url = urlsplit(result["verificationUrl"])
                        if (url.scheme != "https" or url.hostname != "auth.openai.com"
                                or url.username or url.password or url.port not in (None, 443)):
                            raise ProviderError("Invalid native verification URL")
                        with self.lock:
                            entry.update(status="waiting", mode="device", url=url.geturl(), code=result["userCode"])
                        deadline = time.monotonic() + 900
                        while time.monotonic() < deadline and not cancel_ev.is_set():
                            try:
                                msg = rpc.receive(min(deadline, time.monotonic() + 2.0))
                            except ProviderError as err:
                                if "timed out" in str(err).lower() and time.monotonic() < deadline and not cancel_ev.is_set():
                                    continue
                                raise
                            data = msg.get("params") or {}
                            if msg.get("method") == "account/login/completed" and data.get("loginId") == result["loginId"]:
                                if data.get("success"):
                                    login_ok = True
                                else:
                                    detail = "厂商返回授权未完成"
                                break
                        if cancel_ev.is_set() and not login_ok:
                            try:
                                rpc.call("account/login/cancel", {"loginId": result["loginId"]}, timeout=3)
                            except (ProviderError, OSError):
                                pass
                            status = "cancelled"
                    if login_ok and not cancel_ev.is_set():
                        with self.lock:
                            entry["status"] = "verifying"
                        snapshot = Codex(candidate).read()
                        who, email = activate_verified(profile, "codex", generation, snapshot, guard=self._activation_guard(cancel_ev))
                        status = "success"
                    elif cancel_ev.is_set():
                        status = "cancelled"
                finally:
                    if profile.generation() != generation:
                        shutil.rmtree(candidate.home, ignore_errors=True)
            if status == "success" and who:
                final_name = _reconcile_after_activation(name, "codex", who, email, snapshot=snapshot) or name
        except Busy:
            status = "busy"
        except (OSError, ProviderError, KeyError, psycopg.Error) as err:
            if cancel_ev.is_set():
                status = "cancelled"
            elif isinstance(err, ProviderError):
                detail = str(err)
        finally:
            self._finish_entry(entry, status, detail, final_name=final_name)

    _run = _run_device


AuthSessions = DeviceLogins
