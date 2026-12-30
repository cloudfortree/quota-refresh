"""Low-memory resident sentinel (~8 MiB RSS, 0% idle CPU) backed directly by libpq and OS sockets.

Avoids holding psycopg, HTTP/HTML parsers, and worker thread arenas in resident RAM while idle:
- Holds 1 libpq connection running LISTEN quota_refresh_wakeup + lightweight runner heartbeats.
- Optionally holds the bound TCP listening socket for the management console (e.g. 127.0.0.1:8765).
- Spawns an on-demand worker child process when an account, scheduled job, or global-reset canary
  probe is due, when a NOTIFY wakeup arrives, or when an operator connects to the console socket.
- The worker child handles bursts of jobs/HTTP requests at full warm speed and exits cleanly after
  an idle grace period (while keeping the parent's TCP listening socket continuously open).
"""
import ctypes
import ctypes.util
import gc
import os
import secrets
import selectors
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path


HEARTBEAT_SECONDS = 60.0


def _listen_socket(bind, port):
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except (OSError, AttributeError):
            pass
    sock.bind((bind, port))
    sock.listen(32)
    sock.setblocking(False)
    os.set_inheritable(sock.fileno(), True)
    return sock


def _public_listener_socket():
    """Open the optional public console socket from env without importing the auth stack."""
    raw_port = (os.environ.get("QR_PUBLIC_PORT") or "").strip()
    if not raw_port.isdigit() or not 0 < int(raw_port) <= 65535:
        return None
    tls = bool((os.environ.get("QR_TLS_CERT") or "").strip() and (os.environ.get("QR_TLS_KEY") or "").strip())
    flag = lambda name: (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")  # noqa: E731
    trust_proxy = flag("QR_TRUST_PROXY")
    allow_http = flag("QR_PUBLIC_ALLOW_HTTP")
    if not tls and not trust_proxy and not allow_http:
        sys.stderr.write("quota-refresh: public console disabled (configure QR_TLS_CERT/QR_TLS_KEY or QR_TRUST_PROXY=1)\n")
        return None
    default_bind = "127.0.0.1" if (trust_proxy and not tls) else "0.0.0.0"
    bind = (os.environ.get("QR_PUBLIC_BIND") or default_bind).strip() or default_bind
    trusted_proxies = (os.environ.get("QR_TRUSTED_PROXIES") or "").strip()
    if trust_proxy and not tls and bind not in ("127.0.0.1", "::1") and not trusted_proxies and not allow_http:
        sys.stderr.write(
            "quota-refresh: public console disabled (QR_TRUST_PROXY=1 requires loopback QR_PUBLIC_BIND or QR_TRUSTED_PROXIES)\n"
        )
        return None
    try:
        return _listen_socket(bind, int(raw_port))
    except OSError as exc:
        sys.stderr.write(f"quota-refresh: public console socket unavailable ({exc})\n")
        return None


# Match probe._timestamp before casting JSONB text. PostgreSQL numeric also
# admits fractions and integers outside bigint's range.
def _probe_timestamp(value):
    return f"""CASE WHEN jsonb_typeof({value})='number'
                    AND ({value} #>> '{{}}') ~ '^[1-9][0-9]{{0,11}}$'
               THEN ({value} #>> '{{}}')::bigint ELSE 0 END"""


_WAVE_EXPIRY_SQL = f"""CASE
    WHEN {_probe_timestamp("p.state->'triggered_at'")}=0 THEN 0
    WHEN p.state->>'stage'='confirming' THEN
      CASE WHEN COALESCE(p.state->>'trigger_account','')='' THEN 0
           WHEN {_probe_timestamp("p.state->'until'")}>0 THEN {_probe_timestamp("p.state->'until'")}
           ELSE {_probe_timestamp("p.state->'triggered_at'")}+21600 END
    ELSE {_probe_timestamp("p.state->'until'")} END"""

_PEER_EXPIRY_SQL = f"""CASE WHEN EXISTS (
    SELECT 1 FROM accounts a WHERE a.enabled AND a.runner=$1 AND a.provider=p.provider
) THEN {_WAVE_EXPIRY_SQL} END"""


NEXT_DUE_SQL = f"""
SELECT LEAST(
    (SELECT MIN(due_at) FROM accounts WHERE trashed_at IS NULL AND runner = $1
       AND (check_only OR (enabled AND status NOT IN ('unavailable','needs_login','identity_mismatch')))),
    (SELECT MIN(due_at) FROM jobs WHERE enabled AND runner = $1),
    (SELECT MIN(CASE
     WHEN p.state->>'stage'='catching_up' AND jsonb_typeof(p.state->'runner_due')='object' THEN
        CASE WHEN (p.state->'runner_due') ? $1 THEN
             LEAST({_probe_timestamp("(p.state->'runner_due'->($1::text))")}, {_WAVE_EXPIRY_SQL})
             WHEN COALESCE(p.state->>'runner','') IN ('',$1) THEN {_WAVE_EXPIRY_SQL}
             ELSE {_PEER_EXPIRY_SQL} END
     WHEN p.state->>'stage' IN ('confirming','catching_up') THEN
        CASE WHEN COALESCE(p.state->>'runner','') IN ('',$1) THEN
            LEAST({_probe_timestamp("p.state->'next_probe_at'")}, {_WAVE_EXPIRY_SQL})
        ELSE {_PEER_EXPIRY_SQL} END
     ELSE (
        SELECT GREATEST(p.last_probe_at,MAX(a.last_seen))+p.probe_seconds
        FROM accounts a WHERE a.enabled AND a.runner=$1 AND a.provider=p.provider
          AND a.status IN ('ready','retry') AND a.probe_priority IS NOT NULL
          AND COALESCE(a.probe_reset_at,a.min_reset_at)>FLOOR(EXTRACT(EPOCH FROM statement_timestamp()))::bigint+60
        HAVING MIN(a.due_at)>GREATEST(p.last_probe_at,MAX(a.last_seen))+p.probe_seconds
     ) END)
     FROM probe_policies p WHERE p.enabled)
)
""".encode("ascii")
HEARTBEAT_SQL = b"UPDATE runners SET last_seen = $1::bigint WHERE name = $2"
# Low-frequency periodic alert wakeup (runner offline / card expiry). NULL when alerts or both
# periodic events are disabled, so an idle sentinel adds zero wakeups in the default configuration.
PERIODIC_ALERT_SECONDS = 300
ALERT_DUE_SQL = f"""
SELECT CASE WHEN COALESCE((SELECT value FROM console_settings WHERE key='alert_enabled'), 'false'::jsonb) = 'true'::jsonb
    AND (COALESCE((SELECT value FROM console_settings WHERE key='alert_on_runner_offline'), 'true'::jsonb) = 'true'::jsonb
      OR COALESCE((SELECT value FROM console_settings WHERE key='alert_on_card_expiry'), 'true'::jsonb) = 'true'::jsonb)
THEN COALESCE((SELECT updated_at FROM console_settings
               WHERE key = 'alert_periodic_check:' || $1::text), 0) + {PERIODIC_ALERT_SECONDS}
END
""".encode("ascii")


def combine_due(account_due, alert_due, at, *, alert_floor_at=0):
    """Merge the scheduler deadline with the periodic alert deadline.

    `alert_floor_at` rate-limits alert-triggered wakeups (e.g. when the marker cannot be persisted)
    so a broken alert marker never turns into a busy spawn loop.
    """
    effective_alert = None
    if alert_due is not None:
        effective_alert = max(int(alert_due), int(alert_floor_at))
    candidates = [d for d in (account_due, effective_alert) if d is not None]
    return min(candidates) if candidates else None

_LIBC = None


def trim_memory():
    """Run Python GC and return unused glibc heap pages to the OS kernel when supported."""
    global _LIBC
    gc.collect()
    if sys.platform != "linux":
        return
    if _LIBC is False:
        return
    if _LIBC is None:
        try:
            lib = ctypes.CDLL("libc.so.6")
            lib.malloc_trim.argtypes = [ctypes.c_size_t]
            lib.malloc_trim.restype = ctypes.c_int
            _LIBC = lib
        except (OSError, AttributeError):
            _LIBC = False
            return
    try:
        _LIBC.malloc_trim(0)
    except OSError:
        pass


def _load_libpq():
    if sys.platform != "linux":
        return None
    for candidate in ("libpq.so.5", ctypes.util.find_library("pq")):
        if not candidate:
            continue
        try:
            pq = ctypes.CDLL(candidate)
            break
        except OSError:
            pq = None
    else:
        return None
    if pq is None:
        return None
    pq.PQconnectdbParams.argtypes = [
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_int,
    ]
    pq.PQconnectdbParams.restype = ctypes.c_void_p
    pq.PQstatus.argtypes = [ctypes.c_void_p]
    pq.PQstatus.restype = ctypes.c_int
    pq.PQfinish.argtypes = [ctypes.c_void_p]
    pq.PQfinish.restype = None
    pq.PQsocket.argtypes = [ctypes.c_void_p]
    pq.PQsocket.restype = ctypes.c_int
    pq.PQexec.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    pq.PQexec.restype = ctypes.c_void_p
    pq.PQexecParams.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    pq.PQexecParams.restype = ctypes.c_void_p
    pq.PQresultStatus.argtypes = [ctypes.c_void_p]
    pq.PQresultStatus.restype = ctypes.c_int
    pq.PQntuples.argtypes = [ctypes.c_void_p]
    pq.PQntuples.restype = ctypes.c_int
    pq.PQgetisnull.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    pq.PQgetisnull.restype = ctypes.c_int
    pq.PQgetvalue.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    pq.PQgetvalue.restype = ctypes.c_char_p
    pq.PQcmdTuples.argtypes = [ctypes.c_void_p]
    pq.PQcmdTuples.restype = ctypes.c_char_p
    pq.PQclear.argtypes = [ctypes.c_void_p]
    pq.PQclear.restype = None
    pq.PQconsumeInput.argtypes = [ctypes.c_void_p]
    pq.PQconsumeInput.restype = ctypes.c_int
    pq.PQnotifies.argtypes = [ctypes.c_void_p]
    pq.PQnotifies.restype = ctypes.c_void_p
    pq.PQfreemem.argtypes = [ctypes.c_void_p]
    pq.PQfreemem.restype = None
    return pq


class _PqConn:
    def __init__(self, pq):
        self.pq = pq
        self.conn = None

    def connect(self):
        self.close()
        dsn = os.environ.get("QR_DSN", "dbname=qrefresh").encode("utf-8")
        keys = [b"dbname", b"connect_timeout"]
        vals = [dsn, b"10"]
        pw_file = os.environ.get("QR_DB_PASSWORD_FILE")
        if pw_file:
            keys.append(b"password")
            vals.append(Path(pw_file).read_text(encoding="utf-8").rstrip("\r\n").encode("utf-8"))
        k_arr = (ctypes.c_char_p * (len(keys) + 1))(*keys, None)
        v_arr = (ctypes.c_char_p * (len(vals) + 1))(*vals, None)
        conn = self.pq.PQconnectdbParams(k_arr, v_arr, 1)
        if not conn or self.pq.PQstatus(conn) != 0:
            if conn:
                self.pq.PQfinish(conn)
            raise OSError("libpq connection failed")
        self.conn = conn
        res = self.pq.PQexec(conn, b"LISTEN quota_refresh_wakeup")
        ok = bool(res and self.pq.PQresultStatus(res) in (1, 2))
        if res:
            self.pq.PQclear(res)
        if not ok:
            self.close()
            raise OSError("LISTEN quota_refresh_wakeup failed")

    def fileno(self):
        return self.pq.PQsocket(self.conn) if self.conn else -1

    def drain_notifies(self):
        if not self.conn:
            return False
        if self.pq.PQconsumeInput(self.conn) == 0 or self.pq.PQstatus(self.conn) != 0:
            raise OSError("libpq connection lost")
        woke = False
        while True:
            note = self.pq.PQnotifies(self.conn)
            if not note:
                break
            self.pq.PQfreemem(note)
            woke = True
        return woke

    def heartbeat(self, runner_bytes, at):
        params = (ctypes.c_char_p * 2)(str(at).encode("ascii"), runner_bytes)
        res = self.pq.PQexecParams(self.conn, HEARTBEAT_SQL, 2, None, params, None, None, 0)
        if not res:
            raise OSError("libpq heartbeat failed")
        try:
            if self.pq.PQresultStatus(res) != 1:
                raise OSError("libpq heartbeat status error")
            updated = self.pq.PQcmdTuples(res)
            return int(updated.decode("ascii") or "0") if updated else 0
        finally:
            self.pq.PQclear(res)

    def next_due(self, runner_bytes):
        params = (ctypes.c_char_p * 1)(runner_bytes)
        res = self.pq.PQexecParams(self.conn, NEXT_DUE_SQL, 1, None, params, None, None, 0)
        if not res:
            raise OSError("libpq next_due failed")
        try:
            if self.pq.PQresultStatus(res) != 2:
                raise OSError("libpq next_due query error")
            if self.pq.PQntuples(res) < 1 or self.pq.PQgetisnull(res, 0, 0):
                return None
            raw = self.pq.PQgetvalue(res, 0, 0)
            return int(raw.decode("ascii")) if raw else None
        finally:
            self.pq.PQclear(res)

    def alert_due(self, runner_bytes):
        """Next periodic alert check deadline, or None (alerts off, tables missing or query error)."""
        params = (ctypes.c_char_p * 1)(runner_bytes)
        res = self.pq.PQexecParams(self.conn, ALERT_DUE_SQL, 1, None, params, None, None, 0)
        if not res:
            raise OSError("libpq alert_due failed")
        try:
            if self.pq.PQresultStatus(res) != 2:
                return None
            if self.pq.PQntuples(res) < 1 or self.pq.PQgetisnull(res, 0, 0):
                return None
            raw = self.pq.PQgetvalue(res, 0, 0)
            try:
                return int(raw.decode("ascii")) if raw else None
            except ValueError:
                return None
        finally:
            self.pq.PQclear(res)

    def close(self):
        if self.conn:
            self.pq.PQfinish(self.conn)
            self.conn = None


def _wait_child_or_stop(proc, child_eof_r, stop_r):
    sel = selectors.DefaultSelector()
    try:
        sel.register(child_eof_r, selectors.EVENT_READ)
        sel.register(stop_r, selectors.EVENT_READ)
        while proc.poll() is None:
            events = sel.select(timeout=5.0)
            for key, _ in events:
                if key.fileobj == stop_r:
                    proc.terminate()
                    try:
                        proc.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    return
                if key.fileobj == child_eof_r:
                    proc.wait(timeout=5)
                    return
    finally:
        sel.close()


def serve_sentinel(concurrency, runner, *, console_port=0, console_bind="127.0.0.1"):
    """Run the low-memory sentinel. Returns True if handled, False if platform requires in-process fallback."""
    pq = _load_libpq()
    if pq is None:
        return False

    stop_flag = [False]
    stop_r, stop_w = os.pipe()

    def _on_sig(*_):
        stop_flag[0] = True
        try:
            os.write(stop_w, b"x")
        except OSError:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _on_sig)

    srv_sock = None
    if console_port > 0:
        srv_sock = _listen_socket(console_bind, console_port)
    pub_sock = _public_listener_socket()
    listen_fds = [s.fileno() for s in (srv_sock, pub_sock) if s is not None]

    session_seed = secrets.token_hex(32)
    runner_bytes = runner.encode("utf-8")
    db = _PqConn(pq)
    need_worker = True  # Run once at startup to register runner metadata, price books, and due items.

    def run_worker_burst():
        eof_r, eof_w = os.pipe()
        os.set_inheritable(eof_w, True)
        pass_fds = [eof_w]
        env = dict(os.environ, PYTHONMALLOC="malloc", MALLOC_ARENA_MAX="2", QR_SESSION_SEED=session_seed)
        cmd = [sys.executable, "-B", "-m", "quota_refresh", "worker", "--child", "--concurrency", str(concurrency)]
        if srv_sock is not None:
            fd = srv_sock.fileno()
            os.set_inheritable(fd, True)
            pass_fds.append(fd)
            env["QR_HTTP_FD"] = str(fd)
            cmd.extend(["--console-port", str(console_port), "--console-bind", console_bind])
        if pub_sock is not None:
            pfd = pub_sock.fileno()
            os.set_inheritable(pfd, True)
            pass_fds.append(pfd)
            env["QR_PUBLIC_HTTP_FD"] = str(pfd)
        try:
            proc = subprocess.Popen(cmd, env=env, pass_fds=tuple(pass_fds), close_fds=True)
        finally:
            os.close(eof_w)
        try:
            _wait_child_or_stop(proc, eof_r, stop_r)
        finally:
            os.close(eof_r)

    try:
        trim_memory()
        next_beat = 0.0
        alert_floor_at = 0
        while not stop_flag[0]:
            try:
                if db.conn is None:
                    db.connect()
                    trim_memory()
                if need_worker and not stop_flag[0]:
                    need_worker = False
                    run_worker_burst()
                    next_beat = time.monotonic() + HEARTBEAT_SECONDS
                    if db.conn is not None:
                        db.drain_notifies()
                    trim_memory()
                    continue

                mono = time.monotonic()
                at = int(time.time())
                if mono >= next_beat:
                    if db.heartbeat(runner_bytes, at) == 0:
                        need_worker = True
                        continue
                    next_beat = time.monotonic() + HEARTBEAT_SECONDS

                due = db.next_due(runner_bytes)
                if due is not None and due <= at:
                    need_worker = True
                    continue
                alert_due = db.alert_due(runner_bytes)
                if alert_due is not None and max(alert_due, alert_floor_at) <= at:
                    # The worker burst runs check_periodic_alerts on start and refreshes the marker.
                    alert_floor_at = at + PERIODIC_ALERT_SECONDS
                    need_worker = True
                    continue
                due = combine_due(due, alert_due, at, alert_floor_at=alert_floor_at)

                max_wait = max(0.5, next_beat - time.monotonic())
                delay = max_wait if due is None else max(0.0, min(max_wait, float(due - at)))
                sel = selectors.DefaultSelector()
                try:
                    sel.register(db.fileno(), selectors.EVENT_READ)
                    sel.register(stop_r, selectors.EVENT_READ)
                    for lfd in listen_fds:
                        sel.register(lfd, selectors.EVENT_READ)
                    events = sel.select(timeout=delay)
                finally:
                    sel.close()

                for key, _ in events:
                    if key.fd in listen_fds:
                        need_worker = True
                    elif key.fd == db.fileno():
                        # NOTIFY is shared by runners. Recompute the local deadline above.
                        db.drain_notifies()
            except OSError:
                db.close()
                if not stop_flag[0]:
                    sel = selectors.DefaultSelector()
                    try:
                        sel.register(stop_r, selectors.EVENT_READ)
                        sel.select(timeout=5.0)
                    finally:
                        sel.close()
    finally:
        db.close()
        if srv_sock is not None:
            srv_sock.close()
        if pub_sock is not None:
            pub_sock.close()
        os.close(stop_r)
        os.close(stop_w)
    return True


def serve_console_sentinel(port, bind="127.0.0.1"):
    """Socket-activated low-memory sentinel (~5.5 MiB idle) for standalone `quota-refresh console`."""
    if sys.platform != "linux":
        return False
    stop_flag = [False]
    stop_r, stop_w = os.pipe()

    def _on_sig(*_):
        stop_flag[0] = True
        try:
            os.write(stop_w, b"x")
        except OSError:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _on_sig)

    srv_sock = _listen_socket(bind, port)
    pub_sock = _public_listener_socket()
    socks = [s for s in (srv_sock, pub_sock) if s is not None]
    session_seed = secrets.token_hex(32)
    trim_memory()

    try:
        while not stop_flag[0]:
            sel = selectors.DefaultSelector()
            try:
                for s in socks:
                    sel.register(s.fileno(), selectors.EVENT_READ)
                sel.register(stop_r, selectors.EVENT_READ)
                events = sel.select()
            finally:
                sel.close()
            if stop_flag[0] or not any(k.fd in [s.fileno() for s in socks] for k, _ in events):
                continue
            eof_r, eof_w = os.pipe()
            os.set_inheritable(eof_w, True)
            fd = srv_sock.fileno()
            os.set_inheritable(fd, True)
            env = dict(os.environ, PYTHONMALLOC="malloc", MALLOC_ARENA_MAX="2",
                       QR_SESSION_SEED=session_seed, QR_HTTP_FD=str(fd))
            pass_fds = [eof_w, fd]
            if pub_sock is not None:
                os.set_inheritable(pub_sock.fileno(), True)
                env["QR_PUBLIC_HTTP_FD"] = str(pub_sock.fileno())
                pass_fds.append(pub_sock.fileno())
            cmd = [sys.executable, "-B", "-m", "quota_refresh", "console", "--child", "--port", str(port), "--bind", bind]
            try:
                proc = subprocess.Popen(cmd, env=env, pass_fds=tuple(pass_fds), close_fds=True)
            finally:
                os.close(eof_w)
            try:
                _wait_child_or_stop(proc, eof_r, stop_r)
            finally:
                os.close(eof_r)
            trim_memory()
    finally:
        for s in socks:
            s.close()
        os.close(stop_r)
        os.close(stop_w)
    return True
