import logging
import os
import platform
import selectors
import signal
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
from psycopg.types.json import Jsonb

from .catalog import sync_prices
from .db import (
    claim_account,
    claim_job,
    connect,
    lock,
    next_due_delay,
    notify_wakeup,
    now,
    one,
    reconcile_account_identity_key,
)
from .engine import run_account
from .errors import redact_secrets
from .probe import evaluate_canary_probes
from .profiles import JOBS, RUNNER, slug
from .providers import detect_binary_version
from .quota import ProviderError
from .sentinel import serve_sentinel, trim_memory


try:
    threading.stack_size(262144)
except (RuntimeError, ValueError):
    pass

HEARTBEAT_SECONDS = 60.0
IDLE_CHILD_EXIT_SECONDS = 12.0
BUILT_IN_JOBS = frozenset({"prune-history", "daily-doctor"})
_JOB_PASSTHROUGH_ENV = (
    "QR_DSN", "QR_DB_PASSWORD_FILE", "QR_RUNNER", "QR_STATE", "QR_BIN", "QR_JOBS", "QR_TZ",
    "QR_CONSOLE_ORIGIN", "QR_CONSOLE_PORT", "QR_AUTH_MODE",
    "QR_PUBLIC_PORT", "QR_PUBLIC_BIND", "QR_TLS_CERT", "QR_TLS_KEY",
    "QR_TRUST_PROXY", "QR_TRUSTED_PROXIES", "QR_PUBLIC_ORIGINS",
    "QR_ALLOW_BARE_IP", "QR_PUBLIC_ALLOW_HTTP", "QR_PUBLIC_REQUIRE_TOTP",
    "QR_ALERT_ALLOW_HTTP", "QR_ALERT_ALLOWED_HOSTS", "QR_ALERT_ALLOW_PRIVATE", "QR_ALERT_USE_PROXY",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE",
)


def job_path(entry):
    path = JOBS / slug(entry)
    for item in (JOBS, path):
        info = item.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or item.is_symlink():
            raise ValueError("Job directory and entry must be root-owned and writable only by root")
    if not stat.S_ISREG(path.stat().st_mode) or not os.access(path, os.X_OK):
        raise ValueError("Job entry must be an executable file")
    return path


def set_job(db, name, entry, period, runner, enabled):
    slug(name)
    slug(entry)
    slug(runner)
    if not 10 <= period <= 31536000:
        raise ValueError("Job period must be between 10 seconds and one year")
    if enabled and runner == RUNNER:
        job_path(entry)
    with lock(db, "job:" + name, wait=True):
        db.execute("""INSERT INTO jobs(name,runner,entry,period,due_at,enabled) VALUES(%s,%s,%s,%s,%s,%s)
                   ON CONFLICT(name) DO UPDATE SET runner=EXCLUDED.runner,entry=EXCLUDED.entry,
                   period=EXCLUDED.period,enabled=EXCLUDED.enabled,due_at=EXCLUDED.due_at""",
                   (name, runner, entry, period, now(), enabled))
        notify_wakeup(db)


def remove_job(db, name):
    slug(name)
    if name in BUILT_IN_JOBS:
        raise ValueError(f"{name} is a built-in maintenance job; disable it instead of deleting")
    with lock(db, "job:" + name, wait=True), db.transaction():
        existing = one(db, "SELECT name FROM jobs WHERE name=%s", (name,))
        if existing is None:
            raise ValueError("Unknown job")
        db.execute("DELETE FROM job_runs WHERE job=%s", (name,))
        db.execute("DELETE FROM jobs WHERE name=%s", (name,))


def execute_job(job):
    path = job_path(job["entry"])
    with tempfile.TemporaryDirectory(prefix="quota-job-") as work:
        env = {"HOME": work, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC",
               "QR_JOB": job["name"], "QR_SCHEDULED_AT": str(job["due_at"]), "QR_RUN_ID": str(job["run_id"])}
        for key in _JOB_PASSTHROUGH_ENV:
            if key in os.environ:
                env[key] = os.environ[key]
        proc = subprocess.Popen([str(path)], cwd=work, env=env, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            code = proc.wait(timeout=120)
            return "ok" if code == 0 else f"exit_{code}"
        except subprocess.TimeoutExpired:
            return "timeout"
        finally:
            if hasattr(os, "killpg"):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            else:  # pragma: no cover - Windows test compatibility
                proc.kill()
            proc.wait()


def handle_job(db, job):
    with lock(db, "job:" + job["name"]) as acquired:
        outcome = "skipped_busy"
        if acquired:
            current = one(db, "SELECT * FROM jobs WHERE name=%s", (job["name"],))
            if current and current["enabled"] and current["runner"] == job["runner"] and current["entry"] == job["entry"]:
                db.execute("""UPDATE job_runs SET result='uncertain',finished_at=%s WHERE job=%s AND id<%s
                           AND result IN ('claimed','running')""", (now(), job["name"], job["run_id"]))
                active = one(db, """UPDATE job_runs SET result='running' WHERE id=%s AND result='claimed'
                             RETURNING id""", (job["run_id"],))
                if not active:
                    return
                try:
                    outcome = execute_job(job)
                except (OSError, ValueError) as exc:
                    outcome = type(exc).__name__
            else:
                outcome = "changed"
        db.execute("UPDATE job_runs SET result=%s,finished_at=%s WHERE id=%s", (outcome, now(), job["run_id"]))


def tick(db, runner, *, jobs_first=False):
    for kind in (("job", "account") if jobs_first else ("account", "job")):
        if kind == "job":
            due = claim_job(db, runner, now())
            if due is None:
                continue
            handle_job(db, due)
            return True
        reconcile_req = None
        with claim_account(db, runner, now()) as account:
            if account is None:
                continue
            reconcile_req = run_account(db, account, reconcile=False)
        if reconcile_req is not None:
            r_name, r_ident, r_email = reconcile_req
            try:
                reconcile_account_identity_key(db, r_name, explicit_identity=r_ident, explicit_email=r_email)
            except Exception as err:
                logging.warning("Identity reconciliation failed for %s: %s", redact_secrets(r_name), redact_secrets(err))
        return True
    return False


def _wait_for_db_or_timeout(db, stop_r, timeout_secs):
    if timeout_secs <= 0:
        return
    sel = selectors.DefaultSelector()
    try:
        sel.register(db.fileno(), selectors.EVENT_READ)
        if stop_r is not None:
            sel.register(stop_r, selectors.EVENT_READ)
        sel.select(timeout=timeout_secs)
    finally:
        sel.close()
    for _ in db.notifies(timeout=0.0):
        pass


def serve(count, runner=RUNNER, *, console_port=0, console_bind="127.0.0.1", child_mode=False):
    if count < 1:
        raise ValueError("Worker concurrency must be positive")
    if not child_mode and serve_sentinel(count, runner, console_port=console_port, console_bind=console_bind):
        return

    stop = threading.Event()
    wake_cond = threading.Condition()
    wake_seq = [1]
    busy_workers = [0]
    last_activity = [time.monotonic()]
    stop_r, stop_w = (os.pipe() if hasattr(os, "pipe") else (None, None))

    def touch():
        last_activity[0] = time.monotonic()

    def _trigger_stop(*_):
        stop.set()
        if stop_w is not None:
            try:
                os.write(stop_w, b"x")
            except OSError:
                pass
        with wake_cond:
            wake_seq[0] += 1
            wake_cond.notify_all()

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, _trigger_stop)

    def pulse_workers(*, all_workers=False):
        with wake_cond:
            wake_seq[0] += 1
            if all_workers:
                wake_cond.notify_all()
            else:
                wake_cond.notify(1)

    http_servers = []
    http_threads = []
    raw_public = os.environ.pop("QR_PUBLIC_HTTP_FD", None)
    public_fd = int(raw_public) if raw_public is not None else None
    if console_port > 0 or public_fd is not None:
        from .auth import ConsoleKeyRotationPending, require_console_key_verified
        from .console import build_console_servers
        from .console_probes import ProbeRunner
        try:
            with connect() as _db:
                require_console_key_verified(_db, blocking=True, context="worker console")
                ProbeRunner.reap_stale_jobs(_db)
        except ConsoleKeyRotationPending:
            raise
        except Exception:
            pass
        raw_fd = os.environ.pop("QR_HTTP_FD", None)
        inherited_fd = int(raw_fd) if raw_fd is not None else None
        try:
            http_servers, _devices = build_console_servers(
                console_port, console_bind, inherited_fd=inherited_fd, public_fd=public_fd, on_activity=touch
            )
        except (OSError, ValueError) as exc:
            logging.error("Console listeners unavailable: %s", type(exc).__name__)
            http_servers = []
        for srv in http_servers:
            thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
            thread.start()
            http_threads.append(thread)

    def loop():
        jobs_first = False
        seen = 0
        while not stop.is_set():
            with wake_cond:
                while not stop.is_set() and wake_seq[0] <= seen:
                    wake_cond.wait(timeout=HEARTBEAT_SECONDS)
                seen = wake_seq[0]
                busy_workers[0] += 1
            if stop.is_set():
                with wake_cond:
                    busy_workers[0] -= 1
                break
            worked = False
            try:
                with connect() as db:
                    while not stop.is_set():
                        jobs_first = not jobs_first
                        if tick(db, runner, jobs_first=jobs_first):
                            worked = True
                            touch()
                            if count > 1:
                                pulse_workers(all_workers=False)
                        else:
                            break
            except (psycopg.Error, OSError, ValueError) as exc:
                logging.error("Worker retry after %s", type(exc).__name__)
                stop.wait(5)
            except Exception as exc:
                logging.error("Unexpected worker error: %s", type(exc).__name__)
                stop.wait(5)
            finally:
                with wake_cond:
                    busy_workers[0] -= 1
                if worked:
                    trim_memory()

    versions = {}
    try:
        with ThreadPoolExecutor(max_workers=count) as pool:
            workers = [pool.submit(loop) for _ in range(count)]
            while not stop.is_set():
                try:
                    with connect() as db:
                        db.execute("LISTEN quota_refresh_wakeup")
                        # Publish liveness even if a client version probe or the price sync stalls.
                        db.execute("""INSERT INTO runners(name,last_seen,architecture,clients) VALUES(%s,%s,%s,%s)
                                      ON CONFLICT(name) DO UPDATE SET last_seen=EXCLUDED.last_seen""",
                                   (runner, now(), platform.machine(), Jsonb(versions)))
                        next_beat = 0.0
                        while not stop.is_set():
                            mono = time.monotonic()
                            if mono >= next_beat:
                                for name in ("codex", "agy", "claude"):
                                    try:
                                        versions[name] = detect_binary_version(name)
                                    except (OSError, subprocess.SubprocessError, ProviderError, UnicodeError):
                                        versions[name] = "unavailable"
                                db.execute(
                                    "UPDATE runners SET last_seen=%s, architecture=%s, clients=%s WHERE name=%s",
                                    (now(), platform.machine(), Jsonb(versions), runner),
                                )
                                sync_prices(db, runner, versions)
                                try:
                                    from .alerts import check_periodic_alerts
                                    check_periodic_alerts(db, runner, now_ts=now())
                                except Exception as alert_err:
                                    logging.warning("Periodic alert check failed: %s", type(alert_err).__name__)
                                next_beat = time.monotonic() + HEARTBEAT_SECONDS
                                trim_memory()

                            at = now()
                            canary_wait = evaluate_canary_probes(db, runner, at)
                            max_wait = max(0.5, next_beat - time.monotonic())
                            if canary_wait is not None:
                                max_wait = min(max_wait, max(0.0, canary_wait))
                            delay = next_due_delay(db, runner, at, max_sleep=max_wait)
                            if canary_wait == 0.0:
                                delay = 0.0
                            if delay <= 0.05:
                                touch()
                                pulse_workers(all_workers=False)
                                stop.wait(0.25)
                                for _ in db.notifies(timeout=0.0):
                                    pass
                                continue

                            if child_mode:
                                idle_for = time.monotonic() - last_activity[0]
                                with wake_cond:
                                    active_cnt = busy_workers[0]
                                oauth_busy = any(srv.has_active_work() for srv in http_servers)
                                if active_cnt == 0 and not oauth_busy and delay > IDLE_CHILD_EXIT_SECONDS:
                                    if idle_for >= IDLE_CHILD_EXIT_SECONDS:
                                        _trigger_stop()
                                        break
                                    delay = min(delay, max(0.2, IDLE_CHILD_EXIT_SECONDS - idle_for))

                            _wait_for_db_or_timeout(db, stop_r, delay)
                            if not stop.is_set() and next_due_delay(db, runner, now(), max_sleep=1.0) <= 0.05:
                                touch()
                                pulse_workers(all_workers=False)
                except (psycopg.Error, OSError, ValueError) as exc:
                    logging.error("Runner coordinator retry after %s", type(exc).__name__)
                    stop.wait(5)
            _trigger_stop()
            for w in workers:
                w.result()
    finally:
        seen_runners = set()
        for srv in http_servers:
            srv.shutdown()
            srv.server_close()
            runner_obj = getattr(srv, "_probe_runner", None)
            if runner_obj is not None and id(runner_obj) not in seen_runners:
                seen_runners.add(id(runner_obj))
                runner_obj.shutdown(wait=False)
        for thread in http_threads:
            thread.join(timeout=3)
        for fd in (stop_r, stop_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
