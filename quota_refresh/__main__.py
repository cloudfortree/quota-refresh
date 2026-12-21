import os
import sys


PROVIDERS_TUPLE = ("codex", "antigravity", "claude")


def _try_fast_sentinel(argv):
    """Run the resident libpq/socket sentinel before importing argparse, logging, or psycopg."""
    if not argv or "--child" in argv or "-h" in argv or "--help" in argv:
        return None
    cmd = argv[0]
    if cmd == "worker":
        concurrency = 2
        console_port = int(os.environ.get("QR_CONSOLE_PORT", "0"))
        console_bind = "127.0.0.1"
        i = 1
        while i < len(argv):
            opt = argv[i]
            if opt == "--concurrency" and i + 1 < len(argv) and argv[i + 1].lstrip("-").isdigit():
                concurrency = int(argv[i + 1])
                i += 2
            elif opt == "--console-port" and i + 1 < len(argv) and argv[i + 1].isdigit():
                console_port = int(argv[i + 1])
                i += 2
            elif opt == "--console-bind" and i + 1 < len(argv) and argv[i + 1] in ("127.0.0.1", "0.0.0.0"):
                console_bind = argv[i + 1]
                i += 2
            else:
                return None
        if concurrency < 1:
            return None
        os.umask(0o077)
        from .sentinel import serve_sentinel
        if serve_sentinel(concurrency, os.environ.get("QR_RUNNER", "local"),
                          console_port=console_port, console_bind=console_bind):
            return 0
    elif cmd == "console" and "QR_HTTP_FD" not in os.environ:
        raw_port = os.environ.get("QR_CONSOLE_PORT", "8765") or "8765"
        port = int(raw_port) if raw_port.isdigit() else 8765
        bind = "127.0.0.1"
        i = 1
        while i < len(argv):
            opt = argv[i]
            if opt == "--port" and i + 1 < len(argv) and argv[i + 1].isdigit():
                port = int(argv[i + 1])
                i += 2
            elif opt == "--bind" and i + 1 < len(argv) and argv[i + 1] in ("127.0.0.1", "0.0.0.0"):
                bind = argv[i + 1]
                i += 2
            else:
                return None
        os.umask(0o077)
        from .sentinel import serve_console_sentinel
        if serve_console_sentinel(port, bind):
            return 0
    return None


def on_off(value):
    return {"on": True, "off": False}[value]


def output(value):
    import json
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def main():
    fast_rc = _try_fast_sentinel(sys.argv[1:])
    if fast_rc is not None:
        return fast_rc
    import argparse
    import json
    import logging

    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    from . import __version__
    default_runner = os.environ.get("QR_RUNNER", "local")
    parser = argparse.ArgumentParser(prog="quota-refresh", description="Self-hosted subscription quota scheduler")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for cmd in ("init", "seed", "status", "console-id", "clear-client-hint", "prune", "empty-trash"):
        sub.add_parser(cmd)

    ready = sub.add_parser("wait-ready", help="Wait up to 60 seconds for runner and console readiness")
    ready.add_argument("--since", type=int, default=0)
    doc_cmd = sub.add_parser("doctor", help="Inspect installation health without spending quota")
    doc_cmd.add_argument("--json", dest="as_json", action="store_true", help="Print full JSON report")
    doc_cmd.add_argument("--notify", action="store_true", help="Send outbound alert when any check fails")
    doc_cmd.add_argument("--check-network", action="store_true", help="Perform opt-in read-only outbound HTTPS probe (warn only)")

    backup_cmd = sub.add_parser("backup", help="Export PostgreSQL database and STATE directory to a 0600 archive")
    backup_cmd.add_argument("--out", required=True, help="Output backup archive path (.tar.gz or encrypted)")
    backup_cmd.add_argument("--encrypt", action="store_true", help="Encrypt archive using QR_BACKUP_PASSPHRASE (openssl) or QR_BACKUP_AGE_RECIPIENT (age)")

    key_cmd = sub.add_parser("console-key", help="Print or rotate the console master key")
    key_cmd.add_argument(
        "--rotate",
        action="store_true",
        help="Atomically rotate console.key, re-encrypt stored TOTP secrets, and revoke all SSH sessions",
    )

    ticket_cmd = sub.add_parser("console-url")
    ticket_cmd.add_argument(
        "--origin",
        default=os.environ.get("QR_CONSOLE_ORIGIN", f"http://127.0.0.1:{os.environ.get('QR_CONSOLE_PORT', '8765')}"),
        help="Local tunnel origin URL",
    )
    ticket_cmd.add_argument("--ttl", type=int, default=300, help="One-time ticket validity in seconds (10..600)")
    ticket_cmd.add_argument("--next", default="/", help="Relative destination path after sign-in")
    ticket_cmd.add_argument("--client-script", default="", help="Optional absolute path of the caller's repo client script")
    ticket_cmd.add_argument("--installed-script", default="", help="Optional absolute path of the caller's installed client script")

    add = sub.add_parser("add")
    add.add_argument("first", help="Provider ('codex' or 'antigravity') for auto UUID key, or explicit account key")
    add.add_argument("second", nargs="?", help="Provider when an explicit account key is given first")
    add.add_argument("--runner", default=default_runner)
    add.add_argument("--label", default="", help="Optional human-readable remark tag")

    sign_in = sub.add_parser("login")
    sign_in.add_argument("name", nargs="?", default="", help="Account ID, prefix, email, label, or provider")
    sign_in.add_argument("--browser", action="store_true", help="Use standard OAuth callback instead of device code")

    batch_cmd = sub.add_parser("batch-login")
    batch_cmd.add_argument("provider", choices=PROVIDERS_TUPLE)
    batch_cmd.add_argument("--count", type=int, default=3, help="Number of concurrent OAuth links to generate (1..20)")
    batch_cmd.add_argument("--runner", default=default_runner)

    imp = sub.add_parser("import-auth")
    imp.add_argument("name", nargs="?", default="", help="Account ID, prefix, email, label, or provider")
    imp.add_argument("--select", default="", help="Select one account from multi-account JSON by email, workspace, or #index")

    wake_cmd = sub.add_parser("wake-now")
    wake_cmd.add_argument("name", nargs="?", default="", help="Account ID, prefix, email, label, or provider")
    wake_cmd.add_argument("--group", default=None, help="Optional quota group name to test")

    redeem_cmd = sub.add_parser("redeem-now")
    redeem_cmd.add_argument("name", nargs="?", default="", help="Account ID, prefix, email, label, or provider")
    redeem_cmd.add_argument("--card", default=None, help="Optional reset card ID (defaults to earliest-expiring available card)")

    for cmd in ("inspect", "check-soon", "rebind", "remove", "models"):
        p = sub.add_parser(cmd)
        p.add_argument("name")

    trash_cmd = sub.add_parser("trash")
    trash_cmd.add_argument("name")
    trash_cmd.add_argument("--reason", default="", help="Optional reason recorded in Recycle Bin")

    restore_cmd = sub.add_parser("restore", help="Restore a trashed account, or restore from a backup archive (--in)")
    restore_cmd.add_argument("name", nargs="?", default="", help="Account ID, prefix, email, or label (for Recycle Bin restore)")
    restore_cmd.add_argument("--enable", action="store_true", help="Re-enable scheduling and queue an immediate check (account restore)")
    restore_cmd.add_argument("--in", dest="backup_in", default="", help="Backup archive path to validate or restore")
    restore_cmd.add_argument("--dry-run", action="store_true", help="Validate backup archive and print manifest without modifying data")
    for action in (backup_cmd, restore_cmd):
        action.add_argument("--passphrase-file", help="Private passphrase file on the server (0600)")
    restore_cmd.add_argument("--force", action="store_true", help="Overwrite PostgreSQL and STATE from backup archive")

    stop_cmd = sub.add_parser("stop-tasks")
    stop_cmd.add_argument("name")
    stop_cmd.add_argument("--keep-enabled", action="store_true", help="Close active tasks without pausing future polling")

    rm_job = sub.add_parser("remove-job")
    rm_job.add_argument("name")

    probe_cmd = sub.add_parser("probe-policy")
    probe_cmd.add_argument("provider", choices=PROVIDERS_TUPLE)
    probe_cmd.add_argument("--enabled", choices=("on", "off"))
    probe_cmd.add_argument("--every", type=int, help="Base probe interval in seconds (1..18000)")
    probe_cmd.add_argument("--min-every", type=int, help="Minimum accelerated probe floor in seconds (1..18000)")
    probe_cmd.add_argument("--ratios", default=None, help="Comma-separated acceleration ratios, e.g. '0.25, 0.5'")

    settings = sub.add_parser("policy")
    settings.add_argument("name")
    for opt in ("enabled", "wake", "redeem"):
        settings.add_argument("--" + opt, choices=("on", "off"))
    settings.add_argument("--smart-redeem", choices=("on", "off"),
                          help="Allow early Codex redemption for confirmed quota locks when auto-redeem is enabled")
    for opt in ("poll", "min-poll", "lead"):
        settings.add_argument("--" + opt, type=int)
    settings.add_argument("--accel-ratio", default=None, help="Account fast-poll ratio (0.05..1.0 or percentage, e.g. 0.25)")
    settings.add_argument("--label", default=None, help="Optional human-readable remark tag")
    binding_mode = settings.add_mutually_exclusive_group()
    binding_mode.add_argument("--targets", help="JSON group-to-model map; an empty value follows group prices")
    binding_mode.add_argument("--defaults", action="store_true", help="Follow automatic quota groups and prices")

    job = sub.add_parser("job")
    job.add_argument("name")
    job.add_argument("entry", help="Executable basename under /etc/quota-refresh/jobs")
    job.add_argument("--every", type=int, required=True)
    job.add_argument("--runner", default=default_runner)
    job.add_argument("--enabled", choices=("on", "off"), default="on")

    daemon = sub.add_parser("worker")
    daemon.add_argument("--concurrency", type=int, default=2)
    daemon.add_argument("--console-port", type=int, default=int(os.environ.get("QR_CONSOLE_PORT", "0")))
    daemon.add_argument("--console-bind", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1")
    daemon.add_argument("--child", action="store_true", help=argparse.SUPPRESS)

    ui = sub.add_parser("console")
    ui.add_argument("--port", type=int, default=int(os.environ.get("QR_CONSOLE_PORT", "8765") or "8765"))
    ui.add_argument("--bind", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1")
    ui.add_argument("--child", action="store_true", help=argparse.SUPPRESS)

    tls_cmd = sub.add_parser("gen-tls", help="Generate a self-signed ECDSA P-256 certificate with IP/DNS SANs")
    tls_cmd.add_argument("--ip", action="append", default=[], help="Public IPv4/IPv6 address to include (repeatable)")
    tls_cmd.add_argument("--dns", action="append", default=[], help="Domain name to include (repeatable)")
    tls_cmd.add_argument("--cert", default="", help="Output certificate path (default <STATE>/tls/console.crt)")
    tls_cmd.add_argument("--key", default="", help="Output private key path (default <STATE>/tls/console.key)")
    tls_cmd.add_argument("--days", type=int, default=3650)

    acc_cmd = sub.add_parser("access", help="Show SSH / public listener configuration and problems")
    acc_cmd.add_argument("--firewall-hint", action="store_true", help="Print ufw / firewalld / iptables / nftables commands for QR_PUBLIC_PORT")

    admin_cmd = sub.add_parser("admin", help="Manage accounts for the public (full) login")
    admin_sub = admin_cmd.add_subparsers(dest="admin_action", required=True)
    admin_sub.add_parser("list")
    adm_create = admin_sub.add_parser("create")
    adm_create.add_argument("username")
    adm_create.add_argument("--role", choices=("admin", "operator", "viewer"), default="admin")
    adm_create.add_argument(
        "--totp",
        action="store_true",
        help="Enable offline RFC 6238 TOTP 2FA (required by default for public login unless QR_PUBLIC_REQUIRE_TOTP=0)",
    )
    adm_create.add_argument("--password-stdin", action="store_true")
    adm_boot = admin_sub.add_parser(
        "bootstrap-token",
        help="Issue a short-lived one-time token for initial public /auth/bootstrap setup",
    )
    adm_boot.add_argument("--ttl", type=int, default=600, help="Token validity in seconds (60..1800, default 600)")
    adm_pw = admin_sub.add_parser("passwd")
    adm_pw.add_argument("username")
    adm_pw.add_argument("--password-stdin", action="store_true")
    adm_totp = admin_sub.add_parser("totp")
    adm_totp.add_argument("username")
    adm_totp.add_argument("--off", action="store_true", help="Disable TOTP for the user")
    for act in ("enable", "disable", "delete"):
        admin_sub.add_parser(act).add_argument("username")
    adm_role = admin_sub.add_parser("role")
    adm_role.add_argument("username")
    adm_role.add_argument("role", choices=("admin", "operator", "viewer"))
    adm_rev = admin_sub.add_parser("revoke-sessions")
    adm_rev.add_argument("--username", default="")
    adm_rev.add_argument("--ssh", action="store_true", help="Also invalidate every SSH-tunnel console cookie")

    args = parser.parse_args()

    # Ultra-low-memory fast path: run libpq/socket sentinel before importing psycopg or heavy modules.
    if args.cmd == "worker" and not args.child:
        from .sentinel import serve_sentinel
        if serve_sentinel(args.concurrency, default_runner, console_port=args.console_port, console_bind=args.console_bind):
            return 0
    if args.cmd == "console" and not args.child and "QR_HTTP_FD" not in os.environ:
        from .sentinel import serve_console_sentinel
        if serve_console_sentinel(args.port, args.bind):
            return 0

    if args.cmd == "clear-client-hint":
        from .auth import clear_ssh_client_hint
        output({"cleared": clear_ssh_client_hint()})
        return 0
    if args.cmd == "console-key" and not args.rotate:
        from .auth import console_key
        print(console_key())
        return 0
    if args.cmd == "console-id":
        from .auth import console_instance_id
        print(console_instance_id())
        return 0
    if args.cmd == "console-url":
        from .auth import issue_ssh_login_url, record_ssh_client_hint
        if args.client_script or args.installed_script:
            record_ssh_client_hint(client_script=args.client_script, installed_script=args.installed_script)
        print(issue_ssh_login_url(origin=args.origin, ttl=args.ttl, next_path=args.next))
        return 0
    if args.cmd == "gen-tls":
        from .auth import generate_self_signed_tls
        from .profiles import STATE
        cert_out = args.cert or str(STATE / "tls" / "console.crt")
        key_out = args.key or str(STATE / "tls" / "console.key")
        output(generate_self_signed_tls(cert_out, key_out, ips=args.ip, days=args.days, dns_names=args.dns))
        return 0
    if args.cmd == "access":
        from .auth import certificate_info, firewall_hint, public_listener_config
        cfg = public_listener_config()
        if args.firewall_hint:
            print(firewall_hint(cfg)["text"])
            return 0
        report = {
            "ssh_listener": {"bind": "127.0.0.1", "port": int(os.environ.get("QR_CONSOLE_PORT", "8765") or 8765),
                             "auth_mode": os.environ.get("QR_AUTH_MODE", "ssh")},
            "public_listener": {
                "enabled": cfg.enabled and not cfg.blocking(), "bind": cfg.bind, "port": cfg.port,
                "transport": cfg.transport, "origins": cfg.origins, "allow_bare_ip": cfg.allow_bare_ip,
                "require_totp": cfg.require_totp,
                "captcha": "turnstile" if cfg.turnstile_site_key and cfg.turnstile_secret_key else "off",
                "problems": cfg.problems(),
            },
        }
        if cfg.tls:
            report["public_listener"]["certificate"] = certificate_info(cfg.tls_cert)
        output(report)
        return 0
    if args.cmd == "restore":
        if not args.backup_in and (args.dry_run or args.force or args.passphrase_file):
            raise ValueError("归档恢复参数必须配合 --in 使用")
        if args.backup_in and args.enable:
            raise ValueError("--enable 仅用于回收站恢复")
    if args.cmd in ("backup", "restore") and args.passphrase_file:
        from pathlib import Path
        import stat
        key_path = Path(args.passphrase_file)
        mode = key_path.lstat().st_mode
        if not stat.S_ISREG(mode) or (os.name == "posix" and mode & 0o077):
            raise ValueError("请指定仅当前用户可读的口令文件（0600）")
        phrase = key_path.read_text(encoding="utf-8").rstrip("\r\n")
        if not phrase or (args.cmd == "backup" and not args.encrypt):
            raise ValueError("请提供非空口令，备份时同时指定 --encrypt")
        os.environ["QR_BACKUP_PASSPHRASE"] = phrase
    if args.cmd == "backup":
        from .backup import create_backup
        output(create_backup(args.out, encrypt=args.encrypt))
        return 0
    if args.cmd == "restore" and args.backup_in:
        if args.name:
            raise ValueError("Do not combine an account name with --in; use either 'restore <account>' or 'restore --in <archive>'")
        from .backup import restore_backup
        output(restore_backup(args.backup_in, dry_run=args.dry_run, force=args.force))
        return 0
    if args.cmd == "worker":
        from . import worker
        worker.serve(
            args.concurrency,
            default_runner,
            console_port=args.console_port,
            console_bind=args.console_bind,
            child_mode=args.child,
        )
        return 0
    if args.cmd == "console":
        from . import console
        console.serve(args.port, args.bind, child_mode=args.child)
        return 0
    if args.cmd == "wait-ready":
        from .doctor import wait_ready
        wait_ready(since=args.since)
        return 0
    if args.cmd == "doctor":
        from .doctor import format_checklist, inspect_installation
        report = inspect_installation(check_network=args.check_network)
        if args.notify and report.get("status") == "fail":
            try:
                from .alerts import notify_doctor_fail
                from .db import connect as _connect_alert
                with _connect_alert() as _adb:
                    notify_doctor_fail(_adb, report)
            except Exception as err:
                logging.warning("Doctor failure notification skipped: %s", type(err).__name__)
        if args.as_json:
            output(report)
        else:
            print(format_checklist(report))
        return 1 if report.get("status") == "fail" else 0
    if args.cmd == "batch-login":
        import urllib.parse
        import urllib.request
        from .doctor import checked_console
        origin, opener, key = checked_console()
        host_hdr = urllib.parse.urlsplit(origin).netloc or "127.0.0.1:8765"
        body = urllib.parse.urlencode({"provider": args.provider, "count": args.count, "runner": args.runner, "format": "json"}).encode()
        req = urllib.request.Request(
            origin + "/batch-login",
            data=body,
            headers={
                "Host": host_hdr,
                "Origin": f"http://{host_hdr}",
                "Accept": "application/json",
                "X-Console-Key": key,
            },
            method="POST",
        )
        with opener.open(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        output(data["items"])
        return 0

    from . import worker
    from .bindings import effective_targets
    from .db import (
        add_account,
        connect,
        empty_trash,
        init,
        notify_wakeup,
        now,
        policy,
        queue_manual_check,
        rebind_account,
        remove_account,
        resolve_account,
        restore_account,
        seed_defaults,
        set_probe_policy,
        stop_account_tasks,
        trash_account,
    )
    from .errors import describe_error, redact_secrets
    from .engine import redeem_now, wake_now
    from .login import exclusive, import_auth, login
    from .profiles import RUNNER, Profile, format_account_display
    from .providers import Antigravity, Codex

    with connect() as db:
        from .auth import pending_key_paths, recover_console_key_rotation, require_console_key_verified
        from .profiles import STATE
        if args.cmd in ("admin", "console-key"):
            require_console_key_verified(db, blocking=False, context=args.cmd)
        elif pending_key_paths(STATE):
            recover_console_key_rotation(db, blocking=False)
        if args.cmd == "init":
            init(db)
        elif args.cmd == "console-key":
            from .auth import FullAuthBackend, rotate_console_key
            FullAuthBackend.ensure_schema(db)
            output(rotate_console_key(db, actor="cli"))
        elif args.cmd == "seed":
            seed_defaults(db)
        elif args.cmd == "prune":
            from .auth import FullAuthBackend
            from .settings import load_settings
            ts = now()
            cutoff = ts - 90 * 86400
            probe_days = int(load_settings(db).get("probe_retention_days", 90) or 90)
            probe_cutoff = ts - max(1, probe_days) * 86400
            FullAuthBackend.ensure_schema(db)
            with db.transaction():
                db.execute("""DELETE FROM snapshots s WHERE at<%s AND NOT EXISTS
                           (SELECT 1 FROM accounts a WHERE a.last_snapshot=s.id)""", (cutoff,))
                db.execute("DELETE FROM window_resets WHERE reset_at<%s", (cutoff,))
                db.execute("DELETE FROM job_runs WHERE COALESCE(finished_at, started_at)<%s", (cutoff,))
                db.execute("DELETE FROM global_reset_events WHERE detected_at<%s", (cutoff,))
                db.execute("DELETE FROM probe_results WHERE at<%s", (probe_cutoff,))
                from .console_probes import ProbeRunner
                ProbeRunner.reap_stale_jobs(db, at=ts, strict=True)
                db.execute("DELETE FROM probe_jobs WHERE COALESCE(finished_at, created_at)<%s AND status NOT IN ('queued','running')", (probe_cutoff,))
                # Prune completed/closed/expired wake actions older than 90d and expired/settled redeem actions older than 180d.
                db.execute("""DELETE FROM actions WHERE kind='wake' AND state IN ('done','closed','expired')
                              AND COALESCE(attempted_at, created_at)<%s""", (cutoff,))
                db.execute("""DELETE FROM actions WHERE kind='redeem' AND state IN ('done','closed','expired')
                              AND (expires IS NULL OR expires<%s) AND COALESCE(attempted_at, created_at)<%s""",
                           (cutoff, ts - 180 * 86400))
                db.execute("DELETE FROM admin_sessions WHERE idle_expires_at<%s OR abs_expires_at<%s", (ts, ts))
                db.execute("DELETE FROM auth_audit_log WHERE at<%s", (cutoff,))
                from .alerts import ensure_schema as ensure_alerts_schema
                ensure_alerts_schema(db)
                db.execute("DELETE FROM alert_deliveries WHERE last_sent_at<%s", (cutoff,))
        elif args.cmd == "admin":
            import getpass
            from .auth import (
                FullAuthBackend,
                MAX_BOOTSTRAP_TOKEN_TTL,
                MIN_BOOTSTRAP_TOKEN_TTL,
                configure_admin_totp,
                create_admin_user,
                delete_admin_user,
                issue_bootstrap_token,
                list_admin_users,
                public_require_totp,
                record_auth_audit,
                revoke_other_sessions,
                revoke_ssh_sessions,
                set_admin_password,
                set_admin_status,
            )
            FullAuthBackend.ensure_schema(db)
            act = args.admin_action

            def read_password():
                if args.password_stdin:
                    return sys.stdin.readline().rstrip("\r\n")
                first = getpass.getpass("New password (>=10 chars): ")
                if getpass.getpass("Repeat password: ") != first:
                    raise ValueError("Passwords do not match")
                return first

            if act == "list":
                output(list_admin_users(db))
            elif act == "create":
                created = create_admin_user(db, args.username, read_password(), role=args.role, enable_totp=args.totp, actor="cli")
                if not args.totp and public_require_totp():
                    print(
                        f"Note: public login enforces TOTP by default (QR_PUBLIC_REQUIRE_TOTP=1). "
                        f"Run 'quota-refresh admin totp {created['username']}' or bind TOTP via the SSH Security page before logging in over the public listener.",
                        file=sys.stderr,
                    )
                output(created)
            elif act == "bootstrap-token":
                if db.execute("SELECT 1 AS ok FROM admin_users LIMIT 1").fetchone():
                    raise ValueError("管理员已存在，首次初始化入口已关闭，无需签发初始化令牌")
                eff_ttl = max(MIN_BOOTSTRAP_TOKEN_TTL, min(int(args.ttl), MAX_BOOTSTRAP_TOKEN_TTL))
                token = issue_bootstrap_token(ttl=eff_ttl)
                exp = int(token.split(".")[1])
                record_auth_audit(db, "cli", "bootstrap_token_issued", "local", {"ttl": eff_ttl})
                output({
                    "bootstrap_token": token,
                    "expires_in": eff_ttl,
                    "expires_at": exp,
                    "single_use": True,
                })
            elif act == "passwd":
                set_admin_password(db, args.username, read_password(), actor="cli")
                output({"username": args.username, "password_updated": True})
            elif act == "totp":
                output(configure_admin_totp(db, args.username, enable=not args.off, actor="cli"))
            elif act in ("enable", "disable"):
                set_admin_status(db, args.username, disabled=(act == "disable"), actor="cli")
                output({"username": args.username, "disabled": act == "disable"})
            elif act == "role":
                row = db.execute("SELECT disabled FROM admin_users WHERE username=%s", (args.username,)).fetchone()
                set_admin_status(db, args.username, disabled=bool(row and row["disabled"]), role=args.role, actor="cli")
                output({"username": args.username, "role": args.role})
            elif act == "delete":
                delete_admin_user(db, args.username, actor="cli")
                output({"username": args.username, "deleted": True})
            elif act == "revoke-sessions":
                uid = None
                if args.username:
                    row = db.execute("SELECT id FROM admin_users WHERE username=%s", (args.username,)).fetchone()
                    if not row:
                        raise ValueError("Unknown admin user")
                    uid = row["id"]
                removed = revoke_other_sessions(db, user_id=uid, actor="cli")
                if args.ssh:
                    revoke_ssh_sessions()
                output({"revoked_sessions": removed, "ssh_sessions_revoked": bool(args.ssh)})
        elif args.cmd == "add":
            if args.second is None:
                if args.first not in PROVIDERS_TUPLE:
                    raise ValueError("Specify provider ('codex', 'antigravity' or 'claude'), or '<custom_id> <provider>'")
                acct_id, provider = None, args.first
            else:
                if args.second not in PROVIDERS_TUPLE:
                    raise ValueError("Second argument must be provider ('codex', 'antigravity' or 'claude')")
                acct_id, provider = args.first, args.second
            created_id = add_account(db, acct_id, provider, args.runner, label=args.label)
            row = resolve_account(db, created_id)
            output({
                "id": created_id,
                "display_name": format_account_display(row),
                "provider": provider,
                "runner": args.runner,
                "label": row.get("label") or "",
            })
        elif args.cmd == "probe-policy":
            set_probe_policy(
                db,
                args.provider,
                enabled=on_off(args.enabled) if args.enabled else None,
                probe_seconds=args.every,
                min_probe_seconds=args.min_every,
                accel_ratios=args.ratios,
            )
            output(db.execute("SELECT * FROM probe_policies WHERE provider=%s", (args.provider,)).fetchone())
        elif args.cmd == "remove":
            target = resolve_account(db, args.name, prefer_active=False)
            remove_account(db, target["name"])
        elif args.cmd == "trash":
            target = resolve_account(db, args.name, prefer_active=True)
            output(trash_account(db, target["name"], reason=args.reason))
        elif args.cmd == "restore":
            if not args.name:
                raise ValueError("Specify an account name to restore from Recycle Bin, or pass --in <archive> to restore a backup")
            target = resolve_account(db, args.name, trashed_only=True)
            output(restore_account(db, target["name"], enable=args.enable))
        elif args.cmd == "stop-tasks":
            target = resolve_account(db, args.name)
            closed = stop_account_tasks(db, target["name"], pause=not args.keep_enabled)
            output({"account": target["name"], "closed_actions": closed, "paused": not args.keep_enabled})
        elif args.cmd == "empty-trash":
            output({"removed_accounts": empty_trash(db)})
        elif args.cmd == "rebind":
            target = resolve_account(db, args.name)
            rebind_account(db, target["name"])
        elif args.cmd == "job":
            worker.set_job(db, args.name, args.entry, args.every, args.runner, on_off(args.enabled))
        elif args.cmd == "remove-job":
            worker.remove_job(db, args.name)
        elif args.cmd == "policy":
            target = resolve_account(db, args.name)
            options = {
                k: on_off(getattr(args, k)) if getattr(args, k) else None
                for k in ("enabled", "wake", "redeem", "smart_redeem")
            }
            policy(db, target["name"], **options, poll=args.poll, min_poll=args.min_poll,
                   accel_ratio=args.accel_ratio, lead=args.lead,
                   targets=json.loads(args.targets) if args.targets is not None else None,
                   defaults=args.defaults, label=args.label)
        elif args.cmd == "status":
            all_rows = db.execute("""SELECT a.name,a.provider,a.runner,a.label,a.identity,a.enabled,a.wake,a.redeem,
                                  a.smart_redeem,a.poll_seconds,a.min_poll_seconds,a.accel_ratio,
                                  a.status,a.targets,a.wake_models,a.last_seen,a.due_at,a.error,a.failures,
                                  a.trashed_at,a.trash_reason,
                                  s.data AS full_snap
                                  FROM accounts a
                                  LEFT JOIN snapshots s ON s.id=a.last_snapshot ORDER BY a.provider, a.name""").fetchall()
            accounts, trashed_accounts = [], []
            for account in all_rows:
                full_snap = account.pop("full_snap") or {}
                account["id"] = account["name"]
                account["display_name"] = format_account_display(account, full_snap)
                account.pop("identity", None)
                snap = {"models": full_snap.get("models") or [], "groups": full_snap.get("groups") or {}}
                account["binding_mode"] = "auto" if account["targets"] is None else "custom"
                account["effective_targets"] = effective_targets(
                    account["provider"], account["targets"], snap, wake_models=account.get("wake_models"),
                    now_ts=now(), catalog_hash=str(full_snap.get("catalog_hash") or ""),
                    plan_tag=str(account.get("plan_tag") or full_snap.get("plan") or ""),
                )
                if account.get("error"):
                    account["error"] = redact_secrets(account["error"])
                err_meta = describe_error(account.get("error"), account_status=account.get("status"))
                if err_meta:
                    account["error_info"] = {k: err_meta[k] for k in ("category", "title", "code", "http_status", "retryable")}
                if account.get("trashed_at"):
                    trashed_accounts.append(account)
                else:
                    accounts.append(account)
            output({
                "accounts": accounts,
                "trashed_accounts": trashed_accounts,
                "probe_policies": db.execute("SELECT * FROM probe_policies ORDER BY provider").fetchall(),
                "recent_reset_events": db.execute("SELECT * FROM global_reset_events ORDER BY id DESC LIMIT 10").fetchall(),
                "price_catalogs": db.execute("""SELECT runner,release,day,checked_at,errors FROM price_catalogs
                                             ORDER BY runner""").fetchall(),
                "runners": db.execute("SELECT * FROM runners ORDER BY name").fetchall(),
                "jobs": db.execute("SELECT * FROM jobs ORDER BY name").fetchall(),
                "recent_jobs": db.execute("SELECT * FROM job_runs ORDER BY id DESC LIMIT 10").fetchall(),
            })
        else:
            a = resolve_account(db, args.name)
            if args.cmd == "login":
                if a["runner"] != RUNNER:
                    raise ValueError("Sign in on the bound runner: " + a["runner"])
                return login(a["name"], a["provider"], device_auth=not args.browser, db=db)
            if args.cmd == "import-auth":
                if a["runner"] != RUNNER:
                    raise ValueError("Import credentials on the bound runner: " + a["runner"])
                raw = sys.stdin.read(262145)
                if len(raw) > 262144:
                    raise ValueError("Credential input exceeds 256 KiB")
                import_auth(a["name"], a["provider"], raw, select=args.select, db=db)
                print(f"Credentials verified and activated for {a['name']}. The worker will read the account's quotas.")
                return 0
            if args.cmd == "wake-now":
                output(wake_now(db, a["name"], args.group))
                return 0
            if args.cmd == "redeem-now":
                output(redeem_now(db, a["name"], args.card))
                return 0
            if args.cmd == "models":
                if a["runner"] != RUNNER:
                    raise ValueError("Query models on the bound runner: " + a["runner"])
                profile = Profile(a["name"])
                with exclusive(profile):
                    if a["provider"] == "antigravity":
                        output(Antigravity(profile).models())
                    elif a["provider"] == "codex":
                        with Codex(profile).rpc() as rpc:
                            output(Codex.models(rpc))
                    else:
                        from .claude import WAKE_MODELS
                        output(list(WAKE_MODELS))
                return 0
            if args.cmd == "check-soon":
                queue_manual_check(db, a["name"])
            else:
                snaps = db.execute("SELECT * FROM snapshots WHERE account=%s ORDER BY id DESC LIMIT 15", (a["name"],)).fetchall()
                latest_snap = snaps[0]["data"] if snaps else {}
                output({
                    "account": {**a, "id": a["name"], "display_name": format_account_display(a, latest_snap)},
                    "snapshots": snaps,
                    "actions": db.execute("SELECT * FROM actions WHERE account=%s ORDER BY id DESC LIMIT 25", (a["name"],)).fetchall(),
                })
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        from .errors import redact_secrets
        if type(error).__module__.startswith("psycopg"):
            print(f"Database operation failed ({type(error).__name__})", file=sys.stderr)
        else:
            print(redact_secrets(str(error)) or type(error).__name__, file=sys.stderr)
        sys.exit(1)
