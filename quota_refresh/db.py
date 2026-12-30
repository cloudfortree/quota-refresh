import json
import logging
import math
import os
import re
import shutil
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .bindings import target_groups
from .errors import STOPPED_DUE_AT, describe_error, redact_secrets
from .profiles import (
    RUNNER,
    STATE,
    Profile,
    canonical_account_id,
    format_account_display,
    generate_account_id,
    is_pending_account_id,
    normalize_plan_badge,
    slug,
)
from .providers import PROVIDERS
from .quota import (
    RESET_JITTER_SECONDS,
    analyze_snapshot_transition,
    codex_group_key,
    is_floating_unstarted,
    snapshot_observed_at,
)


DEFAULT_POLL_SECONDS = 600
DEFAULT_MIN_POLL_SECONDS = 60
DEFAULT_ACCOUNT_ACCEL_RATIO = 0.25
DEFAULT_PROBE_SECONDS = 600
DEFAULT_MIN_PROBE_SECONDS = 60
DEFAULT_ACCEL_RATIOS = (0.25, 0.5)


def parse_single_ratio(raw):
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise ValueError("Acceleration ratio cannot be empty")
        is_pct = s.endswith("%")
        if is_pct:
            s = s[:-1].strip()
        val = float(s) / (100.0 if is_pct else 1.0)
    else:
        raise ValueError("Invalid acceleration ratio")
    if not math.isfinite(val) or not (0.05 <= val <= 1.0):
        raise ValueError("Acceleration ratio must be between 0.05 (5%) and 1.0 (100%)")
    return round(val, 4)


def parse_accel_ratios(raw):
    if isinstance(raw, str):
        tokens = [t for t in re.split(r"[\s,;>]+", raw.strip()) if t]
    elif isinstance(raw, (list, tuple)):
        tokens = list(raw)
    else:
        raise ValueError("Acceleration ratios must be a comma-separated list (e.g. 0.25, 0.5)")
    if not tokens:
        raise ValueError("Specify at least one acceleration ratio (e.g. 0.25, 0.5)")
    parsed = [parse_single_ratio(tok) for tok in tokens]
    if len(parsed) > 1:
        parsed = [r for r in parsed if r < 1.0] or [1.0]
    if len(parsed) > 4:
        raise ValueError("Specify at most 4 acceleration ratio tiers before returning to 1.0x")
    for prev_r, next_r in zip(parsed, parsed[1:]):
        if next_r <= prev_r:
            raise ValueError("Acceleration ratios must be strictly increasing (e.g. 0.25, 0.5)")
    return parsed


def format_accel_ratios(ratios):
    tiers = ratios if isinstance(ratios, (list, tuple)) and ratios else DEFAULT_ACCEL_RATIOS
    return ", ".join(f"{float(r):g}" for r in tiers)


def now():
    return int(time.time())


class _TrackedConnection:
    """Transparent DB connection wrapper tracking nested transaction depth and post-commit hooks."""

    def __init__(self, conn):
        object.__setattr__(self, "_conn", conn)
        object.__setattr__(self, "_tx_stack", [])

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __setattr__(self, name, value):
        if name in ("_conn", "_tx_stack"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._conn, name, value)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self._conn.__exit__(exc_type, exc_val, exc_tb)

    @property
    def in_transaction(self):
        if self._tx_stack:
            return True
        info = getattr(self._conn, "info", None)
        status = getattr(info, "transaction_status", None)
        return status in (2, 3)

    def on_commit(self, fn):
        """Schedule `fn()` to execute strictly after the outermost enclosing transaction commits."""
        if self._tx_stack:
            self._tx_stack[-1].append(fn)
        else:
            fn()

    @contextmanager
    def transaction(self, *args, **kwargs):
        callbacks = []
        self._tx_stack.append(callbacks)
        committed = False
        body_completed = False
        tx_obj = None
        try:
            with self._conn.transaction(*args, **kwargs) as tx:
                tx_obj = tx
                yield tx
                body_completed = True
            committed = body_completed and not bool(getattr(tx_obj, "force_rollback", False))
            if committed and tx_obj is not None:
                tx_status = getattr(tx_obj, "status", None)
                if tx_status is not None:
                    status_cls = getattr(tx_obj, "Status", None)
                    if status_cls is not None and hasattr(status_cls, "COMMITTED"):
                        committed = tx_status == status_cls.COMMITTED
                    else:
                        st_name = str(getattr(tx_status, "name", tx_status)).casefold()
                        if any(tok in st_name for tok in ("roll", "abort", "fail")):
                            committed = False
        finally:
            frame = self._tx_stack.pop()
            if committed and frame:
                if self._tx_stack:
                    self._tx_stack[-1].extend(frame)
                else:
                    for cb in frame:
                        try:
                            cb()
                        except Exception:
                            pass


def on_commit(db, fn):
    """Run `fn()` after the outermost enclosing transaction commits, or immediately outside a transaction."""
    hook = getattr(db, "on_commit", None)
    if callable(hook):
        hook(fn)
        return
    fn()


def connect():
    options = {}
    password_file = os.environ.get("QR_DB_PASSWORD_FILE")
    if password_file:
        options["password"] = Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")
    conn = psycopg.connect(os.environ.get("QR_DSN", "dbname=qrefresh"), connect_timeout=10,
                           autocommit=True, row_factory=dict_row, **options)
    return _TrackedConnection(conn) if conn is not None else conn


def _ensure_cascade_fks(db):
    for table, col in (("snapshots", "account"), ("window_resets", "account"), ("actions", "account")):
        row = one(
            db,
            """SELECT c.conname, c.confupdtype
               FROM pg_constraint c
               JOIN pg_class t ON t.oid = c.conrelid
               JOIN pg_namespace n ON n.oid = t.relnamespace
               WHERE c.contype = 'f' AND n.nspname = current_schema() AND t.relname = %s""",
            (table,),
        )
        if row and row["confupdtype"] != "c":
            cname = row["conname"]
            if cname.isidentifier():
                db.execute(f"ALTER TABLE {table} DROP CONSTRAINT {cname}")
                db.execute(f"ALTER TABLE {table} ADD CONSTRAINT {cname} FOREIGN KEY ({col}) REFERENCES accounts(name) ON UPDATE CASCADE")


def _ensure_probe_seconds_constraint(db):
    rows = db.execute(
        """SELECT c.conname, pg_get_constraintdef(c.oid) AS defn
           FROM pg_constraint c
           JOIN pg_class t ON t.oid = c.conrelid
           JOIN pg_namespace n ON n.oid = t.relnamespace
           WHERE c.contype = 'c' AND n.nspname = current_schema() AND t.relname = 'probe_policies'"""
    ).fetchall()
    has_1_to_18000 = False
    for r in rows:
        cname = r["conname"]
        defn = r["defn"] or ""
        if "probe_seconds" in defn:
            if ">= 1" in defn and "18000" in defn and "60" not in defn:
                has_1_to_18000 = True
            elif cname.isidentifier():
                db.execute(f"ALTER TABLE probe_policies DROP CONSTRAINT {cname}")
    if not has_1_to_18000:
        db.execute("ALTER TABLE probe_policies ADD CONSTRAINT probe_policies_probe_seconds_check CHECK (probe_seconds BETWEEN 1 AND 18000)")


def scoped_probe_groups(provider, snap, targets, wake, redeem):
    groups = snap.get("groups") or {}
    enabled_groups = target_groups(provider, targets, groups) if wake else {}
    card_group = codex_group_key(snap) if provider == "codex" and redeem else None
    return {name: group for name, group in groups.items() if name in enabled_groups or name == card_group}


def snapshot_probe_summary(provider, snap, at, *, targets=None, wake=True, redeem=False, observed_at=None):
    """Extract monitored probe priority plus earliest and furthest non-floating active reset deadlines."""
    if not isinstance(snap, dict):
        return "", None, None, None
    plan_tag = normalize_plan_badge(provider, snap.get("plan"))
    sample_at = snapshot_observed_at(snap, at) if observed_at is None else observed_at
    best_prio = None
    min_reset = None
    probe_reset = None
    for group in scoped_probe_groups(provider, snap, targets, wake, redeem).values():
        b_until = group.get("blocked_until")
        if group.get("blocked") and not group.get("spend_blocked") and b_until and b_until > at + 60:
            best_prio = 0
            min_reset = b_until if min_reset is None else min(min_reset, b_until)
            probe_reset = b_until if probe_reset is None else max(probe_reset, b_until)
        for win in (group.get("windows") or {}).values():
            if win.get("disabled") or is_floating_unstarted(provider, win, sample_at):
                continue
            reset = win.get("reset")
            if not reset or reset <= at + 60:
                continue
            min_reset = reset if min_reset is None else min(min_reset, reset)
            probe_reset = reset if probe_reset is None else max(probe_reset, reset)
            rem = win.get("remaining")
            if rem is not None and (win.get("unit") != "fraction" or rem < 0.999999):
                best_prio = 0
            elif best_prio is None:
                best_prio = 1
    return plan_tag, best_prio, min_reset, probe_reset


def snapshot_summary_fields(provider, snap, at, *, targets=None, wake=True, redeem=False, observed_at=None):
    """Extract the same monitored pools used by the fast-path cross-account reset verifier."""
    plan_tag, best_prio, min_reset, _ = snapshot_probe_summary(
        provider, snap, at, targets=targets, wake=wake, redeem=redeem, observed_at=observed_at,
    )
    return plan_tag, best_prio, min_reset


def init(db):
    with db.transaction():
        db.execute((Path(__file__).with_name("schema.sql")).read_text(encoding="utf-8"))
        db.execute("ALTER TABLE price_catalogs ADD COLUMN IF NOT EXISTS catalog_hashes jsonb NOT NULL DEFAULT '[]'")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT ''")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS plan_tag text NOT NULL DEFAULT ''")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_priority smallint")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS min_reset_at bigint")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_reset_at bigint")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS smart_redeem boolean NOT NULL DEFAULT false")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS min_poll_seconds integer NOT NULL DEFAULT 60")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS accel_ratio double precision NOT NULL DEFAULT 0.25")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS trashed_at bigint")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS trash_reason text NOT NULL DEFAULT ''")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS wake_models jsonb NOT NULL DEFAULT '{}'")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_configs jsonb NOT NULL DEFAULT '{}'")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_state jsonb NOT NULL DEFAULT '{}'")
        db.execute("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS check_only boolean NOT NULL DEFAULT false")
        db.execute("CREATE INDEX IF NOT EXISTS accounts_trashed ON accounts(trashed_at DESC) WHERE trashed_at IS NOT NULL")
        db.execute("ALTER TABLE probe_policies ADD COLUMN IF NOT EXISTS min_probe_seconds integer NOT NULL DEFAULT 60")
        db.execute("ALTER TABLE probe_policies ADD COLUMN IF NOT EXISTS accel_ratios jsonb NOT NULL DEFAULT '[0.25, 0.5]'::jsonb")
        db.execute("""CREATE INDEX IF NOT EXISTS accounts_probe ON accounts(provider, probe_priority, last_seen)
                      WHERE enabled AND probe_priority IS NOT NULL""")
        _ensure_cascade_fks(db)
        _ensure_probe_seconds_constraint(db)
        for provider in PROVIDERS:
            db.execute("INSERT INTO probe_policies(provider) VALUES(%s) ON CONFLICT(provider) DO NOTHING", (provider,))
        db.execute("ALTER TABLE accounts ALTER COLUMN poll_seconds SET DEFAULT 600")
        db.execute("ALTER TABLE accounts ALTER COLUMN min_poll_seconds SET DEFAULT 60")
        db.execute("ALTER TABLE accounts ALTER COLUMN accel_ratio SET DEFAULT 0.25")
        db.execute("ALTER TABLE probe_policies ALTER COLUMN probe_seconds SET DEFAULT 600")
        db.execute("ALTER TABLE probe_policies ALTER COLUMN min_probe_seconds SET DEFAULT 60")
        db.execute("ALTER TABLE probe_policies ALTER COLUMN accel_ratios SET DEFAULT '[0.25, 0.5]'::jsonb")
        # Session binding (listener / MFA strength / auth_version) and alert claim leases. Legacy
        # sessions get auth_version=0 / mfa_verified=false and therefore must log in again once.
        db.execute("ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS auth_version integer NOT NULL DEFAULT 1")
        db.execute("ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS auth_listener text NOT NULL DEFAULT 'unknown'")
        db.execute("ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS mfa_verified boolean NOT NULL DEFAULT FALSE")
        db.execute("ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS auth_version integer NOT NULL DEFAULT 0")
        db.execute("ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS claim_token text NOT NULL DEFAULT ''")
        db.execute("ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS claim_expires_at bigint NOT NULL DEFAULT 0")
        migrate_wake_bindings(db)
        recompute_scoped_probe_fields(db)
        backfill_probe_reset_at(db)
        migrate_cadence_10m_floor_1m(db)
        backfill_wake_models(db)
    prune_historical_snapshot_models(db)
    migrate_legacy_account_ids(db)
    migrate_identity_hash_ids(db)


def migrate_cadence_10m_floor_1m(db):
    first = db.execute(
        "INSERT INTO applied_migrations(name) VALUES ('cadence-10m-floor-1m-ratios-v1') ON CONFLICT DO NOTHING RETURNING name"
    ).fetchone()
    if not first:
        return
    db.execute(
        """UPDATE accounts SET poll_seconds=600, min_poll_seconds=60, accel_ratio=0.25
           WHERE poll_seconds IN (300, 900)"""
    )
    db.execute(
        """UPDATE probe_policies SET probe_seconds=600, min_probe_seconds=60, accel_ratios='[0.25, 0.5]'::jsonb
           WHERE probe_seconds=300"""
    )
    notify_wakeup(db)


def backfill_wake_models(db):
    first = db.execute(
        "INSERT INTO applied_migrations(name) VALUES ('backfill-wake-models-v1') ON CONFLICT DO NOTHING RETURNING name"
    ).fetchone()
    if not first:
        return
    rows = db.execute(
        """SELECT DISTINCT ON (account, target)
               account, target, context, COALESCE(attempted_at, created_at) AS at
           FROM actions
           WHERE kind='wake' AND outcome='sent' AND context ? 'model'
           ORDER BY account, target, id DESC"""
    ).fetchall()
    by_account = {}
    for r in rows or ():
        ctx = r.get("context") or {}
        model = ctx.get("model")
        if not model or not r.get("account") or not r.get("target"):
            continue
        entry = {
            "model": model,
            "effort": ctx.get("effort") or "low",
            "service_tier": ctx.get("service_tier") or "default",
            "at": int(r.get("at") or 0),
            "source": "wake",
        }
        if isinstance(ctx.get("api_price"), dict):
            entry["api_price"] = ctx["api_price"]
        by_account.setdefault(r["account"], {})[r["target"]] = entry
    for acct, mapping in by_account.items():
        db.execute(
            "UPDATE accounts SET wake_models = %s::jsonb || COALESCE(wake_models, '{}'::jsonb) WHERE name=%s",
            (Jsonb(mapping), acct),
        )


def _recompute_all_probe_fields(db):
    ts = now()
    rows = db.execute(
        """SELECT a.name,a.provider,a.targets,a.wake,a.redeem,s.at,s.data-'models' AS snap
           FROM accounts a JOIN snapshots s ON s.id=a.last_snapshot ORDER BY a.name FOR UPDATE OF a"""
    ).fetchall()
    for r in rows:
        obs_at = snapshot_observed_at(r["snap"], r.get("at"))
        plan_tag, prio, min_reset, probe_reset = snapshot_probe_summary(
            r["provider"], r["snap"], ts,
            targets=r["targets"], wake=r["wake"], redeem=r["redeem"], observed_at=obs_at,
        )
        db.execute(
            "UPDATE accounts SET plan_tag=%s, probe_priority=%s, min_reset_at=%s, probe_reset_at=%s WHERE name=%s",
            (plan_tag, prio, min_reset, probe_reset, r["name"]),
        )


def recompute_scoped_probe_fields(db):
    first = db.execute(
        "INSERT INTO applied_migrations(name) VALUES ('account-probe-scoped-targets-v2') ON CONFLICT DO NOTHING RETURNING name"
    ).fetchone()
    if not first:
        return
    _recompute_all_probe_fields(db)


def backfill_probe_reset_at(db):
    first = db.execute(
        "INSERT INTO applied_migrations(name) VALUES ('account-probe-max-reset-v1') ON CONFLICT DO NOTHING RETURNING name"
    ).fetchone()
    if not first:
        return
    _recompute_all_probe_fields(db)


def prune_historical_snapshot_models(db):
    migration = "prune-historical-snapshot-models-v1"
    with lock(db, migration) as acquired:
        if not acquired or one(db, "SELECT 1 FROM applied_migrations WHERE name=%s", (migration,)):
            return
        end = one(db, "SELECT MAX(id) AS id FROM snapshots")["id"]
        cursor = 0
        while end is not None and cursor < end:
            with db.transaction():
                rows = db.execute("""WITH batch AS (
                    SELECT s.id FROM snapshots s WHERE s.id>%s AND s.id<=%s AND s.data ? 'models'
                      AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.last_snapshot=s.id)
                    ORDER BY s.id LIMIT 256)
                    UPDATE snapshots s SET data=s.data-'models' FROM batch WHERE s.id=batch.id RETURNING s.id""",
                                  (cursor, end)).fetchall()
            if not rows:
                break
            cursor = max(row["id"] for row in rows)
        db.execute("INSERT INTO applied_migrations(name) VALUES(%s) ON CONFLICT DO NOTHING", (migration,))


def strip_superseded_models(db, snapshot_id):
    if snapshot_id is not None:
        db.execute("""UPDATE snapshots SET data = data - 'models' WHERE id=%s AND data ? 'models'
                      AND NOT EXISTS (SELECT 1 FROM accounts WHERE last_snapshot=snapshots.id)""", (snapshot_id,))


def migrate_wake_bindings(db):
    first = db.execute("""INSERT INTO applied_migrations(name) VALUES ('group-price-defaults-v1')
                       ON CONFLICT DO NOTHING RETURNING name""").fetchone()
    if first:
        db.execute("ALTER TABLE accounts ALTER COLUMN targets DROP NOT NULL, ALTER COLUMN targets DROP DEFAULT")
        db.execute("""UPDATE accounts SET targets=NULL,due_at=0 WHERE
                   (provider='antigravity' AND targets='{}'::jsonb)
                   OR (provider='codex' AND targets='{"codex":""}'::jsonb)""")


def _new_unique_pending_id(db, provider):
    for _ in range(16):
        candidate = generate_account_id(provider)
        if not one(db, "SELECT 1 AS ok FROM accounts WHERE name=%s", (candidate,)) and not (STATE / "accounts" / candidate).exists():
            return candidate
    raise RuntimeError("Could not allocate a unique pending account key")


def _rename_account_atomic(db, old_name, new_name):
    if old_name == new_name:
        return new_name
    from .login import Busy, exclusive

    old_dir = STATE / "accounts" / old_name
    new_dir = STATE / "accounts" / new_name
    moved = False
    if old_dir.exists():
        prof = Profile(old_name)
        for attempt in range(8):
            try:
                with exclusive(prof):
                    pass
                break
            except Busy:
                if attempt == 7:
                    raise
                time.sleep(1)
        new_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        old_dir.replace(new_dir)
        moved = True
    try:
        with db.transaction():
            db.execute("UPDATE accounts SET name=%s WHERE name=%s", (new_name, old_name))
            db.execute("UPDATE global_reset_events SET trigger_account=%s WHERE trigger_account=%s", (new_name, old_name))
            db.execute("UPDATE global_reset_events SET verifier_account=%s WHERE verifier_account=%s", (new_name, old_name))
            db.execute("DELETE FROM account_redirects WHERE old_name=%s", (new_name,))
            db.execute(
                """INSERT INTO account_redirects(old_name,new_name,created_at) VALUES(%s,%s,%s)
                   ON CONFLICT(old_name) DO UPDATE SET new_name=EXCLUDED.new_name,created_at=EXCLUDED.created_at""",
                (old_name, new_name, now()),
            )
            db.execute("UPDATE account_redirects SET new_name=%s WHERE new_name=%s", (new_name, old_name))
    except Exception:
        if moved and new_dir.exists() and not old_dir.exists():
            new_dir.replace(old_dir)
        raise
    return new_name


def migrate_legacy_account_ids(db):
    """Migrate legacy '<provider>-main' keys."""
    if one(db, "SELECT 1 AS ok FROM applied_migrations WHERE name='cockpit-uuid-keys-v1'"):
        return
    legacy = db.execute(
        """SELECT a.name, a.provider, a.runner, a.identity, s.data->>'email' AS email
           FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot
           WHERE a.name IN ('codex-main', 'antigravity-main') ORDER BY a.name"""
    ).fetchall()
    for row in legacy:
        if row["runner"] != RUNNER:
            continue
        old_name = row["name"]
        target = canonical_account_id(row["provider"], row["identity"], row["email"] or "") or _new_unique_pending_id(db, row["provider"])
        with lock(db, old_name, wait=True):
            if one(db, "SELECT name FROM accounts WHERE name=%s", (old_name,)) and not one(db, "SELECT name FROM accounts WHERE name=%s", (target,)):
                _rename_account_atomic(db, old_name, target)
    if not one(db, "SELECT 1 AS left FROM accounts WHERE name IN ('codex-main', 'antigravity-main') LIMIT 1"):
        db.execute("INSERT INTO applied_migrations(name) VALUES ('cockpit-uuid-keys-v1') ON CONFLICT DO NOTHING")


def migrate_identity_hash_ids(db):
    """Upgrade random hex keys to deterministic SHA-256 identity hashes (or pending_* for unauthenticated slots)."""
    if one(db, "SELECT 1 AS ok FROM applied_migrations WHERE name='canonical-identity-hash-v1'"):
        return
    rows = db.execute(
        """SELECT a.name, a.provider, a.runner, a.status, a.identity, s.data->>'email' AS email
           FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot ORDER BY a.name"""
    ).fetchall()
    all_local_done = True
    for row in rows:
        old_name = row["name"]
        prov = row["provider"]
        det_id = canonical_account_id(prov, row["identity"], row["email"] or "")
        if det_id:
            target = det_id
        elif not is_pending_account_id(old_name, prov) and old_name.startswith(prov + "_") and len(old_name) == len(prov) + 13:
            target = _new_unique_pending_id(db, prov)
        else:
            continue
        if target == old_name:
            continue
        if row["runner"] != RUNNER:
            all_local_done = False
            continue
        with lock(db, old_name, wait=True):
            if one(db, "SELECT name FROM accounts WHERE name=%s", (old_name,)) and not one(db, "SELECT name FROM accounts WHERE name=%s", (target,)):
                _rename_account_atomic(db, old_name, target)
    if all_local_done:
        db.execute("INSERT INTO applied_migrations(name) VALUES ('canonical-identity-hash-v1') ON CONFLICT DO NOTHING")


def reconcile_account_identity_key(db, name, *, explicit_identity=None, explicit_email="", explicit_snapshot=None):
    """Promote a `pending_` account slot to its deterministic identity hash once authenticated (merging duplicates)."""
    if not is_pending_account_id(name):
        return name
    row = one(
        db,
        """SELECT a.name, a.provider, a.runner, a.label, a.identity, a.generation, a.last_snapshot,
                  s.data->>'email' AS email
           FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot WHERE a.name=%s""",
        (name,),
    )
    if not row or row["runner"] != RUNNER:
        return name
    ident = explicit_identity if explicit_identity is not None else row["identity"]
    email = explicit_email or row["email"] or ""
    target = canonical_account_id(row["provider"], ident, email)
    if not target or target == name:
        return name

    # Acquire both account advisory locks in deterministic order so concurrent calls (including login.py)
    # cannot deadlock. All callers must invoke this without holding either account lock.
    from .catalog import attach_prices
    from .login import Busy, exclusive

    first_lock, second_lock = sorted((name, target))
    with lock(db, first_lock, wait=True), lock(db, second_lock, wait=True):
        # Re-read source row inside the dual lock so a concurrent completed merge cannot overwrite `target`.
        row = one(
            db,
            """SELECT a.name, a.provider, a.runner, a.label, a.identity, a.generation, a.last_snapshot,
                      s.data->>'email' AS email
               FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot WHERE a.name=%s""",
            (name,),
        )
        if not row:
            return resolve_redirect(db, name) or name
        if row["runner"] != RUNNER:
            return name
        ident = explicit_identity if explicit_identity is not None else row["identity"]
        email = explicit_email or row["email"] or ""
        if canonical_account_id(row["provider"], ident, email) != target:
            return name
        current_target = one(
            db,
            """SELECT a.name, a.provider, a.runner, a.label, a.identity, a.generation, a.status, a.enabled,
                      a.trashed_at, a.trash_reason, a.targets, a.wake, a.redeem, a.last_snapshot,
                      s.data->>'email' AS email
               FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot
               WHERE a.name=%s""",
            (target,),
        )
        if not current_target:
            return _rename_account_atomic(db, name, target)
        if current_target["provider"] != row["provider"] or current_target["runner"] != RUNNER:
            return name
        # Verify the target row's stored identity still belongs to `target` (never collide with a rebound account).
        target_ident = current_target.get("identity") or {}
        if target_ident:
            target_canon = canonical_account_id(
                current_target["provider"], target_ident, current_target.get("email") or ""
            )
            if target_canon and target_canon != target:
                return name
        elif current_target.get("status") == "awaiting_login":
            return name
        src_dir = STATE / "accounts" / name
        dst_dir = STATE / "accounts" / target
        gen = row["generation"] or Profile(name).generation()
        copied_paths = []
        staging_paths = []
        backup_paths = []
        dst_prof = None
        src_prof = None
        sess_spec = next(((p, sub, gen.removeprefix(p)) for p, sub in _SESSION_DIRS if gen.startswith(p)), None)
        if sess_spec and not src_dir.exists():
            prefix, sub, sess = sess_spec
            d_check = dst_dir / sub / sess
            login_id_file = dst_dir / ".login-id"
            try:
                disk_gen = (
                    login_id_file.read_text(encoding="utf-8").strip()
                    if (login_id_file.is_file() and not login_id_file.is_symlink())
                    else ""
                )
            except (OSError, UnicodeDecodeError):
                disk_gen = ""
            if not (current_target.get("generation") == gen and disk_gen == gen and _session_dir_complete(prefix, d_check)):
                raise FileNotFoundError(f"Source session directory missing for {name} ({gen})")
        with ExitStack() as stack:
            if src_dir.exists() and gen:
                dst_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                src_prof = Profile(name)
                dst_prof = Profile(target)
                for attempt in range(8):
                    with ExitStack() as attempt_stack:
                        try:
                            attempt_stack.enter_context(exclusive(src_prof))
                            attempt_stack.enter_context(exclusive(dst_prof))
                            stack.push(attempt_stack.pop_all())
                            break
                        except Busy:
                            if attempt == 7:
                                raise
                    time.sleep(0.5)
                # Copy into a unique same-FS staging directory registered BEFORE copytree starts,
                # verify expected credential files, then atomically rename into place. Never delete
                # src_dir or prune old dst_dir sessions until AFTER the DB transaction commits.
                if sess_spec:
                    prefix, sub, sess = sess_spec
                    s_path = src_dir / sub / sess
                    d_path = dst_dir / sub / sess
                    if current_target.get("generation") == gen and _session_dir_complete(prefix, d_path):
                        need_copy = False
                    else:
                        if not _session_dir_complete(prefix, s_path):
                            raise FileNotFoundError(f"Incomplete or missing source session directory: {s_path}")
                        need_copy = (
                            not _session_dir_complete(prefix, d_path)
                            or not _session_creds_match(prefix, s_path, d_path)
                        )
                    if need_copy:
                        d_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        stage_parent = Path(tempfile.mkdtemp(prefix=f".merge-{sess[:12]}-", dir=str(d_path.parent)))
                        staging_paths.append(stage_parent)
                        stage_dir = stage_parent / sess
                        try:
                            shutil.copytree(str(s_path), str(stage_dir), symlinks=False)
                            if not _session_dir_complete(prefix, stage_dir):
                                raise OSError(f"Staged session directory failed completeness check: {stage_dir}")
                            if d_path.exists() or d_path.is_symlink():
                                if current_target.get("generation") == gen:
                                    raise OSError(f"Refusing to replace active incomplete session directory: {d_path}")
                                backup_dir = stage_parent / f"{sess}.stale"
                                os.replace(d_path, backup_dir)
                                backup_paths.append((backup_dir, d_path))
                            os.replace(stage_dir, d_path)
                            copied_paths.append(d_path)
                        except BaseException:
                            for bk, orig in reversed(backup_paths):
                                if bk.exists() and not orig.exists():
                                    try:
                                        os.replace(bk, orig)
                                    except OSError:
                                        pass
                            for sp in staging_paths:
                                shutil.rmtree(sp, ignore_errors=True)
                            raise
            try:
                with ExitStack() as activation, db.transaction():
                    merged_label = row["label"] if (row["label"] and not current_target["label"]) else current_target["label"]
                    keep_enabled = bool(current_target.get("enabled", True))
                    keep_trashed_at = current_target.get("trashed_at")
                    keep_trash_reason = current_target.get("trash_reason") or ""
                    is_paused = (not keep_enabled) or (keep_trashed_at is not None)
                    next_due = STOPPED_DUE_AT if is_paused else 0
                    next_status = current_target.get("status") if keep_trashed_at is not None else "ready"
                    if isinstance(explicit_snapshot, dict):
                        snap_copy = dict(explicit_snapshot)
                        book = one(db, "SELECT * FROM price_catalogs WHERE runner=%s", (RUNNER,))
                        if book is not None:
                            attach_prices(row["provider"], snap_copy, book)
                        at = now()
                        if not snap_copy.get("window_obs"):
                            _, init_obs, _ = analyze_snapshot_transition(
                                {}, snap_copy, at, at, provider=row["provider"],
                            )
                            if init_obs:
                                snap_copy["window_obs"] = init_obs
                        old_sid = current_target.get("last_snapshot")
                        inserted = one(
                            db,
                            """INSERT INTO snapshots(account,generation,at,reason,data)
                               VALUES(%s,%s,%s,'login',%s) RETURNING id""",
                            (target, gen or None, at, Jsonb(snap_copy)),
                        )
                        sid = inserted["id"] if inserted else old_sid
                        plan_tag, prio, min_reset, probe_reset = snapshot_probe_summary(
                            row["provider"], snap_copy, at,
                            targets=current_target.get("targets"), wake=current_target.get("wake", True),
                            redeem=current_target.get("redeem", False),
                            observed_at=snapshot_observed_at(snap_copy, at),
                        )
                        if is_paused:
                            prio = None
                        db.execute(
                            """UPDATE accounts SET label=%s, generation=COALESCE(%s, generation),
                               identity=COALESCE(NULLIF(%s::jsonb, '{}'::jsonb), identity),
                               plan_tag=%s, probe_priority=%s, min_reset_at=%s, probe_reset_at=%s,
                               last_snapshot=COALESCE(%s, last_snapshot), last_seen=%s,
                               enabled=%s, trashed_at=%s, trash_reason=%s, due_at=%s, check_only=FALSE,
                               status=%s, error=CASE WHEN %s::bigint IS NULL THEN NULL ELSE error END,
                               failures=CASE WHEN %s::bigint IS NULL THEN 0 ELSE failures END
                               WHERE name=%s""",
                            (merged_label, gen or None, Jsonb(ident or {}), plan_tag, prio, min_reset, probe_reset, sid, at,
                             keep_enabled, keep_trashed_at, keep_trash_reason, next_due,
                             next_status, keep_trashed_at, keep_trashed_at, target),
                        )
                        if old_sid is not None and old_sid != sid:
                            strip_superseded_models(db, old_sid)
                    else:
                        db.execute(
                            """UPDATE accounts SET label=%s, generation=COALESCE(%s, generation),
                               identity=COALESCE(NULLIF(%s::jsonb, '{}'::jsonb), identity),
                               enabled=%s, trashed_at=%s, trash_reason=%s, due_at=%s, check_only=FALSE,
                               status=%s, error=CASE WHEN %s::bigint IS NULL THEN NULL ELSE error END,
                               failures=CASE WHEN %s::bigint IS NULL THEN 0 ELSE failures END
                               WHERE name=%s""",
                            (merged_label, gen or None, Jsonb(ident or {}),
                             keep_enabled, keep_trashed_at, keep_trash_reason, next_due,
                             next_status, keep_trashed_at, keep_trashed_at, target),
                        )
                    if gen:
                        transition_account_generation(
                            db, target, current_target["provider"],
                            current_target.get("generation"), gen,
                            pinned=target_ident, who=ident or target_ident,
                        )
                    db.execute("UPDATE accounts SET last_snapshot=NULL WHERE name=%s", (name,))
                    db.execute("DELETE FROM probe_results WHERE account=%s", (name,))
                    db.execute("DELETE FROM actions WHERE account=%s", (name,))
                    db.execute("DELETE FROM window_resets WHERE account=%s", (name,))
                    db.execute("DELETE FROM snapshots WHERE account=%s", (name,))
                    db.execute("DELETE FROM accounts WHERE name=%s", (name,))
                    db.execute("DELETE FROM account_redirects WHERE old_name=%s", (target,))
                    db.execute(
                        """INSERT INTO account_redirects(old_name,new_name,created_at) VALUES(%s,%s,%s)
                           ON CONFLICT(old_name) DO UPDATE SET new_name=EXCLUDED.new_name,created_at=EXCLUDED.created_at""",
                        (name, target, now()),
                    )
                    db.execute("UPDATE account_redirects SET new_name=%s WHERE new_name=%s AND old_name<>%s", (target, name, target))
                    notify_wakeup(db)
                    if dst_prof is not None and gen:
                        # Roll back .login-id on commit failure; prune old dst sessions only after commit.
                        activation.enter_context(dst_prof.activating(gen))
            except BaseException:
                for cp in copied_paths:
                    if cp.exists():
                        shutil.rmtree(cp, ignore_errors=True)
                for bk, orig in reversed(backup_paths):
                    if bk.exists() and not orig.exists():
                        try:
                            os.replace(bk, orig)
                        except OSError:
                            pass
                raise
            finally:
                for sp in staging_paths:
                    shutil.rmtree(sp, ignore_errors=True)
            # Clear source credentials while still holding the exclusive profile lock (keep .lock until stack exits).
            if src_dir.exists() and dst_prof is not None and gen:
                for child in list(src_dir.iterdir()):
                    if child.name == ".lock":
                        continue
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        try:
                            child.unlink(missing_ok=True)
                        except OSError:
                            pass
        if src_dir.exists() and dst_prof is not None and gen:
            shutil.rmtree(src_dir, ignore_errors=True)
    return target


_SESSION_DIRS = (("codex:", "codex-sessions"), ("google:", "google-sessions"), ("claude:", "claude-sessions"))


def _nonempty_str(val):
    return isinstance(val, str) and bool(val.strip())


def _read_json_bytes(path, *, max_bytes=2 * 1024 * 1024):
    try:
        if path.is_symlink() or not path.is_file():
            return None, None
        if not (0 < path.stat().st_size <= max_bytes):
            return None, None
        raw = path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None, None
    return (data, raw) if isinstance(data, dict) else (None, None)


def _session_cred_files(prefix, path):
    if prefix == "codex:":
        return (path / ".codex" / "auth.json",)
    if prefix == "claude:":
        return (path / ".claude" / ".credentials.json",)
    if prefix == "google:":
        return (
            path / ".gemini" / "antigravity-cli" / "antigravity-oauth-token",
            path / ".gemini" / "jetski-standalone-oauth-token",
        )
    return ()


def _session_dir_complete(prefix, path):
    """Return True only when an isolated session directory contains valid JSON with required refresh token fields."""
    if not path.is_dir() or path.is_symlink():
        return False
    if prefix == "codex:":
        doc, _ = _read_json_bytes(path / ".codex" / "auth.json")
        if not doc:
            return False
        toks = doc.get("tokens")
        if isinstance(toks, dict):
            return any(_nonempty_str(toks.get(k)) for k in ("refresh_token", "refreshToken"))
        return any(_nonempty_str(doc.get(k)) for k in ("refresh_token", "refreshToken"))
    if prefix == "claude:":
        doc, _ = _read_json_bytes(path / ".claude" / ".credentials.json")
        if not doc:
            return False
        co = doc.get("claudeAiOauth")
        return isinstance(co, dict) and _nonempty_str(co.get("refreshToken"))
    if prefix == "google:":
        for cred in _session_cred_files(prefix, path):
            doc, _ = _read_json_bytes(cred)
            tok = doc.get("token") if doc else None
            if isinstance(tok, dict) and any(_nonempty_str(tok.get(k)) for k in ("refresh_token", "refreshToken")):
                return True
        return False
    return False


def _session_creds_match(prefix, src_path, dst_path):
    """Return True when every expected valid credential file present in src_path matches dst_path bytes."""
    matched_any = False
    for s_file, d_file in zip(_session_cred_files(prefix, src_path), _session_cred_files(prefix, dst_path)):
        if not s_file.exists() and not s_file.is_symlink():
            if d_file.exists() or d_file.is_symlink():
                return False
            continue
        s_doc, s_raw = _read_json_bytes(s_file)
        d_doc, d_raw = _read_json_bytes(d_file)
        if s_doc is None or d_doc is None or s_raw != d_raw:
            return False
        matched_any = True
    return matched_any


def transition_account_generation(conn, account, provider, old_gen, new_gen, *, pinned=None, who=None):
    """Migrate eligible unresolved redeems across a generation change and close stale active actions."""
    if not new_gen or old_gen == new_gen:
        return
    pinned_d = pinned or {}
    who_d = who or {}
    if old_gen and provider in ("codex", "claude"):
        if provider == "claude":
            # Require explicit matching user and organization UUID before carrying over unresolved Claude grant claims.
            same_identity = bool(
                pinned_d.get("user") and pinned_d.get("workspace")
                and who_d.get("user") == pinned_d["user"]
                and who_d.get("workspace") == pinned_d["workspace"]
            )
        else:
            same_identity = bool(
                pinned_d.get("user") and pinned_d.get("workspace") and who_d.get("workspace")
                and (not who_d.get("user") or who_d.get("user") == pinned_d["user"])
            )
        if same_identity:
            conn.execute(
                """UPDATE actions SET generation=%s WHERE account=%s AND generation=%s
                   AND kind='redeem' AND state IN ('pending','dispatching','verify')""",
                (new_gen, account, old_gen),
            )
    conn.execute(
        """UPDATE actions SET state='closed',outcome=COALESCE(outcome,'profile_replaced')
           WHERE account=%s AND generation<>%s AND state IN ('pending','dispatching','observe','verify')""",
        (account, new_gen),
    )


def one(db, sql, args=()):
    return db.execute(sql, args).fetchone()


def notify_wakeup(db):
    db.execute("NOTIFY quota_refresh_wakeup")


STOPPED_STATUSES = ("unavailable", "needs_login", "identity_mismatch")


def next_due_delay(db, runner, at, max_sleep=60.0):
    row = one(
        db,
        """SELECT LEAST(
               (SELECT MIN(due_at) FROM accounts WHERE trashed_at IS NULL AND runner=%s
                  AND (check_only OR (enabled AND status NOT IN ('unavailable','needs_login','identity_mismatch')))),
               (SELECT MIN(due_at) FROM jobs WHERE enabled AND runner=%s)
           ) AS due""",
        (runner, runner),
    )
    if row is None or row["due"] is None:
        return float(max_sleep)
    return max(0.0, min(float(max_sleep), float(row["due"] - at)))


def window_reset_claimed(db, account, generation, pool, window_id, reset_at, *, jitter=RESET_JITTER_SECONDS):
    j = max(0, int(jitter or 0))
    row = one(
        db,
        """SELECT 1 AS ok FROM window_resets
           WHERE account=%s AND generation=%s AND pool=%s AND window_id=%s
             AND reset_at BETWEEN %s AND %s LIMIT 1""",
        (account, generation, pool, window_id, int(reset_at) - j, int(reset_at) + j),
    )
    return row is not None


def claim_window_reset(db, account, generation, pool, window_id, reset_at, *, jitter=RESET_JITTER_SECONDS):
    if jitter and int(jitter) > 0 and window_reset_claimed(
        db, account, generation, pool, window_id, reset_at, jitter=jitter,
    ):
        return False
    row = one(db, """INSERT INTO window_resets(account,generation,pool,window_id,reset_at)
              VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING reset_at""",
              (account, generation, pool, window_id, reset_at))
    return row is not None


def normalize_claimed_resets(raw):
    """Normalize context['claimed_resets'] supporting both legacy int scalars and deduplicated ascending int lists."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k:
            continue
        vals = v if isinstance(v, (list, tuple)) else (v,)
        cleaned = sorted({
            item for item in vals
            if isinstance(item, int) and not isinstance(item, bool) and item > 0
        })
        if cleaned:
            out[k] = cleaned
    return out


def merge_claimed_resets(existing, additions, *, allowed_keys=None):
    """Merge new window reset claims into existing per-window claim lists in deduplicated ascending order."""
    merged = normalize_claimed_resets(existing)
    for ck, vals in normalize_claimed_resets(additions).items():
        if allowed_keys is not None and ck not in allowed_keys:
            continue
        merged[ck] = sorted(set(merged.get(ck) or ()) | set(vals))
    return merged


def release_unattempted_window_resets(db, action_rows, *, only_signals=None):
    """Release window_resets claims owned solely by unattempted (attempts=0) closed/narrowed wake actions."""
    released = 0
    for act in action_rows or ():
        if not isinstance(act, dict):
            continue
        if act.get("kind", "wake") != "wake" or (act.get("attempts") or 0) > 0:
            continue
        ctx = act.get("context") if isinstance(act.get("context"), dict) else {}
        claimed = normalize_claimed_resets(ctx.get("claimed_resets"))
        if not claimed:
            continue
        acct = act.get("account")
        gen = act.get("generation")
        pool = act.get("target")
        act_id = int(act.get("id") or 0)
        if not (acct and gen and pool):
            continue
        for wkey, raw_list in claimed.items():
            if only_signals is not None and wkey not in only_signals:
                continue
            for raw_rst in raw_list:
                lo = raw_rst - RESET_JITTER_SECONDS
                hi = raw_rst + RESET_JITTER_SECONDS
                other = one(
                    db,
                    """SELECT 1 AS ok FROM actions
                       WHERE account=%s AND generation=%s AND kind='wake' AND target=%s AND id<>%s
                         AND (
                             state IN ('pending','dispatching','observe')
                             OR (state = 'done' AND COALESCE(outcome,'') NOT IN ('failed','invalid_model'))
                             OR (state = 'closed' AND (
                                 outcome IN ('sent','uncertain','unstarted_limit')
                                 OR (COALESCE(attempts, 0) > 0
                                     AND COALESCE(outcome,'') NOT IN (
                                         'failed','invalid_model','retry_closed','mode_filtered','target_removed','disabled'
                                     ))
                             ))
                         )
                         AND (
                             (context->'claimed_resets' ? %s AND EXISTS (
                                 SELECT 1
                                 FROM jsonb_array_elements_text(
                                     CASE jsonb_typeof(context->'claimed_resets'->%s)
                                         WHEN 'array' THEN context->'claimed_resets'->%s
                                         WHEN 'number' THEN jsonb_build_array(context->'claimed_resets'->%s)
                                         ELSE '[]'::jsonb
                                     END
                                 ) AS elem(val)
                                 WHERE (CASE WHEN elem.val ~ '^[0-9]+$' THEN elem.val::bigint END) BETWEEN %s AND %s
                             ))
                             OR (
                                 COALESCE(context->'claimed_resets', '{}'::jsonb) = '{}'::jsonb
                                 AND context->'covered_windows' ? %s
                                 AND (CASE WHEN jsonb_typeof(context->'covered_windows'->%s->'floating') = 'boolean'
                                           THEN (context->'covered_windows'->%s->>'floating')::boolean
                                           ELSE FALSE END) = FALSE
                                 AND (CASE WHEN (context->'covered_windows'->%s->>'before_reset') ~ '^[0-9]+$'
                                           THEN (context->'covered_windows'->%s->>'before_reset')::bigint END)
                                     BETWEEN %s AND %s
                                 AND (CASE WHEN (context->'covered_windows'->%s->>'before_reset') ~ '^[0-9]+$'
                                           THEN (context->'covered_windows'->%s->>'before_reset')::bigint END)
                                     <= GREATEST(created_at, COALESCE(attempted_at, created_at)) + %s
                             )
                         )
                       LIMIT 1""",
                    (
                        acct, gen, pool, act_id,
                        wkey, wkey, wkey, wkey, lo, hi,
                        wkey, wkey, wkey, wkey, wkey, lo, hi, wkey, wkey, RESET_JITTER_SECONDS,
                    ),
                )
                if other is not None:
                    continue
                db.execute(
                    """DELETE FROM window_resets
                       WHERE account=%s AND generation=%s AND pool=%s AND window_id=%s AND reset_at=%s""",
                    (acct, gen, pool, wkey, raw_rst),
                )
                released += 1
    return released


@contextmanager
def lock(db, name, wait=False):
    args = (name,)
    if wait:
        db.execute("SELECT pg_advisory_lock(hashtextextended(%s, 41))", args)
        acquired = True
    else:
        acquired = one(db, "SELECT pg_try_advisory_lock(hashtextextended(%s, 41)) AS ok", args)["ok"]
    try:
        yield acquired
    finally:
        if acquired:
            db.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 41))", args)


def _clean_label(label):
    text = str(label or "").strip()
    if len(text) > 80 or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError("Account label must be at most 80 printable characters")
    return text


def add_account(db, name=None, provider="", runner=RUNNER, *, label=""):
    if provider not in PROVIDERS:
        raise ValueError("Unknown provider")
    slug(runner)
    clean_lbl = _clean_label(label)
    acct_id = _new_unique_pending_id(db, provider) if (not name or name == "auto") else slug(name)
    with lock(db, acct_id, wait=True):
        existing = one(db, "SELECT provider,runner FROM accounts WHERE name=%s", (acct_id,))
        if existing and (existing["provider"] != provider or existing["runner"] != runner):
            raise ValueError("Existing account ID belongs to another provider or runner")
        db.execute(
            """INSERT INTO accounts(name,provider,runner,label,targets,redeem) VALUES(%s,%s,%s,%s,NULL,%s)
               ON CONFLICT(name) DO UPDATE SET label=CASE WHEN EXCLUDED.label<>'' THEN EXCLUDED.label ELSE accounts.label END""",
            (acct_id, provider, runner, clean_lbl, provider in ("codex", "claude")),
        )
        notify_wakeup(db)
    return acct_id


def apply_new_account_defaults(db, name, values):
    """Apply console-configured defaults to a slot that has never been activated."""
    allowed = ("poll_seconds", "min_poll_seconds", "accel_ratio", "lead_seconds", "wake", "redeem", "smart_redeem",
               "window_modes")
    cols = [c for c in allowed if c in (values or {})]
    if not cols:
        return False
    params = [Jsonb(values[c]) if c == "window_modes" else values[c] for c in cols]
    db.execute(f"UPDATE accounts SET {', '.join(c + '=%s' for c in cols)} WHERE name=%s AND last_snapshot IS NULL",
               (*params, name))
    return True


def resolve_redirect(db, name):
    row = one(db, "SELECT new_name FROM account_redirects WHERE old_name=%s", (name,))
    return row["new_name"] if row else None


def queue_manual_check(db, name):
    """Mark an active or stopped (non-trashed) account for a single read-only quota check."""
    with lock(db, name, wait=True), db.transaction():
        acct = one(db, "SELECT * FROM accounts WHERE name=%s FOR UPDATE", (name,))
        if acct is None:
            raise ValueError("找不到该账号")
        if acct.get("trashed_at") is not None:
            raise ValueError("回收站中的账号无法执行检查，请先恢复")
        db.execute("UPDATE accounts SET check_only=TRUE, due_at=0 WHERE name=%s", (name,))
        notify_wakeup(db)
        return acct


def resolve_account(db, ref="", *, provider=None, trashed_only=False, prefer_active=True, exact_only=False):
    """Resolve an account by exact ID, redirect, hash prefix, email, custom label, or unambiguous provider."""
    query = str(ref or "").strip()
    if query:
        exact = one(db, "SELECT * FROM accounts WHERE name=%s", (query,))
        if exact and (provider is None or exact["provider"] == provider):
            if trashed_only and not exact.get("trashed_at"):
                raise ValueError("该账号不在回收站中")
            return exact
        redirected = resolve_redirect(db, query)
        if redirected:
            target = one(db, "SELECT * FROM accounts WHERE name=%s", (redirected,))
            if target and (provider is None or target["provider"] == provider):
                if trashed_only and not target.get("trashed_at"):
                    raise ValueError("该账号不在回收站中")
                return target
        if exact_only:
            raise ValueError(f"未找到精确账号 ID '{query}'")

    rows = db.execute(
        """SELECT a.*, s.data AS snap
           FROM accounts a LEFT JOIN snapshots s ON s.id = a.last_snapshot
           ORDER BY a.provider, a.name"""
    ).fetchall()
    if provider is not None:
        rows = [r for r in rows if r["provider"] == provider]
    if trashed_only:
        rows = [r for r in rows if r.get("trashed_at")]
    if not rows:
        scope = "trashed " if trashed_only else ""
        raise ValueError(f"No {scope}{provider + ' ' if provider else ''}accounts found")

    def describe(r):
        return f"{format_account_display(r, r.get('snap'))} [ID: {r['name']}]"

    if not query or (query in PROVIDERS and provider is None):
        scoped = [r for r in rows if r["provider"] == query] if query in PROVIDERS else rows
        if len(scoped) == 1:
            row = dict(scoped[0])
            row.pop("snap", None)
            return row
        if not scoped:
            raise ValueError(f"No accounts found for provider '{query}'")
        listing = "; ".join(describe(r) for r in scoped[:12])
        raise ValueError(f"Multiple accounts exist; specify ID prefix, email, or label: {listing}")

    norm_hex = query.lower().replace("-", "")
    id_matches = []
    text_matches = []
    needle = query.casefold()
    for r in rows:
        aid = r["name"]
        bare = aid
        for pfx in ("codex_pending_", "antigravity_pending_", "claude_pending_", "codex_", "antigravity_", "claude_"):
            if aid.startswith(pfx):
                bare = aid[len(pfx):]
                break
        if len(norm_hex) >= 6 and (aid.startswith(query.lower()) or bare.startswith(norm_hex)):
            id_matches.append(r)
            continue
        snap = r.get("snap") if isinstance(r.get("snap"), dict) else {}
        disp = format_account_display(r, snap)
        email = str(snap.get("email") or "")
        lbl = str(r.get("label") or "")
        if any(needle in field.casefold() for field in (lbl, email, disp) if field):
            text_matches.append(r)

    chosen = id_matches if len(id_matches) == 1 else (id_matches or text_matches)
    if len(chosen) > 1 and not id_matches and prefer_active and not trashed_only:
        active_only = [r for r in chosen if not r.get("trashed_at")]
        if len(active_only) == 1:
            chosen = active_only
    if len(chosen) == 1:
        row = dict(chosen[0])
        row.pop("snap", None)
        return row
    listing = "; ".join(describe(r) for r in (chosen or rows)[:12])
    if not chosen:
        raise ValueError(f"Unknown account '{query}'. Available: {listing}")
    raise ValueError(f"Account reference '{query}' matched {len(chosen)} accounts; narrow by ID prefix or plan: {listing}")


def seed_defaults(db, runner=RUNNER):
    with db.transaction():
        for provider in PROVIDERS:
            db.execute("INSERT INTO probe_policies(provider) VALUES(%s) ON CONFLICT(provider) DO NOTHING", (provider,))
        ts = now()
        first_install = one(db, """INSERT INTO jobs(name,runner,entry,period,due_at)
                            VALUES('prune-history',%s,'prune-history',86400,%s)
                            ON CONFLICT(name) DO NOTHING RETURNING name""", (runner, ts))
        db.execute("""INSERT INTO jobs(name,runner,entry,period,due_at)
                      VALUES('daily-doctor',%s,'daily-doctor',86400,%s)
                      ON CONFLICT(name) DO NOTHING""", (runner, ts + 300))
        if first_install and not one(db, "SELECT 1 AS ok FROM accounts LIMIT 1"):
            for provider in PROVIDERS:
                add_account(db, None, provider, runner)


def set_probe_policy(db, provider, *, enabled=None, probe_seconds=None, min_probe_seconds=None, accel_ratios=None):
    if provider not in PROVIDERS:
        raise ValueError("Unknown provider")
    with lock(db, "probe:" + provider, wait=True), db.transaction():
        row = one(db, "SELECT * FROM probe_policies WHERE provider=%s", (provider,)) or {
            "provider": provider,
            "enabled": True,
            "probe_seconds": DEFAULT_PROBE_SECONDS,
            "min_probe_seconds": DEFAULT_MIN_PROBE_SECONDS,
            "accel_ratios": list(DEFAULT_ACCEL_RATIOS),
        }
        row.setdefault("min_probe_seconds", DEFAULT_MIN_PROBE_SECONDS)
        row["accel_ratios"] = list(row.get("accel_ratios") or DEFAULT_ACCEL_RATIOS)
        if enabled is not None:
            row["enabled"] = bool(enabled)
        if probe_seconds is not None:
            row["probe_seconds"] = int(probe_seconds)
        if min_probe_seconds is not None:
            row["min_probe_seconds"] = int(min_probe_seconds)
        if accel_ratios is not None:
            row["accel_ratios"] = parse_accel_ratios(accel_ratios)
        if not 1 <= row["probe_seconds"] <= 18000:
            raise ValueError("Probe interval must be between 1 and 18000 seconds (1 sec to 5 hours)")
        if not 1 <= row["min_probe_seconds"] <= 18000:
            raise ValueError("Minimum probe interval must be between 1 and 18000 seconds")
        db.execute(
            """INSERT INTO probe_policies(provider,enabled,probe_seconds,min_probe_seconds,accel_ratios)
               VALUES(%s,%s,%s,%s,%s)
               ON CONFLICT(provider) DO UPDATE SET enabled=EXCLUDED.enabled,
                   probe_seconds=EXCLUDED.probe_seconds,
                   min_probe_seconds=EXCLUDED.min_probe_seconds,
                   accel_ratios=EXCLUDED.accel_ratios,
                   state=CASE WHEN EXCLUDED.enabled THEN probe_policies.state ELSE '{}'::jsonb END""",
            (provider, row["enabled"], row["probe_seconds"], row["min_probe_seconds"], Jsonb(row["accel_ratios"])),
        )
        notify_wakeup(db)


def policy(db, name, *, enabled=None, wake=None, redeem=None, smart_redeem=None, poll=None, min_poll=None,
           accel_ratio=None, lead=None, targets=None, defaults=False, label=None, legacy_smart_toggle=False,
           window_modes=None):
    with lock(db, name, wait=True), db.transaction():
        a = one(db, "SELECT * FROM accounts WHERE name=%s", (name,))
        if a is None:
            raise ValueError("Unknown account")
        if a.get("trashed_at") is not None:
            raise ValueError("回收站中的账号无法修改策略，请先从回收站恢复")
        a.setdefault("min_poll_seconds", DEFAULT_MIN_POLL_SECONDS)
        a.setdefault("accel_ratio", DEFAULT_ACCOUNT_ACCEL_RATIO)
        old_lead, old_smart = a["lead_seconds"], a.get("smart_redeem", False)
        if smart_redeem and not old_smart and (redeem is None or legacy_smart_toggle):
            redeem = True
        opts = {"enabled": enabled, "wake": wake, "redeem": redeem, "smart_redeem": smart_redeem,
                "poll_seconds": poll, "min_poll_seconds": min_poll, "lead_seconds": lead, "targets": targets}
        for key, value in opts.items():
            if value is not None:
                a[key] = value
        if accel_ratio is not None:
            a["accel_ratio"] = parse_single_ratio(accel_ratio)
        if label is not None:
            a["label"] = _clean_label(label)
        if not (10 <= a["poll_seconds"] <= 86400 and 10 <= a["min_poll_seconds"] <= 86400
                and 15 <= a["lead_seconds"] <= 2592000):
            raise ValueError("Poll and min_poll must be 10–86400 seconds and lead 15–2592000 seconds")
        if (a["redeem"] or a.get("smart_redeem")) and a["provider"] not in ("codex", "claude"):
            raise ValueError("Only Codex and Claude supply reset credits")
        if defaults:
            a["targets"] = None
        if a["targets"] is not None and (not isinstance(a["targets"], dict) or any(
            not isinstance(k, str) or not k or len(k) > 220 or not isinstance(v, str) or len(v) > 200
            or v.startswith("-") or any(c.isspace() or not c.isprintable() for c in v)
            for k, v in a["targets"].items()
        )):
            raise ValueError("Targets must map each quota group to a model slug")
        db.execute("""UPDATE accounts SET label=%s,enabled=%s,wake=%s,redeem=%s,smart_redeem=%s,poll_seconds=%s,
                   min_poll_seconds=%s,accel_ratio=%s,lead_seconds=%s,targets=%s,due_at=0 WHERE name=%s""",
                   (a["label"], a["enabled"], a["wake"], a["redeem"], bool(a.get("smart_redeem")),
                    a["poll_seconds"], a["min_poll_seconds"], float(a["accel_ratio"]), a["lead_seconds"],
                    Jsonb(a["targets"]) if a["targets"] is not None else None, name))
        if enabled is True and a.get("status") == "unavailable":
            db.execute("UPDATE accounts SET status='retry', failures=0, due_at=0 WHERE name=%s", (name,))
        if not a["enabled"] or (a.get("status") in ("needs_login", "identity_mismatch")) or (a.get("status") == "unavailable" and enabled is not True):
            db.execute("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s", (STOPPED_DUE_AT, name))
        modes_changed = False
        new_modes_val = a.get("window_modes")
        if window_modes is not None:
            from .bindings import clean_modes
            modes = clean_modes(window_modes)
            if modes != (a.get("window_modes") or None):
                modes_changed = True
                new_modes_val = modes
                db.execute("UPDATE accounts SET window_modes=%s WHERE name=%s",
                           (Jsonb(modes) if modes is not None else None, name))
        snap_data = None
        if a.get("last_snapshot"):
            snap_row = one(db, "SELECT at, data FROM snapshots WHERE id=%s", (a["last_snapshot"],))
            if snap_row and isinstance(snap_row.get("data"), dict):
                snap_data = snap_row["data"]
                obs_at = snapshot_observed_at(snap_data, snap_row.get("at"))
                plan_tag, prio, min_reset, probe_reset = snapshot_probe_summary(
                    a["provider"], snap_data, now(),
                    targets=a["targets"], wake=a["wake"], redeem=a["redeem"], observed_at=obs_at,
                )
                db.execute(
                    "UPDATE accounts SET plan_tag=%s, probe_priority=%s, min_reset_at=%s, probe_reset_at=%s WHERE name=%s",
                    (plan_tag, prio, min_reset, probe_reset, name),
                )
        if modes_changed and snap_data is not None:
            from .bindings import wake_signals
            groups_map = snap_data.get("groups") or {}
            pending_wakes = db.execute(
                "SELECT id, account, generation, target, attempts, context FROM actions WHERE account=%s AND kind='wake' AND state='pending'",
                (name,),
            ).fetchall()
            for pw in pending_wakes or ():
                ctx_w = dict(pw.get("context") or {})
                sigs = list(ctx_w.get("signals") or ())
                wins = (groups_map.get(pw["target"]) or {}).get("windows") or {}
                if not sigs or not wins:
                    continue
                g_obs = (snap_data.get("window_obs") or {}).get(pw["target"]) or {}
                fb_wins = {
                    **(g_obs.get("known_windows") if isinstance(g_obs.get("known_windows"), dict) else {}),
                    **(ctx_w.get("known_windows") if isinstance(ctx_w.get("known_windows"), dict) else {}),
                }
                filtered = wake_signals(new_modes_val, pw["target"], wins, sigs, fallback_windows=fb_wins)
                if not filtered:
                    db.execute("UPDATE actions SET state='closed', outcome='mode_filtered' WHERE id=%s", (pw["id"],))
                    release_unattempted_window_resets(db, [pw])
                elif filtered != sigs:
                    dropped = set(sigs) - set(filtered)
                    if (pw.get("attempts") or 0) == 0 and dropped and isinstance(ctx_w.get("claimed_resets"), dict):
                        release_unattempted_window_resets(db, [pw], only_signals=dropped)
                        rem_claimed = {
                            k: v for k, v in normalize_claimed_resets(ctx_w.get("claimed_resets")).items()
                            if k not in dropped
                        }
                        if rem_claimed:
                            ctx_w["claimed_resets"] = rem_claimed
                        else:
                            ctx_w.pop("claimed_resets", None)
                    ctx_w["signals"] = filtered
                    db.execute("UPDATE actions SET context=%s WHERE id=%s", (Jsonb(ctx_w), pw["id"]))
        if old_lead != a["lead_seconds"] or (old_smart and not a.get("smart_redeem")):
            # Edit only pending decisions. An in-flight request keeps its UUID and backoff.
            db.execute("""UPDATE actions SET due_at=CASE WHEN attempts=0 THEN expires-%s
                           ELSE GREATEST(expires-%s, LEAST(due_at,%s)) END,
                       context=context - 'smart_reason' - 'smart_redeem'
                       WHERE account=%s AND kind='redeem' AND state='pending' AND expires IS NOT NULL""",
                       (a["lead_seconds"], a["lead_seconds"], now(), name))
        if a["targets"] is not None:
            closed_t = db.execute("""UPDATE actions SET state='closed',outcome='target_removed' WHERE account=%s
                       AND kind='wake' AND state='pending' AND NOT (target = ANY(%s::text[]))
                       RETURNING id, account, generation, kind, target, attempts, context""",
                       (name, list(a["targets"]))).fetchall()
            release_unattempted_window_resets(db, closed_t)
        if not a["enabled"] or not a["wake"]:
            closed_d = db.execute("""UPDATE actions SET state='closed',outcome='disabled' WHERE account=%s
                       AND kind='wake' AND state='pending'
                       RETURNING id, account, generation, kind, target, attempts, context""", (name,)).fetchall()
            release_unattempted_window_resets(db, closed_d)
        notify_wakeup(db)


def rebind_account(db, name):
    new_name = name
    with lock(db, name, wait=True):
        with db.transaction():
            a = one(db, "SELECT name,provider,runner,last_snapshot,trashed_at FROM accounts WHERE name=%s FOR UPDATE", (name,))
            if a is None:
                raise ValueError("Unknown account")
            if a.get("trashed_at") is not None:
                raise ValueError("回收站中的账号无法重置身份绑定，请先恢复")
            db.execute("""UPDATE actions SET state='closed',outcome=COALESCE(outcome,'profile_replaced')
                       WHERE account=%s AND state IN ('pending','dispatching','observe','verify')""", (name,))
            # A healthy account must wait for new credentials after an explicit rebind.
            # An existing mismatch can instead accept the identity already on disk.
            # Clear per-identity wake_models / probe_configs / probe_state so a newly bound account cannot inherit them.
            db.execute("""UPDATE accounts SET identity='{}',
                       wake_models='{}'::jsonb, probe_configs='{}'::jsonb, probe_state='{}'::jsonb,
                       check_only=FALSE,
                       generation=CASE WHEN status='identity_mismatch' THEN NULL ELSE generation END,last_snapshot=NULL,
                       plan_tag='',probe_priority=NULL,min_reset_at=NULL,probe_reset_at=NULL,
                       status='awaiting_login',error=NULL,failures=0,due_at=0 WHERE name=%s""", (name,))
            strip_superseded_models(db, a["last_snapshot"])
            should_rename = (
                a.get("runner") == RUNNER
                and not is_pending_account_id(name, a["provider"])
                and name.startswith(a["provider"] + "_")
            )
            if should_rename:
                new_name = _new_unique_pending_id(db, a["provider"])
        if new_name != name:
            try:
                new_name = _rename_account_atomic(db, name, new_name)
            except Exception as err:
                logging.warning("Rebind rename %s -> %s failed (slot left awaiting_login): %s",
                                name, new_name, redact_secrets(err))
                raise
        notify_wakeup(db)
    return new_name


def stop_account_tasks(db, name, *, pause=True, outcome="stopped_by_operator"):
    with lock(db, name, wait=True), db.transaction():
        a = one(db, "SELECT name FROM accounts WHERE name=%s FOR UPDATE", (name,))
        if a is None:
            raise ValueError("Unknown account")
        closed = db.execute(
            """UPDATE actions SET state='closed', outcome=COALESCE(outcome, %s)
               WHERE account=%s AND state IN ('pending','dispatching','observe','verify')
               RETURNING id, account, generation, kind, target, attempts, context""",
            (outcome, name),
        ).fetchall()
        release_unattempted_window_resets(db, closed)
        if pause:
            db.execute(
                "UPDATE accounts SET enabled=FALSE, probe_priority=NULL, check_only=FALSE, due_at=%s WHERE name=%s",
                (STOPPED_DUE_AT, name),
            )
        notify_wakeup(db)
        return len(closed)


def trash_account(db, name, *, reason=""):
    with lock(db, name, wait=True), db.transaction():
        a = one(db, "SELECT * FROM accounts WHERE name=%s FOR UPDATE", (name,))
        if a is None:
            raise ValueError("Unknown account")
        clean_reason = str(reason or "").strip()
        clean_reason = "".join(ch for ch in clean_reason if ch.isprintable())[:200]
        if not clean_reason:
            info = describe_error(a.get("error"), account_status=a.get("status"))
            if info:
                clean_reason = f"{info['title']} ({info['tag']})"[:200]
            elif a.get("status") == "awaiting_login":
                clean_reason = "待授权槽位移入回收站"
            else:
                clean_reason = "手动移入回收站"
        closed = db.execute(
            """UPDATE actions SET state='closed', outcome=COALESCE(outcome, 'account_trashed')
               WHERE account=%s AND state IN ('pending','dispatching','observe','verify')
               RETURNING id, account, generation, kind, target, attempts, context""",
            (name,),
        ).fetchall()
        release_unattempted_window_resets(db, closed)
        ts = a.get("trashed_at") or now()
        db.execute(
            """UPDATE accounts SET enabled=FALSE, trashed_at=%s, trash_reason=%s,
               probe_priority=NULL, check_only=FALSE, due_at=%s WHERE name=%s""",
            (ts, clean_reason, STOPPED_DUE_AT, name),
        )
        notify_wakeup(db)
        return {"name": name, "trashed_at": ts, "trash_reason": clean_reason, "closed_actions": len(closed)}


def restore_account(db, name, *, enable=False):
    with lock(db, name, wait=True), db.transaction():
        a = one(db, "SELECT * FROM accounts WHERE name=%s FOR UPDATE", (name,))
        if a is None:
            raise ValueError("Unknown account")
        if enable:
            next_status = "retry" if a.get("status") == "unavailable" else a.get("status")
            db.execute(
                """UPDATE accounts SET trashed_at=NULL, trash_reason='', enabled=TRUE,
                   status=%s, failures=0, check_only=TRUE, due_at=0 WHERE name=%s""",
                (next_status, name),
            )
        else:
            db.execute(
                """UPDATE accounts SET trashed_at=NULL, trash_reason='', enabled=FALSE,
                   check_only=FALSE, due_at=%s WHERE name=%s""",
                (STOPPED_DUE_AT, name),
            )
        notify_wakeup(db)
        return {"name": name, "enabled": bool(enable)}


def empty_trash(db):
    rows = db.execute("SELECT name FROM accounts WHERE trashed_at IS NOT NULL ORDER BY name").fetchall()
    removed = 0
    for r in rows:
        if remove_account(db, r["name"], require_trashed=True):
            removed += 1
    return removed


def remove_account(db, name, *, require_trashed=False, expected_trashed_at=None):
    from .login import purge_account_credentials

    with lock(db, name, wait=True):
        with db.transaction():
            a = one(db, "SELECT name, provider, runner, trashed_at FROM accounts WHERE name=%s FOR UPDATE", (name,))
            if a is None:
                if require_trashed:
                    return False
                raise ValueError("Unknown account")
            if require_trashed and a.get("trashed_at") is None:
                return False
            if expected_trashed_at is not None and str(expected_trashed_at) != "":
                if str(a.get("trashed_at") or "") != str(expected_trashed_at):
                    raise ValueError("账号回收站状态已变化，请刷新页面后重试")
            db.execute("UPDATE accounts SET last_snapshot=NULL WHERE name=%s", (name,))
            db.execute("DELETE FROM probe_results WHERE account=%s", (name,))
            db.execute("DELETE FROM actions WHERE account=%s", (name,))
            db.execute("DELETE FROM window_resets WHERE account=%s", (name,))
            db.execute("DELETE FROM snapshots WHERE account=%s", (name,))
            db.execute("DELETE FROM account_redirects WHERE old_name=%s OR new_name=%s", (name, name))
            db.execute("DELETE FROM accounts WHERE name=%s", (name,))
        if a.get("runner") == RUNNER:
            purge_account_credentials(name, a.get("provider") or "")
        return True


@contextmanager
def claim_account(db, runner, at):
    for row in due_accounts(db, runner, at):
        name = row["name"]
        with lock(db, name) as acquired:
            if not acquired:
                continue
            with db.transaction():
                active = one(db, """SELECT * FROM accounts WHERE name=%s AND runner=%s
                             AND trashed_at IS NULL AND due_at<=%s
                             AND (check_only OR (enabled AND status NOT IN ('unavailable','needs_login','identity_mismatch')))
                             FOR UPDATE""", (name, runner, at))
                if active:
                    active["claim_due"] = at + 30
                    db.execute("UPDATE accounts SET due_at=%s WHERE name=%s", (active["claim_due"], name))
            if active:
                yield active
                return
    yield None


def due_accounts(db, runner, at):
    query = ("SELECT name,due_at FROM accounts WHERE trashed_at IS NULL AND runner=%s AND due_at<=%s"
             " AND (check_only OR (enabled AND status NOT IN ('unavailable','needs_login','identity_mismatch')))")
    order = " ORDER BY due_at,name LIMIT 64"
    page = db.execute(query + order, (runner, at)).fetchall()
    while page:
        yield from page
        if len(page) < 64:
            break
        last = page[-1]
        page = db.execute(query + " AND (due_at,name)>(%s,%s)" + order,
                          (runner, at, last["due_at"], last["name"])).fetchall()


def claim_job(db, runner, at):
    if not one(db, "SELECT 1 AS ok FROM jobs WHERE enabled AND runner=%s AND due_at<=%s LIMIT 1", (runner, at)):
        return None
    with db.transaction():
        job = one(db, """SELECT * FROM jobs WHERE enabled AND runner=%s AND due_at<=%s
                      ORDER BY due_at,name FOR UPDATE SKIP LOCKED LIMIT 1""", (runner, at))
        if job:
            run = one(db, """INSERT INTO job_runs(job,scheduled_at,started_at,result) VALUES(%s,%s,%s,'claimed')
                      ON CONFLICT(job,scheduled_at) DO NOTHING RETURNING id""", (job["name"], job["due_at"], at))
            db.execute("UPDATE jobs SET due_at=%s WHERE name=%s", (at + job["period"], job["name"]))
            if run is None:
                return None
            job["run_id"] = run["id"]
        return job


def save_pool_probe_config(db, name, group, cfg):
    """Persist per-pool probe template/frequency configuration on accounts.probe_configs."""
    from .probes import clean_probe_config, clean_probe_configs

    grp = str(group or "").strip()
    if not grp:
        raise ValueError("Quota pool name is required")
    cleaned = clean_probe_config(cfg)
    with lock(db, name, wait=True), db.transaction():
        a = one(db, "SELECT probe_configs, trashed_at FROM accounts WHERE name=%s FOR UPDATE", (name,))
        if a is None:
            raise ValueError("Unknown account")
        if a.get("trashed_at") is not None:
            raise ValueError("回收站中的账号无法修改测智配置，请先恢复")
        merged = dict(a.get("probe_configs") or {})
        merged[grp] = cleaned
        merged = clean_probe_configs(merged)
        db.execute("UPDATE accounts SET probe_configs=%s WHERE name=%s", (Jsonb(merged), name))
    return merged


def record_probe_result(
    db, *, account, provider, pool, template, model="", effort="", trigger="manual",
    at=None, elapsed_ms=0, status="ok", score_passed=None, score_total=None,
    summary="", prompt="", reply="", has_html=False, analysis=None, fingerprint=None,
):
    from .probes import MAX_STORED_PROMPT_BYTES, MAX_STORED_REPLY_BYTES, truncate_utf8

    ts = int(at if at is not None else now())
    stored_prompt, prompt_trunc = truncate_utf8(prompt, MAX_STORED_PROMPT_BYTES)
    stored_reply, reply_trunc = truncate_utf8(reply, MAX_STORED_REPLY_BYTES)
    an_doc = dict(analysis) if isinstance(analysis, dict) else {}
    for err_key in ("warning", "error", "note"):
        if isinstance(an_doc.get(err_key), str) and an_doc[err_key]:
            an_doc[err_key] = redact_secrets(an_doc[err_key])
    if prompt_trunc:
        an_doc["prompt_truncated"] = True
    if reply_trunc:
        an_doc["reply_truncated"] = True
    row = one(
        db,
        """INSERT INTO probe_results(
               account, provider, pool, template, model, effort, trigger, at, elapsed_ms,
               status, score_passed, score_total, summary, prompt, reply, has_html, analysis, fingerprint
           ) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           RETURNING id""",
        (
            account, provider, pool, template, model or "", effort or "", trigger or "manual",
            ts, max(0, int(elapsed_ms or 0)), status or "ok", score_passed, score_total,
            redact_secrets(str(summary or ""))[:300], stored_prompt, stored_reply, bool(has_html),
            Jsonb(an_doc), Jsonb(fingerprint) if fingerprint is not None else None,
        ),
    )
    return row["id"] if row else None


def delete_probe_result(db, probe_id):
    row = one(db, "DELETE FROM probe_results WHERE id=%s RETURNING id", (int(probe_id),))
    return row is not None


def get_pool_probe_state(account, pool, template="", *, daily_date=None):
    """Return (last_sent_at, wakes_since_probe, daily_count) from accounts.probe_state."""
    ps = account.get("probe_state") if isinstance(account, dict) else None
    if not isinstance(ps, dict):
        return None, 0, 0
    daily = ps.get("daily") if isinstance(ps.get("daily"), dict) else {}
    daily_count = int(daily.get("count") or 0) if (daily_date and daily.get("date") == str(daily_date)) else 0
    pools = ps.get("pools") if isinstance(ps.get("pools"), dict) else {}
    entry = pools.get(pool) if isinstance(pools.get(pool), dict) else {}
    tpl_map = entry.get("templates") if isinstance(entry.get("templates"), dict) else {}
    if template and isinstance(tpl_map.get(template), dict):
        src = tpl_map[template]
        return src.get("last_sent_at"), int(src.get("wakes_since_probe") or 0), daily_count
    if template:
        if entry.get("last_template") == template and entry.get("last_sent_at") is not None:
            return entry.get("last_sent_at"), int(entry.get("wakes_since_probe") or 0), daily_count
        return None, 0, daily_count
    return entry.get("last_sent_at"), int(entry.get("wakes_since_probe") or 0), daily_count


def update_pool_probe_state(
    db, account, pool, template="", *, sent_at=None, reset_wakes=False,
    inc_wakes=False, daily_date=None, inc_daily=False,
):
    """Update accounts.probe_state independently of probe_results rows."""
    import copy

    raw = account.get("probe_state") if isinstance(account, dict) else None
    ps = copy.deepcopy(raw) if isinstance(raw, dict) else {}
    pools = ps.setdefault("pools", {}) if isinstance(ps.get("pools"), dict) else {}
    ps["pools"] = pools
    if pool and (sent_at is not None or reset_wakes or inc_wakes):
        entry = pools.get(pool)
        if not isinstance(entry, dict):
            entry = {}
            pools[pool] = entry
        tpl_map = entry.get("templates")
        if not isinstance(tpl_map, dict):
            tpl_map = {}
            entry["templates"] = tpl_map
        if inc_wakes:
            if entry.get("last_sent_at") is not None:
                entry["wakes_since_probe"] = int(entry.get("wakes_since_probe") or 0) + 1
            for t_entry in tpl_map.values():
                if isinstance(t_entry, dict) and t_entry.get("last_sent_at") is not None:
                    t_entry["wakes_since_probe"] = int(t_entry.get("wakes_since_probe") or 0) + 1
        if sent_at is not None:
            ts = int(sent_at)
            entry["last_sent_at"] = ts
            if template:
                entry["last_template"] = template
                t_entry = tpl_map.setdefault(template, {})
                t_entry["last_sent_at"] = ts
        if reset_wakes:
            entry["wakes_since_probe"] = 0
            if template:
                t_entry = tpl_map.setdefault(template, {})
                t_entry["wakes_since_probe"] = 0
    if inc_daily and daily_date:
        day_str = str(daily_date)
        daily = ps.get("daily") if isinstance(ps.get("daily"), dict) else {}
        if daily.get("date") == day_str:
            ps["daily"] = {"date": day_str, "count": int(daily.get("count") or 0) + 1}
        else:
            ps["daily"] = {"date": day_str, "count": 1}
    account["probe_state"] = ps
    db.execute("UPDATE accounts SET probe_state=%s WHERE name=%s", (Jsonb(ps), account["name"]))
    return ps


def last_pool_probe_stats(db, account, pool, template):
    """Return (last_probe_at, sent_wakes_since_last_probe) from legacy probe_results/actions tables."""
    last = one(
        db,
        """SELECT at FROM probe_results
           WHERE account=%s AND pool=%s AND template=%s AND status NOT IN ('failed','request_failed')
           ORDER BY at DESC, id DESC LIMIT 1""",
        (account, pool, template),
    )
    if not last:
        return None, 0
    last_at = int(last["at"])
    cnt = one(
        db,
        """SELECT COUNT(*) AS n FROM actions
           WHERE account=%s AND kind='wake' AND target=%s AND outcome='sent'
             AND COALESCE(attempted_at, created_at) > %s""",
        (account, pool, last_at),
    )
    return last_at, int((cnt or {}).get("n") or 0)


def recent_fingerprint_comparisons(
    db, account, model, fingerprint, *, exclude_id=None,
    template=None, effort=None, pool=None, provider=None, bank_built_at=None,
):
    """Compare a dubias fingerprint against comparable same-account history (last 5) and peers."""
    import statistics
    from .dubias import fingerprint_similarity

    if not isinstance(fingerprint, dict) or not fingerprint.get("count"):
        return {"same_account": None, "cross_account": []}
    excl = int(exclude_id or 0)
    same_conds = [
        "account=%s",
        "model=%s",
        "fingerprint IS NOT NULL",
        "id<>%s",
        "(status='scored' OR (template<>'dubias3' AND status IN ('partial','fingerprint_only')) "
        "OR (template='dubias3' AND status='fingerprint_only' AND COALESCE((fingerprint->>'valid_rounds')::int, 0)>=3))",
    ]
    same_args = [account, model or "", excl]
    if template:
        same_conds.append("template=%s")
        same_args.append(template)
    if effort is not None:
        same_conds.append("effort=%s")
        same_args.append(effort)
    if pool is not None:
        same_conds.append("pool=%s")
        same_args.append(pool)
    if bank_built_at:
        same_conds.append("analysis->>'bank_built_at'=%s")
        same_args.append(str(bank_built_at))
    same_rows = db.execute(
        f"""SELECT id, at, model, template, analysis, fingerprint
            FROM probe_results
            WHERE {' AND '.join(same_conds)}
            ORDER BY at DESC, id DESC LIMIT 5""",
        tuple(same_args),
    ).fetchall() or ()
    same_account = None
    scored_same = []
    for r in same_rows:
        if isinstance(r.get("fingerprint"), dict):
            sim = fingerprint_similarity(fingerprint, r["fingerprint"])
            if sim is not None:
                scored_same.append((r, sim))
    if scored_same:
        latest_row, latest_sim = scored_same[0]
        sims = [s for _, s in scored_same]
        prev_pred = ((latest_row.get("analysis") or {}).get("prediction") or "")
        same_account = {
            "id": latest_row["id"],
            "at": latest_row["at"],
            "template": latest_row["template"],
            "similarity": latest_sim,
            "median": round(float(statistics.median(sims)), 4),
            "min": round(float(min(sims)), 4),
            "max": round(float(max(sims)), 4),
            "sample_count": len(sims),
            "prediction": prev_pred,
        }
    peer_conds = [
        "p.account<>%s",
        "p.model=%s",
        "p.fingerprint IS NOT NULL",
        "a.trashed_at IS NULL",
        "p.id<>%s",
        "(p.status='scored' OR (p.template<>'dubias3' AND p.status IN ('partial','fingerprint_only')) "
        "OR (p.template='dubias3' AND p.status='fingerprint_only' AND COALESCE((p.fingerprint->>'valid_rounds')::int, 0)>=3))",
    ]
    peer_args = [account, model or "", excl]
    if provider:
        peer_conds.append("a.provider=%s")
        peer_args.append(provider)
    if pool is not None:
        peer_conds.append("p.pool=%s")
        peer_args.append(pool)
    if template:
        peer_conds.append("p.template=%s")
        peer_args.append(template)
    if effort is not None:
        peer_conds.append("p.effort=%s")
        peer_args.append(effort)
    if bank_built_at:
        peer_conds.append("p.analysis->>'bank_built_at'=%s")
        peer_args.append(str(bank_built_at))
    peer_rows = db.execute(
        f"""SELECT * FROM (
                SELECT DISTINCT ON (p.account)
                       p.id, p.account, p.at, p.template, p.analysis, p.fingerprint,
                       a.label, a.provider, a.plan_tag, s.data->>'email' AS email
                FROM probe_results p
                JOIN accounts a ON a.name = p.account
                LEFT JOIN snapshots s ON s.id = a.last_snapshot
                WHERE {' AND '.join(peer_conds)}
                ORDER BY p.account, p.at DESC, p.id DESC
            ) sub
            ORDER BY sub.at DESC, sub.id DESC
            LIMIT 6""",
        tuple(peer_args),
    ).fetchall() or ()
    cross = []
    for r in peer_rows:
        sim = fingerprint_similarity(fingerprint, r.get("fingerprint"))
        if sim is None:
            continue
        cross.append({
            "id": r["id"],
            "account": r["account"],
            "display": format_account_display(r, {"email": r.get("email"), "plan": r.get("plan_tag")}),
            "at": r["at"],
            "template": r["template"],
            "similarity": sim,
            "prediction": (r.get("analysis") or {}).get("prediction") or "",
        })
    cross.sort(key=lambda item: (-item["at"], item["account"]))
    return {"same_account": same_account, "cross_account": cross}
