"""Unit tests for scheduling engine, provider error classification, login safety, and console."""
import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock


def _ensure_psycopg_stub():
    if "psycopg" in sys.modules or importlib.util.find_spec("psycopg") is not None:
        return
    pg = types.ModuleType("psycopg")

    class Error(Exception):
        pass

    class Rollback(Exception):
        def __init__(self, tx=None):
            super().__init__()
            self.tx = tx

    class UniqueViolation(Error):
        def __init__(self, constraint_name=""):
            self.diag = types.SimpleNamespace(constraint_name=constraint_name)

    pg.Error = Error
    pg.Rollback = Rollback
    pg.connect = lambda *a, **kw: None
    errors = types.ModuleType("psycopg.errors")
    errors.UniqueViolation = UniqueViolation
    rows = types.ModuleType("psycopg.rows")
    rows.dict_row = object()
    pg_types = types.ModuleType("psycopg.types")
    pg_json = types.ModuleType("psycopg.types.json")

    class Jsonb:
        def __init__(self, obj):
            self.obj = obj

    pg_json.Jsonb = Jsonb
    sys.modules["psycopg"] = pg
    sys.modules["psycopg.errors"] = errors
    sys.modules["psycopg.rows"] = rows
    sys.modules["psycopg.types"] = pg_types
    sys.modules["psycopg.types.json"] = pg_json


_ensure_psycopg_stub()

from quota_refresh import catalog, console, device, engine, login, pricing, probe, profiles, providers  # noqa: E402
from quota_refresh.quota import AmbiguousSend, LoginRequired, ProviderError  # noqa: E402


def _unwrap(val):
    return val.obj if hasattr(val, "obj") else val


class FakeCursor:
    def __init__(self, rows):
        self._rows = list(rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class LoginDB:
    """Local accounts and transactional due notifications for credential tests."""
    def __init__(self, accounts):
        self.accounts = accounts
        self.due = []
        self.mutex = threading.RLock()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    @contextmanager
    def transaction(self):
        with self.mutex:
            previous = len(self.due)
            try:
                yield
            except BaseException:
                del self.due[previous:]
                raise

    def execute(self, sql, args=()):
        stmt = " ".join(sql.split())
        if stmt in (
            "SELECT identity FROM accounts WHERE name=%s AND provider=%s AND runner=%s FOR UPDATE",
            "SELECT * FROM accounts WHERE name=%s AND provider=%s AND runner=%s FOR UPDATE",
        ):
            name, provider, runner = args
            row = self.accounts.get(name)
            return FakeCursor([{
                "name": name, "provider": provider, "runner": runner, "identity": row[1],
                "generation": None, "last_snapshot": None, "targets": None, "wake": True, "redeem": False,
            }] if row and row[0] == provider and runner == profiles.RUNNER else [])
        if stmt == "SELECT name FROM accounts WHERE name=%s":
            return FakeCursor([{"name": args[0]}] if args[0] in self.accounts else [])
        if stmt.startswith("SELECT name FROM accounts WHERE provider='codex' AND name<>%s"):
            cur_name, user, ws = args
            for other_name, (prov, ident) in self.accounts.items():
                if other_name != cur_name and prov == "codex" and isinstance(ident, dict):
                    if str(ident.get("user") or "") == user and str(ident.get("workspace") or "") == ws:
                        return FakeCursor([{"name": other_name}])
            return FakeCursor([])
        if stmt == "SELECT * FROM price_catalogs WHERE runner=%s":
            return FakeCursor([])
        if stmt.startswith("INSERT INTO snapshots("):
            return FakeCursor([{"id": 1}])
        if stmt.startswith("UPDATE actions SET "):
            return FakeCursor([])
        if stmt.startswith("UPDATE accounts SET ") and "due_at=0 WHERE name=%s" in stmt:
            self.due.append(args[-1])
        elif stmt != "NOTIFY quota_refresh_wakeup":
            raise AssertionError(stmt)
        return FakeCursor([])


class FakeDB:
    """High-fidelity in-memory SQL double for Cycle/Probe state-machine transitions."""
    def __init__(self, account, book=None):
        self.account = copy.deepcopy(dict(account))
        self.accounts = {account["name"]: self.account}
        self.book = copy.deepcopy(book) if book is not None else None
        self.snapshots = {}
        self.actions = {}
        self.resets = set()
        self.probe_policies = {}
        self.event_rows = {}
        self.reset_events = []
        self.event_details = {}
        self._seq = 0
        self._event_seq = 0
        self._tx_stack = []

    @property
    def in_transaction(self):
        return bool(self._tx_stack)

    def on_commit(self, fn):
        if self._tx_stack:
            self._tx_stack[-1].append(fn)
        else:
            fn()

    def _sync_event_views(self):
        self.reset_events.clear()
        self.event_details.clear()
        for eid in sorted(self.event_rows):
            r = self.event_rows[eid]
            self.reset_events.append((
                r["provider"], r["detected_at"], r["confirmed_at"], r["outcome"],
                r["trigger_account"], r["verifier_account"], r["affected_accounts"],
                copy.deepcopy(r["detail"]),
            ))
            self.event_details[eid] = (r["affected_accounts"], copy.deepcopy(r["detail"]))

    @contextmanager
    def transaction(self):
        acct_order = list(self.accounts.keys())
        acct_snaps = {k: copy.deepcopy(v) for k, v in self.accounts.items()}
        snapshots_snap = copy.deepcopy(self.snapshots)
        actions_snap = copy.deepcopy(self.actions)
        resets_snap = set(self.resets)
        policies_snap = copy.deepcopy(self.probe_policies)
        events_snap = copy.deepcopy(self.event_rows)
        callbacks = []
        self._tx_stack.append(callbacks)
        committed = False
        try:
            yield
            committed = True
        except BaseException as exc:
            # Restore in-place so references like `db.account` remain valid across rollback.
            # Do NOT roll back `_seq`/`_event_seq` so ID sequences match PostgreSQL bigserial semantics.
            for k in list(self.accounts.keys()):
                if k not in acct_snaps:
                    self.accounts.pop(k, None)
            for k in acct_order:
                if k in self.accounts:
                    self.accounts[k].clear()
                    self.accounts[k].update(acct_snaps[k])
                else:
                    self.accounts[k] = acct_snaps[k]
            if self.account.get("name") in self.accounts:
                self.account = self.accounts[self.account["name"]]
            self.snapshots.clear()
            self.snapshots.update(snapshots_snap)
            self.actions.clear()
            self.actions.update(actions_snap)
            self.resets.clear()
            self.resets.update(resets_snap)
            self.probe_policies.clear()
            self.probe_policies.update(policies_snap)
            self.event_rows.clear()
            self.event_rows.update(events_snap)
            self._sync_event_views()
            rb_cls = getattr(sys.modules.get("psycopg"), "Rollback", None)
            if rb_cls is not None and isinstance(exc, rb_cls):
                return
            raise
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

    @staticmethod
    def _effective_reset(row):
        val = row.get("probe_reset_at")
        return val if val is not None else row.get("min_reset_at")

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        args = tuple(_unwrap(a) for a in args)
        if s in (
            "SELECT * FROM snapshots WHERE id=%s",
            "SELECT data FROM snapshots WHERE id=%s",
            "SELECT at, data FROM snapshots WHERE id=%s",
        ):
            row = self.snapshots.get(args[0])
            return FakeCursor([copy.deepcopy(row)] if row else [])
        if s == "SELECT 1 AS ok FROM accounts WHERE name=%s":
            return FakeCursor([{"ok": 1}] if args[0] in self.accounts else [])
        if s.startswith("SELECT a.name, a.identity, a.plan_tag, a.probe_priority,"):
            prov, names = args
            out = []
            for a in self.accounts.values():
                if a.get("provider") == prov and a["name"] in names:
                    sid = a.get("last_snapshot")
                    sdata = self.snapshots[sid]["data"] if sid in self.snapshots and isinstance(self.snapshots[sid].get("data"), dict) else {}
                    out.append({
                        "name": a["name"],
                        "identity": copy.deepcopy(a.get("identity") or {}),
                        "plan_tag": a.get("plan_tag") or "",
                        "probe_priority": a.get("probe_priority"),
                        "ws_source": sdata.get("workspace_source") or "",
                        "ws_name": sdata.get("workspace_name") or "",
                        "email": sdata.get("email") or "",
                        "user_source": sdata.get("user_source") or "",
                    })
            return FakeCursor(out)
        if s.startswith("SELECT a.identity, a.plan_tag, s.data AS snap FROM accounts a LEFT JOIN snapshots s"):
            acct_row = self.accounts.get(args[0])
            if not acct_row:
                return FakeCursor([])
            sid = acct_row.get("last_snapshot")
            snap_doc = copy.deepcopy(self.snapshots[sid]["data"]) if sid in self.snapshots else None
            return FakeCursor([{
                "identity": copy.deepcopy(acct_row.get("identity") or {}),
                "plan_tag": acct_row.get("plan_tag") or "",
                "snap": snap_doc,
            }])
        if s.startswith("SELECT * FROM accounts WHERE name=%s") or s.startswith("SELECT provider,redeem,smart_redeem FROM accounts WHERE name=%s"):
            row = self.accounts.get(args[0])
            return FakeCursor([copy.deepcopy(row)] if row else [])
        if s.startswith("UPDATE accounts SET plan_tag=%s, probe_priority=%s, min_reset_at=%s, probe_reset_at=%s WHERE name=%s"):
            plan_tag, prio, min_reset, probe_reset, name = args
            row = self.accounts.get(name, self.account)
            row.update(plan_tag=plan_tag, probe_priority=prio, min_reset_at=min_reset, probe_reset_at=probe_reset)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET plan_tag=%s, probe_priority=%s, min_reset_at=%s WHERE name=%s"):
            plan_tag, prio, min_reset, name = args
            row = self.accounts.get(name, self.account)
            row.update(plan_tag=plan_tag, probe_priority=prio, min_reset_at=min_reset)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET window_modes=%s WHERE name=%s"):
            wm, name = args
            row = self.accounts.get(name, self.account)
            row["window_modes"] = copy.deepcopy(wm)
            return FakeCursor([])
        if s.startswith("UPDATE snapshots SET data = data - 'models' WHERE id=%s"):
            sid = args[0]
            if sid in self.snapshots and isinstance(self.snapshots[sid].get("data"), dict):
                d = copy.deepcopy(self.snapshots[sid]["data"])
                d.pop("models", None)
                self.snapshots[sid]["data"] = d
            return FakeCursor([])
        if s.startswith("UPDATE snapshots SET data=%s WHERE id=%s"):
            data, sid, acct, gen, owner = args
            row = self.accounts.get(owner, self.account)
            if (sid in self.snapshots and row["last_snapshot"] == sid and row["name"] == acct == owner
                    and self.snapshots[sid]["generation"] == gen):
                self.snapshots[sid]["data"] = copy.deepcopy(data)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET label=%s,enabled=%s,wake=%s,redeem=%s,smart_redeem=%s"):
            keys = (
                "label", "enabled", "wake", "redeem", "smart_redeem",
                "poll_seconds", "min_poll_seconds", "accel_ratio", "lead_seconds", "targets",
            )
            row = self.accounts.get(args[-1], self.account)
            row.update(zip(keys, copy.deepcopy(args[:-1])))
            row["due_at"] = 0
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET check_only=FALSE, due_at=CASE WHEN due_at=0 THEN %s"):
            soon, claim, cap, normal, name = args
            row = self.accounts.get(name, self.account)
            due = row.get("due_at")
            row["check_only"] = False
            row["due_at"] = soon if due == 0 else min(due, cap) if claim is not None and due != claim else normal
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET check_only=FALSE, due_at=%s WHERE name=%s"):
            due_val, name = args
            row = self.accounts.get(name, self.account)
            row.update(check_only=False, due_at=due_val)
            return FakeCursor([])
        if s.startswith("SELECT MIN(due_at) AS due, MIN(expires) AS exp FROM actions"):
            acct_n, gen_n, at_n = args
            rows = [
                a for a in self.actions.values()
                if a["account"] == acct_n and a["generation"] == gen_n
                and a["kind"] == "redeem" and a["state"] == "pending"
                and (a.get("expires") is None or a["expires"] > at_n)
            ]
            dues = [a["due_at"] for a in rows if a.get("due_at") is not None]
            exps = [a["expires"] for a in rows if a.get("expires") is not None]
            return FakeCursor([{"due": min(dues) if dues else None, "exp": min(exps) if exps else None}])
        if s.startswith("UPDATE actions SET due_at=CASE WHEN attempts=0 THEN expires-%s"):
            lead, _, at, acct = args
            for a in self.actions.values():
                if (a["account"] == acct and a["kind"] == "redeem" and a["state"] == "pending"
                        and a.get("expires") is not None):
                    baseline = a["expires"] - lead
                    a["due_at"] = baseline if not a["attempts"] else max(baseline, min(a["due_at"], at))
                    a["context"].pop("smart_reason", None)
                    a["context"].pop("smart_redeem", None)
            return FakeCursor([])
        if s.startswith("SELECT * FROM price_catalogs WHERE runner=%s"):
            return FakeCursor([copy.deepcopy(self.book)] if self.book else [])
        if s.startswith("SELECT * FROM snapshots WHERE account=%s AND generation=%s AND reason<>'manual_check' AND id<%s"):
            acct_n, gen_n, sid_n = args
            cands = [r for r in self.snapshots.values()
                     if r["account"] == acct_n and r["generation"] == gen_n
                     and r["reason"] != "manual_check" and r["id"] < sid_n]
            cands.sort(key=lambda r: r["id"], reverse=True)
            return FakeCursor([copy.deepcopy(cands[0])] if cands else [])
        if s.startswith("INSERT INTO snapshots"):
            self._seq += 1
            account, gen, at, reason, data = args
            self.snapshots[self._seq] = {"id": self._seq, "account": account, "generation": gen,
                                         "at": at, "reason": reason, "data": copy.deepcopy(data)}
            return FakeCursor([{"id": self._seq}])
        if s.startswith("SELECT 1 AS ok FROM window_resets WHERE account=%s AND generation=%s AND pool=%s AND window_id=%s AND reset_at BETWEEN %s AND %s"):
            acct_r, gen_r, pool_r, wid_r, lo, hi = args
            hit = any(
                r[0] == acct_r and r[1] == gen_r and r[2] == pool_r and r[3] == wid_r and lo <= r[4] <= hi
                for r in self.resets
            )
            return FakeCursor([{"ok": 1}] if hit else [])
        if s.startswith("INSERT INTO window_resets"):
            if args in self.resets:
                return FakeCursor([])
            self.resets.add(args)
            return FakeCursor([{"reset_at": args[-1]}])
        if s.startswith("DELETE FROM window_resets WHERE account=%s AND generation=%s AND pool=%s AND window_id=%s AND reset_at=%s"):
            self.resets.discard(args)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET enabled=FALSE, probe_priority=NULL, check_only=FALSE, due_at=%s WHERE name=%s"):
            due_val, name = args
            row = self.accounts.get(name, self.account)
            row.update(enabled=False, probe_priority=None, check_only=False, due_at=due_val)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET enabled=FALSE, trashed_at=%s, trash_reason=%s, probe_priority=NULL, check_only=FALSE, due_at=%s WHERE name=%s"):
            ts_val, reason_val, due_val, name = args
            row = self.accounts.get(name, self.account)
            row.update(enabled=False, trashed_at=ts_val, trash_reason=reason_val, probe_priority=None, check_only=False, due_at=due_val)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET trashed_at=NULL, trash_reason='', enabled=TRUE, status=%s, failures=0, check_only=TRUE, due_at=0 WHERE name=%s"):
            st_val, name = args
            row = self.accounts.get(name, self.account)
            row.update(trashed_at=None, trash_reason="", enabled=True, status=st_val, failures=0, check_only=True, due_at=0)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET status=%s,error=%s,failures=failures+1,check_only=FALSE, due_at=%s WHERE name=%s"):
            st_val, err_val, due_val, name = args
            row = self.accounts.get(name, self.account)
            row.update(status=st_val, error=err_val, failures=(row.get("failures") or 0) + 1, check_only=False, due_at=due_val)
            return FakeCursor([])
        if s.startswith("SELECT name FROM accounts WHERE name=%s FOR UPDATE"):
            row = self.accounts.get(args[0])
            return FakeCursor([{"name": row["name"]}] if row else [])
        if s.startswith("UPDATE accounts SET status=%s,generation=%s,identity=%s,plan_tag=%s,probe_priority=NULL, min_reset_at=%s,probe_reset_at=%s"):
            orig_st, gen, ident, plan_tag, min_reset, probe_reset, sid, seen, name = args
            row = self.accounts.get(name, self.account)
            row.update(
                status=orig_st, generation=gen, identity=copy.deepcopy(ident), plan_tag=plan_tag,
                probe_priority=None, min_reset_at=min_reset, probe_reset_at=probe_reset,
                last_snapshot=sid, last_seen=seen,
            )
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET generation=%s") and "probe_reset_at=%s" in s:
            gen, ident, plan_tag, prio, min_reset, probe_reset, sid, seen, name = args
            row = self.accounts.get(name, self.account)
            row.update(
                generation=gen, identity=copy.deepcopy(ident), plan_tag=plan_tag, probe_priority=prio,
                min_reset_at=min_reset, probe_reset_at=probe_reset, last_snapshot=sid, last_seen=seen,
                status="ready", error=None, failures=0,
            )
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET generation=%s"):
            gen, ident, plan_tag, prio, min_reset, sid, seen, name = args
            row = self.accounts.get(name, self.account)
            row.update(
                generation=gen, identity=copy.deepcopy(ident), plan_tag=plan_tag, probe_priority=prio,
                min_reset_at=min_reset, last_snapshot=sid, last_seen=seen,
                status="ready", error=None, failures=0,
            )
            return FakeCursor([])
        if s.startswith("UPDATE actions SET generation=%s"):
            new, acct, old = args
            for row in self.actions.values():
                if (row["account"], row["generation"], row["kind"]) == (acct, old, "redeem") and row["state"] in ("pending", "dispatching", "verify"):
                    row["generation"] = new
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET due_at=CASE WHEN due_at=0 THEN %s WHEN due_at IS DISTINCT"):
            soon, claim, cap, normal, name = args
            row = self.accounts[name]
            due = row.get("due_at")
            row["due_at"] = soon if due == 0 else min(due, cap) if claim is not None and due != claim else normal
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET wake_models=%s WHERE name=%s"):
            wm, name = args
            row = self.accounts.get(name, self.account)
            row["wake_models"] = copy.deepcopy(wm)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET probe_state=%s WHERE name=%s"):
            ps, name = args
            row = self.accounts.get(name, self.account)
            row["probe_state"] = copy.deepcopy(ps)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET due_at=%s WHERE name=%s"):
            row = self.accounts.get(args[1], self.account)
            row["due_at"] = args[0]
            return FakeCursor([])
        if s.startswith("SELECT due_at FROM accounts WHERE name=%s AND provider=%s"):
            name, prov = args[:2]
            row = self.accounts.get(name)
            if row and row.get("provider") == prov and row.get("enabled") and not row.get("trashed_at") and row.get("status") in ("ready", "retry"):
                return FakeCursor([{"due_at": row.get("due_at")}])
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET due_at=LEAST(due_at,%s) WHERE name=%s"):
            due, name = args[:2]
            row = self.accounts.get(name)
            if row and (len(args) == 2 or (row["enabled"] and not row.get("trashed_at") and row["provider"] == args[2]
                                           and row["status"] in ("ready", "retry") and row["due_at"] > args[3])):
                row["due_at"] = min(row["due_at"], due)
            return FakeCursor([])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='redeem' AND state='verify'" in s:
            rows = [copy.deepcopy(a) for a in self.actions.values()
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "redeem" and a["state"] == "verify"]
            return FakeCursor(rows)
        if (s.startswith("SELECT id, account, generation, target, attempts, context FROM actions WHERE account=%s AND kind='wake' AND state='pending'")
                or s.startswith("SELECT id, target, context FROM actions WHERE account=%s AND kind='wake' AND state='pending'")):
            rows = [
                {
                    "id": a["id"], "account": a["account"], "generation": a["generation"],
                    "target": a["target"], "attempts": a.get("attempts", 0),
                    "context": copy.deepcopy(a.get("context") or {}),
                }
                for a in sorted(self.actions.values(), key=lambda x: x["id"])
                if a["account"] == args[0] and a["kind"] == "wake" and a["state"] == "pending"
            ]
            return FakeCursor(rows)
        if s.startswith("SELECT 1 AS ok FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s AND id<>%s"):
            from quota_refresh.db import normalize_claimed_resets
            self.assertEqual(len(args), 20) if hasattr(self, "assertEqual") else None
            if len(args) != 20:
                raise AssertionError(f"Unexpected release_unattempted_window_resets SQL arg count: {len(args)}")
            acct, gen, pool, excl_id = args[:4]
            wk1 = args[4]
            lo1, hi1 = args[8], args[9]
            wk4 = args[10]
            lo2, hi2 = args[15], args[16]
            jitter_max = args[19]
            hit = False
            for a in self.actions.values():
                if (a["account"], a["generation"], a["kind"], a["target"]) != (acct, gen, "wake", pool) or a["id"] == excl_id:
                    continue
                st = a["state"]
                out = a.get("outcome") or ""
                if not (
                    st in ("pending", "dispatching", "observe")
                    or (st == "done" and out not in ("failed", "invalid_model"))
                    or (st == "closed" and (
                        out in ("sent", "uncertain", "unstarted_limit")
                        or ((a.get("attempts") or 0) > 0 and out not in (
                            "failed", "invalid_model", "retry_closed", "mode_filtered", "target_removed", "disabled",
                        ))
                    ))
                ):
                    continue
                ctx = a.get("context") if isinstance(a.get("context"), dict) else {}
                raw_cr = ctx.get("claimed_resets") if isinstance(ctx.get("claimed_resets"), dict) else {}
                norm_cr = normalize_claimed_resets(raw_cr)
                if any(lo1 <= cv <= hi1 for cv in norm_cr.get(wk1, ())):
                    hit = True
                    break
                if not raw_cr:
                    cw = ctx.get("covered_windows") if isinstance(ctx.get("covered_windows"), dict) else {}
                    cwe = cw.get(wk4) if isinstance(cw.get(wk4), dict) else {}
                    br = cwe.get("before_reset")
                    created_ts = int(a.get("created_at") or 0)
                    att_ts = int(a.get("attempted_at") if a.get("attempted_at") is not None else created_ts)
                    act_ts = max(created_ts, att_ts)
                    if (not cwe.get("floating")
                            and isinstance(br, int) and not isinstance(br, bool)
                            and lo2 <= br <= hi2
                            and br <= act_ts + jitter_max):
                        hit = True
                        break
            return FakeCursor([{"ok": 1}] if hit else [])
        if s.startswith("SELECT id, state, outcome, attempts, attempted_at, created_at, context FROM actions"):
            acct, gen, target, cutoff = args
            rolling_only = "ARRAY['manual','redeemed']" in s
            rows = []
            for a in self.actions.values():
                if (a["account"], a["generation"], a["kind"], a["target"]) != (acct, gen, "wake", target):
                    continue
                st = a["state"]
                out = a.get("outcome") or ""
                ts = a.get("attempted_at") if a.get("attempted_at") is not None else a.get("created_at") or 0
                ctx = a.get("context") if isinstance(a.get("context"), dict) else {}
                flt = ctx.get("floating_windows") if isinstance(ctx.get("floating_windows"), dict) else {}
                sigs = set(ctx.get("signals") or ())
                if rolling_only:
                    if not flt or (sigs & {"manual", "redeemed"}):
                        continue
                    ok_row = (
                        (st in ("dispatching", "observe") and out not in ("failed", "invalid_model"))
                        or (ts >= cutoff and (
                            (st == "done" and out in ("sent", "uncertain", "unstarted_retry", "unstarted_limit"))
                            or (st == "closed" and (
                                out in ("sent", "uncertain", "unstarted_retry", "unstarted_limit")
                                or ((a.get("attempts") or 0) > 0 and out not in (
                                    "failed", "invalid_model", "retry_closed", "mode_filtered", "target_removed", "disabled",
                                ))
                            ))
                        ))
                    )
                else:
                    ok_row = (
                        st in ("dispatching", "observe")
                        or (ts >= cutoff and (
                            bool(flt)
                            or (st == "done" and out == "uncertain")
                            or (st == "closed" and (
                                out in ("sent", "uncertain", "unstarted_limit")
                                or ((a.get("attempts") or 0) > 0 and out not in (
                                    "unstarted_retry", "failed", "invalid_model", "retry_closed",
                                    "mode_filtered", "target_removed", "disabled",
                                ))
                            ))
                        ))
                    )
                if ok_row:
                    rows.append(copy.deepcopy(a))
            rows.sort(
                key=lambda a: (
                    a.get("attempted_at") if a.get("attempted_at") is not None else a.get("created_at") or 0,
                    a["id"],
                ),
                reverse=True,
            )
            return FakeCursor(rows)
        if s.startswith("SELECT outcome,attempted_at FROM actions"):
            acct, gen, target, cutoff = args
            rows = [copy.deepcopy(a) for a in self.actions.values() if (a["account"], a["generation"], a["kind"], a["target"])
                    == (acct, gen, "wake", target) and "floating_windows" in a["context"]
                    and a["attempted_at"] is not None and a["attempted_at"] >= cutoff]
            return FakeCursor(sorted(rows, key=lambda a: (a["attempted_at"], a["id"]), reverse=True)[:3])
        if s.startswith("SELECT target, context FROM actions") and "context ? 'covered_pending'" in s:
            acct, gen, min_at = args
            rows = [
                {"target": a["target"], "context": copy.deepcopy(a.get("context") or {})}
                for a in sorted(self.actions.values(), key=lambda x: x["id"])
                if a["account"] == acct and a["generation"] == gen and a["kind"] == "wake"
                and isinstance(a.get("context"), dict) and "covered_pending" in a["context"]
                and (
                    (a["state"] in ("dispatching", "observe") and (a.get("outcome") or "") not in ("failed", "invalid_model"))
                    or (a["state"] in ("done", "closed") and (
                        a.get("outcome") in ("sent", "uncertain")
                        or (a["state"] == "closed" and (a.get("attempts") or 0) > 0
                            and (a.get("outcome") or "") not in ("unstarted_retry", "failed", "invalid_model"))
                    ) and a.get("attempted_at") is not None and a["attempted_at"] >= min_at)
                )
            ]
            return FakeCursor(rows)
        if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s" in s and "attempted_at >=" in s:
            if "COUNT(*)" in s and len(args) == 9:
                nm1, _nm2, cd_cut, nm3, _nm4, acct, gen, grp, cutoff = args
                matched = [
                    a for a in self.actions.values()
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "wake" and a["target"] == grp
                    and (a["state"] in ("pending", "dispatching", "observe")
                         or (a.get("attempted_at") is not None and a["attempted_at"] >= cutoff))
                ]
                done_n = sum(
                    1 for a in matched
                    if a["state"] in ("pending", "dispatching", "observe")
                    or (a["state"] == "done" and (a.get("outcome") or "") not in ("unstarted_retry", "invalid_model", "failed"))
                    or (a["state"] == "closed" and (
                        a.get("outcome") in ("sent", "uncertain", "unstarted_limit")
                        or ((a.get("attempts") or 0) > 0
                            and (a.get("outcome") or "") not in ("unstarted_retry", "invalid_model", "failed"))
                    ))
                )
                retry_n = sum(1 for a in matched if a["state"] == "done" and a.get("outcome") in ("unstarted_retry", "failed"))
                same_invalid_n = sum(
                    1 for a in matched
                    if a["state"] == "done" and a.get("outcome") == "invalid_model"
                    and nm1 != "" and ((a.get("context") or {}).get("model") or "") == nm1
                )
                total_invalid_n = sum(1 for a in matched if a["state"] == "done" and a.get("outcome") == "invalid_model")
                recent_fail_n = sum(
                    1 for a in matched
                    if a["state"] == "done" and a.get("attempted_at") is not None and a["attempted_at"] >= cd_cut
                    and (a.get("outcome") == "failed" or (
                        a.get("outcome") == "invalid_model"
                        and (nm3 == "" or ((a.get("context") or {}).get("model") or "") == nm3)
                    ))
                )
                return FakeCursor([{
                    "done_n": done_n, "retry_n": retry_n,
                    "same_invalid_n": same_invalid_n, "total_invalid_n": total_invalid_n,
                    "recent_fail_n": recent_fail_n,
                }])
            acct, gen, grp, cutoff = args
            matched = [
                a for a in self.actions.values()
                if a["account"] == acct and a["generation"] == gen and a["kind"] == "wake" and a["target"] == grp
                and (a["state"] in ("pending", "dispatching", "observe") or (a.get("attempted_at") or 0) >= cutoff)
            ]
            if "COUNT(*)" in s:
                done_n = sum(
                    1 for a in matched
                    if a["state"] in ("pending", "dispatching", "observe") or (a.get("outcome") or "") != "unstarted_retry"
                )
                retry_n = sum(1 for a in matched if a.get("outcome") == "unstarted_retry")
                return FakeCursor([{"done_n": done_n, "retry_n": retry_n}])
            return FakeCursor([{"ok": 1}] if matched else [])
        if s.startswith("UPDATE actions SET state='verify',outcome='observed_redeemed',due_at=%s"):
            at, name, gen, redeemed = args
            for a in self.actions.values():
                if ((a["account"], a["generation"], a["kind"]) == (name, gen, "redeem")
                        and a["target"] in redeemed and a["state"] in ("pending", "dispatching", "expired")):
                    a.update(state="verify", outcome="observed_redeemed", due_at=at)
            return FakeCursor([])
        if "UPDATE actions SET state=CASE WHEN expires<=%s" in s:
            at_1, at_2, acct, gen, avail_ids = args
            avail_set = set(avail_ids)
            updated = []
            for a in self.actions.values():
                if (a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem"
                        and a["state"] == "pending" and a["target"] not in avail_set):
                    exp = a.get("expires")
                    a["state"] = "expired" if exp is not None and exp <= at_1 else "done"
                    a["outcome"] = "expired" if exp is not None and exp <= at_2 else "observed_redeemed"
                    updated.append({"target": a["target"], "outcome": a["outcome"]})
            return FakeCursor(updated)
        if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s" in s and "state IN ('pending','dispatching','observe')" in s:
            rows = [copy.deepcopy(a) for a in sorted(self.actions.values(), key=lambda x: x["id"], reverse=True)
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "wake" and a["target"] == args[2]
                    and a["state"] in ("pending", "dispatching", "observe")]
            return FakeCursor(rows[:1])
        if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,context)"):
            acct, gen, group, key, req, due, created, ctx = args
            for a in self.actions.values():
                if (a["account"], a["generation"], a["kind"], a["event_key"]) == (acct, gen, "wake", key):
                    return FakeCursor([])
                if a["kind"] == "wake" and a["state"] == "pending" and (a["account"], a["generation"], a["target"]) == (acct, gen, group):
                    return FakeCursor([])
            self._seq += 1
            self.actions[self._seq] = {
                "id": self._seq, "account": acct, "generation": gen, "kind": "wake", "target": group,
                "event_key": key, "request_id": req, "state": "pending", "due_at": due, "expires": None,
                "created_at": created, "attempts": 0, "attempted_at": None, "outcome": None,
                "context": copy.deepcopy(ctx), "evidence": {},
            }
            return FakeCursor([{"id": self._seq}] if "RETURNING id" in s else [])
        if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,expires,context) VALUES(%s,%s,'redeem'"):
            acct, gen, card_id, key, req, due, created, expiry, ctx_patch, eligibility = args
            patch = copy.deepcopy(ctx_patch) if isinstance(ctx_patch, dict) else {}
            for a in self.actions.values():
                if (a["account"], a["generation"], a["kind"], a["event_key"]) == (acct, gen, "redeem", key):
                    if a["state"] == "pending":
                        a["expires"] = expiry
                        if not a["attempts"] or a["context"].get("eligibility") != eligibility:
                            a["due_at"] = due
                        else:
                            a["due_at"] = max(due, min(a["due_at"], expiry))
                        a["context"].pop("smart_reason", None)
                        a["context"].pop("smart_redeem", None)
                        a["context"].update(patch)
                    return FakeCursor([])
            self._seq += 1
            self.actions[self._seq] = {
                "id": self._seq, "account": acct, "generation": gen, "kind": "redeem", "target": card_id,
                "event_key": key, "request_id": req, "state": "pending", "due_at": due, "expires": expiry,
                "created_at": created, "attempts": 0, "attempted_at": None, "outcome": None,
                "context": copy.deepcopy(patch), "evidence": {},
            }
            return FakeCursor([])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND state IN ('dispatching','observe')" in s:
            rows = [copy.deepcopy(a) for a in self.actions.values()
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "wake" and a["state"] in ("dispatching", "observe")]
            return FakeCursor(rows)
        if s.startswith("UPDATE actions SET state=%s,outcome=%s,evidence=%s,context=%s,due_at=%s WHERE id=%s"):
            state, outcome, ev, ctx, due, aid = args
            self.actions[aid].update(
                state=state, outcome=outcome, evidence=copy.deepcopy(ev), context=copy.deepcopy(ctx), due_at=due,
            )
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state=%s,outcome=%s,evidence=%s,due_at=%s WHERE id=%s"):
            state, outcome, ev, due, aid = args
            self.actions[aid].update(state=state, outcome=outcome, evidence=copy.deepcopy(ev), due_at=due)
            return FakeCursor([])
        if "UPDATE actions SET state='expired'" in s and "expires<=%s" in s:
            acct, gen, at = args
            for a in self.actions.values():
                if (a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem"
                        and a["expires"] is not None and a["expires"] <= at
                        and a["state"] in ("pending", "dispatching")):
                    a["state"] = "expired"
                    a["outcome"] = a["outcome"] or "expired"
            return FakeCursor([])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='redeem' AND state IN ('pending','dispatching') AND due_at<=%s" in s:
            acct, gen, at, auto = args
            rows = [copy.deepcopy(a) for a in sorted(self.actions.values(), key=lambda x: (x["expires"] is None, x["expires"], x["id"]))
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem"
                    and a["state"] in ("pending", "dispatching") and a["due_at"] <= at
                    and (auto or (a["state"] == "dispatching" and a["outcome"] == "uncertain"))]
            return FakeCursor(rows[:1])
        if s.startswith("SELECT due_at FROM actions WHERE account=%s AND generation=%s") and "id<>%s" in s:
            name, gen, aid = args
            rows = [copy.deepcopy(a) for a in self.actions.values() if a["account"] == name and a["generation"] == gen
                    and a["kind"] == "redeem" and a["id"] != aid and a["state"] in ("dispatching", "verify")]
            return FakeCursor(sorted(rows, key=lambda a: a["due_at"])[:1])
        if s.startswith("UPDATE actions SET due_at=%s,outcome=%s,context=%s WHERE id=%s"):
            due, out_val, ctx, aid = args
            self.actions[aid].update(due_at=due, outcome=out_val, context=copy.deepcopy(ctx))
            return FakeCursor([])
        if s.startswith("UPDATE actions SET due_at=%s,context=%s WHERE id=%s"):
            due, ctx, aid = args
            self.actions[aid].update(due_at=due, context=copy.deepcopy(ctx))
            return FakeCursor([])
        if s.startswith("UPDATE actions SET due_at=%s WHERE id=%s"):
            due, aid = args
            self.actions[aid]["due_at"] = due
            return FakeCursor([])
        if s.startswith("UPDATE actions SET due_at=%s,outcome='waiting_model' WHERE id=%s"):
            due, aid = args
            self.actions[aid].update(due_at=due, outcome="waiting_model")
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='dispatching',request_id=%s,attempts=attempts+1, attempted_at=%s,due_at=%s,expires=%s"):
            req, at, due, exp, ctx, aid = args
            a = self.actions[aid]
            a.update(state="dispatching", request_id=req, attempts=a["attempts"] + 1,
                     attempted_at=at, due_at=due, expires=exp, outcome="uncertain", context=copy.deepcopy(ctx))
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='dispatching',request_id=%s"):
            req, at, due, ctx, aid = args
            a = self.actions[aid]
            a.update(state="dispatching", request_id=req, attempts=a["attempts"] + 1,
                     attempted_at=at, due_at=due, outcome="uncertain", context=copy.deepcopy(ctx))
            return FakeCursor([])
        if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,expires,attempts"):
            acct, gen, card_id, key, req, due, created, expiry, attempted, ctx = args
            self._seq += 1
            self.actions[self._seq] = {
                "id": self._seq, "account": acct, "generation": gen, "kind": "redeem", "target": card_id,
                "event_key": key, "request_id": req, "state": "dispatching", "due_at": due, "expires": expiry,
                "created_at": created, "attempts": 1, "attempted_at": attempted, "outcome": "uncertain",
                "context": copy.deepcopy(ctx), "evidence": {},
            }
            return FakeCursor([{"id": self._seq}])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='redeem' AND event_key=%s" in s:
            acct, gen, key = args
            rows = [copy.deepcopy(a) for a in self.actions.values()
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem" and a["event_key"] == key]
            return FakeCursor(rows[:1])
        if s.startswith("UPDATE actions SET state='verify',outcome='observed_redeemed',context=%s WHERE id=%s"):
            ctx, aid = args
            self.actions[aid].update(state="verify", outcome="observed_redeemed", context=copy.deepcopy(ctx))
            return FakeCursor([])
        if s.startswith("SELECT id,state,outcome,context,evidence FROM actions WHERE account=%s"):
            acct, gen, grp = args
            rows = [copy.deepcopy(a) for a in sorted(self.actions.values(), key=lambda x: x["id"], reverse=True)
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "wake" and a["target"] == grp]
            return FakeCursor(rows[:1])
        if s.startswith("SELECT state,outcome,evidence FROM actions WHERE id=%s"):
            row = self.actions.get(args[0])
            return FakeCursor([copy.deepcopy(row)] if row else [])
        if s.startswith("UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s"):
            state, outcome, due, aid = args
            self.actions[aid].update(state=state, outcome=outcome, due_at=due)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='done',evidence=%s WHERE id=%s"):
            ev, aid = args
            self.actions[aid].update(state="done", evidence=copy.deepcopy(ev))
            return FakeCursor([])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND state='pending' ORDER BY id" in s:
            rows = [copy.deepcopy(a) for a in sorted(self.actions.values(), key=lambda x: x["id"])
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "wake" and a["state"] == "pending"]
            return FakeCursor(rows)
        if s.startswith("UPDATE actions SET state='dispatching',attempts=attempts+1"):
            at, due, ctx, aid = args
            a = self.actions[aid]
            a.update(state="dispatching", attempts=a["attempts"] + 1, attempted_at=at, due_at=due,
                     context=copy.deepcopy(ctx), outcome=None)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='observe',outcome=%s, context=COALESCE(context,'{}'::jsonb) || %s::jsonb WHERE id=%s"):
            outcome, patch, aid = args
            patch_dict = getattr(patch, "obj", patch)
            a = self.actions[aid]
            ctx = copy.deepcopy(a.get("context") or {})
            ctx.update(copy.deepcopy(patch_dict) or {})
            a.update(state="observe", outcome=outcome, context=ctx)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='observe',outcome=%s WHERE id=%s"):
            outcome, aid = args
            self.actions[aid].update(state="observe", outcome=outcome)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='done',outcome='failed' WHERE id=%s"):
            self.actions[args[0]].update(state="done", outcome="failed")
            return FakeCursor([])
        if s.startswith("UPDATE actions SET context=%s,due_at=%s WHERE id=%s"):
            ctx, due, aid = args
            self.actions[aid].update(context=copy.deepcopy(ctx), due_at=due)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET context=%s WHERE id=%s"):
            ctx, aid = args
            self.actions[aid]["context"] = copy.deepcopy(ctx)
            return FakeCursor([])
        if s.startswith("SELECT MIN(due_at) AS due FROM actions"):
            acct, gen, redeem_on, wake_on = args
            dues = [
                a["due_at"] for a in self.actions.values()
                if a["account"] == acct and a["generation"] == gen
                and a["state"] in ("pending", "dispatching", "observe", "verify")
                and ((a["kind"] == "redeem" and (redeem_on or
                      (a["state"] == "dispatching" and a["outcome"] == "uncertain") or a["state"] == "verify"))
                     or (a["kind"] == "wake" and (wake_on or a["state"] != "pending")))
            ]
            return FakeCursor([{"due": min(dues) if dues else None}])
        if "UPDATE actions SET state='closed',outcome='target_removed' WHERE account=%s" in s:
            account, targets = args
            closed_rows = []
            for row in self.actions.values():
                if row["account"] == account and row["kind"] == "wake" and row["state"] == "pending" and row["target"] not in targets:
                    row.update(state="closed", outcome="target_removed")
                    closed_rows.append(copy.deepcopy(row))
            return FakeCursor(closed_rows)
        if s.startswith("UPDATE actions SET state='closed', outcome='mode_filtered' WHERE id=%s") or s.startswith("UPDATE actions SET state='closed',outcome='mode_filtered' WHERE id=%s"):
            if args[0] in self.actions:
                self.actions[args[0]].update(state="closed", outcome="mode_filtered")
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='closed',outcome='target_removed' WHERE id=%s"):
            if args[0] in self.actions:
                self.actions[args[0]].update(state="closed", outcome="target_removed")
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='closed',outcome='disabled' WHERE account=%s"):
            closed_rows = []
            for row in self.actions.values():
                if row["account"] == args[0] and row["kind"] == "wake" and row["state"] == "pending":
                    row.update(state="closed", outcome="disabled")
                    closed_rows.append(copy.deepcopy(row))
            return FakeCursor(closed_rows)
        if s.startswith("UPDATE actions SET state='closed',outcome=COALESCE(outcome,'profile_replaced') WHERE account=%s AND generation<>%s"):
            acct, new_gen = args
            for row in self.actions.values():
                if row["account"] == acct and row["generation"] != new_gen and row["state"] in ("pending", "dispatching", "observe", "verify"):
                    row.update(state="closed", outcome=row.get("outcome") or "profile_replaced")
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='closed', outcome=COALESCE(outcome, %s) WHERE account=%s AND state IN ('pending','dispatching','observe','verify')"):
            out_val, acct = args
            closed_rows = []
            for row in self.actions.values():
                if row["account"] == acct and row["state"] in ("pending", "dispatching", "observe", "verify"):
                    row.update(state="closed", outcome=row.get("outcome") or out_val)
                    closed_rows.append(copy.deepcopy(row))
            return FakeCursor(closed_rows)
        if (s.startswith("UPDATE actions SET state='closed', outcome=COALESCE(outcome, 'account_trashed') WHERE account=%s")
                or s.startswith("UPDATE actions SET state='closed',outcome=COALESCE(outcome,'account_unavailable') WHERE account=%s")):
            out_val = "account_trashed" if "account_trashed" in s else "account_unavailable"
            acct = args[0]
            closed_rows = []
            for row in self.actions.values():
                if row["account"] == acct and row["state"] in ("pending", "dispatching", "observe", "verify"):
                    row.update(state="closed", outcome=row.get("outcome") or out_val)
                    closed_rows.append(copy.deepcopy(row))
            return FakeCursor(closed_rows)
        if s.startswith("UPDATE actions SET state='closed',outcome=COALESCE(outcome,'auth_required') WHERE account=%s AND kind='wake' AND state='pending'"):
            acct = args[0]
            closed_rows = []
            for row in self.actions.values():
                if row["account"] == acct and row["kind"] == "wake" and row["state"] == "pending":
                    row.update(state="closed", outcome=row.get("outcome") or "auth_required")
                    closed_rows.append(copy.deepcopy(row))
            return FakeCursor(closed_rows)
        if "pg_advisory_xact_lock(" in s or "pg_advisory_lock(" in s or "pg_advisory_unlock(" in s or s == "NOTIFY quota_refresh_wakeup":
            return FakeCursor([])
        if "pg_try_advisory_lock(" in s:
            return FakeCursor([{"ok": True}])
        if "SELECT 1 AS ok FROM actions WHERE account=%s AND generation=%s AND kind='redeem'" in s:
            acct, gen, start, end = args
            hit = any(a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem"
                      and (a["state"] in ("dispatching", "verify") or a["outcome"] in ("reset", "alreadyRedeemed", "already_used", "observed_redeemed"))
                      and (a["attempted_at"] if a["attempted_at"] is not None else a["created_at"]) >= start
                      and (a["attempted_at"] if a["attempted_at"] is not None else a["created_at"]) <= end
                      for a in self.actions.values())
            return FakeCursor([{"ok": 1}] if hit else [])
        if s.startswith("SELECT 1 AS c FROM probe_policies WHERE provider=%s"):
            row = self.probe_policies.get(args[0])
            active = bool(row and isinstance(row.get("state"), dict) and "stage" in row["state"])
            return FakeCursor([{"c": 1}] if active else [])
        if s == "SELECT provider FROM probe_policies WHERE enabled ORDER BY provider":
            return FakeCursor([{"provider": p} for p in sorted(self.probe_policies)
                               if self.probe_policies[p]["enabled"]])
        if s in (
            "SELECT 1 FROM accounts WHERE enabled AND runner=%s AND provider=%s LIMIT 1",
            "SELECT 1 FROM accounts WHERE enabled AND trashed_at IS NULL AND runner=%s AND provider=%s LIMIT 1",
        ):
            return FakeCursor([{"ok": 1}] if any(a["enabled"] and not a.get("trashed_at") and (a["runner"], a["provider"]) == args
                                                  for a in self.accounts.values()) else [])
        if s.startswith("SELECT * FROM probe_policies WHERE provider=%s"):
            row = self.probe_policies.get(args[0])
            return FakeCursor([copy.deepcopy(row)] if row else [])
        if s.startswith("INSERT INTO probe_policies(provider)"):
            prov = args[0]
            row = self.probe_policies.setdefault(prov, {
                "provider": prov, "enabled": True, "probe_seconds": 600,
                "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
            })
            return FakeCursor([copy.deepcopy(row)])
        if s.startswith("INSERT INTO probe_policies(provider,enabled,probe_seconds,min_probe_seconds,accel_ratios)"):
            prov, en, ps, mps, ratios = args
            row = self.probe_policies.setdefault(prov, {"provider": prov, "last_probe_at": 0, "state": {}})
            row.update(enabled=en, probe_seconds=ps, min_probe_seconds=mps, accel_ratios=list(ratios))
            if not en:
                row["state"] = {}
            return FakeCursor([])
        if s.startswith("UPDATE probe_policies SET last_probe_at=%s WHERE provider=%s"):
            at_val, prov = args
            self.probe_policies[prov]["last_probe_at"] = at_val
            return FakeCursor([])
        if s.startswith("UPDATE probe_policies SET state='{}'::jsonb, last_probe_at=%s WHERE provider=%s"):
            at_val, prov = args
            self.probe_policies[prov].update(state={}, last_probe_at=at_val)
            return FakeCursor([])
        if s.startswith("UPDATE probe_policies SET state='{}'::jsonb WHERE provider=%s"):
            self.probe_policies[args[0]]["state"] = {}
            return FakeCursor([])
        if s.startswith("SELECT 1 AS ok FROM accounts WHERE enabled AND trashed_at IS NULL AND provider=%s AND name<>%s"):
            if "NOT (name=ANY(%s::text[]))" in s:
                prov, trig, excl = args
                excl_set = set(excl or ())
            else:
                prov, trig = args
                excl_set = set()
            hit = any(
                a.get("enabled") and not a.get("trashed_at") and a.get("provider") == prov
                and a.get("name") != trig and a.get("name") not in excl_set and a.get("status") in ("ready", "retry")
                for a in self.accounts.values()
            )
            return FakeCursor([{"ok": 1}] if hit else [])
        if s.startswith("UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s"):
            st, at_val, prov = args
            self.probe_policies[prov].update(state=copy.deepcopy(st), last_probe_at=at_val)
            return FakeCursor([])
        if s.startswith("UPDATE probe_policies SET state=%s WHERE provider=%s"):
            st, prov = args
            self.probe_policies[prov]["state"] = copy.deepcopy(st)
            return FakeCursor([])
        if (s.startswith("SELECT a.name, COALESCE(a.identity->>")
                or s.startswith("SELECT name, COALESCE(identity->>")
                or s.startswith("SELECT name,runner,COALESCE(probe_reset_at,min_reset_at)")
                or s.startswith("SELECT name,runner,min_reset_at FROM accounts")
                or s.startswith("SELECT name,runner FROM accounts")):
            prov = args[0]
            rows = [a for a in self.accounts.values() if a.get("enabled") and not a.get("trashed_at") and a["provider"] == prov]
            if "name<>%s" in s:
                if "a.probe_priority=%s" in s:
                    _, trigger, prio, cutoff, trig_ws, trig_plan, limit = args
                else:
                    _, trigger, cutoff, trig_ws, trig_plan, limit = args
                    prio = 0
                rows = [
                    a for a in rows
                    if a["name"] != trigger and a.get("status") in ("ready", "retry")
                    and a.get("probe_priority") == prio and (self._effective_reset(a) or 0) > cutoff
                ]
                rows.sort(key=lambda a: (
                    (((a.get("identity") or {}).get("workspace") or "")).lower() == (trig_ws or ""),
                    (a.get("plan_tag") or "") == (trig_plan or ""),
                    a["probe_priority"],
                    a.get("last_seen") is None,
                    a.get("last_seen"),
                    a["name"],
                ))
                out = []
                for a in rows[:limit]:
                    sid = a.get("last_snapshot")
                    sdata = self.snapshots[sid]["data"] if sid in self.snapshots and isinstance(self.snapshots[sid].get("data"), dict) else {}
                    out.append(dict(
                        copy.deepcopy(a),
                        ws=(a.get("identity") or {}).get("workspace") or "",
                        usr=(a.get("identity") or {}).get("user") or "",
                        min_reset_at=self._effective_reset(a),
                        ws_source=sdata.get("workspace_source") or "",
                        ws_name=sdata.get("workspace_name") or "",
                        email=sdata.get("email") or "",
                        user_source=sdata.get("user_source") or "",
                    ))
                return FakeCursor(out)
            if "min_reset_at)>" in s or "min_reset_at>" in s:
                _, cutoff, excluded = args
                return FakeCursor([
                    dict(copy.deepcopy(a), min_reset_at=self._effective_reset(a))
                    for a in rows
                    if a["name"] not in excluded and a.get("status") in ("ready", "retry")
                    and a.get("probe_priority") is not None and (self._effective_reset(a) or 0) > cutoff
                ])
            return FakeCursor([
                dict(copy.deepcopy(a), min_reset_at=self._effective_reset(a))
                for a in rows if a["name"] in args[1]
            ])
        if s.startswith("WITH initial_checks AS ("):
            first, provider, excluded = args
            rows = sorted((a for a in self.accounts.values() if a["enabled"] and not a.get("trashed_at") and a["provider"] == provider
                           and a["name"] not in excluded and a.get("status") in ("ready", "retry")
                           and ((a["wake"] and a.get("targets") != {}) or (provider == "codex" and a["redeem"]))),
                          key=lambda a: (a["runner"], a["last_seen"] is None, a["last_seen"], a["name"]))
            deadlines, updated = {}, []
            for row in rows:
                runner = row["runner"]
                due = deadlines.get(runner, first)
                deadlines[runner] = due + 1
                if row["due_at"] > due:
                    row["due_at"] = due
                    updated.append({"name": row["name"]})
            return FakeCursor(updated)
        if s.startswith("WITH targets AS ( SELECT name, CASE WHEN"):
            initial, at, spread, fallback, interval, prov, runner, names = args
            rows = sorted((a for a in self.accounts.values() if a["name"] in names and a["enabled"] and
                           a["provider"] == prov and a["runner"] == runner and a["status"] in ("ready", "retry")),
                          key=lambda a: a["name"])
            for i, a in enumerate(rows):
                last = a["last_seen"] if a["last_seen"] is not None else fallback
                deadline = at + i % spread if initial else last + interval
                a["due_at"] = min(a["due_at"], deadline)
            return FakeCursor([])
        if (s.startswith("SELECT MAX(last_seen) AS seen, MIN(due_at) AS due")
                or s.startswith("SELECT name FROM accounts WHERE enabled AND runner=%s AND provider=%s")
                or s.startswith("SELECT name FROM accounts WHERE enabled AND trashed_at IS NULL AND runner=%s AND provider=%s")):
            runner, provider, cutoff = args
            rows = [a for a in self.accounts.values() if a["runner"] == runner and a["provider"] == provider
                    and a["enabled"] and not a.get("trashed_at") and a.get("status") in ("ready", "retry")
                    and a.get("probe_priority") is not None and (self._effective_reset(a) or 0) > cutoff]
            if s.startswith("SELECT MAX"):
                return FakeCursor([{"seen": max((a["last_seen"] for a in rows if a["last_seen"] is not None), default=None),
                                    "due": min((a["due_at"] for a in rows), default=None)}])
            return FakeCursor(sorted(rows, key=lambda a: (a["probe_priority"], a["last_seen"] is None,
                                                          a["last_seen"], a["name"]))[:1])
        if s.startswith("SELECT outcome, trigger_account, verifier_account, confirmed_at, detail FROM global_reset_events WHERE id=%s"):
            row = self.event_rows.get(args[0])
            return FakeCursor([copy.deepcopy(row)] if row else [])
        if s.startswith("INSERT INTO global_reset_events"):
            self._event_seq += 1
            event_id = self._event_seq
            if len(args) == 8:
                prov, det_at, conf_at, outc, trig, ver, aff, det = args
            elif len(args) == 6:
                prov, det_at, conf_at, outc, trig, det = args
                ver, aff = None, 1
            elif len(args) == 5:
                prov, det_at, conf_at, trig, det = args
                outc = "single_account_early_reset"
                ver, aff = None, 1
            else:
                raise AssertionError(f"Unexpected global_reset_events INSERT args: {len(args)} in {s}")
            self.event_rows[event_id] = {
                "id": event_id, "provider": prov, "detected_at": det_at, "confirmed_at": conf_at,
                "outcome": outc, "trigger_account": trig, "verifier_account": ver,
                "affected_accounts": aff, "detail": copy.deepcopy(det),
            }
            self._sync_event_views()
            return FakeCursor([{"id": event_id}])
        if s.startswith("UPDATE global_reset_events SET outcome='confirmed_global_reset', confirmed_at=%s, verifier_account=%s, affected_accounts=%s, detail=%s WHERE id=%s"):
            conf_at, ver, affected, detail_doc, event_id = args
            if event_id in self.event_rows:
                self.event_rows[event_id].update(
                    outcome="confirmed_global_reset",
                    confirmed_at=conf_at,
                    verifier_account=ver,
                    affected_accounts=affected,
                    detail=copy.deepcopy(detail_doc),
                )
                self._sync_event_views()
            return FakeCursor([])
        if s.startswith("UPDATE global_reset_events SET affected_accounts=%s, detail=%s WHERE id=%s"):
            affected, detail_doc, event_id = args
            if event_id in self.event_rows:
                self.event_rows[event_id]["affected_accounts"] = affected
                self.event_rows[event_id]["detail"] = copy.deepcopy(detail_doc)
                self._sync_event_views()
            return FakeCursor([])
        if s.startswith("UPDATE global_reset_events SET affected_accounts=%s"):
            affected, names, event_id = args
            if event_id in self.event_rows:
                self.event_rows[event_id]["affected_accounts"] = affected
                self.event_rows[event_id]["detail"]["settled_accounts"] = list(names)
                self._sync_event_views()
            return FakeCursor([])
        raise AssertionError(f"Unhandled SQL in test double: {s}")


def _snap(p_rem, p_reset, s_rem=0.7, s_reset=500000, *, cards=(), workspace="ws_1", workspace_name="Team"):
    return {
        "groups": {"codex": {"windows": {
            "primary": {"label": "300 min", "minutes": 300, "remaining": p_rem, "unit": "fraction", "reset": p_reset, "disabled": False},
            "secondary": {"label": "10080 min", "minutes": 10080, "remaining": s_rem, "unit": "fraction", "reset": s_reset, "disabled": False},
        }, "blocked": False, "blocked_until": None, "model": "gpt-5"}},
        "allowed": True,
        "identity": {"user": "u1", "workspace": workspace},
        "email": "u1@example.com",
        "workspace_name": workspace_name,
        "plan": "pro",
        "cards": list(cards),
        "card_count": len(cards),
        "card_details": True,
        "models": [{
            "id": "gpt-6-luna",
            "name": "GPT-6 Luna",
            "hidden": False,
            "flags": [],
            "tiers": ["default"],
            "efforts": ["low", "medium", "high"],
        }],
    }


def _synced_codex_book(sample_snap):
    from datetime import datetime, timezone
    today = datetime.now(timezone.utc).date()
    cat_hash = catalog.catalog_fingerprint(sample_snap)
    return {
        "release": catalog.app_release(),
        "wanted": "stamp-sync",
        "day": today,
        "checked_at": 100,
        "catalog_hashes": [cat_hash],
        "errors": {},
        "sources": {
            "openai": {
                "stamp": "stamp-sync",
                "urls": [pricing.OPENAI],
                "rates": {"gpt-6-luna": {"standard": {"input": "0.10", "output": "0.50"}}},
                "flags": {},
            }
        },
    }


def _agy_snap(rem_5h, rst_5h, rem_wk, rst_wk):
        return {
            "groups": {
                "Gemini Models": {
                    "windows": {
                        "gemini-5h/5h": {"label": "5h", "minutes": None, "remaining": rem_5h, "unit": "fraction", "reset": rst_5h, "disabled": False},
                        "gemini-weekly/weekly": {"label": "weekly", "minutes": None, "remaining": rem_wk, "unit": "fraction", "reset": rst_wk, "disabled": False},
                    },
                    "blocked": False,
                    "blocked_until": None,
                    "model": None,
                    "members": ["Gemini 4 Hydrogen"],
                }
            },
            "allowed": True,
            "identity": {"user": "pro@example.com"},
            "email": "pro@example.com",
            "workspace_name": None,
            "plan": "g1-pro-tier",
            "cards": [],
            "card_count": None,
            "card_details": False,
            "models": [{"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)"}],
        }



def _agy_account():
    return {
        "name": "antigravity_pro", "provider": "antigravity", "runner": "local",
        "label": "", "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
        "poll_seconds": 300, "lead_seconds": 300, "targets": {"Gemini Models": "gemini-4-hydrogen-low"},
        "identity": {"user": "pro@example.com"}, "generation": "g1", "last_snapshot": None,
        "last_seen": None, "due_at": 0, "status": "ready", "error": None, "failures": 0,
    }


class ProbeWaveTests(unittest.TestCase):
    class _SyncPrevious(dict):
        def __init__(self, db, *a, **kw):
            super().__init__(*a, **kw)
            self._db = db

        def __setitem__(self, name, doc):
            super().__setitem__(name, doc)
            row = self._db.accounts.get(name)
            if row is not None and isinstance(doc, dict):
                self._db._seq += 1
                sid = self._db._seq
                self._db.snapshots[sid] = {
                    "id": sid,
                    "account": name,
                    "generation": row.get("generation") or "g1",
                    "at": int(row.get("last_seen") or 0),
                    "reason": "poll",
                    "data": copy.deepcopy(doc),
                }
                row["last_snapshot"] = sid

    def fleet(self, count, *, probe_seconds=600, min_probe_seconds=60, accel_ratios=(0.25, 0.5), reset_at=20000):
        rows = [{
            "name": f"a{i:02d}", "provider": "codex", "runner": f"r{i % 2}", "generation": "g1",
            "enabled": True, "status": "ready", "wake": True, "redeem": False, "targets": None,
            "identity": {"user": f"u{i}", "workspace": f"w{i}"}, "plan_tag": "PRO", "probe_priority": 0,
            "min_reset_at": reset_at, "probe_reset_at": reset_at, "last_seen": 100 + i, "due_at": 9000,
        } for i in range(count)]
        self.db = FakeDB(rows[0])
        self.db.accounts.update({r["name"]: r for r in rows[1:]})
        self.db.probe_policies["codex"] = {
            "provider": "codex",
            "enabled": True,
            "probe_seconds": probe_seconds,
            "min_probe_seconds": min_probe_seconds,
            "accel_ratios": list(accel_ratios),
            "last_probe_at": 0,
            "state": {},
        }
        self.previous = self._SyncPrevious(self.db)
        for r in rows:
            self.previous[r["name"]] = dict(
                _snap(0.4, reset_at, workspace=r["identity"]["workspace"]),
                identity=copy.deepcopy(r["identity"]),
            )

    @property
    def state(self):
        return self.db.probe_policies["codex"]["state"]

    def record(self, index, at, snap=None):
        from quota_refresh.db import snapshot_probe_summary
        from quota_refresh.quota import IdentityChanged, snapshot_observed_at, verified_identity
        name = f"a{index:02d}"
        row = self.db.accounts[name]
        doc = snap if snap is not None else self.previous[name]
        provider = row.get("provider") or "codex"
        pinned = row.get("identity") or {}
        try:
            who = verified_identity(provider, doc, pinned)
        except IdentityChanged:
            # Older tests often reuse `_snap(..., workspace=...)` whose default `user` is "u1" for `a00` ("u0").
            merged_ident = dict(doc.get("identity") or {})
            if pinned.get("user"):
                merged_ident["user"] = pinned["user"]
            who = verified_identity(provider, dict(doc, identity=merged_ident), pinned)
        due = probe.on_snapshot_recorded(self.db, dict(row, identity=who), self.previous[name], doc, row["last_seen"], at)
        plan, priority, reset, probe_reset = snapshot_probe_summary(
            provider, doc, at,
            targets=row.get("targets"), wake=row.get("wake", True), redeem=row.get("redeem", False),
            observed_at=snapshot_observed_at(doc, at),
        )
        row.update(identity=who, plan_tag=plan, probe_priority=priority, min_reset_at=reset, probe_reset_at=probe_reset, last_seen=at)
        self.previous[name] = doc
        return due

    def test_proportional_backoff_and_multi_hour_two_account_arrival(self):
        # User-customized ratios (0.2, 0.5) & min_probe_seconds=60 on probe_seconds=200:
        # step 0 = max(60, 40) = 60s (1-min floor!), step 1 = 100s, step 2+ = 200s base.
        self.fleet(2, probe_seconds=200, min_probe_seconds=60, accel_ratios=(0.2, 0.5), reset_at=25000)
        restored = _snap(1, None, 1, None, workspace="w0")
        self.record(0, 1000, restored)
        self.assertTrue(self.state["census"])
        self.assertEqual(self.state["next_probe_at"], 1060)
        self.assertEqual(self.db.accounts["a01"]["due_at"], 0)

        # Negative reads follow user-configured tiers (step 1 -> 100s, step 2 -> 200s base, step 3 -> 200s)
        self.db.accounts["a01"]["due_at"] = 9000
        self.assertEqual(self.record(1, 1002), 1102)
        self.assertEqual(self.record(1, 1102), 1302)
        self.assertEqual(self.record(1, 1302), 1502)
        self.assertEqual(self.state["neg_checked"], {"a01": 1302})
        self.assertEqual(self.db.reset_events, [])

        # 3.5 hours later (t = 13600, well past old 30-min cap!), a01 receives OpenAI's staggered reset -> confirms!
        self.record(1, 13600, _snap(1, None, 1, None, workspace="w1"))
        total, detail = self.db.event_details[1]
        self.assertEqual((detail["verification"]["n_verifiers"], detail["verification"]["k_positive"]), (1, 1))
        self.assertEqual((total, detail["refreshed_accounts"]), (2, []))
        self.assertEqual(self.state["next_probe_at"], self.state["until"])

    def test_capped_panel_stratifies_workspaces_and_converges_without_fanout(self):
        self.fleet(80, reset_at=8000)
        # Put first 20 accounts in same workspace w0 with older last_seen; stratification still picks w20..w31!
        for i in range(20):
            self.db.accounts[f"a{i:02d}"]["identity"] = {"user": f"u{i}", "workspace": "w0"}
            self.previous[f"a{i:02d}"] = _snap(0.4, 8000, workspace="w0")
        self.record(0, 1000, _snap(1, None, workspace="w0"))
        panel = self.state["panel_order"]
        self.assertEqual(len(panel), probe.MAX_VERIFIERS)
        self.assertFalse(self.state["census"])
        self.assertTrue(all(self.db.accounts[n]["identity"]["workspace"] != "w0" for n in panel))
        # Only 1 verifier gets immediate due_at=0; all 67 non-panel accounts remain untouched at 9000
        self.assertEqual(sum(1 for n in panel if self.db.accounts[n]["due_at"] == 0), 1)
        self.assertTrue(all(r["due_at"] == 9000 for n, r in self.db.accounts.items() if n not in panel))
        for idx, n in enumerate(panel):
            self.record(int(n[1:]), 1005 + idx)
        self.assertEqual(self.state["stage"], "confirming")
        # Once the pre-reset window deadline (8000) passes with zero external arrivals, closes as isolated_single_account
        probe.evaluate_canary_probes(self.db, self.state["runner"], self.state["until"])
        self.assertEqual(self.state, {})
        self.assertIn("isolated_single_account", self.db.reset_events[0])

    def test_same_workspace_seats_require_external_workspace_for_global_reset(self):
        self.fleet(4, reset_at=9000)
        # a00 & a01 share workspace 'team_alpha'; a02 & a03 belong to 'team_beta' & 'team_gamma'
        for i, ws in ((0, "team_alpha"), (1, "team_alpha"), (2, "team_beta"), (3, "team_gamma")):
            self.db.accounts[f"a{i:02d}"]["identity"] = {"user": f"u{i}", "workspace": ws}
            self.previous[f"a{i:02d}"] = _snap(0.3, 9000, workspace=ws)
        self.record(0, 1000, _snap(1, None, workspace="team_alpha"))
        # Same-workspace seat a01 also resets -> recorded as workspace corroboration, NOT yet confirmed_global_reset!
        self.record(1, 1005, _snap(1, None, workspace="team_alpha"))
        self.assertEqual(self.state["stage"], "confirming")
        self.assertEqual(self.state["positive_verifiers"], ["a01"])
        self.assertEqual(self.db.reset_events, [])
        # If external workspaces never reset before horizon, closes as `workspace_reset` with affected_accounts=2
        probe.evaluate_canary_probes(self.db, self.state["runner"], self.state["until"])
        self.assertEqual(self.state, {})
        self.assertIn("workspace_reset", self.db.reset_events[0])

    def test_workspace_reset_confirmed_upgrades_to_confirmed_global_reset_on_external_full_account_once(self):
        from quota_refresh import alerts
        from quota_refresh.db import snapshot_summary_fields

        self.fleet(5, reset_at=15000)
        # a00, a01, a02 share team workspace 'ws_team' (consumed, probe_priority=0).
        for i in (0, 1, 2):
            self.db.accounts[f"a{i:02d}"]["identity"] = {"user": f"u{i}", "workspace": "ws_team"}
            self.previous[f"a{i:02d}"] = _snap(0.3, 15000, 0.7, 500000, workspace="ws_team", workspace_name="TeamA")
        # a03 (personal Plus, no workspace) and a04 (external workspace 'ws_other') are 100%/100% active non-floating!
        self.db.accounts["a03"].update(
            identity={"user": "u3", "workspace": ""}, plan_tag="PLUS", probe_priority=1, min_reset_at=15000,
        )
        self.previous["a03"] = dict(
            _snap(1.0, 15000, 1.0, 500000, workspace="", workspace_name=None),
            plan="plus", identity={"user": "u3", "workspace": ""},
        )
        self.db.accounts["a04"].update(
            identity={"user": "u4", "workspace": "ws_other"}, plan_tag="TEAM", probe_priority=1, min_reset_at=16000,
        )
        self.previous["a04"] = dict(
            _snap(1.0, 16000, 1.0, 510000, workspace="ws_other", workspace_name="TeamB"),
            plan="team", identity={"user": "u4", "workspace": "ws_other"},
        )
        # Verify summary priority: non-floating full active -> 1, floating unstarted -> None.
        self.assertEqual(snapshot_summary_fields("codex", self.previous["a03"], 1000)[1:], (1, 15000))
        self.assertEqual(probe.window_probe_priority(self.previous["a03"], 1000, provider="codex"), 1)
        a03_floating = dict(
            _snap(1.0, 1020 + 18000, 1.0, 1020 + 604800, workspace="", workspace_name=None),
            plan="plus", identity={"user": "u3", "workspace": ""},
        )
        self.assertEqual(snapshot_summary_fields("codex", a03_floating, 1020)[1:], (None, None))
        self.assertIsNone(probe.window_probe_priority(a03_floating, 1020, provider="codex"))
        self.assertEqual(probe.window_probe_priority(a03_floating, 1020), 1)

        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
            # 1) a00 & a01 (same workspace 'ws_team') reset -> workspace_reset_confirmed, no global alert yet.
            self.record(0, 1000, _snap(1.0, 19000, 1.0, 605800, workspace="ws_team", workspace_name="TeamA"))
            self.assertEqual(self.state["stage"], "confirming")
            self.record(1, 1005, _snap(1.0, 19005, 1.0, 605805, workspace="ws_team", workspace_name="TeamA"))
            self.assertEqual(self.state["stage"], "catching_up")
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            self.assertEqual(self.state["trigger_workspace"], "ws_team")
            self.assertIn("a03", self.state["baselines"])
            self.assertIn("a04", self.state["baselines"])
            self.assertEqual(self.db.reset_events[0][3], "workspace_reset_confirmed")
            self.assertEqual(notify_mock.call_count, 0)

            # 2) Same-workspace a02 resets -> stays workspace_reset_confirmed, still no global alert.
            self.record(2, 1010, _snap(1.0, 19010, 1.0, 605810, workspace="ws_team", workspace_name="TeamA"))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            self.assertEqual(self.db.reset_events[0][3], "workspace_reset_confirmed")
            self.assertEqual(notify_mock.call_count, 0)

            # 3) External-workspace 100%/100% active account a03 resets to floating -> auto-upgrades & alerts ONCE!
            self.record(3, 1020, a03_floating)
            self.assertEqual(self.state["outcome"], "confirmed_global_reset")
            self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
            self.assertEqual(self.db.reset_events[0][2], 1020)
            self.assertEqual(self.db.reset_events[0][5], "a03")
            self.assertEqual(self.db.reset_events[0][6], 4)
            self.assertEqual(self.db.event_details[1][0], 4)
            det_up = self.db.event_details[1][1]
            self.assertEqual(det_up["workspace_confirmed_at"], 1005)
            self.assertEqual(det_up["workspace_verifier_account"], "a01")
            self.assertEqual(det_up["global_confirmed_at"], 1020)
            self.assertEqual(det_up["global_verifier_account"], "a03")
            self.assertTrue(det_up["global_verifier_windows"])
            self.assertIn("a03", det_up["verification"]["positive_verifiers"])
            notify_mock.assert_called_once_with(
                self.db, "codex", event_id=1, affected_accounts=4, now_ts=1020,
            )

            # 4) Second external-workspace 100%/100% active account a04 resets -> increments count in BOTH views, NO duplicate alert.
            a04_floating = dict(
                _snap(1.0, 1030 + 18000, 1.0, 1030 + 604800, workspace="ws_other", workspace_name="TeamB"),
                plan="team", identity={"user": "u4", "workspace": "ws_other"},
            )
            self.record(4, 1030, a04_floating)
            self.assertEqual(self.state["outcome"], "confirmed_global_reset")
            self.assertEqual(self.db.event_details[1][0], 5)
            self.assertEqual(self.db.reset_events[0][6], 5)
            self.assertEqual(notify_mock.call_count, 1)

    def test_round2_p1_07_all_full_fleet_order_independent_global_confirmation(self):
        import itertools
        from quota_refresh import alerts
        from quota_refresh.db import snapshot_probe_summary

        # 3 full-active (100%/100%, probe_priority=1) Codex accounts across 2 workspaces:
        # every arrival permutation must produce ONE confirmed_global_reset event with all 3 settled.
        for order in itertools.permutations((0, 1, 2)):
            with self.subTest(arrival_order=order):
                self.fleet(3, reset_at=15000)
                specs = [
                    ("ws_alpha", "TeamA", "team"),
                    ("ws_alpha", "TeamA", "team"),
                    ("ws_beta", "TeamB", "team"),
                ]
                for i, (ws, wname, pl) in enumerate(specs):
                    acct = self.db.accounts[f"a{i:02d}"]
                    s_init = dict(
                        _snap(1.0, 15000 + i * 100, 1.0, 500000, workspace=ws, workspace_name=wname),
                        plan=pl, workspace_source="account_id",
                        identity={"user": f"u{i}", "workspace": ws},
                    )
                    pt, pr, mr, prst = snapshot_probe_summary("codex", s_init, 900)
                    self.assertEqual(pr, 1)
                    acct.update(
                        identity=s_init["identity"], plan_tag=pt, probe_priority=pr,
                        min_reset_at=mr, probe_reset_at=prst,
                    )
                    self.previous[f"a{i:02d}"] = s_init

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
                    for step_idx, idx in enumerate(order):
                        ts = 1000 + step_idx * 10
                        ws, wname, pl = specs[idx]
                        s_flt = dict(
                            _snap(1.0, ts + 18000, 1.0, ts + 604800, workspace=ws, workspace_name=wname),
                            plan=pl, workspace_source="account_id",
                            identity={"user": f"u{idx}", "workspace": ws},
                        )
                        self.record(idx, ts, s_flt)
                    self.assertEqual(len(self.db.reset_events), 1)
                    self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
                    self.assertEqual(self.db.reset_events[0][6], 3)
                    self.assertEqual(set(self.db.event_details[1][1]["settled_accounts"]), {"a00", "a01", "a02"})
                    self.assertEqual(notify_mock.call_count, 1)

        # Full-active (prio=1) verifier that has NOT reset rotates without fabricating isolated_single_account.
        self.fleet(3, reset_at=15000)
        for i, ws in ((0, "ws_1"), (1, "ws_2"), (2, "ws_3")):
            s0 = dict(_snap(1.0, 15000, 1.0, 500000, workspace=ws), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": ws})
            self.db.accounts[f"a{i:02d}"].update(identity=s0["identity"], probe_priority=1, min_reset_at=15000, probe_reset_at=500000)
            self.previous[f"a{i:02d}"] = s0
        self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws_1"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_1"}))
        self.assertEqual(self.state["stage"], "confirming")
        self.assertEqual(set(self.state["panel"]), {"a01", "a02"})
        self.record(1, 1010)  # still active full -> rotates to a02, no neg_checked!
        self.assertEqual(self.state["neg_checked"], {})
        self.assertIn("a01", self.state["full_checked"])
        self.record(2, 1020)  # still active full -> closes on horizon as confirmation_timeout (NOT isolated_single_account)
        probe.evaluate_canary_probes(self.db, self.state["runner"], self.state["until"])
        self.assertEqual(self.db.reset_events[0][3], "confirmation_timeout")

        # Passive confirming when all peers already have probe_priority=None merges independent arrivals into one event.
        self.fleet(2, reset_at=15000)
        self.db.accounts["a01"].update(probe_priority=None, min_reset_at=None, probe_reset_at=None)
        self.record(0, 1000, _snap(1.0, 19000, 1.0, 605800, workspace="w0"))
        self.assertEqual(self.state["stage"], "confirming")
        self.assertEqual(self.state["panel"], {})
        self.assertEqual(self.db.reset_events, [])
        self.record(1, 1020, _snap(1.0, 19020, 1.0, 605820, workspace="w1"))
        self.assertEqual(len(self.db.reset_events), 1)
        self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")

    def test_round2_p1_08_external_old_replica_rollback_does_not_upgrade_global_reset(self):
        from quota_refresh import alerts
        from quota_refresh.quota import analyze_snapshot_transition

        self.fleet(3, reset_at=15000)
        for i in (0, 1):
            self.db.accounts[f"a{i:02d}"]["identity"] = {"user": f"u{i}", "workspace": "ws_team"}
            self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "ws_team"})
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_ext"}, probe_priority=1, min_reset_at=19000, probe_reset_at=500000)
        s_ext_anchor = dict(_snap(1.0, 19000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        _, obs0, _ = analyze_snapshot_transition({}, s_ext_anchor, 900, 900, provider="codex")
        s_ext_anchor["window_obs"] = obs0
        self.previous["a02"] = s_ext_anchor

        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
            self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_team"}))
            self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_team"}))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")

            # External account hits stale old replica (reset=12000), carrying forward anchor=19000.
            s_ext_stale = dict(_snap(1.0, 12000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
            _, obs1, _ = analyze_snapshot_transition(self.previous["a02"], s_ext_stale, 900, 1020, provider="codex")
            s_ext_stale["window_obs"] = obs1
            self.record(2, 1020, s_ext_stale)

            # External account returns to original anchor (reset=19000): MUST NOT trigger global upgrade!
            s_ext_back = dict(_snap(1.0, 19000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
            _, obs2, _ = analyze_snapshot_transition(self.previous["a02"], s_ext_back, 1020, 1040, provider="codex")
            s_ext_back["window_obs"] = obs2
            self.record(2, 1040, s_ext_back)

            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            self.assertEqual(self.db.reset_events[0][3], "workspace_reset_confirmed")
            self.assertEqual(notify_mock.call_count, 0)

    def test_round2_p2_01_02_03_04_08_legacy_catchup_audit_workspace_dual_horizon_and_claude(self):
        from quota_refresh import alerts
        from quota_refresh.db import snapshot_probe_summary
        from quota_refresh.claude import claude_snapshot

        # Legacy catching_up state missing outcome & trigger_workspace backfills from DB and upgrades cleanly.
        self.fleet(3, reset_at=15000)
        self.db.accounts["a00"].update(identity={"user": "u0", "workspace": "ws_old"}, plan_tag="TEAM", last_snapshot=10)
        self.db.snapshots[10] = {"id": 10, "account": "a00", "generation": "g1", "at": 1000, "reason": "poll",
                                 "data": dict(_snap(1.0, 19000, workspace="ws_old", workspace_name="OldCo"), plan="team", workspace_source="account_id")}
        self.db.event_rows[1] = {
            "id": 1, "provider": "codex", "detected_at": 1000, "confirmed_at": 1005,
            "outcome": "workspace_reset_confirmed", "trigger_account": "a00", "verifier_account": "a01",
            "affected_accounts": 2,
            "detail": {"settled_accounts": ["a00", "a01"], "verification": {"n_verifiers": 1, "k_positive": 1, "positive_verifiers": ["a01"], "checked_accounts": ["a00", "a01"]}},
        }
        self.db._sync_event_views()
        self.db.probe_policies["codex"]["state"] = {
            "stage": "catching_up", "event_id": 1, "triggered_at": 1000, "confirmed_at": 1005,
            "until": 20000, "backoff_step": 0, "settled": ["a00", "a01"],
            "baselines": {"a02": {"runner": "r0", "reset_at": 15000, "checked_at": 0}},
            "excluded": [], "runner_due": {}, "next_probe_at": 1150,
        }
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_new"}, plan_tag="TEAM", probe_priority=1)
        self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="ws_new", workspace_name="NewCo"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_new"})
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
            self.record(2, 1050, dict(_snap(1.0, 19050, 1.0, 605850, workspace="ws_new", workspace_name="NewCo"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_new"}))
            self.assertEqual(self.state["outcome"], "confirmed_global_reset")
            self.assertEqual(self.state["trigger_workspace"], "ws_old")
            self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
            self.assertEqual(self.db.reset_events[0][5], "a02")
            self.assertEqual(self.db.event_details[1][1]["workspace_verifier_account"], "a01")
            self.assertEqual(self.db.event_details[1][1]["global_verifier_account"], "a02")
            notify_mock.assert_called_once()

        # Workspace provenance rules prevent false global upgrade on name/id mismatch or missing team workspace.
        self.assertFalse(probe._workspaces_independent("codex", "ws-1", "account_id", "acme", "u1", "acme", "workspace_name", "acme", "u2"))
        self.assertFalse(probe._workspaces_independent("codex", "ws-1", "account_id", "", "u1", "acme", "workspace_name", "acme", "u2"))
        self.assertFalse(probe._workspaces_independent("codex", "", "unknown", "", "u1", "ws-2", "account_id", "beta", "u2"))
        self.assertTrue(probe._workspaces_independent("codex", "", "personal", "", "u1", "ws-2", "account_id", "beta", "u2"))
        self.assertTrue(probe._workspaces_independent("codex", "", "personal", "", "u1", "", "personal", "", "u2"))
        self.assertTrue(probe._workspaces_independent("codex", "ws-1", "account_id", "team", "u1", "ws-2", "account_id", "team", "u2"))

        # End-to-end check in catching_up: account_id('ws-1', name='Acme') vs workspace_name('Acme') MUST NOT upgrade to global!
        self.fleet(4, reset_at=15000)
        for i in (0, 1):
            self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "ws-1"}, plan_tag="TEAM")
            self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="ws-1", workspace_name="Acme"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "ws-1"})
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "Acme"}, plan_tag="TEAM", probe_priority=1)
        self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="Acme", workspace_name="Acme"), plan="team", workspace_source="workspace_name", identity={"user": "u2", "workspace": "Acme"})
        self.db.accounts["a03"].update(identity={"user": "u3", "workspace": ""}, plan_tag="TEAM", probe_priority=1)
        self.previous["a03"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="", workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u3", "workspace": ""})
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_p203:
            self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws-1", workspace_name="Acme"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws-1"}))
            self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="ws-1", workspace_name="Acme"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws-1"}))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            self.record(2, 1015, dict(_snap(1.0, 19015, 1.0, 605815, workspace="Acme", workspace_name="Acme"), plan="team", workspace_source="workspace_name", identity={"user": "u2", "workspace": "Acme"}))
            self.record(3, 1020, dict(_snap(1.0, 19020, 1.0, 605820, workspace="", workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u3", "workspace": ""}))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            self.assertEqual(self.db.reset_events[0][3], "workspace_reset_confirmed")
            self.assertEqual(notify_p203.call_count, 0)

        # Dual reset horizon keeps an account probe-eligible when 5h is near expiry (<60s) but 7d is still active.
        s_dual = _snap(0.4, 1030, 0.7, 433000, workspace="w1")
        _, prio_d, min_r, probe_r = snapshot_probe_summary("codex", s_dual, 1000)
        self.assertEqual((prio_d, min_r, probe_r), (0, 433000, 433000))
        s_dual_2 = _snap(0.4, 1070, 0.7, 433000, workspace="w1")
        _, prio_d2, min_r2, probe_r2 = snapshot_probe_summary("codex", s_dual_2, 1000)
        self.assertEqual((prio_d2, min_r2, probe_r2), (0, 1070, 433000))
        # At t=1050 (min_reset_at=1070 is now within 60s margin!), probe_reset_at=433000 keeps it in _candidate_panel!
        self.fleet(2, reset_at=1070)
        self.db.accounts["a01"].update(min_reset_at=1070, probe_reset_at=433000)
        panel_d, _ = probe._candidate_panel(self.db, "codex", "a00", 1050, trigger_ws="w0")
        self.assertIn("a01", panel_d)

        # Claude synthetic full-window deadline advances do NOT trigger full_active_reset.
        cl_u = {"account": {"uuid": "u-cl", "email": "cl@example.com"}, "organization": {"uuid": "org-cl", "organization_type": "claude_max"}}
        cl_1 = claude_snapshot({"five_hour": {"utilization": 0, "resets_at": "2026-12-30T05:00:00Z"}}, cl_u)
        cl_2 = claude_snapshot({"five_hour": {"utilization": 0, "resets_at": "2026-12-30T06:23:20Z"}}, cl_u)
        cl_g = next(iter(cl_1["groups"]))
        t_cl_base = cl_1["groups"][cl_g]["windows"]["five_hour"]["reset"] - 18000
        self.assertIsNone(probe.detect_unexpected_reset("claude", cl_1, cl_2, t_cl_base, t_cl_base + 5000))

    def test_round3_p1_07_and_p2_05_anchor_unblock_and_pending_advance_global_gate(self):
        from quota_refresh import alerts
        from quota_refresh.quota import analyze_snapshot_transition

        # Old replica exhausts ONLY 5h (blocking the group) while 7d is unchanged;
        # returning 5h to its known anchor must NOT leak through group_unblocked_early on 7d!
        self.fleet(3, reset_at=15000)
        for i in (0, 1):
            self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "ws_team"}, plan_tag="TEAM")
            self.previous[f"a{i:02d}"] = dict(
                _snap(0.3, 15000, 0.7, 500000, workspace="ws_team"),
                plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "ws_team"},
            )
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM", probe_priority=1, min_reset_at=14000, probe_reset_at=500000)
        s_c_init = dict(
            _snap(1.0, 14000, 1.0, 500000, workspace="ws_ext"),
            plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"},
        )
        _, obs_c0, _ = analyze_snapshot_transition({}, s_c_init, 702, 702, provider="codex")
        s_c_init["window_obs"] = obs_c0
        self.previous["a02"] = s_c_init
        self.db.accounts["a02"]["last_seen"] = 702

        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
            self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_team"}))
            self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_team"}))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")

            # C hits old replica: 5h=0%/8000 (group blocked=True!), 7d unchanged 100%/500000.
            s_c_stale = dict(_snap(0.0, 8000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
            s_c_stale["groups"]["codex"]["blocked"] = True
            _, obs_c1, _ = analyze_snapshot_transition(self.previous["a02"], s_c_stale, 702, 1020, provider="codex")
            s_c_stale["window_obs"] = obs_c1
            self.record(2, 1020, s_c_stale)

            # C returns to original 100%/14000 & 100%/500000 (blocked=False): MUST NOT upgrade global!
            s_c_back = dict(_snap(1.0, 14000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
            _, obs_c2, _ = analyze_snapshot_transition(self.previous["a02"], s_c_back, 1020, 1040, provider="codex")
            s_c_back["window_obs"] = obs_c2
            self.record(2, 1040, s_c_back)
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            self.assertEqual(notify_mock.call_count, 0)

        # Unconfirmed pending_advance (61-120s ahead) must NOT prematurely confirm global reset
        # (both during `confirming` AND after `workspace_reset_confirmed`), reverts cleanly without alert,
        # and DOES confirm once a follow-up sample proves stability or drift!
        for old_rst in (1070, 1071, 1090, 1130):
            with self.subTest(pending_old_reset=old_rst):
                self.fleet(3, reset_at=15000)
                for i in (0, 1):
                    self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "ws_team"}, plan_tag="TEAM")
                    self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "ws_team"})
                # a02 has prio=1 so A+B confirm workspace_reset_confirmed and a02 enters catching_up baselines.
                self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM", probe_priority=1, min_reset_at=old_rst, probe_reset_at=500000)
                s_c0 = dict(_snap(0.98, old_rst, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                self.previous["a02"] = s_c0
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_pa:
                    self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_team"}))
                    self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_team"}))
                    self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
                    # Jump at 1010 -> enters pending_advance, MUST NOT confirm global!
                    s_c1 = dict(_snap(1.0, 19010, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                    _, obs_pa1, _ = analyze_snapshot_transition(self.previous["a02"], s_c1, 102, 1010, provider="codex")
                    self.assertIn("primary", (obs_pa1.get("codex") or {}).get("pending_advance") or {})
                    s_c1["window_obs"] = obs_pa1
                    self.record(2, 1010, s_c1)
                    self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
                    self.assertEqual(notify_pa.call_count, 0)
                    # Revert at 1020 -> stays workspace_reset_confirmed with 0 alerts!
                    s_c2 = dict(_snap(0.98, old_rst, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                    _, obs_pa2, _ = analyze_snapshot_transition(self.previous["a02"], s_c2, 1010, 1020, provider="codex")
                    s_c2["window_obs"] = obs_pa2
                    self.record(2, 1020, s_c2)
                    self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
                    self.assertEqual(notify_pa.call_count, 0)

        # Follow-up confirmation (stationary lock OR floating drift) of a 61-120s pending_advance DOES confirm global!
        for followup_mode, followup_reset in (("stationary", 19010), ("drifted_floating", 19026)):
            with self.subTest(pending_followup=followup_mode):
                self.fleet(3, reset_at=15000)
                for i in (0, 1):
                    self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "ws_team"}, plan_tag="TEAM")
                    self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "ws_team"})
                self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM", probe_priority=1, min_reset_at=1090, probe_reset_at=500000)
                self.previous["a02"] = dict(_snap(0.98, 1090, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_ok:
                    self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_team"}))
                    self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_team"}))
                    s_c1 = dict(_snap(1.0, 19010, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                    _, obs_1, _ = analyze_snapshot_transition(self.previous["a02"], s_c1, 102, 1010, provider="codex")
                    s_c1["window_obs"] = obs_1
                    self.record(2, 1010, s_c1)
                    self.assertEqual(notify_ok.call_count, 0)
                    s_c2 = dict(_snap(1.0, followup_reset, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                    _, obs_2, _ = analyze_snapshot_transition(self.previous["a02"], s_c2, 1010, 1026, provider="codex")
                    s_c2["window_obs"] = obs_2
                    self.record(2, 1026, s_c2)
                    self.assertEqual(self.state["outcome"], "confirmed_global_reset")
                    self.assertEqual(notify_ok.call_count, 1)

        # Independent strong positive sibling window still confirms immediately even while primary is pending_advance.
        self.fleet(3, reset_at=15000)
        for i in (0, 1):
            self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "ws_team"}, plan_tag="TEAM")
            self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "ws_team"})
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM", probe_priority=1, min_reset_at=1090, probe_reset_at=500000)
        self.previous["a02"] = dict(_snap(0.98, 1090, 0.7, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_sib:
            self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_team"}))
            self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="ws_team"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_team"}))
            s_both = dict(_snap(1.0, 19010, 1.0, 605810, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
            _, obs_b, _ = analyze_snapshot_transition(self.previous["a02"], s_both, 102, 1010, provider="codex")
            s_both["window_obs"] = obs_b
            self.record(2, 1010, s_both)
            self.assertEqual(self.state["outcome"], "confirmed_global_reset")
            self.assertEqual(notify_sib.call_count, 1)

    def test_round3_p1_08_p2_06_p2_07_panel_fallback_pairwise_and_same_user_personal(self):
        import itertools
        from quota_refresh import alerts
        from quota_refresh.quota import codex_snapshot

        # Sole consumed (prio=0) verifier excluded by card redemption OR plan change ->
        # falls back to prio=1 full-active peer so A->B->C, A->C->B, and C->A->B all confirm global!
        for excl_kind in ("card_reset", "plan_change"):
            for order in ((0, 1, 2), (0, 2, 1), (2, 0, 1)):
                with self.subTest(excl_kind=excl_kind, order=order):
                    self.fleet(3, reset_at=15000)
                    # A (0): W1 consumed, real reset; B (1): W1 consumed, local exclusion; C (2): W2 full-active (prio=1), real reset.
                    self.db.accounts["a00"].update(identity={"user": "u0", "workspace": "ws_1"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                    self.previous["a00"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="ws_1"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_1"})
                    b_cards_before = [{"id": "c1", "status": "available", "type": "codexRateLimits", "expires": 999999}] if excl_kind == "card_reset" else []
                    self.db.accounts["a01"].update(identity={"user": "u1", "workspace": "ws_1"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                    self.previous["a01"] = dict(_snap(0.4, 15000, 0.7, 500000, cards=b_cards_before, workspace="ws_1"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_1"})
                    self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "ws_2"}, plan_tag="TEAM", probe_priority=1, min_reset_at=15000, probe_reset_at=500000)
                    self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="ws_2"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_2"})

                    with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
                        for step_i, idx in enumerate(order):
                            ts = 1000 + step_i * 5
                            if idx == 0:
                                doc = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="ws_1"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "ws_1"})
                            elif idx == 1:
                                if excl_kind == "card_reset":
                                    doc = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, cards=[{"id": "c1", "status": "redeemed", "type": "codexRateLimits", "expires": 999999}], workspace="ws_1"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_1"})
                                else:
                                    doc = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="ws_1"), plan="pro", workspace_source="account_id", identity={"user": "u1", "workspace": "ws_1"})
                            else:
                                doc = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="ws_2"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_2"})
                            self.record(idx, ts, doc)
                        self.assertEqual(len(self.db.reset_events), 1)
                        self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
                        self.assertEqual(notify_mock.call_count, 1)

        # Unknown-workspace trigger MUST NOT suppress two subsequent known-independent native workspaces (all 6 orders!).
        for order in itertools.permutations((0, 1, 2)):
            with self.subTest(unknown_trigger_order=order):
                self.fleet(3, reset_at=15000)
                specs = [
                    ("", "unknown", None, "team"),
                    ("wa", "account_id", "OrgA", "team"),
                    ("wb", "account_id", "OrgB", "team"),
                ]
                for i, (ws, src, wname, pl) in enumerate(specs):
                    self.db.accounts[f"a{i:02d}"].update(
                        identity={"user": f"u{i}", "workspace": ws or None},
                        plan_tag="TEAM", probe_priority=1, min_reset_at=15000, probe_reset_at=500000,
                    )
                    self.previous[f"a{i:02d}"] = dict(
                        _snap(1.0, 15000, 1.0, 500000, workspace=ws or None, workspace_name=wname),
                        plan=pl, workspace_source=src, identity={"user": f"u{i}", "workspace": ws or None},
                    )
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_u:
                    for step_i, idx in enumerate(order):
                        ts = 1000 + step_i * 10
                        ws, src, wname, pl = specs[idx]
                        doc = dict(
                            _snap(1.0, ts + 18000, 1.0, ts + 604800, workspace=ws or None, workspace_name=wname),
                            plan=pl, workspace_source=src, identity={"user": f"u{idx}", "workspace": ws or None},
                        )
                        self.record(idx, ts, doc)
                    self.assertEqual(len(self.db.reset_events), 1)
                    self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
                    self.assertEqual(self.db.reset_events[0][6], 3)
                    self.assertEqual(notify_u.call_count, 1)

        # Unknown-workspace + 1 known-workspace account alone must NOT fabricate workspace_reset_confirmed!
        self.fleet(3, reset_at=15000)
        self.db.accounts["a00"].update(identity={"user": "u0", "workspace": None}, plan_tag="TEAM", probe_priority=1)
        self.previous["a00"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace=None, workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u0", "workspace": None})
        self.db.accounts["a01"].update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=1)
        self.previous["a01"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="wa", workspace_name="OrgA"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"})
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1)
        self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="wb", workspace_name="OrgB"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
        self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace=None, workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u0", "workspace": None}))
        self.record(1, 1010, dict(_snap(1.0, 19010, 1.0, 605810, workspace="wa", workspace_name="OrgA"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
        self.assertEqual(self.state["stage"], "confirming")
        self.assertEqual(self.db.reset_events, [])
        self.assertIsNone(probe._corroboration_scope("codex", self.state, ["a01"]))

        # Same user with personal (accountId=None) vs account_id (ws_personal) via real codex_snapshot()
        # MUST NOT mutually confirm confirmed_global_reset!
        def _plus_snap(account_id, used_pct, r5, rw):
            acct_obj = {"userId": "shared", "account": {"type": "chatgpt", "email": "shared@example.com", "planType": "plus"}}
            lim_obj = {
                "ordinaryUsageAllowed": True,
                "rateLimitResetCredits": {"availableCount": 0, "credits": []},
                "rateLimitsByLimitId": {
                    "codex": {
                        "primary": {"usedPercent": used_pct, "windowDurationMins": 300, "resetsAt": r5},
                        "secondary": {"usedPercent": used_pct, "windowDurationMins": 10080, "resetsAt": rw},
                    }
                },
            }
            if account_id is not None:
                lim_obj["accountId"] = account_id
            return codex_snapshot(acct_obj, lim_obj)

        self.fleet(2, reset_at=15000)
        s_a0 = _plus_snap(None, 50, 15000, 500000)
        s_b0 = _plus_snap("ws_personal", 50, 15000, 500000)
        self.assertEqual((s_a0["workspace_source"], s_b0["workspace_source"]), ("personal", "account_id"))
        self.db.accounts["a00"].update(identity=s_a0["identity"], plan_tag="PLUS", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        self.db.accounts["a01"].update(identity=s_b0["identity"], plan_tag="PLUS", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        self.previous["a00"] = s_a0
        self.previous["a01"] = s_b0
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_same_u:
            self.record(0, 1000, _plus_snap(None, 0, 19000, 605800))
            self.record(1, 1010, _plus_snap("ws_personal", 0, 19010, 605810))
            self.assertEqual(notify_same_u.call_count, 0)
            self.assertFalse(any(ev[3] == "confirmed_global_reset" for ev in self.db.reset_events))
        # Same user with two DISTINCT native workspaces (ws_a != ws_b) STILL legitimately confirms global!
        self.assertTrue(probe._workspaces_independent("codex", "ws_a", "account_id", "A", "shared", "ws_b", "account_id", "B", "shared"))
        self.assertFalse(probe._workspaces_independent("codex", "", "personal", "", "shared", "ws_personal", "account_id", "", "shared"))

    def test_round4_matrix06_prio0_expiry_falls_back_to_prio1_and_passive(self):
        # Last prio=0 candidate expiring at 1100 must refill prio=1 (or enter bounded passive confirming)
        # before _close_confirming(), across BOTH evaluate_canary_probes() and on_snapshot_recorded().
        from quota_refresh import alerts

        for path in ("tick_then_c", "direct_c_at_1101", "passive_when_c_has_no_prio"):
            with self.subTest(path=path):
                self.fleet(3, reset_at=15000)
                # A (0): WA consumed; B (1): WA consumed expiring at 1100; C (2): WB full-active (prio=1) or prio=None
                self.db.accounts["a00"].update(
                    identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM",
                    probe_priority=0, min_reset_at=15000, probe_reset_at=500000,
                )
                self.previous["a00"] = dict(
                    _snap(0.4, 15000, 0.7, 500000, workspace="wa"),
                    plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"},
                )
                self.db.accounts["a01"].update(
                    identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM",
                    probe_priority=0, min_reset_at=1095, probe_reset_at=1100,
                )
                self.previous["a01"] = dict(
                    _snap(0.4, 1095, 0.7, 1100, workspace="wa"),
                    plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"},
                )
                c_prio = None if path == "passive_when_c_has_no_prio" else 1
                self.db.accounts["a02"].update(
                    identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM",
                    probe_priority=c_prio, min_reset_at=14000, probe_reset_at=500000,
                )
                self.previous["a02"] = dict(
                    _snap(1.0, 14000, 1.0, 500000, workspace="wb"),
                    plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                )

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    self.record(0, 1000, dict(
                        _snap(1.0, 19000, 1.0, 605800, workspace="wa"),
                        plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"},
                    ))
                    self.assertEqual(self.state["stage"], "confirming")
                    self.assertEqual(list(self.state["panel"]), ["a01"])
                    self.assertEqual(self.state["until"], 1100)
                    if path in ("tick_then_c", "passive_when_c_has_no_prio"):
                        probe.evaluate_canary_probes(self.db, self.state["runner"], 1100)
                        self.assertEqual(self.db.reset_events, [])
                        self.assertEqual(self.state["stage"], "confirming")
                        self.assertGreater(self.state["until"], 1100)
                        if path == "tick_then_c":
                            self.assertIn("a02", self.state["panel"])
                            self.assertEqual(self.state["verifier"], "a02")
                    # C arrives 1s later at 1101 -> corroborates A in the SAME wave -> confirmed_global_reset!
                    self.record(2, 1101, dict(
                        _snap(1.0, 19101, 1.0, 605901, workspace="wb"),
                        plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                    ))
                    self.assertEqual(len(self.db.reset_events), 1)
                    self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
                    self.assertEqual(set(self.db.event_details[1][1]["settled_accounts"]), {"a00", "a02"})
                    self.assertEqual(notify_m.call_count, 1)

    def test_round4_matrix07_anchor_restore_with_missing_old_reset_suppresses_false_global(self):
        # Trusted anchor + anomalous replica returning reset=None (blocked=True, with/without allowed=False)
        # + unchanged sibling window -> recovery back to original anchor must NOT wake OR falsely confirm global!
        from quota_refresh import alerts
        from quota_refresh.quota import analyze_snapshot_transition

        for allowed_flip in (False, True):
            with self.subTest(allowed_flip=allowed_flip):
                self.fleet(3, reset_at=15000)
                for i in (0, 1):
                    self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "wa"}, plan_tag="TEAM")
                    self.previous[f"a{i:02d}"] = dict(
                        _snap(0.3, 15000, 0.7, 500000, workspace="wa"),
                        plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "wa"},
                    )
                self.db.accounts["a02"].update(
                    identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM",
                    probe_priority=1, min_reset_at=14000, probe_reset_at=500000, last_seen=700,
                )
                s_init = dict(
                    _snap(1.0, 14000, 1.0, 500000, workspace="wb"),
                    plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                )
                _, obs0, _ = analyze_snapshot_transition({}, s_init, 700, 700, provider="codex")
                s_init["window_obs"] = obs0
                self.previous["a02"] = s_init

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    # 900: C hits anomalous replica: primary=0%@None, blocked=True, secondary=100%@500000 unchanged.
                    s_none = dict(
                        _snap(0.0, None, 1.0, 500000, workspace="wb"),
                        plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                        allowed=not allowed_flip,
                    )
                    s_none["groups"]["codex"]["blocked"] = True
                    _, obs1, _ = analyze_snapshot_transition(self.previous["a02"], s_none, 700, 900, provider="codex")
                    self.assertIn("primary", (obs1.get("codex") or {}).get("anchored") or {})
                    s_none["window_obs"] = obs1
                    self.record(2, 900, s_none)

                    # 1000, 1005: A & B confirm workspace_reset_confirmed.
                    self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                    self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
                    self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")

                    # 1010: C returns to original 100%@14000, 100%@500000 -> MUST suppress wake AND NOT upgrade global!
                    s_back = dict(
                        _snap(1.0, 14000, 1.0, 500000, workspace="wb"),
                        plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                        allowed=True,
                    )
                    found_back, obs2, meta_back = analyze_snapshot_transition(self.previous["a02"], s_back, 900, 1010, provider="codex")
                    self.assertEqual(found_back, {})
                    self.assertIn("primary", (meta_back.get("anchor_suppressed") or {}).get("codex") or ())
                    s_back["window_obs"] = obs2
                    self.record(2, 1010, s_back)
                    self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
                    self.assertEqual(notify_m.call_count, 0)

                    # Contrast: independent jump on secondary at 1020 DOES upgrade global!
                    s_sib_jump = dict(
                        _snap(1.0, 14000, 1.0, 1020 + 604800, workspace="wb"),
                        plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                        allowed=True,
                    )
                    _, obs3, _ = analyze_snapshot_transition(self.previous["a02"], s_sib_jump, 1010, 1020, provider="codex")
                    s_sib_jump["window_obs"] = obs3
                    self.record(2, 1020, s_sib_jump)
                    self.assertEqual(self.state["outcome"], "confirmed_global_reset")
                    self.assertEqual(notify_m.call_count, 1)

    def test_round4_matrix09_pending_advance_full_to_full_natural_expiry_and_ttl(self):
        # 1->1 and .98->1 near expiry (60/61/80/120s) must never prematurely confirm,
        # never retroactively confirm after natural expiry (1090/1091/1610) or TTL expiry (8211/9000),
        # and still confirm on genuine pre-expiry follow-up (1026 < 1090).
        from quota_refresh import alerts
        from quota_refresh.quota import analyze_snapshot_transition

        for start_rem in (1.0, 0.98):
            for rem_sec in (60, 61, 80, 120):
                old_rst = 1010 + rem_sec
                with self.subTest(start_rem=start_rem, rem_sec=rem_sec):
                    self.fleet(3, reset_at=15000)
                    for i in (0, 1):
                        self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "wa"}, plan_tag="TEAM")
                        self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "wa"})
                    self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=old_rst, probe_reset_at=500000)
                    self.previous["a02"] = dict(_snap(start_rem, old_rst, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                    with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                        self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                        self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
                        s_jump = dict(_snap(1.0, 19010, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                        _, obs1, meta1 = analyze_snapshot_transition(self.previous["a02"], s_jump, 102, 1010, provider="codex")
                        self.assertEqual(((meta1.get("pending_advance_events") or {}).get("codex") or {}).get("primary", {}).get("status"), "pending")
                        s_jump["window_obs"] = obs1
                        self.record(2, 1010, s_jump)
                        self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
                        self.assertEqual(notify_m.call_count, 0)
                        # Revert at 1020 -> status="reverted", 0 alerts!
                        s_rev = dict(_snap(start_rem, old_rst, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                        _, obs2, meta2 = analyze_snapshot_transition(self.previous["a02"], s_rev, 1010, 1020, provider="codex")
                        self.assertEqual(((meta2.get("pending_advance_events") or {}).get("codex") or {}).get("primary", {}).get("status"), "reverted")
                        s_rev["window_obs"] = obs2
                        self.record(2, 1020, s_rev)
                        self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
                        self.assertEqual(notify_m.call_count, 0)

        # Natural expiry (1090, 1091, 1610) & TTL expiry (8211, 9000) MUST NEVER retroactively confirm!
        for start_rem in (1.0, 0.98):
            for late_ts, expect_st in ((1090, "naturally_expired"), (1091, "naturally_expired"), (1610, "naturally_expired"), (8211, "ttl_expired"), (9000, "ttl_expired")):
                with self.subTest(start_rem=start_rem, late_ts=late_ts):
                    self.fleet(3, reset_at=15000)
                    for i in (0, 1):
                        self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "wa"}, plan_tag="TEAM")
                        self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "wa"})
                    self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=1090, probe_reset_at=500000)
                    self.previous["a02"] = dict(_snap(start_rem, 1090, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                    with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                        self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                        self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
                        s_jump = dict(_snap(1.0, 19010, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                        _, obs1, _ = analyze_snapshot_transition(self.previous["a02"], s_jump, 102, 1010, provider="codex")
                        s_jump["window_obs"] = obs1
                        self.record(2, 1010, s_jump)
                        s_late = dict(_snap(1.0, late_ts + 18000, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                        _, obs2, meta2 = analyze_snapshot_transition(self.previous["a02"], s_late, 1010, late_ts, provider="codex")
                        self.assertEqual(((meta2.get("pending_advance_events") or {}).get("codex") or {}).get("primary", {}).get("status"), expect_st)
                        s_late["window_obs"] = obs2
                        self.record(2, late_ts, s_late)
                        self.assertEqual(notify_m.call_count, 0)
                        self.assertFalse(any(ev[3] == "confirmed_global_reset" for ev in self.db.reset_events))

        # Genuine pre-expiry confirmation for 1->1 (stationary AND drifting at 1026 < 1090) DOES confirm!
        for followup_rst in (19010, 19026):
            with self.subTest(full_early_confirm=followup_rst):
                self.fleet(3, reset_at=15000)
                for i in (0, 1):
                    self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "wa"}, plan_tag="TEAM")
                    self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "wa"})
                self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=1090, probe_reset_at=500000)
                self.previous["a02"] = dict(_snap(1.0, 1090, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_ok:
                    self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                    self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
                    s_jump = dict(_snap(1.0, 19010, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                    _, obs1, _ = analyze_snapshot_transition(self.previous["a02"], s_jump, 102, 1010, provider="codex")
                    s_jump["window_obs"] = obs1
                    self.record(2, 1010, s_jump)
                    self.assertEqual(notify_ok.call_count, 0)
                    s_ok = dict(_snap(1.0, followup_rst, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                    _, obs2, meta2 = analyze_snapshot_transition(self.previous["a02"], s_ok, 1010, 1026, provider="codex")
                    self.assertEqual(((meta2.get("pending_advance_events") or {}).get("codex") or {}).get("primary", {}).get("status"), "confirmed_early")
                    s_ok["window_obs"] = obs2
                    self.record(2, 1026, s_ok)
                    self.assertEqual(self.state["outcome"], "confirmed_global_reset")
                    self.assertEqual(notify_ok.call_count, 1)

    def test_round4_matrix10_email_fallback_unconfirmed_scope_and_passive_audit(self):
        # Multi-case regression scenario:
        # 1) Same email with missing userId (email fallback) vs native userId must NOT confirm global,
        #    and closing with unproven scope records `unconfirmed_scope` (NEVER `workspace_reset`).
        # 2) Off-panel passive positive + on-panel positive in EITHER arrival order share identical
        #    verification audit (including passive verifier + proof_pair/proof_sources).
        from quota_refresh import alerts
        from quota_refresh.quota import codex_snapshot

        def _mk_codex(user_id, email, account_id, used_pct, r5, rw, plan="plus"):
            acct_obj = {"account": {"type": "chatgpt", "email": email, "planType": plan}}
            if user_id is not None:
                acct_obj["userId"] = user_id
            lim_obj = {
                "ordinaryUsageAllowed": True,
                "rateLimitResetCredits": {"availableCount": 0, "credits": []},
                "rateLimitsByLimitId": {
                    "codex": {
                        "primary": {"usedPercent": used_pct, "windowDurationMins": 300, "resetsAt": r5},
                        "secondary": {"usedPercent": used_pct, "windowDurationMins": 10080, "resetsAt": rw},
                    }
                },
            }
            if account_id is not None:
                lim_obj["accountId"] = account_id
            return codex_snapshot(acct_obj, lim_obj)

        for variant, b_account_id in (("personal_vs_account_id", "ws_personal"), ("both_personal", None)):
            with self.subTest(same_email_variant=variant):
                self.fleet(2, reset_at=15000)
                s_a0 = _mk_codex(None, "shared@example.com", None, 50, 15000, 500000)
                s_b0 = _mk_codex("shared", "shared@example.com", b_account_id, 50, 15000, 500000)
                self.assertEqual((s_a0["user_source"], s_b0["user_source"]), ("email", "user_id"))
                self.db.accounts["a00"].update(identity=s_a0["identity"], plan_tag="PLUS", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                self.db.accounts["a01"].update(identity=s_b0["identity"], plan_tag="PLUS", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                self.previous["a00"] = s_a0
                self.previous["a01"] = s_b0
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    self.record(0, 1000, _mk_codex(None, "shared@example.com", None, 0, 19000, 605800))
                    self.record(1, 1010, _mk_codex("shared", "shared@example.com", b_account_id, 0, 19010, 605810))
                    self.assertEqual(notify_m.call_count, 0)
                    self.assertEqual(len(self.db.reset_events), 1)
                    self.assertEqual(self.db.reset_events[0][3], "unconfirmed_scope")
                    self.assertEqual(self.db.reset_events[0][6], 2)
                    self.assertCountEqual(self.db.event_details[1][1]["settled_accounts"], ["a00", "a01"])

        # Same user with two distinct native workspaces STILL confirms global!
        self.fleet(2, reset_at=15000)
        s_w1 = _mk_codex(None, "shared@example.com", "ws_a", 50, 15000, 500000, plan="team")
        s_w2 = _mk_codex("shared", "shared@example.com", "ws_b", 50, 15000, 500000, plan="team")
        self.db.accounts["a00"].update(identity=s_w1["identity"], plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        self.db.accounts["a01"].update(identity=s_w2["identity"], plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        self.previous["a00"] = s_w1
        self.previous["a01"] = s_w2
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_ok:
            self.record(0, 1000, _mk_codex(None, "shared@example.com", "ws_a", 0, 19000, 605800, plan="team"))
            self.record(1, 1010, _mk_codex("shared", "shared@example.com", "ws_b", 0, 19010, 605810, plan="team"))
            self.assertEqual(notify_ok.call_count, 1)
            self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")

        # Unknown-workspace + 1 known-workspace account closing -> unconfirmed_scope (NOT workspace_reset)!
        self.fleet(2, reset_at=15000)
        self.db.accounts["a00"].update(identity={"user": "u0", "workspace": None}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        self.previous["a00"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace=None, workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u0", "workspace": None})
        self.db.accounts["a01"].update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        self.previous["a01"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wa", workspace_name="OrgA"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"})
        self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace=None, workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u0", "workspace": None}))
        self.record(1, 1010, dict(_snap(1.0, 19010, 1.0, 605810, workspace="wa", workspace_name="OrgA"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
        self.assertEqual(len(self.db.reset_events), 1)
        self.assertEqual(self.db.reset_events[0][3], "unconfirmed_scope")
        self.assertCountEqual(self.db.event_details[1][1]["settled_accounts"], ["a00", "a01"])

        # Off-panel passive positive C (WC, prio=1) + on-panel positive B (WB, prio=0) with unknown trigger A:
        # BOTH arrival orders (C then B, B then C, plus B then off-panel C) record complete verification audit with BOTH B and C!
        for case_name, order, c_prio, extra_panel in (
            ("passive_C_then_panel_B", (2, 1), 1, False),
            ("panel_B_refills_C_then_C", (1, 2), 1, False),
            ("panel_B_then_passive_C", (1, 2), None, True),
        ):
            with self.subTest(passive_case=case_name):
                self.fleet(4 if extra_panel else 3, reset_at=15000)
                self.db.accounts["a00"].update(identity={"user": "u0", "workspace": None}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                self.previous["a00"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace=None, workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u0", "workspace": None})
                self.db.accounts["a01"].update(identity={"user": "u1", "workspace": "wb"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                self.previous["a01"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wb", workspace_name="OrgB"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"})
                self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wc"}, plan_tag="TEAM", probe_priority=c_prio, min_reset_at=15000, probe_reset_at=500000)
                self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="wc", workspace_name="OrgC"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wc"})
                if extra_panel:
                    self.db.accounts["a03"].update(identity={"user": "u3", "workspace": "wd"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                    self.previous["a03"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wd", workspace_name="OrgD"), plan="team", workspace_source="account_id", identity={"user": "u3", "workspace": "wd"})

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_aud:
                    self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace=None, workspace_name=None), plan="team", workspace_source="unknown", identity={"user": "u0", "workspace": None}))
                    self.assertIn("a01", self.state["panel"])
                    self.assertNotIn("a02", self.state["panel"])
                    for step_i, idx in enumerate(order):
                        ts = 1004 + step_i * 6
                        ws = "wb" if idx == 1 else "wc"
                        wn = "OrgB" if idx == 1 else "OrgC"
                        self.record(idx, ts, dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace=ws, workspace_name=wn), plan="team", workspace_source="account_id", identity={"user": f"u{idx}", "workspace": ws}))
                    self.assertEqual(notify_aud.call_count, 1)
                    self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
                    _, det = self.db.event_details[1]
                    ver = det["verification"]
                    self.assertEqual(set(ver["positive_verifiers"]), {"a01", "a02"})
                    self.assertEqual(set(ver["checked_accounts"]), {"a00", "a01", "a02"})
                    self.assertEqual((ver["n_verifiers"], ver["k_positive"]), (2, 2))
                    self.assertEqual(set(ver.get("proof_pair") or ()), {"a01", "a02"})
                    expect_c_src = "panel" if case_name == "panel_B_refills_C_then_C" else "passive"
                    self.assertEqual((ver.get("proof_sources") or {}).get("a02"), expect_c_src)
                    if expect_c_src == "passive":
                        self.assertEqual(ver.get("passive_verifiers"), ["a02"])

    def test_round4_matrix14_fakedb_and_record_probe_fidelity(self):
        # ProbeWaveTests.record() respects targets/wake/redeem & persists snapshots,
        # and FakeDB reads workspace_source/workspace_name ONLY from joined snapshots (never from account dict).
        self.fleet(3, reset_at=15000)
        self.db.accounts["a01"].update(targets={}, wake=False, redeem=False)
        self.record(1, 1000, _snap(0.4, 15000, 0.7, 500000, workspace="w1"))
        self.assertIsNone(self.db.accounts["a01"]["probe_priority"])
        self.assertIsNone(self.db.accounts["a01"]["probe_reset_at"])
        panel, _ = probe._candidate_panel(self.db, "codex", "a00", 1005)
        self.assertNotIn("a01", panel)
        self.assertIn("a02", panel)

        # FakeDB must NOT fall back to bogus account-dict workspace_source / workspace_name when last_snapshot is None!
        self.db.accounts["a02"].update(
            last_snapshot=None, workspace_source="account_id", workspace_name="FakeOrg",
            identity={"user": "u2", "workspace": None}, plan_tag="TEAM",
        )
        meta = probe._load_panel_meta(self.db, "codex", ["a02"])
        self.assertEqual(meta["a02"]["ws_source"], "unknown")
        self.assertEqual(meta["a02"]["ws_name"], "")

    def test_round5_matrix11_expired_prio0_negative_allows_full_active_and_passive_takeover(self):
        # A triggers confirming at 1000; prio=0 candidate B returns an old-replica
        # negative at 1005 (`neg_checked={"a01": 1005}`), then expires at 1100; untried external C (prio=1
        # OR unbaselined peer passive confirming) resets at 1101 -> MUST confirm global reset on the SAME
        # wave (both direct C arrival AND evaluate_canary_probes() at 1100 first), preserving B in audit!
        from quota_refresh import alerts

        for mode in ("prio1_direct_arrival", "prio1_tick_first", "passive_peer_direct", "passive_peer_tick_first"):
            with self.subTest(mode=mode):
                self.fleet(3, reset_at=1100)
                self.db.accounts["a00"].update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
                self.previous["a00"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})
                self.db.accounts["a01"].update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=1095, probe_reset_at=1100)
                self.previous["a01"] = dict(_snap(0.4, 1095, 0.7, 1100, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"})
                if mode.startswith("prio1"):
                    self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=15000, probe_reset_at=500000)
                    self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                else:
                    # Unbaselined external peer (probe_priority=None) -> triggers bounded passive confirming takeover.
                    self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=None, min_reset_at=None, probe_reset_at=None)
                    self.previous["a02"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                    # B returns stale negative at 1005 -> recorded in neg_checked.
                    self.record(1, 1005)
                    self.assertEqual(self.state["neg_checked"], {"a01": 1005})
                    if mode.endswith("tick_first"):
                        probe.evaluate_canary_probes(self.db, self.state["runner"], 1100)
                        self.assertEqual(self.state.get("stage"), "confirming")
                        self.assertEqual(self.db.reset_events, [])
                    # C resets at 1101 -> MUST confirm global reset on the original wave (triggered_at=1000), NOT isolated_single_account!
                    self.record(2, 1101, dict(_snap(1.0, 19101, 1.0, 605901, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"}))
                    self.assertEqual(len(self.db.reset_events), 1)
                    self.assertEqual(self.db.reset_events[0][1], 1000)
                    self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
                    self.assertEqual(notify_m.call_count, 1)
                    _, det = self.db.event_details[1]
                    self.assertIn("a01", det["verification"]["checked_accounts"])
                    self.assertIn("a02", det["verification"]["positive_verifiers"])

        # Control: 2-account fleet with NO untried peer still closes as isolated_single_account once B expires!
        self.fleet(2, reset_at=1100)
        self.record(0, 1000, _snap(1.0, None, 1.0, None, workspace="w0"))
        self.record(1, 1005)
        probe.evaluate_canary_probes(self.db, self.state["runner"], 1100)
        self.assertEqual(self.state, {})
        self.assertEqual(self.db.reset_events[0][3], "isolated_single_account")

    def test_round5_matrix12_staged_dual_window_recovery_single_global_alert_and_laggard_catchup(self):
        # Multi-case regression scenario:
        # Staged dual-window recovery (5h primary recovers at 1000/1005, 7d secondary recovers 31s later
        # at 1031/1036) MUST produce ONLY 1 global event & 1 alert (no nested next_wave state machine),
        # while laggard account C is still tracked in catching_up and settled cleanly, and each account's
        # own local quota refresh wake stays decoupled and still runs for the late 7d window!
        from quota_refresh import alerts

        self.fleet(3, reset_at=15000)
        for i, ws in ((0, "wa"), (1, "wb"), (2, "wc")):
            self.db.accounts[f"a{i:02d}"].update(
                identity={"user": f"u{i}", "workspace": ws}, plan_tag="TEAM",
                poll_seconds=15, min_poll_seconds=15, accel_ratio=1.0, lead_seconds=300,
                targets={"codex": "gpt-6-luna"}, wake_models={}, probe_configs={}, probe_state={},
            )
            self.previous[f"a{i:02d}"] = dict(
                _snap(0.4, 15000, 0.7, 500000, workspace=ws),
                plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": ws},
            )

        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
            # 1000 / 1005: ONLY 5h primary recovers on A & B (secondary stays 70%@500000) -> 1 global event + 1 alert.
            self.record(0, 1000, dict(_snap(1.0, 19000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
            self.record(1, 1005, dict(_snap(1.0, 19005, 0.7, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"}))
            self.assertEqual(len(self.db.reset_events), 1)
            self.assertEqual(self.db.reset_events[0][3], "confirmed_global_reset")
            self.assertEqual(notify_m.call_count, 1)
            self.assertEqual(self.state["stage"], "catching_up")
            self.assertNotIn("next_wave", self.state)
            self.assertIn("a02", self.state["baselines"])

            # 1016 / 1021: A & B primary locked (99%), secondary still 70%@500000.
            self.record(0, 1016, dict(_snap(0.99, 19002, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
            self.record(1, 1021, dict(_snap(0.99, 19007, 0.7, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"}))

            # 1031 / 1036: 31s later, 7d secondary arrives floating on A & B -> MUST stay 1 global event & 1 alert!
            self.record(0, 1031, dict(_snap(0.99, 19002, 1.0, 1031 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
            self.record(1, 1036, dict(_snap(0.99, 19007, 1.0, 1036 + 604800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"}))
            self.assertEqual(len(self.db.reset_events), 1)
            self.assertEqual(notify_m.call_count, 1)
            self.assertNotIn("next_wave", self.state)
            self.assertIn("a02", self.state["baselines"])

            # 1050: laggard C finally resets -> absorbed cleanly into wave 1 catching_up!
            self.record(2, 1050, dict(_snap(1.0, 19050, 1.0, 1050 + 604800, workspace="wc"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wc"}))
            self.assertEqual(len(self.db.reset_events), 1)
            self.assertEqual(notify_m.call_count, 1)
            self.assertIn("a02", self.state["settled"])
            self.assertNotIn("a02", self.state["baselines"])
            self.assertEqual(self.db.event_details[1][0], 3)

            # Verify local account refresh wake is decoupled from catching_up: account A's late 7d recovery still wakes!
            acc_local = dict(self.db.accounts["a00"], name="a00_local", last_snapshot=None, last_seen=None, due_at=0)
            fdb_local = FakeDB(acc_local)
            fdb_local.probe_policies["codex"] = copy.deepcopy(self.db.probe_policies["codex"])
            fdb_local.probe_policies["codex"]["state"]["settled"].append("a00_local")
            local_sends = []
            cur_loc = [dict(_snap(0.99, 19002, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})]
            at_loc = 1016

            class _LocCl:
                def read(self): return copy.deepcopy(cur_loc[0])
                def wake(self, *a, **kw): local_sends.append(at_loc); return "sent"

            cl_loc = _LocCl()
            for ts_l, doc_l in (
                (1016, cur_loc[0]),
                (1031, dict(_snap(0.99, 19002, 1.0, 1031 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
            ):
                at_loc = ts_l
                cur_loc[0] = doc_l
                cyc_l = engine.Cycle(fdb_local, dict(fdb_local.account), "g1", cl_loc, clock=lambda: at_loc)
                cyc_l.read("poll")
                cyc_l.wake_one()
                cyc_l.schedule()
            self.assertEqual(local_sends, [1031])

    def test_round5_matrix13_catching_up_multi_positive_upgrade_audit_invariant(self):
        # A & B (account_id=wx, no name) confirm workspace_reset_confirmed;
        # during catching_up, C (workspace_name=TeamX) arrives at 1010 and D (workspace_name=TeamY) arrives at 1015
        # forming proof_pair=[C, D]. Both C and D MUST be in positive_verifiers & checked_accounts with matching counts!
        from quota_refresh import alerts

        self.fleet(4, reset_at=15000)
        self.db.accounts["a00"].update(identity={"user": "u0", "workspace": "wx"}, plan_tag="TEAM", probe_priority=0)
        self.previous["a00"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wx", workspace_name=None), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wx"})
        self.db.accounts["a01"].update(identity={"user": "u1", "workspace": "wx"}, plan_tag="TEAM", probe_priority=0)
        self.previous["a01"] = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wx", workspace_name=None), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wx"})
        self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "TeamX"}, plan_tag="TEAM", probe_priority=1)
        self.previous["a02"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="TeamX", workspace_name="TeamX"), plan="team", workspace_source="workspace_name", identity={"user": "u2", "workspace": "TeamX"})
        self.db.accounts["a03"].update(identity={"user": "u3", "workspace": "TeamY"}, plan_tag="TEAM", probe_priority=1)
        self.previous["a03"] = dict(_snap(1.0, 15000, 1.0, 500000, workspace="TeamY", workspace_name="TeamY"), plan="team", workspace_source="workspace_name", identity={"user": "u3", "workspace": "TeamY"})

        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
            self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wx", workspace_name=None), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wx"}))
            self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="wx", workspace_name=None), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wx"}))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            # 1010: C arrives -> cannot yet prove global against nameless wx, MUST still update verification set!
            self.record(2, 1010, dict(_snap(1.0, 19010, 1.0, 605810, workspace="TeamX", workspace_name="TeamX"), plan="team", workspace_source="workspace_name", identity={"user": "u2", "workspace": "TeamX"}))
            self.assertEqual(self.state["outcome"], "workspace_reset_confirmed")
            _, det_mid = self.db.event_details[1]
            self.assertIn("a02", det_mid["verification"]["positive_verifiers"])
            self.assertIn("a02", det_mid["verification"]["checked_accounts"])
            self.assertEqual(notify_m.call_count, 0)

            # 1015: D arrives -> C+D prove global -> upgrades with COMPLETE audit closure!
            self.record(3, 1015, dict(_snap(1.0, 19015, 1.0, 605815, workspace="TeamY", workspace_name="TeamY"), plan="team", workspace_source="workspace_name", identity={"user": "u3", "workspace": "TeamY"}))
            self.assertEqual(self.state["outcome"], "confirmed_global_reset")
            self.assertEqual(notify_m.call_count, 1)
            _, det = self.db.event_details[1]
            ver = det["verification"]
            self.assertEqual(set(ver["proof_pair"]), {"a02", "a03"})
            self.assertTrue(set(ver["proof_pair"]) <= set(ver["checked_accounts"]))
            self.assertTrue(set(ver["proof_pair"]) <= set(ver["positive_verifiers"]))
            self.assertEqual(set(ver["positive_verifiers"]), {"a01", "a02", "a03"})
            self.assertEqual(set(ver["checked_accounts"]), {"a00", "a01", "a02", "a03"})
            self.assertEqual((ver["k_positive"], ver["n_verifiers"]), (3, 3))
            self.assertEqual(ver["proof_sources"], {"a02": "catchup", "a03": "catchup"})

    def test_round5_matrix14_full_to_full_strict_and_uniform_15s_confirm_interval(self):
        # 100->99 and 99->99 must NEVER stage was_full or confirm global at 1/10/15/16s;
        # 98->99 and 100->100 must NEVER confirm at 1s or 10s, and confirm cleanly at 15s and 16s!
        from quota_refresh import alerts
        from quota_refresh.quota import analyze_snapshot_transition

        for start_rem, jump_rem, expect_confirm_at_15 in (
            (1.0, 0.99, False),
            (0.99, 0.99, False),
            (0.98, 0.99, True),
            (1.0, 1.0, True),
        ):
            for dt_s in (1, 10, 15, 16):
                with self.subTest(start_rem=start_rem, jump_rem=jump_rem, dt_s=dt_s):
                    self.fleet(3, reset_at=15000)
                    for i in (0, 1):
                        self.db.accounts[f"a{i:02d}"].update(identity={"user": f"u{i}", "workspace": "wa"}, plan_tag="TEAM")
                        self.previous[f"a{i:02d}"] = dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": f"u{i}", "workspace": "wa"})
                    self.db.accounts["a02"].update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=1090, probe_reset_at=500000)
                    self.previous["a02"] = dict(_snap(start_rem, 1090, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                    with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                        self.record(0, 1000, dict(_snap(1.0, 19000, 1.0, 605800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                        self.record(1, 1005, dict(_snap(1.0, 19005, 1.0, 605805, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wa"}))
                        s_j = dict(_snap(jump_rem, 19010, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                        _, obs1, _ = analyze_snapshot_transition(self.previous["a02"], s_j, 102, 1010, provider="codex")
                        if not expect_confirm_at_15:
                            self.assertNotIn("primary", ((obs1.get("codex") or {}).get("pending_advance") or {}))
                        else:
                            pa_e = ((obs1.get("codex") or {}).get("pending_advance") or {}).get("primary") or {}
                            self.assertEqual(bool(pa_e.get("was_full")), start_rem == 1.0 and jump_rem == 1.0)
                        s_j["window_obs"] = obs1
                        self.record(2, 1010, s_j)
                        self.assertEqual(notify_m.call_count, 0)

                        s_f = dict(_snap(jump_rem, 19010, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                        _, obs2, _ = analyze_snapshot_transition(self.previous["a02"], s_f, 1010, 1010 + dt_s, provider="codex")
                        s_f["window_obs"] = obs2
                        self.record(2, 1010 + dt_s, s_f)
                        should_confirm = expect_confirm_at_15 and dt_s >= 15
                        self.assertEqual(notify_m.call_count, 1 if should_confirm else 0)
                        self.assertEqual(
                            self.state["outcome"],
                            "confirmed_global_reset" if should_confirm else "workspace_reset_confirmed",
                        )

    def test_round5_matrix17_fakedb_identity_evolution_and_claimed_manual_check_parity(self):
        # Multi-case regression scenario:
        # A) Two accounts starting with workspace=None evolving to distinct native workspace IDs produce
        #    identical confirmed_global_reset via BOTH ProbeWaveTests.record() AND production Cycle.read().
        # B) Claimed account running Cycle.read("manual_check") + Cycle.schedule(check_only=True) works on FakeDB.
        from quota_refresh import alerts

        for entry_mode in ("probe_record", "cycle_read"):
            with self.subTest(entry_mode=entry_mode):
                self.fleet(2, reset_at=15000)
                for i in (0, 1):
                    self.db.accounts[f"a{i:02d}"].update(
                        identity={"user": f"u{i}", "workspace": None}, plan_tag="TEAM",
                        probe_priority=0, min_reset_at=15000, probe_reset_at=500000,
                        poll_seconds=600, min_poll_seconds=60, accel_ratio=0.25, lead_seconds=300,
                        targets={"codex": "gpt-6-luna"}, wake_models={}, probe_configs={}, probe_state={},
                    )
                    self.previous[f"a{i:02d}"] = dict(
                        _snap(0.4, 15000, 0.7, 500000, workspace=None, workspace_name=None),
                        plan="team", workspace_source="unknown", identity={"user": f"u{i}", "workspace": None},
                    )
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    for idx, ts, ws_new in ((0, 1000, "ws_alpha"), (1, 1005, "ws_beta")):
                        new_doc = dict(
                            _snap(1.0, ts + 18000, 1.0, ts + 604800, workspace=ws_new, workspace_name=f"Org{idx}"),
                            plan="team", workspace_source="account_id", identity={"user": f"u{idx}", "workspace": ws_new},
                        )
                        if entry_mode == "probe_record":
                            self.record(idx, ts, new_doc)
                        else:
                            row = self.db.accounts[f"a{idx:02d}"]
                            self.db.account = row
                            cl = mock.Mock()
                            cl.read.side_effect = lambda d=new_doc: copy.deepcopy(d)
                            engine.Cycle(self.db, dict(row), "g1", cl, clock=lambda t=ts: t).read("poll")
                    self.assertEqual(self.state["outcome"], "confirmed_global_reset")
                    self.assertEqual(notify_m.call_count, 1)
                    self.assertEqual(self.db.accounts["a00"]["identity"]["workspace"], "ws_alpha")
                    self.assertEqual(self.db.accounts["a01"]["identity"]["workspace"], "ws_beta")

        # B) FakeDB handles Cycle.schedule(check_only=True) with claim_due set across all 3 CASE branches!
        self.fleet(1, reset_at=15000)
        row = self.db.accounts["a00"]
        row.update(
            poll_seconds=600, min_poll_seconds=60, accel_ratio=0.25, lead_seconds=300,
            targets={"codex": "gpt-6-luna"}, wake_models={}, probe_configs={}, probe_state={},
            check_only=True,
        )
        doc_mc = dict(_snap(0.4, 15000, 0.7, 500000, workspace="w0"), identity={"user": "u0", "workspace": "w0"})
        cl_mc = mock.Mock()
        cl_mc.read.side_effect = lambda: copy.deepcopy(doc_mc)
        for cur_due, claim_due, expect_due in (
            (1030, 1030, 1600),  # normal claim replacement -> next_due (at + poll = 1600)
            (1012, 1030, 1012),  # external tightening preserved -> LEAST(1012, 1600) = 1012
            (0, 1030, 1001),     # concurrent due_at=0 wakeup -> at + 1 = 1001
        ):
            with self.subTest(cur_due=cur_due, claim_due=claim_due):
                row["check_only"] = True
                row["due_at"] = cur_due
                cyc = engine.Cycle(self.db, dict(row, claim_due=claim_due), "g1", cl_mc, clock=lambda: 1000)
                cyc.read("manual_check")
                cyc.schedule(check_only=True)
                self.assertFalse(row["check_only"])
                self.assertEqual(row["due_at"], expect_due)

    def test_catchup_single_canary_across_runners_and_multi_hour_re_excitation(self):
        # Default 10m base (600s), 1m floor (60s), default ratios (0.25, 0.5) -> 150s -> 300s -> 600s
        self.fleet(6, probe_seconds=600, min_probe_seconds=60, accel_ratios=(0.25, 0.5), reset_at=25000)
        self.db.accounts["a05"].update(probe_priority=None, min_reset_at=None)
        self.record(0, 1000, _snap(1, None, 1, None, workspace="w0"))
        self.record(1, 1002, _snap(1, None, 1, None, workspace="w1"))
        self.assertEqual(self.state["stage"], "catching_up")
        total, detail = self.db.event_details[1]
        self.assertEqual(total, 2)
        self.assertCountEqual(detail["refreshed_accounts"], ["a02", "a03", "a04", "a05"])
        # a05 (idle, no baseline) gets 1 gentle paced visit at 1002 + 150 = 1152; only 1 laggard (a02) gets immediate check!
        self.assertEqual(self.db.accounts["a05"]["due_at"], 1152)
        self.assertEqual(self.db.accounts["a02"]["due_at"], 0)
        self.assertEqual(self.db.accounts["a03"]["due_at"], 9000)
        self.assertEqual(self.db.accounts["a04"]["due_at"], 9000)

        # Negative reads rotate 1 laggard at a time with clean tiers: step 1 = 300s (50%), step 2+ = 600s (100% base!)
        self.db.accounts["a02"]["due_at"] = 9000
        self.record(2, 1010)
        self.assertEqual(self.db.accounts["a03"]["due_at"], 1310)  # step 1: 0.50 * 600 = 300s
        self.assertEqual(self.db.accounts["a04"]["due_at"], 9000)
        self.assertIsNone(probe.evaluate_canary_probes(self.db, "unrelated", 1150))
        self.db.accounts["a03"]["due_at"] = 9000
        self.record(3, 1310)
        self.assertEqual(self.db.accounts["a04"]["due_at"], 1910)  # step 2: 1.00 * 600 = 600s (normal baseline rate!)
        self.db.accounts["a04"]["due_at"] = 9000
        self.record(4, 1910)
        self.assertEqual(self.db.accounts["a02"]["due_at"], 2510)  # step 3: 1.00 * 600 = 600s

        # 3 hours later (t = 11800), a02 receives OpenAI's next shard rollout -> merges into event #1 & re-excites chain!
        self.db.accounts["a03"]["due_at"] = 19000
        self.record(2, 11800, _snap(1, None, 1, None, workspace="w2"))
        self.assertEqual(self.state["backoff_step"], 0)
        self.assertEqual(self.db.accounts["a03"]["due_at"], 0)  # Immediately chains next stale laggard!
        self.record(3, 11802, _snap(1, None, 1, None, workspace="w3"))
        self.record(4, 11804, _snap(1, None, 1, None, workspace="w4"))
        # Replica oscillation on already-settled account does not double-count or spawn a second event
        self.record(3, 11810, _snap(0.4, 25000, workspace="w3"))
        self.record(3, 11820, _snap(1, None, 1, None, workspace="w3"))
        self.assertEqual(len(self.db.reset_events), 1)
        self.assertEqual(self.db.event_details[1][0], 5)
        self.assertEqual(self.state["baselines"], {})
        until = self.state["until"]
        self.assertEqual(probe.evaluate_canary_probes(self.db, "r0", until - 1), 1)
        probe.evaluate_canary_probes(self.db, "r0", until)
        self.assertEqual(self.state, {})

    def test_official_card_conservation_plan_subtypes_spend_cap_and_live_agy_tier(self):
        # 1) Codex card conservation with `grantedAt` (1 new card granted + 1 old card redeemed at same availableCount=1)
        old_c = {"id": "rc_old", "granted": 500, "expires": 20000, "status": "available", "type": "codexRateLimits"}
        new_c = {"id": "rc_new", "granted": 950, "expires": 30000, "status": "available", "type": "codexRateLimits"}
        prev_s = _snap(0.1, 15000, cards=[old_c])
        cur_s = _snap(1.0, None, cards=[new_c])
        self.assertEqual(probe.detect_unexpected_reset("codex", prev_s, cur_s, 900, 1000)["kind"], "card_reset")

        # 2) `status='redeeming'` is recognized as official card reset
        redeeming_c = dict(old_c, status="redeeming")
        cur_redeeming = dict(_snap(1.0, None, cards=[redeeming_c]), card_count=0)
        self.assertEqual(probe.detect_unexpected_reset("codex", prev_s, cur_redeeming, 900, 1000)["kind"], "card_reset")

        # 3) Truncated `credits[]` list (`card_count=5` while backend capped `cards` to 1 item) -> `unverified_reset`
        capped_prev = dict(_snap(0.1, 15000, cards=[old_c]), card_count=5)
        capped_cur = dict(_snap(1.0, None, cards=[old_c]), card_count=4)
        self.assertEqual(probe.detect_unexpected_reset("codex", capped_prev, capped_cur, 900, 1000)["kind"], "unverified_reset")

        # 4) Exact Codex PlanType subtypes (`self_serve_business_prolite` -> `business`, and pool-level `planType`)
        p_biz1 = dict(_snap(0.1, 15000), plan="self_serve_business_prolite")
        p_biz2 = dict(_snap(1.0, None), plan="business")
        self.assertEqual(probe.detect_unexpected_reset("codex", p_biz1, p_biz2, 900, 1000)["kind"], "plan_change")

        # 5) Workspace admin raising `individualLimit.limit` (`10` -> `50` with unchanged 40% window) -> None!
        sp_prev = _snap(0.4, 15000)
        sp_prev["allowed"] = False
        sp_prev["groups"]["codex"].update(
            blocked=True, spend_blocked=True, blocked_until=99000, spend_limit={"limit": "10", "reset": 99000}
        )
        sp_cur = _snap(0.4, 15000)
        sp_cur["groups"]["codex"]["spend_limit"] = {"limit": "50", "reset": 99000}
        self.assertIsNone(probe.detect_unexpected_reset("codex", sp_prev, sp_cur, 900, 1000))

        # 6) Antigravity cached `.account-meta.json` refreshes live `loadCodeAssist` on early reset to catch PRO -> ULTRA!
        acc = _agy_account()
        db = FakeDB(dict(acc))
        s_agy_prev = _agy_snap(0.2, 12000, 0.4, 180000)
        s_agy_cur = dict(_agy_snap(1.0, 1100 + 18000, 1.0, 1100 + 604800), plan_from_cache=True)
        reads = [s_agy_prev, s_agy_cur]

        class LiveTierClient:
            def read(self):
                return reads.pop(0)

            def refresh_plan(self, snapshot):
                snapshot["plan"] = "g1-ultra-tier"
                snapshot["plan_verified"] = True
                snapshot.pop("plan_from_cache", None)

        live_client = LiveTierClient()
        engine.Cycle(db, db.account, "g1", live_client, clock=lambda: 1000).read("poll")
        engine.Cycle(db, db.account, "g1", live_client, clock=lambda: 1100).read("poll")
        self.assertIn("plan_change_excluded", db.reset_events[0])

    def test_confirmation_times_out_without_inventing_a_negative(self):
        self.fleet(3)
        self.record(0, 1000, _snap(1, None, workspace="w0"))
        self.record(1, 1050)
        self.assertIsNone(probe.evaluate_canary_probes(self.db, "r1", 1100))
        self.state["next_probe_at"] = 10**25
        probe.evaluate_canary_probes(self.db, "r0", 1120)
        self.assertGreater(self.state["next_probe_at"], 1120)
        # The coordinator is offline at expiry. An unrelated runner leaves the policy alone.
        end = self.state["until"]
        probe.evaluate_canary_probes(self.db, "unrelated", end)
        self.assertEqual(self.state["stage"], "confirming")
        probe.evaluate_canary_probes(self.db, "r1", end)
        self.assertEqual(self.state, {})
        self.assertIn("confirmation_timeout", self.db.reset_events[0])
        self.assertEqual(self.db.reset_events[0][-1]["sprt"]["n_verifiers"], 1)

    def test_census_excludes_local_plan_change_and_confirms_independent_arrival(self):
        self.fleet(4)
        self.db.accounts["a03"]["probe_priority"] = 1  # A full, running timer gives no negative evidence.
        self.record(0, 1000, _snap(1, None, workspace="w0"))
        self.assertEqual(self.state["panel_order"], ["a01", "a02"])
        self.record(2, 1010, dict(_snap(1, None, workspace="w2"), plan="team"))
        self.assertIn("a02", self.state["excluded"])
        self.assertEqual(self.state["stage"], "confirming")
        self.record(1, 1030, _snap(1, None, workspace="w1"))
        total, detail = self.db.event_details[1]
        self.assertEqual(total, 2)
        self.assertEqual(detail["sprt"]["n_verifiers"], 1)
        self.assertNotIn("a02", detail["refreshed_accounts"])
        self.assertIn("a02", self.state["excluded"])

    def test_two_concurrent_early_recoveries_keep_the_pre_reset_panel(self):
        self.fleet(2)
        for idx, at in ((0, 1002), (1, 1000)):
            name = f"a{idx:02d}"
            row = self.db.accounts[name]
            initial = dict(_snap(.7, 20000, workspace=row["identity"]["workspace"]), identity=row["identity"])
            restored = dict(_snap(1, None, 1, None, workspace=row["identity"]["workspace"]), identity=row["identity"])
            sid = -1 - idx
            self.db.snapshots[sid] = {"id": sid, "at": 900, "data": initial}
            original_summary = (row["probe_priority"], row["min_reset_at"])
            row.update(last_snapshot=sid, last_seen=900, identity=initial["identity"],
                       poll_seconds=300, lead_seconds=60, targets={"codex": "gpt-6-luna"})
            client = mock.Mock()
            client.read.side_effect = lambda: copy.deepcopy(restored)
            self.db.account = row
            def record(*args):
                self.assertEqual((row["probe_priority"], row["min_reset_at"]), original_summary)
                return probe.on_snapshot_recorded(*args)
            with mock.patch.object(engine, "on_snapshot_recorded", side_effect=record):
                engine.Cycle(self.db, dict(row), "g1", client, clock=lambda: at).read("poll")
            self.assertEqual((row["probe_priority"], row["min_reset_at"]), (None, None))
        self.assertEqual(self.db.event_details[1][0], 2)
        self.assertEqual(len(self.db.reset_events), 1)

    def test_recorded_redemption_requires_matching_generation_time_and_result(self):
        for gen, state, outcome, attempted, excluded in (
                ("g1", "done", "reset", 99, True), ("g1", "done", "alreadyRedeemed", 1000, True),
                ("g1", "dispatching", "uncertain", 950, True), ("g1", "pending", "nothingToReset", 999, False),
                ("old", "done", "reset", 999, False), ("g1", "done", "reset", 1001, False),
                ("g1", "done", "reset", 39, False), ("g1", "pending", None, None, False)):
            with self.subTest(gen=gen, state=state, outcome=outcome, attempted=attempted):
                self.fleet(2)
                self.db.actions[1] = {"account": "a00", "generation": gen, "kind": "redeem", "state": state,
                                      "outcome": outcome, "attempted_at": attempted, "created_at": 50}
                self.record(0, 1000, _snap(1, None, workspace="w0"))
                if excluded:
                    self.assertIn("card_reset_excluded", self.db.reset_events[0])
                    self.assertEqual(self.db.accounts["a01"]["due_at"], 9000)
                else:
                    self.assertEqual(self.state["stage"], "confirming")
                    self.assertEqual(self.db.accounts["a01"]["due_at"], 0)


class EngineBehaviorTests(unittest.TestCase):
    @contextmanager
    def undated_card(self, *, auto=True):
        account = {
            "name": "review-card", "provider": "codex", "runner": profiles.RUNNER, "enabled": True,
            "wake": False, "redeem": auto, "poll_seconds": 900, "lead_seconds": 300, "targets": None,
            "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1", "last_snapshot": None,
            "due_at": 5000,
        }
        card = {"id": "undated", "status": "available", "type": "codexRateLimits", "expires": None}
        snapshot = _snap(0.4, 4500, cards=[card])
        db = FakeDB(account, book=_synced_codex_book(snapshot))
        client = mock.Mock()
        client.read.side_effect = lambda: json.loads(json.dumps(snapshot))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.dict(engine.PROVIDERS, {"codex": lambda profile: client}):
            profiles.Profile(account["name"]).activate("g1")
            yield db, client

    def test_undated_card_nothing_to_reset_is_terminal_including_legacy_pending(self):
        with self.undated_card() as (db, client):
            client.consume.return_value = "nothingToReset"
            name = db.account["name"]
            result = engine.redeem_now(db, name, clock=lambda: 1000)
            self.assertEqual((result["state"], result["outcome"], result["card_expires"]), ("done", "nothingToReset", None))
            action = db.actions[result["action_id"]]
            action.update(state="pending", due_at=1000)  # Previous releases persisted this after a no-op.
            cycle = engine.Cycle(db, db.account, "g1", client, clock=lambda: 1001)
            cycle.snap = client.read()
            cycle.redeem_one()
            cycle.redeem_one()
            self.assertEqual((action["state"], client.consume.call_count), ("done", 1))

    def test_undated_manual_timeout_replays_original_request_after_backoff(self):
        for auto in (True, False):
            with self.subTest(auto=auto), self.undated_card(auto=auto) as (db, client):
                stamp = 1000
                client.consume.side_effect = [TimeoutError(), TimeoutError(), "nothingToReset"]
                with self.assertRaises(TimeoutError):
                    engine.redeem_now(db, db.account["name"], clock=lambda: stamp)
                row, = db.actions.values()
                self.assertEqual((row["state"], row["outcome"], row["due_at"], db.account["due_at"]),
                                 ("dispatching", "uncertain", 1030, 1030))
                cycle = engine.Cycle(db, db.account, "g1", client, clock=lambda: stamp, book=db.book)
                cycle.snap = client.read()
                cycle.redeem_one()
                client.consume.assert_called_once()
                stamp = row["due_at"]
                with self.assertRaises(TimeoutError):
                    cycle.redeem_one()
                self.assertGreater(row["due_at"], stamp)
                cycle.schedule()
                self.assertEqual(db.account["due_at"], row["due_at"])
                stamp = row["due_at"]
                cycle.redeem_one()
                self.assertEqual(client.consume.call_args_list, [mock.call("undated", str(row["request_id"]))] * 3)
                self.assertEqual((row["state"], row["outcome"]), ("done", "nothingToReset"))

    def test_failure_without_card_deadline_uses_regular_backoff(self):
        db = mock.Mock()
        account = {"name": "review", "generation": "g1", "failures": 2}
        with mock.patch.object(engine, "one", return_value={"expiry": None}):
            engine.failure(db, account, ProviderError("unavailable"), 1000)
        self.assertEqual(db.execute.call_args.args[1], ("retry", "unavailable", 1020, "review"))

    def test_manual_wake_with_explicit_empty_or_missing_groups_sends_nothing(self):
        with self.undated_card(auto=False) as (db, client):
            db.account["wake"] = True
            for targets in ({}, {"absent-from-snapshot": ""}):
                with self.subTest(targets=targets):
                    db.account["targets"] = targets
                    result = engine.wake_now(db, db.account["name"], clock=lambda: 1000)
                    self.assertEqual(result["results"], [])
                    self.assertFalse(any(action["kind"] == "wake" for action in db.actions.values()))
                    client.wake.assert_not_called()

    def test_schedule_uses_only_enabled_group_boundaries_but_keeps_polling(self):
        with self.undated_card(auto=False) as (db, client):
            cycle = engine.Cycle(db, db.account, "g1", client, clock=lambda: 1000)
            cycle.snap = client.read()
            cycle.snap["groups"]["off"] = {"blocked_until": 1010, "windows": {"x": {"reset": 1011}}}
            cycle.snap["groups"]["codex"]["windows"]["primary"]["reset"] = 1001
            for wake, targets, deadline in ((True, {}, 1900), (False, {"codex": ""}, 1900), (True, {"codex": ""}, 1001)):
                with self.subTest(wake=wake, targets=targets):
                    cycle.a["wake"] = wake
                    cycle.targets = targets
                    cycle.schedule()
                    self.assertEqual(db.account["due_at"], deadline)
            cycle.snap["groups"]["off"]["windows"]["x"]["reset"] = 999
            cycle.snap["groups"]["codex"]["windows"]["primary"]["reset"] = 1700
            cycle.schedule()
            self.assertEqual(db.account["due_at"], 1700)
            cycle.snap["groups"]["codex"]["windows"]["primary"]["reset"] = 999
            cycle.schedule()
            self.assertEqual(db.account["due_at"], 1015)

    def test_blocked_until_natural_boundary_excludes_only_the_unblock_signal(self):
        at = 1796083200  # 2026-12-01 00:00:00 UTC
        before = _snap(0.8, at + 7200)
        after = _snap(0.8, at + 7200)
        before["allowed"] = False
        group = before["groups"]["codex"]
        # None of the usage windows is due at the monthly limit's boundary.
        group["windows"]["secondary"]["reset"] = after["groups"]["codex"]["windows"]["secondary"]["reset"] = at + 604800
        for deadline in (at - 1, at, at + probe.EARLY_MARGIN_SECONDS):
            with self.subTest(deadline=deadline):
                group.update(blocked=True, blocked_until=deadline)
                self.assertIsNone(probe.detect_unexpected_reset("codex", before, after, at - 120, at))
        for deadline in (None, 0, at + probe.EARLY_MARGIN_SECONDS + 1):
            with self.subTest(early=deadline):
                group["blocked_until"] = deadline
                self.assertEqual(probe.detect_unexpected_reset("codex", before, after, at - 120, at)["kind"], "unexpected_reset")
        group["blocked_until"] = at
        after["groups"]["codex"]["windows"]["primary"]["remaining"] = 1.0
        self.assertEqual(probe.detect_unexpected_reset("codex", before, after, at - 120, at)["kind"], "unexpected_reset")

    def test_five_hour_wake_settles_immediately_when_weekly_timer_unchanged(self):
        acc = {"name": "codex-main", "provider": "codex", "runner": "oci", "enabled": True,
               "wake": True, "redeem": True, "poll_seconds": 900, "lead_seconds": 300,
               "targets": None, "identity": {}, "generation": None, "last_snapshot": None}
        db = FakeDB(acc)
        now_val = [100]
        reads = [
            _snap(0.0, 200, 0.7, 500000),
            _snap(1.0, None, 0.7, 500000),
            _snap(0.99, 18205, 0.7, 500000),
        ]
        book = _synced_codex_book(reads[0])
        sent_calls = []

        class Client:
            def read(self):
                return reads.pop(0)

            def wake(self, model, effort="low", service_tier="default"):
                sent_calls.append((model, effort, service_tier))
                now_val[0] = 205
                return "sent"

        cycle = engine.Cycle(db, acc, "gen-1", Client(), clock=lambda: now_val[0], book=book)
        cycle.read("poll")
        now_val[0] = 202
        cycle.read("poll")
        cycle.wake_one()
        cycle.schedule()
        wake_action = next(a for a in db.actions.values() if a["kind"] == "wake")
        self.assertEqual(sent_calls, [("gpt-6-luna", "low", "default")])
        self.assertEqual(wake_action["context"]["prompt"], "Output OK only")
        self.assertEqual(wake_action["state"], "done")
        self.assertEqual(wake_action["outcome"], "sent")
        self.assertEqual(wake_action["evidence"]["primary"]["observation"], "started")
        self.assertEqual(wake_action["evidence"]["secondary"]["observation"], "unchanged")
        self.assertEqual(db.account["due_at"], 205 + 900)

    def test_redeem_lead_shrink_realigns_due_at_and_timeout_stays_before_expiry(self):
        acc = {"name": "codex-main", "provider": "codex", "runner": "oci", "enabled": True,
               "wake": False, "redeem": True, "poll_seconds": 900, "lead_seconds": 600,
               "targets": {"codex": ""}, "identity": {}, "generation": None, "last_snapshot": None}
        db = FakeDB(acc)
        now_val = [1000]
        card = {"id": "card-1", "expires": 1500, "status": "available", "type": "codexRateLimits"}

        class Client:
            def __init__(self):
                self.consume_Behavior = "nothingToReset"

            def read(self):
                return _snap(1.0, 5000, cards=[card])

            def consume(self, card_id, request_id):
                if isinstance(self.consume_Behavior, Exception):
                    raise self.consume_Behavior
                return self.consume_Behavior

        client = Client()
        cycle = engine.Cycle(db, acc, "gen-1", client, clock=lambda: now_val[0])
        cycle.read("poll")
        cycle.redeem_one()
        action = next(iter(db.actions.values()))
        self.assertEqual(action["outcome"], "nothingToReset")

        # Operator lowers lead_seconds to 100 while attempts > 0; should realign due_at to 1400, not spin at t+1.
        acc["lead_seconds"] = 100
        now_val[0] = 1100
        action["due_at"] = 1050
        cycle.read("poll")
        cycle.redeem_one()
        self.assertEqual(db.actions[action["id"]]["due_at"], 1400)

        # Near expiry (20s left), a transport timeout must keep action.due_at < expires for idempotent replay.
        now_val[0] = 1480
        db.actions[action["id"]]["due_at"] = 1480
        acc["lead_seconds"] = 300
        client.consume_Behavior = ProviderError("Codex RPC timed out")
        cycle.snap = _snap(0.2, 5000, cards=[card])
        with self.assertRaises(ProviderError):
            cycle.redeem_one()
        self.assertEqual(db.actions[action["id"]]["state"], "dispatching")
        self.assertLess(db.actions[action["id"]]["due_at"], 1500)

    def test_workspace_name_upgrades_to_account_id_without_false_mismatch(self):
        acc = {"name": "codex-main", "provider": "codex", "runner": "oci", "enabled": True,
               "wake": False, "redeem": False, "poll_seconds": 900, "lead_seconds": 300,
               "targets": {}, "identity": {"user": "u1", "workspace": "Team"},
               "generation": "gen-1", "last_snapshot": None}
        db = FakeDB(acc)

        class Client:
            def read(self):
                return _snap(1.0, 5000, workspace="acct_uuid_1", workspace_name="Team")

        cycle = engine.Cycle(db, acc, "gen-1", Client(), clock=lambda: 100)
        cycle.read("poll")
        self.assertEqual(db.account["identity"]["workspace"], "acct_uuid_1")

    def test_observe_waits_when_triggering_window_omitted_and_schedule_keeps_due_zero(self):
        acc = {"name": "codex-main", "provider": "codex", "runner": "oci", "enabled": True,
               "wake": True, "redeem": False, "poll_seconds": 900, "lead_seconds": 300,
               "targets": {"codex": ""}, "identity": {}, "generation": "gen-1", "last_snapshot": None, "due_at": 30}
        db = FakeDB(acc)
        db._seq += 1
        db.actions[1] = {
            "id": 1, "account": "codex-main", "generation": "gen-1", "kind": "wake", "target": "codex",
            "event_key": "1:codex", "request_id": "u", "state": "observe", "due_at": 100, "expires": None,
            "created_at": 100, "attempts": 1, "attempted_at": 100, "outcome": "sent",
            "context": {
                "before": {
                    "primary": {"label": "5h", "reset": None, "disabled": False},
                    "secondary": {"label": "week", "reset": 1000, "disabled": False},
                },
                "signals": ["primary"],
                "required": ["primary", "secondary"],
            },
            "evidence": {},
        }
        partial_snap = _snap(1.0, 18100, 0.7, 1000)
        del partial_snap["groups"]["codex"]["windows"]["primary"]
        cycle = engine.Cycle(db, acc, "gen-1", mock.MagicMock(), clock=lambda: 105)
        cycle.snap = partial_snap
        cycle.observe(partial_snap, 105)
        self.assertEqual(db.actions[1]["state"], "observe")

        # Operator triggers immediate check (due_at=0) while cycle is running; schedule() keeps immediate wakeup.
        db.account["due_at"] = 0
        cycle.schedule()
        self.assertEqual(db.account["due_at"], 106)

    def test_new_account_auto_activates_unstarted_full_window_and_syncs_external_card_redeem(self):
        acc = {"name": "antigravity_1111222233334444", "provider": "antigravity", "runner": "oci",
               "enabled": True, "wake": True, "redeem": False, "poll_seconds": 900, "lead_seconds": 300,
               "targets": None, "identity": {}, "generation": None, "last_snapshot": None}
        db = FakeDB(acc)
        now_val = [500]
        # Group 1 ("Gemini Models") already has active timers; Group 2 ("Claude and GPT models") has reset=0 at 100%!
        snap_before = {
            "groups": {
                "Gemini Models": {"windows": {
                    "g5h": {"label": "5h", "minutes": None, "remaining": 0.85, "unit": "fraction", "reset": 10000, "disabled": False},
                }, "blocked": False, "blocked_until": None, "model": None, "members": ["Gemini 4 Hydrogen"]},
                "Claude and GPT models": {"windows": {
                    "c5h": {"label": "5h", "minutes": None, "remaining": 1.0, "unit": "fraction", "reset": 0, "disabled": False},
                    "cwk": {"label": "weekly", "minutes": None, "remaining": 0.99, "unit": "fraction", "reset": 90000, "disabled": False},
                }, "blocked": False, "blocked_until": None, "model": None, "members": ["Claude Sonnet 5.5"]},
            },
            "allowed": True, "identity": {"user": "u@example.com"}, "email": "u@example.com",
            "workspace_name": None, "plan": "g1-ultra-tier", "cards": [], "card_count": None, "card_details": False,
            "models": [
                {"id": "gemini-4-hydrogen-low", "name": "Gemini 4 Hydrogen (Low)"},
                {"id": "claude-sonnet-5-5-low", "name": "Claude Sonnet 5.5 (Low)"},
            ],
        }
        snap_after = json.loads(json.dumps(snap_before))
        snap_after["groups"]["Claude and GPT models"]["windows"]["c5h"] = {
            "label": "5h", "minutes": None, "remaining": 0.995, "unit": "fraction", "reset": 18505, "disabled": False,
        }
        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).date()
        cat_hash = catalog.catalog_fingerprint(snap_before)
        book = {
            "release": catalog.app_release(), "wanted": "s1", "day": today, "checked_at": 100,
            "catalog_hashes": [cat_hash], "errors": {},
            "sources": {
                "antigravity": {"stamp": "s1", "urls": [pricing.ANTIGRAVITY_STATUS], "rates": {}, "flags": {}},
                "google": {"stamp": "s1", "urls": [pricing.GEMINI], "rates": {"gemini-4-hydrogen": {"standard": {"input": "1.5", "output": "7.5"}}}, "flags": {}},
                "anthropic": {"stamp": "s1", "urls": [pricing.CLAUDE], "rates": {"claude-sonnet-5-5": {"standard": {"input": "2", "output": "10"}}}, "flags": {}},
            },
        }
        reads = [snap_before, snap_after]
        woken = []

        class Client:
            def read(self):
                return reads.pop(0)

            def wake(self, model, effort="low", service_tier="default"):
                woken.append((model, effort))
                now_val[0] = 505
                return "sent"

        cycle = engine.Cycle(db, acc, "google:1", Client(), clock=lambda: now_val[0], book=book)
        cycle.read("poll")
        cycle.wake_one()
        # Only the unstarted "Claude and GPT models" group is woken; "Gemini Models" (already running) is NOT touched!
        self.assertEqual(woken, [("claude-sonnet-5-5-low", "low")])
        wake_act = next(a for a in db.actions.values() if a["kind"] == "wake")
        self.assertEqual(wake_act["state"], "done")
        self.assertEqual(wake_act["evidence"]["c5h"]["observation"], "started")

        # Also test external reset-card redemption cleanup in queue_cards
        acc_c = {"name": "codex_1", "provider": "codex", "runner": "oci", "enabled": True,
                 "wake": False, "redeem": True, "poll_seconds": 900, "lead_seconds": 300,
                 "targets": None, "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1", "last_snapshot": None}
        db_c = FakeDB(acc_c)
        c_a = {"id": "c_used_externally", "expires": 9000, "status": "available", "type": "codexRateLimits"}
        c_b = {"id": "c_still_avail", "expires": 12000, "status": "available", "type": "codexRateLimits"}
        c_reads = [_snap(0.5, 5000, cards=[c_a, c_b]), _snap(1.0, 23000, cards=[c_b])]

        class CodexClient:
            def read(self):
                return c_reads.pop(0)

        cyc_c = engine.Cycle(db_c, acc_c, "g1", CodexClient(), clock=lambda: 1000)
        cyc_c.read("poll")
        self.assertEqual(len(db_c.actions), 2)
        cyc_c.read("poll")
        by_target = {a["target"]: a for a in db_c.actions.values()}
        self.assertEqual(by_target["c_used_externally"]["state"], "done")
        self.assertEqual(by_target["c_used_externally"]["outcome"], "observed_redeemed")
        self.assertEqual(by_target["c_still_avail"]["state"], "pending")

    def test_redeem_now_actively_refreshes_balance_and_settles_same_second_wake(self):
        acc = {
            "name": "codex_5555666677778888", "provider": "codex", "runner": "oci", "label": "",
            "enabled": True, "wake": True, "redeem": True, "poll_seconds": 900, "lead_seconds": 300,
            "targets": None, "identity": {"user": "u1", "workspace": "ws_1"},
            "generation": "codex:gen1", "last_snapshot": None, "due_at": 5000,
        }
        c_late = {"id": "card_late", "expires": 90000, "status": "available", "type": "codexRateLimits"}
        c_soon = {"id": "card_soon", "expires": 3000, "status": "available", "type": "codexRateLimits"}
        c_soon_used = {"id": "card_soon", "expires": 3000, "status": "redeemed", "type": "codexRateLimits"}

        # Pre-redeem: 5h at 48%, weekly exhausted at 0%; after_redeem & after_wake happen in the same Unix second 1000!
        s_pre = _snap(0.48, 4500, 0.0, 80000, cards=[c_late, c_soon])
        s_post_redeem = _snap(1.0, 19000, 1.0, 605800, cards=[c_late, c_soon_used])
        s_post_redeem["card_count"] = 1
        s_post_wake = _snap(1.0, 19000, 1.0, 605800, cards=[c_late, c_soon_used])
        s_post_wake["card_count"] = 1

        book = _synced_codex_book(s_pre)
        db = FakeDB(acc, book=book)
        reads = [s_pre, s_post_redeem, s_post_wake]
        consumed = []
        wakes = []

        class FakeCodex:
            def __init__(self, _profile):
                pass

            def read(self):
                return json.loads(json.dumps(reads.pop(0)))

            def consume(self, cid, req_id):
                consumed.append((cid, req_id))
                return "reset"

            def wake(self, model, effort="low", service_tier="default"):
                wakes.append((model, effort, service_tier))
                return "sent"

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.object(profiles, "RUNNER", "oci"), \
                mock.patch.object(engine, "RUNNER", "oci"), \
                mock.patch.dict(engine.PROVIDERS, {"codex": FakeCodex}), \
                mock.patch("quota_refresh.engine.reconcile_account_identity_key", return_value=acc["name"]):
            profiles.Profile(acc["name"]).activate("codex:gen1")
            res = engine.redeem_now(db, acc["name"], clock=lambda: 1000)

        self.assertEqual([c[0] for c in consumed], ["card_soon"])
        self.assertEqual(res["outcome"], "reset")
        self.assertEqual(res["state"], "done")
        self.assertEqual(res["cards_before"], 2)
        self.assertEqual(res["cards_after"], 1)
        self.assertEqual(res["before"]["secondary"]["remaining"], 0.0)
        self.assertEqual(res["after"]["primary"]["remaining"], 1.0)
        self.assertEqual(res["after"]["secondary"]["remaining"], 1.0)
        # Latest snapshot in DB is actively refreshed to 100% + 1 remaining card
        latest_snap = db.snapshots[db.account["last_snapshot"]]["data"]
        self.assertEqual(latest_snap["card_count"], 1)
        self.assertEqual(latest_snap["groups"]["codex"]["windows"]["secondary"]["remaining"], 1.0)
        # Same-second floating placeholder wake stays in 'observe' until >15s confirms the timer locked!
        self.assertEqual(wakes, [("gpt-6-luna", "low", "default")])
        self.assertIsNotNone(res["wake"])
        self.assertEqual(res["wake"]["state"], "observe")
        self.assertEqual(res["wake"]["outcome"], "sent")
        reads.append(s_post_wake)
        follow = engine.Cycle(db, dict(db.account), "codex:gen1", FakeCodex(None), clock=lambda: 1020, book=book)
        follow.read("poll")
        follow.wake_one()
        wake_final = next(a for a in db.actions.values() if a["kind"] == "wake")
        self.assertEqual((wake_final["state"], wake_final["outcome"]), ("done", "sent"))
        self.assertEqual(len(wakes), 1)
        # Excluded from global SPRT reset events
        self.assertTrue(any("card_reset_excluded" in ev for ev in db.reset_events))

    def test_external_card_redemption_above_95pct_queues_timer_lock_wake(self):
        acc = {
            "name": "codex_ext", "provider": "codex", "runner": "oci", "enabled": True,
            "wake": True, "redeem": False, "poll_seconds": 900, "lead_seconds": 300,
            "targets": None, "identity": {"user": "u1", "workspace": "ws_1"},
            "generation": "g1", "last_snapshot": None,
        }
        c1 = {"id": "c_ext", "expires": 9000, "status": "available", "type": "codexRateLimits"}
        c1_used = {"id": "c_ext", "expires": 9000, "status": "redeemed", "type": "codexRateLimits"}
        # Before was 98% (or rounded 100%) with old reset 5000; external card redeem resets to 100% with floating 19000
        s1 = _snap(1.0, 5000, 0.99, 400000, cards=[c1])
        s2 = _snap(1.0, 19000, 1.0, 605800, cards=[c1_used])
        s2["card_count"] = 0
        s3 = _snap(1.0, 19000, 1.0, 605800, cards=[c1_used])
        s3["card_count"] = 0
        book = _synced_codex_book(s1)
        db = FakeDB(acc, book=book)
        reads = [s1, s2, s3, s3]
        wakes = []

        class ExtClient:
            def read(self):
                return copy.deepcopy(reads.pop(0))

            def wake(self, model, effort="low", service_tier="default"):
                wakes.append(model)
                return "sent"

        now_val = [1000]
        cyc = engine.Cycle(db, acc, "g1", ExtClient(), clock=lambda: now_val[0], book=book)
        cyc.read("poll")
        self.assertEqual(len(db.actions), 0)
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(wakes, ["gpt-6-luna"])
        wake_act = next(a for a in db.actions.values() if a["kind"] == "wake")
        self.assertIn("redeemed", wake_act["context"]["signals"])
        self.assertEqual(wake_act["state"], "observe")
        now_val[0] = 1020
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual((wake_act["state"], wake_act["outcome"]), ("done", "sent"))
        self.assertEqual(wakes, ["gpt-6-luna"])

    def test_plan_codex_redemptions_covers_all_plan_a_cases_and_guards(self):
        c1 = {"id": "card_1", "expires": 50000, "status": "available", "type": "codexRateLimits"}
        # Disabled -> baseline lead_seconds
        s_case1 = _snap(0.61, 15000, 0.0, 90000, cards=[c1])
        self.assertEqual(
            engine.plan_codex_redemptions(s_case1, 1000, lead_seconds=300, smart=False)["card_1"],
            {"due_at": 49700, "expires": 50000, "smart_reason": None},
        )
        # Case 1: Weekly = 0%, R_w >= E_1 (regardless of primary remaining 61% or 0%)
        p1 = engine.plan_codex_redemptions(s_case1, 1000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((p1["due_at"], p1["smart_reason"]), (1000, "weekly_exhausted_past_expiry"))

        # Case 2: 5h = 0%, R_5 >= E_1, R_w >= E_1 (even with 69% weekly left)
        s_case2 = _snap(0.0, 52000, 0.69, 400000, cards=[c1])
        p2 = engine.plan_codex_redemptions(s_case2, 35000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((p2["due_at"], p2["smart_reason"]), (35000, "short_exhausted_past_expiry"))

        # Case 3: Dual-pool independent lock (5h = 0%, R_5 >= E_1, EVEN THOUGH R_w < E_1!)
        s_case3 = _snap(0.0, 52000, 0.20, 40000, cards=[c1])
        p3 = engine.plan_codex_redemptions(s_case3, 35000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((p3["due_at"], p3["smart_reason"]), (35000, "dual_pool_locked_past_expiry"))

        # Counterexample: R_w < D_1 AND R_5 < D_1 -> DO NOT overwrite free natural weekly reset!
        s_wait_free = _snap(0.0, 38000, 0.0, 40000, cards=[c1])
        pw = engine.plan_codex_redemptions(s_wait_free, 35000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((pw["due_at"], pw["smart_reason"]), (49700, None))

        # Case 4: Natural reset lands inside [D_1, E_1) or unlock_at >= D_1 -> zero usable time before D_1
        s_case4a = _snap(1.0, 48000, 0.0, 49800, cards=[c1])
        p4a = engine.plan_codex_redemptions(s_case4a, 35000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((p4a["due_at"], p4a["smart_reason"]), (35000, "natural_reset_noop_deadzone"))
        s_case4b = _snap(0.0, 49800, 0.0, 40000, cards=[c1])
        p4b = engine.plan_codex_redemptions(s_case4b, 35000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((p4b["due_at"], p4b["smart_reason"]), (35000, "natural_reset_noop_deadzone"))

        # Case 5: Micro tail < (R_5 - at) / T_w (e.g. 2% < 16200 / 604800 = 2.68%) when R_w > R_5
        s_case5 = _snap(0.0, 17200, 0.02, 200000, cards=[c1])
        p5 = engine.plan_codex_redemptions(s_case5, 1000, lead_seconds=300, smart=True)["card_1"]
        self.assertEqual((p5["due_at"], p5["smart_reason"], p5["check_at"], p5["check_reason"]),
                         (49700, None, 17200, "micro_tail_below_cycle_cost"))
        # Larger tail (8% > 2.68%) or R_w <= R_5 -> must NOT discard in Plan A!
        s_tail8 = _snap(0.0, 17200, 0.08, 200000, cards=[c1])
        self.assertEqual(engine.plan_codex_redemptions(s_tail8, 1000, lead_seconds=300, smart=True)["card_1"]["due_at"], 49700)
        s_rw_before_r5 = _snap(0.0, 17200, 0.02, 15000, cards=[c1])
        self.assertEqual(engine.plan_codex_redemptions(s_rw_before_r5, 1000, lead_seconds=300, smart=True)["card_1"]["due_at"], 49700)

        # Case 7: Multi-card collision guard when E_2 - E_1 < 5h (18000s)
        ca = {"id": "card_a", "expires": 25000, "status": "available", "type": "codexRateLimits"}
        cb = {"id": "card_b", "expires": 27000, "status": "available", "type": "codexRateLimits"}
        s_multi = _snap(0.7, 15000, 0.8, 200000, cards=[ca, cb])
        pm = engine.plan_codex_redemptions(s_multi, 1000, lead_seconds=300, smart=True)
        # card_a staggered to 27000 - 18000 = 9000 -> due_at = 8700
        self.assertEqual((pm["card_a"]["due_at"], pm["card_a"]["check_at"], pm["card_a"]["check_reason"]),
                         (24700, 8700, "multi_card_collision_guard"))
        self.assertEqual((pm["card_b"]["due_at"], pm["card_b"]["smart_reason"]), (26700, None))
        # Wide spacing (>= 5h) -> no stagger while both pools > 0
        cb_wide = {"id": "card_b", "expires": 45000, "status": "available", "type": "codexRateLimits"}
        pm_wide = engine.plan_codex_redemptions(_snap(0.7, 15000, 0.8, 200000, cards=[ca, cb_wide]), 1000, lead_seconds=300, smart=True)
        self.assertEqual((pm_wide["card_a"]["due_at"], pm_wide["card_a"]["smart_reason"]), (24700, None))

        # Safety Guards:
        # 1) Both pools 100% -> nothingToReset guard prevents early due_at
        s_full = _snap(1.0, 19000, 1.0, 605800, cards=[ca, cb])
        self.assertEqual(engine.plan_codex_redemptions(s_full, 9500, lead_seconds=300, smart=True)["card_a"]["due_at"], 24700)
        # 2) External spend cap (spend_blocked=True) -> never burns rate-limit card early
        s_spend = _snap(0.0, 90000, 0.0, 90000, cards=[c1])
        s_spend["groups"]["codex"]["spend_blocked"] = True
        self.assertEqual(engine.plan_codex_redemptions(s_spend, 1000, lead_seconds=300, smart=True)["card_1"]["due_at"], 49700)

    def test_smart_plan_obeys_real_expiry_stale_timers_and_independent_pool_locks(self):
        import itertools
        at, expiry, baseline = 1000, 2000, 1700
        cards = [{"id": f"c{i}", "expires": expiry + i, "status": "available", "type": "codexRateLimits"} for i in range(4)]
        timers = (None, 0, at - 1, at, at + 1, baseline - 1, baseline, expiry - 1, expiry, expiry + 1)
        for q5, qw, r5, rw in itertools.product((0, .02, 1), (0, .02, 1), timers, timers):
            snap = _snap(q5, r5, qw, rw, cards=cards)
            plan = engine.plan_codex_redemptions(snap, at, lead_seconds=300, smart=True)
            item = plan["c0"]
            known_short = r5 or 0 if q5 == 0 else 0
            known_week = rw or 0 if qw == 0 else 0
            must_act = max(known_short, known_week) >= expiry or (qw == 0 and max(known_short, known_week) >= baseline)
            self.assertEqual(item["due_at"], at if must_act else baseline, (q5, qw, r5, rw))
            self.assertEqual(bool(item["smart_reason"]), must_act)
            self.assertTrue(all(plan[c["id"]]["due_at"] == c["expires"] - 300 for c in cards[1:]))
            self.assertNotIn("check_at", item)  # The suggested stagger of the first card lies in the past.
        locked = _snap(0, expiry, 0, at + 100, cards=cards)
        self.assertEqual(engine.plan_codex_redemptions(locked, at, smart=True)["c0"]["smart_reason"],
                         "dual_pool_locked_past_expiry")
        for field in ("unit", "remaining", "disabled"):
            s = _snap(0, expiry, 0, expiry + 1, cards=cards)
            s["groups"]["codex"]["windows"]["primary"][field] = {"unit": "amount", "remaining": None, "disabled": True}[field]
            self.assertIsNone(engine.plan_codex_redemptions(s, at, smart=True)["c0"]["smart_reason"])

    def test_micro_tail_equality_and_future_collision_only_schedule_reads(self):
        card = {"id": "a", "expires": 100000, "status": "available", "type": "codexRateLimits"}
        at, reset = 1000, 1640
        # 640 seconds out of a 1280 minute weekly window is exactly 1/120.
        boundary = (reset-at) / (1280*60)
        for q, rw, check in ((boundary, None, None), (boundary/2, reset, None), (boundary/2, None, reset)):
            snap = _snap(0, reset, q, rw, cards=[card])
            snap["groups"]["codex"]["windows"]["secondary"]["minutes"] = 1280
            item = engine.plan_codex_redemptions(snap, at, smart=True)["a"]
            self.assertEqual((item["due_at"], item.get("check_at")), (99700, check))
        for q5, qw in ((.7, .8), (1., 1.)):
            cards = [card, dict(card, id="b", expires=101000)]
            snap = _snap(q5, 120000, qw, 200000, cards=cards)
            plan = engine.plan_codex_redemptions(snap, 82700, smart=True)
            self.assertEqual(plan["a"]["due_at"], 99700)
            self.assertNotIn("check_at", plan["a"])
            pending = engine.plan_codex_redemptions(snap, 1000, smart=True)["a"]
            self.assertEqual(pending.get("check_at"), None if q5 == qw == 1 else 82700)

    def test_smart_noop_backoff_policy_changes_and_ambiguous_replay(self):
        from quota_refresh import db as db_mod
        card = {"id": "smart", "expires": 20000, "status": "available", "type": "codexRateLimits"}
        account = {"name": "demo", "provider": "codex", "runner": "local", "wake": False, "enabled": True,
                   "redeem": True, "smart_redeem": True, "label": "", "generation": "g", "targets": {},
                   "lead_seconds": 300, "poll_seconds": 900, "last_snapshot": None}
        db = FakeDB(account)
        client = mock.Mock()
        client.read.side_effect = lambda: _snap(.8, 2500, 0, 30000, cards=[card])
        client.consume.side_effect = ["nothingToReset", TimeoutError(), "noCredit"]
        at = 1000
        cycle = engine.Cycle(db, dict(account, identity={}), "g", client, clock=lambda: at)
        cycle.snap = client.read()
        cycle.queue_cards(cycle.snap, at)
        cycle.redeem_one()
        action, = db.actions.values()
        noop_id = action["request_id"]
        self.assertEqual(action["due_at"], 1900)
        at = 1001
        cycle.queue_cards(cycle.snap, at)
        cycle.redeem_one()
        self.assertEqual((client.consume.call_count, action["due_at"]), (1, 1900))
        with mock.patch.object(db_mod, "now", return_value=at):
            db_mod.policy(db, "demo", smart_redeem=False)
            self.assertEqual(action["due_at"], 19700)
            db_mod.policy(db, "demo", lead=700)
            self.assertEqual(action["due_at"], 19300)
        self.assertNotIn("smart_reason", action["context"])
        cycle.a.update(smart_redeem=False, lead_seconds=700)
        at = 19300
        cycle.snap = _snap(0, 25000, 0, 30000, cards=[card])
        with self.assertRaises(TimeoutError):
            cycle.redeem_one()
        replay_id, retry_at = action["request_id"], action["due_at"]
        self.assertNotEqual(replay_id, noop_id)
        with mock.patch.object(db_mod, "now", return_value=at):
            db_mod.policy(db, "demo", redeem=False, lead=15)
        self.assertEqual((action["request_id"], action["due_at"]), (replay_id, retry_at))
        cycle.a.update(redeem=False, lead_seconds=15)
        at = retry_at
        cycle.redeem_one()
        self.assertEqual(client.consume.call_args_list[-2:], [mock.call("smart", str(replay_id))] * 2)
        self.assertEqual(action["state"], "done")

    def test_smart_redeem_cycle_executes_early_wakes_timers_and_reverts_when_disabled(self):
        from quota_refresh import db as db_mod
        acc = {
            "name": "codex_smart", "provider": "codex", "runner": "oci", "label": "", "enabled": True,
            "wake": True, "redeem": True, "smart_redeem": False, "poll_seconds": 900, "lead_seconds": 300,
            "targets": None, "identity": {"user": "u1", "workspace": "ws_1"},
            "generation": "g1", "last_snapshot": None,
        }
        c1 = {"id": "card_early", "expires": 50000, "status": "available", "type": "codexRateLimits"}
        c1_used = {"id": "card_early", "expires": 50000, "status": "redeemed", "type": "codexRateLimits"}
        s_blocked = _snap(0.61, 15000, 0.0, 90000, cards=[c1])
        s_BlockedCopy = json.loads(json.dumps(s_blocked))
        s_after_redeem = _snap(1.0, 19000, 1.0, 605800, cards=[c1_used])
        s_after_redeem["card_count"] = 0
        s_after_wake = _snap(1.0, 19002, 1.0, 605802, cards=[c1_used])
        s_after_wake["card_count"] = 0

        book = _synced_codex_book(s_blocked)
        db = FakeDB(acc, book=book)
        consumed = []
        wakes = []
        reads = [s_blocked, s_BlockedCopy, json.loads(json.dumps(s_BlockedCopy)), s_after_redeem, s_after_wake]

        class SmartCodex:
            def read(self):
                return reads.pop(0)

            def consume(self, cid, req_id):
                consumed.append((cid, req_id))
                return "reset"

            def wake(self, model, effort="low", service_tier="default"):
                wakes.append((model, effort))
                return "sent"

        # 1) With smart_redeem=False: queues baseline due_at = 49700, does NOT consume at t=1000
        cyc_off = engine.Cycle(db, dict(db.account), "g1", SmartCodex(), clock=lambda: 1000, book=book)
        cyc_off.read("poll")
        cyc_off.redeem_one()
        self.assertEqual(consumed, [])
        redeem_act = next(a for a in db.actions.values() if a["kind"] == "redeem")
        self.assertEqual(redeem_act["due_at"], 49700)

        # 2) Enable smart_redeem -> queues due_at=1000; disabling via db.policy immediately restores 49700
        db_mod.policy(db, "codex_smart", smart_redeem=True)
        cyc_preview = engine.Cycle(db, dict(db.account), "g1", SmartCodex(), clock=lambda: 1000, book=book)
        cyc_preview.read("poll")
        self.assertEqual(db.actions[redeem_act["id"]]["due_at"], 1000)
        self.assertEqual(db.actions[redeem_act["id"]]["context"].get("smart_reason"), "weekly_exhausted_past_expiry")
        db_mod.policy(db, "codex_smart", smart_redeem=False)
        self.assertEqual(db.actions[redeem_act["id"]]["due_at"], 49700)
        self.assertNotIn("smart_reason", db.actions[redeem_act["id"]]["context"])

        # 3) Re-enable smart_redeem and run full cycle -> consumes immediately at t=1000, refreshes balance & wakes
        db_mod.policy(db, "codex_smart", smart_redeem=True)
        cyc_on = engine.Cycle(db, dict(db.account), "g1", SmartCodex(), clock=lambda: 1000, book=book)
        cyc_on.read("poll")
        cyc_on.redeem_one()
        cyc_on.wake_one()
        self.assertEqual(len(consumed), 1)
        self.assertEqual(consumed[0][0], "card_early")
        final_redeem = db.actions[redeem_act["id"]]
        self.assertEqual(final_redeem["state"], "done")
        self.assertEqual(final_redeem["outcome"], "reset")
        self.assertTrue(final_redeem["context"].get("smart_redeem"))
        self.assertEqual(final_redeem["context"].get("smart_reason"), "weekly_exhausted_past_expiry")
        self.assertEqual(wakes, [("gpt-6-luna", "low")])
        # Superseded historical snapshots shed `models` while latest snapshot retains `models`
        latest_id = db.account["last_snapshot"]
        self.assertIn("models", db.snapshots[latest_id]["data"])
        for sid, row in db.snapshots.items():
            if sid != latest_id:
                self.assertNotIn("models", row["data"])

    def test_adaptive_polling_accelerates_only_near_smart_redemption_boundary_and_scopes_probe_priority(self):
        from quota_refresh.db import snapshot_summary_fields
        c1 = {"id": "c1", "expires": 50000, "status": "available", "type": "codexRateLimits"}
        acc = {
            "name": "codex_adapt", "provider": "codex", "runner": "oci", "label": "", "enabled": True,
            "wake": True, "redeem": True, "smart_redeem": True,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": None, "identity": {"user": "u1", "workspace": "ws_1"},
            "generation": "g1", "last_snapshot": None, "due_at": 100,
        }
        # 1) MJ-like state at default poll_seconds=600 (10m), accel_ratio=0.25, min_poll_seconds=60: accelerates to 150s!
        s_low_weekly = _snap(0.95, 18000, 0.06, 90000, cards=[c1])
        book = _synced_codex_book(s_low_weekly)
        db = FakeDB(dict(acc), book=book)
        reads = [s_low_weekly]

        class ReadOnlyClient:
            def read(self):
                return reads.pop(0)

        cyc = engine.Cycle(db, db.account, "g1", ReadOnlyClient(), clock=lambda: 1000, book=book)
        cyc.read("poll")
        cyc.schedule()
        self.assertEqual(db.account["due_at"], 1150)

        # Custom user accel_ratio=0.4 on poll_seconds=900 -> 360s, while poll_seconds=160 clamps at 60s (1m floor)!
        db_custom = FakeDB(dict(acc, poll_seconds=900, accel_ratio=0.4), book=book)
        reads.append(s_low_weekly)
        cyc_custom = engine.Cycle(db_custom, db_custom.account, "g1", ReadOnlyClient(), clock=lambda: 1000, book=book)
        cyc_custom.read("poll")
        cyc_custom.schedule()
        self.assertEqual(db_custom.account["due_at"], 1360)

        db_floor = FakeDB(dict(acc, poll_seconds=160, min_poll_seconds=60, accel_ratio=0.25), book=book)
        reads.append(s_low_weekly)
        cyc_floor = engine.Cycle(db_floor, db_floor.account, "g1", ReadOnlyClient(), clock=lambda: 1000, book=book)
        cyc_floor.read("poll")
        cyc_floor.schedule()
        self.assertEqual(db_floor.account["due_at"], 1060)

        # 2) Comfortable headroom (5h=80%, Weekly=65%, E_1 far away) -> stays at base poll_seconds (600s)
        s_calm = _snap(0.80, 15000, 0.65, 90000, cards=[c1])
        db2 = FakeDB(dict(acc), book=book)
        reads.append(s_calm)
        cyc2 = engine.Cycle(db2, db2.account, "g1", ReadOnlyClient(), clock=lambda: 1000, book=book)
        cyc2.read("poll")
        cyc2.schedule()
        self.assertEqual(db2.account["due_at"], 1600)

        # 3) Scoped probe_priority ignores disabled quota groups on Antigravity
        agy_snap = {
            "plan": "g1-pro-tier",
            "groups": {
                "Gemini Models": {"blocked": False, "windows": {"g": {"remaining": 1.0, "unit": "fraction", "reset": 19000, "disabled": False}}},
                "Claude and GPT models": {"blocked": False, "windows": {"c": {"remaining": 0.02, "unit": "fraction", "reset": 90000, "disabled": False}}},
            },
        }
        self.assertEqual(snapshot_summary_fields("antigravity", agy_snap, 1000, targets=None)[1:], (0, 19000))
        self.assertEqual(snapshot_summary_fields("antigravity", agy_snap, 1000, targets={"Gemini Models": ""})[1:], (1, 19000))
        self.assertEqual(snapshot_summary_fields("antigravity", agy_snap, 1000, targets={})[1:], (None, None))

        # A low level merits a single follow-up; stable usage does not poll fast for days.
        reads.append(s_low_weekly)
        cyc.read("poll")
        self.assertEqual(cyc._effective_poll_seconds(1000), 600)
        s_falling = _snap(.95, 18000, .05, 90000, cards=[c1])
        reads.append(s_falling)
        cyc.read("poll")
        self.assertEqual(cyc._effective_poll_seconds(1000), 150)
        for key, value in (("allowed", False), ("card_count", 0), ("cards", [])):
            with self.subTest(key=key):
                cyc.snap = dict(s_falling, **{key: value})
                self.assertEqual(cyc._effective_poll_seconds(1000), 600)
        cyc.snap = _snap(.95, 1001, .05, 90000, cards=[])
        cyc.a.update(wake=False, targets={})
        cyc.schedule()
        self.assertEqual(db.account["due_at"], 1600)
        more_groups = dict(s_falling["groups"], other={"windows": {"x": {"remaining": .01, "reset": 1300}}})
        with_cards = dict(s_falling, groups=more_groups)
        self.assertEqual(snapshot_summary_fields("codex", with_cards, 1000, targets={}, wake=False, redeem=True)[1:],
                         (0, 18000))
        self.assertEqual(snapshot_summary_fields("codex", with_cards, 1000, targets={}, wake=False, redeem=False)[1:],
                         (None, None))

    def test_acknowledged_credit_waits_for_fresh_balance_before_another_early_dispatch(self):
        first = {"id": "one", "expires": 25000, "status": "available", "type": "codexRateLimits"}
        second = dict(first, id="two", expires=27000)
        with self.undated_card() as (db, client):
            acc = dict(db.account, smart_redeem=True)
            before = _snap(.8, 12000, 0, 90000, cards=[first, second])
            stale = _snap(.8, 12000, 0, 90000, cards=[dict(first, status="redeemed"), second])
            stale["card_count"] = 1
            restored = _snap(1., 18010, 1., 605810, cards=[second])
            client.read.side_effect = [before, before, stale, restored]
            client.consume.return_value = "reset"
            at = 1000
            cycle = engine.Cycle(db, acc, acc["generation"], client, clock=lambda: at)
            cycle.read("poll")
            cycle.redeem_one()
            actions = {a["target"]: a for a in db.actions.values()}
            self.assertEqual(actions["one"]["state"], "verify")
            at = 1015
            cycle.read("poll")
            cycle.redeem_one()
            self.assertEqual(actions["one"]["state"], "verify")
            self.assertGreater(actions["two"]["due_at"], at)
            at = 1035
            cycle.read("poll")
            cycle.redeem_one()
            self.assertEqual(actions["one"]["state"], "done")
            self.assertEqual(actions["two"]["due_at"], 26700)
            client.consume.assert_called_once()

    def test_generation_change_and_price_refresh_preserve_only_current_catalog(self):
        with self.undated_card(auto=False) as (db, client):
            a = dict(db.account)
            snapshot = client.read()
            cycle = engine.Cycle(db, a, "old", client, clock=lambda: 1000)
            cycle.read("poll")
            old_sid = cycle.a["last_snapshot"]
            cycle.gen = "new"
            cycle.read("poll")
            new_sid = cycle.a["last_snapshot"]
            self.assertNotIn("models", db.snapshots[old_sid]["data"])
            self.assertEqual(db.snapshots[new_sid]["data"]["models"], snapshot["models"])
            with mock.patch.object(engine, "_detect_client_versions", return_value={}), \
                    mock.patch.object(engine, "sync_prices") as sync:
                cycle.refresh_pending_catalog()
                sync.assert_called_once()
            self.assertFalse(db.snapshots[new_sid]["data"]["groups"]["codex"]["catalog_pending"])
            self.assertIn("prices", db.snapshots[new_sid]["data"]["models"][0])
            self.assertNotIn("models", db.snapshots[old_sid]["data"])

    def test_late_positive_receipt_after_expiry_settles_the_original_request(self):
        with self.undated_card() as (db, client):
            card = {"id": "near-expiry", "expires": 1020, "status": "available", "type": "codexRateLimits"}
            before = _snap(.8, 2500, 0, 30000, cards=[card])
            after = _snap(1, 23000, 1, 620000, cards=[dict(card, status="redeemed")])
            after["card_count"] = 0
            client.read.side_effect = [before, after, after]
            client.consume.side_effect = TimeoutError()
            at = 1019
            cycle = engine.Cycle(db, dict(db.account), "g1", client, clock=lambda: at)
            cycle.read("poll")
            with self.assertRaises(TimeoutError):
                cycle.redeem_one()
            row, = db.actions.values()
            original = row["request_id"]
            at = 1021
            cycle.redeem_one()  # No receipt yet. The card can no longer be sent.
            self.assertEqual((row["state"], row["outcome"]), ("expired", "uncertain"))
            cycle.read("poll")
            cycle.read("poll")
            self.assertEqual((row["state"], row["outcome"], row["request_id"]), ("done", "observed_redeemed", original))
            client.consume.assert_called_once_with(card["id"], str(original))

    def test_antigravity_split_brain_floating_clock_retries_immediately_and_fast_polls_regression(self):
        at = 1000
        account = _agy_account()
        db = FakeDB(account)
        client = mock.MagicMock()
        client.wake.return_value = "sent"

        # 1) Baseline before global reset (54.73% weekly, old reset = 180000)
        s_pre = _agy_snap(0.999, 10000, 0.5473, 180000)
        # 2) Global reset hits on poll (at=1200): unstarted 100% with floating `at + 18000` / `at + 604800`
        s_float_1 = _agy_snap(1.0, 1200 + 17998, 1.0, 1200 + 604798)
        # 3) Split-brain `after_wake` (at=1209): load balancer hits OLD replica (54.72%, reset regressed to 180000!)
        s_old_rep = _agy_snap(0.9989, 10000, 0.5472, 180000)
        # 4) Follow-up poll (at=1239): hits NEW replica, STILL unstarted 100% floating (`1239 + 17999`)!
        s_float_2 = _agy_snap(1.0, 1239 + 17999, 1.0, 1239 + 604799)
        # 5) Second wake's `after_wake` (at=1244): lands on NEW replica, deducts float fraction & locks cycle!
        s_locked = _agy_snap(0.999468, 1241 + 18000, 0.999867, 1241 + 604800)

        reads = iter([(1000, s_pre), (1200, s_float_1), (1209, s_old_rep), (1239, s_float_2), (1244, s_locked)])

        def next_read():
            nonlocal at
            at, doc = next(reads)
            return doc

        client.read.side_effect = next_read

        db.accounts["agy_peer"] = dict(account, name="agy_peer", plan_tag="PRO", probe_priority=0,
                                       min_reset_at=10000, due_at=9000, last_seen=999)
        c0 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c0.read("poll")
        c0.wake_one()
        self.assertEqual(client.wake.call_count, 0)

        # Poll at 1200 sees early global reset -> immediately wakes (#1), after_wake hits OLD replica at 1209
        c1 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c1.read("poll")
        self.assertEqual(db.probe_policies["antigravity"]["state"]["stage"], "confirming")
        self.assertEqual(db.accounts["agy_peer"]["due_at"], 0)
        c1.wake_one()
        c1.schedule()
        self.assertEqual(client.wake.call_count, 1)
        w1, = db.actions.values()
        self.assertEqual(w1["state"], "observe")
        self.assertTrue(c1.split_brain)
        # Split-brain regression + active observe keep next due <= 1229 (<= 20-30s, never 900s!)
        self.assertLessEqual(db.account["due_at"], 1229)

        # Poll at 1239 sees STILL-floating 100% (`1239 + 17999`):
        # observe() closes w1 as `unstarted_retry` BEFORE recoveries/unstarted, immediately queuing & firing w2!
        c2 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c2.read("poll")
        c2.wake_one()
        c2.schedule()
        self.assertEqual(client.wake.call_count, 2)
        w1_after, w2_after = sorted(db.actions.values(), key=lambda r: r["id"])
        self.assertEqual((w1_after["state"], w1_after["outcome"]), ("done", "unstarted_retry"))
        self.assertEqual((w2_after["state"], w2_after["outcome"]), ("done", "sent"))

    def test_antigravity_split_brain_retry_budget_survives_13_minutes_and_worker_restarts(self):
        for final_lands in (True, False):
            with self.subTest(final_lands=final_lands):
                db = FakeDB(_agy_account())
                client = mock.Mock()
                sends = []
                old = _agy_snap(.9989, 10000, .5472, 180000)
                at = 900
                current = old

                def floating():
                    return _agy_snap(1, at + 18000, 1, at + 604800)

                def send(*_):
                    nonlocal current
                    sends.append(at)
                    if len(sends) == 3 and final_lands:
                        current = _agy_snap(.9994, at + 18000, .9998, at + 604800)
                    else:
                        current = old
                    return "sent"

                client.wake.side_effect = send
                client.read.side_effect = lambda: copy.deepcopy(current)

                def poll(timestamp, shard):
                    nonlocal at, current
                    at = timestamp
                    current = floating() if shard == "new" else old
                    c = engine.Cycle(db, dict(db.account), "g1", client, clock=lambda: at)
                    # An actual claim replaces the previous deadline before the worker reads.
                    db.account["due_at"] = c.a["claim_due"] = at + 30
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                poll(900, "old")
                poll(1000, "new")
                poll(1057, "new")
                self.assertEqual(sends, [1000, 1057])
                first = min(db.actions.values(), key=lambda a: a["id"])
                self.assertEqual(first["outcome"], "unstarted_retry")
                self.assertTrue(all(e["observation"] == "floating" for e in first["evidence"].values()))
                poll(1114, "new")
                pending, = [a for a in db.actions.values() if a["state"] == "pending"]
                last_attempt = 1000 + engine.REPLICA_SYNC_WINDOW_SECONDS
                self.assertEqual(pending["due_at"], last_attempt)
                for index, timestamp in enumerate(range(1140, 1780, 30)):
                    poll(timestamp, "old" if index % 2 else "new")
                poll(1780, "new")
                self.assertEqual(sends, [1000, 1057])
                poll(last_attempt, "new")
                self.assertEqual(sends, [1000, 1057, last_attempt])
                poll(last_attempt + 57, "new")
                for index, timestamp in enumerate(range(2000, 4100, 60)):
                    poll(timestamp, "old" if index % 2 else "new")
                self.assertEqual(len(db.actions), 3)
                self.assertEqual(len(sends), 3)
                self.assertEqual(len(db.reset_events), 1)
                last = max(db.actions.values(), key=lambda a: a["id"])
                self.assertEqual((last["state"], last["outcome"]),
                                 ("done", "sent" if final_lands else "unstarted_limit"))
                self.assertEqual(db.account["due_at"], timestamp + db.account["poll_seconds"])

    def test_antigravity_rounded_fixed_timer_and_uncertain_send_do_not_resend(self):
        for outcome in ("sent", "uncertain"):
            with self.subTest(outcome=outcome):
                db = FakeDB(_agy_account())
                client = mock.Mock()
                client.wake.return_value = outcome
                for at in (1000, 1015, 1031, 1100, 1157):
                    # A real same-second lock can show 100% and an unchanged deadline.
                    # An ambiguous send gets no automatic replay even on continued drift.
                    base = 1000 if outcome == "sent" else at
                    client.read.side_effect = lambda: _agy_snap(1, base + 18000, .6, 180000)
                    c = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                action, = db.actions.values()
                self.assertEqual((action["state"], action["outcome"]), ("done", outcome))
                self.assertEqual(client.wake.call_count, 1)

    def test_codex_full_active_early_reset_to_floating_placeholder_wakes_waits_for_lock_and_no_repeat_false_positive(self):
        # 1) Direct detect_unexpected_reset checks: non-floating 100%/100% -> floating / large jump vs continuous floating.
        pre = _snap(1.0, 14000, 1.0, 500000)
        floating_1600 = _snap(1.0, 1600 + 18000, 1.0, 1600 + 604800)
        hit = probe.detect_unexpected_reset("codex", pre, floating_1600, 1000, 1600)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["kind"], "unexpected_reset")
        self.assertEqual({w["window"]: w["transition"] for w in hit["windows"]},
                         {"primary": "floating_placeholder", "secondary": "floating_placeholder"})
        # Already locked after large jump (non-floating at t=1640, jump=5600 >= 4500 on 5h): detected as deadline_advanced.
        locked_jump = _snap(1.0, 19600, 1.0, 500000)
        hit_jump = probe.detect_unexpected_reset("codex", pre, locked_jump, 1000, 1640)
        self.assertIsNotNone(hit_jump)
        self.assertEqual(hit_jump["kind"], "unexpected_reset")
        self.assertEqual(hit_jump["windows"][0]["transition"], "deadline_advanced")
        # Continuous floating polling (was_floating=True -> now_floating=True) must NEVER false-positive!
        floating_2200 = _snap(1.0, 2200 + 18000, 1.0, 2200 + 604800)
        self.assertIsNone(probe.detect_unexpected_reset("codex", floating_1600, floating_2200, 1600, 2200))

        # 2) End-to-end Cycle: 100%/100% active -> floating reset -> immediate wake -> +2s drift stays 'observe' -> locked settles 'done/sent'.
        acc = {
            "name": "codex_full_active", "provider": "codex", "runner": "oci", "label": "",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1",
            "last_snapshot": None, "last_seen": None, "due_at": 1000, "status": "ready", "error": None, "failures": 0,
        }
        db = FakeDB(acc)
        at = 1000
        s_drift_2s = _snap(1.0, 1602 + 18000, 1.0, 1602 + 604800)
        reads = iter([
            (1000, pre),
            (1600, floating_1600),
            (1602, s_drift_2s),  # after_wake +2s floating drift!
            (1617, s_drift_2s),  # still within 15s of 1602 (19602 - 1617 = 17985)
            (1632, s_drift_2s),  # >15s past 1602 -> timer proven locked!
        ])
        sends = []

        class Client:
            def read(self):
                nonlocal at
                at, doc = next(reads)
                return copy.deepcopy(doc)

            def wake(self, *a, **kw):
                sends.append(at)
                return "sent"

        client = Client()
        c0 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c0.read("poll")
        c0.wake_one()
        self.assertEqual(sends, [])
        self.assertEqual(db.account["probe_priority"], 1)

        # Global reset at 1600 -> detected, wakes immediately, after_wake at 1602 (+2s) must NOT prematurely settle!
        c1 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c1.read("poll")
        self.assertEqual(len(db.reset_events), 1)
        c1.wake_one()
        c1.schedule()
        self.assertEqual(sends, [1600])
        act, = db.actions.values()
        self.assertEqual(act["state"], "observe")
        self.assertEqual(act["evidence"]["primary"]["observation"], "floating")
        self.assertEqual(act["evidence"]["secondary"]["observation"], "floating")
        self.assertEqual(db.account["due_at"], 1617)

        # At 1617 (still within 15s of 1602): stays in observe.
        c2 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c2.read("poll")
        c2.wake_one()
        self.assertEqual(act["state"], "observe")
        self.assertEqual(sends, [1600])

        # At 1632 (>15s past 1602 with reset anchored at 19602/606402): settles cleanly as done/sent & clears episode.
        c3 = engine.Cycle(db, db.account, "g1", client, clock=lambda: at)
        c3.read("poll")
        c3.wake_one()
        self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))
        self.assertEqual(sends, [1600])
        self.assertNotIn("floating_episodes", db.snapshots[db.account["last_snapshot"]]["data"])

        # 3) Account staying continuously floating across multiple polls (wake=False) emits 0 unexpected_reset events.
        idle_acc = dict(acc, name="codex_idle_float", wake=False, last_snapshot=None, last_seen=None)
        db_idle = FakeDB(idle_acc)
        idle_ts = 1000
        idle_client = mock.Mock()
        idle_client.read.side_effect = lambda: _snap(1.0, idle_ts + 18000, 1.0, idle_ts + 604800)
        for ts in (1000, 1600, 2200, 2800):
            idle_ts = ts
            engine.Cycle(db_idle, db_idle.account, "g1", idle_client, clock=lambda: idle_ts).read("poll")
        self.assertEqual(db_idle.reset_events, [])

    def test_codex_flapping_rollback_fake_reset_retry_and_brief_lock_no_deadlock(self):
        base_acc = {
            "name": "codex_flap", "provider": "codex", "runner": "oci", "label": "",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
            "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1",
            "last_snapshot": None, "last_seen": None, "due_at": 0, "status": "ready", "error": None, "failures": 0,
        }

        # Case 1: Fake reset -> Wake #1 after_wake hits old shard (unstarted_retry) -> real reset wakes & locks!
        with self.subTest(mode="unstarted_retry"):
            db = FakeDB(dict(base_acc))
            at = 1000
            s_old = _snap(0.8, 10000, 0.7, 400000)
            s_fake = _snap(1.0, 1200 + 18000, 1.0, 1200 + 604800)
            s_real = _snap(1.0, 1235 + 18000, 1.0, 1235 + 604800)
            s_real_locked = _snap(1.0, 1237 + 18000, 1.0, 1237 + 604800)
            reads = iter([
                (1000, s_old),
                (1200, s_fake),
                (1203, s_old),          # Wake #1 after_wake rolls back to old shard!
                (1235, s_real),         # Real reset arrives while floating -> Wake #1 closes unstarted_retry, queues Wake #2
                (1237, s_real_locked),  # Wake #2 after_wake (+2s)
                (1270, s_real_locked),  # Wake #2 confirmed locked!
            ])
            sends = []

            class C1:
                def read(self):
                    nonlocal at
                    at, doc = next(reads)
                    return copy.deepcopy(doc)

                def wake(self, *a, **kw):
                    sends.append(at)
                    return "sent"

            cl = C1()
            for _ in range(4):
                c = engine.Cycle(db, db.account, "g1", cl, clock=lambda: at)
                c.read("poll")
                c.wake_one()
                c.schedule()
                if at == 1203:
                    self.assertTrue(c.split_brain)
            self.assertEqual(sends, [1200, 1235])
            w1, w2 = sorted(db.actions.values(), key=lambda a: a["id"])
            self.assertEqual((w1["state"], w1["outcome"]), ("done", "unstarted_retry"))
            self.assertEqual((w2["state"], w2["outcome"]), ("done", "sent"))

        # Case 2: Fake reset briefly locks & settles as done/sent -> rolls back to old shard -> real reset (<30m): NO deadlock!
        with self.subTest(mode="brief_lock_done_sent"):
            db = FakeDB(dict(base_acc))
            at = 1000
            s_old = _snap(1.0, 10000, 1.0, 400000)
            s_fake = _snap(1.0, 1200 + 18000, 1.0, 1200 + 604800)
            s_fake_locked = _snap(1.0, 1202 + 18000, 1.0, 1202 + 604800)
            s_real = _snap(1.0, 1550 + 18000, 1.0, 1550 + 604800)
            s_real_locked = _snap(1.0, 1552 + 18000, 1.0, 1552 + 604800)
            reads = iter([
                (1000, s_old),
                (1200, s_fake),
                (1202, s_fake_locked),  # Wake #1 after_wake
                (1235, s_fake_locked),  # Wake #1 locks & settles as done/sent -> clears floating_episodes!
                (1400, s_old),          # Rollback to old shard (<1800s!) -> split_brain fast poll
                (1550, s_real),         # Real reset arrives (<1800s!) -> MUST wake #2 immediately (no deadlock)!
                (1552, s_real_locked),  # Wake #2 after_wake
                (1585, s_real_locked),  # Wake #2 locks & settles as done/sent
            ])
            sends = []

            class C2:
                def read(self):
                    nonlocal at
                    at, doc = next(reads)
                    return copy.deepcopy(doc)

                def wake(self, *a, **kw):
                    sends.append(at)
                    return "sent"

            cl = C2()
            for step in range(6):
                c = engine.Cycle(db, db.account, "g1", cl, clock=lambda: at)
                c.read("poll")
                c.wake_one()
                c.schedule()
                if step == 2:
                    self.assertNotIn("floating_episodes", db.snapshots[db.account["last_snapshot"]]["data"])
                if step == 3:
                    self.assertTrue(c.split_brain)
                    self.assertEqual(db.account["due_at"], 1400 + 150)
            self.assertEqual(sends, [1200, 1550])
            w1, w2 = sorted(db.actions.values(), key=lambda a: a["id"])
            self.assertEqual((w1["state"], w1["outcome"]), ("done", "sent"))
            self.assertEqual((w2["state"], w2["outcome"]), ("done", "sent"))

    def test_natural_expiry_done_sent_then_global_reset_within_10min_no_deadlock(self):
        for provider in ("codex", "antigravity"):
            with self.subTest(provider=provider):
                if provider == "codex":
                    acc = {
                        "name": "codex_nat_glob", "provider": "codex", "runner": "oci", "label": "",
                        "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
                        "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
                        "targets": {"codex": "gpt-6-luna"}, "window_modes": None, "wake_models": {},
                        "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1",
                        "last_snapshot": None, "last_seen": None, "due_at": 0, "status": "ready", "error": None, "failures": 0,
                    }
                    mk = _snap
                else:
                    acc = _agy_account()
                    mk = _agy_snap
                db = FakeDB(acc)
                at = 900
                reads = iter([
                    (900, mk(0.5, 1000, 0.7, 400000)),
                    (1000, mk(1.0, 1000 + 18000, 0.7, 400000)),           # Natural 5h expiry -> floating
                    (1002, mk(1.0, 1002 + 18000, 0.7, 400000)),           # Wake #1 after_wake
                    (1035, mk(1.0, 1002 + 18000, 0.7, 400000)),           # Wake #1 confirmed locked (done/sent)
                    (1600, mk(1.0, 1600 + 18000, 1.0, 1600 + 604800)),    # Global reset 10 min (<1800s) later!
                    (1602, mk(1.0, 1602 + 18000, 1.0, 1602 + 604800)),    # Wake #2 after_wake
                    (1635, mk(1.0, 1602 + 18000, 1.0, 1602 + 604800)),    # Wake #2 confirmed locked (done/sent)
                ])
                sends = []

                class Client:
                    def read(self):
                        nonlocal at
                        at, doc = next(reads)
                        return copy.deepcopy(doc)

                    def wake(self, *a, **kw):
                        sends.append(at)
                        return "sent"

                cl = Client()
                for _ in range(5):
                    c = engine.Cycle(db, db.account, "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()
                self.assertEqual(sends, [1000, 1600])
                w1, w2 = sorted(db.actions.values(), key=lambda a: a["id"])
                self.assertEqual((w1["state"], w1["outcome"]), ("done", "sent"))
                self.assertEqual((w2["state"], w2["outcome"]), ("done", "sent"))

    def test_codex_weekly_mode_ignores_floating_5h_without_wake_or_stray_episode(self):
        acc = {
            "name": "codex_weekly_only", "provider": "codex", "runner": "oci", "label": "",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": 600, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"}, "window_modes": {"*": "weekly"}, "wake_models": {},
            "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1",
            "last_snapshot": None, "last_seen": None, "due_at": 1000, "status": "ready", "error": None, "failures": 0,
        }
        db = FakeDB(acc)
        at = 1000
        reads = iter([
            (1000, _snap(1.0, 1000 + 18000, 0.75, 500000)),        # 5h floating, 7d active -> ignore!
            (1600, _snap(1.0, 1600 + 18000, 0.75, 500000)),        # 5h still floating, 7d active -> still ignore!
            (2200, _snap(1.0, 2200 + 18000, 1.0, 2200 + 604800)),  # 7d also resets to floating -> wake!
            (2202, _snap(1.0, 2202 + 18000, 1.0, 2202 + 604800)),  # after_wake (+2s)
            (2235, _snap(1.0, 2202 + 18000, 1.0, 2202 + 604800)),  # confirmed locked!
        ])
        sends = []

        class Client:
            def read(self):
                nonlocal at
                at, doc = next(reads)
                return copy.deepcopy(doc)

            def wake(self, *a, **kw):
                sends.append(at)
                return "sent"

        cl = Client()
        for _ in range(2):
            c = engine.Cycle(db, db.account, "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()
            c.schedule()
            self.assertEqual(sends, [])
            self.assertEqual(db.actions, {})
            self.assertEqual(c.floating_episodes, {})
            self.assertNotIn("floating_episodes", db.snapshots[db.account["last_snapshot"]]["data"])

        # Once 7d also becomes floating, wakes strictly for secondary and settles once locked.
        c2 = engine.Cycle(db, db.account, "g1", cl, clock=lambda: at)
        c2.read("poll")
        self.assertIn("codex", c2.floating_episodes)
        c2.wake_one()
        c2.schedule()
        self.assertEqual(sends, [2200])
        act, = db.actions.values()
        self.assertEqual(act["context"]["signals"], ["secondary"])
        self.assertEqual(act["state"], "observe")

        c3 = engine.Cycle(db, db.account, "g1", cl, clock=lambda: at)
        c3.read("poll")
        c3.wake_one()
        self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))
        self.assertNotIn("floating_episodes", db.snapshots[db.account["last_snapshot"]]["data"])

    @staticmethod
    def _codex_acc(name="codex_r2", *, poll_seconds=600, window_modes=None, targets=None):
        return {
            "name": name, "provider": "codex", "runner": "oci", "label": "",
            "enabled": True, "wake": True, "redeem": False, "smart_redeem": False,
            "poll_seconds": poll_seconds, "min_poll_seconds": 60, "accel_ratio": 0.25, "lead_seconds": 300,
            "targets": {"codex": "gpt-6-luna"} if targets is None else targets,
            "window_modes": window_modes, "wake_models": {},
            "identity": {"user": "u1", "workspace": "ws_1"}, "generation": "g1",
            "last_snapshot": None, "last_seen": None, "due_at": 1000, "status": "ready", "error": None, "failures": 0,
        }

    def test_round2_p1_01_rolling_1800s_automatic_floating_wake_budget(self):
        # 1) Settled Wake #1 (@1000) clears episode -> new episode retries (@1100, @1160) ->
        #    total automatic floating sends in any 1800s sliding window MUST NOT exceed 3!
        db = FakeDB(self._codex_acc("cx_cap"))
        at = 900
        s_old = _snap(1.0, 10000, 1.0, 400000)
        cur = [s_old]
        sends = []

        class CapClient:
            def read(self):
                return copy.deepcopy(cur[0])

            def wake(self, *a, **kw):
                sends.append(at)
                if len(sends) == 1:
                    cur[0] = _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800)
                else:
                    cur[0] = s_old
                return "sent"

        cl = CapClient()

        def step(ts, doc):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            db.account["due_at"] = c.a["claim_due"] = at + 30
            c.read("poll")
            c.wake_one()
            c.schedule()

        step(900, s_old)
        step(1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800))  # Wake #1 @1000
        step(1035, _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800))  # Wake #1 settles cleanly (done/sent)
        step(1100, _snap(1.0, 1100 + 18000, 1.0, 1100 + 604800))  # New episode -> Wake #2 @1100 (after_wake old)
        step(1160, _snap(1.0, 1160 + 18000, 1.0, 1160 + 604800))  # Wake #2 -> unstarted_retry; Wake #3 @1160
        for ts in (1220, 1600, 2000, 2500, 2800):
            step(ts, _snap(1.0, ts + 18000, 1.0, ts + 604800))
        self.assertEqual(sends, [1000, 1100, 1160])

        # Once 1800s elapsed past Wake #1 (t=2801), budget re-opens and Wake #4 proceeds.
        step(2801, _snap(1.0, 2801 + 18000, 1.0, 2801 + 604800))
        self.assertEqual(sends, [1000, 1100, 1160, 2801])

        # 2) Pre-dispatch guard in wake_one() defers an already-pending floating wake when rolling count == 3.
        db2 = FakeDB(self._codex_acc("cx_cap2"))
        at2 = 1500
        for idx, ts_sent in enumerate((1000, 1100, 1200), start=1):
            db2.actions[idx] = {
                "id": idx, "account": "cx_cap2", "generation": "g1", "kind": "wake", "target": "codex",
                "event_key": f"e{idx}", "request_id": f"r{idx}", "state": "done", "due_at": ts_sent,
                "expires": None, "created_at": ts_sent, "attempts": 1, "attempted_at": ts_sent,
                "outcome": "sent", "context": {"signals": ["primary"], "floating_windows": {"primary": ts_sent + 18000}},
                "evidence": {},
            }
        db2.actions[4] = {
            "id": 4, "account": "cx_cap2", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "e4", "request_id": "r4", "state": "pending", "due_at": 1500,
            "expires": None, "created_at": 1490, "attempts": 0, "attempted_at": None, "outcome": None,
            "context": {"signals": ["primary"], "required": ["primary", "secondary"], "floating_windows": {"primary": 19500}},
            "evidence": {},
        }
        cl2 = mock.Mock()
        c2 = engine.Cycle(db2, dict(db2.account, last_seen=1500), "g1", cl2, clock=lambda: at2)
        c2.snap = _snap(1.0, 1500 + 18000, 0.7, 500000)
        c2.targets = {"codex": "gpt-6-luna"}
        c2.wake_one()
        self.assertEqual(cl2.wake.call_count, 0)
        self.assertEqual(db2.actions[4]["state"], "pending")
        self.assertEqual(db2.actions[4]["due_at"], 1000 + engine.ROLLING_FLOATING_WAKE_WINDOW_SECONDS + 1)

        # 3) Exempt signals ("redeemed") and non-consuming failures ("failed") do not trigger or suffer false cap.
        db3 = FakeDB(self._codex_acc("cx_cap3"))
        for idx, (outc, sigs) in enumerate((("failed", ["primary"]), ("invalid_model", ["primary"]), ("sent", ["manual"])), start=1):
            db3.actions[idx] = {
                "id": idx, "account": "cx_cap3", "generation": "g1", "kind": "wake", "target": "codex",
                "event_key": f"e{idx}", "request_id": f"r{idx}", "state": "done", "due_at": 1000 + idx * 10,
                "expires": None, "created_at": 1000 + idx * 10, "attempts": 1, "attempted_at": 1000 + idx * 10,
                "outcome": outc, "context": {"signals": sigs, "floating_windows": {"primary": 19000}}, "evidence": {},
            }
        c3 = engine.Cycle(db3, dict(db3.account), "g1", mock.Mock(), clock=lambda: 1500)
        self.assertEqual(c3._rolling_floating_wakes("codex", 1500), [])

    def test_round2_p1_02_third_attempt_settled_recovers_on_new_reset_and_sibling_window(self):
        # Subtest A: 3rd attempt settles cleanly at 1900 -> stays locked >= 600s -> new global reset at 3130 wakes!
        with self.subTest(case="same_window_after_quiet"):
            db = FakeDB(self._codex_acc("cx_3rd"))
            at = 900
            old = _snap(0.7, 10000, 0.7, 400000)
            cur = [old]
            sends = []

            class C3:
                def read(self):
                    return copy.deepcopy(cur[0])

                def wake(self, *a, **kw):
                    sends.append(at)
                    if len(sends) in (3, 4):
                        cur[0] = _snap(0.99, at + 18000, 0.99, at + 604800)
                    else:
                        cur[0] = old
                    return "sent"

            cl = C3()

            def poll(ts, doc):
                nonlocal at
                at = ts
                cur[0] = doc
                c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                db.account["due_at"] = c.a["claim_due"] = at + 30
                c.read("poll")
                c.wake_one()
                c.schedule()

            poll(900, old)
            poll(1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800))  # Wake #1
            poll(1057, _snap(1.0, 1057 + 18000, 1.0, 1057 + 604800))  # Wake #2
            poll(1114, _snap(1.0, 1114 + 18000, 1.0, 1114 + 604800))  # Queues Wake #3 due 1900
            poll(1900, _snap(1.0, 1900 + 18000, 1.0, 1900 + 604800))  # Wake #3 settles cleanly!
            self.assertEqual(sends, [1000, 1057, 1900])
            # Quiet locked poll at 2550 (>600s), then real new global reset at 3130 -> MUST wake #4!
            poll(2550, _snap(0.99, 1900 + 18000, 0.99, 1900 + 604800))
            poll(3130, _snap(1.0, 3130 + 18000, 1.0, 3130 + 604800))
            self.assertEqual(sends, [1000, 1057, 1900, 3130])

        # Subtest B: primary hits attempt 3 at 1900 -> independent sibling window (secondary) resets at 2900 -> wakes!
        with self.subTest(case="independent_sibling_window"):
            db = FakeDB(self._codex_acc("cx_3rd_sib"))
            at = 900
            old = _snap(0.7, 10000, 0.7, 400000)
            cur = [old]
            sends = []

            class C3S:
                def read(self):
                    return copy.deepcopy(cur[0])

                def wake(self, *a, **kw):
                    sends.append(at)
                    if len(sends) == 3:
                        cur[0] = _snap(0.99, at + 18000, 0.7, 400000)
                    elif len(sends) == 4:
                        cur[0] = _snap(0.99, 1900 + 18000, 0.99, at + 604800)
                    else:
                        cur[0] = old
                    return "sent"

            cl = C3S()

            def poll(ts, doc):
                nonlocal at
                at = ts
                cur[0] = doc
                c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                db.account["due_at"] = c.a["claim_due"] = at + 30
                c.read("poll")
                c.wake_one()
                c.schedule()

            poll(900, old)
            poll(1000, _snap(1.0, 1000 + 18000, 0.7, 400000))  # primary only
            poll(1057, _snap(1.0, 1057 + 18000, 0.7, 400000))
            poll(1114, _snap(1.0, 1114 + 18000, 0.7, 400000))
            poll(1900, _snap(1.0, 1900 + 18000, 0.7, 400000))  # primary attempt 3 settles
            poll(2900, _snap(0.99, 1900 + 18000, 1.0, 2900 + 604800))  # independent secondary resets!
            self.assertEqual(sends, [1000, 1057, 1900, 2900])

    def test_round2_p1_03_uncertain_expired_wake_blocks_late_floating_successor(self):
        db = FakeDB(self._codex_acc("cx_unc"))
        at = 900
        cur = [_snap(0.7, 1000, 0.7, 400000)]
        sends = []

        class UncClient:
            def read(self):
                return copy.deepcopy(cur[0])

            def wake(self, *a, **kw):
                sends.append(at)
                if len(sends) == 1:
                    raise AmbiguousSend("timeout")
                cur[0] = _snap(0.99, at + 18000, 0.7, 400000)
                return "sent"

        cl = UncClient()

        def poll(ts, doc):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            db.account["due_at"] = c.a["claim_due"] = at + 30
            c.read("poll")
            c.wake_one()
            c.schedule()

        poll(900, _snap(0.7, 1000, 0.7, 400000))
        poll(1000, _snap(1.0, 1000, 0.7, 400000))  # Expired -> Wake #1 uncertain
        poll(1090, _snap(1.0, 1000, 0.7, 400000))  # Observe times out -> done/uncertain
        # Late floating successor arrives within the same 5h logical cycle -> MUST NOT auto-resend!
        for ts in (1105, 1200, 1800, 5000):
            poll(ts, _snap(1.0, ts + 18000, 0.7, 400000))
        self.assertEqual(sends, [1000])

        # Once the NEXT logical 5h cycle begins (>= 1000 + 18000), floating CAN wake again.
        poll(19050, _snap(1.0, 19050 + 18000, 0.7, 400000))
        self.assertEqual(sends, [1000, 19050])

    def test_round2_p1_04_expiry_plus_2s_jitter_and_logical_boundary(self):
        from quota_refresh.db import claim_window_reset
        from quota_refresh.quota import window_evidence

        # +2s drift on an expired timestamp is 'unchanged', not 'advanced'.
        ev = window_evidence(
            {"primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": 1000, "disabled": False}},
            {"primary": {"label": "300 min", "minutes": 300, "remaining": 1.0, "unit": "fraction", "reset": 1002, "disabled": False}},
            1002, provider="codex",
        )
        self.assertEqual(ev["primary"]["observation"], "unchanged")

        # claim_window_reset treats adjacent +-120s jitter as one logical boundary.
        db = FakeDB(self._codex_acc("cx_j2"))
        self.assertTrue(claim_window_reset(db, "cx_j2", "g1", "codex", "primary", 1000))
        self.assertFalse(claim_window_reset(db, "cx_j2", "g1", "codex", "primary", 1002))
        self.assertFalse(claim_window_reset(db, "cx_j2", "g1", "codex", "primary", 1006))
        self.assertTrue(claim_window_reset(db, "cx_j2", "g1", "codex", "primary", 19000))

        # End-to-end: expired 1000 -> after_wake returns 1002 -> stays observe (does NOT prematurely settle/claim).
        db2 = FakeDB(self._codex_acc("cx_j2_e2e"))
        at = 900
        reads = iter([
            (900, _snap(0.7, 1000, 0.7, 400000)),
            (1000, _snap(1.0, 1000, 0.7, 400000)),
            (1001, _snap(1.0, 1002, 0.7, 400000)),          # after_wake sees +2s jitter -> MUST stay observe!
            (1021, _snap(1.0, 1004, 0.7, 400000)),          # still +4s jitter -> still observe, NO new wake!
            (1041, _snap(1.0, 1002 + 18000, 0.7, 400000)),  # truly locked -> settles done/sent!
        ])
        sends = []

        class J2Client:
            def read(self):
                nonlocal at
                at, doc = next(reads)
                return copy.deepcopy(doc)

            def wake(self, *a, **kw):
                sends.append(at)
                return "sent"

        cl = J2Client()
        for step_idx in range(4):
            c = engine.Cycle(db2, dict(db2.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()
            c.schedule()
            if step_idx in (1, 2):
                act, = db2.actions.values()
                self.assertEqual(act["state"], "observe")
        act, = db2.actions.values()
        self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))
        self.assertEqual(sends, [1000])
        self.assertEqual(len(db2.resets), 1)

    def test_round2_p1_05_manual_check_rollback_and_codex_jitter_do_not_resend(self):
        # Part A: settled wake anchor (19002) -> manual_check (or poll) hits old replica (12000) ->
        #         return to 19002 MUST NOT resend or emit a duplicate reset event!
        for rollback_reason in ("manual_check", "poll"):
            with self.subTest(rollback_reason=rollback_reason):
                db = FakeDB(self._codex_acc("cx_rb"))
                at = 900
                cur = [_snap(1.0, 12000, 1.0, 400000)]
                sends = []

                class RbClient:
                    def read(self):
                        return copy.deepcopy(cur[0])

                    def wake(self, *a, **kw):
                        sends.append(at)
                        cur[0] = _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800)
                        return "sent"

                cl = RbClient()

                def step(ts, doc, reason="poll"):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read(reason)
                    if reason != "manual_check":
                        c.wake_one()
                    c.schedule(check_only=(reason == "manual_check"))

                step(900, _snap(1.0, 12000, 1.0, 400000))
                step(1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800))  # Reset -> Wake #1
                step(1035, _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800))  # Locked -> done/sent + anchor persisted
                events_after_reset = len(db.reset_events)
                step(1060, _snap(0.5, 12000, 0.5, 400000), reason=rollback_reason)  # Old replica rollback
                step(1120, _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800))  # Returns to original anchor!
                self.assertEqual(sends, [1000])
                self.assertEqual(len(db.reset_events), events_after_reset)

        # Part B: +-1..6s Codex jitter at t=1018 after wake settles at t=1016 (inside +-15s tolerance) does NOT re-wake!
        db_j = FakeDB(self._codex_acc("cx_jit"))
        at = 900
        cur_j = [_snap(0.8, 12000, 0.8, 400000)]
        sends_j = []

        class JitClient:
            def read(self):
                return copy.deepcopy(cur_j[0])

            def wake(self, *a, **kw):
                sends_j.append(at)
                cur_j[0] = _snap(1.0, 1000 + 18000, 0.8, 400000)
                return "sent"

        cl_j = JitClient()

        def step_j(ts, doc):
            nonlocal at
            at = ts
            cur_j[0] = doc
            c = engine.Cycle(db_j, dict(db_j.account), "g1", cl_j, clock=lambda: at)
            c.read("poll")
            c.wake_one()
            c.schedule()

        step_j(900, _snap(0.8, 12000, 0.8, 400000))
        step_j(1000, _snap(1.0, 1000 + 18000, 0.8, 400000))  # Wake #1 @1000
        step_j(1016, _snap(1.0, 1000 + 18000, 0.8, 400000))  # 16s later -> settles done/sent, anchor=19000
        step_j(1018, _snap(1.0, 1003 + 18000, 0.8, 400000))  # +3s jitter (19003 - 1018 - 18000 = -15!) -> anchored!
        step_j(1020, _snap(1.0, 1006 + 18000, 0.8, 400000))  # +6s jitter -> still anchored!
        self.assertEqual(sends_j, [1000])

    def test_round2_p1_06_floating_failed_and_invalid_model_recovery(self):
        # 1) failed retries after cooldown (max 3), does NOT permanently lock out the floating episode.
        db = FakeDB(self._codex_acc("cx_fail", poll_seconds=60))
        at = 1000
        sends = []

        class FailThenOk:
            def read(self):
                return _snap(1.0, at + 18000, 0.7, 500000)

            def wake(self, *a, **kw):
                sends.append(at)
                return "failed" if len(sends) == 1 else "sent"

        cl = FailThenOk()
        for ts in (1000, 1100, 1200, 1300):
            at = ts
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()
        self.assertEqual(sends, [1000, 1300])

        # 2) invalid_model stays blocked on rejected model, then recovers immediately once switched to a valid model.
        db2 = FakeDB(self._codex_acc("cx_inv", poll_seconds=60, targets={"codex": "bad-model"}))
        at2 = 1000
        tried = []

        class InvClient:
            def read(self):
                return _snap(1.0, at2 + 18000, 0.7, 500000)

            def wake(self, model, *a, **kw):
                tried.append((at2, model))
                return "invalid_model" if model == "bad-model" else "sent"

        cl2 = InvClient()
        for ts in (1000, 1060):
            at2 = ts
            c = engine.Cycle(db2, dict(db2.account), "g1", cl2, clock=lambda: at2)
            c.read("poll")
            c.wake_one()
        self.assertEqual(tried, [(1000, "bad-model")])
        # Switch configured target to a valid model -> recovers immediately at 1070 without waiting for cooldown!
        db2.account["targets"] = {"codex": "gpt-6-luna"}
        at2 = 1070
        c = engine.Cycle(db2, dict(db2.account), "g1", cl2, clock=lambda: at2)
        c.read("poll")
        c.wake_one()
        self.assertEqual(tried, [(1000, "bad-model"), (1070, "gpt-6-luna")])

    def test_round2_p2_05_window_mode_switch_and_retry_merge_preserve_independent_windows(self):
        from quota_refresh import db as db_mod

        # Case 1: short mode 5h uncertain -> switch to weekly -> 7d expires & turns floating -> MUST wake 7d!
        db = FakeDB(self._codex_acc("cx_m1", window_modes={"*": "short"}))
        at = 1000
        cur = [_snap(1.0, 1000 + 18000, 0.8, 1150)]
        sends = []

        class M1Client:
            def read(self):
                return copy.deepcopy(cur[0])

            def wake(self, *a, **kw):
                sends.append(at)
                if len(sends) == 1:
                    raise AmbiguousSend("timeout")
                cur[0] = _snap(0.99, at + 18000, 0.99, at + 604800)
                return "sent"

        cl = M1Client()

        def poll(ts, doc):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()

        poll(1000, _snap(1.0, 1000 + 18000, 0.8, 1150))  # 5h uncertain
        poll(1090, _snap(1.0, 1090 + 18000, 0.8, 1150))  # 5h done/uncertain
        db_mod.policy(db, "cx_m1", window_modes={"*": "weekly"})
        poll(1150, _snap(1.0, 1150 + 18000, 1.0, 1150 + 604800))  # 7d expires & floats -> MUST wake!
        self.assertEqual(sends, [1000, 1150])

        # Case 2: pending retry_after=1900 on primary merges fresh secondary signal -> dispatches at 1150 (NOT retry_closed)!
        db2 = FakeDB(self._codex_acc("cx_m2"))
        at2 = 900
        old2 = _snap(0.7, 10000, 0.8, 1150)
        cur2 = [old2]
        sends2 = []

        class M2Client:
            def read(self):
                return copy.deepcopy(cur2[0])

            def wake(self, *a, **kw):
                sends2.append(at2)
                if len(sends2) <= 2:
                    cur2[0] = old2
                else:
                    cur2[0] = _snap(0.99, 19000, 0.99, at2 + 604800)
                return "sent"

        cl2 = M2Client()

        def poll2(ts, doc):
            nonlocal at2
            at2 = ts
            cur2[0] = doc
            c = engine.Cycle(db2, dict(db2.account), "g1", cl2, clock=lambda: at2)
            c.read("poll")
            c.wake_one()

        poll2(900, old2)
        poll2(1000, _snap(1.0, 1000 + 18000, 0.8, 1150))  # primary Wake #1
        poll2(1057, _snap(1.0, 1057 + 18000, 0.8, 1150))  # primary Wake #2
        poll2(1114, _snap(1.0, 1114 + 18000, 0.8, 1150))  # queues pending retry_after=1900
        pend, = [a for a in db2.actions.values() if a["state"] == "pending"]
        self.assertEqual(pend["due_at"], 1900)
        # At 1150, primary is already locked (19000), while secondary expires and turns floating!
        poll2(1150, _snap(0.99, 19000, 1.0, 1150 + 604800))
        self.assertEqual(sends2, [1000, 1057, 1150])

        # Case 3: mode-filtered expiry in 'short' mode does NOT burn secondary's boundary in window_resets.
        db3 = FakeDB(self._codex_acc("cx_m3", window_modes={"*": "short"}))
        at3 = 900
        cur3 = [_snap(0.7, 10000, 0.7, 1150)]
        sends3 = []

        class M3Client:
            def read(self):
                return copy.deepcopy(cur3[0])

            def wake(self, *a, **kw):
                sends3.append(at3)
                cur3[0] = _snap(0.7, 10000, 0.99, at3 + 604800)
                return "sent"

        cl3 = M3Client()
        c3 = engine.Cycle(db3, dict(db3.account), "g1", cl3, clock=lambda: at3)
        c3.read("poll")
        at3 = 1150
        cur3[0] = _snap(0.7, 10000, 1.0, 1150)  # secondary expires while in 'short' mode -> skipped, NOT claimed!
        c3 = engine.Cycle(db3, dict(db3.account), "g1", cl3, clock=lambda: at3)
        c3.read("poll")
        c3.wake_one()
        self.assertEqual(sends3, [])
        self.assertEqual(db3.resets, set())
        db_mod.policy(db3, "cx_m3", window_modes={"*": "weekly"})
        at3 = 1160
        cur3[0] = _snap(0.7, 10000, 1.0, 1160 + 604800)
        c3 = engine.Cycle(db3, dict(db3.account), "g1", cl3, clock=lambda: at3)
        c3.read("poll")
        c3.wake_one()
        self.assertEqual(sends3, [1160])

    def test_round2_p2_06_pending_advance_threshold_14_15_16_20_21_no_gap(self):
        # Every first confirmation read time in (1307, 1314, 1315, 1316, 1320, 1321, 1360) must produce
        # exactly 1 send with ZERO gap across the 15-20s boundary.
        for confirm_ts in (1307, 1314, 1315, 1316, 1320, 1321, 1360):
            with self.subTest(confirm_ts=confirm_ts):
                db = FakeDB(self._codex_acc("cx_pa"))
                at = 1000
                p0 = _snap(0.98, 1305, 0.7, 500000)
                p1 = _snap(1.0, 19305, 0.7, 500000)
                cur = [p0]
                sends = []

                class PaClient:
                    def read(self):
                        return copy.deepcopy(cur[0])

                    def wake(self, *a, **kw):
                        sends.append(at)
                        return "sent"

                cl = PaClient()
                for ts, doc in ((1000, p0), (1300, p1), (confirm_ts, p1), (1360, p1), (1420, p1)):
                    if ts < at:
                        continue
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                self.assertEqual(len(sends), 1, f"confirm_ts={confirm_ts} sends={sends}")

        # Drifting floating window rejects pending_advance at 1315 and immediately wakes as floating.
        db_d = FakeDB(self._codex_acc("cx_pa_drift"))
        at_d = 1000
        cur_d = [_snap(0.98, 1305, 0.7, 500000)]
        sends_d = []

        class DriftClient:
            def read(self):
                return copy.deepcopy(cur_d[0])

            def wake(self, *a, **kw):
                sends_d.append(at_d)
                cur_d[0] = _snap(1.0, 19317, 0.7, 500000)
                return "sent"

        cl_d = DriftClient()
        for ts, doc in (
            (1000, _snap(0.98, 1305, 0.7, 500000)),
            (1300, _snap(1.0, 19305, 0.7, 500000)),
            (1315, _snap(1.0, 19315, 0.7, 500000)),
        ):
            at_d = ts
            cur_d[0] = doc
            c = engine.Cycle(db_d, dict(db_d.account), "g1", cl_d, clock=lambda: at_d)
            c.read("poll")
            c.wake_one()
        self.assertEqual(sends_d, [1315])

    def test_round2_p2_07_observed_at_capture_delay_and_policy_recompute(self):
        from quota_refresh import db as db_mod
        from quota_refresh.db import snapshot_probe_summary

        # 1) Codex.read() records observed_at immediately after rateLimits/read, BEFORE _cached_models() delay.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            prof = profiles.Profile("cx_obs")
            cx = providers.Codex(prof)
            fake_rpc = mock.Mock()
            fake_rpc.call.side_effect = [
                {"userId": "u1", "account": {"type": "chatgpt", "email": "u1@example.com", "planType": "team", "workspaceName": "T"}},
                {"accountId": "ws_1", "ordinaryUsageAllowed": True, "rateLimitsByLimitId": {
                    "codex": {"primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 19000}},
                }},
            ]
            t_now = [1000]

            def slow_models(_rpc):
                t_now[0] = 1016
                return [{"id": "gpt-6-luna"}]

            with mock.patch.object(cx, "_borrow_rpc", return_value=mock.MagicMock(__enter__=lambda s: fake_rpc, __exit__=lambda *a: False)), \
                    mock.patch.object(cx, "_cached_models", side_effect=slow_models), \
                    mock.patch.object(providers.time, "time", side_effect=lambda: t_now[0]):
                snap = cx.read()
            self.assertEqual(snap["observed_at"], 1000)
            self.assertEqual(snap["workspace_source"], "account_id")

        # 2) 16s collection delay still classifies floating accurately and never causes false unexpected_reset.
        s_delayed = dict(_snap(1.0, 1000 + 18000, 1.0, 1000 + 604800), observed_at=1000)
        s_fast = dict(_snap(1.0, 1600 + 18000, 1.0, 1600 + 604800), observed_at=1600)
        self.assertIsNone(probe.detect_unexpected_reset("codex", s_delayed, s_fast, 1016, 1600))
        self.assertEqual(snapshot_probe_summary("codex", s_delayed, 1600)[1:], (None, None, None))

        # 3) db.policy() recomputation at t=1600 on an old floating snapshot sampled at t=1000 keeps probe_priority=None.
        db = FakeDB(self._codex_acc("cx_pol_obs"))
        db.snapshots[1] = {"id": 1, "account": "cx_pol_obs", "generation": "g1", "at": 1000, "reason": "poll",
                           "data": _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800)}
        db.account["last_snapshot"] = 1
        with mock.patch.object(db_mod, "now", return_value=1600):
            db_mod.policy(db, "cx_pol_obs", poll=300)
        self.assertIsNone(db.account["probe_priority"])
        self.assertIsNone(db.account["min_reset_at"])
        self.assertIsNone(db.account.get("probe_reset_at"))

    def test_round2_p2_09_outer_transaction_rollback_defers_global_alert_and_preserves_claim(self):
        from quota_refresh import alerts

        acc_a = self._codex_acc("a00")
        acc_a.update(identity={"user": "u0", "workspace": "ws_team"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        acc_b = self._codex_acc("a01")
        acc_b.update(identity={"user": "u1", "workspace": "ws_team"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000)
        acc_c = self._codex_acc("a02")
        acc_c.update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM", probe_priority=1, min_reset_at=15000, probe_reset_at=500000)
        db = FakeDB(acc_c)
        db.accounts["a00"] = copy.deepcopy(acc_a)
        db.accounts["a01"] = copy.deepcopy(acc_b)
        db.probe_policies["codex"] = {
            "provider": "codex", "enabled": True, "probe_seconds": 600, "min_probe_seconds": 60,
            "accel_ratios": [0.25, 0.5], "last_probe_at": 1005,
            "state": {
                "stage": "catching_up", "event_id": 1, "outcome": "workspace_reset_confirmed",
                "trigger_account": "a00", "trigger_workspace": "ws_team", "trigger_workspace_source": "account_id",
                "trigger_workspace_name": "teama", "trigger_user": "u0",
                "workspace_confirmed_at": 1005, "workspace_verifier_account": "a01",
                "triggered_at": 1000, "confirmed_at": 1005, "last_positive_at": 1005,
                "runner": "oci", "until": 20000, "backoff_step": 0, "verifier": "a02",
                "settled": ["a00", "a01"],
                "baselines": {"a02": {"runner": "oci", "reset_at": 15000, "checked_at": 0}},
                "excluded": [], "runner_due": {}, "next_probe_at": 1150,
            },
        }
        db.event_rows[1] = {
            "id": 1, "provider": "codex", "detected_at": 1000, "confirmed_at": 1005,
            "outcome": "workspace_reset_confirmed", "trigger_account": "a00", "verifier_account": "a01",
            "affected_accounts": 2,
            "detail": {"settled_accounts": ["a00", "a01"], "workspace_confirmed_at": 1005, "workspace_verifier_account": "a01"},
        }
        db._sync_event_views()
        s_prev = dict(_snap(1.0, 15000, 1.0, 500000, workspace="ws_ext", workspace_name="TeamB"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        db.snapshots[1] = {"id": 1, "account": "a02", "generation": "g1", "at": 900, "reason": "poll", "data": copy.deepcopy(s_prev)}
        db.account["last_snapshot"] = 1
        db.account["last_seen"] = 900

        s_flt = dict(_snap(1.0, 1020 + 18000, 1.0, 1020 + 604800, workspace="ws_ext", workspace_name="TeamB"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        fail_insert = [True]
        orig_exec = db.execute

        def flaky_exec(sql, args=()):
            if "INSERT INTO snapshots" in " ".join(sql.split()) and fail_insert[0]:
                fail_insert[0] = False
                raise RuntimeError("simulated outer tx rollback")
            return orig_exec(sql, args)

        db.execute = flaky_exec
        client = mock.Mock()
        client.read.side_effect = lambda: copy.deepcopy(s_flt)

        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_mock:
            # First attempt upgrades inside inner savepoint, then outer tx rolls back -> ZERO alerts & state restored!
            with self.assertRaises(RuntimeError):
                engine.Cycle(db, dict(db.account), "g1", client, clock=lambda: 1020).read("poll")
            self.assertEqual(notify_mock.call_count, 0)
            self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")
            self.assertEqual(db.event_rows[1]["outcome"], "workspace_reset_confirmed")
            self.assertEqual(db.resets, set())

            # Retry succeeds and commits -> alert fires EXACTLY ONCE after commit!
            engine.Cycle(db, dict(db.account), "g1", client, clock=lambda: 1025).read("poll")
            self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "confirmed_global_reset")
            self.assertEqual(db.event_rows[1]["outcome"], "confirmed_global_reset")
            notify_mock.assert_called_once_with(
                db, "codex", event_id=1, affected_accounts=3, now_ts=1025,
            )

    def test_round2_fakedb_mutation_contract_detects_missing_snapshot_update(self):
        # Prove FakeDB deep-copy isolation catches a missing `UPDATE snapshots SET data=%s` in Cycle.observe()!
        def run_brief_lock_scenario(drop_snapshot_update):
            db = FakeDB(self._codex_acc("cx_mut"))
            if drop_snapshot_update:
                orig_exec = db.execute

                def drop_exec(sql, args=()):
                    if " ".join(sql.split()).startswith("UPDATE snapshots SET data=%s WHERE id=%s"):
                        return FakeCursor([])
                    return orig_exec(sql, args)

                db.execute = drop_exec

            at = 1000
            s_old = _snap(1.0, 10000, 1.0, 400000)
            s_fake = _snap(1.0, 1200 + 18000, 1.0, 1200 + 604800)
            s_fake_locked = _snap(1.0, 1202 + 18000, 1.0, 1202 + 604800)
            s_real = _snap(1.0, 1550 + 18000, 1.0, 1550 + 604800)
            s_real_locked = _snap(1.0, 1552 + 18000, 1.0, 1552 + 604800)
            reads = iter([
                (1000, s_old),
                (1200, s_fake),
                (1202, s_fake_locked),
                (1235, s_fake_locked),  # settles Wake #1 -> MUST persist episode removal & wake anchor!
                (1400, s_old),
                (1550, s_real),
                (1552, s_real_locked),
                (1585, s_real_locked),
            ])
            sends = []

            class C:
                def read(self):
                    nonlocal at
                    at, doc = next(reads)
                    return copy.deepcopy(doc)

                def wake(self, *a, **kw):
                    sends.append(at)
                    return "sent"

            cl = C()
            for _ in range(6):
                c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c.read("poll")
                c.wake_one()
                c.schedule()
                if drop_snapshot_update and at == 1550:
                    break
            return sends, db.snapshots[db.account["last_snapshot"]]["data"]

        sends_ok, _ = run_brief_lock_scenario(drop_snapshot_update=False)
        self.assertEqual(sends_ok, [1200, 1550])
        sends_broken, last_snap_broken = run_brief_lock_scenario(drop_snapshot_update=True)
        # Without UPDATE snapshots, floating_episodes stays stale in DB and blocks Wake #2 -> contract FAILS!
        self.assertEqual(sends_broken, [1200])
        self.assertIn("floating_episodes", last_snap_broken)

    def test_round3_p1_01_and_p2_04_manual_check_fixed_recovery_pg_parity_missing_group_and_legacy_anchors(self):
        from quota_refresh import alerts
        from quota_refresh.quota import analyze_snapshot_transition

        # 1) Exact non-PG parity for tests/test_windows.py:1190-1203 (s1_data/s2_data): MUST enqueue pending=1!
        at_pg = 1_780_000_000
        acc_pg = self._codex_acc("pg_mc")
        acc_pg.update(identity={"user": "um", "workspace": "wm"}, targets=None)
        db_pg = FakeDB(acc_pg)
        s1_data = {
            "allowed": True, "cards": [], "card_details": True, "card_count": 0,
            "identity": {"user": "um", "workspace": "wm"},
            "groups": {"codex": {"blocked": False, "windows": {"primary": {"remaining": 0.0, "unit": "fraction", "reset": at_pg - 10, "disabled": False}}}},
            "models": [],
        }
        s2_data = {
            "allowed": True, "cards": [], "card_details": True, "card_count": 0,
            "identity": {"user": "um", "workspace": "wm"},
            "groups": {"codex": {"blocked": False, "windows": {"primary": {"remaining": 1.0, "unit": "fraction", "reset": at_pg + 18000, "disabled": False}}}},
            "models": [],
        }
        db_pg.snapshots[1] = {"id": 1, "account": "pg_mc", "generation": "g1", "at": at_pg - 600, "reason": "poll", "data": copy.deepcopy(s1_data)}
        db_pg.snapshots[2] = {"id": 2, "account": "pg_mc", "generation": "g1", "at": at_pg - 60, "reason": "manual_check", "data": copy.deepcopy(s2_data)}
        db_pg._seq = 2
        db_pg.account.update(last_snapshot=2, last_seen=at_pg - 60)
        mc_client = mock.Mock()
        mc_client.read.return_value = copy.deepcopy(s2_data)
        engine.Cycle(db_pg, dict(db_pg.account), "g1", mc_client, clock=lambda: at_pg).read("poll")
        mc_wakes = [a for a in db_pg.actions.values() if a["kind"] == "wake" and a["state"] == "pending"]
        self.assertEqual(len(mc_wakes), 1)
        self.assertIn("primary", (mc_wakes[0]["context"] or {}).get("signals") or ())

        # 2) Across all 3 providers (codex, antigravity, claude):
        #    t=900 poll (50%, reset=1000) -> t=1100 manual_check (100%, fixed reset=19002) -> t=1700 poll (100%, 19002) => MUST wake 1x!
        provider_cases = [
            ("codex", "codex", "primary", "gpt-6-luna", {"user": "u1", "workspace": "ws_1"}),
            ("antigravity", "Gemini", "g5h/5h", "gemini-3-flash", {"user": "u1@example.com"}),
            ("claude", "claude", "five_hour", "claude-haiku-4-5", {"user": "u1", "workspace": "org1"}),
        ]
        for prov, grp, wk, mdl, ident in provider_cases:
            with self.subTest(provider=prov):
                acc = self._codex_acc(f"mc_{prov}", targets={grp: mdl})
                acc.update(provider=prov, identity=dict(ident))
                db_p = FakeDB(acc)
                at_p = 900

                def _mk(rem, rst):
                    return {
                        "allowed": True, "cards": [], "card_details": True, "card_count": 0,
                        "identity": dict(ident), "email": "u1@example.com", "plan": "pro",
                        "groups": {grp: {"blocked": False, "windows": {
                            wk: {"label": "300 min", "minutes": 300, "remaining": rem, "unit": "fraction", "reset": rst, "disabled": False},
                        }}},
                        "models": [{"id": mdl, "efforts": ["low"]}],
                    }

                cur_p = [_mk(0.5, 1000)]
                sends_p = []

                class _PClient:
                    def read(self): return copy.deepcopy(cur_p[0])
                    def wake(self, *a, **kw): sends_p.append(at_p); return "sent"

                cl_p = _PClient()
                for ts, reason, doc in (
                    (900, "poll", _mk(0.5, 1000)),
                    (1100, "manual_check", _mk(1.0, 19002)),
                    (1700, "poll", _mk(1.0, 19002)),
                ):
                    at_p = ts
                    cur_p[0] = doc
                    c = engine.Cycle(db_p, dict(db_p.account), "g1", cl_p, clock=lambda: at_p)
                    c.read(reason)
                    if reason != "manual_check":
                        c.wake_one()
                    c.schedule(check_only=(reason == "manual_check"))
                self.assertEqual(sends_p, [1700])

        # 3) Temporary missing group (`groups={}`) retains bounded wake anchor across old-replica rollback -> 0 duplicate sends/events!
        db_mg = FakeDB(self._codex_acc("cx_missing_grp"))
        at_mg = 900
        cur_mg = [_snap(1.0, 12000, 1.0, 400000)]
        sends_mg = []

        class _MGClient:
            def read(self): return copy.deepcopy(cur_mg[0])
            def wake(self, *a, **kw):
                sends_mg.append(at_mg)
                cur_mg[0] = _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800)
                return "sent"

        cl_mg = _MGClient()

        def step_mg(ts, doc):
            nonlocal at_mg
            at_mg = ts
            cur_mg[0] = doc
            c = engine.Cycle(db_mg, dict(db_mg.account), "g1", cl_mg, clock=lambda: at_mg)
            c.read("poll")
            c.wake_one()
            c.schedule()

        step_mg(900, _snap(1.0, 12000, 1.0, 400000))
        step_mg(1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800))  # Wake #1
        step_mg(1035, _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800))  # Locked -> source='wake' anchor persisted
        ev_cnt_mg = len(db_mg.reset_events)
        empty_grp_snap = dict(_snap(1.0, 1002 + 18000, 1.0, 1002 + 604800), groups={})
        step_mg(1050, empty_grp_snap)                                 # Transient groups={}
        step_mg(1060, _snap(0.5, 12000, 0.5, 400000))                 # Old replica rollback
        step_mg(1080, _snap(1.0, 1002 + 18000, 1.0, 1002 + 604800))   # Returns to original anchor
        self.assertEqual(sends_mg, [1000])
        self.assertEqual(len(db_mg.reset_events), ev_cnt_mg)

        # 4) Legacy snapshot AND reason='login' snapshot without `anchored` still suppress old-replica rollback!
        for prior_reason in ("poll", "login"):
            with self.subTest(legacy_prior_reason=prior_reason):
                acc_c = self._codex_acc("a02")
                acc_c.update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM")
                db_lg = FakeDB(acc_c)
                db_lg.probe_policies["codex"] = {
                    "provider": "codex", "enabled": True, "probe_seconds": 600, "min_probe_seconds": 60,
                    "accel_ratios": [0.25, 0.5], "last_probe_at": 1005,
                    "state": {
                        "stage": "catching_up", "event_id": 1, "outcome": "workspace_reset_confirmed",
                        "trigger_account": "a00", "trigger_workspace": "ws_team", "trigger_workspace_source": "account_id",
                        "trigger_workspace_name": "teama", "trigger_user": "u0",
                        "triggered_at": 1000, "confirmed_at": 1005, "last_positive_at": 1005,
                        "runner": "oci", "until": 20000, "backoff_step": 0, "verifier": "a02",
                        "settled": ["a00", "a01"],
                        "baselines": {"a02": {"runner": "oci", "reset_at": 14000, "checked_at": 0}},
                        "excluded": [], "runner_due": {}, "next_probe_at": 1150,
                    },
                }
                db_lg.event_rows[1] = {
                    "id": 1, "provider": "codex", "detected_at": 1000, "confirmed_at": 1005,
                    "outcome": "workspace_reset_confirmed", "trigger_account": "a00", "verifier_account": "a01",
                    "affected_accounts": 2, "detail": {"settled_accounts": ["a00", "a01"]},
                }
                db_lg._sync_event_views()
                # Previous snapshot has NO window_obs.anchored at all (legacy / login)!
                s_init = dict(_snap(1.0, 14000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                db_lg.snapshots[1] = {"id": 1, "account": "a02", "generation": "g1", "at": 900, "reason": prior_reason, "data": copy.deepcopy(s_init)}
                db_lg._seq = 1
                db_lg.account.update(last_snapshot=1, last_seen=900)
                cur_lg = [s_init]
                sends_lg = []
                at_lg = 1020

                class _LGClient:
                    def read(self): return copy.deepcopy(cur_lg[0])
                    def wake(self, *a, **kw): sends_lg.append(at_lg); return "sent"

                cl_lg = _LGClient()
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_lg:
                    # Old replica 8000 -> backfills anchor 14000 from legacy/login snapshot!
                    at_lg = 1020
                    cur_lg[0] = dict(_snap(0.5, 8000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
                    c1 = engine.Cycle(db_lg, dict(db_lg.account), "g1", cl_lg, clock=lambda: at_lg)
                    c1.read("poll")
                    c1.wake_one()
                    # Return to 14000 -> suppressed by backfilled anchor!
                    at_lg = 1040
                    cur_lg[0] = copy.deepcopy(s_init)
                    c2 = engine.Cycle(db_lg, dict(db_lg.account), "g1", cl_lg, clock=lambda: at_lg)
                    c2.read("poll")
                    c2.wake_one()
                    self.assertEqual(sends_lg, [])
                    self.assertEqual(db_lg.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")
                    self.assertEqual(notify_lg.call_count, 0)

    def test_round3_p1_02_and_p1_03_jitter_inflight_and_crash_closed_attempts_no_resend(self):
        from quota_refresh import db as db_mod
        from quota_refresh.quota import AccountUnavailable

        # Pre-dispatch +1..+30s old-deadline jitter + immediate floating successor during in-flight
        # observe (both outcome='sent' AND outcome='uncertain') must NEVER resend within 2 seconds!
        for delta in (0, 1, 2, 6, 30):
            for first_out in ("sent", "uncertain"):
                with self.subTest(delta=delta, first_out=first_out):
                    db = FakeDB(self._codex_acc(f"cx_p102_{delta}_{first_out}"))
                    at = 900
                    cur = [_snap(0.5, 1000, 0.7, 400000)]
                    sends = []

                    class _JClient:
                        def read(self): return copy.deepcopy(cur[0])
                        def wake(self, *a, **kw):
                            nonlocal at
                            sends.append(at)
                            at = 1001
                            cur[0] = _snap(1.0, 1000 + delta, 0.7, 400000)
                            if first_out == "uncertain":
                                raise AmbiguousSend("timeout")
                            return "sent"

                    cl = _JClient()

                    def step(ts, doc):
                        nonlocal at
                        at = ts
                        cur[0] = doc
                        c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                        c.read("poll")
                        c.wake_one()
                        c.schedule()

                    step(900, _snap(0.5, 1000, 0.7, 400000))
                    step(1000, _snap(1.0, 1000 + delta, 0.7, 400000))  # Wake #1 @1000 -> after_wake @1001 -> observe
                    # Late floating successor arrives right at 1000 + max(2, delta) while Action #1 is still observe!
                    t_succ = 1000 + max(2, delta)
                    step(t_succ, _snap(1.0, t_succ + 18000, 0.7, 400000))
                    self.assertEqual(sends, [1000])
                    self.assertEqual(len(db.actions), 1)
                    if first_out == "sent":
                        # Stationary lock settles cleanly as done/sent with still only 1 send!
                        step(t_succ + 25, _snap(1.0, t_succ + 18000, 0.7, 400000))
                        self.assertEqual(sends, [1000])
                        act, = db.actions.values()
                        self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))
                    else:
                        # Timeout to done/uncertain + continuous floating still blocks resends!
                        step(1090, _snap(1.0, 1090 + 18000, 0.7, 400000))
                        step(1200, _snap(1.0, 1200 + 18000, 0.7, 400000))
                        self.assertEqual(sends, [1000])

        # Process crash after dispatching (attempts=1) followed by stop / trash / unavailable close
        # MUST keep protecting the same floating episode on restore; attempts=0 pending CAN re-queue!
        for close_mode in ("stopped_by_operator", "account_trashed", "account_unavailable"):
            with self.subTest(crash_close=close_mode):
                acc = self._codex_acc(f"cx_crash_{close_mode}")
                db = FakeDB(acc)
                at = 1000
                cur = [_snap(1.0, 1000 + 18000, 1.0, 1000 + 604800)]
                sends = []

                class _CrashClient:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        if len(sends) == 1:
                            raise RuntimeError("simulated process crash right at send entry")
                        return "sent"

                cl = _CrashClient()
                c0 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c0.read("poll")
                with self.assertRaises(RuntimeError):
                    c0.wake_one()
                act1, = db.actions.values()
                self.assertEqual((act1["state"], act1["attempts"]), ("dispatching", 1))

                if close_mode == "stopped_by_operator":
                    db_mod.stop_account_tasks(db, acc["name"])
                    db.account["enabled"] = True
                elif close_mode == "account_trashed":
                    db_mod.trash_account(db, acc["name"], reason="test")
                    db_mod.restore_account(db, acc["name"], enable=True)
                else:
                    engine.failure(db, dict(db.account), AccountUnavailable("suspended"), 1005)
                    db.account.update(status="ready", enabled=True)
                self.assertEqual((db.actions[act1["id"]]["state"], db.actions[act1["id"]]["outcome"]), ("closed", close_mode))

                # Restore read-only check at 1035, then normal poll at 1635 -> MUST NOT resend!
                at = 1035
                cur[0] = _snap(1.0, 1035 + 18000, 1.0, 1035 + 604800)
                c1 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c1.read("manual_check")
                at = 1635
                cur[0] = _snap(1.0, 1635 + 18000, 1.0, 1635 + 604800)
                c2 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c2.read("poll")
                c2.wake_one()
                self.assertEqual(sends, [1000])

    def test_round3_p1_04_third_attempt_599_600_601_sustained_floating_recovery(self):
        # After 3rd attempt locks at 1900, brief old-replica read at 2050, back to locked at 2250:
        # a real new global floating reset first seen at 2499 (599s!), 2500 (600s), 2501 (601s), OR 2200 (300s)
        # MUST recover once sustained floating & rolling 1800s budget permit — ZERO permanent deadlock!
        for first_reset_ts in (2200, 2499, 2500, 2501):
            with self.subTest(first_reset_ts=first_reset_ts):
                db = FakeDB(self._codex_acc(f"cx_3rd_{first_reset_ts}"))
                at = 900
                old = _snap(0.7, 10000, 0.7, 400000)
                cur = [old]
                sends = []

                class _C4:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        if len(sends) in (3, 4):
                            cur[0] = _snap(0.99, at + 18000, 0.99, at + 604800)
                        else:
                            cur[0] = old
                        return "sent"

                cl = _C4()

                def poll(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    db.account["due_at"] = c.a["claim_due"] = at + 30
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                poll(900, old)
                poll(1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800))  # Wake #1
                poll(1057, _snap(1.0, 1057 + 18000, 1.0, 1057 + 604800))  # Wake #2
                poll(1114, _snap(1.0, 1114 + 18000, 1.0, 1114 + 604800))  # Queue Wake #3 for 1900
                poll(1900, _snap(1.0, 1900 + 18000, 1.0, 1900 + 604800))  # Wake #3 locks L(1900)!
                self.assertEqual(sends, [1000, 1057, 1900])
                poll(2050, old)
                if first_reset_ts > 2250:
                    poll(2250, _snap(0.99, 1900 + 18000, 0.99, 1900 + 604800))
                # Real new global floating reset starts at first_reset_ts and stays continuously floating until Wake #4 locks!
                for ts in (first_reset_ts, first_reset_ts + 150, 2801):
                    if ts < first_reset_ts:
                        continue
                    poll(ts, _snap(1.0, ts + 18000, 1.0, ts + 604800))
                self.assertEqual(sends, [1000, 1057, 1900, 2801], f"first_reset_ts={first_reset_ts} sends={sends}")

    def test_round3_p1_05_and_p2_03_per_window_floating_attempts_and_unattempted_claim_release(self):
        from quota_refresh import db as db_mod

        # 5h attempt-3 pending merges newly-floating weekly window -> weekly starts at attempt=1,
        # so if weekly's first send fails to lock, it closes as `unstarted_retry` (NOT `unstarted_limit`)
        # and retries cleanly once rolling budget frees up!
        db = FakeDB(self._codex_acc("cx_p105"))
        at = 900
        old = _snap(0.7, 10000, 0.8, 1150)
        cur = [old]
        sends = []

        class _P105Client:
            def read(self): return copy.deepcopy(cur[0])
            def wake(self, *a, **kw):
                sends.append(at)
                if len(sends) <= 2:
                    cur[0] = old
                elif len(sends) == 3:
                    # Weekly's 1st wake at 1150 fails to lock (still floating!)
                    cur[0] = _snap(0.99, 19000, 1.0, 1150 + 604800)
                else:
                    # Weekly's 2nd wake at 3000 locks!
                    cur[0] = _snap(0.99, 19000, 0.99, at + 604800)
                return "sent"

        cl = _P105Client()

        def poll(ts, doc):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()
            c.schedule()

        poll(900, old)
        poll(1000, _snap(1.0, 1000 + 18000, 0.8, 1150))  # 5h attempt 1
        poll(1057, _snap(1.0, 1057 + 18000, 0.8, 1150))  # 5h attempt 2
        poll(1114, _snap(1.0, 1114 + 18000, 0.8, 1150))  # queues 5h attempt 3 (retry_after=1900)
        poll(1150, _snap(0.99, 19000, 1.0, 1150 + 604800))  # 5h locked, weekly first floats -> sends at 1150!
        self.assertEqual(sends, [1000, 1057, 1150])
        act3 = max(db.actions.values(), key=lambda a: a["id"])
        self.assertEqual(act3["context"].get("floating_attempts"), {"secondary": 1})
        self.assertEqual(act3["context"].get("floating_attempt"), 1)
        # At 1195 weekly drifted -> MUST close as unstarted_retry (NOT unstarted_limit)!
        poll(1195, _snap(0.99, 19000, 1.0, 1195 + 604800))
        self.assertEqual((db.actions[act3["id"]]["state"], db.actions[act3["id"]]["outcome"]), ("done", "unstarted_retry"))
        # Once 1800s rolling budget releases at 3000 -> weekly wakes again for attempt 2!
        poll(3000, _snap(0.99, 19000, 1.0, 3000 + 604800))
        self.assertEqual(sends, [1000, 1057, 1150, 3000])

        # attempts=0 pending (waiting_model) closed by mode_filtered releases its window_resets claim
        # so switching mode back + restoring models wakes the successor cycle!
        acc_m = self._codex_acc("cx_p203", window_modes={"*": "short"}, targets={"codex": ""})
        db_m = FakeDB(acc_m)
        at_m = 900
        s900 = dict(_snap(0.4, 1000, 0.7, 400000), models=[])
        s1000 = dict(_snap(1.0, 1000, 0.7, 400000), models=[])
        s1100 = _snap(1.0, 19000, 0.7, 400000)  # Fixed successor + models restored!
        cur_m = [s900]
        sends_m = []

        class _MClient:
            def read(self): return copy.deepcopy(cur_m[0])
            def wake(self, *a, **kw): sends_m.append(at_m); return "sent"

        cl_m = _MClient()
        for ts, doc in ((900, s900), (1000, s1000)):
            at_m = ts
            cur_m[0] = doc
            c = engine.Cycle(db_m, dict(db_m.account), "g1", cl_m, clock=lambda: at_m)
            c.read("poll")
            c.wake_one()
        self.assertEqual(sends_m, [])
        self.assertEqual(len(db_m.resets), 1)
        p_act, = db_m.actions.values()
        self.assertEqual((p_act["state"], p_act["outcome"], p_act["attempts"]), ("pending", "waiting_model", 0))
        # Switch to weekly -> closes pending as mode_filtered & releases window_resets!
        db_mod.policy(db_m, "cx_p203", window_modes={"*": "weekly"})
        self.assertEqual((db_m.actions[p_act["id"]]["state"], db_m.actions[p_act["id"]]["outcome"]), ("closed", "mode_filtered"))
        self.assertEqual(db_m.resets, set())
        # Switch back to short + restore models -> successor at 1100 wakes!
        db_mod.policy(db_m, "cx_p203", window_modes={"*": "short"})
        at_m = 1100
        cur_m[0] = s1100
        c_final = engine.Cycle(db_m, dict(db_m.account), "g1", cl_m, clock=lambda: at_m)
        c_final.read("poll")
        c_final.wake_one()
        self.assertEqual(sends_m, [1100])

    def test_round3_p1_06_p2_02_p2_08_slow_first_after_wake_waiting_model_rollback_and_observed_at_crossing(self):
        # 1) Slow first after_wake (>30s, returning newly locked F(1031) or observed_at=1018)
        #    must NOT immediately mark floating_missed & send a 2nd wake!
        for case_name, first_at, first_obs, locked_base in (
            ("slow_31s_locked_at_1031", 1031, 1031, 1031),
            ("slow_31s_observed_at_1018", 1031, 1018, 1018),
        ):
            with self.subTest(case=case_name):
                db = FakeDB(self._codex_acc(f"cx_slow_{case_name}"))
                at = 900
                cur = [_snap(1.0, 10000, 1.0, 400000)]
                sends = []

                class _SlowClient:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        nonlocal at
                        sends.append(at)
                        at = first_at
                        cur[0] = dict(_snap(1.0, locked_base + 18000, 1.0, locked_base + 604800), observed_at=first_obs)
                        return "sent"

                cl = _SlowClient()

                def step(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                step(900, _snap(1.0, 10000, 1.0, 400000))
                step(1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800))  # Wake #1 -> first after_wake at 1031!
                self.assertEqual(sends, [1000])
                act, = db.actions.values()
                self.assertEqual(act["state"], "observe")
                # Follow-up stationary reads at 1032, 1034, 1050 -> settles done/sent with ONLY 1 send!
                for ts in (1032, 1034, 1050):
                    step(ts, dict(_snap(1.0, locked_base + 18000, 1.0, locked_base + 604800), observed_at=ts))
                self.assertEqual(sends, [1000])
                act, = db.actions.values()
                self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))

        # Contrast: if follow-up sample at 1046 DOES continue drifting past first_after+3, DOES retry!
        db_dr = FakeDB(self._codex_acc("cx_slow_drift"))
        at_dr = 900
        cur_dr = [_snap(1.0, 10000, 1.0, 400000)]
        sends_dr = []

        class _SlowDriftClient:
            def read(self): return copy.deepcopy(cur_dr[0])
            def wake(self, *a, **kw):
                nonlocal at_dr
                sends_dr.append(at_dr)
                if len(sends_dr) == 1:
                    at_dr = 1031
                    cur_dr[0] = _snap(1.0, 1031 + 18000, 1.0, 1031 + 604800)
                else:
                    cur_dr[0] = _snap(0.99, at_dr + 18000, 0.99, at_dr + 604800)
                return "sent"

        cl_dr = _SlowDriftClient()
        for ts, doc in (
            (900, _snap(1.0, 10000, 1.0, 400000)),
            (1000, _snap(1.0, 1000 + 18000, 1.0, 1000 + 604800)),
            (1046, _snap(1.0, 1046 + 18000, 1.0, 1046 + 604800)),  # Confirmed continued drift -> wakes #2!
        ):
            at_dr = ts
            cur_dr[0] = doc
            c = engine.Cycle(db_dr, dict(db_dr.account), "g1", cl_dr, clock=lambda: at_dr)
            c.read("poll")
            c.wake_one()
        self.assertEqual(sends_dr, [1000, 1046])

        # 2) Initial floating pending waiting_model rolls back to old replica O ->
        #    wake_one() MUST NOT dispatch and MUST NOT persist O as a source='wake' anchor!
        acc_wm = self._codex_acc("cx_wm_rb", targets={"codex": ""})
        db_wm = FakeDB(acc_wm)
        at_wm = 900
        s_o = _snap(1.0, 10000, 1.0, 400000)
        s_f_nomodel = dict(_snap(1.0, 1000 + 18000, 1.0, 1000 + 604800), models=[])
        cur_wm = [s_o]
        sends_wm = []

        class _WMClient:
            def read(self): return copy.deepcopy(cur_wm[0])
            def wake(self, *a, **kw): sends_wm.append(at_wm); return "sent"

        cl_wm = _WMClient()
        for ts, doc in ((900, s_o), (1000, s_f_nomodel), (1600, s_o)):
            at_wm = ts
            cur_wm[0] = doc
            c = engine.Cycle(db_wm, dict(db_wm.account), "g1", cl_wm, clock=lambda: at_wm)
            c.read("poll")
            c.wake_one()
        self.assertEqual(sends_wm, [])
        wm_act, = db_wm.actions.values()
        self.assertEqual((wm_act["state"], wm_act["outcome"]), ("closed", "retry_closed"))
        last_wm_snap = db_wm.snapshots[db_wm.account["last_snapshot"]]["data"]
        anc_wm = ((last_wm_snap.get("window_obs") or {}).get("codex") or {}).get("anchored") or {}
        self.assertNotEqual((anc_wm.get("primary") or {}).get("source"), "wake")

        # 3) Model catalog delay crossing old deadline (observed_at=999 vs wall-clock at=1015)
        #    produces identical pending_advance behavior with 0 wakes & 0 claims!
        for wall_at in (999, 1015):
            with self.subTest(wall_at=wall_at):
                db_obs = FakeDB(self._codex_acc(f"cx_obs_{wall_at}"))
                s_old = dict(_snap(0.98, 1000, 0.7, 500000), observed_at=900)
                s_new = dict(_snap(1.0, 19000, 0.7, 500000), observed_at=999)
                db_obs.snapshots[1] = {"id": 1, "account": db_obs.account["name"], "generation": "g1", "at": 900, "reason": "poll", "data": copy.deepcopy(s_old)}
                db_obs._seq = 1
                db_obs.account.update(last_snapshot=1, last_seen=900)
                cl_obs = mock.Mock()
                cl_obs.read.return_value = copy.deepcopy(s_new)
                c = engine.Cycle(db_obs, dict(db_obs.account), "g1", cl_obs, clock=lambda: wall_at)
                c.read("poll")
                c.wake_one()
                self.assertEqual(cl_obs.wake.call_count, 0)
                self.assertEqual(db_obs.actions, {})
                self.assertEqual(db_obs.resets, set())
                last_d = db_obs.snapshots[db_obs.account["last_snapshot"]]["data"]
                self.assertIn("primary", ((last_d.get("window_obs") or {}).get("codex") or {}).get("pending_advance") or {})

    def test_round3_p2_01_rolling_budget_and_uncertain_survive_64_unrelated_wakes(self):
        # 63+ ordinary non-floating wakes between 1120 and 2370 must NOT truncate the 1800s
        # rolling automatic floating wake budget or window-level uncertain coverage!
        db = FakeDB(self._codex_acc("cx_64", poll_seconds=10))
        at = 900
        # 3 automatic floating wakes at 1000, 1050, 1100
        for idx, ts in enumerate((1000, 1050, 1100), start=1):
            db.actions[idx] = {
                "id": idx, "account": "cx_64", "generation": "g1", "kind": "wake", "target": "codex",
                "event_key": f"flt:{idx}", "request_id": f"rf{idx}", "state": "done", "due_at": ts,
                "expires": None, "created_at": ts, "attempts": 1, "attempted_at": ts, "outcome": "sent",
                "context": {"signals": ["primary"], "floating_windows": {"primary": ts + 18000}}, "evidence": {},
            }
        # 65 ordinary non-floating done/sent wakes from 1120..2400 (>64 rows!)
        for i in range(65):
            aid = 4 + i
            ts = 1120 + i * 20
            db.actions[aid] = {
                "id": aid, "account": "cx_64", "generation": "g1", "kind": "wake", "target": "codex",
                "event_key": f"ord:{aid}", "request_id": f"ro{aid}", "state": "done", "due_at": ts,
                "expires": None, "created_at": ts, "attempts": 1, "attempted_at": ts, "outcome": "sent",
                "context": {"signals": ["primary"]}, "evidence": {},
            }
        db._seq = 68
        sends = []

        class _C64:
            def read(self): return _snap(1.0, at + 18000, 0.7, 500000)
            def wake(self, *a, **kw): sends.append(at); return "sent"

        cl = _C64()
        c_chk = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: 2399)
        self.assertEqual(c_chk._rolling_floating_wakes("codex", 2399), [1100, 1050, 1000])

        # At 2400 (1400s span): floating MUST be capped by rolling budget (0 sends)!
        at = 2400
        c1 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
        c1.read("poll")
        c1.wake_one()
        self.assertEqual(sends, [])

        # At 2801 (>1800s past 1000): budget opens -> 4th wake proceeds!
        at = 2801
        c2 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
        c2.read("poll")
        c2.wake_one()
        self.assertEqual(sends, [2801])

        # Window-level uncertain wake also survives 65 subsequent unrelated wakes!
        db_u = FakeDB(self._codex_acc("cx_64u", poll_seconds=10))
        db_u.actions[1] = {
            "id": 1, "account": "cx_64u", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "u:1", "request_id": "ru1", "state": "done", "due_at": 1090,
            "expires": None, "created_at": 1000, "attempts": 1, "attempted_at": 1000, "outcome": "uncertain",
            "context": {"signals": ["primary"], "covered_windows": {"primary": {"before_reset": 1000, "dur": 18000, "floating": False}}},
            "evidence": {},
        }
        for i in range(65):
            aid = 2 + i
            ts = 1100 + i * 20
            db_u.actions[aid] = {
                "id": aid, "account": "cx_64u", "generation": "g1", "kind": "wake", "target": "codex",
                "event_key": f"ord:{aid}", "request_id": f"ro{aid}", "state": "done", "due_at": ts,
                "expires": None, "created_at": ts, "attempts": 1, "attempted_at": ts, "outcome": "sent",
                "context": {"signals": ["secondary"]}, "evidence": {},
            }
        db_u._seq = 66
        at_u = 2500
        sends_u = []

        class _CU:
            def read(self): return _snap(1.0, at_u + 18000, 0.7, 500000)
            def wake(self, *a, **kw): sends_u.append(at_u); return "sent"

        c_u = engine.Cycle(db_u, dict(db_u.account), "g1", _CU(), clock=lambda: at_u)
        c_u.read("poll")
        c_u.wake_one()
        self.assertEqual(sends_u, [])

    def test_round3_p2_09_and_p2_10_outer_caller_tx_alert_ownership_and_fakedb_fidelity(self):
        from quota_refresh import alerts, db as db_mod

        # 1) External caller wraps Cycle.read() in an outer transaction that rolls back ->
        #    0 alerts fired & DB restored; retry commits -> EXACTLY 1 alert fired after commit!
        acc_c = self._codex_acc("a02")
        acc_c.update(identity={"user": "u2", "workspace": "ws_ext"}, plan_tag="TEAM", probe_priority=1, min_reset_at=15000, probe_reset_at=500000)
        db = FakeDB(acc_c)
        db.probe_policies["codex"] = {
            "provider": "codex", "enabled": True, "probe_seconds": 600, "min_probe_seconds": 60,
            "accel_ratios": [0.25, 0.5], "last_probe_at": 1005,
            "state": {
                "stage": "catching_up", "event_id": 1, "outcome": "workspace_reset_confirmed",
                "trigger_account": "a00", "trigger_workspace": "ws_team", "trigger_workspace_source": "account_id",
                "trigger_workspace_name": "teama", "trigger_user": "u0",
                "workspace_confirmed_at": 1005, "workspace_verifier_account": "a01",
                "triggered_at": 1000, "confirmed_at": 1005, "last_positive_at": 1005,
                "runner": "oci", "until": 20000, "backoff_step": 0, "verifier": "a02",
                "settled": ["a00", "a01"],
                "baselines": {"a02": {"runner": "oci", "reset_at": 15000, "checked_at": 0}},
                "excluded": [], "runner_due": {}, "next_probe_at": 1150,
            },
        }
        db.event_rows[1] = {
            "id": 1, "provider": "codex", "detected_at": 1000, "confirmed_at": 1005,
            "outcome": "workspace_reset_confirmed", "trigger_account": "a00", "verifier_account": "a01",
            "affected_accounts": 2, "detail": {"settled_accounts": ["a00", "a01"]},
        }
        db._sync_event_views()
        s_prev = dict(_snap(1.0, 15000, 1.0, 500000, workspace="ws_ext", workspace_name="TeamB"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        db.snapshots[1] = {"id": 1, "account": "a02", "generation": "g1", "at": 900, "reason": "poll", "data": copy.deepcopy(s_prev)}
        db._seq = 1
        db.account.update(last_snapshot=1, last_seen=900)
        s_flt = dict(_snap(1.0, 1020 + 18000, 1.0, 1020 + 604800, workspace="ws_ext", workspace_name="TeamB"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        cl = mock.Mock()
        cl.read.side_effect = lambda: copy.deepcopy(s_flt)

        seq_before_rb = db._seq
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_outer:
            with self.assertRaises(RuntimeError):
                with db.transaction():
                    engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: 1020).read("poll")
                    raise RuntimeError("outer caller failed after Cycle.read")
            self.assertEqual(notify_outer.call_count, 0)
            self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")
            self.assertEqual(db.event_rows[1]["outcome"], "workspace_reset_confirmed")
            # sequence monotonically advances even after rollback (matching PG bigserial!).
            self.assertGreater(db._seq, seq_before_rb)

            # Retry inside outer transaction that commits -> fires EXACTLY ONCE!
            with db.transaction():
                engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: 1025).read("poll")
                self.assertEqual(notify_outer.call_count, 0)  # Still deferred until outer commit!
            self.assertEqual(notify_outer.call_count, 1)
            self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "confirmed_global_reset")

        # 2) Failure AFTER INSERT INTO window_resets inside Cycle.read() -> 0 alerts, 0 claims -> retry succeeds!
        db_claim = FakeDB(acc_c)
        db_claim.probe_policies["codex"] = copy.deepcopy(db.probe_policies["codex"])
        db_claim.probe_policies["codex"]["state"]["outcome"] = "workspace_reset_confirmed"
        db_claim.probe_policies["codex"]["state"]["settled"] = ["a00", "a01"]
        db_claim.probe_policies["codex"]["state"]["baselines"] = {"a02": {"runner": "oci", "reset_at": 15000, "checked_at": 0}}
        db_claim.event_rows[1] = {
            "id": 1, "provider": "codex", "detected_at": 1000, "confirmed_at": 1005,
            "outcome": "workspace_reset_confirmed", "trigger_account": "a00", "verifier_account": "a01",
            "affected_accounts": 2, "detail": {"settled_accounts": ["a00", "a01"]},
        }
        db_claim._sync_event_views()
        s_exp_prev = dict(_snap(0.5, 1000, 1.0, 500000, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        db_claim.snapshots[1] = {"id": 1, "account": "a02", "generation": "g1", "at": 900, "reason": "poll", "data": copy.deepcopy(s_exp_prev)}
        db_claim._seq = 1
        db_claim.account.update(last_snapshot=1, last_seen=900)
        s_exp_flt = dict(_snap(1.0, 1020 + 18000, 1.0, 1020 + 604800, workspace="ws_ext"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "ws_ext"})
        orig_exec_c = db_claim.execute
        fail_after_claim = [True]

        def flaky_after_claim(sql, args=()):
            res = orig_exec_c(sql, args)
            if "INSERT INTO window_resets" in " ".join(sql.split()) and fail_after_claim[0]:
                fail_after_claim[0] = False
                raise RuntimeError("boom right after claim")
            return res

        db_claim.execute = flaky_after_claim
        cl_claim = mock.Mock()
        cl_claim.read.side_effect = lambda: copy.deepcopy(s_exp_flt)
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_c:
            with self.assertRaises(RuntimeError):
                engine.Cycle(db_claim, dict(db_claim.account), "g1", cl_claim, clock=lambda: 1020).read("poll")
            self.assertEqual(notify_c.call_count, 0)
            self.assertEqual(db_claim.resets, set())
            engine.Cycle(db_claim, dict(db_claim.account), "g1", cl_claim, clock=lambda: 1025).read("poll")
            self.assertEqual(notify_c.call_count, 1)
            self.assertEqual(len(db_claim.resets), 1)

        # 3) _TrackedConnection honors nested transactions, inner savepoint abort, force_rollback, and outermost commit.
        class _DummyTx:
            def __init__(self): self.force_rollback = False
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class _DummyConn:
            def transaction(self, *a, **kw): return _DummyTx()

        tracked = db_mod._TrackedConnection(_DummyConn())
        fired = []
        with tracked.transaction():
            db_mod.on_commit(tracked, lambda: fired.append("outer"))
            try:
                with tracked.transaction():
                    db_mod.on_commit(tracked, lambda: fired.append("inner_aborted"))
                    raise ValueError("abort inner")
            except ValueError:
                pass
            with tracked.transaction() as tx_force:
                db_mod.on_commit(tracked, lambda: fired.append("inner_forced_rb"))
                tx_force.force_rollback = True
            with tracked.transaction():
                db_mod.on_commit(tracked, lambda: fired.append("inner_ok"))
            self.assertEqual(fired, [])
        self.assertEqual(fired, ["outer", "inner_ok"])

        # 4) FakeDB fidelity checks (A: workspace=None, B: deep copy on action SELECT, D: unknown closed UPDATE raises).
        acc_none = self._codex_acc("a_none")
        acc_none.update(identity={"user": "u_none", "workspace": None}, probe_priority=0, min_reset_at=15000, probe_reset_at=15000)
        db_fid = FakeDB(acc_none)
        acc_peer = self._codex_acc("a_peer")
        acc_peer.update(identity={"user": "u_peer", "workspace": None}, probe_priority=0, min_reset_at=15000, probe_reset_at=15000)
        db_fid.accounts["a_peer"] = acc_peer
        panel_none, _ = probe._candidate_panel(db_fid, "codex", "a_none", 1000)
        self.assertIn("a_peer", panel_none)
        db_fid.actions[1] = {
            "id": 1, "account": "a_none", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "k1", "request_id": "r1", "state": "done", "due_at": 1000, "expires": None,
            "created_at": 1000, "attempts": 1, "attempted_at": 1000, "outcome": "sent",
            "context": {"signals": ["primary"]}, "evidence": {"primary": {"observation": "started"}},
        }
        row_act = db_mod.one(
            db_fid,
            "SELECT id,state,outcome,context,evidence FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s",
            ("a_none", "g1", "codex"),
        )
        row_act["context"].clear()
        row_act["evidence"].clear()
        row_act2 = db_mod.one(
            db_fid,
            "SELECT id,state,outcome,context,evidence FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s",
            ("a_none", "g1", "codex"),
        )
        self.assertEqual(row_act2["context"], {"signals": ["primary"]})
        self.assertEqual(row_act2["evidence"], {"primary": {"observation": "started"}})
        with self.assertRaises(AssertionError):
            db_fid.execute("UPDATE actions SET state='closed', outcome='unknown_unhandled' WHERE id=%s", (1,))

    def test_round4_matrix01_pending_merge_cannot_bypass_uncertain_or_attempted_closed(self):
        # uncertain OR attempted-closed wake on primary + sibling secondary waiting_model
        # + merge F(1180) + secondary revert P(1300) MUST NOT re-send primary!
        from quota_refresh import db as db_mod

        for mode in ("uncertain", "attempted_closed_stop", "preseeded_pending_wake_one"):
            with self.subTest(mode=mode):
                acc = self._codex_acc(f"cx_m1_{mode}", targets={"codex": ""})
                db = FakeDB(acc)
                at = 900
                cur = [_snap(0.5, 1000, 0.7, 400000)]
                sends = []

                class _M1Client:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        if mode in ("uncertain", "preseeded_pending_wake_one") and len(sends) == 1:
                            return "uncertain"
                        if mode == "attempted_closed_stop" and len(sends) == 1:
                            raise RuntimeError("crash right at dispatch")
                        return "sent"

                cl = _M1Client()

                def step(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                step(900, _snap(0.5, 1000, 0.7, 400000))
                if mode == "attempted_closed_stop":
                    at = 1000
                    cur[0] = _snap(1.0, 1000, 0.7, 400000)
                    c0 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c0.read("poll")
                    with self.assertRaises(RuntimeError):
                        c0.wake_one()
                    db_mod.stop_account_tasks(db, acc["name"])
                    db.account["enabled"] = True
                else:
                    step(1000, _snap(1.0, 1000, 0.7, 400000))
                    step(1091, _snap(1.0, 1000, 0.7, 400000))
                self.assertEqual(sends, [1000])

                # 1150: secondary floats while models=[] -> creates waiting_model pending for secondary.
                step(1150, dict(_snap(1.0, 1000, 1.0, 1150 + 604800), models=[]))
                # 1180: both primary and secondary float with models=[] -> merge MUST NOT absorb blocked primary!
                step(1180, dict(_snap(1.0, 1180 + 18000, 1.0, 1180 + 604800), models=[]))
                pend_list = [a for a in db.actions.values() if a["state"] == "pending"]
                self.assertEqual(len(pend_list), 1)
                self.assertEqual(pend_list[0]["context"].get("signals"), ["secondary"])
                if mode == "preseeded_pending_wake_one":
                    # Even if primary were somehow already present in pending, wake_one() revalidates and closes it!
                    db.actions[pend_list[0]["id"]]["context"]["signals"] = ["primary", "secondary"]
                    db.actions[pend_list[0]["id"]]["context"]["floating_windows"] = {
                        "primary": 1180 + 18000, "secondary": 1180 + 604800,
                    }
                # 1300: secondary reverts to 70%@400000, primary still floating, models restored -> 0 extra sends!
                step(1300, _snap(1.0, 1300 + 18000, 0.7, 400000))
                self.assertEqual(sends, [1000])
                self.assertEqual([a for a in db.actions.values() if a["state"] == "pending"], [])

    def test_round4_matrix02_per_window_settlement_both_partial_lock_directions(self):
        # Truly simultaneous floating_attempts={primary:3, secondary:1} under BOTH
        # partial-lock directions -> locked window settles independently, unlocked window follows own attempt count!
        # Direction A: primary(3) locks, secondary(1) drifts -> window_outcomes={primary: settled, secondary: retry}.
        with self.subTest(direction="primary3_locks_secondary1_drifts"):
            db = FakeDB(self._codex_acc("cx_m2a"))
            at = 900
            old = _snap(0.7, 10000, 0.8, 1150)
            cur = [old]
            sends = []

            class _M2AClient:
                def read(self): return copy.deepcopy(cur[0])
                def wake(self, *a, **kw):
                    nonlocal at
                    sends.append(at)
                    if len(sends) <= 2:
                        cur[0] = old
                    elif len(sends) == 3:
                        at = 1152
                        cur[0] = _snap(0.99, 19152, 1.0, 1152 + 604800)
                    else:
                        cur[0] = _snap(0.99, at + 18000, 0.99, at + 604800)
                    return "sent"

            cl = _M2AClient()

            def poll(ts, doc):
                nonlocal at
                at = ts
                cur[0] = doc
                c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                db.account["due_at"] = c.a["claim_due"] = at + 30
                c.read("poll")
                c.wake_one()
                c.schedule()

            poll(900, old)
            poll(1000, _snap(1.0, 1000 + 18000, 0.8, 1150))  # primary #1
            poll(1057, _snap(1.0, 1057 + 18000, 0.8, 1150))  # primary #2
            poll(1114, _snap(1.0, 1114 + 18000, 0.8, 1150))  # queues primary #3 (retry_after=1900)
            poll(1150, _snap(1.0, 1150 + 18000, 1.0, 1150 + 604800))  # merges secondary #1 -> dispatches 3+1!
            self.assertEqual(sends, [1000, 1057, 1150])
            act3 = max(db.actions.values(), key=lambda a: a["id"])
            self.assertEqual(act3["context"].get("floating_attempts"), {"primary": 3, "secondary": 1})
            poll(1167, _snap(0.99, 19152, 1.0, 1167 + 604800))
            poll(1182, _snap(0.99, 19152, 1.0, 1182 + 604800))  # secondary drifts -> closes unstarted_retry!
            act3 = db.actions[act3["id"]]
            self.assertEqual((act3["state"], act3["outcome"]), ("done", "unstarted_retry"))
            self.assertEqual(act3["context"].get("window_outcomes"), {"primary": "settled", "secondary": "retry"})
            snap3 = db.snapshots[db.account["last_snapshot"]]["data"]
            self.assertEqual((((snap3.get("window_obs") or {}).get("codex") or {}).get("anchored") or {}).get("primary", {}).get("source"), "wake")
            self.assertEqual(((snap3.get("floating_episodes") or {}).get("codex") or {}).get("primary", {}).get("settled_attempt"), 3)
            # Both enter active state, then primary gets a brand new sustained floating reset -> MUST wake #4!
            poll(1400, _snap(0.95, 19152, 0.98, 606000))
            poll(2900, _snap(1.0, 2900 + 18000, 0.98, 606000))
            self.assertEqual(sends, [1000, 1057, 1150, 2900])

        # Direction B: primary(3) drifts, secondary(1) locks -> window_outcomes={primary: limit, secondary: settled};
        # secondary MUST wake cleanly on a later independent floating reset!
        with self.subTest(direction="primary3_drifts_secondary1_locks"):
            db = FakeDB(self._codex_acc("cx_m2b"))
            at = 900
            old = _snap(0.7, 10000, 0.8, 1150)
            cur = [old]
            sends = []

            class _M2BClient:
                def read(self): return copy.deepcopy(cur[0])
                def wake(self, *a, **kw):
                    nonlocal at
                    sends.append(at)
                    if len(sends) <= 2:
                        cur[0] = old
                    elif len(sends) == 3:
                        at = 1152
                        cur[0] = _snap(1.0, 1152 + 18000, 0.99, 605952)
                    else:
                        cur[0] = _snap(1.0, at + 18000, 0.99, at + 604800)
                    return "sent"

            cl = _M2BClient()

            def poll(ts, doc):
                nonlocal at
                at = ts
                cur[0] = doc
                c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                db.account["due_at"] = c.a["claim_due"] = at + 30
                c.read("poll")
                c.wake_one()
                c.schedule()

            poll(900, old)
            poll(1000, _snap(1.0, 1000 + 18000, 0.8, 1150))
            poll(1057, _snap(1.0, 1057 + 18000, 0.8, 1150))
            poll(1114, _snap(1.0, 1114 + 18000, 0.8, 1150))
            poll(1150, _snap(1.0, 1150 + 18000, 1.0, 1150 + 604800))  # 3+1!
            act3 = max(db.actions.values(), key=lambda a: a["id"])
            self.assertEqual(act3["context"].get("floating_attempts"), {"primary": 3, "secondary": 1})
            poll(1167, _snap(1.0, 1167 + 18000, 0.99, 605952))
            poll(1182, _snap(1.0, 1182 + 18000, 0.99, 605952))  # primary drifts -> closes unstarted_limit!
            act3 = db.actions[act3["id"]]
            self.assertEqual((act3["state"], act3["outcome"]), ("done", "unstarted_limit"))
            self.assertEqual(act3["context"].get("window_outcomes"), {"primary": "limit", "secondary": "settled"})
            snap3 = db.snapshots[db.account["last_snapshot"]]["data"]
            self.assertNotIn("secondary", (snap3.get("floating_episodes") or {}).get("codex") or {})
            # Later (once rolling 1800s budget opens at 2900), secondary gets an independent floating reset -> WAKES!
            # Meanwhile primary stays blocked by its own unstarted_limit if it were alone!
            poll(2900, _snap(1.0, 2900 + 18000, 0.99, 605952))  # primary still at limit -> 0 sends!
            self.assertEqual(sends, [1000, 1057, 1150])
            poll(2950, _snap(1.0, 2950 + 18000, 1.0, 2950 + 604800))  # secondary fresh float -> WAKES #4!
            self.assertEqual(sends, [1000, 1057, 1150, 2950])

    def test_round4_matrix03_late_real_lock_after_unstarted_limit_and_split_brain_guard(self):
        # 3rd unstarted_limit -> late real lock + consumption -> new global floating at
        # 599/600/1799/1800s MUST recover on BOTH Codex and Antigravity, while 60s old/new flapping stays <= 3!
        for provider in ("codex", "antigravity"):
            mk = _snap if provider == "codex" else _agy_snap
            for delta in (599, 600, 1799, 1800):
                with self.subTest(provider=provider, delta=delta):
                    acc = self._codex_acc(f"cx_m3_{delta}") if provider == "codex" else _agy_account()
                    db = FakeDB(acc)
                    at = 900
                    old = mk(0.7, 10000, 0.7, 400000)
                    cur = [old]
                    sends = []

                    class _M3Client:
                        def read(self): return copy.deepcopy(cur[0])
                        def wake(self, *a, **kw):
                            sends.append(at)
                            if len(sends) <= 3:
                                cur[0] = old
                            else:
                                cur[0] = mk(0.99, at + 18000, 0.99, at + 604800)
                            return "sent"

                    cl = _M3Client()

                    def poll(ts, doc):
                        nonlocal at
                        at = ts
                        cur[0] = doc
                        c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                        db.account["due_at"] = c.a["claim_due"] = at + 30
                        c.read("poll")
                        c.wake_one()
                        c.schedule()

                    poll(900, old)
                    poll(1000, mk(1.0, 1000 + 18000, 1.0, 1000 + 604800))
                    poll(1057, mk(1.0, 1057 + 18000, 1.0, 1057 + 604800))
                    poll(1114, mk(1.0, 1114 + 18000, 1.0, 1114 + 604800))
                    poll(1900, mk(1.0, 1900 + 18000, 1.0, 1900 + 604800))
                    poll(1945, mk(1.0, 1945 + 18000, 1.0, 1945 + 604800))
                    act3 = max(db.actions.values(), key=lambda a: a["id"])
                    self.assertEqual((act3["state"], act3["outcome"]), ("done", "unstarted_limit"))
                    # Late real lock & consumption!
                    poll(2000, mk(0.99, 19900, 0.98, 606700))
                    poll(2300, mk(0.70, 19900, 0.98, 606700))
                    # Re-floating at 2000 + delta -> continues floating until Wake #4 fires and locks!
                    t_start = 2000 + delta
                    for t_step in (t_start, t_start + 150, max(2801, t_start + 300)):
                        poll(t_step, mk(1.0, t_step + 18000, 1.0, t_step + 604800))
                        if len(sends) >= 4:
                            break
                    self.assertEqual(len(sends), 4, f"provider={provider} delta={delta} sends={sends}")

            # Control: continuous 60s old-replica vs floating oscillation MUST stay strictly at 3 sends!
            with self.subTest(provider=provider, control="continuous_60s_flapping"):
                acc = self._codex_acc("cx_m3_flap") if provider == "codex" else _agy_account()
                db = FakeDB(acc)
                at = 900
                old = mk(0.7, 10000, 0.7, 400000)
                cur = [old]
                sends = []

                class _M3Flap:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw): sends.append(at); cur[0] = old; return "sent"

                cl = _M3Flap()
                for ts, doc in (
                    (900, old),
                    (1000, mk(1.0, 1000 + 18000, 1.0, 1000 + 604800)),
                    (1057, mk(1.0, 1057 + 18000, 1.0, 1057 + 604800)),
                    (1114, mk(1.0, 1114 + 18000, 1.0, 1114 + 604800)),
                    (1900, mk(1.0, 1900 + 18000, 1.0, 1900 + 604800)),
                    (1945, mk(1.0, 1945 + 18000, 1.0, 1945 + 604800)),
                ):
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                for idx, ts in enumerate(range(2000, 4100, 60)):
                    at = ts
                    cur[0] = old if idx % 2 else mk(1.0, ts + 18000, 1.0, ts + 604800)
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                self.assertEqual(len(sends), 3)

    def test_round4_matrix04_prev_cycle_before_reset_does_not_block_current_claim_release(self):
        # Previous cycle floating wake (before_reset=19000 at t=1000) must NOT block
        # releasing new cycle's window_resets claim (19000) after waiting_model + mode round-trip!
        from quota_refresh import db as db_mod

        acc = self._codex_acc("cx_m4", window_modes={"*": "short"}, targets={"codex": ""})
        db = FakeDB(acc)
        at = 1000
        cur = [_snap(1.0, 19000, 0.7, 400000)]
        sends = []

        class _M4Client:
            def read(self): return copy.deepcopy(cur[0])
            def wake(self, *a, **kw): sends.append(at); return "sent"

        cl = _M4Client()

        def step(ts, doc):
            nonlocal at
            at = ts
            cur[0] = doc
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()

        step(1000, _snap(1.0, 19000, 0.7, 400000))  # Wake #1 starts cycle ending at 19000 (before_reset=19000!)
        step(1032, _snap(1.0, 19000, 0.7, 400000))  # Locks -> done/sent
        self.assertEqual(sends, [1000])
        step(18900, _snap(0.4, 19000, 0.7, 400000))
        step(19000, dict(_snap(1.0, 19000, 0.7, 400000), models=[]))  # Natural expiry -> waiting_model claims 19000
        self.assertEqual(len(db.resets), 1)
        db_mod.policy(db, "cx_m4", window_modes={"*": "weekly"})  # Closes mode_filtered -> MUST release 19000!
        self.assertEqual(db.resets, set())
        db_mod.policy(db, "cx_m4", window_modes={"*": "short"})
        step(19100, _snap(1.0, 37000, 0.7, 400000))  # Models restored + fixed successor -> MUST wake!
        self.assertEqual(sends, [1000, 19100])

    def test_round4_matrix05_slow_first_response_jitter_poll_matrix_and_15s_waiting_model(self):
        # Multi-case regression scenario:
        # 1) Full matrix: delay in (31, 76, 90, 98) x jitter in (0, 3, 4, 6) x poll in (10, 15, 600) -> 1 send ONLY!
        for delay in (31, 76, 90, 98):
            for jitter in (0, 3, 4, 6):
                for poll_s in (10, 15, 600):
                    with self.subTest(delay=delay, jitter=jitter, poll_s=poll_s):
                        acc = self._codex_acc(f"cx_m5_{delay}_{jitter}_{poll_s}", poll_seconds=poll_s)
                        acc["min_poll_seconds"] = min(10, poll_s)
                        db = FakeDB(acc)
                        at = 900
                        cur = [_snap(1.0, 10000, 1.0, 400000)]
                        sends = []
                        first_ts = 1000 + delay

                        class _M5Client:
                            def read(self): return copy.deepcopy(cur[0])
                            def wake(self, *a, **kw):
                                nonlocal at
                                sends.append(at)
                                at = first_ts
                                cur[0] = _snap(1.0, first_ts + 18000, 1.0, first_ts + 604800)
                                return "sent"

                        cl = _M5Client()
                        for ts, doc in (
                            (900, _snap(1.0, 10000, 1.0, 400000)),
                            (1000, _snap(1.0, 19000, 1.0, 605800)),
                        ):
                            at = ts
                            cur[0] = doc
                            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                            c.read("poll")
                            c.wake_one()
                            c.schedule()
                        self.assertEqual(sends, [1000])
                        # Follow scheduled/legal polls with stationary jittered deadline until settled!
                        t_cur = first_ts
                        for _ in range(5):
                            nxt_due = db.account["due_at"]
                            t_cur = min(nxt_due, t_cur + poll_s)
                            at = t_cur
                            cur[0] = _snap(1.0, first_ts + jitter + 18000, 1.0, first_ts + jitter + 604800)
                            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                            c.read("poll")
                            c.wake_one()
                            c.schedule()
                            act, = db.actions.values()
                            if act["state"] == "done":
                                break
                        act, = db.actions.values()
                        self.assertEqual(sends, [1000])
                        self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))

        # 2) waiting_model at exact dt == 15s with unchanged deadlines MUST close retry_closed (0 sends)!
        acc_15 = self._codex_acc("cx_m5_15s", poll_seconds=15, targets={"codex": ""})
        acc_15["min_poll_seconds"] = 10
        db_15 = FakeDB(acc_15)
        at_15 = 1000
        cur_15 = [dict(_snap(1.0, 19000, 1.0, 605800), models=[])]
        sends_15 = []

        class _C15:
            def read(self): return copy.deepcopy(cur_15[0])
            def wake(self, *a, **kw): sends_15.append(at_15); return "sent"

        cl_15 = _C15()
        c0 = engine.Cycle(db_15, dict(db_15.account), "g1", cl_15, clock=lambda: at_15)
        c0.read("poll")
        c0.wake_one()
        self.assertEqual(sends_15, [])
        at_15 = 1015
        cur_15[0] = _snap(1.0, 19000, 1.0, 605800)  # Exact dt == 15s, models restored, deadlines unchanged!
        c1 = engine.Cycle(db_15, dict(db_15.account), "g1", cl_15, clock=lambda: at_15)
        c1.read("poll")
        c1.wake_one()
        self.assertEqual(sends_15, [])
        act_15, = db_15.actions.values()
        self.assertEqual((act_15["state"], act_15["outcome"]), ("closed", "retry_closed"))

    def test_round4_matrix08_third_lock_599_600_601_preserves_global_event_and_revokes_on_rollback(self):
        # After attempt-3 locks at 1900, independent workspace B triggers confirming at 2450,
        # A's sustained new floating starting at 2499 (599s), 2500 (600s), AND 2501 (601s) all wake A AND
        # confirm the SAME global reset event with 1 alert; rolling back to old shard revokes pending_probe!
        from quota_refresh import alerts

        for first_reset_ts in (2499, 2500, 2501):
            with self.subTest(first_reset_ts=first_reset_ts):
                acc_a = self._codex_acc(f"a_{first_reset_ts}")
                acc_a.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM")
                db = FakeDB(acc_a)
                acc_b = self._codex_acc(f"b_{first_reset_ts}")
                acc_b.update(identity={"user": "u1", "workspace": "wb"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                db.accounts[acc_b["name"]] = acc_b
                db.probe_policies["codex"] = {
                    "provider": "codex", "enabled": True, "probe_seconds": 600,
                    "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
                }
                s_b_pre = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"})
                db._seq += 1
                db.snapshots[db._seq] = {"id": db._seq, "account": acc_b["name"], "generation": "g1", "at": 900, "reason": "poll", "data": copy.deepcopy(s_b_pre)}
                acc_b["last_snapshot"] = db._seq

                at = 900
                old = dict(_snap(0.7, 10000, 0.7, 400000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})
                cur = [old]
                sends = []

                class _M8Client:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        if len(sends) in (3, 4):
                            cur[0] = dict(_snap(0.99, at + 18000, 0.99, at + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})
                        else:
                            cur[0] = old
                        return "sent"

                cl = _M8Client()

                def poll_a(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.accounts[acc_a["name"]]), "g1", cl, clock=lambda: at)
                    db.accounts[acc_a["name"]]["due_at"] = c.a["claim_due"] = at + 30
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                poll_a(900, old)
                poll_a(1000, dict(_snap(1.0, 1000 + 18000, 1.0, 1000 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                poll_a(1057, dict(_snap(1.0, 1057 + 18000, 1.0, 1057 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                poll_a(1114, dict(_snap(1.0, 1114 + 18000, 1.0, 1114 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                poll_a(1900, dict(_snap(1.0, 1900 + 18000, 1.0, 1900 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                poll_a(2050, old)
                poll_a(2250, dict(_snap(0.99, 19900, 0.99, 606700, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                # Clear first wave (from 1000) so B starts a fresh confirming wave at 2450!
                db.probe_policies["codex"]["state"] = {}
                db.event_rows.clear()
                db._sync_event_views()

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    s_b_flt = dict(_snap(1.0, 2450 + 18000, 1.0, 2450 + 604800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"})
                    probe.on_snapshot_recorded(db, db.accounts[acc_b["name"]], s_b_pre, s_b_flt, 900, 2450)
                    self.assertEqual(db.probe_policies["codex"]["state"]["stage"], "confirming")
                    for ts in (first_reset_ts, first_reset_ts + 150, 2801):
                        poll_a(ts, dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}))
                        if ts < 2801:
                            # While rolling budget [1900,1057,1000] blocks wake #4 (no pending row),
                            # console MUST accurately render 预算冷却等待 (NOT 待唤醒 · 满额未计时)!
                            snap_live = db.snapshots[db.accounts[acc_a["name"]]["last_snapshot"]]["data"]
                            latest_a = max(db.actions.values(), key=lambda x: x["id"])
                            _, ev_msg = console._account_event(db.accounts[acc_a["name"]], snap_live, ts, latest_wakes={"codex": latest_a})
                            self.assertIn("预算冷却等待", ev_msg)
                            self.assertNotIn("待唤醒 · 满额未计时", ev_msg)
                    self.assertEqual(sends, [1000, 1057, 1900, 2801])
                    self.assertEqual(notify_m.call_count, 1)
                    self.assertEqual(len(db.reset_events), 1)
                    self.assertEqual(db.reset_events[0][3], "confirmed_global_reset")

        # Contrast: rollback to old replica at 2550 revokes stashed pending_probe (0 global alerts)!
        acc_rb = self._codex_acc("a_rb_599")
        acc_rb.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM")
        db_rb = FakeDB(acc_rb)
        acc_b2 = self._codex_acc("b_rb_599")
        acc_b2.update(identity={"user": "u1", "workspace": "wb"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
        db_rb.accounts[acc_b2["name"]] = acc_b2
        db_rb.probe_policies["codex"] = {
            "provider": "codex", "enabled": True, "probe_seconds": 600,
            "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
        }
        s_b2_pre = dict(_snap(0.4, 15000, 0.7, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"})
        at_rb = 900
        old_rb = dict(_snap(0.7, 10000, 0.7, 400000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})
        cur_rb = [old_rb]
        sends_rb = []

        class _M8Rb:
            def read(self): return copy.deepcopy(cur_rb[0])
            def wake(self, *a, **kw):
                sends_rb.append(at_rb)
                cur_rb[0] = dict(_snap(0.99, at_rb + 18000, 0.99, at_rb + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"}) if len(sends_rb) == 3 else old_rb
                return "sent"

        cl_rb = _M8Rb()
        for ts, doc in (
            (900, old_rb),
            (1000, dict(_snap(1.0, 1000 + 18000, 1.0, 1000 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
            (1057, dict(_snap(1.0, 1057 + 18000, 1.0, 1057 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
            (1114, dict(_snap(1.0, 1114 + 18000, 1.0, 1114 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
            (1900, dict(_snap(1.0, 1900 + 18000, 1.0, 1900 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
            (2250, dict(_snap(0.99, 19900, 0.99, 606700, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
        ):
            at_rb = ts
            cur_rb[0] = doc
            c = engine.Cycle(db_rb, dict(db_rb.accounts[acc_rb["name"]]), "g1", cl_rb, clock=lambda: at_rb)
            c.read("poll")
            c.wake_one()
        db_rb.probe_policies["codex"]["state"] = {}
        db_rb.event_rows.clear()
        db_rb._sync_event_views()
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_rb:
            probe.on_snapshot_recorded(db_rb, db_rb.accounts[acc_b2["name"]], s_b2_pre, dict(_snap(1.0, 2450 + 18000, 1.0, 2450 + 604800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"}), 900, 2450)
            for ts, doc in (
                (2499, dict(_snap(1.0, 2499 + 18000, 1.0, 2499 + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})),
                (2550, old_rb),
            ):
                at_rb = ts
                cur_rb[0] = doc
                c = engine.Cycle(db_rb, dict(db_rb.accounts[acc_rb["name"]]), "g1", cl_rb, clock=lambda: at_rb)
                c.read("poll")
                c.wake_one()
            snap_after_rb = db_rb.snapshots[db_rb.accounts[acc_rb["name"]]["last_snapshot"]]["data"]
            ep_p = ((snap_after_rb.get("floating_episodes") or {}).get("codex") or {}).get("primary") or {}
            self.assertNotIn("pending_probe", ep_p)
            self.assertEqual(notify_rb.call_count, 0)

    def test_round4_matrix11_tracked_connection_psycopg_rollback_semantics(self):
        # _TrackedConnection must discard callbacks when driver swallows explicit
        # psycopg.Rollback() (inner savepoint, outer transaction, and targeting outer tx) as well as
        # force_rollback and normal exceptions!
        from enum import Enum
        from quota_refresh import db as db_mod

        class _TxStatus(Enum):
            ACTIVE = 1
            COMMITTED = 2
            ROLLED_BACK_EXPLICITLY = 3
            ROLLED_BACK_WITH_ERROR = 4

        class _FakeRollback(Exception):
            def __init__(self, tx=None):
                super().__init__()
                self.tx = tx

        class _Psycopg3Tx:
            Status = _TxStatus

            def __init__(self):
                self.force_rollback = False
                self.status = _TxStatus.ACTIVE

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_val, exc_tb):
                if exc_type is not None and issubclass(exc_type, _FakeRollback):
                    self.status = _TxStatus.ROLLED_BACK_EXPLICITLY
                    if exc_val.tx is None or exc_val.tx is self:
                        return True  # Psycopg swallows matching Rollback!
                    return False  # Propagate to target outer transaction
                if exc_type is not None:
                    self.status = _TxStatus.ROLLED_BACK_WITH_ERROR
                    return False
                if self.force_rollback:
                    self.status = _TxStatus.ROLLED_BACK_EXPLICITLY
                    return False
                self.status = _TxStatus.COMMITTED
                return False

        class _Psycopg3Conn:
            def transaction(self, *a, **kw):
                return _Psycopg3Tx()

        tracked = db_mod._TrackedConnection(_Psycopg3Conn())

        # 1) Inner explicit Rollback() swallowed by driver -> outer_hook runs, inner_hook MUST NOT run!
        fired1 = []
        with tracked.transaction():
            db_mod.on_commit(tracked, lambda: fired1.append("outer"))
            with tracked.transaction():
                db_mod.on_commit(tracked, lambda: fired1.append("inner_rb"))
                raise _FakeRollback()
            self.assertEqual(fired1, [])
        self.assertEqual(fired1, ["outer"])

        # 2) Outermost explicit Rollback() swallowed by driver -> 0 callbacks!
        fired2 = []
        with tracked.transaction():
            db_mod.on_commit(tracked, lambda: fired2.append("outer_rb"))
            raise _FakeRollback()
        self.assertEqual(fired2, [])

        # 3) Inner raise Rollback(outer_tx) aborts BOTH inner and outer -> 0 callbacks!
        fired3 = []
        with tracked.transaction() as outer_tx:
            db_mod.on_commit(tracked, lambda: fired3.append("outer_target_rb"))
            with tracked.transaction():
                db_mod.on_commit(tracked, lambda: fired3.append("inner_target_rb"))
                raise _FakeRollback(outer_tx)
        self.assertEqual(fired3, [])

        # 4) Outer force_rollback=True -> 0 callbacks!
        fired4 = []
        with tracked.transaction() as outer_f:
            db_mod.on_commit(tracked, lambda: fired4.append("outer_forced"))
            with tracked.transaction():
                db_mod.on_commit(tracked, lambda: fired4.append("inner_ok"))
            outer_f.force_rollback = True
        self.assertEqual(fired4, [])

    def test_round4_matrix12_multi_cycle_claimed_resets_and_atomic_close_release_fault_injection(self):
        # Multi-case regression scenario:
        # 1) Pending wake spanning two natural reset cycles (1000 & 19000) preserves BOTH in claimed_resets list,
        #    and mode_filtered releases BOTH claims with zero orphans!
        from quota_refresh import db as db_mod

        acc = self._codex_acc("cx_m12", window_modes={"*": "short"}, targets={"codex": ""})
        db = FakeDB(acc)
        at = 900
        cur = [dict(_snap(0.5, 1000, 0.7, 400000), models=[])]
        cl = mock.Mock()
        cl.read.side_effect = lambda: copy.deepcopy(cur[0])
        for ts, doc in (
            (900, dict(_snap(0.5, 1000, 0.7, 400000), models=[])),
            (1000, dict(_snap(1.0, 1000, 0.7, 400000), models=[])),
            (18900, dict(_snap(0.5, 19000, 0.7, 400000), models=[])),
            (19000, dict(_snap(1.0, 19000, 0.7, 400000), models=[])),
        ):
            at = ts
            cur[0] = doc
            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
            c.read("poll")
            c.wake_one()
        pend, = db.actions.values()
        self.assertEqual(pend["context"].get("claimed_resets"), {"primary": [1000, 19000]})
        self.assertEqual(len(db.resets), 2)
        db_mod.policy(db, "cx_m12", window_modes={"*": "weekly"})
        self.assertEqual(db.resets, set())
        self.assertEqual(db.actions[pend["id"]]["state"], "closed")

        # 2) Fault injection right inside release_unattempted_window_resets during wake_one() close ->
        #    atomic transaction rolls back BOTH action close and claim; next cycle succeeds & wakes at 1700!
        acc_f = self._codex_acc("cx_m12_fault", targets={"codex": ""})
        db_f = FakeDB(acc_f)
        at_f = 900
        cur_f = [dict(_snap(0.5, 1000, 0.7, 400000), models=[])]
        sends_f = []

        class _FaultClient:
            def read(self): return copy.deepcopy(cur_f[0])
            def wake(self, *a, **kw): sends_f.append(at_f); return "sent"

        cl_f = _FaultClient()
        for ts, doc in (
            (900, dict(_snap(0.5, 1000, 0.7, 400000), models=[])),
            (1000, dict(_snap(1.0, 19000, 0.7, 400000), models=[])),
        ):
            at_f = ts
            cur_f[0] = doc
            c = engine.Cycle(db_f, dict(db_f.account), "g1", cl_f, clock=lambda: at_f)
            c.read("poll")
            c.wake_one()
        self.assertEqual(len(db_f.resets), 1)
        p_id = next(iter(db_f.actions))
        # At 1600, old replica triggers retry_closed in wake_one(); inject failure in release_unattempted_window_resets!
        at_f = 1600
        cur_f[0] = _snap(0.5, 1000, 0.7, 400000)
        c_fail = engine.Cycle(db_f, dict(db_f.account), "g1", cl_f, clock=lambda: at_f)
        c_fail.read("poll")
        with mock.patch.object(engine, "release_unattempted_window_resets", side_effect=RuntimeError("db disconnect")):
            with self.assertRaises(RuntimeError):
                c_fail.wake_one()
        # Atomic rollback: action is STILL pending (NOT closed with an orphan claim!)
        self.assertEqual(db_f.actions[p_id]["state"], "pending")
        self.assertEqual(len(db_f.resets), 1)
        # Retry wake_one() cleanly closes action AND releases claim!
        c_fail.wake_one()
        self.assertEqual((db_f.actions[p_id]["state"], db_f.actions[p_id]["outcome"]), ("closed", "retry_closed"))
        self.assertEqual(db_f.resets, set())
        # At 1700, real fixed successor wakes cleanly!
        at_f = 1700
        cur_f[0] = _snap(1.0, 19000, 0.7, 400000)
        c_ok = engine.Cycle(db_f, dict(db_f.account), "g1", cl_f, clock=lambda: at_f)
        c_ok.read("poll")
        c_ok.wake_one()
        self.assertEqual(sends_f, [1700])

        # 3) Fault injection during failure() -> atomic rollback of BOTH action close AND account status!
        acc_ff = self._codex_acc("cx_m12_fail_tx", targets={"codex": ""})
        db_ff = FakeDB(acc_ff)
        db_ff.actions[1] = {
            "id": 1, "account": "cx_m12_fail_tx", "generation": "g1", "kind": "wake", "target": "codex",
            "event_key": "k1", "request_id": "r1", "state": "pending", "due_at": 1000, "expires": None,
            "created_at": 1000, "attempts": 0, "attempted_at": None, "outcome": None,
            "context": {"signals": ["primary"], "claimed_resets": {"primary": [1000]}}, "evidence": {},
        }
        db_ff.resets.add(("cx_m12_fail_tx", "g1", "codex", "primary", 1000))
        with mock.patch.object(engine, "release_unattempted_window_resets", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                engine.failure(db_ff, dict(db_ff.account), LoginRequired("expired"), 1010)
        self.assertEqual(db_ff.actions[1]["state"], "pending")
        self.assertEqual(db_ff.account["status"], "ready")
        self.assertEqual(len(db_ff.resets), 1)

    def test_round5_matrix01_permission_cannot_bypass_rolling_budget_or_uncertain(self):
        # Real schedule() `due_at` driven alternation of old blocked shard
        # (both synthetic 1%@10000 blocked=True AND real codex_snapshot rateLimitReachedType="primary"
        # usedPercent=99 ordinaryUsageAllowed=True) and floating P(t) across sent & uncertain!
        # In ANY 1800s window, automatic sends MUST be <= 3, and uncertain MUST strictly not resend!
        from quota_refresh.quota import codex_snapshot

        def _real_blocked_old_shard():
            snap = codex_snapshot(
                {"userId": "u1", "account": {"type": "chatgpt", "email": "u1@example.com", "planType": "team", "workspaceName": "Team"}},
                {
                    "accountId": "ws_1",
                    "ordinaryUsageAllowed": True,
                    "rateLimitsByLimitId": {
                        "codex": {
                            "planType": "team",
                            "rateLimitReachedType": "primary",
                            "primary": {"usedPercent": 99, "windowDurationMins": 300, "resetsAt": 10000},
                            "secondary": {"usedPercent": 30, "windowDurationMins": 10080, "resetsAt": 400000},
                        }
                    },
                },
            )
            snap["models"] = _snap(0.5, 10000)["models"]
            return snap

        for variant in ("synthetic_sent", "real_parser_sent", "synthetic_uncertain"):
            with self.subTest(variant=variant):
                acc = self._codex_acc(f"cx_r5_m1_{variant}", poll_seconds=60, targets={"codex": "gpt-6-luna"})
                acc["min_poll_seconds"] = 60
                db = FakeDB(acc)
                at = 940
                old_doc = _real_blocked_old_shard() if variant == "real_parser_sent" else _snap(0.01, 10000, 0.7, 400000)
                if variant != "real_parser_sent":
                    old_doc["groups"]["codex"]["blocked"] = True
                    old_doc["groups"]["codex"]["spend_blocked"] = False
                cur = [old_doc]
                sends = []

                class _M1R5Client:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        return "uncertain" if variant == "synthetic_uncertain" else "sent"

                cl = _M1R5Client()

                def _run_at(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()
                    return db.account["due_at"]

                _run_at(940, old_doc)
                t = 1000
                # Stay on floating P(t) until 1270, then alternate old blocked shard and P(t) via real due_at until 2450!
                alt_idx = 0
                while t <= 2450:
                    if t < 1330:
                        doc = _snap(1.0, t + 18000, 0.7, 400000)
                    else:
                        doc = old_doc if (alt_idx % 2 == 0) else _snap(1.0, t + 18000, 0.7, 400000)
                        alt_idx += 1
                    nxt = _run_at(t, doc)
                    self.assertGreater(nxt, t)
                    t = nxt

                if variant == "synthetic_uncertain":
                    self.assertEqual(sends, [1000])
                else:
                    # Strictly <= 3 sends in ANY sliding 1800s window (was 32 sends in 1405s before fix!).
                    for s_ts in sends:
                        in_window = [x for x in sends if s_ts <= x < s_ts + 1800]
                        self.assertLessEqual(len(in_window), 3, f"variant={variant} sends={sends}")
                    c_chk = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: 2450)
                    self.assertEqual(
                        len(c_chk._rolling_floating_wakes("codex", 2450)),
                        len([x for x in sends if x >= 2450 - 1800]),
                    )
                    # Every dispatched automatic action MUST keep floating_windows & covered_windows!
                    for act in db.actions.values():
                        if act["attempts"] > 0:
                            self.assertTrue(act["context"].get("floating_windows"))
                            self.assertIn("primary", act["context"].get("covered_windows") or {})

        # Defense-in-depth: even if bare ["permission"] were injected into queue_wake on an unstarted_limit
        # floating pool without spend_cleared, it MUST NOT bypass authorization or rolling budget!
        acc_inj = self._codex_acc("cx_r5_m1_inj", poll_seconds=60, targets={"codex": "gpt-6-luna"})
        db_inj = FakeDB(acc_inj)
        at_i = 1000
        sends_i = []
        cur_i = [_snap(1.0, 19000, 0.7, 400000)]

        class _InjCl:
            def read(self): return copy.deepcopy(cur_i[0])
            def wake(self, *a, **kw): sends_i.append(at_i); return "uncertain"

        cl_i = _InjCl()
        c_i = engine.Cycle(db_inj, dict(db_inj.account), "g1", cl_i, clock=lambda: at_i)
        c_i.read("poll")
        c_i.wake_one()
        self.assertEqual(sends_i, [1000])
        at_i = 1100
        cur_i[0] = _snap(1.0, 19100, 0.7, 400000)
        c_i2 = engine.Cycle(db_inj, dict(db_inj.account), "g1", cl_i, clock=lambda: at_i)
        c_i2.read("poll")
        self.assertFalse(
            c_i2.queue_wake("codex", ["permission"], ["primary", "secondary"], 99, at_i,
                            windows=cur_i[0]["groups"]["codex"]["windows"], obs_at=at_i, spend_cleared=False)
        )
        c_i2.wake_one()
        self.assertEqual(sends_i, [1000])

        # all / short / weekly window_modes x sent / uncertain with real codex_snapshot()
        # alternating rateLimitReachedType="primary" on floating 5h + fixed 70% weekly driven by REAL schedule()!
        # In weekly mode, blocked/floating primary MUST NEVER fire residual permission wakes (0 sends, not 12!).
        acct_m1 = {"userId": "u1", "account": {"type": "chatgpt", "email": "u1@example.com", "planType": "team", "workspaceName": "Team"}}
        models_m1 = _snap(1.0, 19000)["models"]

        def _make_r5_m1_snap(ts, *, primary_floating=True, primary_blocked=False, sec_floating=False, sec_blocked=False):
            rl_type = "primary" if primary_blocked else ("secondary" if sec_blocked else None)
            lim = {
                "accountId": "ws_1",
                "ordinaryUsageAllowed": True,
                "rateLimitsByLimitId": {
                    "codex": {
                        "planType": "team",
                        "rateLimitReachedType": rl_type,
                        "primary": {"usedPercent": 0 if primary_floating else 30, "windowDurationMins": 300,
                                    "resetsAt": (ts + 18000) if primary_floating else 10000},
                        "secondary": {"usedPercent": 0 if sec_floating else 30, "windowDurationMins": 10080,
                                      "resetsAt": (ts + 604800) if sec_floating else 400000},
                    }
                },
            }
            s = codex_snapshot(acct_m1, lim)
            s["models"] = list(models_m1)
            return s

        for wmode in ("all", "short", "weekly"):
            for wake_out in ("sent", "uncertain"):
                with self.subTest(r5_p1_01_mode=wmode, wake_out=wake_out):
                    acc_w = self._codex_acc(f"cx_r6_m1_{wmode}_{wake_out}", poll_seconds=60, targets={"codex": "gpt-6-luna"})
                    acc_w["min_poll_seconds"] = 60
                    acc_w["window_modes"] = {"*": wmode}
                    db_w = FakeDB(acc_w)
                    at_w = 940
                    cur_w = [_make_r5_m1_snap(940, primary_blocked=True)]
                    sends_w = []

                    class _WCl:
                        def read(self): return copy.deepcopy(cur_w[0])
                        def wake(self, *a, **kw): sends_w.append(at_w); return wake_out

                    cl_w = _WCl()
                    t_w = 940
                    parity = 0
                    while t_w <= 2400:
                        at_w = t_w
                        cur_w[0] = _make_r5_m1_snap(t_w, primary_blocked=(parity % 2 == 0))
                        parity += 1
                        cw = engine.Cycle(db_w, dict(db_w.account), "g1", cl_w, clock=lambda: at_w)
                        cw.read("poll")
                        cw.wake_one()
                        cw.schedule()
                        nxt_w = db_w.account["due_at"]
                        self.assertGreater(nxt_w, t_w)
                        t_w = nxt_w

                    if wmode == "weekly":
                        self.assertEqual(sends_w, [], f"weekly mode leaked permission wakes: {sends_w}")
                    elif wake_out == "uncertain":
                        self.assertEqual(sends_w, [1000])
                    else:
                        self.assertLessEqual(len(sends_w), 3, f"mode={wmode} sends={sends_w}")
                        c_b = engine.Cycle(db_w, dict(db_w.account), "g1", cl_w, clock=lambda: 2400)
                        self.assertEqual(
                            len(c_b._rolling_floating_wakes("codex", 2400)),
                            len([x for x in sends_w if x >= 2400 - 1800]),
                        )

        # Symmetric check: short mode with floating secondary + alternating rateLimitReachedType="secondary" -> 0 sends!
        acc_sh = self._codex_acc("cx_r6_m1_short_sec", poll_seconds=60, targets={"codex": "gpt-6-luna"})
        acc_sh["min_poll_seconds"] = 60
        acc_sh["window_modes"] = {"*": "short"}
        db_sh = FakeDB(acc_sh)
        at_sh = 940
        cur_sh = [_make_r5_m1_snap(940, primary_floating=False, sec_floating=True, sec_blocked=True)]
        sends_sh = []

        class _ShCl:
            def read(self): return copy.deepcopy(cur_sh[0])
            def wake(self, *a, **kw): sends_sh.append(at_sh); return "sent"

        cl_sh = _ShCl()
        t_sh = 940
        for idx_sh in range(16):
            at_sh = t_sh
            cur_sh[0] = _make_r5_m1_snap(t_sh, primary_floating=False, sec_floating=True, sec_blocked=(idx_sh % 2 == 0))
            cs = engine.Cycle(db_sh, dict(db_sh.account), "g1", cl_sh, clock=lambda: at_sh)
            cs.read("poll")
            cs.wake_one()
            cs.schedule()
            t_sh = db_sh.account["due_at"]
        self.assertEqual(sends_sh, [])

        # Mixed dual floating + weekly mode + alternating rateLimitReachedType="primary":
        # secondary is authorized by weekly mode and stays strictly capped at <=3 / 1800s (1 on uncertain).
        for wake_out in ("sent", "uncertain"):
            with self.subTest(r5_p1_01_weekly_dual=wake_out):
                acc_wd = self._codex_acc(f"cx_r6_m1_wd_{wake_out}", poll_seconds=60, targets={"codex": "gpt-6-luna"})
                acc_wd["min_poll_seconds"] = 60
                acc_wd["window_modes"] = {"*": "weekly"}
                db_wd = FakeDB(acc_wd)
                at_wd = 940
                cur_wd = [_make_r5_m1_snap(940, primary_blocked=True, sec_floating=True)]
                sends_wd = []

                class _WdCl:
                    def read(self): return copy.deepcopy(cur_wd[0])
                    def wake(self, *a, **kw): sends_wd.append(at_wd); return wake_out

                cl_wd = _WdCl()
                t_wd = 940
                p_wd = 0
                while t_wd <= 2400:
                    at_wd = t_wd
                    cur_wd[0] = _make_r5_m1_snap(t_wd, primary_blocked=(p_wd % 2 == 0), sec_floating=True)
                    p_wd += 1
                    cwd = engine.Cycle(db_wd, dict(db_wd.account), "g1", cl_wd, clock=lambda: at_wd)
                    cwd.read("poll")
                    cwd.wake_one()
                    cwd.schedule()
                    t_wd = db_wd.account["due_at"]
                if wake_out == "uncertain":
                    self.assertEqual(sends_wd, [1000])
                else:
                    self.assertLessEqual(len(sends_wd), 3)
                    for act in db_wd.actions.values():
                        if act["attempts"] > 0:
                            self.assertIn("secondary", act["context"].get("floating_windows") or {})

    def test_round5_matrix02_natural_expiry_delayed_fixed_successor_uncertain_and_crash(self):
        # Natural expiry at 1000 -> first read delayed by 0/1/14/15/16/17/30/100s
        # seeing fixed successor 100%@19000 -> BOTH uncertain (real schedule() clock) AND dispatching-crash
        # + stop_account_tasks + restore (+2s) MUST NOT resend for the same claimed logical boundary!
        from quota_refresh import db as db_mod

        for delay in (0, 1, 14, 15, 16, 17, 30, 100):
            for mode in ("uncertain", "crash_closed"):
                with self.subTest(delay=delay, mode=mode):
                    acc = self._codex_acc(f"cx_r5_m2_{delay}_{mode}", poll_seconds=600)
                    db = FakeDB(acc)
                    at = 900
                    cur = [_snap(0.5, 1000, 0.7, 400000)]
                    sends = []

                    class _M2Cl:
                        def read(self): return copy.deepcopy(cur[0])
                        def wake(self, *a, **kw):
                            sends.append(at)
                            if mode == "crash_closed" and len(sends) == 1:
                                raise RuntimeError("crash mid-dispatch")
                            return "uncertain" if len(sends) == 1 else "sent"

                    cl = _M2Cl()
                    # Baseline at 900.
                    c0 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c0.read("poll")
                    c0.wake_one()
                    c0.schedule()
                    # Natural expiry -> first read at 1000 + delay seeing fixed successor 100%@19000.
                    t_first = 1000 + delay
                    at = t_first
                    cur[0] = _snap(1.0, 19000, 0.7, 400000)
                    c1 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c1.read("poll")
                    if mode == "crash_closed":
                        with self.assertRaises(RuntimeError):
                            c1.wake_one()
                        db_mod.stop_account_tasks(db, acc["name"])
                        db.account["enabled"] = True
                        # 2s later, floating arrives -> MUST NOT resend!
                        for ts in (t_first + 2, t_first + 60, t_first + 300):
                            at = ts
                            cur[0] = _snap(1.0, ts + 18000, 0.7, 400000)
                            cx = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                            cx.read("poll")
                            cx.wake_one()
                            cx.schedule()
                    else:
                        c1.wake_one()
                        c1.schedule()
                        t = db.account["due_at"]
                        for _ in range(8):
                            at = t
                            cur[0] = _snap(1.0, t + 18000, 0.7, 400000)
                            cx = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                            cx.read("poll")
                            cx.wake_one()
                            cx.schedule()
                            t = db.account["due_at"]
                    self.assertEqual(sends, [t_first], f"delay={delay} mode={mode} sends={sends}")

    def test_round5_matrix03_missing_model_group_preserves_floating_episode_codex_and_agy(self):
        # Codex & Antigravity x default targets=None & explicit targets x
        # temporary missing model group snapshot MUST preserve floating episode (uncertain + 3rd limit)!
        for provider in ("codex", "antigravity"):
            for targets_cfg in (None, "explicit"):
                for guard_mode in ("uncertain", "limit"):
                    with self.subTest(provider=provider, targets=targets_cfg, guard=guard_mode):
                        if provider == "codex":
                            gname = "codex"
                            other_grp = "codex_spark"
                            acc = self._codex_acc(f"cx_r5_m3_{targets_cfg}_{guard_mode}", poll_seconds=600)
                            acc["targets"] = None if targets_cfg is None else {"codex": "gpt-6-luna"}
                            def _make_full(ts):
                                s = _snap(1.0, ts + 18000, 0.7, 500000)
                                s["groups"][other_grp] = {"blocked": False, "spend_blocked": False, "windows": {
                                    "primary": {"label": "300 min", "minutes": 300, "remaining": 0.5, "unit": "fraction", "reset": ts + 9000, "disabled": False},
                                }}
                                return s
                            def _make_missing(ts):
                                s = _make_full(ts)
                                s["groups"].pop(gname)
                                return s
                        else:
                            gname = "Gemini Models"
                            other_grp = "Claude Models"
                            t_val = None if targets_cfg is None else {"Gemini Models": "gemini-4-hydrogen-low"}
                            acc = _agy_account()
                            acc.update(name=f"agy_r5_m3_{targets_cfg}_{guard_mode}", targets=t_val, poll_seconds=600, min_poll_seconds=60, accel_ratio=0.25)
                            def _make_full(ts):
                                s = _agy_snap(1.0, ts + 18000, 0.7, 500000)
                                s["groups"][other_grp] = {"blocked": False, "blocked_until": None, "model": None, "members": ["Claude"], "windows": {
                                    "claude-5h/5h": {"label": "5h", "minutes": None, "remaining": 0.5, "unit": "fraction", "reset": ts + 9000, "disabled": False},
                                }}
                                return s
                            def _make_missing(ts):
                                s = _make_full(ts)
                                s["groups"].pop(gname)
                                return s

                        db = FakeDB(acc)
                        at = 1000
                        cur = [_make_full(1000)]
                        sends = []

                        class _M3Cl:
                            def read(self): return copy.deepcopy(cur[0])
                            def wake(self, *a, **kw):
                                sends.append(at)
                                return "uncertain" if guard_mode == "uncertain" else "sent"

                        cl = _M3Cl()

                        def _step(ts, doc):
                            nonlocal at
                            at = ts
                            cur[0] = doc
                            c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                            c.read("poll")
                            c.wake_one()
                            c.schedule()

                        if guard_mode == "uncertain":
                            _step(1000, _make_full(1000))
                            for ts in (1091, 1600, 2200):
                                _step(ts, _make_full(ts))
                            self.assertEqual(sends, [1000])
                            # 2750: group temporarily absent from valid snapshot!
                            _step(2750, _make_missing(2750))
                            # 2801 (>1800s after 1000): group returns still floating -> MUST NOT resend!
                            _step(2801, _make_full(2801))
                            self.assertEqual(sends, [1000])
                        else:
                            # Exhaust all 3 attempts -> unstarted_limit, then insert a missing-group snapshot -> 0 4th send!
                            t = 1000
                            while t <= 2200:
                                _step(t, _make_full(t))
                                t = db.account["due_at"]
                            self.assertEqual(len(sends), 3)
                            _step(t + 10, _make_missing(t + 10))
                            _step(t + 60, _make_full(t + 60))
                            _step(t + 1900, _make_full(t + 1900))
                            self.assertEqual(len(sends), 3)

        # Control: explicit user target disable DOES clear episode!
        acc_dis = self._codex_acc("cx_r5_m3_dis", targets={"codex": "gpt-6-luna"})
        db_dis = FakeDB(acc_dis)
        at_d = 1000
        cl_d = mock.Mock()
        cl_d.read.side_effect = lambda: _snap(1.0, at_d + 18000, 0.7, 500000)
        cl_d.wake.return_value = "uncertain"
        c0 = engine.Cycle(db_dis, dict(db_dis.account), "g1", cl_d, clock=lambda: at_d)
        c0.read("poll")
        c0.wake_one()
        db_dis.account["targets"] = {}
        at_d = 1100
        c1 = engine.Cycle(db_dis, dict(db_dis.account), "g1", cl_d, clock=lambda: at_d)
        c1.read("poll")
        self.assertNotIn("codex", db_dis.snapshots[db_dis.account["last_snapshot"]]["data"].get("floating_episodes") or {})

    def test_round5_matrix04_already_settled_anchor_immutable_during_sibling_observation(self):
        # Dual-window partial lock where primary locks at 1002 (99%@19002),
        # secondary stays observing; at 1017 primary hits stale replica 65%@10000 while secondary drifts;
        # at 1032 primary returns to 99%@19002 -> anchor MUST stay 19002, 0 false global reset!
        from quota_refresh import alerts

        a_row = self._codex_acc("cx_r5_m4_a")
        b_row = self._codex_acc("cx_r5_m4_b")
        c_row = self._codex_acc("cx_r5_m4_c")
        a_row.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
        b_row.update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
        c_row.update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
        db = FakeDB(c_row)
        db.accounts.update({a_row["name"]: a_row, b_row["name"]: b_row, c_row["name"]: c_row})
        db.probe_policies["codex"] = {
            "provider": "codex", "enabled": True, "probe_seconds": 600,
            "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
        }
        # Seed A and B baseline snapshots.
        for nm, uid in (("cx_r5_m4_a", "u0"), ("cx_r5_m4_b", "u1")):
            db._seq += 1
            db.snapshots[db._seq] = {
                "id": db._seq, "account": nm, "generation": "g1", "at": 900, "reason": "poll",
                "data": dict(_snap(0.4, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"}),
            }
            db.accounts[nm]["last_snapshot"] = db._seq

        at = 1000
        cur_c = [dict(_snap(1.0, 19000, 1.0, 605800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})]

        class _CCl:
            def read(self): return copy.deepcopy(cur_c[0])
            def wake(self, *a, **kw):
                nonlocal at
                at = 1002
                cur_c[0] = dict(_snap(0.99, 19002, 1.0, 1002 + 604800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                return "sent"

        cl_c = _CCl()
        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
            # 1000: C reads F(1000) & wakes; after_wake at 1002 locks primary at 19002 while secondary stays floating!
            c0 = engine.Cycle(db, dict(db.accounts["cx_r5_m4_c"]), "g1", cl_c, clock=lambda: at)
            c0.read("poll")
            c0.wake_one()
            s1002 = db.snapshots[db.accounts["cx_r5_m4_c"]["last_snapshot"]]["data"]
            self.assertEqual((((s1002.get("window_obs") or {}).get("codex") or {}).get("anchored") or {}).get("primary", {}).get("reset"), 19002)

            # 1005 & 1010: A and B trigger confirming on WA (external C is prio=0 on panel -> stays confirming).
            for nm, uid, ts in (("cx_r5_m4_a", "u0", 1005), ("cx_r5_m4_b", "u1", 1010)):
                doc_ab = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"})
                cl_ab = mock.Mock()
                cl_ab.read.side_effect = lambda d=doc_ab: copy.deepcopy(d)
                engine.Cycle(db, dict(db.accounts[nm]), "g1", cl_ab, clock=lambda t=ts: t).read("poll")
            self.assertEqual(db.probe_policies["codex"]["state"].get("stage"), "confirming")
            self.assertEqual(notify_m.call_count, 0)

            # 1017: C's primary hits stale replica 65%@10000 while secondary continues drifting!
            at = 1017
            cur_c[0] = dict(_snap(0.65, 10000, 1.0, 1017 + 604800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
            engine.Cycle(db, dict(db.accounts["cx_r5_m4_c"]), "g1", cl_c, clock=lambda: at).read("poll")
            s1017 = db.snapshots[db.accounts["cx_r5_m4_c"]["last_snapshot"]]["data"]
            # Anchor MUST stay 19002 (NEVER overwritten with stale 10000)!
            self.assertEqual((((s1017.get("window_obs") or {}).get("codex") or {}).get("anchored") or {}).get("primary", {}).get("reset"), 19002)

            # 1032: C's primary recovers back to 99%@19002 -> anchor restore suppressed, 0 global reset, 0 alerts!
            at = 1032
            cur_c[0] = dict(_snap(0.99, 19002, 1.0, 1032 + 604800, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
            engine.Cycle(db, dict(db.accounts["cx_r5_m4_c"]), "g1", cl_c, clock=lambda: at).read("poll")
            self.assertNotEqual(db.probe_policies["codex"]["state"].get("outcome"), "confirmed_global_reset")
            self.assertFalse(any(ev[3] == "confirmed_global_reset" for ev in db.reset_events))
            self.assertEqual(notify_m.call_count, 0)

    def test_round5_matrix05_pending_advance_single_source_card_plan_and_covered_origin(self):
        # Engine -> Probe single transition source of truth!
        # pending_advance originating from (a) card consumption + covered_pending wake, (b) card consumption
        # without wake, (c) plan change (team->pro), and (d) unverified card inventory MUST NEVER escalate global!
        from quota_refresh import alerts

        for origin_case in ("card_with_covered_wake", "card_no_wake", "plan_change", "card_unverified"):
            with self.subTest(origin_case=origin_case):
                a_row = self._codex_acc(f"cx_r5_m5_{origin_case}_a")
                b_row = self._codex_acc(f"cx_r5_m5_{origin_case}_b")
                c_row = self._codex_acc(f"cx_r5_m5_{origin_case}_c")
                a_row.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                b_row.update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                c_row.update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=1090, probe_reset_at=500000, last_seen=900)
                db = FakeDB(c_row)
                db.accounts.update({a_row["name"]: a_row, b_row["name"]: b_row, c_row["name"]: c_row})
                db.probe_policies["codex"] = {
                    "provider": "codex", "enabled": True, "probe_seconds": 600,
                    "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
                }
                for nm, uid in ((a_row["name"], "u0"), (b_row["name"], "u1")):
                    db._seq += 1
                    db.snapshots[db._seq] = {
                        "id": db._seq, "account": nm, "generation": "g1", "at": 900, "reason": "poll",
                        "data": dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"}),
                    }
                    db.accounts[nm]["last_snapshot"] = db._seq

                card_avail = {"id": "card_1", "granted": 500, "expires": 50000, "status": "available", "type": "codexRateLimits"}
                c_init = dict(
                    _snap(1.0, 1090, 1.0, 500000, cards=[card_avail] if "card" in origin_case else (), workspace="wb"),
                    plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                )
                if origin_case == "card_unverified":
                    c_init["card_details"] = False
                    c_init["card_count"] = 2
                c_jump = dict(
                    _snap(1.0, 19010, 1.0, 500000, cards=(), workspace="wb"),
                    plan="pro" if origin_case == "plan_change" else "team",
                    workspace_source="account_id", identity={"user": "u2", "workspace": "wb"},
                )
                if origin_case == "card_unverified":
                    c_jump["card_details"] = False
                    c_jump["card_count"] = 1
                c_follow = copy.deepcopy(c_jump)

                at = 900
                cur_c = [c_init]
                cl_c = mock.Mock()
                cl_c.read.side_effect = lambda: copy.deepcopy(cur_c[0])
                cl_c.wake.return_value = "sent"

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at).read("poll")
                    at = 1010
                    cur_c[0] = c_jump
                    cyc1 = engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at)
                    cyc1.read("poll")
                    if origin_case == "card_with_covered_wake":
                        cyc1.wake_one()
                    # A & B confirm workspace_reset_confirmed on WA at 1011 & 1012.
                    for nm, uid, ts in ((a_row["name"], "u0", 1011), (b_row["name"], "u1", 1012)):
                        doc_ab = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"})
                        cl_ab = mock.Mock()
                        cl_ab.read.side_effect = lambda d=doc_ab: copy.deepcopy(d)
                        engine.Cycle(db, dict(db.accounts[nm]), "g1", cl_ab, clock=lambda t=ts: t).read("poll")
                    self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")

                    # 1026: follow-up identical snapshot -> MUST NOT escalate to confirmed_global_reset!
                    at = 1026
                    cur_c[0] = c_follow
                    engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at).read("poll")
                    self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")
                    self.assertEqual(notify_m.call_count, 0)

    def test_round5_matrix06_pending_advance_real_schedule_reaches_pre_expiry_confirm(self):
        # Near-expiry 61/80/120s (start_rem 1.0 & 0.98) driven purely by REAL
        # Cycle.schedule() `due_at` across normal poll, manual_check (check_only=True), confirming,
        # and catching_up -> MUST land strictly before old_reset and confirm global reset with 1 alert!
        from quota_refresh import alerts

        for start_rem in (1.0, 0.98):
            for rem_sec in (61, 80, 120):
                for mode in ("catching_up_stationary", "catching_up_drifting", "manual_check_stationary", "confirming_stationary"):
                    with self.subTest(start_rem=start_rem, rem_sec=rem_sec, mode=mode):
                        old_rst = 1010 + rem_sec
                        a_row = self._codex_acc(f"cx_r5_m6_{start_rem}_{rem_sec}_{mode}_a", poll_seconds=600)
                        b_row = self._codex_acc(f"cx_r5_m6_{start_rem}_{rem_sec}_{mode}_b", poll_seconds=600)
                        c_row = self._codex_acc(f"cx_r5_m6_{start_rem}_{rem_sec}_{mode}_c", poll_seconds=600)
                        a_row.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                        b_row.update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                        c_row.update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=old_rst, probe_reset_at=500000, last_seen=900)
                        db = FakeDB(c_row)
                        db.accounts.update({a_row["name"]: a_row, b_row["name"]: b_row, c_row["name"]: c_row})
                        db.probe_policies["codex"] = {
                            "provider": "codex", "enabled": True, "probe_seconds": 600,
                            "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
                        }
                        for nm, uid in ((a_row["name"], "u0"), (b_row["name"], "u1")):
                            db._seq += 1
                            db.snapshots[db._seq] = {
                                "id": db._seq, "account": nm, "generation": "g1", "at": 900, "reason": "poll",
                                "data": dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"}),
                            }
                            db.accounts[nm]["last_snapshot"] = db._seq

                        at = 900
                        cur_c = [dict(_snap(start_rem, old_rst, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})]
                        cl_c = mock.Mock()
                        cl_c.read.side_effect = lambda: copy.deepcopy(cur_c[0])
                        cl_c.wake.return_value = "sent"

                        with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                            engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at).read("poll")
                            # Trigger wave on WA (A alone -> confirming; A+B -> catching_up workspace_reset_confirmed).
                            peers = [(a_row["name"], "u0", 1000)]
                            if mode != "confirming_stationary":
                                peers.append((b_row["name"], "u1", 1005))
                            for nm, uid, ts in peers:
                                doc_ab = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"})
                                cl_ab = mock.Mock()
                                cl_ab.read.side_effect = lambda d=doc_ab: copy.deepcopy(d)
                                engine.Cycle(db, dict(db.accounts[nm]), "g1", cl_ab, clock=lambda t=ts: t).read("poll")

                            # 1010: C jumps to 19010 -> stages pending_advance, then schedule() picks next due_at!
                            at = 1010
                            cur_c[0] = dict(_snap(1.0, 19010, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                            is_mc = mode == "manual_check_stationary"
                            db.accounts[c_row["name"]]["due_at"] = 1010
                            cyc1 = engine.Cycle(db, dict(db.accounts[c_row["name"]], claim_due=1010), "g1", cl_c, clock=lambda: at)
                            cyc1.read("manual_check" if is_mc else "poll")
                            if not is_mc:
                                cyc1.wake_one()
                            cyc1.schedule(check_only=is_mc)
                            scheduled_due = db.accounts[c_row["name"]]["due_at"]
                            self.assertGreaterEqual(scheduled_due, 1025)
                            self.assertLess(scheduled_due, old_rst)
                            self.assertEqual(notify_m.call_count, 0)

                            # Advance simulated clock purely to real scheduled_due!
                            at = scheduled_due
                            next_rst = (scheduled_due + 18000) if mode == "catching_up_drifting" else 19010
                            cur_c[0] = dict(_snap(1.0, next_rst, 1.0, 500000, workspace="wb"), plan="team", workspace_source="account_id", identity={"user": "u2", "workspace": "wb"})
                            cyc2 = engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at)
                            cyc2.read("poll")
                            cyc2.wake_one()
                            cyc2.schedule()
                            self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "confirmed_global_reset")
                            self.assertEqual(notify_m.call_count, 1)

    def test_round5_matrix07_missing_window_and_missing_group_anchor_restore_no_sibling_global(self):
        # Using real codex_snapshot() parser, anomalous replica with:
        # (a) reset=None, (b) entire `primary` window key missing, (c) entire `codex` group missing (with
        # sibling pool intact), then restored to unexpired trusted anchor -> 0 wakes on C, 0 global reset!
        from quota_refresh import alerts
        from quota_refresh.quota import codex_snapshot

        acct_meta = {"userId": "u2", "account": {"type": "chatgpt", "email": "u2@example.com", "planType": "team", "workspaceName": "TeamB"}}
        models_list = _snap(1.0, 14000)["models"]

        def _parse_c(limits):
            s = codex_snapshot(acct_meta, limits)
            s["models"] = list(models_list)
            return s

        c_trusted = _parse_c({
            "accountId": "wb", "ordinaryUsageAllowed": True,
            "rateLimitsByLimitId": {
                "codex": {
                    "planType": "team", "rateLimitReachedType": None,
                    "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 14000},
                    "secondary": {"usedPercent": 0, "windowDurationMins": 10080, "resetsAt": 500000},
                },
                "codex_spark": {
                    "planType": "team", "rateLimitReachedType": None,
                    "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                },
            },
        })

        for anom_mode in ("reset_none", "missing_primary_key", "missing_entire_group"):
            with self.subTest(anom_mode=anom_mode):
                if anom_mode == "reset_none":
                    c_anom = _parse_c({
                        "accountId": "wb", "ordinaryUsageAllowed": False,
                        "rateLimitsByLimitId": {
                            "codex": {
                                "planType": "team", "rateLimitReachedType": "primary",
                                "primary": {"usedPercent": 100, "windowDurationMins": 300, "resetsAt": None},
                                "secondary": {"usedPercent": 0, "windowDurationMins": 10080, "resetsAt": 500000},
                            },
                            "codex_spark": {
                                "planType": "team", "rateLimitReachedType": None,
                                "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                            },
                        },
                    })
                elif anom_mode == "missing_primary_key":
                    c_anom = _parse_c({
                        "accountId": "wb", "ordinaryUsageAllowed": False,
                        "rateLimitsByLimitId": {
                            "codex": {
                                "planType": "team", "rateLimitReachedType": "primary",
                                "secondary": {"usedPercent": 0, "windowDurationMins": 10080, "resetsAt": 500000},
                            },
                            "codex_spark": {
                                "planType": "team", "rateLimitReachedType": None,
                                "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                            },
                        },
                    })
                else:
                    c_anom = _parse_c({
                        "accountId": "wb", "ordinaryUsageAllowed": False,
                        "rateLimitsByLimitId": {
                            "codex_spark": {
                                "planType": "team", "rateLimitReachedType": None,
                                "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                            },
                        },
                    })

                a_row = self._codex_acc(f"cx_r5_m7_{anom_mode}_a")
                b_row = self._codex_acc(f"cx_r5_m7_{anom_mode}_b")
                c_row = self._codex_acc(f"cx_r5_m7_{anom_mode}_c")
                c_row["targets"] = None
                a_row.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=800)
                b_row.update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=800)
                c_row.update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=1, min_reset_at=14000, probe_reset_at=500000, last_seen=800)
                db = FakeDB(c_row)
                db.accounts.update({a_row["name"]: a_row, b_row["name"]: b_row, c_row["name"]: c_row})
                db.probe_policies["codex"] = {
                    "provider": "codex", "enabled": True, "probe_seconds": 600,
                    "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
                }
                for nm, uid in ((a_row["name"], "u0"), (b_row["name"], "u1")):
                    db._seq += 1
                    db.snapshots[db._seq] = {
                        "id": db._seq, "account": nm, "generation": "g1", "at": 800, "reason": "poll",
                        "data": dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"}),
                    }
                    db.accounts[nm]["last_snapshot"] = db._seq

                at = 800
                cur_c = [c_trusted]
                sends_c = []

                class _M7Cl:
                    def read(self): return copy.deepcopy(cur_c[0])
                    def wake(self, *a, **kw): sends_c.append(at); return "sent"

                cl_c = _M7Cl()
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    for ts, doc in ((800, c_trusted), (900, c_anom)):
                        at = ts
                        cur_c[0] = doc
                        cc = engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at)
                        cc.read("poll")
                        cc.wake_one()
                    # A & B confirm workspace_reset_confirmed on WA at 1000 & 1005.
                    for nm, uid, ts in ((a_row["name"], "u0", 1000), (b_row["name"], "u1", 1005)):
                        doc_ab = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"})
                        cl_ab = mock.Mock()
                        cl_ab.read.side_effect = lambda d=doc_ab: copy.deepcopy(d)
                        engine.Cycle(db, dict(db.accounts[nm]), "g1", cl_ab, clock=lambda t=ts: t).read("poll")
                    self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")

                    # 1010: C recovers back to trusted anchor -> 0 wakes on C, 0 global confirmation, 0 alerts!
                    at = 1010
                    cur_c[0] = c_trusted
                    cc2 = engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at)
                    cc2.read("poll")
                    cc2.wake_one()
                    self.assertEqual(sends_c, [])
                    self.assertEqual(db.probe_policies["codex"]["state"]["outcome"], "workspace_reset_confirmed")
                    self.assertEqual(notify_m.call_count, 0)

    def test_round5_matrix08_bidirectional_6s_jitter_507_matrix_and_real_drift_retry(self):
        # Exhaustive (-6..+6) x (-6..+6) = 169 independent offset pairs x
        # poll_seconds in (10, 15, 600) = ALL 507 combinations driven by REAL schedule() `due_at`!
        # Assert ZERO false resends (0/507), AND genuine continuous drift still retries & wakes!
        for poll_s in (10, 15, 600):
            for e0 in range(-6, 7):
                for e1 in range(-6, 7):
                    acc = self._codex_acc(f"cx_r5_m8_{poll_s}_{e0}_{e1}", poll_seconds=poll_s)
                    acc["min_poll_seconds"] = min(10, poll_s)
                    db = FakeDB(acc)
                    at = 900
                    cur = [_snap(1.0, 10000, 1.0, 400000)]
                    sends = []
                    first_ts = 1031

                    class _M8Cl:
                        def read(self): return copy.deepcopy(cur[0])
                        def wake(self, *a, **kw):
                            nonlocal at
                            sends.append(at)
                            at = first_ts
                            cur[0] = _snap(1.0, first_ts + e0 + 18000, 1.0, first_ts + e0 + 604800)
                            return "sent"

                    cl = _M8Cl()
                    for ts, doc in ((900, _snap(1.0, 10000, 1.0, 400000)), (1000, _snap(1.0, 19000, 1.0, 605800))):
                        at = ts
                        cur[0] = doc
                        c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                        c.read("poll")
                        c.wake_one()
                        c.schedule()
                    self.assertEqual(sends, [1000], f"poll={poll_s} e0={e0} e1={e1}")
                    # Follow REAL schedule() due_at clock until settled!
                    for _ in range(6):
                        at = db.account["due_at"]
                        cur[0] = _snap(1.0, first_ts + e1 + 18000, 1.0, first_ts + e1 + 604800)
                        c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                        c.read("poll")
                        c.wake_one()
                        c.schedule()
                        act, = db.actions.values()
                        if act["state"] == "done":
                            break
                    act, = db.actions.values()
                    self.assertEqual(sends, [1000], f"False resend for poll={poll_s} e0={e0} e1={e1}: sends={sends}")
                    self.assertEqual((act["state"], act["outcome"]), ("done", "sent"), f"poll={poll_s} e0={e0} e1={e1}")

        # Control: Genuine continuous floating drift (real timer NOT locked) STILL triggers unstarted_retry & resends!
        for poll_s in (10, 15, 600):
            with self.subTest(real_drift_poll=poll_s):
                acc = self._codex_acc(f"cx_r5_m8_drift_{poll_s}", poll_seconds=poll_s)
                acc["min_poll_seconds"] = min(10, poll_s)
                db = FakeDB(acc)
                at = 900
                cur = [_snap(1.0, 10000, 1.0, 400000)]
                sends = []

                class _DriftCl:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        nonlocal at
                        sends.append(at)
                        at += 2
                        cur[0] = _snap(1.0, at + 18000, 1.0, at + 604800)
                        return "sent"

                cl = _DriftCl()
                for ts, doc in ((900, _snap(1.0, 10000, 1.0, 400000)), (1000, _snap(1.0, 19000, 1.0, 605800))):
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()
                self.assertEqual(sends, [1000])
                for _ in range(6):
                    at = db.account["due_at"]
                    cur[0] = _snap(1.0, at + 18000, 1.0, at + 604800)
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()
                    if len(sends) >= 2:
                        break
                self.assertEqual(len(sends), 2)
                first_act = min(db.actions.values(), key=lambda a: a["id"])
                self.assertEqual((first_act["state"], first_act["outcome"]), ("done", "unstarted_retry"))

    def test_round5_matrix09_pg_contract_isolation_and_sql_case_hardening(self):
        # Offline mirror verifying that
        # release_unattempted_window_resets emits evaluation-order-safe CASE SQL (20 args),
        # _narrow_unattempted_wake atomically strips dropped claims from context, and isolated
        # accounts avoid one_pending_wake collisions.
        from quota_refresh import db as db_mod

        captured_sql = []
        acc1 = self._codex_acc("pg_r4_2_off")
        acc2 = self._codex_acc("pg_r4_4_off")
        db = FakeDB(acc1)
        db.accounts[acc2["name"]] = acc2
        orig_exec = db.execute

        def _spy_exec(sql, args=()):
            s_norm = " ".join(sql.split())
            if "jsonb_array_elements_text" in s_norm:
                captured_sql.append((s_norm, len(args)))
            return orig_exec(sql, args)

        db.execute = _spy_exec
        at = 20000
        b1, b2, b_sec = at - 18000, at, at - 100
        for wk, bv in (("primary", b1), ("primary", b2), ("secondary", b_sec)):
            db_mod.claim_window_reset(db, "pg_r4_2_off", "g2", "codex", wk, bv)
        db.actions[1] = {
            "id": 1, "account": "pg_r4_2_off", "generation": "g2", "kind": "wake", "target": "codex",
            "event_key": "r4-multi", "request_id": "r1", "state": "pending", "due_at": at, "expires": None,
            "created_at": at, "attempts": 0, "attempted_at": None, "outcome": None,
            "context": {"signals": ["primary", "secondary"], "claimed_resets": {"primary": [b2, b1], "secondary": [b_sec]}},
            "evidence": {},
        }
        engine._narrow_unattempted_wake(
            db, dict(db.actions[1]), dict(db.actions[1]["context"], signals=["secondary"]), {"primary"},
        )
        self.assertFalse(db_mod.window_reset_claimed(db, "pg_r4_2_off", "g2", "codex", "primary", b1))
        self.assertFalse(db_mod.window_reset_claimed(db, "pg_r4_2_off", "g2", "codex", "primary", b2))
        self.assertTrue(db_mod.window_reset_claimed(db, "pg_r4_2_off", "g2", "codex", "secondary", b_sec))
        self.assertEqual(db.actions[1]["context"]["claimed_resets"], {"secondary": [b_sec]})
        # Verify SQL CASE hardening shape & arg count.
        self.assertTrue(captured_sql)
        sql_txt, arg_n = captured_sql[0]
        self.assertIn("CASE jsonb_typeof(", sql_txt)
        self.assertIn("WHEN 'array' THEN", sql_txt)
        self.assertIn("WHEN 'number' THEN jsonb_build_array(", sql_txt)
        self.assertIn("ELSE '[]'::jsonb END", sql_txt)
        self.assertEqual(arg_n, 20)

    def test_round5_matrix10_uncertain_blocked_same_cycle_but_unblocks_on_consumed_successor_and_new_early_reset(self):
        # Natural expiry uncertain stays blocked in the original cycle,
        # but once a trustworthy successor locks + shows real consumption (60%) and THEN suffers a new
        # independent early floating reset (4000), the new cycle breaks through and wakes cleanly!
        for win_slot, dur_s in (("secondary", 604800), ("primary", 18000)):
            with self.subTest(win_slot=win_slot):
                acc = self._codex_acc(f"cx_r5_m10_{win_slot}", poll_seconds=600)
                db = FakeDB(acc)
                at = 900
                sends = []

                def _make_win(rem, rst):
                    if win_slot == "secondary":
                        return _snap(0.7, 900000, rem, rst)
                    return _snap(rem, rst, 0.7, 900000)

                cur = [_make_win(0.5, 1000)]

                class _M10Cl:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        return "uncertain"

                cl = _M10Cl()

                def _poll(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                _poll(900, _make_win(0.5, 1000))
                _poll(1000, _make_win(1.0, 1000))  # Natural expiry -> uncertain send #1!
                self.assertEqual(sends, [1000])
                # 1002: trustworthy successor lock (98%@1002+dur) -> settles observe -> done/uncertain!
                succ_rst = 1002 + dur_s
                _poll(1002, _make_win(0.98, succ_rst))
                # Same-cycle stale/unconsumed bounce near old boundary still stays blocked!
                _poll(1050, _make_win(1.0, 1000))
                self.assertEqual(sends, [1000])
                # 1600..3400: continuous real consumption (60%) on locked successor!
                for ts in (1600, 2200, 2800, 3400):
                    _poll(ts, _make_win(0.60, succ_rst))
                self.assertEqual(sends, [1000])
                # 4000: brand-new independent early floating reset -> breaks through and wakes #2!
                _poll(4000, _make_win(1.0, 4000 + dur_s))
                self.assertEqual(sends, [1000, 4000])
                # 4600: subsequent poll in the NEW cycle stays protected by the NEW 4000 uncertain wake!
                _poll(4600, _make_win(1.0, 4600 + dur_s))
                self.assertEqual(sends, [1000, 4000])

    def test_round5_matrix15_pending_probe_expiry_gap_generation_and_plan_change_filter(self):
        # Stashed pending_probe after 3rd-attempt lock MUST be discarded on:
        # (a) long sampling blackout / expired original deadline (8-day gap -> new wave B at 700500),
        # (b) plan change on the promotion snapshot (pro -> team at 2801),
        # (c) generation mismatch; while valid promotion without plan change still confirms!
        from quota_refresh import alerts

        for case in ("stale_8d_blackout", "plan_change_on_promote", "generation_mismatch", "valid_control"):
            with self.subTest(case=case):
                acc_a = self._codex_acc(f"cx_r5_m15_{case}_a")
                acc_b = self._codex_acc(f"cx_r5_m15_{case}_b")
                acc_a.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="PRO")
                acc_b.update(identity={"user": "u1", "workspace": "wb"}, plan_tag="PRO")
                db = FakeDB(acc_a)
                db.accounts[acc_b["name"]] = acc_b
                db.probe_policies["codex"] = {
                    "provider": "codex", "enabled": True, "probe_seconds": 600,
                    "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
                }
                at = 1900
                # Seed A right after attempt-3 lock at 1900 (`expected_reset=19900`, `reappear_since=2499`, `pending_probe`).
                s_base_a = dict(
                    _snap(0.7, 19900, 0.7, 606700, workspace="wa"),
                    plan="pro", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"},
                )
                s_base_a["floating_episodes"] = {
                    "codex": {
                        "primary": {"start": 1000, "settled_attempt": 3, "settled_at": 1900, "clear_since": 1900, "reported": True},
                        "secondary": {"start": 1000, "settled_attempt": 3, "settled_at": 1900, "clear_since": 1900, "reported": True},
                    }
                }
                db._seq += 1
                db.snapshots[db._seq] = {"id": db._seq, "account": acc_a["name"], "generation": "g1", "at": 1900, "reason": "poll", "data": copy.deepcopy(s_base_a)}
                db.accounts[acc_a["name"]].update(last_snapshot=db._seq, last_seen=1900, probe_priority=0, min_reset_at=19900, probe_reset_at=606700)

                s_base_b = dict(
                    _snap(0.4, 715000 if case == "stale_8d_blackout" else 20000, 0.7, 1300000 if case == "stale_8d_blackout" else 606000, workspace="wb"),
                    plan="pro", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"},
                )
                db._seq += 1
                db.snapshots[db._seq] = {"id": db._seq, "account": acc_b["name"], "generation": "g1", "at": 700000 if case == "stale_8d_blackout" else 1900, "reason": "poll", "data": copy.deepcopy(s_base_b)}
                db.accounts[acc_b["name"]].update(last_snapshot=db._seq, last_seen=700000 if case == "stale_8d_blackout" else 1900, probe_priority=0,
                             min_reset_at=715000 if case == "stale_8d_blackout" else 20000,
                             probe_reset_at=1300000 if case == "stale_8d_blackout" else 606000)

                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    # 2499: A sees new floating -> stashes pending_probe with expires_at & generation!
                    at = 2499
                    s_2499 = dict(_snap(1.0, 2499 + 18000, 1.0, 2499 + 604800, workspace="wa"), plan="pro", workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})
                    cl_a = mock.Mock()
                    cl_a.read.side_effect = lambda: copy.deepcopy(cur_a[0])
                    cur_a = [s_2499]
                    engine.Cycle(db, dict(db.accounts[acc_a["name"]]), "g1", cl_a, clock=lambda: at).read("poll")
                    ep_2499 = db.snapshots[db.accounts[acc_a["name"]]["last_snapshot"]]["data"]["floating_episodes"]["codex"]["primary"]
                    self.assertIn("pending_probe", ep_2499)
                    self.assertEqual(ep_2499["pending_probe"].get("generation"), "g1")
                    self.assertLessEqual(ep_2499["pending_probe"]["expires_at"], 2499 + probe.PENDING_PROBE_MAX_AGE_SECONDS)

                    # B triggers confirming wave (at 700500 for 8d blackout, else at 2450/2500).
                    t_b = 700500 if case == "stale_8d_blackout" else 2500
                    s_b_rst = dict(_snap(1.0, t_b + 18000, 1.0, t_b + 604800, workspace="wb"), plan="pro", workspace_source="account_id", identity={"user": "u1", "workspace": "wb"})
                    cl_b = mock.Mock()
                    cl_b.read.side_effect = lambda: copy.deepcopy(s_b_rst)
                    engine.Cycle(db, dict(db.accounts[acc_b["name"]]), "g1", cl_b, clock=lambda: t_b).read("poll")
                    self.assertEqual(db.probe_policies["codex"]["state"].get("stage"), "confirming")

                    # Promote attempt on A!
                    t_prom = 700510 if case == "stale_8d_blackout" else 2801
                    at = t_prom
                    prom_plan = "team" if case == "plan_change_on_promote" else "pro"
                    cur_a[0] = dict(_snap(1.0, t_prom + 18000, 1.0, t_prom + 604800, workspace="wa"), plan=prom_plan, workspace_source="account_id", identity={"user": "u0", "workspace": "wa"})
                    gen_use = "g2" if case == "generation_mismatch" else "g1"
                    engine.Cycle(db, dict(db.accounts[acc_a["name"]]), gen_use, cl_a, clock=lambda: at).read("poll")

                    if case == "valid_control":
                        self.assertEqual(db.probe_policies["codex"]["state"].get("outcome"), "confirmed_global_reset")
                        self.assertEqual(notify_m.call_count, 1)
                    else:
                        self.assertNotEqual(db.probe_policies["codex"]["state"].get("outcome"), "confirmed_global_reset")
                        self.assertEqual(notify_m.call_count, 0)

    def test_round5_matrix18_claimed_resets_ascending_normalization_and_edge_cases(self):
        # normalize_claimed_resets() and merge_claimed_resets() strictly return
        # deduplicated ascending int lists across legacy scalars, reversed/duplicate lists, booleans,
        # and invalid values, and release_unattempted_window_resets() releases them cleanly.
        from quota_refresh import db as db_mod

        self.assertEqual(
            db_mod.normalize_claimed_resets({
                "primary": [19000, 1000, 1000, 5000],
                "secondary": 400000,
                "dirty": [True, False, 0, -5, "123", 1.5, None, 200, 100, 200],
                "": [100],
                123: [100],
                "empty_bad": [False, 0, -1, None, "abc"],
            }),
            {"primary": [1000, 5000, 19000], "secondary": [400000], "dirty": [100, 200]},
        )
        self.assertEqual(
            db_mod.merge_claimed_resets(
                {"primary": 19000, "secondary": [400000, 300000]},
                {"primary": [1000, 19000, 5000, True], "secondary": [100000], "tertiary": 999},
                allowed_keys={"primary", "secondary"},
            ),
            {"primary": [1000, 5000, 19000], "secondary": [100000, 300000, 400000]},
        )
        self.assertEqual(db_mod.normalize_claimed_resets(None), {})
        self.assertEqual(db_mod.normalize_claimed_resets([]), {})

    def test_round6_r5_p1_02_pending_advance_confirmed_fixed_successor_uncertain_and_crash_no_resend(self):
        # Early-confirmed pending_advance fixed successor (98%@1090 -> 100%@19010 at 1010 ->
        # confirmed via real schedule() at 1026) persists logical_reset=1090 on covered_windows so NEITHER
        # uncertain (90s -> 1116) NOR mid-dispatch crash + stop_account_tasks + restore (2s -> 1028) resends!
        from quota_refresh import db as db_mod

        for mode in ("uncertain", "crash_closed"):
            with self.subTest(mode=mode):
                acc = self._codex_acc(f"cx_r6_p1_02_{mode}", poll_seconds=600)
                db = FakeDB(acc)
                at = 900
                cur = [_snap(0.98, 1090, 0.7, 400000)]
                sends = []

                class _PAUncCl:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        sends.append(at)
                        if mode == "crash_closed" and len(sends) == 1:
                            raise RuntimeError("crash mid-dispatch")
                        return "uncertain" if len(sends) == 1 else "sent"

                cl = _PAUncCl()

                def _step(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()
                    return db.account["due_at"]

                _step(900, _snap(0.98, 1090, 0.7, 400000))
                due_conf = _step(1010, _snap(1.0, 19010, 0.7, 400000))
                self.assertEqual(due_conf, 1026)
                self.assertEqual(sends, [])

                if mode == "crash_closed":
                    at = due_conf
                    cur[0] = _snap(1.0, 19010, 0.7, 400000)
                    c1 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c1.read("poll")
                    with self.assertRaises(RuntimeError):
                        c1.wake_one()
                    act1 = min(db.actions.values(), key=lambda a: a["id"])
                    self.assertEqual(act1["context"]["covered_windows"]["primary"].get("logical_reset"), 1090)
                    db_mod.stop_account_tasks(db, acc["name"])
                    db.account["enabled"] = True
                    for ts in (1028, 1060, 1116, 1500):
                        _step(ts, _snap(1.0, ts + 18000, 0.7, 400000))
                else:
                    t = _step(due_conf, _snap(1.0, 19010, 0.7, 400000))
                    act1 = min(db.actions.values(), key=lambda a: a["id"])
                    self.assertEqual(act1["context"]["covered_windows"]["primary"].get("logical_reset"), 1090)
                    for _ in range(8):
                        t = _step(t, _snap(1.0, t + 18000, 0.7, 400000))
                self.assertEqual(sends, [1026], f"mode={mode} sends={sends}")

                # Control: after real consumption on successor 19010, a genuinely new early reset at 4000 DOES unblock!
                for ts in (1600, 2200):
                    _step(ts, _snap(0.60, 19010, 0.7, 400000))
                _step(4000, _snap(1.0, 4000 + 18000, 0.7, 400000))
                self.assertEqual(sends, [1026, 4000])

    def test_round6_r5_p1_05_single_missing_window_preserves_uncertain_and_limit_guards(self):
        # Missing a SINGLE window (while group & sibling remain) under poll_seconds=1800 MUST
        # preserve episode start/limit_attempt with missing_since (never setting clear_since) across both
        # Codex and Antigravity, for BOTH uncertain and 3rd-attempt limit guards!
        for provider in ("codex", "antigravity"):
            for guard_mode in ("uncertain", "limit"):
                with self.subTest(provider=provider, guard_mode=guard_mode):
                    if provider == "codex":
                        gname, wkey = "codex", "primary"
                        acc = self._codex_acc(f"cx_r6_p1_05_{guard_mode}", poll_seconds=1800)
                        acc["min_poll_seconds"] = 60
                        def _full(ts): return _snap(1.0, ts + 18000, 0.7, 500000)
                        def _base(): return _snap(0.6, 10000, 0.7, 500000)
                    else:
                        gname, wkey = "Gemini Models", "gemini-5h/5h"
                        acc = _agy_account()
                        acc.update(
                            name=f"agy_r6_p1_05_{guard_mode}", targets={"Gemini Models": "gemini-4-hydrogen-low"},
                            poll_seconds=1800, min_poll_seconds=60, accel_ratio=0.25,
                        )
                        def _full(ts): return _agy_snap(1.0, ts + 18000, 0.7, 500000)
                        def _base(): return _agy_snap(0.6, 10000, 0.7, 500000)

                    def _missing_one(ts):
                        s = _full(ts)
                        s["groups"][gname]["windows"].pop(wkey)
                        return s

                    db = FakeDB(acc)
                    at = 900
                    cur = [_base()]
                    sends = []

                    class _M5Cl:
                        def read(self): return copy.deepcopy(cur[0])
                        def wake(self, *a, **kw):
                            sends.append(at)
                            return "uncertain" if guard_mode == "uncertain" else "sent"

                    cl = _M5Cl()

                    def _step(ts, doc):
                        nonlocal at
                        at = ts
                        cur[0] = doc
                        c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                        c.read("poll")
                        c.wake_one()
                        c.schedule()
                        return db.account["due_at"]

                    _step(900, _base())
                    if guard_mode == "uncertain":
                        t = _step(1000, _full(1000))
                        while t < 1200:
                            t = _step(t, _full(t))
                        self.assertEqual(sends, [1000])
                        # Next poll (+1800s -> 2890): ONLY primary/5h window missing!
                        t_miss = t
                        t_ret = _step(t_miss, _missing_one(t_miss))
                        ep_m = db.snapshots[db.account["last_snapshot"]]["data"]["floating_episodes"][gname][wkey]
                        self.assertEqual(ep_m.get("start"), 1000)
                        self.assertEqual(ep_m.get("missing_since"), t_miss)
                        self.assertNotIn("clear_since", ep_m)
                        # Following poll (+1800s -> 4690): window returns floating -> MUST NOT resend!
                        _step(t_ret, _full(t_ret))
                        self.assertEqual(sends, [1000])
                    else:
                        t = 1000
                        while t <= 2200:
                            t = _step(t, _full(t))
                        self.assertEqual(len(sends), 3)
                        t_miss = t
                        t_ret = _step(t_miss, _missing_one(t_miss))
                        ep_m = db.snapshots[db.account["last_snapshot"]]["data"]["floating_episodes"][gname][wkey]
                        self.assertEqual(ep_m.get("limit_attempt"), 3)
                        self.assertEqual(ep_m.get("missing_since"), t_miss)
                        self.assertNotIn("clear_since", ep_m)
                        _step(t_ret, _full(t_ret))
                        self.assertEqual(len(sends), 3)

    def test_round6_r5_p1_06_slow_first_read_with_interleaved_old_replica_locks_without_false_retry(self):
        # Slow first post-wake read at 1031 returning F(1037), followed by an interleaved
        # old replica O at 1041, followed by identical F(1037) at 1051 (driven by REAL schedule() due_at)
        # MUST settle as done/sent with ZERO false unstarted_retry across Codex & Antigravity!
        for provider in ("codex", "antigravity"):
            with self.subTest(provider=provider):
                if provider == "codex":
                    acc = self._codex_acc("cx_r6_p1_06", poll_seconds=10)
                    acc.update(min_poll_seconds=10, due_at=1000)
                    def _f(ts): return _snap(1.0, ts + 18000, 1.0, ts + 604800)
                    def _o(): return _snap(1.0, 10000, 1.0, 400000)
                else:
                    acc = _agy_account()
                    acc.update(
                        name="agy_r6_p1_06", targets={"Gemini Models": "gemini-4-hydrogen-low"},
                        poll_seconds=10, min_poll_seconds=10, accel_ratio=1.0, due_at=1000,
                    )
                    def _f(ts): return _agy_snap(1.0, ts + 18000, 1.0, ts + 604800)
                    def _o(): return _agy_snap(1.0, 10000, 1.0, 400000)

                db = FakeDB(acc)
                at = 1000
                cur = [_f(1000)]
                sends = []

                class _M6Cl:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw):
                        nonlocal at
                        sends.append(at)
                        at = 1031
                        cur[0] = _f(1037)
                        return "sent"

                cl = _M6Cl()
                c0 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c0.read("poll")
                c0.wake_one()
                c0.schedule()
                self.assertEqual(sends, [1000])
                t1 = db.account["due_at"]
                self.assertEqual(t1, 1041)

                # 1041: interleaved old replica O.
                at = t1
                cur[0] = _o()
                c1 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c1.read("poll")
                c1.wake_one()
                c1.schedule()
                t2 = db.account["due_at"]
                self.assertEqual(t2, 1051)

                # 1051: second identical valid sample F(1037) -> dt=20s, span=0 -> MUST settle done/sent!
                at = t2
                cur[0] = _f(1037)
                c2 = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                c2.read("poll")
                c2.wake_one()
                c2.schedule()
                act, = db.actions.values()
                self.assertEqual((act["state"], act["outcome"]), ("done", "sent"))
                self.assertEqual(sends, [1000])

        # Control: when NO valid sample was ever observed (1002 old replica -> 1041 drifting F(1041)), retry STILL works!
        acc_c = self._codex_acc("cx_r6_p1_06_ctrl", poll_seconds=10)
        acc_c["min_poll_seconds"] = 10
        db_c = FakeDB(acc_c)
        at_c = 1000
        cur_c = [_snap(1.0, 19000, 1.0, 605800)]
        sends_c = []

        class _Ctrl6Cl:
            def read(self): return copy.deepcopy(cur_c[0])
            def wake(self, *a, **kw):
                nonlocal at_c
                sends_c.append(at_c)
                at_c += 2
                cur_c[0] = _snap(1.0, 10000, 1.0, 400000)
                return "sent"

        cl_c = _Ctrl6Cl()
        cc0 = engine.Cycle(db_c, dict(db_c.account), "g1", cl_c, clock=lambda: at_c)
        cc0.read("poll")
        cc0.wake_one()
        cc0.schedule()
        at_c = 1041
        cur_c[0] = _snap(1.0, 19041, 1.0, 605841)
        cc1 = engine.Cycle(db_c, dict(db_c.account), "g1", cl_c, clock=lambda: at_c)
        cc1.read("poll")
        cc1.wake_one()
        cc1.schedule()
        self.assertEqual(len(sends_c), 2)
        first_c = min(db_c.actions.values(), key=lambda a: a["id"])
        self.assertEqual(first_c["outcome"], "unstarted_retry")

    def test_round6_r5_p1_08_vanished_depleted_window_cannot_escalate_unchanged_sibling_to_global(self):
        # Using real codex_snapshot(), when previously depleted/blocked primary vanishes
        # from an anomalous replica and ordinaryUsageAllowed flips True while secondary is unchanged:
        # 0 unexpected_reset, 0 global alerts, 0 permission pending actions; genuine pure pool unblock still works!
        from quota_refresh import alerts, quota
        from quota_refresh.quota import codex_snapshot

        acct_c = {"userId": "u2", "account": {"type": "chatgpt", "email": "u2@example.com", "planType": "team", "workspaceName": "TeamB"}}
        models_c = _snap(1.0, 14000)["models"]

        def _parse(limits):
            payload = dict(limits)
            payload.setdefault("rateLimitResetCredits", {"availableCount": 0, "credits": []})
            s = codex_snapshot(acct_c, payload)
            s["models"] = list(models_c)
            return s

        c_prev = _parse({
            "accountId": "wb", "ordinaryUsageAllowed": False,
            "rateLimitsByLimitId": {
                "codex": {
                    "planType": "team", "rateLimitReachedType": "primary",
                    "primary": {"usedPercent": 100, "windowDurationMins": 300, "resetsAt": 14000},
                    "secondary": {"usedPercent": 0, "windowDurationMins": 10080, "resetsAt": 500000},
                },
                "codex_spark": {
                    "planType": "team", "rateLimitReachedType": None,
                    "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                },
            },
        })
        c_vanish_win = _parse({
            "accountId": "wb", "ordinaryUsageAllowed": True,
            "rateLimitsByLimitId": {
                "codex": {
                    "planType": "team", "rateLimitReachedType": None,
                    "secondary": {"usedPercent": 0, "windowDurationMins": 10080, "resetsAt": 500000},
                },
                "codex_spark": {
                    "planType": "team", "rateLimitReachedType": None,
                    "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                },
            },
        })
        c_vanish_grp = _parse({
            "accountId": "wb", "ordinaryUsageAllowed": True,
            "rateLimitsByLimitId": {
                "codex_spark": {
                    "planType": "team", "rateLimitReachedType": None,
                    "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 20000},
                },
            },
        })

        # Direct unit check: neither vanished depleted window nor vanished depleted group yields unexpected_reset or permission.
        self.assertIsNone(probe.detect_unexpected_reset("codex", c_prev, c_vanish_win, 900, 1010))
        self.assertIsNone(probe.detect_unexpected_reset("codex", c_prev, c_vanish_grp, 900, 1010))
        self.assertEqual(quota.recoveries(c_prev, c_vanish_win, 900, 1010, provider="codex"), {})
        self.assertEqual(quota.recoveries(c_prev, c_vanish_grp, 900, 1010, provider="codex"), {})

        # Full Cycle + Probe replay: WA workspace_reset_confirmed + C anomalous vanished-primary -> 0 global alerts, 0 actions!
        for case_nm, anom_doc in (("vanished_primary_key", c_vanish_win), ("vanished_depleted_group", c_vanish_grp)):
            with self.subTest(case=case_nm):
                a_row = self._codex_acc(f"cx_r6_p1_08_{case_nm}_a")
                b_row = self._codex_acc(f"cx_r6_p1_08_{case_nm}_b")
                c_row = self._codex_acc(f"cx_r6_p1_08_{case_nm}_c")
                c_row["targets"] = None
                a_row.update(identity={"user": "u0", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                b_row.update(identity={"user": "u1", "workspace": "wa"}, plan_tag="TEAM", probe_priority=0, min_reset_at=15000, probe_reset_at=500000, last_seen=900)
                c_row.update(identity={"user": "u2", "workspace": "wb"}, plan_tag="TEAM", probe_priority=0, min_reset_at=14000, probe_reset_at=500000, last_seen=900)
                db = FakeDB(c_row)
                db.accounts.update({a_row["name"]: a_row, b_row["name"]: b_row, c_row["name"]: c_row})
                db.probe_policies["codex"] = {
                    "provider": "codex", "enabled": True, "probe_seconds": 600,
                    "min_probe_seconds": 60, "accel_ratios": [0.25, 0.5], "last_probe_at": 0, "state": {},
                }
                for nm, uid in ((a_row["name"], "u0"), (b_row["name"], "u1")):
                    db._seq += 1
                    db.snapshots[db._seq] = {
                        "id": db._seq, "account": nm, "generation": "g1", "at": 900, "reason": "poll",
                        "data": dict(_snap(0.3, 15000, 0.7, 500000, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"}),
                    }
                    db.accounts[nm]["last_snapshot"] = db._seq

                at = 900
                cur_c = [c_prev]
                sends_c = []

                class _VCl:
                    def read(self): return copy.deepcopy(cur_c[0])
                    def wake(self, *a, **kw): sends_c.append(at); return "sent"

                cl_c = _VCl()
                with mock.patch.object(alerts, "notify_global_reset_confirmed") as notify_m:
                    engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at).read("poll")
                    for nm, uid, ts in ((a_row["name"], "u0", 1000), (b_row["name"], "u1", 1005)):
                        doc_ab = dict(_snap(1.0, ts + 18000, 1.0, ts + 604800, workspace="wa"), plan="team", workspace_source="account_id", identity={"user": uid, "workspace": "wa"})
                        cl_ab = mock.Mock()
                        cl_ab.read.side_effect = lambda d=doc_ab: copy.deepcopy(d)
                        engine.Cycle(db, dict(db.accounts[nm]), "g1", cl_ab, clock=lambda t=ts: t).read("poll")
                    self.assertEqual(db.probe_policies["codex"]["state"].get("stage"), "confirming")
                    self.assertEqual(notify_m.call_count, 0)

                    at = 1010
                    cur_c[0] = anom_doc
                    cc = engine.Cycle(db, dict(db.accounts[c_row["name"]]), "g1", cl_c, clock=lambda: at)
                    cc.read("poll")
                    cc.wake_one()
                    self.assertEqual(sends_c, [])
                    self.assertEqual([a for a in db.actions.values() if a["account"] == c_row["name"]], [])
                    self.assertNotEqual(db.probe_policies["codex"]["state"].get("outcome"), "confirmed_global_reset")
                    self.assertFalse(any(ev[3] == "confirmed_global_reset" for ev in db.reset_events))
                    self.assertEqual(notify_m.call_count, 0)

        # Control: Genuine pure pool unblock (no vanished/changed windows) STILL detects unexpected_reset!
        c_pure_prev = _parse({
            "accountId": "wb", "ordinaryUsageAllowed": False,
            "rateLimitsByLimitId": {
                "codex": {
                    "planType": "team", "rateLimitReachedType": "rateLimitReached",
                    "primary": {"usedPercent": 20, "windowDurationMins": 300, "resetsAt": 14000},
                    "secondary": {"usedPercent": 10, "windowDurationMins": 10080, "resetsAt": 500000},
                },
            },
        })
        c_pure_after = _parse({
            "accountId": "wb", "ordinaryUsageAllowed": True,
            "rateLimitsByLimitId": {
                "codex": {
                    "planType": "team", "rateLimitReachedType": None,
                    "primary": {"usedPercent": 20, "windowDurationMins": 300, "resetsAt": 14000},
                    "secondary": {"usedPercent": 10, "windowDurationMins": 10080, "resetsAt": 500000},
                },
            },
        })
        pure_sig = probe.detect_unexpected_reset("codex", c_pure_prev, c_pure_after, 900, 1010)
        self.assertIsNotNone(pure_sig)
        self.assertEqual(pure_sig["kind"], "unexpected_reset")

    def test_round6_r5_p3_03_unmonitored_accounts_not_accelerated_by_pending_advance(self):
        # Only monitored groups (wake targets or active redeem pool) should accelerate to 1026
        # for pending_advance; targets={} or wake=False, redeem=False MUST keep normal poll_seconds=600 (1610)!
        cases = (
            ("monitored_wake", True, False, {"codex": "gpt-6-luna"}, 1026),
            ("empty_targets", True, False, {}, 1610),
            ("wake_and_redeem_off", False, False, {"codex": "gpt-6-luna"}, 1610),
        )
        for cname, wake_on, redeem_on, targets_cfg, expected_due in cases:
            for check_only in (False, True):
                with self.subTest(case=cname, check_only=check_only):
                    acc = self._codex_acc(f"cx_r6_p3_03_{cname}_{check_only}", poll_seconds=600)
                    acc.update(wake=wake_on, redeem=redeem_on, targets=targets_cfg)
                    db = FakeDB(acc)
                    at = 900
                    cur = [_snap(0.98, 1090, 1.0, 500000)]
                    cl = mock.Mock()
                    cl.read.side_effect = lambda: copy.deepcopy(cur[0])
                    engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at).read("poll")

                    at = 1010
                    cur[0] = _snap(1.0, 19010, 1.0, 500000)
                    cyc = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    cyc.read("manual_check" if check_only else "poll")
                    cyc.schedule(check_only=check_only)
                    self.assertEqual(db.account["due_at"], expected_due)

    def test_round6_b2_r5_p1_03_and_r5_p1_04_unified_anchor_new_cycle_proof(self):
        # Successor-cycle & replica consumption guards:
        # 1) Floating-first-send uncertain on secondary followed by trustworthy consumption
        #    (1002: 98%, 1602: 60%, 2202: 55%) MUST open a new episode and wake cleanly at BOTH 2801 and 2802!
        for t_new in (2801, 2802):
            with self.subTest(r5_p1_03_t_new=t_new):
                acc = self._codex_acc(f"cx_r6_p1_03_{t_new}", poll_seconds=600)
                db = FakeDB(acc)
                at = 900
                cur = [_snap(0.7, 900000, 0.5, 1000)]
                sends = []

                class _P103Cl:
                    def read(self): return copy.deepcopy(cur[0])
                    def wake(self, *a, **kw): sends.append(at); return "uncertain"

                cl = _P103Cl()

                def _poll(ts, doc):
                    nonlocal at
                    at = ts
                    cur[0] = doc
                    c = engine.Cycle(db, dict(db.account), "g1", cl, clock=lambda: at)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()

                _poll(900, _snap(0.7, 900000, 0.5, 1000))
                # 1000: secondary recovers directly to floating placeholder 100%@605800 -> uncertain!
                _poll(1000, _snap(0.7, 900000, 1.0, 605800))
                self.assertEqual(sends, [1000])
                _poll(1002, _snap(0.7, 900000, 0.98, 605802))
                _poll(1602, _snap(0.7, 900000, 0.60, 605802))
                _poll(2202, _snap(0.7, 900000, 0.55, 605802))
                # New independent global floating reset at 2801 (1799s quiet) and 2802 (1800s quiet): BOTH MUST wake!
                _poll(t_new, _snap(0.7, 900000, 1.0, t_new + 604800))
                self.assertEqual(sends, [1000, t_new])
                ep_new = ((db.snapshots[db.account["last_snapshot"]]["data"].get("floating_episodes") or {}).get("codex") or {}).get("secondary") or {}
                self.assertEqual(ep_new.get("start"), t_new)

        # 2) Untrusted old-replica consumption (99%@10000 at 1002 -> start=-8000 < 700, AND single 99% sample)
        #    MUST NEVER unlock uncertain on P(1012) driven by REAL schedule()!
        for replica_case, replica_doc in (
            ("stale_old_99_at_10000", _snap(0.99, 10000, 0.7, 400000)),
            ("stale_old_50_at_10000", _snap(0.50, 10000, 0.7, 400000)),
            ("single_shallow_99_at_19002", _snap(0.99, 19002, 0.7, 400000)),
        ):
            with self.subTest(r5_p1_04=replica_case):
                acc4 = self._codex_acc(f"cx_r6_p1_04_{replica_case}", poll_seconds=10)
                acc4["min_poll_seconds"] = 10
                db4 = FakeDB(acc4)
                at4 = 900
                cur4 = [_snap(0.5, 1000, 0.7, 400000)]
                sends4 = []

                class _P104Cl:
                    def read(self): return copy.deepcopy(cur4[0])
                    def wake(self, *a, **kw): sends4.append(at4); return "uncertain"

                cl4 = _P104Cl()

                def _poll4(ts, doc):
                    nonlocal at4
                    at4 = ts
                    cur4[0] = doc
                    c = engine.Cycle(db4, dict(db4.account), "g1", cl4, clock=lambda: at4)
                    c.read("poll")
                    c.wake_one()
                    c.schedule()
                    return db4.account["due_at"]

                _poll4(900, _snap(0.5, 1000, 0.7, 400000))
                _poll4(1000, _snap(1.0, 1000, 0.7, 400000))
                self.assertEqual(sends4, [1000])
                t_next = _poll4(1002, replica_doc)
                self.assertEqual(t_next, 1012)
                t_after = _poll4(t_next, _snap(1.0, t_next + 18000, 0.7, 400000))
                _poll4(t_after, _snap(1.0, t_after + 18000, 0.7, 400000))
                self.assertEqual(sends4, [1000], f"case={replica_case} falsely unlocked: {sends4}")

    def test_concurrent_earlier_deadline_survives_cycle_schedule(self):
        with self.undated_card() as (db, client):
            cycle = engine.Cycle(db, dict(db.account, claim_due=1030), "g1", client, clock=lambda: 1000)
            cycle.read("poll")
            for current, hint, expected in ((1030, 1045, 1045), (1012, 1045, 1012), (0, 1045, 1001)):
                with self.subTest(current=current):
                    db.account["due_at"] = current
                    cycle.probe_due = hint
                    cycle.schedule()
                    self.assertEqual(db.account["due_at"], expected)

    def test_codex_session_reuses_single_rpc_and_agy_caches_versions_and_models_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            agy_bin = fake_bin / "agy"
            agy_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.object(profiles, "STATE", tmp_path / "state"), \
                    mock.patch.object(profiles, "BIN", fake_bin), \
                    mock.patch.object(providers, "BIN", fake_bin):
                providers._BIN_VERSION_CACHE.clear()
                providers._AGY_MODELS_CACHE.clear()

                # 1) Disk-backed binary version cache spawns subprocess only once across memory clears
                with mock.patch("subprocess.check_output", return_value="1.5.20\n") as chk:
                    self.assertEqual(providers.detect_binary_version("agy"), "1.5.20")
                    providers._BIN_VERSION_CACHE.clear()
                    self.assertEqual(providers.detect_binary_version("agy"), "1.5.20")
                    self.assertEqual(chk.call_count, 1)

                # 2) Antigravity _ensure_version & _cached_models reuse disk caches across fresh instances
                prof_a = profiles.Profile("agy_perf")
                agy1 = providers.Antigravity(prof_a)
                with mock.patch.object(agy1, "run") as run_mock, \
                        mock.patch.object(agy1, "models", return_value=[{"id": "gemini-4-low", "name": "Gemini 4"}] ) as mod_mock:
                    agy1._ensure_version()
                    self.assertEqual(run_mock.call_count, 0)  # hit .binary-versions.json!
                    self.assertEqual(len(agy1._cached_models()), 1)
                    self.assertEqual(mod_mock.call_count, 1)

                providers._AGY_MODELS_CACHE.clear()
                agy2 = providers.Antigravity(prof_a)
                with mock.patch.object(agy2, "run") as run_mock2, \
                        mock.patch.object(agy2, "models") as mod_mock2:
                    agy2._ensure_version()
                    self.assertEqual(len(agy2._cached_models()), 1)
                    self.assertEqual(run_mock2.call_count, 0)
                    self.assertEqual(mod_mock2.call_count, 0)

                # 3) Codex.session() opens a single RPC across multiple operations and resets on error
                prof_c = profiles.Profile("codex_perf")
                codex = providers.Codex(prof_c)
                rpc_opens = [0]
                rpc_closes = [0]
                fake_rpc = mock.MagicMock()
                fake_rpc.proc = types.SimpleNamespace(poll=lambda: None)
                fake_rpc.call.side_effect = lambda method, _params: (
                    {"outcome": "reset"} if method == "account/rateLimitResetCredit/consume" else {}
                )

                @contextmanager
                def tracked_rpc():
                    rpc_opens[0] += 1
                    try:
                        yield fake_rpc
                    finally:
                        rpc_closes[0] += 1

                with mock.patch.object(codex, "rpc", side_effect=tracked_rpc):
                    with codex.session():
                        self.assertEqual(codex.consume("c1", "r1"), "reset")
                        self.assertEqual(codex.consume("c2", "r2"), "reset")
                        self.assertEqual(rpc_opens[0], 1)
                        self.assertEqual(rpc_closes[0], 0)
                    self.assertEqual(rpc_closes[0], 1)


class ProviderAndLoginTests(unittest.TestCase):
    def test_binary_cache_merges_processes_and_rejects_malformed_versions(self):
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in ("codex", "agy"):
                (folder / name).touch()
            state = folder / "state"
            env = dict(os.environ, QR_STATE=str(state), QR_BIN=str(folder), PYTHONDONTWRITEBYTECODE="1")
            program = (
                "import sys; from unittest.mock import patch; from quota_refresh import providers as p; "
                "name=sys.argv[1]; version='codex-cli 0.172.0' if name=='codex' else '1.5.20'; "
                "m=patch.object(p.subprocess,'check_output',return_value=version); m.start(); "
                "assert p.detect_binary_version(name)==version"
            )
            def fetch(name):
                return subprocess.run([sys.executable, "-B", "-c", program, name], env=env, capture_output=True, timeout=15)

            with ThreadPoolExecutor(max_workers=6) as pool:
                for result in pool.map(fetch, ("codex", "agy") * 3):
                    self.assertEqual(result.returncode, 0, result.stderr)
            path = state / ".binary-versions.json"
            doc = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(set(doc), {"codex", "agy"})
            self.assertEqual(set(p.name for p in state.iterdir()), {path.name, ".binary-versions.lock"})
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with mock.patch.object(profiles, "STATE", state), mock.patch.object(profiles, "BIN", folder):
                for invalid in ("unavailable", "bad config: version 1.5.20", "1.5.20\nwarning", "codex-cli 1.5.20", "9"*200):
                    doc["agy"]["version"] = invalid
                    path.write_text(json.dumps(doc), encoding="utf-8")
                    providers._BIN_VERSION_CACHE.clear()
                    with mock.patch("subprocess.check_output", return_value=invalid) as detect:
                        with self.assertRaises(ProviderError):
                            providers.detect_binary_version("agy")
                        detect.assert_called_once()
                    self.assertNotIn("agy", providers._BIN_VERSION_CACHE)

    def test_model_cache_atomic_scope_ttl_and_invalid_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            binary = home / "client"
            binary.write_bytes(b"version-one")
            loader = mock.Mock(side_effect=lambda: [{"id": "m", "tiers": ["default"]}])
            memory = {}
            def load():
                return providers._model_catalog(home, binary, memory, loader)
            load()[0]["tiers"].clear()
            self.assertEqual(load()[0]["tiers"], ["default"])
            cache = home / ".models-cache.json"
            valid = json.loads(cache.read_text(encoding="utf8"))
            if os.name == "posix":
                self.assertEqual(cache.stat().st_mode & 0o777, 0o600)
            for bad in (dict(valid, ts=time.time()+5000), dict(valid, ts=1), dict(valid, models=[{}]),
                        dict(valid, models=[42]), dict(valid, stamp=[-1])):
                cache.write_text(json.dumps(bad), encoding="utf8")
                memory.clear()
                loader.reset_mock()
                self.assertEqual(load()[0]["id"], "m")
                loader.assert_called_once()
            loader.reset_mock()
            binary.write_bytes(b"new, different binary")
            load()
            loader.assert_called_once()
            # A failed replacement leaves the previous complete disk entry and no temporary file.
            saved = cache.read_bytes()
            with mock.patch.object(providers.os, "replace", side_effect=OSError("busy")):
                providers._write_cache(cache, {"ts": 1})
            self.assertEqual(cache.read_bytes(), saved)
            self.assertEqual({p.name for p in home.iterdir()}, {"client", ".models-cache.json"})

    def test_shared_rpc_reads_new_balance_after_writes_refreshes_auth_and_preserves_exception(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            codex = providers.Codex(profiles.Profile("rpc-review"))
            rpc = mock.Mock()
            rpc.proc.poll.return_value = None
            rpc.completed = {}
            used = 100
            reads = 0
            exits = []
            def call(method, params):
                nonlocal reads, used
                if method == "account/read":
                    return {"account": {"type": "chatgpt", "email": "example@example.org"}}
                if method == "account/rateLimits/read":
                    reads += 1
                    if reads == 1:
                        raise LoginRequired("expired")
                    return {"ordinaryUsageAllowed": used < 100, "rateLimits": {"primary": {"usedPercent": used}}}
                if method == "account/rateLimitResetCredit/consume":
                    used = 0
                    return {"outcome": "reset"}
                if method == "thread/start":
                    return {"thread": {"id": "thread"}}
                if method == "turn/start":
                    used = 10
                    rpc.completed["thread", "turn"] = {"status": "completed"}
                    return {"turn": {"id": "turn"}}
                self.fail(method)
            rpc.call.side_effect = call

            @contextmanager
            def borrowed():
                try:
                    yield rpc
                finally:
                    exits.append(sys.exc_info()[1])
            def remaining():
                return codex.read()["groups"]["codex"]["windows"]["primary"]["remaining"]

            with mock.patch.object(codex, "rpc", side_effect=borrowed) as opens, mock.patch.object(codex, "_cached_models", return_value=[]):
                with codex.session():
                    self.assertEqual(remaining(), 0)
                    self.assertEqual(codex.consume("c", "request"), "reset")
                    self.assertEqual(remaining(), 1)
                    with codex.session():
                        self.assertEqual(codex.wake("m"), "sent")
                    self.assertEqual(remaining(), .9)
                    self.assertEqual(reads, 4)
                    self.assertEqual(sum(args == mock.call("account/read", {"refreshToken": True}) for args in rpc.call.call_args_list), 1)
                    self.assertEqual(opens.call_count, 1)
                    err = KeyboardInterrupt()
                    with self.assertRaises(KeyboardInterrupt), codex._borrow_rpc():
                        raise err
                    self.assertIs(exits[-1], err)
                    self.assertEqual(remaining(), .9)
                    self.assertEqual(opens.call_count, 2)
                self.assertEqual(exits, [err, None])

    def test_rpc_session_reaps_real_fixture_process_and_reader_on_exception(self):
        program = ("import json,sys\nfor line in sys.stdin:\n msg=json.loads(line)\n"
                   " if 'id' in msg: print(json.dumps({'id':msg['id'],'result':{}}),flush=True)")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            client = providers.Codex(profiles.Profile("rpc-review"))
            process = providers.process
            def fixture(_args, profile, **options):
                return process([sys.executable, "-u", "-c", program], profile, **options)
            with mock.patch.object(providers, "process", side_effect=fixture), self.assertRaisesRegex(ValueError, "fixture"), client.session():
                with client._borrow_rpc() as rpc:
                    self.assertIsNone(rpc.proc.poll())
                raise ValueError("fixture")
            self.assertIsNotNone(rpc.proc.poll())
            self.assertFalse(rpc.reader.is_alive())
            self.assertTrue(rpc.proc.stdin.closed and rpc.proc.stdout.closed)

    def test_explicit_auth_rejection_reuses_consume_key_and_never_replays_a_turn(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            client = providers.Codex(profiles.Profile("refresh-review"))
            rpc = mock.Mock()
            rpc.proc.poll.return_value = None

            @contextmanager
            def native():
                yield rpc

            with mock.patch.object(client, "rpc", side_effect=native), client.session():
                rpc.call.side_effect = [LoginRequired("expired"), {"account": {"type": "chatgpt"}}, {"outcome": "reset"}]
                self.assertEqual(client.consume("card", "original-id"), "reset")
                write = mock.call("account/rateLimitResetCredit/consume", {"creditId": "card", "idempotencyKey": "original-id"})
                self.assertEqual(rpc.call.call_args_list, [write, mock.call("account/read", {"refreshToken": True}), write])
                rpc.call.reset_mock()
                rpc.call.side_effect = [LoginRequired("expired"), {"account": {"type": "chatgpt"}},
                                        {"thread": {"id": "t"}}, providers.ProviderError("timed out")]
                with self.assertRaises(providers.AmbiguousSend):
                    client.wake("m")
                self.assertEqual([c.args[0] for c in rpc.call.call_args_list], ["thread/start", "account/read", "thread/start", "turn/start"])

    def test_rebind_waits_for_new_generation_and_allows_existing_mismatch_acceptance(self):
        cleared = {"status": "awaiting_login", "generation": "old", "identity": {}, "last_snapshot": None}
        self.assertTrue(engine._awaiting_login(cleared, "old"))
        self.assertFalse(engine._awaiting_login(cleared, "new"))
        self.assertFalse(engine._awaiting_login(dict(cleared, generation=None), "old"))
        self.assertFalse(engine._awaiting_login(dict(cleared, identity={"user": "u1"}, last_snapshot=1), "old"))

    def test_google_cancel_keeps_existing_profile_and_first_login_pending(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch("subprocess.call", return_value=130), mock.patch("sys.stderr", io.StringIO()):
            root = profiles.Profile("google-test")
            for previous in ("", "old-generation"):
                with self.subTest(previous=previous):
                    if previous:
                        root.activate(previous)
                    def rejected(client, **_kw):
                        self.assertNotEqual(client.profile.home, root.home)
                        self.assertEqual(root.generation(), previous)
                        raise LoginRequired("Authentication required")
                    with mock.patch.object(providers.Antigravity, "read_usage", autospec=True, side_effect=rejected):
                        self.assertEqual(login.login(root.account, "antigravity"), 1)
                    self.assertEqual(root.generation(), previous)
                    self.assertEqual(list((root.root / "google-sessions").iterdir()), [])
                    self.assertEqual(providers.Antigravity(root).profile.home, root.home)

    def test_verified_google_login_is_used_for_future_native_calls(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch("subprocess.call", return_value=130), mock.patch("sys.stdout", io.StringIO()):
            root = profiles.Profile("google-test")
            root.activate("old-generation")
            db = LoginDB({root.account: ("antigravity", {})})
            with mock.patch.object(providers.Antigravity, "read_usage", autospec=True, return_value={"email": "u@example.org"}) as verify:
                self.assertEqual(login.login(root.account, "antigravity", db=db), 0)
            candidate = verify.call_args.args[0].profile
            active = providers.Antigravity(profiles.Profile(root.account)).profile
            self.assertNotEqual(active.home, root.home)
            self.assertEqual(active.home, candidate.home)
            self.assertEqual(active.env["HOME"], str(candidate.home))
            self.assertTrue(root.generation().startswith("google:"))

    def test_failed_login_preserves_existing_generation(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            prof = profiles.Profile("codex-main")
            marker = prof.home / ".login-id"
            marker.write_text("existing-gen", encoding="utf-8")
            with mock.patch("subprocess.call", return_value=1, side_effect=None), mock.patch("sys.stderr", io.StringIO()):
                rc = login.login("codex-main", "codex")
            self.assertEqual(rc, 1)
            self.assertEqual(marker.read_text(encoding="utf-8"), "existing-gen")

            # Also verify web console DeviceLogins preserves existing .login-id on failed/cancelled device flow
            fake_rpc = mock.MagicMock()
            fake_rpc.call.return_value = {
                "verificationUrl": "https://auth.openai.com/codex/device",
                "userCode": "ABCD-EFGH",
                "loginId": "login-1",
            }
            fake_rpc.receive.return_value = {
                "method": "account/login/completed",
                "params": {"loginId": "login-1", "success": False},
            }

            @contextmanager
            def fake_rpc_ctx():
                yield fake_rpc

            mgr = device.DeviceLogins()
            entry = {"status": "starting", "until": 0}
            with mock.patch.object(providers.Codex, "rpc", side_effect=fake_rpc_ctx):
                mgr._run("codex-main", entry)
            self.assertEqual(entry["status"], "failed")
            self.assertEqual(marker.read_text(encoding="utf-8"), "existing-gen")

    def test_antigravity_wake_classifies_invalid_model_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            prof = profiles.Profile("agy-main")
            agy = providers.Antigravity(prof)
            err_json = json.dumps({"status": "ERROR", "error": 'invalid model selection: model "bad" is not recognized'})
            with mock.patch.object(agy, "exec_raw", return_value=(1, err_json, "")):
                self.assertEqual(agy.wake("bad"), "invalid_model")
            with mock.patch.object(agy, "exec_raw", side_effect=ProviderError("Antigravity timed out")):
                with self.assertRaises(AmbiguousSend):
                    agy.wake("gemini-3.8-flash-medium")
            unauth_json = json.dumps({"status": "ERROR", "error": "authentication required"})
            with mock.patch.object(agy, "exec_raw", return_value=(1, unauth_json, "")):
                with self.assertRaises(LoginRequired):
                    agy.wake("gemini-3.8-flash-medium")

    def test_codex_and_antigravity_wake_minimal_vs_probe_mode(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)):
            codex = providers.Codex(profiles.Profile("codex-minimal"))
            calls = []
            rpc = mock.Mock()
            rpc.completed = {}

            def fake_rpc_call(method, params, timeout=None):
                calls.append((method, copy.deepcopy(params)))
                if method == "thread/start":
                    return {"thread": {"id": "th1"}}
                if method == "turn/start":
                    rpc.completed[("th1", "turn1")] = {"status": "completed"}
                    return {"turn": {"id": "turn1"}}
                raise AssertionError(f"unexpected rpc call: {method}")

            rpc.call.side_effect = fake_rpc_call

            @contextmanager
            def borrow():
                yield rpc

            with mock.patch.object(codex, "_borrow_rpc", side_effect=borrow):
                self.assertEqual(codex.wake("gpt-6-luna"), "sent")
                self.assertEqual(codex.wake("gpt-6-luna", effort="high", prompt="Solve 1+1", minimal=False), "sent")

            min_thread, min_turn, probe_thread, probe_turn = calls
            self.assertEqual(min_thread[0], "thread/start")
            self.assertEqual(min_thread[1]["baseInstructions"], "Reply with the exact token requested only.")
            self.assertEqual(min_turn[0], "turn/start")
            self.assertEqual(min_turn[1]["summary"], "none")
            self.assertEqual(min_turn[1]["effort"], "low")
            self.assertEqual(min_turn[1]["input"], [{"type": "text", "text": "Output OK only"}])

            self.assertEqual(probe_thread[0], "thread/start")
            self.assertNotIn("baseInstructions", probe_thread[1])
            self.assertEqual(probe_turn[0], "turn/start")
            self.assertNotIn("summary", probe_turn[1])
            self.assertEqual(probe_turn[1]["effort"], "high")
            self.assertEqual(probe_turn[1]["input"], [{"type": "text", "text": "Solve 1+1"}])

            agy = providers.Antigravity(profiles.Profile("agy-minimal"))
            ok_payload = json.dumps({"status": "SUCCESS", "response": "OK", "usage": {"input_tokens": 80, "output_tokens": 2}})
            with mock.patch.object(agy, "exec_raw", return_value=(0, ok_payload, "")) as exec_mock:
                self.assertEqual(agy.wake("gemini-4-hydrogen-low"), "sent")
                first_res = dict(agy.last_wake_result or {})
                self.assertEqual(
                    agy.wake("gemini-4-hydrogen-low", effort="high", prompt="Solve 1+1", minimal=False),
                    "sent",
                )
            min_args = exec_mock.call_args_list[0].args[0]
            probe_args = exec_mock.call_args_list[1].args[0]
            for token in ("--effort", "low", "--mode", "plan", "--disable-slash-commands", "--agent", "qr-minimal", "-p", "Output OK only"):
                self.assertIn(token, min_args)
            for token in ("--effort", "high", "--mode", "plan", "-p", "Solve 1+1"):
                self.assertIn(token, probe_args)
            self.assertNotIn("--disable-slash-commands", probe_args)
            self.assertNotIn("--agent", probe_args)
            agent_file = agy.profile.home / ".gemini" / "config" / "agents" / "qr-minimal.md"
            self.assertTrue(agent_file.is_file())
            agent_text = agent_file.read_text(encoding="utf-8")
            self.assertIn("excludeDefaultComponents: true", agent_text)
            self.assertIn("tools: []", agent_text)
            self.assertEqual(first_res.get("usage"), {"input_tokens": 80, "output_tokens": 2})
            self.assertEqual(first_res.get("agent"), "qr-minimal")
            # Fallback once when agy rejects --agent before any turn starts (JSON or non-JSON stderr).
            with mock.patch.object(agy, "exec_raw", side_effect=[
                (1, json.dumps({"status": "ERROR", "num_turns": 0, "error": 'unknown agent "qr-minimal"'}), ""),
                (0, json.dumps({"status": "SUCCESS", "response": "OK"}), ""),
            ]) as fb_mock:
                self.assertEqual(agy.wake("gemini-4-hydrogen-low"), "sent")
            self.assertEqual(fb_mock.call_count, 2)
            self.assertNotIn("--agent", fb_mock.call_args_list[1].args[0])
            self.assertNotIn("agent", agy.last_wake_result or {})
            with mock.patch.object(agy, "exec_raw", side_effect=[
                (2, "", "Error: flag provided but not defined: -agent"),
                (0, json.dumps({"status": "SUCCESS", "response": "OK"}), ""),
            ]) as fb_flag_mock:
                self.assertEqual(agy.wake("gemini-4-hydrogen-low"), "sent")
            self.assertEqual(fb_flag_mock.call_count, 2)
            # Never retry when a turn already executed (prevents double-send) or on unrelated flag errors.
            with mock.patch.object(agy, "exec_raw", return_value=(
                1, json.dumps({"status": "ERROR", "num_turns": 1, "error": 'unknown agent "qr-minimal"'}), "",
            )) as no_retry_mock:
                self.assertEqual(agy.wake("gemini-4-hydrogen-low"), "failed")
            self.assertEqual(no_retry_mock.call_count, 1)
            with mock.patch.object(agy, "exec_raw", return_value=(
                2, "", "Error: unknown flag: --foo\nFlags:\n  --agent string  Agent",
            )) as other_flag_mock:
                with self.assertRaises(AmbiguousSend):
                    agy.wake("gemini-4-hydrogen-low")
            self.assertEqual(other_flag_mock.call_count, 1)
            with mock.patch.object(agy, "exec_raw", return_value=(
                1, json.dumps({"status": "ERROR", "response": "unknown agent", "usage": {"input_tokens": 50}}), "",
            )) as resp_no_retry_mock:
                self.assertEqual(agy.wake("gemini-4-hydrogen-low"), "failed")
            self.assertEqual(resp_no_retry_mock.call_count, 1)

    def test_engine_wake_one_and_wake_now_pass_configured_wake_prompt_and_minimal(self):
        class WakePromptDB(FakeDB):
            def __init__(self, account, book=None, wake_prompt="Reply 1"):
                super().__init__(account, book=book)
                self.wake_prompt = wake_prompt

            def execute(self, sql, args=()):
                s = " ".join(sql.split())
                if s == "SELECT key, value FROM console_settings":
                    return FakeCursor([{"key": "wake_prompt", "value": self.wake_prompt}])
                if s.startswith("SELECT id,context FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND target=%s AND state='pending'"):
                    acct, gen, grp = args
                    rows = [dict(a) for a in sorted(self.actions.values(), key=lambda x: x["id"])
                            if (a["account"], a["generation"], a["kind"], a["target"], a["state"]) == (acct, gen, "wake", grp, "pending")]
                    return FakeCursor(rows[:1])
                if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,attempts,attempted_at,context)"):
                    acct, gen, group, key, req, due, created, attempted, ctx = tuple(_unwrap(a) for a in args)
                    self._seq += 1
                    self.actions[self._seq] = {
                        "id": self._seq, "account": acct, "generation": gen, "kind": "wake", "target": group,
                        "event_key": key, "request_id": req, "state": "dispatching", "due_at": due, "expires": None,
                        "created_at": created, "attempts": 1, "attempted_at": attempted, "outcome": None,
                        "context": dict(ctx), "evidence": {},
                    }
                    return FakeCursor([{"id": self._seq}])
                return super().execute(sql, args)

        acc = {
            "name": "codex-prompt-test", "provider": "codex", "runner": profiles.RUNNER, "enabled": True,
            "wake": True, "redeem": True, "poll_seconds": 900, "lead_seconds": 300,
            "targets": None, "identity": {}, "generation": "gen-1", "last_snapshot": None, "due_at": 0,
        }
        now_val = [100]
        reads = [
            _snap(0.0, 200, 0.7, 500000),
            _snap(1.0, None, 0.7, 500000),
            _snap(0.99, 18205, 0.7, 500000),
            _snap(0.98, 2500, 0.7, 500000),
            _snap(0.97, 20500, 0.7, 500000),
        ]
        book = _synced_codex_book(reads[0])
        db = WakePromptDB(acc, book=book, wake_prompt="Reply 1")
        wake_calls = []

        class Client:
            def read(self):
                return copy.deepcopy(reads.pop(0))

            def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
                wake_calls.append((model, effort, service_tier, prompt, minimal))
                self.last_wake_result = {"elapsed_ms": 111, "agent": "qr-minimal", "usage": {"input_tokens": 77, "output_tokens": 2}}
                now_val[0] += 5
                return "sent"

        client = Client()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(profiles, "STATE", Path(tmp)), \
                mock.patch.dict(engine.PROVIDERS, {"codex": lambda profile: client}):
            profiles.Profile(acc["name"]).activate("gen-1")
            cycle = engine.Cycle(db, db.account, "gen-1", client, clock=lambda: now_val[0], book=book)
            cycle.read("poll")
            now_val[0] = 202
            cycle.read("poll")
            cycle.wake_one()
            cycle.schedule()
            auto_action = next(a for a in db.actions.values() if a["kind"] == "wake")
            self.assertEqual(wake_calls[0], ("gpt-6-luna", "low", "default", "Reply 1", True))
            self.assertEqual(auto_action["context"]["prompt"], "Reply 1")
            self.assertEqual(auto_action["context"]["usage"], {"input_tokens": 77, "output_tokens": 2})
            self.assertEqual(auto_action["context"]["agent"], "qr-minimal")

            now_val[0] = 300
            report = engine.wake_now(db, acc["name"], clock=lambda: now_val[0])
            self.assertEqual(wake_calls[1], ("gpt-6-luna", "low", "default", "Reply 1", True))
            self.assertEqual(report["results"][0]["prompt"], "Reply 1")

    def test_rpc_ignores_stray_stdout_lines(self):
        stream = io.StringIO('banner line\n{"id":1,"result":{"ok":true}}\n')
        fake_proc = types.SimpleNamespace(stdout=stream, stdin=io.StringIO())
        rpc = providers.Rpc(fake_proc)
        self.assertEqual(rpc.call("test/ping", {}, timeout=5), {"ok": True})

    def test_console_cookie_fallback_handles_malformed_sibling_cookies(self):
        raw = 'bad_json={"a":1, "b":2}; qr_admin=secret123'
        self.assertEqual(console.extract_cookie(raw, "qr_admin"), "secret123")
        self.assertEqual(console.extract_cookie("qr_admin=clean456", "qr_admin"), "clean456")
        self.assertEqual(console.extract_cookie("other=1", "qr_admin"), "")

    def test_account_opaque_id_and_intuitive_display_naming(self):
        from quota_refresh import probe, sentinel
        sentinel.trim_memory()
        pending_cid = profiles.generate_account_id("codex")
        pending_aid = profiles.generate_account_id("antigravity")
        self.assertRegex(pending_cid, r"^codex_pending_[0-9a-f]{8}$")
        self.assertRegex(pending_aid, r"^antigravity_pending_[0-9a-f]{8}$")

        # Deterministic SHA-256 identity hashes: same identity -> identical ID; different workspace -> distinct ID
        h1 = profiles.canonical_account_id("codex", {"user": "user-123", "workspace": "ws-personal"})
        h2 = profiles.canonical_account_id("codex", {"user": "USER-123", "workspace": "WS-PERSONAL"})
        h_team = profiles.canonical_account_id("codex", {"user": "user-123", "workspace": "ws-team-99"})
        h_agy = profiles.canonical_account_id("antigravity", {"user": "Dev@Example.com"})
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h_team)
        self.assertRegex(h1, r"^codex_[0-9a-f]{16}$")
        self.assertRegex(h_agy, r"^antigravity_[0-9a-f]{16}$")

        self.assertEqual(profiles.normalize_plan_badge("codex", "self_serve_business_usage_based"), "CODEX SEAT")
        self.assertEqual(profiles.normalize_plan_badge("antigravity", "g1-ultra-tier"), "ULTRA")
        self.assertEqual(profiles.normalize_plan_badge("antigravity", "g1-pro-tier"), "PRO")

        pending_disp = profiles.format_account_display({"name": pending_cid, "provider": "codex", "label": "", "identity": {}})
        self.assertIn("Codex · 待授权", pending_disp)
        team_disp = profiles.format_account_display(
            {"name": h_team, "provider": "codex", "label": "主力", "identity": {"user": "u1", "workspace": "ws_1"}},
            {"email": "alice@example.com", "plan": "team", "workspace_name": "CoreOrg"},
        )
        self.assertEqual(team_disp, "主力 (alice@example.com · TEAM (CoreOrg))")

        # Verify manual reset card redemption & plan upgrade are excluded from global reset trigger
        c1 = {"id": "card_a", "status": "available", "expires": 9000, "type": "codexRateLimits"}
        c1_used = {"id": "card_a", "status": "redeemed", "expires": 9000, "type": "codexRateLimits"}
        prev = _snap(0.0, 5000, cards=[c1])
        cur_card = _snap(1.0, None, cards=[c1_used])
        self.assertEqual(probe.detect_unexpected_reset("codex", prev, cur_card, 100, 200)["kind"], "card_reset")

        prev_plus = {**_snap(0.0, 5000), "plan": "plus"}
        cur_pro = {**_snap(1.0, None), "plan": "pro"}
        self.assertEqual(probe.detect_unexpected_reset("codex", prev_plus, cur_pro, 100, 200)["kind"], "plan_change")

        cur_global = _snap(1.0, None, cards=[c1])
        self.assertEqual(probe.detect_unexpected_reset("codex", prev, cur_global, 100, 200)["kind"], "unexpected_reset")

        # Sliding-window fractional decay (+0.8% with unchanged reset_time) must NOT trigger false early reset
        agy_prev = {"groups": {"Gemini": {"windows": {
            "w": {"label": "weekly", "minutes": None, "remaining": 0.5389, "unit": "fraction", "reset": 90000, "disabled": False}
        }, "blocked": False}}, "allowed": True, "plan": "g1-pro-tier"}
        agy_trickle = {"groups": {"Gemini": {"windows": {
            "w": {"label": "weekly", "minutes": None, "remaining": 0.5481, "unit": "fraction", "reset": 90000, "disabled": False}
        }, "blocked": False}}, "allowed": True, "plan": "g1-pro-tier"}
        self.assertIsNone(probe.detect_unexpected_reset("antigravity", agy_prev, agy_trickle, 100, 200))

        # Verify customizable proportional probe backoff & workspace corroboration rules
        self.assertEqual(
            [probe.policy_probe_interval(600, step) for step in range(4)],
            [150, 300, 600, 600],
        )
        self.assertEqual(
            [probe.policy_probe_interval(200, step, min_seconds=60, ratios=[0.2, 0.6]) for step in range(3)],
            [60, 120, 200],
        )
        st = {
            "trigger_workspace": "ws_1",
            "trigger_user": "u1",
            "panel": {"a1": ["ws_1", "TEAM", 9000, "oci", "u2"], "a2": ["ws_2", "PRO", 9000, "oci", "u3"]},
            "excluded": [],
        }
        self.assertFalse(probe._has_independent_corroboration("codex", st, ["a1"]))
        self.assertTrue(probe._has_independent_corroboration("codex", st, ["a2"]))


if __name__ == "__main__":
    unittest.main()
