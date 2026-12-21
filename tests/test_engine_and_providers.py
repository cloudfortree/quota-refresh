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

    class UniqueViolation(Error):
        def __init__(self, constraint_name=""):
            self.diag = types.SimpleNamespace(constraint_name=constraint_name)

    pg.Error = Error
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
    """Minimal in-memory SQL double for Cycle state-machine transitions."""
    def __init__(self, account, book=None):
        self.account = dict(account)
        self.accounts = {account["name"]: self.account}
        self.book = book
        self.snapshots = {}
        self.actions = {}
        self.resets = set()
        self.probe_policies = {}
        self.reset_events = []
        self.event_details = {}
        self._seq = 0

    @contextmanager
    def transaction(self):
        yield

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        args = tuple(_unwrap(a) for a in args)
        if s in ("SELECT * FROM snapshots WHERE id=%s", "SELECT data FROM snapshots WHERE id=%s"):
            row = self.snapshots.get(args[0])
            return FakeCursor([dict(row)] if row else [])
        if s == "SELECT 1 AS ok FROM accounts WHERE name=%s":
            return FakeCursor([{"ok": 1}] if self.account.get("name") == args[0] else [])
        if s.startswith("SELECT * FROM accounts WHERE name=%s") or s.startswith("SELECT provider,redeem,smart_redeem FROM accounts WHERE name=%s"):
            return FakeCursor([dict(self.account)] if self.account.get("name") == args[0] else [])
        if s.startswith("UPDATE accounts SET plan_tag=%s, probe_priority=%s, min_reset_at=%s WHERE name=%s"):
            plan_tag, prio, min_reset, _ = args
            self.account.update(plan_tag=plan_tag, probe_priority=prio, min_reset_at=min_reset)
            return FakeCursor([])
        if s.startswith("UPDATE snapshots SET data = data - 'models' WHERE id=%s"):
            sid = args[0]
            if sid in self.snapshots and isinstance(self.snapshots[sid].get("data"), dict):
                d = dict(self.snapshots[sid]["data"])
                d.pop("models", None)
                self.snapshots[sid]["data"] = d
            return FakeCursor([])
        if s.startswith("UPDATE snapshots SET data=%s WHERE id=%s"):
            data, sid, acct, gen, owner = args
            if (sid in self.snapshots and self.account["last_snapshot"] == sid and self.account["name"] == acct == owner
                    and self.snapshots[sid]["generation"] == gen):
                self.snapshots[sid]["data"] = data
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET label=%s,enabled=%s,wake=%s,redeem=%s,smart_redeem=%s"):
            keys = (
                "label", "enabled", "wake", "redeem", "smart_redeem",
                "poll_seconds", "min_poll_seconds", "accel_ratio", "lead_seconds", "targets",
            )
            self.account.update(zip(keys, args[:-1]))
            self.account["due_at"] = 0
            return FakeCursor([])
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
            return FakeCursor([dict(self.book)] if self.book else [])
        if s.startswith("SELECT * FROM snapshots WHERE account=%s AND generation=%s AND reason<>'manual_check' AND id<%s"):
            acct_n, gen_n, sid_n = args
            cands = [r for r in self.snapshots.values()
                     if r["account"] == acct_n and r["generation"] == gen_n
                     and r["reason"] != "manual_check" and r["id"] < sid_n]
            cands.sort(key=lambda r: r["id"], reverse=True)
            return FakeCursor([cands[0]] if cands else [])
        if s.startswith("INSERT INTO snapshots"):
            self._seq += 1
            account, gen, at, reason, data = args
            self.snapshots[self._seq] = {"id": self._seq, "account": account, "generation": gen,
                                         "at": at, "reason": reason, "data": data}
            return FakeCursor([{"id": self._seq}])
        if s.startswith("INSERT INTO window_resets"):
            if args in self.resets:
                return FakeCursor([])
            self.resets.add(args)
            return FakeCursor([{"reset_at": args[-1]}])
        if s.startswith("UPDATE accounts SET generation=%s"):
            gen, ident, plan_tag, prio, min_reset, sid, seen, name = args
            self.account.update(
                generation=gen, identity=ident, plan_tag=plan_tag, probe_priority=prio,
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
            row["wake_models"] = dict(wm)
            if name == self.account.get("name"):
                self.account["wake_models"] = dict(wm)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET probe_state=%s WHERE name=%s"):
            ps, name = args
            row = self.accounts.get(name, self.account)
            row["probe_state"] = dict(ps)
            if name == self.account.get("name"):
                self.account["probe_state"] = dict(ps)
            return FakeCursor([])
        if s.startswith("UPDATE accounts SET due_at=%s WHERE name=%s"):
            self.account["due_at"] = args[0]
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
            rows = [dict(a) for a in self.actions.values()
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "redeem" and a["state"] == "verify"]
            return FakeCursor(rows)
        if s.startswith("SELECT outcome,attempted_at FROM actions"):
            acct, gen, target, cutoff = args
            rows = [a for a in self.actions.values() if (a["account"], a["generation"], a["kind"], a["target"])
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
            rows = [dict(a) for a in sorted(self.actions.values(), key=lambda x: x["id"], reverse=True)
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
                "context": dict(ctx), "evidence": {},
            }
            return FakeCursor([])
        if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,expires,context) VALUES(%s,%s,'redeem'"):
            acct, gen, card_id, key, req, due, created, expiry, ctx_patch, eligibility = args
            patch = dict(ctx_patch) if isinstance(ctx_patch, dict) else {}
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
                "context": dict(patch), "evidence": {},
            }
            return FakeCursor([])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND state IN ('dispatching','observe')" in s:
            rows = [dict(a) for a in self.actions.values()
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "wake" and a["state"] in ("dispatching", "observe")]
            return FakeCursor(rows)
        if s.startswith("UPDATE actions SET state=%s,outcome=%s,evidence=%s,due_at=%s WHERE id=%s"):
            state, outcome, ev, due, aid = args
            self.actions[aid].update(state=state, outcome=outcome, evidence=ev, due_at=due)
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
            rows = [dict(a) for a in sorted(self.actions.values(), key=lambda x: (x["expires"] is None, x["expires"], x["id"]))
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem"
                    and a["state"] in ("pending", "dispatching") and a["due_at"] <= at
                    and (auto or (a["state"] == "dispatching" and a["outcome"] == "uncertain"))]
            return FakeCursor(rows[:1])
        if s.startswith("SELECT due_at FROM actions WHERE account=%s AND generation=%s") and "id<>%s" in s:
            name, gen, aid = args
            rows = [a for a in self.actions.values() if a["account"] == name and a["generation"] == gen
                    and a["kind"] == "redeem" and a["id"] != aid and a["state"] in ("dispatching", "verify")]
            return FakeCursor(sorted(rows, key=lambda a: a["due_at"])[:1])
        if s.startswith("UPDATE actions SET due_at=%s,context=%s WHERE id=%s"):
            due, ctx, aid = args
            self.actions[aid].update(due_at=due, context=dict(ctx))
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
                     attempted_at=at, due_at=due, expires=exp, outcome="uncertain", context=dict(ctx))
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='dispatching',request_id=%s"):
            req, at, due, ctx, aid = args
            a = self.actions[aid]
            a.update(state="dispatching", request_id=req, attempts=a["attempts"] + 1,
                     attempted_at=at, due_at=due, outcome="uncertain", context=dict(ctx))
            return FakeCursor([])
        if s.startswith("INSERT INTO actions(account,generation,kind,target,event_key,request_id,state, due_at,created_at,expires,attempts"):
            acct, gen, card_id, key, req, due, created, expiry, attempted, ctx = args
            self._seq += 1
            self.actions[self._seq] = {
                "id": self._seq, "account": acct, "generation": gen, "kind": "redeem", "target": card_id,
                "event_key": key, "request_id": req, "state": "dispatching", "due_at": due, "expires": expiry,
                "created_at": created, "attempts": 1, "attempted_at": attempted, "outcome": "uncertain",
                "context": dict(ctx), "evidence": {},
            }
            return FakeCursor([{"id": self._seq}])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='redeem' AND event_key=%s" in s:
            acct, gen, key = args
            rows = [dict(a) for a in self.actions.values()
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "redeem" and a["event_key"] == key]
            return FakeCursor(rows[:1])
        if s.startswith("UPDATE actions SET state='verify',outcome='observed_redeemed',context=%s WHERE id=%s"):
            ctx, aid = args
            self.actions[aid].update(state="verify", outcome="observed_redeemed", context=dict(ctx))
            return FakeCursor([])
        if s.startswith("SELECT id,state,outcome,context,evidence FROM actions WHERE account=%s"):
            acct, gen, grp = args
            rows = [dict(a) for a in sorted(self.actions.values(), key=lambda x: x["id"], reverse=True)
                    if a["account"] == acct and a["generation"] == gen and a["kind"] == "wake" and a["target"] == grp]
            return FakeCursor(rows[:1])
        if s.startswith("SELECT state,outcome,evidence FROM actions WHERE id=%s"):
            row = self.actions.get(args[0])
            return FakeCursor([dict(row)] if row else [])
        if s.startswith("UPDATE actions SET state=%s,outcome=%s,due_at=%s WHERE id=%s"):
            state, outcome, due, aid = args
            self.actions[aid].update(state=state, outcome=outcome, due_at=due)
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='done',evidence=%s WHERE id=%s"):
            ev, aid = args
            self.actions[aid].update(state="done", evidence=ev)
            return FakeCursor([])
        if "FROM actions WHERE account=%s AND generation=%s AND kind='wake' AND state='pending' ORDER BY id" in s:
            rows = [dict(a) for a in sorted(self.actions.values(), key=lambda x: x["id"])
                    if a["account"] == args[0] and a["generation"] == args[1]
                    and a["kind"] == "wake" and a["state"] == "pending"]
            return FakeCursor(rows)
        if s.startswith("UPDATE actions SET state='dispatching',attempts=attempts+1"):
            at, due, ctx, aid = args
            a = self.actions[aid]
            a.update(state="dispatching", attempts=a["attempts"] + 1, attempted_at=at, due_at=due, context=dict(ctx))
            return FakeCursor([])
        if s.startswith("UPDATE actions SET state='observe',outcome=%s, context=COALESCE(context,'{}'::jsonb) || %s::jsonb WHERE id=%s"):
            outcome, patch, aid = args
            patch_dict = getattr(patch, "obj", patch)
            a = self.actions[aid]
            ctx = dict(a.get("context") or {})
            ctx.update(patch_dict or {})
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
            self.actions[aid].update(context=dict(ctx), due_at=due)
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
            for row in self.actions.values():
                if row["account"] == account and row["kind"] == "wake" and row["state"] == "pending" and row["target"] not in targets:
                    row.update(state="closed", outcome="target_removed")
            return FakeCursor([])
        if "UPDATE actions SET state='closed'" in s:
            return FakeCursor([])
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
            return FakeCursor([dict(row)])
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
        if s.startswith("UPDATE probe_policies SET state=%s, last_probe_at=%s WHERE provider=%s"):
            st, at_val, prov = args
            self.probe_policies[prov].update(state=dict(st), last_probe_at=at_val)
            return FakeCursor([])
        if s.startswith("UPDATE probe_policies SET state=%s WHERE provider=%s"):
            st, prov = args
            self.probe_policies[prov]["state"] = dict(st)
            return FakeCursor([])
        if (s.startswith("SELECT name, COALESCE(identity->>")
                or s.startswith("SELECT name,runner,min_reset_at FROM accounts")
                or s.startswith("SELECT name,runner FROM accounts")):
            prov = args[0]
            rows = [a for a in self.accounts.values() if a.get("enabled") and not a.get("trashed_at") and a["provider"] == prov]
            if "name<>%s" in s:
                _, trigger, cutoff, trig_ws, trig_plan, limit = args
                rows = [a for a in rows if a["name"] != trigger and a.get("status") in ("ready", "retry")
                        and a.get("probe_priority") == 0 and (a.get("min_reset_at") or 0) > cutoff]
                rows.sort(key=lambda a: (
                    ((a.get("identity") or {}).get("workspace", "")).lower() == (trig_ws or ""),
                    (a.get("plan_tag") or "") == (trig_plan or ""),
                    a["probe_priority"],
                    a.get("last_seen") is None,
                    a.get("last_seen"),
                    a["name"],
                ))
                return FakeCursor([
                    dict(
                        a,
                        ws=(a.get("identity") or {}).get("workspace", ""),
                        usr=(a.get("identity") or {}).get("user", ""),
                    )
                    for a in rows[:limit]
                ])
            if "min_reset_at>" in s:
                _, cutoff, excluded = args
                return FakeCursor([a for a in rows if a["name"] not in excluded and a.get("status") in ("ready", "retry")
                                   and a.get("probe_priority") is not None and (a.get("min_reset_at") or 0) > cutoff])
            return FakeCursor([a for a in rows if a["name"] in args[1]])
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
                    and a.get("probe_priority") is not None and (a.get("min_reset_at") or 0) > cutoff]
            if s.startswith("SELECT MAX"):
                return FakeCursor([{"seen": max((a["last_seen"] for a in rows if a["last_seen"] is not None), default=None),
                                    "due": min((a["due_at"] for a in rows), default=None)}])
            return FakeCursor(sorted(rows, key=lambda a: (a["probe_priority"], a["last_seen"] is None,
                                                          a["last_seen"], a["name"]))[:1])
        if s.startswith("INSERT INTO global_reset_events"):
            self.reset_events.append(copy.deepcopy(args))
            event_id = len(self.reset_events)
            if "RETURNING id" in s:
                self.event_details[event_id] = (args[-2], copy.deepcopy(args[-1]))
            return FakeCursor([{"id": event_id}])
        if s.startswith("UPDATE global_reset_events SET affected_accounts=%s"):
            affected, names, event_id = args
            self.event_details[event_id][1]["settled_accounts"] = list(names)
            self.event_details[event_id] = (affected, self.event_details[event_id][1])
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
    def fleet(self, count, *, probe_seconds=600, min_probe_seconds=60, accel_ratios=(0.25, 0.5), reset_at=20000):
        rows = [{
            "name": f"a{i:02d}", "provider": "codex", "runner": f"r{i % 2}", "generation": "g1",
            "enabled": True, "status": "ready", "wake": True, "redeem": False, "targets": None,
            "identity": {"user": f"u{i}", "workspace": f"w{i}"}, "plan_tag": "PRO", "probe_priority": 0,
            "min_reset_at": reset_at, "last_seen": 100 + i, "due_at": 9000,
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
        self.previous = {r["name"]: _snap(0.4, reset_at, workspace=r["identity"]["workspace"]) for r in rows}

    @property
    def state(self):
        return self.db.probe_policies["codex"]["state"]

    def record(self, index, at, snap=None):
        from quota_refresh.db import snapshot_summary_fields
        name = f"a{index:02d}"
        row = self.db.accounts[name]
        doc = snap if snap is not None else self.previous[name]
        due = probe.on_snapshot_recorded(self.db, row, self.previous[name], doc, row["last_seen"], at)
        plan, priority, reset = snapshot_summary_fields("codex", doc, at)
        row.update(plan_tag=plan, probe_priority=priority, min_reset_at=reset, last_seen=at)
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
        # Same-second wake settles immediately to 'done' without 90s extra polling!
        self.assertEqual(wakes, [("gpt-6-luna", "low", "default")])
        self.assertIsNotNone(res["wake"])
        self.assertEqual(res["wake"]["state"], "done")
        self.assertEqual(res["wake"]["outcome"], "sent")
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
        reads = [s1, s2, s3]
        wakes = []

        class ExtClient:
            def read(self):
                return reads.pop(0)

            def wake(self, model, effort="low", service_tier="default"):
                wakes.append(model)
                return "sent"

        cyc = engine.Cycle(db, acc, "g1", ExtClient(), clock=lambda: 1000, book=book)
        cyc.read("poll")
        self.assertEqual(len(db.actions), 0)
        cyc.read("poll")
        cyc.wake_one()
        self.assertEqual(wakes, ["gpt-6-luna"])
        wake_act = next(a for a in db.actions.values() if a["kind"] == "wake")
        self.assertIn("redeemed", wake_act["context"]["signals"])
        self.assertEqual(wake_act["state"], "done")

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
