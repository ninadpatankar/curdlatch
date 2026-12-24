"""Policy and audit primitives. Adapter code and local configuration are trusted."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
ZERO = "0" * 64
MAX_JSON_BYTES = 1024 * 1024
TASK_KEYS = {"id", "agent", "action", "classification", "payload", "parent_id"}
RULE_KEYS = {"agent", "action", "adapter", "max_classification", "allowed_fields", "requires_approval"}
APPROVAL_KEYS = {"id", "task_digest", "approver", "expires_at"}

class InputError(ValueError):
    """Malformed operator input."""


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise InputError("input must contain finite JSON values") from exc


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def ident(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None


def exact_keys(value, keys, label, optional=frozenset()):
    if not isinstance(value, dict) or not keys - optional <= set(value) <= keys:
        raise InputError(f"invalid {label} keys")


def parse_time(value):
    try:
        if not isinstance(value, str):
            raise ValueError()
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError()
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError) as exc:
        raise InputError("expiration must be timezone-aware ISO-8601") from exc


def validate_task(task):
    exact_keys(task, TASK_KEYS, "task", {"parent_id"})
    if not all(ident(task[k]) for k in ("id", "agent", "action")):
        raise InputError("invalid task identifier")
    if not isinstance(task["classification"], str) or task["classification"] not in LEVELS:
        raise InputError("invalid data classification")
    if "parent_id" in task and not ident(task["parent_id"]):
        raise InputError("invalid parent id")
    if not isinstance(task["payload"], dict) or not all(isinstance(k, str) for k in task["payload"]):
        raise InputError("payload must be a JSON object")
    canonical(task)
    return task


class Policy:
    def __init__(self, config):
        exact_keys(config, {"trusted_approvers", "rules"}, "policy")
        if not isinstance(config["trusted_approvers"], list) or not all(ident(x) for x in config["trusted_approvers"]):
            raise InputError("invalid trusted approvers")
        self.approvers = frozenset(config["trusted_approvers"])
        if not isinstance(config["rules"], list):
            raise InputError("rules must be a list")
        self.rules = {}
        for rule in config["rules"]:
            exact_keys(rule, RULE_KEYS, "rule")
            if not all(ident(rule[k]) for k in ("agent", "action", "adapter")):
                raise InputError("invalid rule identifiers")
            if not isinstance(rule["max_classification"], str) or rule["max_classification"] not in LEVELS:
                raise InputError("invalid rule classification")
            if type(rule["requires_approval"]) is not bool:
                raise InputError("requires_approval must be boolean")
            if not isinstance(rule["allowed_fields"], list) or not all(ident(x) for x in rule["allowed_fields"]):
                raise InputError("invalid allowed_fields")
            key = (rule["agent"], rule["action"])
            if key in self.rules:
                raise InputError("duplicate rules are ambiguous")
            self.rules[key] = dict(rule)


def validate_approvals(approvals):
    if not isinstance(approvals, list):
        raise InputError("approvals must be a list")
    ids = set()
    for record in approvals:
        exact_keys(record, APPROVAL_KEYS, "approval")
        if not ident(record["id"]) or not ident(record["approver"]):
            raise InputError("invalid approval identifier")
        d = record["task_digest"]
        if not isinstance(d, str) or re.fullmatch("[0-9a-f]{64}", d) is None:
            raise InputError("invalid approval digest")
        parse_time(record["expires_at"])
        if record["id"] in ids:
            raise InputError("duplicate approval id")
        ids.add(record["id"])


class Audit:
    """Local SQLite metadata ledger; hash-chain is tamper-evident, not immutable."""
    def __init__(self, path, *, read_only=False):
        if str(path) in ("", ":memory:") or str(path).startswith("file:"):
            raise InputError("audit database must be an ordinary durable file path")
        try:
            resolved = Path(path).resolve()
            existed = resolved.exists()
            regular = resolved.is_file()
        except (OSError, RuntimeError, ValueError):
            raise InputError("audit database path is invalid") from None
        if read_only and not regular:
            raise InputError("audit database does not exist or is not a file")
        if existed and not regular:
            raise InputError("audit database must be an ordinary file")
        self.db = sqlite3.connect(resolved.as_uri() + "?mode=ro" if read_only else str(resolved),
                                  uri=read_only, isolation_level=None)
        try:
            if not existed:
                self.db.execute("BEGIN IMMEDIATE")
                self.db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)")
                self.db.execute("CREATE TABLE used_approvals (id TEXT PRIMARY KEY)")
                self.db.execute("COMMIT")
            self._require_schema()
        except BaseException:
            self.db.close()
            raise

    def _require_schema(self):
        # A read must never silently initialize an arbitrary caller-supplied DB.
        objects = self.db.execute(
            "SELECT name, type, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
        ).fetchall()
        expected_sql = {
            ("events", "table", "CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)"),
            ("used_approvals", "table", "CREATE TABLE used_approvals (id TEXT PRIMARY KEY)"),
        }
        # SQLite stores the historical IF NOT EXISTS DDL in this canonical form.
        # Only the simulator's own exact schema is supported.
        if set(objects) != expected_sql:
            raise InputError("unrecognized audit database schema")
        expected = {
            "events": [(0,"seq","INTEGER",0,None,1,0),(1,"body","TEXT",1,None,0,0),(2,"hash","TEXT",1,None,0,0)],
            "used_approvals": [(0,"id","TEXT",0,None,1,0)],
        }
        for table, columns in expected.items():
            if self.db.execute(f"PRAGMA table_xinfo({table})").fetchall() != columns:
                raise InputError("unrecognized audit database schema")

    def close(self):
        self.db.close()

    def events(self):
        rows = []
        for seq, body, h in self.db.execute("SELECT seq, body, hash FROM events ORDER BY seq"):
            try:
                if not isinstance(body, str) or not isinstance(h, str) or re.fullmatch("[0-9a-f]{64}", h) is None:
                    raise InputError("invalid audit event")
                event = json.loads(body)
                exact_keys(event, {"id","agent","action","classification","parent_id","at","status","reason","adapter","approval_id","prev"}, "audit event")
                if (not all(ident(event[k]) for k in ("id","agent","action","reason"))
                        or any(event[k] is not None and not ident(event[k]) for k in ("parent_id","adapter","approval_id"))
                        or not isinstance(event["classification"], str) or event["classification"] not in LEVELS
                        or event["status"] not in ("completed","denied","failed")
                        or not isinstance(event["prev"], str) or re.fullmatch("[0-9a-f]{64}", event["prev"]) is None):
                    raise InputError("invalid audit event")
                parse_time(event["at"])
                if canonical(event) != body:
                    raise InputError("noncanonical audit event")
            except (InputError, UnicodeError, RecursionError, TypeError, ValueError, OverflowError):
                raise InputError("invalid audit event") from None
            rows.append((seq,event,h))
        return rows

    def verify(self, expected_head=None):
        previous = ZERO
        for position, (seq, event, h) in enumerate(self.events(), 1):
            if not isinstance(event, dict) or seq != position or event.get("prev") != previous or digest(event) != h:
                raise InputError(f"audit integrity failed at event {position}")
            previous = h
        if expected_head is not None and previous != expected_head:
            raise InputError("audit head does not match trusted checkpoint")
        return previous

    def append(self, event):
        seq, prev = self.db.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone() or (0, ZERO)
        event = dict(event, prev=prev)
        h = digest(event)
        self.db.execute("INSERT INTO events(seq, body, hash) VALUES(?,?,?)", (seq+1, canonical(event), h))
        return h


class Broker:
    def __init__(self, policy: Policy, audit: Audit, adapters: dict[str, Callable], clock=None):
        self.policy = policy
        self.audit = audit
        self.adapters = dict(adapters)
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def dispatch(self, task, approvals=None):
        task = validate_task(task)
        approvals = [] if approvals is None else approvals
        validate_approvals(approvals)
        now = self.clock()
        db = self.audit.db
        db.execute("BEGIN IMMEDIATE")
        try:
            self.audit.verify()
            known = [event for _, event, _ in self.audit.events()]
            # Never expose raw payloads, adapter responses, or exception messages in audit logs.
            base = {k: task[k] for k in ("id", "agent", "action", "classification")}
            base["parent_id"] = task.get("parent_id")
            base["at"] = now.isoformat()
            def finish(status, reason, adapter=None, approval_id=None):
                event = dict(base, status=status, reason=reason, adapter=adapter, approval_id=approval_id)
                h = self.audit.append(event)
                db.execute("COMMIT")
                return {"id": task["id"], "status": status, "reason": reason, "event_hash": h}
            if any(event["id"] == task["id"] for event in known):
                return finish("denied", "duplicate_task")
            if task.get("parent_id") is not None:
                parents = [e for e in known if e["id"] == task["parent_id"] and e["status"] == "completed"]
                if not parents:
                    return finish("denied", "parent_not_completed")
                if LEVELS[task["classification"]] < LEVELS[parents[0]["classification"]]:
                    return finish("denied", "classification_downgrade")
            rule = self.policy.rules.get((task["agent"], task["action"]))
            if rule is None:
                return finish("denied", "no_grant")
            adapter = rule["adapter"]
            if LEVELS[task["classification"]] > LEVELS[rule["max_classification"]]:
                return finish("denied", "classification_exceeds_grant", adapter)
            if not set(task["payload"]) <= set(rule["allowed_fields"]):
                return finish("denied", "payload_fields_outside_grant", adapter)
            if adapter not in self.adapters:
                return finish("denied", "adapter_unavailable", adapter)
            approval_id = None
            if rule["requires_approval"]:
                candidates = [a for a in approvals if a["task_digest"] == digest(task) and a["approver"] in self.policy.approvers and parse_time(a["expires_at"]) > now]
                if not candidates:
                    return finish("denied", "exact_approval_required", adapter)
                if len(candidates) != 1:
                    return finish("denied", "ambiguous_approval", adapter)
                approval_id = candidates[0]["id"]
                if db.execute("SELECT 1 FROM used_approvals WHERE id=?", (approval_id,)).fetchone():
                    return finish("denied", "approval_already_used", adapter)
                db.execute("INSERT INTO used_approvals(id) VALUES(?)", (approval_id,))
            try:
                # JSON round-trip prevents adapters from mutating the original task object.
                self.adapters[adapter](json.loads(canonical(task["payload"])))
            except Exception:
                return finish("failed", "adapter_error", adapter, approval_id)
            return finish("completed", "grant_satisfied", adapter, approval_id)
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def read_json(path):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InputError("duplicate JSON object key")
            result[key] = value
        return result
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(MAX_JSON_BYTES + 1)
        if len(data) > MAX_JSON_BYTES:
            raise InputError("JSON input exceeds 1 MiB")
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(InputError("non-finite JSON value")))
    except InputError:
        raise
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise InputError("cannot read valid JSON input") from exc


def mock_adapter(payload):
    """No provider call, side effect, or data transmission."""
    return None
