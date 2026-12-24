"""Transactional approval and idempotency for the synthetic record write."""

from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import NamedTuple
from uuid import UUID, uuid4

ACTION = "set_status"
DESTINATION = "synthetic:records:R"
STATUSES = {"ready", "reviewed"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    nonce TEXT PRIMARY KEY,
    intent_hash TEXT NOT NULL,
    approver TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS record (
    destination TEXT PRIMARY KEY,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS committed_writes (
    operation_id TEXT PRIMARY KEY,
    nonce TEXT NOT NULL UNIQUE REFERENCES approvals(nonce),
    receipt_id TEXT NOT NULL UNIQUE,
    committed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS write_audit_config (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    queue_limit INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS write_policy (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    revision INTEGER NOT NULL,
    expires_at REAL NOT NULL,
    allow_writes INTEGER NOT NULL CHECK (allow_writes IN (0, 1))
);
"""


class ApprovalDenied(ValueError):
    pass


class AlreadyCommitted(ValueError):
    pass


class AuditQueueFull(RuntimeError):
    pass


class WritePolicyUnavailable(RuntimeError):
    pass


class WriteAuditEvent(NamedTuple):
    receipt_id: str
    operation_id: str
    action: str
    committed_at: float


def identifier(value):
    key = UUID(value)
    if not key.int or str(key) != value:
        raise ValueError("expected a canonical nonzero UUID")
    return value


def verify_approver(intent, approver, lifetime):
    if identifier(approver) == intent.subject or type(lifetime) is not int or not 1 <= lifetime <= 300:
        raise ApprovalDenied("an independent approver and a bounded lifetime are required")


def validate_policy_lease(expected_revision, lifetime, allow_writes):
    if (type(expected_revision) is not int or expected_revision < 0 or type(lifetime) is not int
            or not 1 <= lifetime <= 300 or type(allow_writes) is not bool):
        raise ValueError("invalid write policy revision or lease")


def validate_audit_queue_limit(limit):
    if limit is not None and (type(limit) is not int or not 1 <= limit <= 1000):
        raise ValueError("audit queue limit must be between 1 and 1000")


@dataclass(frozen=True)
class Intent:
    subject: str
    client: str
    operation_id: str
    action: str
    destination: str
    status: str

    def __post_init__(self):
        for value in (self.subject, self.client, self.operation_id):
            identifier(value)
        if self.action != ACTION or self.destination != DESTINATION or self.status not in STATUSES:
            raise ValueError("write outside the synthetic operation contract")

    @classmethod
    def from_request(cls, subject, client, body):
        if not isinstance(body, dict) or set(body) != {"operation_id", "action", "destination", "arguments"}:
            raise ValueError("invalid write request shape")
        arguments = body["arguments"]
        if not isinstance(arguments, dict) or set(arguments) != {"status"} or not isinstance(arguments["status"], str):
            raise ValueError("write outside the synthetic operation contract")
        return cls(subject, client, body["operation_id"], body["action"], body["destination"], arguments["status"])

    @property
    def intent_hash(self):
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        return sha256(canonical).hexdigest()


class ApprovalStore:
    def __init__(self, path, clock=time.time, *, audit_queue_limit=None, require_write_policy=False):
        self.path = Path(path)
        self.clock = clock
        self.require_write_policy = require_write_policy
        validate_audit_queue_limit(audit_queue_limit)
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if self.path.is_symlink() or not self.path.is_file() or self.path.stat().st_mode & 0o077:
                raise ValueError("approval database must be a private file")
        else:
            os.close(descriptor)
        with self.transaction() as database:
            database.executescript(SCHEMA)
        with self.transaction(write=True) as database:
            database.execute("INSERT OR IGNORE INTO record VALUES (?, ?)", (DESTINATION, "unreviewed"))
            if audit_queue_limit is not None:
                database.execute("INSERT OR IGNORE INTO write_audit_config VALUES (1, ?)", (audit_queue_limit,))
                database.execute("CREATE TABLE IF NOT EXISTS write_audit_outbox ("
                                 "receipt_id TEXT PRIMARY KEY REFERENCES committed_writes(receipt_id), "
                                 "operation_id TEXT NOT NULL, action TEXT NOT NULL, committed_at REAL NOT NULL)")
            config = database.execute("SELECT queue_limit FROM write_audit_config").fetchone()
            if (config[0] if config else None) != audit_queue_limit:
                raise ValueError("audit queue limit differs from the stored configuration")
        self.audit_queue_limit = audit_queue_limit

    @contextmanager
    def transaction(self, *, write=False):
        with closing(sqlite3.connect(self.path, timeout=3)) as database, database:
            database.execute("PRAGMA foreign_keys = ON")
            if write:
                database.execute("BEGIN IMMEDIATE")
            yield database

    def approve(self, intent, approver, lifetime):
        verify_approver(intent, approver, lifetime)
        nonce = str(uuid4())
        with self.transaction(write=True) as database:
            database.execute("INSERT INTO approvals VALUES (?, ?, ?, ?)",
                             (nonce, intent.intent_hash, approver, self.clock() + lifetime))
        return nonce

    def set_write_policy(self, *, expected_revision, lifetime, allow_writes):
        """Install an operator-provided lease in the local synthetic policy store."""
        validate_policy_lease(expected_revision, lifetime, allow_writes)
        with self.transaction(write=True) as database:
            row = database.execute("SELECT revision FROM write_policy").fetchone()
            if (row[0] if row else 0) != expected_revision:
                raise ValueError("write policy revision changed")
            revision = expected_revision + 1
            database.execute("INSERT INTO write_policy VALUES (1, ?, ?, ?) ON CONFLICT(slot) DO UPDATE "
                             "SET revision = excluded.revision, expires_at = excluded.expires_at, "
                             "allow_writes = excluded.allow_writes",
                             (revision, self.clock() + lifetime, allow_writes))
        return revision

    def execute(self, intent, nonce):
        identifier(nonce)
        with self.transaction(write=True) as database:
            approved = database.execute("SELECT intent_hash, expires_at FROM approvals WHERE nonce = ?",
                                        (nonce,)).fetchone()
            if approved is None or approved[0] != intent.intent_hash:
                raise ApprovalDenied("the approval does not match the current identity and command")
            now = self.clock()
            policy = database.execute("SELECT expires_at, allow_writes FROM write_policy").fetchone()
            if (policy is None and self.require_write_policy) or (policy is not None and policy[0] <= now):
                raise WritePolicyUnavailable("the current write policy lease is missing or expired")
            if policy is not None and not policy[1]:
                raise ApprovalDenied("the current write policy suspends writes")
            committed = database.execute(
                "SELECT nonce, receipt_id FROM committed_writes WHERE operation_id = ?", (intent.operation_id,)
            ).fetchone()
            if committed:
                if committed[0] != nonce:
                    raise AlreadyCommitted("this business operation has already committed")
                return committed[1]
            if approved[1] <= now:
                raise ApprovalDenied("approval expired before execution")
            config = database.execute("SELECT queue_limit FROM write_audit_config").fetchone()
            if (config[0] if config else None) != self.audit_queue_limit:
                raise ValueError("audit queue limit differs from the stored configuration")
            if self.audit_queue_limit is not None:
                waiting, = database.execute("SELECT COUNT(*) FROM write_audit_outbox").fetchone()
                if waiting >= self.audit_queue_limit:
                    raise AuditQueueFull("the durable write audit queue is full")
            receipt = str(uuid4())
            changed = database.execute("UPDATE record SET status = ? WHERE destination = ?",
                                       (intent.status, intent.destination))
            if changed.rowcount != 1:
                raise RuntimeError("the approved synthetic record is unavailable")
            database.execute("INSERT INTO committed_writes VALUES (?, ?, ?, ?)",
                             (intent.operation_id, nonce, receipt, now))
            if self.audit_queue_limit is not None:
                database.execute("INSERT INTO write_audit_outbox VALUES (?, ?, ?, ?)",
                                 WriteAuditEvent(receipt, intent.operation_id, intent.action, now))
            return receipt

    def deliver_pending_audit(self, send):
        """Send a snapshot of queued events. The sink must deduplicate by receipt ID."""
        if self.audit_queue_limit is None:
            raise ValueError("write audit outbox is disabled")
        with self.transaction() as database:
            pending = database.execute("SELECT * FROM write_audit_outbox ORDER BY rowid").fetchall()
        delivered = 0
        for row in pending:
            event = WriteAuditEvent(*row)
            if send(event) != event.receipt_id:
                raise ValueError("audit sink acknowledgement differs from the sent receipt")
            with self.transaction(write=True) as database:
                delivered += database.execute("DELETE FROM write_audit_outbox WHERE receipt_id = ?",
                                              (event.receipt_id,)).rowcount
        return delivered

    def evidence(self):
        with self.transaction() as database:
            commits, = database.execute("SELECT COUNT(*) FROM committed_writes").fetchone()
            status, = database.execute("SELECT status FROM record WHERE destination = ?", (DESTINATION,)).fetchone()
        return {"commits": commits, "record_status": status}

    def committed_receipt(self, operation_id):
        with self.transaction() as database:
            row = database.execute("SELECT receipt_id FROM committed_writes WHERE operation_id = ?",
                                   (identifier(operation_id),)).fetchone()
        return row[0] if row else None
