"""Shared Azure Table approval and write-commit storage for the synthetic Records operation."""
import math
import re
import time
from uuid import uuid4

from azure.core import MatchConditions
from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.data.tables import TableTransactionError, UpdateMode

from services.records.approved_write import (
    AlreadyCommitted, ApprovalDenied, AuditQueueFull, WriteAuditEvent, WritePolicyUnavailable, identifier,
    validate_audit_queue_limit, validate_policy_lease, verify_approver,
)

POLICY_FIELDS = {"PolicyRevision", "PolicyExpiresAt", "AllowWrites"}


class WriteContention(RuntimeError):
    """The caller can retry the original intent and approval."""


class TableApprovalStore:
    def __init__(self, client, run, clock=time.time, *, require_write_policy=False, audit_queue_limit=None):
        if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
            raise ValueError("expected a disposable run partition")
        self.client = client
        self.run = run
        self.clock = clock
        self.require_write_policy = require_write_policy
        validate_audit_queue_limit(audit_queue_limit)
        self.audit_queue_limit = audit_queue_limit

    def entity(self, key, **fields):
        return {"PartitionKey": self.run, "RowKey": key, **fields}

    def find(self, key):
        try:
            return self.client.get_entity(self.run, key)
        except ResourceNotFoundError as error:
            if error.error_code == "TableNotFound":
                raise
            return None

    def initialize(self):
        """Seed the synthetic row once without resetting a previously initialized run."""
        record = self.entity("record", Status="unreviewed", Commits=0)
        if self.audit_queue_limit is not None:
            record.update(AuditQueueLimit=self.audit_queue_limit, AuditDelivered=0)
        try:
            self.client.create_entity(record)
        except ResourceExistsError:
            self.audit_delivery_cursor(self.client.get_entity(self.run, "record"))

    def audit_delivery_cursor(self, record):
        if record.get("AuditQueueLimit") != self.audit_queue_limit:
            raise ValueError("audit queue limit differs from the stored configuration")
        if self.audit_queue_limit is None:
            if "AuditDelivered" in record:
                raise ValueError("audit delivery cursor has no queue configuration")
            return None
        cursor = record.get("AuditDelivered")
        if (type(record["AuditQueueLimit"]) is not int or type(cursor) is not int or cursor < 0
                or not 0 <= record["Commits"] - cursor <= self.audit_queue_limit):
            raise ValueError("invalid audit delivery cursor")
        return cursor

    def approve(self, intent, approver, lifetime):
        verify_approver(intent, approver, lifetime)
        nonce = str(uuid4())
        self.client.create_entity(self.entity("approval-" + nonce, IntentHash=intent.intent_hash,
                                              Approver=approver, ExpiresAt=float(self.clock() + lifetime)))
        return nonce

    def set_write_policy(self, *, expected_revision, lifetime, allow_writes):
        validate_policy_lease(expected_revision, lifetime, allow_writes)
        record = self.client.get_entity(self.run, "record")
        etag = record.metadata.get("etag")
        if not etag or etag == "*":
            raise WritePolicyUnavailable("record version is unavailable")
        if record.get("PolicyRevision", 0) != expected_revision:
            raise ValueError("write policy revision changed")
        revision = expected_revision + 1
        update = self.entity("record", PolicyRevision=revision, PolicyExpiresAt=float(self.clock() + lifetime),
                             AllowWrites=allow_writes)
        self.client.update_entity(update, mode=UpdateMode.MERGE, etag=etag,
                                  match_condition=MatchConditions.IfNotModified)
        return revision

    def check_write_policy(self, record, now):
        fields = POLICY_FIELDS.intersection(record)
        if not fields and not self.require_write_policy:
            return
        if fields != POLICY_FIELDS:
            raise WritePolicyUnavailable("the current write policy lease is missing or incomplete")
        expires = record["PolicyExpiresAt"]
        revision = record["PolicyRevision"]
        allowed = record["AllowWrites"]
        if (type(expires) not in (int, float) or not math.isfinite(expires) or expires <= now
                or type(revision) is not int or revision < 1 or type(allowed) is not bool):
            raise WritePolicyUnavailable("the current write policy lease is invalid or expired")
        if not allowed:
            raise ApprovalDenied("the current write policy suspends writes")

    def execute(self, intent, nonce):
        approval = self.find("approval-" + identifier(nonce))
        if approval is None or approval["IntentHash"] != intent.intent_hash:
            raise ApprovalDenied("the approval does not match the current identity and command")
        commit_key = "commit-" + intent.operation_id
        # A rejected transaction has made no write. Re-read after conflicts before retrying.
        for _ in range(4):
            record = self.client.get_entity(self.run, "record")
            etag = record.metadata.get("etag")
            if not etag or etag == "*":
                raise RuntimeError("record version is unavailable")
            committed = self.find(commit_key)
            now = self.clock()
            self.check_write_policy(record, now)
            delivered = self.audit_delivery_cursor(record)
            if committed:
                if committed["Nonce"] != nonce:
                    raise AlreadyCommitted("this business operation has already committed")
                return committed["ReceiptId"]

            if approval["ExpiresAt"] <= now:
                # A competing caller may have committed after the initial receipt read.
                if committed := self.find(commit_key):
                    self.check_write_policy(self.client.get_entity(self.run, "record"), self.clock())
                    if committed["Nonce"] != nonce:
                        raise AlreadyCommitted("this business operation has already committed")
                    return committed["ReceiptId"]
                raise ApprovalDenied("approval expired before execution")
            sequence = record["Commits"] + 1
            if delivered is not None and sequence - delivered > self.audit_queue_limit:
                raise AuditQueueFull("the durable write audit queue is full")
            receipt = str(uuid4())
            actions = [
                ("create", self.entity(commit_key, Nonce=nonce, ReceiptId=receipt, CommittedAt=float(now))),
                ("update", self.entity("record", Status=intent.status, Commits=sequence),
                 {"mode": UpdateMode.MERGE, "etag": etag, "match_condition": MatchConditions.IfNotModified}),
            ]
            if delivered is not None:
                actions.append(("create", self.entity(f"audit-{sequence}", ReceiptId=receipt, OperationId=intent.operation_id,
                                                      Action=intent.action, CommittedAt=float(now))))
            try:
                self.client.submit_transaction(actions)
            except TableTransactionError as error:
                if error.status_code not in (409, 412):
                    raise
            else:
                return receipt
        raise WriteContention("retry the same approved operation")

    def deliver_pending_audit(self, send):
        """Drain the pending snapshot. The sink must deduplicate by receipt ID."""
        if self.audit_queue_limit is None:
            raise ValueError("write audit outbox is disabled")
        record = self.client.get_entity(self.run, "record")
        cursor = self.audit_delivery_cursor(record)
        count = 0
        for sequence in range(cursor + 1, record["Commits"] + 1):
            record = self.client.get_entity(self.run, "record")
            current = self.audit_delivery_cursor(record)
            if current >= sequence:
                continue
            if current != sequence - 1:
                raise ValueError("audit delivery cannot skip a pending event")
            entity = self.find(f"audit-{sequence}")
            if entity is None:
                raise WriteContention("audit delivery changed concurrently or its event is missing")
            record_tag, event_tag = record.metadata.get("etag"), entity.metadata.get("etag")
            if not record_tag or not event_tag or "*" in (record_tag, event_tag):
                raise ValueError("audit delivery entity versions are unavailable")
            event = WriteAuditEvent(entity["ReceiptId"], entity["OperationId"], entity["Action"], entity["CommittedAt"])
            if send(event) != event.receipt_id:
                raise ValueError("audit sink acknowledgement differs from the sent receipt")
            actions = [
                ("update", self.entity("record", AuditDelivered=sequence),
                 {"mode": UpdateMode.MERGE, "etag": record_tag, "match_condition": MatchConditions.IfNotModified}),
                ("delete", self.entity(f"audit-{sequence}"),
                 {"etag": event_tag, "match_condition": MatchConditions.IfNotModified}),
            ]
            try:
                self.client.submit_transaction(actions)
            except TableTransactionError as error:
                if error.status_code not in (404, 409, 412):
                    raise
                raise WriteContention("audit acknowledgement changed concurrently, retry delivery") from error
            count += 1
        return count

    def evidence(self):
        row = self.client.get_entity(self.run, "record")
        return {"commits": row["Commits"], "record_status": row["Status"]}

    def committed_receipt(self, operation_id):
        row = self.find("commit-" + identifier(operation_id))
        return row["ReceiptId"] if row else None
