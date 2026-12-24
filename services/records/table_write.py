"""Shared Azure Table approval and write-commit storage for the synthetic Records operation."""
import math
import re
import time
from uuid import uuid4

from azure.core import MatchConditions
from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.data.tables import TableTransactionError, UpdateMode

from services.records.approved_write import (
    AlreadyCommitted, ApprovalDenied, WritePolicyUnavailable, identifier, validate_policy_lease, verify_approver,
)

POLICY_FIELDS = {"PolicyRevision", "PolicyExpiresAt", "AllowWrites"}


class WriteContention(RuntimeError):
    """The caller can retry the original intent and approval."""


class TableApprovalStore:
    def __init__(self, client, run, clock=time.time, *, require_write_policy=False):
        if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
            raise ValueError("expected a disposable run partition")
        self.client = client
        self.run = run
        self.clock = clock
        self.require_write_policy = require_write_policy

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
        try:
            self.client.create_entity(self.entity("record", Status="unreviewed", Commits=0))
        except ResourceExistsError:
            self.client.get_entity(self.run, "record")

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
            receipt = str(uuid4())
            actions = [
                ("create", self.entity(commit_key, Nonce=nonce, ReceiptId=receipt, CommittedAt=float(now))),
                ("update", self.entity("record", Status=intent.status, Commits=record["Commits"] + 1),
                 {"mode": UpdateMode.MERGE, "etag": etag, "match_condition": MatchConditions.IfNotModified}),
            ]
            try:
                self.client.submit_transaction(actions)
            except TableTransactionError as error:
                if error.status_code not in (409, 412):
                    raise
            else:
                return receipt
        raise WriteContention("retry the same approved operation")

    def evidence(self):
        row = self.client.get_entity(self.run, "record")
        return {"commits": row["Commits"], "record_status": row["Status"]}

    def committed_receipt(self, operation_id):
        row = self.find("commit-" + identifier(operation_id))
        return row["ReceiptId"] if row else None
