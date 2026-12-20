"""Shared Azure Table approval and write-commit storage for the synthetic Records operation."""
import re
import time
from uuid import uuid4

from azure.core import MatchConditions
from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.data.tables import TableTransactionError, UpdateMode

from services.records.approved_write import (
    AlreadyCommitted, ApprovalDenied, identifier, verify_approver,
)


class WriteContention(RuntimeError):
    """The caller can retry the original intent and approval."""


class TableApprovalStore:
    def __init__(self, client, run, clock=time.time):
        if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
            raise ValueError("expected a disposable run partition")
        self.client = client
        self.run = run
        self.clock = clock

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

    def execute(self, intent, nonce):
        approval = self.find("approval-" + identifier(nonce))
        if approval is None or approval["IntentHash"] != intent.intent_hash:
            raise ApprovalDenied("the approval does not match the current identity and command")
        commit_key = "commit-" + intent.operation_id
        # A rejected transaction has made no write. Re-read after conflicts before retrying.
        for _ in range(4):
            if committed := self.find(commit_key):
                if committed["Nonce"] != nonce:
                    raise AlreadyCommitted("this business operation has already committed")
                return committed["ReceiptId"]

            record = self.client.get_entity(self.run, "record")
            etag = record.metadata.get("etag")
            if not etag or etag == "*":
                raise RuntimeError("record version is unavailable")
            now = self.clock()
            if approval["ExpiresAt"] <= now:
                # A competing caller may have committed after the initial receipt read.
                if committed := self.find(commit_key):
                    if committed["Nonce"] != nonce:
                        raise AlreadyCommitted("this business operation has already committed")
                    return committed["ReceiptId"]
                raise ApprovalDenied("approval expired before execution")
            receipt = str(uuid4())
            actions = [
                ("create", self.entity(commit_key, Nonce=nonce, ReceiptId=receipt, CommittedAt=float(now))),
                ("update", self.entity("record", Status=intent.status, Commits=record["Commits"] + 1),
                 {"mode": UpdateMode.REPLACE, "etag": etag, "match_condition": MatchConditions.IfNotModified}),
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
