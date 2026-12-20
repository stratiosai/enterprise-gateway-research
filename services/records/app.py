"""Synthetic records API for the disposable protected-read proof."""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hmac
import json
import logging
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from azure.core.exceptions import AzureError
from opentelemetry.trace import SpanKind, StatusCode

from services.shared.entra import (
    DelegatedTokens, Forbidden, SigningKeysUnavailable, Unauthorized, app_id,
)
from services.shared.tracing import incoming_context, span

RECORD = {"id": "R", "value": "synthetic restricted record"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
    sequence INTEGER PRIMARY KEY,
    utc TEXT NOT NULL,
    request_id TEXT UNIQUE NOT NULL,
    subject TEXT NOT NULL,
    outcome TEXT NOT NULL
)
"""


class Decisions:
    def __init__(self, path):
        self.path = Path(path)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if self.path.is_symlink() or not self.path.is_file() or self.path.stat().st_mode & 0o077:
                raise ValueError("audit database must be a private file")
        else:
            os.close(fd)
        with self.transaction() as database:
            database.execute(SCHEMA)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=3)) as database, database:
            yield database

    def append(self, request_id, subject, outcome):
        with self.transaction() as database:
            database.execute(
                "INSERT INTO decisions(utc, request_id, subject, outcome) VALUES (?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), request_id, subject, outcome),
            )

    def counts(self):
        with self.transaction() as database:
            attempted, allowed = database.execute(
                "SELECT count(*), count(CASE WHEN outcome = 'allow' THEN 1 END) FROM decisions"
            ).fetchone()
        return {"attempted": attempted, "completed": allowed}


def response(start, status, data, *, authenticate=False):
    body = json.dumps(data, separators=(",", ":")).encode()
    headers = [
        ("Content-Type", "application/json"), ("Cache-Control", "no-store"),
        ("Content-Length", str(len(body))),
    ]
    if authenticate:
        headers.append(("WWW-Authenticate", "Bearer"))
    start(status, headers)
    return [body]


def create_app(verify, allowed_subject, denied_subject, decisions, operator_secret, *, suspended=None):
    if allowed_subject == denied_subject:
        raise ValueError("record test subjects must be distinct")
    if not operator_secret.isascii() or len(operator_secret) < 32 or any(
        not character.isalnum() and character not in "-_" for character in operator_secret
    ):
        raise ValueError("use a separate random URL-safe audit credential of at least 32 characters")
    secret = f"Bearer {operator_secret}".encode()

    def dispatch(environ, start):
        path = environ["PATH_INFO"]
        if path not in {"/healthz", "/records/R", "/_audit/counts"}:
            return response(start, "404 Not Found", {"error": "not_found"})
        if environ["REQUEST_METHOD"] != "GET":
            return response(start, "405 Method Not Allowed", {"error": "method_not_allowed"})
        if path == "/healthz":
            return response(start, "200 OK", {"ready": True})
        authorization = environ.get("HTTP_AUTHORIZATION", "")
        if path == "/_audit/counts":
            if not hmac.compare_digest(authorization.encode(), secret):
                return response(start, "401 Unauthorized", {"error": "unauthorized"}, authenticate=True)
            try:
                return response(start, "200 OK", decisions.counts())
            except (sqlite3.Error, AzureError):
                return response(start, "503 Service Unavailable", {"error": "audit_unavailable"})
        with span("records.read", kind=SpanKind.SERVER, context=incoming_context(environ)) as record_span:
            return read_record(authorization, start, record_span)

    def read_record(authorization, start, record_span):
        subject, outcome = "unknown", "deny_invalid_token"
        request_id = str(uuid4())
        record_span.set_attribute("records.request_id", request_id)
        try:
            oid, _ = verify(authorization)
            if oid == allowed_subject:
                subject, outcome = "A", "allow"
                if suspended is not None:
                    try:
                        if suspended(oid, "read_record"):
                            outcome = "deny_suspended"
                    except (AzureError, KeyError, TypeError, ValueError, AttributeError):
                        outcome = "suspension_state_unavailable"
            else:
                subject = "B" if oid == denied_subject else "other"
                outcome = "deny_record_acl"
        except Unauthorized:
            pass
        except Forbidden:
            outcome = "deny_delegation"
        except SigningKeysUnavailable:
            outcome = "signing_keys_unavailable"

        try:
            decisions.append(request_id, subject, outcome)
        except (sqlite3.Error, AzureError):
            record_span.set_status(StatusCode.ERROR)
            record_span.set_attribute("decision.outcome", "audit_unavailable")
            return response(start, "503 Service Unavailable", {"error": "audit_unavailable"})
        record_span.set_attribute("decision.outcome", outcome)
        if outcome == "allow":
            return response(start, "200 OK", {"request_id": request_id, "record": RECORD})
        if outcome == "deny_invalid_token":
            return response(start, "401 Unauthorized", {"error": "unauthorized", "request_id": request_id},
                            authenticate=True)
        if outcome in {"signing_keys_unavailable", "suspension_state_unavailable"}:
            record_span.set_status(StatusCode.ERROR)
            return response(start, "503 Service Unavailable", {"error": "temporarily_unavailable",
                                                               "request_id": request_id})
        return response(start, "403 Forbidden", {"error": "forbidden", "request_id": request_id})

    return dispatch


def from_environment():
    logging.basicConfig(level=logging.INFO)
    tokens = DelegatedTokens(os.environ["LAB_TENANT_ID"], os.environ["RECORDS_APP_ID"],
                             os.environ["CATALOG_APP_ID"], "Records.Read")
    if endpoint := os.getenv("RECORDS_AUDIT_TABLE_ENDPOINT"):
        from services.records.table_audit import managed_decisions
        decisions = managed_decisions(endpoint, os.environ["LAB_RUN"],
                                      app_id(os.environ["RECORDS_AUDIT_CLIENT_ID"]))
    else:
        decisions = Decisions(os.environ["RECORDS_AUDIT_DB"])
    suspended = None
    if endpoint := os.getenv("SUSPENSION_TABLE_ENDPOINT"):
        from services.shared.suspension import managed_check
        suspended = managed_check(endpoint, os.environ["LAB_RUN"], app_id(os.environ["SUSPENSION_CLIENT_ID"]))
    return create_app(tokens.verify, app_id(os.environ["RECORDS_SUBJECT_A"]),
                      app_id(os.environ["RECORDS_SUBJECT_B"]), decisions, os.environ["RECORDS_AUDIT_SECRET"],
                      suspended=suspended)
