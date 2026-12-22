"""Replay an offboarded subject's still-valid access through the local handlers."""

from datetime import timedelta
import io
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4
from wsgiref.util import setup_testing_defaults

from azure.core import MatchConditions
from azure.core.exceptions import ResourceModifiedError
from azure.data.tables import UpdateMode
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from scenario import ROOT, utc, write_once
from suspend import change

sys.path.insert(0, str(ROOT))
from services.catalog_mcp.app import create_app as catalog_app
from services.records.app import Decisions, create_app as records_app
from services.shared.entra import DelegatedTokens, GatewayTokens
from services.shared.suspension import suspension_check

RUN = "eg-000000000001"
READ = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_record", "arguments": {"record_id": "R"}}}


class Row(dict):
    def __init__(self, fields, tag):
        super().__init__(fields)
        self.metadata = {"etag": str(tag)}


class LocalRules:
    def __init__(self):
        self.row = None

    def create_entity(self, fields):
        if self.row is not None:
            raise RuntimeError("suspension row already initialized")
        self.row = Row(fields, 1)

    def get_entity(self, partition, row):
        if (partition, row) != (self.row["PartitionKey"], self.row["RowKey"]):
            raise RuntimeError("suspension lookup left its local scope")
        return self.row

    def update_entity(self, fields, *, mode, etag, match_condition):
        if (mode != UpdateMode.REPLACE or match_condition != MatchConditions.IfNotModified
                or etag != self.row.metadata["etag"]):
            raise ResourceModifiedError("stale local control revision")
        self.row = Row(fields, int(etag) + 1)


def request(app, path, token, *, payload=None, gateway=None):
    body = json.dumps(payload).encode() if payload is not None else b""
    environ = {
        "PATH_INFO": path, "HTTP_AUTHORIZATION": "Bearer " + token,
        "REQUEST_METHOD": "POST" if payload is not None else "GET",
        "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }
    if gateway:
        environ["HTTP_X_CATALOG_GATEWAY_AUTHORIZATION"] = "Bearer " + gateway
    setup_testing_defaults(environ)
    status = []

    def start(response_status, headers):
        status.append(int(response_status.split()[0]))

    response = b"".join(app(environ, start))
    return status[0], json.loads(response) if response else None


def local_token_issuer(tenant, key_id):
    issued = utc()
    expiry = issued + timedelta(minutes=10)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"

    def token(subject, audience, caller, **claims):
        return jwt.encode(
            {"aud": audience, "iss": issuer, "tid": tenant, "sub": subject, "oid": subject, "azp": caller,
             "ver": "2.0", "iat": issued, "nbf": issued, "exp": expiry, **claims},
            key, algorithm="RS256", headers={"kid": key_id},
        )

    return token, SimpleNamespace(get_signing_key_from_jwt=lambda _: key.public_key())


def replay(work):
    tenant, catalog, records, client, gateway_client, gateway_oid, departing, control = (
        str(uuid4()) for _ in range(8)
    )
    token, local_key_source = local_token_issuer(tenant, "local-lifecycle")

    catalog_verify = DelegatedTokens(tenant, catalog, client, "Catalog.Invoke")
    records_verify = DelegatedTokens(tenant, records, catalog, "Records.Read")
    gateway_verify = GatewayTokens(tenant, catalog, gateway_client, gateway_oid)
    for verifier in (catalog_verify, records_verify, gateway_verify):
        verifier.keys = local_key_source
    gateway = token(gateway_oid, catalog, gateway_client, idtyp="app", roles=["Gateway.Forward"])
    user_tokens = {subject: token(subject, catalog, client, scp="Catalog.Invoke") for subject in (departing, control)}
    data_tokens = {subject: token(subject, records, catalog, scp="Records.Read") for subject in (departing, control)}

    table = LocalRules()
    initialized = change(table, RUN, "initialize")
    suspended = suspension_check(table, RUN)
    def route(allowed, denied, alias):
        decisions = Decisions(work / (alias + ".sqlite3"))
        origin = records_app(records_verify.verify, allowed, denied, decisions, secrets.token_urlsafe(32),
                             suspended=suspended)
        calls = []

        def downstream(assertion):
            subject = next(subject for subject, value in user_tokens.items() if assertion == value)
            calls.append(subject)
            status, data = request(origin, "/records/R", data_tokens[subject])
            if status not in (200, 403):
                raise RuntimeError(f"unexpected Records response {status}")
            return data.get("record"), data["request_id"]

        service = catalog_app(catalog_verify.verify, downstream, verify_gateway=gateway_verify.verify,
                              suspended=suspended)
        return service, origin, decisions, calls

    service, origin, departing_audit, departing_calls = route(departing, control, "departing")
    other_service, _, control_audit, control_calls = route(control, departing, "control")
    initial, response = request(service, "/mcp", user_tokens[departing], payload=READ, gateway=gateway)
    if initial != 200 or response["result"].get("isError") or departing_audit.counts()["completed"] != 1:
        raise RuntimeError("departing user's baseline read did not succeed")

    blocked = change(table, RUN, "block", kind="subject", value=departing, expected=initialized["etag"])
    if catalog_verify.verify("Bearer " + user_tokens[departing])[0] != departing:
        raise RuntimeError("prior session token is no longer valid for this replay")
    start = utc()
    stale_status, stale_response = request(service, "/mcp", user_tokens[departing], payload=READ, gateway=gateway)
    elapsed_ms = (utc() - start) // timedelta(milliseconds=1)
    if (stale_status != 403 or stale_response != {"error": "suspended"} or len(departing_calls) != 1
            or departing_audit.counts() != {"attempted": 1, "completed": 1}):
        raise RuntimeError("blocked Catalog request reached Records or returned data")

    direct_status, direct_response = request(origin, "/records/R", data_tokens[departing])
    if direct_status != 403 or "record" in direct_response or departing_audit.counts() != {"attempted": 2, "completed": 1}:
        raise RuntimeError("the Records backstop did not deny the valid old downstream token")
    with departing_audit.transaction() as database:
        if database.execute("SELECT outcome FROM decisions ORDER BY sequence").fetchall() != [("allow",), ("deny_suspended",)]:
            raise RuntimeError("Records audit did not attribute the denial to suspension")

    fresh = token(departing, catalog, client, scp="Catalog.Invoke", jti=str(uuid4()))
    fresh_status, _ = request(service, "/mcp", fresh, payload=READ, gateway=gateway)
    control_status, control_response = request(other_service, "/mcp", user_tokens[control], payload=READ, gateway=gateway)
    if (fresh_status != 403 or len(departing_calls) != 1 or control_status != 200
            or control_response["result"].get("isError") or len(control_calls) != 1
            or control_audit.counts() != {"attempted": 1, "completed": 1}):
        raise RuntimeError("fresh blocked credential or unrelated control did not behave as expected")

    return {
        "scope": "local_handlers", "cloud_evidence": False, "baseline_http": initial,
        "unchanged_token_http": stale_status, "fresh_token_http": fresh_status,
        "direct_records_http": direct_status, "control_http": control_status,
        "catalog_forwarded_after_block": len(departing_calls) - 1,
        "departing_records_releases_after_block": departing_audit.counts()["completed"] - 1,
        "initial_control_revision": initialized["etag"], "blocked_control_revision": blocked["etag"],
        "local_replay_ms": elapsed_ms,
    }


def main():
    os.umask(0o077)
    run = "local-offboard-" + uuid4().hex
    with TemporaryDirectory(prefix="gateway-offboard-") as directory:
        report = replay(Path(directory))
    folder = ROOT / "evidence" / run
    folder.mkdir(mode=0o700)
    receipt = folder / "offboarding-replay.json"
    write_once(receipt, {"run": run, **report})
    print(receipt.relative_to(ROOT))


if __name__ == "__main__":
    main()
