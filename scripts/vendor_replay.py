"""Compare the adapter with an independent per-user synthetic vendor ACL."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import sys
from uuid import uuid4

import local_scenario
from lifecycle_replay import local_token_issuer, request
from scenario import ROOT

sys.path.insert(0, str(ROOT))
from services.catalog_mcp.app import send
from services.catalog_mcp.vendor import (
    APPROVED_SCHEMAS, CONTRACT, CONTRACT_REVISION, DELEGATED_SCOPE, HEALTH_TOOL,
    RECORD_ID, RECORD_TOOL, WORKLOAD_ROLE, create_app,
)
from services.records.app import Decisions
from services.shared.entra import DelegatedTokens, Forbidden, Unauthorized, WorkloadTokens

NAME = "vendor-entitlements"
REPORT = "vendor-entitlements.json"
SOURCE_SCOPE = "Source.Record.Read"
DOCUMENT = {"id": RECORD_ID, "summary": "synthetic restricted summary", "private_metadata": "source-only"}


def replay(work):
    tenant, adapter, browser, workload_client, principal, source, user_a, user_b = (str(uuid4()) for _ in range(8))
    issue, keys = local_token_issuer(tenant, "vendor-fixture")
    user = DelegatedTokens(tenant, adapter, browser, DELEGATED_SCOPE)
    workload = WorkloadTokens(tenant, adapter, workload_client, principal, WORKLOAD_ROLE)
    direct = DelegatedTokens(tenant, source, browser, SOURCE_SCOPE)
    through_adapter = DelegatedTokens(tenant, source, adapter, SOURCE_SCOPE)
    for validator in (user, workload, direct, through_adapter):
        validator.keys = keys
    users = {"A": user_a, "B": user_b}
    aliases = {subject: name for name, subject in users.items()}
    caller_tokens = {name: issue(subject, adapter, browser, scp=DELEGATED_SCOPE) for name, subject in users.items()}
    source_tokens = {name: issue(subject, source, browser, scp=SOURCE_SCOPE) for name, subject in users.items()}
    workload_token = issue(principal, adapter, workload_client, roles=[WORKLOAD_ROLE], idtyp="app")
    consent = {(subject, browser) for subject in users.values()}
    source_acl = {user_a}
    direct_log = Decisions(work / "direct.sqlite3")
    adapter_log = Decisions(work / "adapter.sqlite3")
    exchanges = Decisions(work / "exchanges.sqlite3")
    preconditions = Decisions(work / "preconditions.sqlite3")
    provider_revision = CONTRACT_REVISION
    provider_tools = deepcopy(CONTRACT["tools"])
    advance_after_discovery = False

    def source_app(verify, ledger, *, requires_revision=False):
        def serve(environ, start):
            if environ["PATH_INFO"] != f"/records/{RECORD_ID}" or environ["REQUEST_METHOD"] != "GET":
                return send(start, "404 Not Found")
            try:
                subject, _ = verify(environ.get("HTTP_AUTHORIZATION", ""))
            except Unauthorized:
                return send(start, "401 Unauthorized")
            except Forbidden:
                return send(start, "403 Forbidden")
            if requires_revision and environ.get("HTTP_IF_MATCH") != f'"{provider_revision}"':
                preconditions.append(str(uuid4()), aliases.get(subject, "other"), "deny_contract_revision")
                return send(start, "412 Precondition Failed")
            allowed = subject in source_acl
            ledger.append(str(uuid4()), aliases.get(subject, "other"), "allow" if allowed else "deny_source_acl")
            return send(start, "200 OK", DOCUMENT) if allowed else send(start, "403 Forbidden")
        return serve

    original = source_app(direct.verify, direct_log)
    via_source = source_app(through_adapter.verify, adapter_log, requires_revision=True)

    def exchange(assertion):
        nonlocal provider_revision
        subject, _, client = user.verify_with_client("Bearer " + assertion)
        if (subject, client) not in consent:
            raise Forbidden("source consent is no longer active")
        exchanges.append(str(uuid4()), aliases[subject], "allow")
        if advance_after_discovery:
            provider_revision = "vendor-fixture-advanced-during-call"
        return issue(subject, source, adapter, scp=SOURCE_SCOPE)

    discovery_calls = Decisions(work / "discovery.sqlite3")

    def discover():
        discovery_calls.append(str(uuid4()), "adapter", "allow")
        request_id = str(uuid4())
        return provider_revision, [{
            "request_id": request_id,
            "cursor": None,
            "response": {"jsonrpc": "2.0", "id": request_id, "result": {"tools": deepcopy(provider_tools)}},
        }]

    def read_sensitive(credential, record_id, revision):
        def call_with_revision(environ, start):
            return via_source({**environ, "HTTP_IF_MATCH": f'"{revision}"'}, start)

        status, record = request(call_with_revision, f"/records/{record_id}", credential)
        if status == 403:
            return None
        if status != 200:
            raise ValueError("vendor read failed")
        return record

    def read_health(revision):
        if revision != provider_revision:
            raise ValueError("vendor refused the old contract revision")
        return "ready"

    app = create_app(user.verify_with_client, workload.verify, lambda subject, client: (subject, client) in consent,
                     exchange, read_sensitive, read_health, discover=discover)

    def call(credential, tool, arguments):
        return request(app, "/mcp", credential, payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                        "params": {"name": tool, "arguments": arguments}})

    def compare(name):
        direct_status, direct_result = request(original, f"/records/{RECORD_ID}", source_tokens[name])
        adapter_status, adapter_result = call(caller_tokens[name], RECORD_TOOL, {"record_id": RECORD_ID})
        expected = 200 if name == "A" else 403
        if direct_status != expected or adapter_status != direct_status:
            raise RuntimeError("adapter did not preserve the vendor's per-user decision")
        if expected == 200:
            public_fields = {key: direct_result[key] for key in ("id", "summary")}
            if adapter_result["result"]["structuredContent"] != public_fields:
                raise RuntimeError("adapter returned a different record or unapproved vendor fields")
        elif direct_result is not None or adapter_result is not None:
            raise RuntimeError("the denied subject received vendor data")
        return {"direct_http": direct_status, "adapter_http": adapter_status}

    with ThreadPoolExecutor(max_workers=2) as pool:
        comparisons = dict(zip(users, pool.map(compare, users)))
    if (direct_log.counts() != {"attempted": 2, "completed": 1}
            or adapter_log.counts() != direct_log.counts() or exchanges.counts()["completed"] != 2):
        raise RuntimeError("source ACL and delegated exchanges were not independently recorded")

    source_acl.remove(user_a)
    direct_revoked, _ = request(original, f"/records/{RECORD_ID}", source_tokens["A"])
    adapter_revoked, _ = call(caller_tokens["A"], RECORD_TOOL, {"record_id": RECORD_ID})
    if (direct_revoked, adapter_revoked) != (403, 403):
        raise RuntimeError("the adapter did not honor the updated source ACL")
    source_acl.add(user_a)

    consent.remove((user_a, browser))
    withdrawn, _ = call(caller_tokens["A"], RECORD_TOOL, {"record_id": RECORD_ID})
    direct_after_consent, _ = request(original, f"/records/{RECORD_ID}", source_tokens["A"])
    prohibited, denied_payload = call(workload_token, RECORD_TOOL, {"record_id": RECORD_ID})
    changed_resource, _ = call(caller_tokens["B"], RECORD_TOOL, {"record_id": "other-fixture"})
    health, metadata = call(workload_token, HEALTH_TOOL, {})
    if ((withdrawn, direct_after_consent, prohibited, changed_resource, health) != (403, 200, 403, 403, 200)
            or denied_payload is not None or metadata["result"]["structuredContent"] != {"status": "ready"}
            or adapter_log.counts()["attempted"] != 3 or exchanges.counts()["completed"] != 3):
        raise RuntimeError("a refused adapter request reached the source or returned sensitive content")
    consent.add((user_a, browser))
    provider_tools[0]["inputSchema"]["additionalProperties"] = True
    drift, drift_payload = call(caller_tokens["A"], RECORD_TOOL, {"record_id": RECORD_ID})
    provider_tools[0] = deepcopy(CONTRACT["tools"][0])
    provider_revision = "vendor-fixture-unreviewed"
    revision_drift, revision_payload = call(workload_token, HEALTH_TOOL, {})
    before_unknown = discovery_calls.counts()["attempted"]
    unknown, unknown_payload = call(caller_tokens["A"], "vendor_unreviewed", {})
    if (
        (drift, revision_drift, unknown) != (503, 503, 403)
        or any(payload is not None for payload in (drift_payload, revision_payload, unknown_payload))
        or discovery_calls.counts()["attempted"] != before_unknown
        or adapter_log.counts()["attempted"] != 3 or exchanges.counts()["completed"] != 3
    ):
        raise RuntimeError("contract drift or an unapproved tool crossed the vendor boundary")
    provider_revision = CONTRACT_REVISION
    advance_after_discovery = True
    stale_read, stale_payload = call(caller_tokens["A"], RECORD_TOOL, {"record_id": RECORD_ID})
    if (stale_read != 503 or stale_payload is not None or preconditions.counts()["attempted"] != 1
            or adapter_log.counts()["attempted"] != 3):
        raise RuntimeError("the source did not enforce the revision checked during discovery")
    return {"contract_revision": CONTRACT_REVISION, "schema_drift_http": drift,
            "revision_changed_after_discovery_http": stale_read,
            "revision_drift_http": revision_drift, "unknown_tool_http": unknown,
            "source_mode": "synthetic_provider", "per_user": comparisons, "fixture_acl_parity_verified": True,
            "vendor_acl_verified": False, "direct_after_source_revocation_http": direct_revoked,
            "adapter_after_source_revocation_http": adapter_revoked, "adapter_consent_withdrawn_http": withdrawn,
            "direct_after_adapter_consent_withdrawal_http": direct_after_consent,
            "app_only_sensitive_http": prohibited, "app_only_health_http": health,
            "unapproved_resource_http": changed_resource, "sensitive_source_calls_after_refusal": 0}


def prepare(args):
    approved = local_scenario.plan(args.run, args.expires_at, NAME, ("compare-source-and-adapter-acls",),
                                   permission_model="consented_delegation", delegated_scope=DELEGATED_SCOPE,
                                   delegated_tool=RECORD_TOOL, approved_record=RECORD_ID,
                                   workload_role=WORKLOAD_ROLE, workload_tool=HEALTH_TOOL,
                                   contract_revision=CONTRACT_REVISION, tool_schemas=APPROVED_SCHEMAS)
    return approved, ((REPORT, replay),)


def main(argv):
    return local_scenario.main(argv, scenario=NAME, names=(REPORT,), prepare=prepare)
