"""Rehearse an app-only health permission and isolate the user Records route."""

from concurrent.futures import ThreadPoolExecutor
import sqlite3
import sys
from uuid import uuid4

import local_scenario
from scenario import ROOT, utc
from lifecycle_replay import LocalRules, local_token_issuer, request
from suspend import change

sys.path.insert(0, str(ROOT))
from services.catalog_mcp.background import Grant, ROLE, TOOL, create_app
from services.records.app import Decisions, create_app as create_records
from services.shared.entra import DelegatedTokens, WorkloadTokens
from services.shared.suspension import suspension_check

NAME = "background-workload"
REPORT = "workload-identity.json"
SPONSOR = "00000000-0000-4000-8000-000000000001"
CALL_BUDGET = 2


def replay(work, run, expires_at):
    tenant, audience, client, principal, records, catalog, subject_a, subject_b = (
        str(uuid4()) for _ in range(8)
    )
    token, keys = local_token_issuer(tenant, "local-background")
    verify = WorkloadTokens(tenant, audience, client, principal, ROLE)
    verify_records = DelegatedTokens(tenant, records, catalog, "Records.Read")
    verify.keys = verify_records.keys = keys
    bearer = token(principal, audience, client, roles=[ROLE], idtyp="app")
    grant = Grant(SPONSOR, expires_at, CALL_BUDGET)
    clock = [utc()]
    store = LocalRules()
    initial = change(store, run, "initialize")
    suspended = suspension_check(store, run)
    budget_ledger = Decisions(work / "background-actions.sqlite3")
    records_ledger = Decisions(work / "records.sqlite3")
    records_app = create_records(verify_records.verify, subject_a, subject_b, records_ledger, uuid4().hex)

    def reserve(limit):
        # BEGIN IMMEDIATE makes the count and grant one local decision.
        try:
            with budget_ledger.transaction() as database:
                database.execute("BEGIN IMMEDIATE")
                count, = database.execute("SELECT count(*) FROM decisions").fetchone()
                if count >= limit:
                    return False
                database.execute("INSERT INTO decisions(utc, request_id, subject, outcome) VALUES (?, ?, ?, ?)",
                                 (utc().isoformat(), str(uuid4()), "workload", "allow"))
                return True
        except sqlite3.Error as error:
            raise OSError("local execution budget unavailable") from error

    app = create_app(verify.verify, grant, reserve, suspended, now=lambda: clock[0])

    def call(*, credential=bearer, tool=TOOL["name"], arguments=None):
        return request(app, "/mcp", credential, payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                         "params": {"name": tool, "arguments": arguments or {}}})

    listed, catalogue = request(app, "/mcp", bearer, payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    if listed != 200 or catalogue["result"]["tools"] != [TOOL] or budget_ledger.counts()["completed"]:
        raise RuntimeError("background discovery exposed a different tool or used the call budget")
    status, body = call()
    if (status != 200 or body["result"]["content"] != [{"type": "text", "text": "synthetic-health: ready"}]
            or budget_ledger.counts()["completed"] != 1):
        raise RuntimeError("the workload did not complete the approved background action")
    prohibited, _ = call(tool="read_record", arguments={"record_id": "R"})
    direct, response = request(records_app, "/records/R", bearer)
    wrong_role, _ = call(credential=token(principal, audience, client, roles=["Gateway.Forward"], idtyp="app"))
    extra_role, _ = call(credential=token(principal, audience, client, roles=[ROLE, "Gateway.Forward"], idtyp="app"))
    user_token, _ = call(credential=token(subject_a, audience, client, roles=[ROLE], scp="Catalog.Invoke"))
    wrong_principal, _ = call(credential=token(str(uuid4()), audience, client, roles=[ROLE], idtyp="app"))
    if ((prohibited, direct, wrong_role, extra_role, user_token, wrong_principal) != (403, 401, 403, 403, 403, 403)
            or "record" in response or budget_ledger.counts()["completed"] != 1 or records_ledger.counts()["completed"]):
        raise RuntimeError("the workload escaped its role, audience or approved tool")

    blocked = change(store, run, "block", kind="client", value=client, expected=initial["etag"])
    revoked, _ = call()
    if revoked != 403 or budget_ledger.counts()["completed"] != 1:
        raise RuntimeError("the independent revocation did not stop the still-valid workload token")
    change(store, run, "release", kind="client", value=client, expected=blocked["etag"])
    clock[0] = grant.expires_at
    expired, _ = call()
    clock[0] = utc()
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = [pool.submit(call) for _ in range(2)]
        restored, exhausted = sorted(future.result()[0] for future in outcomes)
    if ((expired, restored, exhausted) != (403, 200, 429)
            or budget_ledger.counts()["completed"] != grant.max_calls):
        raise RuntimeError("grant expiry, restoration or execution budget did not verify")

    return {"source_mode": "signed_local_fixture", "role": ROLE, "allowed_tool": TOOL["name"],
            "workload_http": status, "prohibited_tool_http": prohibited, "direct_user_records_http": direct,
            "wrong_role_http": wrong_role, "extra_role_http": extra_role, "delegated_user_http": user_token,
            "wrong_principal_http": wrong_principal, "last_slot_concurrent_http": [restored, exhausted],
            "revoked_still_valid_http": revoked, "expired_grant_http": expired, "restored_http": restored,
            "budget_exhausted_http": exhausted, "budget_max_calls": grant.max_calls,
            "completed_background_actions": budget_ledger.counts()["completed"],
            "user_records_released": records_ledger.counts()["completed"], "fixture_sponsor": grant.sponsor,
            "grant_expires_at": grant.expires_at.isoformat(),
            "token_exchange_performed": False, "vendor_acl_verified": False}


def prepare(args):
    approved = local_scenario.plan(args.run, args.expires_at, NAME, ("replay-isolated-workload",),
                                   sponsor=SPONSOR, role=ROLE, allowed_tool=TOOL["name"], invocation_budget=CALL_BUDGET)
    expiry = local_scenario.lab_cost.timestamp(approved["expires_at"])
    return approved, ((REPORT, lambda work: replay(work, args.run, expiry)),)


def main(argv):
    return local_scenario.main(argv, scenario=NAME, names=(REPORT,), prepare=prepare)
