"""Review approved APIM and agent audit projections without querying either service."""

from collections import Counter
from hashlib import sha256
import re

import local_scenario
from agent_audit import TOOL_OPERATIONS, hexid, optional_guid, reconcile
from incident_reconcile import reconcile as reconcile_incident
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import guid
from tenant_readiness import HANDOFFS

REQUIRED = ("binding", "gateway", "audit")
COVERAGE_INPUTS = ("coverage_binding", "regional_review", "tenant_review")
OPTIONAL = ("dependencies", "incident_binding", "incident_packet", *COVERAGE_INPUTS)
NAMES = ("agent-audit.json",)


def join_incident(data, report):
    binding, plan = data["binding"], data["incident_binding"]
    packet = data["incident_packet"]
    if (plan["run"] != binding["run"] or any(timestamp(plan[key]) != timestamp(binding[key])
                                              for key in ("start", "end")) or packet.get("agent")):
        raise ValueError("incident review must use the same run and window and derive agent rows from audit")
    cases = {guid(case["request_id"]): case for case in binding["cases"]}
    gateways = {guid(row["request_id"]): row for row in data["gateway"]["gateway"]}
    edges = {guid(row["request_id"]): row for row in packet["gateway"]}
    attempts = {guid(row["case_ref"]): row for row in plan["attempts"]}
    if (set(gateways) != set(edges) or len(edges) != len(packet["gateway"])
            or len(attempts) != len(plan["attempts"]) or len(attempts) != len(cases)):
        raise ValueError("incident and agent packets must cover the same distinct APIM requests")
    for request, gateway in gateways.items():
        edge = edges[request]
        attempt = attempts[guid(edge["case_ref"])]
        case = cases[request]
        if (guid(attempt["agent_id"]) != guid(case["agent_id"])
                or edge["gateway_id"].lower() != gateway["gateway_id"].lower()
                or hexid(edge["trace_id"], 32) != hexid(gateway["trace_id"], 32)
                or hexid(edge["span_id"], 16) != hexid(gateway["span_id"], 16)
                or any(guid(edge[key]) != guid(gateway[key]) for key in ("actor_id", "client_id"))
                or edge["tool"] != gateway["tool"] or edge["decision"] != gateway["decision"]):
            raise ValueError("incident gateway projection disagrees with the audited APIM request")

    exact = [link for link in report["links"] if link["status"] == "matched"]
    tools = {link["tool_record_id"]: [] for link in exact}
    for row in data["audit"]:
        record_id = optional_guid(row.get("Id") or row.get("id"))
        if row.get("operation") in TOOL_OPERATIONS and record_id in tools:
            tools[record_id].append(row)
    derived = []
    for link in exact:
        request = link["request_id"]
        record_id = link["tool_record_id"]
        matches = tools[record_id]
        if len(matches) != 1:
            raise ValueError("audit tool record is reused across incident evidence")
        derived.append({"run": binding["run"], "utc": matches[0]["createdDateTime"],
                        "source_ref": f"agent-audit:{record_id}", "request_id": request, "status": "matched",
                        "agent_id": cases[request]["agent_id"], "actor_id": cases[request]["actor_id"],
                        "gateway_decision": link["gateway_decision"], "tool_record_id": record_id,
                        "invocation_record_id": link["invocation_record_id"]})
    return reconcile_incident(plan, packet | {"agent": derived})


def bind_coverage(data, fingerprints):
    coverage = data["coverage_binding"]
    lane, tenant = coverage["lane"], guid(coverage["tenant_id"])
    audit = data["binding"]
    if (lane not in ("lab", "corporate") or lane != audit.get("lane") or tenant != guid(audit["tenant_id"])
            or coverage["audit_run"] != audit["run"]):
        raise ValueError("coverage binding differs from the agent audit tenant, lane or run")
    for name, key in (("regional_review", "regional_run"), ("tenant_review", "tenant_run")):
        receipt = data[name]
        if (fingerprints[name] != coverage[name + "_sha256"]
                or not re.fullmatch(r"eg-[a-f0-9]{12}", coverage[key]) or receipt["run"] != coverage[key]
                or guid(receipt["tenant_id"]) != tenant or receipt["lane"] != lane
                or receipt["independent_source_review_required"] is not True):
            raise ValueError(f"{name} differs from the pinned coverage receipt or scope")


def summarize_coverage(data, report):
    regional, tenant = data["regional_review"], data["tenant_review"]
    if set(tenant["handoffs"]) != set(HANDOFFS):
        raise ValueError("tenant review must report all eight owner handoffs")
    ready = sorted(key for key, row in tenant["handoffs"].items() if row["state"] == "ready_for_source_review")
    return {
        "Q06": {"run": data["binding"]["run"], "incident_counts": report["incident"]["counts"],
                "normalized_join_complete": report["incident"]["reconciled"]},
        "Q16": {"run": regional["run"], "workspaces": regional["workspaces"],
                "scoped_queries": regional["scoped_queries"],
                "restricted_reader_refused": regional["restricted_reader_refused"],
                "retention_configuration_verified": regional["retention_configuration_verified"],
                "reviewed_export_matches_projection": regional["reviewed_export_matches_projection"]},
        "Q19": {"run": tenant["run"], "ready_for_source_review": ready,
                "open_handoffs": sorted(set(HANDOFFS) - set(ready)),
                "grant_inventory_unknown": tenant["grant_inventory_unknown"],
                "unapproved_grants_observed": tenant["unapproved_grants_observed"]},
        "independent_source_review_required": True,
    }


def prepare(args, *, archived=None):
    if any(getattr(args, name) is None for name in REQUIRED):
        raise ValueError("provide a private binding, gateway projection and audit projection")
    if (args.incident_binding is None) != (args.incident_packet is None):
        raise ValueError("supply both incident binding and packet for end-to-end review")
    provided = [getattr(args, name, None) is not None for name in COVERAGE_INPUTS]
    if any(provided) and (not all(provided) or args.incident_binding is None):
        raise ValueError("combined review requires all coverage inputs and the incident evidence pair")
    sources = {name: bounded_file(getattr(args, name), 8_000_000, private=True)
               for name in (*REQUIRED, *OPTIONAL) if getattr(args, name, None) is not None}
    data = {name: unique_json(payload) for name, payload in sources.items()}
    fingerprints = {name: sha256(payload).hexdigest() for name, payload in sources.items()}
    stage = "reconcile-approved-projections"
    fields = {"audit_run": data["binding"]["run"], "source_sha256": fingerprints}
    if archived is None:
        plan = local_scenario.plan(args.run, args.expires_at, "agent-audit", (stage,), **fields)
    else:
        if any(archived.get(key) != value for key, value in fields.items()) or archived["stages"] != [stage]:
            raise ValueError("agent audit sources differ from the archived approved plan")
        plan = archived
    if "coverage_binding" in data:
        bind_coverage(data, fingerprints)

    def review(_):
        report = reconcile(data["binding"], data["gateway"]["gateway"], data["audit"], data.get("dependencies", []))
        if "incident_binding" in data:
            report["incident"] = join_incident(data, report)
        if "coverage_binding" in data:
            report["coverage"] = summarize_coverage(data, report)
        matched = Counter(link["gateway_decision"] for link in report["links"] if link["status"] == "matched")
        unresolved = sum(link["status"] != "matched" for link in report["links"])
        return report | {"review_run": args.run, "source_sha256": fingerprints,
                         "matched_allows": matched["allow"], "matched_denials": matched["deny_before_forward"],
                         "unresolved_links": unresolved, "technical_join_complete": unresolved == 0,
                         "live_collection_performed": False}

    return plan, ((NAMES[0], review),)


def replay(args, archived):
    _, checkpoints = prepare(args, archived=archived)
    return {name: step(None) for name, step in checkpoints}


def main(argv):
    return local_scenario.main(argv, scenario="agent-audit", names=NAMES, prepare=prepare,
                               inputs=(*REQUIRED, *OPTIONAL), replay=replay)
