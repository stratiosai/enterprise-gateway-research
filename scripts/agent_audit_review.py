"""Review approved APIM and agent audit projections without querying either service."""

from collections import Counter
from hashlib import sha256

import local_scenario
from agent_audit import TOOL_OPERATIONS, hexid, optional_guid, reconcile
from incident_reconcile import reconcile as reconcile_incident
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import guid

REQUIRED = ("binding", "gateway", "audit")
OPTIONAL = ("dependencies", "incident_binding", "incident_packet")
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


def prepare(args):
    if any(getattr(args, name) is None for name in REQUIRED):
        raise ValueError("provide a private binding, gateway projection and audit projection")
    if (args.incident_binding is None) != (args.incident_packet is None):
        raise ValueError("supply both incident binding and packet for end-to-end review")
    sources = {name: bounded_file(getattr(args, name), 8_000_000, private=True)
               for name in (*REQUIRED, *OPTIONAL) if getattr(args, name) is not None}
    data = {name: unique_json(payload) for name, payload in sources.items()}
    fingerprints = {name: sha256(payload).hexdigest() for name, payload in sources.items()}
    audit_run = data["binding"]["run"]
    plan = local_scenario.plan(args.run, args.expires_at, "agent-audit", ("reconcile-approved-projections",),
                               audit_run=audit_run, source_sha256=fingerprints)

    def review(_):
        report = reconcile(data["binding"], data["gateway"]["gateway"], data["audit"], data.get("dependencies", []))
        if "incident_binding" in data:
            report["incident"] = join_incident(data, report)
        matched = Counter(link["gateway_decision"] for link in report["links"] if link["status"] == "matched")
        unresolved = sum(link["status"] != "matched" for link in report["links"])
        return report | {"review_run": args.run, "source_sha256": fingerprints,
                         "matched_allows": matched["allow"], "matched_denials": matched["deny_before_forward"],
                         "unresolved_links": unresolved, "technical_join_complete": unresolved == 0,
                         "live_collection_performed": False}

    return plan, ((NAMES[0], review),)


def main(argv):
    return local_scenario.main(argv, scenario="agent-audit", names=NAMES, prepare=prepare,
                               inputs=(*REQUIRED, *OPTIONAL))
