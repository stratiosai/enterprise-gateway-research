"""Match the two lab probe requests to specific APIM decisions, HTTP spans and resource logs."""
import argparse
from hashlib import sha256
import json
import os
import sys
from uuid import uuid4

import incident_reconcile
from collect import check
from lab import ROOT, guid
from verify import require


def read(path):
    return json.loads(path.read_text())


def match(c, run, cases, traces, logs):
    require(c["scope"] == "lab" and len(cases) == 2, "lab pair required")
    group = f"/subscriptions/{guid(c['subscription'])}/resourceGroups/rg-{run}/providers/"
    gateway = (group + f"Microsoft.ApiManagement/service/{run}-apim").lower()
    insights = (group + f"Microsoft.Insights/components/{run}-insights").lower()
    role = cases[0]["expected_role"]
    require(role in ("reader", "analyst"), "unexpected role")
    links = []
    for case, tool in zip(cases, ("hf_repo_info", "hf_models_search")):
        require(case["run"] == run and case["surface"] == "protocol-harness"
                and case["expected_role"] == role and case["tool"] == tool, "wrong case")
        deny = tool == "hf_models_search" and role == "reader"
        expected = 403 if deny else 200
        require(case["http"] == expected and case["protocol_error"] in (None, False)
                and case["client_validated"] is True, "unexpected client response")
        rid = guid(case["request"])
        entries = [e for e in traces if e["rid"].lower() == rid]
        front = [e for e in logs if e["rid"].lower() == rid]
        require(len(front) == 1 and front[0]["gateway"].lower() == gateway
                and str(front[0]["ResponseCode"]) == str(expected), "missing or conflicting gateway log")
        msgs = ["mcp.decision"] if deny else ["mcp.decision", "mcp.transport"]
        require(sorted(e["Message"] for e in entries) == msgs, "unexpected decision or forwarding")
        decision = next(e for e in entries if e["Message"] == "mcp.decision")
        for event in entries:
            require(event["insights"].lower() == insights and event["gateway"].lower() == gateway
                    and guid(event["client"]) == guid(c["client"]) and guid(event["actor"]) == guid(decision["actor"])
                    and guid(event["caseRef"]) == guid(case["case"]) and event["tool"] == tool
                    and event["method"] == "tools/call" and event["policy"] == decision["policy"]
                    and event["policy"] and json.loads(event["roles"]) == ["Mcp." + role.title()],
                    "unmatched identity, policy or request")
            require(event["OperationId"] and event["OperationId"] == decision["OperationId"]
                    and event["ParentId"] and event["ParentId"] == decision["ParentId"]
                    and str(event["ResultCode"]) == str(expected), "missing or inconsistent HTTP span")
        if deny:
            require((decision["verdict"], decision["stage"], decision["reason"]) ==
                    ("deny", "deny_pre_forward", "missing_analyst")
                    and front[0]["BackendResponseCode"] in ("", None, 0, "0", "null"), "unexpected denial")
        else:
            require((decision["verdict"], decision["stage"], decision["reason"]) ==
                    ("allow", "allow_pre_forward", "allowed")
                    and str(front[0]["BackendResponseCode"]) == "200"
                    and any(e["Message"] == "mcp.transport" and str(e["transport"]) == "200" for e in entries),
                    "missing successful transport")
        links.append(dict(request=rid, case=case["case"], operation=decision["OperationId"],
                          span=decision["ParentId"], role=role, actor=decision["actor"],
                          policy=decision["policy"], tool=tool, decision=decision["verdict"]))
    for key in ("actor", "policy"):
        require(links[0][key] == links[1][key], "unexpected change of principal or policy")
    for key in ("case", "request", "span"):
        require(links[0][key] != links[1][key], "reused call identifier")
    return links


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "probe", "collection"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--workspace", default="gateway", help="alias from the collection configuration")
    args = p.parse_args()
    run = check("eg-[a-f0-9]{12}", args.run)
    root = ROOT / "evidence" / run
    probe = root / check("probe-[a-f0-9]{32}", args.probe)
    batch = root / check("collection-[a-f0-9]{32}", args.collection)
    alias = check("[a-z][a-z0-9-]{0,32}", args.workspace)
    c = read(ROOT / ".local/replays" / run / "binding.json")
    index = read(batch / "index.json")
    require(index["run"] == run and index["scope"] == "lab", "wrong collection")
    inputs = []
    for prefix in ("azure-", "apim-"):
        source = prefix + alias
        state = index["sources"][source]
        require(state["status"] == "candidate", "incomplete collection")
        raw = (batch / (source + ".json")).read_bytes()
        require(not state.get("sha256") or state["sha256"] == sha256(raw).hexdigest(),
                "collection rows do not match their evidence digest")
        inputs.append(json.loads(raw))
    links = match(c, run, [read(probe / f"{n}.json") for n in (2, 3)], *inputs)
    out = root / ("matched-" + uuid4().hex + ".json")
    out.write_text(json.dumps(dict(scope="lab", run=run, probe=args.probe, collection=args.collection,
                                   result="gateway transport only", links=links), indent=2))
    print("Two gateway decisions matched. Backend authorization and agent evidence remain separate.", out)


if __name__ == "__main__":
    if sys.argv[1:2] == ["incident"]:
        sys.exit(incident_reconcile.main(sys.argv[2:]))
    main()
