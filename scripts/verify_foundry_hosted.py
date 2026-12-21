"""Join the native Foundry MCP result to the leased gateway and Records audit."""
from argparse import ArgumentParser
from datetime import timedelta
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace

from export_records import read_run_table
from protected_evidence import (attach_application_spans, collect_sources, exact, policy_scope,
                                policy_span, queries_for, uid)
from scenario import ROOT, RUNS, checkpoint_once, digest, lab_cost, read, utc


def verify_tool(receipt, trial):
    response = trial["response"]
    calls = [item for item in response["output"] if item["type"] == "mcp_call"]
    if (trial["run"] != receipt["run"] or trial["case_reference"] != receipt["case_reference"]
            or trial["subject"] != "A" or len(calls) != 1):
        raise ValueError("expected exactly one native MCP call by the approved hosted caller")
    call = calls[0]
    contents = call.get("output") or ""
    if (call.get("name") != "read_record" or call.get("server_label") != "catalog"
            or call.get("error") or json.loads(call["arguments"]) != {"record_id": "R"}
            or "synthetic restricted record" not in (contents if isinstance(contents, str) else json.dumps(contents))):
        raise ValueError("Foundry MCP output did not verify the expected record result")
    return response["id"], call["id"]


def verify(manifest, receipt, trial, folder):
    response, call = verify_tool(receipt, trial)
    run = manifest["run"]
    authority = policy_scope(RUNS / run, manifest)
    authority["client"] = uid(receipt["hosted_client"])
    window_start, window_end = [lab_cost.timestamp(trial[key]) for key in ("started", "finished")]
    if not timedelta(0) < window_end - window_start <= timedelta(minutes=3):
        raise ValueError("unexpected Foundry call time range")
    window = f"TimeGenerated between (datetime({window_start.isoformat()}) .. datetime({window_end.isoformat()}))"
    case = uid(receipt["case_reference"])
    environment = authority["environment_label"]
    discover = rf"""ContainerAppConsoleLogs_CL
| where {window} and ContainerAppName_s == '{run}-catalog' and EnvironmentName_s == '{environment}'
| extend d=parse_json(extract(@"(\{{.*\}})\s*$",1,Log_s))
| where tostring(d.attempt_ref) == '{case}' and tostring(d.outcome) == 'allow'
| project rid=tostring(d.gateway_request), catalog=tostring(d.catalog_call), record=tostring(d.record_request)
| take 2"""
    discovery = folder / "discovery"
    discovery.mkdir(mode=0o700)
    options = SimpleNamespace(run=run, output=discovery, attempts=6)

    def select(rows):
        if len(rows["catalog_case"]) != 1:
            raise ValueError("expected one Catalog decision for the exact Foundry case reference")
        return {name: uid(value) for name, value in rows["catalog_case"][0].items() if name in ("rid", "catalog", "record")}

    probe = {key: trial[key] for key in ("run", "started", "finished")}
    link = collect_sources(options, manifest, probe, {"catalog_case": discover}, select)
    records = read_run_table(manifest)
    record = exact(records, "request_id", link["record"], "Foundry call")
    if record["subject"] != "A" or record["outcome"] != "allow":
        raise ValueError("the independently recorded Records decision differs from the tool result")
    options.output = folder / "traces"
    options.output.mkdir(mode=0o700)
    queries = queries_for(probe, manifest, [{"gateway_request": link["rid"]}], environment)

    def reconcile(data):
        policy = exact(data["policy"], "rid", link["rid"], "Foundry call")
        if policy["outcome"] != "allow":
            raise ValueError("APIM did not record an allowed Foundry tool call")
        spans = policy_span(policy, authority, "A", 200, set(), "Foundry call")
        return attach_application_spans([{
            "gateway": link["rid"], "catalog": link["catalog"], "records": link["record"], "outcome": "allow",
        } | spans], data["application_spans"], run)[0]

    joined = collect_sources(options, manifest, probe, {key: queries[key] for key in ("policy", "application_spans")},
                             reconcile)
    return {"run": run, "case_reference": case, "hosted_client": authority["client"], "native_response": response,
            "native_tool_call": call, "records_evidence": record, "trace": joined}


def main():
    os.umask(0o077)
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--agent-receipt", type=Path, required=True)
    parser.add_argument("--native-response", type=Path, required=True)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
            raise ValueError("invalid run")
        manifest = read(RUNS / args.run / "binding.json")
        folder = ROOT / "evidence" / args.run / utc().strftime("foundry-%Y%m%dT%H%M%S%fZ")
        folder.mkdir(mode=0o700, parents=True)
        verified = verify(manifest, read(args.agent_receipt), read(args.native_response), folder)
        checkpoint_once(folder / "verified.json", verified | {
            "agent_sha256": digest(args.agent_receipt), "response_sha256": digest(args.native_response),
        })
        print(str(folder.relative_to(ROOT)))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"Native Foundry evidence incomplete: {error}\n")


if __name__ == "__main__":
    main()
