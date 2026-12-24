"""Collect metadata-only Application Gateway access rows for the three marked stream attempts."""

import argparse
from datetime import timedelta
import json
from pathlib import Path
import re
import time

from lab_cost import timestamp
from protected_stage import EDGE_STAGE, cloud_preflight, outputs
from scenario import RUNS, az, checkpoint_once, guid, rg_scope, run_lock, utc
from transport import marked_stream_path, target
from verify_edge_lab import edge_binding
from verify_sse_path import load_private
from verify_transport_path import require
from verify_transport_runtime import ATTEMPTS


def access_query(probe, binding, now):
    start, finish = (timestamp(probe[key]) for key in ("started_utc", "finished_utc"))
    url = binding["listener_host"]
    endpoint = target(probe["url"])
    require(probe["run"] == binding["run"] and probe["fixture_scope"] == "remote"
            and probe["edge_marked"] is True and endpoint.hostname == url
            and endpoint.path == "/transport/mcp"
            and timedelta() < finish - start <= timedelta(hours=1)
            and timedelta() <= now - finish <= timedelta(hours=4),
            "stream probe differs from the reviewed private edge or its collection window")
    paths = {marked_stream_path(endpoint.path, probe[case]["request_id"]) for case in ATTEMPTS}
    require(len(paths) == len(ATTEMPTS), "stream markers are not distinct")
    expressions = ", ".join(json.dumps(path) for path in sorted(paths))
    edge_id = binding["edge_id"]
    query = f"""AGWAccessLogs
| where TimeGenerated between (datetime({start.isoformat()}) .. datetime({(finish + timedelta(seconds=60)).isoformat()}))
| where _ResourceId =~ '{edge_id}'
| where OriginalRequestUriWithArgs in ({expressions})
| project uri=OriginalRequestUriWithArgs, resource_id=_ResourceId, listener=ListenerName,
          host=OriginalHost, method=HttpMethod, tls=SslProtocol, waf_mode=WafMode, waf_policy_id=WafPolicyId,
          status=HttpStatus, origin_status=ServerStatus, origin_routed=ServerRouted,
          event_utc=TimeGenerated, transaction_id=TransactionId
| take 4"""
    return query, paths


def workspace_for_edge(manifest, binding, categories, fetch=az):
    require(binding["edge_id"].lower() ==
            (rg_scope(manifest) + "/providers/Microsoft.Network/applicationGateways/" + manifest["run"] + "-employee").lower(),
            "Application Gateway is outside the lab")
    diagnostic_id = binding["edge_id"] + "/providers/Microsoft.Insights/diagnosticSettings/edge-access-and-firewall"
    diagnostic = fetch(manifest, "rest", "--method", "get", "--url",
                       "https://management.azure.com" + diagnostic_id + "?api-version=2021-05-01-preview")
    properties = diagnostic["properties"]
    workspace_id = properties["workspaceId"]
    workspace_pattern = (rf"/subscriptions/{re.escape(manifest['subscription_id'])}/resourceGroups/[a-z0-9_.()-]+"
                         r"/providers/Microsoft.OperationalInsights/workspaces/[a-z0-9-]+")
    require(diagnostic["id"].lower() == diagnostic_id.lower()
            and workspace_id.lower() == binding["workspace_id"].lower()
            and re.fullmatch(workspace_pattern, workspace_id, re.I)
            and properties["logAnalyticsDestinationType"] == "Dedicated"
            and set(categories) <= {row.get("category") for row in properties["logs"] if row.get("enabled") is True},
            "the approved WAF diagnostic workspace is not configured")
    workspace = fetch(manifest, "rest", "--method", "get", "--url",
                      "https://management.azure.com" + workspace_id + "?api-version=2023-09-01")
    require(workspace["id"].lower() == workspace_id.lower(), "workspace returned a different ARM ID")
    return guid(workspace["properties"]["customerId"])


def collect(manifest, binding, probe, *, attempts, fetch=az, pause=time.sleep):
    require(1 <= attempts <= 12, "select one to twelve log polls")
    query, paths = access_query(probe, binding, utc())
    workspace_customer = workspace_for_edge(manifest, binding, ("ApplicationGatewayAccessLog",), fetch)
    for attempt in range(attempts):
        try:
            rows = fetch(manifest, "monitor", "log-analytics", "query", "--workspace", workspace_customer,
                         "--analytics-query", query, "--timespan", "P1D")
        except ValueError:
            rows = []
        require(isinstance(rows, list) and len(rows) <= len(paths), "duplicate or oversized WAF access result")
        actual = {row["uri"] for row in rows}
        require(len(actual) == len(rows) and actual <= paths, "duplicate or unrelated WAF request")
        if actual == paths:
            for row in rows:
                for field in ("status", "origin_status"):
                    value = row[field]
                    require(type(value) is int or isinstance(value, str) and bool(re.fullmatch(r"0|[1-5][0-9]{2}", value)),
                            "invalid HTTP status in WAF response")
                    row[field] = int(value)
            return rows
        if attempt + 1 < attempts:
            pause(15)
    raise ValueError("the scoped workspace did not return all three WAF access events")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--polls", type=int, default=5)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("invalid lab run alias")
    try:
        directory = RUNS / args.run
        with run_lock(directory):
            manifest, _ = load_private(directory / "binding.json")
            probe, _ = load_private(args.probe)
            require(manifest["run"] == args.run and not (directory / "cleanup.json").exists()
                    and timestamp(manifest["expires_at"]) - utc() > timedelta(seconds=20 * args.polls),
                    "run is closed or the lease does not cover collection")
            cloud_preflight(manifest)
            deployed = outputs(directory, EDGE_STAGE)
            target_binding = edge_binding(manifest, {
                "edge": deployed["employee_edge_proof"], "network": deployed["network_proof"],
            })
            inputs, _ = load_private(directory / f"{EDGE_STAGE}.inputs.json")
            target_binding.update(run=args.run, workspace_id=inputs["employee_edge"]["workspace_id"])
            checkpoint_once(args.out, collect(manifest, target_binding, probe, attempts=args.polls))
        print(args.out)
    except (KeyError, AttributeError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Private WAF collection stopped: {error}.\n")


if __name__ == "__main__":
    main()
