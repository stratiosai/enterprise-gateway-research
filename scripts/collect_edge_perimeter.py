"""Collect employee ingress access and firewall rows for the three exact allowed and blocked attempts."""

import argparse
from datetime import timedelta
import json
from pathlib import Path
import re
import time

from collect_edge_stream_access import workspace_for_edge
from lab_cost import timestamp
from protected_stage import EDGE_PROFILE, EDGE_STAGE, cloud_preflight, cost_check, outputs
from scenario import RUNS, az, checkpoint_once, guid, read, run_lock, utc
from verify_edge_lab import PROBE_RULE, edge_binding, reconcile
from verify_sse_path import load_private
from verify_transport_path import require


def query(manifest, target, inside, polls, *, fetch=az, pause=time.sleep):
    observed = timestamp(inside["utc"])
    current = utc()
    require(timedelta(0) <= current - observed <= timedelta(hours=1), "outside the WAF collection window")
    success = inside["observed"]
    markers = {success["marker"], success["forwarding_control"]["marker"], success["block_marker"]}
    require(len(markers) == 3 and all(re.fullmatch(r"[a-f0-9]{32}", marker) for marker in markers),
            "expected three separate WAF proof markers")
    paths = {target["probe_path"] + "?edge_proof=" + marker for marker in markers}
    paths_encoded = ", ".join(json.dumps(path) for path in sorted(paths))
    edge_id = target["edge_id"]
    workspace = workspace_for_edge(manifest, target, ("ApplicationGatewayAccessLog", "ApplicationGatewayFirewallLog"), fetch)
    bounds = f"TimeGenerated between (datetime({(observed - timedelta(seconds=70)).isoformat()}) .. datetime({(observed + timedelta(seconds=70)).isoformat()}))"
    access_query = f"""AGWAccessLogs
| where {bounds} and _ResourceId =~ '{edge_id}' and OriginalRequestUriWithArgs in ({paths_encoded})
| project resource_id=_ResourceId, listener=ListenerName, host=OriginalHost, uri=OriginalRequestUriWithArgs,
          status=toint(HttpStatus), origin_status=toint(ServerStatus), origin_routed=ServerRouted,
          method=HttpMethod, tls=SslProtocol, client_ip=ClientIp, utc=TimeGenerated, transaction_id=TransactionId
| take 4"""

    def rows(statement):
        try:
            return fetch(manifest, "monitor", "log-analytics", "query", "--workspace", workspace,
                         "--analytics-query", statement, "--timespan", "PT2H")
        except ValueError:
            return []

    for attempt in range(polls):
        access = rows(access_query)
        actual = {row["uri"] for row in access}
        require(len(actual) == len(access) and actual <= paths, "duplicate or unapproved WAF access rows")
        if actual == paths:
            blocked = next(row for row in access if row["uri"].endswith(success["block_marker"]))
            tx = guid(blocked["transaction_id"])
            firewall_query = f"""AGWFirewallLogs
| where {bounds} and _ResourceId =~ '{edge_id}' and TransactionId =~ '{tx}' and Action =~ 'Blocked'
| project resource_id=_ResourceId, policy_id=PolicyId, rule_id=RuleId, action=Action,
          utc=TimeGenerated, transaction_id=TransactionId | take 2"""
            firewall = rows(firewall_query)
            require(len(firewall) <= 1, "multiple terminal WAF records")
            if firewall:
                for row in access:
                    for field in ("status", "origin_status"):
                        if isinstance(row[field], str) and re.fullmatch(r"0|[1-5][0-9]{2}", row[field]):
                            row[field] = int(row[field])
                require(firewall[0]["rule_id"] == PROBE_RULE, "blocked by a different WAF rule")
                return access, firewall
        if attempt + 1 < polls:
            pause(15)
    raise ValueError("Azure Monitor has not returned all three access events and the block event")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    for name in ("snapshot", "receipts", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--polls", type=int, default=10)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run) or not 1 <= args.polls <= 20:
        parser.error("use a bound run and one to twenty log polls")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            manifest = read(directory / "binding.json")
            require(manifest["run"] == args.run and not (directory / "cleanup.json").exists()
                    and timestamp(manifest["expires_at"]) - utc() > timedelta(seconds=20 * args.polls + 120),
                    "closed run or insufficient time to collect and tear down")
            cost_check(directory, manifest, EDGE_PROFILE)
            cloud_preflight(manifest)
            deployed = outputs(directory, EDGE_STAGE)
            snapshot, snapshot_sha = load_private(args.snapshot)
            require(snapshot == {"edge": deployed["employee_edge_proof"], "network": deployed["network_proof"]},
                    "snapshot differs from the current employee endpoint")
            target = edge_binding(manifest, snapshot)
            target["workspace_id"] = read(directory / f"{EDGE_STAGE}.inputs.json")["employee_edge"]["workspace_id"]
            paths = {plane: args.receipts / f"{plane}.json" for plane in ("control", "inside", "outside")}
            receipts = {plane: load_private(path)[0] for plane, path in paths.items()}
            access, firewall = query(manifest, target, receipts["inside"], args.polls)
            result = reconcile(manifest, snapshot_sha, target, receipts, access, firewall)
            require(result["forwarding_rewrite_runtime_verified"], "the runtime forwarding control is required")
            checkpoint_once(args.out, {"run": args.run, "bindings_sha256": snapshot_sha, "observed": result,
                                      "access": access, "firewall": firewall})
        print(args.out)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Employee perimeter collection stopped: {error}.\n")


if __name__ == "__main__":
    main()
