"""Review Defender endpoint evidence collected for one approved lab run."""

import argparse
from pathlib import Path
import os

from agent_audit import load_private
from collect import endpoint_queries
from lab_cost import timestamp
from scenario import checkpoint_once


def bridge_matches(process, network):
    if process["DeviceId"] != network["DeviceId"] or network["ActionType"] != "ConnectionSuccess":
        return False
    process_id = process["ProcessUniqueId"]
    network_id = network["InitiatingProcessUniqueId"]
    if process_id and network_id:
        return process_id == network_id
    return (type(process["ProcessId"]) is int and process["ProcessId"] > 0
            and process["ProcessId"] == network["InitiatingProcessId"]
            and bool(process["ProcessCreationTime"])
            and process["ProcessCreationTime"] == network["InitiatingProcessCreationTime"])


def review(config, index, directory, load=load_private):
    rows = {}
    start, end = (timestamp(config[field]) for field in ("start", "end"))
    for source in endpoint_queries(config):
        receipt = index["sources"][source]
        if receipt["status"] not in {"candidate", "no-match"}:
            raise ValueError(f"{source} has no completed source read")
        values, digest = load(directory / (source + ".json"))
        if (not isinstance(values, list) or digest != receipt["sha256"] or len(values) != receipt["rows"] or len(values) > 5000
                or bool(values) != (receipt["status"] == "candidate")):
            raise ValueError(f"{source} differs from the collection receipt")
        if any(not start <= timestamp(row["Timestamp"]) <= end for row in values):
            raise ValueError(f"{source} has rows outside the run window")
        rows[source] = values

    device = config["device"]
    target = config["endpoint"]
    entra = target["entra_device"].lower()
    if (any(row["DeviceId"] != device for key in ("endpoint-health", "endpoint-bridge", "endpoint-egress")
            for row in rows[key]) or any(row["AadDeviceId"].lower() != entra
                                        for key in ("endpoint-health", "endpoint-discovery") for row in rows[key])
            or any(row["AgentId"] != target["local_agent"] for row in rows["endpoint-discovery"])
            or any(row["FileName"].lower() != target["bridge_image"].lower() for row in rows["endpoint-bridge"])):
        raise ValueError("Defender rows differ from the reviewed device, agent or bridge")

    def latest(name):
        observations = rows[name]
        if not observations:
            return {}
        latest_time = max(timestamp(row["Timestamp"]) for row in observations)
        current = [row for row in observations if timestamp(row["Timestamp"]) == latest_time]
        if any(row != current[0] for row in current[1:]):
            raise ValueError(f"{name} has conflicting latest observations")
        return current[0]

    health = latest("endpoint-health")
    agent = latest("endpoint-discovery")
    active_agent = agent.get("LifecycleStatus", "").lower()
    connections = rows["endpoint-egress"]
    processes = rows["endpoint-bridge"]
    matched = sum(1 for network in connections if network["InitiatingProcessCreationTime"]
                  and timestamp(network["InitiatingProcessCreationTime"]) <= timestamp(network["Timestamp"])
                  and sum(bridge_matches(process, network) for process in processes) == 1)
    return {"run": config["run"], "sensor_observed_healthy": health.get("OnboardingStatus") == "Onboarded"
            and health.get("SensorHealthState") == "Active", "agent_snapshot_observed": bool(agent),
            "agent_lifecycle": active_agent or None, "auto_approve_reported": agent.get("AutoApprove"),
            "bridge_process_rows": len(processes), "gateway_connection_rows": len(connections),
            "connections_with_exact_process_match": matched, "per_call_correlation": "unproven"}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "collection", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        config, digest = load_private(args.config)
        index, _ = load_private(args.collection / "index.json")
        if (index["run"], index["scope"], index["config_sha256"]) != (config["run"], "lab", digest):
            raise ValueError("collection is outside the supplied lab binding")
        checkpoint_once(args.out, review(config, index, args.collection))
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        parser.exit(2, f"Endpoint verification stopped: {error}\n")


if __name__ == "__main__":
    main()
