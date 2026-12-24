"""Enable metadata-only Azure Monitor diagnostics on a disposable Catalog or transport route."""

import argparse
import json
import os
import re

from protected_stage import TRANSPORT_STAGE, cloud_preflight, cost_check, outputs
from scenario import RUNS, az, checkpoint_once, lab_cost, read, rg_scope, run_lock, utc


def configure(manifest, directory, *, check_only=False, transport=False):
    run = manifest["run"]
    gateway = rg_scope(manifest) + f"/providers/Microsoft.ApiManagement/service/{run}-apim"
    route = "transport" if transport else "catalog"
    stage = TRANSPORT_STAGE if transport else "publish-gateway"
    api = f"{gateway}/apis/{route}"
    deployed = outputs(directory, stage)[route]
    if deployed["gateway_id"].lower() != gateway.lower() or (
            transport and deployed["api_id"].lower() not in {api.lower(), api.lower() + ";rev=1"}):
        raise ValueError("published route or gateway differs from this run")

    def rest(method, path, properties=None, *, version="2024-05-01"):
        arguments = [] if properties is None else ["--body", json.dumps({"properties": properties})]
        return az(manifest, "rest", "--method", method,
                  "--url", f"https://management.azure.com{path}?api-version={version}", *arguments)

    workspace = outputs(directory, "gateway")["workspace_id"]
    settings = rest("get", gateway + "/providers/Microsoft.Insights/diagnosticSettings/protected-read",
                    version="2021-05-01-preview")["properties"]
    if (settings["workspaceId"].lower() != workspace.lower()
            or settings["logAnalyticsDestinationType"] != "Dedicated"
            or {item["category"] for item in settings["logs"] if item["enabled"]}
            != {"GatewayLogs", "GatewayMCPLogs"}):
        raise ValueError("the run's dedicated Azure Monitor routing differs from the approved profile")

    logger_id = gateway + "/loggers/azuremonitor"
    logger = {"loggerType": "azureMonitor", "description": "Disposable lab metadata only", "isBuffered": True}
    message = {"headers": [], "body": {"bytes": 0}}
    pipeline = {"request": message, "response": message}
    diagnostic = {"loggerId": logger_id, "alwaysLog": "allErrors", "logClientIp": False,
                  "sampling": {"samplingType": "fixed", "percentage": 100},
                  "frontend": pipeline, "backend": pipeline}
    for collection, desired in ((gateway + "/loggers", logger),
                                (gateway + "/diagnostics", diagnostic),
                                (api + "/diagnostics", diagnostic)):
        path = collection + "/azuremonitor"
        listed = rest("get", collection)
        if listed.get("nextLink"):
            raise ValueError("unexpected diagnostic list pagination")
        if not any(row["id"].lower() == path.lower() for row in listed["value"]):
            if check_only:
                raise ValueError("staged replay requires the existing metadata-only diagnostics")
            rest("put", path, desired)
        actual = rest("get", path)
        properties = actual["properties"]
        for direction in ("frontend", "backend"):
            if direction in desired:
                for part in ("request", "response"):
                    body = properties[direction][part]["body"]
                    if body.get("sampling") is None:
                        body.pop("sampling", None)
        matches = all(properties.get(key) == value for key, value in desired.items())
        if actual["id"].lower() != path.lower() or not matches:
            raise ValueError("diagnostic readback diverged from the metadata-only settings")
    return {"run": run, "utc": utc().isoformat(), "metadata_only": True, "sampling_percent": 100}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--check-only", action="store_true", help="verify existing metadata-only diagnostics")
    parser.add_argument("--transport", action="store_true", help="use the isolated SSE route")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("invalid run alias")
    directory = RUNS / args.run
    stage = TRANSPORT_STAGE if args.transport else "publish-gateway"
    try:
        with run_lock(directory):
            manifest = read(directory / "binding.json")
            if (manifest["run"] != args.run or lab_cost.timestamp(manifest["expires_at"]) <= utc()
                    or not (directory / f"{stage}.applied.json").is_file()
                    or (directory / "cleanup.json").exists()
                    or (directory / "protected-read/teardown-started.json").exists()):
                raise ValueError("diagnostics require a published route under an active lab lease")
            if args.transport:
                cost_check(directory, manifest)
            cloud_preflight(manifest)
            result = configure(manifest, directory, check_only=args.check_only, transport=args.transport)
            receipt = directory / f"azuremonitor-{utc():%Y%m%dT%H%M%S%fZ}.json"
            checkpoint_once(receipt, result)
        print(json.dumps(result))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Gateway Azure Monitor setup stopped: {error}\n")


if __name__ == "__main__":
    main()
