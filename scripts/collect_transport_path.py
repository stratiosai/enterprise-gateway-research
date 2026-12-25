"""Collect and verify ARM and Log Analytics evidence for a disposable direct or private employee stream."""

import argparse
from datetime import timedelta
from pathlib import Path
import re
import time
from uuid import uuid4
from xml.etree import ElementTree

from collect_edge_stream_access import collect as collect_edge_access
from lab_cost import timestamp
from protected_stage import (
    EDGE_PROFILE, EDGE_STAGE, EDGE_TRANSPORT_STAGE, TRANSPORT_STAGE, cloud_preflight, cost_check, outputs,
)
from scenario import RUNS, az, checkpoint_once, digest, guid, rg_scope, run_lock, run_tags, utc
from verify_edge_lab import LISTENER, edge_binding
from verify_sse_path import load_private, verify as verify_sse
from verify_transport_path import ATTEMPTS, INPUTS, LOG_DELAY, require, verify as verify_path


def targets(manifest, private=None):
    scope, run = rg_scope(manifest), manifest["run"]
    gateway_name = f"{run}-network-apim" if private else f"{run}-apim"
    gateway = f"{scope}/providers/Microsoft.ApiManagement/service/{gateway_name}"
    api = gateway + "/apis/transport"
    ids = {
        "gateway": gateway, "api": api, "operation": api + "/operations/invoke",
        "app": f"{scope}/providers/Microsoft.App/containerApps/{run}-transport",
        "environment": f"{scope}/providers/Microsoft.App/managedEnvironments/{run}-apps",
        "workspace": f"{scope}/providers/Microsoft.OperationalInsights/workspaces/{run}-logs",
        "gateway_diagnostic": gateway + "/providers/Microsoft.Insights/diagnosticSettings/protected-read",
        "url": f"https://{run}-apim.azure-api.net/transport/mcp",
    }

    if private:
        ids.update(environment=f"{scope}/providers/Microsoft.App/managedEnvironments/{run}-stream-apps",
                   workspace=private["workspace_id"],
                   gateway_diagnostic=gateway + "/providers/Microsoft.Insights/diagnosticSettings/employee-stream-gateway",
                   url=f"https://{private['listener_host']}/transport/mcp",
                   gateway_url=f"https://{gateway_name}.azure-api.net/transport/mcp",
                   edge=private["edge_id"], waf=private["waf_id"])
    return ids


def private_binding(directory, manifest):
    edge = outputs(directory, EDGE_STAGE)
    binding = edge_binding(manifest, {"edge": edge["employee_edge_proof"], "network": edge["network_proof"]})
    inputs, _ = load_private(directory / f"{EDGE_TRANSPORT_STAGE}.inputs.json")
    stage, _ = load_private(directory / f"{EDGE_STAGE}.inputs.json")
    settings = inputs["private_edge"]
    workspace = settings["workspace_id"]
    allowed = (rf"/subscriptions/{re.escape(manifest['subscription_id'])}/resourceGroups/[a-z0-9_.()-]+"
               r"/providers/Microsoft.OperationalInsights/workspaces/[a-z0-9-]+")
    require(re.fullmatch(allowed, workspace, re.I) and workspace.lower() == stage["employee_edge"]["workspace_id"].lower()
            and settings["listener_host"] == binding["listener_host"],
            "streaming and WAF inputs must bind the same listener and approved workspace")
    return binding | {"run": manifest["run"], "workspace_id": workspace, "runtime": settings}


def fetch_arm(manifest, identifier, api_version, *, query="", fetch=az):
    url = f"https://management.azure.com{identifier}?api-version={api_version}{query}"
    item = fetch(manifest, "rest", "--method", "get", "--url", url, "--headers", "Accept=application/json")
    if "id" in item:
        require(item["id"].rstrip("/").lower() == identifier.lower(), "Azure returned a different ARM resource")
    return item


def diagnostic_set(manifest, scope, fetch):
    data = fetch_arm(manifest, scope + "/diagnostics", "2024-05-01", fetch=fetch)
    require(not data.get("nextLink") and isinstance(data["value"], list) and len(data["value"]) <= 12,
            "diagnostics inventory is incomplete")
    result = {}
    for item in data["value"]:
        name = item["name"].lower()
        expected = f"{scope}/diagnostics/{name}"
        require(re.fullmatch(r"[a-z0-9_.-]{1,80}", name) and name not in result
                and item["id"].lower() == expected.lower(), "unexpected diagnostics resource")
        result[name] = item
    return result


def runtime_origin(policy, app_name):
    require(isinstance(policy, str) and len(policy) <= 450000
            and not re.search(r"<!\s*(DOCTYPE|ENTITY)", policy, re.I), "invalid policy XML for origin binding")
    root = ElementTree.fromstring(policy)
    backends = root.findall("./inbound/set-backend-service")
    require(len(backends) == 1, "expected one effective Container Apps origin")
    origin = backends[0].get("base-url", "")
    matched = re.fullmatch(rf"https://{re.escape(app_name)}\.([a-z0-9-]+)\.[a-z0-9-]+\.azurecontainerapps\.io", origin)
    require(matched is not None, "the effective backend does not identify the run's environment")
    return origin, matched[1]


def capture(manifest, deployed, *, private=None, fetch=az):
    ids = targets(manifest, private)
    require(deployed["gateway_id"].lower() == ids["gateway"].lower()
            and deployed["api_id"].lower() in {ids["api"].lower(), ids["api"].lower() + ";rev=1"}
            and deployed["runtime_id"].lower() == ids["app"].lower()
            and deployed["url"] == ids["url"] and deployed["operation"] == "invoke",
            "Terraform outputs differ from the reviewed disposable transport lane")

    def read_id(key, version="2024-05-01"):
        item = fetch_arm(manifest, ids[key], version, fetch=fetch)
        require(item["id"].lower() == ids[key].lower(), "a scoped resource readback is missing its ARM ID")
        return item

    gateway = read_id("gateway")
    api = read_id("api")
    operation = read_id("operation")
    app = read_id("app", "2025-01-01")
    # The older managed-environment API omits publicNetworkAccess for the private runtime.
    environment = read_id("environment", "2025-07-01" if private else "2025-01-01")
    workspace = read_id("workspace", "2023-09-01")
    require(all(gateway["tags"].get(key) == expected and app["tags"].get(key) == expected
                and environment["tags"].get(key) == expected and (private or workspace["tags"].get(key) == expected)
                for key, expected in run_tags(manifest).items()), "runtime or telemetry resource is outside the run")
    gateway_url = ids.get("gateway_url", ids["url"])
    require(gateway["sku"]["name"] == ("StandardV2" if private else "Developer")
            and gateway["properties"]["gatewayUrl"].rstrip("/") == gateway_url.removesuffix("/transport/mcp")
            and api["properties"]["apiRevision"] == "1" and api["properties"]["path"] == "transport"
            and api["properties"]["isCurrent"] is True
            and operation["properties"]["method"] == "POST" and operation["properties"]["urlTemplate"] == "/mcp",
            "APIM readback is not the exact active transport operation")
    app_props = app["properties"]
    ingress = app_props["configuration"]["ingress"]
    require((app_props.get("environmentId") or app_props.get("managedEnvironmentId", "")).lower()
            == ids["environment"].lower() and "https://" + ingress["fqdn"] == deployed["origin"],
            "Container Apps origin or managed environment differs from deployment")
    if private:
        props = gateway["properties"]
        env = environment["properties"]
        runtime = private["runtime"]
        require(gateway["sku"]["capacity"] == 1 and props["publicNetworkAccess"] == "Disabled"
                and props["virtualNetworkType"] == "External"
                and props["virtualNetworkConfiguration"]["subnetResourceId"].lower() == runtime["integration_id"].lower()
                and environment["id"].lower() == runtime["environment_id"].lower()
                and env.get("publicNetworkAccess") == "Disabled" and env["vnetConfiguration"]["internal"] is True
                and env["defaultDomain"] == runtime["environment_domain"]
                and ingress["fqdn"] == f"{manifest['run']}-transport.{env['defaultDomain']}",
                "the employee stream no longer uses closed Standard v2 and internal Container Apps")
    customer = guid(workspace["properties"]["customerId"])
    env_logs = environment["properties"]["appLogsConfiguration"]
    monitor = read_id("gateway_diagnostic", "2021-05-01-preview")["properties"]
    require(env_logs["destination"] == "log-analytics"
            and guid(env_logs["logAnalyticsConfiguration"]["customerId"]) == customer
            and monitor["workspaceId"].lower() == ids["workspace"].lower()
            and monitor["logAnalyticsDestinationType"] == "Dedicated"
            and any(row.get("category") == "GatewayLogs" and row.get("enabled") is True for row in monitor["logs"]),
            "gateway and workload logs are not configured for the same approved workspace")
    raw_policy = fetch_arm(manifest, ids["operation"] + "/policies/policy", "2024-05-01",
                           query="&format=xml", fetch=fetch)
    require(raw_policy["id"].lower() == (ids["operation"] + "/policies/policy").lower()
            and raw_policy["properties"]["format"] in {"rawxml", "xml"}, "unexpected operation policy readback")
    policy = raw_policy["properties"]["value"]
    origin, _ = runtime_origin(policy, manifest["run"] + "-transport")
    require(origin == deployed["origin"], "APIM forwards to a different Container Apps origin")
    global_rules = diagnostic_set(manifest, ids["gateway"], fetch)
    api_rules = diagnostic_set(manifest, ids["api"], fetch)
    if private:
        diagnostic = api_rules.get("azuremonitor", {}).get("properties", {})
        require(diagnostic.get("loggerId", "").lower() == (ids["gateway"] + "/loggers/azuremonitor").lower()
                and diagnostic.get("sampling") == {"samplingType": "fixed", "percentage": 100},
                "private transport must send every phase to its Azure Monitor logger")
    effective = []
    for _, item in sorted((global_rules | api_rules).items()):
        props = item["properties"]
        require(props.get("logClientIp", False) is False, "effective diagnostic logs client IP")
        projection = {}
        for leg in ("frontend", "backend"):
            projection[leg] = {}
            for side in ("request", "response"):
                message = props.get(leg, {}).get(side, {})
                require(message.get("headers") in (None, []), "effective diagnostic logs message headers")
                projection[leg][side] = {"body": {"bytes": message.get("body", {}).get("bytes", 0)}}
        effective.append({"id": item["id"], "properties": projection})
    require(effective, "transport API has no diagnostics readback")
    route = {
        "api_id": ids["api"], "operation": "invoke", "transports": ["streamable-http-json", "streamable-http-sse"],
        "hops": [{"kind": "api_management", "resource_id": ids["gateway"]},
                 {"kind": "runtime", "resource_id": ids["app"]}],
        "effective_diagnostic_ids": [row["id"] for row in effective],
    }
    if private:
        route["hops"].insert(0, {"kind": "application_gateway", "resource_id": ids["edge"]})
        route["edge"] = {"listener_id": f"{ids['edge']}/httpListeners/{LISTENER}",
                         "listener_host": private["listener_host"], "waf_id": ids["waf"]}
    row = route | {
        "source_ref": raw_policy["id"], "policy_scope": ids["operation"],
        "apim": {"id": gateway["id"], "sku": gateway["sku"], "properties": {
            key: gateway["properties"][key] for key in ("provisioningState", "gatewayUrl")
        }},
        "effective_policy_xml": policy, "diagnostics": effective,
    }
    result = {"ids": ids, "workspace_customer_id": customer, "route": route, "row": row}
    if private:
        row.update(gateway=read_id("edge", "2025-07-01"), waf=read_id("waf"))
        row["apim"]["properties"]["publicNetworkAccess"] = gateway["properties"]["publicNetworkAccess"]
        # Keep the evidence packet confined to the fields used to verify the listener and upstream routing.
        for key, fields in (
            ("gateway", ("provisioningState", "sku", "globalConfiguration", "httpListeners",
                         "requestRoutingRules", "backendHttpSettingsCollection", "backendAddressPools")),
            ("waf", ("policySettings",)),
        ):
            resource = row[key]
            row[key] = {"id": resource["id"], "properties": {field: resource["properties"][field] for field in fields}}
        result["edge"] = {key: private[key] for key in (
            "edge_id", "workspace_id", "listener_host", "gateway_private_ip", "run",
        )}
    return result


def save_configuration(folder, manifest, readback, started):
    finished = utc()
    binding = {"run": manifest["run"], "tenant_id": manifest["tenant_id"], "routes": [readback["route"]]}
    binding_file = folder / "configuration-binding.json"
    checkpoint_once(binding_file, binding)
    binding_sha = digest(binding_file)
    packet = {
        "run": manifest["run"], "tenant_id": manifest["tenant_id"], "binding_sha256": binding_sha,
        "source_mode": "owner_projection", "starts_utc": started.isoformat(), "ends_utc": finished.isoformat(),
        "routes": [readback["row"] | {"observed_utc": finished.isoformat()}],
    }
    checked = verify_sse(binding, binding_sha, packet, finished)
    packet_file = folder / "configuration-packet.json"
    checkpoint_once(packet_file, packet)
    result_file = folder / "configuration.json"
    checkpoint_once(result_file, checked | {"packet_sha256": digest(packet_file)})
    checkpoint_once(folder / "capture.json", readback | {
        "configuration_hashes": {path.name: digest(path) for path in (binding_file, packet_file, result_file)}
    })


def probe_ids(probe, manifest, ids, now):
    start, end = (timestamp(probe[key]) for key in ("started_utc", "finished_utc"))
    rpc = [probe[case]["request_id"] for case in ATTEMPTS]
    gateway = [guid(probe[case]["gateway_request_id"]) for case in ATTEMPTS]
    require(probe["run"] == manifest["run"] and probe["url"] == ids["url"] and probe["fixture_scope"] == "remote"
            and probe["resource_metadata_verified"] is True
            and (probe.get("edge_marked") is True if "edge" in ids else probe.get("direct_unauthenticated_status") == 403)
            and timedelta() < end - start <= timedelta(hours=1) and timedelta() <= now - end <= timedelta(hours=4)
            and len(set(gateway)) == len(set(rpc)) == 3 and all(re.fullmatch(r"[0-9a-f]{32}", key) for key in rpc),
            "probe receipt is not the approved stream and discovery test")
    return start, end + LOG_DELAY, rpc, gateway


def statements(ids, app_name, environment_label, start, end, rpc, gateway):
    bounds = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({end.isoformat()}))"
    rpc_array = ", ".join(f"'{key}'" for key in rpc)
    gateway_array = ", ".join(f"'{key}'" for key in gateway)
    return {
        "gateway": f"""ApiManagementGatewayLogs
| where {bounds} and _ResourceId =~ '{ids["gateway"]}'
| where tolower(CorrelationId) in ({gateway_array})
| project gateway_request_id=tolower(CorrelationId), resource_id=_ResourceId, api_id=ApiId,
  operation=OperationId, api_revision=ApiRevision, method=Method, url=Url, event_utc=TimeGenerated,
  response_status=ResponseCode, backend_status=BackendResponseCode
| take 4""",
        "runtime": rf"""ContainerAppConsoleLogs_CL
| where {bounds} and ContainerAppName_s =~ '{app_name}'
| where EnvironmentName_s =~ '{environment_label}'
| where isempty(_ResourceId) or _ResourceId in~ ('{ids["app"]}', '{ids["environment"]}')
| extend d=parse_json(extract(@"(\{{.*\}})\s*$", 1, Log_s))
| where d.event == 'transport_probe_terminal' and tostring(d.request_id) in ({rpc_array})
| project app=ContainerAppName_s, environment=EnvironmentName_s, observed_resource_id=_ResourceId, event_utc=TimeGenerated,
  event=tostring(d.event), request_id=tostring(d.request_id), outcome=tostring(d.outcome),
  gateway_request_id=tostring(d.gateway_request_id)
| take 4""",
    }


def poll_logs(manifest, readback, probe, *, attempts, pause=time.sleep, fetch=az):
    require(1 <= attempts <= 12, "log collection requires one to twelve attempts")
    ids = readback["ids"]
    start, end, rpc, gateway = probe_ids(probe, manifest, ids, utc())
    app_name = manifest["run"] + "-transport"
    _, environment_label = runtime_origin(readback["row"]["effective_policy_xml"], app_name)
    queries = statements(ids, app_name, environment_label, start, end, rpc, gateway)
    expected = {"gateway": ("gateway_request_id", set(gateway)), "runtime": ("request_id", set(rpc))}
    rows = {"gateway": [], "runtime": []}
    for poll in range(attempts):
        failed = []
        for source, query in queries.items():
            try:
                rows[source] = fetch(manifest, "monitor", "log-analytics", "query", "-w",
                                     readback["workspace_customer_id"], "--analytics-query", query, "--timespan", "P1D")
            except ValueError:
                # A fresh workspace can reject a table query before its first event arrives.
                rows[source] = []
                failed.append(source)
                continue
            require(isinstance(rows[source], list) and len(rows[source]) <= 4,
                    "log response exceeds the bounded row projection")
            field, ids_for_source = expected[source]
            actual = [row[field] for row in rows[source]]
            require(len(actual) == len(set(actual)) and set(actual) <= ids_for_source,
                    "an exact case has ambiguous or out-of-scope log rows")
        if all(len(result) == 3 for result in rows.values()):
            for row in rows["gateway"]:
                for field in ("response_status", "backend_status"):
                    # The CLI serializes numeric Log Analytics columns as strings.
                    value = row[field]
                    if isinstance(value, str) and re.fullmatch(r"0|[1-5][0-9]{2}", value):
                        row[field] = int(value)
            for row in rows["runtime"]:
                observed = row["observed_resource_id"]
                require(row["environment"].lower() == environment_label and
                        (not observed or observed.lower() in {ids["app"].lower(), ids["environment"].lower()}),
                        "runtime event belongs to a different managed environment")
                row["resource_id"] = ids["environment"]
                row["resource_binding"] = "workspace_and_environment" if not observed else "workspace_and_resource_id"
            return rows
        if poll < attempts - 1:
            pause(15)
    if failed:
        raise ValueError(f"Azure Monitor query still unavailable for {', '.join(failed)}")
    raise ValueError("gateway or runtime logs are still incomplete")


def unchanged_capture(folder, recaptured):
    capture_file = folder / "capture.json"
    before, _ = load_private(capture_file)
    require({key: value for key, value in before.items() if key != "configuration_hashes"} == recaptured,
            "route, policy, diagnostics or workspace changed between readbacks")
    configuration_hashes = before["configuration_hashes"]
    require(set(configuration_hashes) == {"configuration.json", "configuration-binding.json", "configuration-packet.json"}
            and all(digest(folder / name) == checksum for name, checksum in configuration_hashes.items()),
            "prior configuration evidence has changed")


def collect_preflight_canary(manifest, recaptured, probe, *, attempts, pause=time.sleep, fetch=az):
    ids = recaptured["ids"]
    require("edge" in recaptured and 1 <= attempts <= 12 and probe["run"] == manifest["run"]
            and probe["url"] == ids["url"] and probe["resource_metadata_verified"] is True
            and probe["private_dns_verified"] is True and probe["direct_apim_timeout"] is True,
            "preflight receipt does not bind the private route")
    caller = probe["preflight"][0]
    marker = caller["marker"]
    start, end = (timestamp(caller[key]) for key in ("started_utc", "finished_utc"))
    require(caller["phase"] == "caller" and caller.get("status") == 204 and re.fullmatch(r"[a-f0-9]{32}", marker)
            and timedelta() < end - start <= timedelta(minutes=2) and timedelta() <= utc() - end <= timedelta(hours=4),
            "the signed caller phase has no recent successful canary")
    request_id = guid(caller["gateway_request_id"])
    end += LOG_DELAY
    url = ids["gateway_url"] + "?edge_preflight=" + marker
    query = f"""ApiManagementGatewayLogs
| where TimeGenerated between (datetime({start.isoformat()}) .. datetime({end.isoformat()}))
| where _ResourceId =~ '{ids['gateway']}' and CorrelationId =~ '{request_id}'
| project event_utc=TimeGenerated, resource_id=_ResourceId, request_id=CorrelationId,
          api_id=ApiId, operation=OperationId, revision=ApiRevision, method=Method, url=Url, status=ResponseCode
| take 2"""
    for index in range(attempts):
        try:
            rows = fetch(manifest, "monitor", "log-analytics", "query", "-w", recaptured["workspace_customer_id"],
                         "--analytics-query", query, "--timespan", "P1D")
        except ValueError:
            rows = []
        if rows:
            require(isinstance(rows, list) and len(rows) == 1, "ambiguous preflight canary log")
            row = rows[0]
            require(row["resource_id"].lower() == ids["gateway"].lower() and guid(row["request_id"]) == request_id
                    and start <= timestamp(row["event_utc"]) <= end and row["api_id"] == "transport"
                    and row["operation"] == "invoke" and row["revision"] == "1" and row["method"] == "POST"
                    and row["url"] == url and row["status"] in (204, "204"), "preflight canary log differs from its receipt")
            return {"run": manifest["run"], "phase": "caller", "gateway_request_id": request_id,
                    "gateway_log_verified": True, "event_utc": row["event_utc"]}
        if index + 1 < attempts:
            pause(15)
    raise ValueError("the signed caller canary has no matching APIM GatewayLogs row")


def finish(folder, manifest, recaptured, probe_file, timing_file, reviewed_timing_sha, polls):
    unchanged_capture(folder, recaptured)
    probe, probe_sha = load_private(probe_file)
    timing, timing_sha = load_private(timing_file)
    require(timing_sha == reviewed_timing_sha, "timing targets differ from the approved file")
    config, config_sha = load_private(folder / "configuration.json")
    binding, binding_sha = load_private(folder / "configuration-binding.json")
    rows = poll_logs(manifest, recaptured, probe, attempts=polls)
    if "edge" in recaptured:
        rows["edge_access"] = collect_edge_access(manifest, recaptured["edge"], probe, attempts=polls)
    runtime_id, = {row["resource_id"].lower() for row in rows["runtime"]}
    path_binding = {
        "run": manifest["run"], "tenant_id": manifest["tenant_id"], "source_mode": "owner_projection",
        "api_id": recaptured["ids"]["api"], "operation": "invoke", "api_revision": "1",
        "app": manifest["run"] + "-transport", "runtime_app_id": recaptured["ids"]["app"],
        "runtime_log_resource_id": runtime_id, "url": recaptured["ids"]["url"], "gateway_url": recaptured["ids"]["url"],
    }
    if "edge" in recaptured:
        path_binding.update(gateway_url=recaptured["ids"]["gateway_url"],
                            edge_backend_ipv4=recaptured["edge"]["gateway_private_ip"])
    attempt_folder = folder / f"logs-{uuid4().hex}"
    attempt_folder.mkdir(mode=0o700)
    for source, result in rows.items():
        checkpoint_once(attempt_folder / f"{source}.json", result)
    source_hashes = {"probe": probe_sha, "timing": timing_sha, "configuration": config_sha,
                     "configuration_binding": binding_sha}
    source_hashes.update({source: digest(attempt_folder / f"{source}.json") for source in rows})
    expected_sources = {*INPUTS, "edge_access"} if "edge" in recaptured else set(INPUTS)
    require(set(source_hashes) == expected_sources, "incomplete path evidence hash set")
    path_binding["source_sha256"] = source_hashes
    checkpoint_once(attempt_folder / "path-binding.json", path_binding)
    verified = verify_path(path_binding, rows | {"probe": probe, "timing": timing, "configuration": config,
                                                 "configuration_binding": binding}, binding_sha)
    receipt = attempt_folder / "path-verified.json"
    checkpoint_once(receipt, verified | {"binding_sha256": digest(attempt_folder / "path-binding.json"),
                                         "source_sha256": source_hashes, "azure_readback_performed": True})
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("configuration", "preflight-logs", "logs"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--probe", type=Path)
    parser.add_argument("--timing-targets", type=Path)
    parser.add_argument("--reviewed-timing-sha256")
    parser.add_argument("--private-edge", action="store_true")
    parser.add_argument("--polls", type=int, default=5)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or not 1 <= args.polls <= 12:
        parser.error("use the bound run alias and one to twelve log polls")
    if args.phase == "logs" and not (args.probe and args.timing_targets
                                     and re.fullmatch(r"[0-9a-f]{64}", args.reviewed_timing_sha256 or "")):
        parser.error("the logs phase requires the probe and independently reviewed timing targets")
    if args.phase == "preflight-logs" and not (args.private_edge and args.probe):
        parser.error("preflight logs require a private-edge probe receipt")
    try:
        directory = RUNS / args.run
        with run_lock(directory):
            binding, _ = load_private(directory / "binding.json")
            require(binding["run"] == args.run and not (directory / "cleanup.json").exists(),
                    "run is outside its approved live scope")
            private = private_binding(directory, binding) if args.private_edge else None
            if private:
                cost_check(directory, binding, EDGE_PROFILE)
                stage = EDGE_TRANSPORT_STAGE
            else:
                cost_check(directory, binding)
                stage = TRANSPORT_STAGE
            cloud_preflight(binding)
            started = utc()
            if private and args.phase != "configuration":
                require(timestamp(binding["expires_at"]) - started > timedelta(seconds=30 * args.polls + 120),
                        "the lease does not leave enough time to collect private logs and start teardown")
            readback = capture(binding, outputs(directory, stage)["transport"], private=private)
            if args.phase == "configuration":
                args.out.mkdir(mode=0o700)
                save_configuration(args.out, binding, readback, started)
                result = args.out / "configuration.json"
            elif args.phase == "preflight-logs":
                unchanged_capture(args.out, readback)
                probe, probe_sha = load_private(args.probe)
                receipt = collect_preflight_canary(binding, readback, probe, attempts=args.polls)
                result = args.out / f"preflight-verified-{probe_sha[:16]}.json"
                checkpoint_once(result, receipt | {"source_sha256": probe_sha,
                                                   "configuration_sha256": digest(args.out / "capture.json")})
            else:
                result = finish(args.out, binding, readback, args.probe, args.timing_targets,
                                args.reviewed_timing_sha256, args.polls)
        print(result)
    except (OSError, KeyError, IndexError, TypeError, ValueError, AttributeError, ElementTree.ParseError) as error:
        parser.exit(2, f"Transport evidence collection stopped: {error}. Check the private run before teardown.\n")


if __name__ == "__main__":
    main()
