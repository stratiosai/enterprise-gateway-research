"""Collect exact APIM federation decisions from the two approved lab gateways."""
import json
import re
from datetime import timedelta

from federation import GATEWAYS, guid, indexed, match_fields, require, timestamp
from scenario import utc, verify_account
from tenant_preflight import ReadFailure, WORKSPACE, call

INSIGHTS = re.compile(
    r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}"
    r"/providers/microsoft\.insights/components/[a-z0-9_.()-]{1,90}"
)
MAX_ROWS = 500


def scopes(plan, config):
    require(plan["environment"] == "lab", "Azure federation collection is limited to the lab")
    start, end = (timestamp(config[k]) for k in ("start", "end"))
    require(start.utcoffset() == end.utcoffset() == timedelta()
            and timedelta() < end - start <= timedelta(hours=2) and end <= utc()
            and start >= utc() - timedelta(days=29),
            "require a past UTC collection window of at most two hours within the last 29 days")
    routes = {}
    subscriptions = {entry["subscription_id"] for entry in plan["cases"].values()}
    for route in GATEWAYS:
        case = plan["cases"][f"foundry/{route}/reader-lookup"]
        target = config["routes"][route]
        insights = target["insights_id"].lower()
        workspace = target["workspace_id"].lower()
        workspace_match = WORKSPACE.fullmatch(workspace)
        insights_match = INSIGHTS.fullmatch(insights)
        require(insights_match and guid(insights_match[1]) == case["subscription_id"],
                f"{route}: Insights must be in the gateway subscription")
        require(workspace_match and guid(workspace_match[1]) in subscriptions,
                f"{route}: workspace is outside the two approved lab subscriptions")
        require(re.fullmatch(r"/subscriptions/[a-f0-9-]{36}/resourcegroups/[a-z0-9_.()-]{1,90}"
                             r"/providers/microsoft\.apimanagement/service/[a-z0-9-]{1,50}", case["gateway_id"]),
                f"{route}: invalid gateway identifier for Azure collection")
        routes[route] = case | {"insights_id": insights, "workspace_id": workspace,
                               "workspace_subscription": guid(workspace_match[1])}
    return start, end, routes


def queries(scope, start, end, request_ids):
    ids = json.dumps(sorted(request_ids))
    time_filter = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({end.isoformat()}))"
    gateway = scope["gateway_id"]
    insights = scope["insights_id"]
    return {
        "decision": f"""AppTraces
| where {time_filter} and _ResourceId =~ '{insights}' and Message == 'mcp.decision'
| extend a=parse_json(tostring(Properties.audit))
| where tostring(a.gatewayResourceId) =~ '{gateway}'
| extend rid=tolower(tostring(a.requestId))
| where rid in (dynamic({ids}))
| project TimeGenerated, rid, OperationId, ParentId,
  gateway_id=tolower(tostring(a.gatewayResourceId)), subscription_id=tostring(a.gatewaySub),
  tenant_id=tostring(a.tid), actor_id=tostring(a.userOid), client_id=tostring(a.clientId),
  audience=tostring(a.audience), tool=tostring(a.tool), policy_revision=tostring(a.policyVersion),
  arguments_sha256=tostring(a.argumentsSha256), case_ref=tolower(tostring(a.clientCaseRef)),
  roles=tostring(a.roles), operation=tostring(a.method), verdict=tostring(a.decision),
  stage=tostring(a.branch), reason=tostring(a.reason)
| take {MAX_ROWS + 1}""",
        "transport": f"""AppTraces
| where {time_filter} and _ResourceId =~ '{insights}'
| where Message in ('mcp.transport', 'mcp.error')
| extend a=parse_json(tostring(Properties.audit))
| where tostring(a.gatewayResourceId) =~ '{gateway}'
| extend rid=tolower(tostring(a.requestId))
| where rid in (dynamic({ids}))
| project TimeGenerated, Message, rid, OperationId, ParentId,
  stage=tostring(a.stage), status=tostring(a.transportStatus), revision=tostring(a.policyVersion)
| take {MAX_ROWS + 1}""",
        "http": f"""AppRequests
| where {time_filter} and _ResourceId =~ '{insights}'
| where OperationId in (
    AppTraces
    | where {time_filter} and _ResourceId =~ '{insights}' and Message == 'mcp.decision'
    | extend a=parse_json(tostring(Properties.audit))
    | where tostring(a.gatewayResourceId) =~ '{gateway}' and tolower(tostring(a.requestId)) in (dynamic({ids}))
    | distinct OperationId)
| extend native_session=tostring(Properties["gen_ai.conversation.id"])
| project OperationId, Id, upstream_span=ParentId, ResultCode, duration_ms=DurationMs,
  native_operation=tostring(Properties["gen_ai.operation.name"]),
  native_tool=tostring(Properties["gen_ai.tool.name"]),
  native_session_sha256=iff(isempty(native_session), "", hash_sha256(native_session)),
  protocol_version=tostring(Properties["network.protocol.version"]),
  native_client=tostring(Properties["user_agent.name"])
| take {MAX_ROWS + 1}""",
        "gateway": f"""ApiManagementGatewayLogs
| where {time_filter} and _ResourceId =~ '{gateway}' and ApiId == 'hf-lab'
| extend rid=tolower(CorrelationId)
| where rid in (dynamic({ids}))
| project rid, status=ResponseCode, backend=coalesce(BackendResponseCode, 0),
  forwarded=isnotempty(BackendMethod) or isnotempty(BackendUrl)
| take {MAX_ROWS + 1}""",
    }


def normalize(route, expected, data):
    result, gaps = [], {}
    for rid, case in expected.items():
        try:
            policy = [row for row in data["decision"] if row["rid"] == rid]
            gateway = [row for row in data["gateway"] if row["rid"] == rid]
            require(len(policy) == len(gateway) == 1, "requires one policy and one gateway resource record")
            decision, front = policy[0], gateway[0]
            http = [row for row in data["http"] if row["OperationId"] == decision["OperationId"]
                    and row["Id"] == decision["ParentId"]]
            require(len(http) == 1, "requires one matching HTTP span")
            require(decision["operation"] == "tools/call" and int(http[0]["ResultCode"]) == int(front["status"]),
                    "HTTP span, gateway status, or operation disagrees")
            native = http[0]
            require(not native.get("native_tool") or native["native_tool"] == case["tool"],
                    "native MCP tool dimension disagrees with the approved call")
            require(not native.get("native_operation") or native["native_operation"] == "tools/call",
                    "native MCP operation dimension is not a tool call")
            fields = ("gateway_id", "subscription_id", "tenant_id", "actor_id", "client_id",
                      "audience", "tool", "policy_revision", "arguments_sha256")
            require(all(decision.get(key) for key in fields), "required policy telemetry fields absent")
            match_fields(case, decision, fields, "policy")
            require(json.loads(decision["roles"]) == ["Mcp." + case["role"].title()],
                    "policy role differs from bound role")
            verdict = (decision["verdict"], decision["stage"], front["forwarded"])
            if verdict == ("allow", "allow_pre_forward", True) and int(front["backend"]) == 200:
                outcome = "allow"
            elif verdict == ("deny", "deny_pre_forward", False) and int(front["backend"]) == 0:
                outcome = "deny_before_forward"
            else:
                raise ValueError("inconsistent policy branch or gateway transport")
            result.append({
                **{key: decision[key] for key in fields}, "request_id": rid, "case_ref": guid(decision["case_ref"]),
                "role": case["role"], "trace_id": decision["OperationId"], "span_id": decision["ParentId"],
                "http_parent_id": native.get("upstream_span"),
                "timestamp": decision["TimeGenerated"], "decision": outcome, "reason": decision["reason"],
                "forwarded": front["forwarded"], "status": int(front["status"]), "source_ref": f"{route}/{rid}",
                "native_mcp": {key: native[key] for key in (
                    "native_operation", "native_tool", "native_session_sha256", "protocol_version",
                    "native_client", "duration_ms",
                ) if native.get(key) not in ("", None)},
            })
        except (KeyError, TypeError, ValueError, AttributeError) as err:
            gaps[rid] = str(err)
    return result, gaps


def collect(plan, config, attempts):
    start, end, routes = scopes(plan, config)
    subscriptions = {target["subscription_id"]: target["tenant_id"] for target in routes.values()}
    for subscription, tenant in subscriptions.items():
        verify_account({"subscription_id": subscription, "tenant_id": tenant},
                       call("account", "show", "--subscription", subscription))

    expected = {route: {} for route in GATEWAYS}
    for attempt in indexed(attempts, "attempt_id").values():
        case = plan["cases"][attempt["slot"]]
        if attempt["request_id"] is not None:
            rid = guid(attempt["request_id"])
            require(not any(rid in keys for keys in expected.values()), "reused request identifier")
            expected[case["route"]][rid] = case
    require(all(1 <= len(cases) <= 100 for cases in expected.values()),
            "supply between one and 100 exact request IDs per gateway")

    result = {"azure": {}, "gateway": [], "gaps": {}}
    for route, scope in routes.items():
        raw, errors = {}, {}
        try:
            subscription = scope["workspace_subscription"]
            workspace = call("resource", "show", "--ids", scope["workspace_id"], "--subscription", subscription)
            require(workspace["id"].lower() == scope["workspace_id"], "workspace readback scope mismatch")
            workspace_guid = guid(workspace["properties"]["customerId"])
            component = call("resource", "show", "--ids", scope["insights_id"],
                             "--subscription", scope["subscription_id"])
            require(component["id"].lower() == scope["insights_id"]
                    and component["properties"]["WorkspaceResourceId"].lower() == scope["workspace_id"],
                    "Insights readback does not identify the bound workspace")
        except ReadFailure as error:
            result["gaps"][route] = {"resource_read": error.state}
            continue
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            result["gaps"][route] = {"resource_read": str(error)}
            continue

        query_set = queries(scope, start, end, expected[route])
        for name, kql in query_set.items():
            try:
                rows = call("monitor", "log-analytics", "query", "--subscription", subscription,
                            "-w", workspace_guid, "--analytics-query", kql, "--timespan", "P30D")
                require(isinstance(rows, list) and len(rows) <= MAX_ROWS and all(isinstance(row, dict) for row in rows),
                        "unexpected query format or row limit")
                raw[name] = rows
            except ReadFailure as error:
                errors[name] = error.state
            except ValueError as error:
                errors[name] = str(error)
        result["azure"][route] = {"queries": query_set, "rows": raw}
        if set(errors) - {"transport"}:
            result["gaps"][route] = errors
            continue
        receipts, gaps = normalize(route, expected[route], raw)
        result["gateway"].extend(receipts)
        if errors or gaps:
            result["gaps"][route] = errors | gaps
    return result
