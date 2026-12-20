# Agent 365 readback and operator handoff

Use the same approved Azure CLI tenant and subscription as the lab or corporate lane. The readback checks those bindings, then issues Graph GET requests. It saves a private receipt under `.local/agent365/<run>/readback.json`. It reports assigned license units visible in Graph and distinguishes catalog access from telemetry readiness. [Microsoft licensing identifiers](https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference)

```sh
python3 scripts/agents.py --run lab-agent365-001 --lane lab --tenant "$TENANT" \
  --subscription "$SUBSCRIPTION" --check-catalog
```

For a known registration add `--app-id "$AGENT_APP_ID" --route registered-s2s`, `standard-s2s`, or `delegated`. Add `--package-id "$APPROVED_PACKAGE_ID"` to inspect the exact package. The optional catalog access check requests only the first page. Graph needs the appropriate tenant role and `CopilotPackages.Read.All` for package reads. The app consent diff matches both the caller and the Agent 365 Observability resource before checking assignments. [Agent catalog Graph API](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/graph-api) · [Entra grant readback](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions)

| Export route | Evidence to obtain before deployment |
|---|---|
| Registered agent S2S | Verify an active registered agent instance, its approving owner, and the exact app ID. This route can export using registration authorization without the Observability app role. |
| Standard app S2S | Read the actual `Agent365.Observability.OtelWrite` app role assignment for the approved app on the Agent 365 Observability resource. |
| Delegated | Verify the delegated `Agent365.Observability.OtelWrite` scope and admin consent. The script distinguishes a user-specific grant from tenant-wide delegated consent. |

For supported owned runtimes, use Microsoft's OpenTelemetry distro. The tenant operator confirms enrollment and current license assignment. The Agent ID owner can inspect the scoped CLI blueprint proposal with the supported `a365 setup blueprint --agent-name "$APPROVED_AGENT_NAME" --tenant-id "$TENANT" --dry-run`. Follow the approved registration path and save the resulting identity and sponsor IDs in the private run record. Run tenant consent under the authorized administrator with the approved app and permission set. The general `a365 setup requirements` command can repair configuration, so use the Graph readback above for read-only discovery. Keep generated runtime configuration containing credentials in private storage. [CLI setup and consent](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/reference/cli/setup) · [OpenTelemetry and authorization routes](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/observability-concepts)

After an approved, fresh agent invocation, collect its invocation and tool span IDs and the matching APIM request. For a supported direct OTLP test, keep the private HTTP response and require each expected destination. Run the verifier once with the exact set of span IDs. Routing accepted by the service and a matching record in the destination are two checks. Use the [collection runbook](../plans.md#c-collect-evidence-in-one-protected-place) or owner export to verify the destination trace, tool, account and policy decision.

```sh
python3 scripts/verify_agent365_export.py --http-status 200 --response "$PRIVATE_RESPONSE" \
  --span-id "$INVOCATION_SPAN_ID" --span-id "$TOOL_SPAN_ID" --require-sink "$EXPECTED_SINK"
```

The verifier rejects an HTTP 200 with absent, duplicate or unexpected spans, nonzero partial failures or a required sink that rejected the message. Choose the expected sink set from the documented workflow and licensed tenant. [OTLP ingestion response contract](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/direct-open-telemetry-integration#validate-ingestion)

## Match a delegated agent call to APIM

Use the Graph Purview projection produced by `collect.py --sources purview` or an equivalently projected owner export. The Graph adapter accepts direct audit properties and the documented dynamic property wrapper. It also projects the nested inference correlation fields when present. Scope to the approved tenant, agent, caller and narrow UTC window. Different platforms emit different shapes. Keep fields absent when the source does not supply them. Never substitute the Azure request ID for Microsoft's audit `RequestId`. [Graph audit record schema](https://learn.microsoft.com/en-us/graph/api/resources/security-auditlogrecord?view=graph-rest-1.0) · [Agent 365 observability attributes](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/observability-attribute-reference)

Run the matcher under the evidence-reader role using private, read-only inputs. The APIM input is the Azure federation collector receipt with a top-level `gateway` array. Give it one reviewed receipt per selected attempt. The private binding contains `run`, `tenant_id`, `start`, `end` and a `cases` array. Each case contains `request_id`, `gateway_id`, `actor_id`, `client_id`, `agent_id`, `apim_tool`, `audit_tool` and expected `decision` (`allow` or `deny_before_forward`). Keep separate attempts for retries and bind the expected tool names before collecting. Approve an allow and a denial for the Q06 replay.

```sh
python3 scripts/agent_audit.py --binding "$PRIVATE_AUDIT_BINDING" \
  --gateway "$PRIVATE_GATEWAY_RECEIPT" --audit "$PRIVATE_PURVIEW_PROJECTION" \
  --out "$PRIVATE_EVIDENCE/agent-audit-match.json"
```

- **Matched** requires a full shared trace and an unbroken parent chain from APIM to the tool and its invocation for the approved agent, conversation and human caller. The invocation's `TargetAgentId` identifies the invoked agent and its `UserKey` identifies the caller. Tool-record `UserKey` can instead describe the agent's account. [Agent 365 caller and span mapping](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/observability-attribute-reference)
- **Contextual** means the audit record identifies the expected tool and caller in the same trace, with an unresolved APIM parent chain. A timestamp, conversation identifier, device process or trace prefix alone does not qualify.
- **Missing, incomplete, conflict and ambiguous** preserve distinct causes. The matcher does not credit reused tool records across separate requests. Inference is recorded when it has the same invocation parent and context. Missing or malformed inference is reported separately. The report stores source digests and audit record references with no tokens, prompts, tool arguments, response bodies, caller IDs or conversation values.
- The APIM receipt supplies the decision. The matcher checks its bindings and makes no new assertion about the backend business effect. Keep the independent backend counters and the source review. A partial result exits 2 and retains the private diagnostic receipt.

The local suite covers exact joins, duplicate and retried calls, missing parent, a different actor or tenant, and optional inference. A real Agent 365 or Purview destination export for approved live calls is still required. App-only, desktop and hosted clients with no compatible trace propagation need separate evidence profiles.

### Collect an instrumented intermediary

If an owned runtime inserts HTTP client or proxy dependency spans, preapprove its exact Application Insights component ARM IDs in the binding's `dependency_resources` array. Query the approved workspace from the evidence-reader account. Replace the dates, resource and trace with the exact approved run values. Use the full trace from the verified APIM receipt.

```kusto
AppDependencies
| where TimeGenerated between (datetime(2026-12-20T15:00:00Z) .. datetime(2026-12-20T15:10:00Z))
| where _ResourceId =~ "<approved-component-arm-id>"
| where OperationId =~ "<apim-trace-id>"
| project TimeGenerated, _ResourceId, OperationId, Id, ParentId
```

Save the projected rows as a private JSON array and add `--dependencies "$PRIVATE_DEPENDENCY_PROJECTION"` to the verifier. Repeat the query across approved components only if the chain crosses multiple owned runtimes. The verifier records the span path from APIM toward the tool and the source file digest. Preserve the original query receipt to review the provenance of the projection. A cycle, span collision or parent resolving to an unexpected audit event cannot pass. A gap in the chain leaves the result contextual. [Application Insights correlation fields](https://learn.microsoft.com/en-us/azure/azure-monitor/app/data-model-complete)

## Observed in the lab

The scoped readback reported two consumed seats on the enabled Agent 365 SKU. The Microsoft-managed CLI enterprise application and Observability service principal were present and enabled. The local CLI executable was absent. Graph denied package inventory to the current CLI session. The browser reached the Microsoft 365 account picker. A separate Entra read could not resolve the two former Observable-MCP test accounts cached in that browser. This run made no Azure or tenant changes. Keep the Agent 365 registration, package visibility, scoped export and downstream evidence gates open.
## Reconcile APIM servers with Agent 365 and team ownership

Use the separate read-only inventory to list the current MCP APIs in explicitly approved Azure subscriptions. Repeat `--gateway` with full ARM IDs when the review covers specific gateways. The script reads APIM control-plane metadata over ARM and stores the private receipt under `.local/tenant-preflight/<run>/apim-mcp-inventory.json`. It omits backend URLs and policy bodies. [APIM MCP inventory API](https://learn.microsoft.com/en-us/azure/api-management/manage-mcp-servers-rest-api#list-mcp-servers)

```sh
python3 scripts/apim_mcp_inventory.py --run lab-apim-mcp-01 --lane lab \
  --tenant "$LAB_TENANT" --subscription "$LAB_PLATFORM_SUBSCRIPTION" \
  --subscription "$LAB_DOMAIN_SUBSCRIPTION" \
  --owners "$PRIVATE_APIM_OWNER_MAP" --registry-observation "$PRIVATE_A365_INVENTORY"
```

Both files are optional. The owner map has `tenant_id` and `resources`, an array of objects containing the full APIM service or MCP API ARM `id` and an approved team `owner` alias. Supply both gateway and API entries where different teams own the gateway and tool. The registrar's observation has `tenant_id`, a UTC `observed_at` timestamp within 24 hours, and `servers`. Each entry contains the exact discovered MCP API ARM `id`, `registry_reference` and a `state` of `available`, `blocked`, `pending` or `unknown`. The registrar must verify the ARM-to-registry mapping from authoritative metadata. An entry that can be matched only by display name stays unresolved. The receipt records a digest of each supplied file.

| Result | Interpretation |
| --- | --- |
| No visible gateways or MCP servers | The authenticated Azure read returned an empty scoped set. Check the intended subscriptions, gateway IDs and reader role. |
| Permission denied or unsupported request | Visibility or API support needs owner review. An incomplete page read cannot establish which servers are present. |
| Registry row has no Azure match | The owner observation and Azure view disagree or Azure visibility is incomplete. Inspect scope, identity, timestamps and the exact ARM mapping. |
| Supported v2 tier and matching Agent 365 row | Eligible server-level controls and a recorded registry observation. Run the isolated block, restore and direct-origin controls to prove traffic enforcement. |

Agent 365 does not configure agent traffic to traverse a gateway. Microsoft's documented integration consent has tenant-level reach across current and future subscriptions, including API policy writes. Use a separately authorized owner for that consent and an isolated route for the runtime proof. Classic Developer MCP support does not imply Agent 365 integration support. [Agent 365 consent and APIM tier capabilities](https://learn.microsoft.com/en-us/azure/api-management/agent-365)
