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

## Lab CLI readiness

On December 20 the lab verified Agent 365 CLI `3.0.6` with a project-local .NET `10.0.405` SDK. The operator environment can activate this installation without changing the system PATH.

```sh
export DOTNET_ROOT="$PWD/.local/agent365-cli/sdk"
export DOTNET_CLI_HOME="$PWD/.local/agent365-cli"
export PATH="$PWD/.local/agent365-cli/tools:$PATH"
a365 --version
```

The independent Graph readback reported an entitlement assignment and resolved the managed CLI, Observability and Tooling Gateway service principals. The catalog read still returned a permission denial. Save approved tenant and application scope before running setup or consent. The CLI version check made no tenant changes. [Microsoft installation requirements](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/agent-365-cli)

The December 21 refresh again found an Agent 365 entitlement assignment and resolved the managed CLI, Observability and Tooling Gateway service principals. The project-local CLI reported version `3.0.6+00b4a6bd0f`. The Graph catalog request was denied. The browser session for the lab account also received a Microsoft 365 admin access denial. The blueprint CLI dry run also requested its own interactive sign-in before producing a plan. This leaves catalog authorization, actual test-user entitlement, registration and fresh telemetry unverified. Keep the Agent 365 and audit gates open until the tenant service owner can supply scoped readback.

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

## Verify the isolated server block and restoration

Record the disposable v2 lab run, exact route and Agent 365 policy-operator app ID before the drill. Use an approved synthetic read tool and an unrelated control tool with the same test caller. Read the APIs through their reviewed paths. Have the authorized Agent 365 owner block and restore only the isolated test server. The verifier consumes recorded evidence and makes no requests or policy changes. [Agent 365 server denial response](https://learn.microsoft.com/en-us/azure/api-management/agent-365#block-or-unblock-an-mcp-server)

### Capture the client and policy observations

From the repo root with the service dependencies installed, run each phase separately. First capture the baseline. The authorized Agent 365 owner then blocks `catalog`, and the operator captures the affected route, unrelated route and direct-origin negative control. The owner restores `catalog` before the final capture. Verify the owner restored the route even if a capture fails.

```sh
python3 scripts/capture_agent365_block.py --run "$RUN" --phase baseline
python3 scripts/capture_agent365_block.py --run "$RUN" --phase blocked
python3 scripts/capture_agent365_block.py --run "$RUN" --phase restored
```

The capture reads the published route endpoints and the one-unit Basic v2 gateway back from the run. It prompts for the same approved Entra subject A in each phase and retains only projected response facts, request references and scoped policy snapshots under `evidence/<run>/agent365-block/`. Each phase records its start before invoking tools and refuses to resend a previously attempted phase. It checks that the API policy stayed the same throughout its capture. A blocked response can supply a native APIM request ID candidate and a separate Agent 365 error correlation. Confirm the native candidate against the exact API and request in GatewayLogs. When no native ID can be independently verified, keep the gateway evidence unresolved. [APIM gateway log reference](https://learn.microsoft.com/en-us/azure/api-management/gateway-log-schema-reference)

### Reconcile the independent sources

Run the collector while the disposable workspace is still available. Choose a UTC cutoff after the last response and no more than two hours after the baseline snapshot. Use the approved Agent 365 policy-operator application ID. The collector reads successful policy changes from Activity Log and queries the exact workspace and request IDs in the [APIM projection](../queries/protected-read/agent365-gateway-attempts.kql) and [Catalog projection](../queries/protected-read/agent365-catalog-attempts.kql). The Catalog tool logs the synthetic attempt ID after authorization so the collector can join successful calls to their gateway and backend decision references. [Azure Activity Log field selection](https://learn.microsoft.com/en-us/cli/azure/monitor/activity-log#az-monitor-activity-log-list)

```sh
umask 077
python3 scripts/collect_agent365_block.py --run "$RUN" \
  --operator-app-id "$APPROVED_OPERATOR_APP_ID" --cutoff "$COLLECTION_END_UTC" \
  --watermark "$PRIVATE_SOURCE_COMPLETENESS" --watermark-sha256 "$APPROVED_COMPLETENESS_SHA256" \
  --out "$NEW_PRIVATE_COLLECTION_DIRECTORY"
```

The workspace owner records `run`, exact Catalog ARM `resource`, workspace ARM `workspace_id`, UTC `window_start`, UTC `complete_through` and a `source_reference` for independent, reviewed ingestion completeness. The watermark must span the verified execution window. Omitting both watermark arguments collects diagnostic evidence and leaves backend counts unresolved. An empty Catalog query alone cannot prove zero executions. Recollect delayed sources into a new private directory without replaying any client requests. Each collection keeps its sanitized sources, input hashes, generated binding, projection and verification result.

To review the resulting packet again, pass its generated `binding.json` and `projection.json` to the standalone verifier. For an independent manual projection, populate the arrays below from approved sources and use `capture-binding.json` as the starting binding.

```sh
umask 077
python3 scripts/verify_agent365_block.py --binding "$PRIVATE_DRILL_BINDING" \
  --projection "$PRIVATE_DRILL_PROJECTION" --out "$PRIVATE_BLOCK_RECEIPT"
```

The JSON binding contains `run`, `subscription_id`, `sku`, `api_id`, `unrelated_api`, `operator_app_id`, `policy_profile` (`inherited` or `standalone-lab`), `backend` and `unrelated_backend` ARM IDs, `tool`, `unrelated_tool`, `direct_denial_code` and a bounded UTC `start` and `end`. Set `caller_sha256` from the same independently reviewed test identity receipt for every case. Set `endpoints` to distinct SHA-256 fingerprints for the exact reviewed `gateway`, `origin` and `unrelated` URL strings. Keep original URLs and the verified identity material in private source evidence. Keep bearer tokens, tool arguments and response payloads out of the projection.

Collect these five arrays from their respective sources. Use `baseline`, `blocked`, `unrelated`, `direct` and `restored` as the request case labels.

| Projection | What to capture |
| --- | --- |
| `policy_snapshots` | ARM policy GET for phases `baseline`, `blocked` and `restored`. Project `phase`, exact `resource`, `utc`, `etag` and `xml`. The blocked policy must contain one leading server denial and restoration must preserve the original policy tree. |
| `policy_writes` | Azure Activity Log entries for `blocked` and `restored`. Project `phase`, `operation_id`, `resource`, `utc`, `operation`, `status` and the independently verified actor `actor_app_id`. Use the exact API-scoped policy resource. [Policy write query](../queries/regional-diagnostics/policy-writes.kql) |
| `client_calls` | All five cases. Record `case`, `attempt_id`, `utc`, `endpoint_sha256`, `caller_sha256`, `method`, `tool`, `http_status`, `gateway_request_id` and a bounded `tool_result`. For the blocked request include `error_code`, `error_target`, `error_correlation_id` and `error_header_correlation_id`. For direct refusal record the expected `error_code` and leave `gateway_request_id` null. |
| `gateway_logs` | One exact APIM row per gateway call. Project `case`, `request_id`, `gateway`, `api_id`, `utc`, `http_status` and boolean `sent_backend`. The gateway ID comes from the native APIM request correlation. Keep the separate Agent 365 error correlation from the client response. [APIM request projection](../queries/protected-read/gateway.kql) |
| `backend_counts` | Independently filter the synthetic tool execution ledger by every `attempt_id` and exact `resource`. Record `case`, `attempt_id`, `resource`, bounded UTC `start` and `end`, `complete_through`, and integer `executions`. Prove source completeness through the window before entering zero. The successful requests before, during and after the block serve as positive controls. |

A successful match proves the five recorded cases for the reviewed caller and endpoints. Obtain separate evidence for every additional approved caller or network path before claiming coverage. A direct endpoint that is unreachable at the network layer needs its own scoped network-denial proof. Off-network traffic to public vendor MCP endpoints remains outside this Azure test.

## Prove a Studio invocation through the BYO Tooling Gateway

Keep this proof separate from native Agent 365 control of an Azure APIM server. Microsoft currently lists Copilot Studio, Visual Studio Code, Claude Code and GitHub Copilot CLI for preview BYO use. Foundry and Microsoft 365 Declarative Agents are excluded. Codex desktop is absent from the supported list. Use a dedicated, synthetic public HTTPS test endpoint with Entra authentication. Keep internal origins behind their existing private and identity controls. Server approval and Entra consent precede use, and the preview does not support republishing a new version of the same registration. [Microsoft BYO MCP support and prerequisites](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server)

### Prepare the one-server registration

Use a private JSON binding with `lane: lab`, `run`, `tenant_id`, `client: copilot-studio`, `auth_type: EntraOAuth`, `server_name` equal to the run alias plus `-byo`, the approved `server_url`, `publisher`, `tool`, `audience_app_id` and `remote_scope` equal to `api://<audience_app_id>/.default`. Confirm the synthetic endpoint accepts only the approved Entra flow and has independently reviewed audience and caller restrictions before requesting publication.

```sh
umask 077
python3 scripts/tooling_gateway.py prepare --binding "$PRIVATE_BYO_BINDING" --out "$PRIVATE_REGISTRATION"
a365 develop-mcp register-external-mcp-server -f "$PRIVATE_REGISTRATION"
```

The first command creates the secret-free registration JSON locally. The second is the authorized operator's tenant action after prerequisite and endpoint review. Use `scripts/agents.py --check-tooling-gateway --check-catalog` with the normal tenant and subscription arguments for read-only prerequisite evidence. An authorized admin reviews the request and grants the required consent. In Studio, add the MCP server by choosing the approved entry from the registry. Run the synthetic tool once and retain the Studio execution receipt. [Registration and Studio selection steps](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server#use-an-approved-mcp-server)

### Verify the registry, Studio and Defender receipts

Add `registry_id`, `environment_id`, `agent_id`, `expected_result_sha256`, a completed UTC `start` and `end` window of at most 30 minutes and `join_kind` (`request_id` or `trace_span`) to the binding. Set the expected hash from the reviewed synthetic result. Use the same canonical result encoding when projecting the Studio tool result. Keep raw prompts, results and credentials in their approved systems.

| Source | Minimum projection |
| --- | --- |
| Microsoft 365 registry | `tenant_id`, `registry_id`, `tool`, `server_url`, `remote_scope`, normalized `status`, `consent_verified`, and `observed_utc`. Record current approval and consent before the invocation. |
| Studio execution | `tenant_id`, `registry_id`, `environment_id`, `agent_id`, `tool`, `client`, `selection`, `outcome`, `result_sha256`, `started_utc`, `finished_utc`, `execution_reference` and the shared native request ID or trace and span pair. Set `selection: m365_registry` only after confirming the selected registry entry. |
| Defender Advanced Hunting | Array with `tenant_id`, `registry_id`, `agent_id`, `tool`, `action_type`, `report_id`, `utc` and the same native correlation fields. Use the [bounded candidate query](../queries/regional-diagnostics/agent365-byo-studio.hunting.kql) and inspect the event under the SOC reader. |

```sh
python3 scripts/tooling_gateway.py verify --binding "$PRIVATE_BYO_BINDING" \
  --registry "$PRIVATE_REGISTRY_RECEIPT" --studio "$PRIVATE_STUDIO_RECEIPT" \
  --hunting "$PRIVATE_DEFENDER_PROJECTION" --out "$PRIVATE_BYO_RECEIPT"
```

Microsoft's documented hunting example identifies Tooling Gateway execution with `ExecuteToolByGateway`. The query helps find candidates. If the two source exports do not expose a common native request ID or exact trace and span, leave correlation open. A tool name, nearby timestamp or shared trace by itself cannot establish traversal. Remove only the owned test registration through the owner workflow and close any remote endpoint and credential separately. [Defender Tooling Gateway activity and registration removal](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server#monitor-and-observe-mcp-server-activity)

## Run the offline agent audit review

Keep the approved binding and projected APIM, audit and optional dependency inputs in private files. Supply a fresh review alias so multiple review attempts can reference the original source run without modifying it. The offline plan binds each source digest. No collection or tenant operation runs.

```sh
python3 scripts/scenario.py agent-audit --run "$REVIEW_RUN" --expires-at "$EXPIRES_AT" \
  --binding "$AUDIT_BINDING" --gateway "$APIM_PROJECTION" --audit "$AUDIT_PROJECTION" \
  --dependencies "$DEPENDENCY_PROJECTION"
```

Omit `--dependencies` when the approved packet lacks that projection. Repeat with `--apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to reconcile the saved inputs, then run `agent-audit --run "$REVIEW_RUN" --verify-evidence --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to rehash the resulting receipt without replay. Retain the approved source files separately so another operator can reconstruct the result.

### Join the exact audit matches to backend outcomes

For a single-gateway incident, add `--incident-binding "$INCIDENT_BINDING" --incident-packet "$INCIDENT_PACKET"` to the offline plan and apply commands. Use the same source run and UTC window in both bindings. Use the [normalized incident packet](incident-reconciliation.md#normalize-evidence-from-each-system) for the client, gateway and backend rows. The review derives the agent rows from exact audit matches and checks the APIM request, trace, span, caller, tool and decision across both projections before reconciling.

The end-to-end section requires evidence of a backend arrival for an allowed read and a complete zero-arrival backend window for a gateway denial. A contextual tool match remains missing in that section. Offline rehearsal `eg-82f7245c4c2b` matched one synthetic allow and one synthetic deny end to end. Its third request remained unresolved. Independent source review and live collection still gate Q06.

Synthetic review `eg-358d4910de87` matched one allow and one denial. A third request shared the trace ID but lacked a parent span and remained contextual. The receipt retains the gap and reports the technical join as incomplete. The review used no Azure resources. Real Agent 365 and Purview source collection, restricted-reader validation and independent source attestation remain open.

### Review audit, locality and tenant evidence together

For the same approved tenant and lane, add `lane` to the agent audit and regional access bindings. Obtain the [regional locality receipt](evidence-retention.md#verify-the-count-only-regional-export) and [tenant readiness receipt](tenant-preflight.md#reconcile-the-eight-owner-handoffs-offline) from their saved inputs. Keep the original receipts private.

Create a private coverage binding with `tenant_id`, `lane`, `audit_run`, `regional_run`, `tenant_run`, `regional_review_sha256` and `tenant_review_sha256`. Add `--coverage-binding "$COVERAGE_BINDING" --regional-review "$REGIONAL_REVIEW" --tenant-review "$TENANT_REVIEW"` to the agent-audit plan and apply commands. Include the incident binding and packet. The reviewed plan pins every file used by the combined report. Each source can use its own run alias, and the tenant and lane must match across all three.

Offline rehearsal `eg-603157010603` recorded two matched incident cases and one unresolved case for Q06, an approved two-workspace count-only projection for Q16, and eight open tenant owner handoffs for Q19. The receipt is a combined index of those findings. Independent source review and live evidence still gate the three acceptance receipts.

#### Reproduce the combined review after expiry

![Three evidence tracks join in a private replay of Agent 365 and APIM correlation, regional count-only export, and eight tenant handoffs](../diagrams/milestones/Q06-Q16-Q19-agent-evidence-replay.png)

The diagram shows the review workflow. The replay reads saved projections and receipts. The regional digest points to evidence held in the approved region.


Regenerate the regional and tenant receipts with the original private inputs. Use the [count-only regional export verifier](evidence-retention.md#verify-the-count-only-regional-export) and [tenant readiness verifier](tenant-preflight.md#reconcile-the-eight-owner-handoffs-offline). The combined review checks both outputs against the original approval.

```sh
python3 scripts/scenario.py agent-audit --run "$REVIEW_RUN" --verify-sources \
  --plan-sha256 "$REVIEWED_WORKLOAD_SHA" --binding "$AUDIT_BINDING" --gateway "$APIM_PROJECTION" \
  --audit "$AUDIT_PROJECTION" --incident-binding "$INCIDENT_BINDING" --incident-packet "$INCIDENT_PACKET" \
  --coverage-binding "$COVERAGE_BINDING" --regional-review "$REGIONAL_REVIEW" --tenant-review "$TENANT_REVIEW"
```

Add `--dependencies` if the original plan included it. The verifier checks the private source digests, reruns the APIM-to-audit and incident joins, and compares the complete report with the archived result. The regional verifier checks a digest pointer to the retained artifact. Share the approved count-only export through the regional review handoff.

For `eg-603157010603`, both regenerated receipts matched their original bytes, and the expired run reproduced its saved combined report. Q06 kept the unresolved link and Q19 kept all eight owner handoffs open.


## December 24 lab entitlement readback

Microsoft Graph reported the existing `AGENT_365` SKU enabled with **two assigned units** and the Agent 365 service plan enabled in the lab tenant. Both Microsoft service principals read back as enabled. Graph denied the catalog read to the current login. This lookup used existing access, required no Azure deployment or license purchase, and did not change tenant configuration. The Stryker tenant, Agent 365 catalog access and end-to-end telemetry still need their own evidence.
