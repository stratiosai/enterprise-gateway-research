# Regional Azure diagnostics

Stryker's snapshot already provisions Log Analytics, Application Insights and firewall diagnostics. The protected lab also configures per-API diagnostics on the Catalog and federation routes, with W3C trace context, body capture disabled and full sampling for the disposable proof. Review the existing settings before adding more routes. [Stryker baseline](baseline.md) · [Protected lab settings](../infra/lab/protected/logs.tf)

## Read the current routes

Create a private binding with `tenant_id`, `workspace_id`, `workspace_region` and `resource_ids`. Use the approved Entra tenant, the existing regional workspace ARM ID, its exact region code, and one to 25 resource ARM IDs. The script verifies each Azure subscription's tenant and the workspace's region before reading advertised log categories and enabled diagnostic settings. [Azure diagnostic settings](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/diagnostic-settings)

```sh
umask 077
python3 scripts/diagnostic_inventory.py --binding "$PRIVATE_DIAGNOSTIC_BINDING" \
  --out "$PRIVATE_EVIDENCE/diagnostic-inventory.json"
```

| Source | Reviewed categories |
|---|---|
| API Management | `GatewayLogs` for resource-level diagnostics. The native MCP dimensions are emitted into Application Insights requests when APIM is linked to that logger. Query `AppRequests` in a workspace-backed component. [APIM MCP monitoring](https://learn.microsoft.com/en-us/azure/api-management/monitor-mcp-servers) |
| Application Gateway and WAF | `ApplicationGatewayAccessLog` and `ApplicationGatewayFirewallLog` |
| Azure Firewall | `AZFWApplicationRule`, `AZFWNetworkRule` and `AZFWDnsQuery` |
| Container Apps environment | `ContainerAppConsoleLogs` and `ContainerAppSystemLogs`. The runtime owner verifies application-side redaction. |
| Table service | `StorageWrite` and `StorageDelete` on the exact `tableServices/default` resource. Application transaction decisions continue through the protected-read evidence contract. |
| Azure Key Vault | `AuditEvent` |
| Azure OpenAI or Cognitive Services | `Audit` and `AzureOpenAIRequestUsage` when advertised. Keep the owner-reviewed usage scope. [Cognitive Services supported categories](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-logs) |

The receipt identifies categories already covered through explicit entries or category groups. It also identifies missing categories, unsupported categories, unresolved groups, different destinations and multiple or external sinks. Treat permission errors independently of absent settings. An enabled route proves configuration. Collect a fresh event to identify its actual table and verify ingestion.

For a Container Apps environment, also read `container_apps_log_route`. A `configured_direct_workspace` result identifies the existing direct Log Analytics destination and the two `_CL` tables. The category rows still describe Azure Monitor diagnostic settings. A missing diagnostic setting in this mode calls for reviewing a migration before applying one. Match the existing workspace, inventory affected queries and alerts, then use fresh canary events in the resource-specific tables to verify any planned cutover. In `azure-monitor` mode, use the settings inventory to establish routing. The receipt records only the destination mode, workspace match and table names for the direct route. [Container Apps migration and table schemas](https://learn.microsoft.com/en-us/azure/container-apps/migrate-logs-azure-monitor)

## Apply only approved missing routes

Attach [the diagnostics module](../infra/modules/regional-diagnostics/main.tf) to the owning Terraform state. Set `workspace_id` to the approved workspace. Supply a `targets` map with the exact `resource_id`, setting `name`, diagnostic destination `mode` and reviewed `categories`. Start with categories marked `missing`. For a target with existing coverage, change or import the existing resource under its owner if a change is required. Resolve duplicate destinations and unknown groups before applying a new route. The module verifies the service advertises every selected category. Native MCP logging remains an APIM per-API Application Insights setting with body capture disabled.

Use the [billable usage query](../queries/regional-diagnostics/billable-usage.kql) for complete UTC hours before and after the scoped change. It reports workspace totals by table, plan, quantity unit and meter. Verify sampled traffic, table plan, retention and export charges with the workspace owner. Use separate evidence for pre-existing traffic and the canary so the incremental ingestion is attributable. A shared `AzureDiagnostics` total combines several resources. Check each resource's table and the note on export costs. [Azure Monitor cost and usage](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cost-logs) · [Usage table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/usage)

Collect a fresh synthetic gateway request, its scoped backend outcome and enabled infrastructure events. For a native MCP route, use the [AppRequests projection](../queries/regional-diagnostics/native-mcp.kql) with the exact component and server. Narrow the window if it returns 501 rows. Join the operation and span fields to the rest of the run receipts. Keep the run ID, timestamps, exact sources and versions in the private evidence packet. M05.01 requires a reviewed live inventory, applied settings where needed, ingestion and duplicate-routing evidence, and a table-level cost review.

## Verify the APIM request lifecycle

Both disposable protected routes emit `mcp.lifecycle` events. These include the run, route, gateway, policy revision, APIM request ID, a fixed outcome and forwarding state. The operator can trace a caller validation failure without extracting claims from the rejected token. Authentication errors use the failed validation policy's ID. Throttles use a gateway rate-limit reason or gateway 429 before the forward stage. Backend HTTP responses retain their own response stage. The existing decision traces retain the approved authorization context for valid callers. [APIM error handling](https://learn.microsoft.com/en-us/azure/api-management/api-management-error-handling-policies)

Collect the `x-mcp-request-id` returned by APIM for each deliberately issued synthetic attempt. Prepare a private binding with `run`, `gateway`, `revision`, `route` (`catalog` or `federation`), UTC `start` and `end`, and a `cases` list. Each case contains `request_id`, expected `outcome` and `http_status`. Supported controls include `authentication_error`, `throttle`, `policy_denied`, `upstream_http_response` and `backend_connection_error`. Run throttle controls where a test rate or quota policy has been explicitly enabled and reviewed. Preserve separate request IDs for retries.

Substitute the exact approved component, gateway, run, policy and request IDs in the [lifecycle query](../queries/regional-diagnostics/mcp-lifecycle.kql). Save the rows as a private JSON array and preserve the original query receipt for source review. The query joins only a trace with the same HTTP request span. The verifier requires one terminal event, and a preceding forward event when the expected request reaches the backend pipeline. A forward event records selection of the forwarding path. Verify backend delivery and application results with independent runtime receipts.

```sh
python3 scripts/verify_mcp_lifecycle.py --binding "$PRIVATE_LIFECYCLE_BINDING" \
  --projection "$PRIVATE_LIFECYCLE_PROJECTION" --out "$PRIVATE_EVIDENCE/lifecycle-verified.json"
```

Keep M05.02 open until the live APIM run shows the expected lifecycle events and stopping points. Use the separate runtime result to distinguish an accepted HTTP response from a successful MCP tool action.

## Verify ordinary HTTP API observability

For the pilot team's read-only HTTP route, return the APIM-generated request ID to the approved client and replace any incoming header of the same name on the backend hop. Have the backend put that ID into the `apim_request_id` property of its workspace-based Application Insights request event. Do not attach the bearer token, request body or response body. Issue a synthetic allowed read and a gateway-denied read.

Query [APIM GatewayLogs](../queries/regional-diagnostics/http-api-gateway.kql) and [team AppRequests](../queries/regional-diagnostics/http-api-backend.kql) over a common UTC window, using the exact two client receipt IDs. The queries preserve unexpected duplicate rows. Review the backend diagnostic setting or SDK configuration to establish that sampling excluded neither test call. Preserve the complete query responses and verify ingestion has covered the entire window before asserting zero denied backend events. [APIM GatewayLogs fields](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewaylogs) · [Application Insights request fields](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apprequests)

The private binding names the `api_id`, exact Application Insights component as `backend_resource_id`, `operation`, `revision`, `method`, `url`, UTC window and the `requests` map with `allowed` and `denied` IDs. Provide the two query row arrays as `gateway` and `backend` in the packet. Record the reviewed query scope, time bounds, ingestion observation, pagination and sampling checks in `coverage`.

```sh
python3 scripts/http_observability.py --binding "$PRIVATE_HTTP_BINDING" \
  --reviewed-binding-sha256 "$HTTP_BINDING_SHA" --packet "$PRIVATE_HTTP_PACKET" \
  --out "$PRIVATE_HTTP_VERIFIED"
```

The verifier requires two unique gateway records, one independent backend 200 for the allowed ID and no backend response or backend event for the gateway-denied ID. Its receipt checks the supplied projection. A live replay and review of the query evidence are required for M05.03.

## Investigate regional signals and prove reader access

Run the regional queries within the approved workspace. The [lifecycle query](../queries/regional-diagnostics/mcp-lifecycle.kql) and [protected-read backend queries](../queries/protected-read/) connect the gateway and protected operation spans. The regional projections cover [denials](../queries/regional-diagnostics/denials.kql), [high token requests](../queries/regional-diagnostics/high-token-requests.kql), [exception types](../queries/regional-diagnostics/exceptions.kql), [policy writes](../queries/regional-diagnostics/policy-writes.kql) and [missing synthetic responses](../queries/regional-diagnostics/missed-probes.kql). Use bounded UTC windows and exact resource IDs. The token query requires approved usage telemetry with message capture disabled. The policy-write query surfaces changes for comparison with the approved revision. The missed-probe query uses request IDs actually sent by the approved runner. [Cross-workspace query permissions](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cross-workspace-query#permissions-required) · [Gateway token usage schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewayllmlog)

Choose three existing approved workspaces containing one documented synthetic `AppRequests` event each. Use the following proof shape in the pilot. The named regional owner serves as a positive witness for the restricted event.

| Delegated test role | Team workspace | Shared workspace | Restricted region |
|---|---|---|---|
| Team reader | Visible | Denied | Denied |
| Central investigator | Visible | Visible | Denied |
| Unauthorized control | Denied | Denied | Denied |
| Regional owner | | | Visible |

Create a private binding with `run`, UTC `start` and `end`, `tenant_id`, `login_subscription`, `principals` and `workspaces`. Use a subscription accessible to the designated test sessions for `login_subscription`. Bind distinct approved principal object IDs with the aliases `team`, `central`, `unauthorized` and `regional_owner`. The `workspaces` keys are `team`, `shared` and `restricted`. Each contains `workspace_id` (ARM ID), `workspace_guid` (customer ID), `insights_id` (component ARM ID), `region`, `trace_id` and `span_id` for its exact synthetic request. Use the same binding file for the location reader and every test session.

```sh
umask 077
python3 scripts/regional_access.py locations --binding "$PRIVATE_BINDING" --out "$RECEIPTS/locations.json"
python3 scripts/regional_access.py reader --role "$APPROVED_ROLE" --binding "$PRIVATE_BINDING" \
  --out "$RECEIPTS/$APPROVED_ROLE.json"
python3 scripts/regional_access.py verify --binding "$PRIVATE_BINDING" --receipts "$RECEIPTS" \
  --out "$RECEIPTS/regional-verified.json"
```

Run `locations` with the approved metadata reader, then run `reader` once from each role's own signed-in Azure CLI context. These count-only queries execute independently per workspace. The verifier accepts an explicit `InsufficientAccessError` as a denial, a single matching row as visibility, and the independent regional-owner receipt as proof that the restricted test event exists. Review the effective Log Analytics access mode and any other exports as separate evidence for the regional data boundary. [Workspace access controls](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access) · [Logs API authorization errors](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/timeouts#insufficient-permissions)

### Verify one approved cross-workspace count query

Use the central investigator's delegated session with the same binding. The query uses explicit workspace IDs and returns a count for each of the team and shared scopes. The independent per-workspace matrix still supplies the restricted denial and regional-owner control. [Azure Monitor cross-workspace queries](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cross-workspace-query)

```sh
python3 scripts/regional_access.py cross-workspace --binding "$PRIVATE_BINDING" \
  --out "$RECEIPTS/cross-workspace.json"
python3 scripts/regional_access.py verify --binding "$PRIVATE_BINDING" --receipts "$RECEIPTS" \
  --cross-workspace-receipt "$RECEIPTS/cross-workspace.json" \
  --out "$RECEIPTS/regional-cross-workspace-verified.json"
```

The verifier checks the central principal, query digest, same binding and one match in each approved workspace. It rejects partial responses and extra result columns or scopes. The receipt verifies only this count projection and the bound reader matrix. Review retention and other evidence exports separately before closing Q16.
