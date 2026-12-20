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
