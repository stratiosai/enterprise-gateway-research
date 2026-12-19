# Enterprise gateway upgrade brief

**Decision proposed · 19 Dec 2026** — Extend Standard v2 API Management (APIM). Central IT operates ingress, policy and audit. Teams own services, releases and data permissions. Start with one protected MCP tool in SCR. Keep the model router stable.

**Request path** · Enterprise DNS → regional Application Gateway WAF → private APIM → team API or MCP server → authorized data. Web pages go directly from WAF to the web app.

| [Design question](docs/architecture-review.md) | Recommended decision |
|---|---|
| 1 · Centralization | Central APIM by default. Certify independent gateways against the same tests. |
| 2 · Identity | Check client, audience and scope. Reauthorize each record as the user. |
| 3 · Ownership | Teams submit manifests. A platform pipeline publishes MCP at service scope. |
| 4 · Availability | Fail over only to approved regions with spare model and backend capacity. |
| 5 · Governance | Enforce inherited policy, restricted origins and drift detection in CI. |
| 6 · Observability | Join Agent 365 and Purview events to APIM decisions and backend effects. |
| 7 · Entry routes | Separate partner and public listeners. Use private DNS for internal traffic. |
| 8 · Discovery | [Azure API Center](plans.md#azure-api-center-implementation) lists approved routes, versions and owners. |
| 9 · Human approval | Bind sensitive writes to one user, exact arguments, expiry and one use. |
| 10 · Vendor changes | Pin tool names and schemas. Quarantine additions until reviewed. |
| 11 · Cost | Attribute retries to products. Cap tokens and concurrency by product and region. |
| 12 · Outages | Deny unverifiable access. Buffer audit durably or stop sensitive writes. |
| 13 · Revocation | Security blocks callers at gateway and backend. Target five minutes in the pilot. |
| 14 · Streaming | Disable response buffering. Verify discovery, idle streams and reconnects. |
| 15 · Offboarding | Expire grants, end sessions, transfer sponsorship or retire the service. |
| 16 · Evidence | Keep raw logs regional. Authorize scoped security queries across workspaces. |
| 17 · Migration | Keep the URL and audience. Shift a small traffic share first and test reversal. |
| 18 · Rebuild threshold | Split only for proven isolation, recovery, protocol or ownership constraints. |
| **Additional decisions** | **Conditions for release** |
| 19 · Tenant readiness | Verify licenses, consent, connector health and managed device coverage. |
| 20 · Proof | Reconcile calls across two subscriptions with Sentinel and Defender XDR. |
| 21 · Rollback | Preserve the known-good private origin. Rehearse regional and policy rollback. |
| 22 · Nonhuman access | Scope autonomous identities separately. Require vendor proof of user access. |
| 23 · Emergency controls | A security block overrides deployment. Prove it survives redeployment. |

**First release** · One allowed read and one denied read of the same record, through the same tool, with a traceable decision for each. Expand only after the controls below pass.

<details>
<summary>Terraform changes and delivery order · Platform, network and identity owners</summary>

### What changes in the platform

Design review against the supplied **0.0.11** snapshot, the [baseline](docs/baseline.md) and [Observable-MCP](https://github.com/stratiosai/Observable-MCP/tree/ba8c0172d8bb09b356f6251c92a081efb3034117). Security, networking, identity and software delivery reviews converged on the recommendations above. This is an implementation specification. Proposed files and jobs have not been deployed. Verify live state before adoption.

| Order | Existing file or proposed addition | Repository-controlled change |
|---|---|---|
| 1 · Inventory | `.gitlab-ci.yml`, `environments/*/terraform` | Keep OIDC and remote state. Add a read-only preflight for target tenant, subscription, providers, permissions, cost, current edge, both APIM instances and dependencies. Import existing objects before changing ownership. Protect replacements of shared APIM, Foundry, DNS and logging resources. |
| 2 · Publish | `terraform/apim-aigw.tf`, `add-gw-app-roles.tf`, `gateway-endpoints/` | The current folder scan can add an app role for an unwired scaffold. Drive routes, diagnostics, roles and [API Center](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server) metadata from one enabled, validated [manifest](examples/catalog.yaml). Preserve existing role IDs and assignments. Separate permission grants from endpoint publication. |
| 3 · MCP | New `terraform/modules/mcp/`, existing global XML and endpoint templates | Wire a synthetic backend first. Pin and test [AzAPI service/apis](https://learn.microsoft.com/en-us/azure/api-management/manage-mcp-servers-rest-api) at `2025-09-01-preview`, `type=mcp`, `mcpProperties.transportType=streamable`, JWT-only, no subscription key. Require preview acceptance. Verify effective parent policy and actual registration. Restrict [workspaces](https://learn.microsoft.com/en-us/azure/api-management/workspaces-overview) to compatible ordinary APIs. They exclude native MCP and can use the service identity. |
| 4 · Ingress | New `edge.tf`, update `networking.tf`, `routing.tf`, `apim-aigw.tf` | Reuse an equivalent enterprise edge or deploy regional WAF_v2 with TLS and distinct listeners. Terminate private custom names there. Use the default APIM origin host for TLS through a [Gateway private endpoint](https://learn.microsoft.com/en-us/azure/api-management/private-endpoint) and linked `privatelink.azure-api.net`. Limit endpoint sources and backend access. Verify approved traffic, then disable APIM public access and prove direct access fails. [VNet integration](https://learn.microsoft.com/en-us/azure/api-management/integrate-vnet-outbound) is outbound. Stage replacement of wildcard HTTP/S egress using observed dependencies. |
| 5 · Scale | Model router policy, regional environment roots and backend pools | Replace whole-environment caller ceilings with [per-gateway budgets](https://learn.microsoft.com/en-us/azure/api-management/api-management-sample-flexible-throttling). Allocate regional shares or reserve centrally for hard caps. All four roots select one region. Add a [separate Standard v2 instance](https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/service/api-management) and state per approved recovery region. Verify [inference geography](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types) independently of ingress because the router uses Global Standard. |

### Runtime rules a Terraform resource cannot enforce alone

- **Identity.** Use AzureAD for Entra apps, scopes and roles. Validate issuer, signature, tenant, expiry, audience and permitted client. A confidential MCP API revalidates its own user token and uses [OBO](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow) for a different downstream audience. Require vendor-supported delegation or an independently verified entitlement mapping. Deny user-sensitive use otherwise. Use managed identities for shared inference and narrowly scoped app roles for unattended jobs. Track a [sponsor](https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin) and expiry.
- **Software.** Enforce tool and argument checks at the gateway and server. Reject empty [Foundry tool lists](https://learn.microsoft.com/en-us/azure/ai-foundry/agents/how-to/tools/model-context-protocol), which allow every tool. Verify approval at execution and use idempotency keys. Never accept a user header as proof.
- **Network.** Keep WAF request inspection. Disable [WAF response buffering](https://learn.microsoft.com/en-us/azure/application-gateway/proxy-buffers) and [APIM response buffering](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events) for streaming. [Front Door excludes SSE](https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/websocket). Use enterprise private DNS failover internally. For public regional listeners, [Traffic Manager](https://learn.microsoft.com/en-us/azure/traffic-manager/traffic-manager-troubleshooting-degraded) can return all degraded origins. Exclude prohibited regions and refuse unsafe requests at runtime.

</details>

<details>
<summary>Agent 365, Defender and audit activation · Security operations and tenant owners</summary>

### Required integration and evidence

Run these as separate least-privilege jobs before the first protected route goes live. Each proposed script supports read-only checks, idempotent reconciliation where supported, and a redacted status artifact. A missing license, unsupported feature or unverified manual action must remain visible. Do not store tokens, onboarding packages or raw audit exports in Git.

| Proposed job or file | Activate | Confirm with evidence |
|---|---|---|
| `scripts/tenant_preflight.py` | Check [Agent 365 entitlement](https://learn.microsoft.com/en-us/office365/servicedescriptions/microsoft-agent-365/microsoft-agent-365), Purview, Defender plans, Intune and Sentinel costs. A tenant admin must grant [one-time Agent 365 policy operator consent](https://learn.microsoft.com/en-us/azure/api-management/agent-365) with API policy write access and discovery across existing and future subscriptions. | Record approval and verify inventory of the actual MCP server plus a controlled block/unblock. Consent alone proves neither routing nor enforcement. |
| `scripts/agents.py` and team instrumentation | Use [Agent 365 CLI](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/reference/cli/setup) for supported registrations and [Microsoft OpenTelemetry](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/microsoft-opentelemetry) to export to Agent 365 and Azure Monitor. Verify delegated export consent or service registration as applicable. | Query [Purview Audit via Graph](https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries) for invocation, inference when present and tool events. Test actual clients. Treat the [BYO Tooling Gateway](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server) as a separate optional route for supported clients. |
| `terraform/logs.tf`, new `security.tf` and `queries/` | Keep regional Application Insights and Log Analytics. Add edge, identity, [MCP diagnostics](https://learn.microsoft.com/en-us/azure/api-management/monitor-mcp-servers) and backend audit. Use an approved primary Sentinel workspace with [AzAPI rules](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/alertrules), [Defender XDR integration](https://learn.microsoft.com/en-us/azure/sentinel/security-alert-schema-differences) and authorized [regional queries](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cross-workspace-query). | Test repeated denials, direct-origin attempts, drift and missing telemetry. Verify incident source, account mapping and alert delivery. Retain the current 90-day workspace default only where approved. Set separate retention and access for each source. |
| `scripts/defender.py` and managed device profiles | Enable Defender for Cloud Apps [Microsoft 365 activities](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table). Deploy Defender for Endpoint [Plan 2](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents) to supported managed desktops via Intune [Windows EDR](https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/deploy-edr) and [macOS profiles](https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune). | Use [Graph hunting](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery) to verify fresh CloudAppEvents, AgentsInfo, DeviceProcessEvents and DeviceNetworkEvents where supported. Report unavailable tables and missing device joins. Device activity alone cannot attribute a cloud call. |
| Subscription security module | Recommend [Defender for Cloud AI services](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-onboarding) on supported Foundry subscriptions. Read current [plan settings](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/get) before changing billing or content inspection. | Verify plan state and alert routing. Require data-owner approval for prompt evidence and Purview content inspection. Verify [Defender for APIs eligibility](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-apis-prepare) per REST API before counting coverage. |

**Product boundary.** The [Agent 365 preview matrix](https://learn.microsoft.com/en-us/azure/api-management/agent-365#supported-capabilities) gives APIM v2 inventory and whole-server blocks. Retain custom tool policy and audit. Pilot [standalone AI Gateway](https://learn.microsoft.com/en-us/azure/ai-gateway/ai-gateway-resource) only for native individual tool blocking, tool activity and [Defender/Purview threat evaluation](https://learn.microsoft.com/en-us/azure/ai-gateway/policy-tool-threat). Threat evaluation requires delegated user credentials. A tool refusal can return HTTP 200 with `isError=true`.

**Automation limit.** GitLab can coordinate Terraform, AzAPI, Graph, CLI and configuration readback. Where tenant consent, connector setup or endpoint enrollment requires an administrator, assign the task to the tenant or device owner, store a protected approval reference and verify runtime events before marking coverage complete.

**Job contract.** Use separate platform publisher, tenant bootstrap and read-only investigator identities. Store desired state in versioned manifests and keep credentials in federated workload connections or Key Vault. Each job returns `verified`, `blocked`, `unsupported` or `failed` with scope, timestamp, configuration revision and a protected evidence reference. Fail rollout for any required control without verified coverage.

- **Azure** — Use AzureRM for supported networks and diagnostics, AzAPI for native MCP and `Microsoft.SecurityInsights/alertRules`. Reference the existing security operations workspace or provision onboarding state once. Update subscriptions only through their owning pipeline.
- **Microsoft 365** — Query Purview with `POST /v1.0/security/auditLog/queries`, poll completion and page through records. Query Defender with `POST /v1.0/security/runHuntingQuery` using `ThreatHunting.Read.All`. Allow for ingestion delay. A successful API response with no matching event is inconclusive.
- **Clients** — Verify each agent connection uses the approved MCP URL. Apply managed endpoint policy for desktop clients. Monitor off-path activity through permitted device and egress telemetry. Public vendor endpoints may remain reachable outside the enterprise on unmanaged devices.

</details>

<details>
<summary>Release gates · Evidence, deployment safety and recovery</summary>

1. **Build once.** Adapt [Observable-MCP scripts](https://github.com/stratiosai/Observable-MCP/tree/ba8c0172d8bb09b356f6251c92a081efb3034117/scripts) for preflight, policy generation, incident verification and reconciliation. Remove fixed request filters, fixture-specific roles and lab ingestion caps. Validate manifests, generated policy, provider locks and plans in all four environments. Use scoped OIDC identities, protected state, immutable plans and serial promotion from SCR through DEV and QA to PROD.
2. **Protect emergency blocks.** Agent 365 inserts managed APIM policy. Read effective policy and version before publish. Stop on active blocks or unrelated changes. Use conditional writes where available, serialize publishers, retain independent backend denial and verify effective behavior afterward. Exercise block → attempted deployment → still denied → security-authorized restoration. Measure time to revoke against an agreed target.
3. **Reconcile evidence.** Record agent, model if known, tenant, subject, client, session, gateway, subscription, trace, request, tool, policy revision, reason, forwarding, HTTP and protocol results. The backend supplies effective principal, opaque record reference and committed outcome. Exclude bodies and credentials. [Lab results](docs/observable-mcp.md) show exact Foundry joins, contextual Studio matches and partial desktop attribution. Never turn an ambiguous match into an exact one.
4. **Prove federation.** Three clients × two gateways in separate subscriptions × Reader lookup, Reader search and Analyst search = 18 primary decisions, 12 allows and 6 denials. Verify no backend call on gateway denials. Separately test two users on one restricted record, an autonomous identity, stale grants, telemetry loss, duplicate writes and unsupported clients. A missing required event fails that coverage claim.
5. **Recover.** Agree service-specific latency, recovery time, acceptable data loss and revocation targets. Rehearse exhausted capacity, all origins unavailable and streaming interruptions. On regression restore the previous private route, policy revision and traffic weights, retaining emergency denies. Verify model and tool calls before retiring old paths.

The five-minute suspension target is a proposed pilot objective, not a Microsoft guarantee. Test active sessions and cached credentials. Fail closed on unknown issuer keys or unavailable mandatory authorization checks. Use replicated last-known-good policy only within its approved validity window. Record tracking gaps separately from a confirmed denial.

</details>
