# Enterprise gateway engineering drawings

[Open the six-page PDF](../../output/pdf/enterprise-gateway-engineering.pdf) · [Implementation checklist](../../plans.md) · [API Center onboarding](../../plans.md#azure-api-center-implementation) · [Upgrade decisions](../../PLATFORM-UPGRADES.md)

**Proposed target design.** Follow a single `read_record` request from discovery to incident response. The hostnames, IDs, resource groups and subscriptions are examples. Only the [local demonstration](../../docs/local-proof.md) has run in this project. No cloud deployment is implied.

For exact implementation flows, use the editable [engineering detail diagrams](engineering-details.md). They distinguish the design/control plane, runtime request plane, network attachments, delegated token exchange and evidence joins. The raster plates below remain overview illustrations.

![Updated enterprise gateway overview showing central and federated gateways, API Center discovery and observability scopes](SYS-00-enterprise-gateway-overview.png)

The overview is a visual orientation aid. The current Microsoft Agent 365 capability split is described precisely in [engineering details](engineering-details.md): APIM v2 supports inventory and whole-server blocking; tool-level control and tool activity telemetry require the AI Gateway preview.

![Two independent gateway paths and one shared enterprise inventory](SYS-00-gateway-topology.png)

| Drawing | Engineering question | Acceptance checks |
|---|---|---|
| [SYS-00 · Platform topology](SYS-00-gateway-topology.png) | Can a second team use its own gateway under the same controls? | Q01, Q03, Q05, Q20 |
| [NET-01 · Private routing](NET-01-private-routing.png) | Where do TLS, DNS, Private Link, NSGs and VNet integration apply? | Q04, Q07, Q14, Q17 |
| [IAM-02 · Token exchange](IAM-02-token-exchange.png) | Which token can each API accept and who decides record access? | Q02, Q09, Q15, Q22 |
| [CAT-03 · API Center](CAT-03-api-center.png) | Which identity may publish, synchronize, discover or invoke a service? | Q03, Q05, Q08, Q10 |
| [SOC-04 · Evidence](SOC-04-evidence.png) | Which joins establish the caller, gateway decision and backend outcome? | Q06, Q16, Q19, Q20 |
| [OPS-05 · Emergency suspension](OPS-05-emergency-suspension.png) | What stops a release from removing an active security block? | Q12, Q13, Q21, Q23 |

## Engineering detail diagrams

The companion [implementation-level set](engineering-details.md) contains five editable diagrams:

- Control plane versus discovery versus live request, including central and federated gateways.
- Standard v2 APIM Private Endpoint and outbound VNet integration with subnet delegation, DNS, NSG and public-plane limitations.
- Entra delegated MCP token validation and OBO exchange with per-tool and per-record enforcement.
- Source-specific observability and exact versus contextual evidence joins.
- A disposable profile sequence that separates Basic v2, Standard v2 networking, optional WAF and tenant-owned security integrations.

## Review a single call

1. **Publish.** The team submits the [manifest](../../examples/catalog.yaml). GitLab uses OIDC to obtain the release identity scoped to the selected gateway. CI reviews the generated policy and Terraform diff. The platform and domain publishers use separate state and permissions. The CI subscription in CAT-03 is optional.
2. **Discover.** The [API Center integration](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis) reads approved APIM sources across a single Entra directory. Restrict raw inventory and curate consumer records if the source includes internal origins. A developer signs into the [portal](https://learn.microsoft.com/en-us/azure/api-center/set-up-api-center-portal) and finds the owner, access process and `https://tools.example.invalid/catalog/mcp`. Attempting a tool with catalog read rights alone must fail.
3. **Connect.** The enterprise name resolves to a regional WAF listener. It opens a fresh TLS session using the APIM origin host for SNI. Private DNS resolves that origin to the [gateway private endpoint](https://learn.microsoft.com/en-us/azure/api-management/private-endpoint). Standard v2 [outbound VNet integration](https://learn.microsoft.com/en-us/azure/api-management/integrate-vnet-outbound) uses another dedicated subnet. Verify private routes, backend ACLs and streaming with each real client. App Service is an illustrative host.
4. **Authorize.** APIM and the MCP server both validate token A because they protect the same resource. The confidential server exchanges A [on behalf of the user](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow) for token B with the Records API audience. The data service checks tenant, subject, scope and record ACL. Keep this delegated flow separate from managed-identity inference, autonomous jobs and the public vendor fixture.
5. **Trace.** Join the policy trace and request span on operation ID **and** the trace's parent ID against the request span ID. Compare the APIM request ID with the gateway correlation ID. Verify the actual tool result against an independent record audit or invocation counter. Only correlate Microsoft 365 activity by exact IDs when the client propagates them. Device events supply context. SOC-04 follows one request from gateway to product subscription. M08 also exercises a distinct domain gateway.
6. **Contain.** The [Agent 365 integration](https://learn.microsoft.com/en-us/azure/api-management/agent-365) is a preview dependency. The Standard v2 drill uses a whole-server block plus independent backend enforcement. Individual tool restrictions stay in service and gateway policy. Retest during deployment and rollback, then verify authorized restoration. The proposed 300-second target is independent of catalog synchronization.

## Scope and production notes

Use Q11 and Q18 in the [acceptance contracts](../../plans.md#acceptance-contracts) to measure cost, workload isolation and the threshold for a rebuild. These drawings provide no measured cost or capacity claims.

SYS-00 and OPS-05 use the [official Azure icon collection](https://learn.microsoft.com/en-us/azure/architecture/icons/). The four middle drawings use generated product illustrations. The [generation prompts](prompts.md) are available for revisions.
