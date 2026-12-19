# Evolve the platform or build a new one?

Treat the publishing process, the gateway runtime and the global edge as separate decisions. A common service definition can drive multiple regional installations. One central team need not deploy every product.

## Compare the choices

| Choice | What changes | Strength | Cost and risk | Choose when |
|---|---|---|---|---|
| A · Extend the existing gateway | Attach an approved edge path, standardize submissions and add one team backend. | Smallest migration and fastest test of governance. | Shared capacity, policy administration and incident impact. Changes to ingress could disrupt existing clients. | Existing operators can enforce publication boundaries and meet recovery requirements. |
| B · Shared edge with regional or domain gateways | Reuse policy modules and a common submission format. Deploy independent gateways where isolation is needed. | Teams can share standards while isolating failures or administrators. | More instances, drift control, distributed quotas, regional credentials and on-call work. | A shared instance cannot meet concrete isolation, availability or scale requirements. |
| C · Separate enterprise platform | Create a new operating team or management boundary, onboard the existing AI gateway as a service, then migrate selectively. | Independent ownership, lifecycle and compliance perimeter. | Parallel operations, new dependencies, identity migration and client cutovers. | Enterprise ownership or mandatory controls cannot be introduced safely into the existing environment. |

**Working recommendation** · Pilot A with a service definition portable to B. If an established enterprise edge exists, integrate with it first. Choose C only with a named constraint and an accountable operator. Keep legacy routes until owners, telemetry and rollback paths are known.

## Five design constraints

### 1. One edge experience may require two transport paths

For ordinary HTTPS, evaluate the existing enterprise edge first. One Azure candidate is [Front Door Premium with a private APIM origin](https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/how-to-enable-private-link-apim). Check [APIM private endpoint limitations](https://learn.microsoft.com/en-us/azure/api-management/private-endpoint), host names, TLS, health probes and how direct traffic is restricted before changing public access.

[Front Door documents no support for Server-Sent Events](https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/websocket). [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) allows JSON or SSE responses. Inventory real client requirements before picking a global path. For required SSE, investigate an approved global traffic director with regional [Application Gateway](https://learn.microsoft.com/en-us/azure/application-gateway/use-server-sent-events) and [APIM configured for SSE](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events). Validate WAF behavior, buffering, timeouts, cancellation and reconnects end to end. A successful JSON call does not establish streaming support.

### 2. Regional placement, recovery and data processing are different

[Microsoft's APIM guidance](https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/service/api-management) places native multi-region deployment in Premium classic. For Standard v2, evaluate separate instances with external routing. Compare independent regions with a tier change on networking compatibility, capacity, policy rollout, cost and recovery. Do not assume per-instance rate counters implement one global budget.

Define eligible regions before latency routing. [Foundry deployment types](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types) determine where model processing can occur. A regional gateway coupled to Global Standard inference does not guarantee regional processing. Review logs, storage and downstream data separately. [Front Door can route to all origins when all probes fail](https://learn.microsoft.com/en-us/azure/frontdoor/health-probes). Exclude forbidden destinations from the candidate group entirely.

### 3. A service identity can be correct for one call and wrong for the next

| Scenario | Gateway decision | Backend and downstream decision |
|---|---|---|
| Application requests inference | Validate the approved audience and workload permission. Enforce model limits. | Model authorizes a narrowly scoped gateway identity. Capture caller attribution before changing credentials. |
| User asks a team API to read a record | Validate a token intended for that API, its delegated scope and permitted client. | The API validates the token again and enforces record access. If it calls another Entra-protected API as the user, obtain a new token for that audience through [on-behalf-of](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow). |
| Agent invokes an MCP tool | Identify delegated versus autonomous access. Require a token for the intended protected resource. | Server checks the tool and the record. Use a separate downstream credential. Follow [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) and avoid passing an MCP token to an unrelated API. |

A proxy and backend can jointly represent a single protected API. A gateway-only token is insufficient for a separate API audience. Never infer human permissions from an unattended workload. If a vendor cannot support delegated access, document a supported mapping and prove equivalent restrictions or exclude that use case.

### 4. Publication permissions determine how much teams can affect each other

[Microsoft warns that policy editors can indirectly use a gateway's managed identity](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-use-managed-service-identity). Prefer team-owned service declarations, centrally controlled policy generation and scoped deployment identities. Verify [parent policy inheritance](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-policies) and execution order. Review any permitted pre-authentication steps such as CORS. Separate attached identities alone do not isolate untrusted policy editors.

### 5. Evidence must survive identity changes

Record an internally generated request identifier, trace context, endpoint, region, policy version, client, pseudonymous subject when applicable, operation, decision and reason category. Compare the gateway record with the backend's decision and downstream outcome. Keep tokens, prompts, document text and raw responses out of the research evidence. Validate retention, access and sampling with the audit owner.

## Cost comparison inputs

Collect requests per second, concurrent streams, token volume, payload size, regions, recovery headroom, edge and WAF charges, gateway units, private connectivity, inter-region transfer, log volume, retention and operator hours. Compare A, B and C at the same load and service objectives. Include temporary dual running and decommissioning in migration cost. No price estimate is justified yet.
