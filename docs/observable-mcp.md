# What Observable-MCP contributes

[Architecture review](architecture-review.md) · [Proposed publishing standard](publishing-standard.md) · [Source revision ba8c017](https://github.com/stratiosai/Observable-MCP/tree/ba8c0172d8bb09b356f6251c92a081efb3034117)

**Bring the MCP policy, decision records and replay method into the shared gateway pilot.** The strongest result is that the same employee role got the same tool permissions from three clients even when the clients described failures differently. This supports central enforcement and gives federated teams a common test.

## One incident explains the architecture

An employee can look up a public model but cannot search the catalog. The desktop user sees a timeout. The Foundry tool audit has a blank error field for its denied search. The gateway records a 403 and the missing Analyst role in both cases. The operator can now distinguish a policy denial from a vendor outage. A separate backend record would be needed to establish access to a particular private document.

## Evidence checked

Reviewed the [policy](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/policy/mcp.xml.tftpl), three replay files and [audit comparison](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/foundry-studio-audit-correlation.json). Six recorded Reader requests used three routes on one APIM instance. All three lookups show 200 and all three searches show 403 with `missing_analyst` before forwarding. The separate earlier Analyst success was a desktop test. The three-client run did not test every role on every surface.

| Client and evidence | What could be attributed | Confidence boundary |
|---|---|---|
| [Microsoft Foundry](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/foundry-replay-evidence.json) | Both tool records report an exact match between Purview TraceId and Azure Monitor OperationId. A separate retry links invocation, model inference and tool. | Strongest recorded join. The search audit alone omitted the failure reason. |
| [Copilot Studio](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/studio-replay-evidence.json) | Purview links invocation to tool. The user, tool and time align with the gateway. | Trace IDs differ. Multiple identical concurrent requests could make attribution ambiguous. |
| [Codex desktop](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/codex-desktop-replay-evidence.json) | Bridge reference groups the session. Each gateway decision has a separate request ID. | Endpoint process evidence did not tie a device network event to each gateway request. |

The published evidence contains shortened identifiers and explicit comparison results. This review reconciled the four cloud request prefixes, tools, outcomes and reasons against those results. It did not independently compare private full identifiers, rerun Azure calls or inspect the corporate tenant.

## How it fits the enterprise platform

| Existing capability | What the lab adds | What must be proven before adoption |
|---|---|---|
| Enterprise edge and regional routing | Real client behaviors to exercise through an edge | DNS, origin restrictions, WAF, streaming, regional capacity and failover remain separate work. The lab policy rejects GET and DELETE. |
| Global JWT validation and endpoint roles | Client, audience, delegated scope, tool, argument and role checks on a shared MCP endpoint | Adapt to the existing global policy and approved resource audience. Preserve inherited controls. Replace fixture-specific checks with reviewed tool definitions and schemas. |
| Planned user-sensitive MCP service | A repeatable difference between lookup and search permissions | The lab removes the Authorization header before calling the public vendor. It cannot demonstrate user-specific results. Test the vendor or a protected data API with real delegated semantics. |
| Platform and team repositories | A policy contract and repeatable client tests | Demonstrate a scoped team release, withdrawal and rollback without shared administrator rights. |
| Application Insights and Log Analytics | [Decision-to-request query](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/queries/decision-request.kql), role and reason fields, and a [Sentinel test detection](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/queries/sentinel-reader-denial.kql) | Generalize the rule beyond a single known request. Prove central investigation across two subscriptions. The Defender incident was sourced from Sentinel. |

## What Agent 365 can answer

There are three separate Microsoft integration decisions.

1. **Agent telemetry.** Use [Microsoft OpenTelemetry](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/microsoft-opentelemetry) for instrumented applications. Agent 365 and Purview can supply agent, conversation, invocation, inference or tool context where emitted. Match these to APIM decisions and backend effects. Record missing fields and distinguish exact joins from time-based matches.
2. **Governance of Azure gateways.** The [Microsoft integration matrix](https://learn.microsoft.com/en-us/azure/api-management/agent-365#supported-capabilities) lists inventory and whole-server blocking for supported APIM v2 deployments. Its additional native tool activity, individual tool blocking and threat protection capabilities require AI Gateway. The lab used custom policy on Developer classic. For a new evaluation check the [standalone AI Gateway resource](https://learn.microsoft.com/en-us/azure/ai-gateway/ai-gateway-resource), enrollment, supported server type, tools, licensing and preview status. Confirm an ordinary proxied API appears in inventory before promising coverage. [Threat evaluation](https://learn.microsoft.com/en-us/azure/ai-gateway/policy-tool-threat) requires delegated user credentials and skips calls already rejected by gateway policy.
3. **Microsoft 365 Tooling Gateway.** The [BYO registry path](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server) has its own supported clients. Copilot Studio is listed, Foundry is excluded and Codex desktop is absent from that list. [Consent evidence](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/tooling-gateway-consent-evidence.json) did not prove an approved, governed invocation. The lab's three direct APIM routes worked independently of this path.

**Operational consequence.** Microsoft documents that a managed tool block can return HTTP 200 with a JSON-RPC tool error. Keep transport status, gateway authorization, protocol outcome and business outcome in separate fields. A 200 alone cannot prove a successful tool action. Registering a server also does not force clients to use the gateway. Verify actual routing and restrict direct origin access where the enterprise controls it.

## Two proofs to request

**Data proof first.** Give two employees the same tool role. Let one read a synthetic record and deny the other. Link the permitted read and the refusal to the agent and gateway events. Repeat using a workload that has no user. Capture the effective principal, an opaque record reference and outcome at the backend. Include a repeated simultaneous request to expose ambiguous time-based matching.

**Federation proof next.** Run three clients × two separately administered gateways in different test subscriptions × three cases (Reader lookup, Reader search, Analyst search). Expect 18 primary decisions, 12 allows and 6 denials. Separate retries and protocol setup from the count. Include policy revision, gateway and subscription in the central query. Prove a denied request produced zero upstream calls with an instrumented test backend. Record missing and ambiguous joins explicitly. This is a proposed acceptance test.
