# One enterprise gateway service with federated delivery

[Three-page handout](../output/pdf/enterprise-gateway-review.pdf) · [Draft publishing standard](publishing-standard.md) · [Observable-MCP evidence](observable-mcp.md)

**Proposed direction for discussion.** Make the centrally operated gateway the easiest way to publish. Let teams own services and release changes in their subscriptions. Offer scoped publishing on the shared gateway first. Approve independent runtimes when a team can explain the isolation it needs and demonstrate equivalent controls. This interpretation goes beyond the sketches and needs confirmation.

Open the conversation with **“If a team already operates a compliant gateway, must it move its traffic, or can it keep operating while we centrally verify and revoke access?”** The answer determines whether this is primarily a migration program or a shared governance program.

![Central edge with parallel web, shared gateway and approved federated routes](../diagrams/01-enterprise-gateway.png)

## Six decisions to make

### 1. Centralization — which decisions must be enterprise-wide?

Separate the common name, the authority to publish and the runtime that handles traffic. A single enterprise service can have several regional instances. A team can manage its own API without managing a gateway.

| Pattern | Best fit | Question to resolve |
|---|---|---|
| Central APIM and platform-managed releases | Shared model access and standard endpoints | Can teams get changes out quickly without broad policy rights? |
| Central APIM with delegated publishing | Teams with frequent changes and compatible isolation needs | Can scoped workspace permissions, inherited policy and a tightly controlled pipeline enforce the boundary? |
| Independently operated gateway | Existing domain gateways, incompatible networking or mandatory regional isolation | Can the domain demonstrate equivalent controls, central visibility, emergency disablement and an accountable operator? |

Microsoft documents [APIM workspaces on Standard v2](https://learn.microsoft.com/en-us/azure/api-management/workspaces-overview). Evaluate the existing tier with two teams before paying for more gateways. Verify workspace support for each required backend identity, network mode, MCP feature and diagnostic. Avoid a routine central-to-domain double gateway hop unless each layer has a distinct job.

**Test** — Have two teams release independently. A rollback or load spike in one must stay within the other team's agreed error and latency budget.

### 2. Identity — whose permission is being exercised?

![Two users with the same tool role and different record permissions](../diagrams/02-identity-and-tools.png)

There are three decisions in a request. Can the client reach this endpoint? Can this principal invoke this tool with these arguments? Can that principal read or change this record? An application role for the first decision cannot settle the third.

- For delegated use, establish the authenticated user and client. A gateway and MCP server protecting the same resource can validate a token meant for that resource. When the server calls another resource as the user, acquire a token for that resource through a supported [delegated flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow). Follow [MCP audience and downstream token rules](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).
- For autonomous use, assign a workload identity, owner, narrowly scoped actions and budget. A background job needs explicit authorization even if a user originally created it.
- For shared inference, the gateway may use its managed identity to invoke a model. Keep the original caller for policy, usage and attribution. Separate deployment rights from runtime rights.

**Test** — Two employees have the same agent, tool and scope. Only one may read document R. Prove that the other receives no record through the tool, cache, retry or conversation. Repeat without a human identity.

### 3. Ownership — what can a team ship on its own?

Let the team change a versioned backend, tool schema and application rules within an approved service definition. Reserve shared identities, policy templates, DNS zones and platform-wide role grants for the responsible operators. Decide which changes expand access and trigger review. A new export tool can be a bigger permission change than a new API version.

**Test** — A team publishes and withdraws a route from its repository. It cannot grant itself data access, change an unrelated route or select another team's credential. Record lead time, handoffs, approver and rollback time.

### 4. Availability — when is the nearest healthy region unacceptable?

List permitted processing, storage, inference and audit locations separately. Choose among permitted regions only. Decide whether to queue, degrade to a read-only service or refuse requests when no eligible region remains. A healthy gateway with exhausted model capacity is unavailable to an inference client. A retry of a write could create a duplicate transaction.

**Test** — Rehearse lost model quota, a broken backend, an interrupted stream, regional loss and exhaustion of all permitted destinations. Measure recovery and data loss against objectives agreed per service. See [edge and regional constraints](options.md).

### 5. Governance — how do we keep the enterprise policy effective?

Translate each requirement into a publication check, a runtime control and evidence after deployment. Inventory what actually runs. Review differences against the approved service definition. Decide who may approve a temporary deviation, who is paged on expiry and whether suspension affects one tool, one principal or an entire service.

**Test** — A synthetic change omitting the parent authorization policy fails review. A controlled runtime configuration change generates a drift finding. A security operator suspends one tool and verifies other services continue working.

### 6. Observability — what can an investigator actually establish?

![Reported evidence for Foundry, Copilot Studio and Codex desktop](../diagrams/03-audit-evidence.png)

Ask for the smallest defensible account of one incident. Agent events explain the invocation. APIM establishes the gateway decision. An application or data audit establishes the operation and its effect. Each may be recorded by a different owner. Separate agent identity, OAuth client, user, model and device. Label unknowns instead of inferring these from a hostname or app registration.

**Test** — Give an operator a time, user alias and reported timeout. Have them distinguish a gateway denial, an upstream failure and a completed change whose response was lost. Include two near-simultaneous calls. Score exact, ambiguous and missing joins separately. [Recorded pilot evidence and next tests](observable-mcp.md).

## Additional questions the sketches raise

| Ask the architect | Why it changes the design |
|---|---|
| 7. Are private workloads, partners and employee browsers subject to the same entry route? | Determines DNS views, external trust and when internal routes are legitimate. |
| 8. How does a developer or agent discover the approved endpoint and its owner? | A catalog should expose status, version, intended clients and retirement dates. Registration alone cannot enforce routing. |
| 9. Which actions require human confirmation, and what if the arguments change after approval? | Bind approval to the exact action, target, scope and expiry. Recheck before executing. |
| 10. Can a vendor silently add a tool or change its schema? | A reviewed tool list and schema change process can prevent unexpected exposure. |
| 11. Who pays for retries, long streams and model tokens across regions? | Assign product budgets, isolate heavy users and reconcile regional counters. |
| 12. What if the gateway, identity provider, policy service or audit sink is unavailable? | Set per-action failure behavior, buffering limits, on-call ownership and recovery priorities. |
| 13. Who can stop an agent globally, and how fast must revocation take effect? | Measure cached credentials, active sessions and independent gateways after suspension. |
| 14. Which clients require SSE, long sessions, reconnect or protocol discovery? | Determines approved ingress paths and realistic compatibility tests. |
| 15. What happens when an employee leaves or a service owner changes? | Forces ownership transfer, role removal, stale registration review and retirement. |
| 16. Which evidence can cross a boundary, and who can search it? | Determines central storage versus governed regional queries, redaction and retention. |
| 17. Can customers use the same URL through a gateway migration? | Requires versioning, service identity continuity, client testing and a reversible cutover. |
| 18. What would justify building a separate platform? | Agree in advance which measurable failure of the existing design would warrant a second operating team or runtime. |

## Suggested meeting outcome

Choose one team that uses the shared service and one that already operates independently. Name the owner for each of the six decisions. Agree which controls both teams must demonstrate, how quickly access must be revocable, and what evidence would change the architecture. Record answers in the [decision log](decisions.md).
