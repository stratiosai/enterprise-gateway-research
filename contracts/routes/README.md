# Route identity contracts

Attach a reviewed identity contract to each route revision. The product team supplies the operation, backend and data owner. The gateway operator supplies the effective policy revision and runtime principal at each hop. Identity owners approve the exact issuer, audience and grants. Apply the same checks to central and team-operated gateways. [Publishing standard](../../docs/publishing-standard.md)

| Route | Contract | Evidence |
|---|---|---|
| Protected MCP record read | [Catalog to Records](protected-records.md) | Terraform, gateway policy, signed-token tests and local A/B replay |
| Federated MCP tool authorization | [Federated fixture](federated-mcp.md) | Terraform, gateway policy and synthetic handler tests |
| Shared model inference | [Model inference handoff](#shared-model-inference) | Terraform snapshot assessment. Tenant readback is pending. |

## Required submission fields

For every hop, record the source, recipient, operation, issuer, tenant, audience, allowed client, effective subject, scope or role, and enforcement point. Record the credential used on the next hop and the owners of data access and revocation. Give delegated users and unattended workloads separate entries. Account for web sign-in, gateway forwarding, deployment and audit access.

Use signed `azp` for the Entra v2 client and validated `tid` and `oid` for principal attribution. A scope governs which operation the approved client may request on a user's behalf. The data owner decides whether that user may read the specific record. A workload role is bound to a principal and resource. Agent names, trace IDs and correlation headers provide context. Base authorization on validated claims and approved principal IDs. [Microsoft Entra claims validation](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation)

Attach tests to the same policy and deployment revision:

- A valid caller succeeds. A token for another audience fails even if its permission names match.
- An unknown client, missing scope, contradictory subject type and unapproved workload principal each fail.
- A gateway refusal produces zero origin invocations. A record refusal produces an independent data decision and returns no record.
- A workload can perform only its scoped operation. Publisher, gateway, origin and audit-reader credentials remain separately assigned.
- Revocation is checked for fresh calls and existing sessions. The evidence identifies the decision owner and where each request stopped.

## Shared model inference

| Hop | Reviewed configuration | Evidence needed from route owners |
|---|---|---|
| Client to AI gateway | The Terraform snapshot validates Entra bearer tokens and checks an endpoint role or allowed group. | Platform and identity owners read back issuer, tenant, audience, allowed clients, principal type and authorization for the selected model route. |
| AI gateway to model | APIM uses a managed identity for inference. | Gateway and model owners verify the identity client and object IDs, target resource and token audience, and exact RBAC scope. Test one permitted inference and a refusal on an unapproved model resource. |
| Model or agent to enterprise data | Record the effective data principal and operation in the route contract. Use delegated access where the resource supports it. | The data owner approves audience, client, grant and record policy, and reviews one allowed call and one record denial. |

The platform team owns gateway admission and routing. The model owner controls approved deployments and processing locations. The product data owner controls document and record access. [Current platform evidence](../../docs/baseline.md) · [Protected data pattern](protected-records.md)
