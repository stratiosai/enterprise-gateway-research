# APIM workspace foundation pilot

![Numbered Terraform, ARM and APIM workspace plan with scope legend and JSON excerpt](../../../diagrams/milestones/M03.05-apim-workspace-foundation.png)

The Entra card refers to the separate directory boundary. The plan creates only APIM child resources.

Use this module to stage two empty team workspaces under one existing **Azure API Management Premium v2** service. Terraform reads the parent SKU and plans two workspace child resources. This keeps deployment and policy edits with the platform publisher while the pilot evaluates workspace isolation. The module creates neither a gateway nor Azure role assignments. It leaves the existing service SKU and policies alone. [Workspace availability and constraints](https://learn.microsoft.com/azure/api-management/workspaces-overview) · [Workspace ARM resource](https://learn.microsoft.com/en-us/azure/templates/microsoft.apimanagement/2024-05-01/service/workspaces)

In the current ZIP snapshot, the APIM SKU is set to Standard v2. Do not use this stage to resize that gateway. First use an existing eligible approved service, if available. A new Premium v2 service or dedicated workspace gateway requires a separately costed live proof. Native MCP and routes that require Defender for APIs coverage stay outside this workspace pilot. A workspace scope does not by itself isolate data-plane capacity or the service's identity. [Managed gateways and policy security considerations](https://learn.microsoft.com/azure/api-management/workspaces-overview)

## Rehearse without Azure

From the repository root, use an existing private scratch directory for the event file and receipt.

```sh
umask 077
terraform -chdir=infra/modules/apim-workspace-pilot init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/modules/apim-workspace-pilot test -json -verbose > "$PRIVATE_EVENTS"
python3 scripts/review_apim_workspace_plan.py \
  --inputs infra/modules/apim-workspace-pilot/tests/example-inputs.json \
  --mock-events "$PRIVATE_EVENTS" --out "$PRIVATE_RECEIPT"
```

The tests exercise the exact child type, parent, display names and the SKU guards for both an unsupported tier and a missing readback. The verifier reads the full successful mock plan, checks every resource change, and returns the digests of the exact inputs and capture. A live dedicated root plan can use `--plan-json "$PRIVATE_PLAN_JSON"` instead of `--mock-events` with the corresponding private inputs file. Use only a full, fresh plan for that comparison. The reviewer command performs no writes to Azure.

## Close the workspace isolation milestone

For the live proof, start with two synthetic, credential-free HTTPS APIs and known test artifacts. Check the global policy and service-level credentials and managed identities first. Keep policy publication separately owned. Microsoft documents that a global managed-identity policy can make the identity available to workspace APIs through inheritance. Avoid global managed-identity policies in this lane. Before considering direct team editors, prove their effective privileges cannot reach another team or exercise a privileged shared APIM identity. Platform Git intake is the publishing path while that boundary is unverified. [Workspace security considerations](https://learn.microsoft.com/azure/api-management/workspaces-overview) · [Workspace RBAC scope](https://learn.microsoft.com/azure/api-management/api-management-role-based-access-control)

| Test principal | Authorized validation | Required result |
| --- | --- | --- |
| Platform publisher | Publish to a team workspace and read back global and effective policy | Approved change and unchanged global policy |
| Team A scoped collaborator | Inspect the permitted Team A synthetic API | Allowed and attributable to Team A |
| Team A scoped collaborator | Check Team B route, named value and policy entitlements | No access to the seeded Team B artifacts |
| Team A scoped collaborator | Check global policy write entitlement and shared identity access | Refused. Confirm the owner controls can observe the intended resource and policy |
| Team B scoped collaborator | Repeat the same controls with Team A as the other workspace | Own workspace allowed and other workspace refused |

Use test principals and disposable synthetic fixtures. Collect object IDs, assignment scopes, request IDs, outcomes and positive-owner controls without collecting secret values. An empty listing, action denied because the resource is absent, or generic timeout cannot close a negative check. Capture the cost and teardown receipt for any added live resources. The module and scripted review cover the foundation plan. Effective RBAC and runtime isolation remain open.
