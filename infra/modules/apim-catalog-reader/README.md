# API Center reader grant on one APIM source

![Numbered role plan and visible permission inventory across Azure subscriptions sharing one Entra tenant](../../../diagrams/milestones/M03.10-api-center-reader-boundary.png)

This standalone Terraform root plans a single **API Management Service Reader Role** assignment at the exact Azure API Management service scope. The grantee is the existing Azure API Center system-assigned identity read from Azure Resource Manager. The publisher provides no principal override. The source provider's subscription and tenant must match the approved APIM source, and the catalog identity must be in the same tenant. Catalog and gateway can use different subscriptions. [API Center synchronization prerequisites](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis) · [Built-in role definition](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/integration#api-management-service-reader-role)

The built-in definition grants APIM reads and does not include APIM policy writes. It also contains permissions for other Azure resource providers. Scope is therefore important. The root changes only the role assignment. It does not create the center, provision the gateway or link a source. Catalog discovery readers remain separately scoped at the center.

## Plan the grant

Complete the [catalog preflight](../../../docs/api-center-preflight.md) for the intended catalog audience and source. Run `terraform test` from this directory to rehearse without Azure. The mock verifies the assignment's service scope, role definition and catalog principal. It rejects a different Entra tenant and a resource-group-level grant.

For live planning, use the APIM owner's authorized AzureRM provider context in the APIM subscription and authorize the AzAPI reader to inspect the approved API Center. Supply `tenant_id`, `catalog_id` and `apim_service_id` from the approved preflight. Confirm the saved plan has one role assignment and no other managed mutations. Keep this grant in its own state alongside APIM source ownership. If the assignment already exists, set `existing_assignment_name` to its GUID and import the exact Azure role-assignment ID into `azurerm_role_assignment.catalog_reader` before planning. The grant owner controls the apply. Repeat the plan after Azure RBAC propagation.

## Inspect the assigned permissions

From the repository root, an authorized security reviewer can run the following read-only command against the exact resource and representative installed policy paths:

```sh
umask 077
python3 scripts/catalog_role_review.py --tenant "$TENANT_ID" \
  --subscription "$CATALOG_SUBSCRIPTION" --subscription "$APIM_SUBSCRIPTION" \
  --catalog "$CATALOG_ARM_ID" --apim "$APIM_ARM_ID" --assignment "$ASSIGNMENT_GUID" \
  --api-name "$APPROVED_API_NAME" --operation-name "$APPROVED_OPERATION_NAME" \
  --out "$PRIVATE_ACCESS_RECEIPT"
```

The script binds the principal, built-in role and exact source scope to the actual assignment. It checks visible assignments and matching role definitions at the APIM service and representative global, API and operation policy resources. A competing write grant sets `visible_read_without_policy_writes` to false even if the intended reader assignment is correct. This is ARM assignment evidence. Close the live control only after separately verifying the effective read and authorization decision, applicable inherited roles, and owner-reviewed results at all required policy scopes. The receipt keeps `effective_denial_verified` false. [ARM assignment filters](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-list-rest) · [APIM policy actions](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/integration#microsoftapimanagement)
