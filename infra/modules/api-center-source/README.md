# One-way API Center source link

![Numbered source plan, scoped managed identity grant, one-way metadata flow and integration readback with example JSON](../../../diagrams/milestones/M03.11-apim-inventory-sync.png)

This Terraform root plans one Azure API Center `apiSources` resource for an existing APIM service. The service can be in a separate subscription within the same Entra tenant. The root targets an existing dedicated catalog environment and uses the center's system-assigned identity. It creates neither that identity nor its APIM role assignment. Specification import is set to `never` for this raw inventory link. Review what the protected catalog audience can see before linking, including service-level MCP inventory. [Synchronization behavior and same-tenant requirement](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis) · [API Sources ARM schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.apicenter/2024-06-01-preview/services/workspaces/apisources)

Use a separate restricted center for source synchronization. Keep the [curated consumer deployment](../catalog-deployment/README.md) independent so consumers can see the approved hostname without discovering raw source endpoints. Where a specification is needed, review and scrub it before using a separate specification import or curated asset. API Center unlinking can also remove synchronized assets, deployments and the associated environment. Keep the owning state and require a separate review for unlink. [Integration removal behavior](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis#delete-an-integration)

## Prepare one source and verify the plan

Collect a fresh [catalog preflight](../../../docs/api-center-preflight.md) and [catalog reader review](../apim-catalog-reader/README.md). Use the restricted audience approval and exact proposed APIM service. Complete the live least-privilege acceptance checks for the catalog identity before the source owner applies a plan. The catalog owner creates a dedicated existing environment first. The source request contains `apim_id`, `name` and `environment`. Use the environment's short name within the default workspace. The script derives the link's lifecycle from the approved environment and verifies that environment's kind. It checks current source configuration against the reviewed catalog baseline. It refuses an existing link to the same APIM, an occupied name, or a shared environment.

```sh
umask 077
python3 scripts/catalog_source.py prepare \
  --inventory "$PRIVATE_INVENTORY" --reviewed-inventory-sha256 "$INVENTORY_SHA" \
  --approval "$PRIVATE_APPROVAL" --reviewed-approval-sha256 "$APPROVAL_SHA" \
  --access "$PRIVATE_ACCESS_RECEIPT" --reviewed-access-sha256 "$ACCESS_SHA" \
  --request "$PRIVATE_SOURCE_REQUEST" --reviewed-request-sha256 "$REQUEST_SHA" \
  --out "$PRIVATE_HANDOFF"
jq '.terraform_inputs' "$PRIVATE_HANDOFF" > "$ABS_PRIVATE_TFVARS"
terraform -chdir=infra/modules/api-center-source init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/modules/api-center-source plan -input=false -var-file="$ABS_PRIVATE_TFVARS" -out="$ABS_PRIVATE_PLAN"
terraform -chdir=infra/modules/api-center-source show -json "$ABS_PRIVATE_PLAN" > "$PRIVATE_PLAN_JSON"
python3 scripts/catalog_source.py review-plan --handoff "$PRIVATE_HANDOFF" --reviewed-handoff-sha256 "$HANDOFF_SHA" \
  --plan-json "$PRIVATE_PLAN_JSON" --out "$PRIVATE_PLAN_REVIEW"
```

Use the canonical digests of the private JSON inputs. The reviewer verifies a single AzAPI create, the exact cross-subscription source, the dedicated environment, and the omission of an explicit user-assigned identity override. It checks the planned conditional-create header. Confirm the provider respects it during a disposable conflict proof before using the write path. Use an isolated source state and one authorized writer. The reviewer does not accept updates, imports or deletes for this first-link path.

For local proof, run the module's default `terraform test`. To check generated fixture inputs, run `terraform test -test-directory=rehearsal -var-file="$ABS_PRIVATE_TFVARS" -json -verbose`. Extract the single `test_plan` object and call `review-plan --mocked`. The offline rehearsal rendered the request from catalog and reader fixtures, verified the exact create plan, and refused automatic specification import.

## Read back link configuration and verify inventory separately

```sh
python3 scripts/catalog_source.py readback --handoff "$PRIVATE_HANDOFF" \
  --reviewed-handoff-sha256 "$HANDOFF_SHA" --out "$PRIVATE_LINK_READBACK"
```

The receipt records the exact source integration ID, Azure link state, and the provider's last link-state update timestamp when present. It checks the effective source, import mode and target environment. A link-state update alone cannot prove a successful inventory sync. Independently compare the expected APIM assets against the catalog's visible deployments and definitions, and record the last successful comparison. Allow for the documented synchronization window of up to 24 hours. Keep immediate release verification on the curated pipeline. [APIM synchronization timing](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis#about-integrating-an-api-management-instance)
