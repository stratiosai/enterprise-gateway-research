# Azure API Center inventory

Use this module in a separate inventory state. The disposable root uses the default Free plan and creates only the inventory service. The platform owner can enable a system-assigned identity, declare metadata schemas and environments, and assign existing Entra groups the Azure API Center Data Reader role on the exact center.

```hcl
module "catalog" {
  source            = "../modules/api-center"
  name              = "example-platform-inventory"
  location          = "eastus"
  resource_group_id = var.approved_catalog_resource_group_id
  managed_identity  = true

  metadata_schemas = {
    owner              = { title = "Owning team" }
    supportQueue       = { title = "Support queue" }
    toolContractSha256 = { title = "Reviewed tool contract digest" }
  }

  environments = {
    pilot = { title = "Pilot", kind = "testing" }
  }

  discovery_groups = {
    pilot = var.approved_catalog_reader_group_object_id
  }
}
```

For an existing center, import the exact ARM ID to `module.catalog.azapi_resource.catalog` in the approved state. Reconcile location, tags, SKU, identity, metadata and environments before applying. The disposable root includes a moved block for its former address. Review a saved plan and reject any replacement or deletion of a shared center. Use Standard only after reviewing the active linked entitlement or the standalone quote. [API Center plans](https://learn.microsoft.com/azure/api-center/overview#api-center-plans-and-features)

The portal owner configures Entra sign-in and separately verifies that anonymous and excluded users cannot access catalog entries. To link an APIM source, use the sensitive managed identity output through the owning pipeline. The APIM owner grants API Management Service Reader Role at the specific service scope and reviews which definitions may be imported. The center module creates no APIM role assignments. Use the [separate APIM catalog reader Terraform root](../apim-catalog-reader/README.md) for the scoped grant and visible permission inventory. Keep the representative runtime allow and deny tests in the gateway proof. [APIM synchronization and scoped access](https://learn.microsoft.com/azure/api-center/synchronize-api-management-apis) · [Portal setup](https://learn.microsoft.com/azure/api-center/set-up-api-center-portal)

The December 21 Azure role-definition readback showed the API Management Service Reader Role has APIM read actions and no APIM policy write. The API Center Data Reader permits catalog reads, search and definition export. Verify effective access on the actual managed identity and reader group, including inherited assignments, before crediting the permission proof. Restrict the catalog audience to users approved to read its definitions.

Run the two mocked plans with `terraform test`. Validate a live repeat plan with no changes, group-scoped discovery and a denied APIM policy edit before crediting M03.10.
