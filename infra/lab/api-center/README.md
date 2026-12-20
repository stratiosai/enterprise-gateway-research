# Free API Center foundation

This disposable stage creates one Azure API Center at the explicit Free SKU. It requires a live budget foundation and a registered `Microsoft.ApiCenter` provider in the selected lab subscription. Azure can seed the workspace with its Swagger Petstore sample. The acceptance check for the foundation is a live ARM readback of the Free plan under the bound resource group.

```sh
python3 scripts/protected_stage.py plan --run "$RUN" --stage catalog-free
python3 scripts/protected_stage.py apply --run "$RUN" --stage catalog-free --plan-sha256 "$REVIEWED_SHA256"
python3 scripts/catalog_fixture.py --run "$RUN"
python3 scripts/protected_stage.py cleanup --run "$RUN"
```

The fixture script creates one metadata-only MCP asset and an unrelated REST control under the bound catalog. It reads back two design versions, removes the MCP asset and confirms the control survives, removes the control, and compares the remaining inventory to the original baseline. It requires a new workspace whose only possible existing entry is the Azure-provided sample. The script records each checkpoint under `evidence/<run>/catalog-fixture-*/`. This proves the inventory lifecycle through ARM. Portal access, remote publication, and live invocation have separate acceptance gates.

For the discovery proof, publish a curated asset only after the deployed gateway endpoint passes the live authorization checks. Use the approved gateway URL and verify discovery with a separately assigned catalog reader. A Free API Center supports only one linked API source, so the two-source federation check requires a separately reviewed Standard catalog or a curated inventory backed by separately verified gateway sources. A curated result alone does not pass the two-source synchronization test.

See [API Center limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits#azure-api-center-limits) and [Register a remote MCP server](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server).
