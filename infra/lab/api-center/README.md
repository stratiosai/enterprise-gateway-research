# Free API Center foundation

This disposable stage creates one empty Azure API Center at the explicit Free SKU. It requires a live budget foundation and a registered `Microsoft.ApiCenter` provider in the selected lab subscription. The stage does not turn on APIM integration, grant catalog-reader access, or advertise an MCP origin. The acceptance check for this stage is a live ARM readback of the Free plan under the bound resource group.

```sh
python3 scripts/protected_stage.py plan --run "$RUN" --stage catalog-free
python3 scripts/protected_stage.py apply --run "$RUN" --stage catalog-free --plan-sha256 "$REVIEWED_SHA256"
python3 scripts/protected_stage.py cleanup --run "$RUN"
```

For the discovery proof, publish a curated asset only after the deployed gateway endpoint passes the live authorization checks. Use the approved gateway URL and verify discovery with a separately assigned catalog reader. A Free API Center supports only one linked API source, so the two-source federation check requires a separately reviewed Standard catalog or a curated inventory backed by separately verified gateway sources. A curated result alone does not pass the two-source synchronization test.

See [API Center limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits#azure-api-center-limits) and [Register a remote MCP server](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server).
