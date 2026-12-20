# Federation identity for one disposable gateway

Use this root once per approved lab run, with an independent state for each gateway. Apply it only after reviewing the exact lab tenant, approved users, connector callbacks and the Terraform plan. The root checks the existing Reader and Analyst accounts and gives each exactly one distinct user role on the resource app. It creates three single-tenant client registrations, each with one exact callback and assignments for the two named users. The client's consent is user-specific and limited to `Mcp.Invoke`. The only application role on the resource is `Gateway.Forward`. The separately reviewed APIM root assigns it to that gateway's managed identity. [Microsoft Entra per-user consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-consent-single-user)

Use a private copy of the identity root and its sibling `resource-api` module. Supply these variables in a private JSON file.

| Variable | Value |
| --- | --- |
| `run` | Unique disposable run ID for this gateway |
| `tenant_id` | Approved lab tenant UUID |
| `actors` | Object with approved `reader` and `analyst` Entra user object IDs |
| `clients` | Object with `foundry`, `studio`, and `codex-desktop`; each entry is `{"kind":"web","redirect_uri":"https://..."}` or `{"kind":"public","redirect_uri":"http://localhost..."}`. A hosted web client may initially omit its redirect URI while its connector generates the exact callback. The public client's approved localhost callback is required at bootstrap. |

This registration root creates no test users, client secrets or licenses. If a connector needs a confidential client, its approving identity owner issues a short-lived credential through the approved secure store and configures it in that connector. Never add the secret to these Terraform inputs. Keep raw Terraform state, plan, IDs, and Graph readback in authorized private storage. Keep the application's foundry, studio, and desktop connections separately bound in the replay manifest. If a native product requires a different Entra trust or connection pattern, record that product dependency before approving the registration.

Use the saved `federation_identity` output as the APIM and fixture identity binding. After a reviewed apply, write only that output object to the private identity file using `terraform output -json federation_identity`. Write a separate JSON object with `reader` and `analyst` from the approved test actor bindings. With the same approved lab Azure CLI sign-in and lab boundary environment used by `federation collect-azure`, run:

```sh
python3 scripts/verify_federation_identity.py --identity "$IDENTITY_JSON" --actors "$ACTORS_JSON" \\
  --subscription "$LAB_SUBSCRIPTION" --out "$IDENTITY_RECEIPT"
```

After APIM assigns its workload role, add `--gateway-principal "$GATEWAY_PRINCIPAL_ID"` and choose a new receipt path. The verifier reads the resource's enabled roles and scope, all three client registrations and callback scopes, the two allowed users on every client, and all six delegated grants. It rejects extra assignments, broad consent, callback drift and the wrong workload identity. This is configuration evidence. Capture fresh client sign-ins and the actual gateway and backend receipts separately.

Detach the APIM route and gateway assignment before destroying the dedicated registrations. Remove any connector credentials through their owning system. Verify the run-owned applications and grants are absent. Use the [guarded federation stages](../../../docs/federation-evidence.md#deploy-the-fixture-using-the-budget-checked-runner) for separate reviewed applies and cleanup in each subscription. Verify the live role assignments after each gateway is provisioned.
