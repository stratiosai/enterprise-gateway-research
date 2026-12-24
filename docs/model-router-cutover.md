# M03.03 model-router state cutover

![Numbered offline review across the Entra, Terraform and APIM boundaries with plan and receipt JSON](../diagrams/milestones/M03.03-model-router-state-cutover.png)

Make the first cutover a state-only change. The source snapshot has one wired model-router module and five APIM resources that already moved from root addresses to that module. Its existing Entra app role, `model.router.access`, was created manually. The directory scan explicitly excludes that role. Other endpoint folders establish neither a deployed API nor an approved permission. Eligibility for future publication belongs in the reviewed team manifest and registry.

## Establish the private baseline

1. Start from the current internal Terraform revision and the intended workspace, subscription and tenant. Use the owner's approved read access to confirm the five APIM resource IDs, the Entra application **object ID**, the role ID, role value and existing assignment inventory. Terraform state or a refresh plan must agree with the APIM and Entra readbacks. Save those readbacks privately. Use the existing module addresses as sources and [the example baseline](../examples/platform-migration/model-baseline.example.json) as the field template. The example IDs are synthetic.
2. Have the identity owner prepare a separate configuration and import review for the existing app role at `azuread_application_app_role.gateway-endpoint["model-router-model"]`. Mirror the role's existing ID, display name, description, member types and enabled setting. Use the existing role UUID instead of deriving it. AzureAD 3.x imports the role with `/applications/<application-object-id>/appRoles/<role-id>`. Review the import plan for exactly that import and zero remote changes. Verify the unchanged role and assignments after importing. Azure subscription ownership alone cannot complete this Entra step. [AzureAD app role import](https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/application_app_role)
3. In the cutover configuration, move the existing APIM module to `module.gateway_model["model-router-model"]`. Retain the historical root-to-module moves. Add the [module-level move](../examples/platform-migration/model-router-move.tf.example) from `module.model-router-model` to that keyed instance, leaving its inputs and implementation identical. Keep the imported role's address. Key both module inclusion and role definition off one reviewed endpoint declaration. This migration authorizes one existing instance and role. A future publication may propose an endpoint and a role definition through intake, while assignments require permission-owner approval. [Terraform module address moves](https://developer.hashicorp.com/terraform/language/modules/develop/refactoring)
4. Produce a **full**, refreshed, saved Terraform plan in the intended workspace. Save the binary plan and its JSON together in a private directory. The gate needs the full plan so it can inspect every planned mutation. Use the workspace's locked providers and Terraform version. [Terraform plan JSON](https://developer.hashicorp.com/terraform/internals/json-format)

## Verify and record the cutover plan

```sh
umask 077
terraform show -json "$PRIVATE_BINARY_PLAN" > "$PRIVATE_PLAN_JSON"
python3 scripts/review_model_cutover.py \
  --plan-json "$PRIVATE_PLAN_JSON" --reviewed-plan-sha256 "$REVIEWED_PLAN_JSON_SHA256" \
  --baseline "$PRIVATE_BASELINE_JSON" --reviewed-baseline-sha256 "$REVIEWED_BASELINE_SHA256" \
  --out "$PRIVATE_CUTOVER_RECEIPT"
```

Run Terraform in the internal workspace, and run the reviewer from the research repository. Use the digests recorded by the reviewer for the exact files. Keep the plan, baseline, hashes and receipt with the internal change evidence. The script requires a complete plan, exactly five reviewed resource moves, the existing imported role, and zero managed or output changes. It refuses resource drift, in-plan imports, replacements and additional address moves. The receipt records the input file hashes and counts.

The owner reviews the corresponding saved binary plan and controls any state transition. Follow with a fresh full plan and readbacks of the APIM API, both operations, diagnostic, policy, Entra role and assignments. Verify authorized and denied requests using the existing authenticated model-router probes. Treat the current internal workspace state, tenant readbacks and runtime evidence as the acceptance record.

The repository tests exercise synthetic APIM and Entra plan data. An additional offline Terraform rehearsal used a built-in `terraform_data` resource to verify the module move under a real saved plan. Terraform reported zero additions, updates or destroys and retained the resource ID. The internal manifest cutover, separate Entra import and full plan against the target workspace remain open.
