# Initial curated MCP deployment

![Numbered plan from Git and Terraform through team APIM and catalog API Center, with Entra tenant scope and deployment JSON](../../../diagrams/milestones/M03.07-curated-api-center-deployment.png)

This Terraform module advertises a reviewed remote MCP endpoint under an existing **Azure API Center** asset. It creates one deployment child with the approved consumer URL and exact version definition and environment references. The asset, version, imported specification and environment are prerequisites. The policy publication, APIM route and runtime credentials remain in the owning gateway and identity workflows. [API Center deployment REST contract](https://learn.microsoft.com/en-us/rest/api/resource-manager/apicenter/deployments/create-or-update?view=rest-resource-manager-apicenter-2024-03-01) · [Remote MCP registration](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server)

## Prepare and check the plan

Use the [guarded team release](../../lab/api-center/README.md#prepare-verification-for-a-team-owned-release) and verify the known endpoint with the authorized caller and an independent denial before making it discoverable. For a live run, only the approved publisher writes this deployment. The preparation command reads the sealed run binding, reviewed release, online APIM source and policy, and the scoped Free catalog inventory. It refuses an existing deployment and requires the expected owner, support, tool digest and version lifecycle. The command also checks that both subscriptions belong to the approved tenant.

From the research repository, keep the release inputs and generated files in a private scratch directory. This root is dedicated to one deployment. Use an owner-managed state location and an existing authorized provider context for live runs.

```sh
umask 077
python3 scripts/catalog_deployment.py prepare \
  --binding "$PRIVATE_BINDING" --promotion "$PRIVATE_PROMOTION" --release "$PRIVATE_RELEASE" \
  --reviewed-release-sha256 "$REVIEWED_RELEASE_SHA" --out "$PRIVATE_HANDOFF"
jq '.terraform_inputs' "$PRIVATE_HANDOFF" > "$ABS_PRIVATE_TFVARS"
terraform -chdir=infra/modules/catalog-deployment init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/modules/catalog-deployment plan -input=false \
  -var-file="$ABS_PRIVATE_TFVARS" -out="$ABS_PRIVATE_PLAN"
terraform -chdir=infra/modules/catalog-deployment show -json "$ABS_PRIVATE_PLAN" > "$PRIVATE_PLAN_JSON"
python3 scripts/catalog_deployment.py review-plan \
  --handoff "$PRIVATE_HANDOFF" --reviewed-handoff-sha256 "$REVIEWED_HANDOFF_SHA" \
  --plan-json "$PRIVATE_PLAN_JSON" --out "$PRIVATE_REVIEW_RECEIPT"
```

The reviewer requires a recent readback for a live plan. It accepts only a single deployment creation with the reviewed payload and a create-only `If-None-Match: *` header. The repo has verified that the provider plans this header. The catalog owner must verify the API Center service's response to a conflicting name in a disposable live test before enabling the write path. Review and apply only the same saved binary plan after refreshing the source and catalog preconditions under the designated publisher's release lock. This first-publication path is for an empty deployment set. Version updates and retirement use separate change reviews.

## Rehearse offline and verify after publication

Use `terraform test` to exercise the initial advertisement and refusal of a direct APIM hostname. For inputs from a fixture release, run Terraform with `test -test-directory=rehearsal -var-file="$ABS_PRIVATE_TFVARS" -json -verbose`. Extract the single `test_plan` document and use `review-plan --mocked`. The receipt explicitly marks the simulated plan. The rehearsal passed a release fixture through source and inventory checks into Terraform, verified one create, and refused a changed consumer URL.

After a live publish, use [catalog release verification](../../lab/api-center/README.md#verify-a-curated-mcp-release) and the separate reader and invocation journey. Confirm the old inventory and unrelated assets retain their expected visibility. A plan receipt records no live catalog publication, client discovery or APIM authorization.
