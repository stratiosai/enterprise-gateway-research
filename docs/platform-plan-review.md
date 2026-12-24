# Review an additive corporate Terraform plan

Start with a single SCR change, such as a diagnostic setting attached to the existing monitoring workspace or an isolated pilot route on the AI gateway. The corporate Terraform snapshot has separate environment roots with their own dependency locks and remote backend. Its shared platform module owns the older APIM, AI gateway, model and Foundry resources, network, and logging. Build the protected inventory from the internal target's approved state and resource inventory. Include both gateways, existing model deployments and shared services affected by the proposed module. Resolve indexed instances to their full Terraform addresses. Keep those addresses and IDs inside the internal pipeline.

1. Use the internal GitLab pipeline's approved checkout, Terraform binary, lock file, backend, workspace, and target credentials. Produce a full, refreshed normal plan. Avoid targeted plans, refresh-only plans, and disabling refresh. Keep the saved binary plan, its SHA-256, and its JSON projection together in the protected job. Human review still covers provider and policy diffs, in-place attribute changes, privileges, root outputs, and the target subscription and workspace.
2. Build a private JSON scope with `environment`, `protected`, and `changes`. `protected` maps exact instance addresses to their existing physical `id` values. `changes` maps exact instance addresses to the expected `create` or `update` action. The scope for every environment comes from that environment's own inventory and plan. This synthetic example shows the shape.

```json
{
  "environment": "SCR",
  "protected": {"terraform_data.existing_gateway": "synthetic-existing-id"},
  "changes": {"terraform_data.pilot_route": "create"}
}
```

3. Approve the private projection and scope digests through the protected pipeline. Run the gate with those digests from the review. Saved plans and JSON can expose sensitive values. Keep both within the internal environment with restricted access and expiry. [Terraform plan JSON format](https://developer.hashicorp.com/terraform/internals/json-format) · [Terraform show](https://developer.hashicorp.com/terraform/cli/commands/show)

```sh
umask 077
terraform show -json "$SAVED_BINARY_PLAN" > "$PRIVATE_DIR/plan.json"
python3 scripts/review_platform_plan.py --plan-json "$PRIVATE_DIR/plan.json" \
  --scope "$PRIVATE_DIR/scope.json" --reviewed-plan-sha256 "$APPROVED_PLAN_JSON_SHA" \
  --reviewed-scope-sha256 "$APPROVED_SCOPE_SHA" --out "$PRIVATE_DIR/plan-review.json"
```

4. Require the receipt in the internal pre-apply job. It records counts and both input digests without copying state values or resource IDs. Apply the exact approved binary after verifying its saved hash through the protected job. The checker reads local files. The protected pipeline owns binary provenance, target identity and approval. Drift, imports, address moves, deletes and replacements require a separate reviewed change and a new additive plan. Repeat the baseline and pilot call checks in SCR before planning another environment.
