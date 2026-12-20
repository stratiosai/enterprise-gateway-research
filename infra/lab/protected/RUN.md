# Stage the protected-read lab

The orchestrator verifies the run's resource group and its live $25 and $50 actual-spend alerts before each stage. Use the same run alias as the [budget foundation](../../../plans.md#b0-plan-and-verify-the-azure-budget-foundation). Each root retains separate Terraform state under the private run directory. Only the operator should have access to the plans, state and input files.

1. Generate the full single-region cost estimate under [the runbook](../../../plans.md#b1-lowest-cost-live-proof-target-commands). Include the ACR Basic registry, APIM Developer capacity, both Consumption apps, Vault transactions, table transactions and storage, log ingestion and egress. Bind the resulting file once with `python3 scripts/protected_stage.py bind-cost --run "$RUN" --estimate "$ESTIMATE" --ceiling-usd 50`. Staged runs in this workspace share the $50 ceiling. The reservation ledger conservatively retains prior estimated spend until a reconciled campaign accounting process is implemented.
2. Write input JSON outside Git. The identity stage accepts only `{"subjects":{"A":"<lab object ID>","B":"<lab object ID>"}}`. The runtime stage accepts only `image_publisher_id` and `audit_reviewer_id`, both approved user or workload object IDs. The runtime publishing stage accepts only `digest`, `audit_secret_version` and `catalog_secret_version`. Gateway stages derive verified IDs from the existing run state and need no input file.
3. Plan and review each stage in order, first `identity`, `gateway`, and `runtime`. For example:

   ```sh
   python3 scripts/protected_stage.py plan --run "$RUN" --stage identity --inputs "$IDENTITY_INPUTS"
   python3 scripts/protected_stage.py apply --run "$RUN" --stage identity --plan-sha256 "$REVIEWED_SHA256"
   ```

   Use the appropriate inputs for each stage and pass the digest printed by its plan. Azure groups, roles and permission grants must belong to the authorized disposable run. This stage runner refuses Terraform replacement, update and destroy actions during deployment.
4. Push the tested AMD64 image to the run registry and store both private credentials using the [runtime instructions](../runtime/README.md). Plan and apply `publish-runtime` using the ACR registry manifest digest and vault version IDs. Check Catalog and Records readiness. Plan and apply `publish-gateway` once the Catalog origin readback is available.
5. Exercise the approved subjects with fresh browser logins. Collect the gateway, Catalog and [Records table](../../../scripts/export_records.py) evidence before deleting resources. Preserve any unmatched or incomplete records. A successful stage receipt proves Terraform completed the stage. It does not verify a caller or satisfy an architecture gate by itself.
6. Once evidence is exported, run `python3 scripts/protected_stage.py cleanup --run "$RUN"`. Cleanup works after lease expiry. It removes the Catalog route while the runtime is still available, then destroys runtime, gateway, identity and budget state in that order. It validates the delete plans and refuses unrelated objects. Recover a partial stage using the original private run state. If state is missing, compare Azure and Entra inventory before any manual recovery. An empty Terraform state alone does not prove that Azure billing or directory cleanup is complete.

The stage runner has local guard tests. It has not yet applied the protected workload in the lab. Publishing the ACR image and writing the vault credentials are explicit operator stages. The end-to-end request and evidence runner remains open under M01.07.
