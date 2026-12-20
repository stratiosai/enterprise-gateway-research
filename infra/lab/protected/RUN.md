# Stage the protected-read lab

The orchestrator verifies the run's resource group and its live $25 and $50 actual-spend alerts before each stage. Use the same run alias as the [budget foundation](../../../plans.md#b0-plan-and-verify-the-azure-budget-foundation). Each root retains separate Terraform state under the private run directory. Only the operator should have access to the plans, state and input files.

After applying the budget and binding the cost estimate, use an interactive terminal with the [service dependencies](../../../services/requirements.txt) installed to run:

```sh
python3 scripts/scenario.py protected-read --profile apim-developer-mcp --run "$RUN" \
  --identity-inputs "$IDENTITY_INPUTS" --runtime-inputs "$RUNTIME_INPUTS"
```

Give the operator the approved image publisher and table evidence-reader grants for this disposable run. Inspect each Terraform plan in its private directory and enter the matching digest at the stage prompt. The runner prepares runtime artifacts, verifies Catalog health, prompts for the A and B browser sign-ins, exports Records decisions, links them to the gateway and Catalog events, and writes evidence hashes before teardown. The private journal is under `.local/scenarios/<run>/protected-read/`. This is a one-shot execution per run. Use the teardown command below to recover after a host failure. A stopped or failed test can retain valuable partial evidence in `evidence/<run>/`.

For separately operated credentials or staged inspection, use the direct commands below.

Use the [security suspension rehearsal](../../../docs/suspension.md) with the staged workflow when a separate security operator will initialize and change suspension state.

1. Generate the full single-region cost estimate under [the runbook](../../../plans.md#b1-lowest-cost-live-proof-target-commands). Include the ACR Basic registry, APIM Developer capacity, both Consumption apps, Vault transactions, table transactions and storage, log ingestion and egress. Bind the resulting file once with `python3 scripts/protected_stage.py bind-cost --run "$RUN" --estimate "$ESTIMATE" --ceiling-usd 50`. Staged runs in this workspace share the $50 ceiling. The ledger retains each estimate for a run that attempted any workload. For a retired budget-only run, `python3 scripts/protected_stage.py release-unused-cost --run "$RETIRED_RUN"` requires empty Terraform state, the absent lab group, the cleanup receipt, and matching successful Azure Activity Log entries for only the budget and group. The original estimate and release receipt remain in the private ledger.
2. Write input JSON outside Git. The identity stage accepts only `{"subjects":{"A":"<lab object ID>","B":"<lab object ID>"}}`. The runtime stage accepts only `image_publisher_id` and `audit_reviewer_id`, both approved user or workload object IDs. The runtime publishing stage accepts only `digest`, `audit_secret_version` and `catalog_secret_version`. Gateway stages derive verified IDs from the existing run state and need no input file.
3. Plan and review each stage in order, first `identity`, `gateway`, and `runtime`. For example:

   ```sh
   python3 scripts/protected_stage.py plan --run "$RUN" --stage identity --inputs "$IDENTITY_INPUTS"
   python3 scripts/protected_stage.py apply --run "$RUN" --stage identity --plan-sha256 "$REVIEWED_SHA256"
   ```

   Use the appropriate inputs for each stage and pass the digest printed by its plan. Azure groups, roles and permission grants must belong to the authorized disposable run. This stage runner refuses Terraform replacement, update and destroy actions during deployment.
4. Run `python3 scripts/protected_artifacts.py --run "$RUN"` with the approved runtime publisher and Catalog app credential operator. It builds the Linux AMD64 image, verifies the pushed manifest, and stores two expiring credentials in the disposable vault. Plan and apply `publish-runtime` using the resulting private `artifact-inputs.json`. Check Catalog and Records readiness. Plan and apply `publish-gateway` once the Catalog origin readback is available.
5. Run `python3 scripts/protected_probe.py --run "$RUN"` with the service dependencies installed. Sign in interactively as A and B when prompted. The probe validates that each selected user matches the protected identity plan. Its wrong-audience control exchanges B's grant through the run-owned Catalog client and submits the resulting synthetic Records token to the live gateway. The token and temporary vault credential remain in memory. The probe stores status and trusted request references, without storing response bodies. It also checks Catalog's direct origin with a valid user bearer and no gateway identity. Run the probe as the authorized run vault operator.

   Export Records events using `python3 scripts/export_records.py --run "$RUN"` under the assigned evidence reader. Run `python3 scripts/protected_evidence.py --run "$RUN" --probe "$PROBE_JSON" --records "$RECORDS_JSON"` with a reader for the run workspace. It binds the signed caller, client and policy revision to the run, joins APIM policy traces to HTTP spans by operation and parent span, then checks the exact APIM request, Catalog call and Records decision IDs. Invalid credentials and wrong audiences are recorded as status-only gateway refusals, with no attributed caller. It rejects missing, duplicate or contradictory source evidence and requires the negative gateway cases to show no backend request. The [scoped queries](../../../queries/protected-read/) select metadata from the run workspace only. Each attempt records its query digests and event and ingestion times where available. [Application Insights telemetry fields](https://learn.microsoft.com/azure/azure-monitor/app/data-model) The script polls a bounded number of times and retains incomplete attempts. A reviewer must inspect the resulting linkage before issuing the acceptance receipt. Preserve the evidence before teardown.
6. Once evidence is exported, run `python3 scripts/protected_stage.py cleanup --run "$RUN"`. Cleanup works after lease expiry. It removes the Catalog route while the runtime is still available, then destroys runtime, gateway, identity and budget state in that order. It validates the delete plans and refuses unrelated objects. Recover a partial stage using the original private run state. If state is missing, compare Azure and Entra inventory before any manual recovery. An empty Terraform state alone does not prove that Azure billing or directory cleanup is complete.

The combined runner has local tests for digest refusal, probe failure, timeout, interruption and cleanup ordering. The live Entra sign-ins, artifact upload, role propagation, evidence links and recovery on Azure still require rehearsal under M01.07.


## Prove the APIM foundation before app registration

For a disposable lab with approved spend, run the standalone foundation rehearsal while the identity owners prepare the two lab accounts. Set the approved tenant and the two subscription IDs in `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION`, and `LAB_DOMAIN_SUBSCRIPTION`. Supply a fresh run alias, the target East US lab subscription, and the approved budget recipient.

```sh
python3 scripts/prove_gateway_foundation.py --run "$RUN" --tenant "$LAB_TENANT" \
  --subscription "$LAB_PLATFORM_SUBSCRIPTION" --region eastus --contact "$BUDGET_CONTACT" \
  --ceiling-usd 10
```

The runner retrieves the Developer retail quote, applies and verifies the USD 50 budget with $25 and $50 actual-spend alerts, reserves the estimate, and reviews a saved plan against the seven expected foundation resource addresses. It applies one Developer APIM unit, its dedicated workload identity, a global deny policy, and scoped diagnostic resources. It polls through the Terraform apply, independently reads the live Azure configuration, checks the unpublished MCP path, saves evidence, and removes the test. Developer provisioning can take 30–40 minutes. [Microsoft Developer deployment guidance](https://learn.microsoft.com/en-us/azure/api-management/quickstart-arm-template)

This rehearsal exercises the actual APIM foundation. It publishes neither MCP route, creates no Entra apps, and does not prove that a forwarded tool call or its logs are available. The protected-record and federation routes still need a separate approved run. If the process stops before cleanup, use `python3 scripts/protected_stage.py cleanup --run "$RUN"` and verify the budget group and Terraform state. Retain any Azure soft-deletion metadata and associated follow-up owner in the closeout. [Azure APIM soft deletion](https://learn.microsoft.com/en-us/azure/api-management/soft-delete)

## Stage the Basic v2 Agent 365 server-control lab

Use a fresh run in one of the two approved lab subscriptions. Before starting, confirm the [complete Basic v2 cost estimate](../../../docs/campaign-cost.md#basic-v2-agent-365-test-quote), available campaign reservation, license approval, and the Agent 365 owner's approved window. Keep the same USD budget foundation with the $25 and $50 actual-spend alerts. Bind the reviewed Basic v2 estimate after creating the reviewed budget foundation.

```sh
python3 scripts/protected_stage.py bind-cost --run "$RUN" --profile apim-basic-v2-agent365 \
  --estimate "$PRIVATE_ESTIMATE" --ceiling-usd "$APPROVED_CEILING"
```

Follow the staged `identity`, `gateway`, `runtime`, `publish-runtime` and `publish-gateway` workflow above. The cost binding selects one `BasicV2_1` unit and the reviewer checks the exact create set. Keep the developer compound runner for the separate protected-read proof. The Agent 365 workflow needs an explicit pause for the owner to operate the isolated server.

Before publication the Basic v2 gateway has a default-deny policy. Publication adds the protected `catalog` MCP route and a separately addressed `agent365-control` MCP route. Both require the same approved caller and gateway credentials and use the same synthetic backend. The second route proves that a block on the first API leaves another API functioning on the same gateway. Direct access to the synthetic origin must still fail at its gateway identity check. Basic v2 does not supply the private-network isolation proof. [Azure APIM tier capabilities](https://learn.microsoft.com/en-us/azure/api-management/api-management-features)

After publishing, correlate the exact API ID with the owner’s Agent 365 inventory. The owner blocks and restores only `catalog` while the operator gathers the [five-case drill evidence](../../../docs/agent365-readback.md#verify-the-isolated-server-block-and-restoration). Export the approved evidence and run the same scoped cleanup command immediately afterward, including on failure. Leave reusable tenant consent to its owner. Verify the group is absent and the original Terraform state is empty.
