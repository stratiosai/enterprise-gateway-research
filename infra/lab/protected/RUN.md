# Stage the protected-read lab

The orchestrator verifies the run's resource group and its live $50, $75, $100, $125 and $150 actual-spend alerts before each stage. Use the same run alias as the [budget foundation](../../../plans.md#b0-plan-and-verify-the-azure-budget-foundation). Each root retains separate Terraform state under the private run directory. Only the operator should have access to the plans, state and input files.

After applying the budget and binding the cost estimate, run from one Python environment with the [service dependencies](../../../services/requirements.txt) installed. Use the same interpreter for the parent and the Records exporter, including during evidence-only resume.

For a run with disposable Entra users, export the approved `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` in that terminal so the runner can verify the directory cleanup scope.

```sh
python3 -m venv .local/protected-proof
.local/protected-proof/bin/python -m pip install -r services/requirements.txt
.local/protected-proof/bin/python scripts/scenario.py workload-preflight --scenario protected-read
.local/protected-proof/bin/python scripts/scenario.py protected-read --profile apim-developer-mcp --run "$RUN" \
  --identity-inputs "$IDENTITY_INPUTS" --runtime-inputs "$RUNTIME_INPUTS" \
  --residual-cost-owner "$COST_OWNER"
```

The default invocation prints a local workload plan. Review its bound profile, target IDs, estimate, cost ceiling, expiry and input digests. Use the reviewed digest to apply. The workload approval supplements the separate review of each Terraform plan.

```sh
.local/protected-proof/bin/python scripts/scenario.py protected-read --profile apim-developer-mcp --run "$RUN" \
  --identity-inputs "$IDENTITY_INPUTS" --runtime-inputs "$RUNTIME_INPUTS" \
  --residual-cost-owner "$COST_OWNER" --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

The execution receipt records the cost owner and teardown receipt. Use [combined workload closeout](../../../plans.md#review-a-workload-plan-and-read-its-closeout) to verify the evidence and teardown, and supply the saved billing report when posted charges become available.

Give the operator the approved image publisher and table evidence-reader grants for this disposable run. Inspect each Terraform plan in its private directory and enter the matching digest at the stage prompt. The runner prepares runtime artifacts and verifies metadata-only Azure Monitor diagnostics. It verifies Catalog health and waits for the published route to return a 401 challenge with a gateway request ID. It then prompts for the A and B browser sign-ins, exports Records decisions, links them to the gateway and Catalog events, and writes evidence hashes before teardown. The private journal is under `.local/scenarios/<run>/protected-read/`. This is a one-shot execution per run. Use the [compound recovery commands](README.md#recover-an-interrupted-compound-run) after a host failure. A stopped or failed test can retain valuable partial evidence in `evidence/<run>/`.

For separately operated credentials or staged inspection, use the direct commands below.

Use the [security suspension rehearsal](../../../docs/suspension.md) with the staged workflow when a separate security operator will initialize and change suspension state.

1. Generate the full single-region cost estimate under [the runbook](../../../plans.md#b1-lowest-cost-live-proof-target-commands). Include the ACR Basic registry, APIM Developer capacity, both Consumption apps, Vault transactions, table transactions and storage, log ingestion and egress. Bind the resulting file once with `python3 scripts/protected_stage.py bind-cost --run "$RUN" --estimate "$ESTIMATE" --ceiling-usd "$REVIEWED_RUN_CEILING_USD"`. The ledger retains the dated estimate for each staged run. For a retired budget-only run, `python3 scripts/protected_stage.py release-unused-cost --run "$RETIRED_RUN"` requires empty Terraform state, the absent lab group, the cleanup receipt, and matching successful Azure Activity Log entries for only the budget and group. The original estimate and release receipt remain in the private ledger.
2. Write input JSON outside Git. The identity stage requires `{"subjects":{"A":"<lab object ID>","B":"<lab object ID>"}}` and accepts an optional public certificate for the [app-only control](#add-the-app-only-refusal-control). The runtime stage accepts only `image_publisher_id` and `audit_reviewer_id`, both approved user or workload object IDs. The runtime publishing stage accepts only `digest`, `audit_secret_version` and `catalog_secret_version`. Gateway stages derive verified IDs from the existing run state and need no input file.
3. Plan and review each stage in order, first `identity`, `gateway`, and `runtime`. For example:

   ```sh
   python3 scripts/protected_stage.py plan --run "$RUN" --stage identity --inputs "$IDENTITY_INPUTS"
   python3 scripts/protected_stage.py apply --run "$RUN" --stage identity --plan-sha256 "$REVIEWED_SHA256"
   ```

   Use the appropriate inputs for each stage and pass the digest printed by its plan. Azure groups, roles and permission grants must belong to the authorized disposable run. This stage runner refuses Terraform replacement, update and destroy actions during deployment.
4. Run `python3 scripts/protected_artifacts.py --run "$RUN"` with the approved runtime publisher and Catalog app credential operator. It builds the Linux AMD64 image, verifies the pushed manifest, and stores two expiring credentials in the disposable vault. Plan and apply `publish-runtime` using the resulting private `artifact-inputs.json`. Check Catalog and Records readiness. Plan and apply `publish-gateway` once the Catalog origin readback is available.
5. Run `python3 scripts/protected_probe.py --run "$RUN"` with the service dependencies installed. Sign in interactively as A and B when prompted. The probe validates that each selected user matches the protected identity plan. Its wrong-audience control exchanges B's grant through the run-owned Catalog client and submits the resulting synthetic Records token to the live gateway. The token and temporary vault credential remain in memory. The probe stores status and trusted request references, without storing response bodies. It also checks Catalog's direct origin with a valid user bearer and no gateway identity. Run the probe as the authorized run vault operator.

   Export Records events using `python3 scripts/export_records.py --run "$RUN"` under the assigned evidence reader. Run `python3 scripts/protected_evidence.py --run "$RUN" --probe "$PROBE_JSON" --records "$RECORDS_JSON"` with a reader for the run workspace. It binds the signed caller, client and policy revision to the run, joins APIM policy traces to HTTP spans by operation and parent span, then checks the exact APIM request, Catalog call and Records decision IDs. Invalid credentials and wrong audiences are recorded as status-only gateway refusals, with no attributed caller. It rejects missing, duplicate or contradictory source evidence and requires the negative gateway cases to show no backend request. The [scoped queries](../../../queries/protected-read/) select metadata from the run workspace only. Each attempt records its query digests and event and ingestion times where available. [Application Insights telemetry fields](https://learn.microsoft.com/azure/azure-monitor/app/data-model) The script allows up to eight reads of the same attempt, 25 seconds apart, and retains incomplete collections. Azure resource logs and newly configured diagnostic settings can take longer to begin delivering events. Missing rows remain an evidence gap through timeout and teardown. The runner pins the original probe and Records export in a private collection-input receipt before polling so evidence-only retries can reuse them. The receipt records a checkpoint and does not grant acceptance. [Azure Monitor ingestion latency](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-ingestion-time) A reviewer must inspect the resulting linkage before issuing the acceptance receipt. Preserve the evidence before teardown.
6. Once evidence is exported, run `python3 scripts/protected_stage.py cleanup --run "$RUN"`. Cleanup works after lease expiry. It removes the Catalog route while the runtime is still available, then destroys runtime, gateway, identity and budget state in that order. It validates the delete plans and refuses unrelated objects. Recover a partial stage using the original private run state. If state is missing, compare Azure and Entra inventory before any manual recovery. An empty Terraform state alone does not prove that Azure billing or directory cleanup is complete.

The combined runner has local tests for digest refusal, probe failure, timeout, interruption and cleanup ordering. The live protected replay verified artifact deployment, signed user calls, record authorization and four APIM-to-Records trace joins. The [full M01.07 replay](../../../docs/local-proof.md#full-one-command-protected-read-replay) verified the gateway resource logs, compound evidence index and automatic Azure and Entra teardown.

The disposable profile routes `GatewayLogs` and `GatewayMCPLogs` to the same regional workspace as Application Insights. Before the next paid replay, read back both diagnostic routes, keep payload capture off and plan time for resource log activation within the approved lease. Use a metadata-only canary and query the resource tables independently before counting product-generated rows. Scope gateway rows to the exact APIM resource, and require `ApiManagementGatewayLogs.CorrelationId` for status and backend forwarding. The MCP table can add tool and session context when present.

The combined runner configures diagnostics automatically. For a staged run, use `python3 scripts/protected_gateway_diagnostics.py --run "$RUN"` after publishing Catalog. The script verifies the live lease, budget, gateway and workspace. It creates and reads back the Azure Monitor logger and service- and Catalog-level diagnostics. It refuses conflicting settings on an existing object. The three resources are children of the disposable APIM service and are removed by service teardown. Run the canary below to prove delivery separately. [APIM logger API](https://learn.microsoft.com/en-us/rest/api/apimanagement/logger/create-or-update?view=rest-apimanagement-2024-05-01) · [APIM service diagnostic API](https://learn.microsoft.com/en-us/rest/api/apimanagement/diagnostic/create-or-update?view=rest-apimanagement-2024-05-01) · [APIM Catalog diagnostic API](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-diagnostic/create-or-update?view=rest-apimanagement-2024-05-01)

Before signing in as A and B, run the independent canary after the Catalog route is ready. It sends one anonymous MCP initialization, stores the gateway-generated request ID and checks for exactly one resource log row with HTTP 401 and no backend attempt. A later read accepts only the saved receipt from the same private run. It sends no further request.

```sh
python3 scripts/protected_gateway_canary.py --run "$RUN"
python3 scripts/protected_gateway_canary.py --run "$RUN" --receipt "$PRIVATE_CANARY_RECEIPT"
```

A canary 401 without the exact resource log row is incomplete. The replay still needs all case-level evidence even when this check passes. [Gateway resource log schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/apimanagementgatewaylogs) · [MCP resource log schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/apimanagementgatewaymcplog) · [Diagnostic activation latency](https://learn.microsoft.com/azure/azure-monitor/data-collection/diagnostic-settings#expected-latency-after-creating-a-diagnostic-setting)


## Prove the two delegated sign-ins before deployment

The [identity runbook](../../identity/README.md#provision-optional-disposable-ab-members) covers optional disposable subjects and independent Graph verification. Apply and verify the run-scoped Azure budget foundation before the identity stage. The Entra registrations and credential check can run while APIM and Container Apps are absent.

Use `protected_login.py` with the exact Catalog registration, public client and subjects generated by the identity stage. Verify both users in the browser before starting billable workload stages. If Entra prompts for a password change or MFA, use Computer Use to complete supported enrollment for the disposable accounts. Save each rotated password in its existing private, run-owned credential file and verify that only the operator can read it. Keep passwords, MFA setup keys and access tokens out of logs, Git and proof artifacts. Keep access tokens in process memory. If the loopback sign-in expires, start a new sign-in for that same subject. When preflight cannot finish within the lease, tear down the temporary registrations and any run-owned members before starting a new lease.

## Verify a native hosted client

The compound Developer-profile replay exercises the direct public-client flow. A hosted agent has a separate OAuth client and grant. For the native connection check, use an approved disposable Foundry project or a scoped Copilot Studio test environment. Keep the separate Agent 365 server control drill on Basic v2.

1. Bind the hosted web client to the Catalog resource audience, `Catalog.Invoke` and the exact product callback. Review per-user consent and allowlist the resulting hosted client ID at the gateway and Catalog. Retain the CLI public client entry for the direct runner.
2. Configure OAuth identity passthrough in Foundry or per-user OAuth in Copilot Studio. Assign only the required role in the selected environment. In Foundry, check same-tenant membership and the Foundry Agent Consumer role for a test caller. Start with a synthetic read-only tool.
3. Run discovery and one fresh `read_record` invocation from the hosted agent. Retain the hosted session reference and verify the matching APIM caller, client and outcome. Remove the pilot connection and its temporary grants after evidence collection.

The December 21 [Foundry replay](../../../docs/local-proof.md#native-foundry-protected-read) verified the hosted web client and delegated read. Recreate the disposable Foundry resources only when the hosted path needs to be retested. [Foundry MCP authentication](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/mcp-authentication) · [Copilot Studio MCP connection](https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-add-existing-server-to-agent)

## Add the app-only refusal control

Create a fresh private directory on the approved lab operator workstation. Generate a one-day client certificate for the run there. Supply the public PEM as the string value of `app_only_certificate_pem` in the protected identity input JSON. Terraform registers it only for the dedicated run-owned workload and limits the Entra credential to the run lease. Keep the private PEM bundle out of Terraform, shell output, evidence and the repository.

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$RUN-app-only" \
  -keyout "$PRIVATE_CONTROL_DIR/key.pem" -out "$PRIVATE_CONTROL_DIR/cert.pem"
cat "$PRIVATE_CONTROL_DIR/key.pem" "$PRIVATE_CONTROL_DIR/cert.pem" > "$PRIVATE_CONTROL_DIR/bundle.pem"
```

For the compound protected-read runner or the staged `protected_probe.py` command, include `--app-only-key "$PRIVATE_CONTROL_DIR/bundle.pem"`. The runner uses certificate-based client credentials and verifies the signed Entra tenant, Catalog audience, app, principal, dedicated `Probe.AppOnly` role and absence of delegated scope. It makes one synthetic `read_record` request through the same Catalog endpoint as the user controls. The evidence collector requires an attributed credential check at the client and an exact HTTP 401 gateway record with no forwarded backend request or matching Catalog execution. Gateway restrictions on both the caller and the delegated scope still apply. The successful subject A call is the positive route control.

Preserve the metadata-only receipt in the protected evidence index. Repeat with a new workload, certificate and run in the second subscription. Teardown removes the lab app and certificate attachment with the rest of the identity stage. Remove the local private key and bundle after the evidence and teardown receipts are secured. [Microsoft certificate-based client credentials](https://learn.microsoft.com/en-us/entra/msal/python/advanced/client-credentials)

## Prove the APIM foundation before app registration

For a disposable lab with approved spend, run the standalone foundation rehearsal while the identity owners prepare the two lab accounts. Set the approved tenant and the two subscription IDs in `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION`, and `LAB_DOMAIN_SUBSCRIPTION`. Supply a fresh run alias, the target East US lab subscription, and the approved budget recipient.

```sh
python3 scripts/prove_gateway_foundation.py --run "$RUN" --tenant "$LAB_TENANT" \
  --subscription "$LAB_PLATFORM_SUBSCRIPTION" --region eastus --contact "$BUDGET_CONTACT" \
  --ceiling-usd 10
```

The runner retrieves the Developer retail quote, applies and verifies the USD 100 notification budget with $50, $75, $100, $125 and $150 actual-spend alerts, reserves the estimate, and reviews a saved plan against the seven expected foundation resource addresses. It applies one Developer APIM unit, its dedicated workload identity, a global deny policy, and scoped diagnostic resources. It polls through the Terraform apply, independently reads the live Azure configuration, checks the unpublished MCP path, saves evidence, and removes the test. Developer provisioning can take 30–40 minutes. [Microsoft Developer deployment guidance](https://learn.microsoft.com/en-us/azure/api-management/quickstart-arm-template)

This rehearsal exercises the actual APIM foundation. It publishes neither MCP route, creates no Entra apps, and does not prove that a forwarded tool call or its logs are available. The protected-record and federation routes still need a separate approved run. If the process stops before cleanup, use `python3 scripts/protected_stage.py cleanup --run "$RUN"` and verify the budget group and Terraform state. Retain any Azure soft-deletion metadata and associated follow-up owner in the closeout. [Azure APIM soft deletion](https://learn.microsoft.com/en-us/azure/api-management/soft-delete)

## Stage the Basic v2 Agent 365 server-control lab

Use a fresh run in one of the two approved lab subscriptions. Before starting, confirm the [complete Basic v2 cost estimate](../../../docs/campaign-cost.md#basic-v2-agent-365-test-quote), license approval, and the Agent 365 owner's approved window. Keep the same USD budget foundation with the $50, $75, $100, $125 and $150 actual-spend alerts. Bind the reviewed Basic v2 estimate after creating the reviewed budget foundation.

```sh
python3 scripts/protected_stage.py bind-cost --run "$RUN" --profile apim-basic-v2-agent365 \
  --estimate "$PRIVATE_ESTIMATE" --ceiling-usd "$APPROVED_CEILING"
```

Follow the staged `identity`, `gateway`, `runtime`, `publish-runtime` and `publish-gateway` workflow above. The cost binding selects one `BasicV2_1` unit and the reviewer checks the exact create set. Keep the developer compound runner for the separate protected-read proof. The Agent 365 workflow needs an explicit pause for the owner to operate the isolated server.

Before publication the Basic v2 gateway has a default-deny policy. Publication adds the protected `catalog` MCP route and a separately addressed `agent365-control` MCP route. Both require the same approved caller and gateway credentials and use the same synthetic backend. The second route proves that a block on the first API leaves another API functioning on the same gateway. Direct access to the synthetic origin must still fail at its gateway identity check. Basic v2 does not supply the private-network isolation proof. [Azure APIM tier capabilities](https://learn.microsoft.com/en-us/azure/api-management/api-management-features)

After publishing, correlate the exact API ID with the owner’s Agent 365 inventory. The owner blocks and restores only `catalog` while the operator gathers the [five-case drill evidence](../../../docs/agent365-readback.md#verify-the-isolated-server-block-and-restoration). Export the approved evidence and run the same scoped cleanup command immediately afterward, including on failure. Leave reusable tenant consent to its owner. Verify the group is absent and the original Terraform state is empty.
