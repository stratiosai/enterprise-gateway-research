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

## Verify a curated MCP release

After a team proposal passes `publish.py plan`, derive its inventory metadata offline. The command accepts the reviewed promotion JSON and writes the canonical promotion digest plus owner, support queue, consumer URL and tool-contract digest for each remote MCP asset.

```sh
umask 077
python3 scripts/catalog.py plan --plan "$PROMOTION_JSON" --out "$CATALOG_PLAN"
```

The catalog operator registers the owner, support and tool-contract custom properties as strings, then publishes the approved values using keys `owner`, `supportQueue` and `toolContractSha256`. Use the approved consumer URL and its environment. Record the exact version and referenced definition from the resulting ARM deployment. Preserve the approved raw XML policy digest from the source readback. [Remote MCP registration](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server) · [API Center deployment readback](https://learn.microsoft.com/en-us/rest/api/resource-manager/apicenter/deployments/get?view=rest-resource-manager-apicenter-2024-03-01)

The separate release binding is private and platform-reviewed. Populate it with the complete ARM workspace ID from this Free lab, the promotion digest from the offline plan and one entry per MCP asset. The approved unrelated asset list can include another team's existing release or the Azure sample, if observed. Omit it for an empty baseline.

```json
{
  "run": "eg-000000000001",
  "tenant_id": "<approved tenant ID>",
  "workspace_id": "<bound API Center resource ID>/workspaces/default",
  "promotion_sha256": "<offline catalog plan promotion_sha256>",
  "unrelated_assets": ["swagger-petstore"],
  "routes": {
    "catalog-tools": {
      "apim_api_id": "<owning gateway resource ID>/apis/catalog",
      "apim_revision": "1",
      "backend_id": "catalog",
      "policy_sha256": "<SHA-256 of the approved API policy raw XML value>",
      "environment": "pilot",
      "deployment": "team-a-pilot",
      "version": "pilot-v1",
      "definition": "streamable",
      "version_lifecycle": "preview"
    }
  }
}
```

```sh
python3 scripts/catalog.py verify --run "$RUN" --plan "$PROMOTION_JSON" \
  --release "$RELEASE_JSON" --out "$PRIVATE_EVIDENCE/catalog-verified.json"
```

Verification reads API Center and each exact APIM source within the same approved Entra tenant. A federated team can use a separate subscription. The matching fields include current online HTTPS MCP revision, backend reference, approved API policy, catalog owner and support, active deployment, version, environment and definition reference. It refuses changed policies, stale references, duplicate deployments and unreviewed inventory drift. Curated verification has one active deployment per asset in this pilot. A second team submits its own promotion and release binding. [APIM API readback](https://learn.microsoft.com/en-us/rest/api/apimanagement/api/get?view=rest-apimanagement-2025-09-01-preview)

Azure can return a deployment with `isDefault` and omit `state`, even when it was written as active. Verification treats every such deployment as potentially advertised and rejects a second deployment even if its `isDefault` is false. The receipt compares control-plane metadata. It uses the stored tool digest as approval metadata. Verify the actual tool schema, gateway policy inheritance, reader discovery, protected invocation through the published host, and route withdrawal in their own tests. This verifier does not grant access or change catalog state.

### Prepare verification for a team-owned release

Use the team handoff, guarded policy plan, applied publication receipt and post-apply raw policy snapshot. Supply the approved API revision, catalog environment, deployment, version and definition in `catalog-target.json` as `apim_revision`, `environment`, `deployment`, `version` and `definition`. Add `unrelated_assets` if the workspace already has unrelated entries. The command derives the source API, backend, policy digest, catalog workspace and version lifecycle from the approved inputs.

```sh
python3 scripts/catalog.py plan-release --binding "$PRIVATE_RUN_BINDING" --plan "$PROMOTION_JSON" \
  --handoff "$PRIVATE_MCP_HANDOFF" --reviewed-handoff-sha256 "$REVIEWED_HANDOFF_SHA256" \
  --policy-plan "$PRIVATE_POLICY_PLAN" --policy-publication "$PRIVATE_POLICY_PUBLICATION" \
  --reviewed-policy-publication-sha256 "$REVIEWED_POLICY_PUBLICATION_SHA256" \
  --policy-readback "$PRIVATE_POLICY_READBACK" --catalog-target "$PRIVATE_CATALOG_TARGET" --out "$RELEASE_JSON"
```

This command reads local files and prepares a verification binding. It refuses an active whole-server security hold, an applied receipt from another handoff, or a readback with a different ETag or policy. After reviewing the binding, use the printed release digest with `catalog.py verify --reviewed-sha256 "$REVIEWED_RELEASE_SHA256"` alongside the run, promotion, release and output arguments above. The local Service Desk rehearsal refused the held policy and prepared the binding from a separate simulated publication after release. Live catalog publication and authorized invocation still need their own evidence.

### Reverify a saved release observation offline

Add `--observation-out "$PRIVATE_CATALOG_OBSERVATION"` to an authorized `catalog.py verify` run to retain the exact APIM and API Center control-plane responses used by the verifier. Keep the file in the approved private evidence store because it includes policy XML and ARM metadata. Have the reviewer pin the observation's SHA-256 alongside the approved release digest.

```sh
python3 scripts/catalog.py verify-observation --binding "$PRIVATE_RUN_BINDING" --plan "$PROMOTION_JSON" \
  --release "$RELEASE_JSON" --reviewed-sha256 "$REVIEWED_RELEASE_SHA256" \
  --observation "$PRIVATE_CATALOG_OBSERVATION" --observation-sha256 "$REVIEWED_OBSERVATION_SHA256" \
  --out "$PRIVATE_EVIDENCE/catalog-offline-review.json"
```

The offline command reconstructs the exact scoped read sequence from the approved observation. It checks the advertised deployment, version, definition, current source revision and policy through the same validators used for live verification. An extra or missing read, a changed subscription, or a policy mismatch fails review. The local Service Desk fixture reverified 10 control-plane reads and remains labeled as fixture evidence. Reader permissions and a fresh client invocation still require their own proof.

### Review reader discovery and invocation together

Keep six private source files in one evidence directory. Use `promotion.json`, `release.json`, `catalog_review.json`, `discovery.json`, `incident_binding.json` and `incident_packet.json`. Create an index mapping each filename stem to its exact SHA-256. Approve the index digest after reviewing the underlying source records.

```sh
python3 scripts/catalog_journey.py --index "$PRIVATE_JOURNEY_INDEX" \
  --index-sha256 "$REVIEWED_JOURNEY_SHA256" --out "$PRIVATE_JOURNEY_RECEIPT"
```

Use a saved catalog observation review for `catalog_review.json`. The discovery projection records `run`, `tenant_id`, `reader_id`, `workspace_id`, `deployment_id`, `asset`, `endpoint`, `owner`, `support`, `observed_at`, `observation_source_mode` and `source_ref`. The runtime binding follows the [incident evidence contract](../../../docs/incident-reconciliation.md) with `tenant_id`, `release_sha256` and the same `observation_source_mode`. For each client row include the `endpoint`, `sent_utc` and reviewed `credential_class` of `catalog_only` or `runtime_granted`. Gateway rows include the exact `source_api_id` to distinguish APIs that share a gateway.

The verifier requires the same reader to discover the advertised endpoint and then make two distinct calls in order. The catalog-only probe must receive HTTP 403 with zero backend arrivals. The authorized probe must receive HTTP 200 through the discovered API with one backend result. The Service Desk fixture passed this offline join. Live portal evidence, client credential grants and hosted gateway results still need independent source review.

### Exercise a catalog outage

Service Desk rehearsal `eg-ffe7fa490038` simulated discovery returning HTTP 503 after the client learned the approved URL. The previously authorized client reused that URL and received HTTP 200 with a fresh Records decision. A catalog-only credential still received HTTP 403 and caused zero backend arrivals. New team rehearsal receipts carry these checks separately from the initial authorized call.

New federated registration plans pin the scoped catalog inventory digest. Apply checks the current inventory against that digest before preparation and immediately before recording the publication attempt. An unavailable or changed inventory stops the preflight before writes. Reconcile a changed baseline with a new reviewed plan. If a publication attempt already started, use readback to establish what changed before preparing another write. The offline test verified that publication resumed only after the catalog again matched the reviewed inventory. Live outage timing and the hosted client path still need their own evidence.

## Rehearse deployment readback and withdrawal

Use a fresh, disposable Free catalog under the checked budget. This fixture writes three metadata schemas, one test environment and one asset. It creates and verifies two successive version and definition references and withdraws each deployment. The URL uses the reserved `.invalid` domain. The fixture never contacts it. It preserves the catalog's original sample and checks that it can no longer see each deployment after withdrawal.

```sh
python3 scripts/catalog_deployment_fixture.py --run "$RUN"
python3 scripts/protected_stage.py cleanup --run "$RUN"
```

Run cleanup even if rehearsal fails. The deployment receipt records the catalog surface only. The actual APIM source, portal reader and runtime request must be proven separately.

## Run the disposable rehearsal as one scenario

Create the foundation plan with the approved subscription, tenant, expiry and budget recipient. Review the plan before supplying its digest. The walkthrough below uses East US, the region used by the live rehearsal.

```sh
python3 scripts/scenario.py budget-plan --run "$RUN" \
  --subscription "$LAB_SUBSCRIPTION" --tenant "$LAB_TENANT" --region eastus \
  --expires-at "$EXPIRES_AT" --contact-email "$BUDGET_CONTACT"
python3 scripts/scenario.py catalog-deployment --run "$RUN" \
  --budget-plan-sha256 "$REVIEWED_BUDGET_SHA" --residual-cost-owner "$COST_OWNER"
```

Review the offline workload plan and use its digest for the separate apply command. The plan includes the budget plan digest and the zero-dollar Free tier estimate.

```sh
python3 scripts/scenario.py catalog-deployment --run "$RUN" \
  --budget-plan-sha256 "$REVIEWED_BUDGET_SHA" --residual-cost-owner "$COST_OWNER" \
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

The scenario applies the reviewed foundation, checks the USD $25, $50, and $100 alert thresholds, then pauses in the terminal for the digest of the generated single-resource Free catalog plan. It verifies both synthetic versions and both withdrawals, hashes all six checkpoints, and tears down the run even if review is declined or the rehearsal fails. An already-applied budget can be reused by omitting `--budget-plan-sha256`. Use only the budget from the same reserved run.

The private `.local/scenarios/<run>/catalog-deployment/` journal contains the workload approval, budget confirmation, catalog plan and apply receipts, source checkpoint hashes and verified teardown.

If the process stops after both catalog versions and withdrawals have been recorded, resume with the **original** run alias while its lease is active and before teardown starts. Resume reads the six saved receipts and proceeds to scoped teardown. If a receipt is missing, the proof stays open.

```sh
python3 scripts/scenario.py catalog-deployment --run "$RUN" --resume-evidence
```

If teardown started or the lease expired, use the scoped cleanup for the approved workload. Use `--local-only` when the scoped Azure teardown receipt already exists and only the compound closeout receipt is missing. A new publication test uses a fresh alias.

```sh
python3 scripts/scenario.py workload-cleanup --run "$RUN" --scenario catalog-deployment
```

Verify the approval, evidence and teardown with [combined closeout](../../../plans.md#review-a-workload-plan-and-read-its-closeout). Use `--require-recollected` for the interrupted-collection check.


### Rehearse an interruption before indexing

The [Azure sequence diagram](../../../diagrams/milestones/M01.10-api-center-interrupted-collection.png) shows how the saved evidence is recovered after the stop and what the resumed worker deletes.

The interruption drill uses the same reviewed Free profile and budget foundation as the regular scenario. Run it in a terminal with a fresh alias, the budget plan digest and the previously reviewed catalog workload digest. The worker still prompts for review of the separately scoped Terraform plan.

```bash
python3 scripts/catalog_interrupt_drill.py --run "$RUN" \
  --budget-plan-sha256 "$REVIEWED_BUDGET_SHA" --plan-sha256 "$REVIEWED_WORKLOAD_SHA" \
  --residual-cost-owner "$COST_OWNER"
```

The worker stops after saving the original source receipts and before writing the index or starting teardown. The supervising process resumes the same attempt, verifies the rebuilt evidence against the original hashes, and checks that scoped cleanup was the only resumed subprocess. It requires an exact alert readback, one publication invocation and matching teardown. The private receipt is `.local/scenarios/<run>/catalog-deployment/interruption-drill-verified.json`.
