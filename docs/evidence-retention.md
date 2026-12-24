# Retain and expire regional evidence

Use the approved regional Log Analytics workspace and durable evidence account. Keep the acceptance packet small and link to raw evidence only from the approved regional store. Check the effective table and storage policy with the privacy, records and SOC owners before using their values for an acceptance claim.

## Read the effective policy

Create a private binding with `tenant_id` and a `workspaces` array. Each workspace has an exact `id`, expected `region`, and a `tables` map. For each table, provide its current `plan` and approved `total_days`. Analytics tables also require `analytics_days`. The audit resolves inherited values from workspace defaults and includes long-term retention in the comparison. [Azure Monitor table retention](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-archive)

For a regional evidence store, add an `evidence_storage` object with `account_id`, `region`, `prefix` (`container/path/`), `delete_days`, `soft_delete_max_days`, `key_source`, `audit_workspace` and `diagnostic_mode`. Use an approved existing storage account. The audit workspace must be among the verified workspaces in the same region. The storage check reads locality, the blob service and container access settings, exact lifecycle deletion rules for live blobs and their versions and snapshots, soft-delete configuration, configured key version behavior, and read/write/delete log routing. The pilot check targets regional storage using LRS or ZRS. [Blob lifecycle policy](https://learn.microsoft.com/en-us/azure/storage/blobs/lifecycle-management-policy-structure) · [Storage key version updates](https://learn.microsoft.com/en-us/azure/storage/common/customer-managed-keys-configure-key-vault)

```sh
umask 077
python3 scripts/retention_audit.py --binding "$PRIVATE_RETENTION_BINDING" \
  --out "$PRIVATE_EVIDENCE/retention-readback.json"
```

The [retention Terraform module](../infra/modules/log-retention/main.tf) patches already provisioned tables after checking their plan. Attach it in the owning state with the approved workspace and table settings. Use an explicit reviewed prior-value plan for rollback. Reducing retention can make historical evidence expire. Keep the existing account policy and any retention-locked storage outside disposable Terraform state.

## Collect operating evidence

1. Use an approved disposable synthetic object in the exact evidence prefix. Capture create, read and deny attempts through the expected access paths. Verify the read/write/delete logging destination and its event window in the regional workspace. Record deletion and the end of any configured soft-delete recovery window independently of the lifecycle settings. Review versions, snapshots, holds and execution schedules with the evidence owner.
2. For customer-managed keys, record a scoped key version rotation initiated by the key custodian. Verify the account selects the approved new version and the synthetic object remains readable using permitted access. Correlate Key Vault audit evidence with the key change. The readback verifies automatic version configuration where required.
3. For ingestion delay, use the [approved-component query](../queries/regional-diagnostics/ingestion-delay.kql), paired with the runner's expected attempts and backend commit counts. Use the [missed-probe query](../queries/regional-diagnostics/missed-probes.kql) for known sent requests that lack a matching response. Test observable redaction failures with synthetic sentinel values only, and report counts and rule identifiers. Use the cost receipt and alert configuration to exercise the separate budget control. Record owner-approved thresholds, routed alerts and a no-alert control.
4. Require the application ledger to reconcile each mandatory audit entry with a business commit. The [local approval-store tests](../tests/test_approved_write.py) demonstrate rollback on a failed receipt insert and one commit across retries. Re-run those conditions against the approved deployed data store before crediting live transactional coupling.

Configured retention, storage access and key settings are readback evidence. Completion still requires protected live receipts for expiry, key rotation, permitted and denied access, ingestion delays, alerts and the deployed transaction path.

## Verify the count-only regional export

Use the [regional access binding and reader receipts](regional-diagnostics.md#verify-one-approved-cross-workspace-count-query) and the retention readback for the same tenant and workspaces. The approved retention binding must include the `AppRequests` table used for the access proof in each workspace. The regional owner records the SHA-256 of the restricted artifact inside its approved region. Keep the artifact there and share its digest through the approved review process.

The export packet has three fields. Use the bound run alias in `run` and the verified team and shared counts in `workspace_counts`. In `regional_pointer` include only the restricted workspace's lowercase ARM ID in `workspace_id`, its `region` and the approved `artifact_sha256`.

```sh
python3 scripts/regional_locality.py --binding "$PRIVATE_ACCESS_BINDING" --receipts "$READER_RECEIPTS" \
  --cross-workspace-receipt "$CROSS_WORKSPACE_RECEIPT" \
  --retention-binding "$PRIVATE_RETENTION_BINDING" --retention-receipt "$RETENTION_RECEIPT" \
  --export-packet "$COUNT_EXPORT" --restricted-artifact-sha256 "$REGIONAL_ARTIFACT_SHA256" \
  --out "$PRIVATE_LOCALITY_RECEIPT"
```

The command verifies only the supplied export and records source digests. An offline rehearsal accepted the exact count-only packet and rejected raw payload fields, a changed regional pointer and mismatched retention. A Q16 acceptance review still needs live source receipts and an independent check of retention, expiry and other export paths.
