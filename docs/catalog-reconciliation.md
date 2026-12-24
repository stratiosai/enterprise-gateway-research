# Reconcile a shared curated API Center inventory

![Numbered Git release inputs, exact APIM checks in two subscriptions, the paged API Center inventory and example receipt JSON](../diagrams/milestones/M03.12-federated-catalog-reconciliation.png)

Use `catalog.py reconcile` to compare independently approved team releases to one paged Azure API Center inventory. This path reviews the curated **Free** catalog for the bound lab run. It does not change the catalog, gateway, source integration or Entra assignments. Use a separate restricted inventory for raw source sync.

## Assemble a reviewed batch

Keep the batch and companion release receipts private. Record the following fields.

| Field | Value |
| --- | --- |
| `run`, `tenant_id`, `catalog_subscription_id`, `workspace_id` | Exact run binding and curated workspace ARM ID |
| `environment` | One exact API Center environment name used by all releases in this batch |
| `source_subscriptions` | Distinct approved subscriptions of the exact APIM sources |
| `unmanaged_assets` | Exact key of each independently managed control asset expected in the catalog, such as an optional service sample |
| `releases` | List of objects with the existing `promotion`, `release` and canonical `release_sha256` from the owning release |

Build each release with the [guarded team handoff](../infra/lab/api-center/README.md#prepare-verification-for-a-team-owned-release). The reconciler requires a unique writer per catalog asset and immutable APIM API ID. It validates the tenant and subscription for every route. It verifies the APIM online revision, backend reference, HTTPS path, reviewed policy digest and absence of a hold in the reviewed API policy. On the catalog side it checks the individual deployment ID, approved endpoint, owner, support, tool-contract digest, environment, and exact version and definition references. Unmanaged entries are checked for presence and uniqueness. Their contents remain owned by their respective writers.

## Collect once and replay offline

From the repository root, use the authorized read context for live collection. The batch is pinned using the canonical digest used by the publishing commands. Save the observation and receipt in a private directory.

```sh
umask 077
python3 scripts/catalog.py reconcile \
  --binding "$PRIVATE_BINDING" --batch "$PRIVATE_BATCH" --reviewed-sha256 "$BATCH_SHA" \
  --observation-out "$PRIVATE_OBSERVATION" --out "$PRIVATE_RECONCILIATION"
```

The first receipt carries the exact saved observation file's digest. Use that digest when replaying with no Azure access.

```sh
python3 scripts/catalog.py reconcile \
  --binding "$PRIVATE_BINDING" --batch "$PRIVATE_BATCH" --reviewed-sha256 "$BATCH_SHA" \
  --observation "$PRIVATE_OBSERVATION" --observation-sha256 "$OBSERVATION_FILE_SHA" \
  --out "$PRIVATE_OFFLINE_RECONCILIATION"
```

The replay pairs each APIM and catalog read with the original approved subscription and query. It rejects missing, reordered, mismatched and leftover reads. An inventory with findings returns exit status 2 after writing the private report. Missing and duplicate assets, stale, inactive, missing and duplicate deployments, unexpected entries, source drift and changed catalog references require owner review. Use the owning publication or retirement workflow after reviewing the difference. Reader discovery and authorized invocation remain independent tests.

The local proof compared two simulated team releases against a two-page inventory, verified 19 scoped reads and replayed both exact source-to-deployment matches. Separate fixture cases refused an active security hold, duplicate writers and a changed policy read, and reported a disabled source with a stale advertisement. The actual shared catalog, source synchronization, live reader journeys and deployment writes remain open.
