# API Center inventory and source preflight

![Numbered API Center and APIM inventory checks, same-tenant subscription boundaries, and billing review receipt JSON](../diagrams/milestones/M03.09-api-center-preflight.png)

Start with a separate curated Free catalog for the small lab. A Free service has one linked source slot, while Standard has five. A curated catalog can describe approved endpoints without linking their gateways. Use a restricted catalog for raw synchronization, because a link imports the gateway's API inventory, including native MCP and agent APIs. Specification import is a separate setting. [API Center limits](https://learn.microsoft.com/azure/azure-subscription-service-limits#azure-api-center-limits) · [APIM synchronization scope](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis)

## Collect existing Azure resources

Run a read-only inventory from the repository. Use the approved Azure CLI identity and supply each subscription you intend to inspect. An APIM service may reside in another approved subscription within the same Entra tenant. Include existing or candidate gateways whose SKU will matter to the review.

```sh
umask 077
python3 scripts/catalog_preflight.py inventory --tenant "$TENANT_ID" \
  --subscription "$CATALOG_SUBSCRIPTION" --subscription "$TEAM_SUBSCRIPTION" \
  --apim "$APPROVED_APIM_ARM_ID" --out "$PRIVATE_INVENTORY"
```

The collector checks every subscription's tenant before listing resources. It reads API Center provider registration and service regions, lists all visible centers and their current sources with bounded pagination, and reads the SKU of each supplied APIM ARM ID. It stores source IDs, import mode and link state. It does not collect API definitions, runtime URLs or credential values. A failed read stops the inventory instead of treating missing evidence as an empty center. [List centers by subscription](https://learn.microsoft.com/en-us/rest/api/resource-manager/apicenter/services/list-by-subscription?view=rest-resource-manager-apicenter-2024-03-01) · [List linked sources](https://learn.microsoft.com/en-us/rest/api/resource-manager/apicenter/api-sources/list?view=rest-resource-manager-apicenter-2024-06-01-preview)

## Review a specific catalog and audience

The platform owner supplies a private JSON approval document with the following fields.

| Fields | Record from the review |
| --- | --- |
| `tenant_id`, `center_id`, `location` | Exact Entra tenant, existing API Center ARM ID and region |
| `portal_owner`, `audience`, `environment`, `audience_environment` | Accountable owner, approved audience identifiers and matching environment for the catalog and its audience |
| `visibility_evidence`, `full_inventory_approved` | Reference to approval of the full inventory visible to those readers and that approval's outcome |
| `publication_mode`, `restricted_audience`, `source_visibility_evidence` | `curated` for a catalog with no raw links or `restricted_sync` with approved restricted readers and a source inventory exposure review |
| `proposed_apim_sources` | List of already inventoried APIM resource IDs to link. Supply an empty list for curated use |
| `billing_evidence` | Standard billing owner's reference with fields `owner`, `evidence_reference`, `apim_id` and `status` equal to `owner_verified_active_benefit` when confirmed |

```sh
python3 scripts/catalog_preflight.py review \
  --inventory "$PRIVATE_INVENTORY" --reviewed-inventory-sha256 "$INVENTORY_SHA" \
  --approval "$PRIVATE_APPROVAL" --reviewed-approval-sha256 "$APPROVAL_SHA" \
  --out "$PRIVATE_PREFLIGHT"
```

Use the repository's canonical JSON digest for both inputs, as printed by the inventory command. The review accepts an inventory up to 24 hours old. It counts all sources against quota, including Git and other integrations. Raw synchronization requires explicit source visibility evidence and an approved restricted audience for the exact environment. The receipt indicates whether the supplied records are ready for owner review. The portal sign-in and excluded-reader checks still belong to M03.13.

Standard, Standard v2, Premium and Premium v2 APIM tiers can qualify for the published API Center Standard benefit. This review requires an observed eligible existing link and separate confirmation from the billing owner. A proposed link or a qualifying APIM SKU on its own is insufficient. Keep the lab on Free until the separate proof requires Standard. For a disposable Standard catalog, record the plan to downgrade or remove the center before detaching the last qualifying APIM service. Posted usage and the Azure budget notification checks remain part of the live billing workflow. [API Center Standard benefit and eligible tiers](https://learn.microsoft.com/en-us/azure/api-center/overview#standard-plan-benefit-when-api-center-linked-to-api-management)

The fixture rehearsal covers two subscriptions, Free and Standard, mixed source types, a projected quota breach, a mismatched environment, and refusal of a cross-scope continuation page. Live inventory and the platform owner's audience and billing evidence remain open.
