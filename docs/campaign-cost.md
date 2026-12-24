# Gateway lab cost reconciliation

Run the report from the repository root using the approved lab Azure CLI account and the same `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` bindings used by the lab. Provide a new path in private evidence storage.

```sh
python3 scripts/campaign_cost.py --out "$PRIVATE_COST_RECEIPT" \
  --next-estimate-usd 8.53
```

The optional estimate is the projected cost of the next scenario. Refresh it before deployment. The command reads the Cost Management ActualCost query for the exact resource groups in the campaign ledger. It includes verified Free API Center attempts even without a paid reservation. It records the per-run estimate, outstanding reservation, latest posted cost, the bound tenant and subscription, and teardown receipt time. Azure can post usage after resources are removed. [Cost Management Query API](https://learn.microsoft.com/en-us/rest/api/cost-management/query/usage) · [Azure billing data latency](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/manage-automation#data-latency-and-rate-limits)

| Report field | How to read it |
|---|---|
| `posted_pre_tax_usd` | The amount Azure currently reports before tax for the selected groups. A null per-run `posted_usd` means Azure returned no cost row for that group. |
| `active_estimated_usd` | The estimates associated with runs that lack a verified teardown receipt. A $0 estimate can still have an open run. |
| `groups_without_verified_teardown` | The count of groups in the report that still need a verified teardown receipt. |
| `runs.<alias>.estimate_basis` | Either a reviewed reservation or the $0 estimate for a Free API Center attempt. The posted row remains independent of the estimate. |
| `notification_levels_usd` | USD $50, $75, $100, $125 and $150 actual-spend email notifications for each new disposable resource group. |
| `next_estimate.usd` | The current estimate for the next deployment under review. |
| `verified_teardown_utc` | The timestamp on the run's receipt for absent group and empty Terraform state. |

An authorized billing owner uses settled invoice or equivalent billing records and teardown evidence to reconcile closed runs. The ledger retains the earlier reviewed estimates and supports verified budget-only releases. The runner checks the individual profile's quoted scope and expiry and verifies the live notifications bound to the run. On December 20 the user clarified that these thresholds are notifications only, so the earlier campaign-wide estimate stop was removed. A disposable budget covers its own group and is removed at teardown. Use the report's `notification_levels_reached_usd` to check posted cost across both subscriptions before and after each live batch. The saved spend review also reports the thresholds a proposed batch is projected to reach. Flag the reached or projected thresholds to the operator. [Azure budget timing](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets)

The December 20 read at 15:52 UTC returned **$1.03 posted before tax** across two of nine reserved groups. All nine runs had teardown receipts. The guard had **$49.95 reserved and $0.05 available**. The $8.53 M04.03 estimate fell outside that available amount. [Network checkpoint](../plans.md#current-checkpoint)

The December 20 read at 18:34 UTC confirmed the same **$1.03 posted**, **$49.95 reserved** and **$0.05 available**. Azure listed zero APIM services and zero tagged disposable groups in both approved subscriptions. The East US retail estimate for the two Developer gateway profiles at four hours each was **$9.58 in Azure usage**. Tenant-level licenses and native-client entitlement are separate. This Azure estimate exceeds the current headroom. [Azure API Management retail pricing](https://azure.microsoft.com/en-us/pricing/details/api-management/)
The December 20 refresh at 18:46 UTC returned **$1.03 posted before tax**, **$49.95 reserved** and **$0.05 available**. The $8.53 M04.03 estimate still exceeds the guard.

At 19:21 UTC after the completed Standard v2 run, Azure reported **$1.03 posted before tax** and no posted line for the new run. The trial was estimated at **$8.53** before apply. The resource group was absent and the campaign had **$0 in active deployment estimates**. The next two-hour Developer quote was **$4.54**. [Private-network proof and teardown](local-proof.md#live-standard-v2-end-to-end-private-network-proof)

The December 24 21:07 UTC closeout snapshot reported **$8.69 posted before tax** across 32 groups, **$0 in active lab estimates**, and verified teardown for all groups. Azure returned no posted cost row for the just-closed East US Developer streaming run `eg-c4a27846c38e`. Its two-hour estimate was $4.54. [Streaming proof and teardown](transport-proof.md#live-developer-apim-proof)

## Developer gateway diagnostic replay estimate

The December 21 East US retail refresh prices a three-hour Developer protected-read verification at **$4.80** with the existing Consumption runtime and evidence allowances. The extra hour compared with the $4.54 two-hour estimate gives the lab time to check resource log delivery after setup. Reuse the three spend notifications and the existing Azure Monitor workspace within each run. Poll the same anonymous denial using its original request ID before starting the user replay. [Canary and teardown procedure](../infra/lab/protected/RUN.md) · [Azure diagnostic activation latency](https://learn.microsoft.com/azure/azure-monitor/data-collection/diagnostic-settings#expected-latency-after-creating-a-diagnostic-setting)

## Basic v2 Agent 365 test quote

Use one Basic v2 unit and the same disposable synthetic workload footprint for the server block and restore drill. The two-hour East US Azure estimate on December 20, 2026 was **$4.95**, including the paid Basic v2 request meter, diagnostic ingestion, the runtime, registry, storage, egress and a regional evidence archive allowance. The APIM unit was **$0.20548 per hour**. The archive allowance prices one GB-month and one full billing unit each for write, read and other operations at Hot ZRS rates. The request quote conservatively includes one paid block of 10,000 calls even if the account still has included calls. API Center Free is the catalog assumption. Review actual traffic, retention and pricing again before use. [Azure API Management pricing](https://azure.microsoft.com/en-us/pricing/details/api-management/)

```sh
python3 scripts/quote_agent365.py --region eastus --duration-hours 2 \
  --request-budget 10000 --out "$PRIVATE_AZURE_ONLY_QUOTE"
```

For a complete cost estimate, obtain the private license-owner quote with `as_of`, `currency` (`USD`), `licensed_test_users`, `incremental_usd`, `basis` and `source`. Use `existing_approved` with zero incremental cost only after the owner has approved the test users' existing licenses. Use `quoted_incremental` with the full applicable quoted charge when the drill needs a license purchase. An aggregate Graph seat count leaves the named users and any charge unresolved. The standalone retail list rate is $15 per user per month on an annual commitment. A two-hour Azure estimate does not prorate that commitment. [Microsoft Agent 365 licensing and pricing](https://www.microsoft.com/en-us/microsoft-agent-365)

```sh
python3 scripts/quote_agent365.py --region eastus --duration-hours 2 \
  --request-budget 10000 --license-approval "$PRIVATE_LICENSE_QUOTE" \
  --license-approval-sha256 "$APPROVED_LICENSE_QUOTE_SHA256" --out "$PRIVATE_FULL_QUOTE"
python3 scripts/lab_cost.py estimate --profile apim-basic-v2-agent365 --region eastus \
  --duration-hours 2 --quote "$PRIVATE_FULL_QUOTE" --out "$PRIVATE_ESTIMATE"
```

The full estimate validates the paid request and archive lines and includes the reviewed license increment. The Azure-only quote cannot pass the complete profile estimate. The live stage still needs its own reviewed deployment plan, reviewed run estimate, the current actual-spend notifications, entitlement confirmation and teardown receipts.

## Sign the lab cost review before workload apply

After `bind-cost`, use the independently pinned lab signer registry and its approved reviewer key. The [registry format](acceptance-review.md) allows existing lab reviewer entries to be reused. Cost approval uses its own signature namespace. The signing key and the resulting private packet stay outside Git.

```sh
python3 scripts/review_lab_cost.py sign --run "$RUN" \
  --trust "$LAB_REVIEWER_REGISTRY" --trust-sha256 "$LAB_REVIEWER_REGISTRY_SHA256" \
  --reviewer "$LAB_REVIEWER" --signing-key "$LAB_REVIEWER_KEY"
python3 scripts/review_lab_cost.py verify --run "$RUN" \
  --trust "$LAB_REVIEWER_REGISTRY" --trust-sha256 "$LAB_REVIEWER_REGISTRY_SHA256"
```

The immutable packet is stored in `.local/scenarios/<run>/cost-review.json`. Verification checks the exact tenant, subscription, profile, region, estimate, ceiling and expiry. It rejects changes to the run binding, reservation or estimate and refuses an expired lease. The operator runs this verification before the staged workload plan review. The stage runner separately checks the binding and the saved Terraform plan digest. A cost signature authorizes review of the priced lease. The workload review still checks the planned Azure operations.

## Review a proposed run against a spending ceiling offline

Use a pinned saved campaign report, the proposed run estimate, and the operator's spending ceiling.

```sh
python3 scripts/campaign_cost.py --saved-report "$PRIVATE_SAVED_COST_REPORT" \
  --reviewed-report-sha256 "$REVIEWED_REPORT_SHA256" \
  --next-estimate-usd "$NEXT_RUN_ESTIMATE_USD" --ceiling-usd "$APPROVED_CEILING_USD" \
  --out "$PRIVATE_SPEND_REVIEW"
```

The result shows the saved posted amount, unresolved or active estimate reserve, next-run estimate and projected headroom. Unposted reservations stay visible, including closed runs with no posted charge. For active runs with a posted amount, the buffer covers the portion of the reservation above that posted amount. A missing posted total or projection above the ceiling returns exit status 2. The report makes no billing calls and creates no resources. Refresh posted cost before a permitted paid run and use the saved report timestamp to distinguish delayed charges from estimates.
