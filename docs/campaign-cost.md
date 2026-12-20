# Gateway lab cost reconciliation

Run the report from the repository root using the approved lab Azure CLI account and the same `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` bindings used by the lab. Provide a new path in private evidence storage.

```sh
python3 scripts/campaign_cost.py --out "$PRIVATE_COST_RECEIPT" \
  --next-estimate-usd 8.53
```

The optional estimate is the projected cost of the next scenario. Refresh it before deployment. The command reads the Cost Management ActualCost query for the exact resource groups in the campaign ledger. It records the per-run estimate, outstanding reservation, latest posted cost and teardown receipt time. Azure can post usage after resources are removed. [Cost Management Query API](https://learn.microsoft.com/en-us/rest/api/cost-management/query/usage) · [Azure billing data latency](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/manage-automation#data-latency-and-rate-limits)

| Report field | How to read it |
|---|---|
| `posted_pre_tax_usd` | The amount Azure currently reports before tax for the selected groups. A null per-run `posted_usd` means Azure returned no cost row for that group. |
| `reserved_usd` | The estimates the lab still counts toward its ceiling. Each run with an attempted workload remains reserved pending cost reconciliation. A verified budget-only release has a zero reservation. |
| `available_to_reserve_usd` | The amount the existing $50 deployment guard can accept for a fresh run. |
| `next_estimate.fits_ceiling` | Whether this estimate fits at the time of reporting. The deployment runner checks the ledger again before applying. |
| `verified_teardown_utc` | The timestamp on the run's receipt for absent group and empty Terraform state. |

An authorized billing owner uses settled invoice or equivalent billing records and teardown evidence to reconcile closed runs. The current ledger supports verified budget-only releases. Paid workload reconciliation still requires the billing record and a reviewed ledger decision before another deployment can use that capacity. The reporter reads Azure and writes a private receipt. The deployment runner enforces reservations and the $25 and $50 alert configuration separately.

The December 20 read at 15:52 UTC returned **$1.03 posted before tax** across two of nine reserved groups. All nine runs had teardown receipts. The guard had **$49.95 reserved and $0.05 available**. The $8.53 M04.03 estimate fell outside that available amount. [Network checkpoint](../plans.md#current-checkpoint)

The December 20 read at 18:34 UTC confirmed the same **$1.03 posted**, **$49.95 reserved** and **$0.05 available**. Azure listed zero APIM services and zero tagged disposable groups in both approved subscriptions. The East US retail estimate for the two Developer gateway profiles at four hours each was **$9.58 in Azure usage**. Tenant-level licenses and native-client entitlement are separate. This Azure estimate exceeds the current headroom. [Azure API Management retail pricing](https://azure.microsoft.com/en-us/pricing/details/api-management/)
The December 20 refresh at 18:46 UTC returned **$1.03 posted before tax**, **$49.95 reserved** and **$0.05 available**. The $8.53 M04.03 estimate still exceeds the guard.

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

The full estimate validates the paid request and archive lines and includes the reviewed license increment. The Azure-only quote cannot pass the complete profile estimate. The live stage still needs its own reviewed deployment plan, budget reservation, $25 and $50 actual-spend alerts, entitlement confirmation and teardown receipts.
