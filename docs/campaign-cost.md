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
