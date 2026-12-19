# Enterprise gateway · Architect status

**19 Dec 2026 · Decision requested** — Sponsor one protected tool on Azure API Management (APIM) Standard v2. Offer a central gateway by default. Require equivalent controls and independent suspension on team-operated gateways.

**What teams get** — One submission gives teams a stable URL, tested policy, catalog entry, limits and incident queries. Teams keep their code, releases and record permissions. Measure time to first call and manual handoffs.

**Target path** — Enterprise DNS → regional WAF → private APIM → team API or MCP server → authorized data. Web sessions stay with the web app. Entra checks client, token audience and permissions. The data service decides access to each record. Keep the existing model route and its managed identity isolated.

## What we have established

**3 of 95 tasks complete · 0 of 23 cloud decisions verified in this campaign.** The [local run](docs/local-proof.md) sent 24 client requests through two simulated gateways. The 18-case matrix produced 12 allows and 6 refusals. Two users reached the same tool. Only one read the record. The other four checks covered invalid identity, unknown tool and suspension on both paths. Both pinned Terraform roots validated offline. No tenant change.

| [Decision IDs](plans.md#acceptance-contracts) | Current evidence and next acceptance test |
|---|---|
| 01, 03, 05, 08, 10 | Two simulated routes. Prove [Azure API Center](plans.md#azure-api-center-implementation) discovery, scoped publishing, drift detection and independent retirement. |
| 02, 09, 15, 22 | Local record checks. Prove delegated and app-only rights, single-use writes and offboarding with Entra. |
| 04, 07, 14, 17, 21 | Design only. Test private origins, streaming, regional failure, client continuity and safe reversal. |
| 06, 16, 19, 20 | Collection scripts ready for trial. Match 18 real calls across two subscriptions, scoped logs and a linked incident. |
| 13, 23 | Two simulated stops. Time live revocation and prove a managed block survives deployment and rollback. |
| 11, 12, 18 | Measure cost, workload isolation and failure handling before deciding whether a separate platform is justified. |

## How to run and expand

Run the demo, plan check and offline tests from the checkout with Python 3.11+.

```sh
python3 scripts/demo.py
python3 scripts/verify.py
python3 -m unittest discover -s tests -v
```

**Lab** — Follow the [runbook](plans.md#runbook) to validate, plan and apply the disposable Observable-MCP replay with `lab.py`. Use `probe.py`, `collect.py`, `reconcile.py` and `index_run.py` for request evidence, then [destroy in reverse order](plans.md#cleanup). The billable Developer fixture tests transport only. First build the protected Standard v2 route in M01. Verify reviewed results with `python3 scripts/verify.py --scope lab --run "$RUN"`.

**Security integration** — Follow [H1–H8](plans.md#administrator-handoffs). Register approved clients and agents. Enable supported Agent 365 telemetry and Purview Audit. Connect Azure Monitor and Sentinel to Defender XDR, verify Cloud Apps activity and onboard managed test devices to Defender for Endpoint. Check Defender for Cloud coverage. Join IDs and retain regional evidence pointers. Missing records stay open.

**Stryker** — Reported Azure Owner, Groups Administrator and M365 AI Administrator enable scoped discovery. App registrations, consent and security systems need their respective owners. Transfer reviewed changes through internal GitLab and repeat the proof in SCR. Lab rights and results do not transfer.

[Engineering drawings](diagrams/target-state/README.md) · [Delivery checklist](plans.md) · [23 decisions](PLATFORM-UPGRADES.md) · [Earlier Observable-MCP findings](docs/observable-mcp.md)
