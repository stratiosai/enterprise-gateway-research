# Enterprise gateway · Architect status

**19 Dec 2026 · Decision requested** — Use the lowest tier for each claim: classic Developer APIM for the protected MCP and record-authorization proof if the regional estimate fits; Basic v2 for Agent 365's supported inventory and whole-server block; Standard v2 for private-network proof. Use a separate AI Gateway preview only if tool-level Agent 365 controls or telemetry must be proven. The production target remains a decision. Offer a central gateway by default and require equivalent controls and independent suspension on team-operated gateways.

**What teams get** — One submission gives teams a stable URL, tested policy, catalog entry, limits and incident queries. Teams keep their code, releases and record permissions. Measure time to first call and manual handoffs.

**Target path** — Enterprise DNS → approved regional edge/WAF → central APIM or a certified federated gateway → team API or MCP server → authorized data. API Center is the design-time inventory, outside the request path. Private Link and outbound VNet integration require Standard v2; Basic v2 cannot prove those network controls. Standard v2's management plane and developer portal remain public, so this is not full APIM VNet injection. Web sessions stay with the web app. Entra checks client, token audience and permissions. The data service decides access to each record. Keep the existing model route and its managed identity isolated.

## What we have established

**5 of 97 tasks complete · 0 of 23 cloud decisions verified in this campaign.** The [local run](docs/local-proof.md) sent 24 client requests through two simulated gateways. The 18-case matrix produced 12 allows and 6 refusals. Two users reached the same tool. Only one read the record. The other four checks covered invalid identity, unknown tool and suspension on both paths. Both pinned transport Terraform roots validated offline. The separate lab budget foundation was planned and applied in East US. Azure confirmed USD billing and the configured $25 and $50 actual-spend alerts. The Records ACL and Catalog handler now have local tests. The Entra root validates and its mocked plan binds both scopes to exactly two subjects. The Developer APIM foundation ran in Azure and was torn down. The [live receipt](docs/local-proof.md#live-developer-apim-foundation) covers one unit, default deny, the diagnostics link and both budget alerts. The protected route configuration passes mocked plans. Catalog now verifies a separate gateway workload token. The Consumption runtime passes mocked plans and the Linux AMD64 Records image starts locally. The stage runner now binds the cost estimate, checks both live budget alerts before deployment, and validates teardown scope. The protected probe and evidence join have local tests for expected allow and deny cases, including matching the signed subject and policy revision to a unique HTTP span before crediting an attributed decision. The live protected workload, browser sign-ins and authenticated gateway replay remain open.

| [Decision IDs](plans.md#acceptance-contracts) | Current evidence and next acceptance test |
|---|---|
| 01, 03, 05, 08, 10 | Two simulated routes, a verified Free catalog with two synthetic deployment versions and confirmed withdrawals in East US, and locally tested manifest, catalog deployment and cross-subscription APIM policy drift checks. Prove [Azure API Center](plans.md#azure-api-center-implementation) discovery, scoped publishing, drift detection and live route withdrawal. Use Free with Developer or Basic v2; Standard can be no-additional-cost only while linked to eligible APIM. |
| 02, 09, 15, 22 | Local record checks and a [write replay](services/README.md#write-approval-replay) that committed once across a lost response and concurrent retries. Prove Entra-backed approval and delegated and app-only rights in Azure, then exercise offboarding. |
| 04, 07, 14, 17, 21 | Private networking Terraform and verifiers pass offline. A [local MCP streaming fixture](docs/transport-proof.md) distinguishes incremental delivery from buffering. Live private origin, streaming, regional failure, client continuity and safe reversal remain open. See the [network proof runbook](infra/lab/network/README.md). |
| 06, 16, 19, 20 | The [federation runner](docs/federation-evidence.md) checks 18 cases and collects scoped Azure decisions from both gateways. The local tests use synthetic evidence and mocked Azure replies. The lab fixture records arrivals and completions in a separately read execution ledger. The guarded federation runner binds Entra, the ledger-backed fixture and APIM decision telemetry to each subscription, with saved-plan review and cleanup. The handoff checks live policy and identity drift, then assembles the case receipts into one bundle. The [audit verifier](docs/agent365-readback.md#match-a-delegated-agent-call-to-apim) now checks a delegated agent's invocation and tool parent chain against APIM. Prove live policy execution and client sessions, then link a denial to an incident. |
| 13, 23 | Two simulated stops, local conditional release tests, and a [security-owned runtime backstop](docs/suspension.md). Live revocation timing, Agent 365 policy preservation, and rollback on both gateways are open. |
| 11, 12, 18 | Measure cost, workload isolation and failure handling before deciding whether a separate platform is justified. |

**Acceptance review** — The verifier now accepts separate producer and reviewer signatures against an approved registry and pins the exact decision row and evidence hashes. Corporate promotion still requires the approved reviewer keys and independently reviewed live evidence. See the [signed review runbook](docs/acceptance-review.md).

## How to run and expand

Run the demo, plan check and offline tests from the checkout with Python 3.11+.

```sh
python3 scripts/demo.py
python3 scripts/verify.py
python3 -m venv .local/service-tests
.local/service-tests/bin/python -m pip install -r services/requirements.txt -r scripts/requirements-publishing.txt
.local/service-tests/bin/python -m unittest discover -s tests -v
```

**Lab** — Start with the no-cost local path. The first intended live profile is classic Developer APIM for protected MCP, Entra, policy, backend decision and record ACL. The cost estimator and budget foundation are in the repo. The protected workload, deployment and request automation remain open under M00.06 and M01.07. Use Basic v2 separately for Agent 365 inventory/server block and Standard v2 separately for network. Basic v2 does not provide Agent 365 tool-level blocking or tool activity telemetry; those require the AI Gateway preview. The existing `lab.py` Developer fixture uses public Hugging Face and is transport-only, so it is not the protected-read proof. Use API Center Free for Developer and Basic v2 profiles. WAF is optional and separately costed. Every run needs a dated estimate, ceiling, expiry, evidence export and verified cleanup. The sourced eight-hour East US Developer estimate was $6.09 under the stated usage assumptions. See [the profile matrix and target runbook](plans.md#disposable-lab-profiles-and-cost-guardrails) and [implementation-level diagrams](diagrams/target-state/engineering-details.md).

**API Center** — It is included because federated teams need a shared service inventory, discoverability and lifecycle metadata. It is design-time governance. It does not route requests or authorize tools. APIM integration is one-way and synchronization can take up to 24 hours. Never block or authorize live traffic based on catalog state.

**Protected-read execution** — The [combined runner](infra/lab/protected/RUN.md) now drives reviewed Terraform stages, image and vault artifact preparation, Catalog readiness, A/B sign-ins, exact evidence linkage and teardown. The Linux AMD64 build and local failure-path tests passed. The first live protected deployment and security decision evidence still require two approved Entra lab identities.

**Security integration** — The [read-only preflight](docs/tenant-preflight.md) verified two lab subscriptions and Microsoft 365 license inventory. It surfaced a denied directory role query and missing Defender for Cloud provider registration in the second subscription. The [live Sentinel replay](docs/local-proof.md#live-synthetic-sentinel-incident) produced one ARM-linked incident and alert from a benign signal. The [exact incident verifier](infra/security/README.md) still needs the real APIM denial, the workspace alert record and Defender portal readback. Follow [H1–H8](plans.md#administrator-handoffs) for the Agent 365, Purview, Defender XDR, Cloud Apps, Defender for Endpoint and Defender for Cloud evidence.

**Stryker** — Reported Azure Owner, Groups Administrator and M365 AI Administrator enable scoped discovery. App registrations, consent and security systems need their respective owners. Transfer reviewed changes through internal GitLab and repeat the proof in SCR. Lab rights and results do not transfer.

**Agent 365** — The [lab readback](docs/agent365-readback.md) reports two assigned Agent 365 seats and both Microsoft service principals. The current Graph client was denied catalog inventory. Confirm the actual agent registration, selected export authorization and Defender and Purview telemetry for a fresh call.

[Engineering drawings](diagrams/target-state/README.md) · [Delivery checklist](plans.md) · [23 decisions](PLATFORM-UPGRADES.md) · [Earlier Observable-MCP findings](docs/observable-mcp.md)
