# Enterprise gateway · Architect status

**21 December 2026 · 10 of 97 tasks complete · 0 of 23 cloud acceptance decisions verified.** The active checkpoint is M01.06 in the East US disposable lab. The next test is a signed user call through APIM, Catalog and Records, followed by evidence collection and verified teardown. [Delivery plan](plans.md#current-checkpoint)

## Recommended design

**Central access with federated ownership.** Enterprise DNS and approved regional WAF route callers to central APIM by default or to a certified team gateway where isolation calls for one. Teams keep their service, releases, data permissions and on-call ownership. A reviewed manifest supplies route, client permissions, catalog metadata, logging, budget and rollback settings. Azure API Center helps teams discover the approved URL and grant owner. APIM handles live admission and policy. [Platform upgrades](PLATFORM-UPGRADES.md) · [Implementation diagrams](diagrams/target-state/engineering-details.md)

**Authorize each hop.** Entra issues a token for the specific API and client. APIM validates the signed caller and tool permission. Catalog checks the user and a separate gateway workload token, then exchanges the user's token for a Records audience token. Records applies its record ACL. Keep the existing model route and its managed identity isolated. Capture gateway decision, backend result and trace IDs without storing tokens, prompts or payloads. [Route identity contracts](contracts/routes/README.md)

## Evidence and next acceptance gates

| Area | Verified so far | Next evidence |
|---|---|---|
| Protected read | Two disposable users passed MFA and signed Catalog token checks. Catalog and Records ran on Container Apps. Catalog passed HTTPS health and Records had internal-only ingress. The local replay produced 12 allows and 6 refusals in the 18-case matrix. | Publish the corrected APIM policy. Prove the allowed read, record ACL denial, gateway tool denial and trace joins in Azure. Verify a native hosted call separately. [Protected-read evidence](docs/local-proof.md#protected-read-live-applications-and-gateway-policy) |
| Private network | Standard v2 resolved both private endpoints and returned HTTPS 200 from private Blob Storage. The outside control received Azure's public-access-disabled 403. | Validate employee and hosted-client paths, streaming, rollback and regional failure behavior. [Private network receipt](docs/local-proof.md#live-standard-v2-end-to-end-private-network-proof) |
| Federated publishing | The reusable API Center module ran at Free, produced a zero-change repeat plan and verified two synthetic versions and both withdrawals. Local checks cover reviewed manifests and cross-subscription policy drift. | A second team publishes and withdraws a live route under scoped access. A catalog reader discovers the URL and obtains a separately approved invocation grant. [Publishing standard](docs/publishing-standard.md) |
| Governance and investigation | A benign synthetic event produced a Sentinel alert and incident. The lab read back Agent 365 entitlement and service principals. The test Mac reported licensed and healthy Defender protection. | Join an actual APIM denial to Sentinel and Defender XDR. Verify an Agent 365 server block and restore, Purview caller attribution and an approved Defender for Endpoint device join. Lab Microsoft 365 admin and Graph catalog access still need the service owner's role. [Agent and audit checks](docs/agent365-readback.md) · [Endpoint evidence](docs/endpoint-evidence.md) |

## Run the proof and move it to Stryker

Use the one-unit **Developer** profile for MCP authorization. Run **Basic v2** separately for Agent 365 inventory and whole-server block. Use **Standard v2** for Private Link and outbound VNet integration. Keep API Center **Free** for the small pilot. Build each disposable run from Terraform and scripts, use a dated estimate and expiration, verify **$25, $50 and $100** actual-spend notifications, export evidence and confirm cleanup. The current two-hour Developer estimate is **$4.54**. [Lab runbook](infra/lab/protected/RUN.md) · [Costs and signed reviews](docs/campaign-cost.md)

Apply additive changes to the internal Terraform in SCR first. Preserve GitLab OIDC, backend state, provider locks, existing model routes and Entra IDs. Azure, Entra, M365 and SOC owners contribute scoped configuration and evidence. Keep tenant-level enablement with those owners when an API or role is unavailable. A clean replay and separate producer and reviewer signatures are required for corporate acceptance. [Corporate transfer checklist](plans.md#m10--transfer-to-the-corporate-platform-without-depending-on-tenant-administrator-access) · [Acceptance review](docs/acceptance-review.md)
