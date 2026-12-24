# Read-only tenant preflight

Run this before enabling a tenant integration or adding a Sentinel connector. It uses the signed-in Azure CLI session and issues only account checks and resource GET requests. It creates a private receipt in `.local/tenant-preflight/<run>/inventory.json`. Keep the receipt in approved storage for its lane.

```sh
python3 scripts/tenant_preflight.py --run lab-inventory-001 --lane lab \
  --tenant "$LAB_TENANT_ID" --subscription "$PLATFORM_SUBSCRIPTION_ID" \
  --subscription "$TEAM_SUBSCRIPTION_ID" --directory --principal "$APPROVED_PRINCIPAL_ID"
```

For a corporate run, bind the approved Stryker tenant and subscriptions with `--lane corporate`. Start with Azure-only reads by omitting `--directory`. Add `--workspace "$APPROVED_WORKSPACE_ARM_ID"` for each existing workspace approved by the SOC. With approved Entra read access, `--directory --application "$APP_OBJECT_ID"` checks the count of owners of that specific registration. Repeat target flags as needed. Application object IDs differ from OAuth client IDs.

| Check | Readback and interpretation |
|---|---|
| Azure scope | The CLI verifies each explicit subscription is enabled in the requested tenant. For the specified principal, Azure role schedule results capture returned scope types and expirations. Those results are not a full effective-access review. [Azure role schedules](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignment-schedule-instances/list-for-scope) |
| Directory | With directory reads requested, report subscribed SKUs and successfully provisioned plans. Confirm assignment to the nominated user separately. The optional directory role inventory is filtered to the specified principal and covers returned active schedules. Graph client permissions and delegated roles both apply. [Microsoft Graph licensing](https://learn.microsoft.com/en-us/graph/api/subscribedsku-list?view=graph-rest-1.0) · [Microsoft Graph directory role schedules](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignmentscheduleinstances) |
| Defender for Cloud | Read each approved subscription’s existing Defender plan tiers and coverage fields. Cross-check workload eligibility and billing before enabling anything. Defender for Endpoint and Defender XDR require separate tenant evidence. [Defender for Cloud pricing configuration](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/list?view=rest-defenderforcloud-2024-01-01) |
| Sentinel | For explicit workspaces, record location, default retention, and configured connector kinds. Check recent ingestion and incident routing separately. [Log Analytics workspace readback](https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/get?view=rest-loganalytics-2023-09-01) · [Sentinel connector inventory](https://learn.microsoft.com/en-us/rest/api/securityinsights/data-connectors/list?view=rest-securityinsights-2025-09-01) |
| Edge and DNS | Add `--edge-inventory` to list visible Azure resource IDs, types and regions. The private receipt resolves which subscriptions have candidate resources for the owner walk-through below. [Azure CLI resource inventory](https://learn.microsoft.com/en-us/cli/azure/resource#az-resource-list) |

An inventory read establishes visibility of the returned configuration. A successful empty list, explicit licensing failure, permission denial, unsupported request, and provider registration failure have different receipt states. Verify telemetry health with attributable fresh test events and a bounded evidence collection window.

## Owner evidence to attach

- **Entra and Microsoft 365** — Confirm named lab subjects, direct and group-based effective permissions, eligibility and expiry, approved app owners and consent, assigned user licenses, and workload-specific residency. AI Administrator checks registry visibility and Agent 365 entitlement, the enrolled client, and access to observability. [Agent management roles](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/agent-roles-perms?view=o365-worldwide)
- **Purview** — The audit owner checks recording in Exchange Online PowerShell using `Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled`. The approved audit reader then searches for one fresh controlled event and records its source, UTC and available correlation fields. [Purview audit recording](https://learn.microsoft.com/en-us/purview/audit-log-enable-disable?view=o365-worldwide)
- **SOC and endpoint** — Identify the authorized Sentinel workspace, its connector and case owners, allowed log regions, Defender XDR and Cloud Apps visibility, and the approved Defender for Endpoint test device. Attach a recent sensor health check and later verify a tagged test event. Use existing approved tool coverage before requesting new tenant-wide changes.
- **Billing** — Record effective subscription offers, eligible test licenses, current run estimate and intended log retention. Enable the disposable $25, $50, and $100 alerts before any resource apply. This inventory run needs no deployment or new budget.

Keep any unresolved owner check open. Attach the scoped owner readback or approved redacted export alongside the private receipt. Record its timestamp and approved evidence location.

## Edge and DNS owner walk-through

Use the [edge client matrix](edge-client-matrix.md) to review runtime-specific observations against the approved routes and preserve the exact APIM join.

Run the edge inventory in the corporate lane only for explicitly approved subscriptions. Start with the platform and one participating team subscription. Add a separately approved connectivity subscription if central network resources live there. The subscription inventory reports Azure resources visible to the current reader. Shared ingress appliances, DNS outside Azure, child records, effective rules, subscriptions outside the input and permission-hidden resources need separate readback.

The reviewed Terraform already defines VNets, NSGs, an Azure Firewall with DNS proxy, subnet routing, service private DNS zones and APIM resources. The effects of these settings depend on the deployed route and policy. Reconcile the following items against read-only ARM results and the owner's records before deciding whether to reuse an edge or budget a disposable WAF. [Terraform baseline](baseline.md)

| Owner | Record |
|---|---|
| Enterprise DNS and network | Zone and forwarding owner, record name and target, private DNS link and resolver path, subnet and route ownership, firewall or NSG rule dependencies, allowed source and destination IPs, and the team responsible for changes and rollback. |
| Edge and certificate operations | Listener audience, SNI and origin host, WAF association and mode, health probes, certificate source and expiry, renewal owner and authority, and escalation for failover or certificate rotation. Export certificate metadata only. |
| API platform and product teams | Map each approved gateway hostname and route to a team, backend, environment, audience, policy owner and support contact. Reconcile registered or observed consumers with their actual network path and streaming protocol. |
| Security and change management | Record the approved resource and operation, effective change role or owner workflow, and evidence of delegated policy for each object. Inventory visibility alone leaves change authority open. |

For each approved client path, collect a fresh read-only request from that runtime. Record runtime, environment, timestamp, expected hostname and listener, TLS outcome, gateway or native request ID, expected result and observed result. Include an approved outside negative control when testing private access. Record the resolver result and SNI certificate on managed clients where the runtime exposes them. For Microsoft-hosted Copilot Studio and Foundry, run from the connector or agent itself and join its request to the gateway; report resolver details as unavailable when the hosted runtime does not expose them. Record blocked paths with their specific cause and owner. Keep names, routing values and request evidence in the approved private storage.

## Lab readback

The December 20 edge inventory completed in both approved lab subscriptions. Neither returned a visible resource of the inventoried edge, gateway, DNS or network types. Use this result to rule out lab edge reuse through the current account. The Stryker connectivity scope still needs its own inventory.

Run `labs-eus-inventory-03` confirmed Post Proof Development and Local Missions Development are two distinct enabled subscriptions in one Entra tenant. Both returned Azure role schedules for the signed-in test operator. Microsoft Graph returned tenant license plans and denied the active directory role schedule read. Post Proof Development returned Defender for Cloud configurations. Local Missions Development reported its Microsoft.Security subscription registration was missing. The run made no subscription or tenant changes. Sentinel, Agent 365, Purview, and Defender tenant or device coverage still require their respective evidence. This receipt supports subscription selection for M08.01. Separate release identities and investigation controls remain open.

The December 21 read-only refresh verified both lab subscriptions and returned their active Azure role schedules. The platform subscription exposed the disposable gateway and Defender for Cloud configuration. The second subscription again returned no visible edge resources and did not have Microsoft.Security registered. Graph returned licensed service plans and denied directory role schedule enumeration. This inventory supplies no fresh events or operational coverage proof for Agent 365, Purview, Defender XDR, Defender for Endpoint, Defender for Cloud Apps or Sentinel. Their respective H2–H7 owners still need to attach evidence. No services, connectors, plans or tenant settings were enabled.

The separate read-only Sentinel inventory found two visible workspaces in the platform subscription and none in the domain subscription. No primary workspace was established. Keep central incident onboarding open until the SOC owner identifies the intended workspace and its access boundary.

## Local Defender for Endpoint readiness

Add `--defender-local` when running this preflight on an approved test device. The script reads only the local Defender CLI's health, license and real-time protection flags. It does not change policy or collect device identifiers. The December 21 lab host returned true for all three checks. Defender portal coverage and correlation to an actual MCP request still require scoped endpoint and gateway evidence.

## Reconcile the eight owner handoffs offline

Use a private review binding containing `run`, `lane`, `tenant_id`, `subscriptions`, a UTC `start` and `end`, and the exact saved inventory digest in `inventory_sha256`. Under `handoffs`, bind H1 through H8 to the approved `owner_id` and `grants`. Describe a grant with `principal_id`, `permission` and its exact `scope`. Use the same scope representation in the approved and observed projections.

Each owner can return a private `Hn/receipt.json` with the binding's run and lane, the `handoff`, `owner_id`, `observed_utc` and `state`. Use an explicit blocked state such as `permission_denied`, `unlicensed` or `no_events` when evidence is unavailable. For `observed`, include `grant_inventory_complete`, the `effective_grants` and an `evidence_sha256` map. The required evidence names are listed in [tenant_readiness.py](../scripts/tenant_readiness.py). Store each projected receipt under `Hn/<evidence-kind>.json` with `run`, `lane`, `handoff`, `kind`, `observed_utc`, a private `source_ref` and the boolean `observed`. Keep the source records in their approved stores.

```sh
python3 scripts/tenant_readiness.py --binding "$PRIVATE_READINESS_BINDING" \
  --inventory "$SAVED_TENANT_INVENTORY" --owner-evidence "$PRIVATE_OWNER_EVIDENCE" \
  --out "$PRIVATE_READINESS_REVIEW"
```

The report preserves inventory read outcomes, missing owner artifacts and unknown grant coverage. It checks the digests, lane, tenant, subscription population, owner and approved grants. A handoff marked `ready_for_source_review` still requires independent source review and the Q19 acceptance receipt. Reviewing the archived lab inventory with an empty owner packet credited zero handoffs and preserved the directory permission denial and Defender provider registration gap.
