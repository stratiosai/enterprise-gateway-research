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

An inventory read establishes visibility of the returned configuration. A successful empty list, explicit licensing failure, permission denial, unsupported request, and provider registration failure have different receipt states. Verify telemetry health with attributable fresh test events and a bounded evidence collection window.

## Owner evidence to attach

- **Entra and Microsoft 365** — Confirm named lab subjects, direct and group-based effective permissions, eligibility and expiry, approved app owners and consent, assigned user licenses, and workload-specific residency. AI Administrator checks registry visibility and Agent 365 entitlement, the enrolled client, and access to observability. [Agent management roles](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/agent-roles-perms?view=o365-worldwide)
- **Purview** — The audit owner checks recording in Exchange Online PowerShell using `Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled`. The approved audit reader then searches for one fresh controlled event and records its source, UTC and available correlation fields. [Purview audit recording](https://learn.microsoft.com/en-us/purview/audit-log-enable-disable?view=o365-worldwide)
- **SOC and endpoint** — Identify the authorized Sentinel workspace, its connector and case owners, allowed log regions, Defender XDR and Cloud Apps visibility, and the approved Defender for Endpoint test device. Attach a recent sensor health check and later verify a tagged test event. Use existing approved tool coverage before requesting new tenant-wide changes.
- **Billing** — Record effective subscription offers, eligible test licenses, current run estimate and intended log retention. Enable the disposable $25 and $50 alerts before any resource apply. This inventory run needs no deployment or new budget.

Keep any unresolved owner check open. Attach the scoped owner readback or approved redacted export alongside the private receipt. Record its timestamp and approved evidence location.

## Lab readback

Run `labs-eus-inventory-03` confirmed Post Proof Development and Local Missions Development are two distinct enabled subscriptions in one Entra tenant. Both returned Azure role schedules for the signed-in test operator. Microsoft Graph returned tenant license plans and denied the active directory role schedule read. Post Proof Development returned Defender for Cloud configurations. Local Missions Development reported its Microsoft.Security subscription registration was missing. The run made no subscription or tenant changes. Sentinel, Agent 365, Purview, and Defender tenant or device coverage still require their respective evidence. This receipt supports subscription selection for M08.01. Separate release identities and investigation controls remain open.
