# Defender for Cloud coverage and billing review

Start with the paid plans already in effect. Use the platform subscription for the first proof if its billing and privacy owners approve the workload and expected meter use. Put security plan settings in the subscription security pipeline. A federated team can own its endpoint and provide evidence for onboarding. The security owner controls paid plans, data processing and detection routing.

## Read the exact targets

Create a private binding with `tenant_id`, `subscriptions`, `ai_accounts` containing approved Cognitive Services account ARM IDs, and `apim_apis` containing approved service-level APIM API ARM IDs. The last two lists can be empty for subscription preflight. Confirm the Azure CLI profile and have the reviewer record the digest of the approved file. The script reads plan pricing, exact account settings, and API metadata and collection membership. It writes a private receipt and uses Azure `GET` calls throughout.

```sh
umask 077
python3 scripts/defender_cloud_inventory.py --binding "$DEFENDER_BINDING" \
  --approved-binding-sha256 "$REVIEWED_BINDING_SHA256" --out "$NEW_PRIVATE_RECEIPT"
```

Treat `Free`, `provider_not_registered`, an unreported extension, and denied access as distinct states. Record both the AI account setting and the subscription plan. A disabled account setting is an exclusion. An empty account setting list needs owner confirmation of effective coverage. A collection receipt is evidence of onboarding. Runtime protection needs its own workload evidence. [Pricing API](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/get?view=rest-defenderforcloud-2024-01-01) · [AI account settings](https://learn.microsoft.com/en-us/rest/api/microsoftfoundry/accountmanagement/defender-for-ai-settings/list?view=rest-microsoftfoundry-accountmanagement-2025-06-01) · [APIM collection state](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/api-collections/get-by-azure-api-management-service?view=rest-defenderforcloud-2023-11-15)

| Platform path | Proof needed before claiming coverage |
| --- | --- |
| Foundry or Azure OpenAI behind the shared model router | Inventory the actual model deployments and supported text-token routes, including failover. Bind each to its Azure account setting and effective subscription plan. Validate the exact model and region with the workload owner. |
| APIM REST APIs | Match each API to its owning team, gateway SKU and region, supported routing mode, and Defender collection. The reviewed Stryker Terraform uses Standard v2 for the AI gateway. Microsoft's eligibility page lists tier names, so obtain explicit support or observed onboarding and insight availability for that exact SKU before budgeting the production rollout. |
| Workspace-managed APIs, self-hosted gateways, native MCP, external model APIs and other non-REST surfaces | Keep explicit exclusions or unverified coverage in the catalog. Preserve independent APIM, backend, network and agent evidence for those paths. A REST wrapper's collection receipt covers that REST surface only. |
| Document Intelligence and other separately hosted services | Review the service-specific Defender support and approved plan separately. The Stryker Terraform uses a separate Document Intelligence account. |

[Defender for AI supported workloads](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-threat-protection) · [Defender for APIs eligibility](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-apis-prepare)

## Enable and validate after approval

1. Record the offer, applicable API call and AI token meter rates, applicable trial balance, expected subscription-wide usage and overage, and the upper bound for the test window. Include associated Azure usage and retain the $25 and $50 actual-spend alerts. Require room under the campaign guard before provisioning. `Free` describes the observed plan tier. Billing after a change requires the billing owner's offer and usage review. [Defender pricing](https://azure.microsoft.com/en-us/pricing/details/defender-for-cloud/)
2. Capture prior configuration and have the security owner review the saved Terraform plan for the one approved subscription. The IaC target is `Microsoft.Security/pricings` for the approved plan, reviewed AI account settings for named exclusions, and `Microsoft.Security/apiCollections` for the designated supported REST API. Adopt existing settings under the subscription security owner before changing them. If that owner cannot use their pipeline, H7 documents the authorized portal path. For the AI plan, require explicit `AIPromptEvidence=False` and separately review the Purview data-security setting. Disabling prompt evidence masks alert excerpts while the plan can still analyze prompts and responses for detection. [AI plan options](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-onboarding) · [Terraform API collection schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.security/apicollections)
3. Read back the exact settings after approval. In an isolated SOC queue, the security owner can use Microsoft's built-in **Sample alerts** for the plan if it is offered. Record the source alert, timestamp and destination incident or SIEM record. Disable real paging for the designated test queue through the owner's procedure. A sample alert proves delivery from a simulated resource. Use independently approved benign workload evidence for actual runtime coverage. Keep that gate open if no supported proof is available. [Microsoft alert validation](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alert-validation)
4. Export the receipts, remove the run-owned API collection and disposable workloads through the owning pipeline, and restore the approved exact prior settings when the plan was changed for the lab. Verify the resource, collection and cost state after teardown. Keep the existing subscription budget notifications in place.
