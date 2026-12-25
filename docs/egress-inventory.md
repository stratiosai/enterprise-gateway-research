# Azure Firewall egress inventory and cutover

The reviewed Stryker Terraform already sends firewall diagnostics to Log Analytics through `logs.tf`. It also defines broad TCP 80 and 443 network allows in `networking.tf`. Start by identifying which source subnets and actual rules account for current traffic. An application allow for an exact host cannot narrow a request that an earlier network rule already allows. [Azure Firewall rule processing](https://learn.microsoft.com/en-us/azure/firewall/rule-processing)

## Collect observations from the approved firewall

Use an approved Azure CLI reader for the tenant, both resource scopes and the Log Analytics workspace. Create a private binding with these fields.

| Field | Value |
|---|---|
| `tenant_id` | Exact approved Entra tenant ID. Both subscriptions must be enabled in this tenant. |
| `firewall_id` | Azure Firewall resource ARM ID. Use the firewall that serves the source subnets. |
| `workspace_id` | ARM ID for the existing Log Analytics workspace containing the firewall's resource-specific tables. |
| `sources` | Map of short workload aliases to exact nonoverlapping IPv4 subnet CIDRs, such as the approved gateway integration and product runtime subnets. |
| `start`, `end` | Historical UTC bounds, with the end excluded. Use up to seven days per collection within the last 29 days. |

```sh
umask 077
python3 scripts/egress_inventory.py --binding "$PRIVATE_FIREWALL_BINDING" \
  --out "$PRIVATE_EVIDENCE/egress-inventory.json"
```

The script scopes each query by firewall, time and workload source subnet, then groups destinations by matched collection, rule, protocol, port and decision. Application rules can provide an observed FQDN. Network rules identify an IP, which stays an IP even if a DNS log mapped a name to it around the same time. The projection excludes URLs, individual source addresses and payloads. An empty result leaves dependency coverage open. If either table exceeds 500 groups, narrow the source or time window and retain the individual receipts. [AZFWApplicationRule](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwapplicationrule) · [AZFWNetworkRule](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwnetworkrule)

## Review and narrow one workload at a time

1. Take a versioned snapshot of the effective rule collections and Terraform inputs. Map each required dependency to its workload owner and approved destination. Rehearse DNS forwarding, Entra token acquisition, Key Vault access and certificate renewal, telemetry ingestion, model inference and any required vendor MCP calls. For low-frequency operations, attach owner evidence or exercise them in the canary window. Classify each destination before authorizing it. A previous allow or an IP seen once does not establish that a service belongs in the new allowlist.
2. In the platform Terraform, scope the broad network collections away from one canary subnet. Stage exact HTTP/S application rules for reviewed hosts and keep the minimum required network rules for non-HTTP/S connections. Use Private Link or documented service tags where the service and route support them. Review network-rule precedence, DNS proxy resolution, routes and rule priorities together. Retain the same subnet on the reviewed prior rule revision for rollback. [Azure Firewall FQDN guidance](https://learn.microsoft.com/en-us/azure/firewall/fqdn-filtering-network-rules)
3. Apply in the approved SCR change window and record the reviewed plan and effective rule revision. Repeat the required dependencies from the canary subnet. Exercise a harmless HTTPS request to an approved test destination that the new policy intentionally excludes. Capture effective allow and deny rules in the firewall receipt. Include a control workload still on the baseline policy. For private-link dependencies that bypass the firewall, use independent DNS, route and service evidence.
4. If a required dependency fails, restore the prior reviewed collection and subnet scope. Re-run the affected calls and verify the effective rollback revision. Promote by subnet after positive and denied cases pass on the proposed revision.

## Model the classic Firewall change in Terraform

Attach the [egress canary module](../infra/modules/egress-canary/main.tf) to the existing Stryker platform root alongside `networking.tf`. Use the current firewall name and resource group, a reviewed unused application collection priority and one canonical workload subnet. Provide an owner-approved map of rules with `protocol` and exact `fqdns`. The module creates a single classic application rule collection in the existing firewall. In the same proposed revision of `networking.tf`, remove the canary subnet from the source scope of each competing web allow. Split broader source ranges so that unaffected workloads retain their rules. Keep the previous revision for rollback. [Classic application rule Terraform schema](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/firewall_application_rule_collection)

Use a refreshed full plan for the firewall scope. From the platform root, write a private JSON projection of the plan. Then run the guard from the research repository. The module address below assumes the caller names it `egress_canary`; use the actual planned address.

```sh
umask 077
terraform show -json "$SCR_PLAN" > "$PRIVATE_SCR_PLAN_JSON"
python3 scripts/review_egress_canary.py --plan "$PRIVATE_SCR_PLAN_JSON" \
  --firewall-id "$APPROVED_FIREWALL_ARM_ID" --canary-cidr "$CANARY_CIDR" \
  --collection-address module.egress_canary.azurerm_firewall_application_rule_collection.canary \
  --out "$PRIVATE_EVIDENCE/egress-plan-review.json"
```

The reviewer includes unchanged collections from Terraform's planned state. It checks overlapping source CIDRs and IP groups, detects TCP 80/443 network allows that would terminate before the application rules, and reports other overlapping HTTP/S application allows. Scoped DNS and database rules remain separate. Reconcile the planned collections with the live firewall inventory before approval so portal-created and external rules are included in the review. If a required HTTPS dependency needs a network-layer policy, give that flow its own approved source or use a separately reviewed rule model. The plan checker only covers classic collections on the bound firewall.

The collector and Terraform plan review have local fixtures for wrong tenant, out-of-scope rows, result caps and overlapping allows. Completing M04.04 requires a real scoped firewall export, dependency ownership review and SCR replay and rollback receipts.

## Prepare the disposable classic-rules replay

Use Stryker's existing firewall for the approved corporate replay. In the personal Azure lab, use one East US Azure Firewall Standard with classic rules and a dedicated Standard IPv4 address. Basic requires Firewall Policy, so it cannot exercise the Terraform module's classic collections. The December 24, 2026 East US retail read returned $1.25 per firewall deployment hour and $0.016 per GB processed. Three hours plus a 1 GB traffic allowance is $3.77 for the firewall meters. Bind a complete estimate including the address, runners, disks, diagnostics, any private endpoints and teardown time before applying a separate lease. [Classic rules and SKU support](https://learn.microsoft.com/en-us/azure/firewall/change-sku) · [Azure Firewall meters](https://azure.microsoft.com/en-us/pricing/details/azure-firewall/) · [Azure retail prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices)

Prepare distinct canary and control subnets with a default route through the firewall, private runner NICs and no inbound DNAT. Use an approved HTTPS endpoint for the allow case and a separate approved synthetic endpoint for the exclusion case. Verify both from the baseline, narrow the canary's broad network scope and confirm the control's rule still applies. Then restore the exact baseline revision and replay both cases. Read back the effective routes and rule revision in every phase. Collect the fresh source socket, TLS peer and result from each runner and verify the matched firewall rows in the same workspace. Keep the probe telemetry path available in all phases without adding a competing web allow for the canary. [Classic-rule deployment and route association](https://learn.microsoft.com/en-us/azure/firewall/tutorial-firewall-deploy-portal)

The disposable replay can establish rule precedence, scoped rollback and the evidence join. Stryker service owners provide the existing dependency inventory and approved certificate, telemetry, Entra, model and Private Link workloads for corporate acceptance.

## Verify the canary and rollback packet offline

The [service-level diagram](../diagrams/milestones/M04.04-egress-canary-rollback.png) shows the three phase windows and the independent firewall and Private Link paths. Use the Private Link projection when the approved flow bypasses the firewall.

Use the same private plan-review output, one reviewed binding, and a packet with all three phases. Approval of a plan review covers its exact rules and scope. The production owner still needs to confirm the effective rule snapshot, route and workload actions.

| Phase | Canary workload | Control workload | Change record |
| --- | --- | --- | --- |
| Baseline | Complete the DNS, Entra token, certificate, telemetry and model probes. Make an approved read to the synthetic exclusion host while the baseline permits it. | Complete the same selected control read on its original rule. | Project the effective baseline rule snapshot with its reviewed digest and source reference. |
| Canary | Repeat the required reads and show at least one actual allow on the reviewed canary application collection. The approved synthetic exclusion request must receive a firewall denial. | Repeat the control read on its original rule. | Read back the distinct canary revision before starting the probes. |
| Rollback | Restore the baseline revision and repeat all reads, including the synthetic host. | Repeat the unchanged control read. | Read back the original baseline digest again after the canary phase and before rollback probes. |

Build a private binding with the exact `tenant_id`, run, firewall and workspace IDs, `sources.canary` and `sources.control`, the byte digest of the plan-review JSON, the two reviewed rule snapshot digests under `revisions`, and the approved case map. The [complete synthetic fixture](../tests/test_verify_egress_replay.py) shows each record. Add cases for Key Vault or vendor dependencies where applicable. For certificate lifecycle, use the certificate owner's controlled renewal probe or evidence of the actual required operation. A generic TCP connection establishes transport only.

Each phase includes a timed effective-configuration reference and exactly one service receipt and a separate witness for each case. For firewall witnesses, query the exact firewall ARM ID, probe time window, source IPv4 and source port plus destination port. In `AZFWApplicationRule`, use `Fqdn` with the expected HTTP/S protocol. In `AZFWNetworkRule`, use `DestinationIp` and TCP/UDP. Select the rule, collection, action and action reason. Preserve the matching-row count and require one row. Use a fresh socket to avoid confusing overlapping connections or retries with the probe. Label a private endpoint outcome with its separate route and DNS evidence and compare the actual destination peer to the approved endpoint. Keep original event and route records for independent review. [Application rule columns](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwapplicationrule) · [Network rule columns](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwnetworkrule)

```bash
python3 scripts/verify_egress_replay.py \
  --binding "$PRIVATE_REPLAY_BINDING" --reviewed-binding-sha256 "$REVIEWED_BINDING_SHA" \
  --packet "$PRIVATE_REPLAY_PACKET" --reviewed-packet-sha256 "$REVIEWED_PACKET_SHA" \
  --plan-review "$PRIVATE_EGRESS_PLAN_REVIEW" --out "$PRIVATE_REPLAY_RECEIPT"
```

For one HTTPS application-rule witness, run this query in the bound workspace. Substitute only the approved probe's original values. Keep every matching row.

```kusto
AZFWApplicationRule
| where _ResourceId =~ "<firewall-arm-id>"
| where TimeGenerated between (datetime(<probe-start>) .. datetime(<probe-end>))
| where SourceIp == "<probe-source-ip>" and SourcePort == <probe-source-port>
| where Fqdn =~ "<approved-hostname>" and DestinationPort == 443 and Protocol =~ "HTTPS"
| project TimeGenerated, _ResourceId, SourceIp, SourcePort, Fqdn, DestinationPort,
          Protocol, Action, ActionReason, RuleCollection, Rule
```

For a network-rule probe use `AZFWNetworkRule`, replace the `Fqdn` predicate and projection with `DestinationIp`, and bind the tested destination port and protocol. Keep the workspace ARM ID with the private projection.

The receipt reports counts and whether the packet shows restoration of the baseline. It stays offline and leaves production acceptance open pending the original Azure and workload evidence.
