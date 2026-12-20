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
