# Regional employee ingress

This Terraform module adds a private HTTPS Application Gateway v2 listener in front of a regional Standard v2 APIM gateway. Start by comparing the module's controls against the existing enterprise edge. The first disposable use is the employee listener on the separately budgeted `edge-waf` profile. Partner and public are optional listeners on the same gateway, each with a separate policy and APIM origin.

| Input | Binding |
|---|---|
| `deployment` | Regional group and tags, an existing dedicated subnet delegated to `Microsoft.Network/applicationGateways`, a reserved private frontend IP in that subnet and an approved Log Analytics workspace. |
| `listener` | An exact employee DNS name covered by the certificate, an existing user-assigned identity, and a versionless Key Vault certificate secret URI. The certificate and its private key stay in the vault. |
| `apim` | The exact default `.azure-api.net` hostname and the route's request timeout. The configured resolver must return the gateway private endpoint IP from the Application Gateway subnet. |
| `external` | Optional existing public IPv4 ARM ID and one or both audience entries. Each entry has the listener hostname, versionless certificate URI, APIM ARM ID, private endpoint ARM ID, and partner source CIDRs where applicable. |

The caller owns the network, DNS record, certificate lifecycle, scope approvals and the budget foundation. Require the private Application Gateway feature to read back as registered. Confirm that the identity can retrieve the certificate from the approved vault network path and that the WAF access and firewall logs may enter the chosen workspace. Reserve the frontend IP in the dedicated subnet and use the enterprise DNS workflow to point the employee hostname to it. [Private Application Gateway prerequisites](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-private-deployment) · [Application Gateway Key Vault integration](https://learn.microsoft.com/en-us/azure/application-gateway/key-vault-certs)

```sh
az feature show --namespace Microsoft.Network --name EnableApplicationGatewayNetworkIsolation \
  --subscription "$APPROVED_EDGE_SUBSCRIPTION" --query properties.state --output tsv
```

Post Proof Development returned `Registered` on December 24 after enabling network isolation for the disposable WAF slice. Use the explicit readback above before deploying to a selected subscription.

Keep port 443 from the employee networks to the private WAF frontend. At the firewall or effective private endpoint subnet policy, allow the WAF subnet to reach the APIM private endpoint on 443 and deny direct access from employee source networks. The private endpoint policy used for this edge slice needs a distinct review because the direct network proof intentionally allows its test runner to call APIM. Keep the APIM public gateway disabled. Publish only the isolated API during the disposable proof. Preserve the APIM Bearer policy and backend authorization. Verify the effective route and scope before relying on forwarded headers. [APIM private endpoints](https://learn.microsoft.com/en-us/azure/api-management/private-endpoint)

The module uses a single WAF v2 instance, one exact SNI listener, a TLS 1.2 minimum policy, and the default APIM hostname as the backend Host and SNI. The APIM health probe confirms the gateway path. Test a separate authorized API call to prove backend reachability. Request-body inspection stays enabled in Prevention mode and the edge response buffer is off. APIM forwarding on the tested SSE operation also needs response buffering disabled. [APIM health endpoint](https://learn.microsoft.com/en-us/azure/api-management/api-management-gateways-overview#gateway-health-check-endpoint) · [Application Gateway proxy buffers](https://learn.microsoft.com/en-us/azure/application-gateway/proxy-buffers) · [APIM SSE guidance](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events)

## Forwarding header contract

The [service-level diagram](../../../diagrams/milestones/M04.02-employee-forwarding.png) shows the proposed production trust boundaries. The disposable lab uses its own synthetic network operation for the ingress proof.

| Header at APIM ingress | Value set by Application Gateway |
| --- | --- |
| `X-Forwarded-For` | `{var_client_ip}`, the immediate network peer. If another proxy precedes the gateway, its address is the peer. |
| `X-Forwarded-Host` | The exact employee listener hostname from Terraform. |
| `X-Forwarded-Proto` | `https` from the HTTPS-only listener contract. |

The Basic routing rule attaches one unconditional rewrite to the employee listener. The origin Host and TLS SNI continue to use the APIM hostname. Treat the rewritten fields as transport context. APIM authorizes using the Entra access token and the API policy, and the backend authorizes its resource independently. Partner or public paths need their own origin and immediate-peer contracts. [Azure header rewrites and server variables](https://learn.microsoft.com/en-us/azure/application-gateway/rewrite-http-headers-url) · [Application Gateway ARM readback shape](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/2025-07-01/applicationgateways)

The control phase of `scripts/verify_edge_lab.py` checks the live ARM attachment, the three exact rewrite values, and the linked APIM TLS origin and health probe. Its summary distinguishes configuration readback from a runtime header observation. The [disposable runtime harness](../../lab/network/README.md#verify-the-employee-edge) sends a clean read and a second read with synthetic forwarded headers. APIM returns an equality flag and the receipt verifier joins each result to a distinct APIM request ID and the WAF access row, including the independently reported immediate peer. The live proof remains open.

## Partner and public listeners

The [architecture diagram](../../../diagrams/milestones/M04.02-ingress-audiences.png) uses audience labels for ingress populations. Configure the actual Entra token audience in each API policy.

The employee lab omits `external` and preserves its existing private-only scope. For an approved external rollout, the same WAF can host both external listeners behind one existing Standard static IPv4 address. The module reads that frontend and each exact APIM origin using AzAPI before planning the attachment. It requires the frontend in the gateway subscription and region, disabled public gateway access on the external APIM services, and the named approved private endpoint. Verify privately resolved DNS, effective routes and backend health from the gateway subnet during rollout. [Shared IPv4 listeners and subnet NSGs](https://learn.microsoft.com/en-us/azure/application-gateway/configuration-frontend-ip) · [APIM ARM readback](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-management-service/get?view=rest-apimanagement-2024-05-01)

| Audience | Listener and policy | Origin and identity |
| --- | --- | --- |
| Employee | Exact private HTTPS listener, TLS with SNI, employee WAF policy in Prevention. | Existing employee private APIM gateway. |
| Partner | Exact public-facing HTTPS listener, independent Prevention policy, and a `RemoteAddr` rule that blocks sources outside the approved IPv4 CIDRs. Allowed sources continue through the managed rules. | Dedicated private APIM origin with partner caller and API-level authorization. The CIDRs describe Application Gateway's immediate network peers. |
| Public API | Separate exact HTTPS listener on the same public IPv4, independent Prevention policy, and managed inspection. | Dedicated private APIM origin that serves approved public-facing APIs. APIM owns token validation and endpoint authorization for protected operations. |

The Terraform binds distinct hostnames and APIM origins to avoid making the employee API inventory reachable through an external listener. This design reuses existing external origins where available. Provision or select those origins through a separately scoped, cost-reviewed rollout if the platform lacks them. The module adds no APIM instance, public IP, DNS record or second WAF. Direct web sign-in and its session callbacks use the separate [web publishing route](../../../docs/publishing-standard.md#render-and-verify-a-disabled-web-route). [WAF policy precedence and custom rules](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/custom-waf-rules-overview)

Before publishing DNS, verify consent and endpoint policy for the approved partner and public API scopes and run a restricted canary against each exact listener. Compare DNS, certificate SAN and versionless renewal, listener WAF association, WAF access result, and exact APIM origin event. Include an approved partner client, an outside-range partner attempt that receives a WAF denial before APIM, a valid public API invocation, and cross-audience attempts that verify the intended denial and origin boundaries. If reusing a gateway, update its owning Terraform state. Roll back the audience's DNS and reviewed listener/policy configuration together and recheck the employee path. [Synthetic Terraform input and mocked cases](tests/external.tftest.hcl)

## Apply to the Stryker baseline

| Existing Terraform | Adoption change |
| --- | --- |
| `networking.tf` | Reconcile the existing VNet and Azure Firewall DNS proxy with the enterprise connectivity owner. For a new regional WAF, reserve its dedicated subnet and the APIM private endpoint subnet. For a reused WAF, read its existing frontend, DNS, certificate and origin network before making any changes. |
| `routing.tf` | The uploaded baseline sends outbound traffic from the integrated APIM subnet to Azure Firewall. Preserve that path. Separately verify that only the intended WAF source can reach the ingress private endpoint, and verify the tunnel, peering or firewall path where connectivity crosses subscriptions. |
| `apim-aigw.tf` | The uploaded Standard v2 config uses external VNet integration and enables public network access. Review existing consumers and add the Gateway private endpoint and DNS first. Move a canary consumer and validate the origin route. Review the private-only cutover separately after consumer migration and rollback proof. Preserve existing APIM policy and model backends. |

## Proof sequence

1. Run `terraform test` in this module with the locked provider. Its plans use mock Azure resources.
2. Use the [edge inventory](../../../docs/tenant-preflight.md#edge-and-dns-owner-walk-through) to resolve ownership and reusable ingress. For the disposable lane, follow the [guarded edge stages](../../lab/network/README.md#run-the-private-employee-edge-slice) with a fresh edge-specific lease, the $50, $75, $100, $125 and $150 actual-spend alerts, and a quote for Standard v2 APIM, WAF, the certificate path, network and diagnostics.
3. Read back the live listener, WAF policy, private endpoint approvals, certificate metadata, health probe, public APIM setting and workspace categories. Confirm approved employee DNS and TLS. Exercise wrong SNI, direct private origin rejection from the employee subnet, and the existing outside negative control.
4. Run the authorized API and [transport probe](../../../docs/transport-proof.md) through the employee listener. Preserve the matched WAF access event, APIM request ID, runtime outcome, and the server cancellation control. The disposable root explicitly enables the synthetic header block. Use the [employee edge verifier](../../lab/network/README.md#verify-the-employee-edge) to join the denied access and firewall events and confirm absence of backend forwarding. The reusable module defaults to leaving the lab rule disabled. Run certificate renewal and check the deployed certificate fingerprint independently of the secret reference.
5. Export the approved evidence, remove the temporary DNS record by its owner workflow, and tear down the edge and its disposable dependencies. Verify the resource group contents and Terraform state.

The module and disposable root are locally validated. Applied controls and partner/public runtime evidence remain open. Use the existing Standard v2 network runbook for M04.03 without introducing an additional WAF meter.

## Quote the private WAF slice

Use a recent Standard v2 ancillary quote matching the proposed duration and region. In a private owner quote, supply the same `currency`, `region`, `duration_hours` and `as_of`, with a `components` object containing `certificates` and `edge_diagnostics`. Give each an `usd` amount and a `source` describing the approved vault and log allowances. Include DNS, network or storage charges in the network quote when this run adds them.

```sh
python3 scripts/quote_edge.py --network-quote "$PRIVATE_NETWORK_QUOTE" \
  --edge-additions "$PRIVATE_WAF_ALLOWANCES" --out "$PRIVATE_EDGE_QUOTE"
python3 scripts/lab_cost.py estimate --profile edge-waf --region "$AZURE_REGION" \
  --duration-hours "$LEASE_HOURS" --quote "$PRIVATE_EDGE_QUOTE" --out "$PRIVATE_EDGE_ESTIMATE"
python3 scripts/campaign_cost.py --out "$PRIVATE_COST_RECEIPT" \
  --next-estimate-usd "$(jq -er .estimate_usd "$PRIVATE_EDGE_ESTIMATE")"
```

The quote selects the regional WAF v2 fixed and capacity meters. It prices at least 10 capacity units per hour for the one configured instance. Use `--capacity-units` for a higher reviewed load. The employee lab profile has no public IP. A December 20 two-hour East US example priced WAF at **$1.01** and the complete illustrative run at **$11.54**, including $1 each for certificates and incremental diagnostics pending owner pricing. The December 24 three-hour East US estimate for the streaming topology is **$17.31**, including live Standard v2 and WAF retail rates plus planning allowances for the vault, registry, runtime, diagnostics and private runner. Confirm which supporting resources are needed and update the quote before binding the lease. [Application Gateway capacity billing](https://learn.microsoft.com/en-us/azure/application-gateway/understanding-pricing#capacity-units-related-to-instance-count)
