# Regional employee ingress

This Terraform module adds a private HTTPS Application Gateway v2 listener in front of a regional Standard v2 APIM gateway. Start by comparing the module's controls against the existing enterprise edge. The first disposable use is the employee listener on the separately budgeted `edge-waf` profile. Partner and public listeners require separate reviewed policies and routes.

| Input | Binding |
|---|---|
| `deployment` | Regional group and tags, an existing dedicated subnet delegated to `Microsoft.Network/applicationGateways`, a reserved private frontend IP in that subnet and an approved Log Analytics workspace. |
| `listener` | An exact employee DNS name covered by the certificate, an existing user-assigned identity, and a versionless Key Vault certificate secret URI. The certificate and its private key stay in the vault. |
| `apim` | The exact default `.azure-api.net` hostname and the route's request timeout. The configured resolver must return the gateway private endpoint IP from the Application Gateway subnet. |

The caller owns the network, DNS record, certificate lifecycle, scope approvals and the budget foundation. Require the private Application Gateway feature to read back as registered. Confirm that the identity can retrieve the certificate from the approved vault network path and that the WAF access and firewall logs may enter the chosen workspace. Reserve the frontend IP in the dedicated subnet and use the enterprise DNS workflow to point the employee hostname to it. [Private Application Gateway prerequisites](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-private-deployment) · [Application Gateway Key Vault integration](https://learn.microsoft.com/en-us/azure/application-gateway/key-vault-certs)

```sh
az feature show --namespace Microsoft.Network --name EnableApplicationGatewayNetworkIsolation \
  --subscription "$APPROVED_EDGE_SUBSCRIPTION" --query properties.state --output tsv
```

Both approved lab subscriptions returned `NotRegistered` on December 20. Registration is a subscription-owner change to coordinate for the WAF slice.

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

The control phase of `scripts/verify_edge_lab.py` checks the live ARM attachment, the three exact rewrite values, and the linked APIM TLS origin and health probe. Its summary distinguishes configuration readback from a runtime header observation. For runtime proof, arrange a disposable APIM operation to record the three values as equality flags only. Run a canonical HTTPS request and a second request with distinct reserved test values for those fields. Join each result to its APIM request ID and the WAF access event. Require the approved employee host and scheme, and a single peer address that matches the WAF observation. Keep the existing direct-origin denial. The observation harness remains open.

## Apply to the Stryker baseline

| Existing Terraform | Adoption change |
| --- | --- |
| `networking.tf` | Reconcile the existing VNet and Azure Firewall DNS proxy with the enterprise connectivity owner. For a new regional WAF, reserve its dedicated subnet and the APIM private endpoint subnet. For a reused WAF, read its existing frontend, DNS, certificate and origin network before making any changes. |
| `routing.tf` | The uploaded baseline sends outbound traffic from the integrated APIM subnet to Azure Firewall. Preserve that path. Separately verify that only the intended WAF source can reach the ingress private endpoint, and verify the tunnel, peering or firewall path where connectivity crosses subscriptions. |
| `apim-aigw.tf` | The uploaded Standard v2 config uses external VNet integration and enables public network access. Review existing consumers and add the Gateway private endpoint and DNS first. Move a canary consumer and validate the origin route. Review the private-only cutover separately after consumer migration and rollback proof. Preserve existing APIM policy and model backends. |

## Proof sequence

1. Run `terraform test` in this module with the locked provider. Its plans use mock Azure resources.
2. Use the [edge inventory](../../../docs/tenant-preflight.md#edge-and-dns-owner-walk-through) to resolve ownership and reusable ingress. For the disposable lane, follow the [guarded edge stages](../../lab/network/README.md#run-the-private-employee-edge-slice) with a fresh edge-specific lease, the $25, $50 and $100 actual-spend alerts, and a quote for Standard v2 APIM, WAF, the certificate path, network and diagnostics.
3. Read back the live listener, WAF policy, private endpoint approvals, certificate metadata, health probe, public APIM setting and workspace categories. Confirm approved employee DNS and TLS. Exercise wrong SNI, direct private origin rejection from the employee subnet, and the existing outside negative control.
4. Run the authorized API and [transport probe](../../../docs/transport-proof.md) through the employee listener. Preserve the matched WAF access event, APIM request ID, runtime outcome, and the server cancellation control. The disposable root explicitly enables the synthetic header block. Use the [employee edge verifier](../../lab/network/README.md#verify-the-employee-edge) to join the denied access and firewall events and confirm absence of backend forwarding. The reusable module defaults to leaving the lab rule disabled. Run certificate renewal and check the deployed certificate fingerprint independently of the secret reference.
5. Export the approved evidence, remove the temporary DNS record by its owner workflow, and tear down the edge and its disposable dependencies. Verify the resource group contents and Terraform state.

The module and disposable root are locally validated. Applied controls and partner/public listener evidence remain open. Use the existing Standard v2 network runbook for M04.03 without introducing an additional WAF meter.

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

The quote selects the regional WAF v2 fixed and capacity meters. It prices at least 10 capacity units per hour for the one configured instance. Use `--capacity-units` for a higher reviewed load. The module has no public IP. A December 20 two-hour East US example priced WAF at **$1.01** and the complete illustrative run at **$11.54**, including $1 each for certificates and incremental diagnostics pending owner pricing. The campaign had **$0.05** of room. The guarded edge stage requires an independent `edge-waf` reservation that fits the active campaign limit. [Application Gateway capacity billing](https://learn.microsoft.com/en-us/azure/application-gateway/understanding-pricing#capacity-units-related-to-instance-count)
