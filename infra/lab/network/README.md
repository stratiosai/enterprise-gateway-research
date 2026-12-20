# Standard v2 private-network lab

This disposable profile tests two separate paths. Inbound HTTPS resolves the gateway hostname to its Gateway private endpoint. APIM uses a separate, dedicated subnet for outbound virtual network integration. It reaches a private Blob Storage endpoint, then uses its managed identity to list one empty container. The Storage Blob Data Reader role is scoped to that container. Storage public network and shared-key access are blocked throughout. The Standard v2 developer portal and management plane remain public service surfaces. This profile proves gateway connectivity and does not exercise Premium v2 network injection. [Inbound Private Link](https://learn.microsoft.com/azure/api-management/private-endpoint) · [Outbound integration](https://learn.microsoft.com/azure/api-management/integrate-vnet-outbound) · [Blob authorization](https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs)

## Delivery sequence

Start after the protected-record prerequisite and the profile's reviewed cost and scope gates. Create one disposable resource group in the approved region. Set the approved lab tenant and subscription boundaries, verify the live $25 and $50 actual-spend alerts, and bind an `apim-standard-v2-network` estimate. East US, one Standard v2 unit, and a dedicated /27 integration subnet are the initial lab choices. Review the /24 VNet CIDR against the approved client network before connectivity is arranged. The template leaves client compute and any peering outside its footprint. Include their costs if a separate private test host or peering is required. [Budget and lease rules](../../../plans.md#disposable-lab-profiles-and-cost-guardrails)

```sh
python3 scripts/protected_stage.py bind-cost --run "$RUN" \
  --profile apim-standard-v2-network --estimate "$ESTIMATE_JSON" --ceiling-usd "$CEILING"
```

The estimate includes the current Azure retail gateway meter and dated line items for the two Private Link endpoints, both DNS zones, Storage, queries and data transfer, and any approved runner or peering. Use documented zero-cost exclusions only for infrastructure absent from your run. No WAF, VM, API Center instance or Azure Front Door is created by this root.

| Stage | What it changes |
| --- | --- |
| `network-foundation` | One Standard v2 unit and service-scope deny policy, dedicated APIM and client subnets, DNS links, private endpoints, empty Storage container and container-only reader grant. Supply private input JSON with `address_space`, a nonoverlapping /24 from 10.0.0.0/8. No probe route exists at this stage. |
| `network-close-public` | Confirm Azure approved both private endpoints, then patch only the run-owned gateway's public networking property. |
| `network-publish-probe` | Read back the disabled gateway public path before adding the single `GET /network-proof/probe` operation. No caller input reaches the origin. |

Run `python3 scripts/protected_stage.py plan --run "$RUN" --stage "$STAGE"` for each stage and add `--inputs "$INPUT_JSON"` for the foundation. Review the scoped infrastructure changes and apply only the resulting digest using `python3 scripts/protected_stage.py apply --run "$RUN" --stage "$STAGE" --plan-sha256 "$REVIEWED_DIGEST"`. Public access is closed in a subsequent stage because Azure requires a private endpoint before disabling the public gateway. Use HTTPS with the default gateway name and Private Link DNS. Follow the enterprise DNS forwarding approval for hybrid clients. [APIM private endpoint sequencing and DNS](https://learn.microsoft.com/azure/api-management/private-endpoint)

## Verification and teardown

Save the root's `terraform output -json network_proof` object to a protected file. Use the scoped lease binding and the same unedited output file for all three checks. The approved inside host needs private network reachability and DNS resolution into the run VNet. The outside host needs ordinary public resolution and no VPN route to the test VNet. Each host needs the scripts and a private copy of the same lease binding. Run the control check with an authorized lab Azure reader.

```sh
python3 scripts/verify_network_lab.py control --run "$RUN" --outputs "$OUTPUT_JSON" --out "$RECEIPTS/control.json"
python3 scripts/verify_network_lab.py private --run "$RUN" --outputs "$OUTPUT_JSON" --out "$RECEIPTS/private.json"
python3 scripts/verify_network_lab.py public --run "$RUN" --outputs "$OUTPUT_JSON" --out "$RECEIPTS/public.json"
python3 scripts/verify_network_lab.py verify --run "$RUN" --outputs "$OUTPUT_JSON" \
  --receipts "$RECEIPTS" --out "$VERIFIED_JSON"
```

The private probe compares both resolved addresses with Terraform's private endpoints and requires the empty-container response through the gateway. The public probe requires the specific network-access-disabled response over verified HTTPS. An arbitrary HTTP 403 does not pass. Preserve each receipt and the combined output. Only a reviewed live result qualifies as network evidence. Offline tests cover the Terraform ordering, SKU, role, DNS, endpoint scopes and receipt checks.

Run `python3 scripts/protected_stage.py cleanup --run "$RUN"`. The runner reviews scoped network-only deletions, verifies empty Terraform state, and removes the disposable budget and group. Verify any soft-deletion or delayed-cost residue separately. Clear temporary client connectivity and resolver entries with the respective owner. WAF, cross-region behavior, native hosted-client connectivity, streaming, and enterprise egress policies have separate proof gates.
