# Standard v2 private-network lab

This disposable profile tests two separate paths. Inbound HTTPS resolves the gateway hostname to its Gateway private endpoint. APIM uses a separate, dedicated subnet for outbound virtual network integration. It reaches a private Blob Storage endpoint, then uses its managed identity to list one empty container. The Storage Blob Data Reader role is scoped to that container. Storage public network and shared-key access are blocked throughout. The Standard v2 developer portal and management plane remain public service surfaces. This profile proves gateway connectivity and does not exercise Premium v2 network injection. [Inbound Private Link](https://learn.microsoft.com/azure/api-management/private-endpoint) · [Outbound integration](https://learn.microsoft.com/azure/api-management/integrate-vnet-outbound) · [Blob authorization](https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs)

## Delivery sequence

Use the reviewed cost and scope gates before apply. A separate infrastructure rehearsal can verify the private path while protected-record identities are pending. Complete the protected-record prerequisite before accepting M04 for real client traffic. Create one disposable resource group in the approved region. Set the approved lab tenant and subscription boundaries, verify the live $50, $75, $100, $125 and $150 actual-spend alerts, and bind an `apim-standard-v2-network` estimate. East US, one Standard v2 unit, and a dedicated /27 integration subnet are the initial lab choices. Review the /24 VNet CIDR against the approved client network before connectivity is arranged. The foundation stages leave client compute and peering outside their footprint. Add the optional private runner only if the lab has no approved inside host, and reserve its compute and disk costs before apply. [Budget and lease rules](../../../plans.md#disposable-lab-profiles-and-cost-guardrails)

```sh
python3 scripts/protected_stage.py bind-cost --run "$RUN" \
  --profile apim-standard-v2-network --estimate "$ESTIMATE_JSON" --ceiling-usd "$CEILING"
```

The estimate includes the current Azure retail gateway meter and dated line items for the two Private Link endpoints, both DNS zones, Storage, queries and data transfer, and any approved runner or peering. Use documented zero-cost exclusions only for infrastructure absent from your run. The foundation creates no VM, WAF, API Center instance or Azure Front Door. The optional `network-client` stage adds the VM only after the private probe is ready.

| Stage | What it changes |
| --- | --- |
| `network-foundation` | One Standard v2 unit and service-scope deny policy, dedicated APIM and client subnets, DNS links, private endpoints, empty Storage container and container-only reader grant. Supply private input JSON with `address_space`, a nonoverlapping /24 from 10.0.0.0/8. No probe route exists at this stage. |
| `network-close-public` | Confirm Azure approved both private endpoints, then patch only the run-owned gateway's public networking property. |
| `network-publish-probe` | Read back the disabled gateway public path before adding the single `GET /network-proof/probe` operation. No caller input reaches the origin. |
| `network-client` | Optional one-shot private VM, NIC and probe-only security group. It verifies gateway and Storage DNS, performs the HTTPS read and reports through managed Azure Boot Diagnostics. |

Run `python3 scripts/protected_stage.py plan --run "$RUN" --stage "$STAGE"` for each stage and add `--inputs "$INPUT_JSON"` for the foundation. Review the scoped infrastructure changes and apply only the resulting digest using `python3 scripts/protected_stage.py apply --run "$RUN" --stage "$STAGE" --plan-sha256 "$REVIEWED_DIGEST"`. Public access is closed in a subsequent stage because Azure requires a private endpoint before disabling the public gateway. Use HTTPS with the default gateway name and Private Link DNS. Follow the enterprise DNS forwarding approval for hybrid clients. [APIM private endpoint sequencing and DNS](https://learn.microsoft.com/azure/api-management/private-endpoint)

## Optional inside host

Use the approved existing private host when available. The disposable runner uses one VM with a managed Standard HDD OS disk and one private NIC. Password login and extensions are disabled. The VM has no managed identity or public IP. Its NIC security rules deny inbound traffic and allow outbound HTTPS only to the run's private gateway. Azure-provided DNS remains available through the platform's default DNS handling. The guest needs no package installation. It emits an expiry-bound, nonce-tagged result to managed Boot Diagnostics. The collector verifies the VM, NIC and security rules before reading that result. [Azure platform DNS behavior](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16) · [Azure managed Boot Diagnostics](https://learn.microsoft.com/azure/virtual-machines/boot-diagnostics)

The default is `Standard_B2ats_v2` at the recorded East US Linux retail price of $0.0094/hour before disk. Its family quota was zero in East US on December 20. The alternate is `Standard_D2ls_v6` with explicit NVMe and a recorded East US Linux retail price of $0.0893/hour before disk. It had ten available family vCPUs and no SKU restrictions in Post Proof Development on December 20. Refresh the quote and SKU eligibility before purchase. For the alternate, set `vm_size` in the client input and add `vm_size`, `vm_hourly_usd`, and `os_disk_usd` to the quote's `components.runner` entry. Its `usd` must cover the hourly rate times the full priced duration, plus the disk reservation. The guard checks the entry before the combined runner provisions the gateway and before the staged client apply. [Azure Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices) · [Dlsv6 disk support](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dlsv6-series)

Before buying gateway time, use the approved subscription and region to resolve and pin the exact x64 Gen2 `server` SKU. The alternate also requires the image to advertise NVMe support. Confirm at least two unused regional vCPUs, two unused vCPUs in the selected family, and one unused VM slot. The family is `standardBasv2Family` for the default and `StandardDlsv6Family` for the alternate. The combined runner checks the pinned image and quotas before the gateway plan. The staged runner repeats both checks at client plan and apply. [Azure CLI image discovery](https://learn.microsoft.com/azure/virtual-machines/linux/cli-ps-findimage) · [Azure vCPU quotas](https://learn.microsoft.com/en-us/azure/virtual-machines/quotas)

```sh
az vm image show --subscription "$LAB_PLATFORM_SUBSCRIPTION" --location "$REGION" \
  --urn Canonical:ubuntu-24_04-lts:server:latest \
  --query '{version:name, architecture:architecture, generation:hyperVGeneration}'
az vm list-usage --subscription "$LAB_PLATFORM_SUBSCRIPTION" --location "$REGION" \
  --query "[?name.value=='cores'||name.value=='standardBasv2Family'||name.value=='StandardDlsv6Family'||name.value=='virtualMachines'].{name:name.value, used:currentValue, limit:limit}"
```

After the `network-publish-probe` stage, provide a protected input JSON file with `nonce` (32 random lowercase hexadecimal characters), `image_version` (an exact Marketplace version) and `ssh_public_key` (an RSA public key without its comment). The VM API requires a public key. For a throwaway runner, use a fresh key and discard the private half. Plan and apply the reviewed `network-client` stage like the other roots, supplying `--inputs` on plan. The runner is read-only and performs only the fixed synthetic probe.

```sh
python3 scripts/verify_network_lab.py private-vm --run "$RUN" --outputs "$OUTPUT_JSON" --out "$RECEIPTS/private.json"
```

Use this receipt in place of the existing inside-host receipt. Retain the independent outside-host probe. Confirm the VM, managed disk and entire resource group are removed at the end of the run.

## Run the full private-network scenario

On an approved outside host with ordinary public DNS, apply the budget foundation and bind the dated network estimate. Then run the scenario from a terminal with the two private input files. It requires the same approved lab tenant and subscription environment variables as the staged commands.

```sh
python3 scripts/scenario.py network-private --run "$RUN" \
  --foundation-inputs "$NETWORK_INPUTS" --client-inputs "$PRIVATE_CLIENT_INPUTS" \
  --residual-cost-owner "$COST_OWNER"
```

Review the offline workload plan and use its digest for the separate apply command. Live execution checks the approved target and every generated Terraform stage plan.

```sh
python3 scripts/scenario.py network-private --run "$RUN" \
  --foundation-inputs "$NETWORK_INPUTS" --client-inputs "$PRIVATE_CLIENT_INPUTS" \
  --residual-cost-owner "$COST_OWNER" --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

The scenario pauses to review and approve every saved plan. It compares inside and outside probes against one Terraform output snapshot, records hashes of the source receipts, and runs scoped Terraform teardown even if a plan is declined or a probe fails. Use the staged commands when reusing an approved inside host.

If the process stops after saving the binding and the control, private and public observations, resume the original run while its lease is active and before teardown starts. The runner uses the saved receipts to finish collection and invokes scoped teardown.

```sh
python3 scripts/scenario.py network-private --run "$RUN" --resume-evidence
```

If teardown has begun or the lease has expired, use workload cleanup for the original approved run.

```sh
python3 scripts/scenario.py workload-cleanup --run "$RUN" --scenario network-private
```

Check the [combined closeout](../../../plans.md#review-a-workload-plan-and-read-its-closeout) and any residual resources after recovery.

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

## Run the private employee edge slice

Use a fresh run and an approved inside test host with connectivity and DNS to the private frontend. Confirm the subscription feature is registered, the certificate and its managed identity are available, and the workspace is ready before activating the lease. Use the [private WAF estimate](../../modules/edge/README.md#quote-the-private-waf-slice) and the $50, $75, $100, $125 and $150 actual-spend notifications. The orchestrator checks the WAF feature at each plan and apply and refuses to use the direct-network profile for this stage.

```sh
python3 scripts/protected_stage.py bind-cost --run "$RUN" \
  --profile edge-waf --estimate "$PRIVATE_EDGE_ESTIMATE" --ceiling-usd "$CEILING"
```

Review and apply `network-foundation`, `network-close-public`, and `network-publish-probe` in that order. With the edge reservation, the foundation creates a dedicated WAF subnet and enables private-endpoint NSG enforcement. HTTPS to the endpoint subnet is permitted from the edge and APIM integration subnets. This path excludes the direct-network VM stage.

Give `network-employee-edge` a private input file containing `hostname`, `certificate_secret_id`, `identity_id` and `workspace_id`. Use the approved listener name, versionless certificate secret reference, and exact identity and workspace resource IDs in the bound subscription. Review the three planned Azure resources and apply the resulting digest.

```sh
python3 scripts/protected_stage.py plan --run "$RUN" --stage network-employee-edge \
  --inputs "$PRIVATE_EDGE_INPUTS"
python3 scripts/protected_stage.py apply --run "$RUN" --stage network-employee-edge \
  --plan-sha256 "$REVIEWED_EDGE_DIGEST"
```

### Prepare run-owned certificate and logging prerequisites

When the lab has no approved certificate or Log Analytics workspace to reuse, apply the budget and bind the whole private edge estimate first. Prepare private JSON containing the signed-in certificate issuer's Entra object ID as `issuer_principal_id` and its single public IPv4 address as `issuer_ipv4`. Run the following before applying the paid gateway stages.

```bash
python3 scripts/protected_stage.py plan --run "$RUN" --stage network-edge-support \
  --inputs "$EDGE_SUPPORT_INPUTS"
python3 scripts/protected_stage.py apply --run "$RUN" --stage network-edge-support \
  --plan-sha256 "$REVIEWED_SUPPORT_PLAN"
python3 scripts/issue_edge_lab_certificate.py --run "$RUN" --out "$CERTIFICATE_RECEIPT"
terraform -chdir="$EDGE_SUPPORT_STATE" output -json employee_edge > "$PRIVATE_EDGE_INPUTS"
```

This stage uses one Standard Key Vault with default-deny network rules, a certificate issuer assignment scoped to that vault, a dedicated WAF identity with vault-scoped read access, and a pay-as-you-go workspace with 30-day retention and a 0.5 GB daily cap. The issuance script creates a certificate for the run's reserved `.test` hostname inside Key Vault and retains the public certificate and versionless reference. The private key is retrieved by Application Gateway through its dedicated managed identity. Keep the `.test` hostname and public certificate scoped to the lab runner. Use a trusted certificate from the enterprise owner for production.

After the network foundation creates the delegated employee subnet, bind that subnet to the leased vault and verify readback before planning the WAF. The network template enables the Key Vault service endpoint on that subnet. Configure private DNS so the lab listener name resolves to the private frontend from the test client. Validate the isolated client path and trust the issued public certificate in its lab process trust bundle. [Key Vault certificate networking](https://learn.microsoft.com/en-us/azure/application-gateway/key-vault-certs)

```bash
python3 scripts/issue_edge_lab_certificate.py --run "$RUN" --bind-subnet --out "$VAULT_NETWORK_RECEIPT"
```

In the private evidence directory, keep the reviewed plan digests and the certificate and network receipts. Teardown removes the WAF before deleting the run-owned workspace, vault and identity. The synthetic vault name remains protected by the seven-day Key Vault soft-delete window.

### Prepare the private streaming runtime

[Runtime foundation architecture](../../../diagrams/milestones/M04.06-private-runtime-foundation.png)

The `network-stream-runtime` stage follows `network-employee-edge` in the same reviewed `edge-waf` run. Include positive line items for `runtime`, `registry`, `private_dns`, and `diagnostics` in the estimate. Price any Azure-managed Container Apps infrastructure and egress alongside the runtime, as the WAF frontend itself remains private. The lab still uses one Standard v2 unit. [Container Apps network and managed infrastructure](https://learn.microsoft.com/en-us/azure/container-apps/custom-virtual-networks)

From the private input file, supply `image_publisher_id` as the approved Entra object ID. The stage carries forward the existing listener and workspace settings. It adds an internal Consumption workload-profiles environment on a dedicated delegated /27, a lab VNet DNS link and a wildcard A record for the environment's private VIP. The Basic registry uses authenticated registry RBAC and grants `AcrPush` only on that disposable registry. [Internal Container Apps DNS](https://learn.microsoft.com/azure/container-apps/private-endpoints-with-dns) · [ACR repository authorization modes](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-rbac-abac-repository-permissions)

```bash
python3 scripts/protected_stage.py plan --run "$RUN" --stage network-stream-runtime \
  --inputs "$PRIVATE_RUNTIME_INPUTS"
python3 scripts/protected_stage.py apply --run "$RUN" --stage network-stream-runtime \
  --plan-sha256 "$REVIEWED_RUNTIME_PLAN"
python3 scripts/verify_private_stream_runtime.py --run "$RUN" --out "$PRIVATE_RUNTIME_RECEIPT"
python3 scripts/protected_artifacts.py --run "$RUN" --private-transport
```

The readback binds the exact lab subnet, private VIP, DNS record and link, approved logging workspace, and closed Standard v2 APIM. Image publication verifies the registry's RBAC mode and records the pushed manifest digest. The next stage consumes the image and original private runtime bindings.

Normal `protected_stage.py cleanup` removes the runtime through the network state. A successful closeout also requires Azure to remove the dedicated infrastructure group it creates for the internal environment. Leave that provider-managed group under Azure's control while the environment is deleting.

If the environment stays in `ScheduledForDelete`, inspect the bound environment, its infrastructure subnet and VNet in ARM. Verify the exact run tags, the absence of other workloads, endpoints and subnet associations, and the removal of the Azure-managed infrastructure resource group. The documented recovery deletes the empty disposable VNet and retries the environment deletion if it remains. Re-run the scoped Terraform cleanup to reconcile any stale subnet or VNet state, then verify that both resource groups are absent. [Azure Container Apps deletion recovery](https://learn.microsoft.com/en-us/azure/container-apps/troubleshooting#manually-delete-the-vnet-being-used-by-the-azure-container-apps-environment)

The recovery script checks these conditions against the saved Terraform destroy plan's run boundary. Preview it with `python3 scripts/recover_private_stream_teardown.py --run "$RUN" --out "$RECOVERY_PREVIEW"`. To run the checked recovery, use `--apply` and a new receipt path. The receipt records the pre-delete readback. Use the Terraform cleanup and Azure inventory receipts to verify deletion afterward.

### Prepare the isolated employee client

Reuse an approved inside host if it can reach the private listener and has the scoped DNS and trust configuration. Otherwise, reserve a single Linux VM with a private NIC, the Standard Bastion native tunnel and its management IP. The runner's firewall accepts SSH only from the Bastion subnet, and its HTTPS egress is pinned to the private WAF address. The DNS zone and listener certificate stay inside the lab. Allow HTTPS into Bastion only from the approved operator IPv4 address. [Bastion network rules](https://learn.microsoft.com/en-us/azure/bastion/bastion-nsg)

Quote with `quote_edge.py --bastion-client --client-vm-size Standard_D2ls_v6` when the lower-priced B2ats v2 quota is unavailable. The quote separately prices compute, disk, Bastion and its management IP inside the runner component. Prepare private JSON containing `operator_ipv4`, the exact Ubuntu `image_version`, `ssh_public_key` and the quoted `vm_size`. Generate a fresh SSH key and keep its private half on the controller.

```bash
python3 scripts/protected_stage.py plan --run "$RUN" --stage network-edge-client \
  --inputs "$EDGE_CLIENT_INPUTS"
python3 scripts/protected_stage.py apply --run "$RUN" --stage network-edge-client \
  --plan-sha256 "$REVIEWED_CLIENT_PLAN"
```

Use `scripts/edge_client_live.py --run "$RUN" --as-subject A --timing-targets "$PRIVATE_TIMING" --certificate "$CERTIFICATE_RECEIPT" --ssh-key "$LOCAL_PRIVATE_KEY" --out "$PRIVATE_PROBE"` after the authenticated route is up. The controller signs in with Entra and passes the short-lived token over pinned SSH on standard input. The probe verifies the private DNS answer, denies direct APIM reachability, verifies TLS with the exact public lab certificate and returns only the sanitized streaming receipt. The Bastion session closes when the probe exits. The scoped teardown removes the client and Bastion before deleting the VNet. The inside runner and private WAF stream still need live proof.

The controller gets the guest's SSH host key from its Azure Compute serial diagnostics. It uses the short-lived Azure Blob URL in memory, reads a bounded log, and accepts only the unique ASCII key marker for the exact run. This tolerates unrelated malformed console bytes. [Azure boot diagnostics readback](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/retrieve-boot-diagnostics-data?view=rest-compute-2025-11-01)

A controller that already verified a delegated token in memory can pass it through a private subprocess pipe using `--token-from-stdin`. The probe revalidates the signature, tenant, audience, authorized client, scope, role and exact run subject before opening the stream. Keep the token in memory and use the pipe for the handoff. Start a fresh interactive sign-in if the token expires before the request.

### Stage the authenticated private stream

Use a fresh `edge-waf` lease. Confirm access to the approved internal runner, employee DNS name, Key Vault certificate, and Log Analytics workspace before applying paid stages. Apply the budget foundation and verify the $50, $75, $100, $125 and $150 notifications. The identity-only stages can run before binding the Azure cost estimate. Bind the reviewed estimate covering the whole batch before any paid stage. Use two distinct disposable Entra subjects as in the [Developer transport proof](../transport/README.md). Pass only the `subjects` map to the private identity stage. Verify a signed token before applying Standard v2 or WAF.

```bash
python3 scripts/protected_stage.py plan --run "$RUN" --stage network-stream-identity \
  --inputs "$PRIVATE_SUBJECT_INPUTS"
python3 scripts/protected_stage.py apply --run "$RUN" --stage network-stream-identity \
  --plan-sha256 "$REVIEWED_IDENTITY_PLAN"
python3 scripts/transport_live.py --run "$RUN" --private-edge --identity-only \
  --as-subject A --out "$PRIVATE_IDENTITY_RECEIPT"
```

After applying the network foundation, closing public APIM access, applying the employee edge and runtime, and pushing the reviewed image, plan and apply the route. The stage reads the original receipts and the current ARM resources at plan and apply. It rejects changes to the private runtime, workspace, APIM integration subnet or image binding.

The employee edge stage enables resource-specific APIM GatewayLogs in the approved workspace while WAF is provisioning. The later stream publication adds the per-API metadata-only diagnostic. App runtime and runner provisioning give Azure Monitor time to begin ingesting gateway records before the signed canary. [Azure Monitor diagnostic startup latency](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/diagnostic-settings#expected-latency-after-creating-a-diagnostic-setting)

```bash
python3 scripts/protected_stage.py plan --run "$RUN" --stage network-stream-publish
python3 scripts/protected_stage.py apply --run "$RUN" --stage network-stream-publish \
  --plan-sha256 "$REVIEWED_STREAM_PLAN"
```

| Hop | Contract |
|---|---|
| Employee client to Application Gateway | Use the employee HTTPS listener for `POST /transport/mcp` and `GET /transport/oauth-protected-resource/mcp`. The OAuth discovery response names the employee URL as the protected resource. |
| WAF to Standard v2 APIM | The closed APIM data plane receives HTTPS through its private endpoint. APIM checks the delegated `Transport.Probe` scope, `Lab.Caller` app role and approved client. |
| APIM to internal Container Apps | The VNet-integrated gateway forwards the caller token and its own managed-identity token. The synthetic app validates both. The Consumption app uses an immutable image, an identity with registry-only pull and at most one replica. |
| WAF, APIM and Container Apps to Azure Monitor | The configured APIM API diagnostic excludes bodies, headers and client IP. Export only the evidence fields needed to join the WAF transaction, APIM request and synthetic runtime outcome. |

Run the configuration collector before the probe. It reads Azure Resource Manager to verify WAF Prevention, buffering, the TLS origin, Standard v2 private access, the internal Container Apps environment and APIM diagnostics. Run the probe from the approved inside host with the bound lab state and supported Entra sign-in, using the [private stream evidence procedure](../../../docs/transport-proof.md#join-the-private-waf-path). The collector runs again after the probe and checks the same configuration. Keep both commands in the same lease.

When using the disposable Bastion client, first collect the ARM configuration, then run the dependency preflight. It exits after the first failing phase and saves any responses from earlier phases. A 204 from `caller` verifies the policy accepted the signed delegated caller. A 204 from `identity` verifies APIM obtained the backend token from its managed identity. A 204 from `origin` verifies APIM reached the lease-owned Container Apps health endpoint over HTTPS. The health request carries no bearer credential. Confirm that the signed caller canary reached GatewayLogs using its exact response ID and request marker. The signed JSON tool list then exercises both tokens against the actual backend handler. The timed SSE profiles follow successful readiness and log checks. [APIM managed identity policy](https://learn.microsoft.com/en-us/azure/api-management/authentication-managed-identity-policy) · [APIM bounded outbound request](https://learn.microsoft.com/en-us/azure/api-management/send-request-policy)

```bash
python3 scripts/collect_transport_path.py configuration --run "$RUN" --private-edge \
  --out "$PRIVATE_CONFIG"
python3 scripts/edge_client_live.py --run "$RUN" --as-subject A \
  --certificate "$EDGE_CERTIFICATE" --ssh-key "$EMPLOYEE_SSH_KEY" \
  --preflight-only --out "$PRIVATE_PREFLIGHT"
python3 scripts/collect_transport_path.py preflight-logs --run "$RUN" --private-edge \
  --out "$PRIVATE_CONFIG" --probe "$PRIVATE_PREFLIGHT"
python3 scripts/edge_client_live.py --run "$RUN" --as-subject A \
  --certificate "$EDGE_CERTIFICATE" --ssh-key "$EMPLOYEE_SSH_KEY" \
  --timing-targets "$PRIVATE_TIMING" --readiness-only --out "$PRIVATE_READY"
```

```bash
python3 scripts/transport_live.py --run "$RUN" --private-edge --as-subject A \
  --timing-targets "$PRIVATE_TIMING" --out "$PRIVATE_PROBE"
python3 scripts/collect_transport_path.py logs --run "$RUN" --private-edge --out "$PRIVATE_CONFIG" \
  --probe "$PRIVATE_PROBE" --timing-targets "$PRIVATE_TIMING" --reviewed-timing-sha256 "$PRIVATE_TIMING_SHA"
```

The result joins three exact WAF transaction IDs, APIM correlation IDs and Container Apps terminal events. It includes the hashes of each source projection. Run the separate [inside, outside and WAF denial controls](#verify-the-employee-edge) to prove the perimeter. The streaming collector checks the three allowed invocations, including the timed client disconnect. Live verification of both sequences remains open.

### Run the private proofs in one lease

Before applying, prepare the reviewed short and extended timing files, the disposable identities, the VM image and quota, the output locations, and the exact log joins. Run the mock Terraform plans and transport tests while Azure is empty. Quote enough time for deployment, a bounded troubleshooting window, and teardown. Verify the five budget notifications and the campaign's remaining headroom before starting paid stages.

Within the same lease, collect the inside and outside perimeter controls and run `scripts/private_stream_batch.py` against the completed private deployment. Pipe a freshly verified subject token from the controller. The batch runs the dependency probes, signed tool list and both stream profiles. The log joins follow the requests, allowing fresh logs time to arrive. Each attempt gets a separate receipt. A time limit stops the batch, and the enclosing deployment runner handles Terraform teardown when the proof batch is complete or the remaining lease cannot support another diagnostic.

```bash
python3 scripts/private_stream_batch.py --run "$RUN" --as-subject A \
  --certificate "$EDGE_CERTIFICATE" --ssh-key "$EMPLOYEE_SSH_KEY" \
  --short "$PRIVATE_SHORT_TIMING" --extended "$PRIVATE_EXTENDED_TIMING" \
  --work-minutes 15 --try-entra-egress --out "$PRIVATE_BATCH" <&"$DELEGATED_TOKEN_FD"
```

Use `--try-entra-egress` when the approved batch includes the Entra egress comparison. After a caller response timeout, it temporarily adds TCP 443 from the exact APIM integration subnet to `AzureActiveDirectory`, preserves the Internet deny rule, and retries in the existing deployment. A signed caller refusal keeps the original network rules. The script reads the rule back and removes it in its final step. Keep Terraform applies to the shared NSG outside that brief comparison window. The baseline and retry receipts report which egress configuration was active. [Azure service tag definition](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview) · [Azure NSG rule API](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/security-rules/create-or-update)

Run `python3 scripts/protected_stage.py cleanup --run "$RUN"` after collection or on any error. It removes the route, its gateway role and app before the network state, and removes the run-owned Entra registrations. Verify the disposable users from their separately scoped cleanup and preserve the original receipts. Leave the borrowed workspace and certificate untouched.

### Verify the employee edge

[Private employee proof and Bastion access diagram](../../../diagrams/milestones/M04.02-bastion-perimeter-proof.png)

The VNet boundary in the diagram shows private reachability. Standard v2 APIM remains an Azure-managed service with a private endpoint and a separate outbound integration subnet. The public management IP belongs to Bastion.

The [proof sequence diagram](../../../diagrams/milestones/M04.02-forwarding-proof.png) shows which requests reach APIM and how the receipt verifier joins the WAF evidence.

From the Terraform work directory, combine the two output objects into one private snapshot. Give each approved test host the same snapshot and run manifest. Preserve the exact bytes.

```sh
umask 077
terraform output -json | jq '{network:.network_proof.value,edge:.employee_edge_proof.value}' > "$EDGE_OUTPUTS"
```

When using the disposable Bastion client, run the inside controls with `edge_client_live.py --perimeter-snapshot "$EDGE_OUTPUTS"` and the same certificate and SSH key inputs described above. Use `collect_edge_perimeter.py --run "$RUN" --snapshot "$EDGE_OUTPUTS" --receipts "$RECEIPTS" --out "$PERIMETER_RESULT"` after all three receipts are present. It checks the configured workspace, preserves the three access records and matching firewall decision, and requires the runtime forwarding-header check.

Run these commands from the repository root. Use the control reader for `control`, the approved employee-path host for `inside` and a host with public DNS and no route into the VNet for `outside`. Set `EXPECTED_WAF_PEER_IPV4` to the approved immediate IPv4 peer of Application Gateway for the inside host. For a routed or NATed path, use the expected post-routing address from the connectivity owner.

```sh
python3 scripts/verify_edge_lab.py control --run "$RUN" --outputs "$EDGE_OUTPUTS" --out "$RECEIPTS/control.json"
python3 scripts/verify_edge_lab.py inside --run "$RUN" --outputs "$EDGE_OUTPUTS" \
  --expected-peer "$EXPECTED_WAF_PEER_IPV4" --out "$RECEIPTS/inside.json"
python3 scripts/verify_edge_lab.py outside --run "$RUN" --outputs "$EDGE_OUTPUTS" --out "$RECEIPTS/outside.json"
```

The inside test verifies private DNS and requires direct APIM TCP access to time out. It then sends a clean read, the same read with three distinct synthetic forwarded-header values, and a separate request that must receive a WAF 403 before APIM. The first two requests must each return the expected empty-container response and a distinct APIM request ID. On the marked disposable operation, APIM compares the incoming headers to the expected peer, approved hostname and HTTPS, and returns a match flag. It removes both test expectation headers before forwarding to Storage. The flag reports equality only. The outside test requires the specific APIM public-network-disabled rejection. [APIM request header expressions](https://learn.microsoft.com/en-us/azure/api-management/api-management-policy-expressions)

Query the approved workspace with `observed.marker`, `observed.forwarding_control.marker` and `observed.block_marker` from the inside receipt. Use a time window spanning all three calls. Keep duplicate records so the verifier can detect ambiguous results. The two allowed WAF rows must independently report the expected peer. Keep the peer-bearing receipt and access projection in private evidence storage. The final verification receipt carries correlation IDs and flags without the peer address.

```kusto
AGWAccessLogs
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where _ResourceId =~ "<application-gateway-arm-id>"
| where OriginalRequestUriWithArgs in ("/network-proof/probe?edge_proof=<marker>",
                                        "/network-proof/probe?edge_proof=<forwarding-marker>",
                                        "/network-proof/probe?edge_proof=<block-marker>")
| project resource_id=_ResourceId, listener=ListenerName, host=OriginalHost,
          uri=OriginalRequestUriWithArgs, status=HttpStatus, origin_status=ServerStatus,
          origin_routed=ServerRouted, method=HttpMethod, tls=SslProtocol, client_ip=ClientIp,
          utc=TimeGenerated, transaction_id=TransactionId
```

Save the access rows as a private JSON array. Use the denied access row's `transaction_id` to query the same gateway's terminal firewall event. The verifier requires evidence that the denied request had no backend destination or response, and checks the exact rule and policy. Review both original exports before crediting the result. [Application Gateway access-log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwaccesslogs) · [Application Gateway firewall-log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwfirewalllogs)

```kusto
AGWFirewallLogs
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where _ResourceId =~ "<application-gateway-arm-id>"
| where TransactionId == "<blocked-access-transaction-id>" and Action == "Blocked"
| project resource_id=_ResourceId, policy_id=PolicyId, rule_id=RuleId, action=Action,
          utc=TimeGenerated, transaction_id=TransactionId
```

```sh
python3 scripts/verify_edge_lab.py verify --run "$RUN" --outputs "$EDGE_OUTPUTS" \
  --receipts "$RECEIPTS" --access-log "$EDGE_ACCESS_PROJECTION" \
  --firewall-log "$EDGE_FIREWALL_PROJECTION" --require-forwarding --out "$RECEIPTS/verified.json"
```

To replay a saved proof collected before the forwarding test existed, omit `--require-forwarding`. The result records `forwarding_rewrite_runtime_verified: false` for that older proof.

Collect evidence and run scoped `cleanup` even if an intermediate stage failed. The standalone runner for the direct Standard v2 proof does its own teardown and remains a separate command. The employee edge still needs live receipts for this probe and separate certificate renewal and streaming evidence.
