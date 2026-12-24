# Local gateway proof · 19 December 2026

**Scope** — M00.01–03 only. Python 3.14.4 ran [the demo](../scripts/demo.py) using four short-lived HTTP listeners on loopback. All test data and client identities were synthetic. The tool used a trusted in-process link to the data fixture. No external agent, Entra, Azure or Microsoft 365 service verified these requests.

| Check | Observed outcome |
|---|---|
| Three fixture clients × two gateway paths × three permissions | 12 allows and 6 Reader search refusals, 18 primary cases |
| Two subjects with tool access request R | One data allow, one data refusal. Both tool calls returned HTTP 200. The refusal contained an error flag and no record. |
| Invalid identity and unknown tool | One 401 and one 403. Neither reached the tool. |
| Suspend both gateways | Two further 403 responses. Neither reached the tool. |
| Evidence and cleanup | 24 unique traces, 24 client events, 24 gateway decisions, 14 tool invocations and 2 data decisions. All ten gateway refusals stopped before the tool. The listener contexts closed. |

**Run reference** — `local-2c5e983ad877473098540dfa442545c2` started at 21:25:53 UTC. The private files remain under the ignored evidence directory. Compare outcomes on rerun because trace IDs and timestamps are unique.

| Original input or output | SHA-256 |
|---|---|
| `scripts/demo.py` | `456a5eba7b7dd3e0d93a1c268c9f4e85bbfa437ddc8c5561eb13f7290efc7aa9` |
| `events.jsonl` | `addbd61c3c16bdc9694d4a6c2f86b957f8d4fd9a5bc0a820826648e5fdba5a12` |
| `summary.json` | `b5b47acdb3d823446e4b949bb7f48d78ac101f624f28d61c97212e0401c764e2` |

## Reproduce and review

```sh
python3 scripts/demo.py
python3 -m venv .local/service-tests
.local/service-tests/bin/python -m pip install -r services/requirements.txt -r scripts/requirements-publishing.txt
.local/service-tests/bin/python -m unittest discover -s tests -v
python3 scripts/verify.py
```

All 12 offline tests passed. They separately check listener shutdown, absence of forwarded refusals, role and request mismatches, evidence integrity, source failures, pagination, incomplete search results, private indexing and target selection. The plan verifier found 86 distinct tasks and 23 contracts. Running against a missing lab packet reported all 23 as missing. A success in these tests grants no live credit.

## Terraform validation

Using the [pinned Observable-MCP revision](https://github.com/stratiosai/Observable-MCP/tree/ba8c0172d8bb09b356f6251c92a081efb3034117), the lab helper extracted only the two root configurations, local modules, policies and lock files. Terraform 1.15.7 initialized both roots using `-backend=false -lockfile=readonly` and validated `personal-a` and `route-a` with AzureRM 4.57.0 and AzAPI 2.8.0 where required. This step needs a local Git checkout and provider downloads or cache. No Azure deployment, saved plan or tenant configuration was performed.

Follow [the runbook](../plans.md#runbook) through the **validate** command to repeat. Validation needs only the checkout path in a private copy of the example config. Stop before plan when reviewing locally. The next proof is a protected route using two test users with different source permissions.

## Execution checkpoint

A fresh Git archive of `d2ccbbe` ran the local proof again with Python 3.14.4 on macOS 26.4.1. It returned 24 cases, including 12 allowed and 6 denied in the primary matrix, and all four listeners closed. All 12 baseline unit tests passed. M00.04 remains open for an independent reviewer.

The next implementation added the region-scoped cost estimator and resource-group budget module. The East US public USD hourly APIM rates returned by Azure Retail Prices were $0.06580 for Developer, $0.20548 for Basic v2, and $0.95890 for Standard v2. These observations cover only APIM capacity. Private runtime, registry, logs, network, and optional tenant services must be priced before approval.

The Python suite passed 15 tests including ceiling, stale quote, region, lease and footprint checks. Two mocked Terraform tests passed for the $25/$50 alert configuration and refusal of a shared resource group. APIM is registered in the selected development subscription, and initial provider discovery listed East US. The secondary development subscription does not yet have APIM registered. A live budget and a protected MCP route remain unverified.

## Federation provider readiness

The later lab inventory verified APIM registered in Post Proof Development and unregistered in Local Missions Development. On December 19, 2026 Eastern time, the operator registered `Microsoft.ApiManagement` in Local Missions Development and read back `Registered`. Both subscriptions list East US for APIM and reported no active disposable gateway resource groups. This prepares the subscription control plane. The federation gateways still need a reviewed deployment.

## Live budget foundation

On December 19, 2026 Eastern time, budget-only run `eg-001842c3d978` used Post Proof Development in East US. The reviewed Terraform plan created exactly one disposable resource group and its $50 monthly Azure Cost Management budget. The ARM readback showed USD and both enabled actual-spend notifications at 50% and 100%. The recipient matched the signed-in lab operator. This verifies configuration. No spend threshold was crossed to test email delivery.

Terraform cleanup completed at 00:09:21 UTC on December 20. The run receipt confirmed empty state and Azure independently returned ResourceGroupNotFound. No protected API, gateway, or app registration was part of this run. M00.06 remains open for workload cost binding, evidence and cleanup across the protected deployment.

## Live budget foundation in the federation domain subscription

On December 19, 2026 Eastern time, run `eg-46400b1989ea` rehearsed the budget foundation in Local Missions Development in East US. The saved plan contained only one disposable resource group and one USD 50 budget. ARM readback confirmed both enabled actual-spend thresholds, at $25 and $50, and the approved recipient. The cleanup receipt confirmed the group was absent and the Terraform state was empty. This verified budget configuration and cleanup on the second subscription. No APIM workload was created and neither spend threshold was crossed.

## Live Developer APIM foundation

On December 19, 2026 Eastern time, run `eg-479aaac62f2e` deployed one Developer APIM unit in Post Proof Development, East US. The eight-hour retail estimate was USD 6.09. Azure verified the USD 50 budget and enabled actual-spend alerts at $25 and $50 before the saved Terraform plan was applied. The gateway reached `Succeeded` about 31 minutes after apply began.

Azure readbacks confirmed the global inbound 403 policy, dedicated `GatewayLogs` delivery to that run's workspace, Application Insights linked to the same workspace, 30-day retention and a 0.5 GB daily quota. Azure advertised `GatewayMCPLogs` as a supported category. The MCP API inventory was empty, and the unpublished test endpoint returned HTTP 404 over verified HTTPS. No native MCP event ingestion or authenticated tool invocation was exercised.

The initial automated readback expected `eastus` while Azure returned the display name `East US`. The runner returned an error after its teardown completed. Separate live ARM and HTTPS evidence established the outcomes above. The source now normalizes Azure's location label and uses the platform trust store for HTTPS probes. The run's generated Smart Detection action group was removed after its ownership was verified. At 02:59:47 UTC Azure confirmed the resource group was absent and the Terraform state was empty. Actual charges were not measured in this run.

## East US quote and live API Center foundation

The Azure Retail Prices API returned an eight-hour USD estimate of **$6.09** for the disposable Developer protected-read footprint. It includes $0.5264 for APIM, $1.55 for the two Consumption apps, $0.55 for the Basic registry, $3.00 for diagnostics, $0.24 for table and vault transactions, and $0.22 for egress. The quote uses paid rates, assumes both replicas stay active, includes an environment management meter as a contingency, and adds a 25% allowance to the ancillary line items. The estimate is time and usage bounded. It does not establish actual billed cost or a hard Azure cap. Refresh it before apply.

The selected development subscription registered `Microsoft.ApiCenter`. A reviewed Terraform stage in run `eg-d7c847ce0318` created one empty service in East US under verified $25 and $50 actual-spend alerts. Independent ARM reads confirmed the Free SKU and the default workspace. No asset or APIM integration was published in that test. Q08 remains open for actual discovery, excluded-reader checks, separately authorized invocation, version update and retirement.

The cleanup runner reported the catalog root destroyed, Terraform state empty, and the resource group absent at 00:40:38 UTC on December 20. An independent Azure resource group existence query returned false. The provider remains registered for future lab runs.

## Live API Center metadata lifecycle

Run `eg-5c14356e5cbd` used API Center Free in Post Proof Development, East US, with independently verified $25 and $50 actual-spend alerts. The scripted ARM readbacks confirmed a metadata-only asset of kind `mcp`, design versions `v1` and `v2`, retirement by deletion, preservation of an unrelated REST control during retirement, and removal of both fixtures. The original Swagger Petstore sample was preserved until resource-group teardown. Q08 still requires a deployed APIM route, portal discovery and excluded-reader checks, separate authorization to invoke, and live route withdrawal and reconciliation.

The cleanup receipt at 00:50:36 UTC on December 20 recorded empty Terraform state and an absent resource group. A separate Azure CLI query returned `false` for resource-group existence.

## Live API Center deployment references and withdrawal

Run `eg-543ee0f34c8c` used Azure API Center Free in Post Proof Development, East US. The reviewed Terraform plan included only the Free catalog in addition to the budget foundation. Azure confirmed the enabled $25 and $50 actual-spend alerts in USD before apply. The catalog runner estimated $0 for this profile. Actual billed cost was not measured.

The fixture wrote and read back the three custom metadata values for owner, support queue and tool contract. Azure returned a testing environment, two successive version and definition references, and the expected synthetic URL. The release verifier rejected a deliberately wrong version reference against each live deployment. It confirmed both withdrawals and preservation of the pre-existing Swagger sample. The URL was under the reserved `.invalid` domain. This verified API Center control-plane metadata and withdrawal. Actual APIM source reconciliation, portal discovery and protected invocation remain open.

The preceding run `eg-428cd9e08421` exposed a response-shape issue. Azure omitted `state` in both individual and list readbacks but returned `isDefault`. The verifier now checks every such deployment as potentially advertised, including nondefault ones. The corrected live rerun passed both version and withdrawal checks. Both Terraform states were empty after teardown at 03:25:14 and 03:27:15 UTC, respectively. Independent Azure reads confirmed both resource groups were absent.

## Live reusable API Center module

The guarded East US run `eg-e0b9f1e7e016` applied the new module at the Free SKU. API Center normalized an ISO timestamp tag to local date text and Terraform wanted an update. The run cleaned up without applying the drift. The disposable wrapper now preserves the normalized timestamp inside a text value with a `utc:` prefix.

Run `eg-39d6241dad69` applied one module-managed Free center. The separate live repeat plan exited zero with no changes. The fixture verified two synthetic deployment versions, their exact version references and both withdrawals. The unrelated control stayed present until its own cleanup. Azure and Terraform verified resource group absence and empty state at 16:54 UTC. Actual APIM route publication and portal-reader authorization were outside the fixture. [Reusable module](../infra/modules/api-center/README.md)

## Live catalog scenario orchestration

Run `eg-8317f6976242` exercised the new `scenario.py catalog-deployment` entry point in Post Proof Development, East US. The runner applied the reviewed budget foundation, checked USD $25 and $50 actual-spend alerts, paused at the catalog plan review, and applied the reviewed Free tier only. It stored private SHA-256 hashes of all six evidence checkpoints. An independent file read verified every hash and file mode. Automated teardown recorded empty Terraform state and an absent resource group at 03:32:24 UTC. A separate Azure CLI read confirmed the group was absent. This run exercises the synthetic catalog lifecycle. The actual APIM source, portal discovery with a scoped reader and protected invocation remain separate gates.

## Live Standard v2 private-network foundation attempt

Run `eg-5a99abb74f57` targeted Post Proof Development, East US. The two-hour estimate was USD 8.37 under a USD 10 run ceiling. Azure verified the USD $25 and $50 actual-spend alerts before apply. One Standard v2 APIM unit and the private storage foundation were created. Separate ARM reads confirmed both the APIM Gateway and Storage Blob private endpoint connections were approved.

The foundation attempt stopped when the AzAPI create for the default APIM policy encountered the existing policy Azure supplies. This attempt reached neither public ingress closure nor the private HTTP probe. The Terraform root now uses the AzureRM service-policy resource for policy upsert, matching the Developer foundation's live-tested mechanism.

The first cleanup stopped on a transient Azure inventory listing after the network state emptied. A scoped retry confirmed the original resource group and Terraform state were empty at 04:01:24 UTC on December 20. The budget-only retry `eg-a818d895114e` reached empty state at 03:59:07 UTC and never applied a network workload. The exact run-owned soft-deleted gateway was purged and a subsequent ARM lookup returned `ServiceNotFound`. Independent subscription inventory returned no lab groups or matching resource tags in either approved subscription. Actual billed usage was not measured.

## Standard v2 foundation read-back and subnet normalization

On December 20, run `eg-1250133f84d8` confirmed the corrected AzureRM service-policy upsert in Post Proof Development, East US. The separate ARM read verified the default 403 denial, `External` outbound integration and both approved private endpoint connections. The public gateway was still open and no probe API had been published.

Azure normalized the subnet delegation action for `Microsoft.Web/serverFarms` to `Microsoft.Network/virtualNetworks/subnets/action`. The plan guard caught a drift update at the next stage and prevented the saved plan from being applied. The root now declares the action returned by Azure. Cleanup retains the budget while the ARM inventory settles and accepts only the exact resource IDs in the reviewed destroy plan as pending removal.

Run `eg-e8250953ad0f` passed the unchanged foundation read-back and applied the plan changing only `publicNetworkAccess`. An independent Azure read confirmed `Disabled` before the read-only probe was published. The outside caller resolved the public gateway and received a 403 explicitly identifying disabled public network access. The inside-runner apply failed before VM creation because Azure rejected an Allow rule targeting the `AzurePlatformDNS` service tag. The runner now relies on Azure's platform DNS behavior and retains the private-HTTPS-only allow and deny rules. [Azure platform DNS and NSG behavior](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16)


## Standard v2 client image and missing inside receipt

On December 20, run `eg-79ede4159f96` exercised one Standard v2 gateway in Post Proof Development, East US, with a $7.08 estimate and both $25 and $50 actual-spend alerts verified before deployment. Separate Azure reads confirmed the default 403 policy, two approved private endpoints, outbound VNet integration and `publicNetworkAccess=Disabled` before the synthetic GET route was published. An independent external HTTPS request returned 403 with Azure's public-network-disabled message.

Azure created the runner NIC, its security group and their association. Compute then rejected `Canonical:ubuntu-24_04-lts:server:24.04.202612180` with `PlatformImageNotFound` before VM creation. The regional catalog included that version for `server-gen1`. An exact regional image read confirmed `24.04.202612110` for the intended `server` SKU, x64 and Gen2. The runner now checks that exact image tuple before provisioning the gateway, and again at the client plan and apply. The inside DNS and HTTP 200 receipt remains open. [Runner input and image preflight](../infra/lab/network/README.md#optional-inside-host)

The USD 50 campaign estimate ceiling has USD 49.95 reserved, including cleaned runs. At 14:53 UTC, the Azure Cost Management month-to-date query scoped to the eight reserved resource groups had posted $1.03 in pretax costs. Billing can lag and charges were still settling. The next paid run requires an estimate that fits a reconciled reservation ledger or an approved new budget.

Terraform teardown verified empty state and resource group absence at 14:54:38 UTC. The run's soft-deleted APIM entry was purged and its absence verified. A separate Azure inventory found zero gateway-lab groups and tagged resources in Post Proof Development and Local Missions Development. The run's budget alerts were in place through the workload and removed with the disposable resource group.

## Verified budget-only reservation release

Azure Activity Log returned nine matching events for the retired run `eg-a818d895114e`. The exact resource group and budget each had a successful creation and deletion, and there were no other operations. The infrastructure state was empty, and no workload had been planned or applied. The ledger retained the original estimate and a hash-linked receipt releasing its $8.37 reservation. All estimates for attempted workloads and the $50 campaign ceiling were retained. A fresh Standard v2 reservation of $8.37 brought the total back to $49.95. [Reservation release runbook](../infra/lab/protected/RUN.md)

## Standard v2 private-client quota

Run `eg-a8ae34966af0` verified both actual-spend alerts, the exact x64 Gen2 Marketplace image and the $8.37 estimate. The foundation again verified the deny policy, outbound integration and approval of both private endpoints. Azure reported disabled public access before the probe was published. The outside HTTPS request returned the expected explicit network-disabled 403.

Compute rejected the VM at create with `OperationNotAllowed`. East US in Post Proof Development had 10 total regional vCPUs available and zero `standardBasv2Family` vCPUs. The runner requires two family vCPUs. The quota inventory returned no rows in Local Missions Development, which leaves that subscription unverified for this VM. No VM was created. The inside DNS and HTTP 200 receipt remains open.

The runner now checks regional vCPU, VM-family vCPU and regional VM-count quota before provisioning the gateway, and repeats those reads before planning and applying the client. The next paid run needs room under the $50 ceiling and an approved inside host or confirmed compute quota for the priced runner. [Client preflight](../infra/lab/network/README.md#optional-inside-host) · [Azure vCPU quotas](https://learn.microsoft.com/en-us/azure/virtual-machines/quotas)

Read-only checks found the same zero B-series v2 family capacity in East US 2, Central US and West US 2 in Post Proof Development. Local Missions Development returned no compute quota rows in those regions. In Post Proof Development East US, `Standard_D2ls_v6` had no SKU restriction and 10 vCPUs of available family quota. The December 20 Linux retail quote was $0.0893 per hour before disk. Its NVMe controller is supported by the verified Ubuntu image. This is a candidate for a subsequent priced and reviewed Terraform runner profile. It has yet to be deployed. [Azure Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices)

Terraform verified empty state and absence of `rg-eg-a8ae34966af0` at 15:18:51 UTC. Azure confirmed the soft-deleted gateway was purged. An independent inventory found no gateway-lab groups or tagged resources across either approved subscription. The run's alerts were in place through the workload and removed with its disposable resource group.

At 15:21 UTC, the Azure Cost Management query across the nine campaign reservation groups returned $1.03 in posted charges before tax. The latest charges could still arrive. The optional D2ls v6 is now wired into Terraform with NVMe, exact size and image verification, and an estimate that binds compute time and OS disk to that size. The mocked Terraform plan and live read-only quota and image checks passed. The refreshed two-hour estimate was $8.53. A dry run of the campaign guard rejected adding that amount to the existing $49.95. No resources were deployed for this preflight.

## Live Standard v2 end-to-end private network proof

On December 20, run `eg-7dda85678b3f` used one Standard v2 APIM unit and one disposable `Standard_D2ls_v6` inside VM in Post Proof Development, East US. Before any workload apply, Azure confirmed USD email notifications at $25, $50, and $100. The reviewed two-hour estimate was **$8.53**. The earlier campaign estimate stop had been removed from the deployment path.

The exact Terraform output snapshot bound two approved private endpoints, APIM outbound VNet integration, a private Blob origin and the disabled public gateway path. The VM used Azure Private DNS to resolve both intended IPv4 addresses, validated TLS, and received **HTTP 200** for the empty synthetic Blob container through APIM's managed identity. From outside the VNet, the same route returned **HTTP 403** with Azure's explicit public-network-disabled reason. All three source receipts reconcile to one output digest.

Azure CLI wrapped the serial log in an escaped byte representation. The updated parser recovered the original nonce-bound VM record. The corrected verifier then captured the inside and outside receipts against the original live run and indexed five files by SHA-256 before teardown. The redundant original polling process was interrupted to start scoped cleanup promptly.

Terraform finished teardown at 19:21:23 UTC. Independent Azure readback confirmed the group and soft-deleted gateway were absent. Both Terraform states were empty. No tagged disposable groups or resources remained in either approved subscription. At 19:21 UTC, the campaign reported **$1.03 posted before tax** and **$0 in active deployment estimates**. The new trial had no posted cost row yet.

### Review the original live private-network evidence

The original run recorded the completed collection in a separate recovery folder under the same attempt. Use the pinned SHA-256 digest of that journal's `recovered-evidence.json` as the index digest. The offline verifier checks all five saved files, confirms the recovered binding and control bytes match the originals, checks the attempt and teardown timestamps, and recomputes the private and public results.

```sh
python3 scripts/scenario.py workload-evidence --run eg-7dda85678b3f --scenario network-private \
  --source-index "$PRIVATE_NETWORK_RECOVERY_INDEX" --index-sha256 "$EXPECTED_INDEX_SHA256" \
  --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256"
```

The offline review reproduced private HTTP 200, public HTTP 403, two approved private endpoints and verified teardown. It used the saved Azure observations and made no Azure calls. This review covers the private Standard v2 path. Partner and public route acceptance, streaming on Azure and a fresh interrupted-run test under the revised runner remain open.

## Plan-first runner safety and recovery

Run these no-apply checks from the repository root with the service dependencies installed.

```sh
python3 -m unittest discover -s tests -p test_scenario.py -v
python3 -m unittest discover -s tests -p test_lab_cost.py -v
python3 -m unittest discover -s tests -p test_protected_run.py -v
```

The 21 tests verify refusal of an expired lease, mismatched tenant or subscription, replacement, over-budget estimate and changed review. They also verify stage plan approval, evidence preservation before cleanup, interrupted evidence-only recovery and refusal to accept an unverified teardown. The disposable Standard v2 run returned empty state and an absent Azure resource group. The M01 paused run recovered after Azure released the gateway's provisioning lock. Those live cleanup receipts and the staged failure-path cleanup establish the reusable lifecycle. The recovery path now has a regression test for an empty Developer service left outside Terraform state. It checks the saved plan digest, leased group and service tags, waits through Azure provisioning and refuses deletion when an API is present. M01.07 still requires a successful joined protected-read run with its own verified teardown.

## Live protected-read identity preflight

Run `eg-76a9f3992d76` used the approved lab tenant and Post Proof Development subscription. Azure verified actual-spend notifications at $25, $50, and $100. The isolated subject script created two enabled Member accounts with zero assigned licenses. Terraform applied three dedicated app registrations and the associated run-owned service principals and grants. A read-only Graph check independently confirmed two user-role assignments at each resource API and two per-principal grants at each hop. Both users had the same delegated Catalog permission in configuration. Microsoft Entra's signing-key endpoint was reachable with TLS verification.

Both synthetic users changed their initial passwords and completed supported Entra authenticator enrollment in the browser. Each fresh browser sign-in issued a Catalog access token. The verification script checked the signature, tenant, audience, client, delegated scope, caller role and expected user object ID. It retained only a Boolean result and the subject label. The preflight provisioned no APIM or Container Apps resources. The live gateway, Catalog on-behalf-of exchange, Records ACL and cross-service evidence still need the combined run.

Terraform removed the temporary app registrations and grants, then deleted the budget and resource group. At 19:57 UTC both Terraform roots were empty. An independent Azure read returned that the group was absent. Microsoft Graph verified zero active lab users, and cleanup removed both private credential files.

## Protected-read deployment pause and teardown

On December 20, run `eg-86266a82e59e` repeated the two signed Catalog token checks in Post Proof Development. Azure verified USD actual-spend notifications at $25, $50 and $100. The estimated two-hour Developer profile was $4.54. The operator interrupted M01.06 during provisioning of one Developer APIM unit. The Catalog MCP route, Container Apps runtime, authorization calls and evidence collection had yet to start.

The interrupted Terraform create left the live APIM service outside Terraform state. Azure rejected immediate deletion with `ServiceLocked` while the service was activating. Cleanup removed the managed gateway dependencies and the generated Smart Detection action group. Graph independently confirmed zero active disposable subjects and cleanup removed their local credentials. After the APIM service reached `Succeeded`, Azure accepted a scoped deletion of the exact run-tagged instance at 20:41 UTC. Azure reported the instance deleted at 20:43 UTC and retains its standard recovery record. [APIM soft-delete behavior](https://learn.microsoft.com/en-us/azure/api-management/soft-delete)

At 20:45 UTC the scoped Terraform cleanup confirmed the budget and resource group were gone and state was empty. A separate Azure CLI read confirmed the resource group was absent and both lab subscriptions had zero disposable gateway resource groups or tagged lab resources. Cost Management at 20:46 UTC reported $1.03 posted across the campaign before tax, with no posted charge yet for this run and no active estimate. Resume at M01.06 with a fresh lease, then run the combined M01.07 protected-read proof.

## Protected-read keyless storage recovery

On December 21, `eg-87a5e4fa1942` verified a fresh pair of delegated Entra tokens and all three spend notifications. Developer APIM reached a successful Terraform apply at 13:48 UTC. A TLS-verified request to its unpublished root returned 404. The runtime apply created the isolated Azure resources but AzureRM tried to poll Storage with a shared key, which Azure refused with `KeyBasedAuthenticationNotPermitted`. The account readback confirmed shared-key access was disabled. Neither Container App nor the protected MCP route was published.

The runtime now provisions its standard LRS audit account through Azure Resource Manager with AzAPI. A plan guard checks the exact disposable group, name, tags, TLS 1.2, HTTPS-only, private blob access setting and disabled shared keys. Storage table access remains scoped to the Records managed identity and the evidence reader. Terraform validation, all six mocked runtime plans and 340 Python tests passed. [Azure Verified Module storage authentication guidance](https://registry.terraform.io/modules/Azure/avm-res-storage-storageaccount/azurerm)

To finish the failed run, the operator independently read the exact key-disabled account and used a reviewed runtime destroy plan without the legacy data-plane refresh. Azure left the Container Apps environment scheduled for deletion for about half an hour. At 14:25 UTC Terraform reported an absent group and empty state, and at 14:26 UTC Graph confirmed zero remaining active disposable users and removal of the local credentials. The corrected run `eg-a3766dac866b` passed both delegated sign-ins before a paid gateway stage began. The live runtime, publishing and policy evidence are still open.

## Protected-read Consumption profile readback

Run `eg-a3766dac866b` successfully applied both the Developer gateway and the runtime foundation. Independent Azure reads confirmed a standard LRS audit account with TLS 1.2, HTTPS required, public blob access disabled and shared-key authentication disabled. ARM returned the `decisions` table. The artifact step verified the pushed image digest and stored two expiring versioned secrets. No app was published.

The publish-runtime review detected that Azure filled in the implicit `Consumption` environment profile, while the Terraform configuration would remove it. The runner refused the update and began teardown. Terraform now declares one `Consumption` profile and selects it for each application. Terraform validation and six mocked runtime plans passed. A separate offline replan applied the exact profile observed in Azure to a private snapshot of the old state. Its environment action was `no-op`. The unpublished APIM was deleted at 15:05 UTC while the Container Apps environment finished deleting. At 15:29 UTC Terraform verified empty state and group absence, and Graph verified retirement of the two disposable users and removal of both private password files. A fresh run with the pinned profile remains open for live publication and calls. [AzureRM workload profile configuration](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/container_app_environment#workload_profile)

## Protected-read live applications and gateway policy

Run `eg-9b4625131c76` repeated both signed Entra checks and applied the runtime with the pinned Consumption profile. The reviewed publication plan created the two Container Apps and their scoped vault secret grants. Azure reported both apps provisioned and running. Catalog returned HTTPS 200 and `{"ready":true}` at `/healthz`. ARM confirmed internal-only ingress for Records.

APIM applied the Catalog backend, native MCP API and API-level Application Insights diagnostic. Azure rejected the API policy because it interpreted the literal gateway ARM ID in the audit metadata as a cross-service reference. The runner entered teardown before any user or tool probe. Terraform now renders the same resource ID from path segments in the policy expression, which keeps the runtime telemetry value stable. Terraform validated and all eight protected gateway plan tests passed. Live policy acceptance, hosted client connectivity and end-to-end authorization and telemetry are still open. Azure verified deletion of the gateway and runtime, and Terraform reported empty state. At 16:15 UTC Graph verified both disposable users had been removed and both private password files were gone.

The follow-up `eg-d8bda7815db8` independently verified that both apps reached Running and Catalog returned HTTPS 200. It then tested the documented ARM streamable passthrough request. Azure returned HTTP 400 at the native MCP API creation and reported that `mcpProperties.endpoints` must deserialize to a dictionary. No API was published. Azure and Terraform verified the group's removal and empty state by 17:04 UTC, and Graph verified removal of both disposable users. The deployed endpoint contract differs from the array documented for the same preview version. The retry uses `backendId` and a map keyed by `mcp`, which the previous native API creation accepted, with the corrected policy telemetry and one backend forwarding statement. All eight relevant Terraform tests and 342 Python tests passed. [Published schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.apimanagement/2025-09-01-preview/service/apis) · [Independent deployed-contract readback](https://github.com/collaborationwithothers/mcp-platform-azure/blob/main/COMPATIBILITY.md)

Run `eg-2a9915e304a3` passed both signed Catalog token checks and deployed both running applications. Azure accepted the exact four-resource Catalog publication at 17:22 UTC. The successful Terraform receipt records the native API, named HTTPS backend, API policy and API-level diagnostics. The compound runner started the probe, which exited at argument setup because `Path` was missing. No MCP request was sent. Azure and Terraform verified teardown at 17:51 UTC, and Entra verified removal of both test subjects and their private credential files. The missing import is restored. The compound runner now checks the actual artifact, probe and evidence CLI parsers before any workload apply. The 344 Python tests passed, including the subprocess startup regression check.

## Live Sentinel configuration fixture

Run `eg-0f3d8b062d7a` used Post Proof Development in East US. The budget readback verified both $25 and $50 actual-spend alerts. The paid-rate contingency reserved $1.65 for two daily quota periods with a 25% allowance. No ingestion was planned. Terraform applied one workspace, its Sentinel onboarding state, and a disabled scheduled rule with incident creation off. ARM readback independently verified `PerGB2018`, 30 days of retention, a 0.1 GB daily quota, disabled public ingestion and shared-key authentication, enabled Sentinel workspace onboarding, and zero data connectors. The fixture verifies control-plane configuration. A fresh protected APIM denial, real Sentinel incident and Defender portal readback remain separate acceptance checks.

Terraform deleted the Sentinel resources. The first resource-group deletion stopped while the Azure group index still listed the workspace. A direct workspace read returned ResourceNotFound, and the workspace appeared in Azure's soft-delete listing. After the index cleared, the scoped cleanup retry recorded an absent group and empty state at 01:15:27 UTC on December 20. An independent Azure group check returned `false`. Azure retains its standard 14-day workspace recovery entry. [Log Analytics workspace recovery](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/delete-workspace)

## Live synthetic Sentinel incident

Run `eg-223d714f29bc` used the same disposable East US subscription and verified $25 and $50 actual-spend alerts before the $1.65-reserved fixture apply. Azure Monitor returned one synthetic signal and zero negative-control rows for the exact scheduled query. Sentinel generated one incident related to the dedicated rule. ARM listed exactly one linked alert, with product source `Azure Sentinel`, a fresh timestamp and one query result. An independent observer verified the linkage. Polling did not observe the workspace `SecurityAlert` row for this case, and the incident did not return a Defender provider URL. The test establishes Sentinel's own incident path for a benign generated signal. The protected gateway-denial evidence and Defender portal readback remain open.

Azure readback confirmed the rule returned to disabled before Terraform removed the fixture. Cleanup recorded empty state and an absent group at 01:26:29 UTC on December 20. A separate Azure inventory call returned ResourceGroupNotFound.

## Live protected-read authorization

On December 21, run `eg-320b358cd304` used one classic Developer APIM gateway and two Azure Container Apps on Consumption in the personal East US lab. Azure verified the $25, $50 and $100 spend notifications before workload deployment. The reviewed two-hour estimate was $4.54. Both disposable users passed fresh delegated Entra sign-ins for the same Catalog tool scope. Azure accepted the native MCP route, the named HTTPS backend, the API policy and diagnostics. Records had internal-only ingress. Catalog required the gateway workload token in addition to the signed user token.

| Live cases | Observed result |
|---|---|
| A requests the record alone and concurrently with B | Both calls returned the expected synthetic record over MCP. |
| B requests the same record alone and concurrently with A | Both calls reached Records, which returned an MCP record-access error inside HTTP 200. Neither response contained the record. |
| B calls an unapproved tool | APIM returned HTTP 403 without a Catalog call ID. |
| Wrong-audience token and missing token | APIM returned HTTP 401 for both and supplied no Catalog call ID. |
| Direct call to Catalog with a valid user token | Catalog returned HTTP 403 without the gateway workload identity. |

An independent read of the Azure Tables Records decision ledger returned exactly two allows and two record ACL denials. The two concurrent calls overlapped by 367 milliseconds. The central workspace showed one APIM backend dependency for each of the four forwarded controls and zero for the unapproved-tool operation. The eight probes matched exactly four Catalog invocations. Both application responses disable caching, and the exact synthetic record marker appeared in zero of 203 inspected telemetry rows in the run workspace. Four W3C application span trees reconstructed from Azure Container Apps console output joined the exact Catalog calls to the exchange, downstream request and Records decision. The private evidence indexes the probe, Azure Tables receipt and projected console evidence by SHA-256. No requester or record identifiers are stored in this report. The first evidence index was limited to the application console source. A subsequent central read verified that all four application trace IDs equal their original APIM Application Insights operation IDs.

The combined collector encountered a reserved Kusto field in the application-span query. The escaped field was verified against the live workspace. The legacy Container Apps table returned an empty resource ID for these rows. The corrected query accepts that row shape only for the exact published application name and the environment label from the Azure deployment output, within the verified run workspace and request window. The corrected queries returned five APIM policy traces, four Catalog decisions and sixteen application spans. The four forwarded requests each joined to a matching APIM HTTP operation, the expected user, the Catalog span, the Entra exchange, the downstream HTTPS span and the independent Records ACL event. The fifth policy trace matched the HTTP 403 tool decision. The separate APIM gateway resource table still returned zero rows during collection. The native hosted-client session and full compound collector receipt remain open. [Azure Container Apps log schema](https://learn.microsoft.com/azure/container-apps/log-monitoring) · [APIM gateway resource logs](https://learn.microsoft.com/azure/api-management/monitor-api-management-reference)

### Protected-read teardown and next checkpoint

While the three registrations were active, Microsoft Graph independently confirmed four user-role assignments, four principal-specific grants and one APIM workload role. Azure had removed the sandbox resource group by 18:45 UTC, and the cleanup receipt verified empty Terraform state. An independent check at 18:47 UTC confirmed zero tagged gateway-lab resources across both approved subscriptions and verified that all three app registrations, their three enterprise applications and both test users were absent from the active tenant. Subject cleanup removed the private password files. At 18:46 UTC Azure showed $7.89 posted before tax across the campaign and $0 in active lab estimates.

The partial evidence index records the private source hashes for the verified authorization and application trace results. It is available to an independent reviewer. M01.02 and M01.08 are complete. M01.06 still needs the native hosted connection and M01.07 still needs a full compound receipt with the separate APIM resource logs. The next Developer profile can run the metadata-only log canary before either fresh user sign-in. [Resume and teardown procedure](../infra/lab/protected/RUN.md)

## Native Foundry protected read

On December 21, disposable run `eg-195fb38da2aa` used one East US Foundry Basic project, one GPT-5 nano Global Standard deployment and one Developer APIM gateway. The Studio session exposed only a default environment outside the lab tenant. Azure verified the $25, $50 and $100 spend notifications before workload deployment. The APIM and runtime estimate was $4.80. East US Azure retail prices for the model were $0.05 per million uncached input tokens and $0.40 per million output tokens. [Foundry Basic setup](https://learn.microsoft.com/azure/foundry/agents/environment-setup) · [Azure OpenAI retail pricing reference](https://learn.microsoft.com/azure/ai-services/openai/faq)

The native Foundry agent used a separate single-tenant OAuth Web client, the exact callback returned by Foundry, and user A's individual Catalog consent. Foundry refused the unpublished-agent invocation under the consumer role because it required the agent write data action. The lab granted Foundry User to that synthetic user at the disposable project scope. The first hosted tool attempt reached APIM and was refused at the `server/discover` request. APIM's native MCP resource log identified the method. The compatibility update added authenticated stateless discovery and modern tool results while preserving the legacy handshake and single-tool authorization. [MCP 2026-07-28 specification](https://modelcontextprotocol.io/specification/2026-07-28)

Foundry then completed one native `read_record` tool call and returned the exact synthetic record. The outer model response reached its output limit after the tool result. The run-linked verifier matched the native result, hosted OAuth client, signed user A, APIM request and HTTP operation, Catalog and Records spans and the independently read Records allow event. The call used 652 input and 460 output tokens, approximately $0.00022 at the reviewed rates. A fresh direct replay returned all eight expected outcomes under the updated route.


### First-party APIM resource-log verification

All eight direct controls returned the expected results. Exactly seven requests appeared once each in both `ApiManagementGatewayLogs` and `ApiManagementGatewayMCPLog`, matched by gateway-issued correlation ID. The eighth request was a 403 at the Catalog origin and had no gateway request ID. The general gateway table confirmed status and backend forwarding. The exact join linked five APIM policy decisions and four Catalog and Records decisions, with four application spans per forwarded request. In both the single and concurrent checks, A received the synthetic record and Records denied B. APIM rejected the unapproved tool and the two authentication controls without backend forwarding.

During the diagnostic check, the lab configured an explicit Azure Monitor APIM logger and service- and Catalog-level diagnostics with no captured request or response headers, zero body bytes, client IP logging disabled and full sampling. The resource table delivered the expected rows. Two concurrent Records events had timestamps 9 and 45 milliseconds past the probe end. The collector now allows two seconds of clock skew at each boundary while requiring exact request-ID joins and rejecting extra Records decisions. Relative input paths now resolve before writing the receipt.

The private staged evidence index retained 17 source receipts by SHA-256. The compound recovery invocation lacked the Records exporter's Azure SDK under the selected Python. The standalone collector reconciled the same probe using its original Records export. The runner now checks its local dependencies before recovery and new execution. A clean all-in-one replay and separate operator review remain open.

Azure verified removal of `rg-eg-195fb38da2aa` and empty workload and foundation state at 20:15 UTC. The $25, $50 and $100 notifications stayed enabled during the lab and were removed with the resource-group budget. Entra verified both disposable users and all four run app registrations and their service principals were absent by 20:16 UTC. The Foundry-generated blueprint and instance identities were verified absent separately. Both approved subscriptions had zero tagged lab groups and resources.

## Full one-command protected-read replay

Run `eg-32f177244e06` used the `apim-developer-mcp` profile in East US with one Developer APIM unit, two Consumption apps and the disposable registry, vault, audit table and workspace. The reviewed three-hour estimate was $4.80. Azure verified the $25, $50 and $100 email notifications before deployment. Developer was the lowest supported APIM tier with the Azure Monitor request logs required for this run. [APIM tier comparison](https://learn.microsoft.com/azure/api-management/api-management-features)

The first retry was stopped by the Terraform review because the direct flow omitted the optional hosted client field and Terraform reported null. Both the gateway and runtime now explicitly bind this nullable field. The successful retry used one Python virtual environment for the parent, Records exporter and Entra cleanup helper. Its preflight checked each required child. After Terraform published the route, the runner configured and verified metadata-only diagnostics before invoking the probe. Both subjects completed MFA and interactive signed Catalog token verification.

All eight direct controls passed. Both APIM resource tables matched the seven gateway request IDs. The origin-only control returned 403 separately. Five policy decision rows, four Catalog events, 16 application spans, and four independent Records decisions reconciled. A received the synthetic record and B was denied at Records in both the serial and concurrent cases. APIM refused an unapproved tool, the wrong token audience and the anonymous call before forwarding. The request rows arrived about three minutes after the probe, and the runner kept polling the original request IDs. At 21:19 UTC it wrote the evidence index with 19 file hashes and began teardown. The native MCP resource log readback was collected independently at the same checkpoint.

The compound runner exited successfully after verifying group deletion and empty workload and foundation state at 21:53 UTC. By 21:53 UTC, Entra confirmed removal of both disposable users. An independent Graph read found all three run-owned app registrations and service principals absent. Azure listed zero tagged lab resource groups or resources in both lab subscriptions. The $25, $50 and $100 notifications remained active during the replay and the lab budget was removed with the group. The 21:54 UTC read showed $8.22 posted before tax across the campaign and $0 in active lab estimates. The orchestration is paused before the M01.09 independent evidence review.

## M01.09 offline evidence review

On December 22 the producer-side review recalculated all 19 indexed SHA-256 digests, verified the collection query hashes and workspace scope, rebuilt all eight joins, and compared the results with the saved receipts. The final collection contained seven APIM gateway rows, five policy decisions, four Catalog rows, and 16 application spans. The independent Records export contained four matched decisions. No required source rows remained unmatched. The A and B concurrent request intervals overlapped by approximately 318 ms.

| Control | Gateway evidence | Downstream evidence |
|---|---|---|
| A invokes `read_record` | Signed user A, `Catalog.Invoke` and `Lab.Caller`. APIM forwarded and returned HTTP 200. | Catalog and the four application spans join to the independent Records `allow` decision. The probe verified the synthetic record marker. |
| B invokes `read_record` | Signed user B with the same scope and role. APIM allowed the tool and forwarded the request. | The OBO and Records spans join to the independent Records `deny_record_acl` decision. MCP returned the denial in an HTTP 200 response. The probe verified the restricted marker was absent. |
| B invokes an unapproved tool | APIM attributed the same signed user B and recorded `unapproved_tool` with HTTP 403. The gateway row has no backend request. | The same request has no Catalog execution or application spans. All Records decisions belong to the four forwarded controls. |

Run the verifier from the repo root with the authorized private run journal under `.local/scenarios/` and indexed files under `evidence/`. Obtain the two expected digests from the approved handoff before running the check. The command reads local files and prints a technical reconstruction. A separate operator still needs to attest to the provenance and outcomes.

```sh
python3 scripts/protected_review.py --run eg-32f177244e06 \
  --index-sha256 "$EXPECTED_INDEX_SHA256" \
  --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256"
```

The saved teardown receipts confirmed an absent Azure group, empty Terraform state, and removal of the two test users, three registrations and their service principals. The pre-review Cost Management read at 12:43 UTC showed $8.69 posted before tax across the campaign, $0.07 for this replay, and $0 in active lab estimates. No resources were deployed for the review.

The December 24 technical recheck reran both the original and portable verifiers. Their eight outcomes agreed and all 26 portable files matched the saved digests. User B's wrong-audience token returned HTTP 401 before forwarding. The broader leakage result and formal independent attestation remain open.

### Portable M01.09 review packet

Create a new private review directory using the two expected digests from the approved run handoff.

```sh
python3 scripts/protected_review.py --run "$RUN" \
  --index-sha256 "$EXPECTED_INDEX_SHA256" --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256" \
  --prepare-packet "$NEW_PRIVATE_DIRECTORY"
```

Transfer the packet only through the approved private handoff. The reviewer needs the repository code, the private directory and the three expected digests from the approved handoff. The packet inventory digest appears in the preparation result as `packet_sha256`. Preserve private file permissions when transferring the directory.

```sh
python3 scripts/protected_review.py --run "$RUN" \
  --index-sha256 "$EXPECTED_INDEX_SHA256" --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256" \
  --packet "$PRIVATE_DIRECTORY" --packet-sha256 "$EXPECTED_PACKET_SHA256"
```

The packet includes the 19 indexed evidence files and seven journal files. The two binding files include only the fields used to verify the run, tenant, subscription and synthetic subject IDs. The packet includes neither the full lab directory nor its authentication material. The command rehashes the inventory, reconstructs the eight control outcomes, and checks the saved Azure and synthetic account cleanup receipts. The separate operator must still attest to provenance and outcomes.

## Offline Terraform validation

Run `bash scripts/check-terraform.sh` to exercise the mocked Terraform plans. The suite includes the disposable budget and Free API Center roots and the reusable API Center module. It checks that the budget belongs to the exact disposable group, the notification base cannot be changed, and the Free catalog root rejects a different lease. The stage review also requires the Free tier, correct region and run tags, and no catalog managed identity.

On December 22, Terraform 1.15.7 verified **58 mocked tests across 15 roots** using a local provider mirror. The stricter stage review also accepted the archived Terraform plan for the single Free catalog in run `eg-39d6241dad69`. No Azure calls or deployments were made. Linux CI also passed all 58 mocked Terraform tests and 381 Python tests after the disposable roots recorded Linux provider checksums. A fresh live run under the revised runner remains open. [Linux validation](https://github.com/stratiosai/enterprise-gateway-research/actions/runs/51076009352)

## Offline Free API Center command chain

```sh
python3 -m unittest discover -s tests -p test_catalog_workflow.py
```

The rehearsal runs the actual scenario CLI for plan, apply, evidence review and workload closeout. It uses a local provider for the Azure and Terraform operations and exercises the production catalog lifecycle against that provider. The plan makes no provider calls. Apply verifies the $25, $50 and $100 actual-spend notifications, the separately reviewed Terraform digest, and both synthetic version publications and withdrawals. It confirms that an unrelated catalog entry survives both withdrawals. The evidence review checks six saved files after scoped teardown.

For new full API Center runs, closeout with `--index-sha256` and `--teardown-sha256` also verifies the stage approval. It binds the original workload attempt, the operator-confirmed stage digest, the private saved Terraform plan, the apply receipts and the fixture start. The test deliberately changes the approval and plan bytes to verify refusal. Preserve the saved plan in the private run directory until closeout is verified. A replay of an already staged catalog continues to use the original staged-input digests in its workload approval.

The current fixture records the scoped deployment, definition and environment references, the synthetic endpoint and the tool contract digest after each publication. It also saves the unrelated inventory fingerprint before publication and after each withdrawal. Evidence review checks these against the two expected versions and confirms no fixture deployments or endpoints remain after either withdrawal. The local test rejects a receipt with the first definition reused for the second version or a different unrelated inventory fingerprint. Older archives retain their original six-file summary verification and report `exact_readback_fields_verified: false`.

If the current fixture stops after both exact withdrawals and before `complete.json` is written, collection-only resume can index the five original readbacks. Closeout reports `completion_source: original_readbacks`. It leaves the absent summary unwritten and refuses recovery when any original readback is missing. The hard-stop rehearsal verifies that resume only collects those saved files and performs scoped teardown.

The final test joins a simulated posted charge to the same run, tenant, subscription and teardown, while preserving the separately reviewed zero estimate and cost owner. This rehearsal incurred no Azure charges. Live validation of the revised command chain and the portal reader and API invocation checks remain open.

## Live Free API Center approval and closeout

Run `eg-e68386fddb11` used Post Proof Development in East US on December 24, 2026. The reviewed foundation created one disposable resource group and one budget with actual-spend notifications at **$25, $50, and $100**. Azure verified the exact group scope and recipient before the Terraform stage deployed one API Center **Free** instance. The run did not deploy an APIM gateway or runtime.

The compound closeout verified the original workload and Terraform approval, the two exact version, definition and deployment readbacks, both withdrawals, preservation of unrelated inventory, and all six evidence files. It found the same teardown attempt and two empty scoped Terraform states at **18:59:55 UTC**. At **19:00 UTC**, a separate Azure read confirmed `rg-eg-e68386fddb11` absent and zero tagged lab groups or resources across both approved subscriptions.

The estimate was **$0**. Azure's last successful read at **18:55 UTC** showed **$8.69 posted before tax** for the earlier campaign. Cost Management rate-limited the post-run read. The catalog portal reader, authorized APIM invocation, catalog-only denial, and interrupted collection remain open. [Azure API Center Free pricing](https://azure.microsoft.com/en-us/pricing/details/api-management/#api-center)

## Live Free API Center interrupted collection

Run `eg-f4a0ed0db083` used the reviewed Free profile in Post Proof Development, East US. Azure confirmed the scoped **$25, $50, and $100** budget notifications before deploying one catalog. The normal fixture published and withdrew both synthetic versions and wrote six source receipts. At **19:08:12 UTC** the drill stopped the original worker before it wrote the evidence index or started teardown.

The supervisor resumed the same approved attempt. It compared the rebuilt index to the six pre-interruption hashes, verified both withdrawals, and confirmed that the only resumed subprocess was scoped cleanup. The publication fixture ran once. Scoped teardown completed at **19:09:28 UTC** with the group absent and both Terraform states empty. At **19:10 UTC** a separate Azure read confirmed no purpose-tagged lab resources or groups across the two subscriptions.

The run estimate was **$0**. At **19:10 UTC**, Azure reported **$8.69 posted before tax** for the campaign, **$0 in active lab estimates**, and no distinct billing row for this run. The test verified collection-only recovery for Free API Center. Protected-read and private-network still need their own live interruption runs.

[Reproduce the supervised interruption](../infra/lab/api-center/README.md#rehearse-an-interruption-before-indexing) · [Azure sequence diagram](../diagrams/milestones/M01.10-api-center-interrupted-collection.png)

## Offline recovery scenario

Review a fresh local run alias and a UTC expiry within eight hours. Repeat the plan command with `--apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to execute it. The evidence mode rehashes the saved results without fault injection or replay.

```sh
python3 scripts/scenario.py recovery --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py recovery --run "$RUN" --verify-evidence --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

Local run `eg-0a17e71bc4d7` exercised the Records handlers with simulated identity, authorization, policy and audit failures. All four refused record release. The healthy control returned HTTP 200 and the available audit ledger recorded one successful read. A forced transaction-ledger failure rolled back the write, and recovery committed exactly once. A separate loopback write replay retained the original receipt after a lost response. The SSE generator stopped a cancelled response and completed a fresh request.

A separate in-process model capped two product reservations, routed to an eligible secondary when the primary was lost, refused traffic when no healthy eligible origin remained, and preserved reservations and the suspension hold on restore. The model provides no Azure RTO or RPO measurement. Both local receipts were rehashed and scratch removal was verified. No Azure resources were created.

Local run `eg-778ada7cbd22` raced eight busy-product requests plus one peer request using independent SQLite connections for two logical regions. Two busy requests reserved capacity, six reached the concurrency limit, and the peer reserved its own capacity. The model rejected a cross-region repeat, a conflicting reuse of the request ID and an ineligible region. After releasing the busy stream slots, the secondary used the remaining four tokens and refused another request. The saved receipt reverified and the scratch database was removed. SQLite serializes these synthetic reservations locally. Live gateway counters, latency, distributed consistency, load and failure isolation remain open.

Local run `eg-c9a67b5c97b8` also used two loopback HTTP origins. The primary gateway stayed live while its model readiness failed for one product. That product moved to the eligible secondary while the peer stayed on the primary. The router refused the call when the remaining model quota was exhausted. After the primary listener shut down, the eligible product reached the secondary and the primary-only product was refused. The secondary also rejected a direct call for the primary-only product. The verifier counted the four actual forwarded calls and rehashed the saved evidence. Azure DNS, effective origin health probes and regional failover timing still need live evidence.

Local run `eg-d004c2291e1d` sent both synthetic sessions to the same HTTP entry point across secondary weights of 0%, 25% and 0%. One selected session moved from the primary to the secondary and back, while the other stayed on the primary. The two origins shared a local write ledger and returned the original receipt for each retry, with exactly one commit. Wrong audience, missing grant and session mismatch stayed refused. A hold introduced during the cutover survived rollback at the entry point and both origins. The run used local audience and session fixtures. Live OAuth redirects, Entra audiences, DNS, regionally replicated data and signed RTO/RPO targets remain open.

Local run `eg-8923649c8094` enabled a two-entry audit outbox on the SQLite Records store. An outbox insert failure rolled back the record and its commit receipt together. With both slots pending, a new write was refused and an existing write retry returned its original receipt. A separate local sink persisted an event before its acknowledgement was lost. After reopening the source store, delivery retried that event by its original receipt ID. The sink recorded three unique events for the three eventual commits, and the source queue emptied. The audit stream contains operation and receipt IDs, the action and commit time. The deployed audit sink, production alert thresholds and recovery across cloud services still need verification.

Local run `eg-af36505b7faf` required a current write policy lease at the SQLite transaction boundary. The loopback service returned HTTP 503 when the required policy was missing or expired, including during replay of an existing receipt. A current suspension returned HTTP 403 even though the operation approval was still valid. The receiver reopened the same store and rejected a stale attempt to overwrite that suspension. After installing a newer allow policy, the pending write committed and the first operation returned its original receipt. The store showed two expected commits with no duplicates. The fixture uses a local operator and clock. Corporate policy distribution, write authority and suspension timing remain open.

## Review an archive after an interrupted index write

When a closed compound run has complete archived sources but no original `evidence.json`, a reviewer can pin a private source index. The JSON uses `run`, the original journal `attempt`, and a `sha256` map of paths relative to `evidence/<run>/`. Retain the original journal start and verified teardown receipts. Use the source index digest supplied by the reviewer.

```sh
python3 scripts/scenario.py workload-evidence --run "$RUN" --scenario network-private \
  --source-index "$REVIEWED_SOURCE_INDEX" --index-sha256 "$EXPECTED_INDEX_SHA256" \
  --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256"
```

The command refuses a replacement index when the original is present. It rehashes only the named sources and validates their run, attempt and content. It writes no replacement index, receipt or Terraform state. When the private-network verdict file is missing, recovery requires the original binding, control, private and public observations. It recomputes the verdict and labels it as reconstructed offline. A missing observation keeps the result unresolved. Protected-read and catalog require their underlying archived evidence.

This path verified private copies of the saved protected-read and Free API Center runs, covering 19 and six sources respectively. A synthetic network packet yielded the expected private 200 and public 403 after its final verifier file was removed. The same test refused recovery when the private observation was removed. The original archives were preserved. The review replayed no requests and made no Azure calls.

For a protected-read run interrupted before teardown, the live collection recovery command is `python3 scripts/scenario.py protected-read --run "$RUN" --resume-evidence`. It uses the attempt saved before replay, verifies the original workload approval and target binding, requires an active lease, and uses the saved probe. It can query Azure records and diagnostics and will invoke scoped teardown after the collection attempt. If the journal predates the approval binding or the lease has expired, use the scoped cleanup procedure for an open lab and review any surviving evidence offline after closeout. The guarded resume was exercised with local fixtures and mocked cloud calls.

Private-network and Free API Center support the same collection-and-teardown workflow for new attempts with an approved workload digest in `started.json`.

```sh
python3 scripts/scenario.py network-private --run "$RUN" --resume-evidence
python3 scripts/scenario.py catalog-deployment --run "$RUN" --resume-evidence
```

Run only the command for the original workload and use its still-active lease. Network resume validates the original binding and three observed network results. It can regenerate the final verifier receipt if collection stopped before that receipt was written. Current API Center runs require the original fixture marker and all five detailed readbacks, including both version withdrawals. Receipt review also verifies the completion summary if it was saved. Older API Center runs require the original six checkpoints. Neither collector runs another network probe or changes API Center publication. The compound runner invokes scoped Azure teardown after the collection attempt, even if a source is missing. Use `workload-evidence` to review a closed run without Azure. Both collectors were verified locally with saved fixtures. The [live API Center recovery](#live-free-api-center-interrupted-collection) passed. Protected-read and private-network still need the live interrupted-run test.

## Rehearse compound workload interruption

![Three stages of recovery after a lost teardown reply, from original intent to saved cleanup receipts and offline closeout](../diagrams/milestones/M01.10-lost-teardown-reply.png)


```sh
python3 -m unittest discover -s tests -p test_compound_interrupt.py
```

The rehearsal uses the compound executor, approval and attempt checks, subprocess progress ledger, and scoped teardown receipts. Separate local processes stand in for Azure provisioning, the protected request and teardown. The fixtures store their state in a temporary directory. No Azure, Terraform or Entra commands run.

| Interruption point | Verified local outcome |
|---|---|
| Provision finished, before submitting a request | A termination signal exits the runner with status 130, removes the fixture resource, saves teardown and creates no request receipt. |
| Request submitted, while its subprocess is waiting | A termination signal interrupts and reaps the child, retains the submitted request receipt, completes teardown and leaves the evidence index absent. |
| Request submitted and exited, before collection | A hard stop leaves the original approval, attempt and request on disk. Collection-only resume uses the same run and attempt, keeps the request digest unchanged, creates the evidence index and verifies teardown. |
| Parent killed while its probe remains active | The probe keeps the compound and scenario locks until it exits. A second apply or recovery cannot acquire those locks. After the probe exits, collection-only resume can use the original request. The run alias stays assigned to the original scenario. |
| Parent killed after the cleanup child saves scoped and foundation receipts | The child holds the run lock until it exits. Local-only recovery verifies the original teardown intent and restores the workload teardown receipt. The request, evidence index and scoped cleanup bytes remain unchanged. The child outcome remains unknown in the progress ledger when the parent never recorded its reply. |

The lost-reply rehearsal uses the Free API Center fixture and the shared closeout code. The offline tests also verify intent checks for protected-read and private-network. Rechecking the saved Azure archives verified 19 protected-read files, five private-network files and six Free API Center files. The older Free API Center archive verified against its original teardown receipt and had no saved teardown intent. A fresh interrupted run against Azure remains open.

## Resume a local scenario after interruption

The local `governance`, `write-lifecycle`, `revocation`, `agent-audit`, `federation offline-review`, `recovery`, and `decision` lanes use the same recovery options. Supply the original run alias and the digest from its reviewed local plan.

```sh
python3 scripts/scenario.py recovery --run "$RUN" --plan-sha256 "$REVIEWED_SHA256" --resume-evidence
python3 scripts/scenario.py recovery --run "$RUN" --plan-sha256 "$REVIEWED_SHA256" --verify-evidence
python3 scripts/scenario.py recovery --run "$RUN" --plan-sha256 "$REVIEWED_SHA256" --cleanup
```

Resume requires the saved step index and an exact match for every expected receipt. It removes only the original run's private scratch directory, restores the completion receipt, and rehashes the evidence. It performs no workload operations and uses no Azure services. Cleanup can remove scratch even when the step index is missing and leaves the missing evidence unresolved. Existing completed runs still use their original receipts for verification.

The dispatch command was exercised locally with the actual `recovery` scenario and an interruption injected at closeout. The original index and both saved step receipts verified, scratch was removed, and a second verify produced the same report. Tests also exercised altered receipts, incomplete steps and a scratch symlink.
