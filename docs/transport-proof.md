# MCP streaming and idle-time proof

M04.06 measures whether an approved route delivers MCP progress and heartbeat events in real time through the actual edge, APIM and team runtime. The existing Catalog/Records proof continues to test the older 2025-06-18 lifecycle and JSON responses. This fixture exercises the 2026-07-28 request-scoped stream, which uses a fresh POST after a disconnect. It has no protocol session or Last-Event-ID replay. Test older resumable deployments with an explicit legacy profile if an inventory proves a client needs it. [MCP Streamable HTTP wire specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)

## Verify locally

From the root, use the service test environment with the requirements installed.

```sh
.local/service-tests/bin/python -m unittest discover -s tests -p test_transport.py -v
```

The suite starts real loopback HTTP servers. It runs the fixture application with stubbed auth, uses a challenge control, rejects an intentionally buffered response and rejects a progress notification that belongs to a different request. It joins the actual runtime terminal events for the first call, disconnect and fresh call. Authenticating against Entra and the managed gateway is part of the live run.

## Verify effective SSE settings before probing

The [service-level diagram](../diagrams/milestones/M04.05-sse-configuration.png) shows which Azure resources forward the stream and which settings apply at each boundary.

M04.05 first checks the approved operation inventory and its effective controls. Record the APIM API and operation IDs, the transport modes the operation supports, and the actual ingress hops from client-facing edge to runtime. List JSON and SSE together for MCP operations that negotiate both. A Front Door web or JSON route can appear in the inventory. SSE uses a direct APIM path or a dedicated Application Gateway listener path with private APIM ingress.

| Evidence | Required SSE configuration |
| --- | --- |
| Application Gateway ARM and listener WAF policy | Approved WAF_v2 and exact HTTPS/SNI listener, request buffering and WAF body inspection enabled, response buffering disabled, Prevention mode, and the exact backend APIM TLS host with chain and SNI checks. The buffer setting applies gateway-wide. Review other listeners before changing it. [Application Gateway proxy buffers](https://learn.microsoft.com/en-us/azure/application-gateway/proxy-buffers) |
| APIM effective XML | Export the effective policy for the exact operation, including inherited scopes and expanded fragments. Require explicit `buffer-response="false"` on its single backend `forward-request`. The verifier rejects unresolved inheritance, known response buffering and transformation policies, response caching, Event Hub logging, and response-body expressions. It permits direct request-body access in inbound policy for MCP authorization. [Effective policy and fragments](https://learn.microsoft.com/en-us/azure/api-management/policy-fragments) · [APIM SSE configuration](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events) |
| APIM effective diagnostics | List the diagnostics that actually apply after the API-level overrides. Project the effective Frontend and Backend request and response body byte counts as explicit zero values. Omit inactive global settings after confirming the override. Keep payloads and credential headers out of the evidence. [APIM diagnostic properties](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-diagnostic/create-or-update) |

Save a private binding and a private packet using the [test fixture](../tests/test_verify_sse_path.py) as the field reference. Bind the tenant, operation inventory, exact APIM/runtime and optional Application Gateway IDs, and diagnostic IDs. Keep the timestamped source references and original exports for independent review. The verifier rejects incomplete inventory, mismatched readbacks, unexpected diagnostics and known buffering controls. Use an already-reviewed packet rather than rewriting its policy or log settings to pass the check.

```bash
python3 scripts/verify_sse_path.py \
  --binding "$PRIVATE_SSE_BINDING" --reviewed-binding-sha256 "$REVIEWED_BINDING_SHA" \
  --packet "$PRIVATE_SSE_PACKET" --reviewed-packet-sha256 "$REVIEWED_PACKET_SHA" \
  --out "$PRIVATE_SSE_CONFIGURATION_RECEIPT"
```

The receipt records configuration checks. M04.06 supplies live delivery, idle-time and cancellation evidence from the runtime and client.

## Wire the disposable cloud lane

Start with the [Developer-tier direct gateway deployment](../infra/lab/transport/README.md) for the first paid streaming batch. It isolates transport, delegated identity and log correlation at the lower tier. Use the following Standard v2 path to verify the employee network and WAF separately.

1. After the protected-read gate, attach the fixture to a separately reviewed Standard v2 network run. Apply the budget-first procedure and the $25, $50, and $100 alerts. Follow the [private network runbook](../infra/lab/network/README.md) and verify both endpoint approvals and the public gateway readback. The synthetic streaming deployment needs its own reviewed runtime and route changes.
2. Deploy the shared service image by digest as a separate workload. The entrypoint argument is `services.transport_mcp.app:from_environment()`. Wire `LAB_TENANT_ID`, a distinct `TRANSPORT_APP_ID`, the approved `PUBLIC_CLIENT_ID`, `GATEWAY_CLIENT_ID`, `GATEWAY_PRINCIPAL_ID` and `TRANSPORT_RESOURCE_METADATA`. Approve only delegated `Transport.Probe`, validate the caller and workload audiences, grant the gateway identity the existing narrowly scoped `Gateway.Forward` role on this fixture, and keep the origin reachable only through the approved path. Do not put app secrets or tokens into Terraform inputs. The service exposes a data-free health endpoint.
3. Publish an isolated MCP endpoint that uses the approved resource metadata challenge. Preserve the approved delegated token within its own audience boundary. Pass a separately signed gateway identity token in the existing internal gateway header, replacing any supplied value. Leave response buffering off along the path. Forward `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`. Review the APIM forwarding timeout, edge idle timeout and workloads before selecting test duration. Repeat behind a separately budgeted WAF only if that is the intended client path. [Azure API Management SSE guidance](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events)
4. From the approved runner, use the exact fixture URL. Supply `MCP_TRANSPORT_TOKEN` through the runner's existing secure credential injection method. Choose `--hold`, `--gap-max`, `--first-max` and `--timeout` from the reviewed service targets. The fixture places a heartbeat every half hold period and two progress notifications one hold period apart. Select a duration that spans the idle threshold under test. Use a private output directory.

```sh
umask 077
python3 scripts/transport.py --url "$APPROVED_FIXTURE_URL" \
  --hold 8 --first-max 2 --gap-max 6 --timeout 30 > "$PRIVATE_EVIDENCE/transport.json"
```

The client requires an unauthenticated Bearer resource-metadata challenge and an authorized catalog exposing only the read-only fixture. It checks matching progress tokens, a heartbeat during the quiet interval and a terminal response for the right request. It disconnects a second call during progress and sends a fresh synthetic request. It records request IDs and measured times without saving tokens, response bodies, argument values or session identifiers. Individual case failures keep the run open.

5. Collect terminal events from the approved runtime's Log Analytics workspace. Save the original query result as private evidence. For the legacy Container Apps log table used in the lab, substitute the exact run UTC bounds, resource ARM ID, app and three request IDs. Use the probe's finish time plus 30 seconds as the upper bound and poll again if ingestion is delayed. Keep duplicates in the projection.

```kusto
ContainerAppConsoleLogs_CL
| where TimeGenerated between (datetime(<start>) .. datetime(<finish-plus-30s>))
| where ContainerAppName_s == "<app>" and _ResourceId =~ "<resource-arm-id>"
| extend d = parse_json(extract(@"(\{.*\})$", 1, Log_s))
| where d.event == "transport_probe_terminal"
| where tostring(d.request_id) in ("<first-id>", "<disconnect-id>", "<fresh-id>")
| project app=ContainerAppName_s, resource_id=_ResourceId, event_utc=TimeGenerated,
          event=tostring(d.event), request_id=tostring(d.request_id), outcome=tostring(d.outcome)
```

Save the projected rows as a private JSON array. The verifier requires one terminal event per attempt, with a cancellation for the disconnect and a result for each completed control. It rejects duplicate or contradictory outcomes and a different runtime scope. Review the projection against the original query before accepting the receipt.

Save the separately reviewed timing targets as `timing-targets.json` with private file permissions. For the example probe above, use `{"hold":8000,"first_max":2000,"gap_max":6000,"timeout":30000,"completion_max":18000}`. All values are in milliseconds. The verifier compares the settings to the reviewed targets, reconstructs the idle gaps from recorded event arrivals, and checks first progress, incremental delivery, heartbeat and completion. A timing miss leaves a failed receipt and returns exit code 2. Older receipts can still be joined to runtime events by omitting `--timing-targets`. They provide no timing verdict.

```sh
python3 scripts/verify_transport_runtime.py --probe "$PRIVATE_EVIDENCE/transport.json" \
  --runtime "$PRIVATE_EVIDENCE/runtime-projection.json" --resource-id "$APPROVED_RESOURCE_ID" \
  --timing-targets "$PRIVATE_EVIDENCE/timing-targets.json" \
  --app "$APPROVED_APP" --out "$PRIVATE_EVIDENCE/runtime-join.json"
```

6. Separately record the active gateway and edge policy, verify direct origin refusal, repeat on supported real client paths, and compare longer streaming durations to the service target. Preserve evidence and remove the disposable resources. M04.06 requires a cloud run, a supported client inventory and a joined cancellation receipt from the live runtime.

## Live Developer APIM proof

[Architecture diagram and measured results](../diagrams/milestones/M04.06-live-streaming-proof.png)

Run `eg-c4a27846c38e` completed its direct-path evidence on December 24, 2026 at 20:38 UTC. An Entra MFA session issued the delegated `Transport.Probe` token. ARM readback verified the active API revision, exact operation policy, unbuffered forwarding, and zero message bodies and opted-in headers in the effective APIM diagnostics. The Consumption Container App accepted only the one Developer APIM IPv4 address at ingress. The probe verified the resource metadata, an APIM 401 discovery challenge, and a 403 at the unauthenticated Container Apps origin.

| Timing profile | First progress across completed calls | Longest observed event gap | Complete response |
|---|---:|---:|---:|
| Short | 44–63 ms | 4,059 ms | 16,097 ms |
| Extended | 41–56 ms | 12,096 ms | 48,099–48,118 ms |

For each profile, two complete calls produced correlated JSON-RPC results. A third call closed after its first event. APIM logged HTTP 200 for all six requests, including the two after headers had already been emitted and the client disconnected. The Container Apps terminal events independently recorded `stream_closed_before_result` for both interrupted attempts. The six rows from each source joined through the gateway request ID and the client JSON-RPC ID for the exact active API revision.

The legacy Container Apps table emitted a blank resource ID. The verifier bound those rows through the workspace configured on the run's managed environment, the environment DNS label in the read-back backend URI, the exact app name and per-attempt JSON-RPC IDs. The private packet preserves the Azure-emitted resource ID and the method used to bind the row. Azure CLI serialized APIM HTTP codes as strings, so the collector normalized canonical HTTP codes before checking them. [APIM GatewayLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewaylogs) · [Container Apps Log Analytics schema](https://learn.microsoft.com/en-us/azure/container-apps/log-monitoring)

The first Azure probe stopped with a protocol or timing error before producing a complete receipt. It received no acceptance credit. The subsequent short and extended profiles had independently reviewed timing targets and separate receipts. Each profile was replayed offline against its original request and log projections. The private profile index SHA-256 is `757db688dc8e3552e234b1497a7768d544c95a8d96d652960a9aacb1c9678073`.

Teardown finished at 21:07 UTC. The Container Apps environment stayed scheduled for deletion while the operator started the run-owned APIM deletion independently. Terraform reconciled the four workload roots and the budget, and Entra cleanup retired both test users. Separate inventory verified zero tagged Azure groups or resources and zero active run-owned Entra objects. The billing snapshot at 21:07 UTC showed $8.69 posted before tax across the campaign and $0 in active lab estimates. Azure had returned no posted cost row for this run.

M04.06 remains open for the private WAF path, supported native clients, and their reconnect semantics. The disposable direct probe uses a fresh request ID and nonce on retry, and verifies completed read-only results and server-side cancellation.


## Live private stream identity preflight

In run `eg-6dbd14d4af13`, the identity stage created the scoped Entra app registrations and principal-specific grants in the lab tenant. Subject A completed Entra password rotation and MFA. The probe verified the signed access token's tenant, resource audience, exact authorized public client, user object ID, delegated `Transport.Probe` scope and `Lab.Caller` role at 22:55:05 UTC on December 24. The receipt contains the run, subject alias, verification flag and timestamp. The only Azure resources in the lease were the budget and its resource group. At 23:00 UTC, Terraform verified empty state and Azure confirmed the group was absent. Graph confirmed both synthetic users had been retired, and a separate directory read found zero active run-owned app registrations or service principals. The next evidence gate is a signed call through the deployed private gateway. [Private stream stages](../infra/lab/network/README.md#stage-the-authenticated-private-stream)

## Live private edge prerequisites

On December 24, East US run `eg-0aa59487535b` applied the reviewed `network-edge-support` Terraform plan with all five actual-spend notifications verified. Azure created the dedicated Standard Key Vault, 30-day pay-as-you-go Log Analytics workspace, user-assigned gateway identity and two vault-scoped assignments. Azure Authorization listed Certificates Officer for the temporary issuer and Secrets User for the gateway identity at the exact vault scope.

The issuance script read the enabled certificate from Key Vault, verified the SAN for `eg-0aa59487535b.employee.test`, matched the returned public certificate bytes to the Azure thumbprint, and recorded the versionless secret URI. The private key remained in Key Vault. The lease was quoted at $17.31 for the whole three-hour streaming topology. This run applied only the prerequisite resources. At 21:48:04 UTC Terraform verified empty state, and a separate Azure read confirmed the resource group was absent and both lab subscriptions had zero remaining run resources. Private DNS, WAF certificate retrieval and TLS, traffic through Standard v2 and the runtime log join remain separate live checks. [Runbook](../infra/lab/network/README.md#prepare-run-owned-certificate-and-logging-prerequisites)

## Live employee perimeter

In East US run `eg-8937bbaa5826`, the control reader verified the single Standard v2 APIM instance, both approved private endpoints, the employee HTTPS listener, WAF Prevention with request inspection, response buffering disabled, and the unconditional forwarding rewrite. The outside probe received Azure's network-access-disabled HTTP 403 after resolving the public APIM address. These controls passed independently of the inside request path. The isolated client and access/firewall join must also pass before accepting the live employee perimeter. Azure rejected the Bastion subnet association with `NetworkSecurityGroupNotCompliantForAzureBastionSubnet`. The private VM and DNS resources deployed, but the inside request and WAF access/firewall join did not run. In targeted run `eg-3151dd71e660`, Azure accepted the corrected NSG association with the required platform transit service tags and ports. The validation used only the leased VNet, subnet and NSGs. It deployed no Bastion host, VM, APIM or WAF. The single operator ingress IP and the guest firewall stay scoped. Azure and Terraform verified teardown of the original perimeter group at 22:49:07 UTC and the corrected NSG validation group at 22:39:02 UTC. The follow-up Azure inventory had no active lab resources in either approved subscription. [Bastion NSG rule requirements](https://learn.microsoft.com/en-us/azure/bastion/bastion-nsg) [Service topology and proof runbook](../infra/lab/network/README.md#verify-the-employee-edge)

## Join the private WAF path

East US run `eg-a84756c410e0` passed signed delegated Entra verification before the paid deployment. The active budget verified the $50, $75, $100, $125 and $150 actual-spend alerts. On December 24 at 23:39 UTC, the control readback confirmed private Standard v2 APIM, two approved private endpoints, WAF Prevention, disabled response buffering and the forwarding rewrite. An outside request received the Azure-native 403 for disabled public access. An independent Application Gateway backend health read returned `Healthy`. An inventory confirmed both WAF diagnostic categories route to the approved Log Analytics workspace. These receipts cover the controls and backend health. The private runner and stream receipts determine the end-to-end result.

The pinned Bastion SSH client verified private DNS, the listener certificate and the direct APIM TCP timeout. Two separate HTTPS requests returned 200, an APIM request ID and the expected synthetic Blob result. The marked WAF control returned 403 without an APIM request ID or Blob response. Azure Monitor returned all three exact WAF access records and the terminal block for the configured synthetic rule. The forwarding policy withheld its `matched` assertion for both the clean and synthetic-header requests. The full employee forwarding acceptance remains open. The Azure APIM trace endpoint returned 404 for the trace ID from the probe. The next synthetic replay reports three comparison bits in peer, host and protocol order without exporting the header values.

The same lease deployed the internal Consumption environment and Basic registry, and published the reviewed image digest. The streaming publication stopped at Terraform plan because the AzureRM API diagnostic supplied an Application Insights operation format for an Azure Monitor diagnostic. A separate Azure read found the gateway's built-in `azuremonitor` logger. The corrected private plan binds that logger and defines the API diagnostic through AzAPI with 100% sampling, zero body bytes, empty header lists and client IP logging disabled. The Developer route retains its Application Insights diagnostic. All four transport plan tests passed both with mocked providers and with the installed providers using controlled data-source fixtures. The corrected diagnostic still needs an Azure apply and readback. No private stream ran in this lease. [APIM API diagnostic schema](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-diagnostic/create-or-update?view=rest-apimanagement-2024-05-01)

Azure left the empty Container Apps environment in `ScheduledForDelete` after removing its managed infrastructure group. The operator verified that its lab VNet had no endpoints or subnet associations, removed the empty VNet and retried the environment deletion. The scoped Terraform cleanup then refreshed and reconciled the stale subnet state and verified that the main resource group was absent and managed state was empty at 00:37:12 UTC on December 25. Entra confirmed both synthetic users were inactive and removed their local credential files at 00:34:34 UTC. The independent 00:37:27 UTC inventory found both groups absent, zero tagged lab resources across both approved Azure subscriptions, and zero active run-owned app registrations or service principals. Azure reported $8.69 posted before tax across the campaign and $0 in active estimates. [Azure Container Apps deletion recovery](../infra/lab/network/README.md#prepare-the-private-streaming-runtime)

### Live private diagnostic validation

East US run `eg-d6376266164f` published the protected stream and corrected API diagnostic on one Standard v2 APIM unit on December 25 at 17:55 UTC. A separate ARM readback verified that the diagnostic uses the built-in Azure Monitor logger, samples 100% of requests, disables client IP capture, and records zero body bytes and no message headers. The gateway setting sends resource-specific `GatewayLogs` to the approved Log Analytics workspace.

The pre-probe readback halted before issuing a streaming request. Azure's `2025-01-01` managed-environment API omitted `publicNetworkAccess`. The independent comparison against the exact same environment using `2025-07-01` returned `Disabled` and confirmed its internal VNet setting. The private collector now uses that version and still refuses a missing or enabled public-access field. The direct Developer evidence path retains its prior API version. [Managed Environments ARM readback](https://learn.microsoft.com/en-us/rest/api/resource-manager/containerapps/managed-environments/get?view=rest-resource-manager-containerapps-2025-07-01)

The same lease confirmed outside APIM access returned 403. Two employee reads returned 200 through WAF and APIM. Both readings reported forwarding bits `011`. The host and protocol comparisons passed, and the `X-Forwarded-For` equality comparison failed. The marked WAF control returned 403 before APIM. Azure Monitor matched the two origin reads, the block and its terminal WAF firewall event. The employee peer-header assertion remains open under M04.02.

The disposable environment stayed in `ScheduledForDelete` after its managed infrastructure group disappeared. The scoped recovery removed the verified empty lab VNet and retried the environment deletion. Terraform reconciled the stale network state and recorded the main group absent at 18:35:00 UTC. The independent inventory verified both resource groups absent, no tagged lab resources across the two subscriptions, and no active run-owned applications or service principals. Entra retired both synthetic callers. The 18:35 UTC billing read reported $14.11 posted before tax across the project, no posted charge for this lease, and $0 in active lab estimates. [Container Apps cleanup recovery](../infra/lab/network/README.md#prepare-the-private-streaming-runtime)

The private evidence directory for this lease is `.local/private-stream-identity-eg-d6376266164f/`. The retained projections are:

| Receipt | SHA-256 |
| --- | --- |
| `private-diagnostic-arm-readback.json` | `2c738235fb207e58941eb5ea2ef287da3ccbf7ecbdc6c4a2a71a7c83aa21a8c6` |
| `post-publish-network-readback.json` | `446b777cae8ddb6829778246655be3dbf2b898621a041cca1797710a65251b37` |
| `perimeter-diagnostic-retry-logs.json` | `7901fe7a9681f3bcd8e9b323cff6c95f7470b99541230bdd66e3eec0a1edea91` |

### Live private streaming retry

East US run `eg-d68a92950431` used one Standard v2 APIM unit, one private WAF_v2 gateway, an internal Consumption Container Apps environment and a Basic registry. Azure verified the live actual-spend notifications before apply. The corrected ARM collector verified the exact WAF listener and APIM origin, the private access settings, the approved workspace and the metadata-only API diagnostic. The outside APIM access control returned 403. The separate employee forwarding check again reported `011`, leaving the peer-header assertion open under M04.02.

The private client received 200 from OAuth resource metadata and 401 from the unauthenticated Bearer challenge. Both routes were answered by APIM policies. The next request was the signed JSON `tools/list` readiness call. The client saw no response headers and closed its connection at the 45-second deadline. WAF reported 499 after 44.999 seconds with `ERRORINFO_CLIENT_CLOSED_REQUEST` and an empty backend status. The WAF firewall projection showed matches without a terminal block for this window. The scoped collection returned no matching APIM GatewayLogs or Container Apps console/system records during the sampled window. This leaves the first failing hop undetermined. The tool listing failed before the client sent any SSE calls. [Application Gateway 499 behavior](https://learn.microsoft.com/en-us/azure/application-gateway/http-response-codes#499--client-closed-the-connection)

The delayed runtime projection showed two probe warnings at 19:27:51 UTC, one identified as readiness. Gunicorn started and listened at 19:27:52 UTC, about 14 seconds before the WAF request. The APIM-to-runtime exchange and replica readiness at the instant of the signed call remain unverified. The delayed APIM query still returned no matching GatewayLogs.

Azure removed the Container Apps-managed infrastructure group while leaving the empty environment in `ScheduledForDelete`. The scoped recovery removed the verified empty lab VNet and retried the environment deletion. Terraform refreshed the stale subnet state and verified the main group absent with empty state at 20:09:43 UTC. The independent Azure and Entra inventory verified both groups absent, zero tagged lab resources across both approved subscriptions, and no active app registrations, service principals or synthetic users belonging to the run. [Container Apps deletion recovery](https://learn.microsoft.com/en-us/azure/container-apps/troubleshooting#manually-delete-the-vnet-being-used-by-the-azure-container-apps-environment)

For the next lease, collect a signed JSON readiness result and an explicit APIM log canary before the two timed profiles. Use separate checks for Entra signing metadata, the managed identity token, Container Apps DNS and TLS, and replica readiness. Give the readiness client longer than APIM's 45-second forward timeout so it can record a gateway failure response. Keep the stricter timing profiles for actual stream delivery. Enable gateway diagnostics early or use an approved existing workspace with proven ingestion where available. A diagnostic setting can take up to 90 minutes to begin delivering data. Keep metadata-only capture and avoid holding paid compute solely to await delayed ingestion. [Azure Monitor diagnostic latency](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/diagnostic-settings#expected-latency-after-creating-a-diagnostic-setting)

The private receipts are in `.local/private-stream-identity-eg-d68a92950431/`.

| Receipt | SHA-256 |
| --- | --- |
| `capture-short/configuration.json` | `6a03bd5b2986f2f7b7ddcb4dcaf2fa86c5e161efe54d0f2419896cf459944cc5` |
| `outside.json` | `777762bc9102a80a9594763ac9ac7cc7f930d380a1fba79ff7886981472379f7` |
| `private-failure-evidence-3.json` | `69ff7fa2a4f0c494940ed29a0e04af16a0e09a59a47ddfb943ff252815eb980c` |
| `runtime-system-late.json` | `eddf0a74d805933dc5510de8f8c4ca5e29df83c446b510e496517969a9d9bbc4` |
| `runtime-console-late.json` | `4543311e74dfb718a43c66324d2faebaa96f06bfcb2ac56ddee8b1252148cc0e` |
| `independent-cleanup-inventory.json` | `12f10401ca2670cfb2b1b93266042b156659ee906b18e3adc822e23731b1fb04` |

[Private streaming evidence diagram](../diagrams/milestones/M04.06-private-streaming-evidence.png)

### Live signed caller isolation

Run `eg-748903f3e925` used the same single-unit Standard v2 private service path. The configuration readback, outside 403 and private resource metadata passed. The signed `caller` preflight was the first request that needed Entra JWT validation. The Terraform policy returns 204 immediately after that check, before managed identity acquisition or any Container Apps request. The client received no HTTP response headers before its 20-second limit. The exact WAF marker joined to a 499 with a 20.015-second duration, the expected APIM private endpoint as the routed origin, and a rule match without a terminal block. The APIM query returned no matching GatewayLogs in the observed window. That isolates the first failing scenario to the signed caller path through APIM. The APIM policy step responsible for the timeout remains unconfirmed.

The simultaneous Container Apps readback showed a provisioned, active revision with one replica, still `Activating`. Managed identity, origin health, signed JSON listing and both timed profiles remain open. The running APIM integration NSG allowed outbound TCP 443 to Key Vault and the private endpoint subnet and denied Internet egress. Test whether the gateway can reach the tenant OpenID configuration and signing keys under those effective rules. Compare the current rules with a narrowly scoped, approved Entra HTTPS egress allowance in the same lease. Keep the signed caller policy and WAF path identical for both observations, and preserve the original deny rule, rollback and negative controls. [Standard v2 outbound integration](https://learn.microsoft.com/en-us/azure/api-management/integrate-vnet-outbound) · [APIM JWT metadata configuration](https://learn.microsoft.com/en-us/azure/api-management/validate-jwt-policy) · [Azure network service tags](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview)

The original runner entered teardown when the signed caller preflight failed. The new bounded batch holds the deployment through the planned retry and rollback window. The checked recovery script removed the empty VNet after the Azure-managed group disappeared and retried the stalled Container Apps deletion. Terraform refreshed the stale subnet state and verified empty state at 21:48:22 UTC. Independent Azure and Entra inventory confirmed both groups absent, zero tagged lab resources in the two subscriptions and no active synthetic subjects, applications or service principals. Azure showed $14.11 posted project-wide before tax at 21:48 UTC, no posted charge for this lease, and $0 in active estimates. [Same-lease runbook](../infra/lab/network/README.md#run-the-private-proofs-in-one-lease)

Private receipts are in `.local/private-stream-identity-eg-748903f3e925/`.

| Receipt | SHA-256 |
| --- | --- |
| `private-dependency-preflight.json` | `ca0d2719d7d5eb24ea9f7f9e10431a47b2dae504759fe27b32cd9429defb5b3c` |
| `failed-caller-origin-binding.json` | `6b874a7f523af183ecf46eb7a04f291ea8438bb0bc8cb871c3a7fe55e589cfc8` |
| `apim-outbound-rules.json` | `631d027a2c49f3c447f20652b3824971e71afff28eab2d33951ecace4c172b0c` |
| `runtime-revision-readback.json` | `c4ddfee35d49590ac0dc8ac90d62344c8cfb133f75cd481e859ff13491eecf54` |
| `recovery-request.json` | `5774ca4349660cdf12e42ac1ef6185c4267885d422601366b2196253b0f5c207` |
| `independent-cleanup-inventory.json` | `bc791b89f4a6054e4b0fcfa2328b964f5db41439e23a2113b49a1396985e10f3` |

### Live private SSE proof in one lease

East US run `eg-21d2340d0905` used the private WAF_v2 listener, one Standard v2 APIM unit, outbound VNet integration, an internal Container Apps Consumption app and the Bastion runner. Azure showed public APIM access disabled, and the outside control returned 403. The operator independently read the approved resource-specific APIM GatewayLogs setting while WAF was provisioning, before the tool route existed.

The signed caller baseline timed out before response headers. On the same deployment the runner temporarily allowed TCP 443 from the APIM integration `/27` to `AzureActiveDirectory` while keeping the Internet deny rule. On the first retry, caller validation, APIM managed identity acquisition and APIM-to-Container Apps health each returned 204 from their scoped preflight. The signed client then received the JSON tool list with the reviewed tool and an APIM request ID. GatewayLogs contained the exact caller canary. The client completed both timed profiles through the private WAF and APIM. The runner removed the temporary Entra rule and independently read the disabled canary state. [AzureActiveDirectory service tag](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview)

| Profile | First progress for the two completed calls | Maximum gap | Completed calls | Runtime cancellation |
| --- | --- | --- | --- | --- |
| Short | 23 ms and 42 ms | 4.022 s | 16.023 s and 16.043 s | Observed after the client closed following progress |
| Extended | 35 ms and 38 ms | 12.011 s | 48.045 s and 48.037 s | Observed after the client closed following progress |

Every completed call delivered two progress events and two heartbeats. The evidence matched six distinct request IDs across the client, WAF, APIM and Container Apps, including two `stream_closed_before_result` terminal events. The first collection saw incomplete short-profile rows and rejected the extended WAF timestamps because Azure reported whole seconds. The corrected verifier rounds only the lower WAF time bound down to the start of that second. It still checks the exact marker, listener, approved private APIM address, transaction ID, outcome and upper bound. The same-lease collection reused the original six requests and the unchanged ARM readback. The two final packets also passed independent offline replay against their recorded source hashes. The original batch summary remains intact alongside the reconciled evidence index.

This proves the synthetic Azure private SSE path. Native clients and their reconnect matrix remain open, as does the separate M04.02 forwarded-peer assertion.

Azure finished removing the managed infrastructure group, and the recovery script verified the empty VNet against the saved Terraform destroy plan before removing it. Terraform reconciled the stale subnet reference and verified the lab group absent with empty state at 23:31:26 UTC. The independent 23:31:34 Azure and Entra inventory confirmed both groups absent, zero tagged lab resources in either approved subscription and zero active run-owned Entra subjects, app registrations or service principals. Azure reported $14.11 posted before tax across the project, no posted charge yet for this lease, and $0 in active estimates. The five spend notifications were verified before apply, and no new lease started after teardown.

| Private evidence | SHA-256 |
| --- | --- |
| `gateway-early-diagnostic-readback.json` | `7a5e018af0e80d89a732634f86f979a75d1840e5d72c7c222186d7a0bb2440fd` |
| `stream-batch/baseline_preflight.json` | `ee6121aa9ddeaa7d4a74f1dfcb14c4fe3c3df767b7069e41a82923797faefa9c` |
| `stream-batch/entra_preflight_1.json` | `c224774b7288f9f6c109ed5d3dcbd901c61863ed6307327df5e880b6868837b7` |
| `stream-batch/egress-rolled-back.json` | `b0e18b01c04410e7f8d6268674913bf221ee3cc66973980cc7ce5811d6375f7f` |
| `reconciled-batch-evidence.json` | `0b17811a4e0f0aa0670b033636b964b56718e7bdef939057fade4c80aceee42f` |
| Short `path-verified.json` | `a075b04416ebc9ae259698919def906187e2d6a8ab40fd267d450f379d9c13a0` |
| Extended `path-verified.json` | `df681b0b6d858826d3349e004b3fb75eba3728e51b0ca6ee0f551f3655b67920` |
| `recovery-request.json` | `4b5c24fad00cc3d4c9b59fc8276807ddd909fd2c283fef3397ae0bc63dc003ba` |
| `independent-cleanup-inventory.json` | `35460f841d76d264dbc459398740ca91171576710ac075f443b73752a7670503` |

### Private streaming join contract

The direct Developer lab used unmarked calls. For the employee path, the probe adds a single `edge_stream` query parameter to each of the three read-only tool calls. The value is the same random JSON-RPC request ID used in that call's body. APIM's backend rewrite must drop unmatched query strings, as it does on the disposable operation. The anonymous challenge and tool listing stay unmarked.

| Source | Exact join and policy checks |
|---|---|
| Application Gateway WAF v2 | Match `OriginalRequestUriWithArgs` on the approved gateway, listener, hostname and WAF policy. Verify Prevention mode, HTTPS, the reviewed APIM private endpoint address, and the attempt window. Retain the unique `TransactionId` without the caller IP. |
| API Management Standard v2 | Match the same query marker in the gateway URL and the APIM response request ID to `CorrelationId`. Verify the approved operation, API revision, method and outcome. |
| Azure Container Apps | Match the JSON-RPC request ID and the APIM request ID to the terminal event in the bound workspace. Require the early-close event for the disconnected request. |

After the private streaming route and trusted listener are in place, use the existing TLS-verified probe from the approved inside host. Supply the approved fixture bearer in `MCP_TRANSPORT_TOKEN` and the exact OAuth resource metadata URL advertised on that listener.

```bash
python3 scripts/transport.py --url "$EMPLOYEE_STREAM_URL" --expected-metadata "$EMPLOYEE_METADATA_URL" \
  --require-apim-correlation --mark-edge-attempts --hold 8 --first-max 8 --gap-max 6 --timeout 45 \
  > "$PRIVATE_EDGE_PROBE"

python3 scripts/collect_edge_stream_access.py --run "$RUN" --probe "$PRIVATE_EDGE_PROBE" --out "$PRIVATE_EDGE_ACCESS"
```

Use a private output directory and a restrictive umask. Run the WAF collector in the budgeted lab before teardown. It reads the exact workspace from the reviewed edge-stage input and verifies the Azure diagnostic setting before querying. Retain the sanitized APIM and Container Apps projections from the same attempt window. For the APIM URL projection, preserve the exact synthetic query marker and the reviewed APIM host. [WAF access log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwaccesslogs) · [APIM gateway log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewaylogs)

Use the path verifier invocation below and add `--edge-access "$PRIVATE_EDGE_ACCESS"`. In the binding, set `url` to the employee HTTPS endpoint, `gateway_url` to the configured APIM URL for the same path, and `edge_backend_ipv4` to the approved APIM private endpoint read from the network stage and verified by the network owner. Include the WAF projection digest under `source_sha256.edge_access`. The offline result carries distinct WAF transaction IDs for all three requests.

The WAF marker and join passed the local rehearsal. The Standard v2 deployment still needs the protected streaming route and private runtime attached to the budgeted edge topology, followed by live WAF and supported-client tests.

## Join the client, APIM and runtime

The [sequence diagram](../diagrams/milestones/M04.06-stream-correlation.png) shows the two request identifiers and the three stream outcomes validated by this proof.

For the disposable Developer path, the [two-phase Azure collector](../infra/lab/transport/README.md#sequence-the-short-cloud-run) binds the ARM policy and diagnostics before the probe. It compares a second readback before querying the two log sources. It uses the run's exact resources, attempt IDs and UTC window and exports only the fields used by the verifier. The policy readback applies to the self-contained operation in this fixture. The manual instructions below also describe the separate private edge path.

[Azure service and trust-boundary diagram](../diagrams/milestones/M04.06-transport-evidence-collector.png)

| Hop | Identity or evidence boundary | Fields pinned to the run |
|---|---|---|
| 1 · Collector to Azure Resource Manager | Lab operator with Azure resource read access | Operation ARM ID, active API revision, policy XML, effective diagnostics, Azure Monitor workspace |
| 2 · Client to APIM | Entra access token for the transport API, delegated `Transport.Probe` scope, approved OAuth client | JSON-RPC `id` and returned `X-MCP-Request-Id` |
| 3 · APIM to Container Apps | APIM managed identity with `Gateway.Forward`, independently validated caller token | APIM-generated `X-Transport-Gateway-Request-Id` and expected caller audience |
| 4 · Container Apps to Azure Monitor | Diagnostic connection on the run's managed environment | `request_id`, `gateway_request_id`, terminal outcome |
| 5 · Collector to Azure Monitor | Lab operator with query access on the bound workspace | APIM `CorrelationId`, operation, revision, HTTP outcome and the matching runtime event |

Illustrative runtime projection for a disconnected stream. The collector joins the two identifiers with the probe receipt and APIM log entry.

```json
{
  "event": "transport_probe_terminal",
  "request_id": "51ad572589e84266944df9a3415c0767",
  "gateway_request_id": "bc452ea0-f3a6-4191-bb8a-636d60856fe5",
  "outcome": "stream_closed_before_result"
}
```


On the isolated streaming operation, place these policies in the corresponding sections of the effective policy. The existing gateway identity policy supplies the separately signed workload token. APIM replaces both correlation header values with its own request ID. The Container Apps fixture validates the gateway token before using the private header and logs only the JSON-RPC request ID, gateway request ID and terminal outcome.

```xml
<!-- inbound, before sending the request to Container Apps -->
<set-header name="X-Transport-Gateway-Request-Id" exists-action="override">
  <value>@(context.RequestId.ToString())</value>
</set-header>
<!-- outbound, on the streaming response -->
<set-header name="X-MCP-Request-Id" exists-action="override">
  <value>@(context.RequestId.ToString())</value>
</set-header>
```

Run the approved client command with `--require-apim-correlation`. It requires one valid APIM ID per streaming response and records an attempt-specific UTC window. Retain the URL used by the client. When Application Gateway rewrites Host, its client-facing URL can differ from the APIM URL that Azure logs. The binding records both explicitly.

In the approved Log Analytics workspace, query the exact APIM resource and the three gateway request IDs from the client receipt. Retain duplicate rows. Project only these fields for the gateway evidence.

```kusto
ApiManagementGatewayLogs
| where TimeGenerated between (datetime(<start>) .. datetime(<finish-plus-30s>))
| where _ResourceId =~ "<apim-arm-id>"
| where tolower(CorrelationId) in ("<first-apim-id>", "<disconnect-apim-id>", "<fresh-apim-id>")
| project gateway_request_id=tolower(CorrelationId), resource_id=_ResourceId, api_id=ApiId,
          operation=OperationId, api_revision=ApiRevision, method=Method, url=Url, event_utc=TimeGenerated,
          response_status=ResponseCode, backend_status=BackendResponseCode
```

Add `gateway_request_id=tostring(d.gateway_request_id)` to the existing runtime projection. Bind the approved Container App resource ID and the actual log resource scope. Some Container Apps queries project the managed environment ARM ID as `_ResourceId`; in that case bind the environment and verify the app name alongside it. [APIM gateway log columns](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewaylogs)

Use the [fixture](../tests/test_verify_transport_path.py) as the field reference for the binding. Pin the six evidence artifact hashes in `source_sha256` using the input names `probe`, `gateway`, `runtime`, `timing`, `configuration`, and `configuration_binding`. Save each file privately.

```bash
python3 scripts/verify_transport_path.py \
  --binding "$PRIVATE_PATH_BINDING" --reviewed-binding-sha256 "$REVIEWED_PATH_SHA" \
  --probe "$PRIVATE_PROBE" --gateway "$PRIVATE_GATEWAY_PROJECTION" \
  --runtime "$PRIVATE_RUNTIME_PROJECTION" --timing "$REVIEWED_TIMING_TARGETS" \
  --configuration "$PRIVATE_SSE_CONFIGURATION_RECEIPT" \
  --configuration-binding "$PRIVATE_SSE_BINDING" --out "$PRIVATE_PATH_RECEIPT"
```

This check verifies the APIM operation and revision, the previously reviewed SSE topology, all three gateway IDs, the runtime's cancellation, and the timing thresholds. The fixture exercises the join. Crediting the Azure path requires original logs and client evidence from the live run, including the cancellation response and one successful synthetic result from each complete attempt.
