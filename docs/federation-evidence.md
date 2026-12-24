# Reconcile the two-gateway replay

Prove that a central platform team and a federated domain team enforce the same tool contract on independently operated gateways. Microsoft Foundry, Copilot Studio and Codex desktop each make three calls through each gateway. Reader can look up the approved model repository, Reader is denied search before the backend and Analyst can search. The 18 primary cases should represent 12 successful requests and six refusals. The backend must independently record one arrival and completion for each grant and zero arrivals for each refusal.

The federation Terraform uses a named `hf-lab` backend and the endpoint dictionary accepted by this APIM preview deployment. The handoff and API Center verifiers read both the API and its exact named backend before accepting the origin. Both routes still need a live federated replay.

## Prepare the run

1. In the lab, use Post Proof Development for the platform gateway and Local Missions Development for the domain gateway. The initial region is East US for both, subject to live SKU availability and the reviewed cost estimate. Apply the verified $25, $50, and $100 actual-spend notifications and the per-run estimate review before starting billable resources. Use exercise-scoped registrations, identities, and endpoints. Check and document owner, tenant, subscription, region, expiry, policy revision, diagnostics and cleanup through the [lab runbook](../plans.md#b1-lowest-cost-live-proof-target-commands).
2. Record the actual APIM resource IDs, expected token audiences, OAuth client IDs and distinct connection references for the six client and gateway combinations. A native application may reuse an OAuth client ID while targeting separate gateway connections. Obtain approved Reader and Analyst identities with different object IDs. Verify role assignment and token audience in fresh sessions, plus reachability to both explicitly approved gateway routes. Sign in with the client being tested. A desktop bridge may carry Codex desktop traffic if both the desktop session and the corresponding bridge call are evidenced.
3. Treat authentication, MCP initialization and discovery as setup. Preserve them privately if needed. Trigger the tool cases from the plan, use a new APIM request and case reference per attempt, and preserve the selected primary attempt and all retries. Export the raw client outcome, exact APIM authorization decision and HTTP span, and independent backend counter per request. Keep time-bounded and scope-bounded collection receipts and document late sources or unresolved joins.

## Deploy the fixture using the budget-checked runner

Use a different run alias and Terraform state per subscription. Set `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` to the approved UUIDs. For each run, complete and verify the existing [budget foundation](../plans.md#b0-plan-and-verify-the-azure-budget-foundation). Bind a dated `apim-developer-mcp` estimate using `protected_stage.py bind-cost`. The runner verifies the live $25, $50, and $100 actual-spend alerts before every stage and requires a fresh saved plan digest for each apply.

| Order | Stage | Approved input |
| --- | --- | --- |
| 1 | `federation-identity` | Private JSON with `actors` and `clients` from the [identity root](../infra/identity/federation/README.md) |
| 2 | `federation-gateway` | Uses the verified resource registration output. Creates one Developer APIM unit with default denial and scoped diagnostics. |
| 3 | `federation-runtime` | Private JSON with `image_publisher_id` and `audit_reviewer_id`. Creates the storage, registry and Container Apps foundation. |
| 4 | Image preparation | Run `python3 scripts/protected_artifacts.py --run "$RUN" --federation --json`. Builds Linux AMD64, pushes only to the run-owned registry and saves its verified digest. |
| 5 | `federation-publish-runtime` | Uses the immutable image receipt, resource audience and approved gateway identity. |
| 6 | `federation-publish-gateway` | Uses the run-owned runtime origin and approved client registrations. Publishes the exact `hf-lab/mcp` route. |

For each Terraform row, run `protected_stage.py plan --run "$RUN" --stage "$STAGE"` and add `--inputs "$PRIVATE_JSON"` where listed. Review the exact resource addresses and plan scope. Then run `protected_stage.py apply --run "$RUN" --stage "$STAGE" --plan-sha256 "$REVIEWED_PLAN_SHA256"`. Use Python 3.11+ with the repository dependencies for artifact preparation and source readback. The publication stages accept no arbitrary image or origin overrides.

Foundry custom OAuth passthrough and Copilot Studio manual OAuth can supply the exact redirect only after the native connection is configured. Bootstrap those web clients without a redirect when necessary. After the gateway URL is published, configure each native connection with the app ID, scoped Entra authorization and token URLs, and `api://<resource-app-id>/Mcp.Invoke`. Use the owner's secure workflow for any confidential credential. Copy the exact callback issued by each product into private JSON such as `{"callbacks":{"foundry":"https://…","studio":"https://…"}}`, with entries only for previously unbound hosted clients. Plan and apply stage `federation-callbacks` after reviewing that it updates only those initially empty web redirect lists. Retain fresh sign-in and connection receipts. A platform-generated callback is a browser handoff when an approved connector API is unavailable. [Microsoft Foundry custom OAuth](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/mcp-authentication) · [Copilot Studio MCP onboarding](https://learn.microsoft.com/microsoft-copilot-studio/mcp-add-existing-server-to-agent)

After exporting evidence, run `python3 scripts/protected_stage.py cleanup --run "$RUN"` for each run. The runner detaches the federation route, deletes the runtime and gateway, removes the run-owned Entra grants and registrations, then verifies the disposable budget foundation and group are gone. Repeat the Graph role readback after provisioning the gateway and preserve its private receipt.

## Prepare the two-gateway replay

After deploying both routes and configuring the approved native connections, make a private `connections.json` object with `platform` and `domain` keys. Under each gateway use `foundry`, `studio` and `codex-desktop` keys with `client_id` and `connection_ref` only. A reference identifies the connection from the native surface. Keep credentials out of it.

```sh
python3 scripts/federation_handoff.py prepare --platform-run "$PLATFORM_RUN" --domain-run "$DOMAIN_RUN" \
  --connections "$CONNECTIONS_JSON" --out-dir "$HANDOFF_DIR"
python3 scripts/scenario.py federation plan --bindings "$HANDOFF_DIR/bindings.json" --out "$PLAN_JSON"
```

The handoff checks both active leases, subscription and budget readbacks, one Developer unit and its dedicated identity per route, exact run-owned route and backend IDs, the approved client registrations, Entra grants and the live MCP policy against Terraform state. It checks readiness at the verified origin and sends one anonymous initialization request to each exact APIM endpoint, requiring HTTP 401. Save this control separately from the 18 real client cases. The initial output includes private `bindings.json` and a `pair.json` receipt. Policy and route readback use the Azure management APIs. [APIM policy readback](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-policy/get?view=rest-apimanagement-2024-05-01) · [MCP resource API](https://learn.microsoft.com/azure/api-management/manage-mcp-servers-rest-api)

The same handoff reads the run's regional workspace, its Application Insights component, APIM logger, API diagnostic and gateway diagnostic setting. It requires W3C correlation, the reviewed fixed sampling level, zero captured body bytes, zero captured headers and disabled client IP collection. It also checks that the gateway sends `GatewayLogs` to the approved workspace using resource-specific tables, with no additional diagnostic destination on the run's gateway. These checks prove configuration. Reconcile exact emitted request rows with the independent collector after the run. [APIM API diagnostic settings](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-diagnostic/get?view=rest-apimanagement-2024-05-01) · [Azure Monitor diagnostic settings](https://learn.microsoft.com/en-us/rest/api/monitor/diagnostic-settings/list?view=rest-monitor-2021-05-01-preview)

Run the native client cases and record the attempt envelope specified below. Leave at least two minutes between the last gateway decision and the end of the backend collection window. Once the window has ended, derive both collection configurations from the prepared receipt.

```sh
python3 scripts/federation_handoff.py window --pair-dir "$HANDOFF_DIR" --out-dir "$COLLECTION_DIR" \
  --start "$START_UTC" --end "$END_UTC"
```

Use `$COLLECTION_DIR/azure.json` and `$COLLECTION_DIR/backend.json` for the Azure and backend collectors respectively. After both complete, assemble and verify the matching source receipts in the same protected evidence directory.

```sh
python3 scripts/federation_handoff.py assemble --bindings "$HANDOFF_DIR/bindings.json" \
  --attempts "$ATTEMPTS_JSON" --azure "$AZURE_RECEIPT_JSON" --backend "$BACKEND_RECEIPT_JSON" \
  --out "$BUNDLE_JSON"
python3 scripts/federation_native.py --pair-dir "$HANDOFF_DIR" --source-dir "$PRIVATE_NATIVE_SOURCES" \
  --settings "$NATIVE_SETTINGS_JSON" --invocations "$NATIVE_CALLS_JSON" \
  --bundle "$BUNDLE_JSON" --out "$NATIVE_RECEIPT_JSON"
python3 scripts/scenario.py federation verify --bindings "$HANDOFF_DIR/bindings.json" \
  --bundle "$BUNDLE_JSON" --native-receipt "$NATIVE_RECEIPT_JSON" --out "$REPORT_JSON"
```

The assembler checks the exact file digests and source completeness before reconciling and producing a single bundle. Preserve the original receipt files for independent review. The handoff and assembly have offline tests. This workflow still needs two deployed lab gateways and real native connections.

## Confirm the native connection and invocation evidence

Configure each native surface against the exact published URL in the handoff. Foundry uses its project connection with OAuth identity passthrough. Copilot Studio uses the approved OAuth 2.0 connection and a per-user sign-in. In Codex desktop, record the configured MCP server and the desktop session. If a bridge is needed, retain the desktop invocation and the distinct bridge receipt that carries the same case and request IDs. Use separate Reader and Analyst sessions on every surface. Retain the settings and invocation evidence through the product API where supported, or through the approved browser or desktop workflow. Keep temporary consent URLs, tokens and credentials out of evidence. [Foundry authentication](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/mcp-authentication) · [Copilot Studio MCP OAuth](https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-add-existing-server-to-agent) · [Codex MCP configuration](https://developers.openai.com/codex/mcp)

| Private projection | Required fields |
| --- | --- |
| `settings`, one row per surface and gateway | `route`, `surface`, `endpoint`, `tenant_id`, `client_id`, `connection_ref`, `auth_mode` set to `delegated-oauth`, exact `scope`, `observed_utc`, and `source`. Use `runtime` equal to `foundry-agent-service`, `copilot-studio-agent`, `codex-desktop-native`, or `codex-desktop-with-bridge` as applicable. Read the settings during the verified handoff lease. |
| `invocations`, one row per primary attempt | `slot`, `request_id`, `case_ref`, `actor_id`, `client_id`, `connection_ref`, `session_ref`, `runtime`, `protocol_result`, `invoked_utc` and `source`. Include `agent_ref` and `model_ref` only where observed. For a bridged desktop call also supply `bridge_source`, `bridge_case_ref`, and `bridge_request_id`. |
| Each source reference | Object with `file` naming a protected evidence basename under `--source-dir`, and `sha256` from the reviewed artifact. Use separate settings and runtime artifacts. A bridged call requires its own independent bridge artifact. |

Run `federation_native.py` with only `--settings` to review the six native connection configurations before collecting matrix evidence. Add the invocation projection and assembled bundle for the final 18-call review. The verifier checks the native session, approved caller, OAuth connection and exact APIM request and case IDs. It flags a shared session across two test actors and rejects a protocol harness in place of a native runtime. The final lab matrix verifier reports incomplete native evidence without the matching receipt. The hashed source still needs independent review to confirm what its original portal, desktop or runtime evidence establishes.

## Review independent Azure release and investigation access

Use the same approved subscription and tenant variables as the staged federation runs. Create a private access binding with `tenant_id` and `routes` containing `platform` and `domain`. For a subscription-only check, specify `subscription_id` for each. For the complete assignment review, add each published `run`, its approved `release_principal` object ID, and its approved `investigator_principal` object ID. Use distinct release principals and independent investigator access. These are Azure RBAC principals and can differ from the OAuth clients used to call MCP.

```sh
umask 077
python3 scripts/federation_access.py --binding "$PRIVATE_ACCESS_BINDING" \
  --approved-binding-sha256 "$REVIEWED_ACCESS_BINDING_SHA256" --out "$NEW_PRIVATE_ACCESS_RECEIPT"
```

For published routes, the script examines the exact APIM policy, regional Log Analytics workspace and execution ledger. It checks both release and investigator identities against both subscriptions and distinguishes unconditional matching role assignments, conditional assignments, source errors and no visible grant. The role inventory uses the transitive Azure RBAC query for approved principal IDs. Review inherited assignments, PIM activation, deny assignments and local data access before declaring effective rights. [Azure RBAC list filters](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-list-rest) · [Monitor Logs access modes](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access)

To check independent Terraform ownership, pull each gateway state from its separately authenticated and approved workspace to a private file with `terraform state pull`. Pass both snapshots using `--platform-state` and `--domain-state`. The verifier requires distinct state lineages and exact gateway and workspace IDs under each subscription. It exports only hashes and serial numbers for that comparison. Retain the owning pipeline's provider alias, backend association and access attestations as additional evidence. State files may contain secrets and stay in protected storage. [Terraform state pull](https://developer.hashicorp.com/terraform/cli/commands/state/pull)

Have each release operator prove their permitted deployment and verify that a cross-subscription release is refused through the authorized entitlement test. Have each investigator retrieve one exact local event and backend ledger row and exercise a scoped refusal in the other subscription. Capture the identity, exact resource, result and timestamp through the appropriate approved workflow. An empty role listing stays an inventory observation until the independent controls run. Use the workspace's resource-context and table access settings when reviewing the Log Analytics test. [Check Azure role access](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-list-portal)

## Verify the versioned MCP discovery contract

Use the same pinned container artifact and the [reviewed federation tool contract](../schemas/federation-tools-v1.json) on both gateways. Build a new live handoff after changing either route. The handoff binds the exact subscription, disposable HTTPS hostname, policy revision and lease. With an approved Reader token for the selected route and OAuth client, use `federation_contract.py` to check initialization and capture the tool inventory. Load `LAB_MCP_TOKEN` using the approved private credential broker separately for each invocation. The tool preserves hashes of pagination cursors and projects tool schema fields. Keep the captures private. These protocol discovery calls are setup evidence outside the 18 native-client cases. [MCP tool discovery](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

```sh
python3 scripts/federation_contract.py capture --pair-dir "$HANDOFF_DIR" --route platform \
  --client codex-desktop --out "$PLATFORM_DISCOVERY"
python3 scripts/federation_contract.py capture --pair-dir "$HANDOFF_DIR" --route domain \
  --client codex-desktop --out "$DOMAIN_DISCOVERY"
python3 scripts/federation_contract.py verify --pair-dir "$HANDOFF_DIR" \
  --platform "$PLATFORM_DISCOVERY" --domain "$DOMAIN_DISCOVERY" --out "$CONTRACT_RECEIPT"
```

Compare the protocol version, exact tool names and both schema digests. A missing page, repeated cursor, unknown tool or changed schema stops verification. The capture verifies the run-owned origin against Azure immediately before using credentials. After successful discovery through APIM, it sends an MCP initialization request to the exact origin with the same delegated Reader token and without the gateway workload token. The capture requires HTTP 403 with an empty response. That evidence checks the authentication boundary at the origin. Azure private ingress remains a separate networking proof. To include registration evidence, pass `--catalog-receipt` from the passthrough publication procedure below. The conformance check compares exact APIM sources, two distinct deployments, the source policy digest and the same tool digest. The earliest applicable lease controls expiry.

### Register the two passthrough deployments in API Center

Use the `catalog-free` stage to create the reviewed disposable API Center, then use the registration script with a current two-gateway handoff. Supply a private owners file that maps `platform` and `domain` to separate objects containing `owner`, `support` and `apim_revision`. Use the actual current APIM revision string for each route. The script checks the exact passthrough API, HTTPS endpoint, backend origin, Streamable HTTP route and raw policy digest. It publishes only the gateway URL and reviewed contract metadata. The definition is a versioned schema reference for this pilot. [APIM passthrough resource](https://learn.microsoft.com/en-us/azure/api-management/manage-mcp-servers-rest-api) · [API Center MCP registration](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server)

```sh
python3 scripts/federation_catalog.py plan --run "$CATALOG_RUN" --pair-dir "$HANDOFF_DIR" \
  --owners "$PRIVATE_CATALOG_OWNERS" --out "$PRIVATE_REGISTRATION_PLAN"
python3 scripts/federation_catalog.py apply --run "$CATALOG_RUN" --pair-dir "$HANDOFF_DIR" \
  --owners "$PRIVATE_CATALOG_OWNERS" --reviewed-plan "$PRIVATE_REGISTRATION_PLAN" \
  --plan-sha256 "$REVIEWED_PLAN_SHA256" --out "$NEW_PRIVATE_CATALOG_RECEIPT"
```

Review the printed plan digest before the scripted create. Existing target assets or environments stop creation. The script preserves unrelated inventory and retains a start receipt if Azure returns an uncertain result. Use `verify` with the same inputs and a new output path to check completed registrations without additional writes. If the creation was partial, reconcile the exact started run and use its scoped teardown. Record portal reader visibility separately. Retire leased definitions and their advertisements with the disposable API Center during cleanup. The receipt uses the earliest gateway or catalog expiry.

### Verify an independent rollback

1. Keep the known-good handoff and a verified `conformance.json` with both catalog deployments. Publish a reviewed policy update on the selected gateway with a new audit policy revision and the same versioned tool contract. Use the guarded publisher so a managed hold survives. For a guarded publication, pass `--platform-policy-plan` and `--platform-policy-receipt` to handoff preparation for the platform route, or the equivalent `--domain-...` flags for the domain route. The handoff checks the exact applied policy digest and extracts the revision from the reviewed decision and error audit policies.
2. Prepare the before-rollback handoff, repeat conformance and record one successful Reader lookup from the same approved client surface on each gateway. Use the existing Azure and backend collectors for these two attempts. They are separate from the 18-case matrix. Keep `attempts.json`, `azure.json`, `backend.json` and `conformance.json` beside the phase's `bindings.json` and `pair.json`.
3. Restore the prior policy on the selected gateway through the guarded publisher. Prepare the after-rollback handoff, recheck API Center without replacing the deployments and repeat conformance and both Reader lookups. Save the one scoped rollback apply receipt. The independent reviewer exports Azure Activity for both exact policy resource IDs from the first before-phase call through the last after-phase call. Record `policy_resources`, `start`, `complete_through`, and `source_ref` and include all `successful_policy_changes` with `resource`, `operation`, `operation_id`, `actor_object_id` and `utc`. Preserve the source export and verify its completeness before recording the cutoff. [APIM Activity logs](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-use-azure-monitor#activity-logs)

```sh
python3 scripts/federation_rollback.py --route "$ROLLBACK_ROUTE" --client "$APPROVED_CLIENT" \
  --publisher "$RELEASE_PRINCIPAL_OBJECT_ID" --known "$KNOWN_GOOD_PHASE" \
  --before "$BEFORE_PHASE" --after "$AFTER_PHASE" --applied "$ROLLBACK_APPLY_RECEIPT" \
  --activity "$INDEPENDENT_ACTIVITY_PROJECTION" --out "$NEW_PRIVATE_ROLLBACK_REVIEW"
```

The verifier checks the canonical prior policy on the restored route and the exact raw policy and revision on the untouched peer. It requires unchanged catalog deployments, tool contract, caller bindings, regional telemetry destinations and a successful ledger-backed call on both gateways before and after rollback. Raw policy hashes independently bind the guarded write and resulting source readback. Confirm the Activity export and the operator's isolation before accepting the live gate.

## Run the planner and verifier

Use a protected, pre-existing directory such as `.local/federation/<run>` for the inputs and outputs. Create a private binding JSON object with the following keys.

| Key | Required value |
| --- | --- |
| `environment` | `lab`, `corporate` or `synthetic` |
| `tenant_id` | Verified Entra tenant UUID |
| `actors` | Object with `reader` and `analyst` user object IDs |
| `gateways` | Object with `platform` and `domain` entries |
| Each gateway entry | `subscription_id`, full APIM `resource_id`, `policy_revision` (lowercase SHA-256), `counter_source` (approved backend recorder alias), `audience`, and `connections` (object with `foundry`, `studio`, `codex-desktop` entries, each with an OAuth `client_id` and a private `connection_ref`) |

```sh
python3 scripts/scenario.py federation plan --bindings "$BINDINGS_JSON" --out "$PLAN_JSON"
python3 scripts/scenario.py federation verify --bindings "$BINDINGS_JSON" \
  --bundle "$BUNDLE_JSON" --native-receipt "$NATIVE_RECEIPT_JSON" --out "$REPORT_JSON"
```

Review the plan before invocation. These commands generate and reconcile evidence locally. The verifier rebuilds the expected matrix from the binding JSON and includes its digest so reviewers can compare it with the plan. Keep the raw exports under their owning workspace policy. Use private artifact references in the receipt entries with no bearer credentials, query tokens, raw prompts or payloads.

## Collect the Azure gateway receipts

After the client attempts have request IDs, use the existing lab Azure CLI sign-in and export the approved tenant as `LAB_TENANT`. Set `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` to the respective approved subscription UUIDs. Create a private collection JSON object with `start`, `end` (UTC, a past window covering both runs and no more than two hours), and `routes` with `platform` and `domain` entries. Each route entry has its Application Insights ARM resource ID in `insights_id` and its Log Analytics workspace ARM resource ID in `workspace_id`. Pass an initial bundle with environment `lab` and the recorded `attempts`.

```sh
python3 scripts/scenario.py federation collect-azure --bindings "$BINDINGS_JSON" \
  --bundle "$ATTEMPTS_JSON" --collection "$COLLECTION_JSON" --out "$AZURE_RECEIPT_JSON"
```

The collector verifies both subscription accounts, reads the bound workspaces and their Application Insights links, and queries three Azure Monitor tables by the approved resources, time range and exact APIM request IDs. It matches policy decisions to HTTP spans and independent APIM transport records. Preserve the query results and gaps. Exit code 2 with an output file means at least one source or request could not be proven. Once telemetry arrives, run against a new output path to preserve the original result. Copy the normalized `gateway` array into the private verification bundle after review. The backend counter and client sessions need their own receipts. When Azure emits native MCP dimensions in AppRequests, the collector retains the tool, operation, reported client, protocol version, duration and a hash of the MCP session ID. It rejects a conflicting tool or operation and never exports the raw MCP session, arguments, or results from those dimensions. Missing native fields remain a coverage gap. [APIM MCP dimensions](https://learn.microsoft.com/en-us/azure/api-management/monitor-mcp-servers) [Workspace linkage](https://learn.microsoft.com/azure/azure-monitor/app/separate-resources) · [APIM resource log schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/ApiManagementGatewayLogs) · [HTTP span schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AppRequests)

The [federation APIM policy](../infra/lab/protected/federation-policy.xml.tftpl) emits `audience` from the validated caller token, `argumentsSha256` from the observed normalized JSON, and the reviewed `policyVersion`. This includes the Reader search denied before forwarding. It also emits separate transport and early-error events with request IDs and HTTP status. Authentication failures may have a route tenant and no verified caller. The collector retains these events separately from tool authorization and backend execution. The collector leaves legacy Observable-MCP events without these fields unresolved. The APIM policy echoes the request and case references in response headers. The denied response body and successful fixture tool content also carry those identifiers for clients that hide headers. Record the client session and actual result separately.

## Deploy and read the independent backend ledger

The [optional runtime Terraform configuration](../infra/lab/runtime/federation.tf) deploys the synthetic MCP origin separately in each disposable subscription. It reuses that run's Consumption container environment, immutable image, and storage account. The container uses a dedicated managed identity and table-scoped data access. The independent reviewer gets table read access. Keep the existing protected-record runtime off for this specific tool matrix unless already needed by a separately costed test.

After preparing and reviewing the two lab foundations under the cost and budget controls, supply the runtime's `federation` object with the image digest, Entra resource application ID as `audience`, approved public and hosted OAuth client IDs as `clients`, and the dedicated gateway managed identity's application and object IDs. Use the `federation_backend` Terraform output to bind the origin and exact table. The APIM route must request its own `Gateway.Forward` token for the fixture audience, inject it in `X-Catalog-Gateway-Authorization`, overwrite `X-MCP-Request-ID` with the APIM request ID, and preserve the approved caller bearer token for separate backend authorization. Exercise the gateway-to-origin path before running all client cases. The origin returns synthetic GPT-2 catalog content and does not query Hugging Face. Retain the distinction between this case matrix and the real external backend evidence.

The [APIM Terraform configuration](../infra/lab/protected/federation.tf) enables the `hf-lab` passthrough route once that origin exists. In each APIM root, set the verified federation resource registration values through `catalog_app_id`, `catalog_principal_id`, and `catalog_gateway_role_id`, and choose an approved CLI registration for `public_client_id`. Keep `catalog_origin` null for this proof. At publication, give the `federation` input the runtime output `origin` and the same approved `client_ids` as the fixture. The `federation_route` output gives the endpoint, bound audience, revision, and diagnostics IDs needed for the collector. This path uses the documented Streamable HTTP MCP passthrough resource and APIM policy expressions. [APIM MCP resource](https://learn.microsoft.com/en-us/azure/api-management/manage-mcp-servers-rest-api) · [APIM policy expressions](https://learn.microsoft.com/en-us/azure/api-management/api-management-policy-expressions)

The existing guarded protected-record runner creates `Catalog.Invoke` and `Lab.Caller` for its separate proof. The [federation identity root](../infra/identity/federation/README.md) provisions `Mcp.Invoke`, distinct user roles `Mcp.Reader` and `Mcp.Analyst`, and workload role `Gateway.Forward` with separately registered, user-scoped clients. Use the guarded federation stages below for this profile. Confirm each native connector's OAuth configuration separately. During live validation, confirm APIM creates one policy receipt per tool call, the caller and workload tokens arrive in separate headers, a Reader search leaves no origin arrival, and neither diagnostic route collects token or payload bytes.

Use a private backend collection JSON object with UTC `start`, `end` and `routes`. Each route needs the Terraform `table_id` and the same `counter_source` as the matrix binding. Close the evidence window at least two minutes after the gateway decisions, and pass the exact attempts file previously passed to the Azure collector.

```sh
python3 scripts/scenario.py federation collect-backend --bindings "$BINDINGS_JSON" \
  --bundle "$ATTEMPTS_JSON" --collection "$BACKEND_COLLECTION_JSON" \
  --azure-receipt "$AZURE_RECEIPT_JSON" --out "$BACKEND_RECEIPT_JSON"
```

The backend records arrivals before independently evaluating the caller's role. Thus a search that APIM mistakenly forwards still counts as an arrival even if the origin rejects it. The origin records a completion before returning a successful tool result. Each server execution gets a distinct event ID. The collector binds its reads to the exact gateway receipt and Table partition, and requires a positive control on each route before returning zero-arrival claims. Merge the reviewed Azure artifact's `gateway` array and the backend artifact's `backend` array into the attempted-call bundle before running `verify`.

## Receipt import contract

### Record live attempts before collection

After both gateway and Entra handoff checks succeed, verify all six native connection settings. Initialize one protected journal using that settings receipt and the same handoff. Complete OAuth sign-in and setup in the intended native session before `begin`. Each `begin` writes an intent and returns an attempt ID, exact tool and planned arguments for the operator to use. Each `record` writes a separate immutable receipt from observed evidence. Run `begin` again for any retry and keep the original attempt. Use the native product or approved browser workflow to obtain its exact session, observed tool arguments, result and request references.

```sh
python3 scripts/scenario.py federation journal --pair-dir "$HANDOFF_DIR" \
  --native-settings-receipt "$SETTINGS_RECEIPT" --journal "$PRIVATE_JOURNAL" init
python3 scripts/scenario.py federation journal --pair-dir "$HANDOFF_DIR" \
  --native-settings-receipt "$SETTINGS_RECEIPT" --journal "$PRIVATE_JOURNAL" \
  begin --slot 'foundry/platform/reader-lookup' --session "$NATIVE_SESSION_REF"
python3 scripts/scenario.py federation journal --pair-dir "$HANDOFF_DIR" \
  --native-settings-receipt "$SETTINGS_RECEIPT" --journal "$PRIVATE_JOURNAL" \
  record --observation "$PRIVATE_OBSERVATION"
python3 scripts/scenario.py federation journal --pair-dir "$HANDOFF_DIR" \
  --native-settings-receipt "$SETTINGS_RECEIPT" --journal "$PRIVATE_JOURNAL" \
  export --primary "$REVIEWED_PRIMARY_ATTEMPT_IDS" --out "$ATTEMPTS_JSON"
```

Use the client-side fields in the attempts table below for the private observation, with `tool_arguments` from the actual recorded invocation in place of `arguments_sha256`. The journal calculates the digest and stores a hash of the source projection. Supply `started_utc` and `finished_utc` within the leased run. The journal assigns `slot` from the intent and `primary` from the reviewed JSON map of all 18 slot names to selected attempt UUIDs. A request with no returned correlation reference can be recorded as an unmatched retry. A setup interruption with no invocation uses `protocol_result` set to `not_invoked`, carries a source reference, and keeps request ID, case reference, status and tool arguments empty. Setup interruptions remain in a separate audit list. Unknown outcomes after an intent stay unresolved until the operator recovers and records the source evidence. Export stops when an intent has no result, a primary is missing, or selected calls and observed arguments differ from the reviewed plan.

If a client retained the case reference but missed the gateway request ID, run the bounded recovery before exporting the journal. This reads only the approved local Application Insights workspace. It requires one matching APIM tool decision for the original case reference, route, actor, OAuth client, tool, canonical arguments, role, policy revision and observed call window. A missing or ambiguous result leaves the original gap open. A recovery writes a separate receipt and preserves the original observation. Re-export the attempts and re-run the gateway and backend collectors using that export. The recovered ID still needs the independent decision, transport, backend and native source checks, and cannot turn a failed client observation into a successful primary.

```sh
python3 scripts/scenario.py federation journal --pair-dir "$HANDOFF_DIR" \
  --native-settings-receipt "$SETTINGS_RECEIPT" --journal "$PRIVATE_JOURNAL" \
  recover --attempt-id "$UNMATCHED_ATTEMPT_ID" --collection "$COLLECTION_DIR/azure.json"
```

### Bundle fields and provenance

The bundle is a JSON object with `environment` from the binding and the three arrays below. Use lowercase APIM resource IDs and canonical UUID strings for binding-derived IDs. Each `source_ref` points to the raw record, private query result, or scoped evidence object underpinning that specific observation. The verifier requires separate references from the client, gateway and independent backend.

| Array | Fields and provenance |
| --- | --- |
| `attempts` | `slot` from the plan, `attempt_id`, boolean `primary`, `surface`, `actor_id`, `client_id`, `connection_ref`, `tool`, `arguments_sha256`, `session_ref`, `request_id`, `case_ref`, `status`, `protocol_result` and `source_ref`. For a primary, use independent client or runtime receipt evidence for `tool_result` or `tool_denied`. Use a null `request_id` only for a retry whose request could not be matched. |
| `gateway` | `request_id`, `case_ref`, `tenant_id`, `subscription_id`, `gateway_id`, `actor_id`, `client_id`, `audience`, `role`, `tool`, `arguments_sha256`, `policy_revision`, `status`, boolean `forwarded`, `decision`, lower-hex `trace_id` and `span_id`, offset-aware `timestamp`, and `source_ref`. A primary decision is `allow` or `deny_before_forward`. |
| `backend` | `request_id`, `gateway_id`, `counter_source`, integer `calls` (arrivals) and `completed`, offset-aware `window_start` and `window_end`, boolean `window_complete`, and `source_ref`. |

Produce the argument digest from the actual recorded tool arguments using sorted-key, compact JSON with Python's default ASCII escaping and UTF-8 bytes, then hash the bytes with SHA-256. The approved arguments come from the existing [probe](../scripts/probe.py). When only the policy decision or prompt is visible, keep the argument evidence unresolved. Never copy the planned hash into a receipt as a substitute for actual arguments.

For each absence claim, query the independent backend recorder using the exact gateway and request ID. Wait for the bounded ingestion window to close and verify the recorder is healthy using the successful control calls on that route. Preserve the query scope, timestamp bounds, completion and returned count. An inaccessible or unfinished query leaves the result unresolved. For retries with a known request ID, supply both downstream receipts. Every known retry of a denied tool must show zero calls and no forwarding.

## Reconcile protected Records across both gateways

Run the [protected-read workflow](../infra/lab/protected/RUN.md) separately for the approved platform and domain subscriptions with the same two test users. Use separate run aliases and freshly provisioned exercise identities. Both users receive delegated `Catalog.Invoke`. Records grants A access to the synthetic record and denies B. The existing budget guard applies per deployment. Keep the evidence index and teardown receipt from each runner invocation. The two deployments can run sequentially. The A/B client request intervals must overlap within each deployment.

Put the reviewed binding in a private JSON file. Set `tenant_id` and the `subjects` object with Entra object IDs for `A` and `B`. Under `routes`, put the `platform` and `domain` objects with their respective `subscription_id`, `run`, `index_sha256` and `teardown_sha256`. Hash the original `evidence.json` and `teardown.json` in each local protected-read run journal. The reviewer confirms the approved identities, scope, original source provenance and teardown before supplying the binding digest.

```sh
umask 077
python3 scripts/protected_pair.py --approval "$PRIVATE_PAIR_APPROVAL" \
  --approved-sha256 "$REVIEWED_PAIR_APPROVAL_SHA256" --out "$NEW_PRIVATE_PAIR_RECEIPT"
```

The verifier reads only the indexed local files. It checks the original gateway logs, APIM policy traces, Catalog and Records spans, decision audit rows, separate application registrations, and the eight client receipts per run. It verifies that both users passed the same delegated gateway requirement and that Records independently returned different outcomes. It measures overlap at the client request interval. Use the recorded application spans when reviewing where each request reached the backend. Run both lanes with the same repository revision used for collection so the query digests can be reproduced.

The protected pair adds zero cases to the 18-call native client matrix. M08.06 also requires separately reviewed live receipts for the app-only identity, approved synthetic vendor boundary, duplicate write and emergency block. Preserve those results under their own case references.

## Acceptance

- [ ] Verify both operators, subscriptions, gateways, budget alerts, policy digests and synthetic test data scope in the lab.
- [ ] Run and reconcile all 18 primary cases from the three named clients. Recover client sessions, actor and OAuth identity, policy revision, trace and backend effect for each. Resolve unmatched retries before claiming full replay coverage.
- [ ] Have an independent reviewer compare the private bundle with underlying client, APIM, and backend evidence. Preserve the report and its input digests, along with raw receipts at approved locations.
- [ ] Connect a designated denial to the security incident and API Center deployment where required. Record Agent 365, Purview, Sentinel/Defender and endpoint joins with their own evidence and scope. Where a product feed cannot link a particular call, record that gap explicitly.
- [ ] Verify cleanup after exporting the allowed evidence.

The CLI tests prove local ingestion, the bounded two-subscription Azure collection flow with mocked service replies, the synthetic origin and ledger, and all 18 expected outcomes with synthetic receipts. It also rejects mismatched subscriptions, actors, policy revisions and case references, incomplete counter windows, reused request IDs and unassigned receipts. Live M08 acceptance still needs approved test identities, the two active gateway routes, three real client sessions and reviewed source exports. The verifier validates receipt consistency. Independent review is required for source authenticity and the broader cross-product coverage.

## Run the offline federation review

Use private copies of the binding and normalized attempt bundle. If available, attach the separate exact native receipt with `--native-receipt "$NATIVE_RECEIPT"`. Provide a fresh review alias and a UTC expiry within eight hours. The planning command binds the source digests without making Azure or hosted client requests.

```sh
python3 scripts/scenario.py federation offline-review --run "$REVIEW" --expires-at "$EXPIRES_AT" \
  --bindings "$PRIVATE_BINDINGS" --bundle "$PRIVATE_BUNDLE"
```

Repeat with `--apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to reconcile the packet. Use `federation offline-review --run "$REVIEW" --verify-evidence --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to rehash the result without recollection.

To reproduce the report from its original inputs, run `federation offline-review --run "$REVIEW" --verify-sources --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` with the same private source arguments provided at apply, including any discovery capture, native, incident and withdrawal files. Leave out `--expires-at`. The command checks the archived approval, completion and original step receipt, then reruns the Q20 checks and compares the reconstructed report with the archive. It works after the run lease expires and preserves the original report. A changed source digest, changed Q20 decision row, or different result stops the replay.

Offline rehearsal `eg-be769575fed1` exercised plan, digest-approved apply and source replay through the public command. It reproduced the 18 synthetic primary cases (12 allows and six denials), the synthetic Sentinel/Defender denial, and a pinned Reader capture followed by a separate call through the surviving gateway. The Q20 draft remained inconclusive pending live native and independently reviewed evidence. The reproduction test also replays after expiry and refuses a changed source or a rewritten report.


For Q20, add `--incident-receipt "$PRIVATE_VERIFIED_INCIDENT"` to plan and apply. Use the [federated role-denial Sentinel receipt](../infra/security/README.md#select-a-federated-role-denial-for-the-q20-incident-proof), with exact Defender linkage. The review checks the primary denied request, actor, client, policy revision, gateway and timestamp against the already reconciled federation bundle. Local run `eg-180918b728d1` joined one synthetic incident to an exact denial after reconciling 12 grants and six denials. Native clients, a live incident and independent catalog retirement remain separate checks.

Synthetic review `eg-7bc96b8503a2` reconciled 12 allows and six denials across all 18 primary cases. A retry without a request ID remained unmatched. No native client receipt, independent catalog retirement or incident link was credited, and no Azure resources were created.

### Verify one gateway's catalog withdrawal offline

![Six steps from pinned registration through one-sided catalog withdrawal, Reader discovery, and a new MCP client request to the surviving APIM and backend](../diagrams/milestones/Q20-independent-gateway-withdrawal.png)

The diagram shows the intended proof. After discovery returns the surviving endpoint, the native client sends a fresh request directly to that gateway. The withdrawal removes the platform deployment from discovery and preserves its catalog asset history.


Retain the reviewed federation registration plan, its exact SHA-256, and the scoped registration receipt. Capture the same Free API Center workspace before and after the owning pipeline withdraws a deployment. Use `catalog.py snapshot` for each capture and keep them within the approved lease.

```sh
python3 scripts/federation_catalog.py verify-retirement --bindings "$PRIVATE_BINDINGS" \
  --registration-plan "$REVIEWED_REGISTRATION_PLAN" --plan-sha256 "$REGISTRATION_PLAN_SHA256" \
  --registration-receipt "$PRIVATE_REGISTRATION_RECEIPT" --side platform \
  --before "$BEFORE_SNAPSHOT" --after "$AFTER_SNAPSHOT" --out "$RETIREMENT_RECEIPT"
```

The verifier checks the registration receipt against both exact APIM source APIs and catalog deployments. It checks that the selected side loses its advertised runtime URL while the other side stays discoverable and unrelated inventory stays intact. Use `--side domain` to review the opposite withdrawal. Add `--catalog-retirement "$RETIREMENT_RECEIPT"` to the federation offline-review plan and apply commands. The scenario checks that both catalog sources match the reviewed federation binding. For snapshots recorded by the guarded workflow, replace `--before` and `--after` with `--withdrawal-receipt` and `--withdrawal-receipt-sha256`. The verifier checks the exact receipt digest, registration, side and deployment before opening its two snapshots.

When registration was recovered with a saved observation, pass the original observation and its reviewed digest to the withdrawal verifier. The command reruns the registration checks before evaluating withdrawal, then records the observation digest, capture source and number of reads in the retirement receipt.

```sh
python3 scripts/federation_catalog.py verify-retirement --bindings "$PRIVATE_BINDINGS" \
  --registration-plan "$REVIEWED_REGISTRATION_PLAN" --plan-sha256 "$REGISTRATION_PLAN_SHA256" \
  --catalog-binding "$CATALOG_RUN_BINDING" --registration-observation "$PRIVATE_REGISTRATION_OBSERVATION" \
  --registration-observation-sha256 "$REGISTRATION_OBSERVATION_SHA256" --side platform \
  --withdrawal-receipt "$PRIVATE_GUARDED_WITHDRAWAL" --withdrawal-receipt-sha256 "$WITHDRAWAL_SHA256" \
  --out "$RETIREMENT_RECEIPT"
```

An observation that confirms a partial registration stops the withdrawal review. A fixture can rehearse the full verification chain. The Q20 lab and corporate drafts withholds measured catalog and retirement credit when the registration source is a fixture.

Offline run `eg-e058a4555643` verified a synthetic platform withdrawal, a surviving domain entry and an exact Sentinel incident against the same 18-call matrix. Live retirement, consumer discovery and invocation still require evidence from the owning pipeline.

### Recover an interrupted catalog registration

For a registration plan with `inventory_baseline_sha256`, use `resume-registration` if publication started and the final acknowledgement or receipt is missing. Supply the original run, pair directory, owners file, approved registration plan and digest. Use a new private output path.

```sh
python3 scripts/federation_catalog.py resume-registration --run "$RUN" --pair-dir "$PAIR_DIR" \
  --owners "$OWNERS" --reviewed-plan "$REVIEWED_REGISTRATION_PLAN" --plan-sha256 "$REGISTRATION_PLAN_SHA256" \
  --out "$PRIVATE_REGISTRATION_RECOVERY"
```

Recovery requires the original start marker and an active lease. It reads the metadata schemas, each expected environment, asset, version, definition and deployment, and the unaffected inventory. A complete readback supplies the registration receipt. An incomplete readback records which resources are present and exits with status 2. The command performs zero writes in both cases. The local rehearsal interrupted one registration after the first deployment and another after the final deployment. Recovery identified the incomplete and complete states without reissuing either write. Older plans retain the existing `verify` command for complete registrations.

### Replay registration recovery after teardown

![Two APIM sources registered in a shared Free API Center, with read-only recovery before teardown and digest-pinned replay after teardown](../diagrams/milestones/M01.10-federated-api-center-recovery.png)

The dashed arrows map each APIM source to its catalog entry. The guarded publication script writes the registrations to API Center, and clients send MCP traffic to the published APIM endpoints.


Add `--observation-out "$PRIVATE_REGISTRATION_OBSERVATION"` to the recovery command during the active lease. The observation records the start marker and the ordered, scoped reads of both APIM routes and the Free API Center inventory. The recovery receipt includes the observation digest. Keep the observation private because it can contain raw APIM policy and Azure resource details. Hand off the catalog run's `binding.json`, approved registration plan, observation and their reviewed digests through the private evidence channel described in [offline evidence review](local-proof.md#m0109-offline-evidence-review).

```sh
python3 scripts/federation_catalog.py verify-registration-observation --binding "$CATALOG_RUN_BINDING" \
  --registration-plan "$REVIEWED_REGISTRATION_PLAN" --plan-sha256 "$REGISTRATION_PLAN_SHA256" \
  --observation "$PRIVATE_REGISTRATION_OBSERVATION" --observation-sha256 "$REGISTRATION_OBSERVATION_SHA256" \
  --out "$PRIVATE_REGISTRATION_REVIEW"
```

The reviewer command requires no Azure sign-in or active lease. It runs the same readback checks at the recorded observation time and requires each saved read to match its requested subscription and resource in order. The receipt preserves the observation time and adds the review time, read count and evidence source. Exit 0 means both deployments were verified. Exit 2 means the replay confirmed a partial registration and wrote its progress receipt. Record independent provenance, catalog discovery and authorized runtime calls under their own acceptance checks.

### Prepare, apply and resume a disposable catalog withdrawal

Use the same `--run`, `--pair-dir`, `--owners`, `--reviewed-plan` and `--plan-sha256` arguments as the registration command. Run `federation_catalog.py plan-withdraw` with those arguments plus `--side platform` or `--side domain` and a private `--out` path. The command reads both current catalog deployments and saves the selected deployment ID, workspace inventory, version and definition history. Review its printed SHA-256.

After the owning team has verified the route suspension, run `federation_catalog.py withdraw` with the original registration arguments plus `--withdrawal-plan`, `--withdrawal-plan-sha256` and a new `--out` path. It rechecks the reviewed baseline, records a start receipt and issues the single deployment delete in the disposable catalog. Run this in an exclusively controlled lab workspace while the reviewed lease is active. The API Center delete operation removes the deployment resource. Use the saved before and after snapshots for independent verification. [API Center deployment delete](https://learn.microsoft.com/en-us/rest/api/resource-manager/apicenter/deployments/delete?view=rest-resource-manager-apicenter-2024-03-01)

If deletion was attempted and the response was lost or convergence was pending, use `resume-withdraw` with the same reviewed inputs and a new output path. It reads the original checkpoint and polls for the exact expected inventory, with the other gateway and version history intact. The result records the pre-delete and post-convergence projections under the original checkpoint. Use that pinned receipt for the offline retirement verifier. The local rehearsal used a simulated provider. Live delete and discovery remain open.

### Verify effective operator access from saved receipts

Use the same access binding and both private Terraform state snapshots. For each route add an approved `policy_transition` with `previous_sha256` and `proposed_sha256`. Add a `query_request_id` identifying the synthetic test event shared by the workspace and ledger queries for that route.

The operations packet contains the approved `binding_sha256`, `tenant_id`, UTC `start` and `end`, and 12 `operations`. Each observation identifies its `operator_side`, `target_side`, `kind` (`policy`, `workspace` or `ledger`), exact `principal_id`, `target_id`, `observed_utc`, `correlation_id`, `source_ref`, `status` and `provider_code`. Policy observations include `before_sha256` and `after_sha256`. Query observations include `request_id` and `matched_rows`. A successful local operation must match its approved transition or event. A cross-scope refusal must be an explicit authorization denial, with an unchanged policy or zero returned rows.

```sh
python3 scripts/federation_access.py --binding "$PRIVATE_ACCESS_BINDING" \
  --approved-binding-sha256 "$REVIEWED_ACCESS_BINDING_SHA256" \
  --platform-state "$PLATFORM_STATE" --domain-state "$DOMAIN_STATE" \
  --operations "$PRIVATE_OPERATIONS" --operations-sha256 "$REVIEWED_OPERATIONS_SHA256" \
  --out "$PRIVATE_EFFECTIVE_ACCESS_RECEIPT"
```

Add `--access-review "$PRIVATE_EFFECTIVE_ACCESS_RECEIPT"` to the federation offline-review plan and apply commands. This binds both Terraform state lineages and the operator checks to the exact gateways in the federation matrix. The rehearsal verified 12 synthetic operator observations. Live operator actions, source provenance and Q01 acceptance remain open.

### Review native client evidence during the replay

Use the same private journal and approved native connection settings. Select completed primary attempts in the regular `--primary` file and add `--progress` to `federation journal export`. The progress export preserves outstanding attempt IDs and shows the primary cases outside the current selection. Keep the same journal for the remaining calls and any collection-only recovery.

Collect gateway and backend receipts for the selected calls, then add `--progress` to `federation_handoff.py assemble` and `federation_native.py`. For the live collectors, include a successful control in each gateway so the backend windows have independent positive witnesses. The progress report records exact native matches, missing gateway primaries, missing native receipts, unmatched retries and pending attempts. It retains the same source and identity checks for every supplied match.

The offline command-chain rehearsal used two synthetic gateway primaries, one native receipt and a separate pending attempt. The final verification commands require the regular complete export, all 18 native calls and no unresolved retries. Progress artifacts cannot close Q20.

### Verify client discovery and a fresh call after withdrawal

Use the approved federation Reader to look up both assets after the withdrawal converges. Save the private operator-normalized source packet and a discovery projection. The [Q20 diagram](../diagrams/milestones/Q20-independent-gateway-withdrawal.png) shows the sequence.

| File | Required contents |
|---|---|
| Reader source packet | `environment`, `tenant_id`, `reader_id`, `workspace_id` and two `observations`. Each observation has `asset`, `observed_at`, `source_ref`, `lookup_status` and `advertised_endpoints`. |
| Discovery projection | `workspace_id`, `catalog_retirement_sha256`, `reader_id`, `observed_at`, `source_ref`, `searched_assets`, `asset_endpoints` and `capture_sha256`. The capture digest pins the exact source packet bytes. |

For each lookup, record `lookup_status: "completed"` only when the Reader successfully received the result. The completed lookup for the withdrawn asset has an empty endpoint list. The other returns the exact surviving endpoint. Use a separate source reference for each lookup. In the projection, list both asset names in `searched_assets`, include only the surviving endpoint in `asset_endpoints`, and use the timestamp of the later lookup.


From a verified native connection, send a fresh Reader lookup using the discovered endpoint. Produce a separate progress bundle and native receipt for that one call. Include the client result, matching gateway event and independently verified backend completion. Add `--post-withdrawal-discovery "$PRIVATE_DISCOVERY"`, `--post-withdrawal-discovery-source "$PRIVATE_READER_CAPTURE"`, `--post-withdrawal-bundle "$FOLLOWUP_BUNDLE"` and `--post-withdrawal-native "$FOLLOWUP_NATIVE_RECEIPT"` to the federation offline review along with `--catalog-retirement`. Use the [native replay progress workflow](#review-native-client-evidence-during-the-replay) for the follow-up projections.

The verifier pins the source and projection, checks the exact endpoint and Reader, and refuses a reused request or case ID. The catalog retirement and native receipts must name the same federation handoff. The backend observation window must end within the lease. A lab or corporate review draft credits the independent retirement metric only when both the Reader source and common handoff verify. An independent reviewer still verifies the original Reader and runtime sources. The offline rehearsal linked one synthetic Foundry call after withdrawal. Its follow-up receipt stays separate from the original 18-call native matrix and does not close live acceptance.
