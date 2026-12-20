# Reconcile the two-gateway replay

Prove that a central platform team and a federated domain team enforce the same tool contract on independently operated gateways. Microsoft Foundry, Copilot Studio and Codex desktop each make three calls through each gateway. Reader can look up the approved model repository, Reader is denied search before the backend and Analyst can search. The 18 primary cases should represent 12 successful requests and six refusals. The backend must independently record one execution for each grant and zero for each refusal.

## Prepare the run

1. In the lab, use Post Proof Development for the platform gateway and Local Missions Development for the domain gateway. The initial region is East US for both, subject to live SKU availability and the reviewed cost estimate. Apply the verified $25 and $50 actual-spend alerts and the shared estimate ceiling before starting billable resources. Use exercise-scoped registrations, identities, and endpoints. Check and document owner, tenant, subscription, region, expiry, policy revision, diagnostics and cleanup through the [lab runbook](../plans.md#b1-lowest-cost-live-proof-target-commands).
2. Record the actual APIM resource IDs, expected token audiences, OAuth client IDs and distinct connection references for the six client and gateway combinations. A native application may reuse an OAuth client ID while targeting separate gateway connections. Obtain approved Reader and Analyst identities with different object IDs. Verify role assignment and token audience in fresh sessions, plus reachability to both explicitly approved gateway routes. Sign in with the client being tested. A desktop bridge may carry Codex desktop traffic if both the desktop session and the corresponding bridge call are evidenced.
3. Treat authentication, MCP initialization and discovery as setup. Preserve them privately if needed. Trigger the tool cases from the plan, use a new APIM request and case reference per attempt, and preserve the selected primary attempt and all retries. Export the raw client outcome, exact APIM authorization decision and HTTP span, and independent backend counter per request. Keep time-bounded and scope-bounded collection receipts and document late sources or unresolved joins.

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
  --bundle "$BUNDLE_JSON" --out "$REPORT_JSON"
```

Review the plan before invocation. These commands generate and reconcile evidence locally. The verifier rebuilds the expected matrix from the binding JSON and includes its digest so reviewers can compare it with the plan. Keep the raw exports under their owning workspace policy. Use private artifact references in the receipt entries with no bearer credentials, query tokens, raw prompts or payloads.

## Collect the Azure gateway receipts

After the client attempts have request IDs, use the existing lab Azure CLI sign-in and export the approved tenant as `LAB_TENANT`. Set `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` to the respective approved subscription UUIDs. Create a private collection JSON object with `start`, `end` (UTC, a past window covering both runs and no more than two hours), and `routes` with `platform` and `domain` entries. Each route entry has its Application Insights ARM resource ID in `insights_id` and its Log Analytics workspace ARM resource ID in `workspace_id`. Pass an initial bundle with environment `lab` and the recorded `attempts`.

```sh
python3 scripts/scenario.py federation collect-azure --bindings "$BINDINGS_JSON" \
  --bundle "$ATTEMPTS_JSON" --collection "$COLLECTION_JSON" --out "$AZURE_RECEIPT_JSON"
```

The collector verifies both subscription accounts, reads the bound workspaces and their Application Insights links, and queries three Azure Monitor tables by the approved resources, time range and exact APIM request IDs. It matches policy decisions to HTTP spans and independent APIM transport records. Preserve the query results and gaps. Exit code 2 with an output file means at least one source or request could not be proven. Once telemetry arrives, run against a new output path to preserve the original result. Copy the normalized `gateway` array into the private verification bundle after review. The backend counter and client sessions need their own receipts. [Workspace linkage](https://learn.microsoft.com/azure/azure-monitor/app/separate-resources) · [APIM resource log schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/ApiManagementGatewayLogs) · [HTTP span schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AppRequests)

The pinned Observable-MCP policy validates an Entra audience and tool argument constraints but does not emit the observed audience or exact argument digest in the decision trace. The federation route must log `audience` from the validated token and `argumentsSha256` from the observed normalized JSON, including for the pre-forward role denial. Deploy a policy digest in `policyVersion`. Capture the exact client case reference in the decision and retain the actual client result. Use the APIM diagnostic path to record forwarding indicators, and separately count real backend execution. Keep payload, token and credential values out of this telemetry. The collector leaves legacy events without these fields unresolved.

## Receipt import contract

The bundle is a JSON object with `environment` from the binding and the three arrays below. Use lowercase APIM resource IDs and canonical UUID strings for binding-derived IDs. Each `source_ref` points to the raw record, private query result, or scoped evidence object underpinning that specific observation. The verifier requires separate references from the client, gateway and independent backend.

| Array | Fields and provenance |
| --- | --- |
| `attempts` | `slot` from the plan, `attempt_id`, boolean `primary`, `surface`, `actor_id`, `client_id`, `connection_ref`, `tool`, `arguments_sha256`, `session_ref`, `request_id`, `case_ref`, `status`, `protocol_result` and `source_ref`. For a primary, use independent client or runtime receipt evidence for `tool_result` or `tool_denied`. Use a null `request_id` only for a retry whose request could not be matched. |
| `gateway` | `request_id`, `case_ref`, `tenant_id`, `subscription_id`, `gateway_id`, `actor_id`, `client_id`, `audience`, `role`, `tool`, `arguments_sha256`, `policy_revision`, `status`, boolean `forwarded`, `decision`, lower-hex `trace_id` and `span_id`, offset-aware `timestamp`, and `source_ref`. A primary decision is `allow` or `deny_before_forward`. |
| `backend` | `request_id`, `gateway_id`, `counter_source`, integer `calls`, offset-aware `window_start` and `window_end`, boolean `window_complete`, and `source_ref`. |

Produce the argument digest from the actual recorded tool arguments using sorted-key, compact JSON with Python's default ASCII escaping and UTF-8 bytes, then hash the bytes with SHA-256. The approved arguments come from the existing [probe](../scripts/probe.py). When only the policy decision or prompt is visible, keep the argument evidence unresolved. Never copy the planned hash into a receipt as a substitute for actual arguments.

For each absence claim, query the independent backend recorder using the exact gateway and request ID. Wait for the bounded ingestion window to close and verify the recorder is healthy using the successful control calls on that route. Preserve the query scope, timestamp bounds, completion and returned count. An inaccessible or unfinished query leaves the result unresolved. For retries with a known request ID, supply both downstream receipts. Every known retry of a denied tool must show zero calls and no forwarding.

## Acceptance

- [ ] Verify both operators, subscriptions, gateways, budget alerts, policy digests and synthetic test data scope in the lab.
- [ ] Run and reconcile all 18 primary cases from the three named clients. Recover client sessions, actor and OAuth identity, policy revision, trace and backend effect for each. Resolve unmatched retries before claiming full replay coverage.
- [ ] Have an independent reviewer compare the private bundle with underlying client, APIM, and backend evidence. Preserve the report and its input digests, along with raw receipts at approved locations.
- [ ] Connect a designated denial to the security incident and API Center deployment where required. Record Agent 365, Purview, Sentinel/Defender and endpoint joins with their own evidence and scope. Where a product feed cannot link a particular call, record that gap explicitly.
- [ ] Verify cleanup after exporting the allowed evidence.

The CLI tests prove local ingestion, the bounded two-subscription Azure collection flow with mocked service replies, and all 18 expected outcomes with synthetic receipts. It also rejects mismatched subscriptions, actors, policy revisions and case references, incomplete counter windows, reused request IDs and unassigned receipts. Live M08 acceptance still needs approved test identities, the two active gateway routes, three real client sessions and reviewed source exports. The verifier validates receipt consistency. Independent review is required for source authenticity and the broader cross-product coverage.
