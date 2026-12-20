# Enterprise gateway delivery plan

**Start with a working proof at the lowest tier that can prove the specific claim.** A product team should be able to publish a protected tool from its own subscription, change it without a central administrator editing XML and explain a user's result from one investigation packet. Use classic Developer APIM for the first protected MCP and record-authorization proof if its region-specific estimate fits the approved ceiling. Use Basic v2 separately for Agent 365's supported v2 server inventory and whole-server block. Use Standard v2 only for private-network proof. Every cloud run has a cost estimate, ceiling, expiry, durable evidence export and verified teardown.

[Architect status](ARCHITECT-STATUS.md) · [23 upgrade decisions](PLATFORM-UPGRADES.md) · [Current platform](docs/baseline.md) · [Automation map](#automation-map) · [Evidence gates](#acceptance-contracts) · [Administrator handoffs](#administrator-handoffs) · [Runbook](#runbook)

[Engineering diagrams and connection details](diagrams/target-state/README.md) · [Editable implementation-level diagrams](diagrams/target-state/engineering-details.md) · [Azure API Center implementation](#azure-api-center-implementation)

## Current checkpoint

**December 20, 2026 · 7 of 97 tasks checked off · 0 of 23 cloud acceptance decisions verified.**

- **M04.03 remains open at the inside-host receipt.** East US run `eg-a8ae34966af0` verified default deny, both private endpoint approvals, outbound VNet integration and public gateway closure. The outside caller received Azure's explicit public-network-disabled 403. The corrected image passed preflight, but the subscription had zero East US vCPUs for the client VM family. [Live evidence](docs/local-proof.md#standard-v2-private-client-quota)
- **Teardown verified.** Both $25 and $50 actual-spend alerts were verified before apply and retained until teardown. At 15:18:51 UTC, Terraform state was empty and the run group was absent. Azure confirmed the run's soft-deleted gateway was purged. An independent inventory found zero remaining lab groups and tagged resources across both approved subscriptions.
- **Next executable M04.03 gate.** Azure showed $1.03 in posted charges before tax across two of nine groups at 15:52 UTC. The campaign report showed $49.95 reserved and $0.05 available against the $50 guard. Reconcile billing once settled. The two-hour alternate `Standard_D2ls_v6` profile estimates $8.53. Its local plan and Azure read-only preflight passed. For the live run, recheck the lease, quota and both $25 and $50 actual-spend alerts. Require the private DNS and HTTPS 200 receipt and the outside 403 from the same snapshot, then verify cleanup. [Campaign cost report](docs/campaign-cost.md) · [Private-network scenario](infra/lab/network/README.md#run-the-full-private-network-scenario)
- **M01 remains the first protected workload milestone.** It still needs two approved Entra lab accounts for the same MCP tool. A must read the synthetic record, B must receive a record denial, and the disallowed tool must stop at APIM with zero upstream invocations. Proceed with that proof when the account binding is available. [Protected-read runbook](infra/lab/protected/RUN.md)

### What the platform offers teams

| Team | What they supply | What they receive |
|---|---|---|
| New product | A service owner, backend, supported actions, permitted clients, data boundaries and a pull request | A stable URL, identity pattern, managed route, test client, limits, dashboards, evidence queries, on-call and rollback instructions |
| Team with its own subscription | The same declaration plus a private network attachment and data authorization implementation | An independently releasable backend behind the central gateway, scoped logs and a repeatable test suite |
| Team already running a gateway | A named operator, isolation case, approved route profile and conformance evidence | An equivalent control standard, shared catalog, enterprise investigation and revocation checks without a mandatory second proxy hop |
| Security and operations | Approved policies, incident routing, retention rules, detection thresholds and response targets | A searchable service inventory and a defensible account of caller, client, tool, decision and business outcome across gateways |

**Offer to a pilot team** — Bring one read-only service, two test users and one record. We will pair on the first submission. You retain code, data permissions and deployment ownership. We provide a reviewed route, a way to reproduce allowed and denied calls, and an operator who can explain them. Measure elapsed time, manual interventions, incidents and ongoing cost against the team's previous process before promising savings.

### System boundaries

```mermaid
flowchart LR
  P["Team repository"] --> C["Manifest validation and scoped OIDC pipeline"]
  C -.->|Approved metadata| I["Azure API Center"]
  C --> G["Central APIM Standard v2"]
  C --> F["Certified team gateway"]
  G -.->|Inventory sync| I
  F -.->|Linked APIM or approved adapter| I
  I -.->|Find approved URL and owner| DEV["Developer or agent builder"]
  U["Foundry, Studio, desktop or app"] --> E["Enterprise DNS and regional WAF"]
  E --> W["Team web app"]
  E --> G
  E --> F
  D["Entra ID"] -.-> U
  G --> M["Team MCP server or API"]
  F --> M
  G --> R["Existing model router"]
  M --> A["Data API and record permissions"]
  U -.-> T["Agent 365 and Purview where supported"]
  G -.-> L["Regional Monitor and Log Analytics"]
  F -.-> L
  A -.-> L
  L -.-> S["Sentinel and Defender XDR"]
  T -.-> B["Scoped evidence collector"]
  L -.-> B
  S -.-> B
  X["Managed endpoint and Defender for Cloud Apps"] -.-> B
```

Solid arrows show deployment or requests. Dashed arrows show identity, discovery and evidence. Azure API Center provides the inventory. Discovery returns an approved endpoint and owner. The client obtains a token and calls the edge independently. The edge selects one appropriate gateway. Direct web routes retain application sign-in. A model invocation may use a service identity while protected data access must honor the effective data principal. An incident displayed by Defender can be Sentinel-sourced. Agent registration and consent do not prove traffic traversed a gateway.

### Starting evidence and constraints

- The supplied platform snapshot v0.0.11 defines four environments in one region, a public Standard v2 AI gateway, an additional APIM resource, global JWT policy, one active model backend, managed identity, App Insights, Log Analytics, Firewall, private endpoints and team endpoint templates. A directory can yield an app role without its MCP module being wired. The existing model caller limit can consume the environment. Reconcile the actual tenant before changing any of this.
- The [Observable-MCP baseline](docs/observable-mcp.md) demonstrated Reader lookup and search denial for three clients on one gateway. Foundry had exact trace matches, Studio contextual matches and desktop bridge evidence. The public vendor fixture removes the user token. It cannot demonstrate a user's downstream document permissions. Reuse the methodology. Do not import historical results as new successes.
- **Lab** — The operator reports Global Administrator and access to the security products here. Verify active rights, feature availability, paid plans, device onboarding and each data source separately. Use a dedicated test subscription and synthetic identities. Keep elevated setup separate from routine automation.
- **Stryker** — The reported roles are Azure Owner at the assigned scope, Groups Administrator and Microsoft 365 AI Administrator. Treat app registration/consent, Agent 365 observability, Purview, Sentinel and Defender as unavailable to this operator until delegated or executed by their owners. Existing products may be deployed. Do not assume they are absent. [Azure and directory roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/rbac-and-directory-admin-roles) have separate scopes. Check [role permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference), PIM, deny assignments and resource/data access independently. Do not use Azure Owner to self-grant around a missing team permission.
- **Transfer boundary** — The research repository carries generic modules, templates, tests and redacted findings. Corporate integration happens inside the approved internal repository via GitLab/OIDC and corporate state. No corporate source, identities, logs, hostnames, state, credentials or data enter the personal lab. Never use a personal token, app registration or workspace in the corporate tenant.

## Disposable lab profiles and cost guardrails

Use the cheapest profile that answers the current question. Do not run every tier, region or security connector at once. Azure prices vary by region, contract, runtime, traffic and log ingestion, so the operator must record a dated estimate from the Azure Pricing Calculator or an approved pricing source before applying. The estimate is a review gate, not a hard Azure spending cap. Cost Management budgets and alerts can arrive after consumption and do not automatically stop resources.

| Profile | Minimum temporary footprint | What it can prove | What it cannot prove |
|---|---|---|---|
| `local` | Existing loopback demo and fixtures | Request/deny logic, schema checks, test harness, evidence contracts and cleanup behavior with no Azure charge | Azure identity, gateway behavior, tenant products, network paths or licensing |
| `apim-developer-mcp` | One classic Developer APIM instance in one region; one synthetic MCP backend and record ACL; required diagnostics; API Center Free for a small catalog | The protected MCP path, Entra token and role validation, APIM policies, server-side tool allow-list, delegated backend authorization, record decision, request logs and small-catalog discovery | Agent 365 APIM integration, v2-specific behavior, private endpoint, VNet backend connectivity, WAF path, production SLA, capacity or regional failover |
| `apim-basic-v2-agent365` | One Basic v2 APIM instance in one region at minimum capacity; one static test MCP server; API Center Free | Lowest APIM v2 tier for Agent 365's supported MCP inventory and whole-server block/unblock integration | Agent 365 tool-level blocking, tool activity observability and tool threat protection; private endpoint, VNet backend connectivity, WAF, production capacity or regional failover |
| `apim-ai-gateway-preview` | Preview access and owner-approved AI Gateway deployment, if available for the test tenant/subscription; static allowed-tool list and synthetic server | Agent 365 tool-level blocking, tool activity observability and threat-protection behavior that Microsoft documents for the AI Gateway preview | General availability, production readiness, universal client routing or tenant-wide coverage. Keep results preview-qualified and verify the current onboarding and price before provisioning. |
| `apim-standard-v2-network` | One Standard v2 APIM instance in one region at minimum capacity; a dedicated outbound integration subnet, a private endpoint subnet, DNS and one synthetic private backend; API Center Standard at no additional charge while linked | Inbound gateway Private Link, outbound VNet integration, private DNS resolution and private backend reachability | Full APIM VNet injection or private management plane; Standard v2 keeps the management plane and developer portal public. It also does not prove multi-region APIM failover. |
| `edge-waf` | An approved existing edge, or one separately approved, short-lived WAF deployment | WAF listener, TLS/SNI, origin restriction and edge-to-private-gateway behavior | Anything the APIM-only profiles do not route through the WAF. Reusing an existing edge proves integration only if its policy and logs are in test scope. |
| `tenant-observability` | Synthetic test agent, user and device plus owner-enabled tenant connectors and approved Azure workspaces | The specific Agent 365, Purview, Defender and Sentinel records enabled and licensed in that tenant | Spinning up or tearing down tenant-wide Microsoft security products. Licensing, tenant consent, retention and service configuration are separate owner-controlled work. |

**Tier evidence.** Microsoft lists MCP server management on the classic Developer, Basic, Standard and Premium tiers and the Basic v2, Standard v2 and Premium v2 tiers; Consumption is excluded. That makes classic Developer the first short-run candidate for the MCP-only protected-read proof, subject to the dated regional estimate. It has no SLA. The Agent 365/APIM integration does not support APIM v1 tiers, so use Basic v2 for the least expensive v2 feature profile and retest the price in the target region. See the [APIM MCP tier matrix](https://learn.microsoft.com/en-us/azure/api-management/mcp-server-overview), [APIM feature comparison](https://learn.microsoft.com/en-us/azure/api-management/api-management-features), [Agent 365 capability matrix](https://learn.microsoft.com/en-us/azure/api-management/agent-365) and [Azure APIM pricing](https://azure.microsoft.com/en-us/pricing/details/api-management/).

**API Center tier choice.** API Center belongs in the plan because federated teams need a shared design-time inventory and discovery workflow. It is not the request gateway and cannot grant runtime access. Use API Center Free for Developer classic and Basic v2 proofs. If a Standard v2, Standard, Premium or Premium v2 APIM is linked, Microsoft currently allows API Center Standard at no additional charge while at least one eligible instance remains linked. Developer classic and Basic v2 do not qualify for that linked Standard-plan benefit. Free is intended for evaluation and small-scale use and does not include Microsoft support. APIM-to-API-Center synchronization is one-way and may take up to 24 hours, so the live request must never depend on catalog availability. See [API Center plans](https://learn.microsoft.com/en-us/azure/api-center/overview) and [APIM synchronization behavior](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis).

**Agent 365 tier boundary.** APIM v1 tiers such as classic Developer support MCP but are not supported by the current Agent 365/APIM integration. Basic v2 is the lowest supported v2 profile for the documented inventory and server-level block/unblock. The current Microsoft capability table does not give APIM v2 tool-level blocking, tool activity observability or tool threat protection; those capabilities are documented for the separate AI Gateway preview. The default proof must not claim those preview capabilities based on a Basic v2 run. Agent 365 does not automatically route clients through APIM.

**Network tier boundary.** Standard v2 is the lowest v2 tier that supports both inbound gateway Private Link and outbound VNet integration. Standard v2 VNet integration leaves its management plane and developer portal publicly accessible. A gateway private endpoint can protect inbound gateway traffic, but does not make the whole APIM service privately injected. Full v2 network injection requires Premium v2. Azure APIM v2 does not provide multi-region deployment; regional failover must use separate regional instances and an external routing design, and must be measured separately.

**Required run contract.** Every live profile accepts a unique run alias, tenant and subscription allowlist, region, APIM SKU and units, absolute UTC expiry, operator-supplied USD ceiling, cost estimate artifact, reviewer and cleanup contact. The orchestrator defaults to `plan`. It rejects a missing or expired lease, a target outside the manifest, a plan above the ceiling, or shared-resource mutations. It records the exact plan digest before apply. After the scenario it exports evidence and hashes to approved durable storage, destroys only run-owned resources in reverse dependency order, and verifies resource-group absence plus empty Terraform state. Cleanup runs on success, error, timeout and interrupt. A recovery command handles abandoned sessions. Tags and Azure budgets are useful alerts, not deletion mechanisms or hard spend limits.

**Cost sequence.** Run the local proof first. Estimate only the profile needed for the next claim. Apply one profile, execute its tests and collect its evidence, then destroy it before moving to the next profile. Retain reviewed evidence and cost receipts outside the disposable resource group. Add WAF, a second region, Sentinel ingestion or tenant-wide security connectors only when their specific acceptance question is being exercised.

## Orchestrator instructions

Start at the first unchecked, executable task below. Build and demonstrate the smallest useful behavior before expanding to another service or writing a second platform. Read [the decisions](docs/decisions.md) and current run ledger before resuming. A missing entitlement blocks its own test. Continue independent work using the appropriate lane.

| Lane | Allowed claim | Evidence boundary |
|---|---|---|
| Local | Reproducible simulation, syntax and negative tests | Loopback, fixtures, Terraform validation. No cloud claim. |
| Lab | Named service, identity, device and scope actually exercised | Separate tenant, approved test subscriptions, fresh request IDs, protected logs, cost and cleanup receipts |
| Corporate | Independently repeated in the approved enterprise scope | Internal change reference, scoped pipeline, owner attestations and regional evidence pointers. Lab and corporate statuses never inherit from one another. |

1. Give each run a unique alias, lane, git revision, operator, UTC window, permitted targets, expiry, budget and recovery contact. Keep private artifacts under `evidence/<run>/` or equivalent protected storage within the permitted region. Keep a durable checkpoint outside temporary compute.
2. For each task record ID, lane, attempt, prerequisites, commands with secrets removed, observed result versus expected, evidence reference, blockers with owner, cost, cleanup and next action. Update this file on completion with `- [x] Mxx.yy … Proof: <safe reference>`. Never mark blocked or unexecuted work complete. An ID has one owner. Split a task when environments differ. Maintain the corporate copy and ledger independently.
3. For multi-step releases capture effective policy and state before and after, not just a successful plan. Don't apply an old plan after drift, an emergency change, a scope switch or an expired approval. Close every temporary run via [cleanup](#cleanup) even when a task fails.
4. Refresh [the one-page status](ARCHITECT-STATUS.md) after each milestone with per-lane results, failures, links and the next owner. A verifier match checks submitted evidence. An independent reviewer still checks source provenance and what the evidence actually proves.
5. An execution handoff should be enough to resume with **“Open plans.md. Resume the earliest eligible incomplete task for the specified lane. Run its tests, record evidence, check off only proven tasks and clean up temporary resources.”**

## Milestones

| Milestone | Entry dependency | Demonstration |
|---|---|---|
| M00–M01 | Local checkout, then one lab subscription and identity owner | First end-to-end proof, two authorization layers and a disposable replay |
| M02–M03 | First protected route | Agent identity, policy and self-service publishing for another team |
| M04–M05 | Working API and tool | Private ingress, streaming, Azure evidence, operator investigation |
| M06–M07 | Tenant owners can start during M01 | Agent 365, Purview, Defender, Sentinel and a rehearsed emergency stop |
| M08–M09 | Second approved lab subscription and client owners | Federated release, 18 primary calls and recovery exercises |
| M10–M11 | Evidence, owners and corporate authorization by scope | Internal SCR transfer, product adoption, controlled promotion and closure |

### M00 — Run the local proof first

**Owners** Pilot engineer and an independent reviewer. Start here with a clean checkout.

- [x] M00.01 Execute `python3 scripts/demo.py` with disposable loopback gateway, tool and data services. Proof: [local run summary](docs/local-proof.md).
- [x] M00.02 Check the 18 synthetic decisions, two record outcomes, missing identity, unknown tool and suspension of both routes. Verify shutdown and metadata-only artifacts. Proof: [local run summary](docs/local-proof.md).
- [x] M00.03 Validate the pinned Terraform dependency for the disposable Azure replay with no backend or login. Proof: [validation receipt](docs/local-proof.md).
- [ ] M00.04 Independent reviewer reruns the commands in a clean checkout. Compare traces and tests, not UUIDs. Record OS, tool versions and setup friction.
- [ ] M00.05 Implement `infra/lab/profiles/` and `scripts/lab_cost.py estimate|check` for `local`, `apim-developer-mcp`, `apim-basic-v2-agent365`, optional `apim-ai-gateway-preview`, `apim-standard-v2-network` and optional `edge-waf`. Pin supported SKUs and minimum capacity, enumerate billable resources and diagnostics, retrieve or import region-specific price inputs, calculate a conservative run estimate and emit a signed review manifest. Fail closed on unknown price inputs, missing ceiling, missing expiry, unsupported region or estimated ceiling breach. Document that estimates and Azure budget alerts do not guarantee a hard cap.
- [ ] M00.06 Extend `scripts/scenario.py` with plan-first execution, immutable run manifest and lease, cost gate, per-profile Terraform state, durable evidence checkpoint, `finally` cleanup, interrupted-run recovery and post-destroy inventory. Add a no-apply demonstration that rejects an expired lease, a wrong subscription, a replacement of shared state and a cost overrun. Until these commands exist, treat all proposed live commands below as implementation targets, not runnable scripts.

**Done when** another engineer can reproduce the local behavior and explain why a gateway allow can still produce a record refusal. M01 design can start after M00.02. A live apply waits until M00.05 and M00.06 provide a cost-gated profile and reliable teardown. The loopback protocol subset is not MCP conformance or delegated OAuth proof.

### M01 — Prove one actual route and one protected record

**Owner** Platform engineer and a product engineer. **Priority** First live deliverable. Avoid waiting for tenant-wide observability or a second gateway.

- [ ] M01.01 Verify the lab boundaries and cost ceiling. Use the disposable profile by default so the run can be torn down completely. Reuse an existing gateway only when its owner approves the isolated test, its controls are in scope, and the recorded estimate is lower without mutating shared state. Confirm approved test users, exact roles, backend reachability, subscription, region, provider availability, quotas, cleanup owner and expiry. For the protected MCP proof, select `apim-developer-mcp` if the estimate fits and v2/Agent 365 behavior is not part of that test. Attach the dated estimate and signed run manifest before apply.
- [ ] M01.02 Use the [identity Terraform root](infra/identity/) to establish distinct Catalog and Records APIs, one delegated public client and two test subjects in the lab using [identity handoff H1](#administrator-handoffs). Review both per-principal grants, run the browser sign-in checkpoint for A and B and verify teardown of the run-owned registrations. Assign both users the same read-tool scope. Give only A access to synthetic record R. Separate the Reader/Analyst role comparison from this record test.
- [ ] M01.03 For a quick transport baseline replay the pinned public lookup and denied search using `lab.py`, `probe.py` and `collect.py`. Record gateway ID, HTTP result, policy reason and absence of a backend response on the denial. A vendor outage or unsupported protocol is inconclusive. Skip the external dependency for the protected proof when unnecessary. Record any skip.
- [x] M01.04 Implement `services/records/` with a synthetic record, deterministic ACL per subject, read endpoint, signed-audience validation and append-only decision evidence. Expose counts of attempted and completed operations to the test operator only. Return no restricted data to B. Separate credential for readers of audit results. Proof: [local service tests](services/README.md).
- [x] M01.05 Implement Catalog MCP initialize, initialized notification, tools/list, tools/call and an explicit `read_record` schema. Authenticate the user at the server, acquire the downstream Records token and emit application spans for the tool call, OBO exchange, downstream HTTPS and record decision. Keep application and record authorization independent and avoid result caching. Proof: [local A/B service and trace tests](services/README.md#local-evidence).
- [ ] M01.06 Complete the [Developer APIM root](infra/lab/protected/) and [Consumption runtime root](infra/lab/runtime/) with separate identities, registry image digests, TLS and backend authentication, diagnostics, approved runner path and isolated deployment outputs. Do not claim private-network proof from the Developer profile. Default to one classic Developer APIM instance if its estimate fits and the test does not require Agent 365 integration. Install the service-scope MCP policy before exposing the route. Test actual hosted-client connectivity as well as the runner. Keep Basic v2 governance and Standard v2 network tests in separate profiles.
  - The [live Developer APIM foundation](docs/local-proof.md#live-developer-apim-foundation) verified one gateway unit, default deny, diagnostic destination, budget alerts and teardown in Post Proof Development. The Container Apps workload and authenticated MCP client runs remain open.
- [ ] M01.07 Add `scripts/scenario.py protected-read --profile apim-developer-mcp` to plan, cost-check, provision, wait for readiness, initialize, invoke as A then B, run an unauthorized tool, poll required logs, reconcile, export evidence and clean up on exit. Use fresh user sessions. Honor an interactive login checkpoint without capturing credentials. Preserve evidence before teardown. Verify cleanup after success, failure, timeout and interruption.
  - The [combined runner](infra/lab/protected/RUN.md) drives the reviewed stages, artifact preparation, Catalog readiness, browser sign-ins, Records export, evidence reconciliation and teardown. Local tests cover execution order and failure cleanup. Complete the live cloud proof before checking this off.
- [ ] M01.08 Run A→R allowed, B→R denied, B→disallowed tool denied before forwarding, and invalid authentication 401. Replay B immediately after A, then concurrently. Collect a positive backend control and an independent invocation counter for each denial. Check data, caches and telemetry for unintended content.
- [ ] M01.09 Ask an operator to reconstruct one grant and both types of denial using only the private evidence index. Record every unmatched link. Remove all run-owned resources and compare inventory and cost.
- [ ] M01.10 Deliver `scripts/scenario.py` commands from the [automation map](#automation-map) and `cleanup` incrementally with their owning milestones. Start with protected-read. Accept an immutable manifest, verified target, profile, cost ceiling, expiry and run alias. Default to plan. Require an explicit apply mode and reviewed plan reference for live execution. Emit estimate, actual cost when available, residual-cost owner and verified teardown receipt.

**Done when** A retrieves the expected synthetic value, B can use the same tool but cannot retrieve it, a forbidden tool yields zero upstream invocations and every decision has a trusted issuer, principal and record outcome or verified stopping point. Keep this case as the regression test for every milestone.

### M02 — Identity, tool governance and lifecycle

**Owners** Identity engineering, data owner and application team. Build on M01.

- [x] M02.01 Document the audience, issuer, tenant, allowed clients, subject type, roles or scopes, backend principal and data owner for each hop in the pilot routes. Keep workload credentials separate from user delegation. Validate signature, validity and identity claims, and reject contradictory subject types. Use the signed client ID for authorization. Proof: [route contracts and release checks](contracts/routes/README.md) and [signed-token cases](tests/test_records.py).
- [ ] M02.02 Retain managed identity for shared model inference and narrowly grant the required backend operations. For delegated MCP, pass a token only within its intended resource boundary. The redeeming confidential API validates it and performs [on-behalf-of](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow) for a distinct downstream audience. Test wrong audience matching role text, missing scope, stale permission and direct backend calls.
- [ ] M02.03 Add an autonomous identity with sponsor, expiry, explicit workload role, approved tool subset, budget and independent revocation. Test one permitted background action and one prohibited user record. No fabricated user and no OBO for an unattended principal. Evaluate [Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin) only where supported.
- [ ] M02.04 Bind a write approval to subject, client, action, canonical arguments, destination, expiry and single-use nonce at execution. Use an idempotent business key. Test original, replay, mutation, expiration, lost response and retry. Exactly one committed change. Human approval in an agent UI alone is insufficient.
  - The [loopback write replay](services/README.md#write-approval-replay) proves one transactional synthetic change, refusal of modified and expired approvals, and stable receipts after a dropped response. An authenticated cloud approval issuer, durable shared store, live write scope and agent authorization still need verification.
- [ ] M02.05 Add a vendor adapter contract. Require consented user delegation or a verified entitlement mapping before permitting sensitive use. Compare two users against direct source permissions. Keep the application-only vendor profile read-only and non-sensitive until that proof exists.
- [ ] M02.06 Implement `scripts/lifecycle.py` to inventory sponsors, stale permissions, group links and orphaned routes. Transfer ownership before departure or disable the service. Revoke client grants and sessions under the owner identity. Verify stale tokens and active sessions against runtime denies.
  - The [scoped lifecycle verifier](docs/lifecycle.md) compares directory and gateway snapshots with approved route ownership, sponsorship and grants. The fixture detects one orphaned route, two stale grants and one stale group link. A synthetic transfer and withdrawal leaves the unrelated entitlement intact. The [local handler replay](docs/lifecycle.md#replay-a-blocked-subject-locally) uses a subject block to deny the unchanged and fresh fixture tokens and an old direct Records token. The blocked Catalog calls do not forward and the unrelated control succeeds. The owner-run departure, revocation and cloud session replay still gate acceptance.
- [ ] M02.07 Build automated negative tests for Q02, Q09, Q15 and Q22. Verify no role grant is implicit in route submission. Record policy versions and data-owner sign-off.

**Done when** tests demonstrate user, workload, gateway, backend and deployment identities remain distinct through onboarding, changes, denial and retirement.

### M03 — Turn platform access into a team product

**Owners** Platform engineering and two pilot teams. Dependency M01. Apply in the lab first.

- [x] M03.01 Turn [catalog.yaml](examples/catalog.yaml) into a validated schema with owner, support queue, service type, stable URL, lifecycle, callers, grant owner, permission model, tool schema, network profile, residency, recovery, streaming, budget, log location, retention, suspension contact and retirement window. Fail on placeholders and undecided controls at promotion. Proof: [manifest validator and local tests](docs/publishing-standard.md#validate-and-review-a-submission).
- [ ] M03.02 Build `scripts/publish.py validate|plan|verify|withdraw` and templates for a web route, API, model and MCP. Generate Terraform inputs, reviewed XML policies, catalog entries, test cases and a readable change diff from a single enabled declaration. Reject overlapping host/path, privilege expansion without approval, unsupported capabilities or an unowned backend.
- [ ] M03.03 Replace directory-driven role discovery in the internal `add-gw-app-roles.tf` and independent module wiring in `apim-aigw.tf` with one manifest set. Preserve existing IDs through import and moved blocks. Keep application grant approval with the permission owner. Require a zero-replacement plan for existing model routes and registrations.
- [ ] M03.04 Define `infra/modules/mcp/` via [AzAPI service/apis](https://learn.microsoft.com/en-us/azure/api-management/manage-mcp-servers-rest-api) using the tested API version, native MCP type, actual backend and streamable transport. Test preview availability before deployment. Preserve global validation and operation authorization. Read back effective policy, parent inheritance, audience selection, auth discovery and CORS preflight behavior. Reject any unauthenticated business operation.
  - The [policy inheritance check](docs/publishing-standard.md#review-inherited-policies) rejects missing, late, nested and duplicate parent-policy elements in team XML and runs in CI and policy publication. The standalone lab uses a separate, reviewed inline-authentication profile. Q05 still requires live drift detection, correction and the effective operation policy readback.
- [ ] M03.05 Restrict service-level policy write access to the platform publisher. Pilot [APIM workspaces](https://learn.microsoft.com/en-us/azure/api-management/workspaces-overview) only for compatible APIs. Native MCP is excluded. Verify team A cannot read team B secrets, edit its route, use another credential or change global policy. Ensure no direct editor privilege can exercise a shared privileged managed identity.
- [ ] M03.06 Version vendor tool names, schemas and permissions. Compare a fresh tools/list with the reviewed version. Reject unknown names and schema drift during calls as well as in CI. Pin nonempty allowed tools. [Foundry treats an empty list as allowing all tools](https://learn.microsoft.com/en-us/azure/ai-foundry/agents/how-to/tools/model-context-protocol).
  - `publish.py verify-tools` checks an authenticated discovery capture against a reviewed promotion, including request IDs, every cursor, and exact input and optional output schemas. The protected-read probe checks the Catalog tool schema before calling it. The repository pull-request workflow runs these negative tests and the mocked Terraform suites. Live vendor enforcement and internal promotion remain open. [Discovery and CI checks](docs/publishing-standard.md#verify-live-tool-discovery-against-a-reviewed-plan)
- [ ] M03.07 Reconcile names, approved endpoint URL, schema version, owner, support and deprecation in [Azure API Center](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server) via ARM or a supported script. Verify discovery from the developer perspective, actual client routing, updated version and withdrawn routes independently. Link to the scoped dashboard and team onboarding instructions.
- [ ] M03.08 Publish, upgrade, rollback and withdraw a second team's read-only endpoint using the pipeline. Time the handoffs. Require explicit review only for expanded authority, data class, new destinations or risk. Compare with manual onboarding.

#### Azure API Center implementation

The [disposable Free foundation](infra/lab/api-center/) can be tested without an APIM route. Free supports one linked source. Run the two-source automatic synchronization case on a separately costed eligible Standard catalog. A curated Free catalog can present approved metadata for both gateways, with each source validated separately.

Run `python3 scripts/catalog_fixture.py --run "$RUN"` against the applied Free foundation to rehearse create, version, and retire over ARM. The [live fixture evidence](docs/local-proof.md#live-api-center-metadata-lifecycle) covers design metadata only. Keep M03.07 and M03.12 open until the promoted endpoint, reader access, live invocation, and withdrawal pass.


**Decision for Q08** — Use Azure API Center as the shared design-time inventory for approved APIs and remote MCP servers across central and certified team gateways. Product teams own the declared service and support metadata in Git. Gateway owners control the effective route. The catalog lets a developer find the correct service and ask for access. It is outside the HTTPS request path. Neither a catalog role nor an agent registration authorizes a tool invocation. Start with API Center Free for the Basic v2 proof. Move to Standard for broader enterprise inventory if needed; Microsoft currently offers Standard at no additional charge while an eligible Standard v2, Standard, Premium or Premium v2 APIM remains linked. Verify current plan eligibility at run time.

**Delivery order** — Build after the M01 protected read. Start with one approved APIM and one synthetic remote MCP server in the lab. Demonstrate discovery before onboarding a second team. Repeat on the separately operated gateway in M08. Do not introduce a second APIM hop to populate the catalog.

| Source of truth | Implementation contract | Example for the protected read |
|---|---|---|
| Product Git manifest | Stable service key, accountable owner, contact, classification, grant process, approved URL, schema digest and lifecycle | `catalog/tools` • `example-product-team` • `read_record` |
| Gateway operator | Actual subscription, APIM resource ID, API ID, deployment, environment, policy revision, private origin and drift status | `POST https://tools.example.invalid/catalog/mcp` via the approved WAF |
| API Center | [Asset, version, definition, environment and deployment](https://learn.microsoft.com/en-us/azure/api-center/key-concepts). Map generated source IDs to the Git key. Preserve each distinct deployment. | Remote MCP server, reviewed tool contract, SCR environment, approved consumer URL |
| Entra and backend | Authorized clients, scopes, roles, consent, active blocks and record ACLs | Reader group can discover. An authorized client still needs `tools.invoke` and delegated `records.read` for user data. |

- [ ] M03.09 Platform owner inventories existing API centers, portal owners, audiences, environment isolation, eligible region, service tier, source limits, billing and provider registration. Choose Free for a small-scale Developer classic or Basic v2 proof, or confirm Standard no-additional-cost eligibility when a qualifying APIM is linked. Choose a restricted inventory for raw imports when sources include unpublished APIs or origin hosts. Reuse only a center whose readers may see its full inventory. Keep DEV/SCR and production visibility separate where required.
- [ ] M03.10 Add `infra/modules/api-center/` and separate catalog state for `Microsoft.ApiCenter/services`, managed identity, metadata schema, environments, approved role assignments and protected outputs. Default disposable Developer and Basic v2 proofs to Free. For a disposable center upgraded to Standard under an eligible Standard v2 link, record the active benefit and switch back to Free or destroy the disposable center before removing the eligible APIM. Pin supported provider and ARM versions. Import reusable resources. Use AzAPI or a version-pinned `az apic` script for gaps. Guard shared centers and integrations against accidental replacement. Test repeat apply with zero changes and prove the catalog principal cannot edit gateway policy.
- [ ] M03.11 Configure [one-way APIM inventory sync](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis) per eligible source in the same Entra directory, using full resource IDs across subscriptions. Assign the API Center managed identity **API Management Service Reader** only at each approved APIM scope. Do not rely on automatic sync for an immediate release gate; it can take up to 24 hours. Review metadata and specification exposure before linking, including service-level MCP servers. Import definitions only after scrubbing example bodies, secrets and private URLs. Use `az apic integration create apim` or an approved [AzAPI source resource](https://learn.microsoft.com/en-us/azure/templates/microsoft.apicenter/2024-06-01-preview/services/workspaces/apisources) after version review. Keep the effective integration ID and last sync result.
- [ ] M03.12 Implement `scripts/catalog.py plan|sync|diff|verify|retire` with an explicit tenant, subscription, center, environment and run. Compare Git, APIM readback and paged API Center inventory by immutable source ID and deployment. Enrich supported fields only. For a non-APIM gateway or when sync exposes a private origin, publish a curated [remote MCP asset](https://learn.microsoft.com/en-us/azure/api-center/register-discover-mcp-server) in the developer-facing inventory. Use one writer per field and deployment. Never advertise the direct APIM host, a private backend, an unsigned schema or a disabled route. Flag missing, duplicate, stale and unexpected deployments.
  - The [curated release verifier](infra/lab/api-center/README.md#verify-a-curated-mcp-release) derives publication metadata from the reviewed promotion, checks an exact source APIM revision and API policy hash, and verifies the named API Center deployment, version, environment and definition. Mocked responses exercise same-tenant cross-subscription drift. A [live Free catalog rehearsal](docs/local-proof.md#live-api-center-deployment-references-and-withdrawal) verified two synthetic versions, wrong-version refusal and both withdrawals. [The catalog scenario](infra/lab/api-center/README.md#run-the-disposable-rehearsal-as-one-scenario) now combines budget review, the Free catalog plan, evidence hashing and verified teardown. Automated publication and retirement of the actual route, live consumer discovery and invocation remain open.
- [ ] M03.13 Entra custodian completes H1 for the [API Center portal](https://learn.microsoft.com/en-us/azure/api-center/set-up-api-center-portal). Require Entra sign-in, register the exact portal redirect URI and assign **Azure API Center Data Reader** to a test group at the center. Disable anonymous catalog access. Test an anonymous visitor, excluded user, catalog-only reader and authorized invoker separately. A reachable sign-in page is expected. Keep confidential metadata out of a broadly readable center. Retain approval and remove temporary assignments after testing.
- [ ] M03.14 Run a consumer journey from a clean client. Search by service or tool, identify owner and support, obtain the approved URL, attempt a tool with discovery rights only and observe refusal. Obtain a separately approved token, invoke and join to a fresh APIM decision. Change the reviewed version, test rollback and record catalog convergence. Exercise an inventory outage while an existing authorized client calls its known URL. Pause new discovery publication until reconciliation succeeds.
- [ ] M03.15 Exercise suspension, retirement and orphan cleanup. Enforce deny at APIM and backend first, replay an active session and verify zero upstream effects. Remove the service route through the owning pipeline, withdraw its advertised deployment and poll for convergence. Microsoft documents sync delays up to 24 hours. Record pending state and alert on a breached deadline. Do not unlink an APIM source to remove one API. Removing that integration deletes its synchronized inventory, environment and deployments. Preserve historical evidence and test that unrelated routes stay discoverable.
- [ ] M03.16 Validate the [Foundry private tool catalog preview](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/private-tool-catalog) separately with the Foundry owner. If approved, link only the curated API Center, find the intended remote MCP server in a pilot project and verify an actual user call through the approved hostname. Check whether a disallowed asset is visible. Record version and reachability. If unavailable, use the approved URL from the portal and document preview deferral. Keep Agent 365 inventory and consent, Studio connections and desktop client registration independent.

**Owner fallback** — At Stryker the Azure owner can collect permitted ARM readbacks. Request the portal application, delegated permissions and consent from the Entra custodian. Each federated owner grants scoped read access or returns a redacted export. Where catalog automation is unavailable, the API Center operator uses **Integrations → New integration → Azure API Management**, selects the source and environment, reviews the definition option and verifies imported records. For a curated MCP entry use **Register an asset → MCP server → Remote**, choose the environment, set the approved WAF URL and validate discovery as a test reader. Store the approval, source IDs, timestamp, inventory diff and restricted readback. Leave the gate open if the access or evidence is unavailable.

**Done when** a second team can onboard and roll back under scoped access, a reader finds the correct URL and owner, discovery alone fails to authorize a tool, release and withdrawal converge, and no unauthorized origin or stale deployment remains visible. Store Q08 evidence in the appropriate lane. Repeat against the second subscription for Q20.

### M04 — Private ingress, egress and streaming

**Owners** Enterprise networks, platform and product connectivity. Dependency M01. Start with a separate test host.

- [ ] M04.01 Inventory DNS, certificates, WAF, private resolvers, rules, IP dependencies, existing gateway consumers and any enterprise edge already outside the reviewed code. Identify who can update each. Test each client runtime's reachability, including hosted Studio and Foundry.
  - The [edge inventory and owner walk-through](docs/tenant-preflight.md#edge-and-dns-owner-walk-through) lists visible Azure resource metadata through scoped reads and records what DNS, edge, gateway and security owners must supply. Corporate effective configuration, change authority and hosted-client reachability remain open.
- [ ] M04.02 Add `infra/modules/edge/` and internal changes to `networking.tf`, `routing.tf` and `apim-aigw.tf`. Reuse an approved existing regional WAF when possible. Otherwise deploy WAF_v2 only under the separate `edge-waf` cost gate and destroy it after its evidence is exported. Use separate employee/private, partner and public listener policies. Keep direct web sign-in and API bearer validation separate. Verify TLS, trusted host/SNI, certificate renewal, health probes and forwarded headers.
  - [Employee ingress Terraform](infra/modules/edge/) implements the private WAF listener, versionless certificate reference, APIM Host and SNI validation, and access/firewall diagnostics. The [guarded edge stage](infra/lab/network/README.md#run-the-private-employee-edge-slice) requires its own reservation, an existing feature registration, the private APIM readbacks and the reviewed digest. Mock plans verify the perimeter and stage wiring. Live employee, partner and public proofs remain open.
  - [Private WAF estimate](infra/modules/edge/README.md#quote-the-private-waf-slice) prices the fixed and reserved capacity meters separately and validates the cost profile. The two-hour East US example was $11.54 including illustrative owner allowances. The campaign could reserve $0.05.
  - [Employee edge evidence checks](infra/lab/network/README.md#verify-the-employee-edge) bind the ARM controls, inside and outside probes, and exact WAF logs to one output snapshot. The synthetic header control requires a WAF 403 before forwarding, a matching terminal firewall event and an independent allowed request. The reusable module leaves the control disabled unless the disposable root enables it. Run it against the deployed edge before accepting this portion.
- [ ] M04.03 Use the `apim-standard-v2-network` profile for a separate one-region, minimum-capacity run. Create a Gateway [private endpoint](https://learn.microsoft.com/en-us/azure/api-management/private-endpoint) on a nondelegated subnet with linked `privatelink.azure-api.net` and DNS forwarding. Create a dedicated [outbound integration subnet](https://learn.microsoft.com/en-us/azure/api-management/integrate-vnet-outbound) delegated to `Microsoft.Web/serverFarms`, with required NSG and Key Vault egress. Test an isolated synthetic backend. Confirm the public gateway path is disabled before accepting the private-only ingress result. Document that Standard v2 management plane and developer portal remain public and that this is not Premium v2 VNet injection. Destroy the entire network profile before moving to another cloud tier.
  - The [Standard v2 lab](infra/lab/network/README.md) implements staged private endpoints, a managed-identity synthetic origin, guarded budget-first deployment, and separate control, private and public probes. Terraform plans and receipt tests passed offline. Azure verified the closed public gateway and the expected 403 externally. The runner now checks the exact Marketplace image and available compute quota. An inside HTTP 200 with both private DNS resolutions and an APIM request ID remains the missing live receipt. [December 20 live evidence](docs/local-proof.md#standard-v2-private-client-quota)
- [ ] M04.04 Inventory Azure service dependencies and approved vendor hosts from firewall logs. Replace broad HTTP/S allow rules in stages. Rehearse DNS, identity, telemetry, certificate and model dependencies. Preserve a rollback rule set and test required destinations and denied unapproved test destinations.
  - The [egress collector and cutover runbook](docs/egress-inventory.md) scopes Azure Firewall observations by source subnet and preserves distinct FQDN and IP evidence. The classic Firewall Terraform module and plan guard model a subnet canary and identify competing HTTP/S allows, including unchanged network rules. Corporate inventory, wiring the module into SCR with approved inputs, and live replay and rollback remain open.
- [ ] M04.05 Enable WAF request inspection, disable [response buffering](https://learn.microsoft.com/en-us/azure/application-gateway/proxy-buffers) on the streaming path and set [APIM forwarding](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events) accordingly. Avoid response-body policy reads. Inventory real transports. Keep [Front Door](https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/websocket) off SSE paths.
  - The private employee edge module enables Prevention and request-body inspection while disabling the edge response buffer. Verify the effective settings and stream across the live WAF, APIM and runtime chain.
- [ ] M04.06 Add `scripts/transport.py` tests for JSON, discovery challenge, initialize, tool list, events delivered incrementally, cancellation, idle heartbeat, long session, reconnect and safe retries. Compare first-event latency, gaps and completion against service targets. The JSON-only lab probe cannot fulfill this gate.
  - The [streaming probe and isolated fixture](docs/transport-proof.md) verify progress, heartbeats, buffered-response refusal, client disconnect and a fresh retry over local HTTP. The runtime verifier also joins the observed cancellation and both completed control calls. This uses MCP 2026-07-28 while the protected-read handler retains its earlier protocol. Repeat against the Azure path and supported client matrix with the live runtime log projection.

**Done when** supported clients work over approved paths, unapproved origins fail, WAF remains effective and streaming survives the real chain without buffering or duplicate effects.

### M05 — Make one incident explainable across Azure services

**Owners** Observability engineering, SOC and product owners. Dependency M01. Do not wait for M365 connectors.

- [ ] M05.01 Extend `logs.tf` using existing workspaces, per-API App Insights diagnostics and [native MCP telemetry](https://learn.microsoft.com/en-us/azure/api-management/monitor-mcp-servers). Inventory available diagnostic categories per resource. Add WAF, APIM, model, team runtime, backend transaction, key management and firewall signals. Check duplicate ingestion and table-level costs.
  - The [regional diagnostics inventory and Terraform module](docs/regional-diagnostics.md) account for existing routes and category groups before adding approved signals to an existing workspace. The module requires advertised categories and rejects payload logging categories. Corporate readback, fresh ingestion across sources and table-level cost evidence remain open.
- [ ] M05.02 Emit structured allow, deny, authentication error, throttle, forwarding and outcome events using the [evidence contract](#evidence-contract). Ensure early failures can be explained even without a parsed user. Do not sample away mandatory security events. Propagate trace context and separately generate a trusted request ID.
  - The two disposable APIM policies emit [request lifecycle telemetry](docs/regional-diagnostics.md#verify-the-apim-request-lifecycle) using the trusted APIM request ID and a policy revision that includes the shared template. Local verification covers exact HTTP-span joins, pre-forward decisions, authentication errors, throttles, backend errors and response transport. Live APIM expression execution, routed throttle and independent backend receipts remain open.
- [ ] M05.03 Add regional `queries/` for gateway decision-to-request, scoped backend activity, denials, high token usage, exceptions, drift and missing heartbeats. Use [cross-workspace queries](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cross-workspace-query) only within allowed boundaries. Test team reader, central investigator and unauthorized user. Demonstrate that disallowed raw logs remain regional.
  - The [protected-read regional queries](queries/protected-read/) now join the APIM policy trace to the HTTP span by operation and parent and select only run-scoped metadata. The collector checks the signed caller against the approved lab identity, correlates Catalog and Records, and rejects duplicate span evidence. Azure ingestion, cross-workspace controls and agent correlation remain live gates.
  - [Regional investigation queries and reader proof](docs/regional-diagnostics.md#investigate-regional-signals-and-prove-reader-access) cover denial, token, exception, policy-write and missed-probe evidence. The count-only access matrix requires an independent positive witness for the regional event and explicit authorization failures for denied roles. Workspace readback and live role receipts remain open.
- [ ] M05.04 Extend `scripts/collect.py` with source-specific Azure schema adapters, bounded retries, delayed polling, resume, separate primary and retry records, approved regional evidence pointers and protected export. Include policy/identity snapshots, AppRequests, AppTraces, GatewayLogs, MCP diagnostics, network evidence and backend event counts.
  - The [lab collection runner](#c-collect-evidence-in-one-protected-place) now binds Azure rows to request IDs, adds lifecycle and native MCP projections, and preserves per-source polls and digests. A resumed collection retains completed candidates and continues the original Purview job. A new retry retains its own collection with a parent reference. Regional policy/identity pointers and broad live adapter evidence remain open.
- [ ] M05.05 Extend the two-call `scripts/reconcile.py` to handle backend and agent IDs, ambiguous and unmatched events, retry deduplication and known negatives. Reject duplicate traces that collapse different calls, contradictions and missing decisions. Test an identical concurrent query, HTTP 200 tool error, timeout after commit and denial before forwarding.
  - [Incident reconciliation](docs/incident-reconciliation.md) joins reviewed source receipts by attempt, APIM request and HTTP span, and verifies one durable write across a timeout and retry. Local checks cover concurrent identical backend queries, HTTP 200 tool errors, ambiguous or unmatched records and denied calls with a complete zero-count window. Attached cloud and hosted-agent evidence remains open.
- [ ] M05.06 Validate retention by table with privacy owners, evidence access logs, deletion at expiry, storage region, key rotation and alerting on ingestion delay, redaction failures, budget exhaustion or dropped events. Keep mandatory commits and audit writes transactionally coupled or use a durable outbox with recovery tests.
  - [Retention and evidence storage readback](docs/evidence-retention.md) verifies reviewed table values, storage location, lifecycle configuration and access log routing. The Terraform module patches existing table retention while preserving the table plan. Real expiry, key rotation, alerts and deployed transaction recovery still need owner-reviewed evidence.
- [ ] M05.07 Add plan → deploy → health → authorized client calls → collect → reconcile → durable export → cleanup. Checkpoint each stage, resume without repeating writes, support a user sign-in pause, cancel safely and run finally cleanup. Give the recovery worker a scoped expired-resource inventory. Keep tenant services, durable security workspaces and source logs outside disposable state.

**Done when** an investigator can identify the stopping point and business result of a success, gateway refusal, backend denial and ambiguous call without prompts, raw tokens or unrestricted workspace access.

### M06 — Agent 365, Purview and tenant-wide governance

**Owners** Tenant integration lead, identity administrator, audit owner and agent builders. Run H1–H4 first in the lab. Corporate tasks remain delegated.

- [ ] M06.01 Build `scripts/tenant_preflight.py` with read-only inventory of tenant, subscriptions, role scope and expiry, app ownership, CLI versions, actual service plans, audit recording, Agent 365 enrollment, data location, existing connectors, cost and user/device eligibility. Distinguish insufficient permission, unsupported, unlicensed, no events and healthy. Do not create parallel tenant-wide integrations.
  - [Read-only preflight](docs/tenant-preflight.md) covers bound Azure subscriptions, active role schedules, Defender for Cloud plan settings, optional Sentinel workspaces and Graph licensing and app-owner reads. Owner evidence and fresh-event checks are required to close this task.
- [ ] M06.02 Implement `scripts/agents.py` for desired agent identities, registration, permission diff, telemetry configuration and readback. Use the [Agent 365 CLI](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/reference/cli/setup) for supported agents and [Microsoft OpenTelemetry](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/microsoft-opentelemetry) for owned runtimes. Check registration for service-to-service export or consent for delegated telemetry. Verify one fresh invocation and the intended export destinations.
  - The [scoped Agent 365 readback](docs/agent365-readback.md) verified the lab license inventory and the two Microsoft service principals. It also provides a permission diff and exact export-response verifier. Catalog access, approved agent registration and destination evidence still need live verification.
- [ ] M06.03 Complete H2. Inventory actual APIM gateway/server registrations and map them to approved owners. Test a controlled server suspension and restoration on an isolated route. Verify no client can reach an unauthorized direct origin inside the controlled perimeter. Record off-network/public vendor limitations.
- [ ] M06.04 Evaluate the [Agent 365 integration matrix](https://learn.microsoft.com/en-us/azure/api-management/agent-365). Supported v2 tiers provide inventory and server controls. Keep custom tool policy. If native individual tool controls, activity or inspection are required, evaluate a separate [AI Gateway](https://learn.microsoft.com/en-us/azure/ai-gateway/ai-gateway-resource) pilot using the current resource type. Verify region, preview approval, static tool list, cost, private ingress and [delegated threat evaluation](https://learn.microsoft.com/en-us/azure/ai-gateway/policy-tool-threat). Test a JSON-RPC error over HTTP 200. Do not assume app-only calls are inspected.
- [ ] M06.05 Treat [BYO Tooling Gateway](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server) as a separate experiment for supported clients. Verify current support before use. In Studio record registry status, approval, actual tool selection, execution and the gateway event. A consent grant or pending entry cannot pass. Do not require unsupported clients to traverse it.
- [ ] M06.06 Complete H3. For each authorized cloud user and execution, collect invocation, tool and inference when present. Recover the signed caller through the parent. Compare audit TraceId with Azure OperationId and preserve exceptions. Confirm whether the chosen Graph API returns needed fields. If it does not, use the approved Purview export adapter and document that boundary.
  - Locally verified that the matcher can follow an intermediary dependency chain from an approved Application Insights component to the Agent 365 tool and invocation. The proof requires a live, independently reviewed destination export and separate receipts for each attempt. [Evidence collection](docs/agent365-readback.md#collect-an-instrumented-intermediary)
  - The [audit correlation verifier](docs/agent365-readback.md#match-a-delegated-agent-call-to-apim) now distinguishes exact parent-span attribution from a shared trace, validates the human caller on the invocation, and reports retry ambiguity and optional inference gaps. The live destination export and source review remain open.
- [ ] M06.07 Separate M365 control-plane visibility from traffic enforcement. Prove which app-only, browser, managed desktop and unsupported agent paths emit data. For unsupported paths provide an alternative source and a documented residual gap. No blanket coverage claim.

**Done when** the SOC can locate an in-scope agent, identify its owner and activity, demonstrate the enforced control and show each supported join or an explicitly unresolved gap. Corporate entitlement evidence must be acquired in the corporate lane.

### M07 — Sentinel, Defender and emergency response

**Owners** SOC, Defender, endpoint, tenant and subscription teams. Dependencies M05 and relevant H4–H7.

- [ ] M07.01 Build `infra/security/` with separate state for approved long-lived resources. Discover and reference current Sentinel onboarding and primary workspace before any changes. Use AzureRM or AzAPI for [scheduled rules](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/alertrules), workbooks, action groups and only supported connectors. Keep tenant service configuration separate from ephemeral runs.
- [ ] M07.02 Generalize the Observable-MCP one-request Sentinel test into versioned queries. Detect policy tampering, abnormal denials, anomalous cross-client activity, unapproved tools, lost telemetry and unexpected access. Tune with negative controls and bounded lookbacks. Include tenant and account mapping, request ID, gateway, tool and policy version. Never page production for synthetic tests.
- [ ] M07.03 Generate an isolated test event and verify scheduled rule → alert → incident → linked account and evidence in Defender XDR. Use a unique run tag and test queue. Confirm underlying event and product source. Check alert grouping, duplicates, permissions and a no-match control. Close only the test incident using the owner's procedure.
  - The [Sentinel rule and verifier](infra/security/README.md) cover authenticated unapproved-tool denials and an exact timed QA case. The [workspace fixture and benign replay](infra/lab/sentinel/) verified onboarding and produced one ARM-linked Sentinel alert and incident. The protected gateway incident, workspace log join, Defender portal visibility, additional operational detections and SOC handoff remain open.
- [ ] M07.04 Complete H5 and H6. Deploy approved endpoint profiles, verify device health and process/network events on a managed test device. Check local agent discovery, actual agent and tool events in Defender for Cloud Apps and consent posture. Query approved graph surfaces with a purpose-specific reader. Do not infer a cloud request from a process name or time alone.
- [ ] M07.05 Complete H7. Confirm Defender for Cloud AI workload coverage and subscription billing before enabling any new plan. Test alerts with supported benign simulations. Document coverage eligibility of each REST API, excluded workspaces and remaining MCP gaps. Keep prompt evidence disabled until separately authorized.
- [ ] M07.06 Implement `scripts/suspend.py` and `scripts/guard_policy.py`. Separate kill authority from deployment. Disable affected subject, client, tool or server on all approved paths and backend. Revoke grants, refresh application caches, test existing sessions and leave unrelated services functional. Measure enforcement from the recorded decision time. Five minutes is the **proposed pilot target**.
- [ ] M07.07 Rehearse Agent 365 block → capture managed policy and version → concurrent Terraform change → conflicting update refused → retried deployment preserves deny → known-good unrelated operation → independent security release → restored authorized call. Use per-resource locks, conditional writes where supported and backstop denial at the backend. A generic ignore-changes rule is insufficient.
- [ ] M07.08 Verify the same behavior for a federated operator and rollback. If policy ownership cannot be reconciled, quarantine the route and retain the deny. Alert on an unexpected removal. Exercise denied restoration by a regular publisher.
  - The [staged suspension and guarded publication](docs/suspension.md) provide a security-owned runtime state table, conditional APIM policy writes and local race tests. Live Azure and Agent 365 enforcement, independent release authority, client-scope revocation and the dual-gateway timing drill remain open.

**Done when** an incident is reproducible and correctly attributed and every active route honors emergency controls during deployment, rollback and session reuse.

### M08 — Certify a federated team and run the real matrix

**Owners** Central and domain operators, agent builders, independent SOC reviewer. Dependencies M02–M07. Where a connector is blocked, run the achievable subset and keep full coverage open.

- [ ] M08.01 Provision or select two distinct test subscriptions under the same verified tenant. Use scoped provider aliases and independent state. A is platform-operated. B is domain-operated. Confirm different subscription IDs, separate release identities and local investigation controls. A second resource group does not qualify.
  - Post Proof Development and Local Missions Development are the lab pair, with East US selected. Azure readback confirmed that the APIM provider is registered in both. Separate release and investigation access still need live evidence.
- [ ] M08.02 Deploy the same versioned tool contract to both gateways. Register both, verify policy inheritance or equivalent enforcement, controlled backend ingress and telemetry into their authorized destinations. Publish the team's conformance result and expiry. Demonstrate independent rollback.
- [ ] M08.03 Configure separate OAuth clients/connections for Microsoft Foundry, Copilot Studio and Codex desktop. Preserve per-user sign-in. Confirm the real connection URL, client, agent ID if available, model if known, account, session and runtime. A protocol harness or Codex CLI cannot stand in for a desktop or hosted-agent run.
  - The [federation identity root](infra/identity/federation/README.md) plans one resource app, distinct role assignments and two principal-only consents per client, with a read-only Graph verifier. For Foundry and Studio connectors that issue a callback after setup, the guarded callback stage adds only the exact native HTTPS redirects to previously unbound web apps. Test accounts, real connector settings and live grants remain open.
- [ ] M08.04 Create `scripts/scenario.py federation` with a deterministic matrix, login checkpoints, actual tool-call verification, bounded collection and an operator import for unsupported surfaces. Resolve host reachability and role propagation before recording attempts. Keep OAuth and setup traffic out of primary counts.
  - The [federation evidence runbook](docs/federation-evidence.md) implements the matrix, private receipt import and bounded two-subscription APIM collection. The CLI has been exercised with synthetic evidence and mocked Azure replies. The optional lab runtime adds a synthetic MCP origin, independent execution ledger and bounded table reader. The optional APIM passthrough route emits the matching decision envelope and has mocked Terraform coverage. The guarded federation stages now wire Entra, gateway, runtime, image receipt and reverse-order cleanup into the existing budget checks. The two-run handoff binds the matrix and evidence collectors to the reviewed live route, Entra grants, policy and Terraform outputs, and assembles receipts by digest. Live gateway deployment, sign-in, policy execution and client adapters remain open.
- [ ] M08.05 Run all 18 cases. Each of **3 real clients × 2 gateways** executes Reader lookup allowed, Reader search denied before forwarding, Analyst search allowed. Expect 12 valid grants and 6 refusals. Compare role, policy revision, arguments, traces, backend counts, response validity and user-facing behavior. Preserve all retries and identify the selected primary attempt per case.
- [ ] M08.06 Repeat the protected-record test separately across both gateways with identical role and different entitlements. Execute two simultaneous calls, an app-only case, an unauthorized vendor path test within scope, a duplicate-write retry and an emergency block. These do not pad the primary count.
- [ ] M08.07 Give the independent reviewer a request reference and user alias. Recover gateway, policy, reason, subject, context confidence and business effect. Verify approved investigation across workspaces with no raw content relocation. Measure reconstruction time and missing sources. Publish an exceptions register for unavailable device or native telemetry.
- [ ] M08.08 Add an evidence normalizer per source that derives receipts from raw control outcomes, records unmatched data and outputs a signed cross-source index and one-page report. Produce separate lab and corporate columns. Require evidence references for every positive claim and refusal. Restrict outbound export by policy.
- [ ] M08.09 Repeat M03 discovery, negative authorization and retirement against two APIM instances in different subscriptions. Correlate two distinct source IDs to the gateway operators and advertised deployments. Remove one test deployment, verify the other remains discoverable and callable by its authorized user, and retain the before/after inventory and request traces. For an unsupported gateway prove the curated adapter supplies equivalent metadata and lifecycle evidence.

**Done when** both operators demonstrate the same contract, all 18 decisions are reconciled, and all required agent, device, backend and incident evidence for the supported scenarios is independently reviewed. Any missing required surface remains blocked.

### M09 — Capacity, continuity and economic decision

**Owners** SRE, FinOps, network and data owners. Dependency M04 and a measured baseline.

- [ ] M09.01 Add a per-product cost center, traffic class, per-user and per-workload rate, token and concurrency shares, streaming reservations, retry ceilings and budget alerts. Account for AI inference, blocked calls, network, WAF, gateways, ingestion, retention, private connectivity, licenses and dual running. Compare expected and observed cost per successful task. Record both the profile estimate and available actual-cost data for every disposable run. Do not treat delayed billing as permission to keep a test stack alive. Avoid summing retries as unique benefits.
  - The [campaign cost report](docs/campaign-cost.md) collects posted Azure charges, estimates and teardown receipt state per run. The report keeps posted charges separate from deployable budget. Product attribution and fully reconciled usage remain open.
- [ ] M09.02 Load two products with synthetic data under an approved limit. Verify busy product throttling without starving another. Allocate shares across regions or use reservations for hard global caps because [gateway counters are local](https://learn.microsoft.com/en-us/azure/api-management/api-management-sample-flexible-throttling). Check failover does not double available spend.
- [ ] M09.03 Agree permitted regions separately for users, inference, storage, backups and logs. Check [model processing geography](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types). Record RTO, RPO, latency and capacity objectives. Use separate regional instances and state for [Standard v2](https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/service/api-management). Confirm quota, matching policy, certificates, keys and data recovery in the second region.
- [ ] M09.04 Add dependency readiness, not just a live gateway probe. Test public DNS routing only across approved origins and enterprise private DNS failover internally. [All degraded origins may still receive traffic](https://learn.microsoft.com/en-us/azure/traffic-manager/traffic-manager-troubleshooting-degraded). Refuse outside eligible locations in the service. Simulate unavailable model, exhausted quota, regional loss and all eligible origins lost.
- [ ] M09.05 Test unavailable signing keys, expired policy, failed authorization, down audit store, interrupted streams, retry after commit and queue saturation in a disposable simulation. Reject unverifiable actions. Stop sensitive writes when durable audit is unavailable. Recover pending audit without gaps or duplicate commits.
- [ ] M09.06 Rehearse weighted transition while preserving URL, client audience, redirects and sessions. Confirm rollback restores previous healthy private route, grants and data consistency while preserving active emergency blocks. Record RTO/RPO compared with signed targets.
- [ ] M09.07 Compare extending the shared instance, isolating selected domains and rebuilding against identical cost, availability, protocol and administrative criteria. Document actual failed requirements, migration costs and an accountable operator before selecting a split. Record the decision even when reusing the current gateway.

**Done when** the test suite measures isolation, recovery, security, budgets and rollback under representative load and the architect can explain why the selected topology is sufficient.

### M10 — Transfer to the corporate platform without depending on tenant administrator access

**Owners** Corporate Azure team, application custodian, M365 and SOC owners. Start read-only mapping earlier. Corporate acceptance happens internally.

- [ ] M10.01 Prepare a versioned transfer pack of authored modules, policies, queries, tests, dependency locks, SBOM, change diff, access requests, redacted examples, manual checklists and support contacts. Scan for secrets, personal IDs, local backends and lab endpoints. Obtain internal review and import through the approved GitLab workflow. Never import lab state.
- [ ] M10.02 With Azure Owner, inventory in-scope Azure resources, policies, assignments, networking, costs and diagnostic destinations. With Groups Administrator propose approved test groups and verify eligible memberships. With AI Administrator inventory permitted agent settings. Record denied operations and request application-owner and SOC support through H1–H8. Do not enable tenant services to discover whether they are licensed.
- [ ] M10.03 If identity handoff is unavailable, validate offline and in Azure scope only using an existing authorized principal where permitted. Keep the delegated user gate open. If a central reader is unavailable, provide the exact scoped query and time window for the owner to run. Record their redacted receipt or a blocker. Remove lab-only branches before promotion.
- [ ] M10.04 Integrate platform-owned changes into internal Terraform by small additive merge requests. Retain GitLab OIDC, remote backend, environment-specific provider constraints, imported IDs, stable names and protected promotion. The lab's Terraform/provider versions differ. Revalidate under the internal locks. Prevent replacements or plan conflicts with older APIM and the existing model service.
- [ ] M10.05 Roll out in SCR first. Replay baseline and protected paths, negative controls, policy guard, observability, costs and cleanup. Promote the tested revision through DEV and QA with fresh plans per target. Use a controlled production canary only after owner acceptance. Respect shared quota sequencing and planned client migration. Restore known-good routing on regression.
- [ ] M10.06 Collect independent corporate receipts for all applicable gates. Keep any unfulfilled requirement open in the status report. Match tenant-wide claims to inventory denominators and exemptions, including unmanaged devices, unregistered services, alternate connectors and unsupported agent clients.

**Done when** authorized corporate operators can deploy and operate their own copy without personal access or credentials, with each corporate requirement verified or explicitly held out of the release.

### M11 — Adoption, operations and closure

**Owners** Product enablement, service operations, SOC and the approving architect. Use M08 and M09 evidence for lab conclusions and M10 for any corporate claims.

- [ ] M11.01 Deliver a quickstart with a valid manifest, sample change request, platform and product responsibilities, time-to-first-call measurement, FAQ, escalation contacts, price allocation, incident lookup and retirement procedure. Include a self-check report before submission. Make a second team complete it without platform engineers editing that team's configuration.
- [ ] M11.02 Present a five-minute demonstration. Submit one endpoint, show allow and deny, trace the decision, switch to the independent gateway, suspend the tool and restore it. Distinguish real client footage from simulations. Avoid claims about environments or capabilities that were not exercised.
- [ ] M11.03 Review lead time, number of manual touches, cost per successful operation, missing evidence rate, time to explain an incident, suspension latency, rollback time and satisfaction with pilot teams. Compare with their previous process. Assign owners and review dates to unresolved items.
- [ ] M11.04 Complete [cleanup](#cleanup), inventory, evidence retention and final sign-off. Update the one-pager and record architecture decisions, unresolved commitments, exceptions, expiry and the next responsible team.

**Done when** the team experience is independently repeatable, response ownership has been accepted, evidence can be found after teardown and the release criteria below are satisfied.

## Automation map

**Available now** — [demo.py](scripts/demo.py) creates four temporary services, sends requests and verifies their events. [lab.py](scripts/lab.py) stages the referenced Terraform. [probe.py](scripts/probe.py) exercises a real test route when supplied with a delegated credential. [collect.py](scripts/collect.py), [reconcile.py](scripts/reconcile.py) and [index_run.py](scripts/index_run.py) collect, match and index the initial evidence. [verify.py](scripts/verify.py) checks the 23 decisions. Run the [offline tests](tests/test_proof.py) before any cloud work. The lab integrations still require live validation.

**Build next** — These are the target commands and file locations. They are work orders for the orchestrator. The first implementation must run `protected-read` by itself. Do not make the first call wait for the entire test suite. Implement `scripts/lab_cost.py` and the profile/lease support in `scripts/scenario.py` before any new cloud deployment. The current `lab.py` Developer classic replay may be the least-cost MCP baseline, but its public Hugging Face fixture is not the protected record proof. Reuse its reviewed Terraform foundation only after comparing its scope with the `protected-read` profile.

| Scenario to deliver under `scripts/scenario.py` | Upgrades supported | Proposed deployment, stimulus and evidence producer |
|---|---|---|
| `protected-read` | Q02, Q22 | `infra/lab/protected/`, `infra/identity/`, `apim-developer-mcp` profile, test user sign-ins and workload credentials. Record ACLs, downstream subject, business response and vendor entitlement control. |
| `governance` | Q03, Q05, Q08, Q10 | `scripts/publish.py` submits an approved manifest, malformed inheritance, cross-team edit and changed tool schema. `scripts/catalog.py` reconciles Azure API Center, runs a reader-only denial and checks version, rollback and withdrawal against source and edge. |
| `write-lifecycle` | Q09, Q15 | [Synthetic write replay](services/README.md#write-approval-replay) and [scoped lifecycle verifier](docs/lifecycle.md). Compare duplicate, changed and expired approvals, one committed transaction, and scoped directory and gateway inventories before and after departure. |
| `agent-audit` | Q06, Q16, Q19 | `scripts/tenant_preflight.py`, `scripts/agents.py` and H1–H8. Create test-only connections, invoke real clients, collect regional and tenant records, inspect source gaps and perform a restricted-reader test. |
| `revocation` | Q13, Q23 | `scripts/suspend.py` and `scripts/guard_policy.py` exercise a security-owned deny, concurrent publish, rollback and controlled restore. Read back managed and custom policy and measure the last success. |
| `federation` | Q01, Q20 | `infra/lab/federation/`, real agent connections and `infra/security/` detection content. Execute the 18 cases, check distinct subscriptions and access, then link the exact test denial to the incident. |
| `network-private` | Q07, Q14 | `apim-standard-v2-network` profile; `infra/modules/edge/` and `scripts/transport.py` exercise private endpoint, DNS, outbound VNet integration, listener profiles, direct origin refusal, idle intervals, incremental response, cancellation and reconnect. Add `edge-waf` only when WAF is the claim under test. |
| `recovery` | Q04, Q11, Q12, Q17, Q21 | `infra/lab/recovery/` and `scripts/load.py` exercise capped synthetic traffic, dependency faults, approved region failover, unchanged clients and rollback under active denial. Run only after its own estimate and expiry are approved. |
| `decision` | Q18 | `scripts/report.py` compares measured cost, isolation, recovery and team effort for the three options. Include the per-run estimate, actual cost available at closeout, teardown receipt and known delayed billing. The architect records a dated decision. Automation checks supporting evidence and approval reference. |

Each scenario must support a read-only plan, an explicit reviewed apply, test-only replay, collection-only resume and cleanup by immutable run ID. Store independent state per subscription and environment. Record each subprocess exit code, test assertion and omitted check. Use explicit timeouts, bounded backoff for reads, idempotency for writes and a durable progress ledger. Simulate cancellation after provision and after request submission. A rerun must recover the same objects, preserve failed attempts and avoid double execution.

**State ownership** — Platform state owns gateway, network and shared policy. Product state owns workload, permissions and data controls. Tenant bootstrap owns consent, registrations and integrations. Security state owns workspaces, rules and independent blocks. Disposable state owns only isolated scenario resources. Use stable references between states, scoped workload federation, encrypted backend locks, protected approvals and a separate reader for evidence. Never put secret values or user tokens in Terraform outputs or plan artifacts.

## Acceptance contracts

Run `python3 scripts/verify.py` to check the structure of this plan. Each Q row is executable via `python3 scripts/verify.py --scope lab --run "$RUN" --q Q01` with the relevant Q number. The script reads **measured, reviewed receipts**. It checks scope, artifact hashes and predicates. The [signed review gate](docs/acceptance-review.md) also checks separate producer and reviewer signatures against pinned trust. Corporate acceptance requires the signed gate. The verifier does not run cloud experiments or independently inspect source evidence. Build missing producers in the milestones above. Empty, failed or mismatched receipts keep the gate open.

| ID | Gate | Decision | Test to run and evidence to retain | Required observed integers |
|---|---|---|---|---|
| Q01 | M08 | Centralization | Publish once on each operating path. Compare policy IDs, negative controls and operator scopes. | `paths=2 distinct_operators>=2 mismatches=0` |
| Q02 | M01 | Delegation | A and B request R with equal tool rights. Verify data decision plus invalid audience refusal. | `permitted=1 record_denied=1 wrong_audience_denied=1 leaks=0` |
| Q03 | M03 | Team ownership | Team deploys and reverts. Attempt a forbidden cross-team change using its scoped test principal. | `publishes>=1 rollbacks>=1 cross_team_denied>=1` |
| Q04 | M09 | Recovery regions | Drain a dependency and lose a region. Record failover destinations, capacity and recovery objective comparison. | `region_loss>=1 capacity_loss>=1 prohibited_routes=0 objectives_met=1` |
| Q05 | M03 | Governance | Reject missing inheritance in CI. Detect controlled drift and check effective policy after correction. | `unsafe_rejected>=1 drifts_detected>=1 unresolved=0` |
| Q06 | M06 | Traceability | Reconcile agent, gateway and backend for an allowed and a denied call. Inspect one ambiguous negative control. | `attributed_allows>=1 attributed_denials>=1 false_joins=0 required_gaps=0` |
| Q07 | M04 | Exposure | Probe approved private, partner and public routes and a disallowed direct origin using authorized test targets. | `profiles=3 origin_refused>=1 bypasses=0` |
| Q08 | M03 | Azure API Center | Discover the approved URL and owner. Deny an excluded reader and a catalog-only tool call. Invoke with separate authorization, update and retire. Compare Git, APIM and catalog. | `discovered>=1 excluded_denied>=1 catalog_only_denied>=1 invoked>=1 version_updated>=1 retired>=1 stale_entries=0 origin_leaks=0` |
| Q09 | M02 | Write approval | Execute once, retry, mutate arguments and expire approval. Inspect business transaction count. | `commits=1 replay_safe=1 mutation_denied=1 expired_denied=1` |
| Q10 | M03 | Vendor drift | Introduce an unknown tool and a changed schema in a fixture. Check CI and live policy. | `new_tools_blocked>=1 schema_changes_blocked>=1 unreviewed_calls=0` |
| Q11 | M09 | Fair use | Load one of two products, including retries during failover. Reconcile meter and ledger. | `products>=2 throttles>=1 peer_slo_met=1 overspend=0` |
| Q12 | M09 | Outages | Simulate identity, policy, routing and audit failures. Reconcile durable recovery. | `failure_modes>=4 unsafe_commits=0 audit_loss=0` |
| Q13 | M07 | Revocation | Measure worst observed suspension in seconds across both gateways, active session and data service. | `paths>=2 stale_sessions_tested>=1 elapsed_seconds<=300 post_block_successes=0` |
| Q14 | M04 | Streaming | JSON and real SSE with idle, cancellation and resumed sessions. Verify first event before end. | `json_ok=1 incremental=1 cancel_ok=1 reconnect_ok=1` |
| Q15 | M02 | Offboarding | Remove a test principal, expire a grant, transfer or retire an orphan and retest active sessions. | `departures>=1 stale_grants=0 orphaned_routes=0` |
| Q16 | M05 | Evidence locality | Authorized cross-workspace query, restricted user refusal, retention and redaction checks. | `workspaces>=2 scoped_queries>=1 refused>=1 prohibited_exports=0` |
| Q17 | M09 | Client migration | Compare URL, audience and calls before, during and after reversal with the same client setup. | `stages=3 client_changes=0 regressions=0` |
| Q18 | M09 | Rebuild decision | Compare three options against observed barriers, cost and SLOs. Attach dated architect decision, per-profile estimates and reconciled disposable-run costs. | `options=3 measured_baseline=1 decision_recorded=1 estimates_within_ceiling=1 actual_cost_reconciled=1 billable_resources_deleted=1` |
| Q19 | M06 | Tenant readiness | Read back permissions, licenses and live receipts from all required H1–H8 integrations. | `handoffs=8 required_missing=0 unapproved_grants=0` |
| Q20 | M08 | Federated evidence | Reconcile 18 unique client cases, two catalog sources, independent withdrawal, backend counters, a linked Sentinel incident and Defender source. | `subscriptions=2 catalog_sources=2 independent_retirement=1 clients=3 unique_cases=18 allows=12 denies=6 denied_forwards=0 incident_linked=1` |
| Q21 | M09 | Rollback | Measure recovery, duplicate transactions and preservation of emergency policy after reversal. | `rollback_ok=1 rto_met=1 rpo_met=1 duplicate_commits=0 blocks_lost=0` |
| Q22 | M02 | Nonhuman identity | Prove workload-only grant, denied user action and separate vendor entitlement comparison. | `workload_allow=1 user_access_denied=1 vendor_acl_verified=1` |
| Q23 | M07 | Emergency priority | Exercise conflict, redeploy, rollback and independent restoration with live denial checks. | `conflict_stopped=1 deny_preserved=1 rollback_denied=1 authorized_restore=1` |

A count of zero needs a working positive control and coverage of the full test window. A blocked vendor test, missing subscription or unsupported required surface cannot be marked matched. For a formally deferred feature record an exception, responsible owner, alternate control and expiry, and report partial scope. Never adjust predicates merely to turn a failing run green.

### Evidence contract

- Use UTC and capture both event and ingestion times. Index artifacts by environment, immutable run, case, attempt, source and policy revision. A client case ID helps navigation but is not proof of identity. Generate trusted gateway request IDs and propagate W3C traces. Keep request, conversation, span, session and transaction identifiers distinct.
- Capture signed tenant and effective principal type, subject alias, authorized application, agent and model if evidenced, service/tool/schema, gateway/subscription, region, action, policy, result, reason, forwarding state, protocol error, backend principal, opaque record and committed transaction reference. Exclude secrets, raw bearer claims, prompts, arguments, responses and private record content. Preserve only approved identifiers in regional protected storage.
- Join APIM decisions to HTTP spans by operation and parent span, then to the corresponding agent event using supported IDs. Record exact, contextual, ambiguous, missing and unsupported separately. A time match alone is insufficient. Device process activity is context. HTTP 200 may contain a tool error. Vendor success needs a valid result and, for writes, a committed effect.
- Store `evidence/<run>/<lane>/Qnn.json` next to reviewed supporting files. Use an immutable campaign index for multiple subruns, attest environment and revision for each, and rerun affected cases after changes. Record the run generator, query version, filters, source, limitation, selection reason, protected source reference, exported digest and collector exit code. De-duplicate by source event ID. Keep raw regional evidence in place where required and hash an approved signed pointer instead.
- Use an approved reviewer identity and audit trail outside Git. A protected reviewer verifies the underlying evidence before marking a milestone. The [signed receipt issuer and verifier](docs/acceptance-review.md) bind the artifact digests, measured criteria and the current decision row to separate producer and reviewer signatures. Keep the trust registry and its approved digest under platform security control. The corporate release pipeline still needs the approved signer registry and independent source review.

## Administrator handoffs

Use the following as the setup guide and as the checklist for work that must happen outside Azure Terraform. The lab owner may perform authorized steps with the required role. At Stryker, issue a scoped request to each named function. Prefer existing services and an owner-run query over permanent broad access. Every request must list tenant alias, application and service owners, exact environment, operations, time window, least privilege, expiry, proof needed, cost owner and undo action. Store the ticket ID, redacted readback and test result. No credentials in tickets.

| ID and owner | Script or IaC path to implement | When direct automation is unavailable or unauthorized | Required readback and reversal |
|---|---|---|---|
| H1 · Entra app custodian and consent authority | AzureAD app, service principal, scope, role and assignment modules with Graph for supported gaps | Entra admin center → App registrations. Create a single-tenant resource API with v2 tokens, delegated `Mcp.Invoke` and distinct `Mcp.Reader` and `Mcp.Analyst` user roles. Assign exactly one per replay user. Create separate public PKCE and confidential hosted clients with exact callback URIs. Add the approved API permission. Set enterprise app assignments, consent and any OBO downstream scope through the tenant owner. Use separate app-only roles. Supply IDs through protected inputs. | Sign in with fresh test identities and verify only selected claims and assignment readback. Owner removes test grants, credentials and lab-only registrations after dependency review. [Permissions and consent](https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview) |
| H2 · Agent 365 owner and tenant consent administrator | Agent registrations and export settings via supported CLI plus inventory readback. Tenant consent is a separate action. | Check [entitlements](https://learn.microsoft.com/en-us/office365/servicedescriptions/microsoft-agent-365/microsoft-agent-365). In Microsoft 365 admin center → Agents → Settings → Gateways review Azure API Management service and AI Gateway integration. Grant only under approved tenant change. The [policy operator consent](https://learn.microsoft.com/en-us/azure/api-management/agent-365) includes API policy writes and discovery across existing and future subscriptions. | Confirm server listing and actual block, retest and restore in the isolated lab. Record supported client matrix. Never undo shared tenant consent as part of sandbox cleanup. |
| H3 · Purview Audit and Exchange owners | Graph [create audit query](https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries), poll job and [page records](https://learn.microsoft.com/en-us/graph/api/security-auditlogquery-list-records). Use the permission covering the workload, potentially `AuditLogsQuery.Read.All` subject to approval. | Purview → Solutions → Audit. Confirm [recording and propagation](https://learn.microsoft.com/en-us/purview/audit-log-enable-disable), test-user license and delegated Audit Reader scope. Search UTC time, test user and agent operations. Supply a projected export with parent identifiers and source query ID. Do not switch on tenant recording from the lab pipeline. | A known invocation and tool attempt appear with attributable context. If a user filter omits child rows, investigate via an approved scoped owner query. Retain only allowed projections and expire temporary access. |
| H4 · Sentinel workspace owner and XDR administrator | AzureRM/AzAPI onboarding and rules for a designated workspace. Generalize `sentinel_mcp_rule.py` and `verify_incident.py` from the reference. | Check [workspace roles](https://learn.microsoft.com/en-us/azure/sentinel/roles). In Defender → System → Settings → Microsoft Sentinel, verify [workspace connection](https://learn.microsoft.com/en-us/microsoft-365/security/defender/microsoft-sentinel-onboard). Identify primary and secondary roles. Never replace a shared primary to prove a lab scenario. Enable only approved connectors and a test analytics rule. | Verify a fresh alert, entity, incident and source. Scope test suppression to the pilot. Remove only the run-specific test rule after export. |
| H5 · Defender XDR and Defender for Cloud Apps owners | Graph [advanced hunting](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery) with approved `ThreatHunting.Read.All` or owner-run queries | In Defender for Cloud Apps, verify the Microsoft 365 connector and [Microsoft 365 activities](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table). Scope access to applicable users, devices and workload tables. Run the filtered query in Advanced Hunting if automation lacks rights. | Require a fresh CloudAppEvents row matching the approved agent and window. Connected without data is incomplete. Revoke temporary reader access and leave existing connectors intact. |
| H6 · Intune and Defender for Endpoint owners | Version EDR profiles and group assignments via supported Intune automation. Use a protected package store. | Confirm [local agent discovery requirements](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents). Assign approved test device groups through [Windows EDR policy](https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/deploy-edr) or [macOS onboarding](https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune) with required permissions. Check Plan 2 and additional posture entitlement. | Verify check-in, sensor health, AgentsInfo, device process and network events. A missing network match stays missing. Offboard only a disposable device through its owner. |
| H7 · Subscription security and privacy owners | Read [Defender pricing](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/get) and inherited plans. Manage approved security plan settings under the subscription pipeline only. | Defender for Cloud → Environment settings → subscription → Defender plans. Review [AI services](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-onboarding), cost, content processing and [Defender for APIs eligibility](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-apis-prepare). Match supported resources before enabling. | Retrieve effective coverage, exclusion list and approved alert sample. Keep sensitive prompt inspection separate. Restore prior settings only through authorized owner change. |
| H8 · Foundry, Power Platform, desktop and network owners | Terraform/ARM for supported model resources, scripted connections and profile generation with secret references | Verify model quota, project roles, [Foundry MCP authentication](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/mcp-authentication), Studio capacity, published environment, data policy and user-specific connection. Configure exact approved route per client, sign in separately and verify hosted reachability. Use a dedicated desktop profile. | Export sanitized connection version, actual client result and matching APIM event. Disconnect test profiles, models, bindings and lab-only endpoints. Never delete a shared connection. |

**Tenant-wide coverage review** — Build the denominator from the approved subscription inventory, gateway and server registrations, managed device groups, service principals, supported agent runtimes, workspace list and applicable licenses. Track discovered, enrolled, observed recently, independently correlated, blocked, intentionally excluded and unknown with last successful heartbeat. A single healthy device, role, consent or lab cannot prove coverage across a company. Alert when inventory and evidence diverge.

## Runbook

Commands below are implemented except those expressly marked as future work. Run from this repository root with Python 3.11+ and a private working directory. No cloud setup is needed for the local demo. Use isolated credentials, never production variables, for a disposable replay. The cost estimator, budget foundation and [protected stage runner](infra/lab/protected/RUN.md) are implemented. The complete unattended lifecycle and live evidence runner remain open under M00.06 and M01.07.

### A. Start now without cloud access

```sh
python3 scripts/demo.py
python3 scripts/verify.py
python3 -m venv .local/service-tests
.local/service-tests/bin/python -m pip install -r services/requirements.txt -r scripts/requirements-publishing.txt
.local/service-tests/bin/python -m unittest discover -s tests -v
```

The demo starts four temporary loopback listeners and makes real HTTP requests with simulated identities and JSON-RPC tool messages. It writes a private run summary and JSONL events and closes all listeners. Its three client labels are synthetic. It does not implement the entire MCP lifecycle, Entra or M365. The first verifier command checks plan structure, not cloud readiness.

### B. Legacy Observable-MCP transport replay (optional)

This path is retained for compatibility with the [pinned reference](https://github.com/stratiosai/Observable-MCP/tree/ba8c0172d8bb09b356f6251c92a081efb3034117). It is **not the default**. The helper exports only tracked Terraform, lock and policy files at that commit using the supplied local Git checkout, with no changes to the checkout. It creates a billable **Developer classic** gateway, isolated resource group, Log Analytics workspace and App Insights, then a native lab MCP route to the public Hugging Face fixture. This separate route test does not support native Agent 365 APIM v2 governance. It neither changes the existing enterprise platform nor automatically registers apps. Use only when its specific compatibility result is needed, after a cost estimate and expiry are recorded.

1. Install Terraform matching the reference locks (tested 1.15.7), Git, Python and Azure CLI. Clone the pinned reference if needed. Use H1 for a dedicated delegated public client and test users. If missing, run validate only. Create a private local config once. Never overwrite an existing binding.

```sh
mkdir -p .local
cp -n examples/lab.json .local/lab.json
RUN="eg-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
```

2. Set `observable` in `.local/lab.json` to the absolute path of the Observable-MCP Git checkout containing the pinned commit. Keep this unique run alias in a private ledger. Validation downloads providers if needed. Stop after validation for a local-only review.

```sh
python3 scripts/lab.py validate --run "$RUN"
```

3. For a live plan, populate the remaining fields with authorized lab IDs, publisher email, location and explicit UTC expiry within 24 hours. Export `LAB_TENANT` and `LAB_SUBSCRIPTION` independently from approved inventory. Use a clean Azure CLI session without provider credential overrides. Confirm cost and schedule cleanup. The tag cannot delete resources. Keep config, work directory and state until verified cleanup.

```sh
az account set --subscription "$LAB_SUBSCRIPTION"
python3 scripts/lab.py plan --run "$RUN"
```

Review the saved foundation plan before apply. Check that the plan creates only new resources in the disposable subscription. Verify resource name uniqueness, quota, expiry, provider registration and network restrictions. Apply in this order, reviewing the route plan separately.

```sh
python3 scripts/lab.py apply --run "$RUN"
python3 scripts/lab.py plan --run "$RUN" --phase route-a
```

After reviewing the route diff, confirm that the policy requires the expected audience and role, strips the bearer before the public fixture and logs no request bodies. Check that no unapproved route or role is present.

```sh
python3 scripts/lab.py apply --run "$RUN" --phase route-a
python3 scripts/lab.py inventory --run "$RUN"
```

**Login and requests.** Supply a short-lived access token for the configured API and public client through the private test broker as `LAB_MCP_TOKEN`. Do not paste a bearer into the command line. Use interactive delegated login or a protected child environment. Check the Reader grant and clear the token after use. Refresh separately as Analyst. The harness sends initialize, initialized, lookup and search to the exact disposable host. Its configured route label may say Codex. Count this run as a protocol harness only.

```sh
python3 scripts/probe.py --run "$RUN" --as-role reader
unset LAB_MCP_TOKEN
```

After supplying the **Analyst's own** token, repeat with `--as-role analyst` and clear it. Inspect trusted role evidence. The flag only states the expected outcome. Unexpected errors, expired credentials, streaming-only responses and vendor changes remain inconclusive until investigated. Never retry a write blindly.

### B0. Plan and verify the Azure budget foundation

The budget foundation creates a dedicated resource group and a Cost Management budget. It contains no workload. It verifies the selected Azure CLI tenant and subscription, rejects any existing group, and requires an exact reviewed plan digest before apply. The private run directory contains Terraform plans, state, and the alert recipient. Keep it out of Git. Set the variables below from the selected lab subscription, its tenant, the approved region and alert recipient, a fresh run ID, and a UTC expiry within eight hours.

```sh
python3 scripts/scenario.py budget-plan --run "$RUN" --tenant "$LAB_TENANT" \
  --subscription "$LAB_SUBSCRIPTION" --region "$LAB_REGION" \
  --expires-at "$LAB_EXPIRES_AT" --contact-email "$LAB_ALERT_EMAIL"
python3 scripts/scenario.py budget-apply --run "$RUN" --plan-sha256 "$REVIEWED_DIGEST"
```

The apply retrieves the scoped budget and checks both actual thresholds and the recipient. A failed apply or readback attempts recovery. If the billing currency has not appeared in the readback, verify it before provisioning any workload. For a budget-only test, close it with `python3 scripts/scenario.py cleanup --run "$RUN"`. Cleanup refuses a populated resource group and verifies that both the resource group and the managed state are empty. The operator's teardown command for a future workload must first remove its own state before removing this foundation.

### B1. Lowest-cost live proof (target commands)

The [foundation rehearsal](infra/lab/protected/RUN.md#prove-the-apim-foundation-before-app-registration) can check the actual Developer gateway, default deny, diagnostic resource scope, budget and cleanup before the app registrations exist. It is a separate disposable run with no published MCP surface. The live record and federation acceptance tests still require their own approved identities and deployments.

This is the intended first live cloud run after M00.05–M00.06 and M01.07 are implemented. It uses the `apim-developer-mcp` profile in one region. Classic Developer has no SLA and does not support the Agent 365/APIM v2 integration. Use it only for the protected MCP, identity, policy and record-authorization proof when its dated estimate fits the approved ceiling. Azure API Center Free is enough for the small catalog check. Do not add the WAF, Basic v2 governance, Standard v2 network, second region, Sentinel data connector or tenant-wide Microsoft 365 setup unless that specific acceptance gate is being exercised.

1. Complete the local proof and choose a unique run alias. Set the exact lab tenant, subscription and region from an approved inventory. Supply an expiry no more than eight hours after apply begins and a reviewed USD ceiling. An eight-hour expiry is a cleanup trigger for the operator, not automatic Azure deletion.
2. Generate a region-specific estimate. Attach the estimate output and inventory of billable services to the run manifest. Verify APIM, diagnostics, runtime, registry, workspace, storage and egress charges have been considered. Stop if the price source or expected ingestion cost is unknown.
3. Produce a read-only plan and review exact SKU, unit count, region, resource IDs, route policy, permissions, expiry and total estimate. The script must refuse replacements or writes to resources outside the run resource group.
4. Apply once using the reviewed plan digest. Execute `protected-read` with fresh identities: A reads synthetic record R; B calls the same tool but is refused at the record ACL; B invokes a disallowed tool and the backend counter remains zero; an invalid audience receives 401. Collect APIM, HTTP span and backend decision evidence. API Center reader access alone must not authorize invocation.
5. Export the signed evidence index and cost estimate to approved durable storage. Run the protected review receipt. Destroy the run resources immediately after the evidence is secured, not at the eight-hour expiry. Verify the resource group is absent, Terraform state is empty, temporary grants and app credentials are removed, and the inventory contains no orphan resources. Capture actual cost data when it becomes available and reconcile delayed consumption later.

Generate a dated eight-hour Developer quote using `scripts/quote_developer.py`, or copy [the quote template](examples/lab-cost-quote.json) into the private run directory. Enter dated USD totals for each named component across the full lease. Document the reason for a zero-cost component. The estimator retrieves the APIM hourly meter separately. Run the first two lines below to produce and check the estimate. Follow the [staged release runbook](infra/lab/protected/RUN.md) after the estimate passes.

```sh
python3 scripts/quote_developer.py --region "$LAB_REGION" --duration-hours 8 --out "$RUN_DIR/quote.json"
python3 scripts/lab_cost.py estimate --profile apim-developer-mcp --region "$LAB_REGION" --duration-hours 8 --quote "$RUN_DIR/quote.json" --out "$RUN_DIR/cost-estimate.json"
python3 scripts/lab_cost.py check --profile apim-developer-mcp --region "$LAB_REGION" --estimate "$RUN_DIR/cost-estimate.json" --ceiling-usd "$LAB_COST_CEILING_USD" --expires-at "$LAB_EXPIRES_AT"
# Follow the linked staged runbook for reviewed apply and reverse-order cleanup.
```

Before starting any billable deployment, use [the budget module](infra/modules/lab-budget/) in the disposable scope and read back both enabled **actual spend** alerts. For this campaign, confirm USD billing, a $50 budget, thresholds of 50% and 100% ($25 and $50), and the operator's approved recipient address. Reserve against the shared $50 estimate ceiling across all test runs, including the federation pair. Budget evaluation may lag actual usage. Preserve the alert configuration while the run is active and record its removal during teardown.

### B2. Basic v2 Agent 365 server-governance proof

Run this only after the Developer protected-read profile is destroyed and only if the Agent 365/APIM integration is in the current scope. Use `apim-basic-v2-agent365` at minimum capacity in one region. This proves only what the current integration matrix supports on APIM v2: inventory and whole-server block/unblock. Set up tenant consent and a disposable Agent 365 test identity through H2. Configure the test client to call the APIM URL directly; Agent 365 does not automatically route the client. Verify the blocked server is denied at APIM and restore it through the authorized owner. API Center Free remains the small-scale catalog tier because Basic v2 is not eligible for the linked API Center Standard benefit. Export evidence, remove only test registrations and grants, then destroy the APIM resources.

Do not use this run to claim individual tool blocking, tool activity observability or tool threat protection. For those capabilities, use the separately entitled `apim-ai-gateway-preview` profile under M06.04 and H2. Keep the preview status explicit, verify the current onboarding and price, and do not proceed if the tenant or region is not enabled.

### B3. Separate Standard v2 network proof

Run this only after the Developer MCP and Basic v2 governance profiles are destroyed. Use `apim-standard-v2-network` at minimum capacity in one region to prove inbound gateway Private Link, private DNS, outbound VNet integration and access to one private synthetic backend. The private endpoint subnet is nondelegated. The outbound integration subnet is dedicated and delegated to `Microsoft.Web/serverFarms`, has the required NSG rules and Key Vault egress, and follows Microsoft's subnet sizing guidance. Record that the Standard v2 management plane and developer portal remain public. Do not claim full APIM isolation. Add a separately costed WAF only if the proof must traverse WAF. Export evidence, then delete or downgrade the disposable API Center before deleting its eligible APIM link so the Standard-plan no-additional-cost benefit cannot silently end while the catalog remains. Delete the entire test profile after evidence collection.

Use the APIM v2 tier and networking references in [the profile matrix](#disposable-lab-profiles-and-cost-guardrails) to re-check the feature boundary before the run. If full VNet injection is a requirement, Premium v2 is a separate, higher-cost proof and is not part of the low-cost default.

### C. Collect evidence in one protected place

Copy `examples/collection.json` to a private `.local/collection.json` once. Use the same run and account boundary. Supply an explicit UTC window of at most two hours, approved LA workspace customer GUIDs, security workspace GUID, exact APIM request IDs from the probe, scoped agent ID, one pilot user's UPN, device ID and approved host. Bind all exact requests needed for the collection, including the allowed and denied controls. Use separate attempts for each user, agent or later incident window. Only request sources you are approved to query.

```sh
cp -n examples/collection.json .local/collection.json
chmod 600 .local/collection.json
python3 scripts/collect.py --sources azure
python3 scripts/collect.py --sources sentinel agent device purview
```

- The first command queries scoped decision traces, HTTP spans and dedicated APIM gateway logs. The second queries Sentinel alerts and incidents, Defender CloudAppEvents and device events, and creates a scoped Purview search for Agent 365 workload operations. It uses the active Azure CLI profile for Azure and Graph. A tenant role by itself does not guarantee the CLI client has the necessary Graph permissions. If unavailable use the approved owner export in H3–H6. Do not broaden permissions simply to satisfy the harness.
- Each attempt writes only projected candidate metadata under `evidence/<run>/collection-<id>/` with `index.json`. Use restrictive filesystem permissions. This is a private lab location. Corporate raw exports must stay in approved storage. The integration target is one central index of signed summaries and permitted pointers into regional stores, with links to source evidence. Never sync the whole evidence tree to Git.
- Expect a separate result per source. Exit 2 means missing matches or collection errors. Use `--poll-attempts` and `--poll-seconds` for bounded waits when Azure telemetry or other read-only sources arrive late. The collector records each poll and skips completed sources on resume after checking their hashes. The Purview poll waits up to about five minutes per invocation and resumes the saved job ID. If a submission ended before its job ID was received, recover that original job with the owner before issuing another search. A [truncated job](https://learn.microsoft.com/en-us/graph/api/resources/security-auditlogquery) remains incomplete.
- The collector covers the projected pilot schemas only. Identity grants, current Agent 365 registry controls, endpoint inventory, application record evidence, managed profile health and deployment state still require their own readbacks or reviewed owner exports. A direct protocol probe normally creates no hosted-agent audit event. Run an actual hosted agent before expecting one.

To collect lifecycle events, set `insights` to the approved Application Insights component ARM IDs using the same aliases as `workspaces`, and set `policy_revision` to the reviewed route revision. Set `api_id` when the approved route differs from the legacy `hf-lab` API. For a native MCP route, add the `native` source to join native AppRequests dimensions by exact HTTP span.

```sh
python3 scripts/collect.py --sources lifecycle --poll-attempts 3 --poll-seconds 15
python3 scripts/collect.py --sources lifecycle --resume "$COLLECTION"
python3 scripts/collect.py --sources lifecycle --retry-of "$COLLECTION"
```

Resume uses the original source selection and byte-identical private configuration. A new retry records the earlier collection name and leaves its evidence in place. Poll success establishes candidate availability. Use the respective verifier and source review to establish the request-level result.

**Match the lab requests.** Take the directory names printed by the probe and the Azure collection, for example `probe-<32 hex>` and `collection-<32 hex>`. Set `PROBE` and `COLLECTION` to those names. Use the workspace alias from the collection configuration. Repeat with the second user's probe.

```sh
python3 scripts/reconcile.py --run "$RUN" --probe "$PROBE" --collection "$COLLECTION" --workspace gateway
```

The lab matcher requires a unique APIM resource log, client case, role, policy decision, request and HTTP span for each call. Grants also need a transport event. Reader search needs the precise policy denial with no recorded backend response. Missing, duplicate or conflicting records fail. The matched file is private and supports the transport baseline only. Neither a successful HTTP response nor an absent backend status proves an external business effect. Require backend counters for the protected proof.

**Build the run index** after each collection wave, including partial attempts.

```sh
python3 scripts/index_run.py --run "$RUN"
```

This creates a new private `index-*.json` listing source attempts, windows, missing sources, unresolved attempts, matched pairs and SHA-256 file digests without copying payloads. Exit 2 is expected for an Azure-only run, missing pair or an incomplete attempt. Earlier failed attempts stay visible. The index reports candidate availability and does not certify identity, service coverage or an end-to-end agent join. For corporate use, replace local storage with approved regional stores and a constrained central index under M05 and M08.

### D. Verify a question or the campaign

```sh
python3 scripts/verify.py --scope lab --run "$RUN" --q Q02 --template
python3 scripts/verify.py --scope lab --run "$RUN" --q Q02
python3 scripts/verify.py --scope lab --run "$RUN"
```

The template prints one JSON object with blank measurements. Store the reviewed receipt as `evidence/<run>/lab/Q02.json`. Populate `utc` (ISO UTC), `revision`, `reviewer`, `observed` integers and `artifacts` as a map of relative filenames to SHA-256 digests, e.g. compute a file digest using `shasum -a 256 result.json`. Set `status` to `measured` only after observation. Use `blocked`, `unsupported`, `inconclusive` or `failed` otherwise. Exit 2 is expected for incomplete campaigns. Use `--scope corporate` only in the approved internal copy with its own evidence and follow the [signed review runbook](docs/acceptance-review.md). Never copy lab receipts into that lane.

## Cleanup

For every run, including failures, export permitted evidence and anchor hashes in durable storage before destroying logs. Inspect the group and Terraform state for unexpected/shared resources. Pause deletion if ownership is unclear. Destroy in reverse dependency order using the same config, checkout and original run. Review each destroy plan before applying it.

```sh
python3 scripts/lab.py destroy-plan --phase route-a --run "$RUN"
# Review route deletions and stop if the plan includes unrelated resources.
python3 scripts/lab.py destroy --phase route-a --run "$RUN"
python3 scripts/lab.py destroy-plan --run "$RUN"
# Review all group contents and foundation deletions before proceeding.
python3 scripts/lab.py destroy --run "$RUN"
python3 scripts/lab.py inventory --run "$RUN"
```

- If foundation alone exists, skip the absent route. If a create partially succeeded, do not start a second run over it. Inspect state and actual inventory, identify orphaned resources and recover through a scoped reviewed plan. A missing or corrupt state is a blocker to automatic deletion. A completed command alone is insufficient.
- Require empty managed state, verified group absence, expired temporary grant removal, identity/connection cleanup, client sign-out, no pending jobs, and an owner for residual costs, soft-deleted resources and retained data. Check delayed billing later. Do not purge shared services or tenant security configuration.
- Capture profile, SKU and unit count, region, elapsed billable time, estimate, applied resource inventory, available actual cost, delayed-cost follow-up owner and the destruction timestamp. A successful destroy with resources left in the group or state is a failed cleanup.
- The planned `scripts/scenario.py cleanup --run "$RUN" --verify-empty` must support recovery if the host exits before its `finally` handler. It re-reads Azure inventory by run alias and resource group, plans only run-owned deletes, and requires a verified post-destroy inventory. Never infer deletion from tags alone.
- The baseline helper covers only the two temporary Terraform roots. Handoff owners reverse separately created artifacts. Keep the redacted closeout, private state according to policy and the evidence index. Record failed cleanup immediately with an accountable escalation.

## Definition of done

- [ ] M11.05 A new operator reproduces the first cloud proof from a clean checkout under the lowest eligible cost profile and an unrelated team self-publishes with no shared admin grant. A second gateway meets the same controls and the 18 primary decisions reconcile exactly.
- [ ] M11.06 All 23 receipts match in the release lane, each underlying artifact is reviewed, all required clients and providers are represented, and no unapproved data transfer, unresolved denial, privilege escalation or missing mandatory audit event remains.
- [ ] M11.07 Recovery, cost, alert delivery, approval integrity, redeployment under block, five-minute pilot revocation target and cleanup pass. Reconcile each run's estimate and available actual cost, verify every disposable billable resource is deleted, and assign follow-up for delayed charges. Identity, network, SOC, product and data owners accept the runbook and support duties.
- [ ] M11.08 Publish a dated one-page status internally with what changed, measured outcomes, reproduction commands, current limitations, lanes, evidence references, access requests and next decision. If delivery is partial say exactly which claims are still open. Corporate rollout is complete only with corporate evidence.
