# Draft publishing standard for central and federated teams

**For review.** These are proposed acceptance criteria for the pilot. They are not approved company policy. Federation means the team can own releases. Operating an independent gateway is a separate decision.

## Choose a publishing path

1. Use the centrally operated gateway for APIs, models and MCP by default. Route web pages to the application through the approved edge. Document how web sessions are authenticated and how the application calls protected APIs.
2. If a team needs independent releases, evaluate a scoped API workspace or an automated publishing pipeline. Keep shared policy editing and credentials under platform control.
3. If isolation or existing obligations require a domain gateway, document the need, operator, service objective, conformance evidence and review date. Route directly through the approved domain path. Require the same decisions and evidence on both paths.

## Who owns which decisions?

| Responsibility | Accountable party | Scalable delegation |
|---|---|---|
| Enterprise names, ingress, baseline policy and supported protocols | Platform and network owners | Team chooses an approved route profile and approved backend. |
| Token audience, identity classes and privileged grants | Identity and security owners | Product declares needed scopes and roles. Resource owner approves access. |
| Tool behavior, record access, data quality and write safeguards | Product and data owners | Team deploys its implementation and tests data permissions. |
| Operation, patching, response and rollback | Named gateway operator and backend operator for their respective services | Federated operators run the same drills and supply evidence. |
| Audit schema, incident handling, retention and exceptional access | Security operations with data governance | Teams keep permitted local evidence and provide a controlled investigation path. |

## Minimum submission and evidence

Use the [catalog example](../examples/catalog.yaml) for a starting point. It validates as a synthetic design submission. Attach a route identity contract that identifies the owner and credential at every boundary. The following operating details are required for pilot review. [Route identity contracts](../contracts/routes/README.md)

| Submission | Expected behavior | Evidence before release |
|---|---|---|
| Owner, support contact, audience, host, route, version and retirement date | Only approved names and origins serve the route. | Route inventory, certificate ownership and an origin access test. |
| Resource audience, principal types, approved clients and permissions | Validate trusted issuer, tenant, signature, validity and resource. Enforce operation permissions. Use an explicit workload identity when unattended. | Missing or invalid token rejected, valid but insufficient permission denied, expected caller succeeds. |
| Tool list, argument schemas, action risk and downstream resource | Check the requested action even if it appeared in discovery. Recheck object access at the backend. Review new capabilities before enabling them. | Two-user record test, rejected unapproved action and a confirmed write with duplicate prevention where applicable. |
| Allowed destinations, managed identities and release permissions | Limit credentials and network paths to the declared resources. Separate publisher and runtime identities. | Effective policy and RBAC review. Team cannot alter another service or use unrelated credentials. |
| Processing locations, traffic limits, streaming profile and recovery target | Enforce per-consumer limits and safe retries. Keep failover within permitted locations. | Load, throttling, disconnect and recovery results for supported protocols. |
| Audit destination, retention, access roles and incident contact | Emit correlated decisions and backend effects with sensitive fields excluded. Detect missing telemetry. | An operator can explain an allowed request and each type of refusal. |
| Policy version, dependencies, change history and rollback | Compare effective configuration with approved state and surface drift. | Rehearsed rollback, suspension and retirement with a named owner. |

## Evidence for one request

Create a gateway request ID and propagate a trusted correlation reference where supported. Use full identifiers in authorized systems. A client-supplied correlation string is context, never authorization. Distinguish retries using separate request IDs and deduplicate business writes using an operation key.

| Event source | Recommended fields |
|---|---|
| Agent runtime, when available | Agent and version, session reference, invocation, model, tool, trace and parent span. |
| Gateway | UTC, gateway and subscription, region, route, request ID, trace, validated principal class, user reference when applicable, client, action, policy version, decision, reason and forwarding state. |
| Backend and data service | Correlated request, effective principal, opaque resource reference, action, access decision, result and committed transaction reference where applicable. |
| Security operations | Alert source, incident ID, investigation owner, matching method and certainty. |

Keep bearer tokens, secrets, prompts, raw arguments, document contents and response bodies out of the baseline. Restrict identity lookups and follow approved residency and retention rules. Preserve the difference between an absent event, a denied request, a transport failure, a protocol error and a successful business action.

## Operating guidelines

- **Self-service changes** may proceed through automated review when they remain within the approved access, location, cost and protocol boundaries. Expanded permissions, new write actions or new processing locations require the relevant owner to review the change.
- **Exceptions** record the affected route, rationale, compensating controls, accountable approver, expiry, monitoring and rollback. Review the affected service at expiry. Avoid altering the enterprise baseline to accommodate one team.
- **Drift and emergencies** require a defined escalation path. Agree on a suspension time target before the exercise. Test it on the central and independent paths, including existing sessions, then verify safe restoration.
- **Offboarding** compares the scoped directory and gateway inventories before and after sponsor transfer, entitlement withdrawal or route retirement. Confirm refusal in both the prior session and a fresh call. [Lifecycle verifier and owner runbook](lifecycle.md)
- **Pilot scorecard** should compare onboarding lead time, manual approvals, policy compliance, exact trace coverage, ambiguous joins, recovery time, cost per successful operation and time to revoke. Report separate results for each gateway and client.


## Validate and review a submission

Install the [publishing dependencies](../scripts/requirements-publishing.txt). Validate a design or generate a neutral release plan using the [catalog schema](../schemas/catalog.schema.json).

```sh
python3 scripts/publish.py validate examples/catalog.yaml
python3 scripts/publish.py plan "$MANIFEST" --registry "$APPROVED_REGISTRY" --out "$PRIVATE_PLAN"
python3 scripts/catalog.py diff --run "$RUN" --plan "$PRIVATE_PLAN"
```

Design validation permits the sample's synthetic coordinates. A promotion plan requires resolved controls and exact references in the separately maintained platform registry. The platform owns that registry. Store it under protected review. It maps each team to its grant owner, support queue, suspension contact, approved processing regions and rate, concurrency and cost limits. It also maps each hostname to an owner, gateway, permitted exposure and transports. Each backend entry declares its owner, kind, processing regions, exact authorization metadata and reviewed tool contracts. Each workspace has an owner, region and retention ceiling. Record installed routes so the validator can detect overlap before a new release.

The plan records hashes of the manifest and the reviewed registry. Platform reviewers can use the hashes to check which inputs were evaluated. CI still needs to bind the reviewed plan to the Terraform and APIM release. The catalog diff reads the run-owned Free API Center, follows only same-scope pagination, and checks active MCP endpoints, owner and support against the planned inventory. It expects catalog metadata keys `owner` and `supportQueue` to be registered by the operator. The [curated release verifier](../infra/lab/api-center/README.md#verify-a-curated-mcp-release) also checks the exact APIM and catalog deployment references against the protected release binding. Catalog publishing, version changes, retirement and live authorization are separate gates.

Local tests cover approved and unresolved declarations, overlapping routes, raw logging controls, permission expansion, tool drift, bounded API Center pagination, and detection of missing and duplicate assets. A live MCP catalog asset remains unverified.

## Compare two reviewed team releases

Generate a promotion plan for each revision and retain the two approved digests. The diff rebuilds both plans from the corresponding manifests and registries, then verifies the digests and the common team, service, gateway and environment.

```sh
python3 scripts/publish.py diff "$MANIFEST" --registry "$APPROVED_REGISTRY" \
  --previous-manifest "$PREVIOUS_MANIFEST" --previous-registry "$PREVIOUS_REGISTRY" \
  --previous-plan-sha256 "$PREVIOUS_PLAN_SHA256" --reviewed-plan-sha256 "$REVIEWED_PLAN_SHA256" \
  --out "$PRIVATE_RELEASE_DIFF"
```

The review file lists added, changed and retired routes, changes to governance fields, and the exact intended MCP catalog inventory. It preserves before and after records for each change so the owner can check the previous endpoint, permissions, and rollback target. A removed route is a retirement candidate for operator review. Terraform rendering and live release acceptance remain separate steps.

The offline example detected an MCP path update, the corresponding catalog URL change, a web route retirement candidate, and a lower rate limit. The command refused a changed plan digest and a revision in a different environment.

## Prepare a single-route retirement for review

Use the previous reviewed promotion and a proposed promotion that removes exactly the selected route. Separate policy, budget, ownership and other route changes into their own reviews. For a service's final route, use `lifecycle: retired` and `routes: []` in the proposed declaration. Preserve its owner, environment and other controls. When web or API routes survive the final MCP withdrawal, keep the service's existing lifecycle. The review records whether the whole service retires and which MCP asset to withdraw.

```sh
python3 scripts/publish.py withdraw "$MANIFEST" --registry "$APPROVED_REGISTRY" \
  --previous-manifest "$PREVIOUS_MANIFEST" --previous-registry "$PREVIOUS_REGISTRY" \
  --previous-plan-sha256 "$PREVIOUS_PLAN_SHA256" --reviewed-plan-sha256 "$REVIEWED_PLAN_SHA256" \
  --route "$ROUTE" --out "$PRIVATE_RETIREMENT_INTENT"
```

The output pins the two promotions and their diff. It identifies the previous endpoint and authorization contract, the expected catalog asset to retire for an MCP route, and the remaining assets in this service. One synthetic CLI rehearsal selected `catalog-tools`, preserved `catalog-other-tools`, and refused to select the surviving route. Two additional offline CLI runs verified withdrawal of the final MCP asset when a web route remained and when the whole service retired. The CLI writes a review file locally.

For live retirement, bind the selected logical route to the installed APIM revision and any exact API Center deployment. Establish a baseline for unrelated assets in the shared catalog. Prove the gateway and backend block current and fresh requests with zero downstream effects before removing the route through the owning pipeline. Verify the catalog withdraws the selected deployment and surviving assets still work. Retain the approval, before and after evidence, and rollback inputs. See [M03.15 in the implementation plan](../plans.md).

### Verify saved catalog snapshots after withdrawal

The operator can capture the approved disposable Free API Center workspace with `python3 scripts/catalog.py snapshot --run "$RUN" --out "$PRIVATE_SNAPSHOT"`. Capture once before withdrawal and again after discovery converges. Keep both original captures with the approved workspace ID and the SHA-256 returned by `publish.py withdraw`.

```sh
python3 scripts/catalog.py verify-withdrawal --intent "$PRIVATE_RETIREMENT_INTENT" \
  --reviewed-sha256 "$REVIEWED_INTENT_SHA256" --workspace-id "$APPROVED_WORKSPACE_ID" \
  --before "$BEFORE_SNAPSHOT" --after "$AFTER_SNAPSHOT" --out "$PRIVATE_WITHDRAWAL_RECEIPT"
```

This check reads local files. It verifies that the target was originally advertised at the reviewed endpoint and now has no advertised runtime URL. It accepts an absent asset or an unchanged historical record with no active URL. It rejects changed unrelated inventory and reports the surviving advertised controls. A receipt with zero visible controls leaves the control check open. Retain source provenance and verify the APIM denial, zero downstream effects and control invocation independently.

## Render and verify a staged HTTP API

![A team manifest and platform registry produce a reviewed Terraform plan for an Azure APIM API, deny policy, and operations, with an API Center candidate and exact JSON evidence](../diagrams/milestones/M03.02-staged-http-api.png)


Use the team's declared HTTP operations and the platform registry's independently approved copy. Operations name an exact method and static relative path. The registry also pins the approved APIM service, the backend HTTPS URL, the API and catalog names, and the exact team XML digest. The sample uses a Service Desk status endpoint.

```sh
umask 077
MANIFEST=examples/team-onboarding/http-manifest.yaml
REGISTRY=examples/team-onboarding/http-registry.yaml
python3 scripts/publish.py plan "$MANIFEST" --registry "$REGISTRY" --out "$PRIVATE_PROMOTION"
python3 scripts/publish.py render-http "$MANIFEST" --registry "$REGISTRY" --route status \
  --policy examples/team-api-policy.xml --reviewed-plan-sha256 "$PROMOTION_SHA256" --out "$PRIVATE_HANDOFF"
jq '.terraform_inputs' "$PRIVATE_HANDOFF" > "$ABS_PRIVATE_TFVARS"
terraform -chdir=infra/modules/http-api init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/modules/http-api test -test-directory=rehearsal \
  -var-file="$ABS_PRIVATE_TFVARS" -json -verbose > "$PRIVATE_TEST_EVENTS"
jq -s -e '[.[] | select(.type == "test_plan") | .test_plan] | if length == 1 then .[0] else error("expected one plan") end' \
  "$PRIVATE_TEST_EVENTS" > "$PRIVATE_TERRAFORM_PLAN"
python3 scripts/http_release.py --handoff "$PRIVATE_HANDOFF" --reviewed-handoff-sha256 "$HANDOFF_SHA256" \
  --plan-json "$PRIVATE_TERRAFORM_PLAN" --out "$PRIVATE_PLAN_REVIEW"
```

The [HTTP module](../infra/modules/http-api/README.md) orders the API, API-level 403 hold and operation children. The portable Terraform reviewer checks the exact three scoped resource definitions for the sample. The handoff also includes the reviewed team policy XML, API Center metadata for a REST asset and post-release invocation checks. Verify the effective authorization before publishing that asset in API Center. [API Center API resource](https://learn.microsoft.com/en-us/azure/templates/microsoft.apicenter/2024-03-01/services/workspaces/apis)

The offline Service Desk rehearsal generated one operation from the team manifest, checked Terraform's resource dependency graph and verified the mocked plan. The tests refused a missing hold, an unapproved method and an extra role assignment. Live HTTP activation remains open.

## Render and verify a disabled web route

![Numbered browser, Entra ID, Front Door Premium and App Service flow with the mock route JSON](../diagrams/milestones/M03.02-staged-web-route.png)

This profile stages a route on an existing **Azure Front Door Premium** endpoint. The private origin is an existing Azure App Service app. The platform registry pins the exact custom domain, origin group and WAF association. The app retains its Entra tenant, application registration, browser callback and required-authentication setting. For this profile, the registry expects App Service's forwarded-host handling to be `Standard` and the app token store disabled. [Front Door private origins](https://learn.microsoft.com/en-us/azure/frontdoor/private-link) · [App Service authentication behind Front Door](https://learn.microsoft.com/en-us/azure/app-service/overview-authentication-authorization#considerations-for-using-azure-front-door)

Use a single app on the registered web-session domain so the reserved sign-in and callback paths go to its origin. A prefix such as `/portal` gets an exact path, a subtree and the three explicit session paths. The fixture keeps HTTPS forwarding, the custom domain, a disabled route and no cache configuration. Its proposed browser traffic bypasses APIM. Protected API calls require their own route and access decision.

```sh
umask 077
MANIFEST=examples/team-onboarding/web-manifest.yaml
REGISTRY=examples/team-onboarding/web-registry.yaml
python3 scripts/publish.py plan "$MANIFEST" --registry "$REGISTRY" --out "$PRIVATE_PROMOTION"
python3 scripts/publish.py render-web "$MANIFEST" --registry "$REGISTRY" --route portal \
  --reviewed-plan-sha256 "$PROMOTION_SHA256" --out "$PRIVATE_HANDOFF"
jq '.terraform_inputs' "$PRIVATE_HANDOFF" > "$ABS_PRIVATE_TFVARS"
terraform -chdir=infra/modules/web-edge init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/modules/web-edge test -test-directory=rehearsal \
  -var-file="$ABS_PRIVATE_TFVARS" -json -verbose > "$PRIVATE_TEST_EVENTS"
jq -s -e '[.[] | select(.type == "test_plan") | .test_plan] | if length == 1 then .[0] else error("expected one plan") end' \
  "$PRIVATE_TEST_EVENTS" > "$PRIVATE_TERRAFORM_PLAN"
python3 scripts/web_release.py --handoff "$PRIVATE_HANDOFF" --reviewed-handoff-sha256 "$HANDOFF_SHA256" \
  --plan-json "$PRIVATE_TERRAFORM_PLAN" --out "$PRIVATE_PLAN_REVIEW"
```

The mocked Service Desk review verified exactly one disabled route and left App Service settings untouched. It refused a different origin group, shared callback hostname, mismatched callback, enabled cache, default endpoint linkage and extra resources. The handoff includes checks for effective WAF scope, private origin denial, actual sign-in and sign-out through the registered hostname and prefix, cookie isolation and separate API access. Live activation needs those owner-reviewed results.

## Render a managed-identity model route

![Numbered flow between the caller, Entra ID, APIM gateway managed identity and Azure OpenAI deployment, alongside the mocked Terraform evidence](../diagrams/milestones/M03.02-managed-identity-model-route.png)


The model handoff uses the staged HTTP module for an explicit `POST /chat/completions` operation. The platform registry binds the intended Azure OpenAI account, deployment, APIM backend ID, and existing user-assigned gateway identity. The role record identifies the expected `Cognitive Services OpenAI User` grant on that account. Verify the effective identity assignment and role in the deployment lane. [Azure OpenAI managed identity](https://learn.microsoft.com/en-us/azure/ai-services/openai/how-to/managed-identity)

```sh
umask 077
MANIFEST=examples/team-onboarding/model-manifest.yaml
REGISTRY=examples/team-onboarding/model-registry.yaml
python3 scripts/publish.py plan "$MANIFEST" --registry "$REGISTRY" --out "$PRIVATE_PROMOTION"
python3 scripts/publish.py render-model "$MANIFEST" --registry "$REGISTRY" --route model \
  --reviewed-plan-sha256 "$PROMOTION_SHA256" --out "$PRIVATE_HANDOFF"
jq -rj '.policy_xml' "$PRIVATE_HANDOFF" > "$PRIVATE_MODEL_POLICY"
```

Use the [staged HTTP Terraform workflow](#render-and-verify-a-staged-http-api) with this handoff, including extraction of `terraform_inputs`. The mock plan contains the APIM API, the API-level 403 hold and one operation. The generated release policy is a separate artifact.

| Hop | Scope and review check |
|---|---|
| Caller → APIM | The model policy validates the Entra tenant, client IDs, route audience and delegated scope. It inherits the parent policy. |
| APIM → existing backend | The policy selects the reviewed backend ID, rewrites to the pinned deployment path, discards unmatched query parameters and sets the approved API version. It selects non-streaming inference and removes caller-supplied `model` and `data_sources` fields. |
| APIM managed identity → Azure OpenAI | The policy removes caller credential headers before obtaining the Cognitive Services bearer with the reviewed gateway identity. Token acquisition failure stops the policy. |
| Platform and service owner verification | Read back the backend URL, identity binding, account role, operation policy and effective rate, token and concurrency controls. Verify allowed and refused calls before API Center publication. |

The pilot uses the deployment-scoped `2024-10-21` protocol and the APIM managed-identity policy. The team submission creates no role assignment. [APIM import guidance for Azure OpenAI](https://github.com/MicrosoftDocs/azure-docs/blob/main/articles/api-management/azure-openai-api-from-specification.md) · [APIM managed-identity policy](https://learn.microsoft.com/en-us/azure/api-management/authentication-managed-identity-policy) · [APIM Entra token policy](https://learn.microsoft.com/en-us/azure/api-management/validate-azure-ad-token-policy)

The offline sample pinned `chat-pilot`, passed review against a Terraform-generated mock plan, and rejected a different origin, reused caller identity or edited managed-identity policy. The receipt records one verified operation, zero grants created, and open deployment and runtime checks.

## Render a reviewed native MCP release for Terraform

The platform registry adds three lookups for native MCP. Under `hosts[hostname].apim_by_environment[environment]`, store the existing APIM service ARM ID. Under `backends[backend_alias].apim_backends[lowercase_service_id]`, store the existing APIM backend name. Under `native_mcp[environment][service][route]`, store the APIM `api_name` and the SHA-256 of the exact reviewed team policy bytes in `policy_sha256`. Review those bindings in the platform registry before pinning the promotion digest. Keep credentials in the platform's managed configuration.

```sh
python3 scripts/publish.py render-mcp "$MANIFEST" --registry "$APPROVED_REGISTRY" \
  --route "$ROUTE" --policy "$REVIEWED_POLICY_XML" \
  --reviewed-plan-sha256 "$REVIEWED_PLAN_SHA256" --out "$PRIVATE_MCP_HANDOFF"
```

The command renders one streamable HTTP route whose public path matches the native gateway path, for example `/catalog/mcp`. It emits `terraform_inputs.gateway_id` and `terraform_inputs.route` for the [native MCP module](../infra/modules/mcp/README.md), the reviewed XML and its hash, the caller authorization contract, and the expected API Center asset. It requires one leading parent-policy element in every policy section and refuses a team-authored security block. An offline CLI rehearsal fed the resulting inputs to a mocked Terraform plan and verified the HTTPS route, APIM parent, backend and MCP endpoint.

The deployment pipeline still needs to check the real gateway's tenant, SKU and backend ownership, enforce approved traffic exposure, and compare the new policy with live state while preserving any security-owned block. Attach and verify effective authorization before admitting traffic. After deployment, verify authorized invocation, denial, downstream effects and catalog readback using the live acceptance procedures. Apply remains under the owning root and pipeline.

### Check the Terraform plan against the reviewed MCP handoff

Use the SHA-256 printed by `publish.py render-mcp`. Run the check against the saved plan for the isolated MCP route definition stage.

```sh
umask 077
terraform show -json "$SAVED_TERRAFORM_PLAN" > "$PRIVATE_TERRAFORM_PLAN_JSON"
python3 scripts/mcp_plan_review.py --handoff "$PRIVATE_MCP_HANDOFF" \
  --reviewed-handoff-sha256 "$REVIEWED_HANDOFF_SHA256" \
  --plan-json "$PRIVATE_TERRAFORM_PLAN_JSON" --out "$PRIVATE_PLAN_RECEIPT"
```

The verifier checks the approved APIM service, API name, transport, route path, backend and HTTPS protocol. It rejects deletion, replacement, changes to other resources, and unresolved values in the request body. The receipt records the reviewed handoff and JSON plan hashes. The offline CLI accepted a Terraform-generated mock plan and refused a copy containing a different backend.

### Bind the team submission to the Terraform handoff

Use the reviewed SHA-256 of the exact `submission-review.json` file as `SUBMISSION_SHA`. The promotion and rehearsal must already cover the registry that defines the deployment target. Pass both the receipt and its approved digest to the rendering step. Retain the resulting handoff digest separately.

```sh
python3 scripts/publish.py render-mcp "$MANIFEST" --registry "$APPROVED_REGISTRY" \
  --route "$ROUTE" --policy "$REVIEWED_POLICY" --reviewed-plan-sha256 "$PROMOTION_SHA" \
  --submission-review "$PRIVATE_SUBMISSION_REVIEW" --submission-review-sha256 "$SUBMISSION_SHA" \
  --out "$PRIVATE_MCP_HANDOFF"
python3 scripts/mcp_plan_review.py --handoff "$PRIVATE_MCP_HANDOFF" \
  --reviewed-handoff-sha256 "$REVIEWED_HANDOFF_SHA256" --reviewed-submission-review-sha256 "$SUBMISSION_SHA" \
  --plan-json "$PRIVATE_TERRAFORM_PLAN_JSON" --out "$PRIVATE_TERRAFORM_REVIEW"
```

The offline run `eg-7cc5242f9545` carried the Service Desk receipt through a Terraform-generated plan with a mocked AzAPI provider. The Terraform review verified one planned create for the chosen route and retained the receipt digest. A separate operator review and live effective-policy readback are still required before routing real traffic.

Keep the binary Terraform plan under the pipeline's normal approval. The receipt covers the API definition stage. The calling root must keep access closed until the reviewed policy is attached and the effective policy has passed live validation.

### Prepare the APIM policy update from the reviewed handoff

For an existing API, capture its scoped snapshot with `guard_policy.py snapshot`. Keep the last approved team XML as the baseline. Use the SHA-256 of the exact snapshot and baseline files, plus the handoff digest printed by `publish.py render-mcp`.

```sh
python3 scripts/guard_policy.py plan-from-handoff --handoff "$PRIVATE_MCP_HANDOFF" \
  --reviewed-handoff-sha256 "$REVIEWED_HANDOFF_SHA256" \
  --baseline "$APPROVED_BASELINE_XML" --baseline-sha256 "$BASELINE_SHA256" \
  --snapshot "$PRIVATE_POLICY_SNAPSHOT" --snapshot-sha256 "$SNAPSHOT_SHA256" \
  --plan "$PRIVATE_POLICY_PLAN"
```

The offline command binds the approved XML to the exact API and its captured ETag. It preserves a recognized security-owned whole-server block and stops on unexpected policy drift. The lab's existing conditional publisher accepts the resulting plan format, rechecks the current revision and hold, and verifies the readback after an authorized apply. A local rehearsal exercised the same publisher against a simulated APIM policy. Initial policy attachment and live effective authorization remain separate release checks.

For a handoff carrying a team submission receipt, also supply `--terraform-review "$PRIVATE_TERRAFORM_REVIEW" --terraform-review-sha256 "$APPROVED_TERRAFORM_REVIEW_SHA"`. That digest covers the exact review receipt file. The policy plan binds the handoff, the Terraform review, the Terraform JSON plan digest and the team submission. The publication receipt retains that chain after the policy ETag and readback checks. Local run `eg-e4726ccc158a` carried the Service Desk receipt through a mocked Terraform plan and a simulated conditional policy publish that preserved the active security block. A plan review receipt shows the reviewed definition. The live operator still verifies deployment and effective authorization before routing traffic.

## Verify live tool discovery against a reviewed plan

Review the canonical `promotion_sha256` returned by `publish.py plan`. Pin the SHA-256 of each tool's input JSON Schema in `schema_sha256` and use `output_schema_sha256` when the approved tool declares an output schema. The hashes use sorted JSON object keys and compact separators. The tool's declared effect and approval control still come from the reviewed registry. [MCP tool discovery specification](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-06-18/server/tools.mdx)

After deployment, capture an authenticated `tools/list` from the reviewed endpoint. Save `endpoint`, `observed_at` in UTC, and `pages`. Each page holds the original `request_id`, its request `cursor` or null for the first page, and the JSON-RPC `response`. Exclude credentials, headers and invocation payloads from the capture. Follow every cursor until the result omits `nextCursor`. Run the check with the reviewed plan digest and deployment timestamp:

```sh
python3 scripts/publish.py verify-tools "$MANIFEST" --registry "$APPROVED_REGISTRY" \
  --route "$ROUTE" --observation "$TOOLS_CAPTURE" \
  --reviewed-plan-sha256 "$REVIEWED_PLAN_SHA256" --released-at "$RELEASED_AT_UTC" \
  --out "$DISCOVERY_RECEIPT"
```

The receipt binds the observation hash, endpoint and discovered schemas to the reviewed plan. A partially captured inventory, repeated cursor, extra tool, missing tool or changed schema fails the release check. The lab protected-read probe also compares the discovered input schema for both test users before invoking the tool. Runtime policy, argument validation and downstream authorization remain in the gateway and backend.

## Pull-request validation

The research repository's validation workflow checks the example manifest, plan structure, Python tests and seven Terraform roots with mocked providers. The tests cover schema drift, identity boundaries, policy drift, and plan and teardown guards. It uses read-only checkout and initializes Terraform without a backend and with the tracked lockfiles. The live release and cloud acceptance procedures remain under the gateway operator's reviewed deployment pipeline. [Validation workflow](../.github/workflows/validate.yml)

The GitHub-hosted Linux run passed on revision `873fdd2` with Python 3.13, 185 Python tests and 30 mocked Terraform tests. The provider lockfiles include digests for Linux AMD64 and macOS ARM64. [Hosted validation receipt](https://github.com/stratiosai/enterprise-gateway-research/actions/runs/50645807570)

To run the checks locally or in the internal build environment, install the two requirements files, use Terraform 1.15.7 for the research roots, then run:

```sh
python scripts/publish.py validate examples/catalog.yaml
python scripts/guard_policy.py check --proposed examples/team-api-policy.xml
python scripts/verify.py
python -m unittest discover -s tests
bash scripts/check-terraform.sh
```

The same command sequence can be used in a GitLab validation job. Revalidate the internal roots against their own versions and locks. Protected deployment, cloud credentials and any promotion approval run in the organization's reviewed pipeline.

### Review inherited policies

Apply the offline `check` command to each proposed child policy XML. The team profile requires one empty, leading `<base />` in each of the inbound, backend, outbound and on-error sections. APIM uses that placement to apply the parent controls before the team's policies. The check rejects a missing, reordered, nested or duplicated element. The guarded publisher repeats the check when comparing the team's proposal with its last reviewed policy and the current APIM readback. A security-owned whole-server block retains its leading position. [APIM policy scopes and inheritance](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-policies) · [Policy publication and rollback](suspension.md#protect-a-gateway-owned-block-during-publication)

During a live review, calculate the effective policy at the operation that carries traffic. Confirm which parent scopes apply to the actual caller and subscription type, then capture a denied request and an authorized request against that effective policy. Route-level inheritance and runtime authorization each have their own evidence gate. [View effective APIM policy](https://learn.microsoft.com/en-us/azure/api-management/set-edit-policies)
## Run the offline governance scenario

The standard run joins the native MCP handoff, synthetic Terraform plan review and guarded policy draft with catalog retirement verification. The approval pins both the MCP handoff and retirement intent. The resulting publication and catalog receipts identify the same reviewed route, preserve a synthetic security block, reject a stale catalog advertisement, and report the surviving advertised control. The scenario also runs local authenticated discovery and invocation checks. A fresh run verified all four evidence files.

Use a fresh `eg-<12 lowercase hex digits>` alias and a UTC expiry within eight hours. Install the [publishing dependencies](../scripts/requirements-publishing.txt) before running the scenario. The first command prints the offline plan. Apply the same plan by supplying its reviewed digest. Verify the saved packet without replaying the scenario.

```sh
python3 scripts/scenario.py governance --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py governance --run "$RUN" --expires-at "$EXPIRES_AT" \
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
python3 scripts/scenario.py governance --run "$RUN" --verify-evidence \
  --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

Run `eg-04f3b1d3787f` used the existing manifest, policy, discovery and API Center verifiers. The fixture refused a cross-team backend, expanded callers, missing inheritance, unrecognized policy drift, an unapproved tool and a changed tool schema. Synthetic APIM and API Center observations matched revisions 1 and 2 and the rollback to revision 1. The catalog check detected the stale advertised route and verified its removal while retaining the control asset.

The run saved four verified evidence files under `evidence/local-governance-<run>/` and removed its scratch directory. It used no Azure resources. Live team permissions, API Center reader access, protected invocation, and actual source and catalog rollout remain separate acceptance work.

### Verify catalog discovery and invocation separately

The local `governance` scenario now checks the catalog and runtime permissions in the same replay. The discovery fixture models a catalog reader role. Its approved reader can see the endpoint, owner and support queue, while the excluded reader receives HTTP 403. The published endpoint and ownership come from the reviewed manifest.

The same user's catalog-only token receives HTTP 401 from the local Catalog runtime. A token for the runtime audience without `Catalog.Invoke` receives HTTP 403. Neither request reaches Records. With the separate invocation scope and the dedicated gateway credential, the request returns HTTP 200 and creates exactly one completed Records decision. The tests use local signed tokens and the actual Catalog and Records handlers. The Records exchange is simulated locally. Azure API Center portal RBAC, live APIM policy and the live downstream token exchange still need evidence.

Run `eg-44cb83d906e4` passed the four-step governance rehearsal and reverified all four saved files. The access results are in the `local_access` section of `catalog.json`. The complete receipt verified scratch removal and zero Azure resources created.
