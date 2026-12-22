# Separate security suspension from team releases

The protected lab can add a security-owned state table in the disposable storage account. Catalog and Records get read access to this table. The separately approved security operator gets writer access at the table scope. The runtime publisher receives its usual registry and vault permissions. In a federated deployment, keep publisher access to managed policy and role assignments outside the team release identity. [Azure Table data access roles](https://learn.microsoft.com/en-us/azure/storage/tables/assign-azure-role-data-access)

## Exercise the runtime backstop

1. Use the [staged protected-run procedure](../infra/lab/protected/RUN.md) with a private runtime input containing `security_operator_id`, distinct from `image_publisher_id` and `audit_reviewer_id`. The baseline protected run can omit this setting.
2. After the runtime foundation and before publishing the applications, the security operator runs `python3 scripts/suspend.py initialize --run "$RUN"` from their approved Azure CLI context. Initialization creates one empty record. Before publishing, verify that a normal publisher cannot change this record using its own allowed release context.
3. Start a valid test session and establish an allowed read. The security operator uses `status` to read the current ETag and uses the matching ETag to block one server, subject, or tool. Use `--kind server --target catalog` to block all Catalog protocol requests. Keep the ETag and identity evidence in the private run folder.
4. Replay the same existing session immediately and after refresh. Catalog consults current state on every protected request. Records checks it again before returning the synthetic record. A failed state lookup prevents the read. Measure the elapsed time from the control decision and verify an unrelated route is unaffected. Reads already completed before a change are outside this test.
5. Rehearse a stale release attempt. Confirm that it cannot clear a newer entry. The security operator re-reads the state and releases only the tested target. Recheck that the original read works again. Preserve the relevant audit and Catalog denial events, then tear down the disposable run.

```sh
python3 scripts/suspend.py status --run "$RUN"
python3 scripts/suspend.py block --run "$RUN" --kind tool --target read_record --etag "$REVIEWED_ETAG"
python3 scripts/suspend.py status --run "$RUN"
python3 scripts/suspend.py release --run "$RUN" --kind tool --target read_record --etag "$LATEST_REVIEWED_ETAG"
```

For a federation run, supply `security_operator_id` at `federation-runtime` and use `--runtime-stage federation-runtime` with `suspend.py`. Initialize before `federation-publish-runtime`. The federation workload identity receives table read access. The Entra application client ID is taken from the validated delegated token's `azp` claim. In the single-client Catalog handler, the same check uses the application ID pinned by its token verifier. Records independently checks subject, Catalog server and `read_record` holds. Its OBO token identifies Catalog as the immediate client, so original-client enforcement takes place before the exchange in Catalog. Preserve backend network isolation and review this boundary when certifying additional callers.

```sh
python3 scripts/suspend.py block --run "$RUN" --runtime-stage federation-runtime \
  --kind client --target "$APPROVED_CLIENT_APP_ID" --etag "$REVIEWED_ETAG" \
  --out "$NEW_PRIVATE_BLOCK_RECEIPT"
```

Use the receipt's `decision_utc` as the start of the measured interval. Keep the previous and resulting ETags with the exact APIM request IDs. Replay the affected client's existing session, exercise a known-good second client for the same actor and tool, and check that the denied request did not complete in the backend ledger. Repeat after the independent release and retain the restored request. A backend hold can stop a request even when the caller still has a previously issued token. The Entra owner separately removes the exact approved grant or assignment when required by the incident and verifies a fresh token request. Broad session revocation and restoring grants require their own owner workflow. [Entra application permission removal](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions)

The updated readers accept state created with the original three fields. Upgrade all deployed readers before using the four-field client hold format. Keep that state and use a compatible workload revision during rollback. A failed state read denies the operation with a service-unavailable response and requires an incident review before any further release.

## Rehearse a scoped block across both gateways

Provision two separate disposable protected-read routes with the same subject A and B accounts, separate OAuth client registrations, and a separately assigned human security operator on the target route. Use a private evidence directory shared with the operator's distinct Azure CLI session. Initialize each suspension table before publishing. Keep other synthetic traffic out of both routes during this rehearsal so the independent Records windows remain attributable.

```sh
python3 scripts/protected_suspension.py --platform-run "$PLATFORM_RUN" --domain-run "$DOMAIN_RUN" \
  --target platform --folder "$PRIVATE_DRILL_DIR"
```

The tester signs in once as subject A for each gateway. The security operator runs the following phases against `$PLATFORM_RUN`, or uses the domain run if it is the selected target.

| When | Operator action |
| --- | --- |
| Tester waits for the initial snapshot | Run `suspend.py status --run "$TARGET_RUN" --verify-user-operator --out "$PRIVATE_DRILL_DIR/initial.json"` and review the returned ETag. |
| `baseline-captured.json` exists | Run `suspend.py block --run "$TARGET_RUN" --kind tool --target read_record --etag "$INITIAL_ETAG" --verify-user-operator --out "$PRIVATE_DRILL_DIR/block.json"`. |
| `held-captured.json` exists | Run `suspend.py release --run "$TARGET_RUN" --kind tool --target read_record --etag "$HELD_ETAG" --verify-user-operator --out "$PRIVATE_DRILL_DIR/release.json"`. Use the exact ETag from the block receipt. |

The tester reuses both tokens through all three phases. The scoped denial must arrive within five minutes of the operator decision and the other gateway must complete the same protected read. The source collector requires the exact APIM forwarding status, Catalog hold reason and independent Records outcomes. The denied call must stop before Records. The final receipt binds all six calls and reports zero additions to the primary matrix.

If late ingestion prevents reconciliation after `capture.json` is written, repeat the same command with `--collect-only` while both routes are still active. If the drill stops during the hold, the operator inspects the exact live ETag and reconciles the selected tool before release. Tear down both disposable runs after evidence collection. The APIM and Agent 365 managed policy block still has its own publication-race proof.

## Protect a gateway-owned block during publication

Use the last reviewed team policy XML as the baseline and a separately reviewed candidate as the proposed policy. The guard reads the exact lab API through ARM. It preserves a leading, unconditional server-wide 403 of the documented shape and stops on unrecognized drift. The default team profile requires a leading `<base />` in all four sections. For the lab fixture that uses a platform-owned inline validator, use `--profile standalone-lab` at plan time. That profile requires and preserves the baseline's leading token validator. The plan binds the profile and exact observed policy. [Team inheritance review](publishing-standard.md#review-inherited-policies) · [Agent 365 server block behavior](https://learn.microsoft.com/en-us/azure/api-management/agent-365)

```sh
python3 scripts/guard_policy.py plan --run "$RUN" --api-id "$API_ID" \
  --baseline "$LAST_REVIEWED_XML" --proposed "$CANDIDATE_XML" --plan "$PRIVATE_POLICY_PLAN"
python3 scripts/guard_policy.py apply --run "$RUN" --api-id "$API_ID" \
  --plan "$PRIVATE_POLICY_PLAN" --plan-sha256 "$REVIEWED_DIGEST"
```

Review the saved policy plan. The write carries the observed ETag to APIM, and a readback checks the effective policy. A concurrent block requires a fresh review. Apply the same process for rollback. Put mutable policy writes behind this publisher so Terraform or a direct editor cannot separately replace the policy. If the live format differs from the documented leading block, quarantine/escalate with the security owner before resuming. Compare the actual Agent 365 policy and validate the API's direct and federated paths on an authorized v2 run. [APIM policy version readback](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-policy/get?view=rest-apimanagement-2024-05-01)

## Verify the publication race

1. With the security owner and a separate publisher, save an exact API policy snapshot and review an innocuous, identifiable team change. Save the reviewed plan before the security owner blocks the API in Agent 365.
2. Save the blocked policy snapshot and have the publisher submit the original approved plan. The guard writes a `.refused.json` receipt when its preflight sees the change or when APIM returns HTTP `412` to its conditional write. The receipt distinctly labels both cases. Keep the original plan, whose review digest binds the refusal.
3. Review a new plan for the same team change against the blocked policy. Apply it and save the `.applied.json` receipt and the post-retry policy snapshot. Replay the blocked and unrelated calls and check API logs and backend counts while the hold is still active.
4. Have the independent security owner release only that block in Agent 365. Save the released snapshot and check that the same authorized call succeeds and the team change still appears. Retain Azure Activity evidence for the exact policy, operator identities and actions. Run the policy verifier on the private artifacts.

```sh
python3 scripts/guard_policy.py snapshot --run "$RUN" --api-id "$API_ID" --out "$NEXT_PRIVATE_SNAPSHOT"
python3 scripts/verify_policy_race.py --run "$RUN" --subscription "$SUBSCRIPTION" --api-id "$API_ID" \
  --baseline "$BASELINE_SNAPSHOT" --blocked "$BLOCKED_SNAPSHOT" --retried "$RETRIED_SNAPSHOT" \
  --released "$RELEASED_SNAPSHOT" --stale-plan "$STALE_PLAN" --refusal "$REFUSAL_RECEIPT" \
  --retry-plan "$RETRY_PLAN" --applied "$APPLIED_RECEIPT" --out "$NEW_PRIVATE_RACE_REVIEW"
```

The verifier requires one policy resource, matching plan digests, a genuine policy change, and a block that remains identical across the retry. A preflight receipt must match the observed blocked version. An ARM conflict receipt records HTTP `412`, with the surrounding policy snapshots establishing the observed block. The verifier checks policy transitions. The exact runtime probes, Azure write authorship, independent release and federated rollback remain separate acceptance evidence. [Conditional policy update](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-policy/create-or-update?view=rest-apimanagement-2024-05-01)

If `.started.json` exists without an outcome, capture the live policy and reconcile it with the owner before creating another plan. A timeout after the write leaves the requested change's outcome uncertain.

## Quarantine an inconsistent hold and rehearse federated rollback

When `security_operator_id` is configured, the publisher receives read access to the one suspension table. The guard compares the managed APIM server block against the backend server hold before drafting a publication and before and after each conditional write. This check maps `catalog` to the Catalog and Records backstop and `hf-lab` to the federation backstop. Tool, subject and client holds remain runtime controls. Use a separate backend for the unrelated control when a server hold covers the entire selected backend.

1. Use the federated publisher's assigned identity to attempt to release the exact backend hold with a reviewed ETag. Require Azure Tables to refuse the write and retain the ETag and a denied probe. The security operator has the table write role. Preserve the guard pipeline as the only team publication path for policy changes.
2. While both holds are active, create a guarded rollback from the latest approved team policy to its prior approved version. Verify that the managed block remains at the head of the policy after application and that the existing session stays denied. Run the unrelated operation and record successful backend completion.
3. Check the two controls from the pipeline or an approved scheduled reader. A missing gateway block leaves the independently managed backend deny in effect. The guard refuses new publication and emits a scoped `mcp.policy_hold_missing` event. A missing backend backstop or an unavailable read emits its own event and also stops publication. Forward the structured event to the designated SOC test queue through the owning pipeline. Use the existing Azure Activity detection as an independent signal for an unreviewed APIM policy write. Keep the route out of publication until the security owner reconciles the state.
4. Release through the independent security operator. Stop releases during the brief transition between control planes. Preserve the backend hold until APIM is reconciled. After both controls agree, re-run the watch, repeat the positive probe and retain the operator and request IDs. An actual SOC delivery receipt and Azure role-denial evidence are required to close the live rehearsal. [Azure Table data roles](https://learn.microsoft.com/en-us/azure/storage/tables/assign-azure-role-data-access) · [APIM Activity logs](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-use-azure-monitor#activity-logs)

```sh
python3 scripts/guard_policy.py hold-check --run "$RUN" --api-id "$API_ID" --out "$NEW_PRIVATE_HOLD_RECEIPT"
```

Local tests cover stale ETags, block preservation on a retried release, unknown drift refusal, same-session enforcement, and client and server scoping across Catalog and the federation fixture. Live Agent 365 integration, actual APIM ETags, storage role propagation, identity grant removal and timed two-gateway enforcement remain open.

## Run the offline revocation scenario

Use a fresh `eg-<12 lowercase hex digits>` alias and a UTC expiry within eight hours. Install the service dependencies, then review the local plan before applying it.

```sh
python3 scripts/scenario.py revocation --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py revocation --run "$RUN" --expires-at "$EXPIRES_AT" \
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
python3 scripts/scenario.py revocation --run "$RUN" --verify-evidence \
  --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

In run `eg-1d418407fa84`, the synthetic gateway refused the stale publisher plan after a block changed its revision. A refreshed publication and a rollback both preserved the gateway block and the backend hold. The unrelated backend check stayed clear. The fixture release restored the affected backend decision. The saved snapshots and conditional publication receipts also passed the policy-race verifier offline.

The run used no Azure resources. The synthetic backend check resolves suspension state locally. Live Agent 365 policy writes, the authorized operator handoffs, both gateway paths, and timed request enforcement still require live evidence.
