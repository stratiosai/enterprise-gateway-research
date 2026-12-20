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

## Protect a gateway-owned block during publication

Use the last reviewed team policy XML as the baseline and a separately reviewed candidate as the proposed policy. The guard reads the exact lab API through ARM. It preserves a leading, unconditional server-wide 403 of the documented shape and stops on unrecognized drift. The default team profile requires a leading `<base />` in all four sections. For the lab fixture that uses a platform-owned inline validator, use `--profile standalone-lab` at plan time. That profile requires and preserves the baseline's leading token validator. The plan binds the profile and exact observed policy. [Team inheritance review](publishing-standard.md#review-inherited-policies) · [Agent 365 server block behavior](https://learn.microsoft.com/en-us/azure/api-management/agent-365)

```sh
python3 scripts/guard_policy.py plan --run "$RUN" --api-id "$API_ID" \
  --baseline "$LAST_REVIEWED_XML" --proposed "$CANDIDATE_XML" --plan "$PRIVATE_POLICY_PLAN"
python3 scripts/guard_policy.py apply --run "$RUN" --api-id "$API_ID" \
  --plan "$PRIVATE_POLICY_PLAN" --plan-sha256 "$REVIEWED_DIGEST"
```

Review the saved policy plan. The write carries the observed ETag to APIM, and a readback checks the effective policy. A concurrent block requires a fresh review. Apply the same process for rollback. Put mutable policy writes behind this publisher so Terraform or a direct editor cannot separately replace the policy. If the live format differs from the documented leading block, quarantine/escalate with the security owner before resuming. Compare the actual Agent 365 policy and validate the API's direct and federated paths on an authorized v2 run. [APIM policy version readback](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-policy/get?view=rest-apimanagement-2024-05-01)

Local tests cover stale ETags, block preservation on a retried release, unknown drift refusal, and same-session enforcement across the Catalog and Records handlers. The latest live Agent 365 integration, actual APIM ETags, storage role propagation, client-scoped suspension and timed two-gateway enforcement remain open.
