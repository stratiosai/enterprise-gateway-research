# Sentinel gateway denial rule

Use a dedicated, already-onboarded Sentinel workspace approved for the gateway's regional log data. The Terraform root reads the workspace, verifies its region, and reads Sentinel onboarding. Its managed resource is one scheduled analytics rule. It defaults to disabled and uses a separate Terraform state. Configure the SOC's approved private state backend for a long-lived rule. Use separate private state for an isolated lab. [Sentinel onboarding readback](https://learn.microsoft.com/en-us/rest/api/securityinsights/sentinel-onboarding-states?view=rest-securityinsights-2025-09-01) · [Scheduled rule schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2025-09-01/alertrules)

## Prepare and validate

1. Use the [tenant preflight](../../docs/tenant-preflight.md) with the exact workspace ARM ID. Confirm Sentinel onboarding, the authorized region and retention, the effective operator roles, and who will review the test incident. Confirm applicable ingestion and Sentinel charges before a live run, with the $25 and $50 spend alerts active for the disposable workload.
2. In private Terraform inputs set `tenant_id`, `subscription_id`, `workspace_id`, `workspace_region`, and `source_components` to the approved full App Insights resource IDs. Review that their gateway traces and native APIM logs land in the selected workspace. Check the rule query against the effective tables and permissions in that workspace.
3. Run init, validate and the mocked tests. Save and review the real plan before apply. Confirm it contains the single analytics rule on the approved target.

```sh
terraform -chdir=infra/security init -input=false -lockfile=readonly
terraform -chdir=infra/security validate
terraform -chdir=infra/security test
terraform -chdir=infra/security plan -var-file="$SECURITY_INPUTS" -out="$RULE_PLAN"
```

With `proof` unset, the query counts distinct authenticated pre-forward unapproved-tool denials by account, client, gateway and policy revision. The initial threshold is three in a five-minute query period. Tune query timing, threshold and alert volume with observed traffic before any operational enablement. The gateway emits signed identity claims only after validation, together with the trusted request ID and policy revision. It records the class `unapproved` in place of the caller-supplied tool name. Logs include account object IDs, so enforce regional access and retention for investigation data.

## Rehearse an exact incident

Use the [staged protected runner](../lab/protected/RUN.md) so the approved workspace and temporary gateway remain available through incident collection. Collect an actual authenticated unapproved-tool denial plus an allowed control. Set `proof` to the exact `run`, denied `request_id`, `principal_id`, `client_id`, `starts_utc`, and `expires_utc` from the approved run. The time fields use `YYYY-MM-DDTHH:MM:SSZ` and span at most two hours. Run the rendered query against the real data. Expect one matching denial and no match for the allowed control. Then plan with `enabled = true` and apply the reviewed plan. Finish the recheck promptly while the denial remains within the 15-minute proof query period. Sentinel schedules a five-minute processing delay. [Rule timing](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)

Identify the incident in the Defender portal and run the scoped verifier below with a UTC query window covering the denial and alert generation. For a different source subscription in the same approved tenant, add `--source-subscription "$SOURCE_SUBSCRIPTION"`. The verifier checks one exact APIM 403 without forwarding, the incident's scheduled rule, the linked Sentinel alert, and the Entra account and client. It saves a private receipt with the product source. Verify visibility in the Defender portal separately. Sentinel-originated detection does not establish Defender-native detection. [Sentinel incident alert links](https://learn.microsoft.com/en-us/rest/api/securityinsights/incidents/list-alerts?view=rest-securityinsights-2025-09-01)

```sh
python3 scripts/verify_sentinel.py --run "$RUN" --tenant "$TENANT" --subscription "$SECURITY_SUBSCRIPTION" \
  --workspace "$WORKSPACE_ID" --request "$REQUEST_ID" --incident "$INCIDENT_ID" \
  --start "$START_UTC" --end "$END_UTC"
```

Export evidence, close only the designated test incident using the SOC procedure, then review and destroy the dedicated proof rule state. Verify the rule is absent before cleaning up the disposable gateway resources. Keep the live gate open if an approved workspace, linked alert, exact account, or timing evidence is unavailable.
