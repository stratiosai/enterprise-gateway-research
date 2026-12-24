# Sentinel gateway denial rule

Use a dedicated, already-onboarded Sentinel workspace approved for the gateway's regional log data. The Terraform root reads the workspace, verifies its region, and reads Sentinel onboarding. Its managed resource is one scheduled analytics rule. It defaults to disabled and uses a separate Terraform state. Configure the SOC's approved private state backend for a long-lived rule. Use separate private state for an isolated lab. [Sentinel onboarding readback](https://learn.microsoft.com/en-us/rest/api/securityinsights/sentinel-onboarding-states?view=rest-securityinsights-2025-09-01) · [Scheduled rule schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2025-09-01/alertrules)

## Inventory the current workspace and Defender role

Use the read-only command with explicitly approved subscription and workspace IDs. Omit `--workspace` for bounded workspace discovery in those subscriptions. Add source components and a target to check their actual regional routing. The inventory reports ARM onboarding, connector kinds and analytics rule counts. It preserves denied reads and empty Azure results. Azure onboarding alone leaves the Defender portal primary and secondary roles unresolved. [Defender workspace roles](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-onboard#change-the-primary-workspace)

```sh
umask 077
python3 scripts/sentinel_inventory.py --tenant "$APPROVED_TENANT" \
  --subscription "$SECURITY_SUBSCRIPTION" --subscription "$GATEWAY_SUBSCRIPTION" \
  --workspace "$APPROVED_WORKSPACE" --workspace "$CURRENT_DEFENDER_PRIMARY" \
  --target "$APPROVED_WORKSPACE" --source-component "$SOURCE_APP_INSIGHTS" \
  --defender-roles "$PRIVATE_DEFENDER_WORKSPACE_ROLES" \
  --defender-roles-sha256 "$APPROVED_DEFENDER_ROLES_SHA256" --out "$PRIVATE_WORKSPACE_REVIEW"
```

The SOC owner records `tenant_id`, UTC `observed_at`, and `workspaces` with exact ARM `id`, `role` (`primary`, `secondary` or `disconnected`) and a private `source_reference` from Defender workspace settings. Include each subscription and workspace only once if the target and primary are the same. The readback verifies the App Insights workspace link and region for every listed source. It cannot prove ingestion or incident routing until those are measured. [Application Insights workspace linkage](https://learn.microsoft.com/azure/azure-monitor/app/separate-resources)

For an **enabled operational rule**, set `workspace_review_file` and `workspace_review_sha256` in the private Terraform inputs. The plan checks the receipt's reviewed hash, tenant, exact target workspace, region, source set and age. It also reads the current source destinations so post-review routing drift stops the plan. Disabled plans and the exact disposable proof retain their separate validation paths. The review command and this root leave the tenant's primary workspace and connector configuration under existing SOC ownership.

## Prepare and validate

1. Use the [tenant preflight](../../docs/tenant-preflight.md) and workspace inventory with the exact workspace ARM ID. Confirm Sentinel onboarding, the authorized region and retention, the effective operator roles, and who will review the test incident. Confirm applicable ingestion and Sentinel charges before a live run, with the $25, $50, and $100 spend alerts active for the disposable workload.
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

Identify the incident and alert in the Defender portal and run the scoped verifier below with a UTC query window covering the denial and alert generation. For a different source subscription in the same approved tenant, add `--source-subscription "$SOURCE_SUBSCRIPTION"`. The verifier checks one exact APIM 403 without forwarding, the incident's scheduled rule, the linked Sentinel alert, and the Entra account and client. It saves a private receipt with Sentinel as the detection source. [Sentinel incident alert links](https://learn.microsoft.com/en-us/rest/api/securityinsights/incidents/list-alerts?view=rest-securityinsights-2025-09-01)

```sh
python3 scripts/verify_sentinel.py --run "$RUN" --tenant "$TENANT" --subscription "$SECURITY_SUBSCRIPTION" \
  --workspace "$WORKSPACE_ID" --request "$REQUEST_ID" --incident "$INCIDENT_ID" \
  --start "$START_UTC" --end "$END_UTC" \
  --defender-incident "$DEFENDER_INCIDENT_ID" --defender-alert "$DEFENDER_ALERT_ID"
```

Use the IDs displayed for the exact objects in Defender. With both Defender flags present, the approved CLI identity makes two Microsoft Graph GETs using `SecurityIncident.Read.All` and `SecurityAlert.Read.All` plus the appropriate Defender and Entra access. The check requires Microsoft Sentinel as `serviceSource`, an exact provider alert ID match to Sentinel `SystemAlertId`, the same Entra account and tenant, and a current incident with the expected ID. These checks show Sentinel evidence is available in Defender. If the Defender API is unavailable, run the Sentinel portion without either flag, have the SOC owner record the same exact comparison in the portal, and retain a distinct owner receipt. If the provider surfaces different identifiers or omits the account tenant, record the gap and leave the automated cross-portal proof open. The SOC owner also reviews incident grouping and duplicate alerts in the proof window. [Get incident](https://learn.microsoft.com/en-us/graph/api/security-incident-get?view=graph-rest-1.0) · [Get alert](https://learn.microsoft.com/en-us/graph/api/security-alert-get?view=graph-rest-1.0) · [User account evidence](https://learn.microsoft.com/en-us/graph/api/resources/security-useraccount?view=graph-rest-1.0)

Export evidence, close only the designated test incident using the SOC procedure, then review and destroy the dedicated proof rule state. Verify the rule is absent before cleaning up the disposable gateway resources. Keep the live gate open if an approved workspace, linked alert, exact account, or timing evidence is unavailable.

## Review additional detections without opening incidents

Render the [versioned investigation query](operational-detections.kql) for one workspace and a completed UTC window of at most two hours. Add `--execute` to run the read-only query against that workspace after the SOC verifies access. The reviewer checks query semantics and false positives against retained or synthetic events before promoting a scheduled rule. The command never creates analytics rules, incidents or action groups. [Sentinel query and scheduling guidance](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)

```sh
umask 077
python3 scripts/sentinel_detections.py --binding "$PRIVATE_DETECTION_BINDING" \
  --approved-binding-sha256 "$APPROVED_DETECTION_SHA256" --out "$NEW_PRIVATE_REVIEW_DIRECTORY"
```

The binding includes `tenant_id`, approved `subscriptions`, target `workspace`, UTC `start` and `end`, `denial_min` and `client_min`. Populate `routes` with exact App Insights `component`, APIM `gateway` and its approved `revision`. Supply exact `policy_ids` and `reviewed_changes` containing both `policy_id` and `correlation_id`. The compiler requires an explicit `approved_access` list of gateway, user object ID, OAuth client ID and tool combinations for that window. Supply the actual `expected_probes` with gateway, request ID, revision and UTC `sent_at` values. It rejects probes within five minutes of the cutoff.

| Finding | Positive and negative controls |
| --- | --- |
| Unreviewed policy change | Compare a successful scoped policy update with an approved change and an unrelated resource update. Only the exact approved resource and correlation pair clears the change. |
| Abnormal denials and unapproved tools | Compare unique denied requests with a repeated copy of one trace and an approved request. A duplicate trace contributes one decision. |
| Cross-client activity | Compare one verified actor using distinct clients on the same route with the same request duplicated in ingest. Treat the result as review activity and tune the thresholds for legitimate multi-client use. |
| Unexpected forwarded access or revision | Compare an exact approved combination against a forwarded request outside the access matrix or on a different revision. The query checks the gateway response and backend method. An HTTP 2xx still needs separate tool and business evidence. |
| Expected telemetry missing | Compare an independently recorded, mature probe with a matching lifecycle response and a probe with no matching response in the query. Confirm source completeness before concluding that telemetry was lost. |

Use Azure Activity Log, gateway logs and App Insights coverage checks before interpreting an empty result. The tool caps the review at 500 rows and asks for a narrower scope on overflow. Synthetic requests belong in a disposable workspace. An empty view, missing table, or generic authentication refusal does not establish that the tenant is free of unwanted access.

### Verify a saved Sentinel and Defender incident packet

For an authorized read of the scoped incident, add `--capture-snapshot "$PRIVATE_SNAPSHOT"` to the existing `verify_sentinel.py` command. Keep the captured workspace, alert, incident and optional Defender records in the approved private evidence store. Record the exact snapshot file SHA-256 for the review.

To review offline, repeat the same incident arguments and replace the capture flag with `--snapshot "$PRIVATE_SNAPSHOT" --snapshot-sha256 "$REVIEWED_SNAPSHOT_SHA256" --out "$PRIVATE_REVIEW_RECEIPT"`. The verifier checks the saved account scopes, policy decision, gateway 403 and forwarding state, analytic rule, Sentinel alert, and Defender incident and account when those IDs are supplied. It requires a separate source review and does not query Azure or Graph.

The local rehearsal verified the synthetic Defender record as Sentinel-sourced and rejected a changed product source and duplicate alert links. The archived benign live Sentinel replay has only its own synthetic signal. A fresh protected gateway denial, its Defender linkage, and the live no-match control remain open.

### Select a federated role denial for the Q20 incident proof

For the timed federation proof set `proof.denial_class = "federated_role"` in the reviewed Terraform inputs. The rule selects the exact request and actor plus the denied `hf_models_search` branch with reason `missing_analyst`. The default rule continues to select authenticated unapproved-tool denials. The federation rule is an opt-in setting for the scoped proof.

Use `--denial-class federated_role` on both the incident source capture and the offline replay. Provide both Defender IDs for a federation incident receipt. The verifier checks the source gateway and role decision and captures the exact policy revision and timestamp used by the federation matcher.
