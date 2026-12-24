# Publish a team-owned MCP service

Start with the [Service Desk sample manifest](../examples/team-onboarding/manifest.yaml). It declares one read-only MCP tool on a federated gateway. The [sample registry](../examples/team-onboarding/registry.yaml) contains fictional platform approvals for the rehearsal. Keep the manifest under team ownership and request any missing registry entries from the platform owner. Use the real approved registry only in the internal workflow.

## Run your self-check

Use the repository's Python environment with the service and publishing dependencies installed. From the repository root, run these commands to validate your submission and write the promotion plan for review.

```sh
umask 077
MANIFEST=examples/team-onboarding/manifest.yaml
REGISTRY=examples/team-onboarding/registry.yaml
WORK=$(mktemp -d)
python3 scripts/publish.py validate "$MANIFEST"
python3 scripts/publish.py plan "$MANIFEST" --registry "$REGISTRY" --out "$WORK/promotion.json"
```

Attach the manifest revision and the `promotion_sha256` to the change request. Review the caller, audience, data and log regions, cost limits, support and retirement controls in the plan. The platform registry supplies the approved gateway and backend binding. The grant owner approves the caller and tool permissions. The team owns the backend's record authorization, support and service health. The gateway operator publishes the reviewed route and captures its effective policy. The SOC owns the emergency hold and release.

## Rehearse the release and withdrawal

Set `RUN` to a new `eg-` alias followed by 12 lowercase hexadecimal digits. Set `EXPIRES_AT` to a UTC timestamp within eight hours. Save the `plan_sha256` printed by the first command as `REHEARSAL_SHA` before running the next two. This is the rehearsal approval digest. The promotion digest above belongs to the separate team submission.

```sh
python3 scripts/scenario.py governance --run "$RUN" --expires-at "$EXPIRES_AT" \
  --manifest "$MANIFEST" --registry "$REGISTRY"
python3 scripts/scenario.py governance --run "$RUN" --expires-at "$EXPIRES_AT" \
  --manifest "$MANIFEST" --registry "$REGISTRY" --apply --plan-sha256 "$REHEARSAL_SHA"
python3 scripts/scenario.py governance --run "$RUN" --verify-evidence --plan-sha256 "$REHEARSAL_SHA"
```

The rehearsal uses local APIM and catalog observations and the actual Catalog and Records handlers with synthetic tokens. The Service Desk run `eg-699ad24bb695` verified revisions 1, 2 and 1 for publication, upgrade and rollback. It exercised the allowed read and rejected catalog-only runtime access. It withdrew `service-desk-tools` in the fixture while retaining the unrelated catalog control. The same commands reverified the four saved evidence files after scratch cleanup. The actual team handoff, live gateway and catalog publication, and time to the first live authorized call remain open.

## Verify the handoff

Use the reviewed `promotion_sha256` from the self-check as `PROMOTION_SHA`. The command below rebuilds the promotion from the submitted files and checks it against the approved rehearsal, cleanup receipt and four evidence files. It refuses a rehearsal from a different submission even if that rehearsal is valid on its own. Save the resulting receipt with the change request.

```sh
python3 scripts/publish.py verify-submission "$MANIFEST" --registry "$REGISTRY" \
  --reviewed-plan-sha256 "$PROMOTION_SHA" --rehearsal "evidence/local-governance-$RUN" \
  --rehearsal-plan-sha256 "$REHEARSAL_SHA" --out "$WORK/submission-review.json"
```

New team rehearsals include the time from starting the local publication checks to receiving the first authorized response. The receipt also records how long that request ran and links its client RPC ID and Catalog call ID to the allowed Records request. Run `eg-68b073ece776` measured about 48 ms for the local rehearsal path on the test machine. The original Service Desk archive still verifies and has no timing record. Live onboarding time includes the team's preparation, reviews and deployment handoffs.

The gateway operator can carry the approved submission receipt into the [native MCP Terraform handoff](publishing-standard.md#bind-the-team-submission-to-the-terraform-handoff). The operator's registry must already contain the approved APIM target, existing backend and policy digest when the promotion is reviewed and rehearsed.

## Decide whether a change needs additional approval

![Numbered approval routing between the team's manifest, platform registry, and Azure release checks with an example receipt](../diagrams/milestones/M03.08-release-approval-routing.png)

Declare `data_classification` in the manifest when asking to use an existing approval for an active route. Match the value the data owner recorded in the platform registry for each backend. Keep the installed and proposed manifests and the two corresponding registry revisions. The existing promotion commands produce the digests of both pairs.

```sh
python3 scripts/publish.py review-change "$MANIFEST" --registry "$REGISTRY" \
  --previous-manifest "$INSTALLED_MANIFEST" --previous-registry "$INSTALLED_REGISTRY" \
  --previous-plan-sha256 "$INSTALLED_PROMOTION_SHA" --reviewed-plan-sha256 "$PROMOTION_SHA" \
  --out "$WORK/change-review.json"
```

Use `additional_review_required` and the listed reasons to route the change to the appropriate owner. The classifier checks client and tool expansion, authorization changes, classification, new routes, destination changes, policy and deployment bindings, audit and recovery controls, and increased budget or capacity limits. It catches binding edits under the same registered alias. Decreasing a limit or editing registry entries for another team's service does not require another approval by this rule. Every result still requires the normal release checks. A removal still needs suspension and verified withdrawal before the team closes the change.

For new local team runs, the rehearsal receipt measures each synthetic publication, upgrade, rollback and withdrawal readback separately. Run `eg-822858f7f62f` verified all four timings and the authorized test call. Compare the live pipeline against manual onboarding using the same elapsed window and release checks. Keep the active operator time, time waiting for review and time waiting for Azure separately so the comparison identifies where the time goes. Local readback timings cover only in-memory fixture work.

## Submit and operate the pilot

For the sample change request, describe the service as “Publish the Service Desk read tool under the approved employee endpoint, using delegated access and per-record authorization.” Include the owner and support queue, approved endpoint and required grants, scope and expiry, promotion digest and verified submission receipt. Name the operator responsible for rollback. For an actual pilot, start the onboarding timer when the complete submission is ready and stop at the first authorized request with a matched backend decision. Record manual handoffs separately.

Route authorization requests to the grant owner, service failures to the support queue, and gateway, certificate or DNS failures to the gateway operator. Give the investigator the run, request or trace ID, UTC window and caller category. Keep tokens and payloads in their approved systems. Use the [incident lookup](incident-reconciliation.md) and [retirement procedure](publishing-standard.md#prepare-a-single-route-retirement-for-review). The manifest's $50 monthly figure is a fictional product allocation. Live testing uses the approved [budget and cost process](campaign-cost.md).

## Common questions

- **Who fixes a rejected self-check?** The team fixes its manifest. The platform owner reviews changes to hosts, gateways, backend bindings and workspace permissions.
- **Can a catalog reader call the tool?** Invocation requires its own grant, and the Records service also checks access to the record.
- **How do we retire the route?** Submit the reviewed withdrawal, remove the route through its owning pipeline, and verify that discovery converges and unrelated routes still work.
