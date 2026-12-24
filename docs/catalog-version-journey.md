# Verify upgrade and rollback from the consumer's view

![Numbered catalog and direct APIM paths across subscriptions, three version cases, and example convergence JSON](../diagrams/milestones/M03.14-catalog-version-journey.png)

This check follows one curated MCP asset, APIM source and approved URL across three cases. The baseline advertises version 1, the candidate advertises its new definition and runtime policy, and rollback restores the baseline version, definition and policy. A rollback can create a new APIM revision ID while restoring the exact prior policy. The catalog reader and authorized invoker remain independently bound to their own requests in every case.

## Collect the three version journeys

1. Add a stable `policy_revision` trace metadata value to the reviewed APIM policy for each version. Use a 16- or 64-character lowercase hexadecimal marker. Carry that marker as `runtime_policy_revision` in the [catalog release target](../infra/lab/api-center/README.md#prepare-verification-for-a-team-owned-release). The publication verifier checks the marker in the actual reviewed policy XML. Both the refusal and allowed decision records must report the verified marker.
2. Preserve each operator's APIM change record and the APIM change time. After each change, use the catalog verifier for that release. Include `version` and `definition` in the consumer discovery projection, using the version and definition the reader actually observed. The consumer journey will refuse a different advertised definition, runtime marker or source. Save a separate [consumer journey receipt](../infra/lab/api-center/README.md#review-reader-discovery-and-invocation-together) for every phase.
3. Put the three receipts into a private JSON object keyed by `initial`, `upgrade` and `rollback`. Use a separate private timeline with `run`, `max_convergence_seconds` and `events` in that order. Each event contains `phase`, `apim_change_observed_at`, `change_evidence_ref`, `release_sha256` and `journey_sha256`. Use the change receipt's authoritative event time and reference. Use the reviewed canonical JSON digests for the release, journey and input files. The [test fixture](../tests/test_catalog_transition.py) shows the three evidence versions.

## Replay and check the convergence window

```sh
umask 077
python3 scripts/catalog_transition.py \
  --timeline "$PRIVATE_TRANSITION" --reviewed-timeline-sha256 "$TRANSITION_SHA" \
  --journeys "$PRIVATE_JOURNEYS" --reviewed-journeys-sha256 "$JOURNEYS_SHA" \
  --out "$PRIVATE_CONVERGENCE_RECEIPT"
```

The verifier requires the APIM change before the first matching catalog readback, reader discovery after that readback, and a fresh catalog-only denial and authorized read before the next change. It rejects reused request IDs, substituted policy markers, stale discovery and rollback to a different version or policy. Measured convergence is the time to the supplied first matching catalog observation. It does not estimate unseen synchronization events or certify an Azure service objective. A ceiling breach appears in the saved receipt and returns exit status 2.

Fixture evidence replays all three phases with separate discovery and APIM request IDs. The independent [catalog outage rehearsal](../infra/lab/api-center/README.md#exercise-a-catalog-outage) covers a known URL remaining callable and new publication waiting for reconciliation. Live Azure convergence and the clean-client journey still require the owner's independent source evidence.
