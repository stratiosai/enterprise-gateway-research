# Defender endpoint evidence for an MCP lab run

Use one approved test device, one local agent installation and one temporary APIM hostname. Defender device inventory, local agent discovery, bridge process creation, and a connection to APIM are four distinct observations. A connection can carry several MCP calls. Attribute individual requests with a bridge event that carries the trusted response request ID and match it to the independently collected APIM decision for the same run.

## Provision or reuse one pilot device

1. The Intune owner identifies the approved device and OS, records its Defender device ID and Entra device ID, and checks its current policies to avoid duplicate onboarding. Use the existing managed test device when available. Review Microsoft Defender for Endpoint Plan 2, supported client build and antivirus prerequisites, and the additional entitlement for risk and posture. [Local AI agent prerequisites](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents)
2. Apply the tenant's approved Intune deployment pipeline to a dedicated pilot group when supported. Record the template and version, policy and assignment IDs, exact group membership, and reporting status. Keep onboarding packages in approved protected storage. If the pipeline lacks a supported template or required permission, the Intune owner uses Endpoint security → Endpoint detection and response for the platform-specific Windows profile, or follows Microsoft's macOS Intune onboarding flow for its required profiles and package. Export deployment status and confirm device check-in. [Windows EDR profile](https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/deploy-edr) · [macOS Intune deployment](https://learn.microsoft.com/en-us/defender-endpoint/mac-install-with-intune)
3. The Defender owner checks that the sensor reports for that device and records the exact `AgentsInfo.AgentId` from the Local agents inventory for that installation. Use an approved reader assigned to the relevant device group and Defender data sources. Confirm that the test device can be isolated and that its owner has agreed to the pilot. [DeviceInfo fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table) · [Local agent inventory permissions](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents#permissions)

## Collect and verify

Copy the [collection example](../examples/collection.json) into a private file. Use a completed UTC window of up to two hours covering a fresh bridge start, an approved call, a denied call and the Defender snapshots. Set `device`, `gateway_host`, and `endpoint.entra_device`, `endpoint.local_agent` and `endpoint.bridge_image`. The bridge image is the actual executable name recorded by the Defender sensor. Start the approved bridge once on the designated test device and invoke the protected MCP route using the paired positive and negative controls. Record APIM request IDs with the existing probe and retain the source receipts.

```sh
umask 077
python3 scripts/collect.py --config "$PRIVATE_COLLECTION_CONFIG" --sources endpoint --poll-attempts 3
python3 scripts/verify_endpoint.py --config "$PRIVATE_COLLECTION_CONFIG" \
  --collection "$PRINTED_PRIVATE_COLLECTION_DIRECTORY" --out "$NEW_PRIVATE_ENDPOINT_RECEIPT"
```

The collector records four query results and their hashes. The verifier checks the same Entra device and agent installation, fresh sensor and agent snapshots, and successful connections to the approved endpoint. Bridge-to-connection matching requires an exact device and process unique ID when available, or exact device, PID and process creation timestamp when a unique ID is unavailable. When the Graph reader cannot run the queries, the owner runs each projected query in Advanced Hunting and retains the private exports, execution time, scoped permission evidence, and review result. The owner export follows the separate handoff in H6. [Graph hunting permissions](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0) · [Device process fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) · [Device network fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

```sh
python3 scripts/collect.py --config "$PRIVATE_COLLECTION_CONFIG" --render-endpoint > "$PRIVATE_ENDPOINT_QUERIES"
```

Review the controls together. A run with a stale sensor, wrong Entra device, uninstalled agent, reused PID with a different process start, or a gateway connection from another process cannot prove the corresponding observation. Use the existing `--sources agent` collection for the exact approved hosted agent and compare its `CloudAppEvents` row, actor, operation, tool and trace with the known call where that runtime emits them. Have the Defender for Cloud Apps owner verify the connector and collect an independent consent posture readback. [CloudAppEvents fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)

After export, the Intune owner removes the run-specific assignment and confirms the resulting policy state. Offboard a device only when it is disposable and included in the approved teardown. Keep inherited security policies on reused devices. Record teardown and archive the redacted receipt through the approved evidence workflow.
