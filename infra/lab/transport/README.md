# Disposable Developer-tier streaming lane

This Terraform stage adds one synthetic HTTP streaming API to the existing disposable Developer APIM gateway and one Consumption Container App to the same run. The app uses an immutable Linux AMD64 image and scales from zero to one replica. Its public ingress allows only the exact APIM IPv4 addresses observed on the approved Developer gateway. Use this lane to prove the caller, gateway, runtime, and telemetry flow. The employee private WAF path, native MCP gateway behavior and supported hosted clients require their own verification. [APIM tier support for SSE](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events) · [APIM egress addresses](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-ip-addresses)

The [numbered deployment diagram](../../../diagrams/milestones/M04.06-developer-stream-deployment.png) shows the Azure services, identity handoffs, and teardown order.

## Sequence the short cloud run

Before starting, build the container locally and prepare the timing targets and evidence destination. Refresh posted campaign cost. Reserve the Developer profile with a current quote that includes the Basic registry, the Consumption app and diagnostic ingestion. The [protected workload runbook](../protected/RUN.md) supplies the budget foundation, stage review, typed digest and cleanup steps. Use the same lease and exact subscription for all stages. Check the $50, $75, $100, $125 and $150 notifications before the workload.

1. Review and apply `identity` with the two approved lab subject IDs and `"transport_probe":true` in its private inputs. The existing public test client receives two per-user delegated grants on the isolated `Transport.Probe` resource. Prove the delegated sign-in before creating APIM or Container Apps:

   ```bash
   python3 scripts/transport_live.py --run "$RUN" --as-subject A \
     --identity-only --identity-timeout 600 --out "$PRIVATE_EVIDENCE/transport-identity.json"
   ```

   Complete enrollment with the approved authenticator for the disposable account. Keep the enrollment QR and setup value out of all captured output. Require the signed transport token receipt before moving to the metered stages.

2. Review and apply `gateway` and `runtime` on the Developer profile. The gateway starts with the default-deny policy. The runtime stage supplies the registry and environment. The streaming slice uses the `transport` stage in place of the protected Catalog application and publication stages.
3. Publish the locally built service image using the approved Docker endpoint. The publisher checks the run and reserve, reads the exact Basic registry, creates no client credentials, and saves the digest. Review and apply the resulting transport plan.

   ```bash
   DOCKER_CONTEXT=colima-enterprise-gateway python3 scripts/protected_artifacts.py --run "$RUN" --transport
   python3 scripts/protected_stage.py plan --run "$RUN" --stage transport
   python3 scripts/protected_stage.py apply --run "$RUN" --stage transport \
     --plan-sha256 "$REVIEWED_TRANSPORT_PLAN_SHA"
   ```

4. Configure Azure Monitor's metadata-only logger and diagnostic settings on the disposable gateway and transport API. Use a new evidence directory under private storage. Before the probe, the collector reads the exact active operation and diagnostics through ARM and verifies unbuffered forwarding. It refuses message header and body capture in the APIM diagnostic configuration it reads. After the probe, use the same evidence directory to check for configuration drift and query Azure Monitor. The probe keeps the token in memory, checks the discovery route and requires an unauthenticated direct-origin 403.

   ```bash
   python3 scripts/protected_gateway_diagnostics.py --run "$RUN" --transport
   python3 scripts/collect_transport_path.py configuration --run "$RUN" \
     --out "$PRIVATE_TRANSPORT_COLLECTION"
   python3 scripts/transport_live.py --run "$RUN" --as-subject A \
     --timing-targets "$PRIVATE_TIMING_TARGETS" --out "$PRIVATE_EVIDENCE/transport-probe.json"
   python3 scripts/collect_transport_path.py logs --run "$RUN" \
     --out "$PRIVATE_TRANSPORT_COLLECTION" --probe "$PRIVATE_EVIDENCE/transport-probe.json" \
     --timing-targets "$PRIVATE_TIMING_TARGETS" --reviewed-timing-sha256 "$REVIEWED_TIMING_SHA" --polls 5
   ```

   To measure an additional duration within the same lease and browser sign-in, append `--additional-profile "$PRIVATE_EXTENDED_TARGETS" "$PRIVATE_EVIDENCE/extended-probe.json"` to `transport_live.py`. Collect a separate receipt for that probe using the reviewed extended timing file and its SHA-256. For example, `{"hold":24000,"first_max":8000,"gap_max":14000,"timeout":75000,"completion_max":55000}` exercises roughly 48 seconds with successive heartbeats. The disposable policy's 45-second forward timeout limits waiting for backend headers. [APIM forward-request settings](https://learn.microsoft.com/en-us/azure/api-management/forward-request-policy)

   Each collection attempt that finds the six source rows gets a new private `logs-*` directory. The script prints the path to `path-verified.json` only after matching the three gateway request IDs to the three runtime outcomes and checking the approved timing targets. If ingestion is delayed, rerun only the `logs` command within the approved lease using the original probe receipt. [Correlation fields and manual collection](../../../docs/transport-proof.md#join-the-client-apim-and-runtime)

5. Preserve the evidence and invoke scoped cleanup on success or failure. The reviewed transport root is destroyed before the gateway, runtime foundation and Entra app. Keep any run-owned subjects available until Terraform cleanup succeeds because the identity root reads them during planning. After group absence and empty Terraform state are verified, remove the disposable subjects and verify they are absent from the active directory.

   ```bash
   python3 scripts/protected_stage.py cleanup --run "$RUN" && \
     python3 scripts/protected_subjects.py cleanup --run "$RUN"
   ```

   Run the second command only for subjects created by this run.

The operation policy verifies the delegated tenant, resource audience, approved public client, scope and caller role. It preserves the validated caller bearer when APIM obtains an independent `Gateway.Forward` token for the origin. It overwrites the correlation headers, leaves response buffering disabled, and uses metadata-only API diagnostics. The Container Apps origin validates both tokens independently. The discovery operation returns only static protected-resource metadata.

The mocked plan, unbuffered policy check and local Linux AMD64 image smoke test passed. The cloud deployment, effective policy readback, both signed token hops, live telemetry and timing remain separate acceptance checks.
