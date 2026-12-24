# Disposable Developer-tier streaming lane

This Terraform stage adds one synthetic HTTP streaming API to the existing disposable Developer APIM gateway and one Consumption Container App to the same run. The app uses an immutable Linux AMD64 image and scales from zero to one replica. Its public ingress allows only the exact APIM IPv4 addresses observed on the approved Developer gateway. Use this lane to prove the caller, gateway, runtime, and telemetry flow. The employee private WAF path, native MCP gateway behavior and supported hosted clients require their own verification. [APIM tier support for SSE](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events) · [APIM egress addresses](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-ip-addresses)

The [numbered deployment diagram](../../../diagrams/milestones/M04.06-developer-stream-deployment.png) shows the Azure services, identity handoffs, and teardown order.

## Sequence the short cloud run

Before starting, build the container locally and prepare the timing targets and evidence destination. Refresh posted campaign cost. Reserve the Developer profile with a current quote that includes the Basic registry, the Consumption app and diagnostic ingestion. The [protected workload runbook](../protected/RUN.md) supplies the budget foundation, stage review, typed digest and cleanup steps. Use the same lease and exact subscription for all stages. Check the $25, $50 and $100 notifications before the workload.

1. Review and apply `identity` with the two approved lab subject IDs and `"transport_probe":true` in its private inputs. The existing public test client receives two per-user delegated grants on the isolated `Transport.Probe` resource. Prove the delegated sign-in before creating APIM or Container Apps:

   ```bash
   python3 scripts/transport_live.py --run "$RUN" --as-subject A \
     --identity-only --out "$PRIVATE_EVIDENCE/transport-identity.json"
   ```

2. Review and apply `gateway` and `runtime` on the Developer profile. The gateway starts with the default-deny policy. The runtime stage supplies the registry and environment. The streaming slice uses the `transport` stage in place of the protected Catalog application and publication stages.
3. Publish the locally built service image using the approved Docker endpoint. The publisher checks the run and reserve, reads the exact Basic registry, creates no client credentials, and saves the digest. Review and apply the resulting transport plan.

   ```bash
   DOCKER_CONTEXT=colima-enterprise-gateway python3 scripts/protected_artifacts.py --run "$RUN" --transport
   python3 scripts/protected_stage.py plan --run "$RUN" --stage transport
   python3 scripts/protected_stage.py apply --run "$RUN" --stage transport \
     --plan-sha256 "$REVIEWED_TRANSPORT_PLAN_SHA"
   ```

4. The live probe reads the approved metadata route, checks that unauthenticated direct origin access returns 403, and measures the three actual streaming requests. It keeps the access token in memory. Collect the APIM and runtime projections using the [correlation runbook](../../../docs/transport-proof.md#join-the-client-apim-and-runtime).

   ```bash
   python3 scripts/transport_live.py --run "$RUN" --as-subject A \
     --timing-targets "$PRIVATE_TIMING_TARGETS" --out "$PRIVATE_EVIDENCE/transport-probe.json"
   ```

5. Preserve the evidence and invoke scoped cleanup on success or failure. The reviewed transport root is destroyed before the gateway, runtime foundation and Entra app. Confirm group absence and empty Terraform state before starting the next batch.

   ```bash
   python3 scripts/protected_stage.py cleanup --run "$RUN"
   ```

The operation policy verifies the delegated tenant, resource audience, approved public client, scope and caller role. It preserves the validated caller bearer when APIM obtains an independent `Gateway.Forward` token for the origin. It overwrites the correlation headers, leaves response buffering disabled, and uses metadata-only API diagnostics. The Container Apps origin validates both tokens independently. The discovery operation returns only static protected-resource metadata.

The mocked plan, unbuffered policy check and local Linux AMD64 image smoke test passed. The cloud deployment, effective policy readback, both signed token hops, live telemetry and timing remain separate acceptance checks.
