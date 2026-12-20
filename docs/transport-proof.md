# MCP streaming and idle-time proof

M04.06 measures whether an approved route delivers MCP progress and heartbeat events in real time through the actual edge, APIM and team runtime. The existing Catalog/Records proof continues to test the older 2025-06-18 lifecycle and JSON responses. This fixture exercises the 2026-07-28 request-scoped stream, which uses a fresh POST after a disconnect. It has no protocol session or Last-Event-ID replay. Test older resumable deployments with an explicit legacy profile if an inventory proves a client needs it. [MCP Streamable HTTP wire specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)

## Verify locally

From the root, use the service test environment with the requirements installed.

```sh
.local/service-tests/bin/python -m unittest discover -s tests -p test_transport.py -v
```

The suite starts real loopback HTTP servers. It runs the deployed fixture application with stubbed auth, uses a challenge control, rejects an intentionally buffered response and rejects a progress notification that belongs to a different request. Authenticating against Entra and the managed gateway is part of the live run.

## Wire the disposable cloud lane

1. After the protected-read gate, attach the fixture to a separately reviewed Standard v2 network run. Apply the budget-first procedure and the $25 and $50 alerts. Follow the [private network runbook](../infra/lab/network/README.md) and verify both endpoint approvals and the public gateway readback. The synthetic streaming deployment needs its own reviewed runtime and route changes.
2. Deploy the shared service image by digest as a separate workload. The entrypoint argument is `services.transport_mcp.app:from_environment()`. Wire `LAB_TENANT_ID`, a distinct `TRANSPORT_APP_ID`, the approved `PUBLIC_CLIENT_ID`, `GATEWAY_CLIENT_ID`, `GATEWAY_PRINCIPAL_ID` and `TRANSPORT_RESOURCE_METADATA`. Approve only delegated `Transport.Probe`, validate the caller and workload audiences, grant the gateway identity the existing narrowly scoped `Gateway.Forward` role on this fixture, and keep the origin reachable only through the approved path. Do not put app secrets or tokens into Terraform inputs. The service exposes a data-free health endpoint.
3. Publish an isolated MCP endpoint that uses the approved resource metadata challenge. Preserve the approved delegated token within its own audience boundary. Pass a separately signed gateway identity token in the existing internal gateway header, replacing any supplied value. Leave response buffering off along the path. Forward `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`. Review the APIM forwarding timeout, edge idle timeout and workloads before selecting test duration. Repeat behind a separately budgeted WAF only if that is the intended client path. [Azure API Management SSE guidance](https://learn.microsoft.com/en-us/azure/api-management/how-to-server-sent-events)
4. From the approved runner, use the exact fixture URL. Supply `MCP_TRANSPORT_TOKEN` through the runner's existing secure credential injection method. Choose `--hold`, `--gap-max`, `--first-max` and `--timeout` from the reviewed service targets. The fixture places a heartbeat every half hold period and two progress notifications one hold period apart. Select a duration that spans the idle threshold under test. Use a private output directory.

```sh
umask 077
python3 scripts/transport.py --url "$APPROVED_FIXTURE_URL" \
  --hold 8 --first-max 2 --gap-max 6 --timeout 30 > "$PRIVATE_EVIDENCE/transport.json"
```

The client requires an unauthenticated Bearer resource-metadata challenge and an authorized catalog exposing only the read-only fixture. It checks matching progress tokens, a heartbeat during the quiet interval and a terminal response for the right request. It disconnects a second call during progress and sends a fresh synthetic request. It records request IDs and measured times without saving tokens, response bodies, argument values or session identifiers. Individual case failures keep the run open.

5. Join the disconnect request ID to runtime logs and require `stream_closed_before_result` before crediting server-side cancellation. Separately record the active gateway and edge policy, verify direct origin refusal, repeat on supported real client paths, and compare longer streaming durations to the service target. Preserve evidence and remove the disposable resources. Client-side disconnect and successful retry alone prove client behavior. A cloud run, supported client inventory and joined cancellation receipt remain required for M04.06 acceptance.
