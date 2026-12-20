# Agent 365 readback and operator handoff

Use the same approved Azure CLI tenant and subscription as the lab or corporate lane. The readback checks those bindings, then issues Graph GET requests. It saves a private receipt under `.local/agent365/<run>/readback.json`. It reports assigned license units visible in Graph and distinguishes catalog access from telemetry readiness. [Microsoft licensing identifiers](https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference)

```sh
python3 scripts/agents.py --run lab-agent365-001 --lane lab --tenant "$TENANT" \
  --subscription "$SUBSCRIPTION" --check-catalog
```

For a known registration add `--app-id "$AGENT_APP_ID" --route registered-s2s`, `standard-s2s`, or `delegated`. Add `--package-id "$APPROVED_PACKAGE_ID"` to inspect the exact package. The optional catalog access check requests only the first page. Graph needs the appropriate tenant role and `CopilotPackages.Read.All` for package reads. The app consent diff matches both the caller and the Agent 365 Observability resource before checking assignments. [Agent catalog Graph API](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/graph-api) · [Entra grant readback](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions)

| Export route | Evidence to obtain before deployment |
|---|---|
| Registered agent S2S | Verify an active registered agent instance, its approving owner, and the exact app ID. This route can export using registration authorization without the Observability app role. |
| Standard app S2S | Read the actual `Agent365.Observability.OtelWrite` app role assignment for the approved app on the Agent 365 Observability resource. |
| Delegated | Verify the delegated `Agent365.Observability.OtelWrite` scope and admin consent. The script distinguishes a user-specific grant from tenant-wide delegated consent. |

For supported owned runtimes, use Microsoft's OpenTelemetry distro. The tenant operator confirms enrollment and current license assignment. The Agent ID owner can inspect the scoped CLI blueprint proposal with the supported `a365 setup blueprint --agent-name "$APPROVED_AGENT_NAME" --tenant-id "$TENANT" --dry-run`. Follow the approved registration path and save the resulting identity and sponsor IDs in the private run record. Run tenant consent under the authorized administrator with the approved app and permission set. The general `a365 setup requirements` command can repair configuration, so use the Graph readback above for read-only discovery. Keep generated runtime configuration containing credentials in private storage. [CLI setup and consent](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/reference/cli/setup) · [OpenTelemetry and authorization routes](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/observability-concepts)

After an approved, fresh agent invocation, collect its invocation and tool span IDs and the matching APIM request. For a supported direct OTLP test, keep the private HTTP response and require each expected destination. Run the verifier once with the exact set of span IDs. Routing accepted by the service and a matching record in the destination are two checks. Use the [collection runbook](../plans.md#c-collect-evidence-in-one-protected-place) or owner export to verify the destination trace, tool, account and policy decision.

```sh
python3 scripts/verify_agent365_export.py --http-status 200 --response "$PRIVATE_RESPONSE" \
  --span-id "$INVOCATION_SPAN_ID" --span-id "$TOOL_SPAN_ID" --require-sink "$EXPECTED_SINK"
```

The verifier rejects an HTTP 200 with absent, duplicate or unexpected spans, nonzero partial failures or a required sink that rejected the message. Choose the expected sink set from the documented workflow and licensed tenant. [OTLP ingestion response contract](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/direct-open-telemetry-integration#validate-ingestion)

## Observed in the lab

The scoped readback reported two consumed seats on the enabled Agent 365 SKU. The Microsoft-managed CLI enterprise application and Observability service principal were present and enabled. The local CLI executable was absent. Graph denied package inventory to the current CLI session. The browser reached the Microsoft 365 account picker. A separate Entra read could not resolve the two former Observable-MCP test accounts cached in that browser. This run made no Azure or tenant changes. Keep the Agent 365 registration, package visibility, scoped export and downstream evidence gates open.
