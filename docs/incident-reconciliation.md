# Reconcile an MCP incident

Use this after collection to join a known set of attempts to the exact client, APIM, workload, optional agent and durable commit evidence. The command accepts reviewed private projections. The reviewer checks the underlying queries and receipts before using the result for milestone acceptance.

```sh
umask 077
python3 scripts/reconcile.py incident --binding "$PRIVATE_INCIDENT_BINDING" \
  --packet "$PRIVATE_NORMALIZED_RECEIPTS" --out "$PRIVATE_EVIDENCE/incident.json"
```

## Rebuild from separate source files

For a handoff after teardown, keep each normalized source array in its own file in one private directory. Use the names in the table below with a `.json` suffix. The source index records the original `run`, `binding_sha256`, and `sources_sha256`, an object mapping each source name to the SHA-256 digest of its exact file bytes. Include the client, gateway and backend files. Include agent, commit and audit delivery files when the binding requires them. The source reviewer approves the index digest after checking the referenced records in their respective systems.

```sh
python3 scripts/reconcile.py incident --binding "$PRIVATE_INCIDENT_BINDING" \
  --source-index "$PRIVATE_EVIDENCE/source-index.json" --source-index-sha256 "$REVIEWED_INDEX_SHA" \
  --out "$PRIVATE_EVIDENCE/incident.json"
```

The rebuild reads the local files and rejects changes to the index, binding or source digests before reconciling. The receipt preserves each input digest and a digest of the assembled packet. Source files and their approved index remain in the protected evidence location.

## Bind the expected attempts

The binding contains `run`, `gateway_id`, an exact UTC `start` and `end`, and `attempts`. Give each attempt its own `case_ref`, the expected signed `actor_id` and `client_id`, the `tool`, and the approved `policy_revision`. The gateway's case reference connects the client attempt to APIM. It carries no authority by itself. For an attempt requiring the Agent 365 join, include its expected `agent_id`. For an approved write recovery, include the same `operation_id` on the original and its retries.

Set `audit_sink` to the reviewed sink alias when the write proof also requires durable audit delivery. The same window must cover the expected sink delivery. Resolve the alias to the approved regional sink during source review. A proof with this setting requires one independently observed sink event per operation, even if several client attempts share the same write receipt.

| `expected` | Required result |
|---|---|
| `read_result` | One gateway forward, one backend arrival and a tool result in the HTTP 200 response. Two identical queries retain distinct request IDs and spans. |
| `read_tool_error` | HTTP 200 with an actual protocol or tool error and one backend arrival that reports the error. |
| `denied_before_forward` | Explicit gateway 403 and zero backend arrivals in a complete counter window. |
| `timeout_after_commit` | A client timeout, the original gateway forward and a single durable commit before the client outcome. The client may lack a response request ID. Use its reviewed case reference, plus signed gateway identity and the independent workload receipt. |
| `write_replay` | A distinct attempt for the same business operation, returning the original durable receipt and showing no additional commit. |

## Normalize evidence from each system

Every packet row includes the same `run`, the source event's UTC `utc` within the bound window, and a private `source_ref` that identifies the original record. Keep each source's evidence independent. For live checks, export only the approved fields and review the full source records in their regional stores.

| Packet array | Additional fields and sources |
|---|---|
| `client` | `case_ref`, `request_id` (null if the response was lost), `http_status`, `protocol_result` (`tool_result`, `tool_error`, `gateway_denied`, `timeout` or `receipt`), and `receipt_id` for a write retry. Use the exact attempt's client receipt. |
| `gateway` | `case_ref`, `request_id`, `gateway_id`, `policy_revision`, `actor_id`, `client_id`, `tool`, `trace_id`, `span_id`, `decision` (`allow` or `deny_before_forward`), `forwarded` and `http_status`. Establish forwarding from the effective gateway and backend evidence for the attempt. |
| `backend` | `request_id`, `window_complete`, integer `calls` and `outcome` (`result`, `tool_error`, `not_invoked`, `committed` or `replayed`). Add `operation_id` and `receipt_id` for writes. Use an independently queried arrival and outcome ledger even for a zero-call control. |
| `agent` | For bound agent cases, `request_id`, `status`, `agent_id`, `actor_id`, `gateway_decision`, `invocation_record_id` and `tool_record_id`. Retain the approved agent binding and underlying [exact agent-audit match](agent365-readback.md#match-a-delegated-agent-call-to-apim). |
| `commits` | For each write operation, `operation_id`, `receipt_id`, integer `commits` and `original_request_id`. Set `utc` to the actual transaction time. Query the committed state independently of app and client logs. |
| `audit_delivery` | For a binding with `audit_sink`, include `sink`, `operation_id`, `receipt_id` and `commit_utc` alongside the common fields. Set `utc` to observed receipt at the durable sink and `commit_utc` to the commit time carried in the delivered event. Export exactly these metadata fields. |

The report records matched, missing, ambiguous and conflicting attempts. It also counts unassigned source rows. It refuses to reconcile a run with any unresolved attempt, a reused APIM request or HTTP span, or a reused agent tool record. Only a same-operation retry can share the durable commit receipt. The existing two-call gateway command still supports the legacy transport workflow.

Local tests exercise identical concurrent invocations through the synthetic backend, an HTTP 200 tool error, a gateway denial with a zero backend count, and conflicting normalized receipts. The existing loopback write proof closes the connection after committing and verifies exactly one durable change across concurrent retries. Live APIM, Agent 365 and write-ledger evidence remains required for M05.05.

The normalized incident tests refuse missing or duplicate sink events, a wrong receipt or sink, and delivery observed before the commit. Azurite run `local-write-90a1724289fa4bb1b2a89af484f8a06c` used the same audit join to match three independently read Table commits to three durable sink events after a simulated lost acknowledgement and emulator restart. That run verifies the Table-to-sink portion. Hosted APIM and the deployed audit sink still need their own evidence.
