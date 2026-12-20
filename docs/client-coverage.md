# Review client coverage by path

Approve the denominator before collecting evidence. Identify the tenant, test lane, client runtime, actual route and accountable owner for each path. A user browsing to Studio and a Studio agent invoking a registered BYO server are different observations. An application-only token needs its own replay. A managed desktop enrollment or process event establishes device activity. It does not establish which gateway request the device made.

## Historical baseline from Observable-MCP

The source artifacts are pinned to revision `ba8c017`. These December replays are historical evidence with masked identifiers. Keep them as the starting view and collect fresh, full-ID evidence for the approved Stryker or lab scope.

| Path | Historical observation | Evidence needed for current coverage |
| --- | --- | --- |
| Studio through direct APIM | APIM recorded delegated allow and deny decisions. The Purview parent identifies the caller. The Studio audit trace differs from the APIM operation ID, so caller, tool and timing provide contextual correlation. | An independently validated native Studio-to-gateway identifier and end-to-end protected backend evidence. [Studio replay](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/studio-replay-evidence.json) · [Studio Purview projection](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/studio-purview-evidence.json) |
| Foundry through direct APIM | The recorded delegated tool traces match APIM operation IDs. The successful retry has a model inference event. | Fresh tool and inference evidence from the approved Foundry project, with caller and backend joins inside the approved region. [Foundry replay](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/foundry-replay-evidence.json) |
| Codex on the managed Mac bridge | APIM recorded allowed and denied tool decisions. Defender matched five bridge process events and zero pilot APIM hostname events during that replay. | A fresh per-call device-to-gateway join or an explicitly documented residual gap. Keep the bridge-start and APIM request evidence independently attributable. [Desktop replay](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/codex-desktop-replay-evidence.json) |
| Studio through BYO | The two Entra grants were recorded. Registry approval did not yield a governed tool invocation. | A registry-selected Studio invocation and the matching Defender Tooling Gateway event. [Grant evidence](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/tooling-gateway-consent-evidence.json) · [BYO proof](agent365-readback.md#prove-a-studio-invocation-through-the-byo-tooling-gateway) |
| Agent or workload using an app-only token | The pinned client replays used delegated tokens. | Run an approved application-only identity and record gateway and application decisions, effective permissions and available audit fields. [Reference evidence matrix](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/capability-matrix.md) |
| Unsupported client outside the controlled route | The three delegated replays traversed their configured APIM routes. | An owner-approved alternative such as vendor or application logs, with the remaining identity and enforcement gap documented. [Reference pilot boundary](https://github.com/stratiosai/Observable-MCP/blob/ba8c0172d8bb09b356f6251c92a081efb3034117/docs/agent-365/capability-matrix.md) |

## Run the coverage review

Use the [example denominator](../examples/agent-client-coverage.json) as a draft. Replace example owners and exclusions with the approved scope, add each separately reviewed route, and supply the release owner's independently approved SHA-256. Paths record the required dimensions and their allowed sources, or one intentionally excluded scope with a reason. Unsupported paths must specify an alternative evidence source and a residual gap.

```sh
umask 077
python3 scripts/coverage_review.py --binding "$APPROVED_COVERAGE_BINDING" \
  --approved-binding-sha256 "$APPROVED_COVERAGE_SHA256" \
  --projection "$PRIVATE_COVERAGE_OBSERVATIONS" --evidence-root "$PRIVATE_EVIDENCE_ROOT" \
  --out "$PRIVATE_COVERAGE_REPORT"
```

The projection is a JSON array with at most one observation per approved path and dimension. Each entry includes `tenant_id`, `scope`, `lane`, `path`, `dimension`, `source`, `observed_utc` and `state`. Use a relative `artifact` path and its `sha256` for observed evidence. Other states are `permission-denied`, `unsupported`, `no-events`, `stale` and `unknown`; include the exact `reason`. Keep tokens, payloads and personal identifiers in their approved source systems.

| Dimension | Evidence required |
| --- | --- |
| Discovery and enrollment | Scoped owner artifact for the specific registry path, connection, workload principal or device enrollment. Each dimension has its own observation. |
| Enforcement | Independent `allowed` and `denied` entries. Each has a full `native_key`, `decision` and verified integer `backend_executions`. The approved synthetic allow has one execution and the refusal has zero. |
| Telemetry | Scoped source artifact and full `native_key` for the observed event. A fresh device event can show device telemetry while per-request correlation remains open. |
| Correlation | `left` and `right` observations containing independent artifact paths and digests, distinct approved `source` values and the same full `native_key`. Use a native UUID or the exact W3C trace and span separated by a colon. Masked prefixes cannot pass. |

The report preserves freshness and unknowns per dimension. Exit status 2 reports an incomplete or invalid review. A successful comparison is scoped to the approved denominator and still needs independent review of the underlying evidence. Refresh it after changes to published routes, policies, identities, audit exports or client rollout.
