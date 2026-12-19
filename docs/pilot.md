# Pilot · one team, two users, one restricted record

**Proposed, unexecuted.** Use synthetic data and an isolated nonproduction environment. Start with a tabletop walkthrough. Record the approved scope, owner, rollback and spending limit before provisioning anything.

## The smallest useful demonstration

A team submits the [catalog example](../examples/catalog.yaml) from its own repository. The platform produces DNS, route, network, identity and logging changes for review. The team retains the backend and its record permissions. The model route remains a control for regression checks.

Give two test users the same approved client and tool permission. Only User A can read record R. A third principal is an autonomous workload with permission to request inference only. Use the same synthetic record and client across the user tests so that the record permission is the only difference.

| Step | Test | Expected evidence |
|---|---|---|
| 1 | Submit, publish, update and withdraw the example as the product team. | Time and manual steps recorded. Only the selected route changes. The team cannot change shared policy or another team's route. |
| 2 | Open the web page and call the protected API. | Web route reaches the application and requires its own session. API request follows the gateway route. Unapproved direct origin access is denied. |
| 3 | Present a missing, expired or wrong-audience test token, then a valid token without permission. | Authentication failures return 401. An authenticated caller without endpoint permission receives 403. No protected backend action occurs. Capture separate decision reasons. |
| 4 | As User A, request R through the API and MCP tool. | Authorized requests return the synthetic record. The backend records the user, application and allowed operation. |
| 5 | As User B, repeat the same requests. | The endpoint can admit the user, but the backend denies R. Neither the tool result, cache nor conversation reveals the content. Show the denial in the trace. |
| 6 | As the workload, request inference, then request R. | Only inference succeeds. The model sees the scoped service identity. The business service does not assume a user exists. |
| 7 | Use an allowed read tool and a disallowed write tool on the same MCP server. | Read succeeds where authorized. Write is refused with no side effect, even if the client can discover the tool. Record the protocol-level outcome as well as the HTTP status. |
| 8 | Exercise JSON and every required streaming transport with the actual client. | Record first event, inter-event gaps, completion, cancellation and reconnect. Confirm no unintended buffering or duplicate actions. Mark unsupported combinations explicitly. |
| 9 | Exercise a configured quota with a controlled test budget. | Identify which caller is throttled, which callers remain unaffected and whether another region changes enforcement. |
| 10 | Ask an operator to explain an allow, an edge refusal, a gateway denial and a backend denial. | Each case has one reconstructable chain up to its stopping point. No credential, prompt or record body appears in logs. |
| 11 | If recovery is required, rehearse loss of a region and then loss of all eligible origins in a test environment. | Measure recovery against the agreed objective. No disallowed geography is used. Validate dependencies, model quota and behavior of in-flight requests. |

## Evidence and rollback

For each case record the date, environment alias, policy revision, client type, expected result, observed result, sanitized trace reference, owner and status. Store raw evidence internally. Use **unrun**, **passed**, **failed** or **inconclusive**. Missing logs alone cannot establish a denial. Pair a decision record with a controlled backend invocation count or equivalent evidence.

Stop the pilot if unauthorized data appears, unrelated routes change or a production dependency is affected. Revert the pilot route to its last reviewed configuration, remove test entitlements, verify the existing model route, then retire temporary resources. Capture costs and outstanding exceptions.

## Decision after the pilot

- **Extend** if the team can publish independently, access is correct, existing callers are unaffected and the operating team accepts the evidence.
- **Split gateways** if shared administration, protocol requirements, capacity contention or failure boundaries prevent those outcomes. Repeat the same cases under option B.
- **Build separately** if a business or governance constraint still prevents reuse. Identify which capability must move, its owner and the migration sequence.

Do not mark an optional recovery test as passed if the pilot covered one region. Record which conclusions remain unproven.
