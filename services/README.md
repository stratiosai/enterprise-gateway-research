# Protected read lab services

The Records service checks its own Entra v2 audience, tenant, issuer and signing keys. It accepts the Catalog app as the delegated authorized party and requires `Records.Read`. The synthetic ACL grants user A access to record R. A valid token for B receives a 403 and no record. Any other subject is also denied.

The Catalog MCP handler checks the Catalog audience and `Catalog.Invoke` for the lab public client. It also requires the APIM workload bearer with the separate `Gateway.Forward` application role and the configured managed identity. The tool exposes `read_record` and uses MSAL on-behalf-of delegation to obtain a separate Records token. A denied record becomes an MCP tool error. The Catalog does not cache tool results or use a service-only identity for a delegated read.

| Process | WSGI factory | Configuration |
|---|---|---|
| Records | `services.records.app:from_environment()` | Shared registration values plus `RECORDS_SUBJECT_A`, `RECORDS_SUBJECT_B`, `RECORDS_AUDIT_DB`, `RECORDS_AUDIT_SECRET` |
| Catalog | `services.catalog_mcp.app:from_environment()` | Shared registration values plus `PUBLIC_CLIENT_ID`, `CATALOG_CLIENT_SECRET`, `RECORDS_ORIGIN`, `GATEWAY_CLIENT_ID` and `GATEWAY_PRINCIPAL_ID`. Optional `CATALOG_ALLOWED_ORIGIN` and `CATALOG_RESOURCE_METADATA`. |

Both processes need `LAB_TENANT_ID`, `CATALOG_APP_ID` and `RECORDS_APP_ID`. Keep credentials in the deployment credential store. For local tests, the Records service uses a private SQLite file. For the Azure runtime, set `LAB_RUN`, `RECORDS_AUDIT_TABLE_ENDPOINT`, and `RECORDS_AUDIT_CLIENT_ID` to use the run-owned Azure Table Storage sink and its Records managed identity. The audit endpoint exposes aggregate attempted and allowed counts. Database events store an opaque subject class and outcome for each decision. Export the private evidence before tearing down storage.

The Catalog implements the JSON response path of MCP Streamable HTTP for protocol version 2025-06-18 with no server-side session. OpenTelemetry spans connect the Catalog tool invocation, Entra OBO exchange, Catalog's Records HTTP request, and the Records decision. The outbound API call carries W3C trace context and a Records-audience token. Console span records carry trace and request IDs, timing and decision outcome. They exclude tokens, request headers and record data. The protected evidence collector matches this chain to the APIM operation and the independent Records audit row. Hosted client discovery, Azure ingestion, APIM-to-Catalog propagation and Entra token issuance still require the live proof. [Span query](../queries/protected-read/application-spans.kql)

## Local evidence

```sh
python3 -m venv .local/service-tests
.local/service-tests/bin/python -m pip install -r services/requirements.txt
.local/service-tests/bin/python -m unittest discover -s tests -v
```

The Records tests use signed tokens and local fixture keys to check audience, tenant, scope, client, expiry and record ACL. They verify concurrent isolation, audit access and fail-closed evidence writes. Catalog tests verify that the original bearer stays out of the downstream HTTP request, unknown tools never reach Records, and a Records refusal returns no data. A synthetic A/B replay asserts the four span IDs and the parent chain for both outcomes. A separate collector test rejects a mismatched parent, trace or app. Azure Entra, gateway enforcement, private reachability, telemetry ingestion and OBO issuance still need the live run.

### Rehearse delegated Catalog-to-Records reads over TLS

![A Catalog user bearer and a separate gateway credential reach Catalog, which obtains a Records token before sending an HTTPS request to Records](../diagrams/milestones/M02.02-delegated-catalog-records.png)

The diagram shows the Azure flow. In the local rehearsal, the test client supplies the signed gateway and user credentials directly to Catalog.


```sh
python3 -m unittest discover -s tests -p test_delegated_tls.py
```

The rehearsal starts the real Catalog and Records handlers on separate loopback HTTPS listeners. Their token validators use a local signing key, and a fixture supplies the OBO response. Both callers have the same Catalog scope and see the same tool list. Records grants A and denies B, and its independent SQLite ledger records both outcomes.

The fixture checks a signed token with the wrong audience and the expected role text, a missing scope, an expired token, a missing gateway credential, and an unapproved tool. The Catalog refuses an OBO result that repeats the inbound assertion or contains an invalid bearer value before it opens a Records connection. Direct Records calls using the Catalog bearer, gateway bearer or wrong authorized party are denied. A later Records suspension also denies A while the original signed tokens are still valid.

The test uses disposable TLS keys and deletes the temporary ledger on exit. Azure APIM policy, live Entra exchange and consent, and managed-identity inference remain separate acceptance checks.

### Rehearse an unattended workload

![A workload-only health call passes separate audience, policy and budget checks while the same token is refused by the Records API](../diagrams/milestones/M02.03-unattended-workload.png)

The red path represents a separate direct-call refusal test. The health handler has no Records client or token exchange.


Run the local scenario with a new run alias and a UTC expiry within eight hours.

```sh
python3 scripts/scenario.py background-workload --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py background-workload --run "$RUN" --expires-at "$EXPIRES_AT" \
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
python3 scripts/scenario.py background-workload --run "$RUN" --verify-evidence \
  --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

The plan pins a fixture sponsor, expiry, the `Background.Health.Read` application role, the `read_platform_health` tool and a two-call execution budget. The fixture uses separate workload and Records audiences. It validates the signed client and service principal and permits only the single workload role. The health response contains one synthetic status. The Records denial is checked through the real Records handler.

Run `eg-449003156e54` completed a health call, refused invocation of the Records tool, and returned HTTP 401 when the workload bearer reached Records directly. Revoking the client in the independent policy fixture blocked the still-valid token. At grant expiry the workload was refused. With a current grant, two concurrent calls competed for the last budget slot. One returned HTTP 200 and the other HTTP 429. The local scratch and ledgers were removed, and the private evidence receipt rehashed successfully.

Live Entra issuance and app-role assignment, deployment, corporate sponsor approval, distributed budgets, Entra Agent ID fit, and the separate vendor entitlement comparison remain open.

## Package the shared lab image

From the repo root, build with `docker build -f services/Dockerfile -t protected-read-lab services`. Run the image with either `services.records.app:from_environment()` or `services.catalog_mcp.app:from_environment()` as its factory argument. The image pins its Python base digest, starts Gunicorn as a non-root user, and exposes port 8080. Build and push an approved Linux AMD64 image for the Azure runtime, then deploy its registry digest. The Linux AMD64 image built locally, and the container returned HTTP 200 for Records health and HTTP 401 for an unauthenticated read. ACR publication and Azure deployment remain pending.

The December 20 tracing build also passed a Linux AMD64 import smoke test for Catalog, Records, the streaming fixture and the OpenTelemetry SDK. The build includes the streaming fixture in the Docker context.

## Write approval replay

Run `python3 scripts/write_replay.py` from the repository root. It starts two disposable loopback receivers with two synthetic callers and two synthetic OAuth client identities. Its independent approval fixture binds each grant to the subject, client, business operation ID, action, normalized arguments, destination and expiry. The requesting caller supplies the approval nonce. A change to any bound field invalidates that nonce.

The record change and its idempotency receipt commit in the same SQLite transaction. A first call commits and loses its HTTP response. Concurrent retries return the original persisted receipt. A fresh approval for the already committed business key is refused. An unused expired approval cannot execute. A matching retry of a completed request can retrieve its receipt after expiry while the caller remains authorized.

The replay removes its SQLite file and leaves a private metadata-only receipt under `evidence/local-write-*/`. It checks changed caller, client, destination, action, operation, nonce and arguments, and verifies one committed change. Tests cover an injected transaction failure and competing first writes. The fixture models an approval issuer and tokens locally. A live finish requires an approved Entra write scope and issuer, a shared transactional store, deployment, and an approved agent replay. The existing Catalog MCP route remains read-only.

### Shared-store replay with Azurite

Install the emulator under the ignored tooling directory and use the environment that has the pinned service dependencies.

```sh
npm install --prefix .local/azurite-tools --no-fund --no-audit --save-exact azurite@3.35.0
python3 scripts/write_replay.py --azurite-table .local/azurite-tools/node_modules/.bin/azurite-table
```

The two loopback receivers use independent Azure Tables SDK clients and share one emulator partition. The record mutation and the new receipt row commit in the same entity group transaction. The record update requires the observed ETag and the receipt insert requires a new business key. A refused ETag change leaves both rows unchanged. A lost response returns the original receipt through the peer, and two first writes with separately issued approvals yield one commit and one refusal. The runner uses a temporary loopback account, disables emulator telemetry, and stops the emulator and both receivers before writing its private result. [Azure Table Storage entity group transactions](https://learn.microsoft.com/rest/api/storageservices/performing-entity-group-transactions)

The December 20 replay verified one durable mutation, four matching retry receipts across the two receivers, one winner in the forced first-write race, rollback of the stale transaction, and recovery of the persisted state after a graceful emulator restart. Azure deployment still needs an approved synthetic write route, Entra write authorization, independent approval issuance, scoped Table identities, and gateway/runtime evidence on the two live subscriptions. Keep the protected Catalog route read-only.

Run `local-write-37ad67c43e374290801525e9f500e55c` also verified a policy race through two independent Table clients. One client installed a newer suspension after the writer read the record and before its commit request. The stale entity group transaction returned HTTP 412 and left both the record and its commit receipt unchanged. The writer then rechecked current policy and refused the operation. After an allow policy restored access, one write committed. An expired policy refused receipt replay, and a fresh policy returned the original receipt. The policy lease and record share one entity version in this fixture. Corporate policy-writer permissions and cross-service enforcement timing remain open. [Conditional Table merge](https://learn.microsoft.com/en-us/rest/api/storageservices/merge-entity)

Run `local-write-71ab1fd5c8644060861ca5b52b6e487c` enabled a two-event audit outbox in a fresh Azurite partition. The record update, commit receipt and audit event shared one entity group transaction. An audit-row collision rejected all three changes. Two subsequent commits filled the queue and the other client refused a third write while still returning the original receipt for a retry. A separate audit table stored the first event before its acknowledgement was lost. The runner restarted Azurite, retried by receipt ID, drained the queue and admitted the third write. The sink held exactly three events for three commits. The cloud sink, access separation and production queue limits remain open. [Azure Table entity group transactions](https://learn.microsoft.com/en-us/rest/api/storageservices/performing-entity-group-transactions)
