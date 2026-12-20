# Protected read lab services

The Records service checks its own Entra v2 audience, tenant, issuer and signing keys. It accepts the Catalog app as the delegated authorized party and requires `Records.Read`. The synthetic ACL grants user A access to record R. A valid token for B receives a 403 and no record. Any other subject is also denied.

The Catalog MCP handler checks the Catalog audience and `Catalog.Invoke` for the lab public client. It exposes `read_record` and uses MSAL on-behalf-of delegation to obtain a separate Records token. A denied record becomes an MCP tool error. The Catalog does not cache tool results or use a service-only identity for a delegated read.

| Process | WSGI factory | Configuration |
|---|---|---|
| Records | `services.records.app:from_environment()` | Shared registration values plus `RECORDS_SUBJECT_A`, `RECORDS_SUBJECT_B`, `RECORDS_AUDIT_DB`, `RECORDS_AUDIT_SECRET` |
| Catalog | `services.catalog_mcp.app:from_environment()` | Shared registration values plus `PUBLIC_CLIENT_ID`, `CATALOG_CLIENT_SECRET`, `RECORDS_ORIGIN`. Optional `CATALOG_ALLOWED_ORIGIN` and `CATALOG_RESOURCE_METADATA`. |

Both processes need `LAB_TENANT_ID`, `CATALOG_APP_ID` and `RECORDS_APP_ID`. Keep credentials in the deployment credential store. Reserve the Records audit credential for the test operator and keep the private SQLite file on durable run-owned storage. The audit endpoint exposes aggregate attempted and allowed counts. Database events store an opaque subject class and outcome for each decision. Export the private evidence before tearing down storage.

The Catalog implements the JSON response path of MCP Streamable HTTP for protocol version 2025-06-18, without server-pushed events or a server-side session. It emits a Catalog call ID and logs the trusted request ID returned by Records for supported outcomes. Hosted client discovery, full tracing, boundary enforcement between APIM and Catalog, and live OAuth handoffs remain open in the delivery plan.

## Local evidence

```sh
python3 -m venv .local/service-tests
.local/service-tests/bin/python -m pip install -r services/requirements.txt
.local/service-tests/bin/python -m unittest discover -s tests -v
```

The Records tests use signed tokens and local fixture keys to check audience, tenant, scope, client, expiry and record ACL. They verify concurrent isolation, audit access and fail-closed evidence writes. Catalog tests use controlled identity and backend adapters to verify the original bearer stays out of the downstream HTTP request, reject unknown tools before forwarding, and handle a Records refusal without leaking data. The suite verifies code behavior with synthetic dependencies. Azure Entra, gateway enforcement, private reachability, telemetry and OBO issuance still need the live run.
