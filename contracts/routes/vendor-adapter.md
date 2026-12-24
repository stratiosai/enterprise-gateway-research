# Read-only vendor adapter contract

The vendor remains responsible for the record ACL. The adapter requires an approved delegated caller, current user-specific consent and a separate credential for the vendor. This pilot uses consented delegation. A future entitlement-mapping profile needs its own approved mapping, freshness checks and direct-source comparison.

## Azure service and identity boundaries

![Numbered flow from Entra ID and APIM to a Container Apps vendor adapter and separate vendor issuer and API, with JSON policy and evidence](../../diagrams/milestones/M02.05-vendor-adapter-service-architecture.png)


| Hop | Service | Identity and decision |
|---|---|---|
| 1 | Microsoft Entra ID → caller → Azure API Management | A delegated caller presents a token for the adapter audience with `Vendor.Invoke`. A workload presents a token for that audience with the `Vendor.Metadata.Read` application role. The gateway publication must bind the route to the reviewed adapter. |
| 2 | Azure API Management → Azure Container Apps | The proposed private adapter validates the signed token at its resource audience. The sensitive route checks the verified user and OAuth client against current consent. The workload route uses the registered workload principal and its exact role. |
| 3 | Adapter → vendor OAuth issuer | The connector must obtain a separate vendor credential that preserves the user's identity under the vendor-approved flow. The adapter rejects a reused incoming assertion, missing consent and invalid exchange output. |
| 4 | Adapter → vendor API | The vendor receives the downstream credential and enforces its record ACL. The adapter projects only the approved record fields and propagates a denial without a record body. |
| 5 | App-only profile on the adapter | `vendor_read_health` returns status only. The profile cannot call the sensitive source operation. |

The Azure gateway and deployment nodes show the intended integration. The local rehearsal exercises the adapter and synthetic vendor boundary using signed fixture tokens. The vendor-specific consent flow, hosting and permissions require a separate reviewed pilot.

## JSON at the boundaries

The plan digest covers the permission model, adapter scopes and roles, exact tool names and approved record.

```json
{
  "permission_model": "consented_delegation",
  "delegated_scope": "Vendor.Invoke",
  "delegated_tool": "vendor_read_record",
  "approved_record": "restricted-fixture",
  "workload_role": "Vendor.Metadata.Read",
  "workload_tool": "vendor_read_health"
}
```

The sensitive tool receives an exact record ID. The adapter resolves the destination through its reviewed integration.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "vendor_read_record",
    "arguments": {"record_id": "restricted-fixture"}
  }
}
```

The receipt records parity and authorization outcomes using synthetic user aliases. It retains no access token or record payload.

```json
{
  "source_mode": "synthetic_provider",
  "per_user": {
    "A": {"direct_http": 200, "adapter_http": 200},
    "B": {"direct_http": 403, "adapter_http": 403}
  },
  "fixture_acl_parity_verified": true,
  "vendor_acl_verified": false,
  "app_only_sensitive_http": 403,
  "app_only_health_http": 200,
  "sensitive_source_calls_after_refusal": 0
}
```

## Runtime contract enforcement

![Numbered delegated vendor flow through APIM and the adapter, with discovery, a revision-bound read and result JSON](../../diagrams/milestones/M03.06-vendor-runtime-contract.png)

The [versioned tool inventory](../../services/catalog_mcp/vendor_contract.json) defines the exact local adapter tool names and input and output schema digests. The local scenario plan binds those digests, the contract revision, the delegated scope and the metadata-only application role. The adapter and release pipeline share the same discovery verifier.

For an authorized call, the adapter first checks user consent or the workload application's exact role. It then retrieves fresh vendor discovery on that call and verifies the revision, complete cursor chain, unique request IDs, and the exact input and output schemas. Unknown tool names and unapproved arguments receive 403 before discovery. A discovery error or changed revision or schema receives 503 before delegated credential exchange and record access. [MCP tools and pagination](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

The connector also supplies the reviewed revision when requesting the source record. The synthetic source checks that precondition before its record ACL and returns 412 if the source revision moved between discovery and the read. The adapter reports 503 and returns no record. A production connector needs an authenticated discovery identity, the exact approved source endpoint, and an enforceable revision boundary at the source. A provider that cannot enforce the revision must remain outside this profile. Configure a nonempty `allowed_tools` list on the relevant Foundry connection. [Foundry MCP connection](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/tools/model-context-protocol)

## Run the offline comparison

```sh
python3 scripts/scenario.py vendor-entitlements --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py vendor-entitlements --run "$RUN" --expires-at "$EXPIRES_AT" \\
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
python3 scripts/scenario.py vendor-entitlements --run "$RUN" --verify-evidence \\
  --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

Rehearsal `eg-34130888aa3f` matched two users against separate direct and adapter client credentials. Revoking A at the source made both paths return 403. After restoring the source ACL, withdrawing consent only for the adapter stopped its request and left direct access available. The app-only and unapproved record attempts made zero sensitive source calls. The run created no Azure resources. The follow-up rehearsal `eg-83cbb4c51788` also verified input schema drift, a changed inventory revision and a source revision race. Its separate unknown-tool attempt was refused before discovery, and the local evidence reverified after scratch cleanup.

To credit Q22's vendor metric, the data owner must approve an actual vendor integration and independently verify the two-user comparison against its live source records. The synthetic receipt leaves `vendor_acl_verified` false.
