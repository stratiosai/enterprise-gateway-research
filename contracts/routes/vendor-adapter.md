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

## Run the offline comparison

```sh
python3 scripts/scenario.py vendor-entitlements --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py vendor-entitlements --run "$RUN" --expires-at "$EXPIRES_AT" \\
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
python3 scripts/scenario.py vendor-entitlements --run "$RUN" --verify-evidence \\
  --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

Rehearsal `eg-34130888aa3f` matched two users against separate direct and adapter client credentials. Revoking A at the source made both paths return 403. After restoring the source ACL, withdrawing consent only for the adapter stopped its request and left direct access available. The app-only and unapproved record attempts made zero sensitive source calls. The run created no Azure resources.

To credit Q22's vendor metric, the data owner must approve an actual vendor integration and independently verify the two-user comparison against its live source records. The synthetic receipt leaves `vendor_acl_verified` false.
