# M04.01 Azure edge and runtime reachability

The topology is a proposed implementation pattern for the employee and hosted-agent lanes. The checks currently run against offline fixtures. Use the [owner walk-through](tenant-preflight.md#edge-and-dns-owner-walk-through) to confirm the effective production configuration, the change authority, and the exact approved route for each runtime before collecting tenant evidence. The drawing uses one logical APIM box. The binding identifies the actual API resource for each route.

![Azure edge and client reachability](../diagrams/milestones/M04.01-client-reachability.png)

| Hop | Azure or Microsoft service | Boundary and evidence |
| --- | --- | --- |
| 1 | Azure DNS Private Resolver and Azure Private DNS | A managed client asks its configured resolver for the employee hostname. Capture DNS answers from that client. DNS resolves the name and the HTTPS request connects separately. Resolver and zone owners verify forwarding, rule sets, network links and name ownership. |
| 2 | Azure Application Gateway WAF v2, proposed employee listener | The managed client connects over HTTPS. Independently record the resolved IP, connected peer IP, SNI, chain validation, negotiated TLS version and leaf certificate fingerprint. Bind the result to the network and certificate owners' approved listener. An outside control checks authoritative absence for the same private hostname. |
| 3–4 | Microsoft Foundry Agent Service and Microsoft Copilot Studio | Each hosted runtime makes its own test tool call against its approved listener. Capture the agent or environment identifier and the original runtime event. The listener can differ from the employee path. Confirm workload networking and connector compatibility separately. [Foundry MCP connectivity](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/tools/model-context-protocol) · [Copilot Studio virtual network support](https://learn.microsoft.com/en-us/microsoft-copilot-studio/admin-network-isolation-vnet) |
| All HTTPS paths | Microsoft Entra ID and Azure API Management (APIM) | Entra issues the caller token. APIM validates the token and applies endpoint policy. Project the APIM decision with request ID, case reference, API ARM ID, listener ID, consumer host and event time. A managed HTTP 401 with zero backend calls establishes ingress connectivity only. |
| 5 | Product team's private API or MCP service | An authorized hosted read must have HTTP 200 and exactly one backend call. The backend remains responsible for resource authorization. This verifier consumes the gateway decision and does not verify token exchange or backend authorization independently. |
| 6 | APIM diagnostics and the offline evidence verifier | Join each runtime event to one APIM record within the probe window. Check the exact consumer hostname and listener, plus the expected outcome. Keep original source references distinct. Store the reviewed projections and receipt privately. |

A hosted tool invocation may expose the APIM request ID but omit DNS and TLS details. Collect the native runtime and gateway events independently. If the runtime cannot invoke or no exact match is available, record a blocker with the owning team. Use the [network lab](../infra/lab/network/README.md) for managed-lane probe procedures when running an approved lab.

## Illustrative normalized evidence

This excerpt shows the join fields and synthetic GUIDs. See the [test fixture](../tests/test_edge_client_matrix.py) for complete binding and packet examples. The projected JSON is the verifier's contract. Source products have their own event schemas.

```json
{
  "client_observation": {
    "runtime": "foundry_hosted",
    "runtime_instance": "synthetic-agent",
    "dns_state": "not_exposed",
    "gateway_request_id": "11111111-1111-4111-8111-111111111111",
    "case_ref": "22222222-2222-4222-8222-222222222222",
    "http_status": 200
  },
  "gateway_observation": {
    "request_id": "11111111-1111-4111-8111-111111111111",
    "case_ref": "22222222-2222-4222-8222-222222222222",
    "http_status": 200,
    "outcome": "allow",
    "backend_calls": 1
  }
}
```

## Run the offline verifier

1. Have the five accountable roles (DNS, certificate, edge, gateway and network) review the binding. Include the allowed subscription IDs, exact consumer endpoint and APIM API resource ID, listener, certificate digest, peer ranges and per-runtime instance. For the outside negative, use the same listener as the managed positive.
2. Project and independently review the four runtime records and applicable gateway decisions for the same tenant, run and time window. Record source references for retrieval by the reviewer. Bind the packet to the canonical binding digest. Keep source records and projections under a private directory such as `.local/`. Exclude tokens, cookies and payloads.
3. Supply the digests approved by the reviewer. These use `catalog_release.document_hash` over parsed canonical JSON.

```bash
python3 scripts/edge_client_matrix.py \
  --binding .local/edge-binding.json --reviewed-binding-sha256 "$BINDING_SHA" \
  --packet .local/edge-packet.json --reviewed-packet-sha256 "$PACKET_SHA" \
  --out .local/edge-client-receipt.json
```

A valid blocked observation yields a partial receipt and exit 2. An invalid packet fails with exit 2 before a receipt is produced. A successful fixture receipt establishes verifier behavior. Corporate reachability requires independently reviewed source evidence from the approved environment.
