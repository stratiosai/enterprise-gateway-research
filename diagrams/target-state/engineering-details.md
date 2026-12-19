# Implementation-level architecture views

These Mermaid diagrams are the precise, editable engineering views for the proposal. They add protocol, identity, network, Azure resource and evidence details that the raster overview plates cannot carry reliably. They describe a **target and test design**, not resources already deployed. Resource names, addresses and subscriptions are illustrative.

The low-cost test order and acceptance evidence live in [plans.md](../../plans.md#disposable-lab-profiles-and-cost-guardrails). Keep the [Azure API Center implementation](../../plans.md#azure-api-center-implementation) as a design-time inventory decision. It is not a runtime gateway.

## 1. Control plane, inventory and request plane

This view separates the deployment/control plane from catalog discovery and from the live HTTP/MCP request. A federated service uses the same declared contract and conformance checks while keeping its own gateway state and backend ownership.

```mermaid
flowchart LR
  subgraph TEAM["Product team subscription and repository"]
    MR["1 · Merge request<br/>catalog.yaml + API/MCP schema"]
    CI["2 · GitLab CI<br/>schema lint · policy tests · Terraform plan"]
    TEAMSTATE[("Team Terraform state<br/>backend · data ACL · diagnostics")]
    TEAMGW["Certified team gateway<br/>or approved platform route"]
    TEAMSVC["Team MCP server / API"]
    DATA["Records API / data service<br/>subject authorization + record ACL"]
    MR --> CI
    CI -->|OIDC · scoped publisher| TEAMSTATE
    TEAMSTATE --> TEAMGW
    TEAMGW --> TEAMSVC --> DATA
  end

  subgraph PLATFORM["Platform subscription · centrally operated"]
    PSTATE[("Platform Terraform state<br/>edge · central APIM · policy baseline")]
    EDGE["Enterprise DNS / regional edge<br/>WAF profile · TLS · origin allowlist"]
    APIM["Central APIM v2 gateway<br/>JWT validation · route policy · throttles"]
    PSTATE --> EDGE
    PSTATE --> APIM
    EDGE --> APIM
  end

  subgraph CATALOG["Shared design-time inventory · Azure API Center"]
    APIC["API Center<br/>asset · version · definition<br/>environment · deployment · owner"]
    APICPORTAL["Authenticated developer portal<br/>catalog reader role"]
    APIC --> APICPORTAL
  end

  subgraph IDP["Microsoft Entra tenant"]
    ENTRA["Entra ID<br/>delegated scopes · app roles · workload identities"]
    APICMI["API Center managed identity<br/>API Management Service Reader per source"]
  end

  DEV["3 · Developer / agent builder"]
  CLIENT["4 · User, workload or agent client"]
  OBS["5 · Regional evidence stores<br/>Azure Monitor / Log Analytics / tenant audit"]
  INDEX["Scoped investigation index<br/>signed summary + regional evidence pointers"]

  CI -.->|approved metadata / deployment record| APIC
  APIM -.->|one-way source sync · same Entra directory| APIC
  TEAMGW -.->|one-way source sync or curated adapter| APIC
  APICMI -.->|reader only · source resource scope| APIM
  APICMI -.->|reader only · source resource scope| TEAMGW
  DEV -->|search owner, support and approved URL| APICPORTAL
  ENTRA -.->|interactive sign-in / client credentials| CLIENT
  CLIENT -->|6 · HTTPS + access token| EDGE
  EDGE -->|6a · approved central route| APIM
  EDGE -->|6b · approved federated route| TEAMGW
  APIM --> TEAMSVC
  TEAMGW -.-> OBS
  APIM -.-> OBS
  TEAMSVC -.-> OBS
  DATA -.-> OBS
  OBS --> INDEX
  ENTRA -.-> INDEX

  classDef identity fill:#eee8ff,stroke:#7354a7,color:#18233b;
  classDef catalog fill:#e9e2ff,stroke:#7354a7,color:#18233b;
  classDef edge fill:#dcecff,stroke:#2878b8,color:#18233b;
  classDef service fill:#e5f5e9,stroke:#39804b,color:#18233b;
  classDef evidence fill:#fff3c6,stroke:#b48913,color:#18233b;
  class ENTRA,APICMI identity;
  class APIC,APICPORTAL catalog;
  class EDGE,APIM,TEAMGW edge;
  class TEAMSVC,DATA service;
  class OBS,INDEX evidence;
```

**Boundary rules**

- Git and scoped CI are the desired publishing interface. Central and federated gateways have separate state, release principals and operators. A catalog role is not an APIM publisher role.
- API Center inventories sources and supports discovery. Its APIM integration is one-way. Do not put it in the live request path or depend on synchronization timing for a release or emergency block.
- The catalog portal exposes only approved consumer metadata and URLs. Keep raw APIM origins, private addresses, unpublished APIs, secrets and sensitive schemas out of broad discovery.
- Entra issues the caller token. Gateways validate it. The service and data API enforce tool and record permissions at their own boundaries. A gateway or catalog registration is not a data entitlement.
- Agent 365 registration, consent or a server block does not automatically route traffic through APIM. Configure the actual approved gateway URL in each supported client and verify the request at the gateway.
- The current Agent 365 integration matrix distinguishes APIM v2 from the AI Gateway preview. APIM v2 supports server inventory and whole-server block/unblock. Tool-level blocking, tool activity observability and tool threat protection are documented for the separate AI Gateway preview. Do not read the overview art as proof that every feature is available on Basic v2.

## 2. Standard v2 private ingress and backend routing

The APIM Standard v2 managed service is **outside** the VNet. Its private endpoint and outbound integration are separate attachments with different subnet requirements. The backend path can cross peering when routes, DNS and policy permit.

```mermaid
flowchart LR
  subgraph USERS["Caller networks"]
    CLIENT["User / agent / workload"]
    DNS["Enterprise DNS<br/>service hostname → regional edge"]
    CLIENT -.->|1 · resolve service hostname| DNS
    DNS -.->|edge address| CLIENT
  end

  subgraph HUB["Platform subscription · connected VNet"]
    WAF["Regional WAF / edge<br/>approved listener · TLS/SNI · health probe"]
    subgraph PESUB["snet-apim-pe · nondelegated subnet"]
      PE["APIM gateway private endpoint<br/>Microsoft.ApiManagement/service · Gateway"]
    end
    PRIVDNS["Private DNS zone<br/>privatelink.azure-api.net<br/>APIM origin hostname → PE IP"]
    subgraph OUTSUB["snet-apim-out · dedicated APIM outbound subnet"]
      VNETINT["VNet integration<br/>delegation: Microsoft.Web/serverFarms<br/>NSG · Key Vault 443 · backend egress"]
    end
    APIM["APIM Standard v2 · managed service outside VNet<br/>validate-jwt · route /mcp · rate limits<br/>public management plane and developer portal"]
    WAF -->|3 · HTTPS 443 · re-encrypt to APIM origin hostname| PE
    PRIVDNS -.->|resolve APIM origin from edge VNet| PE
    PE -->|Private Link · gateway endpoint| APIM
    APIM -->|outbound interface| VNETINT
  end

  subgraph SPOKE["Product subscription · spoke VNet"]
    PEER["VNet peering / approved route<br/>TLS 443 · no edge-to-data shortcut"]
    MCP["Private MCP service<br/>POST /catalog/mcp"]
    API["Records API<br/>token audience + record ACL"]
    MCP -->|5 · downstream token| API
  end

  CLIENT -->|2 · HTTPS 443| WAF
  VNETINT -->|4 · peered private route| PEER -->|5 · TLS 443| MCP

  POLICY["Public gateway access<br/>disable only after private path passes"]
  APIM -.-> POLICY
  CONTROL["Control plane note<br/>Standard v2 VNet integration does not privately inject<br/>the APIM management plane or developer portal"]
  APIM -.-> CONTROL
```

**Subnet and test checks**

| Attachment | Required design and proof |
|---|---|
| Inbound Private Endpoint | Gateway subresource only. PE subnet is not delegated. Private DNS resolves the APIM origin hostname to the endpoint from the approved edge/client VNet. The public enterprise hostname resolves to the edge. Confirm DNS forwarding and custom-domain/SNI behavior. |
| Outbound VNet integration | Dedicated subnet for one APIM instance, in the same region and subscription as APIM. Standard v2 requires delegation to `Microsoft.Web/serverFarms`; minimum subnet size is `/27`, with `/24` recommended for scaling headroom. Associate an NSG and allow required Key Vault plus explicitly approved backend egress. |
| Product backend | Reach only through the approved route from APIM. Require TLS and backend authentication/authorization. Prove the public backend hostname or alternate route cannot bypass the gateway. |
| Public ingress | Standard v2 network integration by itself leaves gateway access public. Use the inbound private endpoint and verify public network access is disabled before claiming private-only gateway ingress. The management plane and developer portal remain public. |
| Edge / WAF | Existing enterprise edge can be reused only when its listener, policy and evidence are part of this test. Otherwise deploy WAF as a separately costed, disposable profile. |

## 3. Delegated MCP identity and token exchange

This sequence shows one user acting through an agent. The client token is for the MCP API; the MCP server uses the on-behalf-of flow for a separate Records API audience. Each resource validates the token issued for it.

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant C as Agent / MCP client
  participant E as Microsoft Entra ID
  participant G as APIM gateway
  participant M as MCP server
  participant R as Records API

  U->>C: Sign in with approved client and user session
  C->>E: Authorization Code + PKCE for MCP resource
  E-->>C: Token A · aud = MCP API · delegated scope
  C->>G: POST /catalog/mcp · Bearer Token A · JSON-RPC tools/call
  G->>G: Validate signature, issuer, tenant, audience, lifetime and client claims
  G->>G: Apply route, rate and coarse caller policy; reject invalid token before forward
  G->>M: Forward request to private MCP service
  M->>M: Validate Token A for MCP API; check allowed tool and argument schema
  M->>E: OBO token exchange · assertion = Token A · scope = Records API
  E-->>M: Token B · aud = Records API · records.read
  M->>R: GET /records/R · Bearer Token B
  R->>R: Validate Token B, tid + oid, role/scope and record ACL
  R-->>M: Record or 403 · append independent decision/effect event
  M-->>G: MCP result / protocol error
  G-->>C: HTTPS response
```

**What is enforced where**

| Component | Mandatory check | Evidence emitted |
|---|---|---|
| APIM | Validate Token A against the MCP API audience, issuer, signature, tenant, expiry and approved client/claims. Apply route-level controls, quotas and safe request logging. | APIM request/correlation ID, route and policy revision, decision, forwarding status, trace context. |
| MCP server | Validate Token A again for its resource. Enforce the allowlisted MCP tool and input schema before any backend call. Use OBO only for a delegated user token and a separately registered confidential client. | Trace/span ID, stable tool name and schema version, opaque caller subject reference, OBO result category, backend invocation count. |
| Records API | Validate Token B for its own audience and required delegated scope. Apply record-level ACL using the authenticated tenant and subject. Do not trust user IDs supplied in MCP arguments. | Independent authorization decision, opaque record reference, result and committed effect ID where applicable. |
| App-only path | Use a workload token with application roles. Do not invent a delegated user or run OBO without a user assertion. Apply an explicit workload-to-data entitlement. | Workload principal, app role, approved job/action and result. |

If all MCP tools share one `/mcp` endpoint, the gateway must not be assumed to know or enforce JSON-RPC tool authorization merely because it validates the outer HTTP token. Enforce the specific `tools/call` name in a tested APIM policy that correctly parses the protocol, or at the MCP server before dispatch. Preserve backend authorization in either design.

## 4. Per-call observability and evidence joins

No single Microsoft product observes every call, client and backend effect. Preserve source records regionally, query them under scoped roles, and create a central index of approved summaries and evidence pointers. Exact joins require propagated identifiers; matching only by time, user or device is contextual evidence.

```mermaid
flowchart LR
  CALL["One test invocation<br/>run_id · case_id · fresh request"]
  CALL --> CLIENTLOG["Client / agent evidence<br/>client · agent · conversation/session IDs<br/>only where the runtime exposes them"]
  CALL --> APIMLOG["APIM + Azure Monitor<br/>request/correlation ID · policy · route<br/>trace ID · result · forwarding state"]
  CALL --> MCPLOG["MCP server<br/>trace/span · tool name · schema<br/>opaque subject · backend call count"]
  CALL --> DATALOG["Records API<br/>subject decision · record reference<br/>effect / transaction ID"]
  CALL -.->|source event only when supported and enabled| M365["M365 sources, when licensed and enabled<br/>Agent 365 · Purview Audit · Defender XDR"]
  CALL -.->|device context; not an exact call join by default| ENDPOINT["Defender for Endpoint process/device/network"]
  APIMLOG --> LAW["Regional Log Analytics / App Insights"]
  MCPLOG --> LAW
  DATALOG --> LAW
  M365 --> M365STORE["Tenant-native audit and incident stores"]
  ENDPOINT --> ENDSTORE["Defender device evidence"]
  LAW --> COLLECT["Scoped collector<br/>source-specific schema · time window<br/>bounded retries · no raw payload by default"]
  M365STORE --> COLLECT
  ENDSTORE --> COLLECT
  COLLECT --> JOIN["Join and classify<br/>exact · contextual · ambiguous · missing"]
  JOIN --> INDEX["Central evidence index<br/>run/case · trace IDs · source IDs<br/>hashes + regional evidence pointers"]
  JOIN --> REVIEW["Independent reviewer<br/>caller → gateway decision → tool → data result"]
  LAW --> SENTINEL["Sentinel analytic rule / incident"]
  SENTINEL --> XDR["Defender XDR investigation / response"]
  XDR --> REVIEW
```

| Join key | Expected handling |
|---|---|
| `run_id` + `case_id` | Generated before each scenario call. Locates the test but does not prove the real caller. |
| W3C `traceparent` trace ID and span/parent IDs | Propagate across client, APIM, MCP and backend where supported. Store sampling, missing propagation and regenerated IDs explicitly. |
| APIM request/correlation ID | Capture from APIM diagnostics and propagate a safe request ID to the MCP service. Do not treat an arbitrary client header as trusted identity. |
| Agent/session/conversation IDs | Include only when a product actually exposes them. Do not infer that a Copilot Studio, Foundry or desktop event is the same request from timestamps alone. |
| Entra subject/client identifiers | Retain approved opaque tenant, subject and application identifiers. Never store bearer tokens or raw claims in the central index. |
| Backend decision and effect ID | Required to prove record refusal, zero forwarding or committed business outcome. HTTP 200 and an APIM allow alone are insufficient. |

**Product boundaries** — Agent 365, Purview, Sentinel and Defender are separate tenant/subscription integrations with their own licenses, roles, data sources and propagation delays. The current Agent 365/APIM matrix supports server inventory and whole-server block/unblock on APIM v2; individual tool blocking, tool activity observability and threat protection are listed for the separate AI Gateway preview. Terraform can deploy supported Azure resources and analytics rules but cannot substitute for tenant consent, service licensing or owner-run M365 setup. Defender for Endpoint can add device and process context; it does not automatically create an exact per-call join to APIM. Keep those limitations in the evidence receipt.

## 5. Short-lived proof order

```mermaid
flowchart LR
  L["0 · Local<br/>no Azure resources"] -->|local logic passes| D["1 · Developer classic · one region<br/>protected MCP + Entra + policy + record ACL<br/>API Center Free"]
  D -->|evidence exported| DESTROYD["Destroy Developer profile<br/>verify state + inventory empty"]
  DESTROYD -->|Agent 365 v2 claim required| B["2 · Basic v2 · one region<br/>MCP server inventory + server block<br/>API Center Free"]
  B -->|evidence exported| DESTROYB["Destroy Basic v2 profile<br/>verify state + inventory empty"]
  DESTROYB -->|private-network claim required| S["3 · Standard v2 · one region<br/>Private Endpoint + outbound VNet integration"]
  S -->|evidence exported| DESTROYS["Destroy Standard v2 profile<br/>verify state + inventory empty"]
  DESTROYS -->|edge gate required| W["4 · Optional WAF profile<br/>approved existing edge or short-lived WAF"]
  W -->|evidence exported| DESTROYW["Destroy only run-owned edge resources"]
  DESTROYB -.->|tool governance / telemetry required| AIGW["Optional AI Gateway preview<br/>separate eligibility + cost review"]
  AIGW -->|export preview-qualified evidence| DESTROYAIGW["Remove only preview test resources"]
  B -.->|separate owner approval / licensing| TENANT["Tenant observability<br/>Agent 365 · Purview · Defender · Sentinel"]
  TENANT -.->|remove only test objects/grants| OWNER["Owner-controlled tenant cleanup"]
```

Each cloud profile has its own resource group, Terraform state, run alias, expiry, explicit cost ceiling and cleanup receipt. A profile only advances after its own proof and destruction are recorded. Retain the evidence outside the disposable resource group. Budget alerts and expiry tags do not enforce teardown.

## Product and network references

- [APIM v2 tier capabilities and networking boundary](https://learn.microsoft.com/en-us/azure/api-management/v2-service-tiers-overview)
- [APIM tier feature comparison](https://learn.microsoft.com/en-us/azure/api-management/api-management-features)
- [APIM MCP support by tier](https://learn.microsoft.com/en-us/azure/api-management/mcp-server-overview)
- [APIM inbound private endpoint](https://learn.microsoft.com/en-us/azure/api-management/private-endpoint)
- [APIM Standard v2 outbound VNet integration](https://learn.microsoft.com/en-us/azure/api-management/integrate-vnet-outbound)
- [Azure API Center purpose and plans](https://learn.microsoft.com/en-us/azure/api-center/overview)
- [APIM-to-API Center synchronization](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis)
