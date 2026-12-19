# Image generation prompts · Engineering views

NET-01, IAM-02, CAT-03 and SOC-04 were generated using the built-in imagegen tool. The supplied enterprise slides were style references. Each prompt uses the shared direction below followed by its specific text. NET-01 and IAM-02 received the additional directed edits shown. SYS-00 and OPS-05 are original PDF engineering sheets using [Microsoft Azure architecture icons](https://learn.microsoft.com/en-us/azure/architecture/icons/) from the V25 collection.

## Shared direction

Use case: infographic-diagram. Produce ONE dense, rigorous low-level cloud engineering design plate in LANDSCAPE 16:10 at the highest possible resolution. For principal Azure engineers. Aim for the level of specificity of a network implementation design from the Azure Architecture Center. Match the user's technical reference diagrams: clean white sheet, small flat accurate Azure product icons beside exact service labels, dark navy compact bold sans-serif title at upper left, narrow blue/navy section bars, small right-aligned plate ID. Very precise dark blue orthogonal connectors and arrowheads, small numbered circular cobalt badges, dashed blue subscription or trust boundaries, pale cyan Azure components, pale lavender identity and pale mint backend, yellow evidence. Clear grid, dense topology and legible technical annotations. Render identifiers exactly, in fixed-width font where appropriate. Keep all text straight and crisp. NO marketing poster, oversized icons, clipart, oversized text, gradients, device frames or decorative shapes. NO generic four-card process graphic. Show named Azure components, nested scopes, labeled connectors and a technical matrix. Keep all diagram labels and numbers verbatim. Do not print any layout instructions or invent labels, values or product names. Do not label any component as already deployed. No logo in the footer.

## NET-01

Plate ID "NET-01". Title "Private ingress and backend routing". Subtitle "Target topology  •  Standard v2 API Management  •  One approved region".
Draw an actual left-to-right network topology with nested dashed boxes. Left outside the boxes a small client icon "Corporate client". Above it "Enterprise DNS" with a vertical dashed double-ended arrow only to the client, labeled "1  Resolve tools.example.invalid". There must be NO arrow from DNS to the gateway. Number the five steps once.
Center a large dashed boundary "Platform subscription  •  Hub VNet". Inside it a horizontal sequence. From the client a rightward solid arrow "2  HTTPS 443" directly to a pale blue node "Application Gateway WAF_v2" with sublabel "snet-edge" and "TLS termination + re-encryption". A solid right arrow to "3  Private endpoint" labeled "snet-pe" and "Gateway subresource". A short line from the private endpoint goes to a distinct box for "4  APIM Standard v2" annotated "JWT + tool policy". On the outbound side of APIM draw a narrow subnet box "snet-apim-out" with "VNet integration" and "NSG". Use a short arrow from APIM to that outbound subnet.
Right dashed green boundary "Product subscription  •  Spoke VNet". The outbound subnet connects via an arrow "5  Peering • TLS 443" to mint "Internal MCP service" containing "POST /catalog/mcp". Draw a down arrow inside this product boundary to "Records API" then "Record ACL". Never draw an edge-to-data shortcut.
Under the topology show navy bar "DNS, routing and failure controls". Draw a clean four-row technical matrix, two columns. Exact text:
"Private resolution" | "privatelink.azure-api.net  •  Link the zone to the resolving VNet"
"APIM outbound" | "Dedicated subnet  •  Delegate to Microsoft.Web/serverFarms"
"Origin protection" | "Deny public APIM access  •  Restrict the backend to approved sources"
"Streaming and failover" | "Disable response buffering  •  Fail over only to an eligible region"
Footer legend: solid arrow "HTTPS"   dashed arrow "DNS lookup"   dashed outline "Ownership boundary".

### Targeted revision

Use case: precise-object-edit. Correct this single NET-01 technical drawing, preserving white landscape proportions, font sizes, icons, node positions, legend, DNS arrow and every table entry. The cyan grouping in the center is a connectivity diagram. Change the text in its header from "Hub VNet" and "10.10.0.0/16" to exactly "Managed APIM with private network attachments" and "Standard v2 runs outside the VNet". The outer dashed heading must say "Platform subscription" only. Remove "10.20.0.0/16" above the spoke. Do not insert any IP addresses. Adjust the rightmost solid arrow labeled "5 Peering • TLS 443" to terminate precisely on the LEFT EDGE of the green "Internal MCP service" box, at its vertical center. No other changes. Preserve the entire engineering controls table and all five badges.

## IAM-02

Plate ID "IAM-02". Title "Delegated MCP access and token exchange". Subtitle "Target sequence  •  A user invokes read_record through an agent".
Draw a real UML-style SEQUENCE DIAGRAM with FIVE clearly separated vertical dotted lifelines. Label the headers across the top from left to right, with authentic small icons: "Agent client" | "Microsoft Entra ID" | "APIM" | "MCP server" | "Records API". Thin horizontal message arrows between lifelines, no decorative panels. Lay out the following eight messages from top to bottom. Each line has a single number and the exact quoted label ABOVE the corresponding arrow. Use a solid arrow for calls, dashed for returns.
1 Agent client points RIGHT to Entra, "Sign in + PKCE".
2 Entra points LEFT to Agent client, "Token A • aud = MCP".
3 Agent client points RIGHT across Entra to APIM, "POST /catalog/mcp  •  Bearer A".
4 APIM points RIGHT to MCP server, "Validate A, then forward A".
5 MCP server points LEFT to Entra across APIM, "OBO exchange  •  assertion = A".
6 Entra points RIGHT to MCP server, "Token B • aud = Records API".
7 MCP server points RIGHT to Records API, "GET /records/R  •  Bearer B".
8 Records API points LEFT to MCP server, "200 or 403".
Second dark navy bar "Enforcement points". Three precise table rows:
"APIM" | "Check signature, issuer, audience, expiry, azp and scp. Allow only read_record."
"MCP server" | "Validate token A again. Use a confidential client for the on-behalf-of exchange."
"Records API" | "Require records.read on token B. Enforce the record ACL using tid + oid."
Footer legend with solid arrow "Request", dashed arrow "Response". Add separate footer note "App-only calls use application roles. No delegated user is assumed."

### Targeted revision

Use case: precise-object-edit. Edit the supplied IAM-02 sequence diagram in place. Preserve every actor, heading, label, word, table, call number, column width and position, and all arrow directions. Make only this precise correction to the line STYLES of messages 5 and 6. Step 5 labeled "OBO exchange • assertion = A" is a request and must use a continuous SOLID line pointing LEFT from MCP server to Microsoft Entra ID. Step 6 labeled "Token B • aud = Records API" is a response and must use a DASHED line pointing RIGHT from Microsoft Entra ID to MCP server. Solid lines for messages 1, 3, 4, 5, 7. Dashed lines for 2, 6, 8. Keep all eight arrowheads and directions. Keep first and last column fully visible and preserve all original spelling, line alignment and the legend at the bottom.

## CAT-03

Plate ID "CAT-03". Title "Azure API Center and federated publishing". Subtitle "Target control plane  •  Separate catalog discovery from runtime authorization".
Top half is a detailed wiring diagram with TWO PARALLEL deployment branches converging on a central inventory. A blue header "Deployment and inventory". Left a small GitLab fox box "1  Team merge request" and "catalog.yaml + schema". Rightward arrow to "2  GitLab CI" with "OIDC • Terraform" and "Policy tests". Fork into two rightward arrows to stacked separate APIM boxes: upper cyan "3A  Platform subscription" with "Central APIM" and lower green "3B  Domain subscription" with "Certified APIM". Do not connect these APIM boxes to each other. From each APIM box draw a DASHED arrow pointing RIGHT into a single large lavender box with API Center product icon "4  Azure API Center" and lines "Asset • version • definition" and "Environment • deployment". Both arrows are one-way inventory feeds flowing INTO API Center. Under the diagram a compact text line "API Center managed identity  •  API Management Service Reader on each linked instance".
Second section bar "Discovery and invocation". Draw TWO separate rows of thin horizontal arrows. First row "5  Developer" points right via "Entra sign-in" to "API Center portal" then to "Approved URL + owner". Second row "6  Agent client" points right via "HTTPS + bearer" to "WAF → selected APIM" then to "Team MCP server". Do not connect API Center to the runtime request row.
Below, a precise three-row matrix "Authority" | "What it controls".
"Git manifest" | "Owner, approved host, schema and exposure"
"API Center" | "Inventory and discovery. Catalog access grants no tool rights."
"Gateway and backend" | "Enforce caller, tool and record permissions on every request."
Slim footer legend with solid arrow "Actions" and dashed arrow "One-way inventory sync".

## SOC-04

Plate ID "SOC-04". Subtitle "Proposed evidence model  •  One Entra tenant, two Azure subscriptions". Title "Reconstruct one MCP call across subscriptions".
Top section bar "Independent evidence sources". Three technically detailed adjacent boundary groups, each a dashed outline with stacked components. No horizontal arrows between groups.
Lavender group "Microsoft 365 tenant" contains "Agent 365 + Purview Audit" with "TraceId, ParentId, AgentId", and "Defender for Endpoint" with "DeviceId, process, network".
Blue group "Platform subscription" contains "APIM → Application Insights" with "AppTraces • AppRequests", and "Log Analytics" with "ApiManagementGatewayLogs".
Mint group "Product subscription" contains "MCP server" with "trace_id, tool, subject", and "Records API" with "decision, record ID, effect".
Draw three short dotted arrows pointing DOWN, one from EACH scope, into ONE wide yellow box "Regional evidence queries  •  Central investigation index". Under it a technical table under a dark navy bar "Correlation rules". Exactly FOUR rows. First column is the numbered label and second is the join rule in concise monospaced type.
"1  Gateway span" | "AppTraces.OperationId = AppRequests.OperationId AND ParentId = Id"
"2  Gateway request" | "audit.requestId = ApiManagementGatewayLogs.CorrelationId"
"3  Agent link" | "Compare TraceId with OperationId only when propagated"
"4  Backend outcome" | "Match trace and parent span. Verify the record decision."
Final row with icons and solid arrows: "Sentinel analytics rule" → "Defender XDR incident" → "Investigate and contain".
Small footer legend dotted arrow "Evidence lookup" solid arrow "Response workflow". Footer note "Device and time matches are contextual. Never store bearer tokens or prompts."

## SYS-00 · Refreshed enterprise gateway overview

The source-of-truth implementation diagrams are in [engineering-details.md](engineering-details.md). This generated plate is a visual orientation aid, not a deployment specification.

### Generation prompt

Use case: infographic-diagram. Asset type: architecture overview plate for senior cloud, security, networking and identity engineers. Create a polished enterprise gateway target-state diagram in a clean white landscape 16:10 technical sheet. Show left to right: consumers (users, applications, AI agents), Microsoft Entra ID, design-time Azure API Center, enterprise DNS, regional WAF, a central APIM Standard v2 gateway or a separately operated federated team gateway, team-owned API/MCP services and a Records API with record-level authorization. Show a separate evidence flow from APIM, MCP, Records API, Agent 365, Purview, Defender for Endpoint and Sentinel/Defender XDR into regional logs and a scoped evidence index. Make API Center clearly design-time only and outside the runtime request path. Use solid numbered runtime arrows and dashed identity, catalog and evidence arrows. Add platform, product-team and Microsoft 365 trust boundaries. Use dark navy section bars, pale cyan platform components, pale green team components, pale lavender identity/catalog, pale yellow evidence, compact readable typography, flat familiar Microsoft product icons, orthogonal connectors, a legend and the bottom statement “Catalog discovery does not authorize a tool call.” Keep labels short and legible. Do not imply Agent 365 automatically routes traffic through APIM. Do not imply Standard v2 provides full VNet injection or APIM v2 multi-region deployment. No random IPs, marketing copy, gradients, watermark or decorative clipart.

### Targeted correction prompt

Use case: precise-object-edit. Edit the generated SYS-00 overview and preserve its layout, labels and colors except for these corrections: move the Federated team gateway out of the Platform subscription and into the Product team subscription; route the approved WAF to either Central APIM Standard v2 or the federated gateway; move Sentinel + Defender XDR out of the Microsoft 365 tenant boundary into a separate Azure security operations boundary; show Azure Monitor/Log Analytics evidence flowing to that security operations boundary and then to the scoped evidence index. Keep Agent 365 + Purview and Defender for Endpoint in the Microsoft 365 tenant. Do not change other labels, invent services or put API Center in the runtime path.
