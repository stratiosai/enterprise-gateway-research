# Q20 independent gateway withdrawal

Generated with the built-in ImageGen tool.

## Initial prompt

```text
Use case: infographic-diagram. Create a 3:2 landscape senior Azure architect reference diagram, crisp professional Microsoft-style enterprise architecture sheet, white canvas, dark navy title, large Segoe-like labels, azure/teal/lavender lanes, thin trust-zone boxes, numbered blue discs and a small legend. Technical precision over decoration. Title "Q20 | Independent Gateway Withdrawal". Subtitle "One shared catalog • Two independently operated APIM gateways".

Main diagram has two stacked lanes with three aligned columns. Upper lane "Catalog control plane". Box 1 "Registration evidence" showing two short separate labels "Platform APIM" and "Domain APIM". Arrow into box 2 "Shared API Center" with exactly two entries "Platform entry removed" (muted orange) and "Domain entry preserved" (green). Arrow into box 3 "Reader discovery" with subline "Returns domain endpoint only". Keep this lane wholly separate from the runtime lane.
Lower lane "Runtime and audit". Aligned horizontally in arrow order, numbered boxes 4 "Native MCP client", 5 "Domain APIM", 6 "Domain backend". Labels under boxes 4–6 respectively "New Reader request", "Authorization decision", "Exact completion". A thin vertical dotted arrow goes from Reader discovery to Native MCP client if it can be routed without crossing other links. The runtime arrows must go directly Native MCP client → Domain APIM → Domain backend, never through API Center.
Bottom strip "Evidence handoff" with three concise chips "Pinned registration reads", "Before and after catalog snapshots", "Native receipt + gateway + backend". Small legend "Solid arrow = flow" and "Dotted arrow = discovery handoff". No extra copy, logos or production validation claim. Exact typography and labels.
```

## Revision prompt

```text
Edit the prior Q20 enterprise diagram, preserving its layout, typography, colors, aspect ratio and all other wording. Make precisely three corrections. In Shared API Center change "Platform entry removed" to "Platform endpoint withdrawn" and "Domain entry preserved" to "Domain endpoint preserved". Remove the dotted arrow below the upper lane and remove the "Dotted arrow = discovery handoff" legend. Do not draw any line between planes. Steps 1 through 6 already show the sequence. Preserve every other arrow as drawn. The upper lane and lower lane must have a visibly empty white gap across the full width.
```
