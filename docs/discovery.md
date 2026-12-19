# What does the architect want to make possible?

## Start with one story

A team runs a catalog in its own subscription. A browser displays the catalog. An application reads public product descriptions. An employee asks an agent for a restricted document. The platform should let the team publish all three without asking the team to build a new perimeter. The employee must see only records they could read directly.

Walk the architect through this story. Ask where the drawing should behave differently. The use case is illustrative and the answers are open.

## A 30-minute design conversation

| Time | Ask in this order | Decision the answer changes |
|---|---|---|
| 0–5 min | What takes too long or creates the most risk today? Can we walk through the last team that tried to publish? | Pick one measurable problem and establish a baseline. Examples include onboarding time, inconsistent access or unavailable services. |
| 5–10 min | Does “one entry point” mean a consistent naming convention, one edge service, a central gateway fleet, or one onboarding process? Who already owns DNS and WAF? | Determines what can be reused and who operates it. Public, partner and internal traffic may require different routes. |
| 10–15 min | Can the product team release a change without a platform ticket? Which changes need independent review? | Sets the boundary between a product repository, a platform deployment identity and direct gateway administration. |
| 15–20 min | Two employees use the same agent. One may read a restricted document. Where must the other be denied, and what should the auditor see? | Determines audience, role, delegated access, resource permissions and audit requirements. |
| 20–25 min | Are the three geographies examples, a mandatory rollout, or separate data boundaries? If the nearest region fails, where may this workload go? | Sets eligible regions, model processing geography, recovery time and whether to fail closed. |
| 25–30 min | Which application and which tool would convince you this works? What would require a separate platform even if both pass? | Names the pilot owners, evidence and decision date. |

## Clarify the apparent ambiguities

- **Web traffic.** The first sketch allows direct web delivery. Identify where sign-in happens, whether server-side calls also use the gateway, and which internal paths are deliberate exceptions.
- **Backend reauthorization.** The second sketch shows both a backend authorization check and managed identity. Ask whether the backend needs the human caller, the calling application, or only the gateway service for each operation.
- **Endpoint registrations.** The second sketch references separate registrations. Ask if every endpoint must have a unique token audience, or whether separate roles on one audience suffice for low-risk shared capabilities. A distinct role alone does not create an independent audience.
- **Tool access.** Ask whether individual tools or actions need different permissions within one MCP endpoint. Distinguish viewing a tool listing, invoking a tool and accessing a specific record.
- **Transport.** Ask for actual client libraries and wire formats. An ordinary JSON request and a long-lived event stream have different edge requirements.

## End the meeting with a testable statement

> A team owned by ___ can publish ___ from its own subscription in ___ using ___. The platform guarantees ___. The service owner enforces ___. On regional failure the permitted outcome is ___. We will accept the design when ___ can demonstrate ___.

Capture these answers in the [decision log](decisions.md). Leave unresolved items open. The drawings describe intended outcomes and do not establish what their author already knows.
