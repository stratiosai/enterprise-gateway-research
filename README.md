# Enterprise gateway research

**Can a product team publish a new service in its own subscription, keep control of its data, and inherit the same access protections as every other team?**

That is our working interpretation of the two architecture sketches. The first defines how a request reaches a service. The second defines who can do what once it gets there. The missing piece is how a team gets its service onto that path and how the enterprise proves the rules still apply after a change.

**Status** · The Azure lab has verified protected MCP reads and denials, Free API Center publication, private Standard v2 networking and direct MCP streaming. See the [current checkpoint](plans.md#current-checkpoint) for open private streaming and corporate acceptance work.

## Start here

**[Technical architecture handout](output/pdf/enterprise-gateway-engineering.pdf)** · [Architecture drawing index](diagrams/target-state/README.md) · [Editable network, identity, catalog and evidence diagrams](diagrams/target-state/engineering-details.md) · [API Center implementation and tests](plans.md#azure-api-center-implementation)

[One-page architect status](ARCHITECT-STATUS.md) · [Implementation plan and checkboxes](plans.md) · [All 23 upgrade decisions](PLATFORM-UPGRADES.md) · [Local proof](docs/local-proof.md)

Product teams can start with the [publishing quickstart](docs/team-quickstart.md) and run the sample release without Azure.

Run these commands from the repository root with Python 3.11 or newer. They need no Azure account, external services or paid infrastructure.

```sh
python3 scripts/demo.py
python3 scripts/verify.py
python3 -m venv .local/service-tests
.local/service-tests/bin/python -m pip install -r services/requirements.txt -r scripts/requirements-publishing.txt
.local/service-tests/bin/python -m unittest discover -s tests -v
```

The demo exercises two local gateway paths, tool permissions and record-level access. For the staged Terraform replay, delegated client tests, log collection and cleanup, follow the [lab runbook](plans.md#runbook). Check [administrator handoffs](plans.md#administrator-handoffs) before requesting access. A local pass never counts as a tenant result.

## Architecture review

**Proposed direction** · Offer a centrally operated enterprise gateway by default. Delegate publishing to product teams. Let independently operated gateways qualify through equivalent controls and audit evidence.

[Three-page diagram handout](output/pdf/enterprise-gateway-review.pdf) · [Six decisions and twelve further questions](docs/architecture-review.md) · [Draft publishing standard](docs/publishing-standard.md) · [Observable-MCP findings and Agent 365 coverage](docs/observable-mcp.md)

![Enterprise gateway and federated delivery](diagrams/01-enterprise-gateway.png)

The raster [overview diagrams](diagrams/) are conceptual proposals. For exact trust boundaries, Standard v2 subnet attachments, delegated token exchange, catalog/runtime separation and evidence joins, use the editable [implementation-level diagrams](diagrams/target-state/engineering-details.md). See the [image generation prompts](diagrams/prompts.md).

## The first conversation

Ask the architect **“If a second team can publish a service safely using the existing gateway pattern, what would still require us to build a new platform?”**

A single publishing experience can work across many gateways. A requirement for one centrally operated service, independent regional failure boundaries, or separate administrators changes the engineering decision. The drawings alone cannot tell us which of those constraints is essential.

| What the drawings show | What the reviewed design already offers | What to settle |
|---|---|---|
| One way to reach services | A regional AI gateway with a model API | Who runs enterprise DNS, WAF, certificates and routing? Can existing edge services be reused? |
| Trusted callers and separate identities | Entra token checks, endpoint authorization and a managed identity for model calls | Which backends must authorize the individual user, and which can authorize a workload? |
| Team-owned services | A distinction between platform endpoints and team-owned APIs, plus templates | Can a team publish without broad gateway rights or a manual platform release? |
| Regional resilience | One configured primary region across several environments | Which services need failover, where may they process data, and how quickly must they recover? |
| Central audit | Correlation and model API diagnostics | Can an operator explain one allowed call and one denial across team boundaries? |

## A candidate request path

```mermaid
flowchart TD
  C["User, application or agent"] -->|Resolve service name| D["Enterprise DNS"]
  D -.->|Returns entry address| C
  I["Entra ID"] -.->|Access token for intended resource| C
  C -->|HTTPS| E["Approved edge and WAF for this protocol"]
  E -->|Web route| W["Team web application"]
  E -->|API, model or tool route| G["Gateway in an eligible region"]
  W -->|Protected API call| G
  G -->|Service identity for inference| M["Model service"]
  G -->|API-specific identity contract| B["Team API or MCP server"]
  B -->|Delegated or workload access| R["Downstream resource"]
  E -.-> A["Correlated audit records"]
  G -.-> A
  B -.-> A
```

The edge is a capability. Its implementation depends on the protocol. The web application owns sign-in and session checks on direct web routes. A gateway permission to reach a tool does not automatically grant permission to read a record or perform an action.

## Recommendation to test

Keep the current model route stable. Pilot one ordinary team API and one user-sensitive tool with synthetic data. Start with a one-region classic Developer proof for protected MCP and record authorization if its estimate fits. Use Basic v2 only for Agent 365's supported server inventory/block proof, and Standard v2 only for the separate private-network proof. Use API Center Free for the small proofs. Reuse existing enterprise services where possible. Add another region only to prove a named recovery or locality requirement. Move to separate gateways if ownership, protocol support, capacity or failure isolation demands it.

1. [Run the discovery meeting](docs/discovery.md) and record what success means.
2. [Review the evidence and gaps](docs/baseline.md) before treating anything as missing.
3. [Compare the architecture options](docs/options.md) and their Azure constraints.
4. [Review the pilot](docs/pilot.md) using the [example service submission](examples/catalog.yaml) and [run the demonstration](plans.md#runbook).
5. [Record decisions](docs/decisions.md) with owners and evidence.

This is a sanitized research workspace. It contains original analysis and synthetic examples. Keep deployment inputs, internal diagrams, access tokens, real identities and raw operational evidence in the appropriate internal systems.
