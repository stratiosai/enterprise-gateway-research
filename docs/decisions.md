# Decision log

All entries are proposals. A drawing, template or passing test does not itself constitute approval. Replace the suggested owner with the accountable person or team during discovery.

| ID | Decision | Starting position | Suggested owner | Evidence needed | Status |
|---|---|---|---|---|---|
| D1 | What outcome matters first? | Measure time to publish one independent service and demonstrate consistent controls. | Enterprise architecture | Recent onboarding example and agreed success measure | Open |
| D2 | Who owns ingress and which protocols must it support? | Reuse existing DNS and edge where supported. | Network platform | Route inventory, WAF ownership, JSON and streaming requirements | Open |
| D3 | Who can publish what? | Teams submit limited declarations. The platform controls shared policy and deployment rights. | Platform engineering | Permission review and isolated onboarding demonstration | Open |
| D4 | Which resource receives each token? | Decide audience, role or scope, client restrictions and backend identity per route. | Identity and product security | One approved identity sequence for each caller type | Open |
| D5 | Where may traffic, data and inference go? | Start with a single permitted region in a pilot. | Data owner and reliability team | Geography rules, recovery targets, dependency and capacity evidence | Open |
| D6 | What must an auditor reconstruct? | Demonstrate an allow and a denial at each applicable layer. | Security operations | Joined records with retention, redaction and access controls | Open |
| D7 | Extend, separate gateways or rebuild? | Pilot extension first. | Architecture and service owners | Pilot results, comparable costs, risks and rollback plan | Open |

## Record an outcome

For each resolved decision record the date, accountable approver, chosen option, rejected alternatives, evidence reference, consequences, implementation owner and trigger for reconsideration. Keep sensitive evidence in its source system.
