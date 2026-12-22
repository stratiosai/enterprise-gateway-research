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

## Compare options offline

Prepare a private JSON packet with `schema_version: 1`, a `basis` that names the common workload and 30-day USD period, the three `options` named `extend`, `isolate` and `rebuild`, an optional `billing` reference, and an optional `decision`. Use null for missing billing or an unrecorded decision. Each artifact reference gives its relative `path` within the supplied private evidence directory and its expected `sha256`.

The basis includes `currency: "USD"`, `period_days: 30`, a `source` reference, and common `targets` for `rto_seconds`, `rpo_seconds`, `team_isolation` and `protocols`. Give each option a `metrics` object with `monthly_usd`, `migration_usd`, `operator_hours_per_month`, `rto_seconds`, `rpo_seconds`, `team_isolation` and `protocols`. Each metric is null or carries `value`, `basis` set to `measured` or `forecast`, and a `source` reference. Each option also has a `runs` object mapping its attributable run IDs to saved teardown references. Use a saved [campaign cost report](campaign-cost.md) as the billing artifact. A decision, when available, carries the `option`, `approver`, `utc`, `rationale` and an `approval` artifact reference.

```sh
python3 scripts/scenario.py decision --run "$REVIEW" --expires-at "$EXPIRES_AT" \
  --packet "$PRIVATE_DECISION_PACKET" --evidence-dir "$PRIVATE_EVIDENCE"
```

Repeat with `--apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to save the comparison. Use `decision --run "$REVIEW" --verify-evidence --plan-sha256 "$REVIEWED_WORKLOAD_SHA"` to rehash it. The report preserves measured and forecast values separately, rejects charging the same pilot to multiple options, and leaves missing actual cost pending. It validates the evidence references without making the architect's decision.

Review `eg-6f3fbc15cca3` matched the saved $4.80 estimate and $0.07 posted charge for the earlier extension pilot to its verified teardown. These are lab figures. The comparable measurements for all three production options and the accountable architect's decision remain open. The review made no Azure calls.
