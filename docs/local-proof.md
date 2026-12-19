# Local gateway proof · 19 December 2026

**Scope** — M00.01–03 only. Python 3.14.4 ran [the demo](../scripts/demo.py) using four short-lived HTTP listeners on loopback. All test data and client identities were synthetic. The tool used a trusted in-process link to the data fixture. No external agent, Entra, Azure or Microsoft 365 service verified these requests.

| Check | Observed outcome |
|---|---|
| Three fixture clients × two gateway paths × three permissions | 12 allows and 6 Reader search refusals, 18 primary cases |
| Two subjects with tool access request R | One data allow, one data refusal. Both tool calls returned HTTP 200. The refusal contained an error flag and no record. |
| Invalid identity and unknown tool | One 401 and one 403. Neither reached the tool. |
| Suspend both gateways | Two further 403 responses. Neither reached the tool. |
| Evidence and cleanup | 24 unique traces, 24 client events, 24 gateway decisions, 14 tool invocations and 2 data decisions. All ten gateway refusals stopped before the tool. The listener contexts closed. |

**Run reference** — `local-2c5e983ad877473098540dfa442545c2` started at 21:25:53 UTC. The private files remain under the ignored evidence directory. Compare outcomes on rerun because trace IDs and timestamps are unique.

| Original input or output | SHA-256 |
|---|---|
| `scripts/demo.py` | `456a5eba7b7dd3e0d93a1c268c9f4e85bbfa437ddc8c5561eb13f7290efc7aa9` |
| `events.jsonl` | `addbd61c3c16bdc9694d4a6c2f86b957f8d4fd9a5bc0a820826648e5fdba5a12` |
| `summary.json` | `b5b47acdb3d823446e4b949bb7f48d78ac101f624f28d61c97212e0401c764e2` |

## Reproduce and review

```sh
python3 scripts/demo.py
python3 -m unittest discover -s tests -v
python3 scripts/verify.py
```

All 12 offline tests passed. They separately check listener shutdown, absence of forwarded refusals, role and request mismatches, evidence integrity, source failures, pagination, incomplete search results, private indexing and target selection. The plan verifier found 86 distinct tasks and 23 contracts. Running against a missing lab packet reported all 23 as missing. A success in these tests grants no live credit.

## Terraform validation

Using the [pinned Observable-MCP revision](https://github.com/stratiosai/Observable-MCP/tree/ba8c0172d8bb09b356f6251c92a081efb3034117), the lab helper extracted only the two root configurations, local modules, policies and lock files. Terraform 1.15.7 initialized both roots using `-backend=false -lockfile=readonly` and validated `personal-a` and `route-a` with AzureRM 4.57.0 and AzAPI 2.8.0 where required. This step needs a local Git checkout and provider downloads or cache. No Azure deployment, saved plan or tenant configuration was performed.

Follow [the runbook](../plans.md#runbook) through the **validate** command to repeat. Validation needs only the checkout path in a private copy of the example config. Stop before plan when reviewing locally. The next proof is a protected route using two test users with different source permissions.
