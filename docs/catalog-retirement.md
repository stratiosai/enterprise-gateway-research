# Retire a suspended curated MCP deployment

![Four retirement steps covering APIM and backend holds, session replay, owner removal and catalog monitoring](../diagrams/milestones/M03.15-mcp-route-retirement.png)

Use this evidence review for one reviewed team route in the curated API Center. It prepares a receipt for the owning operator and tracks withdrawal after that operator acts. All commands here are read-only to Azure. The APIM publisher and catalog publisher retain their respective writes. The security owner retains both APIM and backend controls until the route is removed.

## Prove the existing session is blocked

Start with the [single-route retirement intent](publishing-standard.md#prepare-a-single-route-retirement-for-review), the installed release, and its [verified catalog publication observation](../infra/lab/api-center/README.md#verify-a-curated-mcp-release). Have independent owners capture the exact APIM hold and backend suspension state. Replay a previously successful session through the exact existing endpoint. Save separate evidence for the earlier allow, both holds, and the later refusal. Record only a stable session hash, distinct request IDs, caller and client IDs, tool name and outcome. Keep the denial and a complete backend observation window that shows zero downstream calls.

Create a private JSON object with `intent`, `release`, `publication` and `packet`. The packet binds the two reviewed digests, tenant, run and evidence lane. It contains `gateway_hold`, `backend_hold`, `session_before_hold` and `session_after_hold`. The backend projection includes the approved registry alias, actual APIM backend ID, and exact server key from the hold controller. Use the [fixture test](../tests/test_catalog_retirement.py) as the field reference.

```sh
umask 077
python3 scripts/catalog_retirement.py authorize-removal \
  --inputs "$PRIVATE_AUTHORIZATION_INPUTS" --reviewed-inputs-sha256 "$AUTHORIZATION_INPUTS_SHA" \
  --out "$PRIVATE_REMOVAL_REVIEW"
```

The receipt validates the evidence format and joins the observed refusal to the existing session. It cannot authenticate the underlying APIM and storage records by itself. Review those original sources before permitting the owning pipeline to remove a route. Capture a retirement snapshot once the denial has been observed and before removing the route.

```sh
python3 scripts/catalog.py snapshot --run "$RUN" --include-deployments --out "$PRIVATE_BEFORE"
```

## Read the withdrawal without repeating it

Use the owning APIM pipeline to remove the already-suspended route. Save the exact source resource's independent ARM absence readback. The catalog owner withdraws only the reviewed curated deployment. Keep the source integration and version history. Unlinking APIM can also remove synchronized inventory, environments and deployments. [API Center source unlink effects](https://learn.microsoft.com/en-us/azure/api-center/synchronize-api-management-apis#delete-an-integration)

After the deployment withdrawal starts, collect new snapshots with `--include-deployments`. Run the monitor on a private JSON object with `authority` (the removal review receipt), `change` (owner's removal evidence and approved deadline), `before` (baseline snapshot), and ordered `observations`. Use new evidence and output paths when checking again. The `change` record can include a separate catalog reader observation of one preserved asset after convergence. The monitor never repeats a withdrawal.

```sh
python3 scripts/catalog_retirement.py monitor \
  --inputs "$PRIVATE_MONITOR_INPUTS" --reviewed-inputs-sha256 "$MONITOR_INPUTS_SHA" \
  --out "$PRIVATE_RETIREMENT_RECEIPT"
```

The receipt distinguishes pending, overdue observation, deadline breach, late convergence, and changed unrelated inventory. It accepts convergence only when the reviewed deployment is absent and the parent asset record remains. An inactive entry that is hidden from discovery still fails this check. It retains the historic before-snapshot digest and checks unrelated asset and deployment metadata. A deadline or drift event produces a structured alert payload and exits 2. Connect that payload to the approved notification pipeline for delivery. Pending evidence, or convergence awaiting the surviving reader check, exits 3. On-time convergence with a surviving reader observation exits 0.

The offline rehearsal covered both holds, a successful session followed by a 403 with zero backend calls, pending and breached deadlines, the exact deployment disappearing, late convergence, and an unrelated asset drift. No live retirement or alert delivery was performed.
