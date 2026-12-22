# Offboarding and route inventory

The lifecycle verifier compares reviewed route ownership and grant approvals with a scoped directory and gateway snapshot. It flags published routes with missing, inactive, changed or undeclared owners. It also flags grants and group links with a different binding, an inactive principal or sponsor, an expired approval, or a retired route. A finding needs an owner decision and a fresh runtime check.

## Run the inventory check

```sh
python3 scripts/lifecycle.py --inventory examples/lifecycle-inventory.json \
  --out .local/lifecycle-fixture-report.json
```

The fixture reports one orphaned route, two stale grants and one stale group link. Exit 0 means the supplied inventory yielded zero findings, exit 1 means it found drift, and exit 2 means the input or report could not be processed. Reports include both source references, the inventory hash and the assessment time. Store real snapshots and reports in the permitted evidence location.

## Replay a blocked subject locally

With the service dependencies installed, run:

```sh
python3 scripts/lifecycle_replay.py
```

The script exercises the real Catalog and Records handlers with short-lived, locally signed fixture tokens and a temporary SQLite decision ledger. It applies the subject block through the existing conditional suspension update. The same still-valid Catalog bearer, a newly signed fixture bearer, and direct use of the old Records bearer each return 403. The Catalog forwards zero blocked calls, Records releases zero additional records, and the unrelated control route returns 200. The private receipt records those outcomes and the two control revisions. The script removes its temporary database. [Suspension control](suspension.md)

## Run the combined local scenario

Use a fresh `eg-<12 lowercase hex digits>` alias and a UTC expiry within eight hours. With the service dependencies installed, run the first command to review the local plan, then supply its digest to run the loopback and handler fixtures.

```sh
python3 scripts/scenario.py write-lifecycle --run "$RUN" --expires-at "$EXPIRES_AT"
python3 scripts/scenario.py write-lifecycle --run "$RUN" --expires-at "$EXPIRES_AT" \
  --apply --plan-sha256 "$REVIEWED_WORKLOAD_SHA"
```

Run `eg-0ab8f2f12d56` committed one write despite a lost response and concurrent retries. Changed and expired approvals were refused. The blocked subject got 403 with unchanged and fresh fixture tokens and on the direct Records call. The control route returned 200 and the blocked calls forwarded zero requests. The synthetic inventory moved from one orphaned route, two stale grants and one stale group link to zero findings while preserving the control grant. The comparison uses the source snapshot timestamp so the fixture can be replayed after its sample grants expire.

The local journal retains the plan, three hashed source receipts and verified scratch cleanup under `evidence/local-write-lifecycle-<run>/`. An invalid plan digest was refused before the journal was created, and a repeat with the completed alias was refused. The run used no Azure resources. Live approval issuance, directory changes and fresh cloud session checks remain open.

Rehash the completed packet without opening its local listeners again with `python3 scripts/scenario.py write-lifecycle --run "$RUN" --verify-evidence --plan-sha256 "$REVIEWED_WORKLOAD_SHA"`.

## Collect the operator inventory

1. Start with the approved route contract, ownership register and identity grant approvals. Include each route, expected owner, delegated approval expiry, entitlement sponsor, client, principal and permission. Use stable IDs from the approved systems.
2. From the scoped directory export, bind delegated grants to the exact consent, client, principal, resource and scope. Expand a multi-scope consent into one permission row per scope, with a stable key composed of consent ID and scope. Record role assignment IDs for application or user roles. Include group assignments and effective members for groups used by the route, plus the status of the linked principals and sponsors. Retain unapproved rows in the scoped export so drift stays visible. [Delegated grants](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list) · [App role assignments](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignedto)
3. Export the matching central or team gateway route inventory. Use the installed route identifier and actual published owner; for a known retired or disabled route, set `active` to false. Record the source query or evidence reference, UTC capture time and completeness for both inventories. Include every page for the selected scope. Save scope-specific identities and references in private evidence.

## Complete the departure exercise under the owners

1. Sign in as the approved test principal and make one successful request. Preserve the session for replay. Take a before snapshot and record the separate unaffected control route and grant.
2. Apply a subject or server block through the [runtime suspension runbook](suspension.md). The identity owner removes the exact route grants and group memberships for the test principal and handles session revocation. Transfer the route to a verified owner through the team release process, or disable it through the owning gateway pipeline. [Manage application permissions](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions)
3. Repeat the request in the existing session and with a fresh sign-in. Verify refusal and zero successful backend effects, and confirm the control still succeeds. Treat runtime denial and directory removal as separate evidence because readback and token renewal can occur at different times.
4. Export complete after snapshots and run the same inventory check against them. Record the departure ID, policy revision, operator, before/after receipts and measured runtime results. Q15 requires the live departure, stale-token and active-session results with independently reviewed evidence.
