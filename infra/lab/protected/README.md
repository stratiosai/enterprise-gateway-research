# Developer APIM gateway for the protected-read proof

This root is one part of M01.06. It creates one Azure API Management Developer unit, one user-assigned managed identity, and run-owned telemetry. It requires the existing disposable budget group and the Catalog and public-client registrations created by the [identity root](../../identity/README.md). Use independent state and the same run alias and lease. The directory role assignment requires authority to grant an app role to the gateway principal.

1. Plan with `catalog_origin = null` to create the gateway, diagnostics and the grant of `Gateway.Forward` on the Catalog API. The global policy refuses requests by default. Before apply, use the scenario budget readback and full footprint estimate. This root creates billable infrastructure. No infrastructure was applied during offline validation.
2. Configure Catalog with the new gateway client and principal IDs. Publish Catalog under the run's Container Apps environment and keep Records internal to that environment. Use a reviewed image digest and scoped deployment credentials.
3. Plan with the exact live HTTPS Catalog origin. The backend configuration verifies the ingress hostname and run tag on the named Catalog resource in the same group. The new MCP API initially inherits the global refusal. The API policy then applies its own JWT and tool checks, replacing that default for the protected route.
4. Check APIM policy readback, managed-identity role assignment, valid and invalid caller paths, and denial of direct Catalog access. The policy maintains the original user bearer for the OBO exchange and adds a distinct workload bearer, replacing any caller-supplied value in that header. Catalog independently validates both tokens. The Catalog log links the gateway request ID to the Records decision ID when the Records service returns it.
5. Export permitted evidence before destroying this root. Review and remove the temporary app-role assignment with it. Destroy the runtime and remove any run-owned directory registrations before removing the budget foundation. Verify both Azure and Graph inventory.

The gateway diagnostics send metadata to Log Analytics and Application Insights with body capture set to zero. The saved Azure Developer run verified native MCP, metadata-only diagnostics and four forwarded reads across APIM, Catalog and Records. The revised compound runner has been rehearsed offline and still needs live validation. [Protected-read proof](../../../docs/local-proof.md#full-one-command-protected-read-replay)

## Recover an interrupted compound run

The runner records the attempt alias under `.local/scenarios/$RUN/protected-read/`. The private evidence directory under `evidence/$RUN/protected-<attempt>/` records the sign-in checkpoint, individual case responses and the completed probe summary. The summary is published once all cases return. An interruption during a request can leave an incomplete attempt.

After an abnormal exit, use evidence-only recovery while the lease is active and before teardown begins.

```sh
python3 scripts/scenario.py protected-read --run "$RUN" --resume-evidence
```

Recovery checks the original probe summary against all eight case receipts. It reads the run-owned Records table and queries the scoped Azure logs. It performs no Terraform apply, interactive sign-in or tool invocation. If the evidence index was already exported, recovery verifies the saved digests and proceeds to teardown. An incomplete probe goes directly to cleanup with a failed proof status. Previous collection output stays in its original directory.

A handled failure, timeout or cancellation enters cleanup immediately. When `teardown-started.json` exists or the lease has expired, use scoped cleanup for the approved workload. It verifies Azure teardown and any disposable account cleanup. Use `protected_stage.py cleanup` for a staged lab with no approved compound plan and verify its separate directory receipts.

```sh
python3 scripts/scenario.py workload-cleanup --run "$RUN" --scenario protected-read
```

Check the [combined closeout](../../../plans.md#review-a-workload-plan-and-read-its-closeout) for the evidence and teardown result.

## Deliver the evidence packet to the approved store

Use the [private regional retention binding](../../../docs/evidence-retention.md#read-the-effective-policy) and its independently approved SHA-256. Run from an approved network path to the store with the designated Entra principal. That principal needs read access to the configured storage and workspace controls and blob create, properties and read access in the approved prefix. The destination must be in the run's tenant and region and outside its disposable group.

Add both options to `scenario.py protected-read` alongside the normal run options.

```sh
--export-approval "$PRIVATE_RETENTION_BINDING" \
--export-approval-sha256 "$APPROVED_BINDING_SHA256"
```

The runner checks the live retention and access settings before deployment. After collection, it verifies the indexed source files and creates a deterministic ZIP. It uploads one content-addressed block blob with an insert-only condition, reads the exact ETag version back, checks the full SHA-256 and records `durable-export.json` before teardown. An upload with a lost acknowledgement can be recovered from matching remote bytes. The completion receipt reports whether durable delivery was verified. The separately signed acceptance receipt remains part of the acceptance review. [Azure CLI blob commands](https://learn.microsoft.com/en-us/cli/azure/storage/blob?view=azure-cli-latest)

If delivery fails, the runner preserves the private local index and evidence files and proceeds with teardown. After the store issue is resolved, deliver the saved packet directly without redeploying or invoking any tool.

```sh
umask 077
python3 scripts/protected_export.py --run "$RUN" \
  --approval "$PRIVATE_RETENTION_BINDING" --approval-sha256 "$APPROVED_BINDING_SHA256"
```

Save the JSON delivery receipt with the private run records. The archive contains the bound cost estimate and the verified $25, $50, and $100 budget alert receipt. Source audit systems and enterprise tenant services belong to their separately managed environments.

## Sign the delivery and teardown closeout

From the approved reader environment, download the exact blob from the recorded account, container and blob name with Entra authentication and the receipt's ETag condition. Keep the downloaded archive private. Prepare the closeout after verified teardown. Supply `--delivery` only if delivery had to be retried separately and its receipt was saved elsewhere.

```sh
umask 077
python3 scripts/protected_closeout.py prepare --run "$RUN" --archive "$PRIVATE_DOWNLOADED_ZIP" \
  --receipt "$PRIVATE_CLOSEOUT" --producer "$PRODUCER_PRINCIPAL" --reviewer "$REVIEWER_PRINCIPAL"
```

The command checks the archive hash and compares the delivered evidence index and cost controls with the original private run. It checks the saved export approval and approved workload plan when present, compares the compound and foundation teardown records, and records whether verified delivery preceded cleanup. Use `sign` and then `verify` with the same run, archive and receipt, plus `--signer-registry "$APPROVED_SIGNER_REGISTRY" --signer-registry-sha256 "$APPROVED_REGISTRY_SHA"`. The producer and reviewer each use `sign` from their own environment with their own `--sign-role` and `--signing-key`. The reviewer checks the producer signature before countersigning. Use the separately reviewed closeout as evidence for the applicable decision receipts. [Acceptance review](../../../docs/acceptance-review.md)

An offline rehearsal rebuilt the original protected-read archive with 19 evidence files and three cost controls. A local transport simulated a lost upload acknowledgement, then returned the committed bytes under the recorded ETag. Offline closeout verified the exact archive and retained the post-teardown delivery timing. Live durable storage delivery remains open.

### Inventory expired labs

Set `LAB_TENANT`, `LAB_PLATFORM_SUBSCRIPTION` and `LAB_DOMAIN_SUBSCRIPTION` from the independently approved lab inventory. Run with the lab Azure CLI login and keep the output under the private workspace.

```sh
python3 scripts/scenario.py cleanup-inventory --discover-unbound \
  --out ".local/cleanup-inventory-$(date -u +%Y%m%dT%H%M%SZ).json"
```

Use repeatable `--run` to inspect specific bindings instead of discovering tagged groups across both subscriptions. The report checks lease expiry, account scope, group existence, exact group identity and tags, and the known Terraform state roots. Tagged groups without a verified binding and live resources missing from state go to manual review. Active leases are skipped. A group-absent result applies to that Azure resource group and managed local state. Directory registrations, soft-deleted resources, tenant services and delayed billing still require the relevant closeout receipts.

| Exit | Worker action |
| --- | --- |
| 0 | No expired run in the report requires cleanup review. |
| 2 | A scope or read could not be verified. Inspect the private report and retry after resolving the cause. |
| 3 | Review an expired run or unexpected tagged group. Use the scoped stage cleanup command only for a validated binding and after securing approved evidence. |

Keep the original state and manifests until review is complete. Inventory performs read-only Azure calls and records no deletion authority. The cleanup command independently checks each reviewed destroy plan against the run scope.

### Audit saved lab teardown offline

Use the same approved lab tenant and two subscription variables and a new private report path.

```sh
python3 scripts/scenario.py cleanup-inventory --offline --out "$PRIVATE_SAVED_INVENTORY"
```

The offline audit verifies saved group and state cleanup receipts, checks that applied stages still have their state snapshots, counts managed instances directly in saved Terraform state, and checks disposable account cleanup where required. It reports whether the archived evidence verifies. It does not log in, query Azure, discover unbound groups or authorize deletion. Use the live inventory for a current Azure readback.

The December 22 audit matched saved teardown and empty state for 31 runs, including the 11 that required a separate disposable account cleanup receipt.
