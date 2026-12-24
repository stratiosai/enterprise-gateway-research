# Sign and verify acceptance evidence

This gate binds a decision receipt to two roles. The producer attests the observations and evidence digests. The reviewer independently inspects the underlying sources, decision scope, relevant policy revision and measurements before countersigning. Successful verification proves which approved signing keys attested the exact receipt. It complements the independent review of the cloud test and underlying evidence.

The corporate lane requires signatures. In the lab, supplying the approved registry enables the same signature gate. The plan-only verifier and unsigned lab checks retain their existing use for development. None of these commands provisions resources or requests Azure or M365 permissions.

## Prepare trusted signer inputs

The platform security owner keeps one registry per lane outside the evidence tree. Publish its exact SHA-256 through the protected release configuration. The verifier takes both the registry and the approved digest as inputs. Avoid deriving the expected digest from the candidate file during approval. Provision separate approved Ed25519 signing keys for the two roles and keep the signing keys outside Git and the evidence packet. The example uses placeholders for public key data.

```json
{
  "scope": "corporate",
  "signers": {
    "platform-producer": {"role": "producer", "public_key": "ssh-ed25519 <public-key-data>"},
    "security-reviewer": {"role": "reviewer", "public_key": "ssh-ed25519 <different-public-key-data>"}
  }
}
```

The repository uses the operating system's OpenSSH `ssh-keygen -Y` signing and verification. The signing key can be a private key path or the public key file for a key available to an authorized SSH agent. Enrollment, rotation and revocation belong to the security owner. Remove or replace a revoked key in the protected registry and refresh the independently published digest. [OpenSSH signing and authorized signer format](https://man.openbsd.org/ssh-keygen.1)

## Prepare the delegation review draft

The producer can prepare a Q02 review candidate from the protected-read archive before the separate operator review. Use the approved digests from the private handoff and choose a new file in a private directory.

```sh
python3 scripts/protected_review.py --run "$RUN" --packet "$PRIVATE_PACKET" \
  --packet-sha256 "$EXPECTED_PACKET_SHA256" --index-sha256 "$EXPECTED_INDEX_SHA256" \
  --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256" --q02-candidate "$PRIVATE_Q02_DRAFT"
```

The command checks that A and B discovered the same read tool and binds the observed allow, record refusal and wrong-audience refusal to the existing evidence and Q02 criterion. The recorded response checks establish that denied responses hid the restricted marker. The draft leaves the broader leakage measurement blank for cache and telemetry review. The reviewer checks the source of the wrong-audience control and independently attests to the result. Keep the draft outside the formal acceptance path and prepare the signed receipt only after completing those checks.

An operator with the original local lab journal and Terraform plan can also inspect the saved telemetry controls.

```sh
python3 scripts/protected_review.py --run "$RUN" \
  --index-sha256 "$EXPECTED_INDEX_SHA256" --teardown-sha256 "$EXPECTED_TEARDOWN_SHA256" \
  --q02-leakage-report "$PRIVATE_LEAKAGE_REVIEW"
```

This reads the saved plan locally, pins it to the gateway apply receipt, and matches its Catalog policy revision to the recorded decisions. It checks explicit cache directives in that policy, the planned body, header and client-IP capture settings, the saved metadata-only readback, and the synthetic restricted marker in the indexed files. It records those observations separately from the Q02 leakage measurement. Inherited policies, runtime caches and telemetry omitted by the saved projections still require evidence. The command makes no Azure calls.

## Issue the two signatures

Use separate commands from the producer and reviewer environments. The template emits the hash of the current acceptance criterion. Keep that field and supply the approved `producer` and `reviewer` principals. Complete the measurements after the cloud run and store the receipt privately as `evidence/<run>/<scope>/Q06.json`. Store only approved artifacts or approved pointers. Preserve the packet's exact receipt bytes after signing.

```sh
umask 077
python3 scripts/verify.py --scope "$LANE" --run "$RUN" --q Q06 --template

python3 scripts/verify.py --scope "$LANE" --run "$RUN" --q Q06 \\
  --signer-registry "$APPROVED_SIGNER_REGISTRY" --signer-registry-sha256 "$APPROVED_REGISTRY_SHA" \\
  --sign-role producer --signing-key "$PRODUCER_SSH_KEY"

python3 scripts/verify.py --scope "$LANE" --run "$RUN" --q Q06 \\
  --signer-registry "$APPROVED_SIGNER_REGISTRY" --signer-registry-sha256 "$APPROVED_REGISTRY_SHA" \\
  --sign-role reviewer --signing-key "$REVIEWER_SSH_KEY"
```

The reviewer step verifies the producer signature before writing `Q06.reviewer.sig`. Signatures require distinct approved principal roles and keys. The commands verify artifact hashes and all measured predicates before signing. They never replace existing signatures. If evidence, receipt content, reviewer or criterion changes, preserve the old packet and sign a newly reviewed receipt in its own run.

## Enforce the gate at verification

```sh
python3 scripts/verify.py --scope "$LANE" --run "$RUN" --q Q06 \\
  --signer-registry "$APPROVED_SIGNER_REGISTRY" --signer-registry-sha256 "$APPROVED_REGISTRY_SHA"
```

Omit `--q` to check all 23 decisions. Verification fails when required measurements, approved trust, either signature or referenced evidence is missing. Scope, run and decision identifiers are signed as receipt content. A lab signature copied into the corporate lane cannot satisfy its scope. The measured artifacts and criteria still need independent source inspection and the approved internal release pipeline must invoke this gate before promotion.

## Prepare the federation review draft

Run the [offline federation review](federation-evidence.md#run-the-offline-federation-review) with the saved matrix and any available native, incident and catalog receipts. The resulting `federation-review.json` includes a `q20_candidate` section. The approved run pins the Q20 decision row and each source file. The draft reports the reconciled matrix separately from the primary native client evidence. It also shows the remaining receipt and review requirements.

Use the draft to prepare the reviewed Q20 evidence packet after the live run. Attach the originating portal or runtime receipts and the independent reviewer evidence. The draft stays inconclusive even when the normalized checks pass.

## Rehearse the identity regression and release gate

![Azure identity and runtime boundaries next to the private Terraform verifier, the four local checks, and the inconclusive JSON receipt](../diagrams/milestones/M02.07-identity-regression-release-gate.png)


Use the private [team-to-Terraform handoff](publishing-standard.md#bind-the-team-submission-to-the-terraform-handoff) and a saved Terraform plan JSON for the selected native MCP route. The handoff digest covers its canonical JSON. The submission review digest covers the original file bytes. Supply a new local run alias and expiry.

```sh
python3 scripts/scenario.py identity-regression --run "$RUN" --expires-at "$EXPIRES_AT" \\
  --handoff "$PRIVATE_HANDOFF" --handoff-sha256 "$REVIEWED_HANDOFF_SHA" \\
  --terraform-plan "$PRIVATE_TERRAFORM_PLAN_JSON" \\
  --submission-review "$PRIVATE_SUBMISSION" --submission-sha256 "$REVIEWED_SUBMISSION_SHA"
```

Repeat the command with `--apply --plan-sha256 "$LOCAL_PLAN_SHA"`. Then use `identity-regression --run "$RUN" --verify-evidence --plan-sha256 "$LOCAL_PLAN_SHA"` to rehash the saved report without reopening the listeners or running the authorization cases.

| Contract | Offline proof |
|---|---|
| Q02 | Run the signed-token Catalog-to-Records TLS suite. Check equal tool discovery, different A/B record outcomes, the wrong audience and refused reuse of an inbound credential. |
| Q09 | Commit once, then reconcile lost response and concurrent retry. Refuse mutations and expired approvals. |
| Q15 | Compare the fixture's ownership and entitlement inventory before and after, then deny still-valid fixture credentials and preserve the peer control. These checks run as separate fixtures. |
| Q22 | Verify an approved app-only health action, direct user-record refusal and two-user comparison against a synthetic vendor ACL. |

The local plan pins the team submission, saved Terraform plan, reviewed policy bytes, policy source digests and all four contract rows. The release verifier checks the single MCP route change and refuses three negative plan variants that add Entra app-role assignments, delegated consent or Azure RBAC. `implicit_role_grants` counts changes in that reviewed plan. Directory effective permissions still require live readback.

Run `eg-8e10c8b73b6e` used the saved Terraform mock plan for the Service Desk handoff and rehashed the combined local report. It recorded one committed write and zero implicit role grants. The report remains inconclusive and records data-owner sign-off as pending. Use the separate [acceptance gate](#enforce-the-gate-at-verification) for owner-reviewed live evidence.
