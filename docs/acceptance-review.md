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
