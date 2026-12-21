"""Use OpenSSH signatures to bind an evidence producer and an independent reviewer."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

NAMESPACE = "enterprise-gateway-acceptance@stryker"
PRINCIPAL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}")
PUBLIC_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]{68}")
HEX_DIGEST = re.compile(r"[a-f0-9]{64}")


def bounded_file(path, maximum, *, private=False):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as file:
        mode = os.fstat(file.fileno()).st_mode
        if not stat.S_ISREG(mode) or (private and mode & 0o077):
            raise ValueError("expected a regular, private evidence file" if private else "expected a regular trust file")
        payload = file.read(maximum + 1)
    if not payload or len(payload) > maximum:
        raise ValueError("signature material or evidence receipt is empty or exceeds its size bound")
    return payload


def unique_json(payload):
    def unique_pairs(pairs):
        fields = {}
        for key, value in pairs:
            if key in fields:
                raise ValueError("duplicate JSON field in signed material")
            fields[key] = value
        return fields

    return json.loads(payload, object_pairs_hook=unique_pairs)


def load_trust(path, expected_digest, scope):
    payload = bounded_file(path, 64_000)
    if not HEX_DIGEST.fullmatch(expected_digest or "") or sha256(payload).hexdigest() != expected_digest:
        raise ValueError("signer registry does not match its independently approved SHA-256")
    data = unique_json(payload)
    if data.get("scope") != scope or not isinstance(data.get("signers"), dict):
        raise ValueError("signer registry is bound to a different acceptance lane")
    keys = set()
    for label, entry in data["signers"].items():
        key = entry["public_key"]
        if (not PRINCIPAL.fullmatch(label) or entry["role"] not in ("producer", "reviewer")
                or not PUBLIC_KEY.fullmatch(key) or key in keys):
            raise ValueError("invalid signer principal, role or reused signing key")
        keys.add(key)
    return data


def validate_signers(data, trust):
    if (data["producer"] == data["reviewer"]
            or not all(trust["signers"].get(data[role], {}).get("role") == role for role in ("producer", "reviewer"))):
        raise ValueError("receipt requires distinct authorized producer and reviewer principals")


def signature_path(receipt, role):
    return receipt.with_suffix(f".{role}.sig")


def verify_signature(data, message, role, trust, signature, *, namespace=NAMESPACE):
    principal = data[role]
    trusted_key = trust["signers"][principal]["public_key"]
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        allowed = folder / "allowed_signers"
        allowed.write_text(f'{principal} namespaces="{namespace}" {trusted_key}\n')
        sigfile = folder / "signature"
        sigfile.write_bytes(signature)
        result = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", principal,
             "-n", namespace, "-s", str(sigfile)],
            input=message, capture_output=True, timeout=20, check=False,
        )
    if result.returncode:
        raise ValueError(f"invalid {role} signature for this acceptance receipt")


def verify_receipt(data, message, receipt, trust):
    validate_signers(data, trust)
    for role in ("producer", "reviewer"):
        path = signature_path(receipt, role)
        if not path.is_file():
            raise ValueError(f"missing {role} signature")
        verify_signature(data, message, role, trust, bounded_file(path, 16_000))


def sign_message(message, signing_key, *, namespace=NAMESPACE):
    result = subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(signing_key), "-n", namespace],
        input=message, stdout=subprocess.PIPE, timeout=90, check=False,
    )
    if result.returncode:
        raise ValueError("OpenSSH could not sign the review")
    return result.stdout


def sign_receipt(data, message, receipt, role, signing_key, trust):
    validate_signers(data, trust)
    if role == "reviewer":
        verify_signature(data, message, "producer", trust, bounded_file(signature_path(receipt, "producer"), 16_000))
    output = signature_path(receipt, role)
    if output.exists() or output.is_symlink():
        raise ValueError(f"{role} signature already exists")
    signature = sign_message(message, signing_key)
    verify_signature(data, message, role, trust, signature)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(signature)
    return output
