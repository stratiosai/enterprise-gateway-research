from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from receipt_signatures import load_trust
from verify import check, contract_sha256

RUN = "eg-123456789abc"
QUESTION = "Q02"
RULES = [("good", ">=", "1")]


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs OpenSSH signature support")
class ReceiptSignatureTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        self.producer = self.key("probe-engineer")
        self.reviewer = self.key("reviewer")
        self.scope = "corporate"
        self.registry = self.path / "signers.json"
        self.registry_contents = {"scope": self.scope, "signers": {
            "probe-engineer": {"role": "producer", "public_key": self.public(self.producer)},
            "security-reviewer": {"role": "reviewer", "public_key": self.public(self.reviewer)},
        }}
        self.trust = self.write_registry()
        artifact = self.path / "measurement.json"
        artifact.write_text('{"observed":true}')
        self.data = {"scope": self.scope, "run": RUN, "question": QUESTION, "status": "measured",
                     "producer": "probe-engineer", "reviewer": "security-reviewer", "revision": "policy-x",
                     "utc": datetime.now(timezone.utc).isoformat(), "acceptance_sha256": contract_sha256(QUESTION),
                     "observed": {"good": 1}, "artifacts": {artifact.name: sha256(artifact.read_bytes()).hexdigest()}}
        self.receipt = self.path / f"{QUESTION}.json"
        self.write_receipt()

    def key(self, name):
        key = self.path / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        return key

    def public(self, key):
        return " ".join(key.with_suffix(".pub").read_text().split()[:2])

    def write_registry(self):
        payload = json.dumps(self.registry_contents).encode()
        self.registry.write_bytes(payload)
        return load_trust(self.registry, sha256(payload).hexdigest(), self.scope)

    def write_receipt(self):
        self.receipt.write_text(json.dumps(self.data))
        self.receipt.chmod(0o600)

    def sign(self, role, key):
        return check(self.path, QUESTION, RULES, self.scope, RUN, trust=self.trust, sign_role=role, signing_key=key)

    def verified(self):
        return check(self.path, QUESTION, RULES, self.scope, RUN, trust=self.trust)

    def test_requires_both_real_authorized_signatures_in_order(self):
        with self.assertRaisesRegex(ValueError, "approved signer registry"):
            check(self.path, QUESTION, RULES, self.scope, RUN)
        with self.assertRaises(FileNotFoundError):
            self.sign("reviewer", self.reviewer)
        self.assertTrue(self.sign("producer", self.producer).startswith("signed "))
        with self.assertRaisesRegex(ValueError, "missing reviewer"):
            self.verified()
        with self.assertRaisesRegex(ValueError, "invalid reviewer"):
            self.sign("reviewer", self.producer)
        self.assertTrue(self.sign("reviewer", self.reviewer).startswith("signed "))
        self.assertEqual(self.verified(), "matched")

    def test_evidence_receipt_and_contract_changes_fail(self):
        self.sign("producer", self.producer)
        self.sign("reviewer", self.reviewer)
        (self.path / "measurement.json").write_text('{"observed":false}')
        with self.assertRaisesRegex(ValueError, "evidence changed"):
            self.verified()
        (self.path / "measurement.json").write_text('{"observed":true}')
        self.data["revision"] = "changed"
        self.write_receipt()
        with self.assertRaisesRegex(ValueError, "invalid producer signature"):
            self.verified()
        self.data["acceptance_sha256"] = "d" * 64
        self.write_receipt()
        with self.assertRaisesRegex(ValueError, "criterion differs"):
            self.verified()

    def test_rejects_registry_rotation_without_new_pin_or_duplicate_signing_key(self):
        with self.assertRaisesRegex(ValueError, "approved SHA-256"):
            load_trust(self.registry, "0" * 64, self.scope)
        self.registry_contents["signers"]["security-reviewer"]["public_key"] = self.public(self.producer)
        with self.assertRaisesRegex(ValueError, "reused signing key"):
            self.write_registry()
