import copy
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import lab_cost
from review_lab_cost import FILENAME, review


class CostPreflightTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        self.profile = "apim-developer-mcp"
        self.spec = json.loads(lab_cost.PROFILES.read_text())[self.profile]
        components = {
            key: {"usd": "0.10", "source": "synthetic quote"}
            for key in self.spec["quoted_components"]
        }
        components["gateway"] = {"usd": "0.5264", "source": lab_cost.PRICES,
                                 "meter": "Developer Unit", "hourly_usd": "0.0658", "units": 1}
        self.proof = {
            "profile": self.profile, "region": "eastus", "currency": "USD",
            "as_of": self.now.isoformat(), "duration_hours": "8",
            "estimate_usd": "1.03", "components": components,
        }

    def verify(self, proof, ceiling="50", lease=7, region="eastus"):
        return lab_cost.check(proof, self.spec, self.profile, region, Decimal(ceiling),
                              self.now + timedelta(hours=lease), self.now)

    def test_verified_cost_rounds_up(self):
        self.assertEqual(self.verify(self.proof), Decimal("1.03"))

    def test_rejects_ceiling_region_and_lease_mismatch(self):
        for arguments in ({"ceiling": "1.02"}, {"region": "westus"}, {"lease": 9}, {"lease": 0}):
            with self.subTest(**arguments), self.assertRaises(ValueError):
                self.verify(self.proof, **arguments)

    def test_rejects_missing_price_changed_gateway_and_stale_quote(self):
        for changed in ("source", "effective", "units", "total"):
            proof = copy.deepcopy(self.proof)
            if changed == "source":
                del proof["components"]["runtime"]
            elif changed == "effective":
                proof["as_of"] = (self.now - timedelta(days=2)).isoformat()
            elif changed == "units":
                proof["components"]["gateway"]["units"] = 2
            else:
                proof["estimate_usd"] = "0"
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.verify(proof)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH is required for cost approval")
    def test_signed_review_rejects_changed_binding_signature_and_expired_lease(self):
        run = "eg-123456789abc"
        expiry = self.now + timedelta(hours=7)
        binding = {
            "run": run, "tenant_id": "test-tenant", "subscription_id": "test-subscription",
            "region": "eastus", "expires_at": expiry.isoformat(),
        }
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            key = directory / "reviewer"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                           check=True, capture_output=True)
            public_key = " ".join(key.with_suffix(".pub").read_text().split()[:2])
            trust = {"signers": {"lab-reviewer": {"role": "reviewer", "public_key": public_key}}}
            inputs = {
                "binding": json.dumps(binding),
                "cost-estimate": json.dumps(self.proof),
            }
            inputs["cost-binding"] = json.dumps({
                "estimate_sha256": sha256(inputs["cost-estimate"].encode()).hexdigest(),
                "profile": self.profile, "ceiling_usd": "5", "reserved_usd": "1.03",
            })
            for name, payload in inputs.items():
                path = directory / f"{name}.json"
                path.write_text(payload)
                path.chmod(0o600)

            review(directory, run, trust, self.now, "lab-reviewer", key)
            self.assertTrue(review(directory, run, trust, self.now)["verified"])
            with self.assertRaisesRegex(ValueError, "unexpired lease"):
                review(directory, run, trust, expiry)

            binding_path = directory / "binding.json"
            binding_path.write_text(json.dumps(binding | {"subscription_id": "another-subscription"}))
            with self.assertRaisesRegex(ValueError, "does not match"):
                review(directory, run, trust, self.now)
            binding_path.write_text(inputs["binding"])

            packet_path = directory / FILENAME
            packet = json.loads(packet_path.read_text())
            packet["manifest"]["ceiling_usd"] = "6"
            packet_path.write_text(json.dumps(packet))
            with self.assertRaisesRegex(ValueError, "invalid reviewer signature"):
                review(directory, run, trust, self.now)
