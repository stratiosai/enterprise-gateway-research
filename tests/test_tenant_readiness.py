from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from scenario import checkpoint_once, utc
from tenant_readiness import HANDOFFS, review, source


class TenantReadinessTest(unittest.TestCase):
    def test_owner_evidence_and_effective_grants_are_checked_per_handoff(self):
        now = utc()
        observed = (now - timedelta(minutes=1)).isoformat()
        tenant, subscription, owner = (str(uuid4()) for _ in range(3))
        grant = {"principal_id": str(uuid4()), "permission": "Mcp.Invoke", "scope": "approved-delegated-resource"}
        binding = {"run": "eg-123456789abc", "lane": "lab", "tenant_id": tenant, "subscriptions": [subscription],
                   "inventory_sha256": "a" * 64, "start": (now - timedelta(hours=1)).isoformat(),
                   "end": now.isoformat(), "handoffs": {
                       name: {"owner_id": owner, "grants": [grant] if name == "H1" else []} for name in HANDOFFS}}
        inventory = {"lane": "lab", "utc": observed, "targets": {"tenant": tenant, "subscriptions": [subscription]}}

        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            gate = directory / "H1"
            gate.mkdir()
            scope = {"run": binding["run"], "lane": "lab", "handoff": "H1", "observed_utc": observed}
            hashes = {}
            for kind in HANDOFFS["H1"]:
                path = gate / f"{kind}.json"
                checkpoint_once(path, scope | {"kind": kind, "observed": True, "source_ref": f"synthetic/{kind}"})
                hashes[kind] = source(path)[1]
            receipt = scope | {"owner_id": owner, "state": "observed", "grant_inventory_complete": True,
                               "effective_grants": [grant], "evidence_sha256": hashes}
            path = gate / "receipt.json"

            def check(data, saved_inventory=inventory):
                path.unlink(missing_ok=True)
                checkpoint_once(path, data)
                return review(binding, saved_inventory, "a" * 64, directory, now)

            result = check(receipt)
            self.assertEqual(result["ready_for_source_review"], 1)
            self.assertEqual(result["grant_inventory_unknown"], sorted(set(HANDOFFS) - {"H1"}))
            extra = grant | {"permission": "Unapproved.Write"}
            changed = check(receipt | {"effective_grants": [grant, extra]})
            self.assertEqual(changed["handoffs"]["H1"]["state"], "incomplete")
            self.assertEqual(changed["unapproved_grants_observed"], 1)
            with self.assertRaisesRegex(ValueError, "reviewed tenant"):
                check(receipt, inventory | {"lane": "corporate"})
            first, *_ = HANDOFFS["H1"]
            with self.assertRaisesRegex(ValueError, "digest or approved scope"):
                check(receipt | {"evidence_sha256": hashes | {first: "b" * 64}})
