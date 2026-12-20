from copy import deepcopy
from datetime import timedelta
import unittest
from uuid import uuid4

from test_federation import fixture
import federation_rollback as rollback


class FederationRollbackTest(unittest.TestCase):
    def test_rollback_needs_the_old_revision_two_live_routes_and_independent_activity(self):
        binding = fixture()[0] | {"environment": "lab"}
        now = rollback.utc() - timedelta(minutes=2)

        def at(offset):
            return (now + timedelta(seconds=offset)).isoformat()

        def phase(offset, policy_hash, revision):
            return {"binding": binding, "contract": {"tool_contract_sha256": "tools", "contract_version": "1",
                "verified_catalog_deployments": {"platform": "a", "domain": "b"},
                "checked_utc": at(offset + 1), "expires_at": at(60)},
                "pair": {"verified_at": at(offset), "routes": {
                    side: {key: side for key in rollback.PRESERVED} | {
                        "policy_raw_sha256": policy_hash if side == "platform" else "unchanged",
                        "policy_xml_sha256": policy_hash if side == "platform" else "canonical-unchanged",
                        "policy_revision": revision if side == "platform" else "stable",
                    } for side in rollback.GATEWAYS}},
                "bundle": {"gateway": [{"request_id": str(uuid4()), "timestamp": at(offset + 2)}
                                       for side in rollback.GATEWAYS]}}

        known, before, after = phase(0, "old", "old-version"), phase(10, "new", "new-version"), phase(30, "old", "old-version")
        resources = {side: binding["gateways"][side]["resource_id"].lower() + "/apis/hf-lab/policies/policy"
                     for side in rollback.GATEWAYS}
        publisher = str(uuid4())
        after["pair"]["routes"]["platform"]["policy_raw_sha256"] = "old-with-new-formatting"
        write = {"resource": resources["platform"], "operation": rollback.POLICY_WRITE,
                 "actor_object_id": publisher, "operation_id": str(uuid4()), "utc": at(20)}
        applied = {"resource": write["resource"], "outcome": "applied", "utc": at(21),
                   "expected_live_sha256": "new", "observed": {"policy_sha256": "old-with-new-formatting"}}
        activity = {"policy_resources": list(resources.values()), "start": at(10), "complete_through": at(40),
                    "source_ref": "private Azure audit review", "successful_policy_changes": [write]}
        self.assertTrue(rollback.verify(known, before, after, "platform", publisher, applied, activity)
                        ["rollback_evidence_matched"])
        changed_peer = deepcopy(after)
        changed_peer["pair"]["routes"]["domain"]["policy_raw_sha256"] = "other"
        with self.assertRaisesRegex(ValueError, "exactly one gateway"):
            rollback.verify(known, before, changed_peer, "platform", publisher, applied, activity)
        with self.assertRaisesRegex(ValueError, "authorship"):
            rollback.verify(known, before, after, "platform", str(uuid4()), applied, activity)
        incomplete = activity | {"policy_resources": [resources["platform"]]}
        with self.assertRaisesRegex(ValueError, "coverage"):
            rollback.verify(known, before, after, "platform", publisher, applied, incomplete)
