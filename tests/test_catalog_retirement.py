from copy import deepcopy
from datetime import timedelta
from hashlib import sha256
import unittest
from uuid import uuid4

from catalog_retirement import authorize, monitor
from catalog_release import document_hash
from scenario import utc


class CatalogRetirementTest(unittest.TestCase):
    def setUp(self):
        self.reference = utc() - timedelta(minutes=10)
        tenant, sub, actor, client = (str(uuid4()) for _ in range(4))
        run = "eg-123456789abc"
        center = f"/subscriptions/{sub}/resourceGroups/rg-{run}/providers/Microsoft.ApiCenter/services/{run}-inventory"
        workspace = center + "/workspaces/default"
        api = f"/subscriptions/{sub}/resourceGroups/rg-apim/providers/Microsoft.ApiManagement/service/shared/apis/catalog"
        deployment = workspace + "/apis/catalog-tools/deployments/approved"
        endpoint = "https://tools.example.com/catalog/mcp"
        policy = ("<policies><inbound><return-response><set-status code=\"403\" reason=\"Forbidden\" />"
                  "<set-body>AccessBlockedByGateway</set-body></return-response><base /></inbound>"
                  "<backend/><outbound/><on-error/></policies>")
        self.intent = {
            "deployment_performed": False, "previous_promotion_sha256": "a" * 64, "scope": {"service": "catalog"},
            "retiring_route": {"name": "tools", "kind": "mcp", "endpoint": endpoint, "backend": "team-catalog",
                               "tools": [{"name": "read_record"}]},
            "catalog_assets_to_withdraw": {"catalog-tools": {"endpoint": endpoint}},
        }
        self.release = {
            "promotion_sha256": "a" * 64, "workspace_id": workspace, "tenant_id": tenant, "run": run,
            "routes": {"catalog-tools": {"apim_api_id": api, "deployment": "approved", "apim_revision": "1",
                                         "policy_sha256": "b" * 64, "backend_id": "existing-backend"}},
        }
        self.publication = {
            "release_sha256": document_hash(self.release), "workspace": workspace, "run": run, "utc": self.at(0),
            "observation_source_mode": "fixture",
            "verified": [{"key": "catalog-tools", "source_api": api, "deployment": deployment,
                          "source_revision": "1", "policy_sha256": "b" * 64}],
        }
        common = {"source_api_id": api, "endpoint": endpoint, "actor_id": actor, "client_id": client,
                  "tool": "read_record", "session_sha256": sha256(b"synthetic session marker").hexdigest()}
        self.packet = {
            "intent_sha256": document_hash(self.intent), "release_sha256": document_hash(self.release),
            "tenant_id": tenant, "run": run, "source_mode": "fixture",
            "gateway_hold": {"resource": api + "/policies/policy", "xml": policy, "etag": '"held"', "utc": self.at(3),
                             "source_ref": "APIM configuration"},
            "backend_hold": {"run": run, "source_api_id": api, "backend_key": "team-catalog",
                             "backend_id": "existing-backend", "server": "catalog", "etag": '"backend-1"',
                             "rules": {"server": ["catalog"], "subject": [], "client": [], "tool": []},
                             "utc": self.at(4), "source_ref": "backend security state"},
            "session_before_hold": common | {"utc": self.at(2), "request_id": str(uuid4()),
                                             "http_status": 200, "backend_calls": 1, "source_ref": "allowed call"},
            "session_after_hold": common | {"utc": self.at(5), "request_id": str(uuid4()), "http_status": 403,
                                            "backend_calls": 0, "decision": "deny_before_forward",
                                            "backend_window_complete": True, "source_ref": "denied call"},
        }
        self.authority = authorize(self.intent, self.release, self.publication, self.packet, utc())
        self.change = {
            "authority_sha256": document_hash(self.authority), "source_mode": "fixture", "source_api_id": api,
            "deployment_id": deployment, "action": "delete_curated_deployment",
            "apim_readback_status": 404, "apim_readback_code": "ResourceNotFound",
            "gateway_suspension_maintained_until_removal": True, "backend_suspension_maintained_until_removal": True,
            "apim_readback_ref": "gateway removal journal", "catalog_removal_ref": "catalog delete journal",
            "apim_readback_utc": self.at(7), "catalog_removal_utc": self.at(8), "deadline_utc": self.at(60),
        }
        target = {"key": "catalog-tools", "endpoints": [endpoint], "deployments": [{"id": deployment, "state": "active"}]}
        survivor_base = workspace + "/apis/control/deployments/active"
        control = {"key": "control", "endpoints": ["https://tools.example.com/control"],
                   "deployments": [{"id": survivor_base, "state": "active"}]}
        self.before = {"workspace_id": workspace, "observed_at": self.at(6), "assets": [target, control]}

    def at(self, seconds):
        return (self.reference + timedelta(seconds=seconds)).isoformat()

    def sample(self, at, *, withdrawn=False):
        result = deepcopy(self.before)
        result["observed_at"] = self.at(at)
        if withdrawn:
            result["assets"][0].update(endpoints=[], deployments=[])
        return result

    def test_exact_holds_and_session_required_before_removal_review(self):
        self.assertTrue(self.authority["ready_for_owner_removal"])
        self.assertFalse(self.authority["route_removal_performed"])
        for category, field, value in (
            ("backend_hold", "rules", {"server": [], "subject": [], "tool": []}),
            ("session_after_hold", "backend_calls", 1),
            ("session_after_hold", "session_sha256", "f" * 64),
        ):
            with self.subTest(field=field):
                packet = deepcopy(self.packet)
                packet[category][field] = value
                with self.assertRaises(ValueError):
                    authorize(self.intent, self.release, self.publication, packet, utc())

    def test_reports_pending_overdue_and_breached_without_retrying_deletion(self):
        pending = monitor(self.authority, self.change, self.before, [self.sample(20)], self.reference + timedelta(seconds=25))
        self.assertEqual(pending["status"], "pending")
        self.assertIsNone(pending["alert_event"])
        overdue = monitor(self.authority, self.change, self.before, [self.sample(20)], utc())
        self.assertEqual(overdue["status"], "observation_overdue")
        breached = monitor(self.authority, self.change, self.before, [self.sample(60)], utc())
        self.assertEqual(breached["status"], "deadline_breached")
        self.assertEqual(breached["alert_event"]["event"], "catalog.withdrawal_review_required")
        self.assertFalse(breached["catalog_writes_performed"])

    def test_convergence_requires_exact_deployment_absence_and_surviving_discovery(self):
        change = self.change | {"surviving_discovery": {
            "asset": "control", "endpoint": "https://tools.example.com/control",
            "observed_at": self.at(24), "source_ref": "reader control",
        }}
        finished = monitor(self.authority, change, self.before, [self.sample(20, withdrawn=True)], utc())
        self.assertEqual(finished["status"], "converged")
        self.assertTrue(finished["surviving_discovery_verified"])
        self.assertEqual(finished["preserved_assets"], ["control"])
        late = monitor(self.authority, self.change, self.before, [self.sample(65, withdrawn=True)], utc())
        self.assertEqual(late["status"], "late_convergence")
        hidden = self.sample(20)
        hidden["assets"][0]["endpoints"] = []
        hidden["assets"][0]["deployments"][0]["state"] = "inactive"
        self.assertEqual(monitor(self.authority, self.change, self.before, [hidden], utc())["status"],
                         "unexpected_inventory_change")

    def test_unrelated_drift_and_source_unlink_are_never_confirmed(self):
        changed = self.sample(20, withdrawn=True)
        changed["assets"].pop()
        self.assertEqual(monitor(self.authority, self.change, self.before, [changed], utc())["status"],
                         "unexpected_inventory_change")
        orphan = self.sample(20, withdrawn=True)
        orphan["assets"].pop(0)
        self.assertEqual(monitor(self.authority, self.change, self.before, [orphan], utc())["status"],
                         "unexpected_inventory_change")
        with self.assertRaisesRegex(ValueError, "exact owner removal"):
            monitor(self.authority, self.change | {"action": "unlink_apim_source"}, self.before, [self.sample(20)], utc())
