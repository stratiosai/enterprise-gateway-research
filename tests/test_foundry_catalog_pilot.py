from copy import deepcopy
from datetime import timedelta
import unittest
from uuid import uuid4

from catalog_release import document_hash
from foundry_catalog_pilot import prepare, verify
from lab_cost import timestamp
from scenario import utc
from test_catalog_journey import fixture_inputs


class FoundryCatalogPilotTest(unittest.TestCase):
    def setUp(self):
        sources = fixture_inputs()
        self.asset = sources["discovery"]["asset"]
        self.release = sources["release"]
        self.release["routes"][self.asset].update(
            version="pilot-v1", definition="streamable", runtime_policy_revision="b" * 64,
        )
        self.promotion = sources["promotion"]
        self.review = sources["catalog_review"]
        self.review["release_sha256"] = document_hash(self.release)
        self.review["verified"][0]["runtime_policy_revision"] = "b" * 64
        subscription = str(uuid4())
        project = (f"/subscriptions/{subscription}/resourceGroups/pilot/providers/Microsoft.CognitiveServices/"
                   "accounts/foundry/projects/governance")
        route = self.promotion["routes"][0]
        self.target = {
            "asset": self.asset, "excluded_asset": "unapproved-write-tool", "project_id": project,
            "project_subscription_id": subscription, "tenant_id": self.release["tenant_id"],
            "owner_review_ref": "pilot/change", "mode": "private_catalog_preview", "preview_approved": True,
            "connection_name": "catalog-oauth", "server_label": "catalog", "allowed_tool": "read_record",
            "oauth_client_id": route["authorization"]["clients"][0], "developer_id": sources["discovery"]["reader_id"],
            "approval_mode": "never",
        }
        self.preflight = {
            "center_id": self.release["workspace_id"].removesuffix("/workspaces/default"), "eligible_for_owner_review": True,
            "occupied_sources": 0, "projected_sources": 0, "source_mode": "fixture",
            "publication_mode": "curated", "tenant_id": self.release["tenant_id"],
        }
        self.pilot = prepare(self.promotion, self.release, self.review, self.preflight, self.target)
        runtime = {name: [rows[-1]] for name, rows in sources["incident_packet"].items()}
        decision = sources["incident_binding"] | {
            "release_sha256": document_hash(self.release), "attempts": sources["incident_binding"]["attempts"][1:],
        }
        before = sources["discovery"]["observed_at"]
        finished = (timestamp(runtime["client"][0]["utc"]) + timedelta(seconds=1)).isoformat()
        self.packet = {
            "pilot_sha256": document_hash(self.pilot), "source_mode": "fixture", "mode": self.target["mode"],
            "discovery": {key: self.pilot[key] for key in (
                "project_id", "center_id", "asset", "deployment_id", "version", "definition", "endpoint",
                "developer_id", "excluded_asset",
            )} | {"surface": "foundry_tools", "excluded_asset_visible": False, "observed_at": before, "source_ref": "foundry/search"},
            "excluded_asset_witness": {"asset": self.target["excluded_asset"], "exists": True,
                                       "center_id": self.preflight["center_id"] + "-restricted",
                                       "observed_at": before, "source_ref": "restricted-catalog/owner"},
            "connection": {
                "tool_configuration": self.pilot["tool_configuration"], "project_id": project, "auth_mode": "delegated",
                "oauth_client_id": self.pilot["oauth_client_id"], "audience": self.pilot["audience"],
                "scope": self.pilot["scope"], "target": self.pilot["endpoint"], "observed_at": before,
                "source_ref": "foundry/connection",
            },
            "native": {
                "call_type": "mcp_call", "status": "completed", "response_id": "resp_pilot",
                "tool_call_id": "mcp_pilot", "tool": "read_record", "server_label": "catalog", "project_id": project,
                "developer_id": self.target["developer_id"], "case_ref": decision["attempts"][0]["case_ref"],
                "finished_at": finished, "source_ref": "foundry/native",
            },
            "incident_binding": decision, "incident_packet": runtime,
        }

    def test_exact_private_asset_configuration_and_separate_gateway_call(self):
        receipt = verify(self.pilot, self.packet, utc())
        self.assertTrue(receipt["preview_discovery_evidence_matched"])
        self.assertFalse(receipt["preview_live_verified"])
        self.assertEqual(self.pilot["tool_configuration"]["allowed_tools"], ["read_record"])
        self.assertEqual(receipt["backend_calls"], 1)

    def test_refuses_wrong_version_visible_exclusion_and_empty_tool_list(self):
        for key, value in (("excluded_asset_visible", True), ("version", "different")):
            packet = deepcopy(self.packet)
            packet["discovery"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "tool discovery differs"):
                verify(self.pilot, packet, utc())
        packet = deepcopy(self.packet)
        packet["connection"]["tool_configuration"]["allowed_tools"] = []
        with self.assertRaisesRegex(ValueError, "Foundry connection differs"):
            verify(self.pilot, packet, utc())

    def test_requires_preview_approval_or_a_documented_portal_deferral(self):
        with self.assertRaisesRegex(ValueError, "owner must approve"):
            prepare(self.promotion, self.release, self.review, self.preflight, self.target | {"preview_approved": False})
        fallback = self.target | {"mode": "approved_portal_fallback", "preview_approved": False}
        with self.assertRaisesRegex(ValueError, "documented preview deferral"):
            prepare(self.promotion, self.release, self.review, self.preflight, fallback)
        pilot = prepare(self.promotion, self.release, self.review, self.preflight, fallback | {"preview_deferral_ref": "review/unavailable"})
        packet = deepcopy(self.packet)
        packet.update(mode=fallback["mode"], pilot_sha256=document_hash(pilot))
        packet["discovery"]["surface"] = "api_center_portal"
        result = verify(pilot, packet, utc())
        self.assertFalse(result["preview_discovery_evidence_matched"])
        self.assertEqual(result["mode"], "approved_portal_fallback")

    def test_refuses_exclusion_without_an_independent_positive_witness(self):
        packet = deepcopy(self.packet)
        packet["excluded_asset_witness"]["exists"] = False
        with self.assertRaisesRegex(ValueError, "positive witness"):
            verify(self.pilot, packet, utc())

    def test_refuses_a_restricted_sync_catalog_even_when_it_has_no_sources_yet(self):
        with self.assertRaisesRegex(ValueError, "exact curated release"):
            prepare(self.promotion, self.release, self.review,
                    self.preflight | {"publication_mode": "restricted_sync"}, self.target)

    def test_rejects_an_unreviewed_policy_marker_or_backend_count(self):
        packet = deepcopy(self.packet)
        packet["incident_binding"]["attempts"][0]["policy_revision"] = "c" * 64
        packet["incident_packet"]["gateway"][0]["policy_revision"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "did not join"):
            verify(self.pilot, packet, utc())
        packet = deepcopy(self.packet)
        packet["incident_packet"]["backend"][0]["calls"] = 2
        with self.assertRaisesRegex(ValueError, "did not reconcile"):
            verify(self.pilot, packet, utc())
