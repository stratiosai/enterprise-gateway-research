from datetime import timedelta
from copy import deepcopy
import unittest
from uuid import uuid4

from catalog_journey import verify_journey
from catalog_portal_review import CASES, DATA_READER, verify
from catalog_release import document_hash
from lab_cost import timestamp
from scenario import utc
from test_catalog_journey import fixture_inputs


class PortalReviewTest(unittest.TestCase):
    def setUp(self):
        sources = fixture_inputs()
        invoker = str(uuid4())
        sources["discovery"]["authorized_invoker_id"] = invoker
        sources["incident_binding"]["attempts"][1]["actor_id"] = invoker
        sources["incident_packet"]["gateway"][1]["actor_id"] = invoker
        self.journey = verify_journey(**sources)
        reader = self.journey["reader_id"]
        excluded = str(uuid4())
        center = self.journey["workspace_id"].removesuffix("/workspaces/default")
        portal = "https://lab.portal.eastus.azure-apicenter.ms"
        client, group = str(uuid4()), str(uuid4())
        start = timestamp(self.journey["discovery_observed_at"])
        self.binding = {
            "run": self.journey["run"], "tenant_id": self.journey["tenant_id"],
            "center_id": center, "location": "eastus", "portal_client_id": client, "reader_group_id": group,
            "deployment_id": self.journey["deployment_id"], "endpoint": self.journey["endpoint"],
            "subjects": {"excluded": excluded, "catalog_reader": reader, "invoker": invoker},
        }
        self.packet = {
            "binding_sha256": document_hash(self.binding), "journey_sha256": document_hash(self.journey),
            "tenant_id": self.journey["tenant_id"], "source_mode": "fixture", "starts_utc": start.isoformat(),
            "ends_utc": (start + timedelta(seconds=15)).isoformat(),
            "application": {"app_id": client, "sign_in_audience": "AzureADMyOrg", "spa_redirect_uris": [portal + "/"],
                            "other_redirect_uris": [], "has_credentials": False, "source_ref": "entra/registration"},
            "portal": {"origin": portal, "client_id": client, "auth_provider": "entra", "anonymous_access": False,
                       "published": True, "observed_at": start.isoformat(), "source_ref": "portal/settings"},
            "reader_assignment": {"scope": center, "principal_type": "Group", "principal_id": group,
                                  "role_definition_id": "/providers/Microsoft.Authorization/roleDefinitions/" + DATA_READER,
                                  "source_ref": "arm/role"},
            "browser_cases": [{
                "case": case, "outcome": result, "asset_count": count,
                "source_ref": self.journey["discovery_source_ref"] if case == "catalog_reader" else "browser/" + case,
                "subject_id": self.binding["subjects"].get(case), "portal_origin": portal, "observed_at": start.isoformat(),
                "endpoint": self.journey["endpoint"] if count else None,
                "deployment_id": self.journey["deployment_id"] if count else None,
            } for case, (result, count) in CASES.items()],
        }

    def test_joins_four_browser_cases_and_distinct_runtime_subjects(self):
        receipt = verify(self.binding, self.packet, self.journey, utc())
        self.assertEqual(len(receipt["browser_case_outcomes"]), 4)
        self.assertEqual(receipt["catalog_only_runtime_http"], 403)
        self.assertEqual(receipt["authorized_runtime_http"], 200)
        self.assertFalse(receipt["azure_collection_performed"])

    def test_rejects_anonymous_mode_inexact_redirect_and_broader_assignment(self):
        for section, field, value in (
            ("portal", "anonymous_access", True),
            ("application", "spa_redirect_uris", ["https://foreign.example.invalid/"]),
            ("reader_assignment", "scope", self.binding["center_id"].split("/providers/")[0]),
        ):
            with self.subTest(field=field):
                changed = deepcopy(self.packet)
                changed[section][field] = value
                with self.assertRaisesRegex(ValueError, "does not match"):
                    verify(self.binding, changed, self.journey, utc())

    def test_public_shell_cannot_pass_as_reader_or_replace_runtime_case(self):
        changed = deepcopy(self.packet)
        changed["browser_cases"][0]["endpoint"] = self.binding["endpoint"]
        with self.assertRaisesRegex(ValueError, "exposed"):
            verify(self.binding, changed, self.journey, utc())
        incorrect = self.journey | {"authorized_invoker_id": self.journey["reader_id"]}
        with self.assertRaisesRegex(ValueError, "runtime decisions"):
            verify(self.binding, self.packet | {"journey_sha256": document_hash(incorrect)}, incorrect, utc())
