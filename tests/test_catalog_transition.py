from copy import deepcopy
from datetime import timedelta
import unittest
from uuid import uuid4

from catalog_journey import verify_journey
from catalog_release import document_hash
from catalog_transition import PHASES, verify
from lab_cost import timestamp
from scenario import utc
from test_catalog_journey import fixture_inputs


class CatalogTransitionTest(unittest.TestCase):
    def setUp(self):
        self.now = utc()
        self.reader = str(uuid4())
        base = fixture_inputs()
        original = base["release"]
        asset, = original["routes"]
        self.sources, self.journeys = {}, {}
        self.timeline = {"run": original["run"], "max_convergence_seconds": 10, "events": []}
        for phase, version, offset in zip(PHASES, ("1", "2", "1"), (180, 120, 60), strict=True):
            release = deepcopy(original)
            release["routes"][asset].update(
                apim_revision=version, deployment=f"pilot-v{version}", version=f"pilot-v{version}",
                definition="streamable", policy_sha256=version * 64, runtime_policy_revision=version * 16,
            )
            evidence = fixture_inputs(base["promotion"], release)
            self.sources[phase] = evidence
            applied = self.now - timedelta(seconds=offset)

            def at(seconds):
                return (applied + timedelta(seconds=seconds)).isoformat()

            review = evidence["catalog_review"]
            review["observed_at"] = at(4)
            review["verified"][0]["runtime_policy_revision"] = version * 16
            evidence["discovery"].update(reader_id=self.reader, observed_at=at(5), source_ref=f"portal/{phase}",
                                         version=f"pilot-v{version}", definition="streamable")
            binding = evidence["incident_binding"]
            binding.update(start=at(5), end=at(30))
            packet = evidence["incident_packet"]
            for i, attempt in enumerate(binding["attempts"]):
                begin = 6 + i * 5
                attempt.update(actor_id=self.reader, policy_revision=version * 16)
                packet["gateway"][i].update(actor_id=self.reader, policy_revision=version * 16, utc=at(begin + 1))
                packet["client"][i].update(sent_utc=at(begin), utc=at(begin + 3))
                packet["backend"][i]["utc"] = at(begin + 2)
            journey = verify_journey(**evidence)
            self.journeys[phase] = journey
            self.timeline["events"].append({
                "phase": phase, "apim_change_observed_at": applied.isoformat(), "change_evidence_ref": f"operator/{phase}",
                "release_sha256": journey["release_sha256"], "journey_sha256": document_hash(journey),
            })

    def test_reconstructs_upgrade_and_rollback_with_independent_request_ids(self):
        result = verify(self.timeline, self.journeys, self.now)
        self.assertEqual([row["catalog_version"] for row in result["phases"]], ["pilot-v1", "pilot-v2", "pilot-v1"])
        self.assertEqual([row["observed_convergence_seconds"] for row in result["phases"]], [4, 4, 4])
        self.assertEqual(result["findings"], [])
        self.assertFalse(result["azure_collection_performed"])

    def test_flags_convergence_beyond_the_approved_ceiling(self):
        result = verify(self.timeline | {"max_convergence_seconds": 3}, self.journeys, self.now)
        self.assertEqual(len(result["findings"]), 3)
        self.assertTrue(all(row["issue"] == "convergence_limit_exceeded" for row in result["findings"]))

    def test_refuses_reused_gateway_request_id_and_stale_convergence_observation(self):
        changed = deepcopy(self.journeys)
        changed["upgrade"]["authorized_probe"]["request_id"] = changed["initial"]["authorized_probe"]["request_id"]
        timeline = deepcopy(self.timeline)
        timeline["events"][1]["journey_sha256"] = document_hash(changed["upgrade"])
        with self.assertRaisesRegex(ValueError, "chronology or independent"):
            verify(timeline, changed, self.now)
        changed = deepcopy(self.journeys)
        changed["rollback"]["catalog_observed_at"] = self.journeys["initial"]["catalog_observed_at"]
        timeline = deepcopy(self.timeline)
        timeline["events"][2]["journey_sha256"] = document_hash(changed["rollback"])
        with self.assertRaisesRegex(ValueError, "chronology or independent"):
            verify(timeline, changed, self.now)

    def test_refuses_wrong_runtime_marker_and_discovered_definition(self):
        evidence = self.sources["upgrade"]
        evidence["incident_binding"]["attempts"][1]["policy_revision"] = "1" * 16
        with self.assertRaisesRegex(ValueError, "runtime policy marker"):
            verify_journey(**evidence)
        evidence["incident_binding"]["attempts"][1]["policy_revision"] = "2" * 16
        evidence["discovery"]["definition"] = "another"
        with self.assertRaisesRegex(ValueError, "runtime policy marker"):
            verify_journey(**evidence)
