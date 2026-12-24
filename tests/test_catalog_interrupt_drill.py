import tempfile
import unittest
from pathlib import Path

from catalog_interrupt_drill import SCENARIO, verify_drill
from scenario import checkpoint_once


class CatalogInterruptDrillTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name) / "eg-123456789abc"
        journal = self.directory / SCENARIO
        journal.mkdir(parents=True, mode=0o700)
        self.attempt = "a" * 32
        sources = {f"source-{index}.json": "b" * 64 for index in range(6)}
        self.marker = {"run": self.directory.name, "attempt": self.attempt, "source_sha256": sources,
                       "interrupted_at_utc": "2026-12-24T19:05:00Z"}
        self.progress = {"run": self.directory.name, "attempt": self.attempt, "steps": [
            {"mode": "apply", "script": "catalog_deployment_fixture.py", "operation": None, "outcome": "succeeded",
             "finished_utc": "2026-12-24T19:04:59Z"},
            {"mode": "resume", "script": "protected_stage.py", "operation": "cleanup", "outcome": "succeeded"},
        ]}
        self.closeout = {"teardown_verified": True, "teardown_intent_verified": True,
                         "budget_evidence": "scoped_readback", "indexed_files_verified": 6,
                         "resume_mode": "collected_saved_sources"}
        checkpoint_once(journal / "evidence.json", {"attempt": self.attempt, "sha256": sources})
        checkpoint_once(journal / "teardown.json", {"group_absent": True})
        checkpoint_once(journal / "resume-completed.json", {"attempt": self.attempt, "utc": "2026-12-24T19:05:01Z"})

    def verify(self):
        return verify_drill(self.directory, self.marker, self.progress, self.closeout)

    def test_accepts_the_original_index_and_cleanup_only_subprocess(self):
        result = self.verify()
        self.assertEqual(result["catalog_publications_replayed"], 0)
        self.assertEqual(result["original_source_files_verified"], 6)
        self.assertTrue(result["teardown_verified"])

    def test_refuses_any_replayed_catalog_publication(self):
        self.progress["steps"].append(self.progress["steps"][0] | {"mode": "resume"})
        with self.assertRaisesRegex(ValueError, "publication must run once"):
            self.verify()

    def test_refuses_changed_source_hash_or_a_reused_index_result(self):
        original = self.marker["source_sha256"]
        self.marker["source_sha256"] = original | {"source-0.json": "c" * 64}
        with self.assertRaisesRegex(ValueError, "pre-interruption sources"):
            self.verify()
        self.marker["source_sha256"] = original
        self.closeout["resume_mode"] = "reused_index"
        with self.assertRaisesRegex(ValueError, "rebuilt index"):
            self.verify()

    def test_refuses_out_of_order_interruption(self):
        self.marker["interrupted_at_utc"] = "2026-12-24T19:05:02Z"
        with self.assertRaisesRegex(ValueError, "between the original fixture"):
            self.verify()
