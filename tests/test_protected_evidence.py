from datetime import datetime, timedelta, timezone
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_evidence
import protected_probe


class ProtectedEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.run = "eg-123456789abc"
        self.sources = {"gateway_logs": [], "traces": [], "catalog_logs": [], "records": []}
        now = datetime.now(timezone.utc)
        self.probe = {"run": self.run, "cases": [], "started": (now - timedelta(minutes=2)).isoformat(),
                      "finished": (now - timedelta(minutes=1)).isoformat()}
        for name, (outcome, status, subject) in protected_evidence.CASES.items():
            rid = None if name == "b_direct" else str(uuid4())
            cid = str(uuid4()) if subject else None
            self.probe["cases"].append({"case": name, "expected": outcome, "http": status,
                                        "gateway_request": rid, "catalog_call": cid, "verified_response": True})
            if rid:
                self.sources["gateway_logs"].append({"rid": rid, "http": status,
                                                     "backend": 200 if subject else 0, "sent_backend": bool(subject)})
            if subject:
                self.sources["traces"].append({"rid": rid, "outcome": "allow"})
                record = str(uuid4())
                self.sources["catalog_logs"].append({"gateway_request": rid, "catalog_call": cid,
                                                      "record_request": record, "outcome": outcome})
                self.sources["records"].append({"request_id": record, "subject": subject, "outcome": outcome})
            elif outcome == "deny_tool":
                self.sources["traces"].append({"rid": rid, "outcome": "unapproved_tool"})

    def test_catalog_to_records_positive_and_negative_links(self):
        links = protected_evidence.match(self.probe, **self.sources)
        self.assertEqual(len(links), 8)
        self.assertEqual(sum("records" in row for row in links), 4)
        self.assertTrue(next(row["direct_http_denial"] for row in links if row["case"] == "b_direct"))

    def test_refuses_ambiguous_join_wrong_subject_and_unknown_effect(self):
        for change in ("duplicate gateway", "wrong subject", "unmatched effect", "deny forwarded", "deny backend timeout"):
            with self.subTest(change=change), self.assertRaises(ValueError):
                sources = copy.deepcopy(self.sources)
                if change == "duplicate gateway":
                    sources["gateway_logs"].append(sources["gateway_logs"][0])
                elif change == "wrong subject":
                    sources["records"][1]["subject"] = "A"
                elif change == "unmatched effect":
                    sources["records"].append({"request_id": str(uuid4())})
                elif change == "deny forwarded":
                    sources["gateway_logs"][2]["backend"] = 200
                else:
                    sources["gateway_logs"][2]["sent_backend"] = True
                protected_evidence.match(self.probe, **sources)

    def test_queries_are_scoped_to_exact_run_and_request_ids(self):
        manifest = {"run": self.run, "subscription_id": str(uuid4())}
        queries = protected_evidence.queries(self.probe, manifest)
        for query in queries.values():
            self.assertIn(self.run, query)
            for case in self.probe["cases"]:
                if case["gateway_request"]:
                    self.assertIn(case["gateway_request"], query)
        self.assertNotIn("BackendRequestBody", queries["apim"])

    def test_probe_refuses_a_denial_that_exposes_the_synthetic_marker(self):
        now = datetime.now(timezone.utc)
        mocked = (401, str(uuid4()), {}, True, now, now)
        with patch("protected_probe.request", return_value=mocked):
            result = protected_probe.measure("no_token", "unused", None, {}, "deny_authentication")
        self.assertFalse(result["verified_response"])
        self.assertNotIn("synthetic", str(result))
