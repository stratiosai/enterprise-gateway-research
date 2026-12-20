import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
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
        self.sources["authority"] = {"tenant": str(uuid4()), "client": str(uuid4()),
                                     "gateway": self.run + "-apim", "revision": "a" * 16,
                                     "subjects": {"A": str(uuid4()), "B": str(uuid4())}}
        now = datetime.now(timezone.utc)
        self.stamp = now.isoformat()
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
                self.add_policy(rid, "allow", subject, status)
                record = str(uuid4())
                self.sources["catalog_logs"].append({"gateway_request": rid, "catalog_call": cid,
                                                      "record_request": record, "outcome": outcome})
                self.sources["records"].append({"request_id": record, "subject": subject, "outcome": outcome})
            elif outcome == "deny_tool":
                self.add_policy(rid, "unapproved_tool", "B", status)

    def add_policy(self, rid, outcome, subject, status):
        authority = self.sources["authority"]
        self.sources["traces"].append({"rid": rid, "outcome": outcome, "operation": uuid4().hex,
                                       "span": uuid4().hex[:16], "span_http": status, "event_utc": self.stamp,
                                       "ingestion_utc": self.stamp, "span_utc": self.stamp,
                                       "tenant_id": authority["tenant"], "client_id": authority["client"],
                                       "principal_id": authority["subjects"][subject], "gateway": authority["gateway"],
                                       "revision": authority["revision"]})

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

    def test_span_join_is_exact_and_preserves_status_only_cases(self):
        traces = self.sources["traces"]
        traces[1]["operation"] = traces[0]["operation"]
        links = protected_evidence.match(self.probe, **self.sources)
        indexed = {row["case"]: row for row in links}
        self.assertEqual(indexed["a_read"]["operation_id"], indexed["b_read"]["operation_id"])
        self.assertNotEqual(indexed["a_read"]["http_span_id"], indexed["b_read"]["http_span_id"])
        self.assertEqual(indexed["b_unapproved"]["subject"], "B")
        self.assertEqual(indexed["no_token"]["attribution"], "gateway_status_only")

    def test_refuses_duplicate_span_and_contradictory_signed_identity(self):
        for change in ("reused span", "duplicate row", "no matching span", "wrong status",
                       "wrong tenant", "wrong principal", "wrong policy"):
            with self.subTest(change=change), self.assertRaises(ValueError):
                sources = copy.deepcopy(self.sources)
                first, second = sources["traces"][:2]
                if change == "reused span":
                    second.update(operation=first["operation"], span=first["span"])
                elif change == "duplicate row":
                    sources["traces"].append(first)
                elif change == "no matching span":
                    first["span_utc"] = None
                elif change == "wrong status":
                    first["span_http"] = 500
                elif change == "wrong tenant":
                    first["tenant_id"] = str(uuid4())
                elif change == "wrong principal":
                    second["principal_id"] = first["principal_id"]
                elif change == "wrong policy":
                    first["revision"] = "c" * 16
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
        self.assertIn("join kind=leftouter requests on operation, span", queries["policy"])
        self.assertNotIn("join kind=innerunique", queries["policy"])
        self.assertNotIn("Url", queries["policy"])
        self.assertIn("Microsoft.App/containerApps/" + self.run + "-records", queries["application_spans"])

    def application_spans(self):
        links = protected_evidence.match(self.probe, **self.sources)
        spans = []
        for link in links:
            if "records" not in link:
                continue
            tool, obo, http, records = (uuid4().hex[:16] for _ in range(4))
            trace = {"trace_id": link["operation_id"]}
            spans.extend([
                trace | {"app": self.run + "-catalog", "name": "catalog.read_record", "kind": "SERVER",
                         "span_id": tool, "gateway_request": link["gateway"], "catalog_call": link["catalog"],
                         "record_request": link["records"], "outcome": link["outcome"]},
                trace | {"app": self.run + "-catalog", "name": "entra.obo_exchange", "kind": "CLIENT",
                         "span_id": obo, "parent": tool},
                trace | {"app": self.run + "-catalog", "name": "catalog.records_http", "kind": "CLIENT",
                         "span_id": http, "parent": tool, "record_request": link["records"]},
                trace | {"app": self.run + "-records", "name": "records.read", "kind": "SERVER",
                         "span_id": records, "parent": http, "record_request": link["records"], "outcome": link["outcome"]},
            ])
        return links, spans

    def test_application_spans_reject_unrelated_parent_and_mismatched_trace(self):
        links, spans = self.application_spans()
        attached = protected_evidence.attach_application_spans(links, spans, self.run)
        self.assertEqual(sum("application_spans" in row for row in attached), 4)
        for fields in ({"parent": uuid4().hex[:16]}, {"trace_id": uuid4().hex}, {"app": "other"}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "linked application span"):
                changed = copy.deepcopy(spans)
                changed[3].update(fields)
                protected_evidence.attach_application_spans(links, changed, self.run)

    def test_delayed_source_is_collected_again_without_changing_time_window(self):
        manifest = {"run": self.run, "subscription_id": str(uuid4())}
        sources = self.sources
        workspace = protected_evidence.rg_scope(manifest) + (
            f"/providers/Microsoft.OperationalInsights/workspaces/{self.run}-logs")
        _, application_spans = self.application_spans()
        responses = [
            {"id": workspace, "customerId": str(uuid4())},
            sources["gateway_logs"], [], sources["catalog_logs"], application_spans,
            sources["gateway_logs"], sources["traces"], sources["catalog_logs"], application_spans,
        ]
        with TemporaryDirectory() as temp:
            args = SimpleNamespace(run=self.run, output=Path(temp), attempts=2)
            with patch("protected_evidence.az", side_effect=responses) as read_azure, patch("protected_evidence.time.sleep"):
                links = protected_evidence.collect(args, manifest, self.probe, sources["records"], sources["authority"])
            self.assertEqual(len(links), 8)
            first, second = [json.loads((args.output / f"collection-{i}.json").read_text()) for i in (1, 2)]
            self.assertFalse(first["data"]["policy"])
            self.assertTrue(second["data"]["policy"])
            self.assertEqual(first["query_sha256"], second["query_sha256"])
            self.assertEqual(read_azure.call_args_list[2], read_azure.call_args_list[6])

    def test_probe_refuses_a_denial_that_exposes_the_synthetic_marker(self):
        now = datetime.now(timezone.utc)
        mocked = (401, str(uuid4()), {}, True, now, now)
        with patch("protected_probe.request", return_value=mocked):
            result = protected_probe.measure("no_token", "unused", None, {}, "deny_authentication")
        self.assertFalse(result["verified_response"])
        self.assertNotIn("synthetic", str(result))

    def test_probe_refuses_schema_drift_with_the_right_tool_name(self):
        now = datetime.now(timezone.utc)
        responses = [
            (200, None, {"result": {"protocolVersion": protected_probe.VERSION}}, False, now, now),
            (202, None, {}, False, now, now),
            (200, None, {"jsonrpc": "2.0", "result": {"tools": [
                {"name": "read_record", "inputSchema": {"type": "object"}},
            ]}}, False, now, now),
        ]
        with patch("protected_probe.request", side_effect=responses):
            with self.assertRaisesRegex(ValueError, "differs from the reviewed contract"):
                protected_probe.initialize("https://example.invalid/catalog/mcp", "test-token")
