"""Offline regression tests. Never use a tenant, real credentials or live APIs."""
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import collect
import demo
import index_run
import lab
import probe
import reconcile
import verify


RUN = "eg-123456789abc"


def uid():
    return str(uuid4())


class LocalTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name)
        self.c = dict(scope="lab", tenant=uid(), subscription=uid(), client=uid(), api=uid(),
                      run=RUN, start="2026-01-01T00:00:00Z", end="2026-01-01T01:00:00Z")

    def test_demo_closes_listeners_and_never_forwards_denials(self):
        original = demo.HTTPServer
        ports = []

        def listen(*a, **kw):
            server = original(*a, **kw)
            ports.append(server.server_port)
            return server

        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        with patch.object(demo, "HTTPServer", side_effect=listen), contextlib.redirect_stdout(io.StringIO()):
            output = demo.demo(self.path)
        self.assertEqual(len(set(ports)), 4)
        for port in ports:
            with socket.socket() as sock:
                sock.settimeout(1)
                self.assertNotEqual(sock.connect_ex(("127.0.0.1", port)), 0)
        events = (output / "events.jsonl").read_text()
        for field in ("Bearer ", "synthetic-record", "arguments", "Authorization"):
            self.assertNotIn(field, events)
        rows = [json.loads(line) for line in events.splitlines()]
        self.assertEqual((len(rows), len(set(e["trace"] for e in rows))), (64, 24))
        self.assertEqual([e["allowed"] for e in rows if e["layer"] == "data"], [True, False])
        denied = {e["trace"] for e in rows if e.get("decision") == "deny"}
        self.assertEqual(len(denied), 10)
        self.assertFalse(denied & {e["trace"] for e in rows if e["layer"] == "tool"})

    def test_contract_coverage_and_tamper_detection(self):
        mapping, count = verify.contracts()
        self.assertEqual(len(mapping), 23)
        self.assertGreaterEqual(count, 80)
        for q, (_, _, rules) in mapping.items():
            with self.subTest(question=q):
                ref = self.path / "sample.txt"
                ref.write_text("temporary test data")
                data = dict(question=q, scope="lab", run=RUN, status="measured", reviewer="test",
                            revision="test", utc=datetime.now(timezone.utc).isoformat(),
                            artifacts={ref.name: hashlib.sha256(ref.read_bytes()).hexdigest()},
                            observed={name: int(limit) for name, op, limit in rules})
                receipt = self.path / (q + ".json")
                receipt.write_text(json.dumps(data))
                self.assertEqual(verify.check(self.path, q, rules, "lab", RUN), "matched")
                with self.assertRaises(ValueError):
                    verify.check(self.path, q, rules, "corporate", RUN)
                ref.write_text("changed")
                with self.assertRaisesRegex(ValueError, "changed"):
                    verify.check(self.path, q, rules, "lab", RUN)
                ref.write_text("temporary test data")
                name, op, limit = rules[0]
                data["observed"][name] = 0 if op == ">=" else int(limit) + 1
                receipt.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, "outside"):
                    verify.check(self.path, q, rules, "lab", RUN)
                data["status"] = "unsupported"
                receipt.write_text(json.dumps(data))
                self.assertEqual(verify.check(self.path, q, rules, "lab", RUN), "unsupported")

    def test_missing_measurement_and_escape(self):
        rules = verify.contracts()[0]["Q02"][2]
        self.assertEqual(verify.check(self.path, "Q02", rules, "lab", RUN), "missing")
        receipt = self.path / "Q02.json"
        data = dict(question="Q02", scope="lab", run=RUN, status="measured", reviewer="x",
                    revision="test", utc="2026-01-01T00:00:00Z", artifacts={"../other.txt": "x"})
        receipt.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "artifact"):
            verify.check(self.path, "Q02", rules, "lab", RUN)

    def test_azure_boundaries(self):
        account = dict(state="Enabled", environmentName="AzureCloud",
                       tenantId=self.c["tenant"], id=self.c["subscription"])
        with patch.dict(os.environ, clear=True, LAB_TENANT=self.c["tenant"], LAB_SUBSCRIPTION=self.c["subscription"]), \
                patch.object(lab, "capture", return_value=json.dumps(account)):
            lab.target(self.c)
            for override in (dict(tenant=uid()), dict(subscription=uid()), dict(scope="corporate"),
                             dict(api=self.c["client"])):
                with self.assertRaises(ValueError):
                    lab.target({**self.c, **override})
            with patch.dict(os.environ, LAB_TENANT=uid()):
                with self.assertRaisesRegex(ValueError, "boundary"):
                    lab.target(self.c)
            with patch.dict(os.environ, ARM_CLIENT_ID=uid()):
                with self.assertRaisesRegex(ValueError, "overrides"):
                    lab.target(self.c)
        route = lab.phase_vars(self.c, RUN, "route-a")
        self.assertEqual(route["gateway_name"], RUN + "-apim")
        self.assertEqual(route["workspace_name"], RUN + "-logs")

    def test_collection_requires_bounded_utc_window(self):
        self.assertIn("Z", collect.window(self.c))
        for end in ("2026-01-01T02:00:01Z", "2026-01-01T00:00:00Z", "2026-01-01T01:00:01+01:00"):
            with self.assertRaises(ValueError):
                collect.window(dict(self.c, end=end))
        with self.assertRaises(ValueError):
            collect.window(dict(self.c, scope="corporate"))

    def test_graph_poll_pagination_and_projection(self):
        job = uid()
        url = "https://graph.microsoft.com/v1.0/security/auditLog/queries/" + job + "/records"
        entry = dict(id=uid(), operation="InvokeAgent", auditData={"TraceId": "match", "prompt": "sensitive"})
        results = [{"id": job}, {"status": "running"}, {"status": "succeeded"},
                   {"value": [entry], "@odata.nextLink": url + "?page=2"},
                   {"value": [dict(operation="unrelated")]}]
        with patch.object(collect, "graph", side_effect=results) as mock, patch.object(collect.time, "sleep"):
            rows = collect.audit(dict(self.c, user="test@example.org"), self.path)
        self.assertEqual(mock.call_count, 5)
        self.assertEqual([row["TraceId"] for row in rows], ["match"])
        self.assertNotIn("sensitive", json.dumps(rows))

    def test_graph_refuses_foreign_next_page(self):
        results = [{"id": uid()}, {"status": "succeeded"},
                   {"value": [], "@odata.nextLink": "https://example.invalid/api"}]
        with patch.object(collect, "graph", side_effect=results), self.assertRaises(collect.ServiceError):
            collect.audit(dict(self.c, user="test@example.org"), self.path)

    def test_graph_rejects_truncated_success(self):
        results = [{"id": uid()}, {"status": "succeeded", "isRecordCountLimitExceeded": True}]
        with patch.object(collect, "graph", side_effect=results), self.assertRaises(collect.ServiceError):
            collect.audit(dict(self.c, user="test@example.org"), self.path)

    def test_collection_continues_past_blocked_sources(self):
        c = dict(self.c, workspaces={"gateway": uid()}, requests=[uid()], agent="safe-agent", device="invalid")
        with patch.object(collect, "logs", side_effect=[[], [], collect.ReadFailure("permission_denied")]), \
                patch.object(collect, "hunt", side_effect=collect.ServiceError("Graph HTTP 403")), \
                patch.object(collect, "audit", return_value=[{"TraceId": uid()}]), \
                contextlib.redirect_stdout(io.StringIO()):
            data = collect.collect(c, collect.SOURCES, self.path)
        self.assertEqual(data, json.loads((self.path / "index.json").read_text()))
        states = {k: v["status"] for k, v in data["sources"].items()}
        self.assertEqual(states, {"azure-gateway": "no-match", "apim-gateway": "no-match",
                                  "lifecycle-gateway": "incomplete", "native-gateway": "incomplete",
                                  "sentinel": "incomplete", "agent": "incomplete", "network": "incomplete",
                                  "process": "incomplete", "endpoint": "incomplete", "purview": "candidate"})

    def test_probe_rejects_redirects_streams_and_wrong_rpc_id(self):
        for code, kind in [(302, "application/json"), (200, "text/event-stream"), (200, "application/json")]:
            conn = Mock()
            response = conn.getresponse.return_value
            response.status = code
            response.getheader.return_value = kind
            response.read.return_value = b'{"id":1234}'
            with patch.object(probe.http.client, "HTTPSConnection", return_value=conn), \
                    self.assertRaises(RuntimeError):
                probe.call("example.invalid", "test", "tools/call", {}, 2)
            conn.close.assert_called_once()

    def test_private_inventory_keeps_gaps_and_does_not_copy_payloads(self):
        batch = self.path / ("collection-" + uuid4().hex)
        batch.mkdir()
        manifest = dict(run=RUN, scope="lab", start=self.c["start"], end=self.c["end"],
                        sources={"agent": {"status": "candidate", "rows": 1},
                                 "purview": {"status": "incomplete"}})
        (batch / "index.json").write_text(json.dumps(manifest))
        (batch / "agent.json").write_text('[{"internal": "sensitive"}]')
        index = index_run.build(self.path, RUN)
        self.assertNotIn("sensitive", json.dumps(index))
        self.assertIn("purview", index["missing"])
        self.assertNotIn("agent", index["missing"])
        self.assertEqual(len(index["unresolved"]), 1)
        self.assertFalse(index["coverage_verified"])
        self.assertEqual(len(index["files"]), 2)
        (batch / "agent.json").write_text("[]")
        with self.assertRaisesRegex(ValueError, "count"):
            index_run.build(self.path, RUN)
            conn.request.assert_called_once()

    def test_gateway_match_requires_exact_role_span_and_no_denied_transport(self):
        cases, events, logs = [], [], []
        actor = uid()
        group = f"/subscriptions/{self.c['subscription']}/resourceGroups/rg-{RUN}/providers/"
        gateway = group + f"Microsoft.ApiManagement/service/{RUN}-apim"
        for tool, code in [("hf_repo_info", 200), ("hf_models_search", 403)]:
            rid, ref = uid(), uid()
            cases.append(dict(surface="protocol-harness", run=RUN, expected_role="reader", request=rid,
                              case=ref, tool=tool, http=code, protocol_error=False, client_validated=True))
            logs.append(dict(rid=rid, gateway=gateway, ResponseCode=code,
                             BackendResponseCode=200 if code == 200 else None))
            event = dict(rid=rid, Message="mcp.decision", caseRef=ref, gateway=gateway, tool=tool,
                         insights=group + f"Microsoft.Insights/components/{RUN}-insights", actor=actor,
                         client=self.c["client"], roles='["Mcp.Reader"]', method="tools/call",
                         policy="version", OperationId=uid(), ParentId=uid(), ResultCode=code)
            if code == 200:
                event.update(verdict="allow", reason="allowed", stage="allow_pre_forward")
                events.append(dict(event, Message="mcp.transport", transport="200"))
            else:
                event.update(verdict="deny", reason="missing_analyst", stage="deny_pre_forward")
            events.append(event)
        self.assertEqual(len(reconcile.match(self.c, RUN, cases, events, logs)), 2)
        for change in ({"roles": '["Mcp.Analyst"]'}, {"reason": "unknown_tool"}, {"ParentId": ""},
                       {"caseRef": uid()}, {"actor": uid()}, {"ResultCode": 200}, {"policy": "drift"}):
            with self.assertRaises(ValueError):
                reconcile.match(self.c, RUN, cases, events[:-1] + [dict(events[-1], **change)], logs)
        with self.assertRaises(ValueError):
            reconcile.match(self.c, RUN, cases, events + [dict(events[-1], Message="mcp.transport")], logs)
        with self.assertRaises(ValueError):
            reconcile.match(self.c, RUN, cases, events, logs + [logs[0]])
        logs[-1]["BackendResponseCode"] = 403
        with self.assertRaises(ValueError):
            reconcile.match(self.c, RUN, cases, events, logs)


if __name__ == "__main__":
    unittest.main()
