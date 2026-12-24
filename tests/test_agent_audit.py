from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from agent_audit import audit_projection, reconcile
from agent_audit_review import bind_coverage, join_incident, prepare, summarize_coverage
from scenario import checkpoint_once, utc


class AgentAuditTests(unittest.TestCase):
    def setUp(self):
        principal, agent, tenant, client, request = [str(uuid4()) for _ in range(5)]
        gateway_id = (f"/subscriptions/{uuid4()}/resourceGroups/rg-lab"
                      "/providers/Microsoft.ApiManagement/service/lab-apim")
        now = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.case = {"request_id": request, "actor_id": principal, "agent_id": agent, "client_id": client,
                     "gateway_id": gateway_id, "audit_tool": "catalog.read_record", "apim_tool": "read_record",
                     "decision": "deny_before_forward"}
        self.binding = {"run": "eg-123456789abc", "tenant_id": tenant,
                        "start": (now - timedelta(seconds=10)).isoformat(),
                        "end": (now + timedelta(seconds=10)).isoformat(), "cases": [self.case]}
        self.gateway = {"request_id": request, "actor_id": principal, "client_id": client, "gateway_id": gateway_id,
                        "tenant_id": tenant, "tool": "read_record", "decision": "deny_before_forward",
                        "trace_id": "a" * 32, "span_id": "b" * 16, "http_parent_id": "d" * 16,
                        "timestamp": now.isoformat()}
        base = {"OrganizationId": tenant, "TraceId": "a" * 32, "ConversationId": "private-conversation",
                "createdDateTime": now.isoformat(), "AgentId": agent}
        self.audit = [
            base | {"id": str(uuid4()), "operation": "InvokeAgent", "OpId": "c" * 16, "TargetAgentId": agent,
                    "AgentId": "00000000-0000-0000-0000-000000000000", "UserKey": principal},
            base | {"id": str(uuid4()), "operation": "ExecuteToolBySDK", "OpId": "d" * 16, "ParentId": "c" * 16,
                    "UserKey": str(uuid4()), "ToolName": "catalog.read_record"},
            base | {"id": str(uuid4()), "operation": "InferenceCall", "OpId": "e" * 16, "ParentId": "c" * 16},
        ]

    def links(self, dependencies=()):
        return reconcile(self.binding, [self.gateway], self.audit, dependencies)["links"]

    def test_offline_review_pins_sources_and_preserves_contextual_gap(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            paths = {name: root / f"{name}.json" for name in ("binding", "gateway", "audit")}
            gateway = self.gateway | {"http_parent_id": None}
            for name, data in {"binding": self.binding, "gateway": {"gateway": [gateway]},
                               "audit": self.audit}.items():
                checkpoint_once(paths[name], data)
            args = SimpleNamespace(run="eg-778899aabbcc", expires_at=(utc() + timedelta(minutes=10)).isoformat(),
                                   dependencies=None, incident_binding=None, incident_packet=None, **paths)
            plan, ((_, review),) = prepare(args)
            result = review(root)
            self.assertEqual(result["source_sha256"], plan["source_sha256"])
            self.assertEqual(result["counts"], {"contextual": 1})
            self.assertEqual(result["matched_denials"], 0)
            self.assertFalse(result["technical_join_complete"])
            archived = {key: value for key, value in plan.items() if key != "plan_sha256"}
            with patch("local_scenario.utc", side_effect=AssertionError("replay must not open a new lease")):
                _, ((_, replay),) = prepare(args, archived=archived)
                self.assertEqual(replay(None), result)
                paths["audit"].write_text("[]")
                with self.assertRaisesRegex(ValueError, "sources differ from the archived approved plan"):
                    prepare(args, archived=archived)
            changed, _ = prepare(args)
            self.assertNotEqual(changed["plan_sha256"], plan["plan_sha256"])
            self.assertEqual(review(root), result)

    def test_offline_incident_join_requires_exact_gateway_and_independent_backend_window(self):
        case_ref = str(uuid4())
        run = self.binding["run"]
        gateway_id = self.gateway["gateway_id"].replace("rg-lab", f"rg-{run}").replace("lab-apim", f"{run}-apim")
        self.case["gateway_id"] = self.gateway["gateway_id"] = gateway_id
        outcome = {"run": run, "utc": self.gateway["timestamp"]}
        request = self.gateway["request_id"]
        edge = self.gateway | outcome | {"case_ref": case_ref, "policy_revision": "a" * 16,
                                        "source_ref": "gateway", "forwarded": False, "http_status": 403}
        plan = {"run": run, "gateway_id": gateway_id, "start": self.binding["start"], "end": self.binding["end"],
                "attempts": [self.case | {"case_ref": case_ref, "expected": "denied_before_forward",
                                          "tool": "read_record", "policy_revision": "a" * 16}]}
        backend = outcome | {"request_id": request, "source_ref": "records-ledger", "window_complete": True,
                             "calls": 0, "outcome": "not_invoked"}
        packet = {"gateway": [edge], "backend": [backend],
                  "client": [outcome | {"request_id": request, "case_ref": case_ref, "source_ref": "client",
                                        "http_status": 403, "protocol_result": "gateway_denied"}]}
        data = {"binding": self.binding, "gateway": {"gateway": [self.gateway]}, "audit": self.audit,
                "incident_binding": plan, "incident_packet": packet}
        report = reconcile(self.binding, [self.gateway], self.audit)
        self.assertTrue(join_incident(data, report)["reconciled"])
        backend["window_complete"] = False
        self.assertEqual(join_incident(data, report)["attempts"][0]["reason"], "backend_count_or_result_disagrees")
        backend["window_complete"] = True
        self.gateway["http_parent_id"] = None
        contextual = reconcile(self.binding, [self.gateway], self.audit)
        self.assertEqual(join_incident(data, contextual)["attempts"][0]["status"], "missing")
        edge["span_id"] = "f" * 16
        with self.assertRaisesRegex(ValueError, "disagrees with the audited APIM request"):
            join_incident(data, report)

    def test_combined_packet_refuses_cross_lane_and_retains_open_checks(self):
        from tenant_readiness import HANDOFFS

        tenant = self.binding["tenant_id"]
        regional_run, tenant_run = "eg-222222222222", "eg-333333333333"
        scope = {"lane": "lab", "tenant_id": tenant}
        fingerprints = {"regional_review": "a" * 64, "tenant_review": "b" * 64}
        required = {"independent_source_review_required": True}
        data = {"binding": self.binding | scope, "coverage_binding": scope | {
            "audit_run": self.binding["run"], "regional_run": regional_run, "tenant_run": tenant_run,
            "regional_review_sha256": fingerprints["regional_review"], "tenant_review_sha256": fingerprints["tenant_review"],
        }, "regional_review": scope | required | {
            "run": regional_run, "workspaces": 2, "scoped_queries": 1, "restricted_reader_refused": True,
            "retention_configuration_verified": True, "reviewed_export_matches_projection": True,
        }, "tenant_review": scope | required | {
            "run": tenant_run, "handoffs": {key: {"state": "owner_evidence_required"} for key in HANDOFFS},
            "grant_inventory_unknown": sorted(HANDOFFS), "unapproved_grants_observed": 0,
        }}
        bind_coverage(data, fingerprints)
        report = summarize_coverage(data, {"incident": {"counts": {"missing": 1}, "reconciled": False}})
        self.assertFalse(report["Q06"]["normalized_join_complete"])
        self.assertEqual(report["Q19"]["open_handoffs"], sorted(HANDOFFS))
        with self.assertRaisesRegex(ValueError, "pinned coverage receipt"):
            bind_coverage(data, fingerprints | {"regional_review": "c" * 64})
        data["tenant_review"]["lane"] = "corporate"
        with self.assertRaisesRegex(ValueError, "pinned coverage receipt"):
            bind_coverage(data, fingerprints)

    def dependency_chain(self):
        resource = (f"/subscriptions/{uuid4()}/resourceGroups/rg-lab"
                    "/providers/Microsoft.Insights/components/owned-agent")
        self.binding["dependency_resources"] = [resource]
        self.gateway["http_parent_id"] = "8" * 16
        base = {"_ResourceId": resource, "TimeGenerated": self.gateway["timestamp"],
                "OperationId": self.gateway["trace_id"]}
        return [base | {"Id": "8" * 16, "ParentId": "9" * 16},
                base | {"Id": "9" * 16, "ParentId": self.audit[1]["OpId"]}]

    def test_full_dependency_chain_matches_exact_attempt(self):
        dependencies = self.dependency_chain()
        link, = self.links(dependencies)
        self.assertEqual(link["status"], "matched")
        self.assertEqual(link["reason"], "apim_dependency_chain_reaches_tool_span")
        self.assertEqual(link["dependency_span_ids"], ["8" * 16, "9" * 16])
        self.assertEqual(self.links(dependencies[:1])[0]["status"], "contextual")
        dependencies[1]["OperationId"] = "f" * 32
        self.assertEqual(self.links(dependencies)[0]["status"], "contextual")

    def test_rejects_unapproved_dependencies_and_parent_conflicts(self):
        dependencies = self.dependency_chain()
        with self.assertRaisesRegex(ValueError, "outside the approved"):
            self.links([dependencies[0] | {"_ResourceId": "/unapproved"}])
        with self.assertRaisesRegex(ValueError, "outside the approved"):
            self.links([dependencies[0] | {"TimeGenerated": "2000-01-01T00:00:00Z"}])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.links(dependencies + dependencies[:1])
        dependencies[1]["ParentId"] = self.gateway["http_parent_id"]
        self.assertEqual(self.links(dependencies)[0]["reason"], "invalid_parent_chain")
        dependencies[1]["ParentId"] = self.audit[2]["OpId"]
        self.assertEqual(self.links(dependencies)[0]["reason"], "http_parent_does_not_resolve_to_expected_tool")

    def test_exact_link_uses_invocation_human_actor_not_tool_user(self):
        link, = self.links()
        self.assertEqual(link["status"], "matched")
        self.assertEqual(link["gateway_decision"], "deny_before_forward")
        self.assertEqual(len(link["inference_record_ids"]), 1)
        self.assertNotIn("private-conversation", str(link))
        self.assertNotIn(self.gateway["actor_id"], str(link))

    def test_no_apim_parent_does_not_credit_exact_match(self):
        self.gateway["http_parent_id"] = None
        self.assertEqual(self.links()[0]["status"], "contextual")
        self.audit.append(self.audit[1] | {"id": str(uuid4()), "OpId": "f" * 16})
        self.assertEqual(self.links()[0]["status"], "ambiguous")

    def test_same_trace_retries_use_distinct_tool_spans(self):
        retry = str(uuid4())
        self.binding["cases"].append(self.case | {"request_id": retry})
        retry_gateway = self.gateway | {"request_id": retry, "span_id": "f" * 16, "http_parent_id": "9" * 16}
        self.audit.append(self.audit[1] | {"id": str(uuid4()), "OpId": "9" * 16})
        summary = reconcile(self.binding, [self.gateway, retry_gateway], self.audit)
        self.assertEqual(summary["counts"], {"matched": 2})
        retry_gateway["http_parent_id"] = self.gateway["http_parent_id"]
        summary = reconcile(self.binding, [self.gateway, retry_gateway], self.audit)
        self.assertEqual(summary["counts"], {"ambiguous": 2})

    def test_refuses_parent_actor_conflict_and_wrong_tool_parent(self):
        pristine = deepcopy(self.audit)
        cases = ((0, "UserKey", str(uuid4()), "invocation_actor_agent_or_conversation_disagrees"),
                 (0, "ConversationId", "other", "invocation_actor_agent_or_conversation_disagrees"),
                 (1, "ParentId", "5" * 16, "tool_parent_invocation_not_evidenced"),
                 (1, "OrganizationId", str(uuid4()), "audit_boundary_disagrees"))
        for index, field, value, reason in cases:
            with self.subTest(field=field):
                self.audit = deepcopy(pristine)
                self.audit[index][field] = value
                self.assertEqual(self.links()[0]["reason"], reason)

    def test_records_incomplete_optional_inference_without_crediting_it(self):
        del self.audit[2]["OpId"]
        link, = self.links()
        self.assertEqual(link["status"], "matched")
        self.assertEqual(link["inference_record_ids"], [])
        self.assertEqual(link["incomplete_inference_records"], 1)

    def test_projection_supports_nested_inference_and_never_copies_payloads(self):
        source = {"operation": "InferenceCall", "id": str(uuid4()),
                  "auditData": {"dynamicProperties": {"CopilotEventData": {"TraceId": "a" * 32,
                                  "ConversationId": "test", "Prompt": "sensitive"},
                                "OpId": "4" * 16, "ClientIP": "192.0.2.10"}, "ToolArguments": "sensitive"}}
        row = audit_projection(source)
        self.assertEqual(row["TraceId"], "a" * 32)
        self.assertEqual(row["OpId"], "4" * 16)
        self.assertNotIn("sensitive", str(row))
        self.assertNotIn("ClientIP", str(row))
        source["auditData"]["TraceId"] = "b" * 32
        with self.assertRaisesRegex(ValueError, "conflicting audit TraceId"):
            audit_projection(source)
