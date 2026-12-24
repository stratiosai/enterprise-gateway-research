import copy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import federation


def ident(number):
    return str(UUID(int=number))


def fixture():
    binding = {
        "environment": "synthetic", "tenant_id": ident(1),
        "actors": {"reader": ident(2), "analyst": ident(3)},
        "gateways": {},
    }
    for index, route in enumerate(federation.GATEWAYS, 4):
        sub = ident(index)
        binding["gateways"][route] = {
            "subscription_id": sub,
            "resource_id": f"/subscriptions/{sub}/resourceGroups/rg-test/providers/Microsoft.ApiManagement/service/{route}",
            "policy_revision": "a" * 64, "counter_source": f"{route}/backend-logs",
            "audience": f"api://{route}",
            "connections": {
                client: {"client_id": ident(10 + i), "connection_ref": f"{route}/{client}"}
                for i, client in enumerate(federation.CLIENTS)
            },
        }
    plan = federation.make_plan(binding)
    bundle = {"environment": "synthetic", "attempts": [], "gateway": [], "backend": []}
    for index, (slot, case) in enumerate(plan["cases"].items(), 1):
        allowed = case["status"] == 200
        attempt = {key: case[key] for key in (
            "surface", "actor_id", "client_id", "connection_ref", "tool", "arguments_sha256", "status",
        )}
        attempt.update(slot=slot, primary=True, session_ref=f"session/{index}",
                       attempt_id=ident(100 + index), case_ref=ident(200 + index),
                       request_id=ident(300 + index), source_ref=f"client/{index}",
                       protocol_result="tool_result" if allowed else "tool_denied")
        decision = {key: case[key] for key in (
            "tenant_id", "subscription_id", "gateway_id", "actor_id", "client_id", "audience",
            "policy_revision", "role", "tool", "arguments_sha256", "status",
        )}
        decision.update(request_id=attempt["request_id"], case_ref=attempt["case_ref"], trace_id="f" * 32,
                        span_id=f"{index:016x}", forwarded=allowed, source_ref=f"apim/{index}",
                        decision="allow" if allowed else "deny_before_forward", timestamp="2026-12-19T18:00:00Z")
        counter = dict(request_id=attempt["request_id"], gateway_id=case["gateway_id"],
                       counter_source=case["counter_source"], calls=int(allowed), completed=int(allowed), source_ref=f"backend/{index}",
                       window_complete=True, window_start="2026-12-19T17:59:50Z", window_end="2026-12-19T18:01:20Z")
        for key, row in zip(("attempts", "gateway", "backend"), (attempt, decision, counter)):
            bundle[key].append(row)
    return binding, plan, bundle


class FederationTest(unittest.TestCase):
    def test_cli_matrix_reports_12_grants_and_6_denials(self):
        binding, plan, bundle = fixture()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            paths = {name: directory / f"{name}.json" for name in ("bindings", "bundle", "plan", "report")}
            for name, value in (("bindings", binding), ("bundle", bundle)):
                paths[name].write_text(json.dumps(value))
            base = [sys.executable, str(ROOT / "scripts/scenario.py"), "federation"]
            subprocess.run(base + ["plan", "--bindings", str(paths["bindings"]), "--out", str(paths["plan"])],
                           check=True, capture_output=True)
            written_plan = json.loads(paths["plan"].read_text())
            self.assertEqual(written_plan, plan | {
                "bindings_sha256": sha256(paths["bindings"].read_bytes()).hexdigest()
            })
            subprocess.run(base + ["verify", "--bindings", str(paths["bindings"]), "--bundle", str(paths["bundle"]),
                                   "--out", str(paths["report"])], check=True, capture_output=True)
            result = json.loads(paths["report"].read_text())
            self.assertEqual(result["bundle_sha256"], sha256(paths["bundle"].read_bytes()).hexdigest())
            self.assertEqual(result["bindings_sha256"], written_plan["bindings_sha256"])
        self.assertEqual((result["primary_grants"], result["primary_refusals"]), (12, 6))
        self.assertEqual(result["environment"], "synthetic")
        self.assertTrue(result["independent_source_review_required"])

    def test_incident_links_only_to_exact_primary_role_denial(self):
        from federation_review import verify_incident

        _, plan, bundle = fixture()
        target = next(row for row in bundle["gateway"] if row["status"] == 403)
        target["reason"] = "missing_analyst"
        self.assertEqual(federation.reconcile(plan, bundle)["primary_refusals"], 6)
        receipt = {"request": target["request_id"], "federated_denial": target.copy(),
                   "gateway_pre_forward_403": True, "actor_matched": True, "alert_source": "Microsoft Sentinel",
                   "independent_source_review_required": True, "snapshot_sha256": "b" * 64, "alert": ident(901),
                   "defender": {"provider_alert_matches": True, "actor_matched": True,
                                "service_source": "microsoftSentinel"}}
        self.assertTrue(verify_incident(bundle, receipt)["incident_link_verified"])
        with self.assertRaisesRegex(ValueError, "primary denied"):
            verify_incident(bundle, receipt | {"request": bundle["gateway"][0]["request_id"]})
        receipt["federated_denial"]["policy_revision"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "binding mismatch"):
            verify_incident(bundle, receipt)

    def test_surviving_client_requires_post_withdrawal_discovery_and_distinct_backend_verified_read(self):
        from federation_review import verify_surviving_client

        binding, plan, bundle = fixture()
        slot = "foundry/domain/reader-lookup"
        old = next(row for row in bundle["attempts"] if row["slot"] == slot)["request_id"]
        new, case = ident(812), ident(813)
        after = {key: [copy.deepcopy(next(row for row in bundle[key] if row["request_id"] == old))]
                 for key in ("attempts", "gateway", "backend")}
        for rows in after.values():
            rows[0].update(request_id=new, case_ref=case)
        after |= {"environment": "synthetic", "review_mode": "progress"}
        endpoint = "https://domain.example.com/hf-lab/mcp"
        sources = {"bindings": binding, "bundle": bundle, "post_withdrawal_bundle": after,
                   "catalog_retirement": {"retired_side": "platform", "workspace_id": "/test/catalog",
                                          "withdrawn_asset": "federation-platform", "preserved_endpoint": endpoint,
                                          "registration_pair_sha256": "e" * 64,
                                          "after_utc": "2026-12-19T17:58:59Z", "lease_expires_at": "2026-12-19T18:02:00Z"},
                   "post_withdrawal_discovery": {"catalog_retirement_sha256": "c" * 64,
                                                 "workspace_id": "/test/catalog", "reader_id": binding["actors"]["reader"],
                                                 "source_ref": "catalog-discovery", "observed_at": "2026-12-19T17:59:25Z",
                                                 "searched_assets": ["federation-platform", "federation-domain"],
                                                 "asset_endpoints": {"federation-domain": [endpoint]}},
                   "post_withdrawal_native": {"review_mode": "progress", "binding_sha256": "a" * 64,
                                              "bundle_sha256": "b" * 64, "pair_sha256": "e" * 64,
                                              "verified_primary_receipts": 1,
                                              "independent_source_review_required": True,
                                              "connections": {"domain/foundry": {"endpoint": endpoint}},
                                              "native": {slot: {"request_id": new, "invoked_utc": "2026-12-19T17:59:58Z"}}}}
        pins = {"bindings": "a" * 64, "post_withdrawal_bundle": "b" * 64,
                "catalog_retirement": "c" * 64, "post_withdrawal_discovery": "d" * 64}
        legacy = verify_surviving_client(sources, pins, plan)
        self.assertTrue(legacy["post_withdrawal_client_verified"])
        self.assertFalse(legacy["post_withdrawal_discovery_capture_verified"])
        discovery = sources["post_withdrawal_discovery"]
        discovery["capture_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "provide the pinned Reader"):
            verify_surviving_client(sources, pins, plan)

        capture = {"environment": "synthetic", "tenant_id": binding["tenant_id"],
                   "reader_id": binding["actors"]["reader"], "workspace_id": "/test/catalog",
                   "observations": [
                       {"asset": "federation-platform", "observed_at": "2026-12-19T17:59:10Z",
                        "source_ref": "platform-catalog-lookup", "lookup_status": "completed",
                        "advertised_endpoints": []},
                       {"asset": "federation-domain", "observed_at": discovery["observed_at"],
                        "source_ref": "domain-catalog-lookup", "lookup_status": "completed",
                        "advertised_endpoints": [endpoint]}]}
        sources["post_withdrawal_discovery_source"] = capture
        pins["post_withdrawal_discovery_source"] = "f" * 64
        self.assertFalse(verify_surviving_client(sources, pins, plan)["primary_native_pair_verified"])
        result = verify_surviving_client(sources | {"native_receipt": {"pair_sha256": "e" * 64}}, pins, plan)
        self.assertTrue(result["primary_native_pair_verified"])
        self.assertTrue(result["post_withdrawal_discovery_capture_verified"])
        self.assertTrue(result["post_withdrawal_pair_verified"])
        self.assertEqual(result["discovery_capture_sha256"], "f" * 64)

        with self.assertRaisesRegex(ValueError, "pinned source"):
            verify_surviving_client(sources, pins | {"post_withdrawal_discovery_source": "a" * 64}, plan)
        for edits in ({"lookup_status": "unauthorized"}, {"source_ref": after["gateway"][0]["source_ref"]},
                      {"observed_at": "2026-12-19T17:58:55Z"}, {"advertised_endpoints": [endpoint]}):
            changed = copy.deepcopy(capture)
            changed["observations"][0].update(edits)
            with self.subTest(edits=edits), self.assertRaisesRegex(ValueError, "must follow withdrawal"):
                verify_surviving_client(sources | {"post_withdrawal_discovery_source": changed}, pins, plan)
        with self.assertRaisesRegex(ValueError, "same reviewed federation handoff"):
            verify_surviving_client(sources | {"native_receipt": {"pair_sha256": "0" * 64}}, pins, plan)
        old_case = next(row for row in bundle["attempts"] if row["slot"] == slot)["case_ref"]
        after["attempts"][0]["case_ref"] = old_case
        with self.assertRaisesRegex(ValueError, "reused a pre-withdrawal request or case"):
            verify_surviving_client(sources, pins, plan)
        after["attempts"][0]["case_ref"] = case
        window_end = after["backend"][0]["window_end"]
        after["backend"][0]["window_end"] = "2026-12-19T18:03:00Z"
        with self.assertRaisesRegex(ValueError, "does not follow catalog discovery"):
            verify_surviving_client(sources, pins, plan)
        after["backend"][0]["window_end"] = window_end
        sources["post_withdrawal_native"]["native"][slot]["invoked_utc"] = "2026-12-19T17:59:20Z"
        with self.assertRaisesRegex(ValueError, "does not follow catalog discovery"):
            verify_surviving_client(sources, pins, plan)
        sources["post_withdrawal_discovery"]["asset_endpoints"]["federation-platform"] = ["https://old.example.com"]
        with self.assertRaisesRegex(ValueError, "client discovery differs"):
            verify_surviving_client(sources, pins, plan)

    def test_q20_candidate_keeps_normalized_rows_separate_from_native_acceptance(self):
        from federation_review import q20_candidate
        from verify import contract_sha256, contracts

        _, plan, bundle = fixture()
        report = federation.reconcile(plan, bundle) | {
            "native_primary_receipts": 0, "catalog_retirement_verified": True,
            "incident_link_verified": True, "source_sha256": {"bundle": "a" * 64},
        }
        draft = q20_candidate(report, plan, "eg-123456789abc", contract_sha256("Q20"))
        self.assertEqual(draft["normalized_matrix"]["unique_cases"], 18)
        self.assertIsNone(draft["observed"]["unique_cases"])
        self.assertEqual(draft["observed"]["catalog_sources"], 2)
        self.assertIsNone(draft["observed"]["independent_retirement"])
        self.assertEqual(draft["observed"]["incident_linked"], 1)
        self.assertEqual(draft["status"], "inconclusive")
        self.assertIn("live_source_evidence", draft["requires_review"])
        self.assertEqual(set(draft["observed"]), {key for key, _, _ in contracts()[0]["Q20"][2]})

    def test_q20_live_candidates_withhold_fixture_registration_metrics(self):
        from federation_review import q20_candidate
        from verify import contract_sha256

        _, plan, bundle = fixture()
        report = federation.reconcile(plan, bundle) | {
            "native_primary_receipts": 0, "catalog_retirement_verified": True, "incident_link_verified": True,
            "post_withdrawal_client_verified": True, "source_sha256": {"bundle": "a" * 64},
            "catalog_registration_source_mode": "fixture",
        }
        for environment in ("lab", "corporate"):
            with self.subTest(environment=environment):
                draft = q20_candidate(report, plan | {"environment": environment}, "eg-123456789abc",
                                      contract_sha256("Q20"))
                self.assertIsNone(draft["observed"]["catalog_sources"])
                self.assertIsNone(draft["observed"]["independent_retirement"])
                self.assertIn("live_catalog_registration_observation", draft["requires_review"])
        synthetic = q20_candidate(report, plan, "eg-123456789abc", contract_sha256("Q20"))
        self.assertEqual(synthetic["observed"]["catalog_sources"], 2)
        self.assertIn("live_source_evidence", synthetic["requires_review"])

    def test_q20_live_followup_needs_both_reader_capture_and_handoff(self):
        from federation_review import q20_candidate
        from verify import contract_sha256

        _, plan, bundle = fixture()
        report = federation.reconcile(plan, bundle) | {
            "native_primary_receipts": 0, "catalog_retirement_verified": True, "incident_link_verified": True,
            "post_withdrawal_client_verified": True, "source_sha256": {"bundle": "a" * 64},
        }
        plan["environment"] = "lab"
        args = (plan, "eg-123456789abc", contract_sha256("Q20"))
        draft = q20_candidate(report, *args)
        self.assertIsNone(draft["observed"]["independent_retirement"])
        self.assertIn("pinned_reader_discovery_and_gateway_handoff", draft["requires_review"])
        followup = report | {"post_withdrawal_discovery_capture_verified": True, "post_withdrawal_pair_verified": True}
        self.assertIsNone(q20_candidate(followup, *args)["observed"]["independent_retirement"])
        complete = followup | {"primary_native_pair_verified": True}
        draft = q20_candidate(complete, *args)
        self.assertEqual(draft["observed"]["independent_retirement"], 1)
        self.assertNotIn("pinned_reader_discovery_and_gateway_handoff", draft["requires_review"])
        self.assertEqual(draft["status"], "inconclusive")

    def test_requires_different_subscriptions_and_connection_references(self):
        binding, _, _ = fixture()
        binding["gateways"]["domain"] = copy.deepcopy(binding["gateways"]["platform"])
        with self.assertRaisesRegex(ValueError, "different subscriptions"):
            federation.make_plan(binding)
        binding, _, _ = fixture()
        clients = binding["gateways"]["platform"]["connections"]
        clients["studio"]["connection_ref"] = clients["foundry"]["connection_ref"]
        with self.assertRaisesRegex(ValueError, "distinct connection reference"):
            federation.make_plan(binding)

    def test_rejects_wrong_scope_wrong_role_and_crossed_case_reference(self):
        _, plan, original = fixture()
        for field, value in (("subscription_id", ident(5)), ("actor_id", ident(3)),
                             ("case_ref", ident(800)), ("policy_revision", "b" * 64),
                             ("audience", "api://domain")):
            with self.subTest(field=field):
                bundle = copy.deepcopy(original)
                bundle["gateway"][0][field] = value
                with self.assertRaisesRegex(ValueError, "mismatch"):
                    federation.reconcile(plan, bundle)

    def test_denial_needs_completed_window_and_zero_calls(self):
        _, plan, original = fixture()
        count = original["backend"][1]
        self.assertEqual(count["calls"], 0)
        for changes, message in (({"calls": 1}, "forwarded a forbidden tool"),
                                 ({"window_complete": False}, "window is incomplete")):
            with self.subTest(changes=changes):
                bundle = copy.deepcopy(original)
                bundle["backend"][1].update(changes)
                with self.assertRaisesRegex(ValueError, message):
                    federation.reconcile(plan, bundle)

    def test_retries_are_counted_and_cannot_replace_the_primary(self):
        _, plan, bundle = fixture()
        retry = bundle["attempts"][1] | {"attempt_id": ident(999), "request_id": None, "primary": False}
        bundle["attempts"].append(retry)
        result = federation.reconcile(plan, bundle)
        self.assertEqual(result["primary_refusals"], 6)
        self.assertEqual(result["unmatched_retries"], 1)
        self.assertEqual(result["status"], "primary_reconciled_with_retry_gaps")
        bundle["attempts"][1]["primary"] = False
        with self.assertRaisesRegex(ValueError, "one primary"):
            federation.reconcile(plan, bundle)

    def test_rejects_gateway_request_reuse_and_orphan_receipts(self):
        _, plan, bundle = fixture()
        duplicate = bundle["attempts"][0] | {"attempt_id": ident(998), "primary": False}
        bundle["attempts"].append(duplicate)
        with self.assertRaisesRegex(ValueError, "reused request identifiers"):
            federation.reconcile(plan, bundle)
        bundle["attempts"].pop()
        bundle["backend"].append(bundle["backend"][0] | {"request_id": ident(997)})
        with self.assertRaisesRegex(ValueError, "unassigned"):
            federation.reconcile(plan, bundle)
