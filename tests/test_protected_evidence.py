import copy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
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
import protected_review
import protected_gateway_canary
import protected_pair
import protected_suspension
import protected_probe


class GatewayReadinessTest(unittest.TestCase):
    def test_waits_for_bound_challenge_and_refuses_anonymous_success(self):
        from datetime import timedelta
        from unittest.mock import Mock

        endpoint = "https://gateway.example.invalid/catalog/mcp"
        expiry = protected_probe.utc() + timedelta(minutes=2)
        send = Mock(side_effect=[
            (404, None, {}, False, None, None),
            (401, None, {}, False, None, None),
            (401, "fixture-gateway-request", {}, False, None, None),
        ])
        self.assertEqual(protected_probe.wait_for_gateway(endpoint, expiry, send=send, pause=lambda _: None), 401)
        self.assertTrue(all(call.args[1] is None for call in send.call_args_list))
        send = Mock(return_value=(200, None, {}, False, None, None))
        with self.assertRaisesRegex(ValueError, "accepted anonymous initialization"):
            protected_probe.wait_for_gateway(endpoint, expiry, send=send, pause=lambda _: None)
        send.assert_called_once()


class GatewayResourceCanaryTest(unittest.TestCase):
    def test_requires_exact_401_and_no_backend_contact(self):
        request_id = str(uuid4())
        row = {"rid": request_id, "http": 401, "backend": 0, "sent_backend": False}
        self.assertEqual(protected_gateway_canary.reconcile([row], request_id), row)
        encoded = row | {"sent_backend": "False", "http": "401", "backend": "0"}
        self.assertEqual(protected_gateway_canary.reconcile([encoded], request_id), encoded)
        for bad in ([], [row, row], [row | {"sent_backend": "True"}], [row | {"http": 403}],
                    [row | {"sent_backend": ""}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                protected_gateway_canary.reconcile(bad, request_id)


class ProtectedEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.prepare_sources("eg-123456789abc")

    def prepare_sources(self, run):
        self.run = run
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
                                       "revision": authority["revision"], "delegated_scopes": "Catalog.Invoke",
                                       "delegated_role": "Lab.Caller"})

    def test_catalog_to_records_positive_and_negative_links(self):
        links = protected_evidence.match(self.probe, **self.sources)
        self.assertEqual(len(links), 8)
        self.assertEqual(sum("records" in row for row in links), 4)
        self.assertTrue(next(row["direct_http_denial"] for row in links if row["case"] == "b_direct"))

    def test_live_cli_serialized_gateway_flags_preserve_allow_and_deny(self):
        expected = protected_evidence.match(self.probe, **self.sources)
        for row in self.sources["gateway_logs"]:
            for key in ("http", "backend", "sent_backend"):
                row[key] = str(row[key])
        self.assertEqual(protected_evidence.match(self.probe, **self.sources), expected)
        self.sources["gateway_logs"][0]["sent_backend"] = "1"
        with self.assertRaisesRegex(ValueError, "explicit backend forwarding flag"):
            protected_evidence.match(self.probe, **self.sources)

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

    def test_rejects_unmatched_rows_from_each_required_request_source(self):
        keys = {"gateway_logs": "rid", "traces": "rid", "catalog_logs": "gateway_request",
                "records": "request_id"}
        for source, key in keys.items():
            with self.subTest(source=source):
                payload = copy.deepcopy(self.sources)
                payload[source].append(payload[source][0] | {key: str(uuid4())})
                with self.assertRaisesRegex(ValueError, "unmatched"):
                    protected_evidence.match(self.probe, **payload)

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
        self.assertIn("['kind']=tostring(d['kind'])", queries["application_spans"])
        legacy_queries = protected_evidence.queries(self.probe, manifest, "synthetic-123")
        for source in ("catalog", "application_spans"):
            self.assertIn("isempty(_ResourceId)", legacy_queries[source])
            self.assertIn("EnvironmentName_s == 'synthetic-123'", legacy_queries[source])
        with self.assertRaisesRegex(ValueError, "invalid Container Apps environment label"):
            protected_evidence.queries(self.probe, manifest, "invalid'label")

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
                authority = sources["authority"] | {"environment_label": "synthetic-123"}
                links = protected_evidence.collect(args, manifest, self.probe, sources["records"], authority)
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

    def pair_lane(self, root, run_root, tenant, subjects, *, invalid=None):
        run = self.run
        authority = self.sources["authority"]
        authority.update(tenant=tenant, subjects=subjects, catalog_audience=str(uuid4()), records_audience=str(uuid4()))
        for row in self.sources["traces"]:
            label = next(key for key, oid in self.original_subjects.items() if oid == row["principal_id"])
            row.update(tenant_id=tenant, principal_id=subjects[label])
        for row in self.sources["records"]:
            row["utc"] = self.probe["started"]
        start = datetime.fromisoformat(self.probe["started"])
        self.probe["all_expected_responses"] = True
        for case in self.probe["cases"]:
            offset = 4 if invalid == "serial" and case["case"] == "b_concurrent" else 0
            case["started"] = (start + timedelta(seconds=offset)).isoformat()
            case["finished"] = (start + timedelta(seconds=offset + 2)).isoformat()
        records = {"run": run, "source": "azure-table", "events": self.sources["records"]}
        binding = {"run": run, "subscription_id": str(uuid4())}
        links, spans = self.application_spans()
        probe_id = uuid4().hex
        folder = f"protected-{probe_id}"
        join = f"{folder}/join-20261220T121212123456Z"
        store = root / run
        journal = run_root / run / "protected-read"
        journal.mkdir(parents=True)

        def write(path, value):
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(value).encode()
            path.write_bytes(payload)
            path.chmod(0o600)
            return sha256(payload).hexdigest()

        probe_name = f"{folder}/probe.json"
        records_name = "records-20261220T121212123456Z.json"
        files = {probe_name: write(store / probe_name, self.probe),
                 records_name: write(store / records_name, records)}
        for case in self.probe["cases"]:
            name = f"{folder}/{case['case']}.json"
            files[name] = write(store / name, case)
        data = {"apim": self.sources["gateway_logs"], "policy": self.sources["traces"],
                "catalog": self.sources["catalog_logs"], "application_spans": spans}
        query_hashes = {source: sha256(query.encode()).hexdigest()
                        for source, query in protected_evidence.queries(self.probe, binding, authority.get("environment_label", "")).items()}
        if invalid == "wrong scope":
            data["policy"][0]["delegated_scopes"] = "Another.Permission"
        workspace = protected_evidence.rg_scope(binding) + f"/providers/Microsoft.OperationalInsights/workspaces/{run}-logs"
        name = f"{join}/collection-1.json"
        files[name] = write(store / name, {"run": run, "utc": self.stamp, "workspace": workspace,
                                           "data": data, "errors": {}, "query_sha256": query_hashes})
        name = f"{join}/linked.json"
        files[name] = write(store / name, {
            **binding, "links": protected_evidence.attach_application_spans(links, spans, run), "authority": authority,
            "probe_sha256": files[probe_name], "records_sha256": files[records_name],
        })
        index = write(journal / "evidence.json", {"run": run, "attempt": probe_id, "sha256": files})
        deletion = write(journal / "teardown.json", {"group_absent": True, "state_empty": True, "utc": self.stamp})
        return binding | {"index_sha256": index, "teardown_sha256": deletion}

    def test_protected_pair_reconciles_two_raw_lanes_and_fails_closed(self):
        for invalid, message in (
            (None, None), ("wrong scope", "policy identity"), ("serial", "did not overlap"),
            ("same subscription", "separate subscriptions"), ("unreviewed", "reviewed digest"),
            ("different subject", "authority"), ("reused operation", "IDs were reused"),
        ):
            with self.subTest(invalid=invalid), TemporaryDirectory() as temp:
                evidence = Path(temp).resolve() / "evidence"
                runs = evidence.parent / "runs"
                tenant = str(uuid4())
                subjects = {label: str(uuid4()) for label in ("A", "B")}
                routes = {}
                for key, run in zip(protected_pair.ROUTES, ("eg-aaaaaaaaaaaa", "eg-bbbbbbbbbbbb"), strict=True):
                    self.prepare_sources(run)
                    self.original_subjects = self.sources["authority"]["subjects"]
                    if invalid == "reused operation":
                        self.sources["traces"][0]["operation"] = "7" * 32
                    local_subjects = subjects
                    if key == "domain" and invalid == "different subject":
                        local_subjects = subjects | {"B": str(uuid4())}
                    routes[key] = self.pair_lane(evidence, runs, tenant, local_subjects,
                                                 invalid=invalid if key == "domain" else None)
                if invalid == "same subscription":
                    routes["domain"]["subscription_id"] = routes["platform"]["subscription_id"]
                if invalid == "unreviewed":
                    routes["domain"]["index_sha256"] = "0" * 64
                approval = {"tenant_id": tenant, "subjects": subjects, "routes": routes}
                if message:
                    with self.assertRaisesRegex(ValueError, message):
                        protected_pair.verify(approval, evidence, runs)
                else:
                    receipt = protected_pair.verify(approval, evidence, runs)
                    self.assertEqual(receipt["primary_matrix_cases_added"], 0)
                    self.assertEqual(receipt["routes"]["domain"]["record_B"], "deny_record_acl")
                    self.assertEqual(receipt["routes"]["platform"]["overlap_microseconds"], 2_000_000)
                    self.assertIn("app_only", receipt["other_control_receipts_required"])

    def test_app_only_denial_requires_verified_workload_and_no_backend_arrival(self):
        authority = self.sources["authority"]
        fixture = {"client_id": str(uuid4()), "principal_id": str(uuid4())}
        audience = str(uuid4())
        authority.update(app_only=fixture, catalog_audience=audience)
        request_id = str(uuid4())
        projection = fixture | {"tenant_id": authority["tenant"], "audience": audience,
                                "role": "Probe.AppOnly", "delegated_scope_present": False}
        self.probe["cases"].append({"case": "app_only", "http": 401, "verified_response": True,
                                    "expected": "deny_app_only", "gateway_request": request_id,
                                    "catalog_call": None, "workload": projection})
        self.sources["gateway_logs"].append({"rid": request_id, "http": 401, "backend": 0, "sent_backend": False})
        result = protected_evidence.match(self.probe, **self.sources)
        self.assertEqual(result[-1]["attribution"], "signed_probe_token_and_gateway_status")
        for field, value in (("client_id", str(uuid4())), ("delegated_scope_present", True)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "signed workload identity"):
                changed = copy.deepcopy(self.probe)
                changed["cases"][-1]["workload"][field] = value
                protected_evidence.match(changed, **self.sources)
        self.sources["gateway_logs"][-1]["sent_backend"] = True
        with self.assertRaisesRegex(ValueError, "unexpected downstream"):
            protected_evidence.match(self.probe, **self.sources)

    def test_workload_projection_requires_app_role_without_user_scope(self):
        tenant, audience, client, principal = (str(uuid4()) for _ in range(4))
        identity = {"tenant_id": tenant, "catalog_app_id": audience}
        fixture = {"client_id": client, "principal_id": principal}
        claims = {"azp": client, "roles": ["Probe.AppOnly"], "idtyp": "app"}
        with patch("protected_probe.AccessTokens") as verifier:
            verifier.return_value.validated_claims.return_value = (principal, claims, "discarded")
            self.assertEqual(protected_probe.verify_workload_token(identity, fixture, "token")["role"], "Probe.AppOnly")
            verifier.assert_called_with(tenant, audience)
            for changed in ({"scp": "Catalog.Invoke"}, {"idtyp": "user"}, {"roles": ["Gateway.Forward"]}):
                with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "dedicated app-only"):
                    verifier.return_value.validated_claims.return_value = (principal, claims | changed, "discarded")
                    protected_probe.verify_workload_token(identity, fixture, "token")

    def test_scoped_suspension_rejects_a_stale_release_and_checks_five_minute_window(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        when = lambda seconds: now + timedelta(seconds=seconds)
        run, operator = self.run, str(uuid4())
        route = {"manifest": {"run": run}, "operator": operator, "opened": now}
        clean = {"server": [], "tool": [], "subject": [], "client": []}
        blocked = clean | {"tool": ["read_record"]}
        base = {"run": run, "operator_id": operator, "runtime_stage": "runtime",
                "observed_utc": when(1).isoformat(), "etag": "before", "rules": clean}
        hold = base | {"action": "block", "kind": "tool", "target": "read_record",
                       "observed_utc": when(6).isoformat(), "decision_utc": when(4).isoformat(),
                       "readback_utc": when(5).isoformat(), "previous_etag": "before", "etag": "held", "rules": blocked}
        release = hold | {"action": "release", "observed_utc": when(320).isoformat(),
                          "decision_utc": when(318).isoformat(), "readback_utc": when(319).isoformat(),
                          "previous_etag": "held", "etag": "released", "rules": clean}
        phases = {"baseline": (when(2), when(3), None), "held": (when(8), when(312), when(9)),
                  "restored": (when(321), when(322), None)}
        self.assertEqual(protected_suspension.reconcile(phases, base, hold, release, route), 5)
        with self.assertRaisesRegex(ValueError, "preserve"):
            protected_suspension.reconcile(phases, base, hold, release | {"previous_etag": "before"}, route)
        with self.assertRaisesRegex(ValueError, "five-minute"):
            protected_suspension.reconcile(phases | {"held": (when(8), when(312), when(311))},
                                           base, hold, release, route)

    def test_suspended_gateway_call_reaches_catalog_but_has_no_records_execution(self):
        authority = self.sources["authority"]
        rid = str(uuid4())
        self.add_policy(rid, "allow", "A", 403)
        case = {"case": "held", "expected": "deny_suspended", "http": 403, "verified_response": True,
                "gateway_request": rid, "catalog_call": None, "started": self.stamp, "finished": self.stamp}
        logs = {"apim": [{"rid": rid, "http": 403, "backend": 403, "sent_backend": True, "event_utc": self.stamp}],
                "policy": self.sources["traces"][-1:], "application_spans": [],
                "catalog": [{"gateway_request": rid, "outcome": "deny_suspended", "catalog_call": "",
                             "record_request": ""}]}
        result = protected_suspension.runtime_links([case], logs, [], authority, self.run)
        self.assertEqual(result[0]["outcome"], "deny_suspended")
        logs["catalog"][0]["record_request"] = str(uuid4())
        with self.assertRaisesRegex(ValueError, "reached Records"):
            protected_suspension.runtime_links([case], logs, [], authority, self.run)

class DelegationReviewCandidateTest(unittest.TestCase):
    def test_telemetry_plan_reports_cache_or_capture_without_claiming_a_live_measurement(self):
        revision = "abc123"
        diagnostics = {side: [{"body_bytes": 0, "headers_to_log": None}]
                       for side in ("frontend_request", "frontend_response", "backend_request", "backend_response")}
        diagnostics["log_client_ip"] = False
        policy = {"xml_content": '<policies><inbound><metadata name="policy_revision" value="abc123" /></inbound></policies>'}
        plan = {"resource_changes": [
            {"mode": "managed", "address": "azurerm_api_management_api_policy.catalog[0]",
             "change": {"actions": ["create"], "after": policy}},
            {"mode": "managed", "address": "azurerm_api_management_api_diagnostic.catalog[0]",
             "change": {"actions": ["create"], "after": diagnostics}},
        ]}
        result = protected_review.inspect_saved_telemetry_plan(plan, revision)
        self.assertEqual(result["catalog_policy_cache_elements"], [])
        self.assertTrue(result["planned_catalog_body_and_header_capture_disabled"])
        policy["xml_content"] = policy["xml_content"].replace("</inbound>", "<cache-lookup /></inbound>")
        diagnostics["backend_response"][0]["body_bytes"] = 512
        result = protected_review.inspect_saved_telemetry_plan(plan, revision)
        self.assertEqual(result["catalog_policy_cache_elements"], ["cache-lookup"])
        self.assertFalse(result["planned_catalog_body_and_header_capture_disabled"])
        with self.assertRaisesRegex(ValueError, "policy revision"):
            protected_review.inspect_saved_telemetry_plan(plan, "different")

    def test_candidate_requires_equal_discovery_and_leaves_leakage_unmeasured(self):
        run, attempt = "eg-123456789abc", "c" * 32
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            member = f"protected-{attempt}/tool-schemas.json"
            schemas = root / run / member
            schemas.parent.mkdir(parents=True, mode=0o700)
            index = root / "evidence.json"
            gateway = f"https://{run}-apim.azure-api.net/catalog/mcp"
            summary = {"run": run, "teardown_sha256": "a" * 64, "authorization_policy_revision": "fixture",
                       "assertions": {
                           "a_read": {"http": 200, "outcome": "allow", "backend": "records_decision",
                                      "attribution": "signed_caller_policy_span"},
                           "b_read": {"http": 200, "outcome": "deny_record_acl", "backend": "records_decision",
                                      "attribution": "signed_caller_policy_span"},
                           "b_wrong_audience": {"http": 401, "outcome": "deny_audience", "backend": "not_forwarded",
                                                "attribution": "gateway_status_only"},
                       }}

            def review(digest_for_b):
                schemas.write_text(json.dumps({"run": run, "endpoint": gateway, "tool_schemas": {
                    "A": {"read_record": {"schema_sha256": "b" * 64}},
                    "B": {"read_record": {"schema_sha256": digest_for_b}},
                }}))
                schemas.chmod(0o600)
                index.write_text(json.dumps({"run": run, "attempt": attempt,
                                             "sha256": {member: sha256(schemas.read_bytes()).hexdigest()}}))
                index.chmod(0o600)
                return protected_review.delegation_candidate(
                    summary | {"index_sha256": sha256(index.read_bytes()).hexdigest()}, root, index)

            receipt = review("b" * 64)
            self.assertEqual(receipt["status"], "inconclusive")
            self.assertEqual(receipt["observed"],
                             {"permitted": 1, "record_denied": 1, "wrong_audience_denied": 1, "leaks": None})
            with self.assertRaisesRegex(ValueError, "same reviewed read tool"):
                review("d" * 64)
