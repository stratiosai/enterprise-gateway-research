from datetime import timedelta
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import federation_access as access


class FederationAccessTest(unittest.TestCase):
    def setUp(self):
        self.tenant = str(uuid4())
        self.subs = {side: str(uuid4()) for side in access.SIDES}
        self.binding = {"tenant_id": self.tenant, "routes": {
            side: {"subscription_id": self.subs[side], "run": f"eg-{index:012x}",
                   "release_principal": str(uuid4()), "investigator_principal": str(uuid4())}
            for index, side in enumerate(access.SIDES, 1)
        }}

    def test_rejects_reused_release_identity_before_any_read(self):
        platform, domain = (self.binding["routes"][side] for side in access.SIDES)
        domain["release_principal"] = platform["release_principal"]
        query = Mock()
        with self.assertRaisesRegex(ValueError, "separate release"):
            access.verify(self.binding, approved_tenant=self.tenant, approved=self.subs, query=query)
        query.assert_not_called()

    def test_cross_subscription_roles_are_evaluated_at_exact_route_scope(self):
        targets = access.scope_targets(self.binding, self.subs)
        owner = targets["platform"]["release_principal"]
        subscription = targets["platform"]["subscription"]
        scope = targets["platform"]["scopes"]["policy"]
        role_id = f"/subscriptions/{subscription}/providers/microsoft.authorization/roledefinitions/{uuid4()}"
        role = {"actions": ["Microsoft.ApiManagement/service/apis/policies/*"],
                "notActions": ["Microsoft.ApiManagement/service/apis/policies/delete"],
                "dataActions": [], "notDataActions": []}

        def query(*args):
            if args[:2] == ("account", "show"):
                return {"id": args[-1], "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
            self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
            url = urlsplit(args[4])
            self.assertEqual(url.netloc, "management.azure.com")
            self.assertIn(f"/subscriptions/{args[-1]}/", url.path)
            if url.path.endswith("/providers/Microsoft.ApiManagement"):
                return {"namespace": "Microsoft.ApiManagement", "registrationState": "Registered"}
            if url.path == role_id:
                return {"id": role_id, "properties": {"permissions": [role]}}
            filter_value = parse_qs(url.query)["$filter"][0]
            self.assertTrue(filter_value.startswith("atScope() and assignedTo("))
            if url.path.startswith(scope + "/") and owner in filter_value:
                return {"value": [{"properties": {"scope": scope, "roleDefinitionId": role_id, "principalId": owner}}]}
            return {"value": []}

        result = access.verify(self.binding, approved_tenant=self.tenant, approved=self.subs, query=query)
        self.assertEqual(result["access"]["platform.release.on.platform.policy"]["checks"],
                         {"publish": "unconditional_assignment", "delete": "no_visible_grant",
                          "delegate": "no_visible_grant"})
        self.assertEqual(result["access"]["platform.release.on.domain.policy"]["checks"]["publish"], "no_visible_grant")
        self.assertEqual(result["effective_permissions"], "requires_independent_live_probes")

    def test_permission_subtraction_is_local_to_its_role(self):
        action = "microsoft.apimanagement/service/apis/policies/write"
        self.assertFalse(access.grants({"actions": ["*"], "notActions": [action]}, "actions", action))
        self.assertTrue(access.grants({"actions": [action], "notActions": []}, "actions", action))

    def operation_fixture(self):
        now = access.utc()
        targets = access.scope_targets(self.binding, self.subs)
        observed = (now - timedelta(minutes=1)).isoformat()
        for side in access.SIDES:
            self.binding["routes"][side].update(policy_transition={"previous_sha256": "a" * 64,
                                                                   "proposed_sha256": "b" * 64},
                                                query_request_id=str(uuid4()))
        rows = []
        for actor in access.SIDES:
            for side in access.SIDES:
                own = actor == side
                for kind in ("policy", *access.QUERY_DENIALS):
                    job = "release" if kind == "policy" else "investigator"
                    row = {"operator_side": actor, "target_side": side, "kind": kind, "observed_utc": observed,
                           "principal_id": targets[actor][f"{job}_principal"], "target_id": targets[side]["scopes"][kind],
                           "correlation_id": str(uuid4()), "source_ref": f"{actor}/{side}/{kind}",
                           "status": 200 if own else 403}
                    if kind == "policy":
                        row.update(provider_code="Succeeded" if own else "AuthorizationFailed",
                                   before_sha256="a" * 64, after_sha256=("b" if own else "a") * 64)
                    else:
                        row.update(provider_code="Succeeded" if own else access.QUERY_DENIALS[kind],
                                   matched_rows=int(own), request_id=self.binding["routes"][side]["query_request_id"])
                    rows.append(row)
        return now, {"binding_sha256": "reviewed", "tenant_id": self.tenant,
                     "start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat(), "operations": rows}

    def test_effective_access_requires_exact_policy_mutation_and_independent_cross_scope_refusals(self):
        now, packet = self.operation_fixture()
        report = access.verify_operations(self.binding, "reviewed", self.subs, packet, now)
        self.assertEqual((report["local_policy_writes"], report["cross_scope_policy_denials"]), (2, 2))
        self.assertEqual((report["local_queries"], report["cross_scope_query_denials"]), (4, 4))
        negative = next(row for row in packet["operations"] if row["kind"] == "policy" and row["status"] == 403)
        negative["after_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "reviewed transition"):
            access.verify_operations(self.binding, "reviewed", self.subs, packet, now)
        negative["after_sha256"] = "a" * 64
        logs = next(row for row in packet["operations"] if row["kind"] == "workspace" and row["status"] == 403)
        logs.update(status=200, provider_code="Succeeded", matched_rows=0)
        with self.assertRaisesRegex(ValueError, "explicit cross-scope denial"):
            access.verify_operations(self.binding, "reviewed", self.subs, packet, now)

    def test_gateway_state_snapshots_require_distinct_lineages_and_exact_resources(self):
        targets = access.scope_targets(self.binding, self.subs)
        receipts = {}
        for side, binding in targets.items():
            scopes = binding["scopes"]
            managed = {"azurerm_api_management": scopes["policy"].split("/apis/")[0],
                       "azurerm_log_analytics_workspace": scopes["workspace"]}
            receipts[side] = ({"version": 4, "serial": 1, "lineage": str(uuid4()), "resources": [
                {"mode": "managed", "type": kind, "instances": [{"attributes": {"id": identifier}}]}
                for kind, identifier in managed.items()
            ]}, "digest")
        self.assertEqual(set(access.review_states(self.binding, self.subs, receipts)), set(access.SIDES))
        receipts["platform"][0]["lineage"] = receipts["domain"][0]["lineage"]
        with self.assertRaisesRegex(ValueError, "share a lineage"):
            access.review_states(self.binding, self.subs, receipts)
        receipts["platform"][0]["resources"].pop()
        with self.assertRaisesRegex(ValueError, "state ownership"):
            access.review_states(self.binding, self.subs, receipts)
