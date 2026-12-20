from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tenant_preflight as preflight


class TenantPreflightTest(unittest.TestCase):
    def setUp(self):
        self.sub = "11111111-1111-1111-1111-111111111111"
        self.other = "22222222-2222-2222-2222-222222222222"
        self.tenant = "33333333-3333-3333-3333-333333333333"
        self.workspace = (f"/subscriptions/{self.sub}/resourceGroups/soc"
                          "/providers/Microsoft.OperationalInsights/workspaces/approved-soc")

    def test_workspace_must_be_in_bound_subscription(self):
        with self.assertRaisesRegex(ValueError, "within a bound subscription"):
            preflight.validate_targets(self.tenant, [self.other], [self.workspace])

    def test_wrong_tenant_does_not_issue_inventory_requests(self):
        query = Mock(return_value={"id": self.sub, "tenantId": self.other, "state": "Enabled",
                                   "environmentName": "AzureCloud"})
        with self.assertRaisesRegex(ValueError, "does not match"):
            preflight.inventory(self.tenant, [self.sub], [], [], query, True)
        query.assert_called_once_with("account", "show", "--subscription", self.sub)

    def test_pagination_rejects_changed_path_before_request(self):
        url = f"{preflight.GRAPH}/subscribedSkus"
        fetch = Mock(return_value={"value": [], "@odata.nextLink": f"{preflight.GRAPH}/users"})
        result = preflight.collection(fetch, url, preflight.service_plans)
        self.assertEqual(result, {"state": "unexpected_pagination"})
        fetch.assert_called_once_with(url)

    def test_different_failure_states_do_not_look_like_an_empty_inventory(self):
        url = f"{preflight.GRAPH}/subscribedSkus"
        fetch = Mock(return_value={"value": []})
        self.assertEqual(preflight.collection(fetch, url, preflight.service_plans),
                         {"state": "empty_inventory", "plans": []})
        for code, state in (
            ("Authorization_RequestDenied", "permission_denied"),
            ("LicenseRequired", "license_required"),
            ("InvalidApiVersionParameter", "unsupported_request"),
            ("Request_ResourceNotFound", "target_unavailable"),
            ("Subscription Not Registered", "provider_not_registered"),
        ):
            fetch.side_effect = preflight.ReadFailure(preflight.error_state(f'{{"code":"{code}"}}'))
            self.assertEqual(preflight.collection(fetch, url, preflight.service_plans), {"state": state})

    def test_scoped_connector_inventory_reports_metadata_without_settings(self):
        def query(*args):
            if args[:2] == ("account", "show"):
                return {"id": self.sub, "tenantId": self.tenant, "state": "Enabled",
                        "environmentName": "AzureCloud"}
            self.assertEqual(args[0:3], ("rest", "--method", "get"))
            self.assertEqual(args[5:], ("--subscription", self.sub))
            if args[4].endswith("api-version=2023-09-01"):
                return {"id": self.workspace, "location": "eastus", "properties": {"retentionInDays": 30}}
            if "/dataConnectors?" in args[4]:
                return {"value": [{"kind": "Office365", "properties": {"tenantId": self.tenant}}]}
            return {"value": []}

        report = preflight.inventory(self.tenant, [self.sub], [self.workspace], [], query, False)
        self.assertEqual(report["sentinel"][0]["workspace"]["region"], "eastus")
        self.assertEqual(report["sentinel"][0]["connectors"],
                         {"state": "inventory_read", "connector_kinds": ["Office365"], "count": 1})
        self.assertNotIn(self.tenant, str(report))
        self.assertEqual(report["agent365"]["state"], "owner_evidence_required")
