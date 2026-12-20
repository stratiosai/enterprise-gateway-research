from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import agents
from tenant_preflight import ReadFailure
import verify_agent365_export as export


class AgentReadbackTest(unittest.TestCase):
    def setUp(self):
        self.caller = {"id": "12345678-1234-4123-8123-123456789abc", "accountEnabled": True}
        self.resource = {"id": "abcdef00-1234-4123-8123-123456789abc", "accountEnabled": True,
                         "appRoles": [{"value": agents.WRITE, "isEnabled": True, "allowedMemberTypes": ["Application"],
                                       "id": "12345678-1234-4123-8123-abcdef000000"}],
                         "oauth2PermissionScopes": [{"value": agents.WRITE, "isEnabled": True}]}

    def test_consumed_eligible_license_is_not_inferred_from_sku_presence(self):
        sku = {"skuPartNumber": "AGENT_365", "capabilityStatus": "Enabled", "consumedUnits": 0,
               "servicePlans": [{"servicePlanId": agents.AGENT_PLAN, "provisioningStatus": "Success"}]}
        fetch = Mock(return_value={"value": [sku]})
        self.assertEqual(agents.entitlement(fetch)["state"], "no_active_assignment_visible")
        sku["consumedUnits"] = 2
        self.assertEqual(agents.entitlement(fetch)["state"], "assignment_reported")

    def test_delegated_user_grant_is_distinct_from_tenant_admin_consent(self):
        grant = {"clientId": self.caller["id"], "resourceId": self.resource["id"],
                 "scope": agents.WRITE, "consentType": "Principal", "principalId": "known-user"}
        fetch = Mock(return_value={"value": [grant]})
        self.assertEqual(agents.permission_diff(fetch, "delegated", self.caller, self.resource)["state"],
                         "user_specific_grant_only")
        grant.update(consentType="AllPrincipals", principalId=None)
        self.assertEqual(agents.permission_diff(fetch, "delegated", self.caller, self.resource)["state"],
                         "required_grant_present")

    def test_standard_app_role_is_resource_specific(self):
        grant = {"resourceId": "other", "principalId": self.caller["id"],
                 "appRoleId": self.resource["appRoles"][0]["id"]}
        fetch = Mock(return_value={"value": [grant]})
        self.assertEqual(agents.permission_diff(fetch, "standard-s2s", self.caller, self.resource)["state"],
                         "required_grant_missing")
        grant["resourceId"] = self.resource["id"]
        self.assertEqual(agents.permission_diff(fetch, "standard-s2s", self.caller, self.resource)["state"],
                         "required_grant_present")

    def test_catalog_denial_is_not_empty_inventory(self):
        fetch = Mock(side_effect=ReadFailure("permission_denied"))
        self.assertEqual(agents.inspect(lambda: agents.catalog(fetch))["state"], "permission_denied")


class ExportReceiptTest(unittest.TestCase):
    def setUp(self):
        self.span = "0123456789abcdef"
        self.response = {"partialSuccess": {"rejectedSpans": 0}, "results": [
            {"spanId": self.span, "sinks": {"esp": {"status": "sent"}, "sentinel": {"status": "sent"}}},
        ]}

    def test_exact_destinations_are_verified_without_claiming_destination_readback(self):
        result = export.verify(200, self.response, [self.span], ["esp", "sentinel"])
        self.assertTrue(result["routing_accepted"])
        self.assertFalse(result["destination_readback_verified"])

    def test_http_200_and_zero_rejections_cannot_hide_unlicensed_sink(self):
        self.response["results"][0]["sinks"]["esp"] = {"status": "rejected", "reason": "tenant_not_licensed"}
        with self.assertRaisesRegex(ValueError, "tenant_not_licensed"):
            export.verify(200, self.response, [self.span], ["esp"])

    def test_missing_sink_or_wrong_span_fails(self):
        with self.assertRaisesRegex(ValueError, "missing_or_unknown"):
            export.verify(200, self.response, [self.span], ["flashpoint"])
        with self.assertRaisesRegex(ValueError, "expected span IDs"):
            export.verify(200, self.response, ["1111111111111111"], ["esp"])
