from copy import deepcopy
from datetime import timedelta
import unittest
from uuid import uuid4

from scenario import utc
from verify_sse_path import verify

SAFE_XML = """<policies>
<inbound><set-variable name="tool" value="@(context.Request.Body.As&lt;JObject&gt;(preserveContent: true))" /></inbound>
<backend><forward-request timeout="45" buffer-response="false" /></backend>
<outbound><set-header name="Cache-Control" exists-action="override"><value>no-store</value></set-header></outbound>
<on-error />
</policies>"""


class VerifySsePathTest(unittest.TestCase):
    def setUp(self):
        sub = str(uuid4())
        prefix = f"/subscriptions/{sub}/resourceGroups/lab/providers"
        gateway = prefix + "/Microsoft.Network/applicationGateways/edge"
        apim = prefix + "/Microsoft.ApiManagement/service/platform-apim"
        api = apim + "/apis/catalog"
        runtime = prefix + "/Microsoft.App/containerApps/catalog"
        waf = prefix + "/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/employee"
        diagnostic = api + "/diagnostics/applicationinsights"
        dns_name = "platform-apim.azure-api.net"
        listener = gateway + "/httpListeners/employee-private"
        backend_settings = gateway + "/backendHttpSettingsCollection/platform"
        backend_pool = gateway + "/backendAddressPools/platform"
        front_door = prefix + "/Microsoft.Cdn/profiles/web-edge/afdEndpoints/public"
        self.sse_route = {
            "api_id": api, "operation": "invoke", "transports": ["streamable-http-json", "streamable-http-sse"],
            "hops": [{"kind": kind, "resource_id": identifier} for kind, identifier in (
                ("application_gateway", gateway), ("api_management", apim), ("runtime", runtime),
            )],
            "edge": {"waf_id": waf, "listener_id": listener, "listener_host": "employee.example.com"},
            "effective_diagnostic_ids": [diagnostic],
        }
        other_route = {"api_id": api, "operation": "metadata", "transports": ["json"],
                       "hops": [{"kind": "front_door", "resource_id": front_door}, *self.sse_route["hops"][1:]]}
        self.binding = {"run": "eg-123456789abc", "tenant_id": str(uuid4()), "routes": [self.sse_route, other_route]}
        self.digest = "a" * 64
        now = utc()
        observed = (now - timedelta(minutes=1)).isoformat()
        self.sse_observation = deepcopy(self.sse_route) | {
            "source_ref": "private/readbacks/employee", "observed_utc": observed,
            "apim": {"id": apim, "sku": {"name": "StandardV2"}, "properties": {
                "provisioningState": "Succeeded", "gatewayUrl": "https://" + dns_name, "publicNetworkAccess": "Disabled",
            }},
            "policy_scope": api + "/operations/invoke", "effective_policy_xml": SAFE_XML,
            "gateway": {"id": gateway, "properties": {
                "provisioningState": "Succeeded", "sku": {"tier": "WAF_v2"},
                "globalConfiguration": {"enableRequestBuffering": True, "enableResponseBuffering": False},
                "httpListeners": [{"id": listener, "properties": {
                    "protocol": "Https", "requireServerNameIndication": True, "hostName": "employee.example.com",
                    "firewallPolicy": {"id": waf},
                }}],
                "requestRoutingRules": [{"properties": {
                    "httpListener": {"id": listener}, "backendHttpSettings": {"id": backend_settings},
                    "backendAddressPool": {"id": backend_pool}, "ruleType": "Basic",
                }}],
                "backendHttpSettingsCollection": [{"id": backend_settings, "properties": {
                    "protocol": "Https", "port": 443, "hostName": dns_name, "sniName": dns_name,
                    "validateSNI": True, "validateCertChainAndExpiry": True,
                }}],
                "backendAddressPools": [{"id": backend_pool, "properties": {"backendAddresses": [{"fqdn": dns_name}]}}],
            }},
            "waf": {"id": waf, "properties": {"policySettings": {
                "state": "Enabled", "mode": "Prevention", "requestBodyCheck": True,
            }}},
            "diagnostics": [{"id": diagnostic, "properties": {
                stage: {direction: {"body": {"bytes": 0}} for direction in ("request", "response")}
                for stage in ("frontend", "backend")
            }}],
        }
        self.packet = {
            "source_mode": "fixture", "run": self.binding["run"], "tenant_id": self.binding["tenant_id"],
            "binding_sha256": self.digest, "starts_utc": (now - timedelta(minutes=2)).isoformat(), "ends_utc": now.isoformat(),
            "routes": [self.sse_observation,
                       deepcopy(other_route) | {"source_ref": "private/readbacks/metadata", "observed_utc": observed}],
        }

    def verify(self):
        return verify(self.binding, self.digest, self.packet, utc())

    def test_verifies_settings_without_crediting_live_delivery(self):
        result = self.verify()
        self.assertEqual(result["sse_operations_with_verified_settings"], [self.sse_observation["policy_scope"].lower()])
        self.assertEqual(len(result["other_operations_inventoried"]), 1)
        self.assertFalse(result["stream_delivery_verified"])
        self.assertFalse(result["azure_operations_performed"])

    def test_rejects_front_door_on_sse_even_if_it_appears_in_the_binding(self):
        for route in (self.sse_route, self.sse_observation):
            route["hops"].insert(0, self.binding["routes"][1]["hops"][0])
        with self.assertRaisesRegex(ValueError, "no Front Door"):
            self.verify()

    def test_rejects_buffered_or_ineffective_gateway_controls(self):
        gateway = self.sse_observation["gateway"]["properties"]
        gateway["globalConfiguration"]["enableResponseBuffering"] = True
        with self.assertRaisesRegex(ValueError, "unbuffered responses"):
            self.verify()
        gateway["globalConfiguration"]["enableResponseBuffering"] = False
        self.sse_observation["waf"]["properties"]["policySettings"]["requestBodyCheck"] = False
        with self.assertRaisesRegex(ValueError, "Prevention mode"):
            self.verify()
        self.sse_observation["waf"]["properties"]["policySettings"]["requestBodyCheck"] = True
        gateway["backendHttpSettingsCollection"][0]["properties"]["sniName"] = "other-apim.azure-api.net"
        with self.assertRaisesRegex(ValueError, "exact APIM TLS hostname"):
            self.verify()

    def test_rejects_caller_ip_and_header_capture(self):
        settings = self.sse_observation["diagnostics"][0]["properties"]
        settings["logClientIp"] = True
        with self.assertRaisesRegex(ValueError, "logs the caller IP"):
            self.verify()
        settings["logClientIp"] = False
        settings["frontend"]["request"]["headers"] = ["Authorization"]
        with self.assertRaisesRegex(ValueError, "logs message headers"):
            self.verify()

    def test_rejects_body_logging_and_wrong_operation_scope(self):
        self.sse_observation["diagnostics"][0]["properties"]["backend"]["response"]["body"]["bytes"] = 1
        with self.assertRaisesRegex(ValueError, "logs message bodies"):
            self.verify()
        self.sse_observation["diagnostics"][0]["properties"]["backend"]["response"]["body"]["bytes"] = 0
        self.sse_observation["policy_scope"] = self.sse_observation["policy_scope"].replace("invoke", "metadata")
        with self.assertRaisesRegex(ValueError, "another operation"):
            self.verify()

    def test_rejects_buffering_inheritance_and_body_reads_in_effective_policy(self):
        examples = [
            (SAFE_XML.replace(' buffer-response="false"', ""), "without response buffering"),
            (SAFE_XML.replace("<on-error />", "<on-error><base /></on-error>"), "resolve inherited"),
            (SAFE_XML.replace("<on-error />", '<on-error><include-fragment fragment-id="x" /></on-error>'),
             "resolve inherited"),
            (SAFE_XML.replace("no-store", "@(context.Response.Body.As&lt;string&gt;())"), "unreviewed body"),
            (SAFE_XML.replace("<outbound>", "<outbound><cache-store duration=\"10\" />"), "response caches"),
        ]
        for policy, expectation in examples:
            with self.subTest(expectation=expectation):
                self.sse_observation["effective_policy_xml"] = policy
                with self.assertRaisesRegex(ValueError, expectation):
                    self.verify()
