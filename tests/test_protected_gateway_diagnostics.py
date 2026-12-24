from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_gateway_diagnostics as diagnostics
from scenario import rg_scope


class ProtectedGatewayDiagnosticsTest(unittest.TestCase):
    def test_transport_rejects_a_different_api_before_any_azure_write(self):
        run = "eg-0123456789ab"
        manifest = {"run": run, "subscription_id": "00000000-0000-0000-0000-000000000001"}
        gateway = rg_scope(manifest) + f"/providers/Microsoft.ApiManagement/service/{run}-apim"
        with (patch.object(diagnostics, "outputs", return_value={"transport": {
                  "gateway_id": gateway, "api_id": gateway + "/apis/catalog",
              }}) as outputs, patch.object(diagnostics, "az") as azure):
            with self.assertRaisesRegex(ValueError, "published route or gateway"):
                diagnostics.configure(manifest, Path("."), transport=True)
        outputs.assert_called_once_with(Path("."), "transport")
        azure.assert_not_called()

    def test_repeat_preserves_existing_metadata_only_configuration(self):
        manifest = {"run": "eg-0123456789ab", "subscription_id": "00000000-0000-0000-0000-000000000001"}
        group = rg_scope(manifest)
        gateway = group + "/providers/Microsoft.ApiManagement/service/eg-0123456789ab-apim"
        workspace = group + "/providers/Microsoft.OperationalInsights/workspaces/lab"
        state = {}
        writes = []

        def rest(_manifest, _rest, _method, method, _url, url, *body_arg):
            path = urlsplit(url).path
            if path.endswith("/protected-read"):
                return {"properties": {"workspaceId": workspace, "logAnalyticsDestinationType": "Dedicated",
                                       "logs": [{"category": name, "enabled": True}
                                                for name in ("GatewayLogs", "GatewayMCPLogs")]}}
            if method == "put":
                writes.append(path)
                state[path] = json.loads(body_arg[1])["properties"]
                return {}
            if path not in state:
                return {"value": [{"id": key} for key in state if key.rsplit("/", 1)[0] == path]}
            properties = deepcopy(state[path])
            if "frontend" in properties:
                for direction in ("frontend", "backend"):
                    for part in ("request", "response"):
                        properties[direction][part]["body"]["sampling"] = None
            return {"id": path, "properties": properties}

        with (patch.object(diagnostics, "az", side_effect=rest),
              patch.object(diagnostics, "outputs",
                           side_effect=[{"catalog": {"gateway_id": gateway}}, {"workspace_id": workspace}] * 3)):
            self.assertTrue(diagnostics.configure(manifest, Path("."))["metadata_only"])
            self.assertEqual(len(writes), 3)
            self.assertTrue(diagnostics.configure(manifest, Path("."))["metadata_only"])
            catalog = gateway + "/apis/catalog/diagnostics/azuremonitor"
            state[catalog]["frontend"]["request"]["headers"] = ["Authorization"]
            with self.assertRaisesRegex(ValueError, "metadata-only"):
                diagnostics.configure(manifest, Path("."))
            self.assertEqual(len(writes), 3)
