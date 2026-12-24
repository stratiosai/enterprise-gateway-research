from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from protected_stage import EDGE_STAGE, STAGES, recover_unrecorded_employee_gateway
from scenario import digest, rg_scope, run_tags, write_once


class EmployeeEdgeRecoveryTest(TestCase):
    def test_waits_for_azure_before_removing_only_the_reviewed_private_gateway(self):
        manifest = {"run": "eg-123456789abc", "subscription_id": "22222222-2222-4222-8222-222222222222",
                    "expires_at": "2099-01-01T00:00:00Z"}
        scope = rg_scope(manifest)
        gateway = {"id": scope + "/providers/Microsoft.Network/applicationGateways/eg-123456789abc-employee",
                   "tags": run_tags(manifest), "sku": {"tier": "WAF_v2", "capacity": 1},
                   "frontendIPConfigurations": [{"privateIPAddress": "10.40.1.4"}],
                   "gatewayIPConfigurations": [{"subnet": {"id": scope + "/providers/Microsoft.Network/virtualNetworks/eg-123456789abc-network/subnets/employee-edge"}}]}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / STAGES[EDGE_STAGE]
            work.mkdir(parents=True)
            plan = work / f"{EDGE_STAGE}.tfplan"
            plan.write_bytes(b"reviewed")
            write_once(root / f"{EDGE_STAGE}.started.json", {"sha256": digest(plan)})
            write_once(root / f"{EDGE_STAGE}.inputs.json", {})
            activity = [[gateway | {"provisioningState": "Updating"}],
                        {"id": scope, "tags": run_tags(manifest)},
                        [gateway | {"provisioningState": "Failed"}], []]
            pauses = []
            with (patch("protected_stage.group_exists", return_value=True),
                  patch("protected_stage.az", side_effect=activity),
                  patch("protected_stage.review") as review,
                  patch("protected_stage.terraform_json", return_value={}),
                  patch("protected_stage.command") as command):
                recover_unrecorded_employee_gateway(root, manifest, {}, pause=pauses.append, attempts=3)
            review.assert_called_once()
            command.assert_called_once()
            self.assertIn("eg-123456789abc-employee", command.call_args.args)
            self.assertEqual(pauses, [20, 20])
