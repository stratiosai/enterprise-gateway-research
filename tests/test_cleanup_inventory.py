from datetime import timedelta
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cleanup_inventory
from scenario import GROUP, checkpoint_once, rg_scope, run_tags, utc


class CleanupInventoryTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.now = utc()
        self.binding = {
            "run": "eg-123456789abc", "subscription_id": str(uuid4()), "tenant_id": str(uuid4()),
            "region": "eastus", "expires_at": (self.now - timedelta(minutes=10)).isoformat(),
        }
        self.directory = self.root / self.binding["run"]
        self.directory.mkdir(mode=0o700)
        self.binding_path = self.directory / "binding.json"
        self.authorize = Mock()
        self.read_state = Mock(return_value={})
        self.scope = rg_scope(self.binding).lower()
        self.account = {"id": self.binding["subscription_id"], "tenantId": self.binding["tenant_id"],
                        "state": "Enabled", "environmentName": "AzureCloud"}
        self.group = {"id": self.scope, "location": self.binding["region"], "tags": run_tags(self.binding)}

    def run_inventory(self, azure):
        checkpoint_once(self.binding_path, self.binding)
        report = cleanup_inventory.inventory(self.root, self.now, authorize=self.authorize,
                                             azure=azure, read_state=self.read_state)
        return report["runs"][self.binding["run"]]

    def seed_state(self, rows):
        work = self.directory / "infra/lab/bootstrap"
        work.mkdir(parents=True)
        checkpoint_once(work / "terraform.tfstate", {})
        self.read_state.return_value = rows

    def test_cleaned_run_requires_fresh_azure_absence_and_empty_state(self):
        self.seed_state({})
        checkpoint_once(self.directory / "apply-started.json", {})
        checkpoint_once(self.directory / "cleanup.json", {"group_absent": True, "state_empty": True})
        azure = Mock(side_effect=[self.account, False])
        row = self.run_inventory(azure)
        self.assertEqual(row["status"], "group_absent_state_empty")
        self.assertEqual(row["state_roots"], {"infra/lab/bootstrap": 0})
        self.assertEqual(azure.call_args.args[1:], ("group", "exists", "--name", "rg-" + self.binding["run"]))
        self.assertNotIn("recovery_command", row)

    def test_live_group_with_untracked_resource_requires_owner_review(self):
        self.seed_state({GROUP: {"values": {"id": self.scope}}})
        outside_state = self.scope + "/providers/microsoft.storage/storageaccounts/orphan"
        row = self.run_inventory(Mock(side_effect=[self.account, True, self.group, [{"id": outside_state}]]))
        self.assertEqual(row["status"], "review_required")
        self.assertEqual(row["untracked_resource_ids"], [outside_state])
        self.assertNotIn("recovery_command", row)

    def test_run_owned_live_group_returns_scoped_review_command(self):
        self.seed_state({GROUP: {"values": {"id": self.scope}}})
        row = self.run_inventory(Mock(side_effect=[self.account, True, self.group, []]))
        self.assertEqual(row["status"], "ready_for_destroy_review")
        self.assertEqual(row["recovery_command"],
                         "python3 scripts/protected_stage.py cleanup --run " + self.binding["run"])

    def test_missing_destroy_state_is_never_ready(self):
        row = self.run_inventory(Mock(side_effect=[self.account, True, self.group, []]))
        self.assertEqual(row["reason"], "missing_or_mismatched_group_state")

    def test_expired_attempt_without_cleanup_receipt_requires_review(self):
        checkpoint_once(self.directory / "apply-started.json", {})
        row = self.run_inventory(Mock(side_effect=[self.account, False]))
        self.assertEqual(row["reason"], "apply_attempt_without_verified_cleanup")

    def test_active_lease_does_not_trigger_azure_reads(self):
        self.binding["expires_at"] = (self.now + timedelta(minutes=10)).isoformat()
        azure = Mock()
        self.assertEqual(self.run_inventory(azure)["status"], "lease_active")
        azure.assert_not_called()

    def test_scope_rejection_never_queries_azure(self):
        self.authorize.side_effect = ValueError("unapproved subscription")
        azure = Mock()
        self.assertEqual(self.run_inventory(azure)["status"], "unverified")
        azure.assert_not_called()

    def test_changed_group_tags_stop_before_list(self):
        azure = Mock(side_effect=[self.account, True, self.group | {"tags": {}}])
        self.assertEqual(self.run_inventory(azure)["reason"], "group_identity_or_tags_differ")
        self.assertEqual(azure.call_count, 3)

    def test_tagged_group_in_other_approved_subscription_requires_manual_review(self):
        other = str(uuid4())
        orphan_name = "rg-eg-123456789012"
        orphan_id = f"/subscriptions/{other}/resourcegroups/{orphan_name}"
        report = {"runs": {self.binding["run"]: {"group": self.scope}}}
        known = self.group | {"name": "rg-" + self.binding["run"]}
        orphan = {"name": orphan_name, "id": orphan_id, "tags": run_tags(self.binding)}
        azure = Mock(side_effect=[self.account, [known], self.account | {"id": other}, [orphan]])
        with patch.dict(os.environ, {"LAB_TENANT": self.binding["tenant_id"],
                                     "LAB_PLATFORM_SUBSCRIPTION": self.binding["subscription_id"],
                                     "LAB_DOMAIN_SUBSCRIPTION": other}):
            rows = cleanup_inventory.unbound_groups(report, azure=azure)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["group"], orphan_id)
        self.assertEqual(rows[0]["status"], "review_required")
        self.assertNotIn("recovery_command", rows[0])


    def test_saved_cleanup_requires_state_and_never_calls_azure(self):
        checkpoint_once(self.binding_path, self.binding)
        checkpoint_once(self.directory / "apply-started.json", {"utc": (self.now - timedelta(minutes=20)).isoformat()})
        checkpoint_once(self.directory / "cleanup.json", {"group_absent": True, "state_empty": True,
                                                          "utc": self.now.isoformat()})
        cloud = Mock(side_effect=AssertionError("offline inventory must not call Azure"))
        read_state = Mock(side_effect=AssertionError("offline inventory reads saved state directly"))

        def audit():
            report = cleanup_inventory.inventory(self.root, self.now, offline=True, authorize=self.authorize,
                                                 azure=cloud, read_state=read_state)
            self.assertEqual(report["observations"], "saved_receipts_and_state")
            return report["runs"][self.binding["run"]]

        self.assertEqual(audit()["reason"], "saved_state_missing_for_applied_stage")
        path = self.directory / "infra/lab/bootstrap/terraform.tfstate"
        path.parent.mkdir(parents=True)
        checkpoint_once(path, {"version": 4, "resources": [{"mode": "data", "instances": [{}]}]})
        self.assertEqual(audit()["status"], "saved_teardown_verified")
        subjects = self.directory / "subjects"
        subjects.mkdir()
        checkpoint_once(subjects / "intent.json", {"run": self.binding["run"]})
        self.assertEqual(audit()["reason"], "saved_subject_cleanup_incomplete")
        checkpoint_once(subjects / "cleanup.json", {"run": self.binding["run"], "active_subjects_remaining": 0,
                                                    "local_credential_files_removed": True})
        self.assertTrue(audit()["subject_cleanup_required"])
        path.unlink()
        checkpoint_once(path, {"version": 4, "resources": [{"mode": "managed", "instances": [{}]}]})
        self.assertEqual(audit()["reason"], "saved_managed_instances_remain")
        cloud.assert_not_called()
        read_state.assert_not_called()
