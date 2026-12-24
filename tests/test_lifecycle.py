from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from lifecycle import audit, plan_departure, verify_transition
from lifecycle_replay import replay
from scenario import read


class LifecycleTest(TestCase):
    def setUp(self):
        self.inventory = read(ROOT / "examples" / "lifecycle-inventory.json")
        self.now = datetime(2026, 12, 20, 15, tzinfo=timezone.utc)

    def test_departure_and_expiry_are_attributed_to_independent_sources(self):
        report = audit(self.inventory, self.now)
        self.assertEqual(report["counts"], {"orphaned_routes": 1, "stale_grants": 2, "stale_group_links": 1})
        self.assertEqual(report["orphaned_routes"][0]["reason"], "owner_missing_or_inactive")
        self.assertEqual({row["grant"]: row["reason"] for row in report["stale_grants"]},
                         {"catalog-grant": "principal_missing_or_inactive", "expired-grant": "approval_expired"})
        self.assertEqual(report["stale_group_links"][0]["reason"], "principal_missing_or_inactive")

    def test_transfer_and_grant_withdrawal_leave_unrelated_entitlement(self):
        self.inventory["approved"]["routes"][0]["owner"] = "control-owner"
        self.inventory["observed"]["routes"][0]["owner"] = "control-owner"
        self.inventory["observed"]["grants"] = [self.inventory["observed"]["grants"][-1]]
        self.inventory["observed"]["group_links"] = []
        report = audit(self.inventory, self.now)
        self.assertEqual(report["counts"], {"orphaned_routes": 0, "stale_grants": 0, "stale_group_links": 0})

    def test_undeclared_routes_and_altered_grants_are_visible(self):
        self.inventory["observed"]["routes"].append({"route": "unregistered", "owner": "control-owner", "active": True})
        self.inventory["observed"]["grants"][-1]["client"] = "another-client"
        report = audit(self.inventory, self.now)
        self.assertIn("route_undeclared", {row["reason"] for row in report["orphaned_routes"]})
        self.assertIn("binding_mismatch", {row["reason"] for row in report["stale_grants"]})

    def test_inactive_sponsor_invalidates_an_otherwise_active_grant(self):
        self.inventory["approved"]["grants"][-1]["sponsor"] = "departed-owner"
        grants = {row["grant"]: row["reason"] for row in audit(self.inventory, self.now)["stale_grants"]}
        self.assertEqual(grants["control-grant"], "sponsor_missing_or_inactive")

    def test_incomplete_or_duplicate_source_cannot_yield_a_clean_report(self):
        self.inventory["sources"]["directory"]["complete"] = False
        with self.assertRaisesRegex(ValueError, "complete"):
            audit(self.inventory, self.now)
        self.inventory["sources"]["directory"]["complete"] = True
        self.inventory["observed"]["principals"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate"):
            audit(self.inventory, self.now)

    def test_departure_verifies_only_the_reviewed_transfer_or_retirement(self):
        for action in ("transfer", "retire"):
            with self.subTest(action=action):
                before = self.inventory
                intent = {"departure": "eg-afe012345678", "route": "catalog", "principal": "departed-owner",
                          "action": action, "new_owner": "control-owner" if action == "transfer" else None,
                          "expires_at": (self.now + timedelta(minutes=10)).isoformat()}
                before_sha = "a" * 64
                plan = plan_departure(before, before_sha, intent, self.now)
                self.assertEqual([row["grant"] for row in plan["expected_removals"]["grants"]], ["catalog-grant"])
                self.assertEqual(len(plan["expected_removals"]["group_links"]), 1)

                after = deepcopy(before)
                observed_at = self.now + timedelta(minutes=1)
                for system, source in after["sources"].items():
                    source.update(reference="after-" + system, observed_at=observed_at.isoformat())
                for section in ("approved", "observed"):
                    after[section]["grants"] = after[section]["grants"][1:]
                    after[section]["group_links"] = []
                    if action == "transfer":
                        after[section]["routes"][0]["owner"] = "control-owner"
                if action == "retire":
                    after["observed"]["routes"][0]["active"] = False

                review_time = self.now + timedelta(days=1)
                receipt = verify_transition(before, before_sha, after, plan, review_time)
                self.assertTrue(receipt["transition_verified"])
                self.assertTrue(receipt["unrelated_inventory_preserved"])
                self.assertEqual(receipt["observed_removals"], {"grants": 1, "group_links": 1})
                self.assertEqual(receipt["remaining_findings"],
                                 {"orphaned_routes": 0, "stale_grants": 1, "stale_group_links": 0})
                self.assertFalse(receipt["live_collection_performed"])

                with self.assertRaisesRegex(ValueError, "reviewed before snapshot"):
                    verify_transition(before, "b" * 64, after, plan, review_time)
                changed = deepcopy(after)
                changed["observed"]["grants"].pop()
                with self.assertRaisesRegex(ValueError, "transition differs in observed grants"):
                    verify_transition(before, before_sha, changed, plan, review_time)
                changed = deepcopy(after)
                changed["approved"]["grants"][-1]["sponsor"] = "control-reader"
                with self.assertRaisesRegex(ValueError, "transition differs in approved grants"):
                    verify_transition(before, before_sha, changed, plan, review_time)
                changed = deepcopy(after)
                changed["sources"]["directory"]["observed_at"] = intent["expires_at"]
                with self.assertRaisesRegex(ValueError, "within the approved window"):
                    verify_transition(before, before_sha, changed, plan, review_time)

    def test_departure_refuses_inactive_successor_or_mismatched_grant_binding(self):
        intent = {"departure": "eg-afe012345678", "route": "catalog", "principal": "departed-owner",
                  "action": "transfer", "new_owner": "wrong-owner",
                  "expires_at": (self.now + timedelta(minutes=10)).isoformat()}
        with self.assertRaisesRegex(ValueError, "active successor"):
            plan_departure(self.inventory, "a" * 64, intent, self.now)
        self.inventory["observed"]["grants"][0]["route"] = "control"
        with self.assertRaisesRegex(ValueError, "grant binding differs"):
            plan_departure(self.inventory, "a" * 64, intent | {"new_owner": "control-owner"}, self.now)

    def test_signed_stale_credentials_are_denied_at_both_handlers(self):
        with TemporaryDirectory() as directory:
            report = replay(Path(directory))
        self.assertEqual(report["baseline_http"], 200)
        self.assertEqual(report["unchanged_token_http"], 403)
        self.assertEqual(report["fresh_token_http"], 403)
        self.assertEqual(report["direct_records_http"], 403)
        self.assertEqual(report["control_http"], 200)
        self.assertEqual(report["catalog_forwarded_after_block"], 0)
        self.assertEqual(report["departing_records_releases_after_block"], 0)
        self.assertFalse(report["cloud_evidence"])
