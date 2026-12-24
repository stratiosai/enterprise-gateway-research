from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import guard_policy as guard
import verify_policy_race as race

BASELINE = (
    "<policies><inbound><base /></inbound><backend><base /></backend>"
    "<outbound><base /></outbound><on-error><base /></on-error></policies>"
)
PROPOSED = BASELINE.replace("</outbound>", '<set-header name="example" exists-action="override"><value>new</value></set-header></outbound>')
PREFIX = '<return-response><set-status code="403" reason="Forbidden" /><set-body>{"error":{"code":"AccessBlockedByGateway"}}</set-body></return-response>'
BLOCKED = BASELINE.replace("<inbound>", "<inbound>" + PREFIX)


class FakePolicy:
    resource = "/fake-policy"

    def __init__(self, xml):
        self.xml = xml
        self.etag = '"one"'
        self.race = False

    def snapshot(self):
        return {"xml": self.xml, "etag": self.etag}

    def publish(self, xml, expected):
        if self.race:
            self.xml, self.etag = BLOCKED, '"changed"'
        if expected != self.etag:
            raise ValueError("stale conditional write")
        self.xml, self.etag = xml, '"published"'


class PolicyGuardTest(unittest.TestCase):
    def test_builds_guarded_plan_from_reviewed_handoff_and_bound_snapshot(self):
        from catalog_release import document_hash

        api = (f"/subscriptions/{uuid4()}/resourceGroups/lab/providers/"
               "Microsoft.ApiManagement/service/gateway/apis/catalog-tools")
        handoff = {"apim_api_id": api, "deployment_performed": False,
                   "policy_xml": PROPOSED, "policy_sha256": guard.sha256(PROPOSED)}
        reviewed = document_hash(handoff)
        client = FakePolicy(BLOCKED)
        client.resource = api + "/policies/policy"
        snapshot = client.snapshot() | {"resource": client.resource}
        baseline_sha = guard.sha256(BASELINE)
        plan = guard.draft_from_handoff(handoff, reviewed, BASELINE, baseline_sha, snapshot)
        self.assertEqual(plan["preserved_server_blocks"], 1)
        self.assertEqual(plan["expected_etag"], snapshot["etag"])
        self.assertTrue(guard.block(guard.policy(guard.apply_reviewed(client, plan)["xml"])[0][0]))

        with self.assertRaisesRegex(ValueError, "different API"):
            guard.draft_from_handoff(handoff, reviewed, BASELINE, baseline_sha,
                                     snapshot | {"resource": client.resource.replace("catalog-tools", "peer")})
        with self.assertRaisesRegex(ValueError, "reviewed digest"):
            guard.draft_from_handoff(handoff, reviewed, BASELINE, "0" * 64, snapshot)
        with self.assertRaisesRegex(ValueError, "unrecognized live policy drift"):
            guard.draft_from_handoff(handoff, reviewed, BASELINE, baseline_sha,
                                     snapshot | {"xml": BLOCKED.replace("<backend>", "<backend><forward-request />")})

    def test_team_policy_plan_and_publication_retain_the_approved_terraform_review(self):
        from catalog_release import document_hash

        api = (f"/subscriptions/{uuid4()}/resourceGroups/lab/providers/"
               "Microsoft.ApiManagement/service/gateway/apis/service-desk-tools")
        team = {"receipt_sha256": "a" * 64, "run": "eg-0123456789ab", "rehearsal_plan_sha256": "b" * 64}
        handoff = {"apim_api_id": api, "deployment_performed": False, "team_submission_review": team,
                   "policy_xml": PROPOSED, "policy_sha256": guard.sha256(PROPOSED)}
        handoff_sha = document_hash(handoff)
        client = FakePolicy(BLOCKED)
        client.resource = api + "/policies/policy"
        snapshot = client.snapshot() | {"resource": client.resource}
        review = {"handoff_sha256": handoff_sha, "apim_api_id": api, "team_submission_review": team,
                  "terraform_plan_json_sha256": "c" * 64, "policy_deployment_verified": False,
                  "terraform_route": {"address": "azapi_resource.route", "action": "create"}}

        def draft(raw=None, checksum=None):
            return guard.draft_from_handoff(handoff, handoff_sha, BASELINE, guard.sha256(BASELINE), snapshot,
                                            terraform_review=raw, terraform_review_sha=checksum)

        with self.assertRaisesRegex(ValueError, "requires its approved Terraform plan review"):
            draft()
        payload = json.dumps(review).encode()
        with self.assertRaisesRegex(ValueError, "differs from the approved digest"):
            draft(payload, "d" * 64)
        for change in ({"apim_api_id": api + "-other"}, {"team_submission_review": team | {"receipt_sha256": "e" * 64}}):
            altered = json.dumps(review | change).encode()
            with self.assertRaisesRegex(ValueError, "different API or handoff"):
                draft(altered, sha256(altered).hexdigest())
        checksum = sha256(payload).hexdigest()
        plan = draft(payload, checksum)
        observed = guard.apply_reviewed(client, plan)
        receipt = guard.publication_receipt(client, plan, "f" * 64, observed, "applied")
        self.assertTrue(guard.block(guard.policy(observed["xml"])[0][0]))
        self.assertEqual(receipt["release_evidence"]["terraform_review_sha256"], checksum)
        self.assertEqual(receipt["release_evidence"]["team_submission_review"], team)

    def test_block_arriving_between_review_and_put_is_preserved_on_retry(self):
        client = FakePolicy(BASELINE)
        saved = guard.draft(client.resource, BASELINE, client.snapshot(), PROPOSED)
        client.race = True
        with self.assertRaisesRegex(ValueError, "stale conditional write"):
            guard.apply_reviewed(client, saved)
        self.assertEqual(client.xml, BLOCKED)
        client.race = False
        with self.assertRaisesRegex(ValueError, "live revision changed"):
            guard.apply_reviewed(client, saved)
        refreshed = guard.draft(client.resource, BASELINE, client.snapshot(), PROPOSED)
        self.assertEqual(refreshed["preserved_server_blocks"], 1)
        applied = guard.apply_reviewed(client, refreshed)
        inbound = guard.policy(applied["xml"])[0]
        self.assertTrue(guard.block(inbound[0]))
        self.assertEqual(inbound[1].tag, "base")

    def test_refuses_unknown_direct_policy_edit(self):
        unexpected = BLOCKED.replace("<backend><base /></backend>", "<backend><forward-request /></backend>")
        with self.assertRaisesRegex(ValueError, "unrecognized live policy drift"):
            guard.prepare(BASELINE, unexpected, PROPOSED)

    def test_team_cannot_drop_parent_control_or_forge_security_block(self):
        with self.assertRaisesRegex(ValueError, "parent-policy"):
            guard.prepare(BASELINE, BLOCKED, PROPOSED.replace("<inbound><base /></inbound>", "<inbound />"))
        with self.assertRaisesRegex(ValueError, "security-owned block"):
            guard.prepare(BASELINE, BLOCKED, BLOCKED)

    def test_rejects_missing_reordered_duplicate_or_nested_inheritance(self):
        for section in guard.SECTIONS:
            for children in ("", "<return-response /><base />", "<base /><base />",
                             "<choose><base /></choose>", "<base ignored='true' />"):
                changed = BASELINE.replace(f"<{section}><base /></{section}>", f"<{section}>{children}</{section}>")
                with self.subTest(section=section, children=children):
                    with self.assertRaisesRegex(ValueError, f"{section}: parent-policy inheritance"):
                        guard.prepare(BASELINE, BASELINE, changed)
                    with self.assertRaisesRegex(ValueError, f"{section}: parent-policy inheritance"):
                        guard.prepare(changed, changed, changed)

    def test_standalone_lab_requires_explicit_profile_and_preserves_leading_authentication(self):
        source = ("<policies><inbound><validate-azure-ad-token tenant-id='approved' /></inbound>"
                  "<backend /><outbound /><on-error /></policies>")
        with self.assertRaisesRegex(ValueError, "parent-policy inheritance"):
            guard.prepare(source, source, source)
        client = FakePolicy(source)
        plan = guard.draft(client.resource, source, client.snapshot(), source, profile="standalone-lab")
        self.assertEqual(plan["profile"], "standalone-lab")
        self.assertEqual(guard.apply_reviewed(client, plan)["etag"], '"published"')
        changed = source.replace("tenant-id='approved'", "tenant-id='other'")
        with self.assertRaisesRegex(ValueError, "token validation control"):
            guard.prepare(source, source, changed, profile="standalone-lab")
        with self.assertRaisesRegex(ValueError, "requires leading token validation"):
            guard.prepare(BASELINE, BASELINE, BASELINE, profile="standalone-lab")

    def test_rejects_unconditional_or_ambiguous_etag(self):
        for value in ("*", '"one","two"', ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                guard.etag(value)

    def test_refused_plan_does_not_reach_the_write(self):
        client = Mock(resource="/fake-policy")
        reviewed = guard.draft(client.resource, BASELINE, {"xml": BASELINE, "etag": '"baseline"'}, PROPOSED)
        client.snapshot.return_value = {"xml": BLOCKED, "etag": '"blocked"'}
        with self.assertRaises(guard.PolicyConflict) as error:
            guard.apply_reviewed(client, reviewed)
        client.publish.assert_not_called()
        self.assertEqual(error.exception.stage, "preflight")
        receipt = guard.publication_receipt(client, reviewed, "a" * 64, error.exception.observed, "refused",
                                            observed_stage=error.exception.stage)
        self.assertEqual(receipt["observed"], {"etag": '"blocked"', "policy_sha256": guard.sha256(BLOCKED)})

    def test_rollback_refuses_when_the_gateway_block_is_missing_but_backend_hold_remains(self):
        client = Mock(resource="/fake-policy")
        reviewed = guard.draft(client.resource, PROPOSED, {"xml": PROPOSED, "etag": '"live"'}, BASELINE)
        client.snapshot.return_value = {"xml": PROPOSED, "etag": '"live"'}

        def hold(snapshot):
            return guard.assess_hold(client.resource, snapshot, "federation", lambda: ({"server": ["federation"]}, '"held"'))

        with self.assertRaises(guard.PolicyHoldViolation) as error:
            guard.apply_reviewed(client, reviewed, hold=hold)
        client.publish.assert_not_called()
        self.assertEqual(error.exception.signal["event"], "mcp.policy_hold_missing")
        self.assertTrue(error.exception.signal["backend_server_hold"])

    def test_rollback_keeps_both_holds_and_distinguishes_missing_backstop(self):
        client = FakePolicy(BLOCKED)
        protected, _ = guard.prepare(BASELINE, BLOCKED, PROPOSED)
        client.xml = protected

        def hold(snapshot):
            return guard.assess_hold(client.resource, snapshot, "catalog", lambda: ({"server": ["catalog"]}, '"held"'))

        rollback = guard.draft(client.resource, PROPOSED, client.snapshot(), BASELINE)
        result = guard.apply_reviewed(client, rollback, hold=hold)
        self.assertTrue(hold(result)["managed_gateway_block"])
        with self.assertRaises(guard.PolicyHoldViolation) as error:
            guard.assess_hold(client.resource, result, "catalog", lambda: ({"server": []}, '"released"'))
        self.assertEqual(error.exception.signal["event"], "mcp.policy_hold_backstop_missing")

    def test_race_verifier_requires_same_change_and_preserved_block(self):
        run, sub, api = "eg-123456789abc", str(uuid4()), "hf-lab"
        path = guard.resource_id({"run": run, "subscription_id": sub}, api)
        started = datetime.now(timezone.utc) - timedelta(minutes=1)

        def snapshot(name, xml, seconds):
            return {"resource": path, "etag": f'"{name}"', "xml": xml,
                    "utc": (started + timedelta(seconds=seconds)).isoformat()}

        baseline = snapshot("baseline", BASELINE, 1)
        blocked = snapshot("blocked", BLOCKED, 2)
        stale = guard.draft(path, BASELINE, baseline, PROPOSED), "a" * 64
        retry = guard.draft(path, BASELINE, blocked, PROPOSED), "b" * 64
        snapshots = {"baseline": baseline, "blocked": blocked,
                     "retried": snapshot("retried", retry[0]["publish_xml"], 5),
                     "released": snapshot("released", PROPOSED, 6)}
        client = Mock(resource=path)
        refused = guard.publication_receipt(client, *stale, blocked, "refused", observed_stage="preflight")
        applied = guard.publication_receipt(client, *retry, snapshots["retried"], "applied")
        refused["utc"] = (started + timedelta(seconds=3)).isoformat()
        applied["utc"] = (started + timedelta(seconds=4)).isoformat()

        result = race.verify(run, sub, api, snapshots, stale, refused, retry, applied)
        self.assertEqual(result["conflict_source"], "preflight")
        self.assertTrue(result["runtime_calls_and_independent_owner_still_require_verification"])
        arm_conflict = refused | {"refusal_stage": "arm_412", "observed": None}
        self.assertEqual(race.verify(run, sub, api, snapshots, stale, arm_conflict, retry, applied)
                         ["conflict_source"], "arm_412")
        for name, row in (("released", snapshots["released"] | {"xml": BASELINE}),
                          ("retried", snapshots["retried"] | {"xml": PROPOSED}),
                          ("refusal", refused | {"observed": race.observation(baseline)})):
            with self.subTest(name=name), self.assertRaises(ValueError):
                race.verify(run, sub, api, snapshots if name == "refusal" else snapshots | {name: row},
                            stale, row if name == "refusal" else refused, retry, applied)
