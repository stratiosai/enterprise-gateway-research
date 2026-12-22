"""Exercise policy conflicts and backend holds against local fixtures."""

from xml.etree import ElementTree as ET

import guard_policy as guard
import local_scenario
from scenario import ROOT, utc
from verify_policy_race import verify

SUBSCRIPTION = "6d14b757-bea9-4fc5-8675-35dc21565c50"
API = "catalog"
BLOCK = ('<return-response><set-status code="403" reason="Forbidden" />'
         '<set-body>{"error":{"code":"AccessBlockedByGateway"}}</set-body></return-response>')
NAMES = ("policy-race.json",)


class LocalPolicy:
    def __init__(self, resource, initial):
        self.resource = resource
        self.xml = initial
        self.revision = 1

    def snapshot(self):
        return {"resource": self.resource, "xml": self.xml, "etag": f'"fixture-{self.revision}"',
                "utc": utc().isoformat()}

    def replace(self, xml):
        self.xml = xml
        self.revision += 1

    def publish(self, xml, expected):
        if expected != self.snapshot()["etag"]:
            raise guard.PolicyConflict("fixture conditional write refused", stage="arm_412")
        self.replace(xml)


def rehearsal(run, original, proposed):
    from lifecycle_replay import LocalRules
    from services.shared.suspension import state, suspension_check
    from suspend import change

    resource = guard.resource_id({"run": run, "subscription_id": SUBSCRIPTION}, API)
    gateway = LocalPolicy(resource, original)
    storage = LocalRules()
    start = change(storage, run, "initialize")
    baseline = gateway.snapshot()
    stale = guard.draft(resource, original, baseline, proposed)
    stale_hash = local_scenario.plan_digest(stale)

    tree = guard.policy(original)
    tree[0].insert(0, ET.fromstring(BLOCK))
    gateway.replace(ET.tostring(tree, encoding="unicode"))
    held = change(storage, run, "block", kind="server", value=API, expected=start["etag"])
    blocked = gateway.snapshot()

    def verify_hold(snapshot):
        return guard.assess_hold(resource, snapshot, API, lambda: state(storage, run))

    try:
        guard.apply_reviewed(gateway, stale, hold=verify_hold)
    except guard.PolicyConflict as conflict:
        refusal = guard.publication_receipt(gateway, stale, stale_hash, conflict.observed, "refused",
                                            observed_stage=conflict.stage)
    else:
        raise ValueError("the stale publisher plan overwrote the security hold")
    if gateway.snapshot()["etag"] != blocked["etag"]:
        raise ValueError("the refused write changed the gateway revision")

    retry = guard.draft(resource, original, blocked, proposed)
    retry_hash = local_scenario.plan_digest(retry)
    result = guard.apply_reviewed(gateway, retry, hold=verify_hold)
    applied = guard.publication_receipt(gateway, retry, retry_hash, result, "applied")
    retried = gateway.snapshot()
    blocked_route = suspension_check(storage, run, server=API)
    control_route = suspension_check(storage, run, server="federation")
    if not blocked_route(None, "read_record") or control_route(None, "hf_repo_info"):
        raise ValueError("the fixture held the wrong backend route")

    rollback = guard.draft(resource, proposed, gateway.snapshot(), original)
    reverted = guard.apply_reviewed(gateway, rollback, hold=verify_hold)
    held_signal = verify_hold(reverted)
    if (not held_signal["managed_gateway_block"] or not held_signal["backend_server_hold"]
            or not blocked_route(None, "read_record")):
        raise ValueError("rollback lost a security hold")
    republish = guard.draft(resource, original, gateway.snapshot(), proposed)
    guard.apply_reviewed(gateway, republish, hold=verify_hold)
    release = change(storage, run, "release", kind="server", value=API, expected=held["etag"])
    gateway.replace(proposed)
    released = gateway.snapshot()
    if blocked_route(None, "read_record") or control_route(None, "hf_repo_info"):
        raise ValueError("fixture release did not restore the local backend decision")
    snapshots = {"baseline": baseline, "blocked": blocked, "retried": retried, "released": released}
    verified = verify(run, SUBSCRIPTION, API, snapshots, (stale, stale_hash), refusal, (retry, retry_hash), applied)
    return {"policy": verified, "rollback_preserved_gateway_and_backend_holds": True,
            "unrelated_backend_control_unaffected": True, "targeted_backend_restored": True,
            "backend_revisions": {"initial": start["etag"], "blocked": held["etag"], "restored": release["etag"]},
            "synthetic_sources": {"snapshots": snapshots, "stale_plan": [stale, stale_hash], "refusal": refusal,
                                  "retry_plan": [retry, retry_hash], "applied": applied},
            "cloud_evidence": False}


def main(argv):
    def prepare(args):
        run = args.run
        original = (ROOT / "examples/team-api-policy.xml").read_text()
        proposed = original.replace("<value>pilot</value>", "<value>pilot-v2</value>", 1)
        if original == proposed:
            raise ValueError("policy fixture no longer contains its expected version marker")
        approved = local_scenario.plan(run, args.expires_at, "revocation", ("block", "conflict", "retry", "rollback", "release"),
                                       original_policy_sha256=guard.sha256(original),
                                       proposed_policy_sha256=guard.sha256(proposed),
                                       fixture_block_sha256=guard.sha256(BLOCK))
        return approved, ((NAMES[0], lambda _: rehearsal(run, original, proposed)),)

    return local_scenario.main(argv, scenario="revocation", names=NAMES, prepare=prepare)
