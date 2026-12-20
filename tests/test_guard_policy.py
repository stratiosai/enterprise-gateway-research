from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import guard_policy as guard

BASELINE = "<policies><inbound><base /></inbound><backend><base /></backend><outbound /><on-error /></policies>"
PROPOSED = BASELINE.replace("<outbound />", '<outbound><set-header name="example" exists-action="override"><value>new</value></set-header></outbound>')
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

    def test_rejects_unconditional_or_ambiguous_etag(self):
        for value in ("*", '"one","two"', ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                guard.etag(value)
