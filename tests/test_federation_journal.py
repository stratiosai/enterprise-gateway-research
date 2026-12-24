from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

import test_federation
import federation_journal as journal


class FederationJournalTest(unittest.TestCase):
    def setUp(self):
        binding = test_federation.fixture()[0] | {"environment": "lab"}
        self.binding = binding
        self.plan = journal.make_plan(binding)
        self.now = journal.utc()
        self.pair = {"environment": "lab", "verified_at": (self.now - timedelta(minutes=2)).isoformat(),
                     "expires_at": (self.now + timedelta(minutes=10)).isoformat()}
        self.settings = {"connections": {f"{side}/{client}": {"observed_utc": (self.now - timedelta(minutes=1)).isoformat()}
                                         for side in journal.GATEWAYS for client in journal.CLIENTS}}

    def call(self, slot, index, *, outcome=None, unmatched=False):
        case = self.plan["cases"][slot]
        intent = journal.begin(self.plan, self.pair, self.settings, slot, f"client-session-{index}", self.now)
        row = {key: case[key] for key in ("surface", "actor_id", "client_id", "connection_ref", "tool")}
        row.update(attempt_id=intent["attempt_id"], session_ref=intent["session_ref"], source_ref="private-source",
                   started_utc=self.now.isoformat(), finished_utc=(self.now + timedelta(seconds=1)).isoformat(),
                   status=None if unmatched else case["status"], request_id=None if unmatched else test_federation.ident(index),
                   case_ref=None if unmatched else test_federation.ident(index + 200),
                   protocol_result=outcome or ("tool_result" if case["status"] == 200 else "tool_denied"),
                   tool_arguments=intent["planned_arguments"])
        return intent, row

    def test_preserves_retry_and_setup_observation_without_counting_them_as_primary(self):
        intents, receipts, selection = {}, {}, {}
        for index, slot in enumerate(self.plan["cases"], 1):
            intent, row = self.call(slot, index)
            current = intent["attempt_id"]
            selection[slot] = current
            intents[current] = intent
            receipts[current] = journal.normalize(intent, row, "source", self.pair, self.now + timedelta(seconds=1))
        slot = next(iter(selection))
        for index, outcome in ((50, "unmatched"), (51, "not_invoked")):
            intent, row = self.call(slot, index, outcome=outcome, unmatched=True)
            if outcome == "not_invoked":
                row["tool_arguments"] = None
            else:
                row["case_ref"] = test_federation.ident(998)
            intents[intent["attempt_id"]] = intent
            receipts[intent["attempt_id"]] = journal.normalize(intent, row, "source", self.pair,
                                                               self.now + timedelta(seconds=1))
        bundle = journal.export(self.plan, intents, receipts, selection)
        self.assertEqual(sum(row["primary"] for row in bundle["attempts"]), 18)
        self.assertEqual(len(bundle["attempts"]), 19)
        self.assertEqual(len(bundle["setup_interruptions"]), 1)
        self.assertNotIn("tool_arguments", bundle["attempts"][0])
        retry = next(row for row in bundle["attempts"] if not row["primary"])
        recovered_id = test_federation.ident(999)
        link = {"attempt_id": retry["attempt_id"], "case_ref": retry["case_ref"], "request_id": recovered_id,
                "observation_sha256": "source"}
        repaired = journal.export(self.plan, intents, receipts, selection, {retry["attempt_id"]: link})
        self.assertEqual(next(row for row in repaired["attempts"] if not row["primary"])["request_id"], recovered_id)
        self.assertIsNone(receipts[retry["attempt_id"]]["attempt"]["request_id"])
        intents[next(iter(intents))] |= {"slot": "wrong"}
        with self.assertRaisesRegex(ValueError, "reviewed identity"):
            journal.export(self.plan, intents, receipts, selection)

    def test_progress_retains_pending_attempts_and_cannot_replace_the_full_export(self):
        slots = list(self.plan["cases"])
        accepted, row = self.call(slots[0], 11)
        pending, _ = self.call(slots[1], 12)
        intents = {item["attempt_id"]: item for item in (accepted, pending)}
        receipts = {accepted["attempt_id"]: journal.normalize(accepted, row, "fixture", self.pair,
                                                               self.now + timedelta(seconds=1))}
        selected = {slots[0]: accepted["attempt_id"]}
        bundle = journal.export(self.plan, intents, receipts, selected, progress=True)
        self.assertEqual(bundle["review_mode"], "progress")
        self.assertEqual(bundle["pending_attempt_ids"], [pending["attempt_id"]])
        self.assertEqual(len(bundle["missing_primary_slots"]), 17)
        with self.assertRaisesRegex(ValueError, "record every started"):
            journal.export(self.plan, intents, receipts, selected)

    def test_cli_creates_private_attempt_then_refuses_to_overwrite_it(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            binding = root / "bindings.json"
            pair = root / "pair.json"
            settings = root / "settings.json"
            state = root / "journal"

            def put(path, obj):
                path.write_text(json.dumps(obj))
                path.chmod(0o600)
                return sha256(path.read_bytes()).hexdigest()

            binding_hash = put(binding, self.binding)
            pair_hash = put(pair, self.pair | {"bindings_sha256": binding_hash})
            put(settings, self.settings | {"binding_sha256": binding_hash, "pair_sha256": pair_hash})
            command = ["journal", "--pair-dir", folder, "--native-settings-receipt", str(settings), "--journal", str(state)]
            self.assertEqual(test_federation.federation.main(command + ["init"]), 0)
            slot = next(iter(self.plan["cases"]))
            self.assertEqual(test_federation.federation.main(command + ["begin", "--slot", slot, "--session", "live-session"]), 0)
            intent_file = next((state / "intents").glob("*.json"))
            intent = json.loads(intent_file.read_text())
            observation = root / "observation.json"
            _, row = self.call(slot, 55)
            row.update(attempt_id=intent["attempt_id"], session_ref="live-session",
                       started_utc=intent["began_utc"], finished_utc=journal.utc().isoformat())
            put(observation, row)
            args = command + ["record", "--observation", str(observation)]
            self.assertEqual(test_federation.federation.main(args), 0)
            result_file = next((state / "results").glob("*.json"))
            previous = result_file.read_bytes()
            with self.assertRaises(SystemExit):
                test_federation.federation.main(args)
            self.assertEqual(result_file.read_bytes(), previous)
