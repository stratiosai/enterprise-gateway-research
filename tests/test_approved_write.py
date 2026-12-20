from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from uuid import uuid4

from services.records.approved_write import ACTION, DESTINATION, ApprovalDenied, ApprovalStore, Intent

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from write_replay import replay


class ApprovedWriteTest(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(TemporaryDirectory())
        self.path = Path(workspace) / "write.sqlite3"
        self.store = ApprovalStore(self.path, clock=lambda: 1000.0)
        user, client, operation, self.approver = (str(uuid4()) for _ in range(4))
        self.intent = Intent(user, client, operation, ACTION, DESTINATION, "reviewed")

    def test_original_writes_competing_for_one_nonce_commit_once(self):
        nonce = self.store.approve(self.intent, self.approver, 30)
        start = Barrier(4, timeout=3)

        def write(_):
            start.wait()
            return self.store.execute(self.intent, nonce)

        with ThreadPoolExecutor(max_workers=4) as executor:
            receipts = list(executor.map(write, range(4)))
        self.assertEqual(len(set(receipts)), 1)
        self.assertEqual(self.store.evidence(), {"commits": 1, "record_status": "reviewed"})

    def test_commit_receipt_failure_rolls_back_the_record_and_releases_the_nonce(self):
        nonce = self.store.approve(self.intent, self.approver, 30)
        with self.store.transaction(write=True) as database:
            database.execute("""CREATE TRIGGER reject_receipt BEFORE INSERT ON committed_writes
                                BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.execute(self.intent, nonce)
        self.assertEqual(self.store.evidence(), {"commits": 0, "record_status": "unreviewed"})
        with self.store.transaction(write=True) as database:
            database.execute("DROP TRIGGER reject_receipt")
        receipt = self.store.execute(self.intent, nonce)
        self.assertEqual(self.store.committed_receipt(self.intent.operation_id), receipt)

    def test_caller_cannot_act_as_independent_approver(self):
        with self.assertRaises(ApprovalDenied):
            self.store.approve(self.intent, self.intent.subject, 30)

    def test_loopback_driver_checks_approval_and_network_retry(self):
        proof = replay(self.path.with_name("loopback.sqlite3"))
        self.assertEqual(proof["commits"], 1)
        self.assertTrue(proof["expired_denied"])
        self.assertTrue(proof["mutation_denied"])
        self.assertTrue(proof["response_lost_after_commit"])
        self.assertTrue(proof["replay_safe"])
