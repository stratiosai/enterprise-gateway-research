from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protected_export import CASES, deliver, destination, packet
from scenario import checkpoint_once


class ProtectedExportTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.run = "eg-123456789abc"
        self.attempt = "b" * 32
        self.tenant = "11111111-1111-1111-1111-111111111111"
        self.subscription = "22222222-2222-2222-2222-222222222222"
        self.account = (f"/subscriptions/{self.subscription}/resourcegroups/approved-retention"
                        "/providers/microsoft.storage/storageaccounts/evidencelab")
        self.scope = {"run": self.run, "tenant_id": self.tenant, "subscription_id": self.subscription,
                      "region": "eastus"}
        self.approval = {"tenant_id": self.tenant, "evidence_storage": {"region": "eastus", "account_id": self.account}}

    def sources(self):
        folder = f"protected-{self.attempt}/"
        join = folder + "join-20261220T170059000001Z/"
        names = [folder + name + ".json" for name in (*CASES, "probe", "signin", "attempt", "tool-schemas")]
        names.extend([join + "linked.json", join + "collection-1.json", "records-20261220T170059000000Z.json"])
        result = {}
        for name in names:
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            checkpoint_once(file, {})
            result[name] = sha256(file.read_bytes()).hexdigest()
        return result

    def index(self, sources):
        return json.dumps({"run": self.run, "attempt": self.attempt, "sha256": sources}).encode()

    def test_rebuilds_the_same_zip_and_contains_only_indexed_files(self):
        sources = self.sources()
        checkpoint_once(self.root / "private-extra.json", {"private": True})
        message = self.index(sources)
        first, second = self.root / "first.zip", self.root / "second.zip"
        self.assertEqual(packet(self.root, message, self.run, first), (self.attempt, len(sources)))
        packet(self.root, message, self.run, second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with ZipFile(first) as archive:
            self.assertEqual(set(archive.namelist()), {"evidence.json", *("evidence/" + name for name in sources)})
            self.assertEqual(archive.read("evidence.json"), message)

    def test_changed_source_and_unrecognized_artifact_are_rejected(self):
        sources = self.sources()
        (self.root / next(iter(sources))).write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError, "differs from its checkpoint"):
            packet(self.root, self.index(sources), self.run, self.root / "changed.zip")
        sources["../credential.json"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unrecognized artifact"):
            packet(self.root, self.index(sources), self.run, self.root / "unexpected.zip")

    def test_target_boundary_and_failed_policy_readback(self):
        check = Mock(return_value={"all_configured_checks_match": True})
        self.assertEqual(destination(self.scope, self.run, self.approval, readback=check),
                         (self.account, self.subscription))
        self.approval["evidence_storage"]["account_id"] = self.account.replace("approved-retention", "rg-" + self.run)
        with self.assertRaisesRegex(ValueError, "outside the disposable group"):
            destination(self.scope, self.run, self.approval, readback=check)
        check.assert_called_once()
        self.approval["evidence_storage"]["account_id"] = self.account
        check.return_value = {"all_configured_checks_match": False}
        with self.assertRaisesRegex(ValueError, "did not pass"):
            destination(self.scope, self.run, self.approval, readback=check)

    def test_retries_by_reading_the_exact_existing_blob_without_overwrite(self):
        archive = self.root / "export.zip"
        archive.write_bytes(b"synthetic packet")
        actions = []

        def azure(scope, *args):
            actions.append(args)
            self.assertEqual(scope["subscription_id"], self.subscription)
            self.assertEqual(args[args.index("--auth-mode") + 1], "login")
            if args[2] == "upload":
                self.assertEqual(args[args.index("--if-none-match") + 1], "*")
                self.assertEqual(args[args.index("--overwrite") + 1], "false")
                raise ValueError("upload acknowledgement unavailable")
            if args[2] == "show":
                return {"properties": {"etag": "etag1", "contentLength": archive.stat().st_size}}
            self.assertEqual(args[args.index("--if-match") + 1], "etag1")
            Path(args[args.index("--file") + 1]).write_bytes(archive.read_bytes())

        receipt = deliver(self.account, self.subscription, "evidence/mcp/", self.run, self.attempt, archive, azure=azure)
        self.assertEqual(receipt["sha256"], sha256(archive.read_bytes()).hexdigest())
        self.assertEqual([args[2] for args in actions], ["upload", "show", "download"])

    def test_same_size_wrong_remote_bytes_fail(self):
        archive = self.root / "export.zip"
        archive.write_bytes(b"original")

        def azure(_scope, *args):
            if args[2] == "show":
                return {"properties": {"etag": "etag1", "contentLength": 8}}
            if args[2] == "download":
                Path(args[args.index("--file") + 1]).write_bytes(b"wrong!!!")

        with self.assertRaisesRegex(ValueError, "content differs"):
            deliver(self.account, self.subscription, "evidence/mcp/", self.run, self.attempt, archive, azure=azure)

