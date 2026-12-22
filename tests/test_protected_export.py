from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protected_closeout import closeout, prepare_receipt, verify_archive
from protected_export import CASES, CONTROL_NAMES, deliver, destination, packet, read_cost_controls
from receipt_signatures import load_trust, sign_receipt, verify_receipt
from scenario import checkpoint_once, utc
import workload_plan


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
        readiness = f"protected-{self.attempt}/gateway-readiness.json"
        checkpoint_once(self.root / readiness, {"run": self.run, "status": 401})
        sources[readiness] = sha256((self.root / readiness).read_bytes()).hexdigest()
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

    def test_preserves_exact_budget_and_estimate_bytes_and_rejects_changed_quote(self):
        estimate = {"profile": "apim-developer-mcp", "region": "eastus", "currency": "USD", "estimate_usd": "6.09"}
        quote = self.root / "cost-estimate.json"
        checkpoint_once(quote, estimate)
        checkpoint_once(self.root / "cost-binding.json", {"estimate_sha256": sha256(quote.read_bytes()).hexdigest(),
                                                          "profile": "apim-developer-mcp",
                                                          "ceiling_usd": "50", "reserved_usd": "6.09"})
        checkpoint_once(self.root / "budget.json", {"budget_amount": 100, "currency": "USD",
                                                    "thresholds_percent": [25, 50, 100], "recipient_verified": True})
        self.assertEqual(read_cost_controls(self.root, self.scope)["cost-estimate.json"], quote.read_bytes())
        quote.write_text(json.dumps(estimate | {"estimate_usd": "1.00"}))
        with self.assertRaisesRegex(ValueError, "cost controls differ"):
            read_cost_controls(self.root, self.scope)

    def test_retried_delivery_must_match_the_original_approved_run(self):
        directory = self.root / self.run
        journal = directory / "protected-read"
        journal.mkdir(parents=True, mode=0o700)
        now = utc()
        binding = self.scope | {"expires_at": (now + timedelta(hours=1)).isoformat()}
        checkpoint_once(directory / "binding.json", binding)
        quote = directory / "cost-estimate.json"
        checkpoint_once(quote, {"profile": "apim-developer-mcp", "region": "eastus", "currency": "USD",
                               "estimate_usd": "6.09"})
        checkpoint_once(directory / "cost-binding.json", {"estimate_sha256": sha256(quote.read_bytes()).hexdigest(),
                                                          "profile": "apim-developer-mcp",
                                                          "ceiling_usd": "50", "reserved_usd": "6.09"})
        checkpoint_once(directory / "budget.json", {"budget_amount": 100, "currency": "USD",
                                                     "thresholds_percent": [25, 50, 100], "recipient_verified": True})
        with patch.object(workload_plan, "cost_check", return_value="6.09"):
            plan = workload_plan.build(directory, binding, "protected-read", "apim-developer-mcp",
                                       ("replay",), "Lab Platform", {})
        workload_plan.record(journal, plan)
        checkpoint_once(journal / "started.json", {"run": self.run, "attempt": self.attempt,
                                                  "started_utc": (now - timedelta(minutes=2)).isoformat(),
                                                  "workload_plan_sha256": plan["plan_sha256"]})
        checkpoint_once(journal / "export-approval.json", {"sha256": "a" * 64})
        checkpoint_once(journal / "teardown-started.json", {"run": self.run, "attempt": self.attempt,
                                                           "utc": (now - timedelta(seconds=10)).isoformat()})
        cleanup = {"group_absent": True, "state_empty": True, "utc": now.isoformat()}
        checkpoint_once(directory / "cleanup.json", cleanup)
        checkpoint_once(journal / "teardown.json", cleanup)
        sources = self.sources()
        index = self.index(sources)
        index_path = journal / "evidence.json"
        index_path.write_bytes(index)
        index_path.chmod(0o600)
        controls = read_cost_controls(directory, binding)

        def delivery_zip(name, data, approved="a" * 64):
            archive = self.root / f"{name}.zip"
            packet(self.root, data, self.run, archive, controls=controls)
            archive.chmod(0o600)
            fingerprint = sha256(archive.read_bytes()).hexdigest()
            transfer = {"run": self.run, "attempt": self.attempt, "bytes": archive.stat().st_size,
                        "source_count": len(sources), "sha256": fingerprint, "index_sha256": sha256(data).hexdigest(),
                        "cost_sha256": {key: sha256(value).hexdigest() for key, value in controls.items()},
                        "verified_utc": now.isoformat(), "account_id": self.account, "container": "evidence",
                        "etag": "fixture-version", "approval_sha256": approved,
                        "blob": f"mcp/{self.run}/{self.attempt}/{fingerprint}.zip"}
            receipt = self.root / f"{name}.json"
            checkpoint_once(receipt, transfer)
            verify_archive(archive, self.run, transfer)
            return archive, receipt

        archive, receipt = delivery_zip("valid-retry", index)
        accepted = prepare_receipt(directory, archive, receipt, producer="producer", reviewer="reviewer")
        self.assertFalse(accepted["delivery_before_cleanup"])
        with self.assertRaisesRegex(ValueError, "original export approval"):
            prepare_receipt(directory, *delivery_zip("unapproved", index, "b" * 64),
                            producer="producer", reviewer="reviewer")

        target = next(iter(sources))
        (self.root / target).write_bytes(b'{"changed":true}')
        alternative = self.index(sources | {target: sha256((self.root / target).read_bytes()).hexdigest()})
        with self.assertRaisesRegex(ValueError, "differs from the original evidence"):
            prepare_receipt(directory, *delivery_zip("substituted", alternative),
                            producer="producer", reviewer="reviewer")

    @unittest.skipUnless(shutil.which("ssh-keygen"), "uses installed OpenSSH")
    def test_independent_signatures_bind_archive_cost_files_and_cleanup_order(self):
        sources = self.sources()
        message = self.index(sources)
        costs = {name: b'{"synthetic":true}' for name in CONTROL_NAMES}
        archive = self.root / "review.zip"
        packet(self.root, message, self.run, archive, controls=costs)
        archive.chmod(0o600)
        now = utc()
        delivery = {
            "run": self.run, "attempt": self.attempt, "bytes": archive.stat().st_size, "source_count": len(sources),
            "sha256": sha256(archive.read_bytes()).hexdigest(), "index_sha256": sha256(message).hexdigest(),
            "cost_sha256": {name: sha256(value).hexdigest() for name, value in costs.items()},
            "verified_utc": (now - timedelta(seconds=2)).isoformat(),
            "account_id": self.account, "container": "evidence", "etag": "version1", "approval_sha256": "a" * 64,
        }
        delivery["blob"] = f"mcp/{self.run}/{self.attempt}/{delivery['sha256']}.zip"
        started = {"run": self.run, "attempt": self.attempt, "utc": (now - timedelta(seconds=1)).isoformat()}
        cleanup = {"group_absent": True, "state_empty": True, "utc": now.isoformat()}
        receipt = closeout(self.run, delivery, started, cleanup, producer="producer", reviewer="reviewer")
        self.assertTrue(receipt["delivery_before_cleanup"])
        late = closeout(self.run, delivery | {"verified_utc": now.isoformat()}, started, cleanup,
                        producer="producer", reviewer="reviewer")
        self.assertFalse(late["delivery_before_cleanup"])
        verify_archive(archive, self.run, delivery)
        keys = {}
        for role in ("producer", "reviewer"):
            key = self.root / role
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            keys[role] = {"role": role, "public_key": " ".join(key.with_suffix(".pub").read_text().split()[:2])}
        registry = self.root / "registry.json"
        checkpoint_once(registry, {"scope": "lab", "signers": keys})
        trust = load_trust(registry, sha256(registry.read_bytes()).hexdigest(), "lab")
        file = self.root / "closeout.json"
        checkpoint_once(file, receipt)
        for role in ("producer", "reviewer"):
            sign_receipt(receipt, file.read_bytes(), file, role, self.root / role, trust)
        verify_receipt(receipt, file.read_bytes(), file, trust)
        with self.assertRaisesRegex(ValueError, "invalid producer signature"):
            verify_receipt(late, json.dumps(late).encode(), file, trust)
        with self.assertRaisesRegex(ValueError, "archived artifact differs"):
            verify_archive(archive, self.run, delivery | {"cost_sha256": {name: "a" * 64 for name in costs}})

