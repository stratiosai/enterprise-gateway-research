from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
from unittest import TestCase
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("network_guest_probe", ROOT / "infra/lab/network/private_probe.py")
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)

import network_run
from network_run import deploy
from protected_stage import (
    ALTERNATE_NETWORK_VM, EDGE_PROFILE, EDGE_STAGE, NETWORK_PROFILE, NETWORK_STAGES, edge_feature_preflight,
    network_profile_for_stage, verify_network_client_cost, verify_network_client_image, verify_network_client_quota,
)
from verify_network_lab import binding, private, public, reconcile, serial_receipt
from scenario import checkpoint_once, digest
import workload_evidence

RUN = "eg-123456789abc"
SUB = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REQUEST = "dddddddd-dddd-dddd-dddd-dddddddddddd"
GROUP = f"/subscriptions/{SUB}/resourcegroups/rg-{RUN}/providers/"


class NetworkLabTest(TestCase):
    def setUp(self):
        self.manifest = {"run": RUN, "subscription_id": SUB, "expires_at": "2026-12-20T04:00:00Z"}
        self.outputs = {
            "private_only": True, "gateway_id": GROUP + f"microsoft.apimanagement/service/{RUN}-network-apim",
            "gateway_host": f"{RUN}-network-apim.azure-api.net",
            "gateway_endpoint_id": GROUP + f"microsoft.network/privateendpoints/{RUN}-gateway-private",
            "storage_id": GROUP + "microsoft.storage/storageaccounts/eg123456789abcnet",
            "storage_endpoint_id": GROUP + f"microsoft.network/privateendpoints/{RUN}-storage-private",
            "storage_host": "eg123456789abcnet.blob.core.windows.net",
            "integration_id": GROUP + f"microsoft.network/virtualnetworks/{RUN}-network/subnets/apim-integration",
            "client_subnet_id": GROUP + f"microsoft.network/virtualnetworks/{RUN}-network/subnets/private-test-clients",
            "probe_path": "/network-proof/probe", "gateway_private_ip": "10.84.25.36", "storage_private_ip": "10.84.25.37",
        }
        self.target = binding(self.manifest, self.outputs)

    def test_edge_and_direct_network_reservations_cannot_be_interchanged(self):
        with TemporaryDirectory() as folder:
            directory = Path(folder)
            cost_binding = directory / "cost-binding.json"
            cost_binding.write_text(json.dumps({"profile": NETWORK_PROFILE}))
            self.assertEqual(network_profile_for_stage(directory, "network-client"), NETWORK_PROFILE)
            with self.assertRaisesRegex(ValueError, "edge-waf cost reservation"):
                network_profile_for_stage(directory, EDGE_STAGE)
            cost_binding.write_text(json.dumps({"profile": EDGE_PROFILE}))
            self.assertEqual(network_profile_for_stage(directory, EDGE_STAGE), EDGE_PROFILE)
            self.assertEqual(network_profile_for_stage(directory, "network-foundation"), EDGE_PROFILE)
            with self.assertRaisesRegex(ValueError, "network cost reservation"):
                network_profile_for_stage(directory, "network-client")

    def test_edge_requires_existing_subscription_feature_registration(self):
        with patch("protected_stage.az", return_value={"properties": {"state": "NotRegistered"}}) as read:
            with self.assertRaisesRegex(ValueError, "already be registered"):
                edge_feature_preflight(self.manifest)
            read.assert_called_once_with(self.manifest, "feature", "show", "--namespace", "Microsoft.Network",
                                         "--name", "EnableApplicationGatewayNetworkIsolation")

    def test_binding_rejects_wrong_backend_scope_and_public_ip(self):
        with self.assertRaisesRegex(ValueError, "private-only route"):
            binding(self.manifest, self.outputs | {"storage_id": "/wrong/subscription"})
        with self.assertRaisesRegex(ValueError, "two distinct lab private"):
            binding(self.manifest, self.outputs | {"gateway_private_ip": "8.8.8.8"})

    def test_private_success_needs_exact_dns_and_response(self):
        payload = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        with patch("verify_network_lab.resolve", side_effect=[{"10.84.25.36"}, {"10.84.25.37"}]),                 patch("verify_network_lab.request", return_value=(200, {"x-network-proof-request": REQUEST}, payload)):
            self.assertEqual(private(self.target)["gateway_request"], REQUEST)
        with patch("verify_network_lab.resolve", return_value={"8.8.8.8"}),                 patch("verify_network_lab.request") as send:
            with self.assertRaisesRegex(ValueError, "DNS did not return"):
                private(self.target)
            send.assert_not_called()

    def test_public_403_must_be_the_network_denial(self):
        with patch("verify_network_lab.resolve", return_value={"8.8.8.8"}),                 patch("verify_network_lab.request", return_value=(403, {}, b"Public network access is disabled.")):
            self.assertTrue(public(self.target)["public_network_denial"])
        with patch("verify_network_lab.resolve", return_value={"8.8.8.8"}),                 patch("verify_network_lab.request", return_value=(403, {}, b"Missing permission")):
            with self.assertRaisesRegex(ValueError, "public-network-disabled"):
                public(self.target)

    def test_reconcile_disallows_mixing_output_bindings(self):
        binding_hash = "a" * 64
        receipts = {
            "control": {"sku": "StandardV2", "capacity": 1, "private_gateway": True, "private_backend": True,
                        "approved_private_endpoints": 2},
            "private": {"status": 200, "gateway_dns": "10.84.25.36", "storage_dns": "10.84.25.37",
                        "empty_synthetic_container": True, "gateway_request": REQUEST},
            "public": {"status": 403, "public_network_denial": True, "public_dns": ["8.8.8.8"]},
        }
        entries = {name: {"run": RUN, "plane": name, "bindings_sha256": binding_hash, "observed": value,
                          "utc": "2026-12-20T03:30:00Z"} for name, value in receipts.items()}
        self.assertEqual(reconcile(self.manifest, binding_hash, self.target, entries)["control"]["capacity"], 1)
        entries["private"]["bindings_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "same leased snapshot"):
            reconcile(self.manifest, binding_hash, self.target, entries)

    def test_offline_workload_review_recomputes_network_verdict(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            runs = root / ".local" / "scenarios"
            directory = runs / RUN
            journal = directory / "network-private"
            attempt = "d" * 32
            archive = root / "evidence" / RUN
            folder = archive / f"network-{attempt}"
            journal.mkdir(parents=True, mode=0o700)
            folder.mkdir(parents=True, mode=0o700)
            checkpoint_once(directory / "binding.json", self.manifest)
            checkpoint_once(journal / "started.json", {"run": RUN, "attempt": attempt,
                                                       "started_utc": "2026-12-20T03:25:00Z"})
            cleanup = {"utc": "2026-12-20T03:40:00Z", "group_absent": True, "state_empty": True}
            checkpoint_once(directory / "cleanup.json", cleanup)
            checkpoint_once(journal / "teardown.json", cleanup)
            checkpoint_once(folder / "bindings.json", self.outputs)
            snapshot_sha = digest(folder / "bindings.json")
            observations = {
                "control": {"sku": "StandardV2", "capacity": 1, "private_gateway": True, "private_backend": True,
                            "approved_private_endpoints": 2},
                "private": {"status": 200, "gateway_dns": self.target["gateway_private_ip"],
                            "storage_dns": self.target["storage_private_ip"],
                            "empty_synthetic_container": True, "gateway_request": REQUEST},
                "public": {"status": 403, "public_network_denial": True, "public_dns": ["8.8.8.8"]},
            }
            index = journal / "evidence.json"
            for name, observed in (observations | {"verify": observations}).items():
                checkpoint_once(folder / f"{name}.json",
                                {"run": RUN, "plane": name, "utc": "2026-12-20T03:30:00Z",
                                 "bindings_sha256": snapshot_sha, "observed": observed})

            def reindex():
                index.unlink(missing_ok=True)
                checkpoint_once(index, {"run": RUN, "attempt": attempt, "sha256": {
                    str(file.relative_to(archive)): digest(file) for file in folder.glob("*.json")}})

            def review():
                return workload_evidence.review(RUN, "network-private", digest(index), digest(journal / "teardown.json"))

            reindex()
            with patch.object(workload_evidence, "ROOT", root), patch.object(workload_evidence, "RUNS", runs):
                observed = review()["observed"]
                self.assertEqual((observed["private_http"], observed["public_http"], observed["private_endpoints"]),
                                 (200, 403, 2))
                self.assertFalse(observed["verification_reconstructed_offline"])
                self.assertIn("public_access_disabled_403", observed["assertions"])
                self.assertIn("approved_public_listener", observed["open_checks"])
                with self.assertRaisesRegex(ValueError, "original evidence index is available"):
                    workload_evidence.review(RUN, "network-private", digest(index), digest(journal / "teardown.json"),
                                             source_index=index)

                saved_attempt = folder / "recovered"
                saved_attempt.mkdir(mode=0o700)
                for original in folder.glob("*.json"):
                    checkpoint_once(saved_attempt / original.name, json.loads(original.read_text()))
                recovery_index = journal / "recovered-evidence.json"
                recovery_data = {"run": RUN, "attempt": attempt, "utc": "2026-12-20T03:35:00Z",
                                 "source": "same_live_run", "sha256": {
                                     str(source.relative_to(archive)): digest(source)
                                     for source in saved_attempt.glob("*.json")}}
                checkpoint_once(recovery_index, recovery_data)
                index.unlink()

                def review_same_run(source=recovery_index):
                    return workload_evidence.review(RUN, "network-private", digest(source),
                                                    digest(journal / "teardown.json"), source_index=source)

                outcome = review_same_run()
                self.assertEqual(outcome["index_source"], "original_recovery_journal")
                self.assertTrue(outcome["observed"]["original_binding_and_control_verified"])
                moved_index = root / "operator-index.json"
                checkpoint_once(moved_index, recovery_data)
                with self.assertRaisesRegex(ValueError, "original journal index"):
                    review_same_run(moved_index)
                original_control = folder / "control.json"
                raw_control = original_control.read_bytes()
                original_control.write_text("{}")
                with self.assertRaisesRegex(ValueError, "differs from its reviewed digest"):
                    review_same_run()
                original_control.write_bytes(raw_control)
                reindex()
                result = folder / "verify.json"
                conclusion = json.loads(result.read_text())
                conclusion["observed"]["public"]["status"] = 200
                result.write_text(json.dumps(conclusion))
                reindex()
                with self.assertRaisesRegex(ValueError, "differs from the saved"):
                    review()
                result.unlink()
                reindex()
                with self.assertRaisesRegex(ValueError, "all three original observations"):
                    review()
                recovered = root / "reviewed-sources.json"
                index.rename(recovered)

                def recover():
                    return workload_evidence.review(RUN, "network-private", digest(recovered),
                                                    digest(journal / "teardown.json"), source_index=recovered)

                reconstructed = recover()
                self.assertEqual(reconstructed["indexed_files_verified"], 4)
                self.assertTrue(reconstructed["observed"]["verification_reconstructed_offline"])
                self.assertFalse(reconstructed["azure_collection_performed"])
                self.assertFalse(index.exists())
                self.assertFalse(result.exists())
                partial = json.loads(recovered.read_text())
                del partial["sha256"][f"{folder.name}/private.json"]
                recovered.write_text(json.dumps(partial))
                with self.assertRaisesRegex(ValueError, "all three original observations"):
                    recover()

                with (patch.object(network_run, "ROOT", root), patch.object(network_run, "RUNS", runs),
                      patch.object(network_run, "utc", return_value=datetime.fromisoformat(cleanup["utc"]))):
                    observer = Mock(side_effect=AssertionError("a probe would have been repeated"))
                    self.assertEqual(len(network_run.collect_saved(self.manifest, attempt, invoke=observer)), 5)
                    saved = json.loads(result.read_text())
                    self.assertEqual(saved["observed"], observations)
                    self.assertTrue(saved["reconstructed_from_saved_observations"])
                    reindex()
                    self.assertTrue(review()["observed"]["verification_reconstructed_offline"])
                    (folder / "private.json").unlink()
                    with self.assertRaisesRegex(ValueError, "inside the private run"):
                        network_run.collect_saved(self.manifest, attempt, invoke=observer)
                    observer.assert_not_called()

    def test_vm_receipt_requires_same_nonce_and_fresh_run(self):
        now = datetime.now(timezone.utc)
        manifest = self.manifest | {"expires_at": (now + timedelta(minutes=10)).isoformat()}
        started = (now - timedelta(minutes=1)).isoformat()
        expected = {"nonce": "7" * 32}
        data = {"run": RUN, "nonce": expected["nonce"], "utc": now.isoformat(),
                "observed": {"status": 200, "empty_synthetic_container": True, "gateway_request": REQUEST,
                             "gateway_dns": self.target["gateway_private_ip"],
                             "storage_dns": self.target["storage_private_ip"]}}
        log = "boot message\nNETWORK_PROOF_V1 " + json.dumps(data) + "\n"
        self.assertEqual(serial_receipt(log, manifest, self.target, expected, started), data["observed"])
        escaped_log = repr(log.replace("\n", "\r\n").encode() + b"\x00")
        self.assertEqual(serial_receipt(escaped_log, manifest, self.target, expected, started), data["observed"])
        with self.assertRaisesRegex(ValueError, "malformed boot diagnostics"):
            serial_receipt("b'broken", manifest, self.target, expected, started)
        with self.assertRaisesRegex(ValueError, "repeated VM probe"):
            serial_receipt(log + log, manifest, self.target, expected, started)
        with self.assertRaisesRegex(ValueError, "nonce and lease"):
            serial_receipt(log, manifest, self.target, {"nonce": "8" * 32}, started)
        self.assertIsNone(serial_receipt("boot only", manifest, self.target, expected, started))

    def test_guest_checks_private_dns_and_checks_storage_response(self):
        payload = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        with patch.object(guest, "lookup", side_effect=[{"10.84.25.36"}, {"10.84.25.37"}]), \
                patch.object(guest, "request", return_value=(200, REQUEST, payload)) as send:
            self.assertEqual(guest.measure(self.target)["gateway_request"], REQUEST)
            send.assert_called_once_with(self.target["gateway_host"], "10.84.25.36", "/network-proof/probe")
        with patch.object(guest, "lookup", return_value={"10.84.25.37"}), patch.object(guest, "request") as send:
            with self.assertRaisesRegex(ValueError, "DNS did not match"):
                guest.measure(self.target)
            send.assert_not_called()

    def test_orchestrator_preserves_stage_order_and_review(self):
        issued = []

        def invoke(script, action, *args, timeout):
            stage = args[args.index("--stage") + 1]
            issued.append((action, stage))
            receipts = {"stage": stage, "creates": sorted(NETWORK_STAGES[stage][2])}
            return receipts | ({"plan_sha256": "a" * 64} if action == "plan" else {"sha256": "a" * 64})

        with TemporaryDirectory() as temp:
            journal = Path(temp)
            manifest = self.manifest | {"expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}
            deploy(manifest, journal, journal / "foundation.json", journal / "client.json",
                   invoke=invoke, approve=lambda *_: "a" * 64)
            self.assertEqual(issued, [(action, stage) for stage in NETWORK_STAGES for action in ("plan", "apply")])
            self.assertEqual(len(list(journal.glob("*.json"))), 8)

    def test_client_image_preflight_requires_exact_regional_x64_gen2_image(self):
        version = "24.04.202612110"
        manifest = self.manifest | {"region": "eastus", "tenant_id": "lab-tenant"}
        account = {"id": SUB, "tenantId": "lab-tenant", "state": "Enabled", "environmentName": "AzureCloud"}
        image = {"name": version, "architecture": "x64", "hyperVGeneration": "V2"}
        with patch("protected_stage.az", side_effect=[account, image]) as azure:
            verify_network_client_image(manifest, {"image_version": version})
            azure.assert_called_with(manifest, "vm", "image", "show", "--location", "eastus",
                                     "--urn", f"Canonical:ubuntu-24_04-lts:server:{version}")
        with patch("protected_stage.az", side_effect=[account, ValueError("VMImage not found")]):
            with self.assertRaisesRegex(ValueError, "Azure could not read Ubuntu image"):
                verify_network_client_image(manifest, {"image_version": version})
        with patch("protected_stage.az", side_effect=[account, image | {"architecture": "Arm64"}]):
            with self.assertRaisesRegex(ValueError, "x64 Gen2 Ubuntu image"):
                verify_network_client_image(manifest, {"image_version": version})
        runner = {"image_version": version, "vm_size": ALTERNATE_NETWORK_VM}
        with patch("protected_stage.az", side_effect=[account, image]):
            with self.assertRaisesRegex(ValueError, "NVMe support"):
                verify_network_client_image(manifest, runner)
        with patch("protected_stage.az", side_effect=[
            account, image | {"features": [{"name": "DiskControllerTypes", "value": "SCSI, NVMe"}]},
        ]):
            verify_network_client_image(manifest, runner)

    def test_client_quota_needs_family_regional_and_vm_capacity(self):
        manifest = self.manifest | {"region": "eastus"}
        rows = [{"name": {"value": name}, "currentValue": "0", "limit": str(limit)}
                for name, limit in (("cores", 10), ("standardBasv2Family", 2), ("virtualMachines", 1))]
        with patch("protected_stage.az", return_value=rows):
            verify_network_client_quota(manifest)
        with patch("protected_stage.az", return_value=[rows[0], rows[1] | {"limit": "0"}, rows[2]]):
            with self.assertRaisesRegex(ValueError, "standardbasv2family.*0 available, needs 2"):
                verify_network_client_quota(manifest)
        with patch("protected_stage.az", return_value=rows[:2]):
            with self.assertRaisesRegex(ValueError, "did not report.*virtualmachines"):
                verify_network_client_quota(manifest)
        alternate_rows = [rows[0], rows[1] | {"name": {"value": "StandardDlsv6Family"}}, rows[2]]
        with patch("protected_stage.az", return_value=alternate_rows):
            verify_network_client_quota(manifest, ALTERNATE_NETWORK_VM)

    def test_alternate_runner_requires_cost_for_exact_size_full_duration_and_disk(self):
        runner = {"vm_size": ALTERNATE_NETWORK_VM}
        line = {"usd": "3.29", "vm_size": ALTERNATE_NETWORK_VM, "vm_hourly_usd": "0.0893", "os_disk_usd": "3.008"}
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            estimate = directory / "cost-estimate.json"
            for priced_row in (line, line | {"vm_size": "Standard_B2ats_v2"}, line | {"usd": "3.18"}):
                estimate.write_text(json.dumps({"duration_hours": "2", "components": {"runner": priced_row}}))
                if priced_row == line:
                    verify_network_client_cost(directory, runner)
                else:
                    with self.assertRaisesRegex(ValueError, "exact VM size, full priced duration and OS disk"):
                        verify_network_client_cost(directory, runner)

    def test_declined_network_plan_is_never_applied(self):
        stage = "network-foundation"
        with TemporaryDirectory() as temp:
            journal = Path(temp)
            manifest = self.manifest | {"expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}
            with self.assertRaisesRegex(ValueError, "did not match"):
                invoke = Mock(return_value={"stage": stage, "plan_sha256": "b" * 64,
                                            "creates": sorted(NETWORK_STAGES[stage][2])})
                deploy(manifest, journal, journal / "foundation.json", journal / "client.json",
                       invoke=invoke, approve=lambda *_: "declined")
            self.assertEqual(invoke.call_count, 1)
