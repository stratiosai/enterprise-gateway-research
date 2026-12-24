from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import test_federation
import federation_native as native


class FederationNativeTest(unittest.TestCase):
    def setUp(self):
        self.binding, _, self.bundle = test_federation.fixture()
        self.binding["environment"] = self.bundle["environment"] = "lab"
        self.pair = {"verified_at": "2026-12-19T17:57:00Z", "expires_at": "2026-12-19T18:02:00Z", "routes": {}}
        self.settings = []
        for index, side in enumerate(native.GATEWAYS, 1):
            gateway = self.binding["gateways"][side]
            gateway["audience"] = test_federation.ident(80 + index)
            self.pair["routes"][side] = {"endpoint": f"https://gateway-{side}.azure-api.net/hf-lab/mcp"}
            for surface, runtime in (("foundry", "foundry-agent-service"), ("studio", "copilot-studio-agent"),
                                     ("codex-desktop", "codex-desktop-with-bridge")):
                settings = dict(gateway["connections"][surface], route=side, surface=surface, runtime=runtime,
                                endpoint=self.pair["routes"][side]["endpoint"], auth_mode="delegated-oauth",
                                tenant_id=self.binding["tenant_id"], scope=f"api://{gateway['audience']}/Mcp.Invoke",
                                observed_utc="2026-12-19T17:58:00Z", source={"fixture": f"{side}-{surface}-settings"})
                self.settings.append(settings)
            for row in self.bundle["gateway"]:
                if row["subscription_id"] == gateway["subscription_id"]:
                    row["audience"] = gateway["audience"]
        self.invocations = []
        for attempt in self.bundle["attempts"]:
            surface, side, _ = attempt["slot"].split("/")
            settings = next(row for row in self.settings if row["surface"] == surface and row["route"] == side)
            invocation = attempt | {"runtime": settings["runtime"], "invoked_utc": "2026-12-19T17:59:59Z",
                                    "source": {"fixture": attempt["slot"] + "-runtime"}}
            if surface == "codex-desktop":
                invocation.update(bridge_source={"fixture": attempt["slot"] + "-bridge"},
                                  bridge_request_id=attempt["request_id"], bridge_case_ref=attempt["case_ref"])
            self.invocations.append(invocation)

    def identify(self, source):
        return sha256(source["fixture"].encode()).hexdigest()

    def test_all_six_settings_and_eighteen_exact_primary_invocations(self):
        settings = native.verify_settings(self.binding, self.pair, self.settings, self.identify)
        result = native.verify_calls(self.binding, self.pair, settings, self.invocations, self.bundle, self.identify)
        self.assertEqual(result["verified_primary_receipts"], 18)
        self.assertTrue(result["independent_source_review_required"])
        bad = deepcopy(self.invocations)
        desktop = next(row for row in bad if row["runtime"] == "codex-desktop-with-bridge")
        desktop["bridge_case_ref"] = test_federation.ident(818)
        with self.assertRaisesRegex(ValueError, "distinct receipt"):
            native.verify_calls(self.binding, self.pair, settings, bad, self.bundle, self.identify)

    def test_progress_distinguishes_a_missing_gateway_call_from_missing_native_receipt(self):
        settings = native.verify_settings(self.binding, self.pair, self.settings, self.identify)
        subset = self.bundle | {key: self.bundle[key][:2] for key in ("attempts", "gateway", "backend")}
        subset |= {"review_mode": "progress", "pending_attempt_ids": [test_federation.ident(990)]}
        progress = native.verify_calls(self.binding, self.pair, settings, self.invocations[:1], subset, self.identify,
                                       progress=True)
        self.assertEqual(progress["verified_primary_receipts"], 1)
        self.assertEqual(len(progress["missing_gateway_primary_slots"]), 16)
        self.assertEqual(progress["missing_native_receipt_slots"], [self.invocations[1]["slot"]])
        self.assertEqual(progress["pending_attempt_ids"], subset["pending_attempt_ids"])
        with self.assertRaisesRegex(ValueError, "progress evidence cannot close"):
            native.verify_calls(self.binding, self.pair, settings, self.invocations[:1], subset, self.identify)

    def test_wrong_runtime_and_shared_session_are_rejected(self):
        bad = deepcopy(self.settings)
        bad[0]["runtime"] = "protocol-harness"
        with self.assertRaisesRegex(ValueError, "native runtime"):
            native.verify_settings(self.binding, self.pair, bad, self.identify)
        settings = native.verify_settings(self.binding, self.pair, self.settings, self.identify)
        source = deepcopy(self.bundle)
        attempts = deepcopy(self.invocations)
        source["attempts"][2]["session_ref"] = source["attempts"][0]["session_ref"]
        attempts[2]["session_ref"] = attempts[0]["session_ref"]
        with self.assertRaisesRegex(ValueError, "different test identities"):
            native.verify_calls(self.binding, self.pair, settings, attempts, source, self.identify)

    def test_native_artifacts_must_match_and_are_never_read_through_symlinks(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "studio-export.json"
            source.write_text(json.dumps({"redacted": True}))
            source.chmod(0o600)
            expected = {"file": source.name, "sha256": sha256(source.read_bytes()).hexdigest()}
            self.assertEqual(native.artifact(root, expected), expected["sha256"])
            alias = root / "link.json"
            alias.symlink_to(source)
            with self.assertRaises(OSError):
                native.artifact(root, expected | {"file": alias.name})
            with self.assertRaisesRegex(ValueError, "source digest"):
                native.artifact(root, expected | {"sha256": "0" * 64})

    def test_lab_matrix_cli_keeps_gate_open_without_bound_native_receipt(self):
        settings = native.verify_settings(self.binding, self.pair, self.settings, self.identify)
        result = native.verify_calls(self.binding, self.pair, settings, self.invocations, self.bundle, self.identify)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            binding, bundle, out, receipt = (root / name for name in ("binding.json", "bundle.json", "out.json", "native.json"))
            binding.write_text(json.dumps(self.binding))
            bundle.write_text(json.dumps(self.bundle))
            argv = ["verify", "--bindings", str(binding), "--bundle", str(bundle), "--out", str(out)]
            self.assertEqual(test_federation.federation.main(argv), 2)
            self.assertEqual(json.loads(out.read_text())["status"], "primary_reconciled_native_evidence_required")
            out.unlink()
            receipt.write_text(json.dumps(result | {"binding_sha256": sha256(binding.read_bytes()).hexdigest(),
                                                    "bundle_sha256": sha256(bundle.read_bytes()).hexdigest()}))
            receipt.chmod(0o600)
            self.assertEqual(test_federation.federation.main(argv + ["--native-receipt", str(receipt)]), 0)
            self.assertEqual(json.loads(out.read_text())["native_primary_receipts"], 18)
