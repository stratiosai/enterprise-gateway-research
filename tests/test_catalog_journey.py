from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from catalog_journey import verify_journey
from catalog_release import document_hash, promotion_metadata
from publish import load, proposal
from scenario import utc


def fixture_inputs(promotion=None, release=None, review=None):
    if promotion is None:
        sample = ROOT / "examples/team-onboarding"
        promotion = proposal(load(sample / "manifest.yaml"), load(sample / "registry.yaml"))
    assets = promotion_metadata(promotion)["assets"]
    asset, = assets
    metadata = assets[asset]
    route, = promotion["routes"]
    if release is None:
        gateway = f"/subscriptions/{uuid4()}/resourceGroups/pilot/providers/Microsoft.ApiManagement/service/gateway"
        workspace = (f"/subscriptions/{uuid4()}/resourceGroups/lab/providers/"
                     "Microsoft.ApiCenter/services/lab/workspaces/default")
        release = {"run": "eg-0123456789ab", "tenant_id": route["authorization"]["tenant"],
                   "workspace_id": workspace, "promotion_sha256": document_hash(promotion), "routes": {
                       asset: {"apim_api_id": gateway + "/apis/service-desk", "deployment": "pilot-v1",
                               "apim_revision": "1", "policy_sha256": "a" * 64}}}
    workspace, run, tenant = (release[key] for key in ("workspace_id", "run", "tenant_id"))
    approved = release["routes"][asset]
    source = approved["apim_api_id"]
    deployment = f"{workspace}/apis/{asset}/deployments/{approved['deployment']}"
    if review is None:
        review = {"run": run, "workspace": workspace, "release_sha256": document_hash(release),
                  "observation_source_mode": "fixture", "observed_at": (utc() - timedelta(minutes=1)).isoformat(),
                  "verified": [{"key": asset, "deployment": deployment, "source_api": source,
                                "source_revision": approved["apim_revision"], "policy_sha256": approved["policy_sha256"],
                                "tool_contract_sha256": metadata["tool_contract_sha256"]}]}
    start = utc() - timedelta(seconds=30)

    def at(seconds):
        return (start + timedelta(seconds=seconds)).isoformat()

    reader = str(uuid4())
    discovery = {"run": run, "tenant_id": tenant, "reader_id": reader, "asset": asset,
                 "workspace_id": workspace, "deployment_id": deployment, "source_ref": "portal/discovery",
                 "observation_source_mode": "fixture", "observed_at": at(0)} | {
                     key: metadata[key] for key in ("owner", "support", "endpoint")}
    gateway = source.rsplit("/", 2)[0]
    binding = {"run": run, "tenant_id": tenant, "gateway_id": gateway, "release_sha256": document_hash(release),
               "observation_source_mode": "fixture", "start": at(0), "end": at(25), "attempts": []}
    packet = {key: [] for key in ("client", "gateway", "backend")}
    for index, (kind, outcome, allowed) in enumerate((
            ("catalog_only", "denied_before_forward", False), ("runtime_granted", "read_result", True))):
        offset = 1 + index * 5
        case, request = str(uuid4()), str(uuid4())
        subject = {"actor_id": reader, "client_id": route["authorization"]["clients"][0],
                   "tool": route["tools"][0]["name"], "policy_revision": "b" * 64}
        binding["attempts"].append(subject | {"case_ref": case, "expected": outcome})
        status = 200 if allowed else 403
        packet["client"].append({"run": run, "source_ref": f"client/{index}", "case_ref": case, "request_id": request,
                                 "endpoint": metadata["endpoint"], "credential_class": kind, "http_status": status,
                                 "protocol_result": "tool_result" if allowed else "gateway_denied",
                                 "sent_utc": at(offset), "utc": at(offset + 3)})
        packet["gateway"].append(subject | {"run": run, "source_ref": f"edge/{index}", "case_ref": case,
                                           "request_id": request, "gateway_id": gateway, "source_api_id": source,
                                           "trace_id": uuid4().hex, "span_id": uuid4().hex[:16], "http_status": status,
                                           "decision": "allow" if allowed else "deny_before_forward", "forwarded": allowed,
                                           "utc": at(offset + 1)})
        packet["backend"].append({"run": run, "source_ref": f"records/{index}", "request_id": request,
                                  "calls": int(allowed), "window_complete": True,
                                  "outcome": "result" if allowed else "not_invoked", "utc": at(offset + 2)})
    return {"promotion": promotion, "release": release, "catalog_review": review, "discovery": discovery,
            "incident_binding": binding, "incident_packet": packet}


class CatalogJourneyTest(unittest.TestCase):
    def test_binds_reader_and_exact_gateway_endpoint(self):
        sources = fixture_inputs()
        receipt = verify_journey(**sources)
        self.assertEqual(receipt["catalog_only_probe"]["backend_calls"], 0)
        self.assertEqual(receipt["authorized_probe"]["backend_calls"], 1)
        self.assertFalse(receipt["azure_collection_performed"])
        sources["incident_packet"]["gateway"][1]["source_api_id"] += "-another"
        with self.assertRaisesRegex(ValueError, "approved endpoint"):
            verify_journey(**sources)
        sources = fixture_inputs()
        sources["incident_packet"]["backend"][0]["calls"] = 1
        with self.assertRaisesRegex(ValueError, "lacks the exact gateway decisions"):
            verify_journey(**sources)

    def test_rejects_out_of_order_discovery_and_reused_source(self):
        sources = fixture_inputs()
        sources["discovery"]["observed_at"] = sources["incident_binding"]["end"]
        with self.assertRaisesRegex(ValueError, "does not follow discovery"):
            verify_journey(**sources)
        sources = fixture_inputs()
        sources["discovery"]["source_ref"] = sources["incident_packet"]["client"][1]["source_ref"]
        with self.assertRaisesRegex(ValueError, "independent source records"):
            verify_journey(**sources)

    def test_cli_requires_exact_source_bytes(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory).resolve()
            hashes = {}
            for name, item in fixture_inputs().items():
                path = folder / f"{name}.json"
                path.write_text(json.dumps(item))
                path.chmod(0o600)
                hashes[name] = sha256(path.read_bytes()).hexdigest()
            index = folder / "index.json"
            index.write_text(json.dumps(hashes))
            index.chmod(0o600)
            out = folder / "receipt.json"
            command = [sys.executable, str(ROOT / "scripts/catalog_journey.py"), "--index", str(index),
                       "--index-sha256", sha256(index.read_bytes()).hexdigest(), "--out", str(out)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(out.read_bytes())["source_sha256"], hashes)
            (folder / "discovery.json").write_text("{}")
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("differs from the approved digest", result.stderr)
