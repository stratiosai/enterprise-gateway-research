from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import unittest
from xml.etree import ElementTree as ET

from catalog_release import document_hash
from http_release import render, review
from publish import load, proposal

ROOT = Path(__file__).resolve().parents[1]


class ModelReleaseTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load(ROOT / "examples/team-onboarding/model-manifest.yaml")
        self.registry = load(ROOT / "examples/team-onboarding/model-registry.yaml")

    def handoff(self):
        plan = proposal(self.manifest, self.registry)
        return render(self.manifest, self.registry, plan, document_hash(plan), "model", kind="model")

    def test_pins_model_destination_delegated_caller_and_gateway_identity(self):
        report = self.handoff()
        root = ET.fromstring(report["policy_xml"])
        inbound = root.find("inbound")
        model = report["model_backend"]
        validation = inbound.find("validate-azure-ad-token")
        self.assertEqual(validation.attrib["tenant-id"], report["authorization"]["tenant"])
        self.assertEqual(validation.findtext("audiences/audience"), report["authorization"]["audience"])
        self.assertEqual(validation.findtext("client-application-ids/application-id"),
                         report["authorization"]["clients"][0])
        self.assertEqual(validation.find("required-claims/claim").attrib["name"], "scp")
        self.assertEqual(validation.findtext("required-claims/claim/value"), "Model.Invoke")
        self.assertEqual(inbound.find("set-backend-service").attrib, {"backend-id": model["backend_id"]})
        self.assertEqual(inbound.find("rewrite-uri").attrib,
                         {"template": "/openai/deployments/chat-pilot/chat/completions", "copy-unmatched-params": "false"})
        self.assertEqual(inbound.findtext("set-query-parameter/value"), "2024-10-21")
        self.assertIn('body.Remove("data_sources")', inbound.findtext("set-body"))
        self.assertEqual([item.attrib.get("name") for item in inbound.findall("set-header")],
                         ["api-key", "Authorization"])
        self.assertEqual(inbound[-1].attrib, {"resource": "https://cognitiveservices.azure.com",
                                             "client-id": model["identity_client_id"], "ignore-error": "false"})
        self.assertFalse(report["deployment_performed"])

    def test_refuses_unapproved_identity_origin_and_operations(self):
        original = deepcopy(self.registry)
        amend = self.registry["model_api"]["sandbox"]["service-desk"]["model"]["model_backend"]
        amend["identity_client_id"] = self.manifest["routes"][0]["authorization"]["clients"][0]
        with self.assertRaisesRegex(ValueError, "must be distinct"):
            self.handoff()
        self.registry = deepcopy(original)
        backend = self.registry["backends"]["service-desk-openai"]["https_by_gateway"]
        backend[next(iter(backend))] = "https://unapproved.openai.azure.com"
        with self.assertRaisesRegex(ValueError, "reviewed deployment"):
            self.handoff()
        self.registry = original
        self.manifest["routes"][0]["operations"][0]["path"] = "/embeddings"
        self.registry["backends"]["service-desk-openai"]["operations"][0]["path"] = "/embeddings"
        with self.assertRaisesRegex(ValueError, "exact POST"):
            self.handoff()

    def test_review_refuses_mutated_generated_policy_even_with_a_new_digest(self):
        report = self.handoff()
        report["policy_xml"] = report["policy_xml"].replace('ignore-error="false"', 'ignore-error="true"')
        report["policy_sha256"] = sha256(report["policy_xml"].encode()).hexdigest()
        with self.assertRaisesRegex(ValueError, "differs from the generated"):
            review(report, document_hash(report), {"resource_changes": []})
