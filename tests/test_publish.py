from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4

from jsonschema.exceptions import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import publish


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.manifest = publish.load(publish.ROOT / "examples/catalog.yaml")
        self.manifest["open_decisions"] = []
        self.manifest["lifecycle"] = "preview"
        self.registry = {"hosts": {}, "backends": {}, "owners": {}, "workspaces": {}, "routes": []}
        owner = self.manifest["owner"]
        self.registry["owners"][owner] = {key: self.manifest[key] for key in
                                          ("support_queue", "grant_owner", "suspension_contact")}
        self.registry["owners"][owner].update(processing_regions=["eastus"], limits=self.manifest["budget"].copy())
        self.registry["workspaces"][self.manifest["audit"]["destination"]] = {
            "owner": owner, "region": "eastus", "max_retention_days": 30,
        }
        for route in self.manifest["routes"]:
            route["host"] = route["name"] + ".internal.example.com"
            self.registry["hosts"][route["host"]] = {
                "owner": owner, "gateway": "central", "exposure": [route["exposure"]],
                "transports": [route["transport"]],
            }
            auth = route["authorization"]
            for field in ("tenant", "audience", "downstream_audience"):
                if field in auth:
                    auth[field] = str(uuid4())
            if "clients" in auth:
                auth["clients"] = [str(uuid4())]
            for tool in route.get("tools", []):
                tool["schema_sha256"] = publish.digest({"type": "object"})
            self.registry["backends"][route["backend"]] = {
                "owner": owner, "kind": route["kind"], "regions": ["eastus"],
                "authorization": auth.copy(), "tools": {tool["name"]: tool.copy() for tool in route.get("tools", [])},
            }

    def test_design_passes_but_unresolved_proposal_is_refused(self):
        design = publish.load(publish.ROOT / "examples/catalog.yaml")
        publish.validate_declaration(design)
        with self.assertRaisesRegex(ValueError, "open controls"):
            publish.proposal(design, self.registry)

    def test_approved_proposal_binds_backend_and_registry_by_digest(self):
        plan = publish.proposal(self.manifest, self.registry)
        self.assertEqual(plan["manifest_sha256"], publish.digest(self.manifest))
        self.assertEqual(plan["review_registry_sha256"], publish.digest(self.registry))
        self.assertTrue(all(route["endpoint"].startswith("https://") for route in plan["routes"]))

    def test_refuses_route_overlap_and_raw_logging(self):
        self.manifest["routes"][1]["host"] = self.manifest["routes"][0]["host"]
        with self.assertRaisesRegex(ValueError, "overlapping"):
            publish.validate_declaration(self.manifest)
        self.manifest["audit"]["capture_bodies"] = True
        with self.assertRaises(ValidationError):
            publish.validate_declaration(self.manifest)

    def test_refuses_changed_tool_and_broadened_permissions(self):
        route = self.manifest["routes"][2]
        route["tools"][0]["schema_sha256"] = publish.digest({"type": "string"})
        with self.assertRaisesRegex(ValueError, "no matching approval"):
            publish.proposal(self.manifest, self.registry)
        route["authorization"]["clients"] = [str(uuid4())]
        with self.assertRaisesRegex(ValueError, "permission differs"):
            publish.proposal(self.manifest, self.registry)

    def test_duplicate_yaml_keys_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "duplicate.yaml"
            path.write_text("owner: team-a\nowner: team-b\n")
            with self.assertRaisesRegex(ValueError, "unique strings"):
                publish.load(path)
