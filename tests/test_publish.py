from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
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

    def native_mcp_fixture(self):
        route = next(row for row in self.manifest["routes"] if row["name"] == "tools")
        gateway = f"/subscriptions/{uuid4()}/resourceGroups/lab/providers/Microsoft.ApiManagement/service/research"
        self.registry["hosts"][route["host"]]["apim_by_environment"] = {"sandbox": gateway}
        self.registry["backends"][route["backend"]]["apim_backends"] = {gateway.lower(): "catalog-origin"}
        xml = (publish.ROOT / "examples/team-api-policy.xml").read_bytes()
        binding = {"api_name": "catalog-tools", "policy_sha256": sha256(xml).hexdigest()}
        self.registry["native_mcp"] = {"sandbox": {"catalog": {"tools": binding}}}
        return gateway, xml, binding

    def test_native_mcp_handoff_binds_route_backend_and_reviewed_policy(self):
        gateway, xml, binding = self.native_mcp_fixture()
        plan = publish.proposal(self.manifest, self.registry)
        reviewed = publish.digest(plan)
        artifact = publish.render_mcp(self.manifest, self.registry, plan, reviewed, "tools", xml)
        self.assertEqual(artifact["apim_api_id"], gateway + "/apis/catalog-tools")
        self.assertEqual(artifact["terraform_inputs"], {"gateway_id": gateway, "route": {
            "name": "catalog-tools", "path": "catalog", "display_name": "catalog-tools", "backend": "catalog-origin",
        }})
        self.assertEqual(artifact["policy_xml"].encode(), xml)
        self.assertEqual(artifact["policy_sha256"], binding["policy_sha256"])
        self.assertEqual(artifact["catalog"]["catalog-tools"]["endpoint"], "https://tools.internal.example.com/catalog/mcp")
        self.assertFalse(artifact["deployment_performed"])
        with self.assertRaisesRegex(ValueError, "policy bytes differ"):
            publish.render_mcp(self.manifest, self.registry, plan, reviewed, "tools", xml + b" ")
        with self.assertRaisesRegex(ValueError, "select one reviewed MCP"):
            publish.render_mcp(self.manifest, self.registry, plan, reviewed, "records", xml)
        binding["api_name"] = "other-tools"
        with self.assertRaisesRegex(ValueError, "reviewed promotion and registry"):
            publish.render_mcp(self.manifest, self.registry, plan, reviewed, "tools", xml)

    def test_native_mcp_handoff_requires_inheritance_even_with_reviewed_bytes(self):
        _, xml, binding = self.native_mcp_fixture()
        broken = xml.replace(b"<base />", b"", 1)
        binding["policy_sha256"] = sha256(broken).hexdigest()
        plan = publish.proposal(self.manifest, self.registry)
        with self.assertRaisesRegex(ValueError, "parent-policy inheritance"):
            publish.render_mcp(self.manifest, self.registry, plan, publish.digest(plan), "tools", broken)

    def test_team_submission_receipt_must_match_the_promotion_and_catalog_asset(self):
        _, xml, _ = self.native_mcp_fixture()
        plan = publish.proposal(self.manifest, self.registry)
        handoff = publish.render_mcp(self.manifest, self.registry, plan, publish.digest(plan), "tools", xml)
        receipt = {"promotion_sha256": publish.digest(plan), "service": plan["service"], "owner": plan["owner"],
                   "catalog_asset": "catalog-tools", "synthetic_read_and_withdrawal_verified": True,
                   "cloud_evidence": False, "run": "eg-0123456789ab", "rehearsal_plan_sha256": "b" * 64}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "submission.json"
            path.write_text(json.dumps(receipt))
            path.chmod(0o600)
            approved = sha256(path.read_bytes()).hexdigest()
            self.assertEqual(publish.bind_submission_review(handoff, path, approved)["team_submission_review"]["receipt_sha256"],
                             approved)
            path.write_text(json.dumps(receipt | {"catalog_asset": "different-tools"}))
            with self.assertRaisesRegex(ValueError, "differs from the approved digest"):
                publish.bind_submission_review(handoff, path, approved)
            with self.assertRaisesRegex(ValueError, "different promotion, asset or scope"):
                publish.bind_submission_review(handoff, path, sha256(path.read_bytes()).hexdigest())

    def test_release_diff_scopes_both_reviews_and_preserves_catalog_owner(self):
        before = publish.proposal(self.manifest, self.registry)
        updated = deepcopy(self.manifest)
        tool = next(route for route in updated["routes"] if route["kind"] == "mcp")
        tool["path"] += "/v2"
        updated["routes"] = [route for route in updated["routes"] if route["kind"] != "web"]
        updated["budget"]["requests_per_minute"] -= 1
        after = publish.proposal(updated, self.registry)

        def compare(proposed=after, declared=updated, reviewed_sha=publish.digest(after)):
            return publish.release_diff(self.manifest, before, publish.digest(before), declared, proposed, reviewed_sha)

        diff = compare()
        self.assertEqual(set(diff["routes"]["removed"]), {"web"})
        self.assertEqual(set(diff["routes"]["changed"]), {"tools"})
        self.assertEqual(set(diff["governance_changes"]), {"budget"})
        old_new = diff["catalog_changes"]["changed"]["catalog-tools"]
        self.assertTrue(old_new["after"]["endpoint"].endswith("/v2"))
        self.assertEqual(old_new["before"]["owner"], old_new["after"]["owner"])
        self.assertFalse(diff["deployment_performed"])
        with self.assertRaisesRegex(ValueError, "both independently reviewed"):
            compare(reviewed_sha="0" * 64)

        moved = updated | {"environment": "test"}
        cross_environment = publish.proposal(moved, self.registry)
        with self.assertRaisesRegex(ValueError, "same service, owner, gateway and environment"):
            compare(proposed=cross_environment, declared=moved, reviewed_sha=publish.digest(cross_environment))

    def test_retirement_preserves_another_mcp_asset_and_refuses_unrelated_edits(self):
        route = next(route for route in self.manifest["routes"] if route["name"] == "tools")
        sibling = deepcopy(route)
        sibling.update(name="other-tools", path="/other-mcp")
        self.manifest["routes"].append(sibling)
        before = publish.proposal(self.manifest, self.registry)
        updated = deepcopy(self.manifest)
        updated["routes"] = [route for route in updated["routes"] if route["name"] != "tools"]

        def diff_for(manifest):
            after = publish.proposal(manifest, self.registry)
            return publish.release_diff(self.manifest, before, publish.digest(before),
                                        manifest, after, publish.digest(after))

        diff = diff_for(updated)
        intent = publish.retirement_intent(diff, "tools")
        self.assertEqual(intent["retiring_route"]["name"], "tools")
        self.assertEqual(set(intent["catalog_assets_to_withdraw"]), {"catalog-tools"})
        self.assertEqual(set(intent["catalog_assets_to_preserve"]), {"catalog-other-tools"})
        self.assertEqual(intent["release_diff_sha256"], publish.digest(diff))
        self.assertFalse(intent["deployment_performed"])
        with self.assertRaisesRegex(ValueError, "one selected route removal"):
            publish.retirement_intent(diff, "other-tools")

        updated["budget"]["requests_per_minute"] -= 1
        with self.assertRaisesRegex(ValueError, "no other release changes"):
            publish.retirement_intent(diff_for(updated), "tools")

    def test_withdraws_last_route_through_explicit_retirement_and_keeps_live_catalog_strict(self):
        from catalog_release import promotion_metadata

        tools = next(route for route in self.manifest["routes"] if route["name"] == "tools")
        self.manifest.update(environment="production", lifecycle="production", routes=[tools])
        previous = publish.proposal(self.manifest, self.registry)
        retired = self.manifest | {"lifecycle": "retired", "routes": []}
        with self.assertRaises(ValidationError):
            publish.proposal(self.manifest | {"routes": []}, self.registry)
        with self.assertRaises(ValidationError):
            publish.proposal(retired | {"routes": [tools]}, self.registry)
        proposed = publish.proposal(retired, self.registry)
        diff = publish.release_diff(self.manifest, previous, publish.digest(previous),
                                    retired, proposed, publish.digest(proposed))
        intent = publish.retirement_intent(diff, "tools")
        self.assertTrue(intent["service_retired"])
        self.assertEqual(set(intent["catalog_assets_to_withdraw"]), {"catalog-tools"})
        self.assertEqual(intent["catalog_assets_to_preserve"], {})
        with self.assertRaisesRegex(ValueError, "no MCP route"):
            promotion_metadata(proposed)

    def test_withdraws_last_mcp_route_while_preserving_the_web_service(self):
        previous = publish.proposal(self.manifest, self.registry)
        candidate = self.manifest | {"routes": [route for route in self.manifest["routes"] if route["kind"] != "mcp"]}
        proposed = publish.proposal(candidate, self.registry)
        diff = publish.release_diff(self.manifest, previous, publish.digest(previous),
                                    candidate, proposed, publish.digest(proposed))
        intent = publish.retirement_intent(diff, "tools")
        self.assertFalse(intent["service_retired"])
        self.assertEqual(set(intent["catalog_assets_to_withdraw"]), {"catalog-tools"})
        self.assertEqual(set(diff["routes"]["removed"]), {"tools"})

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
    def test_verify_tools_binds_exact_schemas_to_promotion_endpoint_and_release(self):
        route = self.manifest["routes"][2]
        output = {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}
        route["tools"][0]["output_schema_sha256"] = publish.digest(output)
        self.registry["backends"][route["backend"]]["tools"]["read_record"] = route["tools"][0].copy()
        plan = publish.proposal(self.manifest, self.registry)
        approved = publish.digest(plan)
        now = datetime.now(timezone.utc)
        captured = {
            "endpoint": next(route["endpoint"] for route in plan["routes"] if route["name"] == "tools"),
            "observed_at": now.isoformat(),
            "pages": [
                {"request_id": "first", "cursor": None, "response": {"jsonrpc": "2.0", "id": "first",
                    "result": {"tools": [], "nextCursor": "continue"}}},
                {"request_id": "second", "cursor": "continue", "response": {"jsonrpc": "2.0", "id": "second",
                    "result": {"tools": [{"name": "read_record", "inputSchema": {"type": "object"}, "outputSchema": output}]}}},
            ],
        }
        checked = publish.verify_discovery(plan, "tools", approved, captured, now - timedelta(minutes=1), now)
        self.assertEqual(checked["tool_schemas"]["read_record"]["output_schema_sha256"], publish.digest(output))
        for case in ("different endpoint", "changed schema", "missing output", "incomplete pages", "wrong cursor",
                     "unexpected tool", "duplicate tool", "different response ID", "before release"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                copy = deepcopy(captured)
                response = copy["pages"][1]["response"]
                tools = response["result"]["tools"]
                if case == "different endpoint":
                    copy["endpoint"] += "/elsewhere"
                elif case == "changed schema":
                    tools[0]["inputSchema"]["additionalProperties"] = False
                elif case == "missing output":
                    del tools[0]["outputSchema"]
                elif case == "incomplete pages":
                    copy["pages"].pop()
                elif case == "wrong cursor":
                    copy["pages"][1]["cursor"] = "unknown"
                elif case == "unexpected tool":
                    tools[0]["name"] = "unknown_tool"
                elif case == "duplicate tool":
                    tools.append(tools[0])
                elif case == "different response ID":
                    response["id"] = "unrelated"
                else:
                    copy["observed_at"] = (now - timedelta(minutes=2)).isoformat()
                publish.verify_discovery(plan, "tools", approved, copy, now - timedelta(minutes=1), now)
        with self.assertRaisesRegex(ValueError, "reviewed plan digest"):
            publish.verify_discovery(plan, "tools", "d" * 64, captured, now - timedelta(minutes=1), now)
