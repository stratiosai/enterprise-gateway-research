from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

import test_federation_contract
import federation_catalog as catalog


class FederationCatalogTest(unittest.TestCase):
    def setUp(self):
        fixture = test_federation_contract.FederationContractTest()
        fixture.setUp()
        self.binding, self.pair, self.contract = fixture.binding, fixture.pair, fixture.contract
        for row in self.pair["routes"].values():
            row["origin"] = f"https://{row['run']}-federation.pilot.azurecontainerapps.io"
        self.manifest = {"run": "eg-432143214321", "tenant_id": self.binding["tenant_id"],
                         "subscription_id": self.binding["gateways"]["platform"]["subscription_id"],
                         "expires_at": (catalog.utc() + timedelta(minutes=1)).isoformat()}
        self.owners = {side: {"owner": f"{side}-team", "support": f"{side}-support", "apim_revision": "1"}
                       for side in catalog.GATEWAYS}
        self.plan = catalog.registration(self.manifest, self.binding, self.pair, self.owners, self.contract)

    def test_source_verification_requires_exact_passthrough_and_policy(self):
        by_id = {row["source_api"]: row for row in self.plan["entries"].values()}
        raw_xml = "<policies />"
        for row in by_id.values():
            row["policy_sha256"] = catalog.sha256(raw_xml.encode()).hexdigest()

        def get(scope, resource, version, fetch, **options):
            if resource.endswith("/policies/policy"):
                self.assertIn(resource.removesuffix("/policies/policy"), by_id)
                self.assertEqual(options, {"format": "rawxml"})
                return {"value": raw_xml}
            if resource.endswith("/backends/hf-lab"):
                api = resource.removesuffix("/backends/hf-lab") + "/apis/hf-lab"
                self.assertEqual(scope["subscription_id"], by_id[api]["subscription_id"])
                return {"url": by_id[api]["origin"]}
            self.assertEqual(scope["subscription_id"], by_id[resource]["subscription_id"])
            return {"type": "mcp", "path": "hf-lab", "protocols": ["https"], "isCurrent": True,
                    "apiRevision": "1", "backendId": "hf-lab", "mcpProperties": {
                        "endpoints": {"mcp": {"uriTemplate": "/mcp"}}}}

        fetch = Mock(side_effect=lambda scope, *_: {"tenantId": scope["tenant_id"], "id": scope["subscription_id"],
                                                   "environmentName": "AzureCloud", "state": "Enabled"})
        with patch.object(catalog, "arm_get", side_effect=get):
            catalog.verify_sources(self.plan, fetch)
            raw_xml = "<policies><inbound/></policies>"
            with self.assertRaisesRegex(ValueError, "policy differs"):
                catalog.verify_sources(self.plan, fetch)

    def test_registration_payload_keeps_each_owners_exact_advertised_gateway(self):
        before = [{"key": "unrelated"}]
        after = before + [{"key": key} for key in self.plan["entries"]]
        writer, checkpoint = Mock(), Mock()
        with patch.object(catalog, "verify_sources"), patch.object(catalog, "pages", return_value=[]), \
                patch.object(catalog, "inventory", side_effect=[before, after]), \
                patch.object(catalog, "catalog_verify", return_value={"registration_readback": True}):
            catalog.publish(self.manifest, self.plan, checkpoint, writer=writer)
        checkpoint.assert_called_once()
        deployments = [call.args for call in writer.call_args_list if "/deployments/" in call.args[2]]
        self.assertEqual(len(deployments), 2)
        for _, method, resource, payload in deployments:
            self.assertEqual(method, "put")
            owner = resource.split("/apis/")[1].split("/")[0]
            self.assertEqual(payload["properties"]["server"]["runtimeUri"], [self.plan["entries"][owner]["endpoint"]])
            self.assertNotIn("azurecontainerapps.io", str(payload))

    def test_publication_waits_for_catalog_recovery_and_the_reviewed_baseline(self):
        before = [{"key": "unrelated", "endpoints": ["https://approved.example.com/tools"]}]
        changed = [before[0] | {"endpoints": ["https://changed.example.com/tools"]}]
        after = before + [{"key": key} for key in self.plan["entries"]]
        plan = self.plan | {"inventory_baseline_sha256": catalog.inventory_fingerprint(before)}
        writer, checkpoint = Mock(), Mock()
        with patch.object(catalog, "verify_sources"), patch.object(catalog, "pages", return_value=[]), \
                patch.object(catalog, "inventory", side_effect=[ConnectionError("catalog offline"), changed,
                                                                 before, changed, before, before, after]), \
                patch.object(catalog, "catalog_verify", return_value={"registration_readback": True}):
            with self.assertRaisesRegex(ConnectionError, "catalog offline"):
                catalog.publish(self.manifest, plan, checkpoint, writer=writer)
            with self.assertRaisesRegex(ValueError, "reconcile before publication"):
                catalog.publish(self.manifest, plan, checkpoint, writer=writer)
            with self.assertRaisesRegex(ValueError, "changed during preflight"):
                catalog.publish(self.manifest, plan, checkpoint, writer=writer)
            checkpoint.assert_not_called()
            writer.assert_not_called()
            receipt = catalog.publish(self.manifest, plan, checkpoint, writer=writer)
            self.assertEqual(receipt["inventory_baseline_sha256"], plan["inventory_baseline_sha256"])
        checkpoint.assert_called_once()
        self.assertEqual(sum("/deployments/" in call.args[2] for call in writer.call_args_list), 2)

    def test_recovers_complete_or_partial_registration_after_lost_ack_without_replaying_writes(self):
        plan = self.plan | {"inventory_baseline_sha256": catalog.inventory_fingerprint([]), "pair_sha256": "f" * 64}
        raw_xml = "<policies />"
        for row in plan["entries"].values():
            row["policy_sha256"] = catalog.sha256(raw_xml.encode()).hexdigest()
        plan_bytes = json.dumps(plan).encode()
        for interrupted_side in ("platform", "domain"):
            with self.subTest(interrupted_side=interrupted_side):
                root = plan["root"]
                store = {root: {"id": root, "sku": {"name": "Free"}}}
                started = {}
                writes = []
                marker_sha = catalog.sha256(plan_bytes).hexdigest()
                sources = {}
                for row in plan["entries"].values():
                    source = row["source_api"]
                    sources[source] = (row["subscription_id"], {
                        "type": "mcp", "path": "hf-lab", "protocols": ["https"], "isCurrent": True,
                        "apiRevision": "1", "backendId": "hf-lab",
                        "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}}})
                    sources[source + "/policies/policy"] = (row["subscription_id"], {"value": raw_xml})
                    backend = source.rsplit("/apis/", 1)[0] + "/backends/hf-lab"
                    sources[backend] = (row["subscription_id"], {"url": row["origin"]})

                def fetch(scope, *args):
                    if args == ("account", "show"):
                        return {"tenantId": scope["tenant_id"], "id": scope["subscription_id"],
                                "environmentName": "AzureCloud", "state": "Enabled", "user": "omit this"}
                    command, method_flag, method, url_flag, url = args
                    resource = urlsplit(url).path
                    if resource in sources:
                        subscription, props = sources[resource]
                        self.assertEqual(scope["subscription_id"], subscription)
                        return {"id": resource, "properties": deepcopy(props)}
                    self.assertEqual((scope, command, method_flag, method, url_flag),
                                     (self.manifest, "rest", "--method", "get", "--url"))
                    resource = urlsplit(url).path
                    if resource in store:
                        return deepcopy(store[resource])
                    return {"value": [deepcopy(row) for key, row in store.items() if key.rsplit("/", 1)[0] == resource]}

                def writer(scope, method, resource, body):
                    self.assertEqual((scope, method), (self.manifest, "put"))
                    self.assertNotIn(resource, store)
                    writes.append(resource)
                    store[resource] = {"id": resource, "name": resource.rsplit("/", 1)[-1]} | body
                    if resource.endswith(f"/apis/federation-{interrupted_side}/deployments/leased-apim"):
                        raise ConnectionError("catalog accepted the write before its acknowledgement was lost")

                def checkpoint():
                    started.update(plan_sha256=marker_sha, utc=catalog.utc().isoformat())

                with self.assertRaisesRegex(ConnectionError, "acknowledgement was lost"):
                    catalog.publish(self.manifest, plan, checkpoint, fetch=fetch, writer=writer)
                original = writes.copy()
                receipt, observation = catalog.observe_registration(self.manifest, plan, marker_sha, started, fetch=fetch)
                self.assertEqual(writes, original)
                self.assertEqual(receipt["writes_performed"], 0)
                self.assertEqual(receipt["registration_readback"], interrupted_side == "domain")
                self.assertEqual([row["key"] for row in receipt["verified"]],
                                 ["federation-platform", "federation-domain"] if interrupted_side == "domain"
                                 else ["federation-platform"])
                self.assertNotIn("omit this", json.dumps(observation))
                with self.assertRaisesRegex(ValueError, "original approved attempt"):
                    catalog.recover_registration(self.manifest, plan, "b" * 64, started, fetch=fetch)

                with patch.object(catalog, "utc", return_value=catalog.timestamp(plan["expires_at"]) + timedelta(days=1)):
                    reviewed = catalog.verify_registration_observation(self.manifest, plan, marker_sha, observation)
                self.assertEqual(reviewed["registration_readback"], receipt["registration_readback"])
                self.assertEqual(reviewed["utc"], receipt["utc"])
                self.assertGreater(catalog.timestamp(reviewed["reviewed_at"]), catalog.timestamp(plan["expires_at"]))
                self.assertEqual(reviewed["verified"], receipt["verified"])
                self.assertFalse(reviewed["azure_collection_performed"])
                self.assertEqual(reviewed["observation_source_mode"], "fixture")
                self.assertGreater(reviewed["control_plane_reads_verified"], 8)
                self.assertEqual(reviewed["pair_sha256"], plan["pair_sha256"])

                altered = deepcopy(observation)
                altered["requests"][0]["scope"]["subscription_id"] = self.binding["gateways"]["domain"]["subscription_id"]
                with self.assertRaisesRegex(ValueError, "required scoped request"):
                    catalog.verify_registration_observation(self.manifest, plan, marker_sha, altered)
                requests = observation["requests"]
                for invalid in (requests[:-1], requests[1:2] + requests[:1] + requests[2:]):
                    with self.assertRaisesRegex(ValueError, "required scoped request"):
                        catalog.verify_registration_observation(self.manifest, plan, marker_sha,
                                                                observation | {"requests": invalid})
                altered = observation | {"requests": requests + requests[:1]}
                with self.assertRaisesRegex(ValueError, "unmatched control-plane read"):
                    catalog.verify_registration_observation(self.manifest, plan, marker_sha, altered)
                with self.assertRaisesRegex(ValueError, "reviewed run binding"):
                    catalog.verify_registration_observation(self.manifest, plan, "b" * 64, observation)

                with TemporaryDirectory() as directory:
                    directory = Path(directory)
                    packets = {"binding": json.dumps(self.manifest).encode(), "registration-plan": plan_bytes,
                               "observation": json.dumps(observation).encode()}
                    script = Path(catalog.__file__).resolve()
                    args = [sys.executable, str(script), "verify-registration-observation"]
                    for name, content in packets.items():
                        path = directory / f"{name}.json"
                        path.touch(mode=0o600)
                        path.write_bytes(content)
                        args.extend((f"--{name}", str(path)))
                    digest = catalog.sha256(packets["observation"]).hexdigest()
                    output = directory / "review.json"
                    args.extend(("--out", str(output), "--plan-sha256", marker_sha, "--observation-sha256"))
                    result = subprocess.run(args + ["0" * 64], text=True, capture_output=True)
                    self.assertIn("differs from the reviewed digest", result.stderr)
                    self.assertFalse(output.exists())
                    result = subprocess.run(args + [digest], text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0 if interrupted_side == "domain" else 2, result.stderr)
                    self.assertEqual(json.loads(output.read_text())["observation_sha256"], digest)

                    keys = ("federation-platform", "federation-domain")
                    workspace = plan["workspace"]
                    asset = keys[0]
                    deployment = f"{workspace}/apis/{asset}/deployments/leased-apim"
                    if interrupted_side == "domain":
                        withdrawal_plan = catalog.plan_withdrawal(self.manifest, plan, marker_sha, "platform", fetch)
                        deletes = []

                        def delete(scope, method, resource):
                            self.assertEqual((scope, method, resource), (self.manifest, "delete", deployment))
                            deletes.append(resource)
                            del store[resource]

                        withdrawal = catalog.apply_withdrawal(self.manifest, plan, marker_sha, withdrawal_plan,
                                                              Mock(), fetch=fetch, writer=delete)
                        self.assertEqual(deletes, [deployment])
                    else:
                        # The incomplete registration must be refused before projection checks.
                        withdrawal = {"run": plan["run"], "workspace": workspace, "withdrawn_asset": asset,
                                      "deployment": deployment, "asset_history_preserved": True,
                                      "deployment_absent": True, "before": {}, "after": {}}
                    withdrawal["registration_plan_sha256"] = marker_sha
                    review = [sys.executable, str(script), "verify-retirement", "--side", "platform",
                              "--plan-sha256", marker_sha]
                    for name, content in {"bindings": self.binding, "withdrawal-receipt": withdrawal}.items():
                        path = directory / f"{name}.json"
                        path.touch(mode=0o600)
                        raw = json.dumps(content).encode()
                        path.write_bytes(raw)
                        review.extend((f"--{name}", str(path)))
                        if name == "withdrawal-receipt":
                            review.extend(("--withdrawal-receipt-sha256", catalog.sha256(raw).hexdigest()))
                    retirement = directory / "retirement.json"
                    review.extend(("--registration-plan", str(directory / "registration-plan.json"),
                                   "--catalog-binding", str(directory / "binding.json"),
                                   "--registration-observation", str(directory / "observation.json"),
                                   "--out", str(retirement), "--registration-observation-sha256"))
                    result = subprocess.run(review + ["0" * 64], text=True, capture_output=True)
                    self.assertIn("registration observation differs from the reviewed digest", result.stderr)
                    self.assertFalse(retirement.exists())
                    result = subprocess.run(review + [digest], text=True, capture_output=True)
                    if interrupted_side == "domain":
                        self.assertEqual(result.returncode, 0, result.stderr)
                        proof = json.loads(retirement.read_text())
                        self.assertEqual(proof["visible_controls"], [keys[1]])
                        self.assertEqual(proof["registration_source_mode"], "fixture")
                        self.assertEqual(proof["source_sha256"]["registration_observation"], digest)
                        from federation_review import verify_catalog_retirement
                        result = verify_catalog_retirement(self.binding, proof["source_sha256"]["bindings"], proof)
                        self.assertEqual(result["catalog_registration_source_mode"], "fixture")
                    else:
                        self.assertIn("differs from the approved federation publication", result.stderr)
                        self.assertFalse(retirement.exists())

    def test_offline_retirement_links_two_sources_and_preserves_the_other_gateway(self):
        from federation_review import verify_catalog_retirement

        plan = self.plan | {"pair_sha256": "a" * 64}
        now = catalog.utc()
        plan["expires_at"] = (now + timedelta(minutes=5)).isoformat()
        workspace = plan["workspace"]
        rows = [{"key": key, "source_api": row["source_api"], "source_revision": row["apim_revision"],
                 "deployment": f"{workspace}/apis/{key}/deployments/{row['deployment']}",
                 "policy_sha256": row["policy_sha256"], "tool_contract_sha256": row["tool_contract_sha256"]}
                for key, row in plan["entries"].items()]
        publication = {"run": plan["run"], "workspace": workspace, "verified": rows, "registration_readback": True,
                       "pair_sha256": plan["pair_sha256"], "plan_sha256": "b" * 64,
                       "utc": (now - timedelta(minutes=2)).isoformat()}
        assets = [{"key": key, "kind": "mcp", "owner": row["owner"], "support": row["support"],
                   "endpoints": [row["endpoint"]]} for key, row in plan["entries"].items()]
        before = {"workspace_id": workspace, "observed_at": (now - timedelta(minutes=1)).isoformat(), "assets": assets}
        after = before | {"observed_at": now.isoformat(), "assets": [row for row in assets
                                                                    if row["key"] == "federation-domain"]}
        result = catalog.verify_retirement(self.binding, plan, publication, before, after, "platform", "b" * 64)
        result["source_sha256"] = {"bindings": "c" * 64, "registration_plan": "b" * 64}
        self.assertEqual(result["visible_controls"], ["federation-domain"])
        self.assertTrue(verify_catalog_retirement(self.binding, "c" * 64, result)["catalog_retirement_verified"])
        with self.assertRaisesRegex(ValueError, "pinned federation scope"):
            verify_catalog_retirement(self.binding, "d" * 64, result)
        with self.assertRaisesRegex(ValueError, "changed an unrelated asset"):
            catalog.verify_retirement(self.binding, plan, publication, before, after | {"assets": []},
                                      "platform", "b" * 64)
        changed = deepcopy(publication)
        changed["verified"][0]["deployment"] += "-different"
        with self.assertRaisesRegex(ValueError, "deployment or source differs"):
            catalog.verify_retirement(self.binding, plan, changed, before, after, "platform", "b" * 64)

    def test_withdrawal_deletes_only_one_deployment_and_observation_recovers_lost_acknowledgement(self):
        plan = self.plan
        scope = plan["workspace"]
        retired = "federation-platform"
        deployment = f"{scope}/apis/{retired}/deployments/leased-apim"
        assets = []
        for key, row in plan["entries"].items():
            assets.append({"key": key, "kind": "mcp", "owner": row["owner"], "support": row["support"],
                           "endpoints": [row["endpoint"]], "deployments": [
                {"id": f"{scope}/apis/{key}/deployments/leased-apim"}]})
        baseline = deepcopy(assets)
        history = {"versions": [{"id": "approved-version"}], "definitions": [{"id": "approved-definition"}]}
        def observed_inventory(*_, **__):
            return deepcopy(assets)

        marker = Mock()
        writes = []

        def lose_ack(manifest, method, resource):
            self.assertEqual((method, resource), ("delete", deployment))
            writes.append(resource)
            row = next(row for row in assets if row["key"] == retired)
            row.update(endpoints=[], deployments=[])
            raise ValueError("lost response")

        reviewed_source = lambda manifest, workspace, key, *_: f"{workspace}/apis/{key}/deployments/leased-apim"
        with patch.object(catalog, "verify_catalog", side_effect=reviewed_source), \
             patch.object(catalog, "inventory", side_effect=observed_inventory), \
             patch.object(catalog, "deployment_history", return_value=history):
            review = catalog.plan_withdrawal(self.manifest, plan, "0" * 64, "platform")
            with self.assertRaisesRegex(ValueError, "lost response"):
                catalog.apply_withdrawal(self.manifest, plan, "0" * 64, review, marker, writer=lose_ack)
            receipt = catalog.observe_withdrawal(self.manifest, review, marker.call_args.args[0])
            self.assertTrue(receipt["asset_history_preserved"])
            self.assertEqual(writes, [deployment])
            marker.assert_called_once()
            self.assertEqual(receipt["before"]["observed_at"], marker.call_args.args[0])
            projected = {row["key"]: row["endpoints"] for row in receipt["after"]["assets"]}
            self.assertEqual(projected[retired], [])
            self.assertTrue(projected["federation-domain"])

            assets[:] = deepcopy(baseline)
            assets[1]["endpoints"] = ["https://unexpected.example.com/tools"]
            with self.assertRaisesRegex(ValueError, "changed after"):
                catalog.apply_withdrawal(self.manifest, plan, "0" * 64, review, marker, writer=lose_ack)
            self.assertEqual(writes, [deployment])

    def test_other_origin_and_existing_asset_refused_before_writes(self):
        spoofed = deepcopy(self.pair)
        spoofed["routes"]["domain"]["origin"] = self.pair["routes"]["platform"]["origin"]
        with self.assertRaisesRegex(ValueError, "disposable backend"):
            catalog.registration(self.manifest, self.binding, spoofed, self.owners, self.contract)
        writer = Mock()
        with patch.object(catalog, "verify_sources"), patch.object(catalog, "inventory", return_value=[{"key": "federation-domain"}]), \
                self.assertRaisesRegex(ValueError, "already exist"):
            catalog.publish(self.manifest, self.plan, Mock(), writer=writer)
        writer.assert_not_called()
