"""Review a synthetic publication, then verify its policy, discovery and catalog lifecycle."""

from copy import deepcopy
from datetime import timedelta
from hashlib import sha256
import re
from secrets import token_urlsafe
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid4, uuid5

from catalog import verify_withdrawal
from catalog_release import APIM_API, promotion_metadata, verify_catalog, verify_source
import guard_policy
import local_scenario
import mcp_plan_review
import publish
from receipt_signatures import unique_json
from scenario import ROOT, guid, utc
from tool_contract import schema_digest

NAMES = ("publication.json", "policy.json", "discovery.json", "catalog.json")
TOOL = {"name": "read_record", "inputSchema": {"type": "object", "required": ["record_id"],
                                               "properties": {"record_id": {"type": "string"}}}}


def fixture_id(label):
    return str(uuid5(NAMESPACE_URL, "https://fixture.example.com/governance/" + label))


def fixture():
    manifest = publish.load(ROOT / "examples/catalog.yaml")
    manifest.update(lifecycle="preview", open_decisions=[])
    owner = manifest["owner"]
    contacts = {key: manifest[key] for key in ("support_queue", "grant_owner", "suspension_contact")}
    registry = {
        "owners": {owner: contacts | {"processing_regions": ["eastus"], "limits": manifest["budget"].copy()}},
        "workspaces": {manifest["audit"]["destination"]: {"owner": owner, "region": "eastus",
                                                          "max_retention_days": 30}},
        "hosts": {}, "backends": {}, "routes": [],
    }
    for route in manifest["routes"]:
        route["host"] = route["name"] + ".internal.example.com"
        registry["hosts"][route["host"]] = {"owner": owner, "gateway": manifest["gateway"],
                                             "exposure": [route["exposure"]], "transports": [route["transport"]]}
        auth = route["authorization"]
        for field in ("tenant", "audience", "downstream_audience"):
            if field in auth:
                auth[field] = fixture_id(field if field == "tenant" else route["name"] + "-" + field)
        if "clients" in auth:
            auth["clients"] = [fixture_id(route["name"] + "-client")]
        for tool in route.get("tools", []):
            tool["schema_sha256"] = schema_digest(TOOL["inputSchema"])
        registry["backends"][route["backend"]] = {"owner": owner, "kind": route["kind"], "regions": ["eastus"],
                                                  "authorization": deepcopy(auth),
                                                  "tools": {tool["name"]: tool.copy() for tool in route.get("tools", [])}}
    return manifest, registry


def refusal(operation, reason):
    try:
        operation()
    except ValueError as error:
        if reason in str(error):
            return True
        raise
    raise ValueError(f"expected the fixture to refuse {reason}")


def publication(manifest, registry, promotion):
    other_team = deepcopy(registry)
    backend = next(route["backend"] for route in manifest["routes"] if route["kind"] == "mcp")
    other_team["backends"][backend]["owner"] = "fixture-other-team"
    expanded = deepcopy(manifest)
    route = next(route for route in expanded["routes"] if route["kind"] == "mcp")
    route["authorization"]["clients"].append(fixture_id("unreviewed-client"))
    return {
        "promotion_sha256": publish.digest(promotion), "approved_routes": sorted(r["name"] for r in promotion["routes"]),
        "cross_team_backend_refused": refusal(lambda: publish.proposal(manifest, other_team), "backend ownership"),
        "expanded_client_refused": refusal(lambda: publish.proposal(expanded, registry), "permission differs"),
    }


def native_release(handoff, initial, baseline):
    reviewed = initial["reviewed"]
    handoff_sha = publish.digest(handoff)
    resource = reviewed["apim_api_id"]
    gateway, api_name = resource.rsplit("/apis/", 1)
    url = f"https://management.azure.com{resource}?api-version={APIM_API}"
    source = initial["fetch"](initial["scope"], "rest", "--method", "get", "--url", url)["properties"]
    properties = {key: source[key] for key in ("path", "protocols", "backendId", "mcpProperties")}
    properties |= {"type": source["apiType"], "displayName": handoff["terraform_inputs"]["route"]["display_name"],
                   "subscriptionRequired": False}
    row = {"address": "module.catalog.azapi_resource.route", "mode": "managed",
           "type": "azapi_resource", "provider_name": mcp_plan_review.PROVIDER,
           "change": {"actions": ["create"], "after": {"parent_id": gateway, "name": api_name,
                      "type": mcp_plan_review.RESOURCE_TYPE, "body": {"properties": properties}}}}
    route_plan = {"resource_changes": [row]}
    verdict = mcp_plan_review.review(handoff, handoff_sha, route_plan)
    resource = resource + "/policies/policy"
    block = ('<return-response><set-status code="403" reason="Forbidden" />'
             '<set-body>{"error":{"code":"AccessBlockedByGateway"}}</set-body></return-response>')
    snapshot = {"resource": resource, "etag": '"fixture-blocked"',
                "xml": baseline.replace("<inbound>", "<inbound>" + block, 1)}
    policy_plan = guard_policy.draft_from_handoff(handoff, handoff_sha, baseline,
                                                  guard_policy.sha256(baseline), snapshot)
    if (policy_plan["preserved_server_blocks"] != 1
            or not guard_policy.block(guard_policy.policy(policy_plan["publish_xml"])[0][0])):
        raise ValueError("the draft did not preserve the synthetic security block")
    return {"handoff_sha256": handoff_sha, "terraform_review": verdict, "policy_resource": resource,
            "policy_plan_sha256": publish.digest(policy_plan), "preserved_server_blocks": 1,
            "observations": "synthetic_plan_and_policy_snapshot"}


def policy_controls(baseline, revision):
    malformed = baseline.replace("<base />", "", 1)
    unknown = baseline.replace("</backend>", "<forward-request /></backend>")
    merged, _ = guard_policy.prepare(baseline, baseline, revision)
    rolled_back, _ = guard_policy.prepare(revision, revision, baseline)
    if (guard_policy.tree(guard_policy.policy(merged)) != guard_policy.tree(guard_policy.policy(revision))
            or guard_policy.tree(guard_policy.policy(rolled_back)) != guard_policy.tree(guard_policy.policy(baseline))):
        raise ValueError("reviewed policy update or rollback did not match")
    return {"missing_inheritance_refused": refusal(lambda: guard_policy.prepare(baseline, baseline, malformed),
                                                   "parent-policy inheritance"),
            "unknown_live_drift_refused": refusal(lambda: guard_policy.prepare(baseline, unknown, revision),
                                                  "unrecognized live policy drift"),
            "policy_update_verified": True, "policy_rollback_verified": True}


def discovery(promotion):
    route = next(route for route in promotion["routes"] if route["kind"] == "mcp")
    observed_at = utc()

    def verify(tools):
        capture = {"endpoint": route["endpoint"], "observed_at": observed_at.isoformat(), "pages": [{
            "request_id": 1, "cursor": None, "response": {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}},
        }]}
        return publish.verify_discovery(promotion, route["name"], publish.digest(promotion),
                                        capture, observed_at, observed_at)

    observed = verify([TOOL])
    changed = TOOL | {"inputSchema": TOOL["inputSchema"] | {"required": ["record_id", "extra"]}}
    return {"tool_schemas": observed["tool_schemas"],
            "new_tool_refused": refusal(lambda: verify([TOOL, TOOL | {"name": "unreviewed"}]), "unapproved"),
            "changed_schema_refused": refusal(lambda: verify([changed]), "schema differs")}


def catalog_observation(run, promotion, handoff, xml, revision):
    key, contract = next(iter(promotion_metadata(promotion)["assets"].items()))
    subscription = fixture_id("subscription")
    scope = {"run": run, "subscription_id": subscription}
    workspace = (f"/subscriptions/{subscription}/resourceGroups/rg-{run}/providers/Microsoft.ApiCenter/"
                 f"services/{run}-inventory/workspaces/default")
    source = handoff["apim_api_id"]
    route = handoff["terraform_inputs"]["route"]
    asset_id = f"{workspace}/apis/{key}"
    deployment = f"{asset_id}/deployments/pilot-{revision}"
    environment = f"{workspace}/environments/pilot"
    version = f"{asset_id}/versions/pilot-{revision}"
    definition = f"{version}/definitions/streamable"
    reviewed = contract | {"apim_api_id": source, "apim_revision": revision, "backend_id": route["backend"],
                           "policy_sha256": guard_policy.sha256(xml), "environment": "pilot",
                           "deployment": f"pilot-{revision}", "version": f"pilot-{revision}",
                           "definition": "streamable", "version_lifecycle": "preview"}
    asset = {"key": key, "kind": "mcp", "owner": contract["owner"], "support": contract["support"],
             "endpoints": [contract["endpoint"]], "metadata": {"toolContractSha256": contract["tool_contract_sha256"]},
             "deployments": [{"id": deployment, "properties": {"state": "active", "environmentId": environment,
                                                               "definitionId": definition}}]}
    responses = {
        source: {"apiType": "mcp", "isCurrent": True, "isOnline": True, "protocols": ["https"],
                 "apiRevision": revision, "backendId": route["backend"], "path": route["path"],
                 "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}}},
        source + "/policies/policy": {"format": "rawxml", "value": xml},
        environment: {}, definition: {}, version: {"lifecycleStage": "preview"},
    }

    def fetch(target, *args):
        url = urlsplit(args[-1])
        if (target != scope or args[:4] != ("rest", "--method", "get", "--url")
                or url.scheme != "https" or url.netloc != "management.azure.com"):
            raise ValueError("fixture only permits exact scoped reads")
        return {"id": url.path, "properties": responses[url.path]}

    return {"asset": asset, "scope": scope, "workspace": workspace, "reviewed": reviewed, "fetch": fetch}


def catalog_lifecycle(run, promotion, handoff, initial, updated, retirement):
    upgraded = catalog_observation(run, promotion, handoff, updated, "2")

    def verify(observed, reviewed):
        asset = observed["asset"]
        revision = verify_source(observed["scope"], reviewed, observed["fetch"])
        selected = verify_catalog(observed["scope"], observed["workspace"], asset["key"], reviewed, asset, observed["fetch"])
        return {"source_revision": revision, "deployment": selected.rsplit("/", 1)[-1]}

    publish_started = monotonic_ns()
    first = verify(initial, initial["reviewed"])
    upgrade_started = monotonic_ns()
    second = verify(upgraded, upgraded["reviewed"])
    upgrade_finished = monotonic_ns()
    rejected = refusal(lambda: verify(upgraded, initial["reviewed"]), "source revision")
    rollback_started = monotonic_ns()
    rollback = verify(initial, initial["reviewed"])
    rollback_finished = monotonic_ns()
    control = {"key": "control-tools", "kind": "mcp", "endpoints": ["https://control.internal.example.com/tools"],
               "owner": "control", "support": "control-queue"}
    observed = utc()
    snapshot = {"workspace_id": initial["workspace"], "observed_at": observed.isoformat(),
                "assets": [initial["asset"], control]}
    after = snapshot | {"observed_at": (observed + timedelta(microseconds=1)).isoformat()}
    retirement_sha = publish.digest(retirement)
    stale = refusal(lambda: verify_withdrawal(retirement, retirement_sha, snapshot, after, initial["workspace"]),
                    "still advertised")
    withdrawal_started = monotonic_ns()
    withdrawal = verify_withdrawal(retirement, retirement_sha, snapshot, after | {"assets": [control]},
                                   initial["workspace"])
    withdrawal_finished = monotonic_ns()
    stage_ns = {
        "publication": upgrade_started - publish_started,
        "upgrade": upgrade_finished - upgrade_started,
        "rollback": rollback_finished - rollback_started,
        "withdrawal": withdrawal_finished - withdrawal_started,
    }
    if rollback != first or withdrawal["visible_controls"] != ["control-tools"]:
        raise ValueError("fixture rollback or withdrawal did not restore the expected inventory")
    return {"published": first, "upgraded": second, "rolled_back": rollback,
            "stale_source_refused": rejected, "stale_catalog_entry_detected": stale,
            "withdrawn": withdrawal["withdrawn_asset"], "control_preserved": True, "withdrawal": withdrawal,
            "observations": "synthetic_source_and_catalog", "reader_and_invocation_verified": False,
            "stage_ns": stage_ns}


def catalog_access(run, work, promotion, *, submission_started=None):
    from lifecycle_replay import READ, local_token_issuer, request
    from services.catalog_mcp.app import create_app as catalog_app
    from services.records.app import Decisions, create_app as records_app
    from services.shared.entra import DelegatedTokens, Forbidden, GatewayTokens, Unauthorized

    route = next(route for route in promotion["routes"] if route["kind"] == "mcp")
    auth = route["authorization"]
    reader, excluded, discovery_audience, gateway_client, gateway_subject = (
        fixture_id(run + "/" + label) for label in ("reader", "excluded", "directory", "gateway-client", "gateway")
    )
    client, = auth["clients"]
    tenant, runtime_audience, downstream_audience = (auth[key] for key in ("tenant", "audience", "downstream_audience"))
    mint, keys = local_token_issuer(tenant, "local-governance")
    discover = DelegatedTokens(tenant, discovery_audience, client, "Catalog.Read", role="Catalog.Reader")
    invoke = DelegatedTokens(tenant, runtime_audience, client, "Catalog.Invoke")
    forward = GatewayTokens(tenant, runtime_audience, gateway_client, gateway_subject)
    records = DelegatedTokens(tenant, downstream_audience, runtime_audience, "Records.Read")
    for verifier in (discover, invoke, forward, records):
        verifier.keys = keys

    metadata, = promotion_metadata(promotion)["assets"].values()
    visible = {key: metadata[key] for key in ("endpoint", "owner", "support")}
    directory_online = True

    def lookup(token):
        if not directory_online:
            return 503, {}
        try:
            discover.verify("Bearer " + token)
        except (Unauthorized, Forbidden):
            return 403, {}
        return 200, visible

    reader_token = mint(reader, discovery_audience, client, scp="Catalog.Read", roles=["Catalog.Reader"])
    excluded_token = mint(excluded, discovery_audience, client, scp="Catalog.Read")
    runtime_read_only = mint(reader, runtime_audience, client, scp="Catalog.Read")
    runtime_allowed = mint(reader, runtime_audience, client, scp="Catalog.Invoke")
    backend_token = mint(reader, downstream_audience, runtime_audience, scp="Records.Read")
    gateway_token = mint(gateway_subject, runtime_audience, gateway_client, roles=["Gateway.Forward"], idtyp="app")
    ledger = Decisions(work / "catalog-access.sqlite3")
    origin = records_app(records.verify, reader, excluded, ledger, token_urlsafe(32))
    downstream_attempts = []

    def local_read(assertion):
        if assertion != runtime_allowed:
            raise ValueError("unexpected identity reached the local Records adapter")
        status, row = request(origin, "/records/R", backend_token)
        if status != 200:
            raise ValueError("the permitted fixture caller did not reach its Records decision")
        downstream_attempts.append(guid(row["request_id"]))
        return row["record"], row["request_id"]

    runtime = catalog_app(invoke.verify, local_read, verify_gateway=forward.verify)
    discovery_status, discovered = lookup(reader_token)
    if (discovery_status, discovered) != (200, visible) or lookup(excluded_token) != (403, {}):
        raise ValueError("fixture catalog visibility did not follow the reader grant")
    wrong_audience = request(runtime, "/mcp", reader_token, payload=READ, gateway=gateway_token)
    missing_scope = request(runtime, "/mcp", runtime_read_only, payload=READ, gateway=gateway_token)
    if wrong_audience != (401, None) or missing_scope != (403, None) or downstream_attempts:
        raise ValueError("catalog-only access reached the protected tool or its origin")
    rpc_id = str(uuid4())
    call_started = monotonic_ns()
    status, result = request(runtime, "/mcp", runtime_allowed, payload=READ | {"id": rpc_id}, gateway=gateway_token)
    call_finished = monotonic_ns()
    if (status != 200 or result["id"] != rpc_id or result["result"].get("isError")
            or len(downstream_attempts) != 1 or ledger.counts() != {"attempted": 1, "completed": 1}):
        raise ValueError("the separate invocation grant did not allow exactly one protected read")
    receipt = {"discovery_model": "synthetic_catalog_reader_role", "discovered": visible,
               "catalog_reader_http": 200, "excluded_reader_http": 403, "catalog_token_at_runtime_http": wrong_audience[0],
               "runtime_token_without_invoke_scope_http": missing_scope[0], "authorized_invocation_http": status,
               "denied_backend_invocations": 0, "authorized_backend_invocations": len(downstream_attempts),
               "records_decisions": ledger.counts(), "cloud_evidence": False}
    if submission_started is not None:
        records_request, = downstream_attempts
        with ledger.transaction() as database:
            decision = database.execute("SELECT outcome FROM decisions WHERE request_id = ?", (records_request,)).fetchone()
        if decision != ("allow",) or not 0 <= submission_started <= call_started <= call_finished:
            raise ValueError("first protected call did not match the independent Records decision or timing")
        receipt["first_protected_call"] = {
            "scope": "local_rehearsal", "client_rpc_id": rpc_id,
            "catalog_call_id": guid(result["result"]["_meta"]["labCallId"]), "records_request_id": records_request,
            "records_outcome": decision[0], "elapsed_ns": call_finished - submission_started,
            "request_duration_ns": call_finished - call_started,
        }
        directory_online = False
        discovery_status, _ = lookup(reader_token)
        # The fixture translates the previously discovered consumer URL to the same local runtime.
        if discovery_status != 503 or discovered["endpoint"] != route["endpoint"]:
            raise ValueError("the inventory outage did not preserve the known route")
        denied_before = len(downstream_attempts)
        denied, _ = request(runtime, "/mcp", runtime_read_only, payload=READ, gateway=gateway_token)
        denied_after = len(downstream_attempts)
        replay_id = str(uuid4())
        allowed, replay = request(runtime, "/mcp", runtime_allowed, payload=READ | {"id": replay_id}, gateway=gateway_token)
        if (denied != 403 or denied_after != denied_before or allowed != 200 or replay["id"] != replay_id
                or replay["result"].get("isError") or ledger.counts() != {"attempted": 2, "completed": 2}
                or len(set(downstream_attempts)) != 2):
            raise ValueError("the known route did not retain runtime authorization during the catalog outage")
        with ledger.transaction() as database:
            row = database.execute("SELECT outcome FROM decisions WHERE request_id = ?", (downstream_attempts[-1],)).fetchone()
        if row != ("allow",):
            raise ValueError("the known route did not produce a matching Records allow during the catalog outage")
        receipt["catalog_outage"] = {"discovery_http": discovery_status, "known_route_invoke_http": allowed,
                                     "catalog_only_invoke_http": denied, "denied_backend_invocations": denied_after - denied_before,
                                     "fresh_records_request_id": downstream_attempts[-1]}
    return receipt


def verify_team_submission(promotion, reviewed_promotion, folder, reviewed_rehearsal):
    if publish.digest(promotion) != reviewed_promotion:
        raise ValueError("manifest or registry differs from the reviewed team promotion")
    run = folder.name.removeprefix("local-governance-")
    if folder.name != f"local-governance-{run}" or not re.fullmatch(r"eg-[a-f0-9]{12}", run):
        raise ValueError("expected the original local governance evidence directory")
    receipt = local_scenario.verify(folder, run, "governance", reviewed_rehearsal, NAMES)
    plan = local_scenario.check_plan(folder, run, "governance", reviewed_rehearsal)
    if plan.get("team_submission_promotion_sha256") != reviewed_promotion:
        raise ValueError("rehearsal was approved for a different team submission")
    evidence = {}
    for name in ("publication.json", "catalog.json"):
        data = local_scenario.source(folder, name)
        if sha256(data).hexdigest() != receipt["sha256"][name]:
            raise ValueError("team rehearsal evidence changed during review")
        evidence[name] = unique_json(data)
    publication, catalog = evidence["publication.json"], evidence["catalog.json"]
    expected_assets = promotion_metadata(promotion)["assets"]
    if len(expected_assets) != 1:
        raise ValueError("the governance rehearsal covers one MCP asset")
    asset, expected = next(iter(expected_assets.items()))
    access = catalog["local_access"]
    if (publication.get("team_submission_promotion_sha256") != reviewed_promotion
            or publication["promotion_sha256"] != plan["promotion_sha256"]
            or publication["native_release"]["handoff_sha256"] != plan["mcp_handoff_sha256"]
            or catalog["withdrawn"] != asset or catalog["control_preserved"] is not True
            or catalog["rolled_back"] != catalog["published"]
            or (catalog["published"]["source_revision"], catalog["upgraded"]["source_revision"]) != ("1", "2")
            or access["discovered"] != {key: expected[key] for key in ("endpoint", "owner", "support")}
            or access["cloud_evidence"] is not False or access["records_decisions"] != {"attempted": 1, "completed": 1}
            or access["catalog_reader_http"] != 200 or access["excluded_reader_http"] != 403
            or access["authorized_invocation_http"] != 200 or access["denied_backend_invocations"] != 0
            or access["catalog_token_at_runtime_http"] != 401 or access["runtime_token_without_invoke_scope_http"] != 403):
        raise ValueError("team rehearsal does not prove the reviewed catalog lifecycle and access controls")
    result = {"run": run, "service": promotion["service"], "owner": promotion["owner"], "catalog_asset": asset,
              "promotion_sha256": reviewed_promotion, "rehearsal_plan_sha256": reviewed_rehearsal,
              "rehearsal_evidence_sha256": receipt["sha256"], "synthetic_read_and_withdrawal_verified": True,
              "cloud_evidence": False}
    if plan.get("first_protected_call_required") is True:
        call = access["first_protected_call"]
        identifiers = {guid(call[key]) for key in ("client_rpc_id", "catalog_call_id", "records_request_id")}
        elapsed, duration = call["elapsed_ns"], call["request_duration_ns"]
        if (call["scope"] != "local_rehearsal" or call["records_outcome"] != "allow" or len(identifiers) != 3
                or type(elapsed) is not int or type(duration) is not int or not 0 < duration <= elapsed):
            raise ValueError("invalid first protected call timing or correlation evidence")
        result["first_protected_call"] = call
    if plan.get("local_stage_timings_required") is True:
        stage_ns = catalog["stage_ns"]
        if set(stage_ns) != {"publication", "upgrade", "rollback", "withdrawal"} or any(
            type(value) is not int or value <= 0 for value in stage_ns.values()
        ):
            raise ValueError("invalid local handoff stage durations")
        result["local_stage_ns"] = stage_ns
    if plan.get("catalog_outage_required") is True:
        outage = access["catalog_outage"]
        if (outage["discovery_http"] != 503 or outage["known_route_invoke_http"] != 200
                or outage["catalog_only_invoke_http"] != 403 or outage["denied_backend_invocations"] != 0
                or guid(outage["fresh_records_request_id"]) == guid(access["first_protected_call"]["records_request_id"])):
            raise ValueError("catalog outage evidence does not prove a fresh protected invocation")
        result["catalog_outage"] = outage
    return result


def main(argv):
    def prepare(args):
        run = args.run
        if (args.manifest is None) != (args.registry is None):
            raise ValueError("supply both the sandbox manifest and its separate rehearsal registry")
        submission = {}
        if args.manifest is not None:
            manifest, registry = publish.load(args.manifest), publish.load(args.registry)
            original = publish.proposal(manifest, registry)
            if manifest["environment"] != "sandbox" or manifest["lifecycle"] != "preview":
                raise ValueError("a team rehearsal requires a sandbox preview manifest")
            submission["team_submission_promotion_sha256"] = publish.digest(original)
        else:
            manifest, registry = fixture()
        baseline = (ROOT / "examples/team-api-policy.xml").read_text()
        updated = baseline.replace("<value>pilot</value>", "<value>pilot-v2</value>", 1)
        if baseline == updated:
            raise ValueError("policy fixture no longer contains its expected version marker")
        mcp_routes = [route for route in manifest["routes"] if route["kind"] == "mcp"]
        if len(mcp_routes) != 1:
            raise ValueError("the offline governance fixture requires one MCP route")
        route, = mcp_routes
        if (route["authorization"].get("claim") != "Catalog.Invoke" or len(route["authorization"].get("clients", [])) != 1
                or route.get("tools") != [{"name": TOOL["name"], "effect": "read",
                                         "schema_sha256": schema_digest(TOOL["inputSchema"])}]):
            raise ValueError("the offline governance fixture requires the synthetic Catalog read contract")
        subscription = fixture_id("subscription")
        gateway = (f"/subscriptions/{subscription}/resourceGroups/rg-{run}/providers/Microsoft.ApiManagement/"
                   f"service/{run}-apim")
        registry["hosts"][route["host"]]["apim_by_environment"] = {manifest["environment"]: gateway}
        api_name = manifest["service"]
        registry["backends"][route["backend"]]["apim_backends"] = {gateway.lower(): route["backend"] if submission else "catalog"}
        registry["native_mcp"] = {manifest["environment"]: {manifest["service"]: {
            route["name"]: {"api_name": api_name, "policy_sha256": guard_policy.sha256(updated)},
        }}}
        promotion = publish.proposal(manifest, registry)
        handoff = publish.render_mcp(manifest, registry, promotion, publish.digest(promotion),
                                     route["name"], updated.encode())
        initial = catalog_observation(run, promotion, handoff, baseline, "1")
        candidate = manifest | {"routes": [row for row in manifest["routes"] if row["name"] != route["name"]]}
        if not candidate["routes"]:
            candidate["lifecycle"] = "retired"
        proposed = publish.proposal(candidate, registry)
        diff = publish.release_diff(manifest, promotion, publish.digest(promotion),
                                    candidate, proposed, publish.digest(proposed))
        retirement = publish.retirement_intent(diff, route["name"])
        approved = local_scenario.plan(run, args.expires_at, "governance",
                                       ("publication", "policy", "discovery", "catalog"),
                                       promotion_sha256=publish.digest(promotion),
                                       policy_sha256=guard_policy.sha256(baseline),
                                       updated_policy_sha256=guard_policy.sha256(updated),
                                       catalog_access_fixture=True,
                                       first_protected_call_required=bool(submission),
                                       catalog_outage_required=bool(submission),
                                       local_stage_timings_required=bool(submission),
                                       retirement_sha256=publish.digest(retirement),
                                       mcp_handoff_sha256=publish.digest(handoff), **submission)

        submission_started = None

        def catalog(work):
            lifecycle = catalog_lifecycle(run, promotion, handoff, initial, updated, retirement)
            return lifecycle | {"local_access": catalog_access(run, work, promotion, submission_started=submission_started)}

        def approve_publication(_):
            nonlocal submission_started
            if submission:
                submission_started = monotonic_ns()
            result = publication(manifest, registry, promotion)
            return result | {"native_release": native_release(handoff, initial, baseline)} | submission

        actions = (approve_publication, lambda _: policy_controls(baseline, updated),
                   lambda _: discovery(promotion), catalog)
        return approved, tuple(zip(NAMES, actions, strict=True))

    return local_scenario.main(argv, scenario="governance", names=NAMES, prepare=prepare, inputs=("manifest", "registry"))
