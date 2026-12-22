"""Review a synthetic publication, then verify its policy, discovery and catalog lifecycle."""

from copy import deepcopy
from secrets import token_urlsafe
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from catalog import compare
from catalog_release import promotion_metadata, verify_catalog, verify_source
import guard_policy
import local_scenario
import publish
from scenario import ROOT, utc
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


def catalog_observation(run, promotion, xml, revision):
    key, contract = next(iter(promotion_metadata(promotion)["assets"].items()))
    subscription = fixture_id("subscription")
    scope = {"run": run, "subscription_id": subscription}
    workspace = (f"/subscriptions/{subscription}/resourceGroups/rg-{run}/providers/Microsoft.ApiCenter/"
                 f"services/{run}-inventory/workspaces/default")
    source = (f"/subscriptions/{subscription}/resourceGroups/rg-{run}/providers/Microsoft.ApiManagement/"
              f"service/{run}-apim/apis/catalog")
    asset_id = f"{workspace}/apis/{key}"
    deployment = f"{asset_id}/deployments/pilot-{revision}"
    environment = f"{workspace}/environments/pilot"
    version = f"{asset_id}/versions/pilot-{revision}"
    definition = f"{version}/definitions/streamable"
    reviewed = contract | {"apim_api_id": source, "apim_revision": revision, "backend_id": "catalog",
                           "policy_sha256": guard_policy.sha256(xml), "environment": "pilot",
                           "deployment": f"pilot-{revision}", "version": f"pilot-{revision}",
                           "definition": "streamable", "version_lifecycle": "preview"}
    asset = {"key": key, "kind": "mcp", "owner": contract["owner"], "support": contract["support"],
             "endpoints": [contract["endpoint"]], "metadata": {"toolContractSha256": contract["tool_contract_sha256"]},
             "deployments": [{"id": deployment, "properties": {"state": "active", "environmentId": environment,
                                                               "definitionId": definition}}]}
    responses = {
        source: {"apiType": "mcp", "isCurrent": True, "isOnline": True, "protocols": ["https"],
                 "apiRevision": revision, "backendId": "catalog", "path": "catalog",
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


def catalog_lifecycle(run, promotion, baseline, updated):
    initial = catalog_observation(run, promotion, baseline, "1")
    upgraded = catalog_observation(run, promotion, updated, "2")

    def verify(observed, reviewed):
        asset = observed["asset"]
        revision = verify_source(observed["scope"], reviewed, observed["fetch"])
        selected = verify_catalog(observed["scope"], observed["workspace"], asset["key"], reviewed, asset, observed["fetch"])
        return {"source_revision": revision, "deployment": selected.rsplit("/", 1)[-1]}

    first = verify(initial, initial["reviewed"])
    second = verify(upgraded, upgraded["reviewed"])
    rejected = refusal(lambda: verify(upgraded, initial["reviewed"]), "source revision")
    rollback = verify(initial, initial["reviewed"])
    control = {"endpoint": "https://control.internal.example.com/tools", "owner": "control", "support": "control-queue"}
    withdrawn = initial["asset"]["key"]
    before = [initial["asset"], {"key": "control-tools", "kind": "mcp", "endpoints": [control["endpoint"]],
                                  "owner": control["owner"], "support": control["support"]}]
    if compare({"control-tools": control}, before)["differences"] != [{"key": withdrawn, "issue": "unexpected_asset"}]:
        raise ValueError("fixture did not detect the still-advertised retired route")
    remaining = [asset for asset in before if asset["key"] != withdrawn]
    withdrawal = compare({"control-tools": control}, remaining)
    if rollback != first or withdrawal != {"matching": ["control-tools"], "differences": []}:
        raise ValueError("fixture rollback or withdrawal did not restore the expected inventory")
    return {"published": first, "upgraded": second, "rolled_back": rollback,
            "stale_source_refused": rejected, "stale_catalog_entry_detected": True,
            "withdrawn": withdrawn, "control_preserved": True,
            "observations": "synthetic_source_and_catalog", "reader_and_invocation_verified": False}


def catalog_access(run, work, promotion):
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

    def lookup(token):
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
        downstream_attempts.append(reader)
        status, row = request(origin, "/records/R", backend_token)
        if status != 200:
            raise ValueError("the permitted fixture caller did not reach its Records decision")
        return row["record"], row["request_id"]

    runtime = catalog_app(invoke.verify, local_read, verify_gateway=forward.verify)
    if lookup(reader_token) != (200, visible) or lookup(excluded_token) != (403, {}):
        raise ValueError("fixture catalog visibility did not follow the reader grant")
    wrong_audience = request(runtime, "/mcp", reader_token, payload=READ, gateway=gateway_token)
    missing_scope = request(runtime, "/mcp", runtime_read_only, payload=READ, gateway=gateway_token)
    if wrong_audience != (401, None) or missing_scope != (403, None) or downstream_attempts:
        raise ValueError("catalog-only access reached the protected tool or its origin")
    status, result = request(runtime, "/mcp", runtime_allowed, payload=READ, gateway=gateway_token)
    if (status != 200 or result["result"].get("isError")
            or len(downstream_attempts) != 1 or ledger.counts() != {"attempted": 1, "completed": 1}):
        raise ValueError("the separate invocation grant did not allow exactly one protected read")
    return {"discovery_model": "synthetic_catalog_reader_role", "discovered": visible,
            "catalog_reader_http": 200, "excluded_reader_http": 403, "catalog_token_at_runtime_http": wrong_audience[0],
            "runtime_token_without_invoke_scope_http": missing_scope[0], "authorized_invocation_http": status,
            "denied_backend_invocations": 0, "authorized_backend_invocations": len(downstream_attempts),
            "records_decisions": ledger.counts(), "cloud_evidence": False}


def main(argv):
    def prepare(args):
        run = args.run
        manifest, registry = fixture()
        promotion = publish.proposal(manifest, registry)
        baseline = (ROOT / "examples/team-api-policy.xml").read_text()
        updated = baseline.replace("<value>pilot</value>", "<value>pilot-v2</value>", 1)
        if baseline == updated:
            raise ValueError("policy fixture no longer contains its expected version marker")
        approved = local_scenario.plan(run, args.expires_at, "governance",
                                       ("publication", "policy", "discovery", "catalog"),
                                       promotion_sha256=publish.digest(promotion),
                                       policy_sha256=guard_policy.sha256(baseline),
                                       updated_policy_sha256=guard_policy.sha256(updated),
                                       catalog_access_fixture=True)

        def catalog(work):
            return catalog_lifecycle(run, promotion, baseline, updated) | {"local_access": catalog_access(run, work, promotion)}

        actions = (lambda _: publication(manifest, registry, promotion), lambda _: policy_controls(baseline, updated),
                   lambda _: discovery(promotion), catalog)
        return approved, tuple(zip(NAMES, actions, strict=True))

    return local_scenario.main(argv, scenario="governance", names=NAMES, prepare=prepare)
