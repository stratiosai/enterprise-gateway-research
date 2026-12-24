"""Verify approved Azure API Center publications against exact APIM source routes."""
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit
from xml.etree.ElementTree import ParseError

from catalog import API, ARM, advertised, expected_routes, inventory
from lab_cost import timestamp
from scenario import az, guid, rg_scope, verify_account
from tool_contract import reviewed_schemas

APIM_API = "2025-09-01-preview"
NAME = re.compile(r"[a-zA-Z0-9-]{3,90}")
SHA = re.compile(r"[a-f0-9]{64}")
RUNTIME_REVISION = re.compile(r"(?:[a-f0-9]{16}|[a-f0-9]{64})")
MAX_OBSERVATION_BYTES = 12 * 1024 * 1024
MAX_OBSERVATION_READS = 1500
APIM_ROUTE = re.compile(
    r"/subscriptions/([0-9a-f-]{36})/resourceGroups/[a-z0-9_.()-]{1,90}"
    r"/providers/Microsoft\.ApiManagement/service/[a-z0-9-]{1,50}/apis/[a-z0-9_-]{1,80}",
    re.IGNORECASE,
)


class UnmatchedCatalogRead(ValueError):
    """A saved observation does not contain the required control-plane read."""


def document_hash(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def promotion_metadata(plan, *, allow_empty=False):
    assets = expected_routes(plan, allow_empty=allow_empty)
    for route in plan["routes"]:
        if route["kind"] != "mcp":
            continue
        key = f"{plan['service']}-{route['name']}"
        host = urlsplit(assets[key]["endpoint"]).hostname
        if host.endswith((".azure-api.net", ".azurecontainerapps.io")) or "privatelink" in host.split("."):
            raise ValueError(f"{key}: use the reviewed consumer hostname")
        reviewed = reviewed_schemas(route["tools"])
        schemas = {name: fields if "output_schema_sha256" in fields else fields["schema_sha256"]
                   for name, fields in reviewed.items()}
        assets[key]["tool_contract_sha256"] = document_hash(schemas)
    return {"promotion_sha256": document_hash(plan), "assets": assets}


def verify_runtime_marker(policy, expected):
    markers = {node.get("value") for node in policy.iter("metadata") if node.get("name") == "policy_revision"}
    if not RUNTIME_REVISION.fullmatch(expected) or markers != {expected}:
        raise ValueError("reviewed runtime policy marker is absent or ambiguous in the APIM policy")


def binding(manifest, plan, release):
    """Turn protected review inputs into an exact, read-only catalog contract."""
    promotion = promotion_metadata(plan)
    expected = promotion["assets"]
    workspace = rg_scope(manifest) + f"/providers/Microsoft.ApiCenter/services/{manifest['run']}-inventory/workspaces/default"
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", manifest["run"])
            or release["run"] != manifest["run"] or guid(release["tenant_id"]) != guid(manifest["tenant_id"])
            or release["workspace_id"].lower() != workspace.lower()
            or release["promotion_sha256"] != promotion["promotion_sha256"]
            or set(release["routes"]) != set(expected)):
        raise ValueError("catalog release does not match the run, workspace or promotion plan")
    reviewed = {}
    unrelated = release.get("unrelated_assets", [])
    if (not isinstance(unrelated, list) or any(not NAME.fullmatch(key) or key in expected for key in unrelated)
            or len(set(unrelated)) != len(unrelated)):
        raise ValueError("invalid unrelated asset allowlist")
    for key, route in release["routes"].items():
        source = APIM_ROUTE.fullmatch(route["apim_api_id"])
        identifiers = ("environment", "deployment", "version", "definition")
        if (not source or not SHA.fullmatch(route["policy_sha256"])
                or any(not NAME.fullmatch(route[field]) for field in identifiers)
                or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", route["backend_id"])
                or not re.fullmatch(r"[1-9][0-9]{0,9}", route["apim_revision"])
                or route["version_lifecycle"] not in ("preview", "production")):
            raise ValueError(f"{key}: invalid release source or catalog references")
        marker = route.get("runtime_policy_revision")
        if marker is not None and not RUNTIME_REVISION.fullmatch(marker):
            raise ValueError(f"{key}: invalid reviewed runtime policy marker")
        if route["version_lifecycle"] != plan["lifecycle"]:
            raise ValueError(f"{key}: catalog version lifecycle differs from promotion")
        reviewed[key] = expected[key] | {field: route[field] for field in identifiers} | {
            "version_lifecycle": route["version_lifecycle"], "apim_api_id": route["apim_api_id"],
            "apim_subscription": guid(source[1]), "policy_sha256": route["policy_sha256"],
            "apim_revision": route["apim_revision"], "backend_id": route["backend_id"],
        }
        if marker is not None:
            reviewed[key]["runtime_policy_revision"] = marker
    if len({row["apim_api_id"].lower() for row in reviewed.values()}) != len(reviewed):
        raise ValueError("same APIM route selected for multiple catalog assets")
    return workspace, reviewed


def draft_team_release(manifest, plan, handoff, handoff_sha, policy_plan, policy_plan_sha,
                       publication, publication_sha, snapshot, target):
    """Prepare a read-only catalog verification binding from a guarded team publication."""
    from guard_policy import block, etag, policy, tree

    promotion = promotion_metadata(plan)
    if (document_hash(handoff) != handoff_sha or handoff.get("deployment_performed") is not False
            or handoff["promotion_sha256"] != promotion["promotion_sha256"]
            or handoff["catalog"] != promotion["assets"] or len(handoff["catalog"]) != 1
            or guid(handoff["scope"]["tenant"]) != guid(manifest["tenant_id"])):
        raise ValueError("the reviewed team handoff differs from the catalog promotion or tenant")
    resource = handoff["apim_api_id"] + "/policies/policy"
    evidence = policy_plan["release_evidence"]
    observed = publication["observed"]
    if (evidence["handoff_sha256"] != handoff_sha
            or evidence["team_submission_review"] != handoff["team_submission_review"]
            or publication["release_evidence"] != evidence or publication["outcome"] != "applied"
            or publication.get("refusal_stage") is not None or publication["plan_sha256"] != policy_plan_sha
            or any(item["resource"].lower() != resource.lower() for item in (policy_plan, publication, snapshot))
            or publication["expected_etag"] != policy_plan["expected_etag"]
            or publication["expected_live_sha256"] != policy_plan["expected_live_sha256"]
            or sha256(policy_plan["proposed_xml"].encode()).hexdigest() != handoff["policy_sha256"]):
        raise ValueError("the applied policy receipt does not match this team release")
    applied = policy(snapshot["xml"])
    digest = sha256(snapshot["xml"].encode()).hexdigest()
    if (observed["etag"] != etag(snapshot["etag"]) or observed["policy_sha256"] != digest
            or tree(applied) != tree(policy(policy_plan["publish_xml"]))):
        raise ValueError("the published policy readback differs from the applied receipt or reviewed XML")
    if publication["preserved_server_blocks"] != 0 or any(block(node) for node in applied.iter("return-response")):
        raise ValueError("the source API has an active security hold")
    target_fields = {"apim_revision", "environment", "deployment", "version", "definition"}
    if not target_fields <= target.keys() <= target_fields | {"unrelated_assets", "runtime_policy_revision"}:
        raise ValueError("catalog target must identify the reviewed version and deployment references")
    asset, = handoff["catalog"]
    workspace = rg_scope(manifest) + (f"/providers/Microsoft.ApiCenter/services/{manifest['run']}-inventory/workspaces/default")
    release = {"run": manifest["run"], "tenant_id": manifest["tenant_id"], "workspace_id": workspace,
               "promotion_sha256": promotion["promotion_sha256"], "unrelated_assets": target.get("unrelated_assets", []),
               "routes": {asset: {key: target[key] for key in target_fields} | {
                   "apim_api_id": handoff["apim_api_id"], "backend_id": handoff["terraform_inputs"]["route"]["backend"],
                   "policy_sha256": digest, "version_lifecycle": plan["lifecycle"]}},
               "release_evidence": evidence | {"policy_plan_sha256": policy_plan_sha,
                                              "policy_publication_sha256": publication_sha}}
    if "runtime_policy_revision" in target:
        verify_runtime_marker(applied, target["runtime_policy_revision"])
        release["routes"][asset]["runtime_policy_revision"] = target["runtime_policy_revision"]
    binding(manifest, plan, release)
    return release


def arm_get(scope, resource, version, fetch, **params):
    query = f"?api-version={version}"
    if params:
        query += "&" + "&".join(f"{key}={value}" for key, value in params.items())
    item = fetch(scope, "rest", "--method", "get", "--url", ARM + resource + query)
    if item["id"].lower() != resource.lower():
        raise ValueError("Azure resource readback left its bound scope")
    return item["properties"]


def verify_source(scope, reviewed, fetch, *, refuse_hold=False):
    source = reviewed["apim_api_id"]
    props = arm_get(scope, source, APIM_API, fetch)
    # Both spellings appear in the ARM contract. If both are returned they must agree.
    kinds = {props[key].lower() for key in ("type", "apiType") if props.get(key)}
    if (kinds != {"mcp"} or props.get("isCurrent") is not True or props.get("isOnline") is not True
            or props.get("protocols") != ["https"] or props.get("apiRevision") != reviewed["apim_revision"]
            or props.get("backendId") != reviewed["backend_id"]):
        raise ValueError("APIM source revision, HTTPS, status, backend or MCP type differs")
    uri = props["mcpProperties"]["endpoints"]["mcp"]["uriTemplate"]
    public_path = "/" + props["path"].strip("/") + "/" + uri.strip("/")
    if not uri.startswith("/") or urlsplit(reviewed["endpoint"]).path != public_path:
        raise ValueError("APIM MCP path differs from the approved advertised route")
    policy = arm_get(scope, source + "/policies/policy", APIM_API, fetch, format="rawxml")
    if policy["format"] != "rawxml" or sha256(policy["value"].encode()).hexdigest() != reviewed["policy_sha256"]:
        raise ValueError("APIM policy differs from the reviewed raw policy digest")
    if refuse_hold or "runtime_policy_revision" in reviewed:
        from guard_policy import block, policy as parse_policy

        try:
            parsed = parse_policy(policy["value"])
        except ParseError as error:
            raise ValueError("invalid APIM policy XML") from error
        if any(block(node) for node in parsed.iter("return-response")):
            raise ValueError("catalog source is under an active gateway hold")
        if "runtime_policy_revision" in reviewed:
            verify_runtime_marker(parsed, reviewed["runtime_policy_revision"])
    return props["apiRevision"]


def center_ref(workspace, value):
    if value.startswith("/workspaces/default/"):
        return workspace + value.removeprefix("/workspaces/default")
    return value


def verify_catalog(manifest, workspace, key, reviewed, asset, fetch):
    if (asset["kind"] != "mcp" or asset["owner"] != reviewed["owner"]
            or asset["support"] != reviewed["support"] or asset["endpoints"] != [reviewed["endpoint"]]
            or asset["metadata"].get("toolContractSha256") != reviewed["tool_contract_sha256"]):
        raise ValueError("API Center asset kind, ownership, URL or reviewed tool digest differs")
    visible = [row for row in asset["deployments"] if advertised(row)]
    asset_id = f"{workspace}/apis/{key}"
    deployment_id = f"{asset_id}/deployments/{reviewed['deployment']}"
    if len(visible) != 1 or visible[0]["id"].lower() != deployment_id.lower():
        raise ValueError("API Center advertised deployment differs from the reviewed deployment")
    props = visible[0]["properties"]
    environment_id = f"{workspace}/environments/{reviewed['environment']}"
    version_id = f"{asset_id}/versions/{reviewed['version']}"
    definition_id = f"{version_id}/definitions/{reviewed['definition']}"
    if (center_ref(workspace, props["environmentId"]).lower() != environment_id.lower()
            or center_ref(workspace, props["definitionId"]).lower() != definition_id.lower()):
        raise ValueError("API Center advertised deployment points to the wrong environment or definition")
    arm_get(manifest, environment_id, API, fetch)
    version = arm_get(manifest, version_id, API, fetch)
    arm_get(manifest, definition_id, API, fetch)
    if version["lifecycleStage"].lower() != reviewed["version_lifecycle"]:
        raise ValueError("API Center version lifecycle differs from the approved version")
    return deployment_id


def verify(manifest, plan, release, fetch=az):
    workspace, reviewed = binding(manifest, plan, release)
    tenant_id = guid(manifest["tenant_id"])
    subscriptions = {guid(manifest["subscription_id"])} | {row["apim_subscription"] for row in reviewed.values()}
    for subscription_id in sorted(subscriptions):
        scope = {"tenant_id": tenant_id, "subscription_id": subscription_id}
        verify_account(scope, fetch(scope, "account", "show"))
    assets = inventory(manifest, fetch, details=True)
    rows = []
    for key, contract in sorted(reviewed.items()):
        matches = [asset for asset in assets if asset["key"] == key]
        if len(matches) != 1:
            raise ValueError(f"{key}: missing or duplicate catalog asset")
        scope = {"tenant_id": tenant_id, "subscription_id": contract["apim_subscription"]}
        try:
            revision = verify_source(scope, contract, fetch)
            deployment = verify_catalog(manifest, workspace, key, contract, matches[0], fetch)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"{key}: {error}") from error
        rows.append({"key": key, "source_api": contract["apim_api_id"], "source_revision": revision,
                     "deployment": deployment, "policy_sha256": contract["policy_sha256"],
                     "tool_contract_sha256": contract["tool_contract_sha256"]})
        if "runtime_policy_revision" in contract:
            rows[-1]["runtime_policy_revision"] = contract["runtime_policy_revision"]
    unrelated = sorted(asset["key"] for asset in assets if asset["key"] not in reviewed)
    if unrelated != sorted(release.get("unrelated_assets", [])):
        raise ValueError("API Center inventory contains missing, duplicate or unexpected unrelated assets")
    receipt = {"run": manifest["run"], "utc": datetime.now(timezone.utc).isoformat(),
               "release_sha256": document_hash(release),
               "workspace": workspace, "verified": rows, "unreviewed_assets": unrelated,
               "runtime_evidence": "requires_separate_reader_and_invocation_proof"}
    if "release_evidence" in release:
        receipt["release_evidence"] = release["release_evidence"]
    return receipt


def observation_scope(scope):
    return {key: guid(scope[key]) for key in ("tenant_id", "subscription_id")}


def capture_reads(fetch):
    """Wrap a fetcher with bounded, scoped recording for private evidence."""
    requests = []
    total = 0

    def capture(scope, *args):
        nonlocal total
        if len(requests) >= MAX_OBSERVATION_READS:
            raise ValueError("catalog observation exceeded its read limit")
        response = fetch(scope, *args)
        if args == ("account", "show"):
            response = {key: response[key] for key in ("id", "tenantId", "state", "environmentName")}
        record = {"scope": observation_scope(scope), "request": list(args), "response": response}
        raw = json.dumps(record, separators=(",", ":"), allow_nan=False).encode()
        total += len(raw)
        if total > MAX_OBSERVATION_BYTES // 2:
            raise ValueError("catalog observation exceeded its size limit")
        requests.append(json.loads(raw))
        return response

    return capture, requests


def check_observation_size(observation):
    if len(json.dumps(observation, indent=2).encode()) + 1 > MAX_OBSERVATION_BYTES:
        raise ValueError("catalog observation exceeded its export size limit")


@contextmanager
def replay_reads(observation):
    if (observation["source_mode"] not in {"azure_control_plane", "fixture"}
            or not isinstance(observation["requests"], list)
            or not 1 <= len(observation["requests"]) <= MAX_OBSERVATION_READS):
        raise ValueError("catalog observation has an invalid source or read count")
    if timestamp(observation["observed_at"]) > datetime.now(timezone.utc):
        raise ValueError("catalog observation time is in the future")
    pending = iter(observation["requests"])
    exhausted = object()

    def replay(scope, *args):
        record = next(pending, exhausted)
        if not isinstance(record, dict) or record["scope"] != observation_scope(scope) or record["request"] != list(args):
            raise UnmatchedCatalogRead("saved control-plane read differs from the required scoped request")
        return record["response"]

    yield replay
    if next(pending, exhausted) is not exhausted:
        raise ValueError("catalog observation contains an unmatched control-plane read")


def observe(manifest, plan, release, fetch=az):
    """Verify the release and retain the scoped control-plane inputs read by that verifier."""
    capture, requests = capture_reads(fetch)
    receipt = verify(manifest, plan, release, capture)
    observation = {"run": receipt["run"], "observed_at": receipt["utc"],
                   "binding_sha256": document_hash(manifest), "release_sha256": receipt["release_sha256"],
                   "source_mode": "azure_control_plane" if fetch is az else "fixture", "requests": requests}
    check_observation_size(observation)
    return receipt, observation


def verify_observation(manifest, plan, release, observation):
    if (observation["run"] != manifest["run"] or observation["binding_sha256"] != document_hash(manifest)
            or observation["release_sha256"] != document_hash(release)):
        raise ValueError("catalog observation differs from the reviewed run binding or release")
    with replay_reads(observation) as replay:
        receipt = verify(manifest, plan, release, replay)
    return receipt | {"observed_at": observation["observed_at"], "azure_collection_performed": False,
                      "observation_source_mode": observation["source_mode"],
                      "control_plane_reads_verified": len(observation["requests"])}
