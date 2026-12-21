"""Verify approved Azure API Center publications against exact APIM source routes."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit

from catalog import API, ARM, advertised, expected_routes, inventory
from scenario import az, guid, rg_scope, verify_account
from tool_contract import reviewed_schemas

APIM_API = "2025-09-01-preview"
NAME = re.compile(r"[a-zA-Z0-9-]{3,90}")
SHA = re.compile(r"[a-f0-9]{64}")
APIM_ROUTE = re.compile(
    r"/subscriptions/([0-9a-f-]{36})/resourceGroups/[a-z0-9_.()-]{1,90}"
    r"/providers/Microsoft\.ApiManagement/service/[a-z0-9-]{1,50}/apis/[a-z0-9_-]{1,80}",
    re.IGNORECASE,
)


def document_hash(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def promotion_metadata(plan):
    assets = expected_routes(plan)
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
        if route["version_lifecycle"] != plan["lifecycle"]:
            raise ValueError(f"{key}: catalog version lifecycle differs from promotion")
        reviewed[key] = expected[key] | {field: route[field] for field in identifiers} | {
            "version_lifecycle": route["version_lifecycle"], "apim_api_id": route["apim_api_id"],
            "apim_subscription": guid(source[1]), "policy_sha256": route["policy_sha256"],
            "apim_revision": route["apim_revision"], "backend_id": route["backend_id"],
        }
    if len({row["apim_api_id"].lower() for row in reviewed.values()}) != len(reviewed):
        raise ValueError("same APIM route selected for multiple catalog assets")
    return workspace, reviewed


def arm_get(scope, resource, version, fetch, **params):
    query = f"?api-version={version}"
    if params:
        query += "&" + "&".join(f"{key}={value}" for key, value in params.items())
    item = fetch(scope, "rest", "--method", "get", "--url", ARM + resource + query)
    if item["id"].lower() != resource.lower():
        raise ValueError("Azure resource readback left its bound scope")
    return item["properties"]


def verify_source(scope, reviewed, fetch):
    source = reviewed["apim_api_id"]
    props = arm_get(scope, source, APIM_API, fetch)
    # Both spellings appear in the ARM contract. If both are returned they must agree.
    kinds = {props[key].lower() for key in ("type", "apiType") if props.get(key)}
    if (kinds != {"mcp"} or props.get("isCurrent") is not True or props.get("isOnline") is not True
            or props.get("protocols") != ["https"] or props.get("apiRevision") != reviewed["apim_revision"]):
        raise ValueError("APIM source revision, HTTPS, status or MCP type differs")
    mcp = props["mcpProperties"]
    endpoints = mcp["endpoints"]
    if isinstance(endpoints, list):
        if mcp.get("transportType") != "streamable" or len(endpoints) != 1 or endpoints[0].get("name") != "message":
            raise ValueError("APIM source is missing its single streamable MCP endpoint")
        uri = endpoints[0]["uriTemplate"]
        backend_id = source.rsplit("/apis/", 1)[0] + "/backends/" + reviewed["backend_id"]
        backend = arm_get(scope, backend_id, APIM_API, fetch)
        origin = urlsplit(props.get("serviceUrl", ""))
        if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
                or origin.query or origin.fragment or props["serviceUrl"] != backend.get("url")):
            raise ValueError("APIM source origin differs from the reviewed HTTPS backend")
    else:
        if props.get("backendId") != reviewed["backend_id"]:
            raise ValueError("APIM source backend differs from the reviewed backend")
        uri = endpoints["mcp"]["uriTemplate"]
    public_path = "/" + props["path"].strip("/") + "/" + uri.strip("/")
    if not uri.startswith("/") or urlsplit(reviewed["endpoint"]).path != public_path:
        raise ValueError("APIM MCP path differs from the approved advertised route")
    policy = arm_get(scope, source + "/policies/policy", APIM_API, fetch, format="rawxml")
    if policy["format"] != "rawxml" or sha256(policy["value"].encode()).hexdigest() != reviewed["policy_sha256"]:
        raise ValueError("APIM policy differs from the reviewed raw policy digest")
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
    unrelated = sorted(asset["key"] for asset in assets if asset["key"] not in reviewed)
    if unrelated != sorted(release.get("unrelated_assets", [])):
        raise ValueError("API Center inventory contains missing, duplicate or unexpected unrelated assets")
    return {"run": manifest["run"], "utc": datetime.now(timezone.utc).isoformat(),
            "release_sha256": document_hash(release),
            "workspace": workspace, "verified": rows, "unreviewed_assets": unrelated,
            "runtime_evidence": "requires_separate_reader_and_invocation_proof"}
