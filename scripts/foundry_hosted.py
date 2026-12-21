"""Provision the hosted OAuth connection and invoke a synthetic Foundry agent."""
import argparse
import json
from pathlib import Path
import os
import re
import subprocess
from time import sleep
from urllib.parse import urlsplit
from uuid import uuid4

from azure.core.credentials import AccessToken
from azure.identity import AzureCliCredential
import requests

from protected_probe import wait_for_gateway
from protected_stage import cloud_preflight, outputs
from protected_subjects import graph_request
from scenario import RUNS, az, checkpoint_once, guid, lab_cost, read, rg_scope, utc, verify_account

ARM = "https://management.azure.com"
API_VERSION = "2025-06-01"
PROJECT = "gateway-proof"
CONNECTION = "catalog-oauth"
AGENT = "protected-catalog"


def call(credential, scope, method, url, body=None, *, absent_ok=False):
    token = credential.get_token(scope).token
    with requests.request(method, url, json=body, timeout=(10, 100), allow_redirects=False,
                          headers={"Authorization": "Bearer " + token}) as response:
        if response.status_code == 404 and absent_ok:
            return None
        if not response.ok:
            try:
                error = response.json().get("error") or {}
                code = error.get("code") if isinstance(error, dict) else None
            except ValueError:
                code = None
            if not isinstance(code, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", code):
                code = "unavailable"
            raise ValueError(f"{method} returned HTTP {response.status_code} ({code})")
        return response.json() if response.content else None


def origin(manifest):
    account = manifest["run"] + "-foundry"
    return f"https://{account}.services.ai.azure.com/api/projects/{PROJECT}"


def callback_url(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or not (parsed.hostname == "global.consent.azure-apim.net"
                                       or parsed.hostname.endswith(".consent.azure-apihub.net"))
            or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.port not in (None, 443)
            or not parsed.path or parsed.path == "/"):
        raise ValueError("callback must be the exact Microsoft OAuth redirect shown for the lab connection")
    return value


def connection_url(manifest):
    run = manifest["run"]
    project = rg_scope(manifest) + f"/providers/Microsoft.CognitiveServices/accounts/{run}-foundry/projects/{PROJECT}"
    return ARM + project + f"/connections/{CONNECTION}?api-version={API_VERSION}"


def configure(manifest, credential, receipt):
    run = manifest["run"]
    root = RUNS / run
    identity = outputs(root, "identity")
    hosted = identity["hosted_client"]
    catalog = guid(identity["protected_route"]["catalog_app_id"])
    client = guid(hosted["client_id"])
    app_path = "/applications/" + guid(hosted["object_id"])
    web_app = graph_request(credential, "GET", app_path + "?$select=id,appId,displayName,signInAudience")
    if (web_app["appId"] != client or web_app["displayName"] != run + "-hosted"
            or web_app["signInAudience"] != "AzureADMyOrg"):
        raise ValueError("Foundry client identity differs from the reviewed application")
    gateway = f"https://{run}-apim.azure-api.net/catalog/mcp"
    tenant = manifest["tenant_id"]
    authority = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0"
    conn_uri = connection_url(manifest)
    expected = {"category": "RemoteTool", "target": gateway, "authType": "OAuth2",
                "authorizationUrl": authority + "/authorize", "tokenUrl": authority + "/token",
                "refreshUrl": authority + "/token", "scopes": [f"api://{catalog}/Catalog.Invoke", "offline_access"]}
    response = call(credential, ARM + "/.default", "GET", conn_uri, absent_ok=True)
    if response is None:
        secret = graph_request(credential, "POST", app_path + "/addPassword", {
            "passwordCredential": {"displayName": run + "-foundry", "endDateTime": manifest["expires_at"]},
        })
        try:
            response = call(credential, ARM + "/.default", "PUT", conn_uri, {
                "properties": expected | {"credentials": {"clientId": client, "clientSecret": secret["secretText"]},
                                          "metadata": {"type": "generic_mcp"}},
            })
        finally:
            secret.pop("secretText", None)
    props = response.get("properties") or {}
    if any(props.get(key) != value for key, value in expected.items()):
        raise ValueError("Foundry connection response did not establish the expected target and OAuth")
    candidate = (props.get("redirectUri") or props.get("redirectUrl")
                 or (props.get("metadata") or {}).get("redirectUri"))
    if candidate:
        candidate = callback_url(candidate)
    case = str(uuid4())
    agent = call(credential, "https://ai.azure.com/.default", "POST", origin(manifest) + "/agents?api-version=v1", {
        "name": AGENT, "definition": {"kind": "prompt", "model": "nano",
            "instructions": "Use only the configured read_record MCP tool for record R. Report its exact result.",
            "tools": [{"type": "mcp", "server_label": "catalog", "server_url": gateway,
                       "project_connection_id": CONNECTION, "allowed_tools": ["read_record"],
                       "require_approval": "never", "headers": {"x-mcp-case-ref": case}}]},
    })
    latest = (agent.get("versions") or {}).get("latest") or {}
    checkpoint_once(receipt, {"run": run, "case_reference": case, "hosted_client": client, "agent": agent["id"],
                             "version": agent.get("version") or latest.get("version"),
                             "callback": candidate, "connection_verified": True, "utc": utc().isoformat()})
    print("Foundry OAuth connection and prompt agent created. Callback returned:", bool(candidate))


def register_callback(manifest, credential, receipt):
    client = outputs(RUNS / manifest["run"], "identity")["hosted_client"]
    path = "/applications/" + guid(client["object_id"])
    app = graph_request(credential, "GET", path + "?$select=id,appId,displayName,web")
    if app["appId"] != client["client_id"] or app["displayName"] != manifest["run"] + "-hosted":
        raise ValueError("refusing to update another hosted application")
    connection = call(credential, ARM + "/.default", "GET", connection_url(manifest))["properties"]
    resolved = callback_url(connection.get("redirectUrl") or connection.get("redirectUri") or "")
    if (receipt["run"] != manifest["run"] or receipt["hosted_client"] != client["client_id"]
            or receipt["callback"] != resolved or connection["authType"] != "OAuth2"
            or connection["target"] != f"https://{manifest['run']}-apim.azure-api.net/catalog/mcp"):
        raise ValueError("the callback no longer matches the exact project connection")
    old = app.get("web", {}).get("redirectUris") or []
    if old and old != [resolved]:
        raise ValueError("another callback is already registered")
    if not old:
        graph_request(credential, "PATCH", path, {"web": {"redirectUris": [resolved]}})
    actual = graph_request(credential, "GET", path + "?$select=web")
    if actual["web"]["redirectUris"] != [resolved]:
        raise ValueError("the exact Foundry callback was not registered")
    print("The exact Foundry callback is registered.")


class LabBrowserCredential:
    def __init__(self, profile, tenant):
        self.profile = profile.resolve()
        self.tenant = tenant
        if not self.profile.is_dir() or self.profile.stat().st_mode & 0o077:
            raise ValueError("use a private Azure CLI profile signed in as the disposable user")

    def get_token(self, scope):
        result = subprocess.run(
            ["az", "account", "get-access-token", "--scope", scope, "--tenant", self.tenant,
             "--only-show-errors", "-o", "json"],
            env=os.environ | {"AZURE_CONFIG_DIR": str(self.profile)}, capture_output=True, text=True, timeout=45,
        )
        if result.returncode:
            raise ValueError("the separate browser-authenticated Azure CLI profile could not acquire a token")
        payload = json.loads(result.stdout)
        if payload["tenant"] != self.tenant:
            raise ValueError("the Azure CLI token came from another tenant")
        return AccessToken(payload["accessToken"], int(payload["expires_on"]))


def respond(manifest, receipt, label, response_file, profile, previous=None):
    if receipt["run"] != manifest["run"] or receipt["agent"] != AGENT:
        raise ValueError("Foundry agent receipt differs from this run")
    subjects = read(RUNS / manifest["run"] / "identity.inputs.json")["subjects"]
    credential = LabBrowserCredential(profile, manifest["tenant_id"])
    user = call(credential, "https://graph.microsoft.com/.default", "GET",
                "https://graph.microsoft.com/v1.0/me?$select=id")
    if user["id"] != subjects[label]:
        raise ValueError("the signed in account is not the selected disposable user")
    expires = lab_cost.timestamp(manifest["expires_at"])
    publication = RUNS / manifest["run"] / "publish-gateway.applied.json"
    print("Disposable Foundry caller verified. Waiting for the protected route.", flush=True)
    while not publication.is_file() and (expires - utc()).total_seconds() > 180:
        sleep(5)
    if not publication.is_file():
        raise ValueError("the protected route did not publish before the test window")
    wait_for_gateway(f"https://{manifest['run']}-apim.azure-api.net/catalog/mcp", expires)
    payload = {"input": 'Use read_record with {"record_id":"R"} and show the exact tool result.',
               "max_output_tokens": 512, "tool_choice": "required",
               "agent_reference": {"type": "agent_reference", "name": AGENT}}
    if previous:
        payload["previous_response_id"] = previous
    begin = utc().isoformat()
    result = call(credential, "https://ai.azure.com/.default", "POST",
                  origin(manifest) + "/openai/v1/responses", payload)
    rows = result.get("output") or []
    consents = [x["consent_link"] for x in rows if x.get("type") == "oauth_consent_request"]
    checkpoint_once(response_file, {"run": manifest["run"], "case_reference": receipt["case_reference"],
                                    "subject": label, "started": begin, "finished": utc().isoformat(),
                                    "response": result})
    print("Foundry response saved. OAuth consent pending:", bool(consents),
          "Native MCP call:", any(x.get("type") == "mcp_call" for x in rows))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["configure", "callback", "invoke"])
    parser.add_argument("--run", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--subject", choices=["A", "B"], default="A")
    parser.add_argument("--response", type=Path)
    parser.add_argument("--user-profile", type=Path)
    parser.add_argument("--previous")
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
            raise ValueError("invalid run")
        manifest = read(RUNS / args.run / "binding.json")
        if manifest["run"] != args.run:
            raise ValueError("the directory belongs to another run")
        if lab_cost.timestamp(manifest["expires_at"]) <= utc():
            raise ValueError("the lab lease has expired")
        verify_account(manifest, az(manifest, "account", "show"))
        cloud_preflight(manifest)
        if args.action == "invoke":
            if not args.response or not args.user_profile:
                raise ValueError("invoke requires a response path and the disposable user CLI profile")
            respond(manifest, read(args.receipt), args.subject, args.response, args.user_profile, args.previous)
        else:
            with AzureCliCredential(tenant_id=manifest["tenant_id"], process_timeout=20) as credential:
                if args.action == "configure":
                    configure(manifest, credential, args.receipt)
                else:
                    register_callback(manifest, credential, read(args.receipt))
    except (OSError, ValueError, KeyError, TypeError, requests.RequestException) as error:
        parser.exit(2, f"Foundry lab stopped: {error}\n")


if __name__ == "__main__":
    main()
