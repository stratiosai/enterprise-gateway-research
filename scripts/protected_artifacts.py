"""Build, publish and bind the image and versioned secrets for a disposable runtime."""

import argparse
import base64
import json
import os
import re
import secrets
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path

import requests
from azure.core.exceptions import AzureError
from azure.identity import AzureCliCredential

from protected_stage import (
    EDGE_PROFILE, EDGE_RUNTIME_STAGE, cloud_preflight, cost_check, outputs, protected_profile, scoped_federation_stage,
)
from scenario import ROOT, RUNS, az, command, guid, lab_cost, provider_override, read, rg_scope, run_lock, utc, write_once

GRAPH = "https://graph.microsoft.com/v1.0"
REPOSITORY = "protected-read"
ACR_USER = "00000000-0000-0000-0000-000000000000"


def build(image):
    command("docker", "build", "--platform", "linux/amd64", "--tag", image, str(ROOT / "services"), timeout=900)
    architecture = command("docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image).strip()
    if architecture != "linux/amd64":
        raise ValueError("runtime image architecture must be Linux AMD64")


def verify_registry(binding, bootstrap, *, private_streaming=False):
    run = binding["run"]
    scope = rg_scope(binding).lower()
    registry_name = f"eg{run[3:]}acr"
    server = f"{registry_name}.azurecr.io"
    if bootstrap["registry"] != server:
        raise ValueError("Terraform output does not match the bound registry")
    registry = az(binding, "acr", "show", "--name", registry_name, "--resource-group", f"rg-{run}")
    if (registry["id"].lower() != f"{scope}/providers/microsoft.containerregistry/registries/{registry_name}"
            or registry["loginServer"] != server or registry["adminUserEnabled"] is not False
            or registry["sku"]["name"] != "Basic"):
        raise ValueError("live registry does not match the run's Basic scoped registry")
    if private_streaming and (registry.get("anonymousPullEnabled", False) is not False
                              or registry.get("roleAssignmentMode") not in {"LegacyRegistryPermissions", "rbac"}):
        raise ValueError("private streaming image publication requires authenticated registry-scoped RBAC")
    return registry_name, server


def verify_targets(binding, bootstrap, identity):
    run = binding["run"]
    scope = rg_scope(binding).lower()
    registry_name, server = verify_registry(binding, bootstrap)
    vault_name = f"eg-{run[3:]}-kv"
    if bootstrap["vault"] != vault_name:
        raise ValueError("Terraform output does not match the bound vault")
    vault = az(binding, "keyvault", "show", "--name", vault_name, "--resource-group", f"rg-{run}")
    vault_uri = f"https://{vault_name}.vault.azure.net"
    if (vault["id"].lower() != f"{scope}/providers/microsoft.keyvault/vaults/{vault_name}"
            or vault["properties"]["tenantId"] != binding["tenant_id"]
            or vault["properties"]["vaultUri"].rstrip("/") != vault_uri):
        raise ValueError("live vault does not match the bound name, URI and tenant")
    application = application_url(identity)
    live = az(binding, "rest", "--method", "get", "--url", application)
    if (live["id"] != identity["catalog_object_id"] or live["appId"] != identity["catalog_app_id"]
            or live["displayName"] != f"{run}-catalog" or live["signInAudience"] != "AzureADMyOrg"
            or live["passwordCredentials"]):
        raise ValueError("Catalog app is not an unused single-tenant registration owned by this run")
    return registry_name, server, vault_uri


def application_url(identity):
    return f"{GRAPH}/applications/{guid(identity['catalog_object_id'])}"


def publish_image(binding, registry, server, image):
    auth = az(binding, "acr", "login", "--name", registry, "--expose-token")
    if auth["loginServer"] != server or not auth["accessToken"]:
        raise ValueError("registry token does not match the bound server")
    host = command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").strip()
    if not host.startswith("unix:///"):
        raise ValueError("publish using a local Unix-socket Docker engine")
    encoded = base64.b64encode(f"{ACR_USER}:{auth['accessToken']}".encode()).decode()
    with TemporaryDirectory(prefix="gateway-registry-") as work:
        write_once(Path(work) / "config.json", {"auths": {server: {"auth": encoded}}})
        env = os.environ.copy()
        env.pop("DOCKER_CONTEXT", None)
        process = subprocess.run(["docker", "--config", work, "--host", host, "push", image],
                                 env=env, capture_output=True, text=True, timeout=600, check=False)
        if process.returncode:
            raise ValueError("registry image push failed")
    row = az(binding, "acr", "repository", "show", "--name", registry, "--image", f"{REPOSITORY}:lab")
    digest = row["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("registry did not return an immutable image digest")
    matches = re.findall(r"digest: (sha256:[0-9a-f]{64})", process.stdout)
    if not matches or matches[-1] != digest:
        raise ValueError("pushed manifest digest differs from the registry readback")
    return digest


def store_secret(session, token, uri, name, value, expiry):
    base = f"{uri}/secrets/{name}"
    response = session.put(f"{base}?api-version=7.4",
                           headers={"Authorization": f"Bearer {token}"},
                           json={"value": value, "attributes": {"exp": expiry}},
                           timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        raise ValueError(f"vault write for {name} failed with HTTP {response.status_code}")
    document = response.json()
    match = re.fullmatch(re.escape(base) + r"/([0-9a-f]{32})", document["id"])
    if not match or document["attributes"]["exp"] != expiry:
        raise ValueError(f"vault readback for {name} has the wrong URI or expiry")
    return match[1]


def before_expiry(expiry, minimum_seconds):
    if (expiry - utc()).total_seconds() < minimum_seconds:
        raise ValueError("insufficient time remains in the run lease")


def prepare(directory, binding):
    expiry = lab_cost.timestamp(binding["expires_at"])
    before_expiry(expiry, 1800)
    cost_check(directory, binding, protected_profile(directory))
    cloud_preflight(binding)
    identity = outputs(directory, "identity")["protected_route"]
    registry, server, vault = verify_targets(binding, outputs(directory, "runtime")["bootstrap"], identity)
    output = directory / "artifact-inputs.json"
    started = directory / "artifact-publish-started.json"
    if started.exists() or output.exists() or (directory / "publish-runtime.started.json").exists():
        raise ValueError("artifacts already attempted. Inspect private state before recovery")

    image = f"{server}/{REPOSITORY}:lab"
    build(image)
    before_expiry(expiry, 900)
    cloud_preflight(binding)
    write_once(started, {"run": binding["run"], "started_utc": utc().isoformat()})
    digest = publish_image(binding, registry, server, image)
    before_expiry(expiry, 300)
    credential = AzureCliCredential(tenant_id=binding["tenant_id"], process_timeout=20)
    vault_token = credential.get_token("https://vault.azure.net/.default").token
    application = application_url(identity)
    name = f"{binding['run']}-catalog-obo"
    body = {"passwordCredential": {"displayName": name,
                                    "endDateTime": expiry.isoformat(timespec="seconds")}}
    key = None
    try:
        issued = az(binding, "rest", "--method", "post", "--url", application + "/addPassword",
                    "--body", json.dumps(body))
        key = guid(issued["keyId"])
        if issued["displayName"] != name or lab_cost.timestamp(issued["endDateTime"]) > expiry:
            raise ValueError("Catalog credential does not match the run name or lease")
        with requests.Session() as session:
            session.trust_env = False
            end = int(expiry.timestamp())
            audit_version = store_secret(session, vault_token, vault, "records-audit", secrets.token_urlsafe(48), end)
            catalog_version = store_secret(session, vault_token, vault, "catalog-client", issued["secretText"], end)
        write_once(output, {"digest": digest, "audit_secret_version": audit_version,
                            "catalog_secret_version": catalog_version})
    except (Exception, KeyboardInterrupt):
        if key:
            az(binding, "rest", "--method", "post", "--url", application + "/removePassword",
               "--body", json.dumps({"keyId": key}))
        raise
    return output


def prepare_federation(directory, binding):
    scoped_federation_stage(directory, binding, "federation-publish-runtime")
    expiry = lab_cost.timestamp(binding["expires_at"])
    before_expiry(expiry, 1800)
    cost_check(directory, binding)
    cloud_preflight(binding)
    registry, server = verify_registry(binding, outputs(directory, "federation-runtime")["bootstrap"])
    output = directory / "federation-image.json"
    started = directory / "federation-image-started.json"
    if started.exists() or output.exists() or (directory / "federation-publish-runtime.started.json").exists():
        raise ValueError("federation image already attempted. Inspect the run-owned registry before recovery")
    image = f"{server}/{REPOSITORY}:lab"
    build(image)
    before_expiry(expiry, 900)
    cost_check(directory, binding)
    cloud_preflight(binding)
    write_once(started, {"run": binding["run"], "started_utc": utc().isoformat()})
    digest = publish_image(binding, registry, server, image)
    write_once(output, {"run": binding["run"], "subscription_id": binding["subscription_id"],
                        "registry": server, "digest": digest})
    return output


def prepare_transport(directory, binding, *, private=False):
    profile = EDGE_PROFILE if private else "apim-developer-mcp"
    scoped_federation_stage(directory, binding, EDGE_RUNTIME_STAGE if private else "transport")
    expiry = lab_cost.timestamp(binding["expires_at"])
    before_expiry(expiry, 1800)
    cost_check(directory, binding, profile)
    cloud_preflight(binding)
    if private:
        bootstrap = outputs(directory, EDGE_RUNTIME_STAGE)["employee_stream_runtime"]
        registry_id = f"{rg_scope(binding)}/providers/Microsoft.ContainerRegistry/registries/eg{binding['run'][3:]}acr"
        if bootstrap["registry_id"].lower() != registry_id.lower():
            raise ValueError("private runtime output must identify the run's registry")
    else:
        if not outputs(directory, "identity").get("transport"):
            raise ValueError("the run has no approved transport identity")
        bootstrap = outputs(directory, "runtime")["bootstrap"]
    registry, server = verify_registry(binding, bootstrap, private_streaming=private)
    output = directory / "transport-image.json"
    started = directory / "transport-image-started.json"
    if started.exists() or output.exists() or (directory / "transport.started.json").exists():
        raise ValueError("transport image already attempted. Inspect the run-owned registry before recovery")
    image = f"{server}/{REPOSITORY}:lab"
    build(image)
    before_expiry(expiry, 900)
    cost_check(directory, binding, profile)
    cloud_preflight(binding)
    write_once(started, {"run": binding["run"], "started_utc": utc().isoformat()})
    image_digest = publish_image(binding, registry, server, image)
    write_once(output, {"run": binding["run"], "subscription_id": binding["subscription_id"],
                        "registry": server, "digest": image_digest})
    return output


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--json", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--federation", action="store_true")
    mode.add_argument("--transport", action="store_true")
    mode.add_argument("--private-transport", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    if provider_override():
        parser.error("unset alternate Terraform and Azure provider configuration")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            if binding["run"] != args.run or (directory / "cleanup.json").exists():
                raise ValueError("run is not active")
            preparation = prepare_transport if args.transport else prepare_federation if args.federation else prepare
            output = (prepare_transport(directory, binding, private=True) if args.private_transport
                      else preparation(directory, binding))
        relative = str(output.relative_to(ROOT))
        print(json.dumps({"inputs": relative}) if args.json else relative)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError,
            AzureError, requests.RequestException) as error:
        parser.exit(2, f"Artifact preparation stopped ({type(error).__name__}). Inspect or clean up the private run.\n")


if __name__ == "__main__":
    main()
