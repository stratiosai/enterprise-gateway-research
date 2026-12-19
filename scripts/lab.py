"""Use two pinned Observable-MCP Terraform roots in isolated local state. Lab only."""
import argparse
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
PIN = "ba8c0172d8bb09b356f6251c92a081efb3034117"
PHASES = ("personal-a", "route-a")
FILES = ["policy/foundation-deny.xml", "policy/mcp.xml.tftpl",
         "infra/modules/gateway/main.tf", "infra/modules/observability/main.tf"]
FILES += [f"infra/envs/{phase}/{file}" for phase in PHASES
          for file in ("main.tf", ".terraform.lock.hcl")]


def capture(*cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def guid(value):
    result = UUID(value)
    if not result.int:
        raise ValueError("empty GUID")
    return str(result)


def target(config):
    if config["scope"] != "lab":
        raise ValueError("only disposable lab targets are allowed")
    if any(k.startswith(("ARM_", "AZURE_CLIENT_", "AZURE_FEDERATED_")) for k in os.environ):
        raise ValueError("use the approved Azure CLI session without provider credential overrides")
    for key in ("tenant", "subscription", "api", "client"):
        config[key] = guid(config[key])
    if len({config[k] for k in ("tenant", "subscription", "api", "client")}) != 4:
        raise ValueError("IDs must be distinct")
    account = json.loads(capture("az", "account", "show", "-o", "json"))
    if (account["state"] != "Enabled" or account["environmentName"] != "AzureCloud"
            or guid(account["tenantId"]) != config["tenant"]
            or guid(account["id"]) != config["subscription"]):
        raise ValueError("wrong active lab account")
    for key in ("LAB_TENANT", "LAB_SUBSCRIPTION"):
        if os.getenv(key) != config[key[4:].lower()]:
            raise ValueError("set independent lab boundary " + key)


def export(source, work):
    for relative in FILES:
        dest = work / relative
        contents = capture("git", "-C", source, "show", PIN + ":" + relative)
        dest.parent.mkdir(exist_ok=True, parents=True)
        if dest.exists():
            if dest.read_bytes() != contents:
                raise ValueError("pinned source changed")
        else:
            dest.write_bytes(contents)


def tf(path, *args):
    subprocess.run(["terraform", *args], cwd=path, check=True)


def resources(path):
    if not (path / "terraform.tfstate").exists():
        return []
    return capture("terraform", "state", "list", cwd=path).decode().splitlines()


def phase_vars(c, run, phase):
    if phase == PHASES[0]:
        return dict(tenant_id=c["tenant"], subscription_id=c["subscription"], prefix=run,
                    publisher_email=c["publisher"], expires_utc=c["expires"], location=c["location"])
    return dict(tenant_id=c["tenant"], subscription_id=c["subscription"], run_id=run,
                api_app_id=c["api"], client_id=c["client"], gateway_name=run + "-apim",
                resource_group_name="rg-" + run, workspace_name=run + "-logs")


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["validate", "plan", "apply", "destroy-plan", "destroy", "inventory"])
    cli.add_argument("--config", type=Path, default=ROOT / ".local/lab.json")
    cli.add_argument("--run", required=True, help="eg- followed by 12 lowercase hex characters")
    cli.add_argument("--phase", choices=PHASES, default=PHASES[0])
    args = cli.parse_args()
    if not re.fullmatch("eg-[0-9a-f]{12}", args.run):
        cli.error("invalid run ID")
    if any(k.startswith(("TF_CLI_ARGS", "TF_VAR_")) or k in ("TF_DATA_DIR", "TF_WORKSPACE")
           for k in os.environ):
        cli.error("unset Terraform overrides for isolated lab state")
    config = json.loads(args.config.read_text())
    work = ROOT / ".local" / "replays" / args.run
    export(config["observable"], work)
    roots = [work / "infra/envs" / phase for phase in PHASES]
    if args.action == "validate":
        for path in roots:
            tf(path, "init", "-input=false", "-backend=false", "-lockfile=readonly")
            tf(path, "validate")
        return
    target(config)
    run = args.run
    path = roots[PHASES.index(args.phase)]
    destroy = args.action.startswith("destroy")
    binding = work / "binding.json"
    desired = {k: v for k, v in config.items() if k != "observable"}
    if binding.exists():
        if json.loads(binding.read_text()) != desired:
            raise ValueError("target differs from original binding")
    elif args.action == "plan" and path == roots[0]:
        exists = json.loads(capture("az", "group", "exists", "--name", "rg-" + run))
        if exists:
            raise ValueError("refusing to adopt existing group")
        with binding.open("x") as stream:
            json.dump(desired, stream)
    else:
        raise ValueError("missing binding, start with foundation plan")
    if args.action == "inventory":
        print(json.dumps({"state": [resources(p) for p in roots],
                          "groupExists": json.loads(capture("az", "group", "exists", "-n", "rg-" + run))}))
        return
    if not destroy:
        expires = datetime.fromisoformat(config["expires"].replace("Z", "+00:00"))
        if expires.utcoffset() != timedelta() or not timedelta() < expires - datetime.now(timezone.utc) <= timedelta(hours=24):
            raise ValueError("expiry must be in the next 24 hours")
        if config["publisher"].endswith(".invalid") or not re.fullmatch("[a-z0-9]+", config["location"]):
            raise ValueError("replace publisher and check location")
    if path == roots[1] and not destroy and "azurerm_resource_group.pilot" not in resources(roots[0]):
        raise ValueError("apply foundation first")
    if destroy and path == roots[0] and resources(roots[1]):
        raise ValueError("remove route state resources first")
    if destroy or path == roots[1]:
        tags = json.loads(capture("az", "group", "show", "-n", "rg-" + run, "--query", "tags"))
        if tags.get("disposable") != "true" or tags.get("purpose") != "mcp-observability-pilot" or (
                tags.get("expires_utc") != config["expires"] or tags.get("owner") != config["publisher"]):
            raise ValueError("lab tags do not match")
    if not destroy and args.action == "apply" and path == roots[0]:
        if json.loads(capture("az", "group", "exists", "-n", "rg-" + run)):
            raise ValueError("group appeared since planning, do not adopt")
    tf(path, "init", "-input=false", "-lockfile=readonly")
    plan = "delete.tfplan" if destroy else "create.tfplan"
    if args.action.endswith("plan"):
        if destroy and not resources(path):
            raise ValueError("no managed state to destroy, inspect inventory")
        (path / "lab.tfvars.json").write_text(json.dumps(phase_vars(config, run, args.phase)))
        tf(path, "plan", "-input=false", "-var-file=lab.tfvars.json", "-out=" + plan,
           *(["-destroy"] if destroy else []))
        return
    if not destroy and resources(path):
        raise ValueError("immutable replay, recover partial state or use a fresh run")
    changes = json.loads(capture("terraform", "show", "-json", plan, cwd=path))
    if any(changes["variables"][key]["value"] != val
           for key, val in phase_vars(config, run, args.phase).items()):
        raise ValueError("saved plan does not match run")
    allowed = [["no-op"], ["read"], ["delete" if destroy else "create"]]
    if not any(item["change"]["actions"] == ["delete" if destroy else "create"]
               for item in changes.get("resource_changes", [])):
        raise ValueError("empty saved plan, inspect inventory")
    for item in changes.get("resource_changes", []):
        if item["change"]["actions"] not in allowed:
            raise ValueError("unexpected update or replacement")
        if destroy and item["change"]["actions"] == ["delete"]:
            rid = item["change"]["before"]["id"].lower()
            scope = f"/subscriptions/{config['subscription']}/resourcegroups/rg-{run}"
            if rid != scope and not rid.startswith(scope + "/"):
                raise ValueError("deletion outside disposable group")
    tf(path, "apply", "-input=false", plan)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as err:
        sys.exit(f"{err.cmd[0]} failed ({err.returncode}). Inspect the private run and inventory before retrying.")
