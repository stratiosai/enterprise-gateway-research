"""Run disposable gateway proofs and manage their reviewed budget foundation."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time
from uuid import UUID

import lab_cost

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / ".local" / "scenarios"
GROUP = "azurerm_resource_group.run"
BUDGET = "module.budget.azurerm_consumption_budget_resource_group.run"
PURPOSE = "enterprise-gateway-disposable-lab"


def utc():
    return datetime.now(timezone.utc)


def guid(value):
    result = UUID(value)
    if not result.int:
        raise ValueError("provide a nonzero Azure identifier")
    return str(result)


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write_once(path, value):
    with path.open("x") as output:
        json.dump(value, output, indent=2)
        output.write("\n")


def checkpoint_once(path, value):
    """Publish a complete, private checkpoint without replacing an existing receipt."""
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}-", mode="w", delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.link(pending, path)
        finally:
            pending.unlink(missing_ok=True)


def read(path):
    return json.loads(path.read_text())


def command(*args, cwd=None, timeout=600):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                            timeout=timeout, check=False)
    if result.returncode:
        # Terraform output may contain the private manifest. Keep it outside Git.
        if cwd is not None:
            with (cwd / "failure.log").open("a") as log:
                log.write(result.stdout + result.stderr + "\n")
        raise ValueError(f"{args[0]} {args[1]} failed ({result.returncode})")
    return result.stdout


@contextmanager
def run_lock(directory):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise ValueError("run directory must be private and must not be a symlink")
    with (directory / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another operator holds this run lock") from error
        yield lock.fileno()


def verify_account(manifest, account):
    if (account["id"].lower(), account["tenantId"].lower(), account["state"],
            account["environmentName"]) != (
            manifest["subscription_id"], manifest["tenant_id"], "Enabled", "AzureCloud"):
        raise ValueError("Azure CLI account does not match the bound lab tenant and subscription")


def rg_scope(manifest):
    return f"/subscriptions/{manifest['subscription_id']}/resourceGroups/rg-{manifest['run']}"


def run_tags(manifest):
    return {"purpose": PURPOSE, "run": manifest["run"], "expires_at": manifest["expires_at"]}


BUDGET_AMOUNT_USD = 100
BUDGET_THRESHOLDS = [50, 75, 100, 125, 150]
LEGACY_BUDGET_THRESHOLDS = [25, 50, 100]


def budget_thresholds(manifest):
    if "notification_thresholds_percent" not in manifest:
        return LEGACY_BUDGET_THRESHOLDS
    thresholds = manifest["notification_thresholds_percent"]
    if thresholds != BUDGET_THRESHOLDS:
        raise ValueError("run is bound to unexpected notification levels")
    return thresholds


def budget_scope(manifest):
    amount = manifest.get("notification_amount_usd", 50)
    return rg_scope(manifest) + f"/providers/Microsoft.Consumption/budgets/gateway-lab-{amount}"


def az(manifest, *args):
    result = command("az", *args, "--subscription", manifest["subscription_id"], "--only-show-errors", "-o", "json")
    return json.loads(result.lstrip("\ufeff"))


def https_status(url, body=None):
    arguments = [] if body is None else ["--header", "Content-Type: application/json", "--data-binary", body]
    status = command("curl", "--silent", "--show-error", "--proto", "=https", "--max-time", "15",
                     "--output", "/dev/null", "--write-out", "%{http_code}", *arguments, url, timeout=20)
    return int(status.strip())


def group_exists(manifest):
    return az(manifest, "group", "exists", "--name", "rg-" + manifest["run"])


def inspect_plan(plan, manifest, action):
    if any(plan["variables"][k]["value"] != v for k, v in manifest.items()):
        raise ValueError("saved plan variables differ from the run binding")
    changes = {}
    for row in plan["resource_changes"]:
        if row["address"] not in (GROUP, BUDGET) or row["address"] in changes:
            raise ValueError("unexpected resource in the budget foundation plan")
        change = row["change"]
        if change["actions"] != [action]:
            raise ValueError("foundation plan contains an update, replacement or unexpected action")
        changes[row["address"]] = change["after" if action == "create" else "before"]

    if GROUP not in changes or (action == "create" and BUDGET not in changes):
        raise ValueError("plan is missing the disposable foundation")
    group = changes[GROUP]
    if (group["name"], group["location"], group["tags"]) != (
            "rg-" + manifest["run"], manifest["region"], run_tags(manifest)):
        raise ValueError("plan targets an unexpected resource group")
    if action == "delete":
        if group["id"].lower() != rg_scope(manifest).lower():
            raise ValueError("destroy scope differs from the run group")
        if BUDGET in changes and changes[BUDGET]["id"].lower() != budget_scope(manifest).lower():
            raise ValueError("destroy includes a budget outside this run")
        return
    budget = changes[BUDGET]
    alerts = budget["notification"]
    thresholds = budget_thresholds(manifest)
    if (budget["name"], budget["amount"], budget["time_grain"]) != ("gateway-lab-100", BUDGET_AMOUNT_USD, "Monthly"):
        raise ValueError("unexpected budget setup")
    if len(alerts) != len(thresholds) or {item["threshold"] for item in alerts} != set(thresholds) or any(
        not item["enabled"] or item["operator"] != "GreaterThanOrEqualTo"
        or item["threshold_type"] != "Actual" or item["contact_emails"] != [manifest["contact_email"]]
        for item in alerts
    ):
        raise ValueError("saved plan is missing the expected actual spend alerts")


def verify_budget(response, manifest):
    properties = response["properties"]
    if ("/" + response["id"].lstrip("/")).lower() != budget_scope(manifest).lower():
        raise ValueError("budget readback has the wrong scope")
    alerts = [item for item in properties["notifications"].values() if item["enabled"]]
    thresholds = budget_thresholds(manifest)
    if properties["amount"] != BUDGET_AMOUNT_USD or properties["category"] != "Cost" or properties["timeGrain"] != "Monthly":
        raise ValueError("budget amount or period differs from the plan")
    if len(alerts) != len(thresholds) or {item["threshold"] for item in alerts} != set(thresholds) or any(
        item["operator"] != "GreaterThanOrEqualTo" or item["thresholdType"] != "Actual"
        or item["contactEmails"] != [manifest["contact_email"]] for item in alerts
    ):
        raise ValueError("live actual-spend thresholds or recipient differ from the plan")
    currency = (properties.get("currentSpend") or {}).get("unit")
    if currency and currency != "USD":
        raise ValueError("budget billing currency is not USD")
    return {"thresholds_percent": thresholds, "budget_amount": BUDGET_AMOUNT_USD, "currency": currency,
            "recipient_verified": True, "budget_resource_id": budget_scope(manifest).lower()}


def tf_plan(work, manifest, action):
    filename = "create.tfplan" if action == "create" else "destroy.tfplan"
    flags = ("-destroy",) if action == "delete" else ()
    command("terraform", "plan", "-input=false", "-var-file=run.tfvars.json",
            "-out=" + filename, *flags, cwd=work)
    inspect_plan(json.loads(command("terraform", "show", "-json", filename, cwd=work)),
                 manifest, action)
    return digest(work / filename)


def create_plan(args, directory):
    now = utc()
    expires = lab_cost.timestamp(args.expires_at)
    if not timedelta(0) < expires - now <= timedelta(hours=8):
        raise ValueError("lease must expire within eight hours")
    lab_cost.validate_scope("apim-developer-mcp", args.region, 8)
    manifest = {"run": args.run, "subscription_id": guid(args.subscription),
                "tenant_id": guid(args.tenant), "region": args.region,
                "expires_at": args.expires_at, "contact_email": args.contact_email,
                "month_start_utc": now.strftime("%Y-%m-01T00:00:00Z"),
                "notification_amount_usd": BUDGET_AMOUNT_USD,
                "notification_thresholds_percent": BUDGET_THRESHOLDS}
    verify_account(manifest, az(manifest, "account", "show"))
    if group_exists(manifest):
        raise ValueError("refusing to adopt an existing resource group")
    if (directory / "binding.json").exists():
        raise ValueError("run already bound; use a fresh alias to replan")
    write_once(directory / "binding.json", manifest)
    work = directory / "infra/lab/bootstrap"
    shutil.copytree(ROOT / "infra/lab/bootstrap", work,
                    ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.tfplan"))
    shutil.copytree(ROOT / "infra/modules/lab-budget", directory / "infra/modules/lab-budget",
                    ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.tfplan"))
    write_once(work / "run.tfvars.json", manifest)
    command("terraform", "init", "-input=false", "-lockfile=readonly", cwd=work)
    plan_hash = tf_plan(work, manifest, "create")
    write_once(directory / "plan.json", {"sha256": plan_hash, "created": now.isoformat()})
    return {"run": args.run, "plan_sha256": plan_hash, "planned_resources": [GROUP, BUDGET]}


def wait_for_group_inventory(manifest, name, allowed_ids, settling_ids, *, pause=time.sleep, attempts=9):
    for attempt in range(attempts):
        listed = az(manifest, "resource", "list", "-g", name)
        unexpected = {item["id"].lower() for item in listed} - allowed_ids
        if not unexpected:
            return
        if unexpected - settling_ids:
            raise ValueError("group contains other resources; clean up the workload root first")
        if attempt + 1 < attempts:
            pause(5)
    raise ValueError("Azure still lists resources from the destroy plan; rerun the scoped cleanup")


def cleanup(work, directory, manifest, *, settling_ids=frozenset(), settling_attempts=9):
    exists = group_exists(manifest)
    state = work / "terraform.tfstate"
    if state.exists():
        addresses = set(command("terraform", "state", "list", cwd=work).splitlines())
        if addresses:
            if not exists:
                raise ValueError("group is absent but state is populated; review before recovery")
            name = "rg-" + manifest["run"]
            group = az(manifest, "group", "show", "--name", name)
            if group["tags"] != run_tags(manifest):
                raise ValueError("live resource group tags differ from the run binding")
            allowed_ids = {budget_scope(manifest).lower()} if BUDGET in addresses else set()
            if addresses - {GROUP, BUDGET}:
                raise ValueError("budget state contains other resources; clean up the workload root first")
            wait_for_group_inventory(manifest, name, allowed_ids, settling_ids, attempts=settling_attempts)
            tf_plan(work, manifest, "delete")
            command("terraform", "apply", "-input=false", "destroy.tfplan", cwd=work)
    empty = not state.exists() or not command("terraform", "state", "list", cwd=work).strip()
    if group_exists(manifest) or not empty:
        raise ValueError("teardown is incomplete; preserve the private state for recovery")
    receipt = {"group_absent": True, "state_empty": True, "utc": utc().isoformat()}
    if not (directory / "cleanup.json").exists():
        checkpoint_once(directory / "cleanup.json", receipt)
    return receipt


def apply_budget(args, work, directory, manifest):
    if lab_cost.timestamp(manifest["expires_at"]) <= utc():
        raise ValueError("run lease expired")
    filename = work / "create.tfplan"
    if args.plan_sha256 != read(directory / "plan.json")["sha256"] or digest(filename) != args.plan_sha256:
        raise ValueError("saved plan does not match the reviewed checksum")
    if group_exists(manifest):
        raise ValueError("refusing to apply to an existing resource group")
    inspect_plan(json.loads(command("terraform", "show", "-json", filename.name, cwd=work)),
                 manifest, "create")
    write_once(directory / "apply-started.json", {"utc": utc().isoformat()})
    try:
        command("terraform", "apply", "-input=false", filename.name, cwd=work)
        receipt = verify_budget(az(manifest, "rest", "--method", "get", "--url",
                                   "https://management.azure.com" + budget_scope(manifest)
                                   + "?api-version=2024-08-01"), manifest)
        receipt["budget_plan_sha256"] = args.plan_sha256
        write_once(directory / "budget.json", receipt)
        return receipt
    except (Exception, KeyboardInterrupt):
        cleanup(work, directory, manifest)
        raise


def provider_override():
    return any(key.startswith(("TF_CLI_ARGS", "TF_VAR_", "ARM_", "AZURE_CLIENT_", "AZURE_FEDERATED_"))
               or key in {"TF_DATA_DIR", "TF_WORKSPACE", "TF_CLI_CONFIG_FILE"} for key in os.environ)


def main():
    os.umask(0o077)
    if sys.argv[1:2] == ["federation"]:
        from federation import main as federation
        return federation(sys.argv[2:])
    if provider_override():
        print("Unset alternate Terraform and Azure provider credentials or configuration.", file=sys.stderr)
        return 2
    if sys.argv[1:2] == ["protected-read"]:
        from protected_run import main as protected_read
        return protected_read(sys.argv[2:])
    if sys.argv[1:2] == ["catalog-deployment"]:
        from catalog_run import main as catalog_deployment
        return catalog_deployment(sys.argv[2:])
    if sys.argv[1:2] == ["network-private"]:
        from network_run import main as network_private
        return network_private(sys.argv[2:])
    if sys.argv[1:2] == ["write-lifecycle"]:
        from write_lifecycle import main as write_lifecycle
        return write_lifecycle(sys.argv[2:])
    if sys.argv[1:2] == ["governance"]:
        from governance_replay import main as governance
        return governance(sys.argv[2:])
    if sys.argv[1:2] == ["revocation"]:
        from revocation_replay import main as revocation
        return revocation(sys.argv[2:])
    if sys.argv[1:2] == ["identity-regression"]:
        from identity_regression import main as identity_regression
        return identity_regression(sys.argv[2:])
    if sys.argv[1:2] == ["vendor-entitlements"]:
        from vendor_replay import main as vendor_entitlements
        return vendor_entitlements(sys.argv[2:])
    if sys.argv[1:2] == ["background-workload"]:
        from background_replay import main as background_workload
        return background_workload(sys.argv[2:])
    if sys.argv[1:2] == ["agent-audit"]:
        from agent_audit_review import main as agent_audit
        return agent_audit(sys.argv[2:])
    if sys.argv[1:2] == ["recovery"]:
        from recovery_replay import main as recovery
        return recovery(sys.argv[2:])
    if sys.argv[1:2] == ["decision"]:
        from report import main as decision_report
        return decision_report(sys.argv[2:])
    if sys.argv[1:2] == ["cleanup-inventory"]:
        from cleanup_inventory import main as cleanup_inventory
        return cleanup_inventory(sys.argv[2:])
    if sys.argv[1:2] in (["workload-closeout"], ["workload-cleanup"]):
        from workload_plan import main as workload_receipt
        return workload_receipt(sys.argv[2:], cleanup=sys.argv[1] == "workload-cleanup")
    if sys.argv[1:2] == ["workload-preflight"]:
        from workload_plan import preflight_main
        return preflight_main(sys.argv[2:])
    if sys.argv[1:2] == ["workload-progress"]:
        from workload_progress import main as workload_progress
        return workload_progress(sys.argv[2:])
    if sys.argv[1:2] == ["workload-evidence"]:
        from workload_evidence import main as workload_evidence
        return workload_evidence(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["budget-plan", "budget-apply", "cleanup"])
    parser.add_argument("--run", required=True)
    for option in ("subscription", "tenant", "region", "expires-at", "contact-email", "plan-sha256"):
        parser.add_argument("--" + option)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            if args.action == "budget-plan":
                print(json.dumps(create_plan(args, directory)))
            else:
                manifest = read(directory / "binding.json")
                if manifest["run"] != args.run:
                    raise ValueError("run binding does not match directory")
                verify_account(manifest, az(manifest, "account", "show"))
                work = directory / "infra/lab/bootstrap"
                receipt = (apply_budget(args, work, directory, manifest) if args.action == "budget-apply"
                           else cleanup(work, directory, manifest))
                print(json.dumps(receipt))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Scenario stopped: {error}. Inspect the private run directory before retrying.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
