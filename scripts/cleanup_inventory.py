"""Inventory expired, bound lab runs for scoped teardown review."""

import argparse
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import lab_cost
from protected_stage import STAGES, federation_boundary, terraform_state
from receipt_signatures import bounded_file, unique_json
from scenario import (
    GROUP, PURPOSE, RUNS, az, checkpoint_once, digest, guid, read, rg_scope, run_lock, run_tags, utc, verify_account,
)

STATE_ROOTS = ("infra/lab/bootstrap", *sorted(set(STAGES.values())))
JOURNALS = ("protected-read", "network-private", "catalog-deployment")
ALIAS = re.compile(r"eg-[a-f0-9]{12}")


def private_file(path, directory):
    if path.resolve() != path or not path.is_relative_to(directory) or not path.is_file():
        raise ValueError("run artifact is missing or outside its original private path")
    if path.stat().st_mode & 0o077:
        raise ValueError("run artifact permissions allow access outside its owner")
    return path


def inspect_run(directory, binding, now, *, azure, read_state):
    expires = lab_cost.timestamp(binding["expires_at"])
    scope = rg_scope(binding).lower()
    entry = {"run": binding["run"], "expires_at": expires.isoformat(), "group": scope}
    if expires > now:
        return entry | {"status": "lease_active"}
    name = "rg-" + binding["run"]
    verify_account(binding, azure(binding, "account", "show"))
    exists = azure(binding, "group", "exists", "--name", name)
    if type(exists) is not bool:
        raise ValueError("Azure did not return a group existence result")
    entry["group_exists"] = exists
    managed = {}
    for root in STATE_ROOTS:
        path = directory / root / "terraform.tfstate"
        if path.exists() or path.is_symlink():
            private_file(path, directory)
            managed[root] = read_state(path.parent)
    entry["state_roots"] = {root: len(rows) for root, rows in managed.items()}
    if not exists:
        if any(managed.values()):
            return entry | {"status": "review_required", "reason": "group_absent_with_managed_state"}
        if (directory / "apply-started.json").exists():
            cleanup = read(private_file(directory / "cleanup.json", directory)) if (directory / "cleanup.json").exists() else {}
            clean = cleanup.get("state_empty") is True and cleanup.get("group_absent") is True
            if not clean:
                return entry | {"status": "review_required", "reason": "apply_attempt_without_verified_cleanup"}
        return entry | {"status": "group_absent_state_empty"}

    group = azure(binding, "group", "show", "--name", name)
    if (group["id"].lower(), group["location"].lower(), group["tags"]) != (
        scope, binding["region"].lower(), run_tags(binding)
    ):
        return entry | {"status": "review_required", "reason": "group_identity_or_tags_differ"}
    live = azure(binding, "resource", "list", "-g", name)
    if not isinstance(live, list):
        raise ValueError("Azure returned an invalid group resource inventory")
    ids = [item["id"].lower() for item in live]
    if len(set(ids)) != len(ids) or any(not item.startswith(scope + "/providers/") for item in ids):
        raise ValueError("Azure returned a repeated resource or a resource outside the run group")

    bootstrap_group = managed.get("infra/lab/bootstrap", {}).get(GROUP, {})
    expected_ids = set()
    for rows in managed.values():
        for row in rows.values():
            resource_id = row["values"].get("id")
            if isinstance(resource_id, str) and resource_id.lower().startswith(scope + "/providers/"):
                expected_ids.add(resource_id.lower())
    unknown = sorted(set(ids) - expected_ids)
    entry |= {"group_resource_ids": sorted(ids), "untracked_resource_ids": unknown}
    if bootstrap_group.get("values", {}).get("id", "").lower() != scope:
        return entry | {"status": "review_required", "reason": "missing_or_mismatched_group_state"}
    if unknown:
        return entry | {"status": "review_required", "reason": "group_resources_missing_from_state"}
    return entry | {
        "status": "ready_for_destroy_review",
        "recovery_command": f"python3 scripts/protected_stage.py cleanup --run {binding['run']}",
    }


def inspect_saved(directory, binding, now):
    from workload_plan import verify_subject_cleanup

    expires = lab_cost.timestamp(binding["expires_at"])
    entry = {"run": binding["run"], "expires_at": expires.isoformat(),
             "group": rg_scope(binding).lower(), "azure_readback_performed": False}
    if expires > now:
        return entry | {"status": "lease_active"}
    snapshots = {str(path.parent.relative_to(directory)): path
                 for path in (directory / "infra").glob("**/terraform.tfstate")}
    unknown_roots = set(snapshots) - set(STATE_ROOTS)
    if unknown_roots:
        return entry | {"status": "review_required", "reason": "unknown_saved_state_roots",
                        "unknown_state_roots": sorted(unknown_roots)}
    counts = {}
    for root, path in snapshots.items():
        data = unique_json(bounded_file(private_file(path, directory), 16 * 1024 * 1024, private=True))
        rows = data["resources"]
        if (data["version"] != 4 or not isinstance(rows, list)
                or any(row["mode"] not in {"managed", "data"} or not isinstance(row["instances"], list)
                       for row in rows)):
            raise ValueError("unrecognized saved Terraform state format")
        counts[root] = sum(len(row["instances"]) for row in rows if row["mode"] == "managed")
    entry["state_roots"] = counts
    if any(counts.values()):
        return entry | {"status": "review_required", "reason": "saved_managed_instances_remain"}
    attempts = sorted(directory.glob("*.started.json"))
    cleanup = directory / "cleanup.json"
    if not (cleanup.exists() or cleanup.is_symlink()):
        if attempts or counts:
            return entry | {"status": "review_required", "reason": "saved_cleanup_receipt_missing"}
        return entry | {"status": "no_saved_apply"}
    receipt = unique_json(bounded_file(private_file(cleanup, directory), 128_000, private=True))
    closed = lab_cost.timestamp(receipt["utc"])
    if (receipt["group_absent"] is not True or receipt["state_empty"] is not True or closed > now
            or any(lab_cost.timestamp(read(private_file(path, directory))["utc"]) > closed for path in attempts)):
        return entry | {"status": "review_required", "reason": "saved_cleanup_receipt_inconsistent"}
    expected = {"infra/lab/bootstrap"} | {path for stage, path in STAGES.items()
                                          if (directory / f"{stage}.applied.json").exists()}
    if missing := expected - set(counts):
        return entry | {"status": "review_required", "reason": "saved_state_missing_for_applied_stage",
                        "missing_state_roots": sorted(missing)}
    try:
        verify_subject_cleanup(directory)
    except (OSError, ValueError, TypeError, KeyError):
        return entry | {"status": "review_required", "reason": "saved_subject_cleanup_incomplete"}
    return entry | {"status": "saved_teardown_verified", "cleanup_utc": receipt["utc"],
                    "subject_cleanup_required": (directory / "subjects" / "intent.json").is_file()}


def inventory(root, now, aliases=(), *, authorize=federation_boundary, azure=az, read_state=terraform_state,
              offline=False):
    if root.resolve() != root or not root.is_dir() or root.stat().st_mode & 0o077:
        raise ValueError("scenario directory must be an existing private path")
    targets = aliases or [path.name for path in sorted(root.iterdir()) if ALIAS.fullmatch(path.name)]
    result = {}
    for alias in targets:
        if not ALIAS.fullmatch(alias):
            raise ValueError("invalid run alias")
        directory = root / alias
        binding_path = directory / "binding.json"
        try:
            private_file(binding_path, directory)
            with ExitStack() as locks:
                compound = directory / ".compound"
                if compound.exists() or compound.is_symlink():
                    locks.enter_context(run_lock(compound))
                for journal in JOURNALS:
                    journal_path = directory / journal
                    if journal_path.exists() or journal_path.is_symlink():
                        locks.enter_context(run_lock(journal_path))
                locks.enter_context(run_lock(directory))
                binding = read(binding_path)
                if binding["run"] != alias:
                    raise ValueError("run binding does not match directory")
                authorize(binding)
                entry = (inspect_saved(directory, binding, now) if offline
                         else inspect_run(directory, binding, now, azure=azure, read_state=read_state))
                result[alias] = entry | {"binding_sha256": digest(binding_path)}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
            result[alias] = {
                "status": "unverified",
                "reason": str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError)
                else type(error).__name__,
            }
    return {"observed_at": now.isoformat(), "counts": dict(Counter(row["status"] for row in result.values())),
            "runs": result, "observations": "saved_receipts_and_state" if offline else "azure_and_local_state"}


def unbound_groups(report, *, azure=az):
    """Find purpose-tagged groups in the two approved subscriptions for manual review."""
    known = {row["group"] for row in report["runs"].values() if "group" in row}
    tenant = guid(os.environ["LAB_TENANT"])
    subscriptions = [guid(os.environ[key]) for key in ("LAB_PLATFORM_SUBSCRIPTION", "LAB_DOMAIN_SUBSCRIPTION")]
    if len(set(subscriptions)) != 2:
        raise ValueError("inventory requires the two distinct approved lab subscriptions")
    result = []
    seen = set()
    for subscription in subscriptions:
        scope = {"tenant_id": tenant, "subscription_id": subscription}
        verify_account(scope, azure(scope, "account", "show"))
        rows = azure(scope, "group", "list", "--tag", f"purpose={PURPOSE}")
        if not isinstance(rows, list):
            raise ValueError("Azure returned an invalid tagged group list")
        for row in rows:
            resource_id = row["id"].lower()
            expected = f"/subscriptions/{subscription}/resourcegroups/{row['name'].lower()}"
            if resource_id in seen or resource_id != expected or row["tags"].get("purpose") != PURPOSE:
                raise ValueError("tagged group listing contains an unexpected scope or purpose")
            seen.add(resource_id)
            if resource_id not in known:
                result.append({"group": resource_id, "tagged_expiry": row["tags"].get("expires_at"),
                               "status": "review_required", "reason": "no_verified_local_binding"})
    return result


def main(argv):
    parser = argparse.ArgumentParser(prog="scenario.py cleanup-inventory", description=__doc__)
    parser.add_argument("--run", action="append", default=[], help="limit the report to this alias, repeatable")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true", help="audit saved teardown and state without Azure calls")
    parser.add_argument("--discover-unbound", action="store_true",
                        help="also find purpose-tagged groups without a verified local binding")
    args = parser.parse_args(argv)
    if (args.run or args.offline) and args.discover_unbound:
        parser.error("unbound discovery requires the complete live binding inventory")
    try:
        if args.out.exists() or args.out.is_symlink():
            raise ValueError("choose a new private report path")
        report = inventory(RUNS, utc(), args.run, offline=args.offline)
        if args.discover_unbound:
            try:
                report["unbound_groups"] = unbound_groups(report)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
                report["unbound_discovery"] = "unverified"
        checkpoint_once(args.out, report)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Cleanup inventory stopped. {error}\n")
    summary = {"observed_at": report["observed_at"], "counts": report["counts"],
               "observations": report["observations"]}
    if args.discover_unbound:
        summary["unbound_groups"] = len(report["unbound_groups"]) if "unbound_groups" in report else None
    print(json.dumps(summary))
    if report["counts"].get("unverified") or "unbound_discovery" in report:
        return 2
    return 3 if (set(report["counts"]) & {"review_required", "ready_for_destroy_review"}
                 or report.get("unbound_groups")) else 0
