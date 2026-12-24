"""Run the disposable API Center deployment proof with reviewed plans and cleanup."""

import argparse
from hashlib import sha256
import json
import os
import re
import signal
import subprocess
import sys

from protected_run import child, evidence_file, execute, interrupt, lease_limit, review_digest
from protected_stage import CATALOG_FREE_ADDRESSES, STAGES
from receipt_signatures import bounded_file
from scenario import ROOT, RUNS, checkpoint_once, digest, lab_cost, read, utc
from workload_evidence import catalog, private
import workload_plan

STAGE = "catalog-free"
REPLAY_INCOMPATIBLE = ("identity", "federation-identity", "gateway-foundation", "network-foundation", "sentinel-fixture")
CHECKPOINTS = {
    "asset.json": {"schemas": ["owner", "supportQueue", "toolContractSha256"]},
    "verify-fixture-v1.json": {"version": "fixture-v1", "wrong_version_refused": True,
                               "runtime_endpoint_is_synthetic": True},
    "withdraw-fixture-v1.json": {"deployment_absent": True, "unrelated_assets_preserved": True},
    "verify-fixture-v2.json": {"version": "fixture-v2", "wrong_version_refused": True,
                               "runtime_endpoint_is_synthetic": True},
    "withdraw-fixture-v2.json": {"deployment_absent": True, "unrelated_assets_preserved": True},
    "complete.json": {"versions_verified": 2, "withdrawals_verified": 2,
                      "actual_apim_route": False, "portal_reader_verified": False},
}


def version_receipts(binding, attempt=None, *, invoke=child, resolve=evidence_file):
    run = binding["run"]
    options = ("--attempt", attempt) if attempt is not None else ()
    result = invoke("catalog_deployment_fixture.py", "--run", run, *options, timeout=lease_limit(binding, 480))
    root = ROOT / "evidence" / run
    folder = ROOT / result["evidence"]
    if (result["run"] != run or result["versions_verified"] != 2 or folder.parent != root
            or not re.fullmatch(r"catalog-deployment-[a-f0-9]{32}", folder.name)
            or (attempt is not None and folder.name != f"catalog-deployment-{attempt}")):
        raise ValueError("fixture returned an unexpected evidence directory")
    if attempt is not None:
        return collect_saved(binding, attempt)
    evidence = {}
    for name, required in CHECKPOINTS.items():
        path = resolve(root, folder / name)
        data = read(path)
        if data.get("run") != run or any(data.get(key) != value for key, value in required.items()):
            raise ValueError(f"incomplete catalog checkpoint {name}")
        evidence[str(path.relative_to(root))] = digest(path)
    return evidence


def collect_saved(binding, attempt, *, invoke=None):
    run = binding["run"]
    directory = RUNS / run
    root = ROOT / "evidence" / run
    folder = root / f"catalog-deployment-{attempt}"
    starting = private(directory / "catalog-deployment" / "started.json")
    if starting["run"] != run or starting["attempt"] != attempt:
        raise ValueError("catalog receipts belong to a different attempt")
    summary = folder / "complete.json"
    names = (name for name in CHECKPOINTS if name != summary.name or summary.exists() or summary.is_symlink())
    files = {f"{folder.name}/{name}": evidence_file(root, folder / name) for name in names}
    catalog(directory, folder, {key: private(path) for key, path in files.items()},
            lab_cost.timestamp(starting["started_utc"]), utc())
    return {key: digest(path) for key, path in files.items()}


def stage_plan_checksum(plan):
    checksum = plan.get("plan_sha256", "")
    creates = plan.get("creates", [])
    if (plan.get("stage") != STAGE or len(creates) != 1 or creates[0] not in CATALOG_FREE_ADDRESSES
            or plan.get("estimated_usd") != "0" or not re.fullmatch(r"[a-f0-9]{64}", checksum)):
        raise ValueError("catalog plan must contain one reviewed Free-tier resource")
    return checksum


def verify_stage_approval(directory, workload, started):
    journal = directory / "catalog-deployment"
    plan_path = journal / "catalog-plan.json"
    plan = private(plan_path)
    approval = private(journal / "catalog-approval.json")
    stage_started = private(directory / f"{STAGE}.started.json")
    applied = private(directory / f"{STAGE}.applied.json")
    compound_applied = private(journal / "catalog-applied.json")
    fixture = private(directory / "catalog-deployment-fixture.started.json")
    checksum = stage_plan_checksum(plan)
    binary = directory / STAGES[STAGE] / f"{STAGE}.tfplan"
    binary_sha = sha256(bounded_file(binary, 16 * 1024 * 1024, private=True)).hexdigest()
    expected = {"run": workload["run"], "attempt": started["attempt"],
                "workload_plan_sha256": workload["plan_sha256"], "stage_plan_sha256": checksum,
                "stage_summary_sha256": workload_plan.file_hash(plan_path)}
    if (any(approval[key] != value for key, value in expected.items()) or checksum != binary_sha
            or checksum != stage_started["sha256"] or checksum != applied["sha256"]
            or applied["stage"] != STAGE or applied["creates"] != plan["creates"]
            or compound_applied != (applied | {"estimated_usd": "0"})):
        raise ValueError("catalog stage approval differs from the original workload or Terraform receipts")
    began, approved, applying, deployed, tested = (
        lab_cost.timestamp(row[field]) for row, field in ((started, "started_utc"), (approval, "utc"),
                                                         (stage_started, "utc"), (applied, "utc"), (fixture, "utc")))
    if not began <= approved <= applying <= deployed <= tested < lab_cost.timestamp(workload["expires_at"]):
        raise ValueError("catalog stage approval, apply and test are outside the original attempt or lease")
    return {"stage": STAGE, "stage_plan_sha256": checksum, "estimated_usd": "0"}


def provision(binding, journal, budget_digest, *, invoke=child, approve=review_digest):
    run_scope = ("--run", binding["run"])
    if budget_digest is not None:
        budget = invoke("scenario.py", "budget-apply", *run_scope, "--plan-sha256", budget_digest,
                        timeout=lease_limit(binding, 600))
    else:
        budget = read(RUNS / binding["run"] / "budget.json")
    budget_status = workload_plan.budget_evidence(budget, binding)
    if budget_digest is not None and (budget_status != "scoped_readback" or budget["budget_plan_sha256"] != budget_digest):
        raise ValueError("fresh budget readback differs from the approved foundation")
    checkpoint_once(journal / "budget.json", budget)

    scope = (*run_scope, "--stage", STAGE)
    plan = invoke("protected_stage.py", "plan", *scope, timeout=lease_limit(binding, 600))
    checksum = stage_plan_checksum(plan)
    plan_path = journal / "catalog-plan.json"
    checkpoint_once(plan_path, plan)
    if approve(plan, lease_limit(binding, 600)) != checksum:
        raise ValueError("catalog plan declined or reviewed digest did not match")
    started = private(journal / "started.json")
    checkpoint_once(journal / "catalog-approval.json", {
        "run": binding["run"], "attempt": started["attempt"], "workload_plan_sha256": started["workload_plan_sha256"],
        "stage_plan_sha256": checksum, "stage_summary_sha256": workload_plan.file_hash(plan_path), "utc": utc().isoformat(),
    })
    receipt = invoke("protected_stage.py", "apply", *scope, "--plan-sha256", checksum,
                     timeout=lease_limit(binding, 600))
    if (receipt.get("stage") != STAGE or receipt.get("sha256") != checksum
            or receipt.get("creates") != plan["creates"] or receipt.get("estimated_usd") != "0"):
        raise ValueError("catalog apply receipt does not match the approved plan")
    checkpoint_once(journal / "catalog-applied.json", receipt)


def main(argv):
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="scenario.py catalog-deployment", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--budget-plan-sha256", help="Reviewed budget plan digest if the budget has yet to be applied")
    parser.add_argument("--resume-evidence", action="store_true", help="collect saved checkpoints and tear down")
    workload_plan.arguments(parser)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    if args.budget_plan_sha256 is not None and not re.fullmatch(r"[a-f0-9]{64}", args.budget_plan_sha256):
        parser.error("invalid budget plan digest")
    if args.resume_evidence and (args.replay_only or args.apply or args.plan_sha256 or args.residual_cost_owner
                                 or args.budget_plan_sha256):
        parser.error("evidence resume does not accept workload or budget approval")
    if args.replay_only and args.budget_plan_sha256:
        parser.error("staged replay uses an already applied budget")
    if args.apply and not args.replay_only and not sys.stdin.isatty():
        parser.error("use a terminal to review the catalog plan")
    directory = RUNS / args.run
    journal = directory / "catalog-deployment"
    old_handler = signal.signal(signal.SIGTERM, interrupt)
    try:
        binding = read(directory / "binding.json")
        if binding["run"] != args.run:
            raise ValueError("run binding mismatch")
        lease_limit(binding, 1)
        if args.resume_evidence:
            with workload_plan.compound_lock(journal):
                plan = workload_plan.resume_plan(directory, "catalog-deployment", binding, "api-center-free")
                workload_plan.preflight("catalog-deployment", resume=True)
                result = execute(binding, journal, resume=True, resume_collect=collect_saved,
                                 approved_plan_sha256=plan["plan_sha256"])
            print(json.dumps({"run": result["run"], "catalog_evidence_files": result["linked_evidence"],
                              "teardown_verified": result["teardown_verified"]} | workload_plan.closeout(plan, journal)))
            return 0
        budget_exists = (directory / "budget.json").is_file()
        if budget_exists == (args.budget_plan_sha256 is not None):
            raise ValueError("supply a reviewed digest only when the budget has yet to be applied")
        if args.replay_only:
            inputs = workload_plan.staged_inputs(directory, binding, (STAGE,), incompatible=REPLAY_INCOMPATIBLE)
            stages = ("replay",)
        else:
            inputs, stages = {}, (STAGE, "replay")
        plan = workload_plan.build(directory, binding, "catalog-deployment", "api-center-free",
                                   stages, args.residual_cost_owner, inputs, budget_plan=args.budget_plan_sha256)
        workload_plan.verify_approval(args, plan)
        if not args.apply:
            print(json.dumps(plan))
            return 0
        workload_plan.preflight("catalog-deployment", staged=args.replay_only)
        with workload_plan.compound_lock(journal):
            if (directory / "catalog-deployment-fixture.started.json").exists():
                raise ValueError("the catalog test was already attempted in this run")
            provision_workload = None
            if args.replay_only:
                workload_plan.record_replay(journal, plan, directory, binding, (STAGE,), {},
                                            incompatible=REPLAY_INCOMPATIBLE)
            else:
                if ((directory / "cleanup.json").exists() or (directory / f"{STAGE}.started.json").exists()
                        or (journal / "started.json").exists()
                        or any((directory / f"{stage}.inputs.json").exists() for stage in REPLAY_INCOMPATIBLE)):
                    raise ValueError("use a fresh, isolated catalog run")
                budget_exists = (directory / "budget.json").is_file()
                if budget_exists == (args.budget_plan_sha256 is not None):
                    raise ValueError("supply a reviewed digest only when the budget has yet to be applied")
                workload_plan.record_approved(journal, plan, binding, inputs)
                def provision_workload():
                    provision(binding, journal, args.budget_plan_sha256)
            result = execute(binding, journal, provision=provision_workload, replay=version_receipts,
                             approved_plan_sha256=plan["plan_sha256"])
        print(json.dumps({"run": result["run"], "catalog_evidence_files": result["linked_evidence"],
                          "teardown_verified": result["teardown_verified"]} | workload_plan.closeout(plan, journal)))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, KeyError, IndexError, EOFError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Catalog scenario stopped: {error}. Inspect the private run directory.\n")
    finally:
        signal.signal(signal.SIGTERM, old_handler)
