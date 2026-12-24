"""Interrupt a reviewed disposable Free API Center run after the source receipts are saved."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import catalog_run
from lab_cost import timestamp
from scenario import ROOT, RUNS, checkpoint_once, digest, utc
from workload_plan import report
from workload_progress import read_private, report as progress_report

SCENARIO = "catalog-deployment"
INTERRUPTED = 73
CHECKPOINT = "collection-interruption-drill.json"
SUPERVISOR_ENV = "GATEWAY_CATALOG_DRILL_SUPERVISOR_PID"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def interrupt_worker(run, approvals, supervisor_pid):
    original = catalog_run.version_receipts

    def stop_after_readbacks(binding, attempt):
        evidence = original(binding, attempt)
        if os.getppid() != supervisor_pid:
            return evidence
        journal = RUNS / run / SCENARIO
        require(binding["run"] == run and len(evidence) == 6
                and not (journal / "evidence.json").exists() and not (journal / "teardown-started.json").exists(),
                "workload did not reach the exact pre-index interruption point")
        checkpoint_once(journal / CHECKPOINT, {"run": run, "attempt": attempt, "source_sha256": evidence,
                                              "interrupted_at_utc": utc().isoformat()})
        # Deliberately skip the worker's finally handlers. The supervising process
        # owns recovery and cleanup after it has observed this worker exit.
        os._exit(INTERRUPTED)

    catalog_run.version_receipts = stop_after_readbacks
    return catalog_run.main(approvals)


def verify_drill(directory, marker, progress, closeout):
    journal = directory / SCENARIO
    index = read_private(journal / "evidence.json")
    require(marker["run"] == directory.name == progress["run"]
            and marker["attempt"] == progress["attempt"] == index["attempt"]
            and marker["source_sha256"] == index["sha256"]
            and len(marker["source_sha256"]) == 6, "recovered index differs from pre-interruption sources")
    steps = progress["steps"]
    apply_fixtures = [step for step in steps
                      if step["mode"] == "apply" and step["script"] == "catalog_deployment_fixture.py"]
    resume_steps = [(step["script"], step["operation"], step["outcome"]) for step in steps if step["mode"] == "resume"]
    require(len(apply_fixtures) == 1 and apply_fixtures[0]["outcome"] == "succeeded"
            and resume_steps == [("protected_stage.py", "cleanup", "succeeded")],
            "publication must run once and resumption may invoke only scoped teardown")
    resume = read_private(journal / "resume-completed.json")
    require(resume["attempt"] == index["attempt"]
            and timestamp(apply_fixtures[0]["finished_utc"]) <= timestamp(marker["interrupted_at_utc"])
            < timestamp(resume["utc"]), "interruption must fall between the original fixture and its resumed collection")
    require(closeout["teardown_verified"] is True and closeout["teardown_intent_verified"] is True
            and closeout["budget_evidence"] == "scoped_readback" and closeout["indexed_files_verified"] == 6
            and closeout["resume_mode"] == "collected_saved_sources",
            "interruption drill requires verified alerts, rebuilt index and teardown")
    return {"run": directory.name, "attempt": index["attempt"], "catalog_publications_replayed": 0,
            "original_source_files_verified": len(index["sha256"]), "resume_operations": ["scoped_teardown"],
            "index_sha256": digest(journal / "evidence.json"), "teardown_sha256": digest(journal / "teardown.json"),
            "resume_mode": closeout["resume_mode"], "teardown_verified": True}


def execute(run, approvals):
    directory = RUNS / run
    journal = directory / SCENARIO
    scenario = [sys.executable, str(ROOT / "scripts/scenario.py")]
    worker = [sys.executable, str(Path(__file__).resolve()), "--worker", *approvals]
    require(not (journal / "started.json").exists(), "interruption rehearsal requires a fresh run")
    try:
        result = subprocess.run(worker, cwd=ROOT, check=False,
                                env=os.environ | {SUPERVISOR_ENV: str(os.getpid())})
        require(result.returncode == INTERRUPTED and not (journal / "evidence.json").exists()
                and not (journal / "teardown-started.json").exists(), "worker did not stop before index and teardown")
        marker = read_private(journal / CHECKPOINT)
        started = read_private(journal / "started.json")
        require(marker["run"] == started["run"] == run and marker["attempt"] == started["attempt"],
                "interruption checkpoint belongs to another attempt")
        subprocess.run([*scenario, SCENARIO, "--run", run, "--resume-evidence"], cwd=ROOT, check=True)
        closeout = report(directory, SCENARIO, evidence_pins=(digest(journal / "evidence.json"),
                                                              digest(journal / "teardown.json")), require_recollected=True)
        outcome = verify_drill(directory, marker, progress_report(directory, SCENARIO), closeout)
        checkpoint_once(journal / "interruption-drill-verified.json", outcome)
        return outcome
    finally:
        if (journal / "started.json").is_file() and not (journal / "teardown.json").is_file():
            subprocess.run([*scenario, "workload-cleanup", "--run", run, "--scenario", SCENARIO], cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--run", required=True)
    parser.add_argument("--budget-plan-sha256", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--residual-cost-owner", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or any(
            not re.fullmatch(r"[a-f0-9]{64}", value) for value in (args.budget_plan_sha256, args.plan_sha256)):
        parser.error("supply a reviewed Free API Center workload and budget plan")
    if not sys.stdin.isatty():
        parser.error("use a terminal to review the Free API Center Terraform plan")
    approvals = ["--run", args.run, "--budget-plan-sha256", args.budget_plan_sha256,
                 "--residual-cost-owner", args.residual_cost_owner, "--plan-sha256", args.plan_sha256]
    if args.worker:
        supervisor = os.getppid()
        if os.environ.get(SUPERVISOR_ENV) != str(supervisor):
            parser.error("the interruption worker requires its supervising drill process")
        os.umask(0o077)
        return interrupt_worker(args.run, [*approvals, "--apply"], supervisor)
    try:
        print(json.dumps(execute(args.run, approvals)))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Catalog interruption drill failed ({type(error).__name__}). Check the private run receipts.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
