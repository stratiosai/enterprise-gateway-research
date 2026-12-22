"""Record and inspect private receipts for compound workload subprocesses."""

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
import json
import re
from uuid import uuid4

from receipt_signatures import bounded_file, unique_json
from scenario import RUNS, checkpoint_once, lab_cost, utc

CURRENT = ContextVar("workload_progress", default=None)
ALIAS = re.compile(r"eg-[a-f0-9]{12}")
IDENTIFIER = re.compile(r"[a-f0-9]{32}")
SCRIPT = re.compile(r"[a-z][a-z0-9_]+\.py")
MODES = {"apply", "resume"}
OPERATIONS = {"plan", "apply", "cleanup", "budget-apply", "control", "private-vm", "public", "verify"}
STEP_FIELDS = {"run", "attempt", "mode", "step", "script", "operation", "utc"}
OUTCOMES = {"succeeded", "failed", "timed_out", "interrupted", "invalid_receipt", "could_not_start"}


def read_private(path):
    return unique_json(bounded_file(path, 2 * 1024 * 1024, private=True))


@contextmanager
def scope(journal, run, attempt, mode):
    token = CURRENT.set((journal, run, attempt, mode))
    try:
        yield
    finally:
        CURRENT.reset(token)


def begin(script, args=()):
    state = CURRENT.get()
    if state is None:
        return None
    journal, run, attempt, mode = state
    folder = journal / "progress"
    folder.mkdir(exist_ok=True, mode=0o700)
    if folder.resolve() != folder.absolute() or folder.stat().st_mode & 0o077:
        raise ValueError("workload progress directory must be private")
    if not SCRIPT.fullmatch(script):
        raise ValueError("unexpected workload subprocess")
    step = uuid4().hex
    operation = args[0] if args and args[0] in OPERATIONS else None
    row = {"run": run, "attempt": attempt, "mode": mode, "step": step, "script": script, "operation": operation}
    checkpoint_once(folder / f"{step}.start.json", row | {"utc": utc().isoformat()})
    return folder, row


def finish(step, outcome, exit_code):
    if step is None:
        return
    folder, row = step
    checkpoint_once(folder / f"{row['step']}.finish.json",
                    row | {"utc": utc().isoformat(), "outcome": outcome, "exit_code": exit_code})


def report(directory, scenario):
    from workload_plan import approved_plan

    plan = approved_plan(directory, scenario)
    journal = directory / scenario
    started = read_private(journal / "started.json")
    attempt = started["attempt"]
    if (started["run"] != directory.name or not IDENTIFIER.fullmatch(attempt)
            or started.get("workload_plan_sha256") != plan["plan_sha256"]):
        raise ValueError("workload progress belongs to a different approved attempt")
    folder = journal / "progress"
    if folder.resolve() != folder.absolute() or (folder.exists() and folder.stat().st_mode & 0o077):
        raise ValueError("workload progress directory must be private")
    unfinished = {path.name for path in folder.glob("*.finish.json")}
    rows = []
    for path in folder.glob("*.start.json"):
        row = read_private(path)
        when = lab_cost.timestamp(row["utc"])
        step = row["step"]
        if (set(row) != STEP_FIELDS or row["run"] != directory.name
                or row["attempt"] != attempt or row["mode"] not in MODES
                or not SCRIPT.fullmatch(row["script"]) or not IDENTIFIER.fullmatch(step)
                or (row["operation"] is not None and row["operation"] not in OPERATIONS)
                or path.name != f"{step}.start.json" or when < lab_cost.timestamp(started["started_utc"])):
            raise ValueError("invalid subprocess start receipt")
        successor = f"{step}.finish.json"
        if successor in unfinished:
            receipt = read_private(folder / successor)
            status = receipt["exit_code"]
            outcome = receipt["outcome"]
            if (set(receipt) != STEP_FIELDS | {"outcome", "exit_code"}
                    or any(receipt[key] != row[key] for key in STEP_FIELDS - {"utc"})
                    or lab_cost.timestamp(receipt["utc"]) < when or outcome not in OUTCOMES
                    or (status is not None and type(status) is not int)
                    or (outcome in {"succeeded", "invalid_receipt"} and status != 0)
                    or (outcome == "failed" and status in {0, None})
                    or (outcome == "could_not_start" and status is not None)):
                raise ValueError("subprocess finish receipt differs from its start")
            row |= {"finished_utc": receipt["utc"], "outcome": receipt["outcome"], "exit_code": receipt["exit_code"]}
            unfinished.remove(successor)
        else:
            row |= {"finished_utc": None, "outcome": "unknown", "exit_code": None}
        rows.append(row)
    if unfinished:
        raise ValueError("workload ledger contains a finish without a start")
    return {"run": directory.name, "scenario": scenario, "attempt": attempt,
            "workload_plan_sha256": plan["plan_sha256"], "steps": sorted(rows, key=lambda row: (row["utc"], row["step"])),
            "observed_no_finish": sum(row["outcome"] == "unknown" for row in rows),
            "evidence_index_present": (journal / "evidence.json").is_file(),
            "teardown_receipt_present": (journal / "teardown.json").is_file()}


def main(argv):
    from workload_plan import SCENARIOS

    parser = argparse.ArgumentParser(prog="scenario.py workload-progress", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--scenario", required=True, choices=SCENARIOS)
    args = parser.parse_args(argv)
    if not ALIAS.fullmatch(args.run):
        parser.error("invalid run alias")
    try:
        print(json.dumps(report(RUNS / args.run, args.scenario)))
        return 0
    except (OSError, TypeError, ValueError, KeyError, AttributeError) as error:
        parser.exit(2, f"Workload progress stopped: {error}\n")
