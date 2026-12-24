"""Bind compound scenario execution to a locally reviewed plan."""

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile

from protected_stage import cost_check, stage_cleanup_receipt
from receipt_signatures import bounded_file, unique_json
from scenario import BUDGET_AMOUNT_USD, budget_thresholds, ROOT, RUNS, budget_scope, checkpoint_once, guid, lab_cost, read, run_lock, utc

SCENARIOS = ("protected-read", "network-private", "catalog-deployment")
CHILD_RUN_LOCKS = ContextVar("compound_child_run_locks", default=())


def arguments(parser):
    parser.add_argument("--replay-only", action="store_true",
                        help="plan a test of the already staged workload without provisioning")
    parser.add_argument("--apply", action="store_true", help="run the reviewed plan after validating its digest")
    parser.add_argument("--plan-sha256", help="digest from the offline workload plan")
    parser.add_argument("--residual-cost-owner", help="team or operator responsible for delayed charges")


def child_commands(scenario, *, resume=False, staged=False, export=False, subjects=False):
    names = ["protected_stage.py"]
    if scenario == "protected-read":
        names += ["export_records.py", "protected_evidence.py"]
        if not resume:
            names += ["protected_gateway_diagnostics.py", "protected_probe.py"]
            if not staged:
                names.append("protected_artifacts.py")
        if export:
            names.append("protected_export.py")
        if subjects:
            names.append("protected_subjects.py")
    elif not resume:
        if scenario == "catalog-deployment" and not staged:
            names.append("scenario.py")
        names.append({"catalog-deployment": "catalog_deployment_fixture.py",
                      "network-private": "verify_network_lab.py"}[scenario])
    return names


def verify_child_commands(names):
    for name in names:
        result = subprocess.run([sys.executable, str(ROOT / "scripts" / name), "--help"], cwd=ROOT,
                                capture_output=True, text=True, timeout=20, check=False)
        if result.returncode or "usage:" not in result.stdout:
            raise ValueError(f"local command cannot start: {name}. Check its dependencies and --help before deploying")


def preflight(scenario, **options):
    names = child_commands(scenario, **options)
    tools = ("az", "terraform", "docker") if "protected_artifacts.py" in names else ("az", "terraform")
    missing = [name for name in tools if shutil.which(name) is None]
    if missing:
        raise ValueError("missing local executable: " + ", ".join(missing))
    verify_child_commands(names)
    return {"scenario": scenario, "executables_available": list(tools),
            "child_commands_checked": names, "azure_calls_performed": False}


def preflight_main(argv):
    parser = argparse.ArgumentParser(prog="scenario.py workload-preflight", description="Check local tools without Azure")
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    args = parser.parse_args(argv)
    try:
        protected = args.scenario == "protected-read"
        print(json.dumps(preflight(args.scenario, export=protected, subjects=protected)))
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Workload preflight stopped: {error}\n")


@contextmanager
def compound_lock(journal):
    directory = journal.parent
    if directory.resolve() != directory.absolute():
        raise ValueError("compound run directory must be a real path")
    with run_lock(directory / ".compound") as compound_fd:
        # The workload plan is saved before provisioning. A legacy journal may
        # only retain its start or recovery receipt after an interruption.
        for scenario in SCENARIOS:
            if scenario == journal.name:
                continue
            other = directory / scenario
            for name in ("workload-plan.json", "started.json", "recovery-started.json", "teardown-started.json"):
                marker = other / name
                if marker.exists() or marker.is_symlink():
                    raise ValueError(f"run alias already belongs to the {scenario} workload")
        with run_lock(journal) as journal_fd:
            token = CHILD_RUN_LOCKS.set((compound_fd, journal_fd))
            try:
                yield
            finally:
                CHILD_RUN_LOCKS.reset(token)


def file_hash(path):
    return sha256(bounded_file(path, 2 * 1024 * 1024, private=True)).hexdigest()


def budget_evidence(budget, binding):
    if (budget.get("budget_amount") != BUDGET_AMOUNT_USD or budget.get("thresholds_percent") != budget_thresholds(binding)
            or budget.get("recipient_verified") is not True or budget.get("currency") != "USD"):
        raise ValueError("saved USD alerts differ from the bound notification levels")
    fields = {"budget_resource_id", "budget_plan_sha256"}
    if not fields.intersection(budget):
        return "legacy_summary"
    if (not fields <= budget.keys() or budget["budget_resource_id"] != budget_scope(binding).lower()
            or not re.fullmatch(r"[a-f0-9]{64}", budget["budget_plan_sha256"])):
        raise ValueError("budget receipt differs from the bound resource group or foundation plan")
    return "scoped_readback"


def closeout_budget(directory, plan):
    path = directory / "budget.json"
    checkpoint = directory / plan["scenario"] / "budget.json"
    if not (path.exists() or path.is_symlink()):
        if "budget_receipt" in plan["inputs_sha256"] or checkpoint.exists() or checkpoint.is_symlink():
            raise ValueError("the approved budget receipt is missing")
        return "readback_not_saved"
    raw = bounded_file(path, 2 * 1024 * 1024, private=True)
    budget = unique_json(raw)
    expected = plan["inputs_sha256"].get("budget_receipt")
    if expected is not None and sha256(raw).hexdigest() != expected:
        raise ValueError("budget receipt changed after workload approval")
    if checkpoint.exists() or checkpoint.is_symlink():
        if unique_json(bounded_file(checkpoint, 2 * 1024 * 1024, private=True)) != budget:
            raise ValueError("budget receipt differs from the saved workload checkpoint")
    status = budget_evidence(budget, read(directory / "binding.json"))
    if status == "scoped_readback":
        foundation = directory / "plan.json"
        foundation_raw = bounded_file(foundation, 2 * 1024 * 1024, private=True)
        expected_plan = plan["inputs_sha256"].get("budget_plan")
        if (unique_json(foundation_raw)["sha256"] != budget["budget_plan_sha256"]
                or (expected_plan is not None and sha256(foundation_raw).hexdigest() != expected_plan)
                or (plan["budget_plan_sha256"] is not None and plan["budget_plan_sha256"] != budget["budget_plan_sha256"])):
            raise ValueError("saved budget receipt does not match the reviewed foundation plan")
    return status


def build(directory, binding, scenario, profile, stages, owner, inputs, *, budget_plan=None):
    if not owner or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._@+\-]{0,127}", owner):
        raise ValueError("provide a residual cost owner for this workload")
    if binding["run"] != directory.name or not re.fullmatch(r"eg-[0-9a-f]{12}", binding["run"]):
        raise ValueError("workload plan run differs from its binding")
    for name in ("tenant_id", "subscription_id"):
        if guid(binding[name]) != binding[name]:
            raise ValueError("workload plan requires canonical target IDs")
    if lab_cost.timestamp(binding["expires_at"]) <= utc():
        raise ValueError("workload plan lease has expired")
    if (directory / "cleanup.json").exists():
        raise ValueError("a retired run cannot be planned or applied")

    manifest = bounded_file(directory / "binding.json", 2 * 1024 * 1024, private=True)
    if unique_json(manifest) != binding:
        raise ValueError("run binding changed during workload planning")
    files = {k: v for k, v in inputs.items() if v is not None}
    if budget_plan is not None:
        saved_plan = directory / "plan.json"
        files["budget_plan"] = saved_plan
        if read(saved_plan)["sha256"] != budget_plan:
            raise ValueError("budget digest differs from the saved plan")
    else:
        files["budget_receipt"] = directory / "budget.json"
        budget = read(files["budget_receipt"])
        if budget_evidence(budget, binding) == "scoped_readback":
            saved_plan = directory / "plan.json"
            if read(saved_plan)["sha256"] != budget["budget_plan_sha256"]:
                raise ValueError("saved budget receipt does not match the reviewed foundation plan")
            files["budget_plan"] = saved_plan
    ceiling, estimate = "0", "0"
    if profile != "api-center-free":
        files["cost_binding"] = directory / "cost-binding.json"
        files["cost_estimate"] = directory / "cost-estimate.json"
        estimate = str(cost_check(directory, binding, profile))
        ceiling = read(files["cost_binding"])["ceiling_usd"]
    plan = {
        "run": binding["run"], "scenario": scenario, "profile": profile, "tenant_id": binding["tenant_id"],
        "subscription_id": binding["subscription_id"], "region": binding["region"], "expires_at": binding["expires_at"],
        "stages": list(stages), "estimated_usd": estimate, "cost_ceiling_usd": ceiling,
        "residual_cost_owner": owner, "budget_plan_sha256": budget_plan,
        "inputs_sha256": {name: file_hash(path) for name, path in files.items()}
        | {"manifest": sha256(manifest).hexdigest()},
    }
    if scenario == "catalog-deployment" and plan["stages"] == ["catalog-free", "replay"]:
        plan["catalog_stage_approval_required"] = True
    checksum = sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return plan | {"plan_sha256": checksum}


def staged_inputs(directory, binding, stages, *, incompatible=()):
    for name in incompatible:
        path = directory / f"{name}.inputs.json"
        if path.exists() or path.is_symlink():
            raise ValueError("replay needs an isolated run for this workload")
    inputs = {}
    last = None
    end = min(utc(), lab_cost.timestamp(binding["expires_at"]))
    for stage in stages:
        receipt = directory / f"{stage}.applied.json"
        if not receipt.is_file():
            raise ValueError(f"replay requires the completed {stage} stage")
        started = directory / f"{stage}.started.json"
        saved = unique_json(bounded_file(receipt, 2 * 1024 * 1024, private=True))
        start = unique_json(bounded_file(started, 2 * 1024 * 1024, private=True))
        began = lab_cost.timestamp(start["utc"])
        when = lab_cost.timestamp(saved["utc"])
        if (saved["stage"] != stage or not re.fullmatch(r"[a-f0-9]{64}", saved["sha256"])
                or start["sha256"] != saved["sha256"] or not began <= when <= end
                or (last is not None and began < last)):
            raise ValueError("staged replay receipt differs from the leased deployment")
        last = when
        inputs[stage] = receipt
        inputs[f"{stage}_started"] = started
        inputs[f"{stage}_inputs"] = directory / f"{stage}.inputs.json"
    return inputs


def record_replay(journal, plan, directory, binding, stages, inputs, *, incompatible=()):
    if any(path.exists() or path.is_symlink() for path in
           (journal / "started.json", journal / "teardown-started.json", directory / "cleanup.json")):
        raise ValueError("staged replay has already run or cleanup has begun")
    record_approved(journal, plan, binding, staged_inputs(directory, binding, stages, incompatible=incompatible) | inputs)


def record_approved(journal, plan, binding, inputs):
    current = build(journal.parent, binding, plan["scenario"], plan["profile"], plan["stages"],
                    plan["residual_cost_owner"], inputs, budget_plan=plan["budget_plan_sha256"])
    if current != plan:
        raise ValueError("workload plan inputs changed after approval")
    record(journal, plan)


def verify_approval(args, plan):
    if args.apply != (args.plan_sha256 is not None):
        raise ValueError("provide both --apply and --plan-sha256 to execute a workload")
    if args.apply and args.plan_sha256 != plan["plan_sha256"]:
        raise ValueError("workload plan digest differs from the reviewed plan")


def record(journal, plan):
    if (journal / "recovery-started.json").exists():
        raise ValueError("workload recovery has started")
    saved = journal / "workload-plan.json"
    if saved.exists():
        if read(saved) != plan:
            raise ValueError("workload approval differs from the saved execution plan")
    else:
        checkpoint_once(saved, plan)


def snapshot_input(journal, plan, name, source):
    raw = bounded_file(source, 2 * 1024 * 1024, private=True)
    expected = plan["inputs_sha256"][name]
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f"{name} changed after workload review")
    path = journal / f"reviewed-{name}.json"
    if not path.exists():
        with NamedTemporaryFile(dir=journal, delete=False) as stream:
            pending = Path(stream.name)
            try:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
                os.link(pending, path)
            finally:
                pending.unlink(missing_ok=True)
    if file_hash(path) != expected:
        raise ValueError(f"saved {name} differs from workload review")
    return path


def closeout(plan, journal):
    return {"workload_plan_sha256": plan["plan_sha256"], "estimated_usd": plan["estimated_usd"],
            "actual_cost_usd": None, "residual_cost_owner": plan["residual_cost_owner"],
            "teardown_receipt": str(journal / "teardown.json")}


def approved_plan(directory, scenario):
    journal = directory / scenario
    plan = read(journal / "workload-plan.json")
    binding = directory / "binding.json"
    approved = {k: v for k, v in plan.items() if k != "plan_sha256"}
    checksum = sha256(json.dumps(approved, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if (plan["run"] != directory.name or plan["scenario"] != scenario or checksum != plan["plan_sha256"]
            or plan["inputs_sha256"]["manifest"] != file_hash(binding)):
        raise ValueError("saved workload plan does not match the bound run")
    return plan


def resume_plan(directory, scenario, binding, profile):
    journal = directory / scenario
    if any(path.exists() or path.is_symlink() for path in
           (directory / "cleanup.json", journal / "teardown-started.json", journal / "recovery-started.json")):
        raise ValueError("cleanup started. Verify its receipts or rerun scoped cleanup")
    plan = approved_plan(directory, scenario)
    if (read(directory / "binding.json") != binding or plan["profile"] != profile
            or any(plan[field] != binding[field] for field in ("tenant_id", "subscription_id", "region", "expires_at"))):
        raise ValueError("evidence resume differs from the original workload binding")
    return plan


def verify_subject_cleanup(directory):
    subjects = directory / "subjects"
    intent = subjects / "intent.json"
    if intent.exists() or intent.is_symlink():
        payload = unique_json(bounded_file(subjects / "cleanup.json", 2 * 1024 * 1024, private=True))
        removed = payload["active_subjects_remaining"]
        if (payload["run"] != directory.name or type(removed) is not int or removed != 0
                or payload["local_credential_files_removed"] is not True
                or any(subjects.glob("credential-*.json"))):
            raise ValueError("disposable subject cleanup is incomplete")


def verify_teardown(directory, teardown):
    foundation = unique_json(bounded_file(directory / "cleanup.json", 2 * 1024 * 1024, private=True))
    if (teardown["group_absent"] is not True or teardown["state_empty"] is not True
            or foundation["group_absent"] is not True or foundation["state_empty"] is not True
            or foundation["utc"] != teardown["utc"]):
        raise ValueError("no matching verified workload and foundation teardown")
    marker = directory / "stage-cleanup.json"
    if (marker.exists() or marker.is_symlink()
            or {"scoped_receipt_sha256", "scoped_verified_utc"}.intersection(teardown)):
        if teardown != stage_cleanup_receipt(directory):
            raise ValueError("workload teardown differs from its scoped cleanup receipt")
        return "scoped_stage_and_foundation"
    return "foundation_record"


def verify_teardown_attempt(journal, teardown, *, plan_sha=None):
    """Check the recorded attempt and cleanup intent before accepting closeout."""
    started = journal / "started.json"
    marker = journal / "teardown-started.json"
    has_intent = marker.exists() or marker.is_symlink()
    if not (started.exists() or started.is_symlink()) and not has_intent:
        return False
    attempt = unique_json(bounded_file(started, 2 * 1024 * 1024, private=True))
    run = journal.parent.name
    opened = lab_cost.timestamp(attempt["started_utc"])
    closed = lab_cost.timestamp(teardown["utc"])
    if (attempt["run"] != run or not re.fullmatch(r"[a-f0-9]{32}", attempt["attempt"]) or opened >= closed
            or (plan_sha is not None and attempt.get("workload_plan_sha256", plan_sha) != plan_sha)):
        raise ValueError("verified teardown differs from the original workload attempt")
    if has_intent:
        intent = unique_json(bounded_file(marker, 2 * 1024 * 1024, private=True))
        if (intent["run"] != run or intent["attempt"] != attempt["attempt"]
                or not opened <= lab_cost.timestamp(intent["utc"]) <= closed):
            raise ValueError("teardown checkpoint differs from the original attempt")
    return has_intent


def verify_compound_closeout(directory, scenario, plan, index_sha, teardown_sha, *, require_recollected=False):
    from workload_evidence import private, review

    journal = directory / scenario
    run = plan["run"]
    started = private(journal / "started.json")
    if started["run"] != run or started.get("workload_plan_sha256") != plan["plan_sha256"]:
        raise ValueError("evidence belongs to an attempt without the original outer workload approval")
    observed = review(run, scenario, index_sha, teardown_sha)
    resume_mode = None
    receipt = journal / "resume-completed.json"
    if receipt.exists() or receipt.is_symlink():
        resume = private(receipt)
        teardown_started = private(journal / "teardown-started.json")
        mode = resume["mode"]
        if (resume["run"] != run or resume["attempt"] != started["attempt"]
                or resume["workload_plan_sha256"] != plan["plan_sha256"] or resume["index_sha256"] != index_sha
                or teardown_started["run"] != run or teardown_started["attempt"] != started["attempt"]
                or mode not in {"reused_index", "collected_saved_sources"}
                or not lab_cost.timestamp(started["started_utc"]) <= lab_cost.timestamp(resume["utc"])
                <= lab_cost.timestamp(teardown_started["utc"]) <= lab_cost.timestamp(observed["teardown_utc"])):
            raise ValueError("resume receipt differs from the approved attempt or teardown order")
        resume_mode = mode
    if require_recollected and resume_mode != "collected_saved_sources":
        raise ValueError("no verified collection-only rebuild for this approved attempt")
    result = {"evidence_verified": True, "indexed_files_verified": observed["indexed_files_verified"],
              "observed": observed["observed"], "resume_mode": resume_mode}
    if scenario == "catalog-deployment" and plan.get("catalog_stage_approval_required") is True:
        from catalog_run import verify_stage_approval

        result["catalog_stage_approval"] = verify_stage_approval(directory, plan, started)
    return result

def report(directory, scenario, cost_receipt=None, *, evidence_pins=None, require_recollected=False):
    if require_recollected and evidence_pins is None:
        raise ValueError("reviewed evidence and teardown digests are required")
    journal = directory / scenario
    plan = approved_plan(directory, scenario)
    teardown = unique_json(bounded_file(journal / "teardown.json", 2 * 1024 * 1024, private=True))
    teardown_scope = verify_teardown(directory, teardown)
    intent_verified = verify_teardown_attempt(journal, teardown, plan_sha=plan["plan_sha256"])
    verify_subject_cleanup(directory)
    result = closeout(plan, journal) | {"run": plan["run"], "teardown_verified": True,
                                       "teardown_utc": teardown["utc"], "teardown_scope": teardown_scope,
                                       "teardown_intent_verified": intent_verified,
                                       "budget_evidence": closeout_budget(directory, plan),
                                       "cost_observed_at": None,
                                       "cost_status": "cost_receipt_not_supplied",
                                       "evidence_index_present": (journal / "evidence.json").is_file()}
    if cost_receipt is not None:
        bill = read(cost_receipt)
        line = bill["runs"].get(plan["run"])
        if line is None:
            raise ValueError("billing receipt does not include this workload run")
        target_fields = {"tenant_id", "subscription_id"}
        target = target_fields.intersection(line)
        posted = line["posted_usd"]
        if (bill["currency"] != "USD" or bill["invoice_status"] != "posted_cost_only"
                or line["verified_teardown_utc"] != teardown["utc"]
                or lab_cost.number(line["estimate_usd"]) != lab_cost.number(plan["estimated_usd"])
                or lab_cost.timestamp(bill["observed_at"]) < lab_cost.timestamp(teardown["utc"])
                or (target and (target != target_fields or any(line[key] != plan[key] for key in target)))
                or (posted is not None and (not isinstance(posted, str) or not re.fullmatch(r"-?[0-9]+\.[0-9]{2}", posted)))):
            raise ValueError("billing receipt does not match the closed workload")
        result.update(actual_cost_usd=posted, cost_observed_at=bill["observed_at"],
                      cost_scope="target_and_teardown" if target else "run_and_teardown",
                      cost_status="pending_posted_row" if posted is None else "posted_before_tax")
    if evidence_pins is not None:
        result.update(verify_compound_closeout(directory, scenario, plan, *evidence_pins,
                                               require_recollected=require_recollected))
    return result


def recover(directory, scenario, *, invoke=None, local_only=False):
    journal = directory / scenario
    with compound_lock(journal):
        plan = approved_plan(directory, scenario)
        marker = journal / "recovery-started.json"
        if not local_only and not marker.exists():
            checkpoint_once(marker, {"run": plan["run"], "utc": utc().isoformat()})
        if local_only:
            verify_subject_cleanup(directory)
        saved = journal / "teardown.json"
        if not (saved.exists() or saved.is_symlink()):
            scoped = directory / "stage-cleanup.json"
            if local_only or scoped.exists() or scoped.is_symlink():
                result = stage_cleanup_receipt(directory)
            else:
                result = invoke("protected_stage.py", "cleanup", "--run", plan["run"], timeout=2400)
            verify_teardown(directory, result)
            verify_teardown_attempt(journal, result, plan_sha=plan["plan_sha256"])
            checkpoint_once(saved, result)
        subjects = directory / "subjects"
        if not local_only and (subjects / "intent.json").exists() and not (subjects / "cleanup.json").exists():
            removed = invoke("protected_subjects.py", "cleanup", "--run", plan["run"], timeout=180)
            if removed["run"] != plan["run"] or removed["active_subjects_remaining"] != 0:
                raise ValueError("recovery did not verify synthetic account cleanup")
        return report(directory, scenario)


def main(argv, *, cleanup=False):
    action = "workload-cleanup" if cleanup else "workload-closeout"
    parser = argparse.ArgumentParser(prog=f"scenario.py {action}")
    parser.add_argument("--run", required=True)
    parser.add_argument("--scenario", required=True, choices=SCENARIOS)
    if cleanup:
        parser.add_argument("--local-only", action="store_true", help="restore closeout from verified local cleanup receipts")
    else:
        parser.add_argument("--cost-receipt", type=Path, help="saved campaign_cost.py report when available")
        parser.add_argument("--index-sha256", help="reviewed evidence index digest")
        parser.add_argument("--teardown-sha256", help="reviewed teardown digest")
        parser.add_argument("--require-recollected", action="store_true",
                            help="require evidence collection from a resumed attempt with no existing index")
    args = parser.parse_args(argv)
    if not cleanup and (bool(args.index_sha256) != bool(args.teardown_sha256)
                        or (args.require_recollected and not args.index_sha256)):
        parser.error("provide both independently reviewed digests to verify workload evidence")
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    try:
        if cleanup:
            from protected_run import child
            result = recover(RUNS / args.run, args.scenario, invoke=child, local_only=args.local_only)
        else:
            pins = (args.index_sha256, args.teardown_sha256) if args.index_sha256 else None
            result = report(RUNS / args.run, args.scenario, args.cost_receipt,
                            evidence_pins=pins, require_recollected=args.require_recollected)
        print(json.dumps(result))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Workload command stopped: {error}\n")
