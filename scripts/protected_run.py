"""Deploy reviewed protected-read stages, replay the lab, and tear it down."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
from uuid import uuid4

from protected_evidence import known_cases
from scenario import ROOT, RUNS, checkpoint_once, digest, lab_cost, read, utc
import workload_plan
import workload_progress

PROFILE = "apim-developer-mcp"
DEPLOYMENT_STAGES = ("identity", "gateway", "runtime", "publish-runtime", "publish-gateway")
REPLAY_INCOMPATIBLE = ("federation-identity", "gateway-foundation", "network-foundation", "catalog-free", "sentinel-fixture")


def child(script, *args, timeout):
    print(f"Running {script}", file=sys.stderr, flush=True)
    cleanup = script in {"protected_stage.py", "protected_subjects.py"} and args[:1] == ("cleanup",)
    try:
        step = workload_progress.begin(script, args)
    except (OSError, ValueError):
        if not cleanup:
            raise
        print("Could not record subprocess start. Proceeding with scoped teardown.", file=sys.stderr, flush=True)
        step = None
    process = None
    outcome = "could_not_start"
    try:
        with subprocess.Popen([sys.executable, str(ROOT / "scripts" / script), *args],
                              cwd=ROOT, stdout=subprocess.PIPE, text=True, start_new_session=True,
                              pass_fds=workload_plan.CHILD_RUN_LOCKS.get()) as process:
            try:
                stdout, _ = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                outcome = "timed_out"
                stop_child(process)
                raise
            except KeyboardInterrupt:
                outcome = "interrupted"
                stop_child(process)
                raise
        if process.returncode:
            outcome = "failed"
            raise ValueError(f"{script} failed with status {process.returncode}")
        outcome = "invalid_receipt"
        lines = stdout.strip().splitlines()
        result = json.loads(lines[-1]) if lines else None
        if not isinstance(result, dict):
            raise ValueError(f"{script} returned an invalid receipt")
        outcome = "succeeded"
        return result
    finally:
        try:
            workload_progress.finish(step, outcome, None if process is None else process.returncode)
        except (OSError, ValueError):
            if not cleanup:
                raise
            print("Could not record subprocess finish. Check the scoped teardown receipt.", file=sys.stderr, flush=True)


def stop_child(process):
    try:
        os.killpg(process.pid, signal.SIGINT)
    except ProcessLookupError:
        pass
    try:
        process.communicate(timeout=30)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()


def evidence_file(root, relative):
    path = ROOT / relative
    if not path.resolve().is_relative_to(root.resolve()) or path.resolve() != path or not path.is_file():
        raise ValueError("evidence file must be inside the private run")
    if path.stat().st_mode & 0o077:
        raise ValueError("evidence file must be private")
    return path


def lease_limit(binding, seconds):
    remaining = int((lab_cost.timestamp(binding["expires_at"]) - utc()).total_seconds())
    if remaining <= 30:
        raise ValueError("run lease has insufficient time remaining")
    return min(seconds, remaining - 15)


def review_digest(plan, timeout):
    print(json.dumps(plan, indent=2), file=sys.stderr)
    print("After inspecting the plan, enter its SHA-256 digest to apply: ", file=sys.stderr, flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    if not ready:
        raise ValueError("plan review timed out")
    return sys.stdin.readline().strip()


def deploy(binding, directory, identity_inputs, runtime_inputs, *, invoke=child, approve=review_digest):
    for stage in DEPLOYMENT_STAGES:
        if (directory / f"{stage}.applied.json").is_file():
            continue
        inputs = {"identity": identity_inputs, "runtime": runtime_inputs}.get(stage)
        if stage == "publish-runtime":
            inputs = directory / "artifact-inputs.json"
            if not inputs.is_file():
                artifacts = invoke("protected_artifacts.py", "--run", binding["run"], "--json",
                                   timeout=lease_limit(binding, 1600))
                if ROOT / artifacts["inputs"] != inputs or not inputs.is_file():
                    raise ValueError("artifact script returned an unexpected input file")
        options = ("--run", binding["run"], "--stage", stage)
        supplied = ("--inputs", str(inputs)) if inputs else ()
        plan = invoke("protected_stage.py", "plan", *options, *supplied, timeout=lease_limit(binding, 600))
        expected = plan["plan_sha256"]
        if plan["stage"] != stage or not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise ValueError("invalid stage review receipt")
        if approve(plan, lease_limit(binding, 600)) != expected:
            raise ValueError("stage was declined or the reviewed plan digest did not match")
        invoke("protected_stage.py", "apply", *options, "--plan-sha256", expected,
               timeout=lease_limit(binding, 3650))


def run_replay(binding, attempt, *, invoke=child, verify_file=evidence_file, app_only_key=None,
               staged_diagnostics=False):
    run = binding["run"]
    root = ROOT / "evidence" / run
    expected_probe = root / f"protected-{attempt}" / "probe.json"

    options = ("--check-only",) if staged_diagnostics else ()
    diagnostics = invoke("protected_gateway_diagnostics.py", "--run", run, *options, timeout=lease_limit(binding, 120))
    if diagnostics["run"] != run or diagnostics["metadata_only"] is not True:
        raise ValueError("the lab gateway failed metadata-only diagnostic readback")
    options = ("--app-only-key", str(app_only_key.absolute())) if app_only_key else ()
    probe = invoke("protected_probe.py", "--run", run, "--attempt", attempt, *options,
                   timeout=lease_limit(binding, 1000))
    probe_path = verify_file(root, Path(probe["evidence"]) / "probe.json")
    if probe_path != expected_probe or probe["all_expected_responses"] is not True:
        raise ValueError("probe did not verify every response in this protected attempt")
    return collect_replay(binding, attempt, invoke=invoke, verify_file=verify_file)


def collect_replay(binding, attempt, *, invoke=child, verify_file=evidence_file):
    """Collect read-only evidence for the original attempt, even if its stdout was lost."""
    if not re.fullmatch(r"[a-f0-9]{32}", attempt):
        raise ValueError("invalid protected attempt ID")
    run = binding["run"]
    root = ROOT / "evidence" / run
    folder = root / f"protected-{attempt}"
    probe_path = verify_file(root, folder / "probe.json")
    probe = read(probe_path)
    cases = known_cases(probe)
    if (probe["run"] != run or probe["all_expected_responses"] is not True
            or any(case["verified_response"] is not True for case in cases)):
        raise ValueError("protected attempt did not verify every response")
    case_files = [verify_file(root, folder / f"{case['case']}.json") for case in cases]
    if any(read(path) != case for path, case in zip(case_files, cases, strict=True)):
        raise ValueError("probe summary differs from an individual case receipt")
    inputs = folder / "collection-inputs.json"
    case_hashes = {path.name: digest(path) for path in (probe_path, *case_files)}
    if inputs.exists():
        prior = read(verify_file(root, inputs))
        records_path = verify_file(root, root / prior["records"])
        if (prior["run"] != run or prior["attempt"] != attempt or prior["case_sha256"] != case_hashes
                or prior["records_sha256"] != digest(records_path)):
            raise ValueError("evidence sources differ from the original collection inputs")
    else:
        records = invoke("export_records.py", "--run", run, "--json", timeout=lease_limit(binding, 150))
        records_path = verify_file(root, records["evidence"])
        checkpoint_once(inputs, {"run": run, "attempt": attempt, "case_sha256": case_hashes,
                                 "records": str(records_path.relative_to(root)), "records_sha256": digest(records_path)})
    joined = invoke("protected_evidence.py", "--run", run, "--probe", str(probe_path), "--records",
                    str(records_path), "--poll-interval", "55", timeout=lease_limit(binding, 600))
    linked_path = verify_file(root, Path(joined["evidence"]) / "linked.json")
    links = read(linked_path)
    if (linked_path.parent.parent != folder or joined["links"] != len(cases)
            or links["run"] != run or [link["case"] for link in links["links"]] != [case["case"] for case in cases]):
        raise ValueError("evidence collector did not link every case in the protected attempt")
    sources = {records_path, linked_path, *folder.glob("*.json"), *linked_path.parent.glob("collection-*.json")} - {inputs}
    return {str(file.relative_to(root)): digest(verify_file(root, file)) for file in sorted(sources)}


def execute(binding, journal, *, provision=None, replay=run_replay, invoke=child, resume=False, export=None,
            approved_plan_sha256=None, resume_collect=None):
    run = binding["run"]
    started = journal / "started.json"
    cleanup_started = journal / "teardown-started.json"
    if resume:
        checkpoint = read(evidence_file(journal, started))
        if checkpoint["run"] != run or cleanup_started.exists():
            raise ValueError("attempt cannot resume after teardown starts or under a different binding")
        attempt = checkpoint["attempt"]
        if approved_plan_sha256 is not None:
            lease_limit(binding, 1)
            if (checkpoint.get("workload_plan_sha256") != approved_plan_sha256
                    or not re.fullmatch(r"[a-f0-9]{32}", attempt)
                    or lab_cost.timestamp(checkpoint["started_utc"]) > utc()):
                raise ValueError("started attempt differs from its original approved workload")
    else:
        attempt = uuid4().hex
        checkpoint = {"run": run, "attempt": attempt, "started_utc": utc().isoformat()}
        if approved_plan_sha256 is not None:
            checkpoint["workload_plan_sha256"] = approved_plan_sha256
        checkpoint_once(started, checkpoint)
    with workload_progress.scope(journal, run, attempt, "resume" if resume else "apply"):
        delivered = False
        try:
            export_checkpoint = journal / "export-approval.json"
            if resume and export_checkpoint.exists():
                prior = read(evidence_file(journal, export_checkpoint))
                if export and export["sha256"] != prior["sha256"]:
                    raise ValueError("evidence delivery approval differs from the original attempt")
                export = export or prior
            elif export:
                checkpoint_once(export_checkpoint, export)
            if export:
                export_args = ("--run", run, "--approval", export["path"], "--approval-sha256", export["sha256"])
                preflight = invoke("protected_export.py", *export_args, "--check-only", timeout=lease_limit(binding, 180))
                if preflight != {"run": run, "approval_sha256": export["sha256"], "destination_verified": True}:
                    raise ValueError("durable evidence destination preflight failed")
            index = journal / "evidence.json"
            existing_index = resume and index.exists()
            if existing_index:
                saved = read(evidence_file(journal, index))
                evidence = saved["sha256"]
                root = ROOT / "evidence" / run
                if (saved["run"] != run or saved["attempt"] != attempt or not evidence
                        or any(digest(evidence_file(root, root / path)) != value for path, value in evidence.items())):
                    raise ValueError("exported evidence differs from its checkpoint")
            else:
                if provision and not resume:
                    provision()
                collector = resume_collect or collect_replay
                evidence = collector(binding, attempt, invoke=invoke) if resume else replay(binding, attempt)
                checkpoint_once(index, {"run": run, "attempt": attempt, "sha256": evidence})
            if resume and approved_plan_sha256 is not None:
                receipt = journal / "resume-completed.json"
                confirmation = {"run": run, "attempt": attempt, "workload_plan_sha256": approved_plan_sha256,
                                "index_sha256": digest(index)}
                if receipt.exists() or receipt.is_symlink():
                    prior_resume = read(evidence_file(journal, receipt))
                    if any(prior_resume[key] != value for key, value in confirmation.items()):
                        raise ValueError("resume completion differs from the original approved attempt")
                else:
                    checkpoint_once(receipt, confirmation | {
                        "mode": "reused_index" if existing_index else "collected_saved_sources",
                        "utc": utc().isoformat(),
                    })
            if export:
                delivery = journal / "durable-export.json"
                receipt = (read(evidence_file(journal, delivery)) if delivery.exists() else
                           invoke("protected_export.py", *export_args, timeout=lease_limit(binding, 300)))
                if (receipt["run"] != run or receipt["attempt"] != attempt or receipt["source_count"] != len(evidence)
                        or receipt["index_sha256"] != digest(index)
                        or receipt["approval_sha256"] != export["sha256"] or not re.fullmatch(r"[a-f0-9]{64}", receipt["sha256"])):
                    raise ValueError("durable export did not verify this evidence attempt")
                if not delivery.exists():
                    checkpoint_once(delivery, receipt)
                delivered = True
        finally:
            try:
                try:
                    checkpoint_once(cleanup_started, {"run": run, "attempt": attempt, "utc": utc().isoformat()})
                finally:
                    cleanup = invoke("protected_stage.py", "cleanup", "--run", run, timeout=2400)
                if cleanup["group_absent"] is not True or cleanup["state_empty"] is not True:
                    raise ValueError("teardown did not verify empty state and resource-group absence")
                checkpoint_once(journal / "teardown.json", cleanup)
            except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError, KeyboardInterrupt):
                print(f"Teardown unverified. Recover with protected_stage.py cleanup --run {run}.",
                      file=sys.stderr, flush=True)
                raise
        return {"run": run, "linked_evidence": len(evidence), "durable_export_verified": delivered,
                "teardown_verified": True}


def interrupt(_signal, _frame):
    raise KeyboardInterrupt


def main(argv):
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="scenario.py protected-read", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--profile", choices=(PROFILE,), default=PROFILE)
    parser.add_argument("--identity-inputs", type=Path)
    parser.add_argument("--runtime-inputs", type=Path)
    parser.add_argument("--app-only-key", type=Path, help="private PEM bundle for the provisioned workload control")
    parser.add_argument("--resume-evidence", action="store_true",
                        help="collect a completed probe after an abnormal exit, without deployment or tool calls")
    parser.add_argument("--export-approval", type=Path, help="approved regional evidence retention binding")
    parser.add_argument("--export-approval-sha256", help="independently approved digest of the export binding")
    workload_plan.arguments(parser)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    if bool(args.export_approval) != bool(args.export_approval_sha256):
        parser.error("provide both the export approval and its independently approved SHA-256")
    if args.resume_evidence and (args.replay_only or args.apply or args.plan_sha256 or args.residual_cost_owner
                                 or args.identity_inputs or args.runtime_inputs or args.app_only_key):
        parser.error("evidence-only resume does not accept new workload inputs or approval")
    if args.replay_only and (args.identity_inputs or args.runtime_inputs):
        parser.error("staged replay does not accept deployment inputs")
    export = ({"path": str(args.export_approval.absolute()), "sha256": args.export_approval_sha256}
              if args.export_approval else None)

    directory = RUNS / args.run
    journal = directory / "protected-read"
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        binding = read(directory / "binding.json")
        if binding["run"] != args.run:
            raise ValueError("run binding mismatch")
        synthetic_subjects = (directory / "subjects" / "intent.json").is_file()
        if synthetic_subjects:
            from protected_stage import federation_boundary
            federation_boundary(binding)
        reservation = directory / "cost-binding.json"
        if reservation.is_file() and read(reservation).get("profile", PROFILE) != PROFILE:
            raise ValueError("the compound runner requires Developer APIM. Use staged deployment for an Agent 365 owner drill")
        provision = None
        if not args.resume_evidence and not args.replay_only and not (directory / "publish-gateway.applied.json").is_file():
            if not args.identity_inputs or not args.runtime_inputs:
                raise ValueError("deployment needs both approved input files")
            if args.apply and not sys.stdin.isatty():
                raise ValueError("deployment needs a terminal to review Terraform stage plans")
            for path in (args.identity_inputs, args.runtime_inputs):
                if not path.is_file() or path.stat().st_mode & 0o077:
                    raise ValueError("deployment input files must be private")
            public_pem = read(args.identity_inputs).get("app_only_certificate_pem")
            if bool(public_pem) != bool(args.app_only_key):
                raise ValueError("supply both the public certificate in identity inputs and its private key bundle")
            if args.app_only_key:
                from protected_probe import app_only_certificate
                app_only_certificate(args.app_only_key, public_pem, binding["expires_at"])
            if read(args.runtime_inputs).get("security_operator_id"):
                raise ValueError("use staged deployment when a separate operator must initialize suspension state")
            if not (directory / "budget.json").is_file() or not (directory / "cost-binding.json").is_file():
                raise ValueError("apply the reviewed budget and bind the estimate before deployment")
            def provision():
                identity = workload_plan.snapshot_input(journal, plan, "identity_inputs", args.identity_inputs)
                runtime = workload_plan.snapshot_input(journal, plan, "runtime_inputs", args.runtime_inputs)
                deploy(binding, directory, identity, runtime)
        plan = None
        if not args.resume_evidence:
            replay_inputs = {"app_only_key": args.app_only_key, "export_approval": args.export_approval}
            if args.replay_only:
                completed = workload_plan.staged_inputs(directory, binding, DEPLOYMENT_STAGES,
                                                        incompatible=REPLAY_INCOMPATIBLE)
                inputs = completed | replay_inputs
            else:
                completed = {stage: directory / f"{stage}.applied.json" for stage in DEPLOYMENT_STAGES
                             if (directory / f"{stage}.applied.json").is_file()}
                inputs = {"identity_inputs": args.identity_inputs, "runtime_inputs": args.runtime_inputs}
                inputs.update(completed | replay_inputs)
            stages = tuple(stage for stage in DEPLOYMENT_STAGES if stage not in completed)
            plan = workload_plan.build(directory, binding, "protected-read", PROFILE, (*stages, "replay"),
                                       args.residual_cost_owner, inputs)
            if export and plan["inputs_sha256"]["export_approval"] != export["sha256"]:
                raise ValueError("export approval digest differs from the selected file")
            workload_plan.verify_approval(args, plan)
            if not args.apply:
                print(json.dumps(plan))
                return 0
        with workload_plan.compound_lock(journal):
            if ((directory / "cleanup.json").exists() or (journal / "teardown-started.json").exists()
                    or (journal / "recovery-started.json").exists()):
                raise ValueError("cleanup started. Verify its receipts or rerun the scoped cleanup")
            if not args.resume_evidence and (journal / "started.json").exists():
                raise ValueError("run already cleaned or attempted. Inspect evidence and use cleanup to recover")
            if args.resume_evidence:
                plan = workload_plan.resume_plan(directory, "protected-read", binding, PROFILE)
                export_checkpoint = journal / "export-approval.json"
                if export_checkpoint.exists() or export_checkpoint.is_symlink():
                    saved_export = read(evidence_file(journal, export_checkpoint))
                else:
                    saved_export = export
                approved_export = plan["inputs_sha256"].get("export_approval")
                if (approved_export != (saved_export["sha256"] if saved_export else None)
                        or (export and export["sha256"] != approved_export)):
                    raise ValueError("evidence resume requires the original approved export binding")
            workload_plan.preflight("protected-read", resume=args.resume_evidence,
                                    staged=provision is None or (directory / "artifact-inputs.json").is_file(),
                                    export=export is not None, subjects=synthetic_subjects)
            if not args.resume_evidence:
                if args.replay_only:
                    workload_plan.record_replay(journal, plan, directory, binding, DEPLOYMENT_STAGES, replay_inputs,
                                                incompatible=REPLAY_INCOMPATIBLE)
                else:
                    workload_plan.record_approved(journal, plan, binding, inputs)

            def replay(selected_binding, attempt):
                return run_replay(selected_binding, attempt, app_only_key=args.app_only_key,
                                  staged_diagnostics=args.replay_only)
            try:
                result = execute(binding, journal, provision=provision, resume=args.resume_evidence,
                                 export=export, replay=replay, approved_plan_sha256=plan["plan_sha256"])
            finally:
                subjects = directory / "subjects"
                if (journal / "teardown.json").is_file() and (subjects / "intent.json").is_file():
                    try:
                        attempt = read(evidence_file(journal, journal / "started.json"))["attempt"]
                        mode = "resume" if args.resume_evidence else "apply"
                        with workload_progress.scope(journal, args.run, attempt, mode):
                            removed = child("protected_subjects.py", "cleanup", "--run", args.run, timeout=180)
                        if removed["run"] != args.run or removed["active_subjects_remaining"] != 0:
                            raise ValueError("synthetic account cleanup was not verified")
                    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
                        print("Azure teardown finished. Recover the directory with protected_subjects.py cleanup.",
                              file=sys.stderr, flush=True)
                        raise
        print(json.dumps(result | workload_plan.closeout(plan, journal)))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, KeyError, IndexError, EOFError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Protected replay stopped: {error}. Inspect the private run directory.\n")
    finally:
        signal.signal(signal.SIGTERM, previous)
