"""Plan, execute and verify a synthetic scenario without cloud resources."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import signal

from protected_run import interrupt
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, checkpoint_once, digest, lab_cost, run_lock, utc
from workload_plan import verify_approval


def plan_digest(body):
    return sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def plan(run, expires_at, scenario, stages, **inputs):
    now = utc()
    expiry = lab_cost.timestamp(expires_at)
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run) or not now < expiry <= now + timedelta(hours=8):
        raise ValueError("use a run alias and a UTC expiry within eight hours")
    body = {"run": run, "scenario": scenario, "profile": "local", "expires_at": expiry.isoformat(),
            "estimated_usd": "0", "cost_ceiling_usd": "0", "cloud_evidence": False, "stages": list(stages), **inputs}
    return body | {"plan_sha256": plan_digest(body)}


CLEAN = {"scratch_removed": True, "azure_resources_created": 0}


def source(folder, name):
    if folder.resolve() != folder.absolute() or folder.stat().st_mode & 0o077:
        raise ValueError("local evidence directory must be private")
    return bounded_file(folder / name, 2 * 1024 * 1024, private=True)


def check_plan(folder, run, scenario, expected_digest):
    approved = unique_json(source(folder, "plan.json"))
    recorded = approved.pop("plan_sha256")
    if (recorded != expected_digest or plan_digest(approved) != recorded
            or approved["run"] != run or approved["scenario"] != scenario
            or approved["cloud_evidence"] is not False or approved["profile"] != "local"):
        raise ValueError("saved local plan differs from the reviewed run")
    return approved


def remove_scratch(folder):
    work = folder / ".scratch"
    cleanup = folder / "cleanup.json"
    if cleanup.exists() or cleanup.is_symlink():
        if unique_json(source(folder, "cleanup.json")) != CLEAN or work.exists() or work.is_symlink():
            raise ValueError("local cleanup receipt did not verify")
    else:
        if work.exists() or work.is_symlink():
            if work.is_symlink() or not work.is_dir() or work.stat().st_mode & 0o077:
                raise ValueError("refusing to remove scratch outside the private run directory")
            shutil.rmtree(work)
        checkpoint_once(cleanup, CLEAN)
    return CLEAN


def completion(run, hashes):
    return {"run": run, "cloud_evidence": False, **CLEAN, "actual_cost_usd": "0", "sha256": hashes}


def execute(folder, approved, checkpoints):
    if (folder / "plan.json").exists():
        raise ValueError("local workload was already attempted. Use a fresh run alias")
    checkpoint_once(folder / "plan.json", approved)
    work = folder / ".scratch"
    work.mkdir(mode=0o700)
    hashes = {}
    try:
        for name, run_step in checkpoints:
            if lab_cost.timestamp(approved["expires_at"]) <= utc():
                raise ValueError("local workload lease expired before the next step")
            checkpoint_once(folder / name, run_step(work))
            hashes[name] = digest(folder / name)
        checkpoint_once(folder / "steps.json", {"plan_sha256": approved["plan_sha256"], "sha256": hashes})
    finally:
        remove_scratch(folder)
    receipt = completion(approved["run"], hashes)
    checkpoint_once(folder / "complete.json", receipt)
    return receipt


def evidence_hashes(folder, names):
    return {name: sha256(source(folder, name)).hexdigest() for name in names}


def verify(folder, run, scenario, expected_digest, names):
    check_plan(folder, run, scenario, expected_digest)
    if unique_json(source(folder, "cleanup.json")) != CLEAN or (folder / ".scratch").exists() or (folder / ".scratch").is_symlink():
        raise ValueError("local cleanup receipt did not verify")
    receipt = unique_json(source(folder, "complete.json"))
    if receipt != completion(run, evidence_hashes(folder, names)):
        raise ValueError("local evidence differs from the completed receipt")
    return receipt | {"evidence_verified": True}


def resume(folder, run, scenario, expected_digest, names):
    check_plan(folder, run, scenario, expected_digest)
    complete = folder / "complete.json"
    if complete.exists() or complete.is_symlink():
        return verify(folder, run, scenario, expected_digest, names)
    steps = unique_json(source(folder, "steps.json"))
    hashes = evidence_hashes(folder, names)
    if steps != {"plan_sha256": expected_digest, "sha256": hashes}:
        raise ValueError("local evidence differs from the original step checkpoint")
    remove_scratch(folder)
    checkpoint_once(complete, completion(run, hashes))
    return verify(folder, run, scenario, expected_digest, names)


def main(argv, *, scenario, names, prepare, inputs=(), lane=None, replay=None, pins=()):
    command = f"scenario.py {scenario}" + (f" {lane}" if lane else "")
    parser = argparse.ArgumentParser(prog=command, description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--expires-at")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--verify-evidence", action="store_true", help="rehash a completed local run without replaying it")
    if replay is not None:
        mode.add_argument("--verify-sources", action="store_true", help="replay the original reviewed source files offline")
    mode.add_argument("--resume-evidence", action="store_true", help="finish collection from the original saved steps")
    mode.add_argument("--cleanup", action="store_true", help="remove scratch for the original local run")
    parser.add_argument("--plan-sha256")
    for name in inputs:
        parser.add_argument("--" + name.replace("_", "-"), type=Path)
    for name in pins:
        parser.add_argument("--" + name.replace("_", "-"))
    args = parser.parse_args(argv)
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
            raise ValueError("invalid run alias")
        folder = ROOT / "evidence" / f"local-{scenario}-{args.run}"
        if getattr(args, "verify_sources", False):
            if args.expires_at or not re.fullmatch(r"[a-f0-9]{64}", args.plan_sha256 or ""):
                raise ValueError("source replay requires the original run and its reviewed plan digest")
            if not folder.is_dir():
                raise ValueError("the original local run directory is missing")
            with run_lock(folder):
                completed = verify(folder, args.run, scenario, args.plan_sha256, names)
                archived = check_plan(folder, args.run, scenario, args.plan_sha256)
                steps = {"plan_sha256": args.plan_sha256, "sha256": completed["sha256"]}
                if unique_json(source(folder, "steps.json")) != steps:
                    raise ValueError("local evidence differs from the original step checkpoint")
                reviewed = replay(args, archived)
                if reviewed.keys() != set(names):
                    raise ValueError("source replay did not reproduce every archived report")
                for name, value in reviewed.items():
                    if value != unique_json(source(folder, name)):
                        raise ValueError(f"source replay differs from the archived {name}")
            print(json.dumps(completed | {"source_replay_verified": True}))
            return 0
        if args.verify_evidence or args.resume_evidence or args.cleanup:
            if (args.expires_at or any(getattr(args, name) is not None for name in (*inputs, *pins))
                    or not re.fullmatch(r"[a-f0-9]{64}", args.plan_sha256 or "")):
                raise ValueError("local closeout needs only the run and the reviewed plan digest")
            details = folder, args.run, scenario, args.plan_sha256
            if args.verify_evidence:
                receipt = verify(*details, names)
            else:
                if not folder.is_dir():
                    raise ValueError("the original local run directory is missing")
                with run_lock(folder):
                    if args.resume_evidence:
                        receipt = resume(*details, names)
                    else:
                        check_plan(*details)
                        receipt = {"run": args.run, **remove_scratch(folder),
                                   "evidence_receipt_present": (folder / "complete.json").is_file()}
            print(json.dumps(receipt))
            return 0
        if not args.expires_at:
            raise ValueError("provide --expires-at for planning or apply")
        approved, checkpoints = prepare(args)
        verify_approval(args, approved)
        if not args.apply:
            print(json.dumps(approved))
            return 0
        with run_lock(folder):
            print(json.dumps(execute(folder, approved, checkpoints)))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Local {scenario} stopped: {error}\n")
    finally:
        signal.signal(signal.SIGTERM, previous)
