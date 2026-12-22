"""Plan, execute and verify a synthetic scenario without cloud resources."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import signal
from tempfile import TemporaryDirectory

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


def execute(folder, approved, checkpoints):
    if (folder / "plan.json").exists():
        raise ValueError("local workload was already attempted. Use a fresh run alias")
    checkpoint_once(folder / "plan.json", approved)
    work = None
    try:
        with TemporaryDirectory(prefix="gateway-" + approved["scenario"] + "-") as path:
            work = Path(path)
            for name, run_step in checkpoints:
                if lab_cost.timestamp(approved["expires_at"]) <= utc():
                    raise ValueError("local workload lease expired before the next step")
                checkpoint_once(folder / name, run_step(work))
    finally:
        cleanup = {"scratch_removed": work is None or not work.exists(), "azure_resources_created": 0}
        checkpoint_once(folder / "cleanup.json", cleanup)
    if not cleanup["scratch_removed"]:
        raise ValueError("local scratch stores remain")
    receipt = {"run": approved["run"], "cloud_evidence": False, **cleanup, "actual_cost_usd": "0",
               "sha256": {name: digest(folder / name) for name, _ in checkpoints}}
    checkpoint_once(folder / "complete.json", receipt)
    return receipt


def verify(folder, run, scenario, expected_digest, names):
    if folder.resolve() != folder.absolute() or folder.stat().st_mode & 0o077:
        raise ValueError("local evidence directory must be private")

    def source(name):
        return bounded_file(folder / name, 2 * 1024 * 1024, private=True)

    approved = unique_json(source("plan.json"))
    recorded = approved.pop("plan_sha256")
    if (recorded != expected_digest or plan_digest(approved) != recorded
            or approved["run"] != run or approved["scenario"] != scenario
            or approved["cloud_evidence"] is not False or approved["profile"] != "local"):
        raise ValueError("saved local plan differs from the reviewed run")
    cleanup = unique_json(source("cleanup.json"))
    if cleanup != {"scratch_removed": True, "azure_resources_created": 0}:
        raise ValueError("local cleanup receipt did not verify")
    receipt = unique_json(source("complete.json"))
    expected = {"run": run, "cloud_evidence": False, **cleanup, "actual_cost_usd": "0",
                "sha256": {name: sha256(source(name)).hexdigest() for name in names}}
    if receipt != expected:
        raise ValueError("local evidence differs from the completed receipt")
    return receipt | {"evidence_verified": True}


def main(argv, *, scenario, names, prepare, inputs=(), lane=None):
    command = f"scenario.py {scenario}" + (f" {lane}" if lane else "")
    parser = argparse.ArgumentParser(prog=command, description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--expires-at")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--verify-evidence", action="store_true", help="rehash a completed local run without replaying it")
    parser.add_argument("--plan-sha256")
    for name in inputs:
        parser.add_argument("--" + name.replace("_", "-"), type=Path)
    args = parser.parse_args(argv)
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
            raise ValueError("invalid run alias")
        folder = ROOT / "evidence" / f"local-{scenario}-{args.run}"
        if args.verify_evidence:
            if (args.expires_at or any(getattr(args, name) is not None for name in inputs)
                    or not re.fullmatch(r"[a-f0-9]{64}", args.plan_sha256 or "")):
                raise ValueError("evidence verification needs only the run and the reviewed plan digest")
            print(json.dumps(verify(folder, args.run, scenario, args.plan_sha256, names)))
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
