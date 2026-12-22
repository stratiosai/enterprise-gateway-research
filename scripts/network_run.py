"""Review, deploy, probe and tear down the isolated Standard v2 private-network lab."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

from protected_run import child, evidence_file, execute, interrupt, lease_limit, review_digest
from protected_stage import (
    EDGE_STAGE, NETWORK_PROFILE, NETWORK_STAGES, federation_boundary, outputs, verify_network_client,
    verify_network_client_cost,
)
from scenario import ROOT, RUNS, checkpoint_once, digest, lab_cost, read, utc, write_once
from workload_evidence import network_observations, private
import workload_plan

REPLAY_INCOMPATIBLE = ("identity", "federation-identity", "gateway-foundation", "catalog-free", "sentinel-fixture",
                       EDGE_STAGE)


def deploy(binding, journal, foundation, client, *, invoke=child, approve=review_digest):
    options = ("--run", binding["run"])
    for stage, (_, _, addresses) in NETWORK_STAGES.items():
        inputs = {"network-foundation": foundation, "network-client": client}.get(stage)
        supplied = ("--inputs", str(inputs)) if inputs else ()
        scope = (*options, "--stage", stage)
        plan = invoke("protected_stage.py", "plan", *scope, *supplied, timeout=lease_limit(binding, 600))
        checksum = plan["plan_sha256"]
        if plan["stage"] != stage or set(plan["creates"]) != addresses or not re.fullmatch(r"[a-f0-9]{64}", checksum):
            raise ValueError("unexpected network stage plan")
        write_once(journal / f"{stage}.plan.json", plan)
        if approve(plan, lease_limit(binding, 600)) != checksum:
            raise ValueError(f"reviewed digest did not match for {stage}")
        receipt = invoke("protected_stage.py", "apply", *scope, "--plan-sha256", checksum,
                         timeout=lease_limit(binding, 3650))
        if receipt["stage"] != stage or receipt["sha256"] != checksum or set(receipt["creates"]) != addresses:
            raise ValueError("network apply receipt did not match the reviewed plan")
        write_once(journal / f"{stage}.applied.json", receipt)


def replay(binding, attempt, *, invoke=child, read_outputs=outputs):
    run = binding["run"]
    root = ROOT / "evidence" / run
    folder = root / f"network-{attempt}"
    folder.mkdir(parents=True, mode=0o700)
    snapshot = folder / "bindings.json"
    checkpoint_once(snapshot, read_outputs(RUNS / run, "network-client")["network_proof"])
    shared = ("--run", run, "--outputs", str(snapshot))
    for plane in ("control", "private-vm", "public", "verify"):
        output = folder / f"{plane.removesuffix('-vm')}.json"
        result = invoke("verify_network_lab.py", plane, *shared, "--out", str(output), "--receipts", str(folder), "--json",
                        timeout=lease_limit(binding, 550 if plane == "private-vm" else 150))
        if result != {"run": run, "receipt": str(output)}:
            raise ValueError("network probe returned a different receipt reference")
    return {str(path.relative_to(root)): digest(evidence_file(root, path))
            for path in (snapshot, *(folder / f"{name}.json" for name in ("control", "private", "public", "verify")))}


def collect_saved(binding, attempt, *, invoke=None):
    run = binding["run"]
    root = ROOT / "evidence" / run
    folder = root / f"network-{attempt}"
    starting = private(RUNS / run / "network-private" / "started.json")
    if starting["run"] != run or starting["attempt"] != attempt:
        raise ValueError("network receipts belong to a different attempt")
    names = ("bindings", "control", "private", "public", "verify")
    sources, hashes = {}, {}
    for name in names:
        candidate = folder / f"{name}.json"
        if name != "verify" or candidate.exists() or candidate.is_symlink():
            path = evidence_file(root, candidate)
            key = str(path.relative_to(root))
            sources[key], hashes[key] = private(path), digest(path)
    now = utc()
    observed, reconstructed = network_observations(
        binding, run, folder, sources, hashes, lab_cost.timestamp(starting["started_utc"]), now,
        recovering=True)
    key = f"{folder.name}/verify.json"
    if key not in hashes:
        path = folder / "verify.json"
        checkpoint_once(path, {"run": run, "plane": "verify", "utc": now.isoformat(), "observed": observed,
                               "bindings_sha256": hashes[f"{folder.name}/bindings.json"],
                               "reconstructed_from_saved_observations": reconstructed})
        hashes[key] = digest(path)
    return hashes


def main(argv):
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="scenario.py network-private", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--foundation-inputs", type=Path)
    parser.add_argument("--client-inputs", type=Path)
    parser.add_argument("--resume-evidence", action="store_true", help="collect saved observations and tear down")
    workload_plan.arguments(parser)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    if args.resume_evidence and (args.replay_only or args.apply or args.plan_sha256 or args.residual_cost_owner
                                 or args.foundation_inputs or args.client_inputs):
        parser.error("evidence resume does not accept workload inputs or approval")
    if args.replay_only and (args.foundation_inputs or args.client_inputs):
        parser.error("staged replay does not accept deployment inputs")
    if not (args.resume_evidence or args.replay_only) and not (args.foundation_inputs and args.client_inputs):
        parser.error("provide both network input files")
    if args.apply and not args.replay_only and not sys.stdin.isatty():
        parser.error("use a terminal to review every network plan")
    directory = RUNS / args.run
    journal = directory / "network-private"
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        binding = read(directory / "binding.json")
        if binding["run"] != args.run:
            raise ValueError("run binding mismatch")
        federation_boundary(binding)
        if args.resume_evidence:
            with workload_plan.compound_lock(journal):
                plan = workload_plan.resume_plan(directory, "network-private", binding, NETWORK_PROFILE)
                workload_plan.preflight("network-private", resume=True)
                result = execute(binding, journal, resume=True, resume_collect=collect_saved,
                                 approved_plan_sha256=plan["plan_sha256"])
            print(json.dumps(result | workload_plan.closeout(plan, journal)))
            return 0
        if args.replay_only:
            inputs = workload_plan.staged_inputs(directory, binding, NETWORK_STAGES, incompatible=REPLAY_INCOMPATIBLE)
            stages = ("replay",)
        else:
            for path in (args.foundation_inputs, args.client_inputs):
                if not path.is_file() or path.stat().st_mode & 0o077:
                    raise ValueError("network inputs must be private files")
            runner = read(args.client_inputs)
            verify_network_client_cost(directory, runner)
            inputs = {"foundation_inputs": args.foundation_inputs, "client_inputs": args.client_inputs}
            stages = (*NETWORK_STAGES, "replay")
        plan = workload_plan.build(directory, binding, "network-private", NETWORK_PROFILE,
                                   stages, args.residual_cost_owner, inputs)
        workload_plan.verify_approval(args, plan)
        if not args.apply:
            print(json.dumps(plan))
            return 0
        workload_plan.preflight("network-private", staged=args.replay_only)
        with workload_plan.compound_lock(journal):
            provision = None
            if args.replay_only:
                workload_plan.record_replay(journal, plan, directory, binding, NETWORK_STAGES, {},
                                            incompatible=REPLAY_INCOMPATIBLE)
            else:
                if not (directory / "budget.json").is_file():
                    raise ValueError("the network proof requires its applied budget foundation")
                if ((journal / "started.json").exists() or (directory / "cleanup.json").exists()
                        or any(path.name != "apply-started.json" for path in directory.glob("*.started.json"))
                        or any((directory / (stage + ".inputs.json")).exists() for stage in REPLAY_INCOMPATIBLE)):
                    raise ValueError("use an isolated network run with no prior apply attempts")
                workload_plan.record_approved(journal, plan, binding, inputs)

                def provision():
                    foundation = workload_plan.snapshot_input(journal, plan, "foundation_inputs", args.foundation_inputs)
                    client = workload_plan.snapshot_input(journal, plan, "client_inputs", args.client_inputs)
                    verify_network_client(binding, read(client))
                    deploy(binding, journal, foundation, client)

            result = execute(binding, journal, provision=provision, replay=replay,
                             approved_plan_sha256=plan["plan_sha256"])
        print(json.dumps(result | workload_plan.closeout(plan, journal)))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Network scenario stopped: {error}. Inspect the private run receipts.\n")
    finally:
        signal.signal(signal.SIGTERM, previous)
