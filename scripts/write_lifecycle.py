"""Run the synthetic write and offboarding proof on local services."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import signal
from tempfile import TemporaryDirectory

from lifecycle import audit
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, checkpoint_once, digest, lab_cost, run_lock, utc
from workload_plan import verify_approval

FIXTURE = ROOT / "examples" / "lifecycle-inventory.json"
FINDINGS = {"orphaned_routes": 1, "stale_grants": 2, "stale_group_links": 1}


def plan(run, expires_at, inventory):
    now = utc()
    expiry = lab_cost.timestamp(expires_at)
    if not re.fullmatch(r"eg-[0-9a-f]{12}", run) or not now < expiry <= now + timedelta(hours=8):
        raise ValueError("use a run alias and a UTC expiry within eight hours")
    body = {"run": run, "scenario": "write-lifecycle", "profile": "local", "expires_at": expiry.isoformat(),
            "estimated_usd": "0", "cost_ceiling_usd": "0", "cloud_evidence": False,
            "inventory_sha256": sha256(inventory).hexdigest(),
            "stages": ["approved-write", "offboarding-replay", "synthetic-inventory"]}
    checksum = sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return body | {"plan_sha256": checksum}


def reconcile_inventory(inventory):
    document = unique_json(inventory)
    captured_at = max(lab_cost.timestamp(source["observed_at"]) for source in document["sources"].values())
    before = audit(document, captured_at)
    if document["scope"] != "synthetic-protected-read" or before["counts"] != FINDINGS:
        raise ValueError("synthetic inventory did not produce the expected findings")
    route = before["orphaned_routes"][0]["route"]
    stale = {item["grant"] for item in before["stale_grants"]}
    survivors = [row for row in document["observed"]["grants"] if row["grant"] not in stale]
    for source in ("approved", "observed"):
        for row in document[source]["routes"]:
            if row["route"] == route:
                row["owner"] = "control-owner"
    document["observed"]["grants"] = survivors
    document["observed"]["group_links"] = []
    after = audit(document, captured_at)
    if any(after["counts"].values()) or [row["grant"] for row in survivors] != ["control-grant"]:
        raise ValueError("fixture transfer and withdrawal did not preserve the control entitlement")
    return {"before": before, "after": after, "preserved_grants": ["control-grant"], "cloud_evidence": False}


def execute(folder, approved, inventory):
    from lifecycle_replay import replay as replay_offboarding
    from write_replay import replay as replay_write

    if (folder / "plan.json").exists():
        raise ValueError("local workload was already attempted. Use a fresh run alias")
    checkpoint_once(folder / "plan.json", approved)
    work = None
    try:
        with TemporaryDirectory(prefix="gateway-write-lifecycle-") as path:
            work = Path(path)
            checkpoints = (
                ("write.json", lambda: replay_write(work / "approvals.sqlite3")),
                ("offboarding.json", lambda: replay_offboarding(work)),
                ("inventory.json", lambda: reconcile_inventory(inventory)),
            )
            for name, run_step in checkpoints:
                if lab_cost.timestamp(approved["expires_at"]) <= utc():
                    raise ValueError("local workload lease expired before the next step")
                checkpoint_once(folder / name, run_step())
    finally:
        cleanup = {"scratch_removed": work is None or not work.exists(), "azure_resources_created": 0}
        checkpoint_once(folder / "cleanup.json", cleanup)
    receipt = {"run": approved["run"], "cloud_evidence": False, "azure_resources_created": 0,
               "scratch_removed": cleanup["scratch_removed"], "actual_cost_usd": "0",
               "sha256": {name: digest(folder / name) for name, _ in checkpoints}}
    if not receipt["scratch_removed"]:
        raise ValueError("local scratch stores remain")
    checkpoint_once(folder / "complete.json", receipt)
    return receipt


def main(argv):
    from protected_run import interrupt

    parser = argparse.ArgumentParser(prog="scenario.py write-lifecycle", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--expires-at", required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--plan-sha256")
    args = parser.parse_args(argv)
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        inventory = bounded_file(FIXTURE, 4_000_000)
        approved = plan(args.run, args.expires_at, inventory)
        verify_approval(args, approved)
        if not args.apply:
            print(json.dumps(approved))
            return 0
        folder = ROOT / "evidence" / f"local-write-lifecycle-{args.run}"
        with run_lock(folder):
            print(json.dumps(execute(folder, approved, inventory)))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Local write and lifecycle proof stopped: {error}\n")
    finally:
        signal.signal(signal.SIGTERM, previous)
