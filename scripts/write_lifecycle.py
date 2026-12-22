"""Run the synthetic write and offboarding proof on local services."""

from hashlib import sha256

from lifecycle import audit
import local_scenario
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, lab_cost

FIXTURE = ROOT / "examples" / "lifecycle-inventory.json"
FINDINGS = {"orphaned_routes": 1, "stale_grants": 2, "stale_group_links": 1}


def plan(run, expires_at, inventory):
    return local_scenario.plan(run, expires_at, "write-lifecycle",
                               ("approved-write", "offboarding-replay", "synthetic-inventory"),
                               inventory_sha256=sha256(inventory).hexdigest())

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


NAMES = ("write.json", "offboarding.json", "inventory.json")


def checkpoints(inventory):
    def write(work):
        from write_replay import replay
        return replay(work / "approvals.sqlite3")

    def offboarding(work):
        from lifecycle_replay import replay
        return replay(work)

    return tuple(zip(NAMES, (write, offboarding, lambda _: reconcile_inventory(inventory)), strict=True))


def execute(folder, approved, inventory):
    return local_scenario.execute(folder, approved, checkpoints(inventory))


def main(argv):
    def prepare(args):
        inventory = bounded_file(FIXTURE, 4_000_000)
        return plan(args.run, args.expires_at, inventory), checkpoints(inventory)

    return local_scenario.main(argv, scenario="write-lifecycle", names=NAMES, prepare=prepare)
