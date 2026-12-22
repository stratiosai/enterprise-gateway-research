"""Assemble a reviewed architecture comparison from saved evidence and billing."""

from hashlib import sha256
from pathlib import Path
import re

import local_scenario
from receipt_signatures import bounded_file, unique_json
from scenario import lab_cost, utc

OPTIONS = ("extend", "isolate", "rebuild")
NUMBERS = ("monthly_usd", "migration_usd", "operator_hours_per_month", "rto_seconds", "rpo_seconds")
METRICS = (*NUMBERS, "team_isolation", "protocols")
NAMES = ("decision.json",)


def artifact(root, reference):
    rel = Path(reference["path"])
    path = root / rel
    if rel.is_absolute() or ".." in rel.parts or not path.resolve().is_relative_to(root):
        raise ValueError("source artifact escaped its private evidence root")
    payload = bounded_file(path, 8_000_000, private=True)
    if sha256(payload).hexdigest() != reference["sha256"]:
        raise ValueError("source artifact differs from its reviewed digest")
    return payload


def metric(name, row, root):
    if row is None:
        return None
    if row["basis"] not in {"measured", "forecast"}:
        raise ValueError(f"invalid basis for {name}")
    value = row["value"]
    if name in NUMBERS:
        value = str(lab_cost.number(value))
    elif name == "team_isolation":
        if type(value) is not bool:
            raise ValueError("team isolation must be an observed or forecast boolean")
    elif (not isinstance(value, list) or not value or any(not isinstance(item, str) or not item for item in value)
          or len(set(value)) != len(value)):
        raise ValueError("provide a nonempty set of verified or forecast protocols")
    artifact(root, row["source"])
    return {"value": value, "basis": row["basis"], "source_sha256": row["source"]["sha256"]}


def costs(billing, refs, root, seen):
    if not isinstance(refs, dict) or (refs and billing is None):
        raise ValueError("run estimates require their saved cost report and teardown receipts")
    rows = {}
    for run, ref in refs.items():
        if not re.fullmatch(r"eg-[a-f0-9]{12}", run) or run in seen:
            raise ValueError("a disposable run must be attributed to exactly one option")
        seen.add(run)
        teardown = unique_json(artifact(root, ref))
        row = billing["runs"][run]
        if (teardown["group_absent"] is not True or teardown["state_empty"] is not True
                or row["verified_teardown_utc"] != teardown["utc"]
                or lab_cost.timestamp(billing["observed_at"]) < lab_cost.timestamp(teardown["utc"])):
            raise ValueError("billing and verified teardown must agree for the exact run")
        posted = row["posted_usd"]
        if posted is not None and (not isinstance(posted, str) or not re.fullmatch(r"-?[0-9]+\.[0-9]{2}", posted)):
            raise ValueError("expected the posted USD amount from Cost Management")
        rows[run] = {"estimate_usd": str(lab_cost.number(row["estimate_usd"])), "posted_usd": posted,
                     "posted_cost_pending": posted is None, "teardown_sha256": ref["sha256"],
                     "verified_teardown_utc": teardown["utc"]}
    return rows


def compare(packet, root):
    if packet["schema_version"] != 1 or set(packet["options"]) != set(OPTIONS):
        raise ValueError("provide comparable inputs for extend, isolate and rebuild")
    basis = packet["basis"]
    if basis["currency"] != "USD" or basis["period_days"] != 30 or not basis["workload"].strip():
        raise ValueError("the comparison needs a common workload and 30-day USD cost basis")
    artifact(root, basis["source"])
    targets = basis["targets"]
    for field in ("rto_seconds", "rpo_seconds"):
        lab_cost.number(targets[field])
    protocols = targets["protocols"]
    if (type(targets["team_isolation"]) is not bool or not isinstance(protocols, list) or not protocols
            or any(not isinstance(item, str) or not item for item in protocols) or len(set(protocols)) != len(protocols)):
        raise ValueError("provide common isolation and protocol targets")

    billing = unique_json(artifact(root, packet["billing"])) if packet["billing"] else None
    if billing is not None and (billing["invoice_status"] != "posted_cost_only" or billing["currency"] != "USD"):
        raise ValueError("expected a saved USD posted-cost report")
    seen = set()
    options = {}
    for name in OPTIONS:
        option = packet["options"][name]
        if set(option["metrics"]) != set(METRICS):
            raise ValueError(f"{name} does not use the common metrics")
        metrics = {key: metric(key, option["metrics"][key], root) for key in METRICS}
        runs = costs(billing, option["runs"], root, seen)
        missing = [key for key, value in metrics.items() if value is None]
        forecast = [key for key, value in metrics.items() if value and value["basis"] == "forecast"]
        meets = None
        if not missing and not forecast:
            observed = {key: row["value"] for key, row in metrics.items()}
            meets = (all(lab_cost.number(observed[key]) <= lab_cost.number(targets[key])
                         for key in ("rto_seconds", "rpo_seconds"))
                     and (observed["team_isolation"] or not targets["team_isolation"])
                     and set(protocols) <= set(observed["protocols"]))
        options[name] = {"metrics": metrics, "missing": missing, "forecast": forecast, "meets_targets": meets,
                         "runs": runs}

    decision = packet["decision"]
    if decision is not None:
        if (decision["option"] not in OPTIONS or not decision["approver"].strip()
                or not decision["rationale"].strip() or lab_cost.timestamp(decision["utc"]) > utc()):
            raise ValueError("record the option, accountable approver, date and rationale")
        artifact(root, decision["approval"])
        decision = {key: decision[key] for key in ("option", "approver", "utc", "rationale")} | {
            "approval_sha256": decision["approval"]["sha256"]}
    measured = all(not option["missing"] and not option["forecast"] for option in options.values())
    costs_reconciled = all(option["runs"] and all(not row["posted_cost_pending"] for row in option["runs"].values())
                           for option in options.values())
    return {"basis": basis, "options": options, "decision": decision, "comparable_measurements_complete": measured,
            "actual_cost_reconciled": costs_reconciled, "decision_recorded": decision is not None,
            "selection_requires_architect_review": True, "live_collection_performed": False}


def prepare(args):
    if args.packet is None or args.evidence_dir is None:
        raise ValueError("provide a private decision packet and its source evidence directory")
    raw = bounded_file(args.packet, 2 * 1024 * 1024, private=True)
    packet = unique_json(raw)
    # Validate the exact artifacts before emitting the plan and retain the checked
    # comparison in memory for apply, rather than reopening potentially changed files.
    comparison = compare(packet, args.evidence_dir.resolve())
    approved = local_scenario.plan(args.run, args.expires_at, "decision", ("compare-three-options",),
                                   packet_sha256=sha256(raw).hexdigest())
    return approved, ((NAMES[0], lambda _: comparison),)


def main(argv):
    return local_scenario.main(argv, scenario="decision", names=NAMES, prepare=prepare,
                               inputs=("packet", "evidence_dir"))
