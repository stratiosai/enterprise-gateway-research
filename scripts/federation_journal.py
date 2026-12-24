"""Record native replay attempts without overwriting the original observations."""

import argparse
import json
import os
from pathlib import Path
from uuid import uuid4

from agent_audit import load_private
from federation import CASES, CLIENTS, GATEWAYS, arguments_digest, guid, make_plan, require, timestamp
from federation_azure import recover_request
from scenario import checkpoint_once, run_lock, utc
from tenant_preflight import ReadFailure

ATTEMPT_FIELDS = ("surface", "actor_id", "client_id", "connection_ref", "tool", "arguments_sha256")


def inputs(folder, settings_path):
    binding, binding_hash = load_private(folder / "bindings.json")
    pair, pair_hash = load_private(folder / "pair.json")
    native, native_hash = load_private(settings_path)
    require(binding["environment"] == pair["environment"] == "lab"
            and pair["bindings_sha256"] == native["binding_sha256"] == binding_hash
            and native["pair_sha256"] == pair_hash
            and set(native["connections"]) == {f"{side}/{client}" for side in GATEWAYS for client in CLIENTS},
            "journal requires the exact lab handoff and all six verified native settings")
    return make_plan(binding), pair, native, {"pair_sha256": pair_hash, "bindings_sha256": binding_hash,
                                             "settings_receipt_sha256": native_hash}


def begin(plan, pair, native, slot, session, now):
    case = plan["cases"][slot]
    setting = native["connections"][f"{case['route']}/{case['surface']}"]
    require(isinstance(session, str) and 0 < len(session.strip()) <= 200 and not any(ch.isspace() for ch in session),
            "provide a short reference to the signed-in native session")
    require(timestamp(pair["verified_at"]) <= timestamp(setting["observed_utc"]) <= now < timestamp(pair["expires_at"]),
            "native settings and both routes must still be within the verified lease")
    return {"attempt_id": str(uuid4()), "slot": slot, "session_ref": session,
            "began_utc": now.isoformat(), "expected_status": case["status"],
            "tool": case["tool"], "planned_arguments": CASES[slot.rsplit("/", 1)[1]][2]}


def normalize(intent, observed, observed_sha, pair, now):
    require((guid(observed["attempt_id"]), observed["session_ref"]) == (intent["attempt_id"], intent["session_ref"]),
            "native observation differs from the locked attempt or signed-in session")
    start, end = (timestamp(observed[key]) for key in ("started_utc", "finished_utc"))
    require(timestamp(intent["began_utc"]) <= start <= end <= min(now, timestamp(pair["expires_at"])),
            "native observation is outside its intent or run lease")
    request = guid(observed["request_id"]) if observed.get("request_id") else None
    case = guid(observed["case_ref"]) if observed.get("case_ref") else None
    status = observed.get("status")
    outcome = observed["protocol_result"]
    if outcome == "not_invoked":
        require(request is None and case is None and status is None and observed.get("tool_arguments") is None
                and bool(observed["source_ref"].strip()), "setup interruption cannot carry tool-call evidence")
        return {"interruption": {"attempt_id": intent["attempt_id"], "slot": intent["slot"],
                                 "source_ref": observed["source_ref"]}, "observation_sha256": observed_sha,
                "started_utc": start.isoformat(), "finished_utc": end.isoformat()}
    require((status is None or type(status) is int and 100 <= status <= 599)
            and outcome in {"tool_result", "tool_denied", "failed", "unmatched"}
            and (request is None or case is not None) and bool(observed["source_ref"].strip()),
            "record the observed protocol result and exact downstream identifiers when available")
    require(isinstance(observed["tool_arguments"], dict), "provide arguments from the actual tool call capture")
    result = {key: observed[key] for key in ("surface", "connection_ref", "tool", "session_ref", "source_ref")}
    result.update(attempt_id=intent["attempt_id"], slot=intent["slot"], request_id=request, case_ref=case, status=status,
                  protocol_result=outcome, arguments_sha256=arguments_digest(observed["tool_arguments"]),
                  actor_id=guid(observed["actor_id"]), client_id=guid(observed["client_id"]))
    return {"attempt": result, "observation_sha256": observed_sha,
            "started_utc": start.isoformat(), "finished_utc": end.isoformat()}


def export(plan, intents, records, selected, recoveries=None, *, progress=False):
    if progress:
        require(bool(selected) and set(selected) <= set(plan["cases"]) and set(records) <= set(intents),
                "progress needs a recorded primary selection from planned cases")
    else:
        require(set(selected) == set(plan["cases"]) and set(intents) == set(records),
                "record every started attempt and choose one primary per planned case")
    choices = {slot: guid(attempt) for slot, attempt in selected.items()}
    recoveries = recoveries or {}
    require(len(set(choices.values())) == len(choices) and set(choices.values()) <= set(records),
            "primary choices must point to distinct recorded attempts")
    require(set(recoveries) <= set(records), "recovery references an unknown attempt")
    attempts, interruptions, requests, cases = [], [], set(), set()
    for attempt_id, receipt in sorted(records.items(), key=lambda item: (timestamp(item[1]["started_utc"]), item[0])):
        if "interruption" in receipt:
            stopped = receipt["interruption"]
            require(attempt_id not in recoveries and attempt_id not in choices.values() and stopped["attempt_id"] == attempt_id
                    and stopped["slot"] == intents[attempt_id]["slot"], "setup interruption cannot be a primary call")
            interruptions.append(stopped | {"observation_sha256": receipt["observation_sha256"]})
            continue
        attempt = receipt["attempt"]
        slot = attempt["slot"]
        case = plan["cases"][slot]
        require(attempt["attempt_id"] == attempt_id and slot == intents[attempt_id]["slot"]
                and all(attempt[key] == case[key] for key in ATTEMPT_FIELDS),
                "recorded attempt differs from the reviewed identity, connection or actual tool contract")
        if attempt_id in recoveries:
            link = recoveries[attempt_id]
            require(attempt["request_id"] is None and link["attempt_id"] == attempt_id
                    and guid(link["case_ref"]) == guid(attempt["case_ref"])
                    and link["observation_sha256"] == receipt["observation_sha256"],
                    "recovery differs from the original unmatched observation")
            attempt = attempt | {"request_id": guid(link["request_id"])}
        request, case_ref = attempt["request_id"], attempt["case_ref"]
        if request is not None:
            require(request not in requests and case_ref not in cases, "request or case reference was reused across attempts")
            requests.add(request)
            cases.add(case_ref)
        primary = attempt_id in choices.values()
        if primary:
            require(choices[slot] == attempt_id and request is not None and attempt["status"] == case["status"]
                    and attempt["protocol_result"] == ("tool_result" if case["status"] == 200 else "tool_denied"),
                    "primary must contain the expected native outcome and exact gateway request")
        if not progress or slot in choices:
            attempts.append(attempt | {"primary": primary})
    bundle = {"environment": plan["environment"], "attempts": attempts, "setup_interruptions": interruptions}
    if progress:
        bundle |= {"review_mode": "progress", "missing_primary_slots": sorted(set(plan["cases"]) - set(choices)),
                   "pending_attempt_ids": sorted(set(intents) - set(records))}
    return bundle


def entries(directory):
    result = {}
    for path in directory.glob("*.json"):
        identity = guid(path.stem)
        require(path.stem == identity and not path.is_symlink(), "journal receipt filename or filesystem scope differs")
        result[identity] = load_private(path)[0]
    return result


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair-dir", type=Path, required=True)
    parser.add_argument("--native-settings-receipt", type=Path, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("init")
    start = actions.add_parser("begin")
    start.add_argument("--slot", required=True)
    start.add_argument("--session", required=True)
    record = actions.add_parser("record")
    record.add_argument("--observation", type=Path, required=True)
    recover = actions.add_parser("recover")
    recover.add_argument("--attempt-id", required=True)
    recover.add_argument("--collection", type=Path, required=True)
    seal = actions.add_parser("export")
    seal.add_argument("--primary", type=Path, required=True)
    seal.add_argument("--out", type=Path, required=True)
    seal.add_argument("--progress", action="store_true")
    args = parser.parse_args(argv)
    try:
        plan, pair, native, hashes = inputs(args.pair_dir, args.native_settings_receipt)
        journal = args.journal
        if args.action == "init":
            require(utc() < timestamp(pair["expires_at"]), "initialize before the live replay lease expires")
            journal.mkdir(mode=0o700)
            (journal / "intents").mkdir(mode=0o700)
            (journal / "results").mkdir(mode=0o700)
            (journal / "recoveries").mkdir(mode=0o700)
            checkpoint_once(journal / "binding.json", hashes)
            return 0
        with run_lock(journal):
            require(load_private(journal / "binding.json")[0] == hashes, "journal scope differs from the original verified inputs")
            if args.action == "begin":
                intent = begin(plan, pair, native, args.slot, args.session, utc())
                checkpoint_once(journal / "intents" / f"{intent['attempt_id']}.json", intent)
                print(json.dumps({key: value for key, value in intent.items() if key != "session_ref"}))
            elif args.action == "record":
                observed, digest = load_private(args.observation)
                attempt_id = guid(observed["attempt_id"])
                intent = load_private(journal / "intents" / f"{attempt_id}.json")[0]
                destination = journal / "results" / f"{attempt_id}.json"
                require(not destination.exists(), "this attempt already has an immutable observation")
                receipt = normalize(intent, observed, digest, pair, utc())
                checkpoint_once(destination, receipt)
            elif args.action == "recover":
                attempt_id = guid(args.attempt_id)
                receipt = load_private(journal / "results" / f"{attempt_id}.json")[0]
                collection, collection_hash = load_private(args.collection)
                for side, source in collection["routes"].items():
                    require(all(source[key].lower() == pair["routes"][side][key].lower()
                                for key in ("workspace_id", "insights_id")),
                            "collection points to a different destination than the verified handoff")
                directory = journal / "recoveries"
                directory.mkdir(mode=0o700, exist_ok=True)
                destination = directory / f"{attempt_id}.json"
                require(not directory.is_symlink() and not destination.exists(),
                        "use the original recovery directory and retain any previous recovery receipt")
                link = recover_request(plan, collection, receipt)
                checkpoint_once(destination, link | {"collection_sha256": collection_hash})
            else:
                selected, selected_sha = load_private(args.primary)
                result = export(plan, entries(journal / "intents"), entries(journal / "results"), selected,
                                entries(journal / "recoveries"), progress=args.progress)
                checkpoint_once(args.out, result | {"journal_inputs": hashes, "primary_selection_sha256": selected_sha})
    except ReadFailure as error:
        parser.exit(2, f"Federation journal Azure read stopped: {error.state}\n")
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"Federation journal stopped: {error}\n")
    return 0
