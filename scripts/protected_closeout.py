"""Prepare and independently sign the exact delivered protected-read evidence closeout."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
from zipfile import BadZipFile, ZIP_STORED, ZipFile

from lab_cost import timestamp
from protected_export import CONTROL_NAMES, MAX_PACKET, STORAGE, index_sources
from receipt_signatures import bounded_file, load_trust, sign_receipt, unique_json, verify_receipt
from scenario import ROOT, RUNS, checkpoint_once, utc


def verify_archive(path, run, delivery):
    raw = bounded_file(path, MAX_PACKET + 128_000, private=True)
    if delivery["run"] != run or delivery["bytes"] != len(raw) or delivery["sha256"] != sha256(raw).hexdigest():
        raise ValueError("downloaded archive differs from the durable delivery receipt")
    container = delivery["container"]
    if (not STORAGE.fullmatch(delivery["account_id"])
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", container)
            or not re.fullmatch(r"[a-f0-9]{64}", delivery["approval_sha256"])
            or not delivery["etag"] or not delivery["blob"].endswith(
                f"/{run}/{delivery['attempt']}/{delivery['sha256']}.zip")):
        raise ValueError("receipt lacks the approved blob's exact address and version")
    with ZipFile(BytesIO(raw)) as archive:
        entries = archive.infolist()
        members = {entry.filename for entry in entries}
        if (len(entries) != len(members) or "evidence.json" not in members
                or any(entry.compress_type != ZIP_STORED for entry in entries)
                or sum(entry.file_size for entry in entries) > MAX_PACKET):
            raise ValueError("archive has duplicate members or falls outside the protected packet format")
        index = archive.read("evidence.json")
        attempt, sources = index_sources(index, run)
        costs = delivery["cost_sha256"]
        if (set(costs) != set(CONTROL_NAMES) or attempt != delivery["attempt"]
                or len(sources) != delivery["source_count"]
                or sha256(index).hexdigest() != delivery["index_sha256"]):
            raise ValueError("archive index differs from the delivery receipt")
        expected = {f"evidence/{name}": value for name, value in sources.items()}
        expected.update({f"cost/{name}": value for name, value in costs.items()})
        if members != {"evidence.json", *expected}:
            raise ValueError("archive contents differ from the manifest")
        if any(sha256(archive.read(name)).hexdigest() != value for name, value in expected.items()):
            raise ValueError("an archived artifact differs from its measured SHA-256")


def closeout(run, delivery, started, cleanup, *, producer, reviewer):
    if ((started["run"], started["attempt"], delivery["run"]) != (run, delivery["attempt"], run)
            or cleanup["group_absent"] is not True or cleanup["state_empty"] is not True):
        raise ValueError("delivery and teardown must refer to the same protected attempt")
    began = timestamp(started["utc"])
    uploaded = timestamp(delivery["verified_utc"])
    closed = timestamp(cleanup["utc"])
    now = utc()
    if closed < began or uploaded > now or closed > now:
        raise ValueError("closeout timestamps are inconsistent")
    return {"kind": "protected-read-delivery", "scope": "lab", "run": run, "producer": producer, "reviewer": reviewer,
            "delivery": delivery, "cleanup_started": started, "teardown": cleanup,
            "delivery_before_cleanup": uploaded <= began}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "sign", "verify"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--archive", type=Path, required=True, help="downloaded private ZIP from the approved store")
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--delivery", type=Path, help="delivery JSON from a retry after teardown")
    parser.add_argument("--producer")
    parser.add_argument("--reviewer")
    parser.add_argument("--signer-registry", type=Path)
    parser.add_argument("--signer-registry-sha256")
    parser.add_argument("--sign-role", choices=("producer", "reviewer"))
    parser.add_argument("--signing-key", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("invalid run alias")
    try:
        if args.action == "prepare":
            if not args.producer or not args.reviewer or args.producer == args.reviewer:
                raise ValueError("provide distinct producer and reviewer principals")
            directory = RUNS / args.run / "protected-read"
            delivery = unique_json(bounded_file(args.delivery or directory / "durable-export.json", 64_000, private=True))
            started = unique_json(bounded_file(directory / "teardown-started.json", 64_000, private=True))
            cleanup = unique_json(bounded_file(directory / "teardown.json", 64_000, private=True))
            receipt = closeout(args.run, delivery, started, cleanup, producer=args.producer, reviewer=args.reviewer)
            verify_archive(args.archive, args.run, delivery)
            checkpoint_once(args.receipt, receipt)
            print(json.dumps({"run": args.run, "delivery_before_cleanup": receipt["delivery_before_cleanup"]}))
            return 0
        if not args.signer_registry or not args.signer_registry_sha256:
            raise ValueError("provide the approved lab signer registry and its independently approved SHA-256")
        if args.signer_registry.resolve().is_relative_to(ROOT / "evidence"):
            raise ValueError("keep signing trust outside the evidence tree")
        trust = load_trust(args.signer_registry, args.signer_registry_sha256, "lab")
        message = bounded_file(args.receipt, 128_000, private=True)
        data = unique_json(message)
        expected = closeout(args.run, data["delivery"], data["cleanup_started"], data["teardown"],
                            producer=data["producer"], reviewer=data["reviewer"])
        if data != expected:
            raise ValueError("receipt does not describe the measured protected-read closeout")
        verify_archive(args.archive, args.run, data["delivery"])
        if args.action == "sign":
            if not args.sign_role or not args.signing_key:
                raise ValueError("provide the signing role and its approved OpenSSH key")
            signature = sign_receipt(data, message, args.receipt, args.sign_role, args.signing_key, trust)
            print(json.dumps({"run": args.run, "signature": str(signature)}))
        else:
            verify_receipt(data, message, args.receipt, trust)
            print(json.dumps({"run": args.run, "verified": True,
                              "delivery_before_cleanup": data["delivery_before_cleanup"]}))
        return 0
    except (BadZipFile, OSError, TypeError, AttributeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Protected closeout stopped: {error}.\n")


if __name__ == "__main__":
    raise SystemExit(main())
