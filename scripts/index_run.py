"""Index a single lab run without duplicating payloads, inferring matches or issuing receipts."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
import re
import sys
from uuid import uuid4

from collect import check
from lab import ROOT
from verify import require

KINDS = ("azure", "apim", "agent", "purview", "sentinel", "network", "process")


def build(root, run):
    result = dict(run=run, scope="lab", created=datetime.now(timezone.utc).isoformat(),
                  files={}, attempts=[], probes=[], matched_pairs=0, missing=[], unresolved=[],
                  coverage_verified=False)
    seen = set()

    def load(path):
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root.resolve()),
                "missing or unexpected private input")
        raw = path.read_bytes()
        result["files"][str(path.relative_to(root))] = sha256(raw).hexdigest()
        return json.loads(raw)

    for item in sorted(root.iterdir()):
        if item.is_symlink():
            raise ValueError("unexpected link in evidence directory")
        if re.fullmatch("collection-[a-f0-9]{32}", item.name):
            if not (item / "index.json").is_file():
                result["unresolved"].append(item.name)
                continue
            manifest = load(item / "index.json")
            require(manifest["run"] == run and manifest["scope"] == "lab", "foreign collection")
            if "config_sha256" in manifest and not manifest.get("finished_utc"):
                result["unresolved"].append(item.name)
            for name, state in manifest["sources"].items():
                kind = check(r"(?:azure|apim|lifecycle|native)(?:-[a-z][a-z0-9-]{0,32})?|agent|purview|sentinel|network|process",
                             name).split("-")[0]
                entry = dict(collection=item.name, source=name, status=state["status"],
                             start=manifest["start"], end=manifest["end"])
                if manifest.get("retry_of"):
                    entry["retry_of"] = check("collection-[a-f0-9]{32}", manifest["retry_of"])
                if state["status"] in ("candidate", "no-match"):
                    rows = load(item / (name + ".json"))
                    reference = str((item / (name + ".json")).relative_to(root))
                    if "sha256" in state:
                        require(result["files"][reference] == state["sha256"], "source receipt digest mismatch")
                    require(isinstance(rows, list) and len(rows) == state["rows"]
                            and bool(rows) == (state["status"] == "candidate"), "count mismatch")
                    entry["rows"] = len(rows)
                    if rows:
                        seen.add(kind)
                if state["status"] != "candidate":
                    result["unresolved"].append(item.name + "/" + name)
                result["attempts"].append(entry)
            if (item / "purview-job.json").exists():
                load(item / "purview-job.json")
        elif re.fullmatch("probe-[a-f0-9]{32}", item.name):
            result["probes"].append(item.name)
            for n in (2, 3):
                path = item / f"{n}.json"
                if not path.exists():
                    result["unresolved"].append(str(path.relative_to(root)))
                    continue
                case = load(path)
                require(case["run"] == run, "foreign client case")
                if case.get("client_validated") is not True:
                    result["unresolved"].append(str(path.relative_to(root)))
        elif re.fullmatch("matched-[a-f0-9]{32}.json", item.name):
            obj = load(item)
            require(obj["scope"] == "lab" and obj["run"] == run and len(obj["links"]) == 2,
                    "foreign or invalid pair")
            result["matched_pairs"] += 1
    result["missing"] = sorted(set(KINDS) - seen)
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    run = check("eg-[a-f0-9]{12}", args.run)
    root = ROOT / "evidence" / run
    require(root.is_dir() and not root.is_symlink(), "missing run directory")
    index = build(root, run)
    path = root / ("index-" + uuid4().hex + ".json")
    with path.open("x") as stream:
        json.dump(index, stream, indent=2)
    print("Private inventory only:", path)
    print("Missing candidate sources:", ", ".join(index["missing"]) or "none")
    print("Unresolved attempts:", len(index["unresolved"]), "matched pair files:", index["matched_pairs"])
    if index["missing"] or index["unresolved"] or not index["matched_pairs"]:
        sys.exit(2)


if __name__ == "__main__":
    main()
