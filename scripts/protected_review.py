"""Reconstruct one protected-read run from private evidence without cloud access."""

import argparse
import json
import re

from protected_pair import lane, reviewed
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, RUNS


def review(run, index_sha256, teardown_sha256, *, index_path=None):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
        raise ValueError("invalid protected run")
    directory = RUNS / run
    journal = directory / "protected-read"
    binding = unique_json(bounded_file(directory / "binding.json", 16 * 1024, private=True))
    identity = unique_json(bounded_file(directory / "identity.inputs.json", 16 * 1024, private=True))
    if binding["run"] != run:
        raise ValueError("run binding differs from the requested review")

    index_path = index_path or journal / "evidence.json"
    index, _ = reviewed(index_path, index_sha256)
    source_root = ROOT / "evidence" / run
    for name, expected in index["sha256"].items():
        path = source_root / name
        if not path.resolve().is_relative_to(source_root):
            raise ValueError("indexed evidence escaped the run directory")
        reviewed(path, expected)

    target = {"run": run, "subscription_id": binding["subscription_id"],
              "index_sha256": index_sha256, "teardown_sha256": teardown_sha256}
    _, _, summary = lane(target, binding["tenant_id"], identity["subjects"], ROOT / "evidence", RUNS,
                         index_path=index_path)
    return summary | {"indexed_files_verified": len(index["sha256"]),
                      "unapproved_tool_denied_before_forwarding": True,
                      "independent_operator_attestation": "required"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--index-sha256", required=True, help="expected private evidence-index digest")
    parser.add_argument("--teardown-sha256", required=True, help="expected teardown receipt digest")
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.run, args.index_sha256, args.teardown_sha256), indent=2))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Protected evidence review failed: {error}\n")


if __name__ == "__main__":
    main()
