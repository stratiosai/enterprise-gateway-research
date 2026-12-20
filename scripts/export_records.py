"""Export the bounded, run-owned Records decision table to private evidence."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
from uuid import UUID

from azure.core.exceptions import AzureError
from azure.data.tables import TableClient
from azure.identity import AzureCliCredential

from scenario import ROOT, RUNS, az, read, utc, verify_account, write_once

SELECT = ["PartitionKey", "RowKey", "RecordedUtc", "SubjectClass", "Outcome"]
SUBJECTS = {"A", "B", "other", "unknown"}
OUTCOMES = {"allow", "deny_record_acl", "deny_invalid_token", "deny_delegation", "signing_keys_unavailable",
            "deny_suspended", "suspension_state_unavailable"}


def project(records, run, limit):
    result = []
    seen = set()
    for row in records:
        if len(result) >= limit:
            raise ValueError("record evidence exceeds the configured limit")
        if row["PartitionKey"] != run or row["SubjectClass"] not in SUBJECTS or row["Outcome"] not in OUTCOMES:
            raise ValueError("unexpected Records evidence scope or values")
        request_id = str(UUID(row["RowKey"]))
        when = row["RecordedUtc"]
        if request_id in seen or not isinstance(when, datetime) or when.utcoffset() is None:
            raise ValueError("duplicate or malformed Records decision")
        seen.add(request_id)
        result.append({"request_id": request_id, "utc": when.isoformat(),
                       "subject": row["SubjectClass"], "outcome": row["Outcome"]})
    return sorted(result, key=lambda entry: (entry["utc"], entry["request_id"]))


def read_run_table(manifest, *, limit=100):
    run = manifest["run"]
    verify_account(manifest, az(manifest, "account", "show"))
    suffix = run[3:]
    endpoint = f"https://eg{suffix}audit.table.core.windows.net"
    credential = AzureCliCredential(tenant_id=manifest["tenant_id"], subscription=manifest["subscription_id"],
                                   process_timeout=15)
    with TableClient(endpoint, "decisions", credential=credential, retry_total=0,
                     connection_timeout=5, read_timeout=5) as table:
        rows = project(table.query_entities("PartitionKey eq @run", parameters={"run": run},
                                            select=SELECT, results_per_page=limit), run, limit)
    return rows


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--limit", type=int, choices=range(1, 1001), default=100, metavar="1..1000")
    parser.add_argument("--json", action="store_true", help="emit a machine-readable receipt")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run")
    try:
        manifest = read(RUNS / args.run / "binding.json")
        if manifest["run"] != args.run:
            raise ValueError("run binding mismatch")
        rows = read_run_table(manifest, limit=args.limit)
        if not rows:
            raise ValueError("no Records decisions came back for the run")
        directory = ROOT / "evidence" / args.run
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if directory.is_symlink() or directory.stat().st_mode & 0o077:
            raise ValueError("evidence directory must be private")
        now = utc()
        output = directory / ("records-" + now.strftime("%Y%m%dT%H%M%S%fZ") + ".json")
        write_once(output, {"source": "azure-table", "run": args.run, "exported_at": now.isoformat(), "events": rows})
        if args.json:
            print(json.dumps({"records": len(rows), "evidence": str(output.relative_to(ROOT))}))
        else:
            print(f"Exported {len(rows)} decisions to {output.relative_to(ROOT)}")
    except (AzureError, OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"Records evidence export failed: {type(error).__name__}\n")


if __name__ == "__main__":
    main()
