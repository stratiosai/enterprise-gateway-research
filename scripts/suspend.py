"""Initialize, inspect or conditionally change the security-owned lab suspension."""

import argparse
import json
import os
from pathlib import Path
import re
import sys

from azure.core import MatchConditions
from azure.core.exceptions import AzureError
from azure.data.tables import UpdateMode
from azure.identity import AzureCliCredential

from scenario import RUNS, az, lab_cost, provider_override, read, run_lock, utc, verify_account, write_once

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from services.shared.suspension import ROW, state, table, target, validate


def entity(run, rules):
    return {"PartitionKey": run, "RowKey": ROW,
            "Rules": json.dumps(validate(rules), sort_keys=True, separators=(",", ":")), "ChangedUtc": utc()}


def change(client, run, action, *, kind=None, value=None, expected=None):
    if action == "initialize":
        client.create_entity(entity(run, {"server": [], "tool": [], "subject": []}))
    elif action in {"block", "release"}:
        key = target(kind, value)
        rules, live_tag = state(client, run)
        if not expected or expected == "*" or expected != live_tag:
            raise ValueError("suspension changed or no exact reviewed ETag was supplied")
        selected = set(rules[kind])
        if action == "block":
            selected.add(key)
        else:
            if key not in selected:
                raise ValueError("this target has no active block to release")
            selected.remove(key)
        rules[kind] = sorted(selected)
        client.update_entity(entity(run, rules), mode=UpdateMode.REPLACE,
                             etag=live_tag, match_condition=MatchConditions.IfNotModified)
        current, current_tag = state(client, run)
        if current != rules:
            raise ValueError("suspension state changed again after update; inspect the current state")
        return {"run": run, "etag": current_tag, "rules": current}
    current, current_tag = state(client, run)
    return {"run": run, "etag": current_tag, "rules": current}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("initialize", "status", "block", "release"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--kind", choices=("server", "subject", "tool"))
    parser.add_argument("--target")
    parser.add_argument("--etag")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
        parser.error("use a disposable run alias and the scoped Azure CLI context")
    if args.action in ("block", "release") and not (args.kind and args.target and args.etag):
        parser.error("block and release require --kind, --target and --etag")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            runtime = read(directory / "runtime.inputs.json")
            if (binding["run"] != args.run or (directory / "cleanup.json").exists()
                    or not (directory / "runtime.applied.json").is_file()
                    or not runtime.get("security_operator_id")
                    or lab_cost.timestamp(binding["expires_at"]) <= utc()):
                raise ValueError("requires an active lab with a separately assigned security operator")
            verify_account(binding, az(binding, "account", "show"))
            credential = AzureCliCredential(tenant_id=binding["tenant_id"],
                                            subscription=binding["subscription_id"], process_timeout=15)
            endpoint = f"https://eg{args.run[3:]}audit.table.core.windows.net"
            with table(endpoint, credential) as client:
                result = change(client, args.run, args.action,
                                kind=args.kind, value=args.target, expected=args.etag)
            if args.action == "initialize":
                write_once(directory / "suspension-initialized.json", {"run": args.run, "utc": utc().isoformat()})
        print(json.dumps(result))
    except AzureError as error:
        parser.exit(2, f"Suspension request failed ({type(error).__name__}). Check approved scope and current state.\n")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Suspension unavailable: {error}\n")


if __name__ == "__main__":
    main()
