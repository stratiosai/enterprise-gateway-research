"""Check whether the run's APIM resource log contains an exact anonymous refusal."""
import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import re
from string import Template
from types import SimpleNamespace

from protected_evidence import collect_sources, exact, sent_to_backend, uid
from protected_probe import VERSION, endpoints, request
from protected_run import evidence_file, lease_limit
from scenario import ROOT, RUNS, az, checkpoint_once, lab_cost, read, rg_scope, utc, verify_account


def reconcile(rows, request_id):
    row = exact(rows, "rid", request_id, "APIM canary")
    if int(row["http"]) != 401 or int(row["backend"]) != 0 or sent_to_backend(row):
        raise ValueError("APIM canary log disagrees with its anonymous refusal")
    return row


def run_canary(manifest, folder, *, prior=None, attempts):
    run = manifest["run"]
    root = ROOT / "evidence" / run
    if prior:
        receipt = read(evidence_file(root, prior.absolute()))
    else:
        endpoint, _ = endpoints(RUNS / run, run)
        code, rid, doc, marker, start, end = request(endpoint, None, "initialize", {
            "protocolVersion": VERSION, "capabilities": {},
            "clientInfo": {"name": "protected-read-log-canary", "version": "1"},
        }, timeout=10)
        if code != 401 or not rid or "result" in doc or marker:
            raise ValueError("anonymous canary did not receive a trusted APIM 401")
        receipt = {"run": run, "gateway_request": uid(rid), "http": code,
                   "started": start.isoformat(), "finished": end.isoformat()}
    if receipt["run"] != run or receipt["http"] != 401 or not receipt["gateway_request"]:
        raise ValueError("canary receipt does not match this run")
    start, end = [lab_cost.timestamp(receipt[key]) for key in ("started", "finished")]
    if not timedelta(0) < end - start <= timedelta(seconds=15) or end > utc():
        raise ValueError("invalid canary request window")
    checkpoint_once(folder / "request.json", receipt)
    rid = uid(receipt["gateway_request"])
    end = (end + timedelta(minutes=2)).isoformat()
    window = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({end}))"
    gateway = rg_scope(manifest) + f"/providers/Microsoft.ApiManagement/service/{run}-apim"
    query = Template((ROOT / "queries/protected-read/gateway.kql").read_text()).substitute(
        window=window, gateway=gateway, ids=json.dumps([rid]))
    options = SimpleNamespace(run=run, output=folder, attempts=attempts)
    row = collect_sources(options, manifest, receipt, {"apim": query}, lambda data: reconcile(data["apim"], rid),
                          poll_interval=25)
    checkpoint_once(folder / "verified.json", {"run": run, "gateway_resource_log_verified": True, "log": row})


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--receipt", type=Path, help="reuse a saved request.json from this run without sending a call")
    parser.add_argument("--attempts", type=int, choices=range(1, 9), metavar="1..8", default=4)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
            raise ValueError("invalid run")
        directory = RUNS / args.run
        manifest = read(directory / "binding.json")
        if manifest["run"] != args.run or not (directory / "publish-gateway.applied.json").is_file():
            raise ValueError("canary requires the published route in this disposable run")
        if not args.receipt and ((directory / "cleanup.json").exists()
                                 or (directory / "protected-read/teardown-started.json").exists()):
            raise ValueError("teardown has started; only an existing receipt can be queried")
        if lease_limit(manifest, args.attempts * 45) < args.attempts * 45:
            raise ValueError("the approved lease has too little time for this polling window")
        verify_account(manifest, az(manifest, "account", "show"))
        folder = ROOT / "evidence" / args.run / utc().strftime("gateway-canary-%Y%m%dT%H%M%S%fZ")
        folder.mkdir(mode=0o700, parents=True)
        print(str(folder.relative_to(ROOT)), flush=True)
        run_canary(manifest, folder, prior=args.receipt, attempts=args.attempts)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Gateway resource log canary incomplete: {error}\n")


if __name__ == "__main__":
    main()
