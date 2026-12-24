"""Deliver a verified protected-read packet to an approved regional evidence store."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

import lab_cost
from protected_evidence import CASES
from receipt_signatures import bounded_file, unique_json
from retention_audit import STORAGE, inspect
from scenario import BUDGET_AMOUNT_USD, budget_thresholds, ROOT, RUNS, az, digest, guid, provider_override, rg_scope, utc
from tenant_preflight import ReadFailure

MAX_PACKET = 8 * 1024 * 1024
STAMP = r"[0-9]{8}T[0-9]{12}Z"
CONTROL_NAMES = ("cost-estimate.json", "cost-binding.json", "budget.json")


def destination(binding, run, approval, *, readback=inspect):
    target = approval["evidence_storage"]
    account = target["account_id"].lower()
    match = STORAGE.fullmatch(account)
    if (not match or guid(approval["tenant_id"]) != binding["tenant_id"]
            or binding["run"] != run or target["region"] != binding["region"]
            or account.startswith(rg_scope(binding).lower() + "/providers/")):
        raise ValueError("approved evidence account must be outside the disposable group in the run tenant and region")
    observed = readback(approval)
    if observed["all_configured_checks_match"] is not True:
        raise ValueError("regional evidence store did not pass retention and access readback")
    return account, guid(match[1])


def blob_account(account):
    name = account.rsplit("/", 1)[-1]
    return ("--account-name", name, "--blob-endpoint", f"https://{name}.blob.core.windows.net", "--auth-mode", "login")


def read_cost_controls(directory, binding):
    controls = {name: bounded_file(directory / name, 128_000, private=True) for name in CONTROL_NAMES}
    estimate, reserved, budget = (unique_json(controls[name]) for name in CONTROL_NAMES)
    profile = "apim-developer-mcp"
    if (sha256(controls["cost-estimate.json"]).hexdigest() != reserved["estimate_sha256"]
            or estimate["profile"] != profile or reserved["profile"] != profile
            or estimate["currency"] != "USD" or estimate["region"] != binding["region"]
            or budget["currency"] != "USD" or budget["budget_amount"] != BUDGET_AMOUNT_USD
            or budget["thresholds_percent"] != budget_thresholds(binding) or budget["recipient_verified"] is not True):
        raise ValueError("exported cost controls differ from the protected lab binding")
    if not (lab_cost.number(estimate["estimate_usd"]) == lab_cost.number(reserved["reserved_usd"])
            <= lab_cost.number(reserved["ceiling_usd"])):
        raise ValueError("exported cost estimate differs from the reviewed run estimate")
    return controls


def index_sources(index_bytes, run):
    index = unique_json(index_bytes)
    attempt, sources = index["attempt"], index["sha256"]
    if index["run"] != run or not re.fullmatch(r"[a-f0-9]{32}", attempt) or not isinstance(sources, dict):
        raise ValueError("invalid protected evidence index")
    folder = f"protected-{attempt}/"
    required = {folder + name + ".json" for name in (*CASES, "probe", "signin", "attempt", "tool-schemas")}
    optional = {folder + name for name in ("app_only.json", "gateway-readiness.json")}
    required.update(optional.intersection(sources))
    records = {name for name in sources if re.fullmatch(rf"records-{STAMP}\.json", name)}
    linked = [name for name in sources if re.fullmatch(rf"{folder}join-{STAMP}/linked\.json", name)]
    if len(records) != 1 or len(linked) != 1 or not required.issubset(sources):
        raise ValueError("packet requires the original cases, one Records export and one reconciled join")
    collection_prefix = linked[0].removesuffix("linked.json")
    collections = {name for name in sources if re.fullmatch(rf"{collection_prefix}collection-[1-8]\.json", name)}
    if not collections or set(sources) != required | records | set(linked) | collections:
        raise ValueError("evidence index contains an incomplete join or an unrecognized artifact")
    return attempt, sources


def packet(root, index_bytes, run, output, *, controls=None):
    attempt, sources = index_sources(index_bytes, run)
    controls = controls or {}
    total = len(index_bytes) + sum(map(len, controls.values()))
    with ZipFile(output, "x") as archive:
        archive.writestr(ZipInfo("evidence.json"), index_bytes)
        for name, value in sorted(controls.items()):
            archive.writestr(ZipInfo("cost/" + name), value)
        for name, expected in sorted(sources.items()):
            path = root / name
            if path.resolve() != path:
                raise ValueError("evidence path must stay in the original run")
            data = bounded_file(path, MAX_PACKET - total, private=True)
            if sha256(data).hexdigest() != expected:
                raise ValueError("evidence source differs from its checkpoint")
            total += len(data)
            archive.writestr(ZipInfo("evidence/" + name), data)
    return attempt, len(sources)


def deliver(account, subscription, prefix, run, attempt, archive, *, azure=az):
    container, path = prefix.split("/", 1)
    fingerprint, size = digest(archive), archive.stat().st_size
    blob = f"{path}{run}/{attempt}/{fingerprint}.zip"
    scope = {"subscription_id": subscription}
    options = (*blob_account(account), "--container-name", container, "--name", blob)
    try:
        azure(scope, "storage", "blob", "upload", *options, "--file", str(archive), "--type", "block",
              "--content-type", "application/zip", "--if-none-match", "*", "--overwrite", "false", "--no-progress")
    except ValueError:
        # A prior attempt or a lost acknowledgement can leave the exact blob committed.
        pass
    remote = azure(scope, "storage", "blob", "show", *options)["properties"]
    if remote["contentLength"] != size or not remote["etag"]:
        raise ValueError("durable blob size or version differs from the local packet")
    downloaded = archive.with_name("readback.zip")
    azure(scope, "storage", "blob", "download", *options, "--file", str(downloaded), "--if-match", remote["etag"],
          "--no-progress")
    if downloaded.stat().st_size != size or digest(downloaded) != fingerprint:
        raise ValueError("durable blob content differs from the local packet")
    return {"account_id": account, "container": container, "blob": blob, "etag": remote["etag"],
            "sha256": fingerprint, "bytes": size}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--approval-sha256", required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("invalid run alias")
    if provider_override() or any(key.startswith("AZURE_STORAGE_") for key in os.environ):
        parser.error("alternate Azure credentials or storage configuration are set")
    try:
        approval = bounded_file(args.approval, 64_000, private=True)
        if sha256(approval).hexdigest() != args.approval_sha256:
            raise ValueError("evidence export approval differs from the independently approved digest")
        approved = unique_json(approval)
        directory = RUNS / args.run
        binding = unique_json(bounded_file(directory / "binding.json", 64_000, private=True))
        account, subscription = destination(binding, args.run, approved)
        if args.check_only:
            container = approved["evidence_storage"]["prefix"].split("/", 1)[0]
            readback = az({"subscription_id": subscription}, "storage", "container", "show",
                          *blob_account(account), "--name", container)
            if readback["name"] != container or readback["properties"].get("publicAccess") not in {None, "None"}:
                raise ValueError("Entra data-plane readback differs from the approved private container")
            print(json.dumps({"run": args.run, "approval_sha256": args.approval_sha256, "destination_verified": True}))
            return 0
        journal = directory / "protected-read"
        index = bounded_file(journal / "evidence.json", 64_000, private=True)
        controls = read_cost_controls(directory, binding)
        with TemporaryDirectory() as temporary:
            archive = Path(temporary) / "export.zip"
            attempt, count = packet(ROOT / "evidence" / args.run, index, args.run, archive, controls=controls)
            receipt = deliver(account, subscription, approved["evidence_storage"]["prefix"],
                              args.run, attempt, archive)
        print(json.dumps(receipt | {"run": args.run, "attempt": attempt, "source_count": count,
                                   "index_sha256": sha256(index).hexdigest(),
                                   "cost_sha256": {name: sha256(value).hexdigest() for name, value in controls.items()},
                                   "approval_sha256": args.approval_sha256, "verified_utc": utc().isoformat()}))
        return 0
    except ReadFailure as error:
        parser.exit(2, f"Protected evidence export stopped ({error.state}).\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Protected evidence export stopped: {error}.\n")


if __name__ == "__main__":
    raise SystemExit(main())
