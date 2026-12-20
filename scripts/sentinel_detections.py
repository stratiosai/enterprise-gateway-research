"""Render or query bounded Sentinel detections without creating rules or incidents."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from string import Template
import subprocess

from agent_audit import load_private
from lab_cost import timestamp
from scenario import ROOT, az, checkpoint_once, guid, provider_override, utc, verify_account
from sentinel_inventory import APP_INSIGHTS
from tenant_preflight import WORKSPACE

GATEWAY = re.compile(r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]+/providers/"
                     r"microsoft\.apimanagement/service/([a-z][a-z0-9-]{0,49})")
REVISION = re.compile(r"[a-f0-9]{16}")
TOOLS = {"read_record", "hf_repo_info", "hf_models_search"}


def approved_id(pattern, identifier, subscriptions):
    value = identifier.lower()
    match = pattern.fullmatch(value)
    if not match or guid(match[1]) not in subscriptions:
        raise ValueError("resource is outside the reviewed subscription or uses an unexpected ARM type")
    return value


def policy_ids(binding, gateways):
    policies = set()
    for identifier in binding["policy_ids"]:
        value = identifier.lower()
        suffix = r"(?:/apis/[a-z0-9_.;-]{1,100})?/policies/policy"
        if value in policies or not any(re.fullmatch(re.escape(gateway) + suffix, value) for gateway in gateways):
            raise ValueError("policy scope must identify one exact policy on a reviewed APIM gateway")
        policies.add(value)
    if not policies:
        raise ValueError("provide the approved gateway or API policy resource IDs")
    return policies


def render(binding, now):
    tenant = guid(binding["tenant_id"])
    subscriptions = {guid(value) for value in binding["subscriptions"]}
    workspace = approved_id(WORKSPACE, binding["workspace"], subscriptions)
    start, end = (timestamp(binding[field]) for field in ("start", "end"))
    if not timedelta() < end - start <= timedelta(hours=2) or end > now:
        raise ValueError("detection review requires a completed UTC window of up to two hours")
    routes, gateways = [], {}
    components = set()
    for item in binding["routes"]:
        component = approved_id(APP_INSIGHTS, item["component"], subscriptions)
        gateway = approved_id(GATEWAY, item["gateway"], subscriptions)
        revision = item["revision"]
        if component in components or gateway in gateways or not REVISION.fullmatch(revision):
            raise ValueError("each reviewed component and gateway must have one exact approved policy revision")
        components.add(component)
        gateways[gateway] = revision
        routes.append({"component": component, "gateway": gateway, "gateway_name": gateway.rsplit("/", 1)[-1],
                       "revision": revision})
    if not 1 <= len(routes) <= 12:
        raise ValueError("provide one to twelve reviewed gateways for a bounded query")

    policies = policy_ids(binding, gateways)
    changes = []
    for change in binding["reviewed_changes"]:
        identifier = change["policy_id"].lower()
        if identifier not in policies:
            raise ValueError("reviewed change is outside the policy inventory")
        changes.append(f"{identifier}|{guid(change['correlation_id'])}")
    access = []
    for entry in binding["approved_access"]:
        gateway = entry["gateway"].lower()
        if gateway not in gateways or entry["tool"] not in TOOLS:
            raise ValueError("approved access references an unknown gateway or tool")
        access.append({"gateway": gateway, "user": guid(entry["user"]), "client": guid(entry["client"]), "tool": entry["tool"]})
    if not access:
        raise ValueError("unexpected-access review needs an approved access baseline")

    probes = []
    seen = set()
    for probe in binding["expected_probes"]:
        gateway, request = probe["gateway"].lower(), guid(probe["request_id"])
        sent = timestamp(probe["sent_at"])
        if (gateway not in gateways or request in seen or probe["revision"] != gateways[gateway]
                or not start <= sent <= end - timedelta(minutes=5)):
            raise ValueError("expected probe must be unique and past its five-minute ingestion wait")
        seen.add(request)
        probes.append({"gateway": gateway, "request_id": request, "revision": probe["revision"], "sent_at": sent.isoformat()})
    if not probes or any(len(rows) > 100 for rows in (policies, changes, access, probes)):
        raise ValueError("provide at least one expected probe and at most 100 bindings per evidence set")

    denial, clients = (binding[key] for key in ("denial_min", "client_min"))
    if type(denial) is not int or type(clients) is not int or not 2 <= denial <= 100 or not 2 <= clients <= 32:
        raise ValueError("invalid review thresholds for denials or distinct clients")
    template = ROOT / "infra" / "security" / "operational-detections.kql"
    query = Template(template.read_text()).substitute(
        start=start.isoformat(), end=end.isoformat(), tenant=tenant, routes=json.dumps(routes),
        policy_operations=json.dumps(sorted(policies)), reviewed_changes=json.dumps(sorted(set(changes))),
        approved_access=json.dumps(access), expected_probes=json.dumps(probes), denial_min=denial, client_min=clients,
    )
    return {"tenant_id": tenant, "subscription_id": WORKSPACE.fullmatch(workspace)[1]}, workspace, query


def execute(manifest, workspace, query, start, end, *, fetch=az):
    verify_account(manifest, fetch(manifest, "account", "show"))
    actual = fetch(manifest, "rest", "--method", "get",
                   "--url", f"https://management.azure.com{workspace}?api-version=2023-09-01")
    if actual["id"].lower() != workspace:
        raise ValueError("Azure returned a different workspace")
    rows = fetch(manifest, "monitor", "log-analytics", "query", "--workspace", guid(actual["properties"]["customerId"]),
                 "--analytics-query", query, "--timespan", f"{start}/{end}")
    if not isinstance(rows, list) or len(rows) > 500:
        raise ValueError("result exceeded 500 rows. Narrow the reviewed resources or time window")
    return rows


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", required=True, type=Path)
    parser.add_argument("--approved-binding-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--execute", action="store_true", help="run the read-only query against the bound workspace")
    args = parser.parse_args()
    if provider_override():
        parser.error("use the approved Azure CLI configuration")
    try:
        binding, digest = load_private(args.binding)
        if digest != args.approved_binding_sha256:
            raise ValueError("detection binding differs from its independently reviewed digest")
        manifest, workspace, query = render(binding, utc())
        args.out.mkdir(mode=0o700)
        with (args.out / "review.kql").open("x") as output:
            output.write(query)
        receipt = {"binding_sha256": digest, "workspace": workspace, "query_sha256": sha256(query.encode()).hexdigest(),
                   "mode": "rendered", "incident_created": False}
        if args.execute:
            rows = execute(manifest, workspace, query, binding["start"], binding["end"])
            checkpoint_once(args.out / "rows.json", rows)
            receipt |= {"mode": "queried", "row_count": len(rows), "owner_review_required": True}
        checkpoint_once(args.out / "receipt.json", receipt)
        print(json.dumps({key: value for key, value in receipt.items() if key != "workspace"}))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Sentinel detection review stopped: {error}.\n")


if __name__ == "__main__":
    main()
