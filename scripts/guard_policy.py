"""Review and conditionally publish a disposable APIM policy while preserving whole-server blocks."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlencode
import xml.etree.ElementTree as ET

from azure.core.exceptions import AzureError
from azure.identity import AzureCliCredential
import requests

from protected_stage import cloud_preflight, cost_check, protected_profile
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, RUNS, checkpoint_once, digest, provider_override, read, rg_scope, run_lock, utc

sys.path.insert(0, str(ROOT))
from services.shared.suspension import state, table

MAX_XML = 256 * 1024
SECTIONS = ("inbound", "backend", "outbound", "on-error")
PROFILES = ("inherited", "standalone-lab")
API = "2024-05-01"


class PolicyConflict(ValueError):
    def __init__(self, message, *, stage, observed=None):
        super().__init__(message)
        self.stage, self.observed = stage, observed


class PolicyHoldViolation(ValueError):
    def __init__(self, signal):
        super().__init__(signal["event"])
        self.signal = signal


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def policy(xml):
    if not isinstance(xml, str) or len(xml.encode()) > MAX_XML or re.search(r"<!\s*(DOCTYPE|ENTITY)", xml, re.I):
        raise ValueError("expected a bounded policy document without external declarations")
    root = ET.fromstring(xml)
    if root.tag != "policies" or tuple(node.tag for node in root) != SECTIONS:
        raise ValueError("unexpected APIM policy structure")
    return root


def tree(node):
    text = node.text
    if len(node) and (text is None or not text.strip()):
        text = None
    tail = node.tail if node.tail and node.tail.strip() else None
    return node.tag, sorted(node.attrib.items()), text, tail, tuple(tree(child) for child in node)


def block(node):
    status = node.findall("set-status")
    bodies = node.findall("set-body")
    return (node.tag == "return-response" and node.get("response-variable-name") is None
            and len(status) == len(bodies) == 1 and status[0].get("code") == "403"
            and "AccessBlockedByGateway" in (bodies[0].text or ""))


def check_inheritance(root):
    for section in root:
        bases = list(section.iter("base"))
        if (len(bases) != 1 or bases[0] is not section[0]
                or bases[0].attrib or len(bases[0]) or (bases[0].text or "").strip()):
            raise ValueError(f"{section.tag}: parent-policy inheritance requires exactly one leading empty <base/>")


def prepare(baseline_xml, live_xml, proposed_xml, *, profile="inherited"):
    if profile not in PROFILES:
        raise ValueError("unknown policy profile")
    baseline, live, proposed = (policy(xml) for xml in (baseline_xml, live_xml, proposed_xml))
    for source in (baseline, proposed):
        if any(block(node) for node in source.iter("return-response")):
            raise ValueError("team-authored policy cannot define or remove a security-owned block")
    inbound = live[0]
    preserved = []
    while len(inbound) and block(inbound[0]):
        section = inbound[0]
        preserved.append(copy.deepcopy(section))
        inbound.remove(section)
    if tree(live) != tree(baseline):
        raise ValueError("unrecognized live policy drift; refuse to overwrite it")
    if profile == "inherited":
        check_inheritance(baseline)
        check_inheritance(proposed)
    elif not len(baseline[0]) or baseline[0][0].tag not in {"validate-jwt", "validate-azure-ad-token"}:
        raise ValueError("the standalone lab baseline requires leading token validation")
    for old, new in zip(baseline, proposed, strict=True):
        if len(old) and old[0].tag in {"base", "validate-jwt", "validate-azure-ad-token"}:
            if not len(new) or tree(new[0]) != tree(old[0]):
                raise ValueError("the team release changes the leading parent-policy or token validation control")
    for index, section in enumerate(preserved):
        proposed[0].insert(index, section)
    merged = ET.tostring(proposed, encoding="unicode")
    return merged, len(preserved)


def etag(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:W/)?"[!-~]+"', value) or any(
        marker in value for marker in ("*", ",", "\n", "\r")
    ):
        raise ValueError("APIM did not return a usable policy ETag")
    return value


def draft(resource, baseline, current, proposed, *, profile="inherited"):
    merged, count = prepare(baseline, current["xml"], proposed, profile=profile)
    return {"resource": resource, "profile": profile, "expected_etag": etag(current["etag"]),
            "expected_live_sha256": sha256(current["xml"]),
            "baseline_xml": baseline, "proposed_xml": proposed,
            "publish_xml": merged, "preserved_server_blocks": count}


def terraform_release_evidence(handoff, handoff_sha, raw, expected_sha):
    if raw is None:
        if handoff.get("team_submission_review") is not None or expected_sha is not None:
            raise ValueError("team handoff requires its approved Terraform plan review receipt")
        return {}
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("Terraform plan review receipt differs from the approved digest")
    review = unique_json(raw)
    if (review["handoff_sha256"] != handoff_sha or review["apim_api_id"].lower() != handoff["apim_api_id"].lower()
            or review.get("team_submission_review") != handoff.get("team_submission_review")
            or review["policy_deployment_verified"] is not False
            or review["terraform_route"]["action"] not in {"create", "update", "no-op"}
            or not re.fullmatch(r"[a-f0-9]{64}", review["terraform_plan_json_sha256"])):
        raise ValueError("Terraform plan review receipt belongs to a different API or handoff")
    evidence = {"handoff_sha256": handoff_sha, "terraform_review_sha256": expected_sha,
                "terraform_plan_json_sha256": review["terraform_plan_json_sha256"]}
    if "team_submission_review" in handoff:
        evidence["team_submission_review"] = handoff["team_submission_review"]
    return {"release_evidence": evidence}


def draft_from_handoff(handoff, reviewed_sha, baseline, baseline_sha, current, *,
                       terraform_review=None, terraform_review_sha=None):
    from catalog_release import APIM_ROUTE, document_hash

    if document_hash(handoff) != reviewed_sha or handoff.get("deployment_performed") is not False:
        raise ValueError("the MCP handoff differs from the reviewed artifact")
    api_id = handoff["apim_api_id"]
    if not APIM_ROUTE.fullmatch(api_id):
        raise ValueError("the MCP handoff does not identify an existing APIM API")
    resource = api_id + "/policies/policy"
    if current["resource"].lower() != resource.lower():
        raise ValueError("the saved policy snapshot belongs to a different API")
    proposed = handoff["policy_xml"]
    if sha256(baseline) != baseline_sha or sha256(proposed) != handoff["policy_sha256"]:
        raise ValueError("the baseline or proposed XML differs from its reviewed digest")
    release = terraform_release_evidence(handoff, reviewed_sha, terraform_review, terraform_review_sha)
    return draft(current["resource"], baseline, current, proposed) | release


def apply_reviewed(client, plan, *, hold=None):
    current = client.snapshot()
    if hold is not None:
        hold(current)
    if (current["etag"], sha256(current["xml"])) != (plan["expected_etag"], plan["expected_live_sha256"]):
        raise PolicyConflict("live revision changed since plan review; re-review current security state",
                             stage="preflight", observed=current)
    reviewed = draft(client.resource, plan["baseline_xml"], current, plan["proposed_xml"], profile=plan["profile"])
    if reviewed != {key: value for key, value in plan.items() if key != "release_evidence"}:
        raise ValueError("live revision changed since plan review; re-review current security state")
    client.publish(plan["publish_xml"], plan["expected_etag"])
    applied = client.snapshot()
    if hold is not None:
        hold(applied)
    if tree(policy(applied["xml"])) != tree(policy(plan["publish_xml"])):
        raise ValueError("published policy differs from reviewed configuration; contact the policy owner")
    return applied


def publication_receipt(client, plan, plan_hash, observed, outcome, *, observed_stage=None):
    if observed is not None:
        observed = {"etag": etag(observed["etag"]), "policy_sha256": sha256(observed["xml"])}
    receipt = {"resource": client.resource, "utc": utc().isoformat(), "outcome": outcome,
               "plan_sha256": plan_hash, "expected_etag": plan["expected_etag"],
               "expected_live_sha256": plan["expected_live_sha256"], "observed": observed,
               "refusal_stage": observed_stage, "preserved_server_blocks": plan["preserved_server_blocks"]}
    if "release_evidence" in plan:
        receipt["release_evidence"] = plan["release_evidence"]
    return receipt


def resource_id(binding, api_id):
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", api_id):
        raise ValueError("invalid lab API ID")
    run = binding["run"]
    return f"{rg_scope(binding)}/providers/Microsoft.ApiManagement/service/{run}-apim/apis/{api_id}/policies/policy"


def assess_hold(resource, snapshot, server, suspension_read):
    policy_tag = etag(snapshot["etag"])
    inbound = policy(snapshot["xml"])[0]
    managed_block = bool(len(inbound) and block(inbound[0]))
    try:
        rules, suspension_tag = suspension_read()
    except (AzureError, OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        raise PolicyHoldViolation({"event": "mcp.policy_hold_unavailable", "resource": resource,
                                   "policy_etag": policy_tag, "utc": utc().isoformat()}) from error
    backend_block = server in rules["server"]
    signal = {"event": "mcp.policy_hold_checked", "resource": resource, "utc": utc().isoformat(),
              "policy_etag": policy_tag, "suspension_etag": suspension_tag,
              "managed_gateway_block": managed_block, "backend_server_hold": backend_block}
    if backend_block and not managed_block:
        raise PolicyHoldViolation(signal | {"event": "mcp.policy_hold_missing"})
    if managed_block and not backend_block:
        raise PolicyHoldViolation(signal | {"event": "mcp.policy_hold_backstop_missing"})
    return signal


def run_hold_check(client, directory, binding, api_id, runtime_stage):
    runtime_path = directory / f"{runtime_stage}.inputs.json"
    runtime = read(runtime_path)
    if runtime["run"] != binding["run"]:
        raise ValueError("runtime suspension binding differs from the approved gateway run")
    if not runtime.get("security_operator_id"):
        return None
    server = {"catalog": "catalog", "hf-lab": "federation"}.get(api_id)
    if server is None:
        raise ValueError("the API has no reviewed backend security-hold mapping")
    endpoint = f"https://eg{binding['run'][3:]}audit.table.core.windows.net"

    def check(snapshot):
        def read_hold():
            with table(endpoint, client.credentials) as storage:
                return state(storage, binding["run"])

        return assess_hold(client.resource, snapshot, server, read_hold)

    return check


class ArmPolicy:
    def __init__(self, binding, api_id):
        self.resource = resource_id(binding, api_id)
        self.credentials = AzureCliCredential(tenant_id=binding["tenant_id"], process_timeout=15)

    def request(self, method, *, body=None, expected=None):
        url = "https://management.azure.com" + self.resource
        params = {"api-version": API}
        if method == "GET":
            params["format"] = "rawxml"
        token = self.credentials.get_token("https://management.azure.com/.default").token
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        if expected is not None:
            headers["If-Match"] = etag(expected)
        with requests.Session() as session:
            session.trust_env = False
            response = session.request(method, url, params=urlencode(params), json=body,
                                       headers=headers, timeout=(5, 20), allow_redirects=False)
        if method == "PUT" and response.status_code == 412:
            raise PolicyConflict("APIM rejected the stale policy ETag; re-review current security state", stage="arm_412")
        if response.status_code != 200:
            raise ValueError(f"APIM policy {method} failed with HTTP {response.status_code}")
        return response

    def snapshot(self):
        response = self.request("GET")
        result = response.json()
        if result["id"].lower() != self.resource.lower():
            raise ValueError("APIM did not return the scoped policy")
        return {"etag": etag(response.headers.get("ETag")), "xml": result["properties"]["value"]}

    def publish(self, xml, expected):
        self.request("PUT", body={"properties": {"format": "rawxml", "value": xml}}, expected=expected)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    offline = actions.add_parser("check")
    offline.add_argument("--proposed", type=Path, required=True)
    handoff_action = actions.add_parser("plan-from-handoff")
    handoff_action.add_argument("--handoff", type=Path, required=True)
    handoff_action.add_argument("--reviewed-handoff-sha256", required=True)
    handoff_action.add_argument("--baseline", type=Path, required=True)
    handoff_action.add_argument("--baseline-sha256", required=True)
    handoff_action.add_argument("--snapshot", type=Path, required=True)
    handoff_action.add_argument("--snapshot-sha256", required=True)
    handoff_action.add_argument("--terraform-review", type=Path)
    handoff_action.add_argument("--terraform-review-sha256")
    handoff_action.add_argument("--plan", type=Path, required=True)
    plan_action = actions.add_parser("plan")
    plan_action.add_argument("--baseline", type=Path, required=True)
    plan_action.add_argument("--proposed", type=Path, required=True)
    plan_action.add_argument("--profile", choices=PROFILES, default="inherited")
    apply_action = actions.add_parser("apply")
    apply_action.add_argument("--plan-sha256", required=True)
    snapshot_action = actions.add_parser("snapshot")
    snapshot_action.add_argument("--out", type=Path, required=True)
    hold_action = actions.add_parser("hold-check")
    hold_action.add_argument("--out", type=Path, required=True)
    for action in (plan_action, apply_action, snapshot_action, hold_action):
        action.add_argument("--run", required=True)
        action.add_argument("--api-id", required=True)
    for action in (plan_action, apply_action):
        action.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "check":
            source = args.proposed.read_text()
            check_inheritance(policy(source))
            print(json.dumps({"policy_sha256": sha256(source), "inherited_sections": SECTIONS}))
            return
        if args.action == "plan-from-handoff":
            handoff = unique_json(bounded_file(args.handoff, 512 * 1024))
            baseline = bounded_file(args.baseline, MAX_XML).decode("utf-8")
            snapshot = bounded_file(args.snapshot, 512 * 1024)
            if hashlib.sha256(snapshot).hexdigest() != args.snapshot_sha256:
                raise ValueError("the saved policy snapshot differs from its reviewed digest")
            if bool(args.terraform_review) != bool(args.terraform_review_sha256):
                raise ValueError("supply the Terraform plan review receipt and its approved digest together")
            review = bounded_file(args.terraform_review, 512 * 1024, private=True) if args.terraform_review else None
            result = draft_from_handoff(handoff, args.reviewed_handoff_sha256, baseline,
                                        args.baseline_sha256, unique_json(snapshot), terraform_review=review,
                                        terraform_review_sha=args.terraform_review_sha256)
            checkpoint_once(args.plan, result)
            print(json.dumps({"plan_sha256": digest(args.plan), "handoff_sha256": args.reviewed_handoff_sha256,
                              "snapshot_sha256": args.snapshot_sha256,
                              "preserved_server_blocks": result["preserved_server_blocks"]}))
            return
        if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
            parser.error("use a disposable run alias and the scoped Azure CLI context")
        directory = RUNS / args.run
        with run_lock(directory):
            binding = read(directory / "binding.json")
            federated = (directory / "federation-publish-gateway.applied.json").is_file()
            protected = (directory / "publish-gateway.applied.json").is_file()
            if binding["run"] != args.run or (directory / "cleanup.json").exists() or federated == protected:
                raise ValueError("policy review requires the published gateway for this disposable run")
            cost_check(directory, binding, protected_profile(directory))
            cloud_preflight(binding)
            client = ArmPolicy(binding, args.api_id)
            hold = None if args.action == "snapshot" else run_hold_check(
                client, directory, binding, args.api_id, "federation-runtime" if federated else "runtime")
            if args.action == "snapshot":
                result = client.snapshot()
                policy(result["xml"])
                checkpoint_once(args.out, result | {"resource": client.resource, "utc": utc().isoformat()})
                print(args.out)
            elif args.action == "hold-check":
                if hold is None:
                    raise ValueError("the run has no enrolled backend security hold")
                try:
                    try:
                        current = client.snapshot()
                    except (ValueError, KeyError, AzureError, requests.RequestException) as error:
                        raise PolicyHoldViolation({"event": "mcp.policy_hold_unavailable", "resource": client.resource,
                                                   "utc": utc().isoformat()}) from error
                    result = hold(current)
                except PolicyHoldViolation as error:
                    checkpoint_once(args.out, error.signal)
                    raise
                checkpoint_once(args.out, result)
                print(json.dumps(result))
            elif args.action == "plan":
                current = client.snapshot()
                if hold is not None:
                    hold(current)
                result = draft(client.resource, args.baseline.read_text(), current,
                               args.proposed.read_text(), profile=args.profile)
                checkpoint_once(args.plan, result)
                print(json.dumps({"plan_sha256": sha256(args.plan.read_text()),
                                  "preserved_server_blocks": result["preserved_server_blocks"]}))
            else:
                receipt = args.plan.with_suffix(".applied.json")
                refusal = args.plan.with_suffix(".refused.json")
                started = args.plan.with_suffix(".started.json")
                if receipt.exists() or refusal.exists():
                    raise ValueError("the reviewed publication already has an outcome receipt")
                if started.exists():
                    raise ValueError("an earlier publication has an uncertain outcome; capture the live policy and re-review")
                source = args.plan.read_text()
                if sha256(source) != args.plan_sha256:
                    raise ValueError("plan checksum differs from the reviewed digest")
                plan = json.loads(source)
                checkpoint_once(started, {"resource": client.resource, "plan_sha256": args.plan_sha256,
                                          "utc": utc().isoformat()})
                try:
                    result = apply_reviewed(client, plan, hold=hold)
                except PolicyConflict as error:
                    checkpoint_once(refusal, publication_receipt(client, plan, args.plan_sha256, error.observed,
                                                                 "refused", observed_stage=error.stage))
                    raise
                record = publication_receipt(client, plan, args.plan_sha256, result, "applied")
                checkpoint_once(receipt, record | record["observed"])
                print(receipt)
    except PolicyHoldViolation as error:
        print(json.dumps(error.signal), flush=True)
        parser.exit(2, "Policy publication refused. Route hold requires security review.\n")
    except (OSError, ValueError, TypeError, KeyError, ET.ParseError, AzureError, requests.RequestException) as error:
        parser.exit(2, f"Policy publication refused: {error}\n")


if __name__ == "__main__":
    main()
