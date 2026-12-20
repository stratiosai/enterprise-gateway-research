"""Review and conditionally publish a disposable APIM policy while preserving whole-server blocks."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.parse import urlencode
import xml.etree.ElementTree as ET

from azure.core.exceptions import AzureError
from azure.identity import AzureCliCredential
import requests

from protected_stage import cloud_preflight, cost_check
from scenario import RUNS, provider_override, read, rg_scope, run_lock, utc, write_once

MAX_XML = 256 * 1024
SECTIONS = ("inbound", "backend", "outbound", "on-error")
API = "2024-05-01"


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


def prepare(baseline_xml, live_xml, proposed_xml):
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


def draft(resource, baseline, current, proposed):
    merged, count = prepare(baseline, current["xml"], proposed)
    return {"resource": resource, "expected_etag": etag(current["etag"]),
            "expected_live_sha256": sha256(current["xml"]),
            "baseline_xml": baseline, "proposed_xml": proposed,
            "publish_xml": merged, "preserved_server_blocks": count}


def apply_reviewed(client, plan):
    current = client.snapshot()
    reviewed = draft(client.resource, plan["baseline_xml"], current, plan["proposed_xml"])
    if reviewed != plan:
        raise ValueError("live revision changed since plan review; re-review current security state")
    client.publish(plan["publish_xml"], plan["expected_etag"])
    applied = client.snapshot()
    if tree(policy(applied["xml"])) != tree(policy(plan["publish_xml"])):
        raise ValueError("published policy differs from reviewed configuration; contact the policy owner")
    return applied


def resource_id(binding, api_id):
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", api_id):
        raise ValueError("invalid lab API ID")
    run = binding["run"]
    return f"{rg_scope(binding)}/providers/Microsoft.ApiManagement/service/{run}-apim/apis/{api_id}/policies/policy"


class ArmPolicy:
    def __init__(self, binding, api_id):
        self.resource = resource_id(binding, api_id)
        self.credentials = AzureCliCredential(tenant_id=binding["tenant_id"],
                                              subscription=binding["subscription_id"], process_timeout=15)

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
        if response.status_code == 412:
            raise ValueError("APIM rejected the stale policy ETag; re-review current security state")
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
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--api-id", required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--proposed", type=Path)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
        parser.error("use a disposable run alias and the scoped Azure CLI context")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            if (binding["run"] != args.run or (directory / "cleanup.json").exists()
                    or not (directory / "publish-gateway.applied.json").is_file()):
                raise ValueError("policy review requires the published gateway for this disposable run")
            cost_check(directory, binding)
            cloud_preflight(binding)
            client = ArmPolicy(binding, args.api_id)
            if args.action == "plan":
                if args.baseline is None or args.proposed is None:
                    raise ValueError("provide the last reviewed baseline and the next team policy")
                result = draft(client.resource, args.baseline.read_text(), client.snapshot(), args.proposed.read_text())
                write_once(args.plan, result)
                print(json.dumps({"plan_sha256": sha256(args.plan.read_text()),
                                  "preserved_server_blocks": result["preserved_server_blocks"]}))
            else:
                receipt = args.plan.with_suffix(".applied.json")
                if receipt.exists():
                    raise ValueError("the reviewed publication already has an apply receipt")
                source = args.plan.read_text()
                if sha256(source) != args.plan_sha256:
                    raise ValueError("plan checksum differs from the reviewed digest")
                result = apply_reviewed(client, json.loads(source))
                write_once(receipt, {"resource": client.resource, "etag": result["etag"], "utc": utc().isoformat(),
                                     "policy_sha256": sha256(result["xml"])})
                print(receipt)
    except (OSError, ValueError, TypeError, KeyError, ET.ParseError, AzureError, requests.RequestException) as error:
        parser.exit(2, f"Policy publication refused: {error}\n")


if __name__ == "__main__":
    main()
