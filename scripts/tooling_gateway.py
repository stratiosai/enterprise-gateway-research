"""Prepare a secret-free BYO MCP registration and verify an exact Studio invocation."""

import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from agent_audit import hexid, load_private
from lab_cost import timestamp
from scenario import checkpoint_once, guid, utc

CLIENTS = frozenset({"copilot-studio", "vscode", "claude-code", "github-copilot-cli"})
REGISTRY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,199}")
DIGEST = re.compile(r"[a-f0-9]{64}")


def validate_binding(binding):
    if (binding["lane"] != "lab" or not re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"])
            or binding["client"] not in CLIENTS or binding["auth_type"] != "EntraOAuth"):
        raise ValueError("use a supported preview client and an Entra-protected disposable lab registration")
    tenant, audience = (guid(binding[field]) for field in ("tenant_id", "audience_app_id"))
    url = urlsplit(binding["server_url"])
    host = url.hostname or ""
    labels = host.split(".")
    if (url.scheme != "https" or len(labels) < 2 or len(host) > 253
            or labels[-1] in {"internal", "local", "localhost"}
            or not re.fullmatch(r"[a-z]{2,63}", labels[-1])
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
            or url.netloc != url.hostname or not re.fullmatch(r"/(?:[a-z0-9_-]+/)*mcp", url.path)
            or url.query or url.fragment):
        raise ValueError("bind an approved public HTTPS MCP URL without credentials or query parameters")
    if binding["remote_scope"] != f"api://{audience}/.default":
        raise ValueError("remote scope must be limited to the reviewed resource application's audience")
    if (not re.fullmatch(r"eg-[a-f0-9]{12}-byo", binding["server_name"])
            or binding["server_name"] != binding["run"] + "-byo"
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", binding["tool"])
            or not re.fullmatch(r"[a-zA-Z0-9 ._-]{1,80}", binding["publisher"])):
        raise ValueError("server, tool or publisher does not match the disposable lab format")
    return tenant


def registration(binding):
    validate_binding(binding)
    return {
        "serverName": binding["server_name"], "serverUrl": binding["server_url"], "authType": "EntraOAuth",
        "description": "Disposable Agent 365 MCP governance proof", "publisherName": binding["publisher"],
        "tools": [{"name": binding["tool"], "description": "Run the approved synthetic lab read"}],
        "remoteScopes": binding["remote_scope"], "externalOAuth": None, "apiKey": None,
    }


def match(row, approved, fields):
    if any(row.get(field) != approved[field] for field in fields):
        raise ValueError("source receipt conflicts with the reviewed tenant, server, tool or client scope")


def native_key(row, kind):
    if kind == "request_id":
        return (guid(row["request_id"]),)
    if kind == "trace_span":
        return hexid(row["trace_id"], 32), hexid(row["span_id"], 16)
    raise ValueError("use a common native request ID or an exact trace and span pair")


def verify(binding, registry, studio, hunting):
    tenant = validate_binding(binding)
    if binding["client"] != "copilot-studio":
        raise ValueError("this runtime verifier requires the Copilot Studio source receipt")
    identifier = binding["registry_id"]
    if not REGISTRY.fullmatch(identifier) or not DIGEST.fullmatch(binding["expected_result_sha256"]):
        raise ValueError("bind the exact registry identifier and reviewed synthetic result digest")
    environment, agent = (guid(binding[field]) for field in ("environment_id", "agent_id"))
    start, end = (timestamp(binding[field]) for field in ("start", "end"))
    if not timedelta() < end - start <= timedelta(minutes=30) or end > utc():
        raise ValueError("provide a completed bounded Studio test window")
    scoped = {"tenant_id": tenant, "registry_id": identifier, "tool": binding["tool"],
              "environment_id": environment, "agent_id": agent}
    match(registry, scoped | {"server_url": binding["server_url"], "remote_scope": binding["remote_scope"]},
          ("tenant_id", "registry_id", "tool", "server_url", "remote_scope"))
    if (registry["status"] != "approved" or registry["consent_verified"] is not True
            or not start - timedelta(hours=24) <= timestamp(registry["observed_utc"]) <= start):
        raise ValueError("registry approval and consent must be observed before the test")
    match(studio, scoped, scoped)
    began, finished = (timestamp(studio[field]) for field in ("started_utc", "finished_utc"))
    if (studio["selection"] != "m365_registry" or studio["client"] != "copilot-studio"
            or studio["outcome"] != "succeeded" or studio["result_sha256"] != binding["expected_result_sha256"]
            or not start <= began < finished <= end or not studio["execution_reference"].strip()):
        raise ValueError("Studio must select the approved registry entry and return the expected synthetic result")
    key = native_key(studio, binding["join_kind"])
    if not isinstance(hunting, list) or len(hunting) > 50:
        raise ValueError("Defender projection exceeds the bounded event limit")
    candidates = []
    for event in hunting:
        if event.get("action_type") != "ExecuteToolByGateway":
            continue
        try:
            event_key = native_key(event, binding["join_kind"])
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if event_key != key:
            continue
        match(event, scoped, ("tenant_id", "registry_id", "tool", "agent_id"))
        if not began <= timestamp(event["utc"]) <= finished or not event["report_id"].strip():
            raise ValueError("matched Defender event falls outside the Studio execution or has no report ID")
        candidates.append(event)
    if len(candidates) != 1:
        raise ValueError("expected exactly one Defender Tooling Gateway event with the shared native identifier")
    return {"run": binding["run"], "client": binding["client"], "registry_id": identifier,
            "execution_reference": studio["execution_reference"], "defender_report_id": candidates[0]["report_id"],
            "join_kind": binding["join_kind"], "tooling_gateway_invocation_matched": True,
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify"))
    for argument in ("binding", "registry", "studio", "hunting", "out"):
        parser.add_argument(f"--{argument}", type=Path, required=argument in ("binding", "out"))
    args = parser.parse_args()
    try:
        binding, binding_hash = load_private(args.binding)
        if args.action == "prepare":
            checkpoint_once(args.out, registration(binding))
        else:
            if not all((args.registry, args.studio, args.hunting)):
                raise ValueError("verification requires registry, Studio and Defender source receipts")
            registry, registry_hash = load_private(args.registry)
            studio, studio_hash = load_private(args.studio)
            hunting, hunting_hash = load_private(args.hunting)
            result = verify(binding, registry, studio, hunting)
            checkpoint_once(args.out, result | {"source_sha256": {
                "binding": binding_hash, "registry": registry_hash, "studio": studio_hash, "hunting": hunting_hash,
            }})
        print(json.dumps({"artifact": str(args.out), "action": args.action}))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"BYO MCP check stopped: {error}.\n")


if __name__ == "__main__":
    main()
