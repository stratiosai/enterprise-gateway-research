"""Exercise a pinned lab route using a short-lived delegated test token, never a production route."""
import argparse
from datetime import datetime, timezone
import http.client
import json
import os
import re
from uuid import uuid4

from lab import ROOT, capture, guid, target

LOOKUP = {"repos": ["openai-community/gpt2"], "kind": "model",
          "fields": ["license", "downloads", "pipelineTag"]}
SEARCH = {"query": "gpt2", "limit": 2}


def call(host, token, method, params, index, session=None):
    ref = str(uuid4())
    payload = dict(jsonrpc="2.0", method=method, params=params)
    if index is not None:
        payload["id"] = index
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18",
               "x-mcp-case-ref": ref}
    if session:
        headers["Mcp-Session-Id"] = session
    connection = http.client.HTTPSConnection(host, timeout=70)
    try:
        connection.request("POST", "/hf-lab/mcp", json.dumps(payload), headers)
        res = connection.getresponse()
        content = res.read(2_000_001)
        if len(content) > 2_000_000 or res.getheader("Content-Type", "").startswith("text/event-stream"):
            raise RuntimeError("use a streaming native client for this response")
        if res.status not in (200, 202, 403):
            raise RuntimeError(f"{method} HTTP {res.status}, inspect private gateway logs")
        response = json.loads(content) if content else {}
        if index is not None and res.status == 200 and response.get("id") != index:
            raise RuntimeError("unmatched JSON-RPC response")
        return (res.status, response, res.getheader("Mcp-Session-Id", session),
                res.getheader("x-mcp-request-id"), ref)
    finally:
        connection.close()


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run", required=True)
    cli.add_argument("--as-role", choices=["reader", "analyst"], required=True)
    args = cli.parse_args()
    if not re.fullmatch("eg-[0-9a-f]{12}", args.run):
        cli.error("invalid run")
    work = ROOT / ".local/replays" / args.run
    c = json.loads((work / "binding.json").read_text())
    token = os.environ.pop("LAB_MCP_TOKEN", "")
    if not token or not token.isascii() or not token.isprintable():
        cli.error("supply LAB_MCP_TOKEN through a private credential broker")
    target(c)
    if datetime.now(timezone.utc) >= datetime.fromisoformat(c["expires"].replace("Z", "+00:00")):
        cli.error("expired replay")
    host = args.run + "-apim.azure-api.net"
    gateway = json.loads(capture("az", "apim", "show", "-g", "rg-" + args.run, "-n", args.run + "-apim"))
    if gateway["gatewayUrl"].rstrip("/") != "https://" + host or gateway["tags"].get("disposable") != "true":
        cli.error("unexpected gateway")
    output = ROOT / "evidence" / args.run / ("probe-" + uuid4().hex)
    output.mkdir(parents=True)
    print("Private metadata:", output)
    init = dict(protocolVersion="2025-06-18", capabilities={},
                clientInfo=dict(name="lab-protocol-probe", version="1"))
    status, result, session, _, _ = call(host, token, "initialize", init, 1)
    if status != 200 or result.get("result", {}).get("protocolVersion") != init["protocolVersion"]:
        raise RuntimeError("initialization or negotiated protocol mismatch")
    status, _, session, _, _ = call(host, token, "notifications/initialized", {}, None, session)
    if status not in (200, 202):
        raise RuntimeError("initialized notification failed")
    for index, (name, arguments) in enumerate([("hf_repo_info", LOOKUP), ("hf_models_search", SEARCH)], 2):
        start = datetime.now(timezone.utc).isoformat()
        status, result, session, rid, ref = call(host, token, "tools/call",
                                                dict(name=name, arguments=arguments), index, session)
        expected = 403 if index == 3 and args.as_role == "reader" else 200
        value = result.get("result") or {}
        valid = bool(rid and status == expected and (
            (status == 403 and result.get("error") == "mcp_policy_denied") or
            (status == 200 and value and not value.get("isError") and "error" not in result
             and (value.get("content") or value.get("structuredContent")))))
        outcome = dict(run=args.run, surface="protocol-harness", expected_role=args.as_role,
                       started=start, finished=datetime.now(timezone.utc).isoformat(),
                       tool=name, request=guid(rid) if rid else None, case=ref, http=status,
                       protocol_error=value.get("isError") if value else None,
                       client_validated=valid, pending_reconciliation=True)
        (output / f"{index}.json").write_text(json.dumps(outcome, indent=2))
        if not valid:
            raise RuntimeError("unexpected client outcome, reconcile with APIM")
        print(name, status, "pending gateway and identity proof")


if __name__ == "__main__":
    main()
