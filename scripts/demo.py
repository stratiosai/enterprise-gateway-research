"""Disposable, synthetic HTTP demonstration. No provider, cloud credentials or external traffic."""
import json
import os
import secrets
import threading
from collections import Counter
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]


def now():
    return datetime.now(timezone.utc).isoformat()


def post(port, token, body):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", "/", json.dumps(body), {"Authorization": "Bearer " + token,
                                                     "Content-Type": "application/json"})
        res = conn.getresponse()
        return res.status, json.loads(res.read())
    finally:
        conn.close()


@contextmanager
def serve(handler, *, threaded=False):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            if self.path != "/" or not 0 < size < 8192:
                self.send_error(400)
                return
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            result = handler(token, json.loads(self.rfile.read(size)))
            if result is None:
                self.close_connection = True
                return
            status, body = result
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def log_message(self, *args):
            pass

    server_type = ThreadingHTTPServer if threaded else HTTPServer
    with server_type(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def demo(root=ROOT):
    os.umask(0o077)
    run = "local-" + uuid4().hex
    directory = root / "evidence" / run
    directory.mkdir(parents=True)
    events = []
    users = {name: secrets.token_urlsafe() for name in ("reader", "analyst", "other")}
    subjects = {v: k for k, v in users.items()}
    internal = secrets.token_urlsafe()
    suspended = set()

    def record(layer, trace, **fields):
        events.append(dict(utc=now(), layer=layer, trace=trace, **fields))

    def data(token, req):
        if token != internal:
            return 401, {}
        permitted = req["subject"] == "reader" and req["record"] == "R"
        record("data", req["trace"], subject=req["subject"], action="read", allowed=permitted)
        return (200, {"value": "synthetic-record"}) if permitted else (403, {})

    def tools(token, req):
        if token != internal:
            return 401, {}
        record("tool", req["trace"], name=req["tool"])
        if req["tool"] == "read_record":
            status, result = post(data_port, internal, req)
            return 200, {"isError": status != 200, **result}
        return 200, {"isError": False, "value": "fixture-" + req["tool"]}

    def gateway(name):
        def handle(token, msg):
            trace = uuid4().hex
            user = subjects.get(token)
            tool = msg["params"]["name"]
            body = {"jsonrpc": "2.0", "id": msg["id"], "requestId": trace}
            reason = None
            if not user:
                reason = "invalid_identity"
            elif name in suspended:
                reason = "suspended"
            elif tool not in ("lookup", "search", "read_record"):
                reason = "unknown_tool"
            elif tool == "search" and user != "analyst":
                reason = "missing_analyst"
            record("gateway", trace, gateway=name, subject=user, tool=tool,
                   decision="deny" if reason else "allow", reason=reason or "allowed")
            if reason:
                return 403 if user else 401, dict(body, error=reason)
            status, result = post(tool_port, internal, dict(trace=trace, subject=user,
                                                           tool=tool, record="R"))
            return status, dict(body, result=result)
        return handle

    with ExitStack() as stack:
        data_port = stack.enter_context(serve(data))
        tool_port = stack.enter_context(serve(tools))
        ports = {name: stack.enter_context(serve(gateway(name))) for name in ("central", "domain")}

        def call(client, route, user, tool, expected):
            ref = str(uuid4())
            msg = dict(jsonrpc="2.0", method="tools/call", id=ref,
                       params={"name": tool, "arguments": {}})
            code, response = post(ports[route], users.get(user, "invalid"), msg)
            trace = response["requestId"]
            result = response.get("result", {})
            record("client", trace, client=client, case=ref, http=code,
                   protocol_error=result.get("isError"))
            layers = [e for e in events if e["trace"] == trace]
            expected_layers = ["gateway"]
            if code == 200:
                expected_layers.append("tool")
                if tool == "read_record":
                    expected_layers.append("data")
            if [e["layer"] for e in layers] != expected_layers + ["client"]:
                raise RuntimeError("unexpected forwarding or missing evidence")
            actual = (code, response.get("error"), result.get("isError"), result.get("value"))
            if response["id"] != ref or actual != expected:
                raise RuntimeError("unexpected outcome for " + ref)
            if tool == "read_record" and code == 200 and layers[2]["allowed"] != (user == "reader"):
                raise RuntimeError("record decision mismatch")

        for client in ("fixture-a", "fixture-b", "fixture-c"):
            for route in ports:
                call(client, route, "reader", "lookup", (200, None, False, "fixture-lookup"))
                call(client, route, "reader", "search", (403, "missing_analyst", None, None))
                call(client, route, "analyst", "search", (200, None, False, "fixture-search"))
        matrix = Counter(e["decision"] for e in events if e["layer"] == "gateway")
        if matrix != {"allow": 12, "deny": 6}:
            raise RuntimeError("matrix incomplete")
        call("fixture-a", "central", "reader", "read_record", (200, None, False, "synthetic-record"))
        call("fixture-a", "central", "other", "read_record", (200, None, True, None))
        call("fixture-a", "domain", "unknown", "lookup", (401, "invalid_identity", None, None))
        call("fixture-a", "domain", "reader", "export", (403, "unknown_tool", None, None))
        suspended.update(ports)
        for route in ports:
            call("fixture-a", route, "analyst", "search", (403, "suspended", None, None))

    summary = dict(scope="local", run=run, matrix=matrix, cases=sum(e["layer"] == "client" for e in events),
                   servers_closed=True, cloud_evidence=False)
    (directory / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    (directory / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    return directory


if __name__ == "__main__":
    demo()
