"""Exercise product-aware readiness with two synthetic loopback origins."""

from collections import Counter
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Thread

ELIGIBLE = {"busy": ("primary", "secondary"), "peer": ("primary",)}


@contextmanager
def origin(region, dependencies, forwards):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            target = self.path.removeprefix("/")
            surface, _, product = target.partition("/")
            if target == "live":
                respond = (200, {"live": True})
            elif surface not in {"ready", "invoke"} or product not in ELIGIBLE:
                respond = (404, {"error": "unknown_route"})
            elif region not in ELIGIBLE[product]:
                respond = (403, {"error": "ineligible_region"})
            elif dependencies[product] != "ready":
                statuses = {"model_unavailable": 503, "quota_exhausted": 429}
                reason = dependencies[product]
                respond = (statuses[reason], {"error": reason})
            elif surface == "ready":
                respond = (200, {"ready": True})
            else:
                forwards[region, product] += 1
                respond = (200, {"region": region})
            code, payload = respond
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def request(port, path):
    try:
        with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as connection:
            connection.request("GET", path)
            with connection.getresponse() as response:
                return response.status, json.load(response)
    except (OSError, HTTPException):
        return 503, {"error": "unreachable_origin"}


def route(ports, product):
    for region in ELIGIBLE[product]:
        if request(ports[region], f"/ready/{product}") == (200, {"ready": True}):
            return request(ports[region], f"/invoke/{product}")
    return 503, {"error": "no_ready_eligible_origin"}


def rehearse():
    primary = {product: "ready" for product in ELIGIBLE}
    secondary = dict(primary)
    forwards = Counter()
    observations = {}

    def observe(name, actual, expected):
        if actual != expected:
            raise ValueError(f"regional readiness rehearsal failed for {name}: {actual}")
        status, body = actual
        observations[name] = {"status": status, **body}

    unavailable = (503, {"error": "no_ready_eligible_origin"})
    with origin("secondary", secondary, forwards) as secondary_port:
        with origin("primary", primary, forwards) as primary_port:
            ports = {"primary": primary_port, "secondary": secondary_port}
            observe("healthy_primary", route(ports, "busy"), (200, {"region": "primary"}))
            primary["busy"] = "model_unavailable"
            observe("gateway_still_live", request(primary_port, "/live"), (200, {"live": True}))
            observe("primary_model_unavailable", request(primary_port, "/ready/busy"), (503, {"error": "model_unavailable"}))
            observe("model_failure_failover", route(ports, "busy"), (200, {"region": "secondary"}))
            observe("peer_stays_primary", route(ports, "peer"), (200, {"region": "primary"}))
            secondary["busy"] = "quota_exhausted"
            observe("secondary_quota_exhausted", request(secondary_port, "/ready/busy"), (429, {"error": "quota_exhausted"}))
            observe("both_dependencies_unready", route(ports, "busy"), unavailable)
            observe("secondary_refuses_peer_directly", request(secondary_port, "/invoke/peer"),
                    (403, {"error": "ineligible_region"}))
        secondary["busy"] = "ready"
        observe("primary_unreachable", request(primary_port, "/live"), (503, {"error": "unreachable_origin"}))
        observe("regional_loss_failover", route(ports, "busy"), (200, {"region": "secondary"}))
        observe("peer_no_eligible_origin", route(ports, "peer"), unavailable)

    if forwards != {("primary", "busy"): 1, ("secondary", "busy"): 2, ("primary", "peer"): 1}:
        raise ValueError("a refused readiness case unexpectedly reached an invocation")
    return {"transport": "loopback_http", "observations": observations,
            "forwarded_by_region_and_product": {f"{region}/{product}": count
                                                for (region, product), count in sorted(forwards.items())}}
