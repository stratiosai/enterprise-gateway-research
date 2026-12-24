"""Verify saved Azure gateway settings for inventoried SSE and Streamable HTTP routes."""

import argparse
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
import re
from xml.etree import ElementTree

from catalog_release import APIM_ROUTE
from egress_inventory import FQDN
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

SSE_MODES = {"sse", "streamable-http-sse"}
MODES = SSE_MODES | {"json", "streamable-http-json", "websocket"}
SECTIONS = {"inbound", "backend", "outbound", "on-error"}
BLOCKED_POLICY_ELEMENTS = {
    "base", "include-fragment", "validate-content", "set-body", "find-and-replace",
    "json-to-xml", "xml-to-json", "xsl-transform", "cache-lookup", "cache-store",
    "log-to-eventhub",
}
BODY_ACCESS = re.compile(r"\.\s*(?:Body|AsFormUrlEncodedContent)\b", re.IGNORECASE)
REQUEST_BODY = re.compile(r"\bcontext\s*\.\s*Request\s*\.\s*Body\b")
APP_GW = re.compile(r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/]+"
                    r"/providers/microsoft\.network/applicationgateways/[^/]+")
WAF_POLICY = re.compile(r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/]+"
                        r"/providers/microsoft\.network/applicationgatewaywebapplicationfirewallpolicies/[^/]+")
RESOURCE_ID = re.compile(r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/]+/providers/[^/]+(?:/[^/]+/[^/]+)+")
OPERATION = re.compile(r"[a-z0-9][a-z0-9_.-]{0,79}")


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def index(records, key):
    result = {key(record): record for record in records}
    require(len(result) == len(records), "duplicate evidence or inventory identity")
    return result


def operation_id(route):
    api = route["api_id"].lower()
    operation = route["operation"].lower()
    require(APIM_ROUTE.fullmatch(api) and OPERATION.fullmatch(operation), "bind an exact APIM operation")
    return f"{api}/operations/{operation}"


def verify_policy(xml):
    require(isinstance(xml, str) and len(xml) <= 450_000 and not re.search(r"<!\s*(DOCTYPE|ENTITY)", xml, re.I),
            "effective policy requires bounded XML without DTDs or entities")
    root = ElementTree.fromstring(xml)
    require(root.tag == "policies" and len(root) == len(SECTIONS) and {node.tag for node in root} == SECTIONS,
            "effective policy must contain the four APIM sections")
    forward = list(root.iter("forward-request"))
    require(len(forward) == 1 and root.find("./backend/forward-request") is forward[0]
            and forward[0].get("buffer-response") == "false",
            "the effective backend policy must forward SSE without response buffering")
    require(not root.attrib and not (root.text or "").strip(), "unexpected content outside APIM policy sections")
    for section in root:
        for node in section.iter():
            require(node.tag not in BLOCKED_POLICY_ELEMENTS and "}" not in node.tag,
                    "resolve inherited policies and remove SSE buffering, body transformations and response caches")
            for value in (*node.attrib.values(), node.text or "", node.tail or ""):
                expression = REQUEST_BODY.sub("request_payload", value) if section.tag == "inbound" else value
                require(not BODY_ACCESS.search(expression), "effective policy reads a response or unreviewed body")


def verify_loggers(approved, diagnostics, apim_id, api_id):
    rows = index(diagnostics, lambda row: row["id"].lower())
    require(rows.keys() == {value.lower() for value in approved} and len(rows) == len(approved),
            "diagnostics export differs from the approved effective set")
    for item in rows.values():
        diagnostic_id = item["id"].lower()
        require(any(diagnostic_id.startswith(f"{scope}/diagnostics/")
                    and "/" not in diagnostic_id.removeprefix(f"{scope}/diagnostics/")
                    and diagnostic_id.rsplit("/", 1)[1] for scope in (apim_id, api_id)),
                "diagnostic settings belong to a different APIM service or API")
        settings = item["properties"]
        require(settings.get("logClientIp", False) is False, "effective diagnostic logs the caller IP")
        for pipeline in ("frontend", "backend"):
            for direction in ("request", "response"):
                message = settings[pipeline][direction]
                count = message["body"]["bytes"]
                require(type(count) is int and count == 0, "effective diagnostic logs message bodies")
                require(message.get("headers") in (None, []), "effective diagnostic logs message headers")


def verify_application_gateway(edge, hops, readback):
    gateway, waf = readback["gateway"], readback["waf"]
    gateway_id, waf_id = gateway["id"].lower(), waf["id"].lower()
    require(APP_GW.fullmatch(gateway_id) and WAF_POLICY.fullmatch(waf_id)
            and gateway_id == hops[0]["resource_id"].lower() and waf_id == edge["waf_id"].lower(),
            "edge readback must match the approved Application Gateway and listener WAF policy")
    properties = gateway["properties"]
    buffers = properties["globalConfiguration"]
    require(properties["provisioningState"] == "Succeeded" and properties["sku"]["tier"] == "WAF_v2"
            and buffers["enableRequestBuffering"] is True and buffers["enableResponseBuffering"] is False,
            "Application Gateway must inspect requests and relay unbuffered responses")
    listener_id = edge["listener_id"].lower()
    require(listener_id.startswith(gateway_id + "/httplisteners/") and "/" not in listener_id.rsplit("/httplisteners/", 1)[1],
            "listener ID is outside the approved Application Gateway")
    listener, = [row for row in properties["httpListeners"] if row["id"].lower() == listener_id]
    listener_properties = listener["properties"]
    require(listener_properties["protocol"] == "Https" and listener_properties["requireServerNameIndication"] is True
            and listener_properties["hostName"].lower() == edge["listener_host"].lower()
            and listener_properties["firewallPolicy"]["id"].lower() == waf_id, "wrong effective HTTPS listener")
    waf_settings = waf["properties"]["policySettings"]
    require(waf_settings["state"] == "Enabled" and waf_settings["mode"] == "Prevention"
            and waf_settings["requestBodyCheck"] is True, "listener WAF does not inspect requests in Prevention mode")
    routing, = [route["properties"] for route in properties["requestRoutingRules"]
                if route["properties"]["httpListener"]["id"].lower() == listener["id"].lower()]
    settings, = [row["properties"] for row in properties["backendHttpSettingsCollection"]
                 if row["id"].lower() == routing["backendHttpSettings"]["id"].lower()]
    pool, = [row["properties"] for row in properties["backendAddressPools"]
             if row["id"].lower() == routing["backendAddressPool"]["id"].lower()]
    origin = readback["apim"]["properties"]["gatewayUrl"].lower().removeprefix("https://").removesuffix("/")
    require(FQDN.fullmatch(origin) and readback["apim"]["properties"]["gatewayUrl"].lower().startswith("https://")
            and routing["ruleType"] == "Basic" and pool["backendAddresses"] == [{"fqdn": origin}]
            and settings["protocol"] == "Https" and settings["port"] == 443
            and settings["hostName"] == origin and settings["sniName"] == origin
            and settings["validateSNI"] is True and settings["validateCertChainAndExpiry"] is True,
            "the approved edge listener must route privately to the exact APIM TLS hostname")


def verify_sse_route(route, row, hops, inventory_id):
    kinds = [hop["kind"] for hop in hops]
    require(kinds in (["api_management", "runtime"], ["application_gateway", "api_management", "runtime"]),
            "SSE requires an approved APIM path with no Front Door or unreviewed proxy")
    apim = row["apim"]
    apim_id = next(hop["resource_id"].lower() for hop in hops if hop["kind"] == "api_management")
    require(apim["id"].lower() == apim_id and inventory_id.startswith(apim_id + "/apis/")
            and apim["sku"]["name"] in {"Developer", "Basic", "BasicV2", "Standard", "StandardV2", "Premium", "PremiumV2"}
            and apim["properties"]["provisioningState"] == "Succeeded", "SSE requires the exact supported APIM service")
    require(row["policy_scope"].lower() == inventory_id, "policy evidence belongs to another operation")
    verify_policy(row["effective_policy_xml"])
    verify_loggers(route["effective_diagnostic_ids"], row["diagnostics"], apim_id, route["api_id"].lower())
    if kinds[0] == "application_gateway":
        require(apim["properties"]["publicNetworkAccess"] == "Disabled",
                "the employee edge path requires private APIM ingress")
        verify_application_gateway(route["edge"], hops, row)


def verify(binding, binding_digest, packet, now):
    start, end = timestamp(packet["starts_utc"]), timestamp(packet["ends_utc"])
    require(re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"]) and packet["run"] == binding["run"]
            and guid(packet["tenant_id"]) == guid(binding["tenant_id"])
            and packet["binding_sha256"] == binding_digest
            and packet["source_mode"] in {"fixture", "owner_projection"}
            and timedelta() < end - start <= timedelta(hours=4) and end <= now,
            "route evidence belongs to another tenant, run, digest or observation window")
    routes = index(binding["routes"], operation_id)
    evidence = index(packet["routes"], operation_id)
    require(0 < len(routes) <= 64 and routes.keys() == evidence.keys(),
            "read back the entire approved operation inventory")
    refs = set()
    verified, other = [], []
    edge_origins = {}
    for identity, route in routes.items():
        row = evidence[identity]
        modes = set(route["transports"])
        hops = [{"kind": hop["kind"], "resource_id": hop["resource_id"].lower()} for hop in route["hops"]]
        observed = [{"kind": hop["kind"], "resource_id": hop["resource_id"].lower()} for hop in row["hops"]]
        require(modes and modes <= MODES and len(modes) == len(route["transports"])
                and modes == set(row["transports"]) and len(modes) == len(row["transports"])
                and 2 <= len(hops) <= 5 and hops == observed and hops[-1]["kind"] == "runtime"
                and hops[-2] == {"kind": "api_management", "resource_id": identity.split("/apis/", 1)[0]}
                and all(RESOURCE_ID.fullmatch(hop["resource_id"]) for hop in hops)
                and len({hop["resource_id"] for hop in hops}) == len(hops)
                and isinstance(row["source_ref"], str) and row["source_ref"].strip()
                and row["source_ref"] not in refs and start <= timestamp(row["observed_utc"]) <= end,
                "transport or hop observation differs from its approved inventory or time window")
        refs.add(row["source_ref"])
        if modes.intersection(SSE_MODES):
            verify_sse_route(route, row, hops, identity)
            verified.append(identity)
            if hops[0]["kind"] == "application_gateway":
                edge_origins[identity] = row["apim"]["properties"]["gatewayUrl"].rstrip("/")
        else:
            other.append(identity)
    require(verified, "inventory contains no SSE operation to verify")
    return {"binding_sha256": binding_digest, "source_mode": packet["source_mode"],
            "run": binding["run"], "tenant_id": guid(binding["tenant_id"]),
            "starts_utc": start.isoformat(), "ends_utc": end.isoformat(),
            "sse_operations_with_verified_settings": sorted(verified), "other_operations_inventoried": sorted(other),
            "stream_delivery_verified": False, "independent_source_review_required": True,
            "azure_operations_performed": False} | ({"edge_apim_origins": edge_origins} if edge_origins else {})


def load_private(path):
    raw = bounded_file(path, 5 * 1024 * 1024, private=True)
    return unique_json(raw), sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binding", "packet"):
        parser.add_argument("--" + name, required=True, type=Path)
        parser.add_argument(f"--reviewed-{name}-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        binding, binding_digest = load_private(args.binding)
        packet, packet_digest = load_private(args.packet)
        require(binding_digest == args.reviewed_binding_sha256 and packet_digest == args.reviewed_packet_sha256,
                "input differs from reviewed digests")
        result = verify(binding, binding_digest, packet, utc())
        checkpoint_once(args.out, result | {"packet_sha256": packet_digest})
        print(args.out)
    except (AttributeError, KeyError, OSError, TypeError, ValueError, ElementTree.ParseError) as error:
        parser.exit(2, f"SSE configuration verification failed ({type(error).__name__}). Check the private evidence.\n")


if __name__ == "__main__":
    main()
