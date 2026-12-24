"""Exercise a stable loopback endpoint over weighted routing and a shared write ledger."""

from contextlib import ExitStack
from hashlib import sha256
from itertools import count
import secrets
import sys
from uuid import uuid4

from demo import ROOT, post, serve

sys.path.insert(0, str(ROOT))
from services.records.approved_write import ACTION, DESTINATION, ApprovalStore, Intent

AUDIENCE = "synthetic-platform-api"
WEIGHTS = {"baseline": 0, "canary": 25, "rollback": 0}


def bucket(session):
    return int.from_bytes(sha256(session.encode()).digest()[:4], "big") % 100


def rehearse(path):
    subject, suspended, ungranted, client, approver = (str(uuid4()) for _ in range(5))
    tokens = {alias: secrets.token_urlsafe() for alias in ("writer", "held", "ungranted", "wrong_audience")}
    principals = {tokens["writer"]: (subject, client, AUDIENCE), tokens["held"]: (suspended, client, AUDIENCE),
                  tokens["ungranted"]: (ungranted, client, AUDIENCE),
                  tokens["wrong_audience"]: (subject, client, "another-synthetic-api")}
    grants = {subject, suspended}
    holds = set()
    phases = {}
    phase = "baseline"
    names = ("primary", "secondary")
    stores = {region: ApprovalStore(path) for region in names}
    operation = {"operation_id": str(uuid4()), "action": ACTION, "destination": DESTINATION,
                 "arguments": {"status": "reviewed"}}
    intent = Intent.from_request(subject, client, operation)
    nonce = stores["primary"].approve(intent, approver, 60)

    candidates = count()
    canary_session = next(f"session-{i}" for i in candidates if bucket(f"session-{i}") < WEIGHTS["canary"])
    retained_session = next(f"session-{i}" for i in candidates if bucket(f"session-{i}") >= WEIGHTS["canary"])
    sessions = {canary_session: subject, retained_session: subject, "held-session": suspended}

    def denial(token, body):
        actor, _, audience = principals.get(token, (None, None, None))
        if audience != AUDIENCE:
            return 401, {"error": "invalid_audience"}
        if actor in holds or actor not in grants:
            return 403, {"error": "suspended" if actor in holds else "missing_grant"}
        if sessions.get(body["session"]) != actor:
            return 403, {"error": "session_mismatch"}
        return None

    def backend(region, token, body):
        refused = denial(token, body)
        if refused is not None:
            return refused
        actor, caller, _ = principals[token]
        store = stores[region]
        response = {"region": region}
        if "intent" in body:
            operation_intent = Intent.from_request(actor, caller, body["intent"])
            response["receipt"] = store.execute(operation_intent, body["approval"])
        return 200, response | {"record_status": store.evidence()["record_status"]}

    def entry(token, body):
        refused = denial(token, body)
        if refused is not None:
            return refused
        selected = "secondary" if bucket(body["session"]) < WEIGHTS[phase] else "primary"
        return post(origins[selected], token, body)

    def check(port, alias, body, status, **expected):
        actual_status, actual = post(port, tokens[alias], body)
        if actual_status != status or any(actual[field] != value for field, value in expected.items()):
            raise ValueError(f"unexpected {phase} cutover outcome for {alias}")
        return actual

    with ExitStack() as stack:
        origins = {region: stack.enter_context(serve(lambda token, body, region=region: backend(region, token, body)))
                   for region in names}
        edge = stack.enter_context(serve(entry))
        original_receipt = None
        for phase, selected in (("baseline", "primary"), ("canary", "secondary"), ("rollback", "primary")):
            if phase == "canary":
                holds.add(suspended)
            written = check(edge, "writer", {"session": canary_session, "intent": operation, "approval": nonce},
                            200, region=selected, record_status="reviewed")
            if original_receipt is None:
                original_receipt = written["receipt"]
            if written["receipt"] != original_receipt:
                raise ValueError("cutover replay changed the durable write receipt")
            check(edge, "writer", {"session": retained_session}, 200, region="primary", record_status="reviewed")
            check(edge, "wrong_audience", {"session": canary_session}, 401, error="invalid_audience")
            check(edge, "ungranted", {"session": canary_session}, 403, error="missing_grant")
            check(edge, "writer", {"session": "held-session"}, 403, error="session_mismatch")
            if phase == "baseline":
                check(edge, "held", {"session": "held-session"}, 200, region="primary")
            else:
                for port in (edge, *origins.values()):
                    check(port, "held", {"session": "held-session"}, 403, error="suspended")
            phases[phase] = {"secondary_weight_percent": WEIGHTS[phase], "canary_session_region": written["region"],
                             "retained_session_region": "primary", "wrong_audience_http": 401,
                             "missing_grant_http": 403, "hold_verified_on_all_paths": phase != "baseline"}

    if any(store.evidence() != {"commits": 1, "record_status": "reviewed"} for store in stores.values()):
        raise ValueError("cutover and rollback did not preserve the committed record")
    return {"transport": "loopback_http", "stable_client_endpoint": True, "phases": phases,
            "commits": 1, "duplicate_commits": 0, "blocks_lost": 0, "rto_seconds": None, "rpo_seconds": None}
