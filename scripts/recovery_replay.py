"""Rehearse dependency faults and regional routing locally with synthetic traffic."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import secrets
from sqlite3 import IntegrityError, OperationalError, connect
from threading import Barrier
from uuid import uuid4

import local_scenario
import regional_readiness_replay
import weighted_cutover_replay

NAMES = ("dependency-faults.json", "regional-model.json")
REGIONS = ("primary", "secondary")
SHARES = {"busy": 2, "peer": 1}
TOKEN_BUDGETS = {"busy": 12, "peer": 4}
AUDIT_QUEUE_LIMIT = 2


def regional_model():
    """Exercise fixed reservations and routing eligibility, with no Azure timing claims."""
    healthy = set(REGIONS)
    eligible = set(REGIONS)
    holds = {"suspended"}
    used = Counter()

    def request(product, subject):
        if subject in holds:
            return "suspended", None
        destination = next((region for region in REGIONS if region in healthy and region in eligible), None)
        if destination is None:
            return "no_eligible_origin", None
        if used[product] == SHARES[product]:
            return "throttled", None
        used[product] += 1
        return "routed", destination

    burst = [request("busy", "reader") for _ in range(3)]
    if burst != [("routed", "primary"), ("routed", "primary"), ("throttled", None)]:
        raise ValueError("busy product exceeded its reservation")
    healthy.remove("primary")
    if request("busy", "reader") != ("throttled", None) or request("peer", "reader") != ("routed", "secondary"):
        raise ValueError("regional failover reset a reservation or starved the peer")
    eligible.remove("secondary")
    if request("peer", "reader") != ("no_eligible_origin", None):
        raise ValueError("traffic escaped the eligible region list")
    healthy.add("primary")
    if request("busy", "suspended") != ("suspended", None) or request("peer", "reader") != ("throttled", None):
        raise ValueError("restoring the primary lost a hold or reset capacity")
    return {"model": "synthetic_in_process", "products": 2, "reservations_consumed": dict(used),
            "busy_throttled": True, "unrelated_product_served": True, "failover_destination": "secondary",
            "no_target_outside_eligible_regions": True, "rollback_preserved_hold": True,
            "rto_seconds": None, "rpo_seconds": None}


def concurrent_reservations(path):
    """Exercise independent regional workers against one transactional synthetic counter."""
    with closing(connect(path)) as connection:
        connection.execute("CREATE TABLE usage (request TEXT PRIMARY KEY, product TEXT, tokens INTEGER, active INTEGER)")

    def admit(region, product, request, tokens):
        if region not in REGIONS:
            return "ineligible_region"
        with closing(connect(path, timeout=5)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            prior = connection.execute("SELECT product, tokens FROM usage WHERE request = ?", (request,)).fetchone()
            if prior is not None:
                return "duplicate" if prior == (product, tokens) else "conflict"
            spent, active = connection.execute(
                "SELECT COALESCE(SUM(tokens), 0), COALESCE(SUM(active), 0) FROM usage WHERE product = ?",
                (product,),
            ).fetchone()
            if active >= SHARES[product]:
                return "concurrency_limit"
            if spent + tokens > TOKEN_BUDGETS[product]:
                return "token_limit"
            connection.execute("INSERT INTO usage VALUES (?, ?, ?, 1)", (request, product, tokens))
            return "admitted"

    # Synchronize independent workers before they compete for the same busy pool.
    attempts = 8
    barrier = Barrier(attempts + 1, timeout=5)

    def compete(region, product, request):
        barrier.wait()
        return request, admit(region, product, request, 4)

    regional_requests = {f"busy-{index}": REGIONS[index % len(REGIONS)] for index in range(attempts)}
    with ThreadPoolExecutor(max_workers=attempts + 1) as pool:
        busy = [pool.submit(compete, region, "busy", request) for request, region in regional_requests.items()]
        peer = pool.submit(compete, "secondary", "peer", "peer")
        busy_results = dict(future.result() for future in busy)
        peer_result = peer.result()[1]
    counts = Counter(busy_results.values())
    if counts != {"admitted": 2, "concurrency_limit": 6} or peer_result != "admitted":
        raise ValueError("regional workers exceeded busy concurrency or starved the peer")

    first = next(request for request, result in busy_results.items() if result == "admitted")
    retry_region = next(region for region in REGIONS if region != regional_requests[first])
    if (admit(retry_region, "busy", first, 4) != "duplicate"
            or admit(retry_region, "peer", first, 4) != "conflict"
            or admit("outside", "busy", "out-of-region", 4) != "ineligible_region"):
        raise ValueError("a retry, conflicting operation or ineligible worker acquired capacity")

    with closing(connect(path)) as connection, connection:
        connection.execute("UPDATE usage SET active = 0 WHERE product = ?", ("busy",))
    if (admit("secondary", "busy", "after-failover-1", 4) != "admitted"
            or admit("secondary", "busy", "after-failover-2", 4) != "token_limit"):
        raise ValueError("failover reset the cumulative token budget")
    with closing(connect(path)) as connection:
        spent = dict(connection.execute("SELECT product, SUM(tokens) FROM usage GROUP BY product"))
    if spent != TOKEN_BUDGETS:
        raise ValueError("accepted usage differs from the synthetic token budgets")
    return {"region_workers": list(REGIONS), "busy_burst_outcomes": dict(counts), "peer_outcome": peer_result,
            "cross_region_retry_charged_again": False, "conflicting_retry_admitted": False,
            "ineligible_region_admitted": False, "secondary_token_limit_enforced": True,
            "tokens_reserved": spent}


def records_faults(work):
    from lifecycle_replay import request
    from services.records.app import Decisions, create_app
    from services.shared.entra import SigningKeysUnavailable, Unauthorized

    allowed, denied = str(uuid4()), str(uuid4())
    decisions = Decisions(work / "decisions.sqlite3")
    fault = None

    def verify(_):
        if fault == "identity":
            raise SigningKeysUnavailable()
        if fault == "authorization":
            raise Unauthorized()
        return allowed, {}

    def suspension(*_):
        if fault == "policy":
            raise ValueError("simulated policy read failure")
        return False

    def app(store):
        return create_app(verify, allowed, denied, store, secrets.token_urlsafe(32), suspended=suspension)

    outcomes = {}
    handler = app(decisions)
    for fault, expected in (("identity", 503), ("authorization", 401), ("policy", 503)):
        status, body = request(handler, "/records/R", "synthetic")
        if status != expected or "record" in body:
            raise ValueError(f"{fault} fixture released data or returned the wrong status")
        outcomes[fault] = status

    class UnavailableAudit:
        def append(self, *_):
            raise OperationalError("simulated audit write failure")

    fault = None
    status, body = request(app(UnavailableAudit()), "/records/R", "synthetic")
    if status != 503 or body != {"error": "audit_unavailable"}:
        raise ValueError("audit write failure did not close the record route")
    outcomes["audit"] = status
    status, body = request(handler, "/records/R", "synthetic")
    if status != 200 or "record" not in body or decisions.counts() != {"attempted": 4, "completed": 1}:
        raise ValueError("recovering dependencies did not restore the authorized read")
    return {"fault_http": outcomes, "restored_http": status, "decisions": decisions.counts()}


def write_fault(work):
    from write_replay import replay
    from services.records.approved_write import ACTION, DESTINATION, ApprovalStore, Intent

    store = ApprovalStore(work / "write-fault.sqlite3")
    actor, client, operation, approver = (str(uuid4()) for _ in range(4))
    intent = Intent.from_request(actor, client, {"operation_id": operation, "action": ACTION,
                                                 "destination": DESTINATION, "arguments": {"status": "reviewed"}})
    nonce = store.approve(intent, approver, 60)
    with store.transaction(write=True) as connection:
        connection.execute("CREATE TRIGGER fail_commit BEFORE INSERT ON committed_writes "
                           "BEGIN SELECT RAISE(ABORT, 'fixture ledger unavailable'); END")
    try:
        store.execute(intent, nonce)
    except IntegrityError as error:
        if str(error) != "fixture ledger unavailable":
            raise
    else:
        raise ValueError("write succeeded without a durable transaction receipt")
    if store.evidence() != {"commits": 0, "record_status": "unreviewed"}:
        raise ValueError("failed write left non-transactional state")
    with store.transaction(write=True) as connection:
        connection.execute("DROP TRIGGER fail_commit")
    first = store.execute(intent, nonce)
    if store.execute(intent, nonce) != first or store.evidence() != {"commits": 1, "record_status": "reviewed"}:
        raise ValueError("recovered write did not commit exactly once")
    return {"failed_ledger_write_rolled_back": True, "recovered_commits": 1,
            "response_loss_replay": replay(work / "response-loss.sqlite3")}


def audit_outbox_fault(work):
    from services.records.approved_write import ACTION, DESTINATION, ApprovalStore, AuditQueueFull, Intent

    path = work / "audit-outbox.sqlite3"
    store = ApprovalStore(path, audit_queue_limit=AUDIT_QUEUE_LIMIT)
    actor, client, approver = (str(uuid4()) for _ in range(3))
    intents = [Intent(actor, client, str(uuid4()), ACTION, DESTINATION, status)
               for status in ("reviewed", "ready", "reviewed")]
    approved = [(intent, store.approve(intent, approver, 60)) for intent in intents]
    with store.transaction(write=True) as connection:
        connection.execute("CREATE TRIGGER fail_outbox BEFORE INSERT ON write_audit_outbox "
                           "BEGIN SELECT RAISE(ABORT, 'outbox unavailable'); END")
    try:
        store.execute(*approved[0])
    except IntegrityError as error:
        if str(error) != "outbox unavailable":
            raise
    else:
        raise ValueError("write committed without a durable audit event")
    if store.evidence() != {"commits": 0, "record_status": "unreviewed"}:
        raise ValueError("outbox write failure did not roll back the record and receipt")
    with store.transaction(write=True) as connection:
        connection.execute("DROP TRIGGER fail_outbox")
    first = [store.execute(*args) for args in approved[:2]]

    def expect_full(current):
        try:
            current.execute(*approved[2])
        except AuditQueueFull:
            if current.evidence() == {"commits": 2, "record_status": "ready"}:
                return
        raise ValueError("queue saturation did not prevent a new commit")

    expect_full(store)
    if store.execute(*approved[0]) != first[0]:
        raise ValueError("queue saturation changed an existing write receipt")

    sink = work / "audit-sink.sqlite3"
    with closing(connect(sink)) as connection:
        connection.execute("CREATE TABLE audit (receipt TEXT PRIMARY KEY, operation TEXT, action TEXT, committed_at REAL)")

    def send(event):
        with closing(connect(sink)) as connection, connection:
            connection.execute("INSERT OR IGNORE INTO audit VALUES (?, ?, ?, ?)", event)
            observed = connection.execute("SELECT * FROM audit WHERE receipt = ?", (event.receipt_id,)).fetchone()
            if observed != tuple(event):
                raise ValueError("audit retry changed the original receipt payload")
        return event.receipt_id

    def lose_ack(event):
        send(event)
        raise ConnectionError("synthetic acknowledgement loss")

    try:
        store.deliver_pending_audit(lose_ack)
    except ConnectionError:
        pass
    else:
        raise ValueError("synthetic audit acknowledgement loss was not exercised")
    restarted = ApprovalStore(path, audit_queue_limit=AUDIT_QUEUE_LIMIT)
    expect_full(restarted)
    if restarted.deliver_pending_audit(send) != 2:
        raise ValueError("audit recovery did not deliver both pending events")
    last = restarted.execute(*approved[2])
    if restarted.deliver_pending_audit(send) != 1 or restarted.deliver_pending_audit(send) != 0:
        raise ValueError("audit recovery did not drain exactly one newly admitted event")
    with closing(connect(sink)) as connection:
        events = connection.execute("SELECT receipt, operation, action FROM audit ORDER BY rowid").fetchall()
    if (events != [(receipt, intent.operation_id, ACTION) for receipt, intent in zip(first + [last], intents, strict=True)]
            or restarted.evidence() != {"commits": 3, "record_status": "reviewed"}):
        raise ValueError("recovered events differ from the exact committed operations")
    return {"queue_limit": AUDIT_QUEUE_LIMIT, "outbox_failure_rolled_back": True,
            "queue_saturation_refused": True, "lost_ack_recovered": True, "committed_writes": len(intents),
            "delivered_unique_events": len(events), "pending_events": 0}


def policy_lease_fault(work):
    from demo import post, serve
    from services.records.approved_write import ACTION, DESTINATION, ApprovalDenied, ApprovalStore, Intent, WritePolicyUnavailable

    now = 1000
    path = work / "write-policy.sqlite3"
    store = ApprovalStore(path, clock=lambda: now, require_write_policy=True)
    actor, client, approver = (str(uuid4()) for _ in range(3))
    token = secrets.token_urlsafe(32)
    requests = []
    for status in ("reviewed", "ready"):
        intent = Intent(actor, client, str(uuid4()), ACTION, DESTINATION, status)
        requests.append({"intent": {"action": ACTION, "destination": DESTINATION, "operation_id": intent.operation_id,
                                    "arguments": {"status": status}}, "approval": store.approve(intent, approver, 60)})

    def invoke(bearer, request):
        if bearer != token:
            return 401, {"error": "unauthenticated"}
        try:
            intent = Intent.from_request(actor, client, request["intent"])
            return 200, {"receipt": store.execute(intent, request["approval"])}
        except WritePolicyUnavailable:
            return 503, {"error": "write_policy_unavailable"}
        except ApprovalDenied:
            return 403, {"error": "approval_denied"}

    statuses = {}

    def check(label, request, expected):
        status, response = post(port, token, request)
        if status != expected or (("receipt" in response) != (status == 200)):
            raise ValueError(f"unexpected policy lease outcome for {label}")
        statuses[label] = status
        return response

    with serve(invoke) as port:
        check("missing_policy", requests[0], 503)
        revision = store.set_write_policy(expected_revision=0, lifetime=2, allow_writes=True)
        original = check("fresh_policy", requests[0], 200)
        now += 2
        check("expired_policy_new_operation", requests[1], 503)
        check("expired_policy_prior_receipt", requests[0], 503)
        # Reopen the store to verify that a separate receiver enforces the same policy.
        store = ApprovalStore(path, clock=lambda: now, require_write_policy=True)
        revision = store.set_write_policy(expected_revision=revision, lifetime=5, allow_writes=False)
        try:
            store.set_write_policy(expected_revision=revision - 1, lifetime=5, allow_writes=True)
        except ValueError as error:
            if str(error) != "write policy revision changed":
                raise
        else:
            raise ValueError("stale policy publication replaced the current suspension")
        check("current_policy_holds_writes", requests[1], 403)
        if store.evidence() != {"commits": 1, "record_status": "reviewed"}:
            raise ValueError("a missing, expired or held policy allowed a record change")
        store.set_write_policy(expected_revision=revision, lifetime=5, allow_writes=True)
        check("current_allow_restored", requests[1], 200)
        if check("original_receipt_restored", requests[0], 200) != original:
            raise ValueError("policy restoration changed the original committed write receipt")
    if store.evidence() != {"commits": 2, "record_status": "ready"}:
        raise ValueError("policy lease rehearsal changed the number of expected writes")
    return {"http": statuses, "committed_writes": 2, "duplicate_commits": 0, "stale_policy_refused": True}


def stream_fault():
    from services.transport_mcp.app import timed_response

    nonce = secrets.token_hex(16)
    first_id, second_id = secrets.token_hex(16), secrets.token_hex(16)
    interrupted = timed_response(first_id, nonce, 0)
    progress = next(interrupted)
    interrupted.close()
    if b"notifications/progress" not in progress or next(interrupted, None) is not None:
        raise ValueError("fixture interruption did not terminate the first response")
    frames = list(timed_response(second_id, nonce, 0))
    last = json.loads(frames[-1].removeprefix(b"data: "))
    if (not any(frame.startswith(b": heartbeat") for frame in frames)
            or last["id"] != second_id or last["result"]["structuredContent"]["nonce"] != nonce):
        raise ValueError("fixture reconnect could not complete a fresh response")
    return {"cancelled_before_result": True, "fresh_request_completed": True, "prior_request_reused": False,
            "transport": "local_generator"}


def main(argv):
    def prepare(args):
        approved = local_scenario.plan(args.run, args.expires_at, "recovery", ("dependency-faults", "regional-model"),
                                       eligible_regions=list(REGIONS), product_reservations=SHARES,
                                       product_token_budgets=TOKEN_BUDGETS,
                                       readiness_product_regions=regional_readiness_replay.ELIGIBLE,
                                       secondary_cutover_weights=weighted_cutover_replay.WEIGHTS,
                                       audit_queue_limit=AUDIT_QUEUE_LIMIT)

        def faults(work):
            records = records_faults(work)
            return {"records": records, "writes": write_fault(work), "stream": stream_fault(),
                    "audit_outbox": audit_outbox_fault(work), "write_policy_lease": policy_lease_fault(work)}

        def regional(work):
            return regional_model() | {"concurrent_reservations": concurrent_reservations(work / "quota.sqlite3"),
                                       "dependency_readiness": regional_readiness_replay.rehearse(),
                                       "weighted_cutover": weighted_cutover_replay.rehearse(work / "cutover.sqlite3")}

        return approved, tuple(zip(NAMES, (faults, regional), strict=True))

    return local_scenario.main(argv, scenario="recovery", names=NAMES, prepare=prepare)
