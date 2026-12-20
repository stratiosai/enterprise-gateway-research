"""Replay exact approval, lost response and idempotency over disposable loopback HTTP."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import RemoteDisconnected
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Event
from uuid import uuid4

from demo import ROOT, post, serve

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from services.records.approved_write import ACTION, DESTINATION, AlreadyCommitted, ApprovalDenied, ApprovalStore, Intent


def replay(path, *, stores=None, scope="local_loopback", recoverable=(sqlite3.Error,)):
    now = [1_000.0]

    def clock():
        return now[0]

    if stores is None:
        store = ApprovalStore(path, clock=clock)
        backends = (store, store)
    else:
        backends = stores(clock)
        store = backends[0]
    subject, other, client, different_client, approver = (str(uuid4()) for _ in range(5))
    token, other_user_token, other_client_token = (secrets.token_urlsafe() for _ in range(3))
    principals = {token: (subject, client), other_user_token: (other, client),
                  other_client_token: (subject, different_client)}
    drop = Event()
    checked = {}

    def handle(backend, bearer, supplied):
        principal = principals.get(bearer)
        if principal is None:
            return 401, {"error": "unauthenticated"}
        if not isinstance(supplied, dict) or set(supplied) != {"intent", "approval"}:
            return 400, {"error": "invalid_request"}
        try:
            approved = Intent.from_request(*principal, supplied["intent"])
            receipt = backend.execute(approved, supplied["approval"])
        except ApprovalDenied:
            return 403, {"error": "approval_denied"}
        except AlreadyCommitted:
            return 409, {"error": "already_committed"}
        except (ValueError, TypeError, AttributeError):
            return 400, {"error": "invalid_request"}
        except recoverable:
            return 503, {"error": "write_unavailable"}
        if drop.is_set():
            drop.clear()
            return None
        return 200, {"receipt": receipt}

    intent = {"operation_id": str(uuid4()), "action": ACTION, "destination": DESTINATION,
              "arguments": {"status": "reviewed"}}
    approved = Intent.from_request(subject, client, intent)
    nonce = store.approve(approved, approver, 60)
    request = {"intent": intent, "approval": nonce}
    mutated = {"intent": intent | {"arguments": {"status": "ready"}}, "approval": nonce}
    expired = intent | {"operation_id": str(uuid4())}
    expired_nonce = store.approve(Intent.from_request(subject, client, expired), approver, 1)
    now[0] += 2

    with ExitStack() as stack:
        port, peer = [
            stack.enter_context(serve(lambda token, supplied, backend=backend: handle(backend, token, supplied),
                                      threaded=True))
            for backend in backends
        ]
        for label, bearer, body, expected in (
            ("unauthenticated_denied", "invalid", request, 401),
            ("different_subject_denied", other_user_token, request, 403),
            ("different_client_denied", other_client_token, request, 403),
            ("mutation_denied", token, mutated, 403),
            ("destination_denied", token, request | {"intent": intent | {"destination": "synthetic:records:other"}}, 400),
            ("action_denied", token, request | {"intent": intent | {"action": "unapproved_action"}}, 400),
            ("operation_denied", token, request | {"intent": intent | {"operation_id": str(uuid4())}}, 403),
            ("unknown_nonce_denied", token, request | {"approval": str(uuid4())}, 403),
            ("expired_denied", token, {"intent": expired, "approval": expired_nonce}, 403),
        ):
            code, _ = post(port, bearer, body)
            if code != expected:
                raise RuntimeError(f"{label} returned HTTP {code} instead of {expected}")
            checked[label] = True
        if store.evidence()["commits"] != 0:
            raise RuntimeError("a refused request committed before the positive case")

        drop.set()
        try:
            post(port, token, request)
        except RemoteDisconnected:
            checked["response_lost_after_commit"] = store.evidence()["commits"] == 1
        else:
            raise RuntimeError("loss of the successful response was not simulated")
        if not checked["response_lost_after_commit"]:
            raise RuntimeError("the operation did not commit before the connection closed")

        original_receipt = store.committed_receipt(intent["operation_id"])
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda route: post(route, token, request), (peer, port, peer, port)))
        if not original_receipt or any(code != 200 or body["receipt"] != original_receipt for code, body in results):
            raise RuntimeError("concurrent replays did not all return the original receipt")
        checked["replay_safe"] = True
        duplicate = store.approve(approved, approver, 60)
        if post(peer, token, request | {"approval": duplicate})[0] != 409:
            raise RuntimeError("a new approval repeated the same business operation")
        checked["duplicate_key_denied"] = True

        now[0] += 61
        status, completed = post(peer, token, request)
        if status != 200 or completed["receipt"] != original_receipt:
            raise RuntimeError("the same completed operation could not be reconciled after expiry")
        checked["completed_receipt_retrievable"] = True

    proof = store.evidence()
    if proof != {"commits": 1, "record_status": "reviewed"} or backends[1].evidence() != proof:
        raise RuntimeError("unexpected durable write count or final status")
    return {"scope": scope, "cloud_evidence": False, "http_listeners": 2, **proof, **checked}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azurite-table", type=Path, help="path to a local Azurite Table executable")
    args = parser.parse_args()
    run = "local-write-" + uuid4().hex
    with TemporaryDirectory(prefix="gateway-write-") as work:
        if args.azurite_table:
            from write_azurite import replay_azurite
            proof = replay_azurite(args.azurite_table.resolve(strict=True), Path(work), replay)
        else:
            proof = replay(Path(work) / "approvals.sqlite3")
    destination = ROOT / "evidence" / run
    destination.mkdir(parents=True, mode=0o700)
    receipt = destination / "write-replay.json"
    receipt.write_text(json.dumps({"run": run, **proof}, indent=2) + "\n")
    print(receipt.relative_to(ROOT))


if __name__ == "__main__":
    main()
