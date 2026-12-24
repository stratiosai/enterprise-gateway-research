"""Run the Azure Tables SDK against a disposable loopback Azurite process."""
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from secrets import token_bytes
import signal
import socket
import subprocess
import time
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

from azure.core import MatchConditions
from azure.core.credentials import AzureNamedKeyCredential
from azure.core.exceptions import AzureError
from azure.data.tables import TableClient, TableTransactionError

from services.records.approved_write import ACTION, DESTINATION, AlreadyCommitted, ApprovalDenied, Intent, WritePolicyUnavailable
from services.records.table_write import TableApprovalStore, WriteContention


@contextmanager
def emulator(binary, work):
    account = "writefixture"
    key = b64encode(token_bytes(32)).decode("ascii")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    environment = os.environ | {"AZURITE_ACCOUNTS": f"{account}:{key}"}
    with (work / "emulator.log").open("wb") as log:
        server = subprocess.Popen(
            [str(binary), "--tableHost", "127.0.0.1", "--tablePort", str(port),
             "--location", str(work), "--disableTelemetry", "--disableProductStyleUrl", "--silent"],
            cwd=work, env=environment, stdout=log, stderr=log,
        )
        try:
            for _ in range(50):
                if server.poll() is not None:
                    raise RuntimeError("the Azurite Table process exited before startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Azurite Table did not bind the loopback port")
            yield f"http://127.0.0.1:{port}/{account}", AzureNamedKeyCredential(account, key)
        finally:
            server.send_signal(signal.SIGINT)
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
                raise RuntimeError("the Azurite process did not shut down gracefully")


def verify_conflict_rolls_back(client):
    store = TableApprovalStore(client, "eg-" + uuid4().hex[:12])
    store.initialize()
    stale = client.get_entity(store.run, "record").metadata["etag"]
    # Force the record version to advance without changing the business state.
    client.update_entity(store.entity("record", Status="unreviewed", Commits=0, VersionMarker="new"))
    actions = [
        ("create", store.entity("stale-test-receipt", ReceiptId=str(uuid4()))),
        ("update", store.entity("record", Status="reviewed", Commits=1),
         {"etag": stale, "match_condition": MatchConditions.IfNotModified}),
    ]
    try:
        client.submit_transaction(actions)
    except TableTransactionError as error:
        if error.status_code != 412:
            raise
    else:
        raise RuntimeError("stale transaction did not report a version conflict")
    if store.find("stale-test-receipt") is not None or store.evidence() != {"commits": 0, "record_status": "unreviewed"}:
        raise RuntimeError("a rejected transaction persisted part of the synthetic write")


def verify_competing_approvals(primary, peer):
    run = "eg-" + uuid4().hex[:12]
    first, second = TableApprovalStore(primary, run), TableApprovalStore(peer, run)
    first.initialize()
    user, caller, operation, approver = (str(uuid4()) for _ in range(4))
    intent = Intent(user, caller, operation, ACTION, DESTINATION, "reviewed")
    approvals = (first.approve(intent, approver, 60), second.approve(intent, approver, 60))
    ready = Barrier(2, timeout=3)

    def at_commit(submit):
        def compete(actions):
            ready.wait()
            return submit(actions)
        return compete

    def execute(store, nonce):
        try:
            return store.execute(intent, nonce)
        except AlreadyCommitted:
            return None

    with (
        patch.object(primary, "submit_transaction", side_effect=at_commit(primary.submit_transaction)),
        patch.object(peer, "submit_transaction", side_effect=at_commit(peer.submit_transaction)),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        attempts = [pool.submit(execute, store, nonce)
                    for store, nonce in zip((first, second), approvals, strict=True)]
        receipts = [attempt.result() for attempt in attempts]
    winners = [idx for idx, receipt in enumerate(receipts) if receipt is not None]
    if len(winners) != 1 or second.evidence() != {"commits": 1, "record_status": "reviewed"}:
        raise RuntimeError("competing approvals did not produce exactly one commit")
    winner, = winners
    if second.execute(intent, approvals[winner]) != receipts[winner]:
        raise RuntimeError("peer did not return the original receipt for the winning approval")
    return run, operation, receipts[winner]


def verify_policy_change_blocks_commit(primary, peer):
    now = 1000.0
    run = "eg-" + uuid4().hex[:12]
    writer = TableApprovalStore(primary, run, clock=lambda: now, require_write_policy=True)
    operator = TableApprovalStore(peer, run, clock=lambda: now, require_write_policy=True)
    writer.initialize()
    subject, caller, operation, approver = (str(uuid4()) for _ in range(4))
    intent = Intent(subject, caller, operation, ACTION, DESTINATION, "reviewed")
    nonce = writer.approve(intent, approver, 60)
    try:
        writer.execute(intent, nonce)
    except WritePolicyUnavailable:
        pass
    else:
        raise RuntimeError("a missing policy did not stop the approved write")

    revision = operator.set_write_policy(expected_revision=0, lifetime=5, allow_writes=True)
    submit = primary.submit_transaction
    conflicts = []

    def change_policy_before_apply(actions):
        operator.set_write_policy(expected_revision=revision, lifetime=5, allow_writes=False)
        try:
            return submit(actions)
        except TableTransactionError as error:
            conflicts.append(error.status_code)
            raise

    with patch.object(primary, "submit_transaction", side_effect=change_policy_before_apply):
        try:
            writer.execute(intent, nonce)
        except ApprovalDenied:
            pass
        else:
            raise RuntimeError("a policy change did not stop the in-flight approved write")
    if (conflicts != [412] or writer.committed_receipt(operation) is not None
            or writer.evidence() != {"commits": 0, "record_status": "unreviewed"}):
        raise RuntimeError("the conditional write did not roll back cleanly after the concurrent suspension")

    operator.set_write_policy(expected_revision=revision + 1, lifetime=2, allow_writes=True)
    receipt = writer.execute(intent, nonce)
    now += 2
    try:
        operator.execute(intent, nonce)
    except WritePolicyUnavailable:
        pass
    else:
        raise RuntimeError("an expired policy released the previous receipt")
    operator.set_write_policy(expected_revision=revision + 2, lifetime=5, allow_writes=True)
    if operator.execute(intent, nonce) != receipt or operator.evidence() != {"commits": 1, "record_status": "reviewed"}:
        raise RuntimeError("restoring the policy did not recover exactly the original receipt")
    return {"stale_write_transaction_http": conflicts[0], "suspended_attempt_commits": 0,
            "expired_policy_refused_receipt": True, "restored_commits": 1}


def replay_azurite(binary, work, replay):
    settings = {"retry_total": 0, "connection_timeout": 3, "read_timeout": 3}
    with emulator(binary, work) as (endpoint, credential):
        with (
            TableClient(endpoint, "WriteFixture", credential=credential, **settings) as primary,
            TableClient(endpoint, "WriteFixture", credential=credential, **settings) as peer,
        ):
            primary.create_table()
            run = "eg-" + uuid4().hex[:12]

            def stores(clock):
                writer = TableApprovalStore(primary, run, clock=clock)
                writer.initialize()
                return writer, TableApprovalStore(peer, run, clock=clock)

            proof = replay(None, stores=stores, scope="local_azurite", recoverable=(AzureError, WriteContention))
            verify_conflict_rolls_back(primary)
            competing_run, operation, receipt = verify_competing_approvals(primary, peer)
            policy = verify_policy_change_blocks_commit(primary, peer)
    with emulator(binary, work) as (endpoint, credential):
        with TableClient(endpoint, "WriteFixture", credential=credential, **settings) as reopened:
            expected = {"commits": 1, "record_status": "reviewed"}
            if (TableApprovalStore(reopened, run).evidence() != expected
                    or TableApprovalStore(reopened, competing_run).committed_receipt(operation) != receipt):
                raise RuntimeError("the emulator restart did not preserve the mutation and receipt")
    return proof | {"table_version_conflict_rolled_back": True, "competing_approvals_committed_once": True,
                    "emulator_restart_preserved_commit": True, "emulator_exited": True, "shared_write_policy": policy}
