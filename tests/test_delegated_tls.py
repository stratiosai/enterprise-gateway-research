"""Run the real Catalog and Records handlers against signed fixtures over loopback TLS."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import partial
import http.client
from ipaddress import ip_address
import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4
from wsgiref.simple_server import WSGIRequestHandler, make_server

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from services.catalog_mcp.app import RecordsClient, create_app
from services.records.app import Decisions, create_app as create_records
from services.shared.entra import DelegatedTokens, GatewayTokens


class QuietRequests(WSGIRequestHandler):
    def log_message(self, *_):
        pass


class DelegatedTLSReplayTest(unittest.TestCase):
    def test_catalog_and_records_enforce_their_own_audience_over_tls(self):
        tenant, catalog, records, caller, gateway, principal, user_a, user_b = [str(uuid4()) for _ in range(8)]
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"

        def token(subject, audience, client, **claims):
            standard = {"oid": subject, "tid": tenant, "aud": audience, "azp": client, "iss": issuer, "sub": subject,
                        "ver": "2.0", "iat": now, "nbf": now, "exp": now + timedelta(minutes=3)}
            return jwt.encode(standard | claims, signing_key, algorithm="RS256", headers={"kid": "local-issuer"})

        inbound = DelegatedTokens(tenant, catalog, caller, "Catalog.Invoke")
        downstream = DelegatedTokens(tenant, records, catalog, "Records.Read")
        workload = GatewayTokens(tenant, catalog, gateway, principal)
        issuer_keys = Mock()
        issuer_keys.get_signing_key_from_jwt.return_value = signing_key.public_key()
        inbound.keys = downstream.keys = workload.keys = issuer_keys

        catalog_claims = {"scp": "Catalog.Invoke", "roles": ["Lab.Caller"]}
        catalog_a, catalog_b = (token(user, catalog, caller, **catalog_claims) for user in (user_a, user_b))
        records_a, records_b = (token(user, records, catalog, scp="Records.Read") for user in (user_a, user_b))
        gateway_token = token(principal, catalog, gateway, roles=["Gateway.Forward"], idtyp="app")
        attempts = {catalog_a: records_a, catalog_b: records_b}
        scope = f"api://{records}/Records.Read"

        def exchange(*, user_assertion, scopes):
            self.assertEqual(scopes, [scope])
            self.assertIn(user_assertion, attempts)
            return {"access_token": attempts[user_assertion]}

        identity = Mock()
        identity.acquire_token_on_behalf_of.side_effect = exchange
        work = Path(self.enterContext(TemporaryDirectory()))
        decisions = Decisions(work / "records.sqlite3")
        tls, trust = self.tls_contexts(work, now)
        operator = uuid4().hex
        revoked = set()
        records_app = create_records(downstream.verify, user_a, user_b, decisions, operator,
                                     suspended=lambda subject, _tool: subject in revoked)
        records_port = self.serve(records_app, tls)
        backend = RecordsClient(f"https://127.0.0.1:{records_port}", identity, scope)
        catalog_port = self.serve(create_app(inbound.verify_with_client, backend.read, verify_gateway=workload.verify), tls)
        connect = partial(http.client.HTTPSConnection, context=trust)
        approvals = {"Authorization": f"Bearer {catalog_a}",
                     "X-Catalog-Gateway-Authorization": f"Bearer {gateway_token}", "Content-Type": "application/json"}
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "read_record", "arguments": {"record_id": "R"}}}
        with patch("services.catalog_mcp.app.HTTPSConnection", new=connect):
            listings = []
            for assertion in (catalog_a, catalog_b):
                status, body = self.request(connect, catalog_port, "/mcp",
                                            approvals | {"Authorization": f"Bearer {assertion}"},
                                            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                self.assertEqual(status, 200)
                listings.append(body["result"]["tools"])
            self.assertEqual(listings[0], listings[1])
            self.assertEqual([row["name"] for row in listings[0]], ["read_record"])
            identity.acquire_token_on_behalf_of.assert_not_called()
            for subject, assertion, allowed in (("A", catalog_a, True), ("B", catalog_b, False)):
                with self.subTest(subject=subject):
                    status, body = self.request(connect, catalog_port, "/mcp",
                                                approvals | {"Authorization": f"Bearer {assertion}"}, message)
                    self.assertEqual(status, 200)
                    self.assertEqual(body["result"].get("isError", False), not allowed)
                    if allowed:
                        self.assertEqual(json.loads(body["result"]["content"][0]["text"])["id"], "R")
                    else:
                        self.assertEqual(body["result"]["content"][0]["text"], "Record access denied.")
            with decisions.transaction() as ledger:
                self.assertEqual(ledger.execute("SELECT subject, outcome FROM decisions ORDER BY sequence").fetchall(),
                                 [("A", "allow"), ("B", "deny_record_acl")])

            for assertion, expected in (
                (token(user_a, records, caller, **catalog_claims), 401),
                (token(user_a, catalog, caller, roles=["Lab.Caller"]), 403),
                (token(user_a, catalog, caller, **catalog_claims, exp=now - timedelta(seconds=1)), 401),
            ):
                status, _ = self.request(connect, catalog_port, "/mcp",
                                         approvals | {"Authorization": f"Bearer {assertion}"}, message)
                self.assertEqual(status, expected)
            status, _ = self.request(connect, catalog_port, "/mcp",
                                     approvals | {"X-Catalog-Gateway-Authorization": ""}, message)
            self.assertEqual(status, 403)
            _, body = self.request(connect, catalog_port, "/mcp",
                                   approvals, message | {"params": {"name": "unapproved", "arguments": {}}})
            self.assertEqual(body["error"]["code"], -32602)
            self.assertEqual(identity.acquire_token_on_behalf_of.call_count, 2)

            for refused_exchange in (catalog_a, "invalid header value", ["unexpected"], ""):
                attempts[catalog_a] = refused_exchange
                status, body = self.request(connect, catalog_port, "/mcp", approvals, message)
                self.assertEqual(status, 200)
                self.assertEqual(body["result"]["content"][0]["text"], "Record service unavailable.")
            self.assertEqual(decisions.counts(), {"attempted": 2, "completed": 1})

            for bearer, expected in ((catalog_a, 401), (gateway_token, 401),
                                     (token(user_a, records, caller, scp="Records.Read"), 403)):
                status, body = self.request(connect, records_port, "/records/R", {"Authorization": f"Bearer {bearer}"})
                self.assertEqual(status, expected)
                self.assertNotIn("record", body)
            status, count = self.request(connect, records_port, "/_audit/counts",
                                         {"Authorization": f"Bearer {operator}"})
            self.assertEqual((status, count), (200, {"attempted": 5, "completed": 1}))

            revoked.add(user_a)
            attempts[catalog_a] = records_a
            status, body = self.request(connect, catalog_port, "/mcp", approvals, message)
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["content"][0]["text"], "Record access denied.")
            with decisions.transaction() as ledger:
                self.assertEqual(ledger.execute("SELECT subject, outcome FROM decisions ORDER BY sequence DESC LIMIT 1")
                                 .fetchone(), ("A", "deny_suspended"))
            self.assertEqual(decisions.counts(), {"attempted": 6, "completed": 1})

    def serve(self, app, context):
        server = make_server("127.0.0.1", 0, app, handler_class=QuietRequests)
        self.addCleanup(server.server_close)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)
        return server.server_port

    @staticmethod
    def request(connect, port, path, headers, payload=None):
        with closing(connect("127.0.0.1", port, timeout=4)) as connection:
            connection.request("GET" if payload is None else "POST", path,
                               body=None if payload is None else json.dumps(payload), headers=headers)
            reply = connection.getresponse()
            body = reply.read()
            return reply.status, json.loads(body) if body else None

    @staticmethod
    def tls_contexts(work, now):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "loopback-fixture")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=10))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        cert_path, key_path = work / "cert.pem", work / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.touch(mode=0o600)
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert_path, key_path)
        return server, ssl.create_default_context(cafile=str(cert_path))
