from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from services.records.app import Decisions, create_app
from services.shared.entra import DelegatedTokens, Forbidden, GatewayTokens


class ProtectedRecordsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.tenant, self.api, self.catalog, self.a, self.b = [str(uuid4()) for _ in range(5)]
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.audit = Decisions(Path(work) / "decisions.sqlite3")
        self.tokens = DelegatedTokens(self.tenant, self.api, self.catalog, "Records.Read")
        self.tokens.keys = Mock()
        self.tokens.keys.get_signing_key_from_jwt.return_value = self.key.public_key()
        self.operator = "operator-test-credential-" + uuid4().hex
        self.wsgi = validator(create_app(self.tokens.verify, self.a, self.b, self.audit, self.operator))

    def bearer(self, oid, **override):
        now = datetime.now(timezone.utc)
        claims = dict(oid=oid, tid=self.tenant, aud=self.api, azp=self.catalog,
                      iss=self.tokens.issuer, sub=oid, ver="2.0", scp="Records.Read",
                      iat=now, nbf=now, exp=now + timedelta(minutes=2))
        claims.update(override)
        return "Bearer " + jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "local-test-key"})

    def request(self, authorization, path="/records/R"):
        captured = {}
        environ = {"SCRIPT_NAME": "", "PATH_INFO": path, "HTTP_AUTHORIZATION": authorization, "QUERY_STRING": ""}
        setup_testing_defaults(environ)

        def start(status, headers, exc_info=None):
            captured.update(status=status, headers=dict(headers))

        stream = self.wsgi(environ, start)
        try:
            payload = json.loads(b"".join(stream))
        finally:
            stream.close()
        return captured["status"], captured["headers"], payload

    def test_same_permission_different_acl_and_independent_audit(self):
        a_token, b_token = self.bearer(self.a), self.bearer(self.b)
        status, headers, allowed = self.request(a_token)
        self.assertEqual(status, "200 OK")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(allowed["record"]["id"], "R")
        status, _, denied = self.request(b_token)
        self.assertEqual(status, "403 Forbidden")
        self.assertNotIn("record", denied)
        self.assertNotEqual(allowed["request_id"], denied["request_id"])
        self.assertEqual(self.request(a_token, "/_audit/counts")[0], "401 Unauthorized")
        self.assertEqual(self.request("Bearer " + self.operator, "/_audit/counts")[2],
                         {"attempted": 2, "completed": 1})

        with self.audit.transaction() as db:
            self.assertEqual(db.execute("SELECT subject, outcome FROM decisions ORDER BY sequence").fetchall(),
                             [("A", "allow"), ("B", "deny_record_acl")])

    def test_invalid_identity_and_permission_do_not_return_record(self):
        for claims, expected in (
            ({"aud": str(uuid4())}, "401 Unauthorized"),
            ({"tid": str(uuid4())}, "401 Unauthorized"),
            ({"azp": str(uuid4())}, "403 Forbidden"),
            ({"scp": "Unrelated.Read"}, "403 Forbidden"),
            ({"idtyp": "app"}, "403 Forbidden"),
            ({"idtyp": "device"}, "403 Forbidden"),
            ({"exp": datetime.now(timezone.utc) - timedelta(minutes=3)}, "401 Unauthorized"),
        ):
            with self.subTest(expected=expected, claims=tuple(claims)):
                status, _, payload = self.request(self.bearer(self.a, **claims))
                self.assertEqual(status, expected)
                self.assertNotIn("record", payload)
        self.tokens.keys.get_signing_key_from_jwt.return_value = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        ).public_key()
        self.assertEqual(self.request(self.bearer(self.a))[0], "401 Unauthorized")

    def test_catalog_preflight_requires_its_signed_user_role(self):
        verifier = DelegatedTokens(self.tenant, self.api, self.catalog, "Catalog.Invoke", role="Lab.Caller")
        verifier.keys = self.tokens.keys
        self.assertEqual(verifier.verify(self.bearer(self.a, scp="Catalog.Invoke", roles=["Lab.Caller"]))[0], self.a)
        for roles in (None, ["Gateway.Forward"], "Lab.Caller"):
            with self.subTest(roles=roles), self.assertRaisesRegex(Forbidden, "caller role"):
                verifier.verify(self.bearer(self.a, scp="Catalog.Invoke", roles=roles))

    def test_direct_records_is_blocked_on_the_same_grant(self):
        suspended = Mock(side_effect=[False, True, ValueError("state unavailable")])
        self.wsgi = validator(create_app(self.tokens.verify, self.a, self.b, self.audit, self.operator,
                                         suspended=suspended))
        token = self.bearer(self.a)
        self.assertEqual(self.request(token)[0], "200 OK")
        status, _, denied = self.request(token)
        self.assertEqual(status, "403 Forbidden")
        self.assertNotIn("record", denied)
        self.assertEqual(self.request(token)[0], "503 Service Unavailable")
        self.assertEqual(self.audit.counts(), {"attempted": 3, "completed": 1})

    def test_concurrent_requests_do_not_share_acl_results(self):
        with ThreadPoolExecutor(6) as pool:
            statuses = list(pool.map(lambda oid: self.request(self.bearer(oid))[0], [self.a, self.b] * 6))
        self.assertEqual(statuses, ["200 OK", "403 Forbidden"] * 6)
        self.assertEqual(self.audit.counts(), {"attempted": 12, "completed": 6})

    def test_gateway_bearer_is_bound_to_immutable_workload_claims(self):
        gateway_oid, gateway_client = str(uuid4()), str(uuid4())
        verifier = GatewayTokens(self.tenant, self.api, gateway_client, gateway_oid)
        verifier.keys = self.tokens.keys
        now = datetime.now(timezone.utc)
        claims = dict(oid=gateway_oid, tid=self.tenant, aud=self.api, azp=gateway_client,
                      iss=self.tokens.issuer, sub=gateway_oid, ver="2.0", roles=["Gateway.Forward"],
                      iat=now, nbf=now, exp=now + timedelta(minutes=2))

        def make_token(values):
            return "Bearer " + jwt.encode(values, self.key, algorithm="RS256", headers={"kid": "test"})

        verifier.verify(make_token(claims))
        verifier.verify(make_token(claims | {"idtyp": "app"}))
        for override in ({"oid": self.a}, {"azp": self.catalog}, {"roles": ["Lab.Caller"]},
                         {"scp": "Catalog.Invoke"}, {"idtyp": "user"}):
            with self.subTest(claims=tuple(override)), self.assertRaises(Forbidden):
                verifier.verify(make_token(claims | override))

    def test_audit_failure_prevents_release(self):
        self.audit.append = Mock(side_effect=sqlite3.OperationalError())
        status, _, payload = self.request(self.bearer(self.a))
        self.assertEqual(status, "503 Service Unavailable")
        self.assertNotIn("record", payload)
