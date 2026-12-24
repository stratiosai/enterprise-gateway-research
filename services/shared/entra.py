"""Validate a delegated Entra v2 token at the API that owns its audience."""
import re
import ssl
from uuid import UUID

import certifi
import jwt
from jwt.exceptions import PyJWKClientConnectionError

TLS_CONTEXT = ssl.create_default_context()
TLS_CONTEXT.load_verify_locations(cafile=certifi.where())

MAX_AUTHORIZATION_LENGTH = 32_768
BEARER_VALUE = re.compile(r"[A-Za-z0-9._~+/-]+=*")
BEARER = re.compile(r"(?i:Bearer) ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


def distinct_exchange_token(token, assertion):
    return (isinstance(token, str) and 0 < len(token) <= MAX_AUTHORIZATION_LENGTH - len("Bearer ")
            and BEARER_VALUE.fullmatch(token) is not None and token != assertion)


class Unauthorized(ValueError):
    pass


class Forbidden(ValueError):
    pass


class SigningKeysUnavailable(RuntimeError):
    pass


def app_id(value):
    identifier = UUID(value)
    if not identifier.int:
        raise ValueError("expected a nonzero Entra ID")
    return str(identifier)


class AccessTokens:
    def __init__(self, tenant, audience):
        self.tenant = app_id(tenant)
        self.audience = app_id(audience)
        self.issuer = f"https://login.microsoftonline.com/{self.tenant}/v2.0"
        self.keys = jwt.PyJWKClient(
            f"https://login.microsoftonline.com/{self.tenant}/discovery/v2.0/keys", timeout=5, ssl_context=TLS_CONTEXT
        )

    def validated_claims(self, authorization):
        match = BEARER.fullmatch(authorization) if len(authorization) <= MAX_AUTHORIZATION_LENGTH else None
        if match is None:
            raise Unauthorized("bearer token required")
        token = match[1]
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if header.get("alg") != "RS256" or not isinstance(kid, str) or not 1 <= len(kid) <= 128:
                raise Unauthorized("invalid token header")
            key = self.keys.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token, key, algorithms=["RS256"], issuer=self.issuer, audience=self.audience,
                options={"strict_aud": True, "require": ["exp", "nbf", "iat", "sub", "oid", "tid",
                                                        "iss", "aud", "azp", "ver"]},
            )
            if claims["ver"] != "2.0" or claims["tid"] != self.tenant:
                raise Unauthorized("wrong tenant or token version")
            oid = app_id(claims["oid"])
        except PyJWKClientConnectionError as error:
            raise SigningKeysUnavailable() from error
        except (jwt.PyJWTError, TypeError, ValueError, AttributeError) as error:
            raise Unauthorized("invalid access token") from error
        return oid, claims, token


class DelegatedTokens(AccessTokens):
    def __init__(self, tenant, audience, caller, scope, *, role=None, hosted_caller=None):
        super().__init__(tenant, audience)
        self.callers = {app_id(caller)}
        if hosted_caller is not None:
            self.callers.add(app_id(hosted_caller))
        self.scope = scope
        self.role = role

    def verify(self, authorization):
        oid, token, _ = self.verify_with_client(authorization)
        return oid, token

    def verify_with_client(self, authorization):
        oid, claims, token = self.validated_claims(authorization)
        scopes = claims.get("scp")
        if (claims.get("idtyp") not in (None, "user") or claims["azp"] not in self.callers
                or not isinstance(scopes, str) or self.scope not in scopes.split()):
            raise Forbidden("delegated permission is required")
        if self.role is not None:
            roles = claims.get("roles")
            if not isinstance(roles, list) or self.role not in roles:
                raise Forbidden("the delegated caller role is required")
        return oid, token, claims["azp"]


class WorkloadTokens(AccessTokens):
    def __init__(self, tenant, audience, client, principal, role):
        super().__init__(tenant, audience)
        self.client = app_id(client)
        self.principal = app_id(principal)
        self.role = role

    def verify(self, authorization):
        oid, claims, _ = self.validated_claims(authorization)
        roles = claims.get("roles")
        if (oid != self.principal or claims["azp"] != self.client or "scp" in claims
                or claims.get("idtyp") not in (None, "app")
                or not isinstance(roles, list) or self.role not in roles):
            raise Forbidden("the dedicated workload role is required")
        return claims


class GatewayTokens(WorkloadTokens):
    def __init__(self, tenant, audience, gateway_client, gateway_principal):
        super().__init__(tenant, audience, gateway_client, gateway_principal, "Gateway.Forward")

    def verify(self, authorization):
        super().verify(authorization)
