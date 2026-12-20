"""Validate a delegated Entra v2 token at the API that owns its audience."""
import re
from uuid import UUID

import jwt
from jwt.exceptions import PyJWKClientConnectionError

BEARER = re.compile(r"(?i:Bearer) ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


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


class DelegatedTokens:
    def __init__(self, tenant, audience, caller, scope):
        self.tenant = app_id(tenant)
        self.audience = app_id(audience)
        self.caller = app_id(caller)
        self.scope = scope
        self.issuer = f"https://login.microsoftonline.com/{self.tenant}/v2.0"
        self.keys = jwt.PyJWKClient(
            f"https://login.microsoftonline.com/{self.tenant}/discovery/v2.0/keys", timeout=5
        )

    def verify(self, authorization):
        match = BEARER.fullmatch(authorization) if len(authorization) <= 32_768 else None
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
        scopes = claims.get("scp")
        if (claims.get("idtyp") == "app" or claims["azp"] != self.caller
                or not isinstance(scopes, str) or self.scope not in scopes.split()):
            raise Forbidden("delegated permission is required")
        return oid, token
