"""Acquire a fresh delegated Catalog token and check the intended lab subject."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

import msal

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from services.shared.entra import DelegatedTokens, Forbidden, SigningKeysUnavailable, Unauthorized, app_id


def verify_subject(manifest, label, access_token, *, transport=False):
    tenant = app_id(manifest["tenant_id"])
    resource = app_id(manifest["transport_app_id" if transport else "catalog_app_id"])
    permission = "Transport.Probe" if transport else "Catalog.Invoke"
    public = app_id(manifest["public_client_id"])
    expected_oid = app_id(manifest["subjects"][label])
    verifier = DelegatedTokens(tenant, resource, public, permission, role="Lab.Caller")
    oid, _ = verifier.verify("Bearer " + access_token)
    if oid != expected_oid:
        raise Forbidden(f"The sign-in did not match configured subject {label}")
    return access_token


def sign_in(manifest, label, *, client_factory=msal.PublicClientApplication, timeout=180, transport=False):
    tenant = app_id(manifest["tenant_id"])
    resource = app_id(manifest["transport_app_id" if transport else "catalog_app_id"])
    permission = "Transport.Probe" if transport else "Catalog.Invoke"
    public = app_id(manifest["public_client_id"])
    client = client_factory(public, authority=f"https://login.microsoftonline.com/{tenant}", timeout=10)
    result = client.acquire_token_interactive(
        scopes=[f"api://{resource}/{permission}"], prompt="select_account", timeout=timeout,
    )
    access_token = result.get("access_token")
    if not access_token:
        error = result.get("error")
        category = error if isinstance(error, str) and re.fullmatch(r"[a-z_]{1,48}", error) else "unavailable"
        codes = result.get("error_codes")
        safe = [str(code) for code in codes[:4] if type(code) is int and 0 < code <= 9999999] if isinstance(codes, list) else []
        detail = f" ({', '.join(safe)})" if safe else ""
        raise RuntimeError(f"Entra sign-in for subject {label} did not issue a {permission} token. Result {category}{detail}")
    return verify_subject(manifest, label, access_token, transport=transport)


def load_config(path):
    with path.open("r") as stream:
        if os.fstat(stream.fileno()).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ValueError("identity config must be private")
        config = json.load(stream)
    if set(config["subjects"]) != {"A", "B"} or len({app_id(oid) for oid in config["subjects"].values()}) != 2:
        raise ValueError("configure two distinct lab subjects A and B")
    if len({app_id(config[key]) for key in ("catalog_app_id", "records_app_id", "public_client_id")}) != 3:
        raise ValueError("Catalog, Records and public client registrations must be distinct")
    return config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--as-subject", choices=["A", "B"], required=True)
    parser.add_argument("--timeout-seconds", type=int, default=180, metavar="30..600")
    args = parser.parse_args()
    if not 30 <= args.timeout_seconds <= 600:
        parser.error("sign-in timeout must be between 30 and 600 seconds")
    try:
        config = load_config(args.config)
        sign_in(config, args.as_subject, timeout=args.timeout_seconds)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, Unauthorized, Forbidden,
            SigningKeysUnavailable) as error:
        parser.exit(2, f"Identity checkpoint failed: {error}\n")
    print(json.dumps({"subject": args.as_subject, "delegated_catalog_token_verified": True}))


if __name__ == "__main__":
    main()
