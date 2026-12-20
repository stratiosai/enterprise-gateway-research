"""Read the current security-owned suspension state for the disposable workload."""

import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from azure.data.tables import TableClient
from azure.identity import ManagedIdentityCredential

TABLE = "suspensions"
ROW = "current"
SERVERS = {"catalog", "federation"}
TOOLS = {"read_record", "hf_repo_info", "hf_models_search"}
KEYS = {"server", "tool", "subject", "client"}


def target(kind, value):
    if kind in {"subject", "client"}:
        identifier = UUID(value)
        if not identifier.int:
            raise ValueError("subject and client require a nonzero Entra ID")
        return str(identifier)
    if (kind == "server" and value in SERVERS) or (kind == "tool" and value in TOOLS):
        return value
    raise ValueError("unrecognized protected target")


def validate(document):
    if not isinstance(document, dict) or set(document) not in (KEYS, KEYS - {"client"}):
        raise ValueError("invalid suspension document")
    clean = {"client": []}
    for kind, values in document.items():
        if not isinstance(values, list) or len(values) > 50:
            raise ValueError("invalid suspension list")
        normalized = sorted({target(kind, value) for value in values})
        if len(normalized) != len(values):
            raise ValueError("duplicate suspension target")
        clean[kind] = normalized
    return clean


def state(client, run):
    row = client.get_entity(run, ROW)
    value = json.loads(row["Rules"])
    return validate(value), row.metadata["etag"]


def table(endpoint, credential):
    parts = urlsplit(endpoint)
    if (parts.scheme != "https" or not re.fullmatch(r"eg[a-f0-9]{12}audit\.table\.core\.windows\.net", parts.netloc)
            or parts.path not in ("", "/") or parts.query or parts.fragment):
        raise ValueError("suspension endpoint must belong to the disposable Azure Table account")
    return TableClient(endpoint, TABLE, credential=credential, connection_timeout=3, read_timeout=3, retry_total=0)


def suspension_check(client, run, *, server="catalog"):
    target("server", server)

    def suspended(subject, tool, *, oauth_client=None):
        rules, _ = state(client, run)
        return (server in rules["server"] or subject in rules["subject"] or tool in rules["tool"]
                or oauth_client in rules["client"])

    return suspended


def managed_check(endpoint, run, client_id, *, server="catalog"):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run) or endpoint.rstrip("/") != f"https://eg{run[3:]}audit.table.core.windows.net":
        raise ValueError("suspension table must match the disposable run")
    credential = ManagedIdentityCredential(client_id=client_id, retry_total=0, connection_timeout=3, read_timeout=3)
    return suspension_check(table(endpoint, credential), run, server=server)
