"""Run-owned, metadata-only decision evidence stored in Azure Table Storage."""
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from azure.data.tables import TableClient
from azure.identity import ManagedIdentityCredential


class TableDecisions:
    def __init__(self, client, run):
        if not re.fullmatch(r"eg-[0-9a-f]{12}", run):
            raise ValueError("invalid audit partition")
        self.client = client
        self.run = run

    def append(self, request_id, subject, outcome):
        self.client.create_entity({
            "PartitionKey": self.run,
            "RowKey": request_id,
            "RecordedUtc": datetime.now(timezone.utc),
            "SubjectClass": subject,
            "Outcome": outcome,
        })

    def counts(self):
        rows = self.client.query_entities(
            "PartitionKey eq @run", parameters={"run": self.run}, select=["Outcome"],
        )
        attempted = completed = 0
        for row in rows:
            attempted += 1
            completed += row["Outcome"] == "allow"
        return {"attempted": attempted, "completed": completed}


def managed_table(endpoint, table, client_id):
    parts = urlsplit(endpoint)
    if (parts.scheme != "https" or not re.fullmatch(r"[a-z0-9]{3,24}\.table\.core\.windows\.net", parts.netloc)
            or parts.path not in ("", "/") or parts.query or parts.fragment):
        raise ValueError("audit endpoint must be an Azure public-cloud table service")
    credential = ManagedIdentityCredential(client_id=client_id, retry_total=0, connection_timeout=3,
                                           read_timeout=3)
    return TableClient(endpoint, table, credential=credential,
                       connection_timeout=3, read_timeout=3, retry_total=0)


def managed_decisions(endpoint, run, client_id):
    return TableDecisions(managed_table(endpoint, "decisions", client_id), run)
