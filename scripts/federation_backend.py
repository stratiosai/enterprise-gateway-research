"""Read the federation fixture's independent, metadata-only execution ledger."""
import re
from collections import defaultdict
from datetime import timedelta

from azure.core.exceptions import AzureError
from azure.data.tables import TableClient
from azure.identity import AzureCliCredential

from federation import GATEWAYS, guid, indexed, match_fields, require, timestamp
from scenario import utc, verify_account
from tenant_preflight import ReadFailure, call

TABLE_ID = re.compile(
    r"/subscriptions/([a-f0-9-]{36})/resourcegroups/rg-eg-([a-f0-9]{12})/providers/"
    r"microsoft\.storage/storageaccounts/eg\2audit/tableservices/default/tables/federationcalls"
)
MAX_ROWS = 20


def summarize(rows, request_id, tool, start, end):
    events = defaultdict(set)
    for index, row in enumerate(rows, 1):
        require(index <= MAX_ROWS, "execution ledger exceeds the per-request row limit")
        state, stamp = row["State"], row["RecordedUtc"]
        event_id, separator, key_state = row["RowKey"].rpartition("-")
        require(row["PartitionKey"] == request_id and row["Tool"] == tool and separator and state == key_state
                and state in ("arrived", "completed") and start <= stamp <= end,
                "invalid or out-of-window execution ledger entry")
        event = events[guid(event_id)]
        require(state not in event, "duplicate execution ledger entry")
        event.add(state)
    require(all("arrived" in entry for entry in events.values()), "completion lacks its arrival")
    return len(events), sum("completed" in entry for entry in events.values())


def collect(plan, config, attempts, gateway_records):
    require(plan["environment"] == "lab", "backend collection is limited to the lab")
    first, last = [timestamp(config[key]) for key in ("start", "end")]
    require(first.utcoffset() == last.utcoffset() == timedelta()
            and timedelta() < last - first <= timedelta(hours=2) and last <= utc(),
            "use a past UTC evidence window of at most two hours")
    cases = {route: {} for route in GATEWAYS}
    gateways = indexed(gateway_records, "request_id")
    request_ids = set()
    for attempt in indexed(attempts, "attempt_id").values():
        if attempt["request_id"] is None:
            continue
        rid = guid(attempt["request_id"])
        require(rid not in request_ids, "reused request identifier")
        request_ids.add(rid)
        case = plan["cases"][attempt["slot"]]
        decision = gateways[rid]
        match_fields(case, decision, ("subscription_id", "gateway_id", "tenant_id", "tool"), "gateway receipt")
        occurred = timestamp(decision["timestamp"])
        require(first < occurred and occurred + timedelta(minutes=2) <= last,
                "leave two minutes after each gateway timestamp before closing the evidence window")
        cases[case["route"]][rid] = case
    require(all(1 <= len(cases[route]) <= 100 for route in GATEWAYS) and gateways.keys() == request_ids,
            "supply an exact set of gateway receipts for both routes")

    result = {"environment": "lab", "backend": [], "gaps": {}}
    for route, selected in cases.items():
        sample = next(iter(selected.values()))
        target = config["routes"][route]
        resource = target["table_id"].lower()
        match = TABLE_ID.fullmatch(resource)
        subscription = sample["subscription_id"]
        require(match and guid(match[1]) == subscription
                and resource.split("/providers/", 1)[0] == sample["gateway_id"].split("/providers/", 1)[0],
                f"{route}: table is outside the gateway's leased resource group")
        require(target["counter_source"] == sample["counter_source"], f"{route}: counter source mismatch")
        tenant = sample["tenant_id"]
        # The endpoint is derived from the same scoped ARM resource, never supplied as a URL.
        endpoint = f"https://eg{match[2]}audit.table.core.windows.net"
        try:
            verify_account(sample, call("account", "show", "--subscription", subscription))
            table = call("resource", "show", "--ids", resource, "--subscription", subscription)
            require(table["id"].lower() == resource, "table resource scope readback mismatch")
            credential = AzureCliCredential(tenant_id=tenant, subscription=subscription, process_timeout=15)
            with TableClient(endpoint, "federationcalls", credential=credential, retry_total=0,
                             connection_timeout=5, read_timeout=5) as client:
                receipts, issues = [], {}
                for rid, case in selected.items():
                    try:
                        rows = client.query_entities(
                            "PartitionKey eq @request", parameters={"request": rid}, results_per_page=MAX_ROWS + 1,
                            select=["PartitionKey", "RowKey", "RecordedUtc", "State", "Tool"],
                        )
                        calls, completed = summarize(rows, rid, case["tool"], first, last)
                        receipts.append({
                            "request_id": rid, "gateway_id": case["gateway_id"], "counter_source": case["counter_source"],
                            "window_start": first.isoformat(), "window_end": last.isoformat(), "window_complete": True,
                            "calls": calls, "completed": completed, "source_ref": f"{route}/table/{rid}",
                        })
                    except (AzureError, KeyError, TypeError, ValueError) as error:
                        issues[rid] = type(error).__name__
        except (ReadFailure, AzureError, KeyError, TypeError, ValueError, AttributeError) as error:
            result["gaps"][route] = {"table_read": error.state if isinstance(error, ReadFailure) else type(error).__name__}
            continue
        if not any(row["calls"] == row["completed"] == 1 and gateways[row["request_id"]]["status"] == 200
                   for row in receipts):
            issues["positive_control"] = "a matching successful execution is required for this route"
            receipts = []
        result["backend"].extend(receipts)
        if issues:
            result["gaps"][route] = issues
    return result
