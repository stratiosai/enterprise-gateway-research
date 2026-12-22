"""Review approved APIM and agent audit projections without querying either service."""

from collections import Counter
from hashlib import sha256

import local_scenario
from agent_audit import reconcile
from receipt_signatures import bounded_file, unique_json

REQUIRED = ("binding", "gateway", "audit")
NAMES = ("agent-audit.json",)


def prepare(args):
    if any(getattr(args, name) is None for name in REQUIRED):
        raise ValueError("provide a private binding, gateway projection and audit projection")
    sources = {name: bounded_file(getattr(args, name), 8_000_000, private=True)
               for name in (*REQUIRED, "dependencies") if getattr(args, name) is not None}
    data = {name: unique_json(payload) for name, payload in sources.items()}
    fingerprints = {name: sha256(payload).hexdigest() for name, payload in sources.items()}
    audit_run = data["binding"]["run"]
    plan = local_scenario.plan(args.run, args.expires_at, "agent-audit", ("reconcile-approved-projections",),
                               audit_run=audit_run, source_sha256=fingerprints)

    def review(_):
        report = reconcile(data["binding"], data["gateway"]["gateway"], data["audit"], data.get("dependencies", []))
        matched = Counter(link["gateway_decision"] for link in report["links"] if link["status"] == "matched")
        unresolved = sum(link["status"] != "matched" for link in report["links"])
        return report | {"review_run": args.run, "source_sha256": fingerprints,
                         "matched_allows": matched["allow"], "matched_denials": matched["deny_before_forward"],
                         "unresolved_links": unresolved, "technical_join_complete": unresolved == 0,
                         "live_collection_performed": False}

    return plan, ((NAMES[0], review),)


def main(argv):
    return local_scenario.main(argv, scenario="agent-audit", names=NAMES, prepare=prepare,
                               inputs=(*REQUIRED, "dependencies"))
