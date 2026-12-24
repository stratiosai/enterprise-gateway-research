"""Run four offline identity regressions and check scoped Terraform release authority."""

from hashlib import sha256
import subprocess
import sys

import background_replay
from catalog_release import document_hash
from lifecycle_replay import replay as replay_offboarding
import local_scenario
from mcp_plan_review import review as review_route_plan
from publish import bind_submission_review
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, lab_cost
import vendor_replay
from verify import contract_sha256
from write_lifecycle import FIXTURE, reconcile_inventory
from write_replay import replay as replay_write

NAME = "identity-regression"
REPORT = "identity-regression.json"
CONTRACTS = ("Q02", "Q09", "Q15", "Q22")
GRANTS = ("azuread_app_role_assignment", "azuread_service_principal_delegated_permission_grant", "azurerm_role_assignment")
FILES = {"handoff": 512 * 1024, "terraform_plan": 16 * 1024 * 1024, "submission_review": 256 * 1024}
POLICY_FILES = ("infra/lab/protected/catalog-policy.xml.tftpl", "services/records/app.py",
                "services/catalog_mcp/background.py", "services/catalog_mcp/vendor.py")


def verify_release(handoff, terraform, submission_path, submission_sha):
    handoff_sha = document_hash(handoff)
    bound = bind_submission_review(handoff, submission_path, submission_sha)
    if bound != handoff:
        raise ValueError("the saved Terraform handoff must carry the original approved submission")
    policy_sha = sha256(handoff["policy_xml"].encode()).hexdigest()
    if policy_sha != handoff["policy_sha256"]:
        raise ValueError("the Terraform handoff carries different policy bytes")
    result = review_route_plan(handoff, handoff_sha, terraform, submission_review_sha=submission_sha)
    for grant_type in GRANTS:
        change = {"address": f"{grant_type}.fixture", "type": grant_type, "mode": "managed",
                  "change": {"actions": ["create"], "after": {}}}
        fixture = terraform | {"resource_changes": [*terraform["resource_changes"], change]}
        try:
            review_route_plan(handoff, handoff_sha, fixture, submission_review_sha=submission_sha)
        except ValueError as error:
            if "outside the selected MCP route" not in str(error):
                raise
        else:
            raise ValueError(f"adding {grant_type} was accepted in the route plan")
    return result | {"implicit_role_grants": 0, "injected_grant_types_refused": list(GRANTS),
                     "policy_sha256": policy_sha}


def delegation():
    result = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_delegated_tls.py"],
                            cwd=ROOT, capture_output=True, timeout=30, check=False)
    if result.returncode:
        raise ValueError("signed-token Catalog-to-Records TLS regression failed")
    return {"same_tool_list_verified": True, "authorized_subject_read_verified": True,
            "other_subject_denial_verified": True, "wrong_audience_denial_verified": True}


def prepare(args):
    if any(getattr(args, name) is None for name in FILES):
        raise ValueError("provide the reviewed handoff, Terraform plan and independently pinned submission receipt")
    sources = {name: bounded_file(getattr(args, name), limit, private=True) for name, limit in FILES.items()}
    pins = {name: sha256(raw).hexdigest() for name, raw in sources.items()}
    if pins["submission_review"] != args.submission_sha256:
        raise ValueError("submission receipt differs from the reviewed digest")
    handoff = unique_json(sources["handoff"])
    if document_hash(handoff) != args.handoff_sha256:
        raise ValueError("handoff differs from the reviewed digest")
    terraform = unique_json(sources["terraform_plan"])
    release = verify_release(handoff, terraform, args.submission_review, args.submission_sha256)
    inventory = bounded_file(FIXTURE, 4_000_000)
    pins["lifecycle_inventory_fixture"] = sha256(inventory).hexdigest()
    policies = {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in POLICY_FILES}
    acceptance = {question: contract_sha256(question) for question in CONTRACTS}
    stages = ("review-scoped-release", "delegated-read", "approved-write", "offboarding", "app-only-and-vendor")
    approved = local_scenario.plan(args.run, args.expires_at, NAME, stages, source_sha256=pins,
                                   policy_source_sha256=policies, acceptance_sha256=acceptance,
                                   release_policy_sha256=release["policy_sha256"])

    def run(work):
        q02 = delegation()
        q09 = replay_write(work / "approved-write.sqlite3")
        offboarding = replay_offboarding(work)
        transition = reconcile_inventory(inventory)
        expiry = lab_cost.timestamp(approved["expires_at"])
        q22 = {"workload": background_replay.replay(work, args.run, expiry), "vendor": vendor_replay.replay(work)}
        return {"run": args.run, "evidence_environment": "synthetic", "status": "inconclusive",
                "source_sha256": pins, "policy_source_sha256": policies, "acceptance_sha256": acceptance,
                "data_owner_signoff": "pending", "live_collection_performed": False,
                "release": release, "local_checks": {"Q02": q02, "Q09": q09,
                                                     "Q15": {"runtime": offboarding, "inventory": transition},
                                                     "Q22": q22}}

    return approved, ((REPORT, run),)


def main(argv):
    return local_scenario.main(argv, scenario=NAME, names=(REPORT,), prepare=prepare,
                               inputs=FILES, pins=("handoff_sha256", "submission_sha256"))
