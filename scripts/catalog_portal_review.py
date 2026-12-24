"""Validate private portal configuration, browser cases and separate gateway evidence."""

import argparse
from datetime import timedelta
import json
from pathlib import Path
import re

from catalog import endpoint
from catalog_preflight import CENTER
from catalog_release import document_hash
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

DATA_READER = "c7244dfb-f447-457d-b2ba-3999044d1706"
CASES = {
    "anonymous": ("sign_in_required", 0),
    "excluded": ("access_denied", 0),
    "catalog_reader": ("asset_visible", 1),
    "invoker": ("asset_visible", 1),
}


def verify(binding, packet, journey, now):
    tenant = guid(binding["tenant_id"])
    client = guid(binding["portal_client_id"])
    center = binding["center_id"]
    center_scope = CENTER.fullmatch(center)
    location = binding["location"]
    if not center_scope or not re.fullmatch(r"[a-z0-9]+", location):
        raise ValueError("invalid API Center ID or location")
    subscription = guid(center_scope[1])
    portal = f"https://{center.rsplit('/', 1)[1].lower()}.portal.{location}.azure-apicenter.ms"
    application = packet["application"]
    settings = packet["portal"]
    access = packet["reader_assignment"]
    role_ids = {
        f"/subscriptions/{subscription}/providers/microsoft.authorization/roledefinitions/{DATA_READER}",
        f"/providers/microsoft.authorization/roledefinitions/{DATA_READER}",
    }
    if (
        packet["binding_sha256"] != document_hash(binding)
        or guid(packet["tenant_id"]) != tenant
        or guid(application["app_id"]) != client or application["sign_in_audience"] != "AzureADMyOrg"
        or application["spa_redirect_uris"] != [portal + "/"]
        or application["other_redirect_uris"] != [] or application["has_credentials"] is not False
        or settings["origin"] != portal or guid(settings["client_id"]) != client
        or settings["auth_provider"] != "entra" or settings["anonymous_access"] is not False
        or settings["published"] is not True
        or access["scope"].lower() != center.lower() or access["principal_type"] != "Group"
        or guid(access["principal_id"]) != guid(binding["reader_group_id"])
        or access["role_definition_id"].lower() not in role_ids
    ):
        raise ValueError("portal access, Entra application or reader scope does not match the reviewed binding")

    start, end = timestamp(packet["starts_utc"]), timestamp(packet["ends_utc"])
    configured = timestamp(settings["observed_at"])
    if not configured <= start < end <= now or end - start > timedelta(hours=2) or start - configured > timedelta(hours=24):
        raise ValueError("portal configuration and browser case timestamps do not match the evidence window")
    subjects = {case: guid(value) for case, value in binding["subjects"].items()}
    if set(subjects) != set(CASES) - {"anonymous"} or len(set(subjects.values())) != 3:
        raise ValueError("use separate test subjects for excluded, catalog reader and authorized invoker")
    expected_workspace = center + "/workspaces/default"
    deployment = binding["deployment_id"]
    if not re.fullmatch(re.escape(expected_workspace) + r"/apis/[a-z0-9-]{3,90}/deployments/[a-z0-9-]{3,90}",
                        deployment, re.IGNORECASE):
        raise ValueError("expected one exact deployment in the reviewed center")
    url = endpoint(binding["endpoint"])
    refs = {application["source_ref"], settings["source_ref"], access["source_ref"]}
    if len(refs) != 3 or any(not isinstance(ref, str) or not ref.strip() for ref in refs):
        raise ValueError("use distinct application, portal and assignment evidence references")

    results, observed, browser_refs = {}, {}, {}
    for row in packet["browser_cases"]:
        case, ref = row["case"], row["source_ref"]
        if (
            case in results or case not in CASES or not isinstance(ref, str) or not ref.strip() or ref in refs
            or row["portal_origin"] != portal or not start <= timestamp(row["observed_at"]) <= end
            or (row["outcome"], row["asset_count"]) != CASES[case] or type(row["asset_count"]) is not int
            or (guid(row["subject_id"]) if row["subject_id"] is not None else None) != subjects.get(case)
        ):
            raise ValueError("browser observation does not match the approved case and subject")
        result_url, result_deployment = (url, deployment) if CASES[case][1] else (None, None)
        if row["endpoint"] != result_url or row["deployment_id"] != result_deployment:
            raise ValueError("browser case exposed a protected asset or returned the wrong deployment")
        results[case] = row["outcome"]
        observed[case] = timestamp(row["observed_at"])
        browser_refs[case] = ref
        refs.add(ref)

    mode = packet["source_mode"]
    denied, allowed = journey["catalog_only_probe"], journey["authorized_probe"]
    if (
        results.keys() != CASES.keys() or mode not in {"fixture", "azure_control_plane"}
        or packet["journey_sha256"] != document_hash(journey) or journey["observation_source_mode"] != mode
        or journey["run"] != binding["run"] or guid(journey["tenant_id"]) != tenant
        or journey["workspace_id"].lower() != expected_workspace.lower() or journey["deployment_id"] != deployment
        or journey["endpoint"] != url or guid(journey["reader_id"]) != subjects["catalog_reader"]
        or guid(journey["authorized_invoker_id"]) != subjects["invoker"]
        or (denied["http_status"], denied["backend_calls"], allowed["http_status"], allowed["backend_calls"]) != (403, 0, 200, 1)
        or guid(denied["request_id"]) == guid(allowed["request_id"])
        or browser_refs["catalog_reader"] != journey["discovery_source_ref"]
        or not observed["catalog_reader"] == timestamp(journey["discovery_observed_at"]) <= timestamp(denied["sent_utc"])
        or not observed["invoker"] <= timestamp(allowed["sent_utc"]) <= end
    ):
        raise ValueError("portal discovery and the two runtime decisions do not match the approved identities and route")
    return {
        "binding_sha256": document_hash(binding), "packet_sha256": document_hash(packet),
        "journey_sha256": document_hash(journey), "portal_origin": portal, "deployment_id": deployment,
        "source_mode": mode, "anonymous_access": settings["anonymous_access"], "browser_case_outcomes": results,
        "catalog_only_runtime_http": 403, "authorized_runtime_http": 200,
        "independent_source_review_required": True, "azure_collection_performed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("binding", "packet", "journey"):
        parser.add_argument(f"--{field}", required=True, type=Path)
        parser.add_argument(f"--reviewed-{field}-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        values = []
        for field in ("binding", "packet", "journey"):
            value = unique_json(bounded_file(getattr(args, field), 512 * 1024, private=True))
            if document_hash(value) != getattr(args, f"reviewed_{field}_sha256"):
                raise ValueError("portal input differs from the reviewed digest")
            values.append(value)
        result = verify(*values, utc())
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Catalog portal review failed ({type(error).__name__}). Check the private control evidence.\n")
    print(json.dumps({"receipt": str(args.out), "browser_cases": len(result["browser_case_outcomes"]),
                      "azure_collection_performed": False}))


if __name__ == "__main__":
    main()
