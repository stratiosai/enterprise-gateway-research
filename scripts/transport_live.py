"""Run the timed MCP probe on the exact leased transport route without exporting its token."""
import argparse
from datetime import timedelta
import http.client
from pathlib import Path
import re

from collect_transport_path import private_binding
from protected_login import sign_in
from protected_stage import EDGE_IDENTITY_STAGE, EDGE_PROFILE, EDGE_TRANSPORT_STAGE, TRANSPORT_STAGE, cloud_preflight, cost_check, federation_boundary, outputs
from receipt_signatures import bounded_file, unique_json
from lab_cost import timestamp
from scenario import RUNS, checkpoint_once, run_lock, utc
import transport

TRANSPORT_THRESHOLDS = ("hold", "first_max", "gap_max", "timeout")


def observe_metadata(endpoint, tenant, app):
    parts = transport.target(endpoint["metadata"])
    conn = transport.connection_for(parts, 15)
    try:
        conn.request("GET", parts.path, headers={"Accept": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise ValueError("the protected resource metadata endpoint did not answer")
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError("protected resource metadata exceeds the size limit")
        metadata = unique_json(raw)
    finally:
        conn.close()
    return (
        metadata["resource"] == endpoint["url"]
        and metadata["authorization_servers"] == [f"https://login.microsoftonline.com/{tenant}/v2.0"]
        and metadata["scopes_supported"] == [f"api://{app}/Transport.Probe"]
        and metadata["bearer_methods_supported"] == ["header"]
    )


def observe_origin_denial(origin, run):
    parts = transport.target(origin + "/mcp")
    if not re.fullmatch(rf"{run}-transport\.[a-z0-9.-]+\.azurecontainerapps\.io", parts.hostname):
        raise ValueError("the transport origin is not the disposable container")
    conn = transport.connection_for(parts, 15)
    try:
        conn.request("POST", parts.path, body="{}", headers={"Content-Type": "application/json"})
        with conn.getresponse() as response:
            return response.status == 403
    finally:
        conn.close()


def load_targets(path):
    targets = unique_json(bounded_file(path, 65536, private=True))
    names = set(TRANSPORT_THRESHOLDS) | {"completion_max"}
    if set(targets) != names or any(type(value) is not int or not 0 < value <= 600000 for value in targets.values()):
        raise ValueError("use reviewed timing targets in whole milliseconds")
    hold, first, gap, timeout = (targets[key] / 1000 for key in TRANSPORT_THRESHOLDS)
    if not (0.2 <= hold <= 120 and 2 * hold < timeout and first < timeout and gap < timeout
            and targets["completion_max"] <= targets["timeout"]):
        raise ValueError("inconsistent transport thresholds")
    return targets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--as-subject", choices=("A", "B"), required=True)
    parser.add_argument("--timing-targets", type=Path)
    parser.add_argument("--additional-profile", type=Path, nargs=2, metavar=("TIMING_TARGETS", "RECEIPT"),
                        help="run a second reviewed timing profile with the same verified credential")
    parser.add_argument("--identity-only", action="store_true",
                        help="Verify the delegated user before deploying APIM or the runtime")
    parser.add_argument("--private-edge", action="store_true",
                        help="Use the private employee stage and mark probe requests for WAF correlation")
    parser.add_argument("--identity-timeout", type=int, default=180, metavar="30..600",
                        help="Browser sign-in timeout in seconds for the identity-only preflight")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("use the bound disposable run alias")
    if not 30 <= args.identity_timeout <= 600 or (not args.identity_only and args.identity_timeout != 180):
        parser.error("use a 30 to 600 second identity timeout on the identity-only preflight")
    if (args.timing_targets is None) != args.identity_only:
        parser.error("reviewed timing targets are required for the live probe only")
    if args.identity_only and args.additional_profile:
        parser.error("an additional timing profile requires the live route")
    try:
        profiles = [] if args.identity_only else [(args.timing_targets, args.out)]
        if args.additional_profile:
            profiles.append(tuple(args.additional_profile))
        destinations = {path.resolve() for _, path in profiles}
        if len(destinations) != len(profiles) or any(path.exists() or path.is_symlink() for _, path in profiles):
            raise ValueError("each timing profile needs a distinct new receipt path")
        profiles = [(load_targets(path), destination) for path, destination in profiles]
        directory = RUNS / args.run
        with run_lock(directory):
            binding = unique_json(bounded_file(directory / "binding.json", 65536, private=True))
            if binding["run"] != args.run or (directory / "cleanup.json").exists():
                raise ValueError("run is outside its approved live scope")
            if args.private_edge:
                federation_boundary(binding)
                if not args.identity_only or (directory / "cost-binding.json").exists():
                    cost_check(directory, binding, EDGE_PROFILE)
            else:
                cost_check(directory, binding)
            cloud_preflight(binding)
            identity_stage = EDGE_IDENTITY_STAGE if args.private_edge else "identity"
            identity = outputs(directory, identity_stage)["transport"]
            identity_inputs = directory / f"{identity_stage}.inputs.json"
            subjects = unique_json(bounded_file(identity_inputs, 65536, private=True))["subjects"]
            token_config = {"tenant_id": binding["tenant_id"], "transport_app_id": identity["app_id"],
                            "public_client_id": identity["public_client"], "subjects": subjects}
            if not args.identity_only:
                if args.private_edge:
                    edge = private_binding(directory, binding)
                    stage = EDGE_TRANSPORT_STAGE
                    host = edge["listener_host"]
                else:
                    stage = TRANSPORT_STAGE
                    host = f"{args.run}-apim.azure-api.net"
                endpoint = outputs(directory, stage)["transport"]
                expected = f"https://{host}/transport/mcp"
                expected_metadata = f"https://{host}/transport/oauth-protected-resource/mcp"
                if endpoint["url"] != expected or endpoint["metadata"] != expected_metadata:
                    raise ValueError("the live transport binding differs from the disposable route")
                if not observe_metadata(endpoint, binding["tenant_id"], identity["app_id"]):
                    raise ValueError("the metadata endpoint advertises unexpected authorization")
                if not args.private_edge and not observe_origin_denial(endpoint["origin"], args.run):
                    raise ValueError("an unauthenticated direct-origin request did not receive HTTP 403")
        credential = sign_in(token_config, args.as_subject, timeout=args.identity_timeout, transport=True)
        if args.identity_only:
            checkpoint_once(args.out, {"run": args.run, "subject": args.as_subject,
                                       "delegated_transport_token_verified": True, "observed_utc": utc().isoformat()})
            print(args.out)
            return 0
        with run_lock(directory):
            if (directory / "cleanup.json").exists():
                raise ValueError("run teardown already started")
            if args.private_edge:
                cost_check(directory, binding, EDGE_PROFILE)
                if private_binding(directory, binding) != edge:
                    raise ValueError("the private path binding changed after sign-in")
            else:
                cost_check(directory, binding)
            cloud_preflight(binding)
            max_probe_seconds = sum(5 * targets["timeout"] / 1000 for targets, _ in profiles)
            if timestamp(binding["expires_at"]) - utc() < timedelta(seconds=max_probe_seconds + 120):
                raise ValueError("the lease does not leave enough time for the probes and teardown")
            if outputs(directory, stage)["transport"] != endpoint:
                raise ValueError("the deployed transport binding changed after sign-in")
            parts = transport.target(expected)
            for targets, destination in profiles:
                hold, first, gap, timeout = (targets[key] / 1000 for key in TRANSPORT_THRESHOLDS)
                edge_options = {"mark_edge": True} if args.private_edge else {}
                receipt = transport.verify(parts, credential, timeout, hold, first, gap, True,
                                           require_gateway_id=True, expected_metadata=endpoint["metadata"],
                                           **edge_options)
                checkpoint_once(destination, receipt | {
                    "threshold_ms": {key: targets[key] for key in TRANSPORT_THRESHOLDS},
                    "fixture_scope": "remote", "run": args.run,
                    "resource_metadata_verified": True,
                    "observed_utc": utc().isoformat(),
                } | ({} if args.private_edge else {"direct_unauthenticated_status": 403}))
                print(destination, flush=True)
    except transport.ProbeError as error:
        parser.exit(2, f"Transport probe failed its protocol or timing check: {error}.\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError, http.client.HTTPException) as error:
        parser.exit(2, f"Transport probe stopped ({type(error).__name__}). Check the private run receipts.\n")


if __name__ == "__main__":
    main()
