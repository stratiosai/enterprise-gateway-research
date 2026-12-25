"""Run the leased private employee probe through an Azure Bastion SSH tunnel."""

import argparse
from contextlib import contextmanager
from datetime import timedelta
import json
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

import requests

from collect_transport_path import private_binding
from lab_cost import timestamp
from protected_login import sign_in, verify_subject
from protected_stage import EDGE_CLIENT_STAGE, EDGE_IDENTITY_STAGE, EDGE_PROFILE, EDGE_TRANSPORT_STAGE, cloud_preflight, cost_check, outputs
from receipt_signatures import bounded_file, unique_json
from scenario import RUNS, az, checkpoint_once, command, digest, read, rg_scope, run_lock, utc
from transport import PRIVATE_TOOL_LIST_TIMEOUT
from transport_live import load_targets
from verify_edge_lab import edge_binding


def trusted_host_key(serial_log, run):
    keys = re.findall(rf"(?m)^LABHOSTKEY {re.escape(run)} (ssh-ed25519 [A-Za-z0-9+/]+={{0,2}})(?: [^\r\n]+)?\r?$", serial_log)
    if len(set(keys)) != 1:
        raise ValueError("Azure boot diagnostics did not report one stable SSH host key")
    return keys[0]


def read_serial_log(uri):
    target = urlsplit(uri)
    storage_host = r"[a-z0-9][a-z0-9-]{0,62}\.(?:blob\.core\.windows\.net|z[0-9]+\.blob\.storage\.azure\.net)"
    if (target.scheme != "https" or not re.fullmatch(storage_host, target.hostname or "")
            or target.username is not None or target.password is not None or target.port not in (None, 443) or target.fragment
            or not target.path.endswith(".serialconsole.log") or not target.query):
        raise ValueError("unexpected serial diagnostics URL")
    limit = 4 * 1024 * 1024
    data = bytearray()
    with requests.get(uri, headers={"Accept-Encoding": "identity"}, stream=True,
                      allow_redirects=False, timeout=(5, 10)) as response:
        if response.status_code != 200:
            raise ValueError("serial diagnostics are unavailable")
        for chunk in response.iter_content(chunk_size=65536):
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError("serial diagnostics exceed the approved read limit")
    # The boot console may contain truncated UTF-8. The host-key marker is ASCII.
    return data.decode("ascii", errors="replace")


def ssh_host_key(manifest, name):
    vm_id = f"{rg_scope(manifest)}/providers/Microsoft.Compute/virtualMachines/{name}"
    endpoint = ("https://management.azure.com" + vm_id + "/retrieveBootDiagnosticsData"
                "?api-version=2025-11-01&sasUriExpirationTimeInMinutes=5")
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            diagnostics = json.loads(command("az", "rest", "--method", "post", "--url", endpoint,
                                             "--subscription", manifest["subscription_id"],
                                             "--only-show-errors", "-o", "json", timeout=15))
            return trusted_host_key(read_serial_log(diagnostics["serialConsoleLogBlobUri"]), manifest["run"])
        except (KeyError, ValueError, OSError, requests.RequestException, subprocess.TimeoutExpired):
            pass
        time.sleep(5)
    raise ValueError("the approved VM did not publish its SSH host key")


@contextmanager
def bastion_tunnel(manifest, vm_id, bastion):
    with socket.socket() as local:
        local.bind(("127.0.0.1", 0))
        port = local.getsockname()[1]
    command = ["az", "network", "bastion", "tunnel", "--name", bastion, "--resource-group", "rg-" + manifest["run"],
               "--subscription", manifest["subscription_id"], "--target-resource-id", vm_id,
               "--resource-port", "22", "--port", str(port), "--only-show-errors"]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as tunnel:
        try:
            deadline = time.monotonic() + 75
            while time.monotonic() < deadline:
                if tunnel.poll() is not None:
                    raise ValueError("Azure Bastion tunnel exited")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(1)
            else:
                raise ValueError("Azure Bastion tunnel did not start")
            yield port
        finally:
            if tunnel.poll() is None:
                tunnel.terminate()
                try:
                    tunnel.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    tunnel.kill()
                    tunnel.wait()


def invoke_worker(port, host_key, private_key, packet, timeout):
    worker = Path(__file__).with_name("private_edge_probe_worker.py").read_text()
    with TemporaryDirectory(prefix="edge-host-") as scratch:
        known_hosts = Path(scratch) / "known_hosts"
        known_hosts.write_text(f"[127.0.0.1]:{port} {host_key}\n")
        command = ["ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                   "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
                   "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15",
                   "-i", str(private_key), "-p", str(port), "labprobe@127.0.0.1",
                   "python3 -c " + shlex.quote(worker)]
        result = subprocess.run(command, input=json.dumps(packet), capture_output=True, text=True, timeout=timeout)
    if result.returncode or len(result.stdout) > 524288:
        safe = re.fullmatch(r"Isolated employee probe failed \(([A-Za-z0-9 ]{1,50})\)", result.stderr.strip())
        detail = f" ({safe[1]})" if safe else ""
        raise RuntimeError(f"the pinned SSH worker did not complete the employee probe{detail}")
    return unique_json(result.stdout.encode())


def scoped_client(directory, manifest, edge):
    client = outputs(directory, EDGE_CLIENT_STAGE)["client"]
    run = manifest["run"]
    vm_id = f"{rg_scope(manifest)}/providers/Microsoft.Compute/virtualMachines/{run}-employee-client"
    if (client["vm_id"].lower() != vm_id.lower() or client["bastion_name"] != run + "-bastion"
            or client["listener"] != edge["listener_host"]):
        raise ValueError("employee runner is not the leased Bastion target and listener")
    bastion_id = f"{rg_scope(manifest)}/providers/Microsoft.Network/bastionHosts/{client['bastion_name']}"
    live = az(manifest, "resource", "show", "--ids", bastion_id, "--api-version", "2024-05-01")
    if (live["id"].lower() != bastion_id.lower() or live["sku"]["name"] != "Standard"
            or live["properties"]["enableTunneling"] is not True):
        raise ValueError("Azure did not return the leased native Bastion tunnel")
    return client


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--as-subject", choices=("A", "B"))
    parser.add_argument("--token-from-stdin", action="store_true", help="Read one delegated token from a private controller pipe")
    parser.add_argument("--timing-targets", type=Path)
    parser.add_argument("--perimeter-snapshot", type=Path)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--readiness-only", action="store_true", help="Stop after the signed JSON tool list")
    checks.add_argument("--preflight-only", action="store_true", help="Measure the three private APIM dependency checks")
    for option in ("certificate", "ssh-key", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("use a bound run alias")
    if args.perimeter_snapshot is None and not (args.as_subject and (args.timing_targets or args.preflight_only)):
        parser.error("provide a perimeter snapshot or the subject and reviewed streaming timing targets")
    if args.token_from_stdin and args.perimeter_snapshot is not None:
        parser.error("the perimeter control has no delegated token")
    if (args.readiness_only or args.preflight_only) and args.perimeter_snapshot is not None:
        parser.error("readiness requires the authenticated streaming route")
    directory = RUNS / args.run
    try:
        timing = load_targets(args.timing_targets) if args.timing_targets else None
        certificate = unique_json(bounded_file(args.certificate, 65536, private=True))
        private_key = args.ssh_key.resolve(strict=True)
        if private_key.stat().st_mode & 0o077 or args.out.exists() or args.out.is_symlink():
            raise ValueError("use a protected SSH key and new probe destination")
        with run_lock(directory):
            manifest = read(directory / "binding.json")
            if manifest["run"] != args.run or (directory / "cleanup.json").exists():
                raise ValueError("the employee run is closed or out of scope")
            cost_check(directory, manifest, EDGE_PROFILE)
            cloud_preflight(manifest)
            if args.perimeter_snapshot:
                from protected_stage import EDGE_STAGE

                deployed = outputs(directory, EDGE_STAGE)
                snapshot = unique_json(bounded_file(args.perimeter_snapshot, 65536, private=True))
                if snapshot != {"edge": deployed["employee_edge_proof"], "network": deployed["network_proof"]}:
                    raise ValueError("perimeter snapshot differs from the deployed employee WAF")
                snapshot_sha = digest(args.perimeter_snapshot)
                edge = edge_binding(manifest, snapshot)
            else:
                edge = private_binding(directory, manifest)
            client = scoped_client(directory, manifest, edge)
            if (certificate["run"] != args.run or certificate["hostname"] != edge["listener_host"]
                    or certificate["certificate_issued"] is not True or timestamp(certificate["expires_at"]) <= utc()):
                raise ValueError("employee certificate differs from the deployed listener")
            if args.perimeter_snapshot:
                host_key = ssh_host_key(manifest, args.run + "-employee-client")
                packet = {"perimeter_only": True, "run": args.run, "url": "https://" + edge["listener_host"],
                          "path": edge["probe_path"], "client_ipv4": client["client_ipv4"],
                          "listener_ipv4": edge["listener_ip"], "apim_ipv4": edge["gateway_private_ip"],
                          "public_certificate_pem": certificate["public_certificate_pem"]}
                with bastion_tunnel(manifest, client["vm_id"], client["bastion_name"]) as port:
                    receipt = invoke_worker(port, host_key, private_key, packet, 90)
                if receipt.get("run") != args.run or receipt.get("listener_dns") != edge["listener_ip"]:
                    raise ValueError("employee perimeter receipt differs from the run")
                receipt.pop("run")
                checkpoint_once(args.out, {"run": args.run, "plane": "inside", "bindings_sha256": snapshot_sha,
                                           "observed": receipt, "utc": utc().isoformat()})
                print(args.out)
                return
            identity = outputs(directory, EDGE_IDENTITY_STAGE)["transport"]
            subjects = read(directory / f"{EDGE_IDENTITY_STAGE}.inputs.json")["subjects"]
            endpoint = outputs(directory, EDGE_TRANSPORT_STAGE)["transport"]
            listener = "https://" + edge["listener_host"] + "/transport"
            if (endpoint["url"] != listener + "/mcp"
                    or endpoint["metadata"] != listener + "/oauth-protected-resource/mcp"):
                raise ValueError("employee certificate, resource metadata or route differs from the deployed listener")

        host_key = ssh_host_key(manifest, args.run + "-employee-client")
        caller = {"tenant_id": manifest["tenant_id"], "transport_app_id": identity["app_id"],
                  "public_client_id": identity["public_client"], "subjects": subjects}
        if args.token_from_stdin:
            if sys.stdin.isatty():
                raise ValueError("pipe the token from the approved controller")
            encoded = sys.stdin.buffer.read(32769)
            if len(encoded) > 32768:
                raise ValueError("delegated token exceeds its allowed size")
            token = verify_subject(caller, args.as_subject, encoded.decode("ascii").strip(), transport=True)
        else:
            token = sign_in(caller, args.as_subject, transport=True)
        if args.preflight_only:
            timeout = 100
        else:
            stream_timeout = timing["timeout"] / 1000
            timed_requests = 1 if args.readiness_only else 4
            timeout = timed_requests * stream_timeout + max(stream_timeout, PRIVATE_TOOL_LIST_TIMEOUT) + 40
        packet = {"run": args.run, "url": endpoint["url"], "listener_ipv4": edge["listener_ip"],
                  "apim_ipv4": edge["gateway_private_ip"], "public_certificate_pem": certificate["public_certificate_pem"],
                  "metadata_url": endpoint["metadata"], "transport_source": Path(__file__).with_name("transport.py").read_text(),
                  "metadata": {"resource": endpoint["url"], "authorization_servers": [
                      f"https://login.microsoftonline.com/{manifest['tenant_id']}/v2.0"],
                      "scopes_supported": [f"api://{identity['app_id']}/Transport.Probe"], "bearer_methods_supported": ["header"]},
                  "token": token, "timing": timing, "readiness_only": args.readiness_only,
                  "preflight_only": args.preflight_only}
        with run_lock(directory):
            if ((directory / "cleanup.json").exists() or timestamp(manifest["expires_at"]) - utc() < timedelta(seconds=timeout + 200)
                    or outputs(directory, EDGE_TRANSPORT_STAGE)["transport"] != endpoint):
                raise ValueError("the route changed or insufficient lease remains to probe and tear down")
            with bastion_tunnel(manifest, client["vm_id"], client["bastion_name"]) as port:
                receipt = invoke_worker(port, host_key, private_key, packet, timeout)
            if (receipt.get("run") != args.run or receipt.get("url") != endpoint["url"]
                    or receipt.get("private_dns_verified") is not True or receipt.get("direct_apim_timeout") is not True
                    or (receipt.get("readiness_verified") is True) != args.readiness_only
                    or ("preflight_passed" in receipt) != args.preflight_only):
                raise ValueError("isolated employee probe returned an unexpected receipt")
            checkpoint_once(args.out, receipt)
        print(args.out)
        if args.preflight_only and receipt["preflight_passed"] is not True:
            return 2
    except (KeyError, OSError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        message = str(error)
        if not re.fullmatch(r"the pinned SSH worker did not complete the employee probe(?: \([A-Za-z0-9 ]{1,50}\))?", message):
            message = type(error).__name__
        parser.exit(2, f"Employee client stopped ({message}). Inspect the scoped Azure run.\n")


if __name__ == "__main__":
    raise SystemExit(main())
