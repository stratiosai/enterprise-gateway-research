"""Run private MCP diagnostics and timed proof on one already deployed Azure lease."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from scenario import checkpoint_once, digest, utc


def read_probe(path):
    return json.loads(path.read_text()) if path.is_file() else {}


def caller_timed_out(receipt):
    rows = receipt.get("preflight", [])
    return (receipt.get("resource_metadata_verified") is True and len(rows) == 1
            and rows[0].get("phase") == "caller" and rows[0].get("outcome") == "response_timeout"
            and "status" not in rows[0])


def caller_retryable_after_egress(receipt):
    rows = receipt.get("preflight", [])
    return caller_timed_out(receipt) or (len(rows) == 1 and rows[0].get("phase") == "caller"
                                          and rows[0].get("status") == 401)


def batch(args, token, *, invoke, pause=time.sleep):
    directory = args.out
    config = directory / "configuration"
    edge = ("--run", args.run, "--certificate", args.certificate, "--ssh-key", args.ssh_key,
            "--as-subject", args.as_subject, "--token-from-stdin")
    collect = ("--private-edge", "--run", args.run, "--out", config)
    receipts = {}

    def run(name, script, options, *, credential=None):
        success = invoke(name, script, options, credential)
        receipts[name] = success
        return success

    def probe(name):
        target = directory / f"{name}.json"
        ready = run(name, "edge_client_live.py", (*edge, "--preflight-only", "--out", target), credential=token)
        return ready, target

    if not run("azure_configuration", "collect_transport_path.py", ("configuration", *collect)):
        return receipts
    canary_selected = False
    try:
        ready, preflight = probe("baseline_preflight")
        if not ready and args.try_entra_egress and caller_timed_out(read_probe(preflight)):
            canary_selected = True
            if run("enable_entra_egress", "private_stream_entra_canary.py",
                   ("enable", "--run", args.run, "--out", directory / "egress-enabled.json")):
                # APIM can back off a failed JWKS fetch for five minutes. Allow
                # that interval to pass with finitely many calls in this lease.
                for index, delay in enumerate((5, 35, 60, 60, 60, 60, 35), 1):
                    pause(delay)
                    ready, preflight = probe(f"entra_preflight_{index}")
                    if ready or not caller_retryable_after_egress(read_probe(preflight)):
                        break

        if not ready:
            return receipts
        if not run("signed_tool_list", "edge_client_live.py",
                   (*edge, "--readiness-only", "--timing-targets", args.short, "--out", directory / "readiness.json"),
                   credential=token):
            return receipts

        completed = {}
        for label, timing in (("short", args.short), ("extended", args.extended)):
            target = directory / f"stream-{label}.json"
            if run(f"stream_{label}", "edge_client_live.py",
                   (*edge, "--timing-targets", timing, "--out", target), credential=token):
                completed[label] = target, timing
        run("apim_canary_log", "collect_transport_path.py", ("preflight-logs", *collect, "--probe", preflight,
                                                          "--polls", "5"))
        delayed = {}
        for label, (target, timing) in completed.items():
            name = f"joined_{label}"
            options = ("logs", *collect, "--probe", target, "--timing-targets", timing,
                       "--reviewed-timing-sha256", digest(timing), "--polls", "8")
            if not run(name, "collect_transport_path.py", options):
                result = read_probe(directory / f"step-{name}.json")
                if any(message in result.get("stderr", "") for message in ("logs are still incomplete", "query still unavailable")):
                    delayed[name] = options
        for name, options in delayed.items():
            run(f"retry_{name}", "collect_transport_path.py", options)
    finally:
        if canary_selected:
            run("rollback_entra_egress", "private_stream_entra_canary.py",
                ("rollback", "--run", args.run, "--out", directory / "egress-rolled-back.json"))
    return receipts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--as-subject", required=True, choices=("A", "B"))
    parser.add_argument("--try-entra-egress", action="store_true", help="Try the scoped NSG rule after a caller timeout")
    parser.add_argument("--work-minutes", type=int, default=15, help="Maximum probe and log collection window")
    for name in ("certificate", "ssh-key", "short", "extended", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run) or sys.stdin.isatty() or not 1 <= args.work_minutes <= 25:
        parser.error("use a bound run alias, a 1–25 minute probe window and a piped delegated token")
    token = sys.stdin.buffer.read(32769).strip()
    if not token or len(token) > 32768:
        parser.error("expected one bounded delegated token on standard input")
    args.out.mkdir(mode=0o700)
    deadline = time.monotonic() + 60 * args.work_minutes

    def invoke(name, script, options, credential):
        receipt = args.out / f"step-{name}.json"
        seconds = 120 if name == "rollback_entra_egress" else min(450, deadline - time.monotonic())
        if seconds <= 0:
            checkpoint_once(receipt, {"status": "past_batch_deadline"})
            return False
        script_path = Path(__file__).with_name(script)
        cmd = [sys.executable, str(script_path), *map(str, options)]
        try:
            result = subprocess.run(cmd, input=credential, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds)
        except subprocess.TimeoutExpired:
            checkpoint_once(receipt, {"status": "command_timed_out"})
            return False
        checkpoint_once(receipt, {"return_code": result.returncode,
                                  "stderr": result.stderr.decode(errors="replace")[:500]})
        return result.returncode == 0

    receipts = batch(args, token, invoke=invoke)
    required = {"azure_configuration", "signed_tool_list", "stream_short", "stream_extended", "apim_canary_log"}
    joined = all(receipts.get(f"joined_{label}") or receipts.get(f"retry_joined_{label}") for label in ("short", "extended"))
    success = all(receipts.get(name) is True for name in required) and joined and receipts.get("rollback_entra_egress", True)
    summary = args.out / "batch-summary.json"
    checkpoint_once(summary, {"run": args.run, "utc": utc().isoformat(), "batch_verified": success, "steps": receipts})
    print(summary)
    return 0 if success else 2


if __name__ == "__main__":
    raise SystemExit(main())
