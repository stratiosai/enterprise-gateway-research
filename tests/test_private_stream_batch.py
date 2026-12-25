import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from private_stream_batch import batch, caller_retryable_after_egress, caller_timed_out


class PrivateStreamBatchTest(TestCase):
    def run_batch(self, *, baseline_status, canary_log=True, signed_tool_list=True, delayed_log=False):
        calls = []
        with TemporaryDirectory() as temp:
            out = Path(temp)
            short, extended = out / "short.json", out / "extended.json"
            short.write_text("{}")
            extended.write_text("{}")
            args = SimpleNamespace(out=out, run="eg-123456789abc", certificate=out / "cert.json",
                                   ssh_key=out / "key", short=short, extended=extended, as_subject="A",
                                   try_entra_egress=True)

            def invoke(name, _script, options, credential):
                calls.append(name)
                if name == "baseline_preflight" and baseline_status != 204:
                    outcome = {"phase": "caller", "outcome": "response_timeout"}
                    if baseline_status is not None:
                        outcome["status"] = baseline_status
                    Path(options[-1]).write_text(json.dumps({"resource_metadata_verified": True, "preflight": [outcome]}))
                    return False
                if name.startswith(("baseline_preflight", "entra_preflight", "stream_", "signed_tool_list")):
                    self.assertEqual(credential, b"scoped-fixture")
                if name == "apim_canary_log":
                    return canary_log
                if name == "signed_tool_list":
                    return signed_tool_list
                if name == "joined_short" and delayed_log:
                    (out / f"step-{name}.json").write_text(json.dumps({"stderr": "gateway or runtime logs are still incomplete"}))
                    return False
                return True

            receipts = batch(args, b"scoped-fixture", invoke=invoke, pause=lambda _: None)
        return calls, receipts

    def test_signed_caller_timeout_reuses_lease_and_rolls_back_after_streams(self):
        calls, receipts = self.run_batch(baseline_status=None, canary_log=False)
        self.assertEqual(calls, ["azure_configuration", "baseline_preflight", "enable_entra_egress", "entra_preflight_1",
                                 "signed_tool_list", "stream_short", "stream_extended", "apim_canary_log",
                                 "joined_short", "joined_extended", "rollback_entra_egress"])
        self.assertFalse(receipts["apim_canary_log"])
        self.assertTrue(receipts["rollback_entra_egress"])

    def test_definite_denial_does_not_open_egress(self):
        calls, _ = self.run_batch(baseline_status=401)
        self.assertEqual(calls, ["azure_configuration", "baseline_preflight"])

    def test_retry_after_existing_egress_can_tolerate_an_identity_provider_backoff(self):
        rejected = {"resource_metadata_verified": True, "preflight": [{"phase": "caller", "status": 401}]}
        self.assertFalse(caller_timed_out(rejected))
        self.assertTrue(caller_retryable_after_egress(rejected))
        rejected["preflight"].append({"phase": "identity", "status": 401})
        self.assertFalse(caller_retryable_after_egress(rejected))

    def test_signed_json_failure_rolls_back_without_sending_stream_requests(self):
        calls, _ = self.run_batch(baseline_status=None, signed_tool_list=False)
        self.assertEqual(calls[-2:], ["signed_tool_list", "rollback_entra_egress"])
        self.assertNotIn("stream_short", calls)

    def test_delayed_log_retries_collection_without_repeating_streaming(self):
        calls, receipts = self.run_batch(baseline_status=204, delayed_log=True)
        self.assertFalse(receipts["joined_short"])
        self.assertTrue(receipts["retry_joined_short"])
        self.assertEqual(calls.count("stream_short"), 1)
        self.assertEqual(calls.count("stream_extended"), 1)
