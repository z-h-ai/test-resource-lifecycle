"""Offline Docker diagnostics: unavailable is not evidence of absence."""
from __future__ import annotations

import json
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from trl.core import Lifecycle, cleanup_ledger_resource, labels


class DockerInspectTests(unittest.TestCase):
    context = {"repository_id": "r", "run_id": "x", "execution_nonce": "n",
               "host_id": "h", "docker_context": "d"}

    def cleanup(self, kind, stderr, stdout="[]", code=1):
        runner = Mock(return_value=subprocess.CompletedProcess([], code, stdout, stderr))
        result = cleanup_ledger_resource({"kind": kind, "id": "owned-id"}, self.context,
                                         999999999.0, runner)
        runner.assert_called_once_with(["docker", kind, "inspect", "owned-id"], timeout=10, check=False)
        return result

    def test_only_complete_resource_specific_absence_is_idempotent(self):
        messages = {
            "container": ["No such container: owned-id"],
            "network": ["No such network: owned-id", "network owned-id not found"],
            "volume": ["No such volume: owned-id", "get owned-id: no such volume"],
        }
        for kind, variants in messages.items():
            for message in variants:
                for prefix in ("Error: ", "Error response from daemon: "):
                    with self.subTest(kind=kind, message=prefix + message):
                        self.assertEqual(self.cleanup(kind, prefix + message + "\n")["result"], "already_absent")
                        self.assertEqual(self.cleanup(kind, (prefix + message).lower())["result"], "already_absent")

    def test_transport_context_unknown_and_misattributed_errors_preserve_resources(self):
        errors = [
            'Cannot connect: dial unix /Users/test/.docker/run/docker.sock: connect: no such file or directory',
            'Cannot connect to the Docker daemon: connection refused',
            'permission denied while trying to connect to the Docker daemon socket',
            'context "owned-id": context not found',
            'request timed out', 'unexpected EOF', '',
            'Error: No such container: other-id',
            'Error: No such container: OWNED-ID',
            'Error: No such volume: other-id',
            'Error response from daemon: network other-id not found',
            'Error response from daemon: No such object: owned-id',
        ]
        for kind in ("container", "network", "volume"):
            for error in errors:
                with self.subTest(kind=kind, error=error):
                    self.assertEqual(self.cleanup(kind, error)["result"], "remove_failed")
            diagnostic = f"Error: No such {kind}: owned-id"
            for stdout, stderr in [("unexpected stdout", diagnostic),
                                   ("[]", diagnostic + "\nCannot connect to daemon"),
                                   ("[]", "prefix " + diagnostic),
                                   ("[]", diagnostic + "-different")]:
                with self.subTest(kind=kind, stdout=stdout, stderr=stderr):
                    self.assertEqual(self.cleanup(kind, stderr, stdout)["result"], "remove_failed")
            with self.subTest(kind=kind, error="invalid JSON with successful exit"):
                self.assertEqual(self.cleanup(kind, "", "not json", 0)["result"], "remove_failed")

    def test_timeout_is_failed_without_delete(self):
        runner = Mock(side_effect=subprocess.TimeoutExpired(["docker"], 10))
        result = cleanup_ledger_resource({"kind": "container", "id": "owned-id"}, self.context,
                                         999999999.0, runner)
        self.assertEqual(result["result"], "remove_failed")
        self.assertEqual(runner.call_count, 1)

    def test_disappearance_during_remove_requires_new_inspect_proof(self):
        for kind in ("container", "network", "volume"):
            with self.subTest(kind=kind), patch("trl.core.time.sleep"):
                runner = Mock(side_effect=[
                    subprocess.CompletedProcess([], 0, json.dumps([{"Labels": labels(self.context)}]), ""),
                    subprocess.CompletedProcess([], 1, "", "resource disappeared during removal"),
                    subprocess.CompletedProcess([], 1, "[]", f"Error: No such {kind}: owned-id"),
                ])
                result = cleanup_ledger_resource({"kind": kind, "id": "owned-id"}, self.context,
                                                 999999999.0, runner)
                self.assertEqual(result["result"], "already_absent")
                self.assertEqual(runner.call_count, 3)
                self.assertEqual(runner.call_args_list[-1].args[0], ["docker", kind, "inspect", "owned-id"])

    def test_receipt_retains_failure_then_same_owner_can_retry_after_recovery(self):
        for original_exit, received_signal in [(17, None), (None, signal.SIGTERM)]:
            with self.subTest(exit=original_exit, signal=received_signal), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                runner = Mock(return_value=subprocess.CompletedProcess([], 1, "[]",
                    "dial unix /tmp/docker.sock: connect: no such file or directory"))
                lifecycle = Lifecycle({"policy_version": 1, "repository_id": "example",
                    "profiles": {"test": {"resources": {}}}}, "test", root, "offline-inspect", root / "state",
                    command_runner=runner)
                lifecycle.add_resource("container", "owned-id", "test-db")
                nonce = lifecycle.nonce
                code, report = lifecycle.cleanup(original_exit, received_signal)
                self.assertEqual(code, 70)
                self.assertEqual(report["checks"], {"exit_code": original_exit, "signal": received_signal})
                self.assertEqual(report["cleanup"]["status"], "failed")
                self.assertEqual(report["cleanup"]["classification"], "infrastructure")
                self.assertTrue(report["cleanup"]["errors"])
                self.assertEqual(report["cleanup"]["residual"][0]["id"], "owned-id")
                persisted = json.loads((lifecycle.paths.global_dir / "resource-ledger.json").read_text())
                self.assertEqual(persisted["resources"][0]["state"], "remove_failed")
                self.assertEqual(persisted["context"]["execution_nonce"], nonce)
                runner.assert_called_once()
                # Recovery still enforces all labels and never removes a different run.
                foreign = {**labels(lifecycle.context), "com.z-h-ai.test.execution-nonce": "other"}
                runner.reset_mock()
                runner.return_value = subprocess.CompletedProcess([], 0, json.dumps([{"Labels": foreign}]), "")
                code, report = lifecycle.cleanup(original_exit, received_signal)
                self.assertEqual(code, 70)
                self.assertEqual(report["cleanup"]["actions"][0]["result"], "preserved_label_mismatch")
                runner.assert_called_once()
                runner.reset_mock()
                runner.side_effect = [subprocess.CompletedProcess([], 0,
                    json.dumps([{"Labels": labels(lifecycle.context)}]), ""),
                    subprocess.CompletedProcess([], 0, "owned-id", "")]
                code, report = lifecycle.cleanup(original_exit, received_signal)
                self.assertEqual(code, 128 + received_signal if received_signal else original_exit)
                self.assertEqual(report["cleanup"]["status"], "passed")
                self.assertEqual(report["cleanup"]["residual"], [])
                self.assertEqual(lifecycle.nonce, nonce)
                self.assertEqual(runner.call_args.args[0], ["docker", "rm", "-f", "owned-id"])


if __name__ == "__main__":
    unittest.main()
