from __future__ import annotations

import json
import os
import subprocess
import signal
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from trl.core import Lifecycle, cleanup_ledger_resource, owner_alive, process_birth, sweep_ledgers


class LifecycleTests(unittest.TestCase):
    def config(self, resources=None):
        return {"policy_version": 1, "repository_id": "example", "profiles": {"test": {"resources": resources or {}}}}

    def test_success_and_failure_exit_semantics(self):
        with tempfile.TemporaryDirectory() as raw, patch("trl.core.process_birth", return_value="birth"):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(), "test", root, "run-1", root / "state")
            self.assertEqual(lifecycle.environment["TRL_RUN_ID"], "run-1")
            self.assertEqual(lifecycle.environment["TRL_RUN_CONTEXT"], str(lifecycle.paths.global_dir / "run-context.json"))
            lifecycle.prepare()
            code, report = lifecycle.cleanup(23, None)
            self.assertEqual(code, 23)
            self.assertEqual(report["checks"]["exit_code"], 23)
            self.assertTrue((root / ".pipeline/test-resource-runs/run-1" / lifecycle.nonce / "cleanup-report.json").is_file())

    def test_filesystem_requires_marker_and_cleans(self):
        resources = {"filesystem": [{"name": "tmp", "path": ".tmp/${TRL_RUN_ID}"}]}
        with tempfile.TemporaryDirectory() as raw, patch("trl.core.process_birth", return_value="birth"):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(resources), "test", root, "run-2", root / "state")
            lifecycle.prepare()
            target = root / ".tmp/run-2"
            self.assertTrue(target.exists())
            code, report = lifecycle.cleanup(0, None)
            self.assertEqual(code, 0)
            self.assertFalse(target.exists())
            self.assertEqual(report["cleanup"]["status"], "passed")

    def test_label_mismatch_is_preserved(self):
        item = {"kind": "container", "id": "c1", "name": "db"}
        context = {"repository_id": "r", "run_id": "x", "execution_nonce": "n", "host_id": "h", "docker_context": "d"}
        def runner(argv, **kwargs):
            if "inspect" in argv:
                return subprocess.CompletedProcess(argv, 0, json.dumps([{"Config": {"Labels": {"com.z-h-ai.test.managed": "true"}}}]), "")
            raise AssertionError("foreign resource must not be removed")
        result = cleanup_ledger_resource(item, context, 999999999.0, runner)
        self.assertEqual(result["result"], "preserved_label_mismatch")

    def test_signal_exit_is_preserved(self):
        with tempfile.TemporaryDirectory() as raw, patch("trl.core.process_birth", return_value="birth"):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(), "test", root, "run-signal", root / "state")
            lifecycle.prepare()
            code, report = lifecycle.cleanup(None, signal.SIGTERM)
            self.assertEqual(code, 143)
            self.assertEqual(report["checks"]["signal"], signal.SIGTERM)

    def test_cleanup_failure_overrides_check_but_retains_it(self):
        resources = {"filesystem": [{"name": "tmp", "path": ".tmp/${TRL_RUN_ID}"}]}
        with tempfile.TemporaryDirectory() as raw, patch("trl.core.process_birth", return_value="birth"):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(resources), "test", root, "run-fail", root / "state")
            lifecycle.prepare()
            marker = root / ".tmp/run-fail/.trl-owner.json"
            marker.unlink()
            code, report = lifecycle.cleanup(17, None)
            self.assertEqual(code, 70)
            self.assertEqual(report["checks"]["exit_code"], 17)
            self.assertEqual(report["cleanup"]["classification"], "infrastructure")

    def test_process_birth_is_locale_and_timezone_stable(self):
        completed = subprocess.CompletedProcess(
            ["ps"], 0, "Fri Aug 28 06:00:11 2026\n", "",
        )
        with patch("trl.core.platform.system", return_value="Darwin"), patch(
            "trl.core.subprocess.run", return_value=completed,
        ) as run:
            birth = process_birth(123)
        self.assertTrue(birth.startswith("v2:"))
        identity_env = run.call_args.kwargs["env"]
        self.assertEqual(identity_env["LC_ALL"], "C")
        self.assertEqual(identity_env["LANG"], "C")
        self.assertEqual(identity_env["TZ"], "UTC")

    def test_process_birth_matches_across_caller_locales(self):
        with patch.dict(os.environ, {"LC_ALL": "zh_CN.UTF-8", "TZ": "America/Los_Angeles"}):
            localized = process_birth(os.getpid())
        with patch.dict(os.environ, {"LC_ALL": "C", "TZ": "UTC"}):
            canonical = process_birth(os.getpid())
        self.assertEqual(localized, canonical)

    def test_live_legacy_owner_is_preserved_fail_closed(self):
        owner = {"host_id": "host", "pid": 123, "process_birth": "legacy-hash"}
        with patch("trl.core.os.kill") as kill, patch(
            "trl.core.process_birth",
        ) as current_birth:
            self.assertTrue(owner_alive(owner, "host"))
        kill.assert_called_once_with(123, 0)
        current_birth.assert_not_called()

    def test_malformed_versioned_owner_is_preserved_fail_closed(self):
        owner = {"host_id": "host", "pid": 123, "process_birth": "v2:not-a-digest"}
        with patch("trl.core.os.kill"), patch("trl.core.process_birth") as current_birth:
            self.assertTrue(owner_alive(owner, "host"))
        current_birth.assert_not_called()

    def test_identity_read_failure_preserves_live_current_owner(self):
        owner = {"host_id": "host", "pid": 123, "process_birth": "v2:recorded"}
        with patch("trl.core.os.kill"), patch(
            "trl.core.process_birth", side_effect=RuntimeError("unavailable"),
        ):
            self.assertTrue(owner_alive(owner, "host"))

    def test_current_owner_requires_exact_birth_match(self):
        recorded = f"v2:{'a' * 64}"
        owner = {"host_id": "host", "pid": 123, "process_birth": recorded}
        with patch("trl.core.os.kill"), patch("trl.core.process_birth", return_value=recorded):
            self.assertTrue(owner_alive(owner, "host"))
        with patch("trl.core.os.kill"), patch(
            "trl.core.process_birth", return_value=f"v2:{'b' * 64}",
        ):
            self.assertFalse(owner_alive(owner, "host"))

    def test_legacy_process_resource_is_never_killed_without_stable_proof(self):
        item = {
            "kind": "process", "id": "123", "name": "child",
            "process_birth": "legacy-hash",
        }
        with patch("trl.core.os.kill") as kill:
            result = cleanup_ledger_resource(item, {}, 999999999.0, Mock())
        self.assertEqual(result["result"], "preserved_legacy_identity")
        kill.assert_called_once_with(123, 0)


if __name__ == "__main__":
    unittest.main()


def dead_owner():
    return {"pid": 999999, "host_id": "h", "process_birth": f"v2:{'a' * 64}"}


class SweepLedgerTests(unittest.TestCase):
    def write_ledger(
        self, root: Path, run_id: str, resources, *, docker_context="none",
        owner=None, lifecycle_mode=None, session_status=None,
    ):
        nonce = f"nonce-{run_id}"
        run_dir = root / "state" / "test-resource-lifecycle" / "runs" / "repo" / run_id / nonce
        run_dir.mkdir(parents=True)
        context = {
            "policy_version": 1, "repository_id": "repo", "profile": "test",
            "run_id": run_id, "execution_nonce": nonce, "host_id": "h",
            "docker_context": docker_context, "owner": owner or dead_owner(),
        }
        if lifecycle_mode:
            context["lifecycle_mode"] = lifecycle_mode
        if session_status:
            context["session_status"] = session_status
        path = run_dir / "resource-ledger.json"
        path.write_text(
            json.dumps({"context": context, "resources": resources, "updated_at": "2026-12-08T00:00:00+00:00"}),
            encoding="utf-8",
        )
        return path

    def sweep(self, root: Path):
        return sweep_ledgers(
            repository_id="repo", all_repos=False, immediate=True,
            state_root=root / "state", current_host="h",
        )

    def test_terminal_ledgers_and_empty_ledgers_skip_docker(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            path = self.write_ledger(root, "done-1", [
                {"kind": "container", "id": "c1", "state": "removed"},
                {"kind": "volume", "id": "v1", "state": "already_absent"},
            ], docker_context="foreign")
            self.write_ledger(root, "done-2", [], docker_context="foreign")
            with patch("trl.core.docker_context_hash") as context_hash, patch(
                "trl.core.cleanup_ledger_resource",
            ) as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["already_swept", "already_swept"])
            self.assertEqual({o["ledger"] for o in outcomes}, {
                str(path), str(root / "state/test-resource-lifecycle/runs/repo/done-2/nonce-done-2/resource-ledger.json"),
            })
            context_hash.assert_not_called()
            cleanup.assert_not_called()
            self.assertIn('"state": "removed"', path.read_text())

    def test_terminal_check_uses_only_trl_written_states(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self.write_ledger(root, "mixed", [
                {"kind": "container", "id": "c1", "state": "removed"},
                {"kind": "volume", "id": "v2", "state": "preserved_label_mismatch"},
            ], docker_context="none")

            def remove(item, context, deadline, runner=None):
                return {"kind": item["kind"], "id": item["id"], "result": "removed", "attempts": 1}

            with patch("trl.core.cleanup_ledger_resource", side_effect=remove) as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["swept"])
            self.assertEqual(cleanup.call_count, 2, "mixed ledgers keep the unchanged per-resource sweep path")

    def test_nonterminal_ledgers_are_swept_and_hash_is_computed_once(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            first = self.write_ledger(root, "live-1", [
                {"kind": "container", "id": "c1", "state": "created"},
            ], docker_context="d")
            second = self.write_ledger(root, "live-2", [
                {"kind": "volume", "id": "v1", "state": "created"},
                {"kind": "network", "id": "n1", "state": "created"},
            ], docker_context="d")

            def remove(item, context, deadline, runner=None):
                return {"kind": item["kind"], "id": item["id"], "result": "removed", "attempts": 1}

            with patch("trl.core.docker_context_hash", return_value="d") as context_hash, patch(
                "trl.core.cleanup_ledger_resource", side_effect=remove,
            ) as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["swept", "swept"])
            self.assertEqual(context_hash.call_count, 1, "Docker context must be hashed at most once per sweep")
            self.assertEqual(cleanup.call_count, 3, "every non-terminal resource keeps the per-resource sweep path")
            for path in (first, second):
                payload = json.loads(path.read_text())
                self.assertTrue(all(item["state"] == "removed" for item in payload["resources"]))

    def test_foreign_context_nonterminal_ledger_is_preserved_unchanged(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            path = self.write_ledger(root, "foreign", [
                {"kind": "container", "id": "c1", "state": "created"},
            ], docker_context="d")
            original = path.read_text()
            with patch("trl.core.docker_context_hash", return_value="other") as context_hash, patch(
                "trl.core.cleanup_ledger_resource",
            ) as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["preserved_host_or_context_mismatch"])
            context_hash.assert_called_once()
            cleanup.assert_not_called()
            self.assertEqual(path.read_text(), original)

    def test_active_owner_is_preserved_before_any_resource_work(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            owner = {"pid": 123, "host_id": "h", "process_birth": f"v2:{'a' * 64}"}
            self.write_ledger(root, "active", [
                {"kind": "container", "id": "c1", "state": "created"},
            ], docker_context="current", owner=owner)
            with patch("trl.core.docker_context_hash", return_value="current"), patch(
                "trl.core.os.kill",
            ) as kill, patch("trl.core.process_birth", return_value=owner["process_birth"]), patch(
                "trl.core.cleanup_ledger_resource",
            ) as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["preserved_active_owner"])
            kill.assert_called_once_with(123, 0)
            cleanup.assert_not_called()

    def test_candidate_waiting_flow_is_unchanged_for_nonterminal_ledgers(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self.write_ledger(root, "candidate", [
                {"kind": "container", "id": "c1", "state": "created"},
            ], docker_context="none")
            with patch("trl.core.cleanup_ledger_resource") as cleanup:
                first = sweep_ledgers(
                    repository_id="repo", all_repos=False, immediate=False,
                    state_root=root / "state", current_host="h",
                )
                second = sweep_ledgers(
                    repository_id="repo", all_repos=False, immediate=False,
                    state_root=root / "state", current_host="h",
                )
            self.assertEqual([o["result"] for o in first], ["candidate_recorded"])
            self.assertEqual([o["result"] for o in second], ["candidate_waiting"])
            cleanup.assert_not_called()

    def test_session_ledgers_never_take_the_terminal_shortcut(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self.write_ledger(root, "session", [
                {"kind": "container", "id": "c1", "state": "removed"},
            ], docker_context="none", lifecycle_mode="session", session_status="open")
            with patch("trl.core.cleanup_ledger_resource") as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["preserved_missing_session_private"])
            cleanup.assert_not_called()


class PostgresSettingsTests(unittest.TestCase):
    def config(self, entry):
        return {
            "policy_version": 1, "repository_id": "example",
            "profiles": {"test": {"resources": {"postgresql": [entry]}}},
        }

    def entry(self, **extra):
        base = {
            "name": "db", "database": "example_test", "username": "test",
            "password_env": "PW", "inject_url_env": "DATABASE_URL",
        }
        base.update(extra)
        return base

    def runner_mock(self):
        runner = Mock()

        def respond(argv, **kwargs):
            if argv[:2] == ["docker", "volume"]:
                return subprocess.CompletedProcess(argv, 0, "vol-1\n", "")
            if argv[:2] == ["docker", "run"]:
                return subprocess.CompletedProcess(argv, 0, "container-1\n", "")
            if argv[:2] == ["docker", "port"]:
                return subprocess.CompletedProcess(argv, 0, "127.0.0.1:55432\n", "")
            if "pg_isready" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(f"unexpected command: {argv}")

        runner.side_effect = respond
        return runner

    def docker_run_argv(self, lifecycle):
        for call in lifecycle.runner.call_args_list:
            argv = call.args[0]
            if argv[:2] == ["docker", "run"]:
                return argv
        self.fail("docker run was not invoked")

    def test_settings_are_appended_after_the_image(self):
        entry = self.entry(settings={"fsync": "off", "synchronous_commit": "off"})
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value="birth",
        ), patch("trl.core.docker_context_hash", return_value="d"):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(entry), "test", root, "run-settings", root / "state", command_runner=self.runner_mock())
            lifecycle.prepare()
        argv = self.docker_run_argv(lifecycle)
        image = "postgres:16-alpine"
        self.assertEqual(argv[argv.index(image) + 1:], ["-c", "fsync=off", "-c", "synchronous_commit=off"])

    def test_no_settings_keeps_docker_run_unchanged(self):
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value="birth",
        ), patch("trl.core.docker_context_hash", return_value="d"):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-plain", root / "state", command_runner=self.runner_mock())
            lifecycle.prepare()
        argv = self.docker_run_argv(lifecycle)
        image = "postgres:16-alpine"
        self.assertEqual(argv.index(image), len(argv) - 1)
