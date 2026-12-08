from __future__ import annotations

import json
import os
import subprocess
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from trl.core import EXIT_INFRASTRUCTURE, CommandError, Lifecycle, cleanup_ledger_resource, owner_alive, process_birth, sweep_ledgers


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

    def test_malformed_resources_are_preserved_and_sweep_survives(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            cases = {}
            cases["dict"] = self.write_ledger(root, "bad-shape", {"0": {"kind": "container"}}, docker_context="none")
            cases["items"] = self.write_ledger(root, "bad-items", [{"state": "created"}, "junk"], docker_context="none")
            cases["string"] = self.write_ledger(root, "bad-type", "not-a-list", docker_context="none")
            originals = {name: path.read_text() for name, path in cases.items()}
            with patch("trl.core.cleanup_ledger_resource") as cleanup, patch(
                "trl.core.docker_context_hash",
            ) as context_hash:
                outcomes = self.sweep(root)
            self.assertEqual(
                sorted(o["result"] for o in outcomes), ["preserved_invalid_ledger"] * 3,
                "a malformed resources array must not abort the sweep",
            )
            cleanup.assert_not_called()
            context_hash.assert_not_called()
            for name, path in cases.items():
                self.assertEqual(path.read_text(), originals[name], "the malformed ledger must be preserved unchanged")

    def test_non_string_resource_state_does_not_crash_the_sweep(self):
        # A resource whose state is not even a string (here: a list) may not
        # raise on the terminal-state membership check.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            path = self.write_ledger(root, "list-state", [
                {"kind": "container", "id": "c1", "state": ["removed"]},
            ], docker_context="none")

            def remove(item, context, deadline, runner=None):
                return {"kind": item["kind"], "id": item["id"], "result": "removed", "attempts": 1}

            with patch("trl.core.cleanup_ledger_resource", side_effect=remove) as cleanup:
                outcomes = self.sweep(root)
            self.assertEqual([o["result"] for o in outcomes], ["swept"])
            self.assertEqual(cleanup.call_count, 1)
            self.assertIn('"state": "removed"', path.read_text())

    def test_malformed_resources_are_preserved_regardless_of_owner_liveness(self):
        live_owner = {"pid": os.getpid(), "host_id": "h", "process_birth": process_birth(os.getpid())}
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            alive = self.write_ledger(root, "bad-alive", {"0": {}}, docker_context="none", owner=live_owner)
            dead = self.write_ledger(root, "bad-dead", [{"kind": "container"}], docker_context="none", owner=dead_owner())
            alive_before, dead_before = alive.read_text(), dead.read_text()
            outcomes = self.sweep(root)  # no mocks: the sweep must not raise
            self.assertEqual(
                sorted(o["result"] for o in outcomes), ["preserved_invalid_ledger", "preserved_invalid_ledger"],
            )
            self.assertEqual(alive.read_text(), alive_before)
            self.assertEqual(dead.read_text(), dead_before)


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


NATIVE_BINARIES = {"initdb": "/usr/bin/initdb", "postgres": "/usr/bin/postgres", "pg_isready": "/usr/bin/pg_isready"}


class NativePostgresMockTests(unittest.TestCase):
    def config(self, entry):
        return {
            "policy_version": 1, "repository_id": "example",
            "profiles": {"test": {"resources": {"postgresql": [entry]}}},
        }

    def entry(self, **extra):
        base = {
            "name": "db", "database": "example_test", "username": "test",
            "password_env": "PW", "inject_url_env": "DATABASE_URL", "mode": "native",
        }
        base.update(extra)
        return base

    def prepare(self, root: Path, entry, *, runner=None):
        runner = runner or self.runner_mock()
        fake_process = Mock(pid=4242)
        fake_process.poll = Mock(return_value=None)
        with patch("trl.core.process_birth", return_value=f"v2:{'a' * 64}"), patch(
            "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name),
        ), patch("trl.core.os.geteuid", return_value=501), patch(
            "trl.core.subprocess.Popen", return_value=fake_process,
        ) as popen:
            lifecycle = Lifecycle(self.config(entry), "test", root, "run-native", root / "state", command_runner=runner)
            lifecycle.prepare()
        return lifecycle, popen, fake_process

    def runner_mock(self):
        runner = Mock()

        def respond(argv, **kwargs):
            joined = " ".join(argv)
            if NATIVE_BINARIES["initdb"] in joined:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if NATIVE_BINARIES["postgres"] in joined:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if NATIVE_BINARIES["pg_isready"] in joined:
                return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(f"unexpected command: {argv}")

        runner.side_effect = respond
        return runner

    def calls_for(self, runner, binary):
        return [call for call in runner.call_args_list if call.args[0][0] == binary]

    def test_native_prepare_uses_initdb_single_user_and_registers_both_resources(self):
        entry = self.entry(settings={"fsync": "off"})
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runner = self.runner_mock()
            lifecycle, popen, fake_process = self.prepare(root, entry, runner=runner)
            data_dir = lifecycle.paths.global_dir / "pgdata-db"
            initdb_calls = self.calls_for(runner, NATIVE_BINARIES["initdb"])
            self.assertEqual(len(initdb_calls), 1)
            self.assertEqual(initdb_calls[0].args[0], [
                "/usr/bin/initdb", "--pgdata", str(data_dir), "--username", "test",
                "--encoding", "UTF8", "--no-locale", "--auth-host", "scram-sha-256",
            ])
            self.assertFalse(
                any(path.name.startswith(".pgpw-") for path in lifecycle.paths.global_dir.iterdir()),
                "no password file may exist in the run directory at all",
            )
            single_calls = self.calls_for(runner, NATIVE_BINARIES["postgres"])
            self.assertEqual(len(single_calls), 1)
            self.assertEqual(single_calls[0].args[0], ["/usr/bin/postgres", "--single", "-D", str(data_dir), "postgres"])
            sql = single_calls[0].kwargs["input"]
            self.assertIn("CREATE DATABASE example_test;", sql)
            self.assertIn("ALTER USER test WITH PASSWORD E'", sql)
            isready_calls = self.calls_for(runner, NATIVE_BINARIES["pg_isready"])
            self.assertEqual(isready_calls[0].args[0][:1], ["/usr/bin/pg_isready"])
            self.assertEqual(popen.call_count, 1)
            spawn_argv = popen.call_args.args[0]
            port = spawn_argv[spawn_argv.index("-p") + 1]
            # The server argv rides behind the gated python launcher.
            self.assertEqual(spawn_argv[:2], [sys.executable, "-c"])
            self.assertTrue(spawn_argv[2].startswith("import os,sys"))
            self.assertTrue(spawn_argv[3].isdigit() and spawn_argv[4].isdigit())
            self.assertEqual(
                {str(filedes) for filedes in popen.call_args.kwargs["pass_fds"]},
                {spawn_argv[3], spawn_argv[4]},
            )
            self.assertEqual(spawn_argv[5:], [
                "/usr/bin/postgres", "-D", str(data_dir),
                "-h", "127.0.0.1", "-p", port, "-c", "fsync=off",
                "-c", "unix_socket_directories=",
            ])
            self.assertEqual(popen.call_args.kwargs["start_new_session"], True)
            resources = lifecycle.ledger["resources"]
            self.assertEqual(resources[0]["kind"], "filesystem")
            self.assertEqual(resources[0]["id"], str(data_dir))
            self.assertEqual(resources[0]["adapter"], "postgresql-native")
            self.assertEqual(resources[0]["port"], int(port))
            self.assertEqual(resources[0]["data_dir"], str(data_dir))
            self.assertEqual(resources[1]["kind"], "process")
            self.assertEqual(resources[1]["id"], "4242")
            self.assertEqual(resources[1]["adapter"], "postgresql-native")
            self.assertEqual(resources[1]["port"], int(port))
            self.assertEqual(resources[1]["data_dir"], str(data_dir))
            self.assertTrue((data_dir / ".trl-owner.json").is_file())
            self.assertEqual(
                lifecycle.environment["DATABASE_URL"],
                f"postgresql://test:{lifecycle.secrets[0]}@127.0.0.1:{port}/example_test",
            )

    def test_native_profile_does_not_require_docker(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with patch("trl.core.docker_context_hash") as context_hash:
                lifecycle, popen, fake_process = self.prepare(root, self.entry())
            context_hash.assert_not_called()
            self.assertEqual(lifecycle.docker_context, "none")
            self.assertIsNone(lifecycle.docker_error)

    def test_missing_binaries_fail_preparation_without_fallback(self):
        runner = Mock()
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value="birth",
        ), patch("trl.core.shutil.which", side_effect=lambda name: {"initdb": "/usr/bin/initdb"}.get(name)), patch(
            "trl.core.os.geteuid", return_value=501,
        ):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-missing", root / "state", command_runner=runner)
            with self.assertRaisesRegex(RuntimeError, "pg_isready, postgres"):
                lifecycle.prepare()
        runner.assert_not_called()

    def test_root_requires_a_droppable_account(self):
        runner = Mock()
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value="birth",
        ), patch("trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name)), patch(
            "trl.core.os.geteuid", return_value=0,
        ), patch("trl.core.pwd.getpwnam", side_effect=KeyError("postgres")):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-root-user", root / "state", command_runner=runner)
            with self.assertRaisesRegex(RuntimeError, "unprivileged user"):
                lifecycle.prepare()
        runner.assert_not_called()

    def test_root_without_runuser_or_su_fails_preparation(self):
        runner = Mock()
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value="birth",
        ), patch(
            "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name) if name in NATIVE_BINARIES else None,
        ), patch("trl.core.os.geteuid", return_value=0), patch(
            "trl.core.pwd.getpwnam", return_value=Mock(pw_uid=501, pw_gid=20),
        ), patch("trl.core.os.chown"), patch(
            "trl.core.Lifecycle._assert_state_root_traversable",
        ):
            root = Path(raw)
            root.chmod(0o755)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-root-missing", root / "state", command_runner=runner)
            with self.assertRaisesRegex(RuntimeError, "runuser, setpriv, or su"):
                lifecycle.prepare()
        runner.assert_not_called()

    def test_root_spawns_every_command_through_runuser(self):
        runner = self.runner_mock()
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
        ), patch("trl.core.os.geteuid", return_value=0), patch(
            "trl.core.pwd.getpwnam", return_value=Mock(pw_uid=501, pw_gid=20),
        ), patch("trl.core.os.chown"), patch(
            "trl.core.Lifecycle._assert_state_root_traversable",
        ), patch(
            "trl.core.shutil.which", side_effect=lambda name: {"initdb": "/usr/bin/initdb", "postgres": "/usr/bin/postgres", "pg_isready": "/usr/bin/pg_isready", "runuser": "/usr/sbin/runuser"}.get(name),
        ), patch("trl.core.subprocess.Popen") as popen:
            fake_process = popen.return_value
            fake_process.pid = 4242
            fake_process.poll = Mock(return_value=None)
            root = Path(raw)
            root.chmod(0o755)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-root", root / "state", command_runner=runner)
            lifecycle.prepare()
        for call in runner.call_args_list:
            argv = call.args[0]
            if any("pg_isready" in arg for arg in argv):
                continue  # read-only readiness probe; a client needs no drop
            self.assertEqual(argv[:4], ["/usr/sbin/runuser", "-u", "postgres", "--"], argv)
        spawn_argv = popen.call_args.args[0]
        postgres_at = spawn_argv.index("/usr/bin/postgres")
        self.assertEqual(
            spawn_argv[postgres_at - 4:postgres_at],
            ["/usr/sbin/runuser", "-u", "postgres", "--"],
        )

    def test_root_falls_back_to_setpriv_before_su(self):
        runner = self.runner_mock()
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
        ), patch("trl.core.os.geteuid", return_value=0), patch(
            "trl.core.pwd.getpwnam", return_value=Mock(pw_uid=501, pw_gid=20),
        ), patch("trl.core.os.chown"), patch(
            "trl.core.Lifecycle._assert_state_root_traversable",
        ), patch(
            "trl.core.shutil.which", side_effect=lambda name: {
                **NATIVE_BINARIES, "setpriv": "/usr/bin/setpriv", "su": "/bin/su",
            }.get(name),
        ), patch("trl.core.subprocess.Popen") as popen:
            fake_process = popen.return_value
            fake_process.pid = 4242
            fake_process.poll = Mock(return_value=None)
            root = Path(raw)
            root.chmod(0o755)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-setpriv", root / "state", command_runner=runner)
            lifecycle.prepare()
        spawn_argv = popen.call_args.args[0]
        postgres_at = spawn_argv.index("/usr/bin/postgres")
        self.assertEqual(spawn_argv[postgres_at - 7:postgres_at], [
            "/usr/bin/setpriv", "--reuid", "501", "--regid", "20", "--clear-groups", "--",
        ])

    def test_root_falls_back_to_su_with_quoted_argv(self):
        runner = self.runner_mock()
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
        ), patch("trl.core.os.geteuid", return_value=0), patch(
            "trl.core.pwd.getpwnam", return_value=Mock(pw_uid=501, pw_gid=20),
        ), patch("trl.core.os.chown"), patch(
            "trl.core.Lifecycle._assert_state_root_traversable",
        ), patch(
            "trl.core.shutil.which", side_effect=lambda name: {
                **NATIVE_BINARIES, "su": "/bin/su",
            }.get(name),
        ), patch("trl.core.subprocess.Popen") as popen:
            fake_process = popen.return_value
            fake_process.pid = 4242
            fake_process.poll = Mock(return_value=None)
            root = Path(raw)
            root.chmod(0o755)
            lifecycle = Lifecycle(self.config(self.entry(native_user="pg-test")), "test", root, "run-su", root / "state", command_runner=runner)
            lifecycle.prepare()
        spawn_argv = popen.call_args.args[0]
        su_at = spawn_argv.index("/bin/su")
        self.assertEqual(spawn_argv[su_at:su_at + 5], ["/bin/su", "-s", "/bin/sh", "pg-test", "-c"])
        self.assertTrue(spawn_argv[su_at + 5].startswith("exec /usr/bin/postgres "))

    def test_root_fails_closed_when_the_state_root_is_not_traversable(self):
        # A stock root container keeps HOME=/root at 0700: preparation must
        # fail with an actionable error instead of initdb's Permission denied.
        runner = Mock()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            root.chmod(0o700)
            with patch(
                "trl.core.process_birth", return_value="birth",
            ), patch(
                "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name),
            ), patch("trl.core.os.geteuid", return_value=0), patch(
                "trl.core.pwd.getpwnam", return_value=Mock(pw_uid=501, pw_gid=20),
            ):
                lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-stock-root", root / "state", command_runner=runner)
                with self.assertRaisesRegex(RuntimeError, "XDG_STATE_HOME"):
                    lifecycle.prepare()
        runner.assert_not_called()

    def test_a_failed_bootstrap_leaves_a_registered_removable_directory(self):
        def respond(argv, **kwargs):
            if "/usr/bin/initdb" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "/usr/bin/postgres" in argv and "--single" in argv:
                raise CommandError(argv, 1, "", "bootstrap failure injection")
            if "/usr/bin/pg_isready" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(f"unexpected command: {argv}")

        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
        ), patch(
            "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name),
        ), patch("trl.core.os.geteuid", return_value=501):
            root = Path(raw)
            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-boot-fail", root / "state", command_runner=respond)
            data_dir = lifecycle.paths.global_dir / "pgdata-db"
            with self.assertRaises(CommandError):
                lifecycle.prepare()
            resources = lifecycle.ledger["resources"]
            self.assertEqual([item["kind"] for item in resources], ["filesystem"], "the directory is registered before initdb runs")
            self.assertEqual(resources[0]["id"], str(data_dir))
            self.assertTrue(data_dir.exists())
            pending_marker = lifecycle.paths.global_dir / ".trl-owner-pending-db.json"
            self.assertTrue(pending_marker.exists())
            code, report = lifecycle.cleanup(70, None, "bootstrap failed")
            self.assertEqual(code, EXIT_INFRASTRUCTURE)
            self.assertEqual(report["cleanup"]["residual"], [])
            actions = {(action["kind"], action["result"]) for action in report["cleanup"]["actions"]}
            self.assertIn(("filesystem", "removed"), actions)
        self.assertFalse(data_dir.exists())

    def test_a_dead_release_reader_surfaces_as_a_failed_startup(self):
        # The release write tolerates a vanished reader (BrokenPipeError); the
        # readiness loop must still report the failed startup and reap the pid.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            real_popen = subprocess.Popen

            def fake_popen(argv, **kwargs):
                tail = [sys.executable, "-c", "import sys\nsys.exit(70)"]
                return real_popen(
                    argv[:5] + tail, cwd=kwargs.get("cwd"), env=dict(kwargs.get("env") or {}),
                    stdin=subprocess.DEVNULL, stdout=kwargs.get("stdout"),
                    stderr=kwargs.get("stderr"), start_new_session=True,
                    pass_fds=kwargs.get("pass_fds"),
                )

            def respond(argv, **kwargs):
                if "/usr/bin/pg_isready" in argv:
                    return subprocess.CompletedProcess(argv, 1, "", "")  # never ready
                return subprocess.CompletedProcess(argv, 0, "", "")

            with patch(
                "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
            ), patch(
                "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name),
            ), patch("trl.core.os.geteuid", return_value=501), patch(
                "trl.core.subprocess.Popen", side_effect=fake_popen,
            ):
                lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-dead-gate", root / "state", command_runner=respond)
                data_dir = lifecycle.paths.global_dir / "pgdata-db"
                with self.assertRaises(RuntimeError):
                    lifecycle.prepare()
                kinds = [item["kind"] for item in lifecycle.ledger["resources"]]
                self.assertIn("process", kinds, "the entry stays durable even for a failed startup")
                pid = int(next(item["id"] for item in lifecycle.ledger["resources"] if item["kind"] == "process"))
                with self.assertRaises(ProcessLookupError, msg="the dead gate must have been reaped"):
                    os.kill(pid, 0)
                code, report = lifecycle.cleanup(0, None)
            self.assertEqual(code, 0)
            self.assertEqual(report["cleanup"]["status"], "passed")
            self.assertFalse(data_dir.exists())

    def test_stale_postmaster_pid_stands_down_the_backstop(self):
        from trl.core import kill_native_startup

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            data_dir = root / "pgdata-db"
            data_dir.mkdir()
            server = subprocess.Popen([sys.executable, "-c", "import time\ntime.sleep(60)"], start_new_session=True)
            stale_started = int(time.time()) - 3600
            (data_dir / "postmaster.pid").write_text(
                f"{server.pid}\n{data_dir}\n{stale_started}\n", encoding="utf-8",
            )
            launcher = subprocess.Popen([sys.executable, "-c", "import time\ntime.sleep(120)"], start_new_session=True)
            try:
                kill_native_startup(launcher, data_dir)
                with self.assertRaises(ProcessLookupError, msg="the launcher group must be killed"):
                    os.kill(launcher.pid, 0)
                os.kill(server.pid, 0)  # a stale pid file must not be backstop-killed
            finally:
                launcher.kill(); launcher.wait(timeout=10)
                server.kill(); server.wait(timeout=10)

    def test_process_is_released_only_after_the_ledger_entry_is_durable(self):
        # Replaces the exec target with a sleeper, but keeps the real gated
        # python launcher, and inspects the world at the exact release write.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            real_popen = subprocess.Popen
            real_write = os.write
            state = {}

            def fake_popen(argv, **kwargs):
                tail = [sys.executable, "-c", "import time\ntime.sleep(120)"]
                spawned = real_popen(
                    argv[:5] + tail, cwd=kwargs.get("cwd"), env=dict(kwargs.get("env") or {}),
                    stdin=subprocess.DEVNULL, stdout=kwargs.get("stdout"),
                    stderr=kwargs.get("stderr"), start_new_session=True,
                    pass_fds=kwargs.get("pass_fds"),
                )
                state["pid"] = spawned.pid
                return spawned

            def gated_write(filedes, data):
                state["release"] = data
                ledger = json.loads(
                    (lifecycle.paths.global_dir / "resource-ledger.json").read_text()
                )
                state["ledger_at_release"] = ledger["resources"]
                # subprocess.run would re-enter the patched trl.core Popen.
                probe = real_popen(
                    ["ps", "-o", "command=", "-p", str(state["pid"])],
                    text=True, stdout=subprocess.PIPE,
                )
                state["child_cmd"] = probe.communicate()[0].strip()
                return real_write(filedes, data)

            with patch(
                "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
            ), patch(
                "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name),
            ), patch("trl.core.os.geteuid", return_value=501), patch(
                "trl.core.subprocess.Popen", side_effect=fake_popen,
            ), patch("trl.core.os.write", side_effect=gated_write):
                lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-gate", root / "state", command_runner=self.runner_mock())
                lifecycle.prepare()
                self.assertEqual(state["release"], b"1")
                self.assertIn(
                    "process", [item["kind"] for item in state["ledger_at_release"]],
                    "the ledger must already name the process at the release write",
                )
                self.assertIn("import os,sys", state["child_cmd"], "the release write must observe the un-exec'd gate")
                self.assertNotIn(
                    NATIVE_BINARIES["postgres"], state["child_cmd"],
                    "the server must not exec before the ledger entry is durable",
                )
                code, report = lifecycle.cleanup(0, None)
            self.assertEqual(code, 0)
            self.assertEqual(report["cleanup"]["status"], "passed")

    def test_root_precreates_a_0700_data_directory_before_the_privilege_drop(self):
        runner = self.runner_mock()
        events: list[str] = []
        real_mkdir = os.mkdir

        def recording_mkdir(path, mode=0o777):
            real_mkdir(path, mode)
            if str(path).endswith("pgdata-db"):
                events.append(f"mkdir:{mode:o}")

        account = Mock(pw_uid=160, pw_gid=160)
        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
        ), patch("trl.core.os.geteuid", return_value=0), patch(
            "trl.core.pwd.getpwnam", return_value=account,
        ), patch(
            "trl.core.Lifecycle._assert_state_root_traversable",
        ), patch(
            "trl.core.os.mkdir", side_effect=recording_mkdir,
        ), patch(
            "trl.core.os.chown",
            side_effect=lambda path, uid, gid: events.append(f"chown:{path}:{uid}:{gid}"),
        ), patch(
            "trl.core.shutil.which", side_effect=lambda name: {"initdb": "/usr/bin/initdb", "postgres": "/usr/bin/postgres", "pg_isready": "/usr/bin/pg_isready", "runuser": "/usr/sbin/runuser"}.get(name),
        ), patch("trl.core.subprocess.Popen") as popen:
            fake_process = popen.return_value
            fake_process.pid = 4242
            fake_process.poll = Mock(return_value=None)
            root = Path(raw)
            root.chmod(0o755)

            def respond(argv, **kwargs):
                if "/usr/bin/initdb" in argv:
                    events.append("initdb")
                return subprocess.CompletedProcess(argv, 0, "", "")

            lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-root-dir", root / "state", command_runner=respond)
            lifecycle.prepare()
            data_dir = lifecycle.paths.global_dir / "pgdata-db"
            self.assertEqual(
                events,
                ["mkdir:700", f"chown:{data_dir}:160:160", "initdb"],
                "root must create the 0700 data dir, chown it, and only then run initdb",
            )
            self.assertEqual(data_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(data_dir.stat().st_uid, os.getuid(), "chown is mocked, so the real owner is this user")
            chown_targets = [event.split(":")[1] for event in events if event.startswith("chown:")]
            self.assertEqual(
                chown_targets, [str(data_dir)],
                "only the data directory is handed over; never the run directory",
            )
            self.assertNotEqual(str(lifecycle.paths.global_dir), str(data_dir))

    def test_failed_startup_kills_the_server_that_outlives_the_launcher(self):
        # The launcher pid recorded in the ledger is not necessarily the
        # server pid: a privilege-dropping launcher can leave the server in a
        # session of its own. A failed startup must still reap it, or a later
        # cleanup would truthfully report already_absent over a leak.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            real_popen = subprocess.Popen
            holder = {}
            launcher_script = root / "launcher.py"
            launcher_script.write_text(
                "import os, subprocess, sys, time\n"
                "server = subprocess.Popen([sys.executable, sys.argv[2]], start_new_session=True)\n"
                "with open(sys.argv[1], 'w') as handle:\n"
                "    handle.write(str(server.pid) + '\\n' + os.path.dirname(sys.argv[1]) + '\\n' + str(int(time.time())) + '\\n')\n"
                "time.sleep(1)\n",
                encoding="utf-8",
            )
            server_script = root / "server.py"
            server_script.write_text("import time\ntime.sleep(120)\n", encoding="utf-8")

            def fake_popen(argv, **kwargs):
                data_dir = Path(argv[argv.index("-D") + 1])
                holder["launcher"] = real_popen(
                    [sys.executable, str(launcher_script), str(data_dir / "postmaster.pid"), str(server_script)],
                    cwd=kwargs.get("cwd"), env=dict(kwargs.get("env") or {}), stdin=subprocess.DEVNULL,
                    stdout=kwargs.get("stdout"), stderr=kwargs.get("stderr"), start_new_session=True,
                )
                return holder["launcher"]

            def respond(argv, **kwargs):
                if "/usr/bin/initdb" in argv:
                    Path(argv[argv.index("--pgdata") + 1]).mkdir(parents=True, exist_ok=True)
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "/usr/bin/postgres" in argv and "--single" in argv:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "/usr/bin/pg_isready" in argv:
                    return subprocess.CompletedProcess(argv, 1, "", "")  # never ready
                raise AssertionError(f"unexpected command: {argv}")

            with patch(
                "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
            ), patch(
                "trl.core.shutil.which", side_effect=lambda name: NATIVE_BINARIES.get(name),
            ), patch("trl.core.os.geteuid", return_value=501), patch(
                "trl.core.subprocess.Popen", side_effect=fake_popen,
            ):
                lifecycle = Lifecycle(self.config(self.entry()), "test", root, "run-leak", root / "state", command_runner=respond)
                data_dir = lifecycle.paths.global_dir / "pgdata-db"
                with self.assertRaises(RuntimeError):
                    lifecycle.prepare()
                launcher_pid = holder["launcher"].pid
                server_pid = int((data_dir / "postmaster.pid").read_text().split("\n", 1)[0])
                try:
                    self.assertNotEqual(launcher_pid, server_pid, "the scenario must model a separate server process")
                    with self.assertRaises(ProcessLookupError, msg="the server survived the failed startup"):
                        os.kill(server_pid, 0)
                    code, report = lifecycle.cleanup(70, None, "startup failed")
                    self.assertEqual(code, EXIT_INFRASTRUCTURE)
                    self.assertEqual(report["cleanup"]["residual"], [])
                    self.assertEqual(report["cleanup"]["status"], "failed")
                    states = {item["kind"]: item["state"] for item in lifecycle.ledger["resources"]}
                    self.assertEqual(states, {"process": "already_absent", "filesystem": "removed"})
                    self.assertFalse(data_dir.exists())
                finally:
                    try:
                        os.kill(server_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_native_resources_are_reclaimed_by_the_existing_cleanup_path(self):
        entry = self.entry()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            lifecycle, popen, fake_process = self.prepare(root, entry)
            data_dir = root / "state/test-resource-lifecycle/runs/example/run-native" / lifecycle.nonce / "pgdata-db"
            self.assertTrue(data_dir.is_dir())
            fake_process.poll = Mock(return_value=0)
            with patch("trl.core.os.kill") as kill, patch(
                "trl.core.os.killpg",
            ) as killpg, patch(
                "trl.core.os.waitpid", side_effect=ChildProcessError(4242),
            ), patch("trl.core.process_birth", return_value=f"v2:{'a' * 64}"):
                kill.side_effect = [None, ProcessLookupError]
                code, report = lifecycle.cleanup(0, None)
            self.assertEqual(code, 0)
            self.assertEqual(report["cleanup"]["status"], "passed")
            killpg.assert_called_once_with(4242, signal.SIGTERM)
            self.assertFalse(data_dir.exists())
            states = {item["kind"]: item["state"] for item in lifecycle.ledger["resources"]}
            self.assertEqual(states, {"process": "removed", "filesystem": "removed"})


if __name__ == "__main__":
    unittest.main()
