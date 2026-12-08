"""Real native-mode PostgreSQL runs: lifecycle, settings, and crash recovery.

These tests start a managed PostgreSQL directly on this host without Docker and
assert zero residue after normal exit, SIGTERM and owner SIGKILL recovery.
"""
from __future__ import annotations

import glob
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from trl.core import stable_host_id, sweep_ledgers

REPO_ROOT = Path(__file__).resolve().parents[1]
NATIVE_BINARIES = ("initdb", "postgres", "pg_isready")
BINARIES_PRESENT = all(shutil.which(name) for name in NATIVE_BINARIES)
PSQL_PRESENT = bool(shutil.which("psql"))


def native_entry(**extra):
    entry = {
        "name": "db", "database": "native_test", "username": "trl",
        "password_env": "TRL_NATIVE_TEST_PASSWORD", "inject_url_env": "DATABASE_URL",
        "mode": "native",
    }
    entry.update(extra)
    return entry


@unittest.skipUnless(BINARIES_PRESENT, "requires initdb/postgres/pg_isready on PATH")
class NativePostgresIntegrationTests(unittest.TestCase):
    def write_config(self, root: Path, entry=None):
        # A root run hands the server to the dropped account, which must be
        # able to traverse the state root down to the (0700, account-owned)
        # data directory - like a normal FHS state home on a real host.
        root.chmod(0o755)
        config = {
            "policy_version": 1,
            "repository_id": "trl-native",
            "profiles": {"native": {"resources": {"postgresql": [entry or native_entry()]}}},
        }
        config_path = root / ".test-resource-lifecycle.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        return config_path

    def run_dir(self, root: Path, run_id: str) -> Path:
        return root / "state" / "test-resource-lifecycle" / "runs" / "trl-native" / run_id

    def env_for(self, root: Path) -> dict[str, str]:
        env = os.environ.copy()
        env["XDG_STATE_HOME"] = str(root / "state")
        return env

    def trl_run(self, config_path: Path, env: dict[str, str], run_id: str, child: str, *extra, timeout=120):
        return subprocess.run(
            [sys.executable, "-m", "trl", "run", "--config", str(config_path),
             "--profile", "native", "--run-id", run_id, "--", sys.executable, "-c", child, *extra],
            cwd=REPO_ROOT, env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
        )

    def wait_for_postgres(self, root: Path, run_id: str, timeout: float = 60) -> int:
        """Wait until the managed server accepts connections on its injected port.

        postmaster.pid is not usable as a readiness signal: the initdb bootstrap
        writes one transiently inside the data directory.
        """
        deadline = time.monotonic() + timeout
        pg_isready = shutil.which("pg_isready")
        while time.monotonic() < deadline:
            for ledger in self.run_dir(root, run_id).glob("*/resource-ledger.json"):
                for item in json.loads(ledger.read_text())["resources"]:
                    port = item.get("port")
                    if item.get("adapter") != "postgresql-native" or not isinstance(port, int):
                        continue
                    probe = subprocess.run(
                        [pg_isready, "--host", "127.0.0.1", "--port", str(port)],
                        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                    )
                    if probe.returncode == 0:
                        return port
            time.sleep(.1)
        self.fail("native PostgreSQL did not become ready in time")

    def assert_no_native_residue(self, root: Path, run_id: str):
        """Assert per-run zero residue from the ledger: PIDs gone, data dirs gone."""
        for ledger in self.run_dir(root, run_id).glob("*/resource-ledger.json"):
            for item in json.loads(ledger.read_text())["resources"]:
                if item.get("kind") == "filesystem":
                    self.assertFalse(Path(item["id"]).exists(), f"data directory survived: {item['id']}")
                if item.get("kind") == "process" and item.get("adapter") == "postgresql-native":
                    pid = int(item["id"])
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        continue
                    self.fail(f"native PostgreSQL process {pid} survived run {run_id}")

    def test_native_run_injects_url_without_docker(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            config_path = self.write_config(root)
            env = self.env_for(root)
            marker = root / "child.env"
            child = (
                "import os,socket,sys,urllib.parse; "
                "u=urllib.parse.urlparse(os.environ['DATABASE_URL']); "
                "assert u.hostname == '127.0.0.1'; "
                "s=socket.create_connection((u.hostname,u.port),5); s.close(); "
                "open(sys.argv[1],'w').write(os.environ['TRL_DOCKER_CONTEXT'])"
            )
            result = self.trl_run(config_path, env, "native-url", child, str(marker))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertEqual(marker.read_text(), "none", "a native-only profile must not depend on Docker")
            self.assert_no_native_residue(root, "native-url")

    @unittest.skipUnless(PSQL_PRESENT, "requires psql on PATH")
    def test_native_server_has_no_unix_socket_and_requires_the_password(self):
        # The managed server must not expose a local socket (a passwordless
        # superuser entry point) and TCP must demand the scram password.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            config_path = self.write_config(root)
            env = self.env_for(root)
            marker = root / "auth.json"
            child = """
import glob, json, os, pathlib, subprocess, sys, urllib.parse
parts = urllib.parse.urlsplit(os.environ['DATABASE_URL'])
port = parts.port
noauth = urllib.parse.urlunsplit((parts.scheme, f"{parts.username}@{parts.hostname}:{port}", parts.path, '', ''))
env = dict(os.environ, PGPASSFILE='/dev/null')
env.pop('PGPASSWORD', None)
def probe(url):
    return subprocess.run(
        ['psql', '--dbname', url, '--tuples-only', '--no-align', '--command', 'SELECT 1'],
        env=env, stdin=subprocess.DEVNULL, text=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    'port': port,
    'with_password': probe(os.environ['DATABASE_URL']),
    'without_password': probe(noauth),
    'unix_sockets': glob.glob('/tmp/.s.PGSQL.' + str(port) + '*'),
}))
"""
            result = self.trl_run(config_path, env, "native-auth", child, str(marker))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            findings = json.loads(marker.read_text())
            self.assertEqual(findings["with_password"], 0, "TCP login with the injected password must succeed")
            self.assertNotEqual(findings["without_password"], 0, "passwordless TCP login must fail")
            self.assertEqual(findings["unix_sockets"], [], "the managed server must not create a Unix socket")
            port = findings["port"]
            self.assertEqual(glob.glob(f"/tmp/.s.PGSQL.{port}*"), [], "zero /tmp socket residue after the run")

    @unittest.skipUnless(PSQL_PRESENT, "requires psql on PATH")
    def test_settings_apply_to_the_disposable_database(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            config_path = self.write_config(root, native_entry(settings={
                "fsync": "off", "synchronous_commit": "off", "full_page_writes": "off",
            }))
            marker = root / "show.out"
            child = (
                "import os,subprocess,sys; "
                "probe=subprocess.run(['psql','--dbname',os.environ['DATABASE_URL'],'--tuples-only',"
                "'--no-align','--command','SHOW fsync'],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE); "
                "open(sys.argv[1],'w').write(probe.stdout.strip()+'|'+probe.stderr.strip())"
            )
            result = self.trl_run(config_path, self.env_for(root), "native-settings", child, str(marker))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            output = marker.read_text()
            self.assertEqual(output.split("|")[0], "off", f"SHOW fsync returned: {output}")

    def test_sigterm_reaps_the_server_and_the_data_directory(self):
        # The SIGTERM is sent by the shell that owns the trl process, exactly as
        # a CI job or supervisor would; stdout is redirected to files so no
        # orphaned descendant can hold a pipe open.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            config_path = self.write_config(root)
            env = self.env_for(root)
            out_file, rc_file, gate = root / "trl.out", root / "trl.rc", root / "sigterm.gate"
            progress = root / "orchestrator.progress"
            script = (
                f'{sys.executable} -m trl run --config {config_path} --profile native '
                f'--run-id native-term -- {sys.executable} -c "import time; time.sleep(120)" '
                f'> {out_file} 2> {root / "trl.err"} &\n'
                'pid=$!\n'
                f'while [ ! -f {gate} ]; do sleep 0.1; done\n'
                f'echo gate-seen > {progress}\n'
                # Repeat SIGTERM until the run exits: some sandboxes drop the
                # first catchable signal sent across the process tree.
                'n=0\n'
                'while kill -0 $pid 2>/dev/null && [ $n -lt 100 ]; do\n'
                '  kill -TERM $pid 2>/dev/null\n'
                '  n=$((n+1))\n'
                '  sleep 0.2\n'
                'done\n'
                f'echo signal-sent > {progress}\n'
                'wait $pid\n'
                f'echo $? > {rc_file}\n'
            )
            orchestrator = subprocess.Popen(
                [shutil.which("bash") or shutil.which("sh"), "-c", script], cwd=REPO_ROOT, env=env, text=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                self.wait_for_postgres(root, "native-term")
                gate.touch()
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline and not rc_file.exists():
                    time.sleep(.1)
                if not rc_file.exists():
                    ps = subprocess.run(["ps", "-Ao", "pid,ppid,pgid,stat,command"], text=True, stdout=subprocess.PIPE).stdout
                    stuck = [l for l in ps.splitlines() if "native-term" in l or "pgdata-db" in l or "sleep(120)" in l]
                    self.fail(
                        f"trl run did not exit after SIGTERM; progress={progress.read_text() if progress.exists() else '(none)'}; "
                        f"alive processes: {stuck}; stderr: {(root / 'trl.err').read_text()[:500]!r}"
                    )
                self.assertEqual(int(rc_file.read_text()), 128 + signal.SIGTERM)
            finally:
                if orchestrator.poll() is None:
                    orchestrator.kill()
                    orchestrator.wait(timeout=10)
            report = json.loads(out_file.read_text())
            self.assertEqual(report["cleanup"]["status"], "passed")
            self.assertEqual(report["checks"]["signal"], signal.SIGTERM)
            self.assert_no_native_residue(root, "native-term")

    def test_sigkilled_owner_is_recovered_by_the_next_run(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            config_path = self.write_config(root)
            env = self.env_for(root)
            child = (
                "import os,socket,time,urllib.parse; "
                "u=urllib.parse.urlparse(os.environ['DATABASE_URL']); "
                "deadline=time.monotonic()+30\n"
                "while True:\n"
                "    try:\n"
                "        s=socket.create_connection((u.hostname,u.port),2); break\n"
                "    except OSError:\n"
                "        assert time.monotonic() < deadline\n"
                "        time.sleep(.2)\n"
                "time.sleep(120)"
            )
            owner = subprocess.Popen(
                [sys.executable, "-m", "trl", "run", "--config", str(config_path),
                 "--profile", "native", "--run-id", "native-kill", "--", sys.executable, "-c", child],
                cwd=REPO_ROOT, env=env, text=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                port = self.wait_for_postgres(root, "native-kill")
                ledger_path = next(self.run_dir(root, "native-kill").glob("*/resource-ledger.json"))
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    resources = json.loads(ledger_path.read_text())["resources"]
                    if any(item.get("adapter") == "postgresql-native" and item.get("kind") == "process" for item in resources):
                        break
                    time.sleep(.05)
                else:
                    self.fail("native resources were not durably recorded before the deadline")
            finally:
                owner.kill()
                owner.wait(timeout=10)
            recovered = self.trl_run(config_path, env, "native-recovery", "pass")
            self.assertEqual(recovered.returncode, 0, recovered.stderr + recovered.stdout)
            self.assert_no_native_residue(root, "native-kill")
            self.assertEqual(glob.glob(f"/tmp/.s.PGSQL.{port}*"), [], "zero /tmp residue after owner SIGKILL recovery")

    def test_unclean_server_sigkill_leaves_zero_socket_residue(self):
        # SIGKILLing the server itself is the harsher case: postgres cannot
        # clean up after itself, so /tmp must stay clean by construction
        # (no Unix socket was ever created). The kernel cannot reclaim the
        # server's SysV shared memory either (macOS leaks it into the tiny
        # SHMMNI pool), so segments created during this test are removed at
        # the end.
        def semaphore_and_shm_ids():
            if not (shutil.which("ipcs") and shutil.which("ipcrm")):
                return set()
            out = subprocess.run(["ipcs", "-m", "-p"], text=True, stdout=subprocess.PIPE).stdout
            return {line.split()[1] for line in out.splitlines() if line.startswith("m ")}

        shm_before = semaphore_and_shm_ids()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            config_path = self.write_config(root)
            env = self.env_for(root)
            child = (
                "import os,socket,time,urllib.parse; "
                "u=urllib.parse.urlparse(os.environ['DATABASE_URL']); "
                "s=socket.create_connection((u.hostname,u.port),5); s.close(); "
                "time.sleep(120)"
            )
            owner = subprocess.Popen(
                [sys.executable, "-m", "trl", "run", "--config", str(config_path),
                 "--profile", "native", "--run-id", "native-sig", "--", sys.executable, "-c", child],
                cwd=REPO_ROOT, env=env, text=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                port = self.wait_for_postgres(root, "native-sig")
                ledger_path = next(self.run_dir(root, "native-sig").glob("*/resource-ledger.json"))
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    resources = json.loads(ledger_path.read_text())["resources"]
                    processes = [
                        int(item["id"]) for item in resources
                        if item.get("kind") == "process" and item.get("adapter") == "postgresql-native"
                    ]
                    if processes:
                        break
                    time.sleep(.05)
                else:
                    self.fail("native process was not durably recorded before the deadline")
            finally:
                owner.kill()
                owner.wait(timeout=10)
            server_pid = processes[0]
            os.kill(server_pid, signal.SIGKILL)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    os.kill(server_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(.05)
            else:
                self.fail("the SIGKILLed server process did not disappear")
            self.assertEqual(
                glob.glob(f"/tmp/.s.PGSQL.{port}*"), [],
                "an uncleanly killed server must not leave socket residue in /tmp",
            )
            recovered = self.trl_run(config_path, env, "native-sig-recovery", "pass")
            self.assertEqual(recovered.returncode, 0, recovered.stderr + recovered.stdout)
            self.assert_no_native_residue(root, "native-sig")
            self.assertEqual(glob.glob(f"/tmp/.s.PGSQL.{port}*"), [])
        for segment in semaphore_and_shm_ids() - shm_before:
            subprocess.run(
                ["ipcrm", "-m", segment],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )


class NativeGateWindowTests(unittest.TestCase):
    """The postgres process must not exec before the ledger names it.

    Uses PATH shims instead of real PostgreSQL binaries so the gate window is
    observable deterministically: the shim writes a marker only after the gate
    released it, which by construction happens after the ledger persist.
    """

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        # Under a root container the server runs as the dropped account, which
        # must be able to traverse these directories and write the marker.
        self.marker_dir = self.root / "started"
        self.marker_dir.mkdir()
        self.marker = self.marker_dir / "server-started"
        postgres_shim = self.bin_dir / "postgres"
        postgres_shim.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "--single" ]; then exit 0; fi\n'
            f"echo started > {shlex.quote(str(self.marker))}\n"
            "sleep 120\n",
            encoding="utf-8",
        )
        for name in ("initdb", "pg_isready"):
            (self.bin_dir / name).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        for shim in self.bin_dir.iterdir():
            shim.chmod(0o755)
        self.root.chmod(0o755)
        self.bin_dir.chmod(0o755)
        self.marker_dir.chmod(0o777)
        config = {
            "policy_version": 1, "repository_id": "trl-native",
            "profiles": {"native": {"resources": {"postgresql": [native_entry()]}}},
        }
        self.config_path = self.root / ".test-resource-lifecycle.json"
        self.config_path.write_text(json.dumps(config), encoding="utf-8")

    def env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env['PATH']}"
        env["XDG_STATE_HOME"] = str(self.root / "state")
        return env

    def ledger_path(self, run_id: str = "gate-window") -> Path:
        return next((self.root / "state" / "test-resource-lifecycle" / "runs" / "trl-native" / run_id).glob("*/resource-ledger.json"))

    def wait_for_server_exec(self, timeout: float = 30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.marker.exists():
                return
            time.sleep(.05)
        self.fail("the shimmed postgres never started")

    def test_sigkilled_owner_is_recovered_and_the_execed_server_is_reaped(self):
        owner = subprocess.Popen(
            [sys.executable, "-m", "trl", "run", "--config", str(self.config_path),
             "--profile", "native", "--run-id", "gate-window", "--",
             sys.executable, "-c", "import time; time.sleep(20)"],
            cwd=REPO_ROOT, env=self.env(), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            self.wait_for_server_exec()
            # Invariant: the ledger durably names the server before the gate
            # could release it (the marker is written after exec).
            resources = json.loads(self.ledger_path("gate-window").read_text())["resources"]
            process_items = [
                item for item in resources
                if item.get("kind") == "process" and item.get("adapter") == "postgresql-native"
            ]
            self.assertEqual(len(process_items), 1, "the process entry must exist before exec")
            server_pid = int(process_items[0]["id"])
        finally:
            owner.kill()
            owner.wait(timeout=10)
            for stream in (owner.stdout, owner.stderr):
                if stream is not None:
                    stream.close()
        try:
            os.kill(server_pid, 0)
        except ProcessLookupError:
            self.fail("the execed server died on its own; the window scenario did not happen")
        outcomes = sweep_ledgers(
            repository_id="trl-native", all_repos=False, immediate=True,
            state_root=self.root / "state", current_host=stable_host_id(self.root / "state"),
        )
        self.assertEqual([o["result"] for o in outcomes], ["swept"])
        with self.assertRaises(ProcessLookupError, msg="the recovery sweep must reap the execed server"):
            os.kill(server_pid, 0)
        data_dir = next(
            item["id"] for item in json.loads(self.ledger_path("gate-window").read_text())["resources"]
            if item.get("kind") == "filesystem"
        )
        self.assertFalse(Path(data_dir).exists(), "the recovery sweep must remove the data directory")

    def test_owner_sigkilled_during_initdb_leaves_no_password_trace(self):
        # With the pwfile gone there is nothing on disk that ever carries the
        # password; slow the initdb shim so the owner can be killed inside its
        # window and the recovery sweep must leave no password-bearing file.
        password = "s3cr3t-window-pw"
        initdb_shim = self.bin_dir / "initdb"
        initdb_shim.write_text("#!/bin/sh\nsleep 2\n", encoding="utf-8")
        initdb_shim.chmod(0o755)
        config = {
            "policy_version": 1, "repository_id": "trl-native",
            "profiles": {"native": {"resources": {"postgresql": [native_entry()]}}},
        }
        config_path = self.root / ".test-resource-lifecycle.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        env = self.env()
        env["TRL_NATIVE_TEST_PASSWORD"] = password
        owner = subprocess.Popen(
            [sys.executable, "-m", "trl", "run", "--config", str(config_path),
             "--profile", "native", "--run-id", "initdb-window", "--",
             sys.executable, "-c", "import time; time.sleep(60)"],
            cwd=REPO_ROOT, env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 30

            def registered() -> bool:
                try:
                    resources = json.loads(self.ledger_path("initdb-window").read_text())["resources"]
                except (StopIteration, json.JSONDecodeError, OSError):
                    return False
                return any(
                    item.get("kind") == "filesystem" and item.get("adapter") == "postgresql-native"
                    for item in resources
                )

            while time.monotonic() < deadline:
                if registered():
                    break
                time.sleep(.05)
            else:
                self.fail("the pgdata directory was not registered during the initdb window")
        finally:
            owner.kill()
            owner.wait(timeout=10)
            for stream in (owner.stdout, owner.stderr):
                if stream is not None:
                    stream.close()
        outcomes = sweep_ledgers(
            repository_id="trl-native", all_repos=False, immediate=True,
            state_root=self.root / "state", current_host=stable_host_id(self.root / "state"),
        )
        self.assertEqual([o["result"] for o in outcomes], ["swept"])
        leftovers = [
            path for path in self.root.rglob("*") if path.is_file() and password.encode() in path.read_bytes()
        ]
        self.assertEqual(leftovers, [], "no file under the run tree may contain the password")
        pgpw_files = [str(path) for path in self.root.rglob(".pgpw-*")]
        self.assertEqual(pgpw_files, [], "no password file may exist at all")
        data_dirs = [path for path in self.root.rglob("pgdata-*")]
        self.assertEqual(data_dirs, [], "the recovery sweep must remove the registered data directory")


@unittest.skipUnless(os.environ.get("TRL_DOCKER_INTEGRATION") == "1", "set TRL_DOCKER_INTEGRATION=1")
@unittest.skipUnless(shutil.which("docker"), "requires docker on PATH")
class NativeRootContainerTests(unittest.TestCase):
    """Re-run the native suite as root inside a real container.

    As root, TRL must verify the state root is traversable by the drop
    account, pre-create the 0700 data directory, chown it to the account and
    hand the server lifecycle to runuser. These tests install python3 into a
    PostgreSQL toolchain image at start, so they need network access; they are
    opt-in via TRL_DOCKER_INTEGRATION=1. The CNB root-container acceptance
    (POL-331) runs the same suite in its own root image downstream.
    """

    IMAGE = os.environ.get("TRL_ROOT_CONTAINER_IMAGE", "postgres:16-bookworm")

    def _run_root_container(self, body: str) -> tuple[int, str]:
        script = (
            "set -e\n"
            # Transient mirror failures (502s) are common enough to retry,
            # both per-file (Acquire::Retries) and per-phase.
            "for i in 1 2 3 4 5; do apt-get update -qq -o Acquire::Retries=6 && break || sleep 3; done\n"
            "for i in 1 2 3 4 5; do apt-get install -y -qq -o Acquire::Retries=6 python3 > /dev/null 2>&1 && break || sleep 3; done\n"
            "command -v python3 > /dev/null\n"
            "mkdir /work && tar -C /src --exclude=.git -cf - . | tar -C /work -xf -\n"
            "cd /work\n"
            + body
        )
        name = f"trl-root-e2e-{os.getpid()}"
        try:
            result = subprocess.run(
                ["docker", "run", "--name", name, "-v", f"{REPO_ROOT}:/src:ro",
                 self.IMAGE, "/bin/sh", "-c", script],
                cwd=REPO_ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=900, check=False,
            )
            # The attached stdout stream has been observed to come back empty
            # under Docker Desktop load even when the script succeeded, so the
            # verdict is read from the daemon-side log of the same container.
            logs = subprocess.run(
                ["docker", "logs", name], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=60, check=False,
            ).stdout
        finally:
            subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return result.returncode, (result.stdout or "") + logs

    def test_native_suite_passes_as_root_in_a_container(self):
        body = (
            'python3 -m unittest discover -s tests -p "test_native_postgres.py" -v 2>&1 | tee /work/root-e2e.log\n'
            'grep -q "OK (" /work/root-e2e.log\n'
        )
        returncode, logs = self._run_root_container(body)
        self.assertEqual(returncode, 0, logs[-4000:])
        self.assertIn("OK (", logs, f"container log had {len(logs)} bytes; last: {logs[-1500:]!r}")

    def test_stock_root_without_a_traversable_state_home_fails_closed(self):
        # Stock root images keep HOME=/root at 0700. Without XDG_STATE_HOME the
        # preparation must fail with the actionable traversal error instead of
        # initdb's bare Permission denied (and before initdb ever runs).
        config = json.dumps({
            "policy_version": 1, "repository_id": "trl-native",
            "profiles": {"native": {"resources": {"postgresql": [native_entry()]}}},
        })
        body = (
            f"printf '%s\\n' '{config}' > cfg.json\n"
            "set +e\n"
            "python3 -m trl run --config cfg.json --profile native --run-id stock-root -- true 2>stderr.txt\n"
            'echo "RC:$?"\n'
            "cat stderr.txt\n"
            'grep -q "XDG_STATE_HOME" stderr.txt && echo ACTIONABLE || echo NOT-ACTIONABLE\n'
            'grep -q "traversable" stderr.txt && echo TRAVERSABLE-MSG || echo NO-TRAVERSABLE-MSG\n'
            'grep -qi "initdb" stderr.txt && echo INITDB-NOISE || echo NO-INITDB\n'
        )
        returncode, logs = self._run_root_container(body)
        self.assertEqual(returncode, 0, logs[-4000:])
        self.assertIn("RC:70", logs, f"exit code missing in: {logs[-1500:]!r}")
        self.assertIn("ACTIONABLE", logs)
        self.assertIn("TRAVERSABLE-MSG", logs)
        self.assertIn("NO-INITDB", logs, "the traversal error must fire before initdb is invoked")


class NativeLedgerContractTests(unittest.TestCase):
    """The native adapter must register cleanup-ready ledger entries (mocked server)."""

    def test_native_ledger_records_process_and_filesystem_with_port_and_data_dir(self):
        from trl.core import Lifecycle

        entry = native_entry(settings={"fsync": "off"})
        config = {
            "policy_version": 1, "repository_id": "example",
            "profiles": {"test": {"resources": {"postgresql": [entry]}}},
        }
        binaries = {name: shutil.which(name) for name in NATIVE_BINARIES}
        spawned_ports: list[str] = []
        single_sql: list[str] = []

        def respond(argv, **kwargs):
            if binaries["initdb"] in argv:
                # As root, production has already pre-created the directory.
                Path(argv[argv.index("--pgdata") + 1]).mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(argv, 0, "", "")
            if binaries["postgres"] in argv and "--single" in argv:
                single_sql.append(kwargs.get("input", ""))
                return subprocess.CompletedProcess(argv, 0, "", "")
            if binaries["pg_isready"] in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(f"unexpected command: {argv}")

        real_popen = subprocess.Popen
        spawned_children: list[subprocess.Popen] = []

        def fake_popen(argv, **kwargs):
            spawned_ports.append(argv[argv.index("-p") + 1])
            child = real_popen([sys.executable, "-c", "import time; time.sleep(0)"], start_new_session=True)
            spawned_children.append(child)
            return child

        with tempfile.TemporaryDirectory() as raw, patch(
            "trl.core.process_birth", return_value=f"v2:{'a' * 64}",
        ), patch("trl.core.subprocess.Popen", side_effect=fake_popen):
            root = Path(raw)
            # Under a root container the traversal check applies here too.
            root.chmod(0o755)
            lifecycle = Lifecycle(config, "test", root, "ledger-contract", root / "state", command_runner=respond)
            lifecycle.prepare()
            code, report = lifecycle.cleanup(0, None)
            for child in spawned_children:  # test hygiene: reap the stand-in server
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
        port = int(spawned_ports[0])
        data_dir = root / "state/test-resource-lifecycle/runs/example/ledger-contract" / lifecycle.nonce / "pgdata-db"
        self.assertIn(f"CREATE DATABASE {entry['database']};", single_sql[0])
        self.assertIn(f"ALTER USER {entry['username']} WITH PASSWORD", single_sql[0])
        by_kind = {item["kind"]: item for item in lifecycle.ledger["resources"]}
        self.assertEqual(by_kind["process"]["adapter"], "postgresql-native")
        self.assertEqual(by_kind["process"]["port"], port)
        self.assertEqual(by_kind["process"]["data_dir"], str(data_dir))
        self.assertEqual(by_kind["filesystem"]["adapter"], "postgresql-native")
        self.assertEqual(by_kind["filesystem"]["port"], port)
        self.assertEqual(by_kind["filesystem"]["data_dir"], str(data_dir))
        self.assertTrue(by_kind["filesystem"]["marker"].endswith(".trl-owner.json"))
        self.assertEqual(code, 0)
        self.assertEqual(report["cleanup"]["status"], "passed")


if __name__ == "__main__":
    unittest.main()
