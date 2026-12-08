from __future__ import annotations

import hashlib
import json
import os
import platform
import pwd
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

POLICY_VERSION = 1
EXIT_INFRASTRUCTURE = 70
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
DB_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
LABEL_PREFIX = "com.z-h-ai.test"
PROCESS_BIRTH_VERSION = "v2"
LABEL_KEYS = (
    "managed", "policy-version", "repository-id", "run-id",
    "execution-nonce", "host-id", "docker-context",
)
SECRET_RE = re.compile(
    r"(?i)((?:authorization|password|token|secret|database_url)\s*[:=]\s*)([^\s,;]+)"
)
# PostgreSQL server settings are restricted to safe characters because they are
# appended verbatim to the server command line (`-c key=value`).
PG_SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_.]{0,62}$")
PG_SETTING_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/:%-]{0,127}$")
POSIX_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Native mode owns these server controls: listen address, port and socket are
# fixed to the managed TCP binding, and the file paths keep the cleanup
# contract intact. Docker mode is unaffected (the container owns its config).
NATIVE_RESERVED_SETTINGS = {
    "listen_addresses", "port", "unix_socket_directories", "data_directory",
    "config_file", "hba_file", "external_pid_file",
}
TERMINAL_RESOURCE_STATES = {"removed", "already_absent"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON: {path}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"JSON root must be an object: {path}")
    return value


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def redact(value: Any, secrets_: Iterable[str] = ()) -> str:
    output = str(value)
    for secret in sorted((v for v in secrets_ if v), key=len, reverse=True):
        output = output.replace(secret, "<redacted>")
    output = re.sub(r"(?i)postgres(?:ql)?://[^\s]+", "postgresql://<redacted>", output)
    return SECRET_RE.sub(r"\1<redacted>", output)


def state_home() -> Path:
    raw = os.environ.get("XDG_STATE_HOME")
    return Path(raw).expanduser() if raw else Path.home() / ".local" / "state"


def cache_home() -> Path:
    raw = os.environ.get("XDG_CACHE_HOME")
    return Path(raw).expanduser() if raw else Path.home() / ".cache"


def stable_host_id(root: Path | None = None) -> str:
    path = (root or state_home()) / "test-resource-lifecycle" / "host-id"
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if re.fullmatch(r"[a-f0-9]{32}", value):
            return value
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_hex(16)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(value + "\n")
    return value


def process_birth(pid: int) -> str:
    if platform.system() == "Linux":
        stat = Path(f"/proc/{pid}/stat")
        if stat.exists():
            fields = stat.read_text(encoding="utf-8").split()
            if len(fields) > 21:
                return f"{PROCESS_BIRTH_VERSION}:{sha256_bytes(fields[21].encode())}"
    identity_env = os.environ.copy()
    identity_env.update({"LC_ALL": "C", "LANG": "C", "TZ": "UTC"})
    result = subprocess.run(
        ["ps", "-o", "lstart=", "-p", str(pid)], text=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
        env=identity_env,
    )
    birth = result.stdout.strip()
    if result.returncode != 0 or not birth:
        raise RuntimeError("process identity is unavailable")
    return f"{PROCESS_BIRTH_VERSION}:{sha256_bytes(birth.encode())}"


def is_current_process_birth(value: Any) -> bool:
    return isinstance(value, str) and bool(
        re.fullmatch(rf"{PROCESS_BIRTH_VERSION}:[a-f0-9]{{64}}", value)
    )


def owner_alive(owner: dict[str, Any], current_host: str) -> bool:
    if owner.get("host_id") != current_host:
        return True
    try:
        pid = int(owner["pid"])
        os.kill(pid, 0)
    except (KeyError, TypeError, ValueError, ProcessLookupError):
        return False
    except PermissionError:
        return True
    recorded_birth = owner.get("process_birth")
    if not is_current_process_birth(recorded_birth):
        # v1 hashes inherited the caller's locale and timezone. A live PID with
        # such a token cannot be disproved safely, so preserve its resources.
        return True
    try:
        return process_birth(pid) == recorded_birth
    except RuntimeError:
        return True


class CommandError(RuntimeError):
    def __init__(self, argv: list[str], code: int, stdout: str, stderr: str):
        super().__init__(f"command failed ({code}): {' '.join(argv)}: {stderr.strip()}")
        self.argv, self.code, self.stdout, self.stderr = argv, code, stdout, stderr


def command(
    argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
    timeout: float = 30, check: bool = True, input: str | None = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        argv, cwd=cwd, env=env, input=input, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout, check=False,
    )
    if check and result.returncode:
        raise CommandError(argv, result.returncode, result.stdout, result.stderr)
    return result


def docker_context_hash() -> str:
    shown = command(["docker", "context", "show"], timeout=10).stdout.strip()
    inspected = command(
        ["docker", "context", "inspect", shown, "--format", "{{json .Endpoints.docker.Host}}"],
        timeout=10,
    ).stdout.strip()
    return sha256_bytes(f"{shown}\n{inspected}".encode())[:24]


def _sql_literal(value: str) -> str:
    """Escape a value as a PostgreSQL E-string literal for single-user mode SQL."""
    escaped = (
        value.replace("\\", "\\\\").replace("'", "\\'")
        .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    )
    return f"E'{escaped}'"


def labels(context: dict[str, Any]) -> dict[str, str]:
    values = {
        "managed": "true",
        "policy-version": str(POLICY_VERSION),
        "repository-id": context["repository_id"],
        "run-id": context["run_id"],
        "execution-nonce": context["execution_nonce"],
        "host-id": context["host_id"],
        "docker-context": context["docker_context"],
    }
    return {f"{LABEL_PREFIX}.{key}": value for key, value in values.items()}


def validate_config(config: dict[str, Any], profile_name: str | None = None) -> dict[str, Any]:
    allowed_root = {"policy_version", "repository_id", "profiles"}
    unknown = set(config) - allowed_root
    if unknown:
        raise ValueError(f"unknown config fields: {sorted(unknown)}")
    if config.get("policy_version") != POLICY_VERSION:
        raise ValueError("policy_version must be 1")
    repository_id = config.get("repository_id")
    if not isinstance(repository_id, str) or not ID_RE.fullmatch(repository_id):
        raise ValueError("repository_id must match the safe ID contract")
    profiles = config.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("profiles must be a non-empty object")
    selected = profiles.items() if profile_name is None else [(profile_name, profiles.get(profile_name))]
    for name, profile in selected:
        if not isinstance(name, str) or not ID_RE.fullmatch(name):
            raise ValueError("profile name must match the safe ID contract")
        if not isinstance(profile, dict):
            raise ValueError(f"unknown profile: {name}")
        _validate_profile(profile, f"profiles.{name}")
    return config


def _argv(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{label} must be a non-empty argv array")
    if any("\n" in v or "\x00" in v for v in value):
        raise ValueError(f"{label} contains unsafe characters")
    return value


def _validate_profile(profile: dict[str, Any], label: str) -> None:
    allowed = {"timeout_seconds", "cleanup_timeout_seconds", "environment", "resources"}
    unknown = set(profile) - allowed
    if unknown:
        raise ValueError(f"unknown {label} fields: {sorted(unknown)}")
    for field in ("timeout_seconds", "cleanup_timeout_seconds"):
        if field in profile and (not isinstance(profile[field], int) or profile[field] <= 0):
            raise ValueError(f"{label}.{field} must be a positive integer")
    environment = profile.get("environment", {})
    if not isinstance(environment, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in environment.items()):
        raise ValueError(f"{label}.environment must contain strings")
    resources = profile.get("resources", {})
    if not isinstance(resources, dict):
        raise ValueError(f"{label}.resources must be an object")
    kinds = {"postgresql", "docker_compose", "services", "filesystem", "http", "sql_file"}
    unknown = set(resources) - kinds
    if unknown:
        raise ValueError(f"unsupported adapters: {sorted(unknown)}")
    for kind, entries in resources.items():
        if not isinstance(entries, list):
            raise ValueError(f"{label}.resources.{kind} must be an array")
        for index, entry in enumerate(entries):
            _validate_resource(kind, entry, f"{label}.resources.{kind}[{index}]")


def _validate_resource(kind: str, entry: Any, label: str) -> None:
    if not isinstance(entry, dict):
        raise ValueError(f"{label} must be an object")
    if "shell" in entry or "cleanup_shell" in entry:
        raise ValueError("inline cleanup shell is forbidden")
    name = entry.get("name")
    if not isinstance(name, str) or not ID_RE.fullmatch(name):
        raise ValueError(f"{label}.name must match the safe ID contract")
    if kind == "postgresql":
        allowed = {"name", "image", "database", "username", "password_env", "inject_url_env", "settings", "mode", "native_user"}
        if set(entry) - allowed:
            raise ValueError(f"unknown {label} fields: {sorted(set(entry) - allowed)}")
        if not DB_RE.fullmatch(str(entry.get("database", ""))):
            raise ValueError(f"{label}.database is invalid")
        if not DB_RE.fullmatch(str(entry.get("username", ""))):
            raise ValueError(f"{label}.username is invalid")
        if not isinstance(entry.get("password_env"), str) or not isinstance(entry.get("inject_url_env"), str):
            raise ValueError(f"{label} requires password_env and inject_url_env")
        mode = entry.get("mode", "docker")
        if mode not in {"docker", "native"}:
            raise ValueError(f"{label}.mode must be 'docker' or 'native'")
        native_user = entry.get("native_user", "postgres")
        if not isinstance(native_user, str) or not POSIX_USER_RE.fullmatch(native_user):
            raise ValueError(f"{label}.native_user must be a POSIX user name")
        settings = entry.get("settings")
        if settings is not None:
            if not isinstance(settings, dict) or not settings:
                raise ValueError(f"{label}.settings must be a non-empty object with string values")
            for key, value in settings.items():
                if not isinstance(key, str) or not PG_SETTING_KEY_RE.fullmatch(key):
                    raise ValueError(f"{label}.settings keys must be lowercase PostgreSQL parameter names")
                if not isinstance(value, str) or not PG_SETTING_VALUE_RE.fullmatch(value) or ".." in value:
                    raise ValueError(f"{label}.settings values must match the safe parameter grammar")
            if mode == "native":
                reserved = sorted(set(settings) & NATIVE_RESERVED_SETTINGS)
                if reserved:
                    raise ValueError(f"{label}.settings must not override native binding controls: {', '.join(reserved)}")
    elif kind == "docker_compose":
        allowed = {"name", "file", "services", "environment", "remove_volumes"}
        if set(entry) - allowed:
            raise ValueError(f"unknown {label} fields: {sorted(set(entry) - allowed)}")
        if Path(str(entry.get("file", ""))).is_absolute() or ".." in Path(str(entry.get("file", ""))).parts:
            raise ValueError(f"{label}.file must be repo-relative")
        if not isinstance(entry.get("services", []), list):
            raise ValueError(f"{label}.services must be an array")
    elif kind == "services":
        allowed = {"name", "argv", "environment", "ready_url", "ready_timeout_seconds"}
        if set(entry) - allowed:
            raise ValueError(f"unknown {label} fields: {sorted(set(entry) - allowed)}")
        _argv(entry.get("argv"), f"{label}.argv")
    elif kind == "filesystem":
        allowed = {"name", "path"}
        if set(entry) - allowed:
            raise ValueError(f"unknown {label} fields: {sorted(set(entry) - allowed)}")
        path = Path(str(entry.get("path", "")))
        if path.is_absolute() or ".." in path.parts or "${TRL_RUN_ID}" not in str(path):
            raise ValueError(f"{label}.path must be repo-relative and contain ${{TRL_RUN_ID}}")
    elif kind == "http":
        allowed = {"name", "url", "method", "headers", "body_env", "expected_status"}
        if set(entry) - allowed:
            raise ValueError(f"unknown {label} fields: {sorted(set(entry) - allowed)}")
        if not str(entry.get("url", "")).startswith(("http://", "https://")):
            raise ValueError(f"{label}.url must be HTTP(S)")
    elif kind == "sql_file":
        allowed = {"name", "file", "database_url_env"}
        if set(entry) - allowed:
            raise ValueError(f"unknown {label} fields: {sorted(set(entry) - allowed)}")
        path = Path(str(entry.get("file", "")))
        if path.is_absolute() or ".." in path.parts:
            raise ValueError(f"{label}.file must be repo-relative")


@dataclass
class RunPaths:
    global_dir: Path
    repo_dir: Path

    @classmethod
    def build(cls, workdir: Path, repository_id: str, run_id: str, nonce: str, root: Path | None = None) -> "RunPaths":
        base = (root or state_home()) / "test-resource-lifecycle" / "runs" / repository_id / run_id / nonce
        audit = workdir / ".pipeline" / "test-resource-runs" / run_id / nonce
        return cls(base, audit)

    def write(self, name: str, payload: dict[str, Any]) -> None:
        atomic_json(self.global_dir / name, payload)
        atomic_json(self.repo_dir / name, payload)


class Lifecycle:
    def __init__(
        self, config: dict[str, Any], profile_name: str, workdir: Path,
        run_id: str | None = None, state_root: Path | None = None,
        command_runner: Callable[..., subprocess.CompletedProcess[str]] = command,
    ):
        validate_config(config, profile_name)
        self.config, self.profile = config, config["profiles"][profile_name]
        self.profile_name, self.workdir = profile_name, workdir.resolve()
        self.run_id = run_id or os.environ.get("TRL_RUN_ID") or f"run-{int(time.time())}-{os.getpid()}"
        if not ID_RE.fullmatch(self.run_id):
            raise ValueError("run ID must match the safe ID contract")
        self.nonce = secrets.token_hex(16)
        self.host_id = stable_host_id(state_root)
        self.runner = command_runner
        self.docker_error: str | None = None
        if self._needs_docker():
            try:
                self.docker_context = docker_context_hash()
            except Exception as exc:
                self.docker_context = "unavailable"
                self.docker_error = redact(exc)
        else:
            self.docker_context = "none"
        self.paths = RunPaths.build(self.workdir, config["repository_id"], self.run_id, self.nonce, state_root)
        self.owner = {
            "pid": os.getpid(), "process_birth": process_birth(os.getpid()),
            "host_id": self.host_id, "hostname": socket.gethostname(),
        }
        self.context = {
            "policy_version": POLICY_VERSION, "repository_id": config["repository_id"],
            "profile": profile_name, "run_id": self.run_id, "execution_nonce": self.nonce,
            "host_id": self.host_id, "docker_context": self.docker_context,
            "workdir": str(self.workdir), "owner": self.owner, "created_at": utc_now(),
        }
        self.ledger: dict[str, Any] = {"context": self.context, "resources": [], "updated_at": utc_now()}
        self.environment = os.environ.copy()
        self.environment.update(self.profile.get("environment", {}))
        self.environment.update({
            "TRL_RUN_ID": self.run_id,
            "TRL_EXECUTION_NONCE": self.nonce,
            "TRL_HOST_ID": self.host_id,
            "TRL_DOCKER_CONTEXT": self.docker_context,
            "TRL_RUN_CONTEXT": str(self.paths.global_dir / "run-context.json"),
            "TRL_RESOURCE_LEDGER": str(self.paths.global_dir / "resource-ledger.json"),
            "TRL_CLEANUP_REPORT": str(self.paths.global_dir / "cleanup-report.json"),
        })
        self.secrets: list[str] = []

    def _needs_docker(self) -> bool:
        resources = self.profile.get("resources", {})
        if resources.get("docker_compose"):
            return True
        for entry in resources.get("postgresql", []):
            if entry.get("mode", "docker") != "native":
                return True
        return False

    def persist(self) -> None:
        if self.context.get('lifecycle_mode') == 'session':
            from .session import persist_private
            persist_private(self)
        self.ledger["updated_at"] = utc_now()
        self.paths.write("run-context.json", self.context)
        self.paths.write("resource-ledger.json", self.ledger)

    def add_resource(self, kind: str, resource_id: str, name: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        item = {"kind": kind, "id": resource_id, "name": name, "state": "created", "created_at": utc_now()}
        if extra:
            item.update(extra)
        self.ledger["resources"].append(item)
        self.persist()
        return item

    def recover_repo(self) -> list[dict[str, Any]]:
        return sweep_ledgers(
            repository_id=self.config["repository_id"], all_repos=False, immediate=True,
            state_root=self.paths.global_dir.parents[4], current_host=self.host_id,
        )

    def prepare(self) -> None:
        self.paths.global_dir.mkdir(parents=True, exist_ok=self.context.get('lifecycle_mode') == 'session')
        self.persist()
        if self.docker_error:
            raise RuntimeError(f"Docker is required by profile but unavailable: {self.docker_error}")
        resources = self.profile.get("resources", {})
        for entry in resources.get("filesystem", []):
            target = self._filesystem_path(entry["path"])
            target.mkdir(parents=True, exist_ok=False)
            marker = target / ".trl-owner.json"
            atomic_json(marker, self.context)
            self.add_resource("filesystem", str(target), entry["name"], {"marker": str(marker)})
        for entry in resources.get("postgresql", []):
            self._prepare_postgresql(entry)
        for entry in resources.get("docker_compose", []):
            self._prepare_compose(entry)
        for entry in resources.get("services", []):
            self._prepare_service(entry)

    def _filesystem_path(self, raw: str) -> Path:
        expanded = raw.replace("${TRL_RUN_ID}", self.run_id).replace("${TRL_EXECUTION_NONCE}", self.nonce)
        target = (self.workdir / expanded).resolve(strict=False)
        try:
            relative = target.relative_to(self.workdir)
        except ValueError as exc:
            raise ValueError("filesystem target escapes repository") from exc
        if relative.parts and relative.parts[0] == ".pipeline":
            raise ValueError("filesystem adapter cannot target .pipeline")
        current = self.workdir
        for part in relative.parts:
            current /= part
            if current.is_symlink():
                raise ValueError("filesystem target contains a symlink")
        return target

    def _docker_label_args(self) -> list[str]:
        args: list[str] = []
        for key, value in labels(self.context).items():
            args.extend(["--label", f"{key}={value}"])
        return args

    def _prepare_postgresql(self, entry: dict[str, Any]) -> None:
        password = os.environ.get(entry["password_env"])
        if not password:
            password = secrets.token_urlsafe(24)
        self.secrets.append(password)
        self.environment[entry["password_env"]] = password
        if entry.get("mode", "docker") == "native":
            self._prepare_native_postgresql(entry, password)
        else:
            self._prepare_docker_postgresql(entry, password)

    def _postgres_setting_args(self, entry: dict[str, Any]) -> list[str]:
        settings = entry.get("settings") or {}
        args: list[str] = []
        for key in sorted(settings):
            args.extend(["-c", f"{key}={settings[key]}"])
        return args

    def _prepare_docker_postgresql(self, entry: dict[str, Any], password: str) -> None:
        safe_name = re.sub(r"[^a-z0-9_.-]", "-", f"trl-{self.nonce[:16]}-{self.config['repository_id']}-{entry['name']}").lower()[:63]
        volume_name = f"{safe_name}-data"[:63]
        volume_id = self.runner(
            ["docker", "volume", "create", *self._docker_label_args(), volume_name],
            cwd=self.workdir, timeout=30,
        ).stdout.strip()
        self.add_resource("volume", volume_id, f"{entry['name']}-data", {"adapter": "postgresql"})
        args = ["docker", "run", "-d", "--name", safe_name, "-p", "127.0.0.1::5432"]
        args += self._docker_label_args()
        args += [
            "-v", f"{volume_id}:/var/lib/postgresql/data",
            "-e", f"POSTGRES_USER={entry['username']}", "-e", "POSTGRES_PASSWORD",
            "-e", f"POSTGRES_DB={entry['database']}", entry.get("image", "postgres:16-alpine"),
            *self._postgres_setting_args(entry),
        ]
        container_id = self.runner(args, cwd=self.workdir, env={**self.environment, "POSTGRES_PASSWORD": password}, timeout=60).stdout.strip()
        self.add_resource("container", container_id, entry["name"], {"adapter": "postgresql"})
        port = self.runner(
            ["docker", "port", container_id, "5432/tcp"], cwd=self.workdir, timeout=10,
        ).stdout.strip().rsplit(":", 1)[-1]
        deadline = time.monotonic() + 60
        while True:
            ready = self.runner(
                ["docker", "exec", container_id, "pg_isready", "-h", "127.0.0.1", "-U", entry["username"], "-d", entry["database"]],
                cwd=self.workdir, timeout=10, check=False,
            )
            if ready.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("managed PostgreSQL readiness timed out")
            time.sleep(.5)
        url = f"postgresql://{entry['username']}:{password}@127.0.0.1:{port}/{entry['database']}"
        self.environment[entry["inject_url_env"]] = url

    def _prepare_native_postgresql(self, entry: dict[str, Any], password: str) -> None:
        binaries = {name: shutil.which(name) for name in ("initdb", "postgres", "pg_isready")}
        missing = sorted(name for name, path in binaries.items() if path is None)
        if missing:
            # Explicit failure at preparation time; there is no fallback to a
            # shared or remote database.
            raise RuntimeError(f"native PostgreSQL mode requires these binaries on PATH: {', '.join(missing)}")
        native_user = entry.get("native_user", "postgres")
        data_dir = self.paths.global_dir / f"pgdata-{entry['name']}"
        port = self._free_tcp_port()
        account = self._native_account(native_user)
        if account is not None:
            # As root, the dropped account must be able to traverse from the
            # filesystem root down to the data directory: a stock root
            # container keeps HOME=/root at 0700 and would otherwise make
            # initdb fail with a bare Permission denied.
            self._assert_state_root_traversable(data_dir.parent, native_user, account)
            # initdb cannot create the data directory through the privilege
            # drop (the run directory belongs to root): pre-create it (0700)
            # and hand it to the target account. Only the data directory is
            # chowned - the run directory holds the ledger and ownership
            # markers and must keep its owner.
            data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chown(data_dir, account.pw_uid, account.pw_gid)
        else:
            data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        # The directory is registered before initdb runs, with the marker
        # outside it (initdb requires an empty directory): a bootstrap failure
        # then leaves a ledger-tracked, removable directory instead of an
        # untracked one. Once the bootstrap has finished the marker moves
        # inside and the ledger entry is updated.
        pending_marker = self.paths.global_dir / f".trl-owner-pending-{entry['name']}.json"
        atomic_json(pending_marker, self.context)
        extra = {
            "adapter": "postgresql-native", "port": port, "data_dir": str(data_dir),
            "native_user": native_user,
        }
        filesystem_entry = self.add_resource("filesystem", str(data_dir), entry["name"], {"marker": str(pending_marker), **extra})
        # The server never creates a Unix socket (a socket would be a
        # passwordless local superuser entry point and would survive a
        # SIGKILLed server in /tmp), so local authentication can stay at its
        # default and no password file is needed: the password travels only
        # through the --single stdin below and ends up in pg_authid as a scram
        # verifier, never in plaintext on disk.
        initdb_argv = [
            binaries["initdb"], "--pgdata", str(data_dir), "--username", entry["username"],
            "--encoding", "UTF8", "--no-locale", "--auth-host", "scram-sha-256",
        ]
        self.runner(self._unprivileged_argv(initdb_argv, native_user), cwd=self.workdir, env=self.environment, timeout=120)
        create_sql = (
            f"CREATE DATABASE {entry['database']};\n"
            f"ALTER USER {entry['username']} WITH PASSWORD {_sql_literal(password)};\n"
        )
        self.runner(
            self._unprivileged_argv([binaries["postgres"], "--single", "-D", str(data_dir), "postgres"], native_user),
            cwd=self.workdir, env=self.environment, timeout=60, input=create_sql,
        )
        marker = data_dir / ".trl-owner.json"
        os.replace(pending_marker, marker)
        filesystem_entry["marker"] = str(marker)
        self.persist()
        log_path = self.paths.global_dir / (entry["name"] + ".postgresql-native.log")
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        server_argv = [
            binaries["postgres"], "-D", str(data_dir),
            "-h", "127.0.0.1", "-p", str(port),
            *self._postgres_setting_args(entry),
            "-c", "unix_socket_directories=",
        ]
        # The server must not exec before its ledger entry is durable: an owner
        # death in between would orphan an unrecorded postgres. The same gated
        # pipe as the services adapter holds the exec until the ledger is on
        # disk, and an exec failure is acknowledged through the ack pipe.
        read_fd, write_fd = os.pipe()
        ack_read, ack_write = os.pipe()
        gate = ("import os,sys\nfd=int(sys.argv[1]); ack=int(sys.argv[2])\n"
                "os.set_inheritable(ack,False)\nready=os.read(fd,1); os.close(fd)\n"
                "if ready != b'1': sys.exit(70)\n"
                "try: os.execvpe(sys.argv[3],sys.argv[3:],os.environ)\n"
                "except OSError: os.write(ack,b'failed'); sys.exit(70)\n")
        process: subprocess.Popen[Any] | None = None
        try:
            try:
                with os.fdopen(fd, "wb") as log:
                    process = subprocess.Popen(
                        [sys.executable, "-c", gate, str(read_fd), str(ack_write),
                         *self._unprivileged_argv(server_argv, native_user)],
                        cwd=self.workdir, env=self.environment, stdin=subprocess.DEVNULL,
                        stdout=log, stderr=log, start_new_session=True,
                        pass_fds=(read_fd, ack_write),
                    )
                os.close(read_fd); read_fd = None
                os.close(ack_write); ack_write = None
                self.add_resource("process", str(process.pid), entry["name"], {"process_birth": process_birth(process.pid), **extra})
                try:
                    os.write(write_fd, b"1")
                except BrokenPipeError:
                    # Nobody holds the read end anymore: the gate (and with it
                    # the process) is already gone and the readiness loop
                    # below reports the failed startup.
                    pass
                if os.read(ack_read, 16):
                    raise OSError("native PostgreSQL executable could not start")
            finally:
                if read_fd is not None: os.close(read_fd)
                os.close(write_fd)
                os.close(ack_read)
                if ack_write is not None: os.close(ack_write)
            deadline = time.monotonic() + 60
            while True:
                if process.poll() is not None:
                    raise RuntimeError(f"native PostgreSQL exited during startup: {entry['name']}")
                ready = self.runner(
                    [binaries["pg_isready"], "--host", "127.0.0.1", "--port", str(port),
                     "--username", entry["username"], "--dbname", entry["database"]],
                    cwd=self.workdir, timeout=10, check=False,
                )
                if ready.returncode == 0:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("managed PostgreSQL readiness timed out")
                time.sleep(.5)
        except BaseException:
            kill_native_startup(process, data_dir)
            raise
        url = f"postgresql://{entry['username']}:{password}@127.0.0.1:{port}/{entry['database']}"
        self.environment[entry["inject_url_env"]] = url

    def _assert_state_root_traversable(self, start: Path, user: str, account: pwd.struct_passwd) -> None:
        # A stock root container keeps HOME=/root at 0700: the privilege-dropped
        # account could never reach a pgdata below it. Fail closed with an
        # actionable error instead of initdb's bare Permission denied.
        for candidate in (start, *start.parents):
            st = os.stat(candidate, follow_symlinks=False)
            if st.st_mode & 0o001 or (st.st_gid == account.pw_gid and st.st_mode & 0o010):
                continue
            raise RuntimeError(
                f"native PostgreSQL mode as root requires a state root traversable by the {user!r} account, "
                f"but {candidate} is not executable by it. Point XDG_STATE_HOME at a world-traversable "
                f"directory (for example XDG_STATE_HOME=/var/lib/trl-state with mode 0755) and rerun."
            )

    def _native_account(self, user: str) -> pwd.struct_passwd | None:
        # PostgreSQL refuses to run as root; when TRL itself is root, the whole
        # server lifecycle is handed to a fixed non-privileged account.
        if os.geteuid() != 0:
            return None
        try:
            return pwd.getpwnam(user)
        except KeyError as exc:
            raise RuntimeError(f"native PostgreSQL mode requires an existing unprivileged user: {user}") from exc

    def _unprivileged_argv(self, argv: list[str], user: str) -> list[str]:
        account = self._native_account(user)
        if account is None:
            return argv
        runuser = shutil.which("runuser")
        if runuser:
            return [runuser, "-u", user, "--", *argv]
        setpriv = shutil.which("setpriv")
        if setpriv:
            # Unlike util-linux su, setpriv keeps the server in this process
            # group, so a failed startup can kill the whole group.
            return [
                setpriv, "--reuid", str(account.pw_uid), "--regid", str(account.pw_gid),
                "--clear-groups", "--", *argv,
            ]
        su_path = shutil.which("su")
        if not su_path:
            raise RuntimeError("native PostgreSQL mode as root requires runuser, setpriv, or su to drop privileges")
        return [su_path, "-s", "/bin/sh", user, "-c", "exec " + shlex.join(argv)]

    def _free_tcp_port(self) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return int(probe.getsockname()[1])

    def _prepare_compose(self, entry: dict[str, Any]) -> None:
        compose_file = (self.workdir / entry["file"]).resolve()
        if not compose_file.is_file() or self.workdir not in compose_file.parents:
            raise ValueError("compose file is missing or outside repository")
        project = re.sub(r"[^a-z0-9_-]", "-", f"trl-{self.nonce[:16]}-{self.config['repository_id']}-{entry['name']}").lower()[:63]
        env = self.environment.copy()
        env.update(entry.get("environment", {}))
        env["TRL_LABEL_MANAGED"] = "true"
        env["TRL_LABEL_POLICY_VERSION"] = str(POLICY_VERSION)
        env["TRL_LABEL_REPOSITORY_ID"] = self.config["repository_id"]
        env["TRL_LABEL_RUN_ID"] = self.run_id
        env["TRL_LABEL_EXECUTION_NONCE"] = self.nonce
        env["TRL_LABEL_HOST_ID"] = self.host_id
        env["TRL_LABEL_DOCKER_CONTEXT"] = self.docker_context
        args = ["docker", "compose", "--project-name", project, "--file", str(compose_file), "up", "-d"]
        args += list(entry.get("services", []))
        self.runner(args, cwd=self.workdir, env=env, timeout=120)
        discovered = 0
        queries = {
            "container": ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"],
            "network": ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
            "volume": ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
        }
        for kind, query in queries.items():
            if kind == "volume" and not entry.get("remove_volumes"):
                continue
            output = self.runner(query, cwd=self.workdir, timeout=30).stdout
            for resource_id in output.split():
                self.add_resource(kind, resource_id, entry["name"], {
                    "adapter": "docker_compose", "compose_project": project,
                })
                discovered += 1
        if discovered == 0:
            raise RuntimeError("Compose started no discoverable project resources")

    def _prepare_service(self, entry: dict[str, Any]) -> None:
        env = self.environment.copy()
        env.update(entry.get("environment", {}))
        # Service output cannot inherit the short-lived session CLI's JSON pipe.
        log_path = self.paths.global_dir / (entry['name'] + '.service.log')
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        read_fd, write_fd = os.pipe()
        ack_read, ack_write = os.pipe()
        # EOF on launcher crash prevents unclaimed application code from running.
        gate = ("import os,sys\nfd=int(sys.argv[1]); ack=int(sys.argv[2])\n"
                "os.set_inheritable(ack,False)\nready=os.read(fd,1); os.close(fd)\n"
                "if ready != b'1': sys.exit(70)\n"
                "try: os.execvpe(sys.argv[3],sys.argv[3:],os.environ)\n"
                "except OSError: os.write(ack,b'failed'); sys.exit(70)\n")
        process = None
        try:
            with os.fdopen(fd, 'wb') as log:
                process = subprocess.Popen([sys.executable, '-c', gate, str(read_fd), str(ack_write), *entry['argv']],
                    cwd=self.workdir, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                    start_new_session=True, pass_fds=(read_fd, ack_write))
            os.close(read_fd); read_fd = None
            os.close(ack_write); ack_write = None
            self.add_resource("process", str(process.pid), entry["name"], {"process_birth": process_birth(process.pid)})
            os.write(write_fd, b'1')
            if os.read(ack_read, 16):
                raise OSError('service executable could not start')
        except BaseException:
            if process is not None:
                process.kill(); process.wait()
            raise
        finally:
            if read_fd is not None: os.close(read_fd)
            os.close(write_fd)
            os.close(ack_read)
            if ack_write is not None: os.close(ack_write)
        if entry.get("ready_url"):
            deadline = time.monotonic() + int(entry.get("ready_timeout_seconds", 30))
            while True:
                try:
                    with urlopen(entry["ready_url"], timeout=2) as response:
                        if response.status < 500:
                            break
                except (HTTPError, URLError, TimeoutError):
                    pass
                if process.poll() is not None:
                    raise RuntimeError(f"service exited during readiness: {entry['name']}")
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"service readiness timed out: {entry['name']}")
                time.sleep(.25)

    def cleanup(self, original_exit: int | None, received_signal: int | None, prepare_error: str | None = None) -> tuple[int, dict[str, Any]]:
        actions: list[dict[str, Any]] = []
        errors: list[str] = []
        deadline = time.monotonic() + int(self.profile.get("cleanup_timeout_seconds", 120))
        resources = self.profile.get("resources", {})
        for entry in resources.get("http", []):
            self._cleanup_action("http", entry, actions, errors, deadline)
        for entry in resources.get("sql_file", []):
            self._cleanup_action("sql_file", entry, actions, errors, deadline)
        order = {"process": 0, "container": 1, "network": 2, "volume": 3, "filesystem": 4}
        for item in sorted(reversed(self.ledger.get("resources", [])), key=lambda x: order.get(x["kind"], 99)):
            self._cleanup_owned(item, actions, errors, deadline)
        residual = [item for item in self.ledger.get("resources", []) if item.get("state") not in {"removed", "already_absent"}]
        status = "failed" if prepare_error or errors or residual else "passed"
        classification = "infrastructure" if status == "failed" else "none"
        report = {
            "policy_version": POLICY_VERSION, "repository_id": self.config["repository_id"],
            "run_id": self.run_id, "execution_nonce": self.nonce,
            "checks": {"exit_code": original_exit, "signal": received_signal},
            "prepare_error": redact(prepare_error, self.secrets) if prepare_error else None,
            "cleanup": {"status": status, "classification": classification, "actions": actions,
                        "errors": [redact(e, self.secrets) for e in errors], "residual": residual},
            "finished_at": utc_now(),
        }
        self.persist()
        self.paths.write("cleanup-report.json", report)
        if status == "failed":
            return EXIT_INFRASTRUCTURE, report
        if received_signal:
            return 128 + received_signal, report
        return original_exit or 0, report

    def _cleanup_action(self, kind: str, entry: dict[str, Any], actions: list[dict[str, Any]], errors: list[str], deadline: float) -> None:
        result = {"kind": kind, "name": entry["name"], "attempts": 0}
        for attempt in range(1, 4):
            result["attempts"] = attempt
            try:
                if time.monotonic() >= deadline:
                    raise TimeoutError("cleanup deadline exceeded")
                if kind == "http":
                    headers = {k: self.environment.get(v[1:], "") if isinstance(v, str) and v.startswith("$") else v for k, v in entry.get("headers", {}).items()}
                    body = self.environment.get(entry.get("body_env", ""), "").encode() or None
                    request = Request(entry["url"], data=body, headers=headers, method=entry.get("method", "DELETE"))
                    with urlopen(request, timeout=min(15, max(1, deadline - time.monotonic()))) as response:
                        expected = entry.get("expected_status", [200, 204])
                        if response.status not in expected:
                            raise RuntimeError(f"unexpected HTTP cleanup status: {response.status}")
                else:
                    sql_path = (self.workdir / entry["file"]).resolve()
                    if not sql_path.is_file() or self.workdir not in sql_path.parents:
                        raise ValueError("SQL cleanup file is missing or outside repository")
                    database_url = self.environment.get(entry["database_url_env"])
                    if not database_url:
                        raise ValueError("SQL cleanup database URL is unavailable")
                    self.secrets.append(database_url)
                    from urllib.parse import urlsplit, unquote
                    db = urlsplit(database_url)
                    if db.scheme not in {'postgresql', 'postgres'}:
                        raise ValueError('invalid SQL cleanup connection')
                    query = db.query.split('&')
                    password = next((unquote(v.split('=', 1)[1]) for v in query if '=' in v and unquote(v.split('=', 1)[0]) == 'password'),
                                    unquote(db.password) if db.password is not None else self.environment.get('PGPASSWORD', ''))
                    authority = db.netloc
                    if '@' in authority:
                        authority = authority.rsplit('@', 1)[0].split(':', 1)[0] + '@' + authority.rsplit('@', 1)[1]
                    clean_query = '&'.join(v for v in query if unquote(v.split('=', 1)[0]) != 'password')
                    connection = db.scheme + '://' + authority + db.path
                    if clean_query: connection += '?' + clean_query
                    if db.fragment: connection += '#' + db.fragment
                    self.runner(["psql", "--dbname", connection, "--set", "ON_ERROR_STOP=1", "--file", str(sql_path)],
                                cwd=self.workdir, env={**self.environment, 'PGPASSWORD': password}, timeout=30)
                result["result"] = "passed"
                actions.append(result)
                return
            except Exception as exc:  # bounded retry is part of the cleanup contract
                result["error"] = redact(exc, self.secrets)
                if attempt < 3:
                    time.sleep(.25 * attempt)
        result["result"] = "failed"
        actions.append(result)
        errors.append(str(result.get("error")))

    def _cleanup_owned(self, item: dict[str, Any], actions: list[dict[str, Any]], errors: list[str], deadline: float) -> None:
        result = cleanup_ledger_resource(item, self.context, deadline, self.runner)
        item["state"] = result["result"]
        actions.append(result)
        if result["result"] not in {"removed", "already_absent"}:
            errors.append(f"{item['kind']} {item['id']}: {result['result']}")
        self.persist()


def _inspect_labels(kind: str, resource_id: str, runner: Callable[..., subprocess.CompletedProcess[str]]) -> dict[str, str] | None:
    docker_kind = "container" if kind == "container" else kind
    result = runner(["docker", docker_kind, "inspect", resource_id], timeout=10, check=False)
    if result.returncode:
        # Only a complete, resource-specific Docker diagnostic proves absence.
        # Transport errors can also contain "no such" (e.g. a missing socket).
        missing = {
            "container": {f"No such container: {resource_id}"},
            "network": {f"No such network: {resource_id}", f"network {resource_id} not found"},
            "volume": {f"No such volume: {resource_id}", f"get {resource_id}: no such volume"},
        }.get(kind, set())
        diagnostics = {prefix + message[:1].lower() + message[1:]
                       for prefix in ("Error: ", "error: ", "Error response from daemon: ", "error response from daemon: ")
                       for message in missing}
        diagnostics.update(prefix + message for prefix in ("Error: ", "Error response from daemon: ")
                           for message in missing)
        if result.stdout.strip() in {"", "[]"} and result.stderr.strip() in diagnostics:
            return None
        raise CommandError(["docker", docker_kind, "inspect", resource_id], result.returncode, result.stdout, result.stderr)
    parsed = json.loads(result.stdout)[0]
    return parsed.get("Config", {}).get("Labels") or parsed.get("Labels") or {}


def process_is_gone(pid: int) -> bool:
    """True once the kernel no longer holds a live (or unreaped zombie) process.

    os.kill(pid, 0) keeps succeeding for a zombie, and a managed PostgreSQL
    server exits quickly while remaining unreaped until its owner reaps it, so
    child processes are checked through waitpid first. PIDs owned by other
    processes fall back to the live-PID probe.
    """
    try:
        reaped, _ = os.waitpid(pid, os.WNOHANG)
        return reaped == pid
    except ChildProcessError:
        pass  # not our child: only live-PID state can decide
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def kill_native_startup(process: subprocess.Popen[Any] | None, data_dir: Path) -> None:
    """Kill the whole server tree after a failed native startup.

    The Popen handle may only name the privilege-dropping launcher: with
    runuser and setpriv the server stays in this process group, but the
    util-linux su fallback moves it into a session of its own. The group is
    killed first, and the postmaster.pid of this run's own data directory
    then serves as the backstop for a server the group kill cannot reach.
    """
    if process is None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        process.wait(timeout=10)
    except (subprocess.TimeoutExpired, ValueError):
        pass
    try:
        lines = (data_dir / "postmaster.pid").read_text(encoding="utf-8").split("\n")
        recorded = int(lines[0])
    except (OSError, ValueError, IndexError):
        return
    if recorded <= 0:
        return
    try:
        started = int(lines[2])
    except (ValueError, IndexError):
        started = None
    if started is not None and abs(time.time() - started) > 600:
        # Line 3 carries the postmaster start time as an epoch timestamp. A
        # file naming a postmaster from long ago can only be stale, and its
        # pid may have been recycled: the backstop stands down.
        return
    if process_is_gone(recorded):
        return
    # The recorded pid is written by the server we just started in this run's
    # own (fresh) data directory, so a live pid there is this run's server.
    try:
        os.kill(recorded, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        return
    until = time.monotonic() + 5
    while time.monotonic() < until and not process_is_gone(recorded):
        time.sleep(.05)


def cleanup_ledger_resource(
    item: dict[str, Any], context: dict[str, Any], deadline: float,
    runner: Callable[..., subprocess.CompletedProcess[str]] = command,
) -> dict[str, Any]:
    kind, resource_id = item["kind"], item["id"]
    result = {"kind": kind, "id": resource_id, "attempts": 0}
    try:
        if kind == "process":
            pid = int(resource_id)
            if process_is_gone(pid):
                result.update(result="already_absent", attempts=1)
                return result
            recorded_birth = item.get("process_birth")
            if not is_current_process_birth(recorded_birth):
                result.update(result="preserved_legacy_identity", attempts=1)
                return result
            try:
                current_birth = process_birth(pid)
            except RuntimeError:
                result.update(result="preserved_identity_unavailable", attempts=1)
                return result
            if current_birth != recorded_birth:
                result.update(result="preserved_identity_mismatch", attempts=1)
                return result
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                # The group may already be gone while an unreaped child lingers.
                if process_is_gone(pid):
                    result.update(result="removed", attempts=1)
                    return result
                os.kill(pid, signal.SIGTERM)
            until = min(deadline, time.monotonic() + 5)
            while time.monotonic() < until:
                if process_is_gone(pid):
                    break
                time.sleep(.05)
            else:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    os.kill(pid, signal.SIGKILL)
                until = min(deadline, time.monotonic() + 5)
                while time.monotonic() < until:
                    if process_is_gone(pid):
                        break
                    time.sleep(.05)
                else:
                    result.update(result="remove_failed", attempts=1)
                    return result
            result.update(result="removed", attempts=1)
            return result
        if kind == "filesystem":
            path, marker = Path(resource_id), Path(item.get("marker", ""))
            if not path.exists():
                result.update(result="already_absent", attempts=1)
                return result
            try:
                proof = read_json(marker)
            except ValueError:
                result.update(result="preserved_missing_marker", attempts=1)
                return result
            fields = ("repository_id", "run_id", "execution_nonce", "host_id")
            if any(proof.get(field) != context.get(field) for field in fields):
                result.update(result="preserved_identity_mismatch", attempts=1)
                return result
            shutil.rmtree(path)
            result.update(result="removed", attempts=1)
            return result
        if kind in {"container", "network", "volume"}:
            expected = labels(context)
            for attempt in range(1, 4):
                result["attempts"] = attempt
                actual = _inspect_labels(kind, resource_id, runner)
                if actual is None:
                    result["result"] = "already_absent"
                    return result
                if any(actual.get(key) != value for key, value in expected.items()):
                    result["result"] = "preserved_label_mismatch"
                    return result
                args = ["docker", "rm", "-f", resource_id] if kind == "container" else ["docker", kind, "rm", resource_id]
                removed = runner(args, timeout=20, check=False)
                if removed.returncode == 0:
                    result["result"] = "removed"
                    return result
                if attempt < 3:
                    time.sleep(.25 * attempt)
            result["result"] = "remove_failed"
            return result
        result.update(result="preserved_unknown_kind", attempts=1)
        return result
    except Exception as exc:
        result.update(result="remove_failed", error=redact(exc), attempts=max(1, result["attempts"]))
        return result


def iter_ledgers(state_root: Path | None = None, repository_id: str | None = None) -> Iterable[Path]:
    base = (state_root or state_home()) / "test-resource-lifecycle" / "runs"
    roots = [base / repository_id] if repository_id else ([p for p in base.iterdir() if p.is_dir()] if base.exists() else [])
    for root in roots:
        if root.exists():
            yield from root.glob("*/*/resource-ledger.json")


def sweep_ledgers(
    *, repository_id: str | None, all_repos: bool, immediate: bool = False,
    state_root: Path | None = None, current_host: str | None = None,
) -> list[dict[str, Any]]:
    if not repository_id and not all_repos:
        raise ValueError("sweep requires --repo or --all")
    host_id = current_host or stable_host_id(state_root)
    outcomes: list[dict[str, Any]] = []
    context_hash: str | None = None

    def context_matches(ledger_context: Any) -> bool:
        # The Docker context hash is needed only to classify a ledger that may
        # still own live resources; compute it lazily, at most once per sweep.
        nonlocal context_hash
        if ledger_context in {"none", "unavailable"}:
            return True
        if context_hash is None:
            context_hash = docker_context_hash()
        return ledger_context == context_hash

    for ledger_path in iter_ledgers(state_root, repository_id if not all_repos else None):
        try:
            ledger = read_json(ledger_path)
            context = ledger["context"]
        except (ValueError, KeyError, TypeError) as exc:
            outcomes.append({"ledger": str(ledger_path), "result": "preserved_invalid_ledger", "error": redact(exc)})
            continue
        resources = ledger.get("resources")
        if context.get("lifecycle_mode") != "session" and (
            not isinstance(resources, list)
            or not all(
                isinstance(item, dict)
                and isinstance(item.get("kind"), str) and bool(item.get("kind"))
                and isinstance(item.get("id"), str) and bool(item.get("id"))
                for item in resources
            )
        ):
            # A malformed resources array must not abort the whole sweep (and
            # must never be "cleaned"); preserve the ledger untouched.
            outcomes.append({
                "ledger": str(ledger_path), "result": "preserved_invalid_ledger",
                "error": "resources must be an array of objects with string kind and id",
            })
            continue
        # Every resource already carries a terminal state written by TRL itself,
        # so there is nothing this host could clean: skip without any Docker
        # probe. Session ledgers keep their dedicated close/recovery path.
        if context.get("lifecycle_mode") != "session" and all(
            isinstance(item.get("state"), str) and item.get("state") in TERMINAL_RESOURCE_STATES
            for item in resources
        ):
            outcomes.append({"ledger": str(ledger_path), "result": "already_swept"})
            continue
        context_mismatch = not context_matches(context.get("docker_context"))
        if context.get("host_id") != host_id or context_mismatch:
            outcomes.append({"ledger": str(ledger_path), "result": "preserved_host_or_context_mismatch"})
            continue
        if owner_alive(context.get("owner", {}), host_id):
            outcomes.append({"ledger": str(ledger_path), "result": "preserved_active_owner"})
            continue
        if context.get('lifecycle_mode') == 'session':
            owner = context.get('owner', {})
            if not is_current_process_birth(owner.get('process_birth')) or not isinstance(owner.get('pid'), int):
                outcomes.append({'ledger': str(ledger_path), 'result': 'preserved_unknown_owner'})
                continue
        candidate = ledger_path.parent / "sweep-candidate.json"
        if not immediate:
            if not candidate.exists():
                atomic_json(candidate, {"first_seen": time.time(), "context": context})
                outcomes.append({"ledger": str(ledger_path), "result": "candidate_recorded"})
                continue
            first = read_json(candidate).get("first_seen", time.time())
            if time.time() - float(first) < 60:
                outcomes.append({"ledger": str(ledger_path), "result": "candidate_waiting"})
                continue
        if context.get('lifecycle_mode') == 'session':
            if context.get('session_status') == 'closed':
                outcomes.append({'ledger': str(ledger_path), 'result': 'already_closed'})
                continue
            if not (ledger_path.parent / 'session-private.json').exists():
                outcomes.append({'ledger': str(ledger_path), 'result': 'preserved_missing_session_private'})
                continue
            from .session import close_session
            try:
                code, report = close_session(ledger_path.parent / 'run-context.json', context['owner'],
                    state_root=state_root, recovery=True)
                outcomes.append({'ledger': str(ledger_path), 'result': 'swept' if code == 0 else 'cleanup_failed',
                                 'actions': report['cleanup']['actions']})
            except (ValueError, OSError) as exc:
                outcomes.append({'ledger': str(ledger_path), 'result': 'preserved_session', 'error': redact(exc)})
            continue
        deadline = time.monotonic() + 120
        actions = []
        for item in reversed(resources):
            action = cleanup_ledger_resource(item, context, deadline)
            actions.append(action)
            item["state"] = action["result"]
        atomic_json(ledger_path, ledger)
        outcomes.append({"ledger": str(ledger_path), "result": "swept", "actions": actions})
    return outcomes
