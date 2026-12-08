# Configuration and bootstrap contract

Each adopter tracks `.test-resource-lifecycle.json`, `.test-resource-lifecycle.lock.json`, and `scripts/trl`. The lock contains an immutable release URL plus SHA-256; the bootstrap caches the verified `trl.pyz` and refuses mismatches. It never follows `main`.

```json
{
  "policy_version": 1,
  "repository_id": "example",
  "profiles": {
    "e2e": {
      "timeout_seconds": 1800,
      "cleanup_timeout_seconds": 120,
      "environment": {"NODE_ENV": "test"},
      "resources": {
        "postgresql": [{
          "name": "primary",
          "image": "postgres:16-alpine",
          "database": "example_test",
          "username": "test",
          "password_env": "TRL_POSTGRES_PASSWORD",
          "inject_url_env": "DATABASE_URL",
          "settings": {"fsync": "off", "synchronous_commit": "off", "full_page_writes": "off"}
        }],
        "filesystem": [{"name": "tmp", "path": ".tmp/trl/${TRL_RUN_ID}"}]
      }
    }
  }
}
```

Supported adapters are `postgresql`, `docker_compose`, `services`, `filesystem`, `http`, and `sql_file`. Commands are argv arrays; inline cleanup shell is rejected. Filesystem and SQL paths must stay inside the repository, filesystem paths must contain `${TRL_RUN_ID}`, and database identifiers use a strict identifier grammar.

## PostgreSQL disposable-database options

`settings` is an optional object of PostgreSQL server parameters applied to the
disposable database only: each entry is appended verbatim as `-c key=value` to
the server command line. Turning off durability (for example `fsync`,
`synchronous_commit`, `full_page_writes`) speeds up throwaway test databases;
do not reuse these values for databases whose data must survive a crash. Keys
must match `^[a-z][a-z0-9_.]{0,62}$` and values must match
`^[A-Za-z0-9][A-Za-z0-9._+/:%-]{0,127}$`; anything else - including any value
containing a `..` sequence - is rejected by validation.

In `native` mode a set of binding and path controls is reserved and cannot be
overridden through `settings`: `listen_addresses`, `port`,
`unix_socket_directories`, `data_directory`, `config_file`, `hba_file`, and
`external_pid_file`. Validation rejects them for native entries (docker mode
keeps passing them through to the container) so the managed binding and the
cleanup contract cannot be redirected.

`mode` selects how the database is started, defaulting to `docker`:

- `docker` (default) runs the configured image via `docker run`; behavior is
  unchanged from previous releases.
- `native` starts a PostgreSQL server directly on this host without Docker, for
  environments with no Docker daemon (for example CI task containers). TRL
  creates the data directory under the run's state directory and registers it
  in the ledger before `initdb` runs, so a bootstrap failure leaves a tracked,
  removable directory instead of an untracked one. The server listens only on
  `127.0.0.1` on a dynamic port with an empty `unix_socket_directories` - no
  Unix socket is ever created, so there is no passwordless local superuser
  entry point and no socket residue after a crash. The superuser password is
  set through a single-user bootstrap over stdin and is stored only as a scram
  verifier in `pg_authid`; TCP connections require it
  (`--auth-host scram-sha-256`) and no plaintext password file is ever
  written. TRL waits for `pg_isready` and injects the same `inject_url_env`
  connection URL as Docker mode. The ledger records a `process` and a
  `filesystem` resource with `adapter: postgresql-native`, the port, and the
  data directory; the existing cleanup and recovery paths terminate the
  process and remove the data directory. The required binaries `initdb`,
  `postgres`, and `pg_isready` must be on PATH; a missing binary fails
  preparation explicitly and never falls back to a shared database.
  `trl doctor` reports whether the binaries are available.

When `trl` itself runs as root (common in task containers), `mode: native`
requires an existing non-privileged account to own the PostgreSQL process,
defaulting to `postgres` and configurable per resource with `native_user`
(matching `^[a-z_][a-z0-9_-]{0,31}$`). The process is started through `runuser`
when available, otherwise `setpriv`, otherwise `su`; PostgreSQL is never run as
root. TRL pre-creates the 0700 data directory and hands only that directory -
never the run directory with the ledger and ownership markers - to the
account. Because the account must be able to traverse from the filesystem root
down to the data directory, the state root must not live under a
non-traversable home (a stock root image keeps `HOME=/root` at 0700): when an
ancestor is not executable by the account, preparation fails closed with an
actionable error before anything runs. Point `XDG_STATE_HOME` at a
world-traversable directory - for example `XDG_STATE_HOME=/var/lib/trl-state`
with mode 0755, as the CNB gate image does.

## Sweep outcomes

`trl sweep` and start-of-run recovery classify each historical ledger. A ledger
whose every resource already carries a terminal state written by TRL itself
(`removed` or `already_absent`) is reported as `already_swept` and skipped
without invoking Docker; ledgers that may still own live resources keep the
existing candidate-waiting, owner-preservation and per-resource cleanup
behavior, and session ledgers keep their dedicated recovery path.

Compose files must apply every `TRL_LABEL_*` environment value supplied by `trl` to their containers, networks, and volumes. This makes a missing label a fail-closed preservation event.

## Candidate session time authority

In 1.2.0rc1, `session open` requires exactly one of `--deadline-at` and
`--no-deadline`. The latter stores `deadline_at: null`, `time_policy_version: 1`
and `time_policy: progress`. No lease renewal or watchdog is added. Historical
unversioned contexts retain their recorded deadline. Resource ownership, close,
explicit cancellation and dead-owner recovery use the existing ledger and exact
host/PID/birth checks. Profile `timeout_seconds` still bounds `trl run` commands.
