from __future__ import annotations

import unittest

from trl.core import labels, redact, validate_config


def valid() -> dict:
    return {"policy_version": 1, "repository_id": "repo-a", "profiles": {"unit": {"resources": {}}}}


class ContractTests(unittest.TestCase):
    def test_minimal_config(self):
        self.assertEqual(validate_config(valid(), "unit")["repository_id"], "repo-a")

    def test_unknown_and_inline_shell_fail_closed(self):
        value = valid()
        value["profiles"]["unit"]["resources"] = {"services": [{"name": "api", "argv": ["node", "x"], "cleanup_shell": "rm -rf /"}]}
        with self.assertRaisesRegex(ValueError, "inline cleanup shell"):
            validate_config(value, "unit")

    def test_filesystem_must_be_run_scoped(self):
        value = valid()
        value["profiles"]["unit"]["resources"] = {"filesystem": [{"name": "tmp", "path": "tmp/cache"}]}
        with self.assertRaisesRegex(ValueError, "TRL_RUN_ID"):
            validate_config(value, "unit")

    def test_invalid_database_name(self):
        value = valid()
        value["profiles"]["unit"]["resources"] = {"postgresql": [{"name": "db", "database": "postgres;drop", "username": "test", "password_env": "PW", "inject_url_env": "DATABASE_URL"}]}
        with self.assertRaisesRegex(ValueError, "database is invalid"):
            validate_config(value, "unit")

    def postgresql(self, **extra):
        entry = {"name": "db", "database": "example_test", "username": "test", "password_env": "PW", "inject_url_env": "DATABASE_URL"}
        entry.update(extra)
        value = valid()
        value["profiles"]["unit"]["resources"] = {"postgresql": [entry]}
        return value

    def test_postgresql_settings_mode_and_native_user_are_accepted(self):
        validate_config(self.postgresql(settings={"fsync": "off", "synchronous_commit": "off", "full_page_writes": "off"}), "unit")
        validate_config(self.postgresql(settings={"autovacuum.naptime": "1"}), "unit")
        validate_config(self.postgresql(settings={"shared_buffers": "128MB"}), "unit")
        validate_config(self.postgresql(mode="native"), "unit")
        validate_config(self.postgresql(mode="native", native_user="pgtest"), "unit")

    def test_invalid_settings_keys_are_rejected(self):
        for key in ("fsync; drop", "Fsync", "-fsync", "fsync drop", ""):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "settings keys"):
                validate_config(self.postgresql(settings={key: "off"}), "unit")

    def test_invalid_settings_values_are_rejected(self):
        for value in ("", "off; drop database", "1 2", "a'b", "$(x)", "a\nb", "a/../b"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "safe parameter grammar"):
                validate_config(self.postgresql(settings={"fsync": value}), "unit")

    def test_settings_must_be_a_non_empty_object_of_strings(self):
        with self.assertRaisesRegex(ValueError, "non-empty object"):
            validate_config(self.postgresql(settings={}), "unit")
        with self.assertRaisesRegex(ValueError, "non-empty object"):
            validate_config(self.postgresql(settings=["fsync=off"]), "unit")
        with self.assertRaisesRegex(ValueError, "safe parameter grammar"):
            validate_config(self.postgresql(settings={"fsync": 1}), "unit")

    def test_native_mode_rejects_binding_override_settings(self):
        # Native mode owns the listen address, port, socket and file paths:
        # letting settings override them would break the managed binding and
        # the cleanup contract.
        for key in ("listen_addresses", "port", "unix_socket_directories", "data_directory", "config_file", "hba_file", "external_pid_file"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "native binding controls"):
                validate_config(self.postgresql(mode="native", settings={key: "5433"}), "unit")

    def test_docker_mode_still_accepts_binding_settings(self):
        validate_config(self.postgresql(settings={"listen_addresses": "127.0.0.1", "port": "5433"}), "unit")
        validate_config(self.postgresql(mode="docker", settings={"unix_socket_directories": "tmp"}), "unit")

    def test_unknown_mode_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "mode must be"):
            validate_config(self.postgresql(mode="podman"), "unit")

    def test_invalid_native_user_is_rejected(self):
        for user in ("postgres; rm", "-bad", "Postgres", "a b", ""):
            with self.subTest(user=user), self.assertRaisesRegex(ValueError, "native_user"):
                validate_config(self.postgresql(native_user=user), "unit")

    def test_labels_are_complete(self):
        context = {"repository_id": "r", "run_id": "x", "execution_nonce": "n", "host_id": "h", "docker_context": "d"}
        actual = labels(context)
        self.assertEqual(len(actual), 7)
        self.assertEqual(actual["com.z-h-ai.test.managed"], "true")

    def test_redacts_connections(self):
        self.assertNotIn("hunter2", redact("DATABASE_URL=postgresql://u:hunter2@localhost/db"))


if __name__ == "__main__":
    unittest.main()
