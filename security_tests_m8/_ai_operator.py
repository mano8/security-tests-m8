"""Container-level access to the AI gateway stack under test.

* :class:`StackOperator` runs ``psql``, ``pg_dump``, ``logs`` and container
  lifecycle commands against the compose project through the container
  engine CLI, finding containers by their compose labels, and runs hardened
  copies of a service;
* :class:`VaultOperator` reads, deletes and writes KV paths of a stack's
  learning Vault as its root token, from a copy of the service that holds
  the ``vault operator init`` output (Vault KV stacks only).

No helper logs a secret, a token or a job context.
"""

from __future__ import annotations

import json
import re
import subprocess  # nosec B404 - the operator runs the configured engine CLI
import time
import uuid
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from security_tests_m8._config import LiveTestConfig

#: A KV path as the gateway's database records it: slash-separated segments.
_KV_PATH = re.compile(r"[A-Za-z0-9_.-]{1,128}(/[A-Za-z0-9_.-]{1,128}){0,15}")


def short_id() -> str:
    """Return a short unique suffix for names and profile keys."""
    return uuid.uuid4().hex[:10]


class StackOperator:
    """Container-level operations on the compose project under test."""

    def __init__(self, config: LiveTestConfig) -> None:
        assert config.ai_compose_project is not None
        self.config = config
        self.engine = config.container_engine
        self.project = config.ai_compose_project

    def _run(
        self, argv: Sequence[str], *, check: bool = True, timeout: float = 120
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(  # nosec B603 - argv list, configured engine
            [self.engine, *argv],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            raise AssertionError(
                f"stack operation {argv[0]} failed ({result.returncode}): "
                f"{result.stderr.strip()[:300]}"
            )
        return result

    def containers(self, service: str, *, all_states: bool = False) -> list[str]:
        """Return the ids of ``service``'s containers in the project.

        Compose stamps the images it builds with the project and service
        labels, and a container run from such an image (the stub provider, run
        from the gateway's own image) inherits them; only a container Compose
        created for the service also carries ``oneoff=False``.
        """
        argv = [
            "ps",
            "-q",
            "--filter",
            f"label=com.docker.compose.project={self.project}",
            "--filter",
            f"label=com.docker.compose.service={service}",
            "--filter",
            "label=com.docker.compose.oneoff=False",
        ]
        if all_states:
            argv.insert(1, "-a")
        return self._run(argv).stdout.split()

    def container(self, service: str) -> str:
        """Return the one running container of ``service``."""
        ids = self.containers(service)
        assert ids, f"no running container for service {service!r} in {self.project}"
        return ids[0]

    def exec(
        self, service: str, argv: Sequence[str], *, timeout: float = 120
    ) -> subprocess.CompletedProcess[str]:
        """Run ``argv`` inside ``service``'s running container."""
        return self._run(["exec", self.container(service), *argv], timeout=timeout)

    def psql(
        self, database: str, sql: str, *, user: str = "postgres", check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        """Run one SQL statement through the stack's database container."""
        return self._run(
            [
                "exec",
                self.container(self.config.ai_db_service),
                "psql",
                "-U",
                user,
                "-d",
                database,
                "-v",
                "ON_ERROR_STOP=1",
                "-tAc",
                sql,
            ],
            check=check,
        )

    def hold(
        self, database: str, sql: str, application_name: str
    ) -> subprocess.Popen[str]:
        """Start ``sql`` in a background ``psql`` session named ``application_name``.

        The session holds whatever locks ``sql`` takes until it ends; end it
        early with ``pg_terminate_backend`` on that application name.
        """
        return subprocess.Popen(  # nosec B603 - argv list, configured engine
            [
                self.engine,
                "exec",
                "-e",
                f"PGAPPNAME={application_name}",
                self.container(self.config.ai_db_service),
                "psql",
                "-U",
                "postgres",
                "-d",
                database,
                "-v",
                "ON_ERROR_STOP=1",
                "-tAc",
                sql,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    def query(self, sql: str) -> list[list[str]]:
        """Return the rows of a query on the gateway database (``|``-split)."""
        output = self.psql(self.config.ai_db_name, sql).stdout
        return [line.split("|") for line in output.splitlines() if line]

    def pg_dump(self, database: str) -> str:
        """Return a plain-text dump of ``database``."""
        return self.exec(
            self.config.ai_db_service,
            ["pg_dump", "-U", "postgres", database],
            timeout=300,
        ).stdout

    def logs(self, service: str) -> str:
        """Return every log line of ``service``'s containers (stdout and stderr)."""
        text = []
        for container in self.containers(service, all_states=True):
            result = self._run(["logs", container], check=False)
            text.append(result.stdout + result.stderr)
        return "\n".join(text)

    def lifecycle(self, action: str, service: str) -> None:
        """Run ``stop``, ``start``, ``restart``, ``kill``, ``pause`` or ``unpause``."""
        for container in self.containers(service, all_states=True):
            self._run([action, container])

    def inspect(self, container: str) -> dict[str, Any]:
        """Return ``docker inspect`` of one container."""
        return dict(json.loads(self._run(["inspect", container]).stdout)[0])

    def address(self, container: str, network_suffix: str) -> str:
        """Return ``container``'s address on the network named ``*network_suffix``."""
        networks = self.inspect(container)["NetworkSettings"]["Networks"]
        for name, settings in networks.items():
            if name.endswith(network_suffix):
                return str(settings["IPAddress"])
        raise AssertionError(f"{container} is not on a *{network_suffix} network")

    def run_copy(
        self,
        service: str,
        name: str,
        *,
        command: Sequence[str] | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 120,
    ) -> subprocess.CompletedProcess[str]:
        """Run a copy of ``service`` to completion (see :meth:`clone`)."""
        result = self.clone(service, name, command=command, env=env, timeout=timeout)
        assert not isinstance(result, str)
        return result

    def start_copy(
        self,
        service: str,
        name: str,
        *,
        command: Sequence[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> str:
        """Start a detached copy of ``service``; return its id (see :meth:`clone`)."""
        result = self.clone(service, name, command=command, env=env, detach=True)
        assert isinstance(result, str)
        return result

    def _copy_argv(
        self, source: dict[str, Any], name: str, env: dict[str, str] | None
    ) -> list[str]:
        """``create`` options of a hardened copy of ``source`` (no command)."""
        config, host = source["Config"], source["HostConfig"]
        environment = dict(item.split("=", 1) for item in config["Env"] or [])
        environment.update(env or {})
        argv = [
            "create",
            "--name",
            name,
            "--label",
            "com.docker.compose.project=security-tests-m8",
            "--label",
            f"com.docker.compose.service={name}",
            "--volumes-from",
            source["Id"],
            "--user",
            config.get("User") or "1000:1000",
            "--read-only",
            "--tmpfs",
            "/tmp:size=16m,mode=1777",  # nosec B108 - the container's own tmpfs
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--network",
            next(iter(source["NetworkSettings"]["Networks"])),
        ]
        if host.get("Memory"):
            argv += ["--memory", str(host["Memory"])]
        for key, value in environment.items():
            argv += ["-e", f"{key}={value}"]
        return argv

    def _finish(
        self, container: str, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        """Wait for a copy to exit; return its status and logs, then remove it."""
        try:
            waited = self._run(["wait", container], timeout=timeout)
            logs = self._run(["logs", container], check=False)
            return subprocess.CompletedProcess(
                waited.args,
                int(waited.stdout.strip() or 1),
                logs.stdout,
                logs.stderr,
            )
        finally:
            self.remove(container)

    def clone(
        self,
        service: str,
        name: str,
        *,
        command: Sequence[str] | None = None,
        env: dict[str, str] | None = None,
        detach: bool = False,
        timeout: float = 120,
    ) -> subprocess.CompletedProcess[str] | str:
        """Run a copy of ``service``'s container.

        Same image, command, environment, mounts (its secrets included), user
        and networks; read-only and without capabilities. Returns the finished
        process, or the id of a detached copy (remove it with :meth:`remove`).

        The copy carries its own compose labels so neither Compose nor a dev
        container tool ever takes it for one of their containers.
        """
        source = self.inspect(self.containers(service, all_states=True)[0])
        config = source["Config"]
        if command is None:
            command = [*(config.get("Entrypoint") or []), *(config.get("Cmd") or [])]
        argv = self._copy_argv(source, name, env)
        argv += ["--entrypoint", command[0], config["Image"], *command[1:]]
        container = self._run(argv).stdout.strip()
        for network in list(source["NetworkSettings"]["Networks"])[1:]:
            self._run(["network", "connect", network, container])
        self._run(["start", container])
        if detach:
            return container
        return self._finish(container, timeout)

    def copy_logs(self, container: str) -> str:
        """Return every log line of one copy this operator started."""
        result = self._run(["logs", container], check=False)
        return f"{result.stdout}{result.stderr}"

    def remove(self, container: str) -> None:
        """Force-remove a container this operator started."""
        self._run(["rm", "-f", container], check=False)

    def health(self, service: str) -> str:
        """Return the health status of ``service``'s first container."""
        ids = self.containers(service, all_states=True)
        assert ids, f"no container for service {service!r}"
        result = self._run(
            [
                "inspect",
                "--format",
                "{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}",
                ids[0],
            ]
        )
        return result.stdout.strip()

    def wait_healthy(self, service: str, timeout: float = 180) -> bool:
        """Wait until ``service`` reports ``running/healthy``."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.health(service) == "running/healthy":
                return True
            time.sleep(3)
        return False


class VaultOperator:
    """KV paths of the stack's learning Vault, as its root token.

    Each call runs a copy of ``LIVE_TEST_AI_VAULT_OPERATOR_SERVICE`` (its image,
    networks, CA and the volume holding ``LIVE_TEST_AI_VAULT_INIT_FILE``) with the
    ``vault`` CLI. Paths are the locators the gateway's database records; the
    payloads stay in memory and are never logged.
    """

    def __init__(self, operator: StackOperator, mount: str) -> None:
        self.operator = operator
        self.mount = _kv_segment(mount)
        self.service = operator.config.ai_vault_operator_service
        init_file = operator.config.ai_vault_init_file
        if not _KV_PATH.fullmatch(init_file.strip("/")):
            raise ValueError("refused Vault init file path")
        self._login = (
            'VAULT_TOKEN="$(grep -o \'"root_token": *"[^"]*"\' '
            f'{init_file} | sed \'s/.*"\\([^"]*\\)"$/\\1/\')"; '
            "export VAULT_TOKEN; "
        )

    def available(self) -> bool:
        """Whether the stack has the service the root token is read from."""
        return bool(self.operator.containers(self.service, all_states=True))

    def _sh(
        self, script: str, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return self.operator.run_copy(
            self.service,
            f"t88-vault-{short_id()}",
            command=["/bin/sh", "-c", self._login + script],
            env=env,
            timeout=120,
        )

    def _where(self, path: str) -> str:
        if not _KV_PATH.fullmatch(path):
            raise ValueError("refused KV path")
        return f"{self.mount}/{path}"

    def read(self, path: str) -> dict[str, Any] | None:
        """Return the data at ``path``, or ``None`` when Vault holds none."""
        result = self._sh(f"vault kv get -format=json {self._where(path)}")
        if result.returncode != 0:
            if "No value found" in result.stderr:
                return None
            raise AssertionError(f"vault kv get failed ({result.returncode})")
        return dict(json.loads(result.stdout)["data"]["data"])

    def forget(self, path: str) -> None:
        """Delete every version and the metadata of ``path``."""
        result = self._sh(f"vault kv metadata delete {self._where(path)}")
        assert result.returncode == 0, "vault kv metadata delete failed"

    def write(self, path: str, data: dict[str, Any]) -> None:
        """Write ``data`` at ``path`` with ``cas=0`` (only where none exists)."""
        result = self._sh(
            f'printf %s "$T88_KV_DATA" | vault kv put -cas=0 {self._where(path)} -',
            env={"T88_KV_DATA": json.dumps(data)},
        )
        assert result.returncode == 0, "vault kv put failed"


def _kv_segment(value: str) -> str:
    if not _KV_PATH.fullmatch(value):
        raise ValueError("refused KV mount")
    return value


def operator_or_none(config: LiveTestConfig) -> StackOperator | None:
    """Return a :class:`StackOperator` when a compose project is configured."""
    return StackOperator(config) if config.ai_compose_project else None


def wait_for(predicate: Callable[[], Any], timeout: float, interval: float = 3) -> Any:
    """Poll ``predicate`` until it is truthy or ``timeout`` seconds pass."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def require_operator(operator: StackOperator | None) -> StackOperator:
    """Skip unless container-level access to the stack is configured."""
    if operator is None:
        pytest.skip(
            "this check needs container access to the stack: set "
            "LIVE_TEST_AI_COMPOSE_PROJECT (and LIVE_TEST_CONTAINER_ENGINE)"
        )
    return operator
