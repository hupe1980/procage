import os
import pathlib
from typing import Any, Callable, Literal

class Error(Exception):
    hint: str | None
    """What to do about it, when procage knows a remedy."""

class PolicyError(Error): ...

class CapabilityGapError(Error):
    gaps: list[dict[str, Any]]

class UnsupportedError(Error): ...
class AlreadySandboxedError(Error): ...
class GrantError(Error): ...
class SpawnError(Error): ...

Target = Literal["macos", "linux-t1", "linux-t2"]

class Flow:
    """One flow the proxy's allowlist does not allow, as `Cage(decide=...)`
    sees it."""

    @property
    def host(self) -> str:
        """The canonical bare host, the same on every route:
        `registry.npmjs.org`, `192.0.2.1`, `2001:db8::1` (lower case, no
        trailing dot, A-labels, no port or brackets)."""
    @property
    def port(self) -> int:
        """The port."""
    @property
    def protocol(self) -> Literal["http", "socks5", "transparent"]: ...
    @property
    def run(self) -> int:
        """The run: its first process's id (`Run.pid`)."""

class Policy:
    @staticmethod
    def preset(name: str, workspace: str | os.PathLike[str] | None = None) -> Policy: ...
    @staticmethod
    def from_json(text: str) -> Policy: ...
    def to_json(self) -> str: ...
    @property
    def workspace(self) -> pathlib.Path | None:
        """The policy's `workdir`: where its runs start unless `cwd` says
        otherwise (a preset's workspace)."""
    @property
    def accept(self) -> list[str]:
        """The approximations the policy accepts, by construct name (presets
        accept ``"grant-tmpdir"``); a `Cage` also accepts what its
        options name."""
    @property
    def new_pty(self) -> bool:
        """Whether the policy's runs get a terminal of their own."""
    def with_proxy(self, hosts: list[str]) -> Policy:
        """This policy with its network through the run's proxy to `hosts`
        only (`crates.io`, `*.npmjs.org`, `host:port`, addresses and
        ranges). Only a policy whose network is off takes it; any other
        network raises `PolicyError` naming it."""
    def with_new_pty(self) -> Policy:
        """This policy with a terminal of the run's own (`Run.pty`); only a
        policy without a terminal takes it."""
    def diff(
        self,
        other: Policy,
        targets: list[Target] | None = None,
        *,
        accept_spawn_snapshot: bool = False,
        allow: list[str] = ...,
    ) -> Any:
        """What `other`'s plans allow or deny that this policy's do not, on
        `targets` (this host's by default), lowered as a cage with the same
        options would lower them: a `procage.Diff`."""

class Cage:
    def __init__(
        self,
        policy: Policy,
        *,
        violations: bool = False,
        relax: list[str] = ...,
        accept_spawn_snapshot: bool = False,
        allow: list[str] = ...,
        policy_in_receipt: bool = False,
        cgroup: str | os.PathLike[str] | None = None,
        profile_cache: str | os.PathLike[str] | None = None,
        decide: Callable[[Flow], object] | None = None,
        decide_timeout: float = 30.0,
        decide_local: bool = False,
    ) -> None: ...
    @property
    def relaxed(self) -> list[str]: ...
    @property
    def new_pty(self) -> bool: ...
    def explain_json(
        self, op: str, path: str, grants: dict[str, str] | None = None
    ) -> str: ...
    def spawn(
        self,
        args: list[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        grants: dict[str, str] | None = None,
        stdin: str | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
    ) -> Run: ...

class Run:
    @property
    def pid(self) -> int: ...
    def poll(self) -> int | None: ...
    def wait(self, timeout: float | None = None) -> int: ...
    def kill(self) -> None: ...
    def communicate(
        self, input: bytes | None = None, timeout: float | None = None
    ) -> tuple[bytes | None, bytes | None]: ...
    def take_fd(self, which: Literal["stdin", "stdout", "stderr"]) -> int | None: ...
    def take_pty(self) -> Pty | None: ...
    def violation_stream(self) -> ViolationStream: ...
    def violations_json(self) -> str: ...
    def receipt_json(self) -> str | None: ...
    def close(self) -> None: ...

class ViolationStream:
    def next(self, timeout: float) -> tuple[str | None, bool]: ...
    def close(self) -> None: ...

class Pty:
    @property
    def device(self) -> pathlib.Path: ...
    def fileno(self) -> int: ...
    def resize(self, rows: int, cols: int) -> None: ...
    def close(self) -> None: ...

class Suggestion:
    @property
    def weakens(self) -> bool: ...
    def apply(self, policy: Policy) -> Policy: ...

def suggest(
    policy: Policy,
    kind: str,
    target: str | None,
    denied_by: str,
    pid: int | None = None,
    process: str | None = None,
    operation: str | None = None,
) -> Suggestion | None: ...
