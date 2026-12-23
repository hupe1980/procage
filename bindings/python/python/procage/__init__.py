"""procage: run commands caged by the operating system's sandbox.

macOS uses Seatbelt; Linux uses Landlock, seccomp and, where the host allows,
user namespaces. A policy comes from a preset or from procage's versioned
JSON format; Python never writes sandbox rules itself.

    import procage

    policy = procage.Policy.preset("agent_workspace", workspace="/abs/project")
    done = procage.run(policy, "git status", shell=True, text=True)
    print(done.returncode, done.stdout, done.violations)

It reads like `subprocess.run` (`text=`, `check=`, `shell=`, `timeout=`).

A run ends, and every process it started is killed, when its `Run` is closed
or collected, or when the interpreter exits. See
https://hupe1980.github.io/procage/docs/python/ for the API and its limits.
"""

import asyncio
import atexit
import errno
import io
import json
import os
import subprocess
import threading
import weakref
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version as _version
from typing import (
    Any,
    AsyncIterator,
    BinaryIO,
    Callable,
    Literal,
    Mapping,
    Sequence,
    TypedDict,
    Union,
)

StrPath = Union[str, "os.PathLike[str]"]

from . import _native
from ._native import (
    AlreadySandboxedError,
    CapabilityGapError,
    Error,
    Flow,
    GrantError,
    Policy,
    PolicyError,
    SpawnError,
    UnsupportedError,
)

try:
    __version__ = _version("procage")
except PackageNotFoundError:  # pragma: no cover - not installed
    __version__ = "0.0.0"

__all__ = [
    "AlreadySandboxedError",
    "Cage",
    "CapabilityGapError",
    "Completed",
    "Error",
    "Flow",
    "GrantError",
    "Policy",
    "PolicyError",
    "Answer",
    "Diff",
    "Pty",
    "Receipt",
    "Run",
    "SpawnError",
    "Suggestion",
    "UnsupportedError",
    "Violation",
    "ViolationStream",
    "run",
    "run_async",
    "suggest",
]

# Every error says what to do about it, when procage knows a remedy;
# `None` otherwise (an instance attribute set by the native module wins).
Error.hint = None  # type: ignore[attr-defined]

# `CapabilityGapError(message, gaps)`: the gaps as a property.
CapabilityGapError.gaps = property(  # type: ignore[attr-defined]
    lambda self: self.args[1] if len(self.args) > 1 else []
)

# ---- Plain data, typed (the values are dicts, as JSON gives them) ----


class Violation(TypedDict):
    """One operation the sandbox denied."""

    pid: int
    """The denied process (0 for the run's proxy)."""
    process: str
    operation: str
    """As the OS names it (`file-read-data`, a system call, …)."""
    kind: str
    """`read`, `write`, `exec`, `connect`, `signal` or `other`; an open set."""
    target: str | None
    denied_by: str
    """The rule kind: `not-granted`, `hard-deny:<class>`, `protect`,
    `hide`, `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist` or
    `unknown:<code>`; an open set."""
    repeats: int
    message: str
    """The whole report as a sentence."""


class ReceiptViolations(TypedDict, total=False):
    coverage: str
    reason: str
    complete: bool
    count: int
    dropped: int


class ReceiptExit(TypedDict, total=False):
    code: int
    signal: int
    ended_by_caller: bool


class ReceiptRunMemory(TypedDict, total=False):
    peak_bytes: int
    """Linux 5.19 and later."""
    limit_reached: bool


class Receipt(TypedDict, total=False):
    """How a run was caged (procage's receipt, version 1)."""

    version: int
    procage: str
    policy_digest: str
    policy: dict[str, Any]
    """Only with `Cage(..., policy_in_receipt=True)`."""
    preset: dict[str, Any]
    base: str
    grants: list[str]
    backend: dict[str, Any]
    """On Linux `pid_namespace` says whether the run had a PID namespace."""
    limits: dict[str, Any]
    """The run's limits: each holds per process, `run_memory_bytes` for the
    run as a whole."""
    run_memory: ReceiptRunMemory
    """With `limits.run_memory_bytes`: the most the run used, and whether it
    was ended at its limit."""
    approximations: list[dict[str, Any]]
    relaxations: list[dict[str, Any]]
    waivers: list[str]
    enforced_as_written: bool
    egress_decider: bool
    """True when `Cage(..., decide=...)` could allow hosts the policy's proxy
    allowlist does not name: the policy digest alone does not bound the
    run's egress."""
    egress_decider_local: bool
    """True when it was offered local addresses (`decide_local=True`)."""
    violations: ReceiptViolations
    exit: ReceiptExit
    audit: dict[str, Any]


class Decider(TypedDict, total=False):
    """The rule that decides: `kind` is `rule` (with `rule`), `grant` (with
    `name`), `hard-deny` (with `class`), `base` (with `base`), `setting`
    (with `name`), `layer`, `unhandled` or `default`."""

    kind: str
    rule: dict[str, Any]
    name: str
    base: str


class DiffEntry(TypedDict):
    target: str
    direction: Literal["loosens", "tightens"]
    ops: list[str]
    paths: dict[str, Any]
    by: Decider | None


class DiffSetting(TypedDict):
    target: str
    name: str


class Diff(TypedDict):
    """What one policy's plans allow or deny that another's do not."""

    entries: list[DiffEntry]
    settings: list[DiffSetting]


class Remedy(TypedDict):
    changes: list[dict[str, Any]]
    """`{"add": rule}`, `{"remove": rule}` or `{"waive": class}`."""
    accept: list[str]
    diff: Diff


class Answer(TypedDict):
    """Why an operation is allowed or denied."""

    decision: Literal["allowed", "denied", "not-modelled"]
    by: Decider | None
    caveat: str | None
    remedy: Remedy | None


_live: "weakref.WeakSet[Run]" = weakref.WeakSet()
_live_lock = threading.Lock()


@atexit.register
def _end_every_run() -> None:
    with _live_lock:
        runs = list(_live)
    for r in runs:
        r.close()


class Cage:
    """A prepared policy; spawn any number of runs from it, from any thread.

    `violations=True` records what the sandbox denied (`Run.violations`,
    `Run.violation_stream`). `relax` names relaxations to fit a host that
    cannot enforce everything: `leave-out-protect`, `leave-out-hide`,
    `no-unix-sockets`, `signals-same-user`, `no-loopback`,
    `no-data-limit`, `no-run-memory-limit` or `waive:<class>`; the ones
    applied are in `relaxed`.
    `accept_spawn_snapshot=True` accepts the Linux approximations taken
    from the file system at spawn; `allow` accepts approximations by
    construct name (`exec-program`). `policy_in_receipt=True` puts the
    policy into each run's receipt (its digest is always there). `cgroup`
    is, on Linux, a cgroup v2 directory of yours for the runs' own, which
    `limits.run_memory_bytes` needs; a relative path starts at this
    process's cgroup. A policy the host cannot enforce raises
    `CapabilityGapError`.

    `profile_cache` is, on macOS, a directory (an absolute path) for
    compiled policies, so that the next process of a program that runs one
    command and exits starts faster. Who can write it decides what your
    runs may do: name one that is yours alone. One that others could write
    raises `Error`, and so does a policy that waives trust-handoff.

    `decide` answers, for a `Policy.with_proxy` policy, what the
    allowlist does not allow: called with a `Flow` (`host`, `port`,
    `protocol`, `run`) once per host, port and run, before the name is
    resolved, on a thread of its own; only `True` allows. An exception, any other
    value, or no answer within `decide_timeout` seconds denies the flow
    (recorded in the violations), and the next flow asks again. Addresses
    that are not public are refused unasked; `decide_local=True` offers it
    loopback, private and unique local ones and `localhost` too (this
    host's), but no other name that resolves to one.
    """

    def __init__(
        self,
        policy: Policy,
        *,
        violations: bool = False,
        relax: Sequence[str] = (),
        accept_spawn_snapshot: bool = False,
        allow: Sequence[str] = (),
        policy_in_receipt: bool = False,
        cgroup: str | os.PathLike[str] | None = None,
        profile_cache: str | os.PathLike[str] | None = None,
        decide: Callable[[Flow], bool] | None = None,
        decide_timeout: float = 30.0,
        decide_local: bool = False,
    ) -> None:
        self._native = _native.Cage(
            policy,
            violations=violations,
            relax=list(relax),
            accept_spawn_snapshot=accept_spawn_snapshot,
            allow=list(allow),
            policy_in_receipt=policy_in_receipt,
            cgroup=cgroup,
            profile_cache=profile_cache,
            decide=decide,
            decide_timeout=decide_timeout,
            decide_local=decide_local,
        )

    @property
    def relaxed(self) -> list[str]:
        """The relaxations applied, as sentences."""
        return self._native.relaxed

    @property
    def new_pty(self) -> bool:
        """Whether runs get a terminal of their own (`Policy.with_new_pty`)."""
        return self._native.new_pty

    def explain(
        self,
        op: Literal["read", "write", "exec"],
        path: StrPath,
        *,
        grants: Mapping[str, StrPath] | None = None,
    ) -> Answer:
        """Why a child of this cage may or may not `op` `path` as the file
        is now (links resolved), with `grants` bound as a spawn binds them:
        the deciding rule and, for a denial, the narrowest change that
        allows it. The answer names the policy's rules: show it to the
        user, do not relay it into the cage."""
        text = self._native.explain_json(
            op,
            os.fspath(path),
            None if grants is None else {str(k): os.fspath(v) for k, v in grants.items()},
        )
        return json.loads(text)

    def spawn(
        self,
        args: Sequence[StrPath] | str,
        *,
        shell: bool = False,
        cwd: StrPath | None = None,
        env: Mapping[str, str] | None = None,
        grants: Mapping[str, StrPath] | None = None,
        stdin: str | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
    ) -> "Run":
        """Starts `args` caged, in `cwd` or else the policy's `workdir` (a
        preset's workspace);
        with `shell=True`, `args` is one command line for `/bin/sh -c`.

        Only the variables in `env` are set explicitly; the policy decides
        which of this process's variables reach the child (`os.environ` is
        never copied). `grants` binds the policy's declared grants to paths.
        `stdin`, `stdout` and `stderr` are `"pipe"`, `"null"` or `"inherit"`
        (by default `null`, `pipe`, `pipe`); with a terminal of the run's
        own they are the terminal and cannot be set.
        """
        native = self._native.spawn(
            _argv(args, shell),
            cwd=None if cwd is None else os.fspath(cwd),
            env=None if env is None else {str(k): str(v) for k, v in env.items()},
            grants=None if grants is None else {str(k): os.fspath(v) for k, v in grants.items()},
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )
        r = Run(native)
        with _live_lock:
            _live.add(r)
        return r


def _argv(args: Sequence[StrPath] | str, shell: bool) -> list[str]:
    if shell:
        if not isinstance(args, str):
            raise TypeError("with shell=True, args is one command line (a str)")
        return ["/bin/sh", "-c", args]
    if isinstance(args, str):
        raise TypeError("args is a list; pass shell=True to run a command line")
    return [os.fspath(a) for a in args]


_ASYNC = object()  # a stream taken for asyncio


class ViolationStream:
    """A run's violations as they happen: an iterator and an async
    iterator. Each violation comes once, in the order recorded; the stream
    ends once the child has exited and the run's record is complete. A
    reader more than 1,024 violations behind finds the rest only in
    `Run.violations()`, which always lists every one. Stopping an
    iteration (`close`, a cancelled task) does not end the run."""

    def __init__(self, native: Any) -> None:
        self._native = native

    def __iter__(self) -> "ViolationStream":
        return self

    def __next__(self) -> Violation:
        while True:
            item, ended = self._native.next(0.25)
            if item is not None:
                return json.loads(item)
            if ended:
                raise StopIteration

    def __aiter__(self) -> "ViolationStream":
        return self

    async def __anext__(self) -> Violation:
        while True:
            item, ended = await asyncio.to_thread(self._native.next, 0.25)
            if item is not None:
                return json.loads(item)
            if ended:
                raise StopAsyncIteration

    def close(self) -> None:
        """Stops the stream; the run goes on."""
        self._native.close()


class Pty(io.RawIOBase):
    """The controller of a run's terminal: what is written is the
    program's terminal input, what is read its terminal output (untrusted:
    escape sequences included, unfiltered). Reading ends once every process
    of the run has exited (on macOS output left unread then is kept for
    about 0.6 s). Closing it hangs up the run's terminal."""

    def __init__(self, native: Any) -> None:
        super().__init__()
        self._native = native

    @property
    def device(self) -> str:
        """The child's terminal device (`/dev/ttys…`, `/dev/pts/…`)."""
        return os.fspath(self._native.device)

    def fileno(self) -> int:
        return self._native.fileno()

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        try:
            return os.readv(self.fileno(), [buffer])
        except OSError as e:
            # Linux reports the terminal's end as EIO.
            if e.errno == errno.EIO:
                return 0
            raise

    def write(self, data: Any) -> int:
        return os.write(self.fileno(), data)

    def resize(self, rows: int, cols: int) -> None:
        """Sets the terminal's size; the program gets `SIGWINCH`."""
        self._native.resize(rows, cols)

    def close(self) -> None:
        if not self.closed:
            self._native.close()
        super().close()


class Run:
    """A caged command. Closing or collecting it ends the run: the child and
    every process it started are killed.

    `stdin`, `stdout` and `stderr` are the run's pipes as binary file
    objects (`None` for a stream that is not a pipe), as with
    `subprocess.Popen`; the first access takes the stream, after which
    `communicate` refuses it. `stdout_async()` and `stderr_async()` read a
    stream from asyncio instead: one way or the other, not both."""

    def __init__(self, native: Any) -> None:
        self._native = native
        self.returncode: int | None = None
        self._streams: dict[str, Any] = {}
        self._pty: Pty | None = None
        self._pty_taken = False

    @property
    def pid(self) -> int:
        """The child's process id; on Linux tier T1 procage's helper, which
        passes signals on to the program."""
        return self._native.pid

    def _take(self, which: str, mode: str) -> Any:
        if which not in self._streams:
            fd = self._native.take_fd(which)
            self._streams[which] = None if fd is None else open(fd, mode)
        stream = self._streams[which]
        if stream is _ASYNC:
            raise Error(f"{which} is read with {which}_async(); read it one way")
        return stream

    @property
    def stdin(self) -> BinaryIO | None:
        """The run's standard input as a binary file (a pipe), or `None`."""
        return self._take("stdin", "wb")

    @property
    def stdout(self) -> BinaryIO | None:
        """The run's standard output as a binary file (a pipe), or `None`."""
        return self._take("stdout", "rb")

    @property
    def stderr(self) -> BinaryIO | None:
        """The run's standard error as a binary file (a pipe), or `None`."""
        return self._take("stderr", "rb")

    def stdout_async(self) -> AsyncIterator[bytes]:
        """Standard output as chunks for asyncio, as the child writes them;
        the pipe's backpressure holds (at most 128 KiB are read ahead)."""
        return self._read_async("stdout")

    def stderr_async(self) -> AsyncIterator[bytes]:
        """Standard error as chunks for asyncio (see `stdout_async`)."""
        return self._read_async("stderr")

    async def _read_async(self, which: str) -> AsyncIterator[bytes]:
        if which in self._streams:
            raise Error(f"{which} was already taken; read it one way")
        fd = self._native.take_fd(which)
        if fd is None:
            raise Error(f"{which} is not a pipe")
        self._streams[which] = _ASYNC
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=64 * 1024, loop=loop)
        transport, _ = await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader, loop=loop), open(fd, "rb", buffering=0)
        )
        try:
            while chunk := await reader.read(64 * 1024):
                yield chunk
        finally:
            transport.close()

    @property
    def pty(self) -> Pty | None:
        """The controller of the run's terminal, when its policy gives it
        one (`Policy.with_new_pty`); else `None`."""
        if not self._pty_taken:
            self._pty_taken = True
            native = self._native.take_pty()
            self._pty = None if native is None else Pty(native)
        return self._pty

    def violation_stream(self) -> ViolationStream:
        """The run's violations as they happen, once per run (a second call
        raises `Error`); `UnsupportedError` when the cage does not record
        violations."""
        return ViolationStream(self._native.violation_stream())

    def poll(self) -> int | None:
        """The exit code once the child has exited (minus the signal number
        when a signal ended it), else `None`."""
        if self.returncode is None:
            self.returncode = self._native.poll()
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        """Waits for the exit; `TimeoutError` after `timeout` seconds."""
        if self.returncode is None:
            self.returncode = self._native.wait(timeout)
        return self.returncode

    async def wait_async(self, timeout: float | None = None) -> int:
        """`wait` for asyncio, on a worker thread. Cancelling the awaiting
        task ends the run."""
        return await _ending_on_cancel(self, asyncio.to_thread(self.wait, timeout))

    def _collectable(self, input: bytes | None) -> None:
        for which in ("stdout", "stderr"):
            if self._streams.get(which) is not None:
                raise Error(
                    f"{which} was taken as a stream; read the rest from it, "
                    "communicate() would return only part of it"
                )
        if input is not None and self._streams.get("stdin") is not None:
            raise Error("stdin was taken as a stream; write the input to it")

    def communicate(
        self, input: bytes | None = None, timeout: float | None = None
    ) -> tuple[bytes | None, bytes | None]:
        """Writes `input`, reads standard output and error to the end and
        waits; `(stdout, stderr)`, `None` for a stream that is not a pipe.
        A stream already taken as a stream raises `Error`."""
        self._collectable(input)
        out, err = self._native.communicate(input, timeout)
        self.returncode = self._native.poll()
        return out, err

    async def communicate_async(
        self, input: bytes | None = None, timeout: float | None = None
    ) -> tuple[bytes | None, bytes | None]:
        """`communicate` for asyncio, on a worker thread. Cancelling the
        awaiting task ends the run."""
        self._collectable(input)
        return await _ending_on_cancel(self, asyncio.to_thread(self.communicate, input, timeout))

    def kill(self) -> None:
        """Ends the run now: kills the child and every process of the run."""
        self._native.kill()

    def violations(self) -> list[Violation]:
        """What the sandbox denied, when the cage records violations (see
        `Violation`)."""
        return json.loads(self._native.violations_json())

    def receipt(self) -> Receipt | None:
        """How the run was caged, once the child has exited (this ends the
        run); `None` while it runs."""
        text = self._native.receipt_json()
        return None if text is None else json.loads(text)

    def close(self) -> None:
        """Ends the run and releases the handle."""
        self._native.close()

    def __enter__(self) -> "Run":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class Suggestion:
    """The narrowest policy change that would allow one denied operation
    on the next spawn. `str()` is the sentence to show the user; `weakens`
    marks a change that lifts a protection rather than granting a path.
    Apply it only after the user approved it."""

    def __init__(self, native: Any) -> None:
        self._native = native

    @property
    def weakens(self) -> bool:
        return self._native.weakens

    def apply(self, policy: Policy) -> Policy:
        """A new policy: `policy` with exactly this change, for the next
        spawn. `policy`, its cages and running children are unchanged."""
        return self._native.apply(policy)

    def __str__(self) -> str:
        return str(self._native)

    def __repr__(self) -> str:
        return repr(self._native)


def suggest(policy: Policy, violation: Mapping[str, Any]) -> Suggestion | None:
    """procage's narrowest change to `policy` that would allow the
    operation `violation` reports (a recorded one, or one built by hand
    with `kind`, `target` and `denied_by`), or `None`: none for the
    `secrets` class, nor where no change is known. The child chooses what
    it attempts: show the suggestion as it is, and treat one that
    `weakens` as such."""
    try:
        kind, denied_by = violation["kind"], violation["denied_by"]
    except KeyError as missing:
        raise ValueError(f"a violation needs {missing}") from None
    native = _native.suggest(
        policy,
        kind,
        violation.get("target"),
        denied_by,
        violation.get("pid"),
        violation.get("process"),
        violation.get("operation"),
    )
    return None if native is None else Suggestion(native)


async def _spawned(spawn: Callable[[], "Run"]) -> "Run":
    """Spawns on a worker thread. A task cancelled meanwhile waits for the
    spawn and ends its run before it raises; if it is cancelled again, the
    worker still ends the run."""
    lock = threading.Lock()
    cancelled = False
    started: "Run | None" = None

    def work() -> "Run | None":
        nonlocal started
        r = spawn()
        with lock:
            if not cancelled:
                started = r
                return r
        r.close()
        return None

    task = asyncio.ensure_future(asyncio.to_thread(work))
    try:
        r = await asyncio.shield(task)
        assert r is not None  # only a cancelled spawn has no run
        return r
    except asyncio.CancelledError:
        with lock:
            cancelled = True
        if started is not None:
            started.close()
        # A spawn that fails has no run to end; its error gives way to the
        # cancellation.
        await asyncio.gather(task, return_exceptions=True)
        raise


async def _ending_on_cancel(r: "Run", work: Any) -> Any:
    """Awaits `work`; a cancelled task ends the run, so the worker thread
    returns and no caged process outlives the cancelled call."""
    task = asyncio.ensure_future(work)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        r.kill()
        await asyncio.gather(task, return_exceptions=True)
        raise


@dataclass
class Completed:
    """A finished run: its exit code, output (`str` with `text=True`),
    violations and receipt."""

    args: list[str]
    returncode: int
    stdout: bytes | str | None
    stderr: bytes | str | None
    violations: list[Violation] = field(default_factory=list)
    receipt: Receipt | None = None

    def check_returncode(self) -> None:
        """Raises `subprocess.CalledProcessError` for a non-zero exit."""
        if self.returncode:
            raise subprocess.CalledProcessError(
                self.returncode, self.args, self.stdout, self.stderr
            )


def _prepare(
    policy: Policy | Cage, input: bytes | str | None, spawn: dict[str, Any]
) -> tuple[Cage, bytes | None]:
    cage_options = {k: spawn.pop(k) for k in ("decide", "decide_timeout", "decide_local") if k in spawn}
    if isinstance(policy, Cage):
        if cage_options:
            raise TypeError("decide applies to a Policy; pass it to Cage() instead")
        cage = policy
    else:
        cage = Cage(policy, **cage_options)
    if cage.new_pty:
        raise UnsupportedError(
            "run() collects the output of pipes; a policy with a terminal of the "
            "run's own runs with Cage.spawn and Run.pty"
        )
    if isinstance(input, str):
        input = input.encode()
    if input is not None:
        spawn.setdefault("stdin", "pipe")
    return cage, input


def _completed(
    r: Run,
    argv: list[str],
    out: bytes | None,
    err: bytes | None,
    text: bool,
    check: bool,
) -> Completed:
    done = Completed(
        args=argv,
        returncode=r.wait(),
        stdout=out if not text or out is None else out.decode(errors="replace"),
        stderr=err if not text or err is None else err.decode(errors="replace"),
        violations=r.violations(),
        receipt=r.receipt(),
    )
    if check:
        done.check_returncode()
    return done


def run(
    policy: Policy | Cage,
    args: Sequence[StrPath] | str,
    *,
    input: bytes | str | None = None,
    timeout: float | None = None,
    text: bool = False,
    check: bool = False,
    shell: bool = False,
    **spawn: Any,
) -> Completed:
    """Runs `args` caged to the end, like `subprocess.run`: `text=True`
    decodes the output (UTF-8), `check=True` raises
    `subprocess.CalledProcessError` for a non-zero exit, `shell=True` runs
    one command line with `/bin/sh -c`. On a timeout the run is ended and
    `TimeoutError` raised. `decide`, `decide_timeout` and `decide_local` go to
    `Cage` (with a policy); other keywords go to `Cage.spawn`."""
    cage, data = _prepare(policy, input, spawn)
    with cage.spawn(args, shell=shell, **spawn) as r:
        try:
            out, err = r.communicate(data, timeout)
        except TimeoutError:
            r.kill()
            raise
        return _completed(r, _argv(args, shell), out, err, text, check)


async def run_async(
    policy: Policy | Cage,
    args: Sequence[StrPath] | str,
    *,
    input: bytes | str | None = None,
    timeout: float | None = None,
    text: bool = False,
    check: bool = False,
    shell: bool = False,
    **spawn: Any,
) -> Completed:
    """`run` for asyncio: the same keywords and result. The blocking parts
    run on worker threads with the interpreter lock released; cancelling
    the awaiting task ends the run."""
    cage, data = _prepare(policy, input, spawn)
    r = await _spawned(lambda: cage.spawn(args, shell=shell, **spawn))
    with r:
        try:
            out, err = await r.communicate_async(data, timeout)
        except TimeoutError:
            r.kill()
            raise
        return await asyncio.to_thread(_completed, r, _argv(args, shell), out, err, text, check)
