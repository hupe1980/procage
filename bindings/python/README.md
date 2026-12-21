# procage

Sandbox subprocesses from Python: run a command in the operating system's
sandbox, macOS Seatbelt (no `sandbox-exec`) or Linux Landlock, seccomp and
user namespaces, with a `subprocess.run`-like API. Built for AI agents' tool
calls, MCP servers and build scripts. It binds the Rust crate
[`procage`](https://crates.io/crates/procage): the same presets, checks and
refusals.

```sh
pip install procage
```

Wheels: macOS on Apple silicon, Linux x86_64 and aarch64 (manylinux_2_28),
CPython 3.11 and later (`abi3`) and free-threaded CPython 3.15t and later
(`abi3t`: the module does not need the interpreter lock). Every wheel
platform runs the binding's tests in CI on 3.11, 3.15 and 3.15t.

```python
import procage

policy = procage.Policy.preset("agent_workspace", workspace="/abs/project")
done = procage.run(policy, "make test", shell=True, text=True, timeout=600)
print(done.returncode, done.stdout)
```

A run starts in the policy's `workdir` (a preset's workspace;
`Policy.workspace` reads it) unless `cwd=` says otherwise.
`procage.run` reads like `subprocess.run`: `text=`, `check=` (raises
`subprocess.CalledProcessError`), `shell=`, `input=`, `timeout=`; paths may
be `pathlib.Path`.

`agent_workspace` lets the command read and write the workspace, run the
system's programs and nothing else: no network, no secrets of the user's
home, no writes outside the workspace. Other presets: `minimal`,
`agent_readonly`, `build` (adds TCP on loopback). `Policy.from_json` loads
any policy in procage's
[policy format](https://hupe1980.github.io/procage/docs/policies/).

`policy.with_proxy(["crates.io", "*.crates.io"])` gives a policy whose
network goes through the run's own proxy to those hosts only (the child
finds it in `HTTP_PROXY` and `HTTPS_PROXY`); only a policy whose network is
off takes it. `Cage(policy, decide=lambda flow: flow.host == "pypi.org")`
asks your callable, once per host, port and run, about each other host;
only `True` within `decide_timeout` (30 s) allows. `decide_local=True`
offers it loopback and private addresses too. `policy.with_new_pty()` gives
each run a terminal of its own.

## Runs

```python
cage = procage.Cage(policy, violations=True)       # reuse for many runs
with cage.spawn(["python3", "tool.py"], env={"MODE": "ci"}) as run:
    out, err = run.communicate(timeout=60)
    print(run.returncode, run.violations())
```

- Only the variables in `env=` are set explicitly; the policy decides which
  of your process's variables reach the child. `os.environ` is never
  copied.
- `stdin`, `stdout` and `stderr` are `"pipe"`, `"null"` (stdin's default)
  or `"inherit"`.
- `run.stdin`, `run.stdout` and `run.stderr` are binary file objects on
  the pipes: read the output as it is written (`for line in run.stdout`),
  write input as you go. `run.stdout_async()` and `run.stderr_async()`
  yield chunks for asyncio. A child that writes faster than you read
  blocks; the host holds no more than a pipe's buffer. `communicate()`
  refuses a stream already taken.
- `run.violation_stream()` yields each violation as it happens, in sync
  and async `for` loops, and ends once the child has exited and the
  record is complete; once per run. Stopping the loop does not end the
  run.
- `Run.violations()` gives dicts with `pid`, `process`, `operation`,
  `kind` (`"read"`, `"write"`, `"exec"`, `"connect"`, `"signal"` or
  `"other"`; an open set: match the kinds you handle), `target`,
  `denied_by`, `repeats` and `message`.
- `Run.poll()`, `wait(timeout)`, `await wait_async()`, `communicate()`,
  `kill()`, `violations()` and `receipt()`. Blocking calls release the
  interpreter lock.
- A run ends, and every process it started is killed, when the `Run` is
  closed, garbage-collected, or the interpreter exits.

## Suggest, explain, diff

```python
for v in run.violations():
    s = procage.suggest(policy, v)       # None for the secrets class
    if s and ask_user(str(s), weakens=s.weakens):
        policy = s.apply(policy)         # the next spawn; running children keep theirs
```

`cage.explain("write", path)` says why a child may or may not do it: the
deciding rule and, for a denial, the narrowest change (`decision`, `by`,
`caveat`, `remedy`). `a.diff(b, targets=["macos", "linux-t1", "linux-t2"])`
lists what `b`'s plans allow or deny that `a`'s do not. Show suggestions
and answers to the user; do not relay them into the cage.

## A terminal

```python
cage = procage.Cage(policy.with_new_pty())
with cage.spawn(["/bin/sh", "-i"]) as run:
    run.pty.write(b"echo hi\n")
    run.pty.resize(40, 120)
    print(run.pty.read(1024))
```

`run.pty` is a file object on the controller (`fileno()` works with
`select`); the run has no pipes, and `procage.run` refuses such a cage.

When the host cannot enforce part of a policy, `Cage` raises
`CapabilityGapError`, and its message names the option that would accept
each gap, for example on Linux:

```text
hd-secrets: Cage(..., accept_spawn_snapshot=True) accepts it
hd-trust-handoff: Cage(..., relax=["waive:trust-handoff"]) accepts it
exec-program: Cage(..., allow=["exec-program"]) accepts it
```

Nothing is accepted unless you pass it or the policy names it
(`Policy.accept`). Presets version 4 accept `grant-tmpdir`, so
`agent_readonly` needs no option on any OS or tier.

## asyncio

```python
done = await procage.run_async(policy, "pytest -q", shell=True, text=True)
```

`run_async`, `Run.communicate_async` and `Run.wait_async` take the same
arguments as their blocking twins; the waiting happens on worker threads,
so many runs proceed at once. `async for chunk in run.stdout_async()` and
`async for v in run.violation_stream()` stream. Cancelling the awaiting task ends the run:
a cancelled tool call leaves no caged process behind.

## Errors

`procage.Error` and its subclasses `PolicyError`, `CapabilityGapError`
(`.gaps` lists what the host cannot enforce), `UnsupportedError`,
`AlreadySandboxedError` (the caller is itself sandboxed, macOS),
`GrantError` and `SpawnError`. Each has `hint`: what to do about it, or
`None`; a remedy that lifts a protection says so.

```python
try:
    procage.Cage(policy)
except procage.Error as e:
    print(e, e.hint, sep="\nhint: ")
```

## An agent's shell tool

[`examples/shell_tool.py`](https://github.com/hupe1980/procage/blob/main/bindings/python/examples/shell_tool.py)
is one function, `shell(command, workspace)`, that any agent framework can
register as a tool: it runs the command caged and returns the exit code,
the output and what the sandbox refused.

Documentation: <https://hupe1980.github.io/procage/docs/python/>. Read the
[threat model](https://github.com/hupe1980/procage/blob/main/crates/procage/THREAT_MODEL.md)
for what an OS sandbox does and does not stop.

Licensed under either of Apache License, Version 2.0 or MIT license at your
option.
