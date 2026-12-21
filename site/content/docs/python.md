+++
title = "Python package"
description = "Sandbox subprocesses from Python with pip install procage: presets, a subprocess.run-like API, asyncio, streams, violations, an egress proxy and receipts."
weight = 80

[extra]
seo_title = "Python subprocess sandbox for macOS and Linux · procage"
group = "Guides"
nav = "Python"
+++

```sh
pip install procage
```

The package binds the Rust crate: the same presets, lowering and refusals. Wheels: macOS on Apple silicon and Linux x86_64 and aarch64 (manylinux_2_28), for CPython 3.11+ (`abi3`) and free-threaded 3.15t+ (`abi3t`). No Intel macOS wheel.

```python
import procage

ws = "/abs/project"
policy = procage.Policy.preset("agent_workspace", workspace=ws)
cage = procage.Cage(policy, violations=True)
done = procage.run(cage, "make test", shell=True, text=True, timeout=600)
print(done.returncode, done.stdout, done.violations)
```

`procage.run` reads like `subprocess.run`: `text=`, `check=` (raises `subprocess.CalledProcessError`), `shell=` (`/bin/sh -c`), `input=`, `timeout=`; every path may be a `pathlib.Path`, and the package ships type information.

## Policies

- `Policy.preset(name, workspace=None)`: `minimal`, `agent_readonly`, `agent_workspace`, `build`; every preset but `minimal` needs an absolute workspace. See [presets](@/docs/presets.md).
- `Policy.from_json(text)` and `policy.to_json()`: the [policy format](@/docs/policies.md#a-data-format); unknown fields are refused.
- `policy.with_proxy(hosts)`: the policy with its network through the run's own [proxy](@/docs/proxy.md) to `hosts` only (`crates.io`, `*.npmjs.org`, `host:port`, addresses and ranges). Only a policy whose network is off takes it; any other raises `PolicyError` naming it. The child finds the proxy in `HTTP_PROXY` and `HTTPS_PROXY`; a refused request is a violation of kind `connect`, `denied_by` `allowlist`. Linux tier T2 reports the proxy as a capability gap.
- `policy.with_new_pty()`: each run gets a terminal of its own (`policy.new_pty`).
- `a.diff(b, targets=None, accept_spawn_snapshot=False, allow=[])`: what `b`'s plans allow or deny that `a`'s do not, per target (`macos`, `linux-t1`, `linux-t2`; this host's by default), as `{"entries": [...], "settings": [...]}`.

Custom policies are written as JSON documents, not built in Python.

## Cages

`Cage(policy, violations=False, relax=(), accept_spawn_snapshot=False, allow=(), policy_in_receipt=False, cgroup=None, decide=None, decide_timeout=30.0, decide_local=False)` lowers the policy for this host. A policy the host cannot enforce raises `CapabilityGapError`, whose `gaps` name each construct and, in `accept`, the option that would accept it; the message lists them (`hd-trust-handoff: Cage(..., relax=["waive:trust-handoff"]) accepts it`). Nothing is accepted unless passed or named in the policy's `accept` (`policy.accept`; presets accept `grant-tmpdir`, so `agent_readonly` needs no option on Linux). `relax` accepts named relaxations (`leave-out-protect`, `leave-out-hide`, `no-unix-sockets`, `signals-same-user`, `no-loopback`, `no-data-limit`, `no-run-memory-limit`, `waive:<class>`) and applies only those the host needs; `cage.relaxed` lists them. On Linux pass `accept_spawn_snapshot=True` for the masks taken from the file system at spawn, and on tier T2 `relax=["waive:trust-handoff"]` for the workspace presets. `allow` accepts approximations by construct name, such as `allow=["exec-program"]` for `"exec": "program"` on Linux (see [which exec setting](@/docs/policies.md#which-exec-setting)). `policy_in_receipt=True` puts the policy into each run's receipt (by default only its digest). `cgroup` names your cgroup v2 directory on Linux, for a [memory limit for the run](@/docs/linux.md#memory-limit-for-the-run). See [fitting](@/docs/fitting.md).

`decide=fn` asks `fn(flow)`, once per host, port and run, about each flow of a proxied policy its allowlist does not allow; `flow` is a `procage.Flow` (`host`, `port`, `protocol`, `run`). Only `True` within `decide_timeout` seconds (30) allows; `False`, another value, an exception or the timeout denies. `decide_local=True` offers it [loopback and private addresses](@/docs/proxy.md#deciding-local-addresses) too. `fn` runs on a thread of its own with the GIL held; `procage.run(policy, ..., decide=fn)` passes it to the cage it makes. See [deciding each flow](@/docs/proxy.md#deciding-each-flow).

`cage.explain(op, path, grants=None)` says why a child may or may not `read`, `write` or `exec` `path` as the file is now: `{"decision", "by", "caveat", "remedy"}`, the deciding rule and, for a denial, the narrowest change. Show it to the user; never relay it into the cage.

## Runs

`cage.spawn(args, cwd=, env=, grants=, stdin="null", stdout="pipe", stderr="pipe")` returns a `Run`; without `cwd` a preset's run starts in its workspace (`policy.workspace`):

- `pid`, `poll()`, `wait(timeout=None)`, `await wait_async()`, `communicate(input=None, timeout=None)`, `kill()`;
- `stdin`, `stdout`, `stderr`: binary file objects on the pipes, read as the child writes (`for line in run.stdout`); `stdout_async()` and `stderr_async()` yield chunks for asyncio. A child that writes faster than the host reads blocks: the host holds a pipe's buffer, no more. `communicate()` refuses a stream already taken;
- `violation_stream()`: each violation as it happens, for `for` and `async for`, ending once the child has exited and the record is complete; once per run (again raises `Error`; without `violations=True` `UnsupportedError`). Leaving the loop does not end the run. A reader more than 1,024 behind finds the rest in `violations()`;
- `violations()`: dicts with `pid`, `process`, `operation`, `kind`, `target`, `denied_by` (`not-granted`, `hard-deny:<class>`, `protect`, `hide`, `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist` or `unknown:<code>`), `repeats` and the sentence `message` (see [violations](@/docs/violations.md));
- `pty`: with `with_new_pty()`, a file object on the terminal's controller (`fileno()`, `device`, `resize(rows, cols)`; reading at the end returns `b""`). Such a run has no pipes, and `procage.run` refuses its cage;
- `receipt()`: the run's [receipt](@/docs/receipts.md) as a dict once the child has exited.

`procage.run(policy_or_cage, args, input=None, timeout=None, text=False, check=False, shell=False, **spawn)` runs to the end and returns `Completed(returncode, stdout, stderr, violations, receipt)`; on a timeout it ends the run and raises `TimeoutError`.

Only the variables in `env` are set explicitly; the policy's environment rules decide which of the calling process's variables reach the child, and `os.environ` is never copied. Spawning, waiting and reading release the interpreter lock, and no Python code runs in the child: the child sequence is procage's own system calls.

For asyncio, `await procage.run_async(...)`, `await run.communicate_async(...)` and `await run.wait_async()` take the same arguments as their blocking twins and wait on worker threads, so many runs proceed at once; cancelling the awaiting task ends the run, so a cancelled tool call leaves no caged process behind.

A run ends, and every process it started is killed, when the `Run` is closed (`with` or `close()`), garbage-collected, or the interpreter exits (an `atexit` hook). A process killed with `SIGKILL` runs no hook: on Linux the child still dies with its parent; on macOS it does not.

## Suggestions

`procage.suggest(policy, violation)` gives the narrowest change that would allow what a violation reports, or `None` (always for the `secrets` class): `str(s)` is the sentence to show, `s.weakens` marks a change that lifts a protection, `s.apply(policy)` returns the changed policy for the next spawn; running children keep theirs. A violation may be a recorded one or a mapping with `kind`, `target` and `denied_by`. On Linux a granted file not yet created is created empty at the next spawn, so the grant covers exactly that file (see [from a denial to a grant](@/docs/violations.md#from-a-denial-to-a-grant)). The child chooses what it attempts, so show the suggestion as it is and apply it only after the user approves.

## Errors

`procage.Error` and its subclasses: `PolicyError` (a document, preset or relaxation), `CapabilityGapError` (`.gaps`), `UnsupportedError`, `AlreadySandboxedError` (the caller is itself sandboxed, macOS), `GrantError`, `SpawnError` (anything else, including the child step that failed). Messages are procage's own.

## A shell tool for agents

[`bindings/python/examples/shell_tool.py`](https://github.com/hupe1980/procage/blob/main/bindings/python/examples/shell_tool.py) is one function, `shell(command, workspace)`, that runs a command line caged in a workspace and returns its exit code, output and refusals: register it as a tool with any framework that calls Python functions.
