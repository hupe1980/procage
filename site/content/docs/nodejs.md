+++
title = "Node.js package"
description = "Sandbox child processes from Node.js with npm install procage: presets, promise and stream APIs, AbortSignal, violations, an egress proxy and receipts."
weight = 81

[extra]
seo_title = "Node.js child process sandbox for macOS and Linux · procage"
group = "Guides"
nav = "Node.js"
+++

```sh
npm install procage
```

The package binds the Rust crate: the same presets, lowering and refusals. Prebuilt addons for macOS on Apple silicon and Linux x64 and arm64 (glibc 2.28+); Node.js 22.12 or later; TypeScript declarations included. Bun and Deno are untested.

```ts
import { Policy, run } from "procage";

const policy = Policy.preset("agent_workspace", { workspace: "/abs/project" });
const done = await run(policy, "npm test", { shell: true, timeout: 600_000 });
console.log(done.exitCode, done.stdout, done.violations);
```

## Policies and cages

- `Policy.preset(name, { workspace })`: `minimal`, `agent_readonly`, `agent_workspace`, `build`. The workspace becomes the runs' working directory. See [presets](@/docs/presets.md).
- `Policy.fromJSON(doc)` and `policy.toJSON()`: the versioned serialised format; unknown fields are refused.
- `policy.withProxy(hosts)`: the policy with its network through the run's own [proxy](@/docs/proxy.md) to `hosts` only (`registry.npmjs.org`, `*.npmjs.org`, `host:port`, addresses and ranges). Only a policy whose network is off takes it; any other throws `PolicyError` naming it. The child finds the proxy in `HTTP_PROXY` and `HTTPS_PROXY`; a refused request is a violation of kind `connect`, `deniedBy` `allowlist`. On Linux tier T2 it needs `pidfd_getfd` (in Docker, `--cap-add SYS_PTRACE`), else it is a capability gap.
- `policy.withNewPty()`: each run gets a terminal of its own (`policy.newPty`).
- `a.diff(b, { targets, acceptSpawnSnapshot, allow })`: what `b`'s plans allow or deny that `a`'s do not, per target (`macos`, `linux-t1`, `linux-t2`; this host's by default), as `{ entries, settings }`.
- `new Cage(policy, options)`: the policy lowered for this host; [the options](#cage-options) are below. A policy the host cannot enforce throws `CapabilityGapError`, whose `gaps` name each construct and, in `accept`, the option that would accept it. Nothing is accepted unless passed or named in the policy's `accept` (presets accept `grant-tmpdir`, so `agent_readonly` needs no option on Linux). See [fitting](@/docs/fitting.md).
- `cage.explain(op, path, { grants })`: why a child may or may not `read`, `write` or `exec` `path` as the file is now: `{ decision, by, caveat, remedy }`, the deciding rule and, for a denial, the narrowest change. Show it to the user; never relay it into the cage.

### Cage options

An unknown option throws `TypeError`.

| Option | Effect |
|---|---|
| `violations: true` | Records what the sandbox denied ([violations](@/docs/violations.md)) |
| `relax: [name]` | Accepts named relaxations, applied only where the host needs them |
| `acceptSpawnSnapshot: true` | Accepts the masks Linux takes from the file system at spawn |
| `allow: [construct]` | Accepts approximations by name, such as `"exec-program"` for `"exec": "program"` on Linux ([which exec setting](@/docs/policies.md#which-exec-setting)) |
| `policyInReceipt: true` | Puts the policy into each run's receipt, not only its digest |
| `cgroup: dir` | Your cgroup v2 directory, for a [memory limit for the run](@/docs/linux.md#memory-limit-for-the-run) (Linux) |
| `profileCache: dir` | Keeps compiled policies on disk, for programs that run one command and exit (macOS). [Who can write it decides what your runs may do](@/docs/macos.md#profile-cache) |
| `decide: (flow) => …` | Asked about each flow the allowlist does not allow, once per host, port and run; `flow` is `{ host, port, protocol, run }`. Only `true`, or a promise of it, allows ([deciding each flow](@/docs/proxy.md#deciding-each-flow)) |
| `decideTimeoutMs: n` | How long an answer may take (30 000); after it, the flow is denied |
| `decideLocal: true` | Offers `decide` [loopback and private addresses](@/docs/proxy.md#deciding-local-addresses) too |

`decide` runs on the event loop; `run(policy, command, { decide })` passes it to the cage it makes.

## Runs

`run(policyOrCage, command, options)` resolves to `{ command, exitCode, signal, stdout, stderr, violations, receipt }`. `command` is an array, or a string with `shell: true`. Options: `cwd`, `env` (the only variables set explicitly; `process.env` is never copied), `grants`, `input`, `timeout` (milliseconds; the run is ended and `TimeoutError` thrown), `signal` (an `AbortSignal`; aborting ends the run), `check` (`ExitError` on a non-zero exit), `encoding` (`"utf8"` or `"buffer"`).

`cage.spawn(command, options)` resolves to a `Run`: `pid`, `wait()`, `output({ input, timeout })`, `kill()`, `violations()` (see [violations](@/docs/violations.md)), `receipt()` (see [receipts](@/docs/receipts.md)), the streams below, and `Symbol.dispose`/`Symbol.asyncDispose`, so `await using run = await cage.spawn(…)` ends the run at the end of the block (the syntax needs Node 24).

Streams:

- `run.stdin` (with `spawn(…, { stdin: true })`) is a `Writable`; ending it closes the pipe. `run.stdout` and `run.stderr` are `Readable`s, read only as fast as they are consumed: a child that writes faster blocks, and the host holds a pipe's buffer, no more. `output()` rejects a stream already taken.
- `run.violationStream({ signal })`: an async iterator of each violation as it happens, ending once the child has exited and the record is complete; once per run (again throws `ProcageError`; without `violations: true` `UnsupportedError`). Aborting `signal` stops the iteration, not the run. A reader more than 1,024 behind finds the rest in `violations()`. `deniedBy` is `not-granted`, `hard-deny:<class>`, `protect`, `hide`, `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist` or `unknown:<code>`.
- `run.pty` (with `withNewPty()`): a `Duplex` on the terminal's controller with `device` and `resize({ rows, cols })`. Such a run has no pipes, and `run()` refuses its cage.

Spawning, waiting and reading run on threads of their own, not on the libuv thread pool: many runs proceed at once, the event loop stays free, and pending runs never starve `fs`, `dns` or `crypto`. No JavaScript runs in the child; the child sequence is procage's own system calls. A run ends, and every process it started is killed, on `kill()`, `close()`, disposal, an aborted signal, a timeout, garbage collection of the `Run`, or the exit of the Node process. A process killed with `SIGKILL` runs no exit hook: on Linux the child still dies with its parent; on macOS it does not.

## Running Node inside the cage

The presets let the child run the system's programs (`/usr`, `/bin`, Homebrew). A Node installed elsewhere (nvm, Volta, a CI tool cache) needs an exec rule for its directory: add `{ access: "exec", target: { subpath: path.dirname(fs.realpathSync(process.execPath)) } }` to the preset's `toJSON().fs` and load it with `Policy.fromJSON`. Without it the spawn is refused with `SpawnError` (`Operation not permitted`).

## Suggestions

`suggest(policy, violation)` gives the narrowest change that would allow what a violation reports, or `null` (always for the `secrets` class): `String(s)` is the sentence to show, `s.weakens` marks a change that lifts a protection, `s.apply(policy)` returns the changed policy for the next spawn; running children keep theirs. A violation may be a recorded one or an object with `kind`, `target` and `deniedBy`. On Linux a granted file not yet created is created empty at the next spawn, so the grant covers exactly that file (see [from a denial to a grant](@/docs/violations.md#from-a-denial-to-a-grant)). The child chooses what it attempts, so show the suggestion as it is and apply it only after the user approves.

## Errors

All extend `ProcageError`: `PolicyError`, `CapabilityGapError` (`.gaps`), `UnsupportedError` (also: no addon for this platform), `AlreadySandboxedError`, `GrantError`, `SpawnError`, `TimeoutError` and `ExitError` (both with `.result`).

## A shell tool for agents

[`bindings/nodejs/examples/shell-tool.js`](https://github.com/hupe1980/procage/blob/main/bindings/nodejs/examples/shell-tool.js) is one function, `shell(command, workspace)`, for an agent or an MCP server: it runs a command line caged in a workspace and returns its exit code, output and refusals.
