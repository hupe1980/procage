# procage

Sandbox child processes from Node.js and TypeScript: run a command in the
operating system's sandbox, macOS Seatbelt (no `sandbox-exec`) or Linux
Landlock, seccomp and user namespaces. Built for AI agents' tool calls, MCP
servers and build scripts. It binds the Rust crate
[`procage`](https://crates.io/crates/procage): the same presets, checks and
refusals.

```sh
npm install procage
```

macOS on Apple silicon and Linux x64 and arm64 (glibc 2.28 or later),
Node.js 22.12 or later. TypeScript declarations included; no build step,
no dependencies. Every platform runs the binding's tests in CI from the
packed package, on Node.js 22.12 and 26.

```ts
import { Policy, run } from "procage";

const policy = Policy.preset("agent_workspace", { workspace: "/abs/project" });
const done = await run(policy, "npm test", { shell: true, timeout: 600_000 });
console.log(done.exitCode, done.stdout, done.violations);
```

`agent_workspace` lets the command read and write the workspace (the
policy's `workdir`, where its runs start; `policy.workspace` reads it), run the system's programs and nothing else: no
network, no secrets of the user's home, no writes outside the workspace.
Other presets: `minimal`, `agent_readonly`, `build` (adds TCP on
loopback). `Policy.fromJSON` loads any policy in procage's
[policy format](https://hupe1980.github.io/procage/docs/policies/).

`policy.withProxy(["registry.npmjs.org"])` gives a policy whose network
goes through the run's own proxy to those hosts only (the child finds it
in `HTTP_PROXY` and `HTTPS_PROXY`); only a policy whose network is off
takes it. `new Cage(policy, { decide: async (flow) => flow.host === "registry.npmjs.org" })`
asks your function, once per host, port and run, about each other host;
only `true` within `decideTimeoutMs` (30 000) allows. `decideLocal: true`
offers it loopback and private addresses too. `policy.withNewPty()`
gives each run a terminal of its own.
Unknown options throw `TypeError`.

## `run`

```ts
const done = await run(policyOrCage, ["git", "status"], {
  cwd,            // default: the policy's workdir (a preset's workspace)
  env: { CI: 1 }, // the only variables set explicitly; process.env is never copied
  input: "…",     // written to standard input
  timeout: 60_000,          // ms; then the run is ended: TimeoutError
  signal: controller.signal, // aborting ends the run
  check: true,              // non-zero exit: ExitError (with .result)
  encoding: "buffer",       // default "utf8"
});
// { command, exitCode, signal, stdout, stderr, violations, receipt }
```

A string command needs `shell: true` (`/bin/sh -c`). Paths may be strings
or `file:` URLs. Spawning, waiting and reading happen on threads of their
own, so many runs proceed at once, the event loop stays free, and pending
runs never hold the thread pool `fs` and `crypto` use.

## Cages and runs

```ts
const cage = new Cage(policy, { violations: true }); // reuse for many runs
await using run = await cage.spawn(["node", "tool.js"]); // Node 24+: ends the run at the block's end
const { exitCode, stdout } = await run.output();
```

`Run` has `pid`, `wait()`, `output({ input, timeout })`, `kill()`,
`violations()` and `receipt()`, and streams:

```ts
const r = await cage.spawn(["make", "test"], { stdin: true });
r.stdin.end("y\n");                                  // a Writable
for await (const chunk of r.stdout) process.stdout.write(chunk); // a Readable, as written
for await (const v of r.violationStream({ signal })) console.log(v.message);
```

The output is read only as fast as it is consumed: a child that writes
faster blocks. `output()` rejects a stream already taken.
`violationStream()` yields each violation as it happens and ends once the
child has exited and the record is complete; once per run. Aborting its
signal stops the iteration, not the run. Each violation has `pid`, `process`,
`operation`, `kind` (`"read"`, `"write"`, `"exec"`, `"connect"`,
`"signal"` or `"other"`; an open set: handle the kinds you know),
`target`, `deniedBy`, `repeats` and `message`. A run ends, and every process it started is
killed, on `kill()`, `close()`, disposal, an aborted signal, a timeout,
garbage collection, or the exit of the Node process.

## Suggest, explain, diff, a terminal

```ts
for (const v of await r.violations()) {
  const s = suggest(policy, v);           // null for the secrets class
  if (s && (await askUser(String(s), s.weakens))) policy = s.apply(policy);
}
cage.explain("write", path);              // { decision, by, caveat, remedy }
a.diff(b, { targets: ["macos", "linux-t1", "linux-t2"] }); // { entries, settings }

const tty = await new Cage(policy.withNewPty()).spawn(["/bin/sh", "-i"]);
tty.pty.write("echo hi\n");               // a Duplex on the terminal
tty.pty.resize({ rows: 40, cols: 120 });
```

Show suggestions and answers to the user; do not relay them into the
cage. A run with a terminal has no pipes, and `run()` refuses its cage.

## Running Node inside the cage

The presets let the child run the system's programs (`/usr`, `/bin`,
Homebrew). A Node installed elsewhere (nvm, Volta, a CI tool cache) needs
an exec rule for its directory:

```ts
const doc = Policy.preset("agent_workspace", { workspace }).toJSON();
doc.fs.push({ access: "exec", target: { subpath: path.dirname(fs.realpathSync(process.execPath)) } });
const policy = Policy.fromJSON(doc);
```

## Errors

All extend `ProcageError`: `PolicyError`, `CapabilityGapError`,
`UnsupportedError`, `AlreadySandboxedError` (the caller is itself
sandboxed, macOS), `GrantError`, `SpawnError`, `TimeoutError`, `ExitError`.
Each has `hint`: what to do about it, or `null` (a remedy that lifts a
protection says so). When the host cannot enforce part of a policy, `CapabilityGapError` names
the option that would accept each gap, for example on Linux:

```text
hd-secrets: new Cage(policy, { acceptSpawnSnapshot: true }) accepts it
hd-trust-handoff: new Cage(policy, { relax: ["waive:trust-handoff"] }) accepts it
exec-program: new Cage(policy, { allow: ["exec-program"] }) accepts it
```

Nothing is accepted unless you pass it or the policy names it
(`policy.accept`). Presets version 4 accept `grant-tmpdir`, so
`agent_readonly` needs no option on any OS or tier.

## An agent's shell tool

[`examples/shell-tool.js`](https://github.com/hupe1980/procage/blob/main/bindings/nodejs/examples/shell-tool.js)
is one function, `shell(command, workspace)`, for an agent or an MCP
server: it runs the command caged and returns the exit code, the output
and what the sandbox refused.

Documentation: <https://hupe1980.github.io/procage/docs/nodejs/>. Read the
[threat model](https://github.com/hupe1980/procage/blob/main/crates/procage/THREAT_MODEL.md)
for what an OS sandbox does and does not stop.

Licensed under either of Apache License, Version 2.0 or MIT license at your
option.
