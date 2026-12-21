# procage

🛡️ **Sandbox child processes from Rust, Python and Node.js.** procage runs
a command in the operating system's sandbox: macOS Seatbelt (without the
deprecated `sandbox-exec`) and Linux Landlock, seccomp and namespaces. No
helper binaries, no root, no container.

Built for programs that run commands on someone else's behalf: AI coding
agents, MCP servers, build orchestrators. The caged code runs as your user,
whether it is an LLM following injected instructions or a build script.

```sh
cargo add procage
```

<!-- quick start: begin -->
```rust
use procage::Cage;
use procage::policy::{AbsPath, presets};

let workspace = AbsPath::try_from(std::env::current_dir()?)?;
let cage = Cage::new(&presets::agent_readonly(&workspace))?;
let out = cage.output(&mut std::process::Command::new("ls"))?;
print!("{}", String::from_utf8_lossy(&out.stdout));
```
<!-- quick start: end -->

The child reads the workspace and starts in it, writes nowhere and reaches
no network; its output also holds what the sandbox denied and a receipt.
It runs as it is on macOS and both Linux tiers (on T2 below Linux 6.12 the
run's seccomp supervisor keeps its signals within the run; in a container,
Docker's default profile allows that only with `--cap-add SYS_PTRACE`). An error says what to do:
print it with `{e:#}`. A writable workspace (`agent_workspace`) on Linux
needs your consent to the spawn snapshot (the error names the option); see
[fitting a policy](https://hupe1980.github.io/procage/docs/fitting/).

Reaching crates.io, and nothing else:

```rust
use procage::policy::{Allowlist, Network};

let mut policy = presets::agent_workspace(&workspace);
policy.net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"])?);
let out = Cage::new(&policy)?.output(std::process::Command::new("cargo").arg("fetch"))?;
```

From Python (`pip install procage`; macOS arm64 and Linux, CPython 3.11+ and free-threaded 3.15t+):

```python
import procage

policy = procage.Policy.preset("agent_readonly", workspace="/path/to/project")
done = procage.run(policy, ["make"])  # runs in the workspace
```

From Node.js (`npm install procage`; macOS arm64 and Linux, Node.js 22.12+):

```ts
import { Policy, run } from "procage";

const policy = Policy.preset("agent_readonly", { workspace: "/path/to/project" });
const done = await run(policy, ["make"]);
```

From the shell (`brew install hupe1980/tap/procage` or `cargo install
procage --features cli`; optional, the library needs no helper binary):

```sh
procage run --preset agent_readonly --workspace . -- make
procage check policy.json --target linux-t2   # what a host cannot enforce, and why
```

The command is a thin front end: every answer is the library's, and it
reads no configuration file and no environment variable. Every command,
option and exit code: [Command line](https://hupe1980.github.io/procage/docs/cli/).

📖 [Documentation](https://hupe1980.github.io/procage) ·
📚 [API](https://docs.rs/procage) ·
🔐 [Threat model](crates/procage/THREAT_MODEL.md) ·
📝 [Changelog](https://github.com/hupe1980/procage/blob/main/CHANGELOG.md) ·
🚨 [Report an escape](https://github.com/hupe1980/procage/blob/main/SECURITY.md)

> 🚧 **Pre-1.0.** The API may change between minor versions. Read the
> [threat model](crates/procage/THREAT_MODEL.md) for what procage contains
> and where it stops.

## ✨ Features

- 🧩 **One typed policy, lowered per OS.** Anything a host cannot enforce is
  a named capability gap, never a weaker rule. `Cage::fit` relaxes only what
  you name and says what would lift each relaxation.
- 🔒 **A hard-deny tier in every policy.** Secrets, git's hooks and control
  files (no `.git` the child could point elsewhere), hook managers' scripts,
  agent, editor and dev-container configuration that starts programs, shell
  startup files, launch agents, your service manager and container engines
  are denied last and waivable only by name.
- 🧹 **Hygiene and lifetime.** Inherited descriptors are closed,
  secret-looking variables dropped, and every process a run started is
  killed when it ends, double-forked daemons included (on Linux tier T1,
  each run is a PID namespace of its own).
- 📏 **Memory limits (Linux).** Per process, or one budget for a whole run
  in a cgroup of its own: a run past it is ended, runs beside it go on, and
  its receipt says so.
- 🧭 **Explain and diff.** `Cage::explain` names the rule that allows or
  denies reading, writing or executing a path and the narrowest change
  that would allow it; `explain::diff` shows what a policy change allows.
  The kernel checks every answer on every CI lane.
- 🧾 **Receipts.** Every finished run says how it was caged: policy digest,
  backend and tier, and everything accepted short of the policy.
- 🔎 **Violation reports.** A cage can say what the sandbox denied and which
  rule denied it: every denial on macOS, every refused system call on Linux.
  `procage::suggest` turns a denial into the narrowest change that would
  allow it on the next spawn, marking those that lift a protection.
- 🌐 **Egress through an allowlist.** `Network::Proxy(allowlist)`: a run
  reaches the hosts the policy names through a proxy of its own, and no
  other route (macOS and both Linux tiers). One canonical host parser, checked
  resolution, no allow-all. On Linux tier T1 programs that ignore the
  proxy variables are routed through it too (the run answers its own DNS).
  A decider of yours (`with_proxy_decider`) can approve each other host
  and port at run time, local ones if you opt in; anything but an allow
  denies.
- ⚡ **One API, every OS; async too.** `Cage`, `Child` and their errors
  are the same on macOS and Linux; `cage.output(cmd)` runs a command to
  completion with its violations and receipt. Errors say what to do
  (`{e:#}`, `hint()`). With the `tokio` feature, `Cage::spawn_async`
  returns an awaitable child, and violations arrive as a stream.
- 📦 **Presets and two bases**: `Base::System` lets ordinary programs and
  developer tools start, `Base::Runtime` lets one known program (a
  renderer, a converter) load and start with nothing to look around with.
  Receipts record the base's revision. `Cage::exec` and
  `Cage::exec_session` serve helpers that become the caged command.
- 🚫 **Exec control.** `Exec::Never` runs the program and nothing after it
  (on Linux a seccomp supervisor counts the one exec); `Exec::Program`
  lets it start copies of itself and nothing else.
- 🧱 **Syscall allowlists (Linux).** A policy can list the system calls a
  program may make (`@startup`, `@renderer`, any call by name); the rest
  fail with `ENOSYS` and are reported by name. `restrict_self` narrows your
  own process the same way once its set-up is done.

## 🖥️ Platforms

| Platform | Mechanism | Needs |
|---|---|---|
| 🍎 macOS | Seatbelt, applied through libsandbox | A caller that is not itself sandboxed |
| 🐧 Linux T1 | Namespaces, mounts, Landlock, seccomp | Unprivileged user namespaces, Landlock ABI 1 (Linux 5.13) |
| 🐧 Linux T2 | Landlock, seccomp | Landlock ABI 1 (Linux 5.13), e.g. Docker's defaults |

procage picks the strongest tier the host allows and never runs a child
unsandboxed.

**Tested releases.** Supported means a green CI lane: every push runs the
kernel facts and all suites on each of these runners.

| Runner | Release | Arch | Tier | Measured |
|---|---|---|---|---|
| `macos-26` | macOS 26.7.3 (25G342) | arm64 | — | 2026-12-21 |
| `xcode-27` | macOS 27.0.1 (26A434) | arm64 | — | 2026-12-21 |
| `ubuntu-24.04` | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | x86_64 | T2 as shipped, T1 with the sysctl | 2026-12-21 |
| `ubuntu-24.04-arm` | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | aarch64 | T2 as shipped, T1 with the sysctl | 2026-12-21 |
| `ubuntu-26.04` | Ubuntu 26.04.1, Linux 7.0.0-1024-azure | x86_64 | T2 as shipped, T1 with the sysctl | 2026-12-21 |

T1 needs `sysctl kernel.apparmor_restrict_unprivileged_userns=0`, the
setting Ubuntu documents; the tests run as an ordinary user. CI also boots
mainline kernels 5.15 to 7.3 (Landlock ABI 1 to 11). Untested: macOS 15
and earlier (on 15.8.2 the developer tools fail under the base),
Intel Macs.

**Known limits:** no private `/proc` on Linux, and no PID namespace on
tier T2; loopback networking on Linux is TCP only; loopback and proxy-only
networking on tier T2 need `pidfd_getfd`, which Docker's default seccomp
profile allows only with `--cap-add SYS_PTRACE` (without it the cage is a
typed gap saying so); a memory limit for a whole run needs a cgroup
delegated to you, and macOS enforces no memory limit; Landlock's file and
network denials are not reported, allows on a case-sensitive macOS volume
are refused, and Linux case-folding directories are untested.

## ⏱️ Performance

Median overhead of a caged spawn over a plain one (`just bench`, 2026-12-18,
host under load):

| Host | procage, cached cage | With a proxy | Comparison |
|---|---|---|---|
| Apple M4 Pro, macOS 27.2 | 1.2 ms | 1.6 ms | `sandbox-exec -p`: 11.1 ms |
| Linux 7.0 aarch64 (Docker) | T1 1.0 ms, T2 0.32 ms | T1 1.1 ms | |

On macOS a new policy costs one profile compile (about 11 ms), once; a
proxied cage compiles nothing per spawn.
Details: [benchmarks](https://hupe1980.github.io/procage/docs/testing/#benchmarks).

## 🎯 Threat model

procage contains adaptive code running as your user inside the child, and
keeps it away from your secrets, files outside the granted paths, your
terminal and session, and persistence locations. An OS sandbox reduces this
risk but does not remove it: kernel and OS service bugs are out of scope, so
use a microVM where such an escape is unacceptable.

The [threat model](crates/procage/THREAT_MODEL.md) lists every known escape
class and its status. A class counts as handled only when caged canaries on
a real kernel show the refusal.

## 🛠️ Development

```sh
just ci            # every local gate: fmt, lints, tests, docs, deny, MSRV (1.98, N-2), no_std, semver, public API
just escape        # the macOS escape suite
just linux-t1      # the Linux tests in Docker, tier T1 (`just linux` for T2)
just kernel        # the Linux suites on mainline kernels, one per Landlock ABI step
just test-outside  # the kernel facts, from a terminal outside any sandbox
just bless         # rewrite the API snapshots and pinned error and help texts
```

The kernel facts (`crates/procage-kernel-facts`) re-verify on the running
kernel the OS behaviour procage relies on. Facts that apply a sandbox fail
rather than skip inside another Seatbelt sandbox, such as an AI agent's.

What stays stable (the policy, receipt and JSON formats, the API rules)
and the MSRV policy (N-2, now Rust 1.98): [stability](https://hupe1980.github.io/procage/docs/stability/).

## 📄 License

Licensed under either of [Apache License, Version 2.0](https://github.com/hupe1980/procage/blob/main/LICENSE-APACHE) or
[MIT license](https://github.com/hupe1980/procage/blob/main/LICENSE-MIT) at your option.
