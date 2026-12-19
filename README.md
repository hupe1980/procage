# procage

🛡️ **Process sandboxing for Rust.** procage runs a child process in an OS
sandbox on macOS (Seatbelt, without the deprecated `sandbox-exec`) and on
Linux (Landlock, seccomp and namespaces). No helper binaries, no root.

It is built for programs that run commands on someone else's behalf: coding
agents, MCP servers, build orchestrators. The code inside the child runs with
your user id, whether it is an LLM following injected instructions or a
project's build script.

```sh
cargo add procage
```

<!-- quick start: begin -->
```rust
use procage::Cage;
use procage::policy::{AbsPath, presets};

let workspace = AbsPath::try_from(std::env::current_dir()?)?;
let cage = Cage::new(&presets::agent_readonly::v4(&workspace))?;
let out = cage.output(&mut std::process::Command::new("ls"))?;
print!("{}", String::from_utf8_lossy(&out.stdout));
```
<!-- quick start: end -->

The child reads the workspace and starts in it, writes nowhere, reaches no
network, and its output also holds what the sandbox denied and a receipt.
An error says what to do about it: print it with `{e:#}`. It runs as it
is on macOS and on both Linux tiers. The one thing Linux cannot hold
exactly here, the trust-handoff names inside the run's own temporary
directory (Landlock cannot deny inside a writable tree), is accepted by
name in the preset itself (`accept: ["grant-tmpdir"]`) and listed in every
receipt. A writable workspace (`agent_workspace`) on Linux needs your
consent; see
[fitting a policy](https://hupe1980.github.io/procage/docs/fitting/).

Reaching crates.io, and nothing else:

```rust
use procage::policy::{Allowlist, Network};

let mut policy = presets::agent_workspace::v4(&workspace);
policy.net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"])?);
let out = Cage::new(&policy)?.output(std::process::Command::new("cargo").arg("fetch"))?;
```

On Linux this needs tier T1 (the run's proxy lives in its own network
namespace) and, for the writable workspace, your consent to the spawn
snapshot (`CageOptions::default().with_lower(LowerOptions::default().accept_spawn_snapshot())`
with `Cage::with_options`); the error names it. Presets v4 sit on base
profile V4: macOS developer tools run with short violation records, and
`/usr/bin/curl` and `git` reach HTTPS hosts (V4 allows one service V3
does not, `com.apple.TrustEvaluationAgent`, which loads the system's
trust anchors).

From Python (`pip install procage`, macOS arm64 and Linux; CPython 3.11+ and free-threaded 3.15t+):

```python
import procage

policy = procage.Policy.preset("agent_readonly", 4, workspace="/Users/me/project")
done = procage.run(policy, ["make"])  # runs in the workspace
```

From Node.js (`npm install procage`, macOS arm64 and Linux; Node.js 22.12+):

```ts
import { Policy, run } from "procage";

const policy = Policy.preset("agent_readonly", 4, { workspace: "/Users/me/project" });
const done = await run(policy, ["make"]);
```

From the shell (`cargo install procage-cli`; optional, the library needs
no helper binary):

```sh
procage run --preset agent_readonly@4 --workspace . -- make
procage check policy.json --target linux-t2   # what a host cannot enforce, and why
```

📖 [Documentation](https://hupe1980.github.io/procage) ·
🔐 [Threat model](crates/procage/THREAT_MODEL.md) ·
📐 [Design records](specs/README.md) ·
📝 [Changelog](CHANGELOG.md) ·
🚨 [Report an escape](SECURITY.md)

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
  killed when it ends, double-forked daemons included.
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
- ⚡ **One API, every OS; async too.** `Cage`, `Child` and their errors
  are the same on macOS and Linux; `cage.output(cmd)` runs a command to
  completion with its violations and receipt. Errors say what to do
  (`{e:#}`, `hint()`). With the `tokio` feature, `Cage::spawn_async`
  returns an awaitable child, and violations arrive as a stream.
- 📦 **Frozen presets and base profiles** that let ordinary programs and
  developer tools start, and `Cage::exec` and `Cage::exec_session` for
  helpers that become the caged command.
- 🚫 **Exec control.** `Exec::Never` runs the program and nothing after it
  (on Linux a seccomp supervisor counts the one exec); `Exec::Program`
  lets it start copies of itself and nothing else.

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
| `macos-26` | macOS 26.6.2 (25G83) | arm64 | — | 2026-11-03 |
| `xcode-27` | macOS 27.0.1 (26A434) | arm64 | — | 2026-11-03 |
| `ubuntu-24.04` | Ubuntu 24.04.5, Linux 7.0.0-1017-azure | x86_64 | T2 as shipped, T1 with the sysctl | 2026-11-03 |
| `ubuntu-24.04-arm` | Ubuntu 24.04.5, Linux 7.0.0-1017-azure | aarch64 | T2 as shipped, T1 with the sysctl | 2026-11-03 |
| `ubuntu-26.04` | Ubuntu 26.04.1, Linux 7.0.0-1017-azure | x86_64 | T2 as shipped, T1 with the sysctl | 2026-11-03 |

T1 needs `sysctl kernel.apparmor_restrict_unprivileged_userns=0`, the
setting Ubuntu documents; the tests run as an ordinary user. CI also boots
mainline kernels 5.15 to 7.3 (Landlock ABI 1 to 11). Untested: macOS 15
and earlier (on 15.8.2 the developer tools fail under base V2 and later),
Intel Macs.

**Known limits:** no Linux PID namespace; loopback networking on Linux is
TCP only; loopback and proxy-only networking on tier T2 need `pidfd_getfd`,
which Docker's default seccomp profile allows only with `--cap-add
SYS_PTRACE` (without it the cage is a typed gap saying so); Landlock's
file and network denials are not reported, allows on a case-sensitive macOS
volume are refused, and Linux case-folding directories are untested.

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
a real kernel show the refusal. Every change is specified,
threat-modelled and verified in the open: see the
[design records](specs/README.md).

## 🛠️ Development

```sh
just ci            # every local gate: fmt, lints, tests, docs, deny, MSRV (1.99), no_std, semver
just escape        # the macOS escape suite
just linux-t1      # the Linux tests in Docker, tier T1 (`just linux` for T2)
just kernel        # the Linux suites on mainline kernels, one per Landlock ABI step
just test-outside  # the kernel facts, from a terminal outside any sandbox
```

The kernel facts (`crates/procage-kernel-facts`) re-verify on the running
kernel the OS behaviour procage relies on. Facts that apply a sandbox fail
rather than skip inside another Seatbelt sandbox, such as an AI agent's.

## 📄 License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
