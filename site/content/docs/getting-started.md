+++
title = "Getting started"
description = "Sandbox a child process in Rust with procage: add the crate, cage a first command on macOS or Linux, bind per-spawn paths and read refusal errors."
weight = 10

[extra]
seo_title = "Getting started: sandbox a subprocess in Rust · procage"
group = "Start"
+++

## Before you start

- **macOS** (tested on 26 and 27, Apple silicon) or **Linux** 5.13 or later (Landlock ABI 1). On other targets only the policy types and the hygiene helpers build.
- **Rust 1.98** or newer ([MSRV policy](@/docs/stability.md#msrv): N-2).
- The caller must **not already be sandboxed** (macOS: `CageError::AlreadySandboxed`). Inside an AI agent's sandbox, run from a plain terminal.
- procage is **pre-1.0**: the API may change between minor versions.

## Add the dependency

```sh
cargo add procage
```

The policy types are `procage::policy`. To only build or check policies, depend on `procage-policy` alone (`no_std` with `alloc`, no `unsafe`). The `proxy` feature is on by default; `tokio` adds [async spawning](@/docs/async.md).

## A first cage

```rust
use procage::Cage; // the same on macOS and Linux
use procage::policy::{AbsPath, Access, Base, FsRule, Policy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = Policy::default(); // denies everything
    policy.base = Base::System; // what ordinary programs and developer tools need to start
    policy.fs.push(FsRule::tree(Access::Read, AbsPath::new("/tmp/project")?));

    let cage = Cage::new(&policy)?; // lowered (and on macOS compiled) once
    let out = cage.output(std::process::Command::new("/bin/ls").arg("/tmp/project"))?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    println!("ls exited with {}", out.status);
    Ok(())
}
```

- `Policy::default()` grants nothing: no files, network, process creation, environment or terminal.
- `Base::System` lets ordinary programs and developer tools start; it grants nothing in your home. See [the base](@/docs/policies.md#the-base).
- `Cage::new` resolves paths (macOS: `/tmp` becomes `/private/tmp`) and lowers the policy once. A `Cage` serves any number of spawns, from any thread.
- `output` runs a `std::process::Command` to completion: standard input from `/dev/null`, output and error collected up to 64 MiB each (`CageOptions::with_output_limit`). `Output` has `status`, `stdout`, `stderr`, `violations`, `receipt`, `timed_out` and `truncated`.
- `spawn` returns a `Child` instead (`wait`, `wait_timeout`, `take_stdout`, `output_timeout`, …). `kill` or dropping the handle ends the whole run. See [Lifetime](@/docs/lifetime-and-hygiene.md#lifetime).

## Use a preset

Presets cover common shapes and carry the full hard-deny tier:

```rust
use procage::policy::{presets, AbsPath};

let workspace = AbsPath::new("/path/to/project")?;
let policy = presets::agent_workspace(&workspace); // read, write and exec in the workspace
```

A preset sets the policy's `workdir` to the workspace: a command without `current_dir` starts there. See [Presets](@/docs/presets.md).

On Linux, `agent_readonly` runs on both tiers as is. A writable workspace (`agent_workspace`, `build`) needs consent: on tier T1 `LowerOptions::accept_spawn_snapshot()`, on tier T2 a waiver of `trust-handoff`. The error names the option; see [Fitting a policy](@/docs/fitting.md).

## Examples

`crates/procage/examples` in the repository (`cargo run --example <name>`):

- `quickstart`: the README's quick start, a read-only cage on the current directory.
- `agent_tool`: an agent's tool call that is denied, lists the violations by kind, approves the narrowest grant `suggest` offers and runs again.
- `proxy_fetch`: egress through an allowlist, one host allowed and one refused.
- `tokio_stream`: an async spawn with live violations (`--features tokio`).
- `mcp_server`: a minimal MCP server whose `run` tool runs commands in a cage.
- `exec_helper`: a helper that becomes the caged command (see [Helpers](@/docs/exec.md)).

## Bind a path per spawn

A named **grant** is a path chosen per spawn; it gives nothing to other spawns of the same cage:

```rust
use procage::{Cage, SpawnArgs};
use procage::policy::{Access, Base, Grant, GrantName, Policy};

let mut policy = Policy::default();
policy.base = Base::System;
policy.grants.push(Grant { name: GrantName::new("data")?, access: Access::Read });

let cage = Cage::new(&policy)?;
let child = cage.spawn_with(
    std::process::Command::new("/bin/cat").arg("/srv/job-42/input.txt"),
    &SpawnArgs::new().grant("data", "/srv/job-42"),
)?;
```

The bound path must exist. `SpawnArgs::fd` hands a descriptor to the child at the same number; every other descriptor above 2 is closed. The name `tmpdir` (`procage::TMPDIR_GRANT`) is reserved for a [private per-run `TMPDIR`](@/docs/lifetime-and-hygiene.md#a-private-temporary-directory).

## When the cage is refused

Making a cage fails with a `CageError`, a spawn with a `SpawnError`; either way nothing runs. Print errors with `{:#}`: the message, one line per gap or finding, and the remedy (`hint()`), narrowest first:

```rust
match Cage::new(&policy) {
    Ok(cage) => { /* … */ }
    Err(e) => eprintln!("sandbox: {e:#}"),
}
```

| Error | Meaning |
|---|---|
| `CageError::Lower(LowerError::Gaps(..))` | The policy uses constructs this host cannot enforce. Each `CapabilityGap` names the construct, the target and the path it concerns. See [Fitting a policy](@/docs/fitting.md). |
| `CageError::Lower(LowerError::Invalid(..))` | The policy contradicts itself, for example a `workdir` it does not let the child read. |
| `CageError::Path { .. }` | A policy path cannot be resolved. |
| `CageError::ProxyFeature` | A `Network::Proxy` policy in a build without the `proxy` feature. |
| `SpawnError::Grant(..)` | A binding names an undeclared grant, a missing path or the reserved `tmpdir`, or (Linux T2) binds around a hidden or class path. |
| `SpawnError::Workdir { .. }` | The policy's `workdir`, where a command without a directory starts, is missing. |
| `SpawnError::HardLinks(..)` | A protected, hidden or credential file has a second name outside the protected set. See [Audits](@/docs/audits.md). |
| `SpawnError::Gaps(..)` (Linux) | Something the cage cannot enforce appeared after it was made (a service socket on T2). |
| `AlreadySandboxed` (macOS) | The caller is itself in a Seatbelt sandbox. |
| `Unsupported(..)` | The host lacks something: a libsandbox symbol on macOS, Landlock or the requested tier on Linux, or a setting a call cannot apply (such as `Tty::NewPty` with `Cage::exec`). |
| `SpawnError::Apply { step, errno }` | A step in the child failed before the target ran; `step` names it. |

The enums are `#[non_exhaustive]`: match with a wildcard arm.

## Portable code

`Cage`, `Child`, `CageOptions`, `SpawnArgs`, `Output` and the errors are the same on macOS and Linux: no `cfg` needed. OS-specific calls are extension traits:

```rust
#[cfg(target_os = "linux")]
use procage::linux::{CageExt, CageOptionsExt}; // with_tier, with_home, tier(), landlock_abi(), plan()
#[cfg(target_os = "macos")]
use procage::macos::{CageExt, CageOptionsExt}; // with_compile_limit, plan(), rewrites(), compiled()
```

## Next

- [Policies](@/docs/policies.md), the [macOS](@/docs/macos.md) and [Linux](@/docs/linux.md) backends, and the [threat model](@/docs/threat-model.md).
- The rustdoc on [docs.rs](https://docs.rs/procage), with a macOS and a Linux view, is the reference for every type.
