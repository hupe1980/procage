+++
title = "Getting started"
description = "Add procage to a Rust project, cage a first command on macOS or Linux, bind a per-spawn grant and read the errors that tell you why a cage was refused and what to do about it."
weight = 10

[extra]
group = "Start"
+++

## Before you start

- procage is **pre-1.0**: the API may change between minor versions. The [threat model](@/docs/threat-model.md) says where it stops.
- **macOS** (tested on macOS 26 and 27, Apple silicon) or **Linux** with Landlock ABI 1 or later (Linux 5.13). On other targets only the policy types and the hygiene helpers build.
- **Rust 1.99** or newer (edition 2024).
- The caller must **not already be sandboxed**. On macOS a second Seatbelt profile fails or is ignored, so procage refuses with `CageError::AlreadySandboxed`. Inside an AI agent's sandbox, run from a plain terminal.

## Add the dependency

```sh
cargo add procage
```

The policy crate comes with it as `procage::policy`. To only build or check policies, depend on `procage-policy` alone: `no_std` with `alloc`, no `unsafe`.

## A first cage

```rust
use procage::Cage; // the same on macOS and Linux
use procage::policy::{AbsPath, Access, Base, FsRule, Policy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = Policy::default(); // denies everything
    policy.base = Base::V4; // what ordinary programs and developer tools need to start
    policy.fs.push(FsRule::tree(Access::Read, AbsPath::new("/tmp/project")?));

    let cage = Cage::new(&policy)?; // lowered (and on macOS compiled) once
    let out = cage.output(std::process::Command::new("/bin/ls").arg("/tmp/project"))?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    println!("ls exited with {}", out.status);
    Ok(())
}
```

- `Policy::default()` grants nothing: no files, no network, no process creation, an empty environment, no terminal.
- `Base::V4` is a frozen, opt-in set of rules that lets ordinary programs and developer tools start. It grants nothing in your home directory. See [base profiles](@/docs/policies.md#base-profiles).
- `Cage::new` resolves paths (on macOS `/tmp` becomes `/private/tmp`) and lowers the policy. A `Cage` is reusable for any number of spawns, from any thread.
- `output` takes a `std::process::Command`, so arguments, working directory and explicit variables work as usual. It runs the command to completion with standard input from `/dev/null` and standard output and error read (whatever the command set for them), up to 64 MiB each (`CageOptions::with_output_limit`). The `Output` has `status`, `stdout`, `stderr`, `violations`, `receipt`, `timed_out` and `truncated`.
- `spawn` gives a `Child` handle instead: `wait`, `try_wait`, `wait_timeout`, `take_stdin`, `take_stdout`, `take_stderr`, `output` and `output_timeout`. `kill` ends the whole run, as dropping the handle does. `as_std` gives read access to the `std::process::Child`.

## Use a preset

Presets cover common shapes and carry the full hard-deny tier:

```rust
use procage::policy::{presets, AbsPath};

let workspace = AbsPath::new("/path/to/project")?;
let policy = presets::agent_workspace::v4(&workspace); // read, write and exec in the workspace
```

A preset also sets the policy's `workdir` to the workspace: a command that names no directory (`current_dir`) starts there, and a relative program (`./run.sh`) is found there. A `workdir` the policy does not let the child read fails the cage (`PolicyError::Workdir`). See [Presets](@/docs/presets.md).

`agent_readonly::v4` runs as it is on macOS and on both Linux tiers: the run's own temporary directory is the only place Linux cannot keep the `trust-handoff` names out of, and presets v4 accept that by name in the policy (`accept: ["grant-tmpdir"]`), so every receipt lists it. A writable workspace reaches the class: on tier T1 it is enforced on the files that exist at spawn, an approximation the caller accepts with `LowerOptions::accept_spawn_snapshot()`; tier T2 cannot enforce it and refuses the cage, naming the ways out; see [Fitting a policy](@/docs/fitting.md).

## Examples

The repository's `crates/procage/examples` run as they are (`cargo run --example <name>`):

- `quickstart`: the README's quick start, a read-only cage on the current directory.
- `agent_tool`: an agent's tool call that is denied, lists the violations by kind, approves the narrowest grant `suggest` offers and runs again.
- `proxy_fetch`: egress through an allowlist, one host allowed and one refused.
- `tokio_stream`: an async spawn with live violations (`--features tokio`).
- `mcp_server`: a minimal MCP server whose `run` tool runs commands in a cage.
- `exec_helper`: a helper that becomes the caged command (see [Helpers](@/docs/exec.md)).

## Bind a path per spawn

A policy can declare a named **grant** whose path is chosen at each spawn; the binding gives nothing to other spawns of the same cage:

```rust
use procage::{Cage, SpawnArgs};
use procage::policy::{Access, Base, Grant, GrantName, Policy};

let mut policy = Policy::default();
policy.base = Base::V1;
policy.grants.push(Grant { name: GrantName::new("data")?, access: Access::Read });

let cage = Cage::new(&policy)?;
let child = cage.spawn_with(
    std::process::Command::new("/bin/cat").arg("/srv/job-42/input.txt"),
    &SpawnArgs::new().grant("data", "/srv/job-42"),
)?;
```

The bound path must exist. `SpawnArgs::fd` hands a descriptor to the child at the same number; every other descriptor above 2 is closed. The name `tmpdir` (`procage::TMPDIR_GRANT`) is reserved for a [private per-run `TMPDIR`](@/docs/lifetime-and-hygiene.md#a-private-temporary-directory).

## When the cage is refused

Making a cage fails with a `CageError`, a spawn with a `SpawnError`; either way no child runs. `{}` prints one line; `{:#}` prints the message, one line per item (capability gap, hard link) and the remedy (`hint: …`), which `hint()` also returns. A remedy that lifts a protection says so and comes after the narrower ones:

```rust
match Cage::new(&policy) {
    Ok(cage) => { /* … */ }
    Err(e) => eprintln!("sandbox: {e:#}"),
}
```

The common ones:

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

`Cage`, `Child`, `CageOptions`, `SpawnArgs`, `Output` and the errors are the same types on macOS and Linux, at the crate root: code that uses them builds on both without `cfg`. What only one OS has is behind an extension trait:

```rust
#[cfg(target_os = "linux")]
use procage::linux::{CageExt, CageOptionsExt}; // with_tier, with_home, tier(), landlock_abi(), plan()
#[cfg(target_os = "macos")]
use procage::macos::{CageExt, CageOptionsExt}; // with_compile_limit, plan(), rewrites(), compiled()
```

## Next

- [Policies](@/docs/policies.md), the [macOS](@/docs/macos.md) and [Linux](@/docs/linux.md) backends, and the [threat model](@/docs/threat-model.md).
- The rustdoc on [docs.rs](https://docs.rs/procage), with a macOS and a Linux view, is the reference for every type.
