+++
title = "Presets"
description = "procage's frozen sandbox presets (minimal, agent_readonly, agent_workspace, build): what each grants and how it behaves on macOS and Linux tiers."
weight = 30

[extra]
seo_title = "Sandbox presets for agents and builds · procage"
group = "Policies"
+++

A preset is a function that returns an ordinary `Policy`, to inspect and extend like any other. Presets are **frozen**: a version never loosens. Use version 4.

```rust
use procage::policy::{presets, AbsPath, Network};

let workspace = AbsPath::new("/path/to/project")?;
let mut policy = presets::agent_workspace::v4(&workspace);
policy.net = Network::All; // your own addition; the preset tag stays for receipts
```

## The presets

| Preset | Adds |
|---|---|
| `minimal::v1` to `v4` | nothing |
| `agent_readonly::v1` to `v4` | read of the workspace, the `tmpdir` grant, fork, signals to self and children |
| `agent_workspace::v1` to `v4` | as `agent_readonly`, plus write and exec on the workspace |
| `build::v1` | as `agent_workspace`, plus loopback network (any port) |
| `build::v2`, `v3`, `v4` | as `build::v1`, plus Unix sockets in the workspace |

Every preset also has:

- the [base profile](@/docs/policies.md#base-profiles) of the same version;
- the full [hard-deny tier](@/docs/hard-deny.md), nothing waived;
- an environment allowlist of `HOME`, `LANG`, `LC_ALL`, `PATH`, `TERM`, `TMPDIR` and `USER`;
- a `PresetTag` with its name and version;
- the default [`Lifetime::Run`](@/docs/lifetime-and-hygiene.md#lifetime): the processes a forking preset's child starts end with the run.

## On Linux

- `build` gets TCP on loopback through the run's [seccomp supervisor](@/docs/linux.md#loopback-and-proxy-only-networking) on both tiers; UDP sockets are refused. Where the supervisor cannot take the child's sockets (Docker's default seccomp profile without `CAP_SYS_PTRACE`) it is a capability gap; [`Cage::fit`](@/docs/fitting.md) with `Relax::no_loopback()` then runs it with no network at all. From version 2 its Unix sockets need Landlock ABI 9 on T2.
- Presets v4 accept one approximation in the policy, by name: `grant-tmpdir`. The run's private temporary directory (the `tmpdir` grant) is writable, created empty for each run and removed when it ends, and Landlock cannot keep the trust-handoff names out of it; everywhere else the class holds. So `agent_readonly::v4` builds a cage on both tiers without options, and the plan, `explain` and every receipt list the approximation. Versions 1 to 3 accept nothing (`accept_spawn_snapshot()` accepts it for them).
- The write rules of `agent_workspace` and `build` reach trust-handoff names such as `.git/hooks` and `.bashrc`. Tier T1 makes the existing ones read-only at spawn, an approximation accepted with `LowerOptions::accept_spawn_snapshot()`; tier T2 refuses the policy unless the class is waived.
- `signals: SelfAndChildren` needs Landlock ABI 6 (Linux 6.12). On older kernels it is a gap; `Relax::signals_same_user()` is the named way out.
