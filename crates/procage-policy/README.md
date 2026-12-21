# procage-policy

The portable sandbox policy of [procage](https://crates.io/crates/procage):
write one `Policy` (files, network, processes, signals, environment,
limits, Linux syscall allowlists) and lower it to a macOS Seatbelt profile
or a Linux Landlock, seccomp and namespace plan, or get the exact list of
what a host cannot enforce. It
also explains which rule allows or denies a path and diffs two policies.
`no_std` with `alloc`, no `unsafe`; it applies nothing to any process.

```sh
cargo add procage-policy
```

```rust
use procage_policy::{AbsPath, Access, FsRule, LowerOptions, Plan, Policy, Target, Tier, lower};

let mut policy = Policy::default();
policy.fs.push(FsRule::tree(Access::Write, AbsPath::new("/work")?));
policy.fs.push(FsRule::tree(Access::Protect, AbsPath::new("/work/.git")?));

let options = LowerOptions::default();
let Plan::Seatbelt(plan) = lower(&policy, Target::MacOs, &options)? else { unreachable!() };
assert!(plan.profile.contains("(deny file-write* (subpath \"/work/.git\"))"));

// Landlock alone cannot protect a subtree inside a writable one.
let t2 = Target::Linux { tier: Tier::T2, landlock_abi: 6 };
assert!(lower(&policy, t2, &options).is_err());
```

Features: `serde` (the versioned JSON policy format), `std` (`AbsPath`
from `Path`).

To run a child under a policy, use [procage](https://crates.io/crates/procage).

MSRV: Rust 1.98 (N-2). What stays stable:
<https://hupe1980.github.io/procage/docs/stability/>.

Docs: <https://hupe1980.github.io/procage/docs/> ·
API: <https://docs.rs/procage-policy>

Licensed under either of Apache License 2.0 or MIT, at your option.
