+++
title = "procage"
description = "procage cages child processes that run untrusted, adaptive code (LLM agents, build scripts) on macOS (Seatbelt, without sandbox-exec) and Linux (Landlock, seccomp, namespaces). One typed policy, lowered per OS, never silently weaker."
template = "index.html"
+++

```rust
use std::process::Command;
use procage::{Cage, CageOptions};
use procage::policy::{presets, AbsPath, LowerOptions};

// Read the workspace, start in it; no writes, no network. Secrets,
// git hooks and launch agents are denied in any policy.
let workspace = AbsPath::new("/path/to/project")?;
let policy = presets::agent_readonly::v4(&workspace);

let options = CageOptions::default()
    .with_lower(LowerOptions::default().accept_spawn_snapshot());
let cage = Cage::with_options(&policy, &options)?;

let out = cage.output(Command::new("/usr/bin/grep").args(["-rn", "TODO", "."]))?;
println!("{}", String::from_utf8_lossy(&out.stdout));
// The run is over: every process it started was killed. `out` also holds
// what the sandbox denied (`out.violations`) and a receipt.
```

A preset, prepared once and spawned. Linux hosts that cannot enforce part of it refuse with a list of gaps.
