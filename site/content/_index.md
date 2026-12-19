+++
title = "procage"
description = "Sandbox child processes from Rust, Python and Node.js: macOS Seatbelt without sandbox-exec, Linux Landlock, seccomp and namespaces, an egress allowlist. Built for AI agents."
template = "index.html"
+++

```rust
use procage::Cage;
use procage::policy::{AbsPath, presets};

let workspace = AbsPath::try_from(std::env::current_dir()?)?;
let cage = Cage::new(&presets::agent_readonly(&workspace))?;
let out = cage.output(&mut std::process::Command::new("ls"))?;
print!("{}", String::from_utf8_lossy(&out.stdout));
```

The child reads the workspace, writes nowhere, has no network, and is killed with everything it started when the run ends. `out` also holds what the sandbox denied and a receipt.

<!-- quickstart -->

<div class="qs">

### Rust

```sh
cargo add procage   # Rust 1.98+, macOS and Linux
```

```rust
use procage::policy::{Allowlist, Network};

// A writable workspace that reaches crates.io and no other host.
// (Linux: tier T1, with the spawn snapshot accepted; the error says how.)
let mut policy = presets::agent_workspace(&workspace);
policy.net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"])?);
let out = Cage::new(&policy)?.output(std::process::Command::new("cargo").arg("fetch"))?;
```

</div>
<div class="qs">

### Python

```sh
pip install procage   # CPython 3.11+, macOS arm64 and Linux
```

```python
import os
import procage

policy = procage.Policy.preset("agent_readonly", workspace=os.getcwd())
done = procage.run(policy, ["ls"], text=True)
print(done.stdout, done.violations)
```

</div>
<div class="qs">

### Node.js

```sh
npm install procage   # Node.js 22.12+, macOS arm64 and Linux
```

```ts
import { Policy, run } from "procage";

const policy = Policy.preset("agent_readonly", { workspace: process.cwd() });
const done = await run(policy, ["ls"]);
console.log(done.stdout, done.violations);
```

</div>
<div class="qs">

### Command line

```sh
brew install hupe1980/tap/procage
```

```sh
procage run --preset agent_readonly --workspace . -- ls
procage check policy.json --target linux-t2   # what a host cannot enforce
```

</div>
