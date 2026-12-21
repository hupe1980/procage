+++
title = "Receipts"
description = "Receipts record how each sandboxed run was caged: policy digest, preset, backend and tier, OS build, accepted approximations, violations and exit status."
weight = 77

[extra]
seo_title = "Sandbox run receipts · procage"
group = "Guides"
nav = "Receipts"
+++

A receipt records that a command ran caged, and in which cage. `Cage::output` returns it in `Output::receipt`. For a spawned child, `Child::receipt()` returns it once the child has exited (`None` before); reading it ends the run, as `Child::kill` does, so its audit summary covers a finished run.

```rust
use procage::Cage;
use procage::policy::presets;

let cage = Cage::new(&presets::minimal())?;
let out = cage.output(&mut std::process::Command::new("/bin/ls"))?;
std::fs::write("/var/log/my-harness/run-42.receipt.json", out.receipt.to_json())?;
```

## What a receipt holds

| Field | Meaning |
|---|---|
| `policy_digest` | `sha256:…` of the policy's canonical serialised form and its base's rules: equal policies have equal digests on every system |
| `preset`, `base`, `base_revision` | The preset tag, the base, and the base's revision on this system (`sha256:…` of its rules; absent without a base) |
| `backend` | macOS: apply method, OS release and build. Linux: tier, Landlock ABI and errata, kernel release, and `network`: `namespace` (a network namespace of the run's own), `transparent` (that namespace, and the run's supervisor routing programs that ignore the proxy variables to the run's proxy: `Network::Proxy` on tier T1), `supervisor` (the run's seccomp supervisor decides each `connect`, `bind` and `listen`) or `filter` (seccomp and Landlock alone); `pid_namespace`: the run had a [PID namespace](@/docs/linux.md#pid-namespace) of its own |
| `limits` | The run's limits (the policy's `limits`): each holds per process, `run_memory_bytes` for the run as a whole |
| `run_memory` | Only with `run_memory_bytes`: `peak_bytes`, the most the run used (Linux 5.19 and later), and `limit_reached`, whether it was ended at its limit |
| `approximations`, `relaxations`, `waivers` | Everything the cage accepted short of the policy, whether the caller's options or the policy's own `accept` named it (presets: `grant-tmpdir` on Linux); a relaxation says what would lift it |
| `enforced_as_written` | `true` only when all three lists are empty |
| `egress_decider` | `true` when the run's proxy asked the caller's [decider](@/docs/proxy.md#deciding-each-flow) about flows its allowlist does not allow |
| `egress_decider_local` | `true` when that decider was also offered [loopback and private addresses](@/docs/proxy.md#deciding-local-addresses) |
| `violations` | The record's coverage (`off`, `observed`, `system-calls`, `unavailable`), whether it was complete, and the count (absent when nothing was observed) |
| `exit` | The exit code or signal, and whether the caller ended the run (`Child::kill`) |
| `audit` | The [audits](@/docs/audits.md)' mode, finding counts and completeness; their paths only with the policy included |
| `grants`, `procage` | The grant names bound for this run, and the procage version |
| `policy` | The policy itself, only with `CageOptions::with_policy_in_receipt()` |

## What a receipt is not

- **Not an attestation.** It is the caller's own unsigned record, built in the calling process. Keep it outside every path a later run may write.
- **Not proof that nothing was denied.** macOS violation reports are best effort, so a complete, empty record proves nothing. With reporting off the receipt says `off`, never "none".
- **Not anonymous.** It names the OS release and build or the kernel release of the machine.
- **Not for `Cage::exec`**, which leaves no handle.

## Privacy and format

A receipt holds no environment value, command argument, file content or process name. Paths appear only with `CageOptions::with_policy_in_receipt()`, which adds the whole policy, the subjects of relaxations and the audits' paths.

`Receipt::to_json` writes a versioned form (`"version": 1`); `Receipt::from_json` refuses another version and any unknown field, at any depth, rather than show a receipt it understood only in part. See [stability](@/docs/stability.md).
