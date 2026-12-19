# Quickstart: checking the `procage` command

```sh
cargo install --path crates/procage-cli      # or: cargo run -p procage-cli -- …
procage --help
procage preset                                # the presets and their versions
procage check --preset agent_workspace@4 --workspace .
procage check --preset agent_workspace@4 --workspace . --target linux-t2:6
procage run --preset agent_workspace@4 --workspace . -- sh -c 'echo x > ~/procage-out'
echo $?                                       # the shell's status (1: the write failed)
procage explain --preset agent_workspace@4 --workspace . write .git/hooks/pre-commit
procage schema > policy.schema.json
```

Gates: `cargo test -p procage-cli` (macOS host, outside any other
sandbox), `just linux`, `just linux-t1` (the caged `run` tests on both
tiers), `just ci`.

## Results (2026-12-18, macOS 27.2 arm64, release build)

- The commands above behave as the contract says: `check` exits 0 on the
  host and 1 on `linux-t2:11` (the trust-handoff class under the writable
  workspace, with `--relax waive:trust-handoff` and a lift of "tier T1
  (user namespaces) with --accept spawn-snapshot"); the `run` write outside the workspace
  is denied, reported with its suggestion, and the shell's status (1) is
  passed through; `explain` of the not-yet-existing hook answers for the
  path once created, denied by the trust-handoff class.
- SC-002: median of 100 runs, each a fresh process, of
  `procage run -q --no-violations --preset agent_readonly@4 --workspace . -- ls`
  27.98 ms against 27.50 ms for the library's quick start example (the
  same preset and command from Rust): 0.5 ms overhead (bound 5 ms).
  Indicative: measured while two Docker lanes were building.
- SC-006: `check` of every preset version on the host, `linux-t1` and
  `linux-t2`: worst median 16.3 ms (bound 100 ms).
- `cargo test -p procage-cli` on macOS: 12 unit, 13 command, 9 caged
  `run`, 9 schema tests pass.
