# Implementation Plan: the `procage` command and the policy JSON Schema

**Branch**: `059-cli` (local planning; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

A new workspace crate `procage-cli` installs a binary `procage` with seven
subcommands (`check`, `run`, `explain`, `diff`, `lower`, `schema`,
`preset`). It is one more caller of the public API: it builds a policy
from a file or a preset plus listed flags, and calls `Cage::fit`,
`spawn_with`, `explain_with`, `policy::lower`, `explain::diff` and
`suggest`. It holds no state and reads no configuration. A hand-written
JSON Schema (2020-12) for policy format version 2 ships in the crate,
is printed by `procage schema`, and is served by the site; tests check it
against every policy the library writes and against invalid fixtures, in
both directions.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024)
**Primary Dependencies**: `procage` (default features: `proxy`), `serde_json`, `libc` (already the library's); dev: `boon` (research R3)
**Storage**: N/A (report and receipt files the user names)
**Testing**: `cargo test -p procage-cli` (unit: parser, escaping, exit mapping; integration: `tests/cli.rs` runs the built binary; `tests/schema.rs`; `tests/run.rs` caged on macOS and the Linux lanes); golden help texts
**Target Platform**: macOS 26/27 (arm64), Linux ≥ 5.13 (T1, T2)
**Project Type**: CLI (a thin front end over the library)
**Performance Goals**: SC-002 (≤ 5 ms over a Rust caller), SC-006 (`check` < 100 ms)
**Constraints**: constitution IV (`unsafe` only in the command's `sys`, amended 2.5.0), VII (no state; a caller, not a helper); FR-018 (graph unchanged but `serde_json`)
**Scale/Scope**: one crate (~2,000 lines), schema, docs page, CI wiring

## Constitution Check

| Principle | How this change meets it | Evidence |
|---|---|---|
| I. Fail closed | `run` refuses any gap not named by `--relax`/`--accept` (the library's `Cage::fit`), refuses an unsafe report path, and never exits 0 for a run that did not start | exit-code tests, SR-002, SR-007 |
| II. Types over strings | Flags parse into `AbsPath`, `GrantName`, `Allowlist`, `Construct`, `Relaxation`; paths stay `OsString` → bytes | parser unit tests (non-UTF-8 path) |
| III. Kernel is the oracle | `run`'s denials, exit codes, signal handling and file refusals are tested with caged children on macOS and both Linux lanes; nothing about enforcement is claimed from output text alone | `tests/run.rs` in `just ci` (macOS), `just linux`, `just linux-t1` |
| IV. Syscalls only between fork and exec; `unsafe` in `sys` only | The command runs no code in the child. Its `sys` module holds `sigaction` (a handler that writes to a pipe), `write`, `kill`, each with `SAFETY:`; amendment 2.5.0 names the module | lint (`unsafe_code` denied elsewhere), review |
| V. Hygiene | The library's defaults apply unchanged; report files are opened `O_CLOEXEC`, so the child gets only stdio; setup never follows a link at the report path | SR-001 tests |
| VI. Private interfaces | Uses only the public API; no libsandbox or kernel probing of its own | review |
| VII. A library, not a harness | A separate, optional crate; no library code starts or looks for it; no state, no config, no daemon | SR-013 search test |

No violation to justify. Gaps: violation reporting on Linux covers
system calls only (the library's limit), so file suggestions in the
summary come from macOS; the summary states the coverage.

## Design

### 1. Crate layout — `crates/procage-cli/`

```text
Cargo.toml          bin "procage"; deps procage, serde_json, libc
README.md
schema/policy-v2.json, schema/policy.json
src/main.rs         dispatch, exit codes, top-level help
src/args.rs         the parser (OsString in, typed out) and usage errors
src/source.rs       policy from file / stdin (1 MiB cap) / preset; flag additions
src/target.rs       T parsing, the host target, relax/accept names, gap → arguments
src/out.rs          escaping, JSON helpers (path repr), broken-pipe-safe printing
src/check.rs, run.rs, explain.rs, diff.rs, lower.rs, schema.rs, preset.rs
src/help.rs         the hand-written help texts
src/sys.rs          signals (the only `unsafe`)
tests/cli.rs        the built binary: usage, exit codes, check/explain/diff/lower/schema/preset, golden help
tests/run.rs        caged runs: exit codes, signals, report/receipt files, violations, escaping
tests/schema.rs     two-way schema tests (boon)
tests/fixtures/     valid/ and invalid/ policy documents
tests/golden/       help texts
```

`include` in the manifest packages `src`, `schema`, `README.md` and the
licenses; the tests stay in the repository (they reuse the policy
crate's reference policies by path).

### 2. Parsing — `args.rs`

- A cursor over `Vec<OsString>`: `--name value`, `--name=value`, `-p FILE`,
  `-C DIR`, `--` ends flags (`run`), `-h`/`--help` anywhere prints the
  subcommand's help. An unknown flag, a missing value or a missing operand
  is a `Usage` error naming it and the subcommand's synopsis line; exit 2
  (`run`: 125).
- Typed on parse: targets (`macos|linux-t1|linux-t2[:ABI]`), relaxations
  (the bindings' names), constructs (`Construct::from_str`, plus
  `spawn-snapshot`), `NAME=PATH` grants (`GrantName::new`), hosts (checked
  by `Allowlist::new` when added).

### 3. Policy source — `source.rs`

- File: open, read at most 1 MiB + 1 byte (`Read::take`), refuse larger;
  `serde_json::from_slice::<Policy>`; errors carry line and column. Then
  `Policy::validate` (the library's), each error on its own line.
- Preset: `NAME@V` → the frozen constructor; the workspace is
  canonicalized (`std::fs::canonicalize`) and converted with
  `AbsPath::try_from`.
- Additions (`run` only): `--read`/`--write` push `FsRule::tree` on
  `std::path::absolute(PATH)`; `--allow-host` rebuilds the allowlist with
  the extra entries (refused unless `net` is `proxy`). Each addition is
  kept as `(flag, value)` for the summary, the report and `--dry-run`.

### 4. Targets, gaps and their arguments — `target.rs`

- Host target: macOS → `Target::MacOs`; Linux → `procage::linux::probe()`
  (tier, Landlock ABI capped at `BACKEND_MAX_ABI`), or "this host cannot
  cage" when no tier.
- `fit_pure(policy, target, lower, relax)`: the library's fit loop without
  a cage (lower → `Relax::apply` → repeat, at most 4 rounds), returning
  relaxed gaps or the remaining ones. Used by `check --target`.
- `accept_args(gap)`: `GapKind::Approximation` → `--accept CONSTRUCT`
  (and `--accept spawn-snapshot` for snapshot constructs);
  `Unsupported` → every relaxation that `answers` the construct as
  `--relax NAME`; lift by `policy::lift` with the newest ABI on Linux
  targets.

### 5. `run` — `run.rs`

1. `sys::catch(sender)` first: handlers for the three signals and a
   thread that reads the pipe they write to.
2. Build the effective policy; `--dry-run` prints it and exits 0.
3. `CageOptions::default()` (+ `with_violations()` unless
   `--no-violations`) `.with_lower(LowerOptions + --accept)`;
   `Cage::fit(&policy, &options, &relax)`. Any error → 125 with message
   and hint.
4. Report/receipt paths: `cage.explain_with(Op::Write, path, &args)`;
   allowed or not modelled → refuse (125). Then open (research R5).
5. Policy file writable by the child (`explain_with(Op::Write, file)`
   allowed) → warning, report flag.
6. `Command` with the program and arguments (`OsString`), `-C` →
   `current_dir`; stdio inherited. `cage.spawn_with(&mut cmd, &args)`;
   `SpawnError::Io` `NotFound` → 127, `PermissionDenied`/`ENOEXEC` → 126;
   any other → 125.
7. Wait loop: `child.wait_timeout(50 ms)`, draining a channel fed by the
   signal thread: first signal → `sys::kill_group(pid, sig)`; second →
   `child.kill()`.
8. After exit: `child.kill()` ends what is left of the run (descendants);
   `child.violations()`, `child.receipt()`; `suggest(&policy, v)` per
   violation; write receipt and report; summary to stderr unless
   `--quiet`; exit with the mapped status.

### 6. `check`, `explain`, `diff`, `lower` — analysis

- `check`: host → `Cage::fit`; `--target` → `fit_pure`. Output lists
  relaxations applied, gaps with accept arguments and lift, or the host
  error with hint.
- `explain`: host → `Cage::with_options(...).explain_with(op, path,
  grants)`; `--target` → `Explainer::new` and `explain`; a non-canonical
  path is asked again in the canonical form the error names, and the
  output says so. Exit by decision.
- `diff`: per target, `explain::diff(a, b, &[t], &lower)`; default
  targets skip (and list) the ones that fail to lower.
- `lower`: `policy::lower` → the SBPL profile (and its parameters as
  comments) or the Linux plan (`{:#?}`).

### 7. Output — `out.rs`

- `escape(&str) -> Cow<str>`: every char < 0x20, 0x7f and 0x80–0x9f as
  `\xNN` (C1 as `\u{NN}`); applied to every piece of dynamic text in human
  output, so no child-chosen string reaches the terminal raw.
- Path to JSON: UTF-8 → string, else array of bytes (the policy format's
  rule).
- `emit(text)`: writes to stdout and treats `BrokenPipe` as done (the
  standard library ignores `SIGPIPE`, so `procage schema | head` must not
  panic).

### 8. The schema — `schema/`

Hand-written from the serde representation in `procage-policy`
(`format.rs` and the types' `serde` attributes): every object
`additionalProperties: false`; enums for the closed sets (access, exec,
signals, lifetime, tty, base, hard-deny classes, constructs); paths as
`string` starting with `/` or `array` of bytes; ports 1–65535; the
Seatbelt and Linux layers structurally (operation and syscall names as
strings, left to the reader). `policy.json` is the umbrella (`oneOf`
`$ref`); `schema.rs` bundles it for printing.

### 9. Docs and CI

- `site/content/docs/cli.md` (+ nav entry), `site/static/schema/*.json`.
- README: one section, "optional; the library needs no helper binary".
- `crates/procage-cli/README.md`; CHANGELOG (Unreleased).
- `justfile`: `cargo test --workspace` already runs the crate; the Linux
  recipes add `-p procage-cli --test run --test cli`; `package-docs`
  packages `procage-cli` too.
- CI: the Linux and macOS lanes run `cargo test -p procage-cli`; the
  release workflow publishes `procage-cli` after `procage` (first publish
  needs a crate-scoped token, then Trusted Publishing; SR-011).

## Phases

- Phase 0: research.md (R1–R8).
- Phase 1: contracts/cli.md, data-model.md, quickstart.md.
- Then tasks.md; implement; converge.
