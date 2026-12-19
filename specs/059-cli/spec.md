# Feature Specification: A `procage` command — try, debug and script a policy without writing code; a published JSON Schema

**Feature Branch**: `059-cli` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-18); amended 2026-12-19 (the lift is the library's)

**Input**: The policy has a versioned JSON format that refuses unknown fields and versions, but there is no JSON Schema for it and no way to try a policy without writing Rust, Python or Node.js. Comparable sandboxes ship a command (Anthropic's sandbox-runtime `srt`, `codex sandbox`, nono). A `procage` command should check a policy on this host, run a command under it and show what was denied with the suggested change, explain a decision, diff two policies, print the lowered profile or plan, and print the JSON Schema. It must not weaken the claim that the library needs no sandbox helper binary, and it lets harnesses in other languages (Go, shell) cage a command.

## Context

Everything a policy author needs exists in the library (0.8.0): the
versioned policy JSON (`Policy::from_json`/`to_json` in the bindings, the
`serde` feature in Rust), the frozen presets, `lower` and its capability
gaps, `Cage::fit` and its named relaxations, `explain` and `diff`,
violations with `suggest`, and receipts. But each of them is reached only
from code. Trying a one-line change to a policy means editing and
rebuilding a program; a reviewer who wants to know "what does this change
allow" writes a test; an editor cannot complete or check a policy file,
because there is no schema.

As of 2026-12-18 the comparable tools are reached first through a
command (`srt <command>`, `codex sandbox macos|linux -- <command>`,
`nono run … -- <command>`), with settings from a file and flags. procage's
command adds what its library already has: capability gaps named before
a run, receipts, and answers checked against the kernel.

**The command is a caller, not a helper.** procage's claim is that the
library needs no sandbox helper binary: the caller's own process applies
the cage. The `procage` command is one more caller — a small program that
links the library and cages its child in its own process, exactly as a
Rust harness does. No library path starts it, looks for it or depends on
it; uninstalling it changes nothing for a library user. It is also not
privileged (no setuid, no daemon, no service).

## Clarifications

### Session 2026-12-18

Decided by the scope rule (best in class, no overengineering; an external
crate only where it brings real value), recorded here.

- Q: Is a command in scope for a library ("a library, not a harness")? →
  A: Yes, as a developer and scripting tool that uses the public API like
  any caller. It holds no state between runs and reads no configuration
  file and no environment variable that changes a policy: everything comes
  from its arguments and the files they name. Settings files, managed or
  organisation policy, approval prompts and policy learning stay harness
  territory and out of scope.
- Q: Is caging a command for a harness written in another language (Go,
  shell, Java) a goal? → A: Yes. It costs nothing beyond `run` itself:
  stable exit codes, the child's status passed through, and a JSON report
  make `procage run` usable from any language. No daemon or socket API.
- Q: Crate and binary name? → A: A crate `procage-cli` in the workspace,
  installing a binary named `procage` (`cargo install procage-cli`). The
  name `procage` on crates.io is the library; the binary name is what
  users type. The crate is versioned and released with the library.
- Q: An argument-parsing crate (clap, lexopt) or the standard library? →
  A: The standard library. The grammar is small (seven subcommands, a
  dozen flags, repeated flags, `--` before the command), arguments are read
  as OS strings so a path that is not UTF-8 stays byte-exact (which a
  string-first parser would lose), and the help text is hand-written and
  checked by golden tests. clap would add some ten crates and most of the
  build time of the binary for help generation and completions this tool
  does not need; lexopt would save about a hundred lines. Neither brings
  real value to a security tool's dependency tree. JSON output reuses
  `serde_json`, already a dependency of the library. Shell completions
  are out of scope.
- Q: How is the JSON Schema produced and kept true? → A: Hand-written
  (JSON Schema 2020-12), one file per format version plus one schema that
  accepts every version, kept in the policy crate's repository tree and
  checked by tests in both directions: every policy the library writes
  (each preset, each fixture, generated policies) validates against the
  schema, and every fixture the schema rejects the reader refuses. A
  generator (schemars) was rejected: it would add a dependency to the
  `no_std` policy crate and cannot express what the constructors check
  (absolute paths, glob syntax, names). The schema validator used by the
  tests is a dev-dependency only; it is never in the published crates'
  dependency graph. The schema is documentation and editor support: the
  library's reader stays the only authority on what a policy is.
  *(Amended in the plan, 2026-12-18: the files live in the command's
  crate, `crates/procage-cli/schema/`, not the policy crate's. A packaged
  crate can embed only files inside its own directory, the command is the
  one program that embeds them, and its tests hold both the validator and
  every preset; the policy crate keeps no schema-only dev-dependency.)*
- Q: Which versions does the schema cover? → A: Every version the reader
  accepts. Today that is version 2 (spec 055 made the format a hard cut
  to version 2; version 1 is no longer read); when a later change adds
  version 3, that change adds its schema file and extends the umbrella
  schema, and a test fails if the reader accepts a version the schema does
  not cover.
- Q: How does an editor find the schema? → A: The policy format accepts
  an optional top-level `"$schema"` string and ignores its value; the
  writer does not emit it. This is the only unknown-to-meaning key the
  format accepts, and it cannot carry a restriction. The schema is
  published at a stable address on the documentation site and printed by
  `procage schema`. (Delivered by spec 055, which already ships this
  reader rule with its tests; this change only publishes the schema the
  key points to.)
- Q: Exit codes? → A: The conventions of `env`, `timeout` and `diff`.
  `run`: the child's exit code; 128 + the signal number if a signal ended
  it; 125 if procage could not start the command under the cage (invalid
  policy, a capability gap, a refused spawn); 126 if the program is not
  executable; 127 if it is not found. `check`, `explain`, `diff`: 0 for
  the positive answer (enforceable as written, allowed, no difference), 1
  for the negative one (gaps, denied, differences), 2 for an error (an
  unreadable or invalid document, a usage error). The others: 0 or 2.
- Q: What is a stable interface? → A: The exit codes, the arguments, the
  JSON output of `check`, `explain`, `diff` and the `run` report (each
  with its own `"version"`; new fields may be added, so readers ignore
  unknown fields — unlike the policy format, which refuses them), and the
  receipt (its own versioned format). The human output and `lower`'s
  output are diagnostics and may change in any release.
- Q: Are violations reported by default in `run`? → A: Yes. Seeing what
  was denied is why one tries a policy; `--no-violations` turns it off.
- Q: Does `run` apply suggestions? → A: No. It prints each suggestion, the
  weakening ones marked as such, and never changes a policy file: the
  child chooses what it attempts and can provoke a denial to draw an
  approval. Applying a change is the user's edit.
- Q: Can flags change the policy? → A: A few, for trying things quickly:
  `--read PATH`, `--write PATH`, `--grant NAME=PATH` (binds a grant the
  policy declares) and `--allow-host HOST` (adds to the policy's proxy
  allowlist, `net.proxy`, which spec 055 moved into the policy; requires a
  proxy network setting). Every flag that adds to the policy is shown in
  the summary, changes the policy digest in the receipt, and is printed
  in the effective policy by `--dry-run`, so a user can move it into a
  file. Relaxations and approximations are never applied unless named
  (`--relax NAME`, `--accept CONSTRUCT`), as in the library.
- Q: Platforms and distribution? → A: macOS and Linux, from crates.io.
  Prebuilt binaries (release assets, Homebrew) wait until a user asks;
  `cargo install` works wherever the library builds. Windows follows the
  Windows backend.

### Session 2026-12-18 (plan)

Questions the plan met, decided by the same scope rule:

- Q: How is a signal passed on without `unsafe` in the command? → A: It
  cannot be: the standard library can neither wait for a signal nor send
  one (`ChildExt::send_signal` is unstable). The command gets one small
  `sys` module that catches the three signals with a handler that writes
  their number to a pipe (no mask is blocked, so the command starts with
  the signal state it would have without procage), reads them on a
  thread and sends them to the run's process group, and the constitution names
  it (2.5.0, principle IV). A signal-handling crate would still leave the
  sending `unsafe` and add crates.
- Q: What does a second signal do? → A: The first `SIGINT`, `SIGTERM` or
  `SIGHUP` is passed to the command's process group; a second one ends
  the run at once (`Child::kill`). When the command exits, every process
  left in the run is ended. If procage had to end the run, it exits
  128 + the number of the first signal it received; otherwise the
  command's own status passes through.
- Q: How does `explain` state a remedy? → A: As the policy edit the
  library computes (add or remove a file-system rule, waive a class,
  accept a construct), written as policy JSON, plus the `run` flag where
  one exists (`--read`, `--write`). `--relax waive:CLASS` is not a
  remedy: it only answers a capability gap. (The first draft of the
  contract showed it as one.)
- Q: `procage schema --version N` clashes with the global `--version`. →
  A: The format version is a positional argument: `procage schema [N]`.
- Q: May a preset be named without a version? → A: No. Presets are
  versioned and frozen; `NAME@V` is required, and the error names the
  newest version. A preset that takes a workspace requires
  `--workspace DIR` (relative paths are resolved; `.` is fine): the
  command never grants the current directory on its own.
- Q: What does `diff` do on a target where a policy has capability gaps?
  → A: Without `--target` it compares on every target where both
  policies lower and lists the others as not compared, with the reason;
  it exits 2 only when no target could be compared. With `--target`, a
  target that cannot be compared is an error (exit 2).
- Q: What does `check` do on this host? → A: It builds the cage the way
  `run` does (`Cage::fit`), so every host refusal (an already sandboxed
  parent, a profile over its limits) is the answer a run would get; with
  `--target` it lowers without probing. Either way it lists each gap with
  the `--relax` or `--accept` argument that accepts it and, on Linux, what
  would lift it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Try a policy on a command (Priority: P1)

A developer writing a policy runs a command under it from the shell and
sees, after it exits, what the cage denied and the narrowest change that
would allow each denial — without writing a program.

**Why this priority**: it is the gap. Today the first try of a policy
needs a program in Rust, Python or Node.js.

**Independent Test**: run a command that writes outside its workspace
under `agent_workspace` version 3; the write fails, the summary names it
and suggests the rule, and the command's exit status is returned.

**Acceptance Scenarios**:

1. **Given** a preset and a workspace, **When** `procage run --preset
   agent_workspace@3 --workspace DIR -- sh -c 'echo x > ~/out'` runs,
   **Then** the write is denied, the summary after exit names the denied
   path and suggests the rule that would allow it, and the exit status is
   the shell's.
2. **Given** a policy file, **When** `procage run -p policy.json -- CMD`
   runs and the command exits with status 3, **Then** `procage` exits 3;
   killed by `SIGTERM`, it exits 143.
3. **Given** a policy this host cannot enforce, **When** `run` is called,
   **Then** nothing runs, every gap is listed with the `--relax` or
   `--accept` argument that would accept it, and the exit status is 125.
4. **Given** `--receipt FILE` or `--report FILE`, **When** the run ends,
   **Then** the receipt (the library's format) or the JSON report
   (violations, suggestions, receipt) is written to that file.
5. **Given** the user presses Ctrl-C, **When** the command is running,
   **Then** the signal is passed on, every process the run started is
   ended, and the summary is still printed.

---

### User Story 2 - Check a policy before using it (Priority: P1)

A policy author or a CI job checks a policy file: is it valid, can this
host (or a named target) enforce it as written, and if not, what exactly
is missing and what would accept or lift it.

**Why this priority**: the most common question before any run, and the
one CI asks.

**Independent Test**: check a valid policy, an invalid one and one with a
gap on this host; each answer and exit code is as specified.

**Acceptance Scenarios**:

1. **Given** a valid policy the host enforces, **When** `procage check
   policy.json` runs, **Then** it says so and exits 0.
2. **Given** a document with an unknown field or version, **When** it is
   checked, **Then** the error names the field or version and its place,
   and the exit status is 2.
3. **Given** a policy with a protect rule inside a writable tree on Linux
   T2, **When** it is checked, **Then** the gap, the relaxation that would
   accept it (`--relax leave-out-protect`) and what would lift it are
   listed, and the exit status is 1.
4. **Given** `--target macos|linux-t1|linux-t2`, **When** a policy is
   checked, **Then** it is lowered for that target without probing the
   host, on either system.
5. **Given** `--json`, **When** any check runs, **Then** the output is one
   JSON document with the result, the gaps and the relaxations.

---

### User Story 3 - Ask why, and what a change allows (Priority: P2)

A developer asks why a path is allowed or denied; a reviewer asks what a
changed policy allows that the old one did not.

**Why this priority**: the answers exist in the library; the command makes
them one line, scriptable in a review.

**Independent Test**: explain a denied write and a policy diff; compare
with the library's answers.

**Acceptance Scenarios**:

1. **Given** a policy, **When** `procage explain -p policy.json write
   PATH` runs on the host, **Then** the path is resolved as a spawn would,
   the answer names the deciding rule and the remedy, and the exit status
   is 0 if allowed, 1 if denied.
2. **Given** two policy files, **When** `procage diff old.json new.json`
   runs, **Then** every operation and path set one allows and the other
   does not is listed per target, and the exit status is 1; for equal
   policies it is 0.
3. **Given** `procage lower -p policy.json --target macos`, **When** it
   runs, **Then** the Seatbelt profile is printed; for a Linux target the
   plan is printed.

---

### User Story 4 - An editor checks a policy as it is written (Priority: P2)

A policy author gets completion and errors in the editor from the
published JSON Schema.

**Why this priority**: cheap, and catches most mistakes before any run.

**Independent Test**: every preset and fixture validates against the
schema; a document with a misspelled field does not.

**Acceptance Scenarios**:

1. **Given** the schema, **When** each preset (every version) and each
   valid fixture is validated, **Then** all pass.
2. **Given** a document with an unknown field, a wrong version or a
   relative path, **When** it is validated, **Then** it fails, and the
   reader refuses it too.
3. **Given** a policy with `"$schema"` naming the published address,
   **When** the library reads it, **Then** it is accepted and the value is
   ignored.
4. **Given** `procage schema`, **When** it runs, **Then** it prints the
   schema of every version this build accepts, identical to the one
   published for this release.

---

### User Story 5 - Cage a command from any language (Priority: P3)

A harness written in Go or shell starts `procage run --report FILE -p
policy.json -- CMD` instead of the command, and reads the status and the
report.

**Why this priority**: free with User Story 1; widens who can use procage.

**Independent Test**: a shell script runs a command through `procage`,
branches on its exit status and reads the report's JSON.

**Acceptance Scenarios**:

1. **Given** a script, **When** it runs a command through `procage run`,
   **Then** the command's standard input, output and error are the
   script's, and the exit status is the command's.
2. **Given** `--report FILE`, **When** the run ends, **Then** FILE holds
   one JSON document with a version, the exit, the violations with their
   suggestions, and the receipt.

### Edge Cases

- **The report or receipt path is somewhere the child may write**: `run`
  refuses before starting the command (exit 125): a child could plant a
  link there that turns procage's write into a write to another file of
  the user. The file is opened before the command starts, never following
  a link, and written after it ends.
- **The policy file is somewhere the child may write**: the run goes
  ahead, but the summary and the report warn that the command could
  change its own next policy.
- **A path that is not UTF-8**: taken byte-exact from the arguments; in
  JSON output it is written as the policy format writes paths.
- **Child-controlled text in the summary** (paths, process names in
  violations): control characters are escaped before reaching the
  terminal, so a child cannot forge or hide lines of the summary.
- **No command after `--`**, or an unknown flag: usage error, exit 2 for
  the analysis subcommands and 125 for `run`.
- **The command is not found or not executable**: 127 or 126, as a shell
  reports it.
- **The command exits with status 125–127 itself**: passed through; the
  report says whether the command ran, so a script that must tell them
  apart reads it.
- **`--allow-host` without a proxy network setting**: refused with the
  setting to add (exit 125).
- **A policy file larger than 1 MiB**: refused (exit 2 or 125); policies
  are small.
- **Inside another sandbox** (an agent's own): `run` fails with the
  library's error for an already-sandboxed parent (exit 125); `check`
  without `--target` says the host cannot cage.
- **Violation reporting unavailable** on this host: the run goes ahead,
  and the summary states the coverage the receipt records.
- **The terminal**: the command gets one only if the policy's terminal
  setting asks for it, as in the library.
- **A newer policy version** than this build reads: refused, naming the
  version, as the library does.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: A crate `procage-cli` MUST provide a binary `procage` with
  the subcommands `check`, `run`, `explain`, `diff`, `lower`, `schema` and
  `preset`, plus `help` and `--version`, on macOS and Linux.
- **FR-002**: `run` MUST cage the command through the library's public
  API in its own process (spawn, not a helper), pass the child's standard
  input, output and error through, and exit with the child's status as
  specified (passthrough, 128 + signal, 125, 126, 127).
- **FR-003**: `run` MUST take the policy from `-p FILE` or `--preset
  NAME@VERSION --workspace DIR`, MUST bind grants with `--grant
  NAME=PATH`, and MAY add rules with `--read`, `--write` and
  `--allow-host`; every addition MUST appear in the summary, the effective
  policy (`--dry-run`) and the receipt's policy digest.
- **FR-004**: `run` MUST apply no relaxation and accept no approximation
  that is not named on the command line (`--relax`, `--accept`); a policy
  with any other gap MUST NOT run.
- **FR-005**: `run` MUST report violations by default (off with
  `--no-violations`) and, after exit, print each violation with the
  library's suggestion, marking weakening suggestions; it MUST NOT change
  any policy file.
- **FR-006**: `run` MUST write the receipt with `--receipt FILE` and the
  JSON report with `--report FILE`, opening each before the command
  starts without following a link, and MUST refuse a path the policy lets
  the child write.
- **FR-007**: On `SIGINT`, `SIGTERM` and `SIGHUP`, `run` MUST pass the
  signal to the command, end every process of the run, write the receipt
  and report, and exit as specified.
- **FR-008**: `check` MUST read the document with the library's reader,
  lower it for the host (or `--target`), list every gap with the
  `--relax`/`--accept` argument that accepts it and what lifts it, and exit
  0, 1 or 2 as specified.
- **FR-009**: `explain` MUST answer read, write and exec questions with
  the deciding rule and remedy, resolving the path as a spawn would on the
  host, or taking it as written with `--target`; exit 0 allowed, 1 denied,
  2 error or not modelled.
- **FR-010**: `diff` MUST list what each policy allows that the other
  does not, per target, and exit 0 or 1.
- **FR-011**: `lower` MUST print the Seatbelt profile or the Linux plan
  for a target; its output is diagnostic.
- **FR-012**: `check`, `explain` and `diff` MUST offer `--json`: one
  versioned JSON document on standard output.
- **FR-013**: `preset` MUST list the presets and versions, and print one
  as policy JSON for a workspace.
- **FR-014**: A hand-written JSON Schema (2020-12) MUST describe every
  policy version the reader accepts; tests MUST show that every policy the
  library writes validates and every fixture the schema rejects the
  reader refuses; `procage schema` MUST print it and the documentation site
  MUST publish it at a stable address per format version (the site is
  rebuilt with each release; a test keeps its copy identical to the
  crate's).
- **FR-015**: The policy reader MUST accept an optional top-level
  `"$schema"` string and ignore it; the writer MUST NOT emit it.
- **FR-016**: The command MUST read no configuration file and no
  environment variable that changes a policy or an option.
- **FR-017**: Human output MUST escape control characters in any text
  that comes from the child.
- **FR-018**: The command MUST add no crate to the published dependency
  graph beyond the library's own graph and `serde_json`. *(Amended in the
  plan: it names `libc` directly, a crate the library already depends on,
  for `O_NOFOLLOW` and for passing signals on; the graph is unchanged.)*
- **FR-019**: The README, the site and the release workflow MUST describe
  the command as optional and keep the statement that the library needs
  no helper binary; the release MUST publish `procage-cli` with the
  library.

### Key Entities

- **Run report**: one JSON document per run: its own version, whether the
  command started, the exit, the violations with their suggestions, a
  warning when the policy file was writable by the child, and the
  receipt.
- **Policy schema**: the JSON Schema of each accepted policy version and
  one that accepts any of them, published with each release.
- **Effective policy**: the policy a run uses after the command-line
  additions; what the receipt's digest names.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): run MUST open the receipt and report files before the command starts, with mode 0600 and without following a symbolic link, MUST keep them closed to the child, and MUST refuse (exit 125) a path the policy lets the child write.
  - Mitigates: `threat.report-path-redirect` via `mitigation.report-open-first`
  - Given a policy that lets the child write DIR, when run is called with --report DIR/r.json, then nothing runs and the exit status is 125
  - Given an existing symbolic link at the report path pointing to another file, when run is called, then it is refused and the link target is unchanged
  - Given a command that replaces the report path with a link during the run, when the run ends, then the report is in the file opened at start and the link target is unchanged
- **SR-002** (P1): run MUST NOT apply a relaxation or accept an approximation that is not named with --relax or --accept, and every rule added by --read, --write, --grant or --allow-host MUST appear in the summary, the report and --dry-run output, and in the policy whose digest the receipt holds.
  - Mitigates: `threat.silent-weakening` via `mitigation.named-consent-only`
  - Given a policy with a gap on this host, when run is called without --relax, then nothing runs, exit 125, and the gap with its accepting argument is listed
  - Given --write /tmp/x on a policy file, when run --dry-run is called and then run, then the printed policy holds the rule, the summary lists it, and the receipt digest equals the digest of the printed policy with the relaxations the report lists (none unless named with --relax) applied
- **SR-003** (P1): Human output MUST escape control characters in every child-chosen text (paths, process names, operations) before writing it to the terminal.
  - Mitigates: `threat.terminal-escape` via `mitigation.escape-child-text`
  - Given a caged command that is denied a path containing ESC [2K and a carriage return, when the summary is printed, then the bytes appear escaped and no line of the summary is overwritten
- **SR-004** (P2): run MUST print suggestions without applying them, mark each weakening suggestion, and MUST NOT write any policy file.
  - Mitigates: `threat.suggestion-bait` via `mitigation.suggest-show-only`
  - Given a run denied by a protect rule and by a missing grant, when the summary is printed, then both suggestions appear, the protect one marked as weakening, and the policy file is byte-identical
- **SR-005** (P2): run MUST warn in the summary and set policy_writable_by_child in the report when the policy lets the child write the policy file.
  - Mitigates: `threat.policy-self-widening` via `mitigation.writable-policy-warning`
  - Given a policy file inside the workspace agent_workspace makes writable, when run is called, then the warning is printed and the report field is true
- **SR-006** (P1): The command MUST NOT read any configuration file or environment variable that changes a policy or an option.
  - Mitigates: `threat.ambient-config` via `mitigation.explicit-inputs`
  - Given procage-like files in the working directory and home and environment variables named PROCAGE_*, when run --dry-run is called, then the effective policy is identical to the one without them
- **SR-007** (P1): Exit codes MUST follow the published table: run passes the command's status through, 128+N for signal N, 125 when the command was not started under the cage, 126 and 127 for not executable and not found; check, explain and diff return 0, 1 or 2; a refused cage MUST never exit 0.
  - Mitigates: `threat.exit-confusion` via `mitigation.exit-table`
  - Given commands exiting 0, 1, 3, 125 and 255 and one killed by SIGTERM, when each is run, then procage exits 0, 1, 3, 125, 255 and 143, and the report's started field is true for all
  - Given a gap, a missing program and a non-executable file, when run is called, then the exit statuses are 125, 127 and 126 and started is false
- **SR-008** (P2): On SIGINT, SIGTERM or SIGHUP run MUST pass the signal to the command, end every process of the run, write the receipt and report, and exit as specified.
  - Mitigates: `threat.run-outlives-interrupt`, `threat.signal-mask-leaks` via `mitigation.forward-and-end`
  - Given a command that forks a descendant ignoring SIGINT, when run receives SIGINT, then no process of the run remains, the receipt is written and the exit status is 130
  - Given a caged command that traps SIGTERM and exits 7, when procage receives SIGTERM once, then the command's trap runs and procage exits 7
  - Given a caged command that ignores SIGINT, when procage receives SIGINT twice, then the run ends after the second and procage exits 130
- **SR-009** (P2): The schema MUST accept every policy the library writes and every version the reader accepts, every invalid fixture MUST be refused by both, the command MUST validate only with the reader, and the reader MUST accept only a string $schema key in addition to the format's fields, ignore its value and never emit it.
  - Mitigates: `threat.schema-drift`, `threat.schema-key-loophole` via `mitigation.schema-two-way-tests`
  - Given every preset version, the fixtures and generated policies, when they are validated against the schema, then all pass
  - Given invalid fixtures (unknown field, version 0 and 99, relative path), when they are validated and read, then both refuse them
  - Given a policy with $schema set to a number or with a second unknown key, when it is read, then it is refused; with a string $schema it is read and written back without it
- **SR-010** (P1): The procage-cli crate MUST add no crate to the published dependency graph beyond the procage library's own graph and serde_json; the schema validator MUST be a dev-dependency only.
  - Mitigates: `threat.new-dependency` via `mitigation.std-only`
  - Given the published dependency graph of procage-cli, when the dependency gate runs, then every crate in it is procage, a crate of procage's own normal graph, or serde_json
- **SR-011** (P1): The release workflow MUST publish procage-cli together with the library; the first publish MUST use a token scoped to that crate that is revoked once Trusted Publishing is configured; the docs MUST name the exact install command.
  - Mitigates: `threat.crate-name-squat`, `threat.first-publish-token` via `mitigation.reserve-and-scope`
  - Given the first release with the command, when it is published, then procage-cli exists on crates.io from this repository, the token is revoked, and later releases publish it through Trusted Publishing
- **SR-012** (P3): The command MUST refuse a policy document larger than 1 MiB without reading further.
  - Mitigates: `threat.oversized-input` via `mitigation.input-cap`
  - Given an endless stream on standard input, when check - is called, then it fails with exit 2 after reading at most 1 MiB
- **SR-013** (P2): No code path of the library or the bindings MUST start, look up or require the procage binary, and the README and the site MUST describe it as optional while keeping the no-helper-binary claim.
  - Mitigates: `threat.helper-claim-erodes` via `mitigation.no-library-dependency`
  - Given the library and bindings sources, when they are searched for spawning or locating procage, then nothing is found, and the library's tests pass with the binary absent
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A user tries a preset on a command with one line and no
  code; before this change it needed a program.
- **SC-002**: `procage run` adds no more than 5 ms (median, 100 runs of
  `/usr/bin/true` with a cached profile) over the same spawn from a Rust
  caller, violations off.
- **SC-003**: 100% of presets (every version) and valid fixtures validate
  against the published schema; 100% of the invalid fixtures are refused
  by both the schema and the reader.
- **SC-004**: Exit codes match the table for every case in the tests
  (child codes 0–255, signals, gaps, not found, not executable).
- **SC-005**: The binary adds no crate to the published dependency graph
  beyond the library and `serde_json`, checked by the dependency gate.
- **SC-006**: `check` answers in under 100 ms for any preset on either
  system.

## Assumptions

- The library's public API is enough: the command uses `Cage::new`,
  `Cage::fit`, `spawn`, `explain`, `diff`, `lower`, `suggest` and receipts
  as any caller does; a gap found while building it is a library change
  with its own record.
- The run report and the analysis outputs are new, versioned formats of
  the command; the receipt keeps its own format.
- A later change may move the proxy allowlist into the policy (a new
  format version); `--allow-host` then composes into the policy, and the
  schema gains that version.
- Publishing a new crate's first version needs an API token (Trusted
  Publishing is set per existing crate); the token is scoped to that one
  crate and revoked once Trusted Publishing is configured.

## Amendment 2026-12-19: the library's lift

The command computed "tier T1 with `--accept spawn-snapshot`" itself (a
`tier1_accept` list in its JSON) because the library's lift did not know
it. The library now does (`Lift::tier1_with_snapshot`, spec 032's
amendment of the same date): the command prints the library's lift, with
the spawn snapshot named by its argument, and its JSON lift is
`{"tier1", "tier1_with_snapshot", "landlock_abi"}`; `tier1_accept` is
gone (an unreleased format, so its version stays 1).
