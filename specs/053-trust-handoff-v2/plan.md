# Implementation Plan: Trust-handoff lists version 2

**Branch**: `053-trust-handoff-v2` (planning directory; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

List version 2 of `trust-handoff` is data plus two small rules. The data
grows in `procage_policy::presets` (new names in any directory, new home
paths, and the git structure: the `.git` entry, the containers of nested
git directories, and their control files). macOS emits them in the class's
existing rules; the `.git` entry and the containers are denied as entries
(no create, rename or removal), the control files as subtrees. Linux T1's
spawn walk learns git's structure (pin the containers and nested git
directories, make their control files read-only); T2 already refuses every
writable workspace through `.git`. The handoff audit recognises a git
directory by layout and watches its control files. No new type, no new
crate, no receipt field.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024)
**Primary Dependencies**: none added
**Storage**: N/A
**Testing**: `cargo test -p procage-policy` (lists, fixtures, docs table), escape suites (`escape_macos`, `escape_linux` on T1 and T2 in Docker), `audit` tests, `tests/threat_model.rs`
**Target Platform**: macOS 26.6 and 27.x (arm64; measured on 27.2.1), Linux ≥ 5.13 (T1, T2)
**Project Type**: library (+ Python and Node.js bindings; no binding API change)
**Performance Goals**: SC-004 cached spawn ±5 %; SC-005 audit walk ≤ +10 %
**Constraints**: constitution I (fail closed), III (kernel is the oracle), VII (presets frozen: a tightening only)
**Scale/Scope**: `presets.rs`, `lower/macos.rs`, `explain/linux.rs`, `linux/classes.rs`, `audit.rs`, tests, docs

## Constitution Check

| Principle | How this plan holds it |
|---|---|
| I Fail closed | Every addition is a deny; T2 keeps refusing write rules that reach the class (unchanged gap); T1's spawn-snapshot approximation stays accepted by name only. Nothing loosens. |
| II Types over strings | Entries stay `&str` constants compiled through `Glob` (literal names escaped; the git-structure patterns are reviewed globs); paths byte-exact in the audit. The class remains waivable only by name. |
| III Kernel is the oracle | Every route of stories 1–3 is a caged canary on macOS and on Linux T1/T2, with controls (commits, writes beside the entries, the waived class). Measurements in research.md carry date and build. |
| IV Syscalls between fork and exec | No child-side code changes; mounts are planned in the parent as today. |
| V Hygiene | Unchanged. |
| VI Private interfaces | Unchanged. |
| VII Library, not a harness | The audit reports, the harness decides; host git settings are documented as the harness's. Presets keep their versions: a tightening of every policy, recorded in the changelog with a migration note. |

Gaps that remain, stated: Linux T1 covers what exists at spawn only (the
class's existing approximation); a `.git` symbolic link that exists at
spawn cannot be made read-only on Linux (a mount follows the link): its
change is reported by the audit (decision P6).

## Decisions (implementation)

- **P1 Data layout.** `HANDOFF_ANYWHERE` (names in any directory) and
  `HANDOFF_HOME` (paths in every home) grow in place: version 2 is one list,
  not a v1 list plus a v2 list, because no policy can select version 1. Two
  new constants carry the git structure as glob text relative to any
  directory: `HANDOFF_GIT_ENTRIES` (`.git`, `.git/modules`,
  `.git/modules/*`, `.git/modules/**/modules/*`, `.git/worktrees`,
  `.git/worktrees/*`: denied as entries) and `HANDOFF_GIT_CONTROL`
  (`config`, `config.worktree`, `commondir`, `hooks` below
  `.git/modules/**/` and `.git/worktrees/*/`: denied as subtrees).
  `.git/commondir` and `.git/config.worktree` are plain names in
  `HANDOFF_ANYWHERE`. `presets::git_dir()` is replaced by
  `presets::git_entries()`.
- **P2 Containers are entries, not names (research R2).** A rename carries
  the names inside it unchecked, so denying `config` below
  `.git/modules/<x>/` alone is beaten by swapping `<x>` for a directory
  prepared elsewhere. The containers and the git directories they hold are
  therefore denied as entries (create, rename, removal, attributes), like
  `.git`. Objects, refs, logs, the index and `HEAD` inside them stay
  writable (research R3). A submodule whose name holds a slash
  (`.git/modules/a/b`) is protected at `a` only; swapping `b` changes its
  `config`, which the audit reports.
- **P3 macOS rules.** The class emits `deny file-write*` on the case-folded
  subtree patterns (version-1 names, the new names, the home paths and
  `HANDOFF_GIT_CONTROL`) and `deny file-write*` on the case-folded entry
  patterns of `HANDOFF_GIT_ENTRIES`. The entry rule replaces the version-1
  `file-write-unlink` rule on `.git`; it now also refuses creating `.git` in
  any form (research R2). A branch or tag of a submodule named `config`,
  `hooks`, `commondir` or `config.worktree` matches the control-file
  patterns and cannot be updated in a cage; stated in the docs (rare, and a
  deny, not an escape).
  The patterns of each rule are joined into alternations
  (`^/(.*/)?(a|b|…)(/.*)?$`) of at most 960 bytes: libsandbox refuses a
  regex string over 1024 bytes, and one filter per pattern made a new
  policy's compile 13 → 32 ms; grouped it is 13.4–15.2 ms (research R7).
- **P4 Linux T1 walk.** The walk keeps its names and gains git's structure:
  in a `.git` directory, `config`, `config.worktree`, `commondir` and `hooks`
  become read-only; `modules` and `worktrees` are pinned; every directory
  below them that is not inside a nested git directory's data is pinned,
  and a directory holding a `HEAD` file is a nested git directory whose
  control files become read-only. `objects` stays unwalked. A `.git` file
  stays read-only as in version 1.
- **P5 Linux T2.** Unchanged: `/**/.git` already reaches every writable
  tree, so a write rule is refused unless the class is waived. The home
  entries extend the patterns, so a write rule on `~/.config` reaches the
  class (FR-010).
- **P6 `.git` symbolic link on Linux.** Not coverable by a mount (it is
  followed). The audit lists a created or retargeted link; documented in
  the threat model.
- **P7 Linux explain.** `class_covers` on T1 also answers for the
  git-structure patterns under a writable tree, so `explain` agrees with the
  T1 walk.
- **P8 Audit layout check.** During the snapshot walk an entry named `HEAD`
  that is a regular file marks its parent as a git directory when the
  parent also holds `objects` and `refs` directories, or a `commondir`
  file (two or three `lstat` calls, only for files named `HEAD`). `.git`
  directories are git directories by name, as before. After the walk the
  control files of every git directory (`config`, `config.worktree`,
  `commondir`, the entries of `hooks`) are recorded like handoff files; a
  `.git` regular file is recorded too. A new git directory is
  `HandoffKind::Repository`; changed control files are `Created` or
  `Modified`. No link is followed (`lstat`), the walk's device and limit
  are unchanged, an unreadable `hooks` marks the result incomplete.
- **P9 Docs table test.** `site/content/docs/hard-deny.md` gains one table
  for list version 2 (entry, tool, source, program-starting key). A test in
  `procage-policy` reads the table and compares its backticked entries with
  the compiled lists in both directions.
- **P10 Fixtures.** The preset fixtures are regenerated; their diff holds
  only trust-handoff denies (checked by review and by the fixture test's
  line diff).
- **P11 No list-version API.** The release names the version; the docs
  map releases to list versions (spec decision).
- **P12 Home entries, not home directories.** A home directory that also
  holds packages, sessions or logs is named by its program-starting files
  and directories (FR-005): the link check walks the class's home paths on
  every spawn, and whole directories made a cached spawn 2.9 → 18 ms
  (research R7).

## Project Structure

```text
crates/procage-policy/src/presets.rs        lists, git_entries(), git patterns
crates/procage-policy/src/lower/macos.rs    class rules
crates/procage-policy/src/explain/linux.rs  T1 coverage of the git structure
crates/procage-policy/tests/presets.rs      pinned lists, docs table test, fixtures
crates/procage/src/linux/classes.rs         T1 walk
crates/procage/src/audit.rs                 layout check, control files
crates/procage/tests/escape_macos.rs        canaries R-39, R-40, R-07 v2
crates/procage/tests/escape_linux.rs        canaries T1, T2
crates/procage/tests/audit.rs               audit cases
crates/procage/THREAT_MODEL.md, tests/threat_model.rs
site/content/docs/{hard-deny,audits,threat-model}.md, README.md, CHANGELOG.md
```

## Verification

- Policy: list pins, docs-table test, fixture diff, explain T1 tests.
- macOS: canaries for every route of story 1 (file, link, directory,
  rename, hard link into `.git`; control files; the container swap), story 2
  (every new entry, case variants, home entries), controls (commit,
  checkout, submodule commit, sibling names, `AGENTS.md`, `package.json`,
  `.venv/bin/python`), the waived class (`git init`), and a host `git
  status` after the attempts with a `core.fsmonitor` canary that must not
  run.
- Linux T1/T2: the same canaries where the tier applies; T1 writes to
  existing control files fail, the container swap fails with `EBUSY`; T2
  refuses the cage.
- Audit: layout dirs, bare repository control files, `objects` without
  `HEAD`, a link to a git dir, a newline in a name, the walk limit.
- Performance: spawn benchmark (cached) and the audit walk on the
  benchmark tree before and after.
