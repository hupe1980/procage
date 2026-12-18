# Tasks: Trust-handoff lists version 2

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [threat-model.yaml](threat-model.yaml)

Tests are part of each story: the constitution (III) requires a caged test
for every enforcement claim, and every SR has acceptance scenarios.

## Phase 1: Setup

- [X] T001 Confirm the baseline is green: `cargo test -p procage-policy` and `cargo test -p procage --test escape_macos r07` — crates/procage-policy, crates/procage

## Phase 2: Foundational (blocks every story)

- [X] T002 [SR-003] [SR-004] Grow `HANDOFF_ANYWHERE` and `HANDOFF_HOME` to list version 2 (research R5 entries, each with a one-line source comment); add `HANDOFF_GIT_ENTRIES` and `HANDOFF_GIT_CONTROL`; replace `git_dir()` by `git_entries()`; `patterns(TrustHandoff)` adds the control subtrees; module docs name list version 2 — crates/procage-policy/src/presets.rs
- [X] T003 [SR-001] [SR-002] [SR-008] [SR-014] macOS lowering: `deny file-write*` on the case-folded entry patterns of `git_entries()` replaces the `file-write-unlink` rule on `.git` — crates/procage-policy/src/lower/macos.rs
- [X] T004 [SR-009] [SR-011] Policy tests: the waived policy differs from the unwaived one only by the class's denies; pinned list sizes and contents, Linux class paths, fixtures regenerated (diff only trust-handoff denies), profile limits for every preset — crates/procage-policy/tests/presets.rs, crates/procage-policy/tests/fixtures/presets

**Checkpoint**: the lists compile into every profile.

## Phase 3: User Story 1 — Git metadata cannot be redirected (P1)

- [X] T005 [SR-001] [SR-002] [SR-005] [SR-014] [US1] Linux T1 walk: in a `.git`, cover `config`, `config.worktree`, `commondir`, `hooks` read-only; pin `modules`, `worktrees` and the directories below them outside a nested git directory's data; a directory with `HEAD` below them is a nested git directory (its control files read-only); unit test — crates/procage/src/linux/classes.rs
- [X] T006 [SR-005] [US1] Linux explain on T1 answers for the git-structure patterns under a writable tree; test — crates/procage-policy/src/explain/linux.rs, crates/procage-policy/tests/explain.rs
- [X] T007 [P] [SR-001] [SR-002] [SR-008] [SR-012] [SR-014] [US1] macOS canaries `r39_*`: `sub/.git` as file, symbolic link, directory, rename and hard link into the name, `sub/.GIT`; rewriting an existing `.git` file; control files of `.git`, a submodule and a worktree; the container swap (rename aside, rename in); controls: commit and checkout in the repository, the submodule and the worktree, objects written; the waived class runs `git init`; after the attempts a host `git status` in each prepared directory never runs the `core.fsmonitor` canary — crates/procage/tests/escape_macos.rs
- [X] T008 [P] [SR-001] [SR-002] [SR-005] [SR-012] [SR-014] [US1] Linux canaries `r39_*`: T1 — writes to existing control files and the existing `.git` file fail, the container rename fails, objects are written; T2 — a write rule on the workspace is refused with the `trust-handoff` gap and works with the class waived — crates/procage/tests/escape_linux.rs

## Phase 4: User Story 2 — Hook managers and tool configuration (P1)

- [X] T009 [P] [SR-003] [SR-004] [SR-008] [SR-010] [SR-012] [US2] macOS canary `r07_list_v2_*`: every new name in a writable workspace and every new home path in a writable home is refused; case variants `.HUSKY/pre-commit`, `.Zed/settings.json`; controls `husky.md`, `zed-notes.txt`, `AGENTS.md`, `package.json`, `.venv/bin/python` written — crates/procage/tests/escape_macos.rs
- [X] T010 [P] [SR-003] [SR-004] [SR-010] [SR-012] [US2] Linux canary on T1: the same entries existing at spawn are read-only, controls written; T2 refuses a write rule on `~/.config` — crates/procage/tests/escape_linux.rs

## Phase 5: User Story 3 — The audit shows git directories (P2)

- [X] T011 [SR-006] [SR-007] [US3] Audit layout check: `HEAD` file plus `objects` and `refs` directories or a `commondir` file marks a git directory; control files of every git directory and `.git` regular files recorded; `HandoffKind::Repository` doc updated; unit tests (layout, `objects` without `HEAD`, link not entered, newline name, limit) — crates/procage/src/audit.rs
- [X] T012 [P] [SR-006] [SR-012] [US3] Caged audit tests: `vendor/x` created with git's layout is listed; a bare repository's changed `config` and new `hooks/post-checkout` are listed; on macOS and on Linux T1 and T2 — crates/procage/tests/audit.rs

## Phase 6: User Story 4 — Docs (P2)

- [X] T013 [SR-012] [SR-013] [US4] THREAT_MODEL.md: R-39 (redirected git metadata, mitigate) and R-40 (repository-shaped directories, detect) with canaries; R-07 names list version 2 and the harness responsibilities; `PUBLISHED` and the checks in tests/threat_model.rs — crates/procage/THREAT_MODEL.md, crates/procage/tests/threat_model.rs
- [X] T014 [SR-004] [SR-011] [US4] hard-deny.md: list version 2 table (entry, tool, source, key), the operations that need the waiver (`git worktree add`), `HUSKY=0`, the submodule-ref caveat, T2 reach of `~/.config`; table test against the compiled lists — site/content/docs/hard-deny.md, crates/procage-policy/tests/presets.rs
- [X] T015 [P] [SR-013] [US4] audits.md, threat-model.md (site), README.md: git directories by layout, harness responsibilities (`safe.bareRepository=explicit`, `core.fsmonitor` off) — site/content/docs/audits.md, site/content/docs/threat-model.md, README.md
- [X] T016 [SR-011] [US4] CHANGELOG `## [Unreleased]` Security entry and migration note — CHANGELOG.md

## Phase 7: Polish

- [X] T017 [SR-011] Performance: cached spawn benchmark and audit walk before and after; record in research.md — specs/053-trust-handoff-v2/research.md
- [X] T018 `just ci`, macOS escape suite, Linux T1 and T2 suites in Docker — repository
- [X] T019 Spec status Implemented, tasks ticked — specs/053-trust-handoff-v2/spec.md

## Dependencies

T002 → T003 → T004; T002 → T005, T006, T011; T003 → T007, T009; T005 → T008, T010; T011 → T012; T013–T016 after the stories; T017–T019 last.
