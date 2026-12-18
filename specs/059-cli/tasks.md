# Tasks: the `procage` command and the policy JSON Schema

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/cli.md](contracts/cli.md), [quickstart.md](quickstart.md)

Tests are part of each story: the constitution (III) requires a caged
test for every enforcement claim, so `run` is tested with caged children
on macOS and on the Linux T1 and T2 lanes. The integration tests run the
built binary (`CARGO_BIN_EXE_procage`).

## Phase 1: Setup

- [x] T001 [SR-010] Crate `procage-cli` in the workspace: bin `procage`, deps `procage`, `serde_json`, `libc` (unix), dev-dep `boon`; `include` = src, schema, README, licenses; lints as `procage` (`unsafe_code` denied, allowed in `sys` only) — Cargo.toml, crates/procage-cli/Cargo.toml
- [x] T002 Amend the constitution (2.5.0, principle IV names the command's `sys` module) — .specify/memory/constitution.md

## Phase 2: Foundational (blocks every story)

- [x] T003 [SR-006] [SR-007] The argument parser over `OsString` (flags in any order, `--flag=value`, `--`, `-h`/`--help`), typed values (targets, relaxations, constructs, grants), usage errors naming the flag; no environment or file read anywhere — crates/procage-cli/src/args.rs
- [x] T004 [SR-012] [SR-009] Policy sources: file or `-` read up to 1 MiB (refused beyond), read with the library's reader only, `validate()`; presets `NAME@V` (version required) with `--workspace` resolved — crates/procage-cli/src/source.rs
- [x] T005 [SR-003] Output helpers: control-character escaping, the policy format's path repr in JSON, broken-pipe-safe printing, error printing with `hint` — crates/procage-cli/src/out.rs
- [x] T006 [SR-002] Targets and gaps: host target (probe), `fit_pure`, the `--relax`/`--accept` arguments that accept each gap, lift on Linux targets — crates/procage-cli/src/target.rs
- [x] T007 [SR-007] `main`: dispatch, the exit-code table, `--version`, top-level and per-subcommand help (hand-written) — crates/procage-cli/src/main.rs, crates/procage-cli/src/help.rs

## Phase 3: User Story 1 — Try a policy on a command (P1) 🎯 MVP

- [x] T008 [SR-008] Signals: a `sigaction` handler for `SIGINT`/`SIGTERM`/`SIGHUP` that writes to a pipe (no mask blocked), one reader thread, `kill` to the run's group; `SAFETY:` comments — crates/procage-cli/src/sys.rs
- [x] T009 [SR-002] [SR-004] [SR-005] [SR-007] [US1] `run`: effective policy and additions, `--dry-run`, `Cage::fit` with `--relax`/`--accept` only, spawn with grants and `-C`, error-to-exit mapping (125/126/127), wait loop with forwarding, end of run, violations with suggestions (weakening marked), writable-policy warning, summary — crates/procage-cli/src/run.rs
- [x] T010 [SR-001] [US1] Report and receipt files: refused when the cage lets the child write them, opened before the spawn with `O_NOFOLLOW`, mode 0600, regular files only, written after the run — crates/procage-cli/src/run.rs
- [x] T011 [SR-001] [SR-002] [SR-003] [SR-004] [SR-005] [SR-007] [SR-008] [US1] Caged tests: exit codes 0, 1, 3, 125, 255 passed through and `started` true; SIGTERM-killed 143; gap 125, missing 127, not executable 126 with `started` false; `--write` in summary, dry-run and receipt digest; report path writable by the child refused; a link at the report path refused, its target unchanged; a link planted during the run does not redirect the write; files mode 0600; a denied path with ESC and CR escaped (macOS); a weakening suggestion marked and the policy file unchanged (macOS); writable-policy warning; SIGINT with a descendant ignoring it: exit 130, nothing left, receipt written; the forwarded signal reaches the command — crates/procage-cli/tests/run.rs

## Phase 4: User Story 2 — Check a policy before using it (P1)

- [x] T012 [US2] `check`: host (`Cage::fit`) or `--target` (`fit_pure`), relaxed and remaining gaps with their arguments and lift, host refusals with hint, `--json` (v1) — crates/procage-cli/src/check.rs
- [x] T013 [SR-007] [SR-012] [US2] Tests: a valid policy (0), unknown field and version 1 with place (2), a protect rule on `linux-t2` (1, `--relax leave-out-protect`, lift T1), with the relaxation (0), `--json` shape, an endless stdin refused after 1 MiB (2), `check` under 100 ms for each preset — crates/procage-cli/tests/cli.rs

## Phase 5: User Story 3 — Ask why, and what a change allows (P2)

- [x] T014 [US3] `explain` (host via the cage, `--target` via `Explainer` with the canonical path), `diff` (per target, default targets skipping those that do not lower), `lower` (profile or plan), each with `--json` where specified — crates/procage-cli/src/{explain.rs,diff.rs,lower.rs}
- [x] T015 [SR-007] [US3] Tests: explain allowed (0), denied by a hard-deny class with its remedy (1), not modelled is impossible from the grammar; diff equal (0), loosened (1) with direction, skipped targets listed; lower macOS prints `(version 1)`, Linux prints the plan — crates/procage-cli/tests/cli.rs

## Phase 6: User Story 4 — An editor checks a policy as it is written (P2)

- [x] T016 [SR-009] The schema: `policy-v2.json` and the umbrella `policy.json` (2020-12, `$id` on the site); `procage schema [N]` prints the bundled umbrella or one version — crates/procage-cli/schema/*.json, crates/procage-cli/src/schema.rs
- [x] T017 [SR-009] Two-way tests: every preset (all versions), every reference policy, mutated documents the reader accepts and the valid fixtures validate; the invalid fixtures (unknown field, version 0, 1 and 99, relative path, `$schema` number, empty allowlist) fail in both; schema properties equal the writer's keys; every version the reader accepts has a schema; the printed bundle validates offline; the site copies are identical — crates/procage-cli/tests/schema.rs, crates/procage-cli/tests/fixtures/**, site/static/schema/*.json
- [x] T018 [US4] `preset`: list names and versions; print one as policy JSON — crates/procage-cli/src/preset.rs

## Phase 7: User Story 5 — Cage a command from any language (P3)

- [x] T019 [US5] Test: a shell script runs a command through `procage run --report`, branches on the status and reads the report; stdin, stdout and stderr are the script's — crates/procage-cli/tests/run.rs

## Phase 8: Polish and cross-cutting

- [x] T020 [SR-003] [SR-007] Golden help texts for `procage --help` and each subcommand; unit tests for escaping and the parser (non-UTF-8 path byte-exact) — crates/procage-cli/tests/golden/*, crates/procage-cli/src/{args.rs,out.rs}
- [x] T021 [SR-006] Test: files named like settings in the working directory and HOME, and `PROCAGE_*` variables, leave `--dry-run` output unchanged — crates/procage-cli/tests/cli.rs
- [x] T022 [SR-013] Test: no library or binding source spawns or looks up a `procage` binary — crates/procage-cli/tests/cli.rs
- [x] T023 [SR-010] Dependency gate: the normal graph of `procage-cli` is procage's plus `serde_json`; `boon` dev only — justfile (`features` recipe)
- [x] T024 [SR-011] Release: publish `procage-cli` after `procage` (first publish with a crate-scoped token, revoked once Trusted Publishing is set; documented in the workflow) — .github/workflows/release.yml
- [x] T025 CI and justfile: `procage-cli` tests on the macOS and Linux lanes and in `just linux`/`just linux-t1`; `package-docs` packages the crate — .github/workflows/ci.yml, justfile
- [x] T026 [SR-013] [SR-011] Docs: site page `docs/cli.md` + nav, the schema under `site/static/schema/`, README section (optional; no helper binary), crate README with `cargo install procage-cli`, CHANGELOG (Unreleased) — site/**, README.md, crates/procage-cli/README.md, CHANGELOG.md
- [x] T027 Quickstart results of the day and SC-002 overhead measurement — specs/059-cli/quickstart.md

## Dependencies

T001 → T003–T007 → stories. US1 (T008–T011) first (MVP); US2–US4 independent
after Phase 2; US5 after US1; Phase 8 last.
