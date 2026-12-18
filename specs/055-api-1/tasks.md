# Tasks: The API that 1.0 freezes

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/api.md](contracts/api.md), [quickstart.md](quickstart.md)

Tests are part of each story: the constitution (III) requires a caged test
for every enforcement claim, and every SR has acceptance scenarios. The
change is one hard cut: the crates, tests, benches, examples, fuzz
targets and both bindings move together.

## Phase 1: Setup

- [x] T001 Record the baseline: `just bench -- --quick` numbers and load average, and the 0.8 parser's vectors copied as a frozen test oracle — crates/procage/benches, crates/procage-proxy/tests/support/host_v08.rs

## Phase 2: Foundational (blocks every story)

- [x] T002 [SR-005] Move the host parser, `Allowlist` and `is_public` into `procage_policy::net` on `core::net` (no new dependency); `Allowlist` keeps ordered entries, gains `PartialEq`, `Eq`, `Hash`, `entries()`, canonical `Display` and serde as strings read through `new`; root re-exports `Allowlist`, `AllowlistError` — crates/procage-policy/src/net.rs, crates/procage-policy/src/lib.rs
- [x] T003 [SR-005] `procage-proxy` uses and re-exports the policy crate's parser; its own `host.rs`, `allow.rs`, `addr.rs` are deleted; the fuzz target `host` stays in the proxy crate's fuzz package (through the re-export); a differential test runs the frozen 0.8 parser against the moved one (default 200,000 random inputs, `PROCAGE_DIFF_INPUTS` for 10 million) and its vectors — crates/procage-proxy/{Cargo.toml,src/lib.rs,src/http.rs,src/socks.rs,tests/parser_differential.rs}
- [x] T004 [SR-004] [SR-011] `Policy::workdir`, `Network::Proxy(Allowlist)`, `PolicyError::Workdir` (validate), `EmptyProxy` removed; presets set `workdir`; lowering for both targets (macOS both proxy parameters; Linux ports 3128/1080 as constants); `FsRule::tree`/`file`; feature `std` with `AbsPath: TryFrom<&Path | PathBuf>` — crates/procage-policy/src/{policy.rs,presets.rs,path.rs,linux.rs,lower/*.rs}, Cargo.toml
- [x] T005 [SR-004] Format version 2 only; version 1 refused naming version 2 and the format reference; `$schema` accepted, ignored, never written; tests for each, and the presets' JSON forms at version 2 — crates/procage-policy/src/format.rs, crates/procage-policy/tests/format.rs
- [x] T006 Non-exhaustive audit of the policy crate's public enums (plan §8), closed ones documented; `LowerError` alternate form (one gap or error per line) — crates/procage-policy/src/**
- [x] T007 [SR-009] Root errors `CageError`, `SpawnError`, `Unsupported`, `GrantError`, `Step` (union, non-exhaustive, `NoRuntime` without `cfg`), `hint()`, `{}` and `{:#}`; snapshot tests of every variant (plain, alternate, hint) and the lifting marker — crates/procage/src/error.rs
- [x] T008 Root `CageOptions` (private fields, builders, `with_output_limit`, `with_proxy_limits`, `with_proxy_resolver`), `SpawnArgs`, sealed `CageOptionsExt`/`CageExt` in `procage::macos` and `procage::linux`; `Cage`/`Child` re-exported at the root only; `native` removed; `end_session` and `TMPDIR_GRANT` at the root — crates/procage/src/{lib.rs,options.rs,args.rs,macos/mod.rs,linux/mod.rs}
- [x] T009 Both backends on the new errors, options and `SpawnArgs`: `spawn`, `spawn_with`, `exec`, `exec_session`, `explain`, `explain_with`; the `_with_fds` calls removed — crates/procage/src/{macos,linux}/*.rs, crates/procage/src/async_child.rs

## Phase 3: User Story 1 — Run a command in a workspace and get everything back (P1) 🎯 MVP

- [x] T010 [SR-011] [SR-003] [US1] The policy's `workdir` set on a command that names none, before the program is found; a missing one fails before the fork (`SpawnError::Workdir`); same for `exec` — crates/procage/src/{macos,linux}/mod.rs, crates/procage/src/unix.rs
- [x] T011 [SR-002] [US1] `Cage::output`, `Child::output`, `Child::output_timeout`: readers with the per-stream limit, wait, end the run, record, bounded join; `Output` — crates/procage/src/handle.rs
- [x] T012 [SR-002] [SR-011] [US1] Tests: `pwd` in the workspace, the command's directory wins, no workdir runs in the caller's, a background descendant holding stdout does not hang (returns within 1 s), 256 MiB with a 1 MiB limit (truncated, memory bound), `output_timeout` 1 s against sleep 60 (timed out, no process left), the race with an exited child, an ungranted workdir refused — crates/procage/tests/output.rs
- [x] T013 [SR-003] [US1] Test: `Exec::Never`, `./tool` in the workdir and a different `./tool` in the caller's directory: the workdir's runs; with `current_dir(D)`, D's runs — crates/procage/tests/spawn_macos.rs, crates/procage/tests/spawn_linux.rs

## Phase 4: User Story 2 — The handle does what its methods say (P1)

- [x] T014 [SR-001] [US2] `Child`: no `Deref`; `id`, `wait`, `try_wait`, `wait_timeout` (kqueue on macOS, pidfd `poll` on Linux, bounded back-off without pidfds), `take_stdin/stdout/stderr`, `kill` (the run), `as_std` (shared); `kill_all` removed; a compile-fail doc test for `as_std().kill()` — crates/procage/src/handle.rs, crates/procage/src/{macos,linux}/{child.rs,sys.rs}
- [x] T015 [SR-001] [US2] `AsyncChild`: the same methods, async where they wait (tokio `time` and `io-util` features) — crates/procage/src/async_child.rs, crates/procage/Cargo.toml
- [x] T016 [SR-001] [US2] Tests: `kill` with a descendant in its own session leaves no process (macOS, T1, T2), with tokio too; stdin written then `output` — crates/procage/tests/{spawn_macos.rs,spawn_linux.rs,tokio.rs}

## Phase 5: User Story 3 — Allowlisted network in four steps (P1)

- [x] T017 [SR-007] [US3] Cage builds the run's proxy from the policy's allowlist (both protocols, fresh ports on macOS, namespace ports on Linux); `proxy` a default feature; `CageError::ProxyFeature` without it; `with_proxy` removed; `set_env` for both protocols — crates/procage/src/{proxied.rs,macos/mod.rs,linux/mod.rs}, crates/procage/Cargo.toml
- [x] T018 [SR-006] [US3] Tests: an allowed host through the run's proxy and a refused one (fake resolver), receipts of two policies differing in one entry or in workdir have different digests and show both with the policy in the receipt — crates/procage/tests/{proxy.rs,receipts.rs}
- [x] T019 [SR-007] [US3] Feature matrix: `--no-default-features`, `proxy`, `tokio`, both build and test; the proxy-feature-off test — justfile, .github/workflows/ci.yml, crates/procage/tests/portable.rs

## Phase 6: User Story 4 — Errors say what happened and what to do (P2)

- [x] T020 [SR-009] [US4] Hints for `AlreadySandboxed`, `Compile`, `LimitExceeded`, gaps, `Unsupported`, grant errors, `Workdir`, `ProxyFeature`, …; lifting hints marked; `LowerError` items per line in `{:#}` — crates/procage/src/error.rs
- [x] T021 [US4] Test: three gaps print three lines with `{:#}` and one with `{}`; a downstream match with `_` compiles against every public enum — crates/procage/tests/portable.rs

## Phase 7: User Story 5 — One program builds on every OS (P2)

- [x] T022 [US5] Portable test using only the root (no `cfg`): build, spawn, `spawn_with`, `output`, kill, receipt, explain, errors; runs on every lane — crates/procage/tests/portable.rs (replaces tests/native.rs), justfile linux recipes

## Phase 8: User Story 6 — Violations a program can act on (P2)

- [x] T023 [SR-008] [US6] `ViolationKind`, one table per OS (both compiled and unit-tested), the proxy's refusals as Connect; `suggest` by kind — crates/procage/src/{violation.rs,suggest.rs,linux/supervisor.rs}
- [x] T024 [SR-008] [US6] Caged probes denied read, write, exec, connect, signal on macOS with reporting yield those kinds; a service lookup is Other and gets no file rule; a denied write gets write on that path only — crates/procage/tests/suggest_macos.rs

## Phase 9: User Story 7 — Every change listed with its new form (P2)

- [x] T025 [US7] Port every test, bench, fuzz target and the kernel-facts crate to the new API — crates/procage/{tests,benches,fuzz}, crates/procage-kernel-facts
- [x] T026 [US7] Python binding: root API, `workdir` from the policy, `kind`, `hint`, format version 2; stub and README — bindings/python/**
- [x] T027 [US7] Node.js binding: the same; `index.d.ts`, README — bindings/nodejs/**
- [x] T028 [US7] CHANGELOG `## [Unreleased]`: Changed / Removed, every item with its replacement (checked against `cargo public-api` names) — CHANGELOG.md

## Phase 10: Examples, docs, gates

- [x] T029 [SR-010] Test (in `just examples`): `agent_tool` run against a command denied a hard-deny path and a plain path adds only the plain path and is still denied the other; Examples `quickstart`, `agent_tool` (applies non-weakening suggestions only; CI denies a hard-deny path and a plain path), `proxy_fetch`, `tokio_stream`, `mcp_server`; `just examples` and `just readme` in `ci` and the macOS lanes; the Linux lanes build the examples — crates/procage/examples/, justfile, .github/workflows/ci.yml
- [x] T030 README (quick start verbatim between markers, crates.io example), crate READMEs, rustdoc of lib.rs and the backends, every page of the site — README.md, crates/*/README*, site/content/docs/*
- [x] T031 Semver gate `--release-type major` (0.8 → 0.9 for a 0.x crate), `features` gate updated for `proxy` by default — justfile
- [x] T032 All gates: `just ci`, `just escape`, `just test`, `just linux`, `just linux-t1`, `just linux-no-pidfd`, `just kf-linux`, `just python`, `just node`, `just bench` (SC-007, ≤ 5 % regression, load average recorded) — research.md
- [x] T033 Threat-model and spec convergence; status Implemented — specs/055-api-1/

## Phase 11: Amendment — the quick start on Linux, porting gaps (FR-022 to FR-024)

- [x] T034 [SR-012] `Policy::accept` (format version 2, written when not empty, unknown names refused), the Ledger honouring it; `TMPDIR_GRANT` in the policy crate (re-exported at procage's root) — crates/procage-policy/src/{policy.rs,format.rs,lower/mod.rs,lower/macos.rs,lib.rs}, crates/procage/src/unix.rs
- [x] T035 [SR-012] Construct `grant-tmpdir`: Linux lowering counts the `tmpdir` grant apart and records it where it is the only reach of a class with names in any directory; in `SPAWN_SNAPSHOT`; lowering-table row; the gap message names `accept`, the snapshot and `allow` — crates/procage-policy/src/lower/{linux.rs,mod.rs}, crates/procage-policy/src/lowering.md, crates/procage-policy/tests/{lowering_table.rs,common/mod.rs,gaps.rs}
- [x] T036 [SR-012] Presets v4 with `tmpdir` accept `grant-tmpdir`; tests: v4 accept sets, v1–v3 accept nothing, `agent_readonly::v4` lowers on T1 and T2 at ABI 6 and 8 with one degradation and nothing on macOS, the gap without the acceptance, a workspace write rule not covered by it — crates/procage-policy/src/presets.rs, crates/procage-policy/tests/{presets.rs,format.rs}
- [x] T037 [SR-012] T2 spawn: the `tmpdir` binding is exempt from the class reach check — crates/procage/src/linux/mod.rs
- [x] T038 [SR-009] Gap hints name the exact option; T2 data-class message names T1, narrower trees and the waiver; unit test — crates/procage/src/error.rs, crates/procage-policy/src/lower/mod.rs
- [x] T039 `SpawnArgs::fds`, `CageOptions::lower_options` — crates/procage/src/options.rs, crates/procage/tests/spawn_macos.rs
- [x] T040 [SR-012] Bindings: `Policy.accept` (Python getter and stub; Node.js getter, wrapper and types); `grant-tmpdir` gaps name `allow`; tests run `agent_readonly` v4 without options — bindings/python/{src/lib.rs,python/procage/_native.pyi,tests/test_procage.py}, bindings/nodejs/{src/lib.rs,index.js,index.d.ts,test/procage.test.js}
- [x] T041 [SR-012] The Linux lanes run the quick start (CI and `just linux`, `just linux-t1`) — .github/workflows/ci.yml, justfile
- [x] T042 Docs: README after the quick start, site landing page, getting started, presets, policies (fields, grants, lowering, format), receipts, Python and Node.js pages, both binding READMEs, CHANGELOG under Unreleased — README.md, site/content/, bindings/*/README.md, CHANGELOG.md
- [x] T044 [SR-012] Caged Linux test: `agent_readonly::v4` without options on T1 and T2; `.envrc` and a plain file refused in the workspace and outside it, `.envrc` written in `TMPDIR`; receipt approximations exactly `grant-tmpdir` — crates/procage/tests/escape_linux.rs
- [x] T045 T1 tests that pair a `tmpdir` grant with the trust-handoff class accept `grant-tmpdir` by name; the output tests count a killed orphan left a zombie as gone (polled up to 2 s) — crates/procage/tests/escape_linux.rs, spawn_linux.rs, pty.rs, output.rs
- [x] T043 Gates: `just ci`, `just escape`, `just test`, `just linux`, `just linux-t1`, `just python`, `just node` — research.md

## Dependencies

T034 → T035 → T036, T037 → T041, T044; T038 → T040; T002 → T003, T004 → T005; T004, T006 → T007 → T008 → T009 → every story; T009 → T025 → T026, T027; T011 → T029; T025–T030 → T032 → T033.
