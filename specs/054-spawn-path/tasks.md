# Tasks: A fast and bounded spawn path

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/api.md](contracts/api.md), [quickstart.md](quickstart.md)

Tests are part of each story: the constitution (III) requires a caged test
for every enforcement claim, and every SR has acceptance scenarios.

## Phase 1: Setup

- [X] T001 Record the baseline: `cargo test -p procage --features tokio,proxy --no-run` builds and `just bench -- --quick` runs; note the load average — crates/procage

## Phase 2: Foundational (blocks every story)

- [X] T002 [SR-001] `macos/profiles.rs`: `Bytecode` with process counters (compiles, live), `digest(profile, params) -> [u8; 32]` (SHA-256 over length-prefixed text and parameters), the process-wide LRU (32 entries, most recent first) and `Slots` (slot table keyed by (run-marker slot, proxy slot)); unit tests: boundary-shifted parameters give different keys, 10,000 inserts keep ≤ 32, a hit moves to the front — crates/procage/src/macos/profiles.rs, crates/procage/src/macos/mod.rs
- [X] T003 [SR-002] Run-marker slot state `InUse | Retired`, `Run`'s `Drop` retires unless freed, `lifetime::retired(slot)`; existing slot tests still pass — crates/procage/src/macos/lifetime.rs

## Phase 3: User Story 1 — A long-running host stays bounded (P1) 🎯 MVP

- [X] T004 [SR-001] [SR-002] [US1] Cage compiles through the cache only for its own profile (no proxy); slot k profiles go to the cage's table; a run's retirement removes its run-marker slot's entries; inserts prune entries of retired slots; drop frees all — crates/procage/src/macos/mod.rs, crates/procage/src/macos/child.rs
- [X] T005 [SR-001] [US1] Test: 4 concurrent forking runs each find only their own marker (existing slot tests extended), and two policies differing in one parameter each apply their own profile — crates/procage/tests/spawn_macos.rs
- [X] T006 [SR-002] [US1] Test: 40 distinct policies leave ≤ 32 cached; a cage with 8 concurrent runs (one detached) frees all its slot profiles when dropped (live counter) — crates/procage/tests/soak.rs

## Phase 4: User Story 2 — A proxied spawn costs what a cached spawn costs (P1)

- [X] T007 [SR-006] [US2] `procage-proxy`: blocking accept; stop flag checked after every accept; `Run::close(self) -> bool` and `Drop`: stop, shut connections, wake (Linux `shutdown`, else a connection to the listener), wait ≤ 1 s for the loops (`Condvar`); resource-exhaustion errors wait on the stop `Condvar`; tests: first connection served promptly, an idle run's loop does not wake, close returns `true` and the loops ended — crates/procage-proxy/src/lib.rs, crates/procage-proxy/tests/serve.rs
- [X] T008 [SR-003] [SR-004] [SR-009] [US2] Listener pool (macOS): slot 0 bound with the cage, lowest free slot per run, `Lease` in the `Child`, free only after a clean end with the loops stopped and the queue drained, otherwise retired (listeners leaked, profile freed) — crates/procage/src/proxied.rs, crates/procage/src/macos/mod.rs, crates/procage/src/macos/child.rs
- [X] T009 [SR-002] [SR-003] [US2] Test: 2 concurrent proxied runs cannot reach each other's ports and each own proxy works; a detached survivor reaches none of 20 later runs' listeners; sequential spawns reuse slot 0's ports and compile nothing — crates/procage/tests/proxy.rs
- [X] T010 [SR-004] [US2] Test: a connection queued when a run ends is closed unserved and in no record; two concurrent reporting runs each record only their own refusal — crates/procage/tests/proxy.rs
- [X] T011 [SR-009] [US2] Test: a detached proxied run's slot keeps its listeners, no thread, and frees its profile; a cleanly ended slot is reused — crates/procage/tests/proxy.rs

## Phase 5: User Story 3 — Ending a Linux run never signals a stranger (P1)

- [X] T012 [SR-005] [SR-008] [US3] `linux::sys`: `pidfd_open`, `pidfd_kill`, `pidfd_usable() -> Result<(), i32>`; `Probe::pidfd_errno` — crates/procage/src/linux/sys.rs, crates/procage/src/linux/probe.rs
- [X] T013 [SR-005] [US3] Run ending: the listing reads start times; the child's descriptor opened in `adopt`; descendants and session members signalled through a descriptor whose start time matches, skipped otherwise; fallback to `kill(pid)` when the probe says so; unit test of the identity check with a forged start time — crates/procage/src/linux/child.rs, crates/procage/src/linux/mod.rs
- [X] T014 [SR-005] [US3] Test: runs with short-lived descendants ended by `kill_all` while sentinel processes churn pids: no sentinel signalled, no run process left (count from `PROCAGE_STRESS`, default 300; 10,000 measured once) — crates/procage/tests/spawn_linux.rs
- [X] T015 [SR-008] [US3] Test: the probe field is read in both lanes; a run with descendants under the fallback (forced by a test hook) leaves no process — crates/procage/tests/spawn_linux.rs

## Phase 6: User Story 4 — No polling on the spawn and end paths (P2)

- [X] T016 [SR-006] [US4] `Done` (`Mutex<bool>` + `Condvar`) replaces the supervisor's `AtomicBool`; `Child::end` and `settle` wait on it with 2 s and 1 s deadlines — crates/procage/src/linux/supervisor.rs, crates/procage/src/linux/child.rs, crates/procage/src/linux/mod.rs
- [X] T017 [SR-006] [US4] `Proc::wait` for a tokio child: `sys::wait_exit` (`waitid` `WEXITED | WNOWAIT`, `EINTR` retried) on both platforms, then `try_wait` — crates/procage/src/unix.rs, crates/procage/src/macos/sys.rs, crates/procage/src/linux/sys.rs
- [X] T018 [SR-006] [US4] Test: 8 threads end 1,000 reporting runs; every `kill_all` returns and every record is complete (T1/T2) — crates/procage/tests/spawn_linux.rs

## Phase 7: User Story 5 — A cheaper macOS link check that misses nothing (P2)

- [X] T019 [SR-007] [US5] `Meta` for the link-check walk; per-file lister (read_dir + lstat) and the walk on top of a lister; the handoff snapshot keeps its walk — crates/procage/src/audit.rs
- [X] T020 [SR-007] [US5] Bulk parser `audit::bulk::parse` (safe, bounds-checked, `#[doc(hidden)] pub`) with unit tests on truncated and malformed records — crates/procage/src/audit/bulk.rs, crates/procage/src/lib.rs
- [X] T021 [SR-007] [US5] `macos::sys::list_bulk(path, buf)`: `open` with `O_NOFOLLOW | O_DIRECTORY`, `fstat`, `getattrlistbulk` loop; the macOS link check uses it — crates/procage/src/macos/sys.rs, crates/procage/src/audit.rs
- [X] T022 [SR-007] [US5] Equivalence test over a generated corpus (hard links inside and outside protected trees, symbolic links, unreadable directories, the walk limit reached): findings, completeness and visited count equal — crates/procage/src/audit.rs
- [X] T023 [SR-007] [US5] Test (FR-010: nothing cached between spawns): a hard link to a protected file planted between two spawns of one cage, in a directory the check never reads, refuses the second spawn — crates/procage/tests/audit.rs
- [X] T024 [P] [SR-007] [US5] Fuzz target `bulk` (arbitrary buffer, never panics, no read past the buffer); `lint` checks it builds; `fuzz-all` runs it — crates/procage/fuzz/Cargo.toml, crates/procage/fuzz/fuzz_targets/bulk.rs, justfile

## Phase 8: Polish and measurement

- [X] T025 [P] Benchmarks: proxied case, run-end case (spawn, `kill_all`, reporting) and the proxy's first-connection latency (SC-003); the `bench` recipe enables `proxy` — crates/procage/benches/spawn.rs, justfile
- [X] T026 [SR-002] Soak test: `PROCAGE_SOAK` proxied sequential spawns (default 2,000): 0 compiles, live profiles unchanged, resident memory growth printed — crates/procage/tests/soak.rs, crates/procage/src/macos/sys.rs
- [X] T027 Full gates: `just ci`, `just escape`, `just linux`, `just linux-t1`, `just kf-linux`, `just kf-linux-t1`, the tokio and proxy tests — all
- [X] T028 Measure: `just bench` (load average noted), 10,000 proxied spawns soak, link-check timings; fill research R2 — specs/054-spawn-path/research.md
- [X] T029 [P] Docs: benchmark table (host, build, date, revised macOS target), README performance table, proxy docs (listeners per cage, retired slots), probe field, `CHANGELOG.md` `## [Unreleased]` — site/content/docs/testing.md, README.md, site/content/docs/proxy.md, CHANGELOG.md
- [X] T030 Threatspec converge, Spec Kit converge, status line — specs/054-spawn-path/

## Dependencies

- T002, T003 before US1; US1 before US2 (the pool uses the slot table); T007 before T008.
- US3, US4 (Linux) and US5 are independent of US1/US2 and of each other.
- Phase 8 after all stories.

## Phase 9: Convergence

- [ ] T031 Measure SC-002 (cached ≤ 0.55 ms, link check ≤ 0.12 ms) and SC-003's proxied bound (≤ cached + 0.15 ms) with `just bench` on the idle reference Mac (load average below 1), 0.8.0 interleaved as the baseline; record host, build, date and load in research.md and the benchmark table; where a bound is missed on an idle host, record the gap and its cause (partial: measured only under load, research.md "Measured at implementation") — specs/054-spawn-path/research.md, site/content/docs/testing.md
