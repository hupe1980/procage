# Tasks: Binding parity

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [contracts/bindings.md](contracts/bindings.md)

Tests are part of each story: the constitution (III) requires a caged test
for every enforcement claim, and every SR has acceptance scenarios. Both
bindings move together in each story; the Python suite runs from the
installed wheel, the Node.js suite from the packed tarball.

## Phase 1: Setup

- [x] T001 Record the baseline: the binding suites pass on main (`just python`, `just node`) and `just bench -- --quick` numbers — bindings/python, bindings/nodejs, crates/procage/benches

## Phase 2: Foundational (blocks every story)

- [x] T002 [SR-008] `Violation::new(kind, target, denied_by)` with a unit test; additive for `cargo semver-checks` — crates/procage/src/violation.rs
- [x] T003 [SR-001] [SR-002] [SR-008] [SR-009] Shared conversion crate `procage-bindings` (`publish = false`, workspace member): violation data and its inverse with `denied_by` codes, explain answers, diffs, targets and the host target, gap accepting options in both spellings, relaxations, allowed constructs, `with_proxy` and `with_new_pty` with their refusals; unit tests of every code and refusal — bindings/common/{Cargo.toml,src/lib.rs}, Cargo.toml
- [x] T004 Both bindings on the shared crate (accept, relax, allowed, gaps moved out); violations reported with the `denied_by` code — bindings/python/src/lib.rs, bindings/nodejs/src/lib.rs
- [x] T005 [SR-014] Node.js: a `blocking` helper that runs a call on a thread of its own and settles a deferred promise; `spawn`, `wait`, `output` and `violations` move to it; no `AsyncTask` remains — bindings/nodejs/src/lib.rs
- [x] T006 [SR-004] Both bindings depend on procage with `proxy` named explicitly — bindings/python/Cargo.toml, bindings/nodejs/Cargo.toml
- [x] T007 Node.js: unknown keys of cage, spawn and run options throw `TypeError` naming them; test — bindings/nodejs/index.js, bindings/nodejs/test/procage.test.js

## Phase 3: User Story 1 — Allowlisted network (P1) 🎯 MVP

- [x] T008 [SR-001] [SR-002] [US1] `Policy.with_proxy`/`withProxy` (network off only; entries unchanged to the allowlist); `policy_in_receipt`/`policyInReceipt` cage option — bindings/python/{src/lib.rs,python/procage/__init__.py}, bindings/nodejs/{src/lib.rs,index.js}
- [x] T009 [SR-001] [SR-002] [SR-003] [SR-004] [US1] Python tests: a loopback upstream allowlisted by address is reached through the run's proxy with the language's HTTP client caged; `127.0.0.2` and a direct connection fail, the refusal is a `connect` violation denied by `allowlist` naming host and port; refusals of loopback/ip/all/allowlist networks and of empty, `*` and one-label wildcard entries; receipts of two allowlists differ in digest and list their hosts; a caller's own `HTTP_PROXY` in `env` is overridden by the run's proxy; a T2 host raises `CapabilityGapError`; a missing client fails — bindings/python/tests/test_procage.py
- [x] T010 [SR-001] [SR-002] [SR-003] [SR-004] [US1] The same tests in Node.js, plus `new Cage(policy, { proxy })` rejected — bindings/nodejs/test/procage.test.js

## Phase 4: User Story 2 — Output and violations as they happen (P2)

- [x] T011 [SR-005] [SR-006] [US2] Python: native `take_fd`; `Run.stdin/stdout/stderr` file objects taken on first access; `stdout_async`/`stderr_async` through asyncio's pipe transport; `communicate` refuses a taken stream naming it; spawn stdio defaults `None` — bindings/python/{src/lib.rs,python/procage/__init__.py}
- [x] T012 [SR-007] [US2] Python: native violation stream on the live receiver (ends after exit and a complete record); `Run.violation_stream()` iterator and async iterator, a second call an error, a cage without recording `UnsupportedError` — bindings/python/{src/lib.rs,python/procage/__init__.py}
- [x] T013 [SR-005] [SR-006] [SR-007] [US2] Python tests: the first line arrives before the second is printed; 1 GiB unread for 5 s keeps the process's memory growth under a bound and the child blocked, kill ends child and stream; `communicate` after a partial read raises; three denials yield three violations from the stream and `violations()` holds the same; a denial two seconds before another arrives before the second is attempted (SC-003); a second stream raises; asyncio forms; a cancelled iteration stops without ending the run — bindings/python/tests/test_procage.py
- [x] T014 [SR-005] [SR-006] [SR-014] [US2] Node.js: native `read`, `write`, `endStdin`, `take`; `run.stdin` `Writable`, `run.stdout`/`run.stderr` `Readable`; `output` rejects a taken stream — bindings/nodejs/{src/lib.rs,index.js}
- [x] T015 [SR-007] [US2] Node.js: native `nextViolation`; `run.violationStream({ signal })` async iterable, once; an aborted signal stops the iteration — bindings/nodejs/{src/lib.rs,index.js}
- [x] T016 [SR-005] [SR-006] [SR-007] [SR-014] [US2] Node.js tests: as T013, plus eight runs with pending waits, reads and violation streams do not delay a file read or a ninth run at the default pool size — bindings/nodejs/test/procage.test.js

## Phase 5: User Story 3 — Grant on denial (P3)

- [x] T017 [SR-008] [US3] `suggest(policy, violation)` and `Suggestion` (`weakens`, sentence, `apply` returning a new policy) in both bindings — bindings/python/{src/lib.rs,python/procage/__init__.py}, bindings/nodejs/{src/lib.rs,index.js}
- [x] T018 [SR-008] [US3] Tests in both languages (macOS for file denials): a denied write outside the workspace gives a literal write grant, `weakens` false, and the retry with the applied policy succeeds while a running child stays denied; a protect-rule denial gives `weakens` true; a secrets-class violation gives none; a hand-built violation is answered as a recorded one — bindings/python/tests/test_procage.py, bindings/nodejs/test/procage.test.js

## Phase 6: User Story 4 — Why denied, and what a change widens (P4)

- [x] T019 [SR-009] [US4] `Cage.explain` (with grants) and `Policy.diff` (targets) returning the shared plain data in both bindings — bindings/python/{src/lib.rs,python/procage/__init__.py}, bindings/nodejs/{src/lib.rs,index.js}
- [x] T020 [SR-009] [US4] Tests: a path under a protect rule is explained denied by that rule and a caged write there is denied; the diff of a preset and the preset with one grant lists the grant's rule for each target asked; an unknown op or target is refused — bindings/python/tests/test_procage.py, bindings/nodejs/test/procage.test.js

## Phase 7: User Story 5 — A terminal of the run's own (P5)

- [x] T021 [SR-011] [US5] `Policy.with_new_pty`/`withNewPty`; Python `Run.pty` (`io.RawIOBase`, `resize`, `device`, `EIO` as end); Node.js `run.pty` `Duplex` with `resize` and `device`; explicit pipes with such a policy refused; `run` refuses it with `UnsupportedError` — bindings/python/{src/lib.rs,python/procage/__init__.py}, bindings/nodejs/{src/lib.rs,index.js}
- [x] T022 [SR-011] [US5] Tests in both languages: a caged `tty` names the run's terminal (not the host's); a line written to the controller is echoed; `resize` changes `stty size`; reading ends after the run ends; `run` with the policy is refused — bindings/python/tests/test_procage.py, bindings/nodejs/test/procage.test.js

## Phase 8: User Story 6 — Current runtimes (P2)

- [x] T023 [SR-012] [US6] Python: pyo3 `abi3t-py315`, `#[pymodule(gil_used = false)]`; `wheel.sh` builds the `abi3` (3.11) and `abi3t` (3.15t) wheels, checks each wheel's contents, and tests 3.11, 3.15 and 3.15t (missing interpreter fails) — bindings/python/{Cargo.toml,src/lib.rs,wheel.sh}
- [x] T024 [SR-012] [US6] Concurrency test: 16 threads sharing one cage spawn, stream, wait and close; no caged process outlives its handle; on a free-threaded build the lock stays disabled — bindings/python/tests/test_procage.py
- [x] T025 [SR-012] [SR-013] [US6] CI: every macOS and Linux lane sets up Python 3.11, 3.15 and 3.15t and Node.js 22.12 and 26 and tests both packages on each; release builds and tests the `abi3t` wheel and publishes it through the same trusted-publishing job; actions SHA-pinned — .github/workflows/ci.yml, .github/workflows/release.yml, bindings/nodejs/build.sh

## Phase 9: Types and documentation

- [x] T026 [US2] Types: `TypedDict`s for violations, receipts, answers and diffs and the new classes in the stub and package; interfaces and new members in `index.d.ts` — bindings/python/python/procage/{__init__.py,_native.pyi}, bindings/nodejs/index.d.ts
- [x] T027 [SR-010] Docs: both bindings' READMEs, the site pages, the top-level README and the CHANGELOG (Unreleased); the examples show explain, diff and suggest answers to the user only — bindings/{python,nodejs}/README.md, bindings/{python,nodejs}/examples/*, site/content/docs/{python,nodejs}.md, README.md, CHANGELOG.md

## Phase 10: Polish

- [x] T028 Gates: `just ci`, `just python`, `just node`, `just linux`, `just linux-t1`, `just python-linux` and `just node-linux` on T1 and T2, `just planning-paths`; benchmarks against T001 — justfile
- [x] T029 Converge and record verification; status line — specs/057-binding-parity/{spec.md,threat-model.yaml}
- [x] T030 [SR-015] Both bindings spawn on one process-wide thread on Linux (`on_spawner`), with a unit test and a Python test of a run started from a thread that has exited — bindings/common/src/lib.rs, bindings/python/{src/lib.rs,tests/test_procage.py}, bindings/nodejs/src/lib.rs

## Dependencies

T002–T007 before every story. Stories 1–5 are independent of each other
after that; T026–T027 follow the stories they document; T028–T029 last.
