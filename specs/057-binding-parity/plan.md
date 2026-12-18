# Implementation Plan: Binding parity

**Branch**: `057-binding-parity` (local planning; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

The Python and Node.js bindings reach what the Rust API (spec 055) gives
an agent host, without policy semantics of their own:

1. **Allowlisted network**: `with_proxy`/`withProxy` puts
   `Network::Proxy(Allowlist)` into a policy whose network is off; proxy
   refusals are violations of kind `connect` denied by `allowlist`; the
   cage option `policy_in_receipt` shows the allowlist in the receipt.
2. **Streams**: piped standard input, output and error as the language's
   stream types, backpressure from the pipe, one reading mode per stream.
3. **The violation stream** on Rust's live receiver.
4. **`suggest`** on violation data, with `Violation::new` in procage and
   `denied_by` as a code.
5. **`explain` and `diff`** as plain data.
6. **The new terminal** as a policy setting (`with_new_pty`), its
   controller on `Run.pty`.
7. **Types** for receipts and violations (stubs, declarations).
8. **Runtimes**: Python 3.11, 3.15, 3.15t (an `abi3t` wheel per
   platform) and Node.js 22.12 and 26 on every lane.

A shared in-tree crate converts procage values to plain data once for
both bindings; the Node.js binding stops blocking libuv's thread pool.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024); Python 3.11+ (PyO3 0.30.1,
maturin 1.16.0); Node.js 22.12+ (napi-rs 3.16, Node-API 8)
**Primary Dependencies**: procage, procage-policy, serde_json (all in use)
**Storage**: none
**Testing**: `python -m unittest` from the installed wheel; `node --test`
from the packed tarball; caged children on the real kernel
**Target Platform**: macOS arm64; Linux x86_64 and arm64 (glibc), T1 and T2
**Project Type**: library bindings
**Performance Goals**: first output line to the host within 100 ms
(SC-002); a denial on the stream within 1 s (SC-003)
**Constraints**: no unbounded buffer in a binding; no blocking call on
libuv's pool; no new external dependency
**Scale/Scope**: two bindings, one shared crate, one Rust constructor

## Design

### 1. Shared conversion — `bindings/common` (new crate `procage-bindings`)

`publish = false`, workspace member. Functions, each returning
`serde_json::Value` or plain Rust values:

- `violation(&Violation) -> ViolationData` and
  `violation_from(&ViolationData) -> Result<Violation, String>`;
  `denied_by_code(&DeniedBy) -> String` and its inverse.
- `answer(&Answer) -> Value`, `diff(&Diff) -> Value`, the `Decider`,
  `PathSet`, `Change` and `Target` forms of contracts/bindings.md.
- `targets(&[String]) -> Result<Vec<Target>, String>` and
  `host_target()`: macOS, or on Linux the probed tier with its Landlock
  ABI capped at `BACKEND_MAX_ABI`; Linux targets named on macOS use
  `NEWEST_KNOWN_ABI`.
- `gap_accepts(Construct, Spelling)`: the options that accept a gap, in
  Python or JavaScript spelling (moved from both bindings), and
  `relax(&[String])`, `allowed(&[String])`.
- `with_proxy(&Policy, hosts) -> Result<Policy, String>` and
  `with_new_pty(&Policy) -> Result<Policy, String>`: the refusals of
  FR-002 with the policy's network or terminal named.

Each binding turns a `Value` into host data by JSON text (Python
`json.loads`, JavaScript `JSON.parse`), as the receipt already does.

### 2. Rust — `crates/procage/src/violation.rs`

`Violation::new(kind, target, denied_by)`; the doc names stored and
hand-built violations. Additive (`cargo semver-checks`: minor).

### 3. Python — `bindings/python`

Native (`src/lib.rs`):

- `Policy.with_proxy`, `with_new_pty`, `diff`, `tty` reading;
  `Cage(..., policy_in_receipt)`, `Cage.explain`; `suggest`,
  `Suggestion` (frozen pyclass: `weakens`, `__str__`, `apply`).
- `Run.take_fd(which) -> int | None` hands a pipe's descriptor to Python
  once; `Run.take_pty() -> Pty | None` (native: `fileno`, `device`,
  `resize`, `close`); `Run.violation_stream() -> ViolationStream`
  (native: `next(timeout)` with the lock released, returning JSON text
  or `None` at the end).
- `#[pymodule(gil_used = false)]`; pyo3 features `abi3-py311`,
  `abi3t-py315`.

Package (`__init__.py`): `Run.stdin/stdout/stderr` properties
(`open(fd, "wb"/"rb")`, taken on first access), `stdout_async`,
`stderr_async` (`connect_read_pipe`), `violation_stream()` (iterator and
async iterator), `pty` (`io.RawIOBase` on the native terminal, `EIO`
read as the end), `communicate` refusing a taken stream, `suggest`,
`Suggestion`, `Policy.diff` data, `Cage.explain` data. `run` refuses a
new-terminal policy. Stub `_native.pyi` and the package's own types:
`Violation`, `Receipt`, `Answer`, `Diff` as `TypedDict`s.

`wheel.sh`: `build` makes the `abi3` wheel with Python 3.11 and the
`abi3t` wheel with Python 3.15t; `test` installs into each of 3.11, 3.15
and 3.15t (from `PROCAGE_PYTHONS`, default all three, found on `PATH` or
through `uv python find`) and runs the tests; a missing interpreter
fails. The wheel-contents check accepts each wheel's one native module.

### 4. Node.js — `bindings/nodejs`

Native (`src/lib.rs`):

- A `blocking(env, f)` helper: runs `f` on a new thread and settles a
  deferred promise; `spawn`, `wait`, `output`, `violations` move to it.
  The spawn itself runs on the shared crate's long-lived spawner thread
  on Linux (research R3), in both bindings.
- `Policy.withProxy`, `withNewPty`, `diff`; `Cage` options
  `policyInReceipt`; `Cage.explain`; `suggest`, `Suggestion`.
- `Run.read(stream, size)`, `Run.write(buffer)`, `Run.endStdin()`,
  `Run.takeStream(which)` marks; `Run.nextViolation()`;
  `Run.takePty()` → `Pty` (`read`, `write`, `resize`, `close`,
  `device`).

Package (`index.js`): `Readable`/`Writable`/`Duplex` on those calls (a
`read` is asked only when the stream's buffer is below its high-water
mark), `violationStream({ signal })` as an async generator, unknown
options rejected, `run` refusing a new-terminal policy, `suggest`,
typed `Violation`, `Receipt`, `Answer`, `Diff` in `index.d.ts`.

`build.sh test` runs on the current `node`; CI runs it on 22.12 and 26.

### 5. CI — `.github/workflows/ci.yml`, `release.yml`

Each macOS and Linux lane: `setup-python` with 3.11, 3.15 and 3.15t;
`wheel.sh all` builds both wheels and tests the three interpreters.
Node.js: build and pack once, then `setup-node` 22.12 and test, then
`setup-node` 26 and test. Release: the wheels job also builds the
`abi3t` wheel and tests it on 3.15t; the same trusted-publishing job
uploads it.

### 6. Docs

Site pages `python.md` and `nodejs.md`, both bindings' READMEs, the
top-level README's binding table, the CHANGELOG (Unreleased).

## Child call sequence (principle IV)

Unchanged: the bindings call procage's spawn; no host-language code runs
between fork and exec, and the terminal is procage's `Tty::NewPty`.

## Constitution Check

| Principle | Check | Evidence | Gap |
|---|---|---|---|
| I. Fail closed | `with_proxy`/`with_new_pty` refuse instead of merge; unknown options are errors; a T2 proxy is `CapabilityGapError`; a missing interpreter or tool fails the gate | binding tests; SR-001, SR-004 | none |
| II. Types over strings | Allowlist entries reach procage's typed parser unchanged; ops and targets parsed into enums; no binding string reaches a profile | tests of refusals; SR-002 | none |
| III. Kernel as oracle | Every new behaviour verified by caged runs: proxy reach and refusal, streams, violation stream, suggest-apply-retry, explain against a caged write, the terminal | Python and Node.js suites on every lane | T2 egress depends on spec 056 |
| IV. Syscalls only between fork and exec | No change to the child sequence | — | none |
| V. Hygiene | Streams are the run's own pipes; the controller stays in the parent; no inherited terminal unless the policy asks | SR-011 tests | none |
| VI. Private interfaces | No new private interface | — | none |
| VII. Library, not harness | No global state added; no async runtime in the Rust side; no new external dependency | research R9 | none |

## Decisions (implementation)

See the spec's plan session. In short: the terminal in the policy;
violations round-trip as data (`denied_by` code, `Violation::new`); one
shared conversion crate; Node.js blocking calls on threads of their own;
Python streams from the descriptors; the violation stream on Rust's
bounded receiver; `policy_in_receipt`; unknown options rejected; both
stable-ABI wheels.

## Project Structure

### Documentation (this feature)

```text
specs/057-binding-parity/
├── spec.md
├── plan.md
├── research.md
├── contracts/bindings.md
├── threat-model.yaml (+ threat-model.md)
├── checklists/requirements.md
└── tasks.md
```

### Source Code

```text
bindings/common/            # new: procage-bindings (shared conversion)
bindings/python/            # src/lib.rs, python/procage/*, tests, wheel.sh
bindings/nodejs/            # src/lib.rs, index.js, index.d.ts, test, build.sh
crates/procage/src/violation.rs
.github/workflows/{ci,release}.yml
site/content/docs/{python,nodejs}.md, README.md, CHANGELOG.md
```
