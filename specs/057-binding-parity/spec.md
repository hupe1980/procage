# Feature Specification: Binding parity — what agent hosts need, in Python and Node.js

**Feature Branch**: `057-binding-parity` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Specified (2026-12-18)

**Input**: Agent hosts written in Python and TypeScript use procage through its bindings (specs 020 and 049). The bindings cover presets and the versioned policy format, cages, spawning and one-shot runs, output collected to the end, violations, the receipt and named approximations. What an agent host needs next is only in Rust: allowlisted network through the egress proxy, output and violations as they happen, the narrowest grant for a denial, the answer to "why was this denied" and "what does this change widen", and a terminal of the run's own. An open pull request (#3) adds a Node.js `proxy` option; its review set the conditions such an option must meet. Python 3.15, free-threaded Python and Node.js 26 LTS were released after the bindings shipped.

## Context

Measured on 2026-12-18 against procage 0.8.0:

| Capability | Rust | Python | Node.js |
|---|---|---|---|
| Presets, versioned JSON, cage options, spawn, run, kill, lifetime | yes | yes | yes |
| Output | streamed (pipes of the child) | collected to the end (`communicate`) | collected to the end (`output`) |
| Violations | list and live receiver | list of dicts after the run | list of objects after the run |
| Egress proxy allowlist (`Network::Proxy` with the cage's proxy) | yes (feature `proxy`) | no: no allowlisted network at all | no (pending pull request) |
| `suggest` (narrowest change for a denial) | yes | no | no |
| `explain` (why an operation is allowed or denied) and `diff` (two policies' plans) | yes | no | no |
| `Tty::NewPty` (a terminal of the run's own) | yes | no | no |
| Link audit | yes (`audit`) | only its summary in the receipt | only its summary in the receipt |
| Receipt | typed struct | untyped dict | `Record<string, unknown>` |
| Tested runtimes | — | 3.13 on each lane (wheels claim 3.11+) | 26 on macOS, 22 on Linux (package claims 22.12+) |

Without the proxy, an agent host in Python or Node.js must choose between
no network and all IP network for a command that needs one package
registry: the bindings make the weaker cage the easy one. That gap comes
first.

The bindings keep the rules of specs 020 and 049: no policy semantics of
their own, policies only from presets or the versioned format, every
error typed, no default the Rust API does not have, nothing of the host
language between fork and exec. Spec 055 reshapes parts of the Rust API
(one-shot output, spawn arguments, the proxy allowlist stated once in the
policy as `Network::Proxy(Allowlist)` serving HTTP and SOCKS5, a typed
violation `kind`). Where the two records overlap, this one follows 055's
shapes, so the bindings need no allowlist option of their own, and keeps
each binding idiomatic: Python with
keyword arguments, context managers, iterators and typing stubs; Node.js
with promises, `AbortSignal`, streams, async iterators and TypeScript
declarations.

## Clarifications

### Session 2026-12-18

Decided by the project's scope rule (best-in-class, no overengineering)
and its dependency rule (an external crate only where it brings real
value). This record adds no external crate: everything wraps procage's
own API through PyO3 and napi-rs, which the bindings already use.

- Q: In what order? → A: The proxy (P1), then streamed output and the
  violation stream (P2), then `suggest` (P3), then `explain` and `diff`
  (P4), then the new terminal (P5). The runtime matrix (P2) is CI work
  and ships with the first of them. Each story is shippable alone.
- Q: Where does the allowlist live? → A: In the policy, as spec 055
  puts it in Rust; not in a cage option. Python
  `policy.with_proxy(["pypi.org", "files.pythonhosted.org"])` and Node.js
  `policy.withProxy(["registry.npmjs.org"])` return a new `Policy` whose
  network is the proxy with that allowlist; a version-2 policy document
  carrying the allowlist reads through `from_json`/`fromJSON` as any
  other. The run's proxy serves HTTP and SOCKS5 on fresh loopback ports
  and sets the proxy variables, as in Rust. The pending pull request's
  cage-level `proxy` option is superseded by this shape; its review
  conditions are requirements here: the proxy ships as its own small
  change (story 1 alone), two network settings never resolve by silent
  precedence, the policy's network is never overwritten silently, names
  follow the API's convention, and the test uses a local upstream and
  fails when a tool is missing. Until 055 ships, the bindings may build
  this shape on today's `Network::Proxy` plus `CageOptions::with_proxy`
  internally; the public shape does not change when 055 lands.
- Q: What does `with_proxy` do to a policy's network? → A: It applies
  only to a policy whose network is off (every frozen preset's). A policy
  whose network is anything else (`loopback`, `ip`, `all`, or already a
  proxy allowlist) is refused with `PolicyError` naming that network: no
  merge, no replacement, no precedence. To change an allowlist, start
  from the preset again. The allowlist is part of the policy, so the
  receipt's policy digest covers it and the receipt's policy shows it.
- Q: Which names? → A: The language's convention everywhere, the same
  words in both: Python `snake_case`, Node.js `camelCase`
  (`acceptSpawnSnapshot`, `withProxy`, `violationStream`). Allowlist
  entries are the Rust allowlist's: `crates.io`, `*.npmjs.org`, either
  with `:port`, address ranges and single addresses. No allow-all, no
  resolver override, no port numbers.
- Q: Are proxy refusals violations? → A: Yes, as in Rust: with
  `violations=True`/`violations: true` they appear in the violation list
  and stream with 055's `kind` `"connect"`, denied by the allowlist, with
  the host and the port. No new default: without violation recording they
  are not reported.
- Q: How is the proxy tested? → A: Against a loopback upstream the test
  starts and allowlists by address, never a public host; a second
  loopback port not on the list must be refused. A missing tool (a
  client such as `curl`) fails the test, it never skips; the test uses
  the language's own HTTP client inside the cage where it can.
- Q: How is output streamed? → A: Python: `Run.stdin`, `Run.stdout`,
  `Run.stderr` are binary file objects for pipes (as
  `subprocess.Popen`), `None` otherwise; `run_async` callers get
  `Run.stdout_async()`/`stderr_async()` async iterators of chunks.
  Node.js: `run.stdin` is a `Writable`, `run.stdout` and `run.stderr`
  are `Readable` streams (async-iterable, pipe-able, with backpressure).
  Reading a stream and then asking for collected output of the same
  stream is an error, never data silently lost.
- Q: How are violations streamed? → A: Python: `Run.violation_stream()`
  is both an iterator and an async iterator; Node.js:
  `run.violationStream({ signal })` is an `AsyncIterable<Violation>`.
  Both yield each violation once, in the order recorded, and end when the
  run has ended and the monitor has drained. `violations()` still returns
  every violation of the run afterwards.
- Q: How does `suggest` look? → A: Python
  `procage.suggest(policy, violation) -> Suggestion | None`; Node.js
  `suggest(policy, violation): Suggestion | null`. A `Suggestion` has its
  sentence (`str()`/`toString()`), `weakens` (true when it lifts a
  protection rather than grants a path) and `apply(policy)`, which
  returns a new `Policy` for the next spawn; a running child is never
  widened.
- Q: How do `explain` and `diff` look? → A: Python `cage.explain(op,
  path, grants=None)` and `Policy.diff(other, targets=None)`; Node.js
  `cage.explain(op, path, { grants })` and `policy.diff(other, {
  targets })`. Both return plain data (dict/object) with a typing stub or
  declaration; `op` is `"read"`, `"write"` or `"exec"`.
- Q: The new terminal? → A: `spawn(..., tty="new")`/`spawn(…, { tty:
  "new" })`: the run gets a pseudo-terminal of its own as its controlling
  terminal; `Run.pty` (Python: a binary file object with `resize(rows,
  cols)`; Node.js: a `Duplex` with `resize({ rows, cols })`) is its
  controller. Only for spawn: `run`/one-shot output collect pipes. The
  controller closes when the run ends.
- Q: Link audit and typed receipt? → A: The typed receipt is cheap and
  ships: `TypedDict`s in the Python stubs and interfaces in the
  declarations for the receipt and for violations (with their kind),
  values unchanged (still dicts/objects, so no break). A separate audit
  call does not: the receipt's audit section already carries what an
  agent host acts on.
- Q: Which runtimes are tested? → A: Python: each platform lane tests
  the floor (3.11) and the newest release (3.15). Node.js: each platform
  lane tests the floor (22.12) and the newest LTS (26); Node-API is
  ABI-stable, so the floor and the newest bound the range and 24 adds
  no lane.
- Q: Free-threaded Python? → A: Ship it. One wheel per platform built
  for the free-threaded stable ABI (`abi3t`, CPython 3.15t and later)
  beside the `abi3` wheel, tested on a 3.15t lane on each platform. The
  value is real for agent hosts that run many tools on threads; the
  binding already releases the interpreter lock for all blocking work and
  its Rust side is thread-safe, so the cost is one build and one lane per
  platform. The module declares that it does not need the lock only after
  the concurrency tests pass on that lane; if the build toolchain cannot
  produce the wheel at plan time, it is deferred and not claimed.
- Q: Bun, Deno, Windows, the transparent relay? → A: Out of scope. The
  transparent relay in the same pull request needs its own record first.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Allowlisted network from Python and Node.js (Priority: P1)

An agent host runs `npm install` or `pip install` caged, with network
only to the package registries it names.

**Why this priority**: Without it the bindings offer no network or all
IP network; the safe choice must be the easy one.

**Independent Test**: In each language, a preset `with_proxy`/`withProxy`
allowing one loopback upstream the test starts (by address); a caged
request through the run's proxy to it succeeds, a request to a second
loopback port fails and is reported as a violation of kind `connect`;
on every platform lane where the Rust proxy is supported.

**Acceptance Scenarios**:

1. **Given** a preset and `with_proxy` with one host, **When** a caged
   command connects through the run's proxy to that host, **Then** it
   succeeds, and the receipt's policy shows the allowlist.
2. **Given** the same, **When** the command connects to another host or
   directly to any address, **Then** it fails, and with violations
   recorded the refusal is in the list with host and port.
3. **Given** a policy whose network is `loopback`, `ip`, `all` or already
   an allowlist, **When** `with_proxy` is called, **Then** `PolicyError`
   names that network.
4. **Given** an empty allowlist, `*`, or a wildcard over one label,
   **Then** `PolicyError` names the entry.
5. **Given** a host where the proxy network is a capability gap (spec
   055: T2), **When** a cage is made, **Then** `CapabilityGapError`, as in
   Rust.

---

### User Story 2 - Output and violations as they happen (Priority: P2)

An agent host shows a long build's output live, cuts it off at a size
it chooses, and reacts to a denial while the command still runs.

**Independent Test**: A caged command prints a line, waits, prints
another; the host reads the first line before the second is printed. A
caged command is denied twice, a second apart; the first violation
arrives from the stream before the second is attempted.

**Acceptance Scenarios**:

1. **Given** a run with piped output, **When** the host reads stdout as a
   stream, **Then** it receives data as the child writes it, and a slow
   reader slows the child (backpressure) instead of growing a buffer.
2. **Given** a run whose stdout was read as a stream, **When** the host
   asks for collected output, **Then** it gets an error, not partial data.
3. **Given** a cage recording violations, **When** the host iterates the
   violation stream, **Then** each violation arrives once while the run
   is alive, the iteration ends after the run ends, and `violations()`
   still lists all of them.
4. **Given** an aborted `AbortSignal` (Node.js) or a cancelled task
   (Python asyncio) during iteration, **Then** the iteration stops and,
   for a run-ending abort, every process of the run is killed.

---

### User Story 3 - Grant on denial (Priority: P3)

An agent host turns a denial into an approval prompt: "allow write to
/work/out?" and, on approval, spawns again with the narrower change.

**Independent Test**: A caged write outside the workspace is denied on
macOS; `suggest` on that violation returns a sentence naming the path
and the access with `weakens` false; the applied policy lets the retry
succeed.

**Acceptance Scenarios**:

1. **Given** a denial of a path not granted, **Then** the suggestion
   grants that literal path with that access only.
2. **Given** a denial by a hard-deny class or a protect rule, **Then**
   the suggestion is marked `weakens`; for the `secrets` class there is
   none.
3. **Given** a running child, **When** a suggestion is applied, **Then**
   only the returned policy changes; the running child is not widened.

---

### User Story 4 - Why denied, and what a change widens (Priority: P4)

**Independent Test**: `cage.explain("write", path)` names the deciding
rule and what would change it, and agrees with the kernel for the
operations proven reliable; `diff` of a preset and the preset with one
grant lists that grant's rule per target.

**Acceptance Scenarios**:

1. **Given** a path under a protect rule, **When** explained for write,
   **Then** the answer is denied by that rule.
2. **Given** two policies, **When** diffed, **Then** rules one plan has
   and the other lacks, and the other differing settings, are listed per
   target.

---

### User Story 5 - A terminal of the run's own (Priority: P5)

An agent host runs an interactive program (a REPL, a TUI test) caged.

**Independent Test**: With `tty="new"`, a caged `tty` prints a terminal
device; the host writes a line to the controller and reads the program's
echo; `resize` changes the size the program reads.

**Acceptance Scenarios**:

1. **Given** `tty="new"`, **Then** the child's controlling terminal is
   the run's own and the host's terminal is unreachable.
2. **Given** the run ends, **Then** the controller is closed and reading
   it ends.

---

### User Story 6 - Current runtimes (Priority: P2)

**Independent Test**: The CI matrix installs the packed wheel and npm
package and runs the binding tests on Python 3.11, 3.15 and 3.15t, and
on Node.js 22.12 and 26, on every platform lane.

**Acceptance Scenarios**:

1. **Given** free-threaded Python 3.15t, **When** `pip install procage`
   runs, **Then** a free-threaded wheel installs and the concurrency
   tests pass without the interpreter lock re-enabled.

### Edge Cases

- `with_proxy` on a policy whose network is `loopback`: refused
  (another network setting), not merged.
- Node.js `new Cage(policy, { proxy: … })` (the pending pull request's
  shape) or any other unknown option: `TypeError` naming it, never
  ignored, so a caller who expects network does not get a silently
  different cage.
- The caller sets `HTTP_PROXY` in `env` as well: the run's proxy values
  win, as in Rust (the child must reach the run's proxy to reach
  anything).
- A child that floods stdout while the host reads only the violation
  stream: the child blocks on the full pipe; nothing is buffered without
  bound in the binding. Ending the run unblocks it.
- A violation stream iterated twice: the second call is an error, not a
  second consumer that silently misses violations.
- A violation the host builds by hand and passes to `suggest`: answered
  as for a real one; the suggestion is still shown to the user, never
  applied without approval by the binding.
- `explain` on a path the child chose: the answer names the policy's
  rules; it is for the user, not to be relayed into the cage unfiltered.
- `tty="new"` with `run`/one-shot output: refused with a typed error.
- A free-threaded interpreter loading an `abi3` wheel: refused by the
  interpreter, never loaded; the free-threaded wheel is chosen by tags.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Both bindings MUST offer the egress proxy as an allowlist
  in the policy (`with_proxy`/`withProxy`, and the versioned document),
  with the Rust allowlist's entry syntax and refusals, and without a
  cage-level allowlist option, a resolver override or port numbers.
- **FR-002**: `with_proxy` MUST apply only to a policy whose network is
  off and MUST refuse any other network, including an existing
  allowlist, with `PolicyError` naming it; no two network settings MAY
  resolve by precedence.
- **FR-003**: Proxy refusals MUST be reported as violations of kind
  `connect`, denied by the allowlist, with host and port, when the cage
  records violations.
- **FR-004**: Both bindings MUST stream a run's piped stdin, stdout and
  stderr with the language's stream types, with backpressure, and MUST
  refuse collected output of a stream already read as a stream.
- **FR-005**: Both bindings MUST offer a violation stream (sync and async
  iteration in Python, `AsyncIterable` with `AbortSignal` in Node.js) that
  yields each violation once and ends after the run has ended; the
  violation list MUST still hold every violation.
- **FR-006**: Both bindings MUST offer `suggest(policy, violation)` with
  the sentence, `weakens` and `apply` returning a new policy, with the
  Rust function's results.
- **FR-007**: Both bindings MUST offer `explain` on a cage and `diff` of
  two policies, returning the Rust answers as plain data with types.
- **FR-008**: Both bindings MUST offer a new terminal for `spawn` with a
  controller that can be read, written and resized, and refuse it for
  one-shot runs.
- **FR-009**: Both bindings MUST ship types for the receipt and for
  violations (with 055's `kind`, typed as an open set of lower-case
  strings) without changing the values' runtime representation.
- **FR-010**: New option and field names MUST follow the language's
  convention (Python `snake_case`, Node.js `camelCase`) and the same
  words in both; where spec 055 defines a shape for the same concept, the
  bindings MUST follow it.
- **FR-011**: CI MUST test each binding from its packed artifact on every
  platform lane on Python 3.11, 3.15 and 3.15t and on Node.js 22.12 and
  26; the release MUST publish a free-threaded wheel per platform, or
  claim no free-threaded support.
- **FR-012**: Tests that need a tool, a tier or a network peer MUST fail
  when it is missing, never skip; no test reaches a public host.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): with_proxy MUST apply only to a policy whose network is off and MUST raise PolicyError naming the policy's network for any other network, an existing allowlist included; the bindings MUST offer no second place (a cage option) to set an allowlist, so no two network settings resolve by precedence.
  - Mitigates: `threat.proxy-network-override` via `mitigation.network-conflict-refused`
  - Given a policy whose network is loopback, ip, all or an allowlist, when with_proxy or withProxy is called, then PolicyError names that network
  - Given a preset whose network is off, when with_proxy is called with one host, then a new policy is returned whose network is the proxy with that allowlist and the original policy is unchanged
  - Given the Cage constructor in either language, when it is given an allowlist or proxy option, then it is rejected as an unknown option
- **SR-002** (P1): The bindings MUST pass allowlist entries unchanged to procage's allowlist, MUST offer no allow-all, resolver override or port numbers, and a caged command MUST reach only allowlisted hosts and only through the run's proxy.
  - Mitigates: `threat.proxy-allowlist-bypass` via `mitigation.allowlist-passthrough`
  - Given a loopback upstream started by the test and allowlisted by address, when a caged command requests it through the run's proxy, then the request succeeds
  - Given the same cage, when the command requests a second loopback port not on the list, or connects to the upstream directly, then the connection fails and, with violations recorded, a violation of kind connect denied by the allowlist names the host and port
  - Given an empty allowlist, '*' or a wildcard over one label, when with_proxy is called, then PolicyError names the entry
- **SR-003** (P2): The receipt of a run whose policy has an allowlist MUST show the allowlist in its policy and its policy digest MUST cover it.
  - Mitigates: `threat.proxy-widening-unrecorded` via `mitigation.widening-recorded`
  - Given two policies that differ only in their allowlists, when a run ends under each, then the receipts' digests differ and each receipt's policy lists its hosts
- **SR-004** (P1): Each binding MUST be built with procage's proxy support, and its proxy, stream and terminal tests MUST use only loopback peers and MUST fail, never skip, when a tool, a tier or a peer is missing.
  - Mitigates: `threat.proxy-option-ignored` via `mitigation.proxy-built-and-tested`
  - Given a lane without the HTTP client the proxy test uses, when the binding tests run, then the proxy test fails
  - Given the binding test sources, when the test gate scans them, then no test names a public host and none skips on a missing tool
- **SR-005** (P2): Streamed output MUST carry the pipe's backpressure to the child, and the bindings MUST hold at most a bounded amount of unread output and violations per run.
  - Mitigates: `threat.stream-unbounded-buffer` via `mitigation.backpressure`
  - Given a caged command writing 1 GiB to stdout, when the host reads nothing for 5 seconds, then the binding's memory grows by less than a fixed bound and the child is blocked on the pipe
  - Given the same, when the run is killed, then the child ends and the stream ends
- **SR-006** (P2): Asking for collected output of a stream already read as a stream MUST raise an error and MUST NOT return partial output.
  - Mitigates: `threat.collected-after-stream` via `mitigation.one-reading-mode`
  - Given a run whose stdout was read in part as a stream, when communicate or output is called, then an error is raised naming the stream
- **SR-007** (P2): A run MUST have at most one violation stream; it MUST yield every violation once and end only after the run ended and the monitor drained, and the violation list MUST still hold every violation.
  - Mitigates: `threat.violation-stream-loss` via `mitigation.complete-violation-record`
  - Given a cage recording violations and a command denied three times, when the host iterates the violation stream to its end, then it yields three violations and violations() then returns the same three
  - Given a violation stream already taken, when a second one is asked for, then an error is raised
- **SR-008** (P1): suggest MUST return procage's suggestion unchanged: weakens true for changes that lift a protection, no suggestion for the secrets class, a sentence naming the path and the access; apply MUST return a new policy and MUST NOT change the cage or any running child.
  - Mitigates: `threat.provoked-approval` via `mitigation.suggestion-as-is`
  - Given a denial by a protect rule, when suggest is called, then the suggestion has weakens true
  - Given a denial of a file in the secrets class, when suggest is called, then it returns None or null
  - Given a running child and a suggestion, when apply is called, then the child's next attempt is still denied and only the returned policy grants it
- **SR-009** (P2): explain and diff from the bindings MUST return the Rust answers for the same input, and explain MUST agree with the kernel for every operation proven reliable.
  - Mitigates: `threat.explain-disagrees` via `mitigation.explain-kernel-agreement`
  - Given a path under a protect rule, when explain write is asked and the write is attempted caged, then explain answers denied by that rule and the kernel denies
  - Given a preset and the same preset with one grant, when diff is called, then the grant's rule is listed for every target
- **SR-010** (P3): explain, diff and suggest answers MUST be returned only to the caller, and the documented examples MUST show them to the user and MUST NOT relay them into a caged command.
  - Mitigates: `threat.explain-relayed` via `mitigation.answers-to-caller`
  - Given the documented examples, when they are reviewed, then no answer is written to a caged command's input, environment or files
- **SR-011** (P1): The new terminal MUST be procage's own: the child's controlling terminal is the run's new terminal, the host's terminal is unreachable, the controller never reaches the child, and it closes when the run ends.
  - Mitigates: `threat.pty-host-terminal` via `mitigation.rust-pty`
  - Given tty new, when a caged command opens /dev/tty and prints its terminal name, then it names the run's terminal, not the host's
  - Given the run ends, when the host reads the controller, then the read ends
- **SR-012** (P2): Free-threaded wheels MUST be published only when the binding's concurrency tests pass on a free-threaded lane on every platform, and the module MUST declare that it does not need the interpreter lock only then.
  - Mitigates: `threat.free-threaded-race` via `mitigation.free-threaded-tested`
  - Given Python 3.15t and 16 threads sharing one cage, spawning, streaming, waiting and closing runs concurrently, when the tests run, then all pass, no caged process outlives its handle and the interpreter lock stays disabled
- **SR-013** (P2): Every new wheel and CI lane MUST be built from the tagged commit by SHA-pinned actions and published only through the existing trusted-publishing workflow.
  - Mitigates: `threat.new-artifacts-unpinned` via `mitigation.same-release-path`
  - Given the release workflow with the free-threaded wheels, when the workflows gate runs, then every action is SHA-pinned and the wheels are published by the trusted-publishing job
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An agent host in either language runs a package install
  with network to one registry only by adding one call to an offline
  run's code.
- **SC-002**: The first line of a caged command's output reaches the
  host within 100 ms of being written, on every platform lane.
- **SC-003**: A denial reaches the violation stream within 1 s of
  happening (the monitor's own latency), on every platform lane.
- **SC-004**: Every Rust capability in the Context table except the
  separate link-audit call is reachable from both languages, with
  identical results for the same policy and command.
- **SC-005**: The binding test suites pass on every runtime of FR-011 on
  every platform lane, with no skipped test.

## Assumptions

- The Rust proxy, `suggest`, `explain`, `diff`, the violation receiver
  and `Tty::NewPty` behave as shipped in 0.8.0; this record adds no
  enforcement of its own.
- Spec 055 lands its shapes first or together; where it has not, the
  bindings build the same public shapes on today's Rust API, so nothing
  is renamed when 055 lands.
- The build toolchain (PyO3, maturin) supports the free-threaded stable
  ABI at plan time; otherwise free-threaded wheels are deferred.

## Out of Scope

- The transparent relay of the same pull request (needs a record of its
  own), Bun, Deno, browsers, Windows; a separate link-audit call; a
  resolver override for the proxy; Node.js 24 as its own lane.
