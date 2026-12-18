# Feature Specification: A fast and bounded spawn path

**Feature Branch**: `054-spawn-path` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-18); SC-002 and SC-003's proxied bound await a measurement on an idle reference host (T031)

**Input**: procage is meant for long-running hosts that spawn many short commands (an MCP host, an agent harness, a build tool): one cage, thousands of runs. A review of the spawn path in 0.8.0 found that such a host pays for work that does not depend on the run, and in one case keeps memory it never gives back. A cached macOS spawn costs more than the published target; a proxied macOS spawn compiles its profile every time and grows the compile cache without bound; on Linux, ending a run and waiting for the violation record poll with sleeps, and ending a run signals descendants by a pid read from `/proc`, which another process may have taken meanwhile. This change makes the spawn path bounded in memory, free of polling, race-free where the kernel allows it, and measurably faster, without weakening any check.

## Context

Reviewed on 2026-12-18 against procage 0.8.0.

1. **The macOS compile cache never evicts.** Compiled profiles are kept in
   one process-wide map keyed by the full profile text and its parameters.
   Nothing is ever removed, and every lookup copies and hashes the whole
   profile text.
2. **Every proxied macOS spawn compiles.** With `CageOptions::with_proxy`,
   each spawn binds fresh loopback listeners and passes their ports to the
   profile as parameters, so that the child can reach its own proxy and no
   other (escape class R-36). A new port is a new cache key: each proxied
   spawn pays a full compile (9–12 ms, the "new policy per spawn" row
   below) and adds one entry that is never freed. A host that runs 100,000
   proxied commands keeps 100,000 compiled profiles.
3. **The run-marker parameters vary only per slot.** A forking or reporting
   policy binds a run marker per run. Slots are taken lowest-free-first and
   reused once a run's processes are gone, so sequential runs use slot 0
   (compiled with the cage) and concurrent runs compile one profile per
   extra slot, once. A slot retired by `detach` or a failed kill is never
   reused, so its compiled profile is dead weight. This is the design the
   constitution allows ("run-marker slots ... without defeating the
   cache") and it stays; only the dead entries are a defect.
4. **The proxy waits by sleeping.** Each run's accept loop polls a
   non-blocking listener and sleeps 10 ms when nothing is pending, so the
   child's first proxied connection waits up to 10 ms, and each idle run
   keeps a thread waking 100 times a second.
5. **Linux waits by sleeping.** Ending a run with violation reporting
   waits for the supervisor in 2 ms sleeps (up to 1 s and 2 s), and the
   blocking wait for a tokio-managed child sleeps 1 ms between checks.
6. **Linux ends descendants by pid.** Ending a run lists the child's
   descendants and the members of its session from `/proc` and signals each
   by pid. Between the listing and the signal, a process may exit and its
   pid be given to an unrelated process, which then receives `SIGKILL`.
   0.7.2 narrowed this for the session and the process group; for
   descendants found by parent pid it remains. Linux has had a race-free
   handle for this since 5.3 (process file descriptors); procage needs
   Linux 5.13 (Landlock ABI 1), so every supported kernel has it, though a
   container's seccomp profile may still refuse it.
7. **The macOS link check is most of the cached cost.** Before each spawn
   procage examines the protected and hidden targets of the policy and the
   files of the secrets, trust-handoff and persistence classes, and refuses
   the spawn when one has a second name (escape class R-08: a hard link
   gives a file a name the path rules do not cover). It reads each
   directory, then asks for each file's metadata, one call per file.

Measured on 2026-12-18 (`just bench`, 300 spawns per case, median overhead
over a plain spawn; Apple M4 Pro, macOS 27.2.1 (26B131), arm64; the host
was under load, load average 13, so the absolute numbers are high; the
ratios are what this record relies on):

| Case | Overhead (median) |
|---|---|
| cached cage | 1.49 ms |
| cached cage, link check off | 0.76 ms |
| new policy per spawn (profile compiled) | 11.61 ms |
| with violation reporting | 2.20 ms |
| `sandbox-exec -p` (same profile) | 10.52 ms |

The published numbers (macOS 26.6.2, idle reference Mac) are 0.80 ms
cached and 0.50 ms with the link check off; the benchmarks record set a
target of 0.3 ms, which has never been met. On both builds the link check
is a third to a half of the cached cost. A proxied spawn is not yet a
benchmark case; by the mechanism above it costs a compile.

## Clarifications

### Session 2026-12-18

- Q: How is the compile cache bounded? → A: In two layers. Each cage owns
  the compiled profiles of its own slots (run-marker slot and proxy slot),
  found by index on the spawn path with no hashing and no copy of the
  profile text, dropped when the slot is retired and when the cage is
  dropped. The process-wide cache stays (the constitution allows it, and
  the Python and Node.js one-call helpers build a cage per call, which it
  makes cheap) but holds only what a new cage can reuse, keyed by a
  SHA-256 digest of the profile and its parameters, at most 32 entries,
  least recently used out first. Profiles bound to a cage's proxy ports are
  never put in it: no other cage can use them. The bound is a fixed
  number, not an option: it is large enough for any host that reuses
  cages, and a host that builds a new policy per spawn pays a compile
  either way. Digest: SHA-256 is already a dependency (receipts); a
  64-bit hash was rejected because a collision would apply another
  policy's profile.
- Q: How does a proxied spawn hit the cache, keeping "a run reaches only
  its own proxy"? → A: A cage with a proxy keeps a pool of listener slots,
  like the run-marker slots: slot k is one loopback listener per protocol,
  bound once, with its ports compiled into the cage's profile for slot k.
  A run takes the lowest free slot and holds it until no process of the
  run is left (the run-marker rule); then its pending connections are
  closed unserved and the slot is free. Sequential runs all use slot 0,
  bound and compiled when the cage is made, so a proxied spawn costs what
  a cached spawn costs; concurrent runs compile one profile per extra slot,
  once. A slot retired by `detach` or a failed kill keeps its listeners
  bound, unserved, until the process exits, so its port can never be
  handed to a later run that a survivor could then reach. Alternatives
  rejected: a profile without ports (any loopback port, which breaks
  R-36); one shared listener told apart by the peer's process (macOS gives
  no reliable peer identity for a loopback TCP connection).
- Q: The proxy accept loop? → A: It blocks in `accept` and is woken for
  shutdown by the flag plus one connection procage makes to the listener
  itself; no sleeps, no new dependency.
- Q: Linux waits? → A: The wait for the supervisor's end becomes a
  notification with the existing deadlines (1 s, 2 s) as its timeouts; the
  blocking wait for a tokio-managed child waits for its exit without
  reaping it (`waitid` with `WNOWAIT`), then lets tokio collect the
  status. The async path already awaits exit without polling; procage
  adds no reactor code of its own.
- Q: Linux run ending and pid reuse? → A: Process file descriptors. The
  direct child's is opened at spawn (it cannot be reused before it is
  reaped). A descendant or session member found in `/proc` is opened, its
  start time read again and compared with the listing, and signalled
  through the descriptor only when they match; a mismatch means the pid
  is another process's and it is left alone. The `/proc` listing stays:
  procage uses no PID namespace, so it is the only way to find
  descendants. Where the caller's own seccomp profile refuses the call
  (some container runtimes), the probe records it and the 0.8.0 path
  applies, which is no weaker than today; `linux::probe()` reports which.
  All of this runs in the parent; nothing new runs between fork and exec.
- Q: Can the link check skip directories that did not change? → A: No. A
  hard link made elsewhere changes the target file's link count and change
  time, never its directory's modification time, so a per-directory cache
  would let a newly planted link through. The check stays a full walk
  before every spawn; on macOS it reads each directory and its entries'
  link counts in bulk (one call per batch of entries instead of one per
  file), and must find exactly what the per-file walk finds.
- Q: Targets (scope rule: best in class, no overengineering)? → A:
  Medians over a plain spawn, 300 spawns, idle reference hosts, as the
  benchmark docs state them: macOS cached ≤ 0.55 ms (from 0.80 ms on
  26.6.2), with the link check itself ≤ 0.12 ms; macOS proxied ≤ the
  cached number + 0.15 ms (from about 9–11 ms); Linux T1 ≤ 1.05 ms and T2
  ≤ 0.35 ms (no regression), with violation reporting ≤ cached + 0.10 ms
  on both tiers. The benchmarks record's 0.3 ms macOS target is revised
  to the measured number, by that record's own rule; procage does not
  claim 0.3 ms.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A long-running host stays bounded (Priority: P1)

A host that keeps one process alive for days and spawns caged commands
under many policies, or under one proxied cage, holds a bounded amount of
compiled profile data.

**Why this priority**: unbounded growth in a host that runs for days is a
defect, not a cost; it ends in the host being killed.

**Independent Test**: build 10,000 cages from distinct policies, and run
10,000 proxied spawns from one cage, then count the compiled profiles the
process holds and its resident memory.

**Acceptance Scenarios**:

1. **Given** 10,000 cages made from 10,000 distinct policies and dropped,
   **When** the process-wide cache is inspected, **Then** it holds at most
   32 compiled profiles.
2. **Given** one proxied cage, **When** it runs 10,000 sequential spawns,
   **Then** no spawn compiles a profile and the compiled profiles the
   process holds are the same before and after the loop.
3. **Given** a cage that ran 8 concurrent runs, **When** the cage is
   dropped, **Then** the compiled profiles of its slots are freed.
4. **Given** a run that was detached, **When** its slot is retired,
   **Then** the slot's compiled profile is freed and its listeners (if
   proxied) stay bound, unserved.

---

### User Story 2 - A proxied spawn costs what a cached spawn costs (Priority: P1)

A caller using `CageOptions::with_proxy` on macOS pays no profile compile
per spawn, and the child's first proxied connection is served without
delay, while each run still reaches only its own proxy.

**Why this priority**: the proxy is the recommended way to give agents
network access; today each such spawn costs ten times a cached one.

**Independent Test**: the benchmark's new proxied case; the R-36 escape
canary under sequential and concurrent runs.

**Acceptance Scenarios**:

1. **Given** a proxied cage on macOS, **When** 300 sequential spawns run,
   **Then** the median overhead is at most the cached case's + 0.15 ms.
2. **Given** two concurrent proxied runs of one cage, **When** each child
   tries the other's proxy port, **Then** both connections are refused by
   the kernel and each run's own proxy works.
3. **Given** a run that ended with a connection still queued on its
   listener, **When** the next run takes the same slot, **Then** the queued
   connection is closed unserved and is not attributed to the new run.
4. **Given** a detached proxied run whose process survives, **When** later
   runs of the same cage proxy traffic, **Then** the survivor cannot reach
   any of their listeners.
5. **Given** a proxied child, **When** it opens its first connection,
   **Then** the proxy accepts it within 1 ms (median), not after a sleep.

---

### User Story 3 - Ending a Linux run never signals a stranger (Priority: P1)

Ending a run on Linux signals only processes of the run, even when a
descendant exits and its pid is reused between the listing and the
signal.

**Why this priority**: `SIGKILL` to an unrelated process of the same user
is a correctness and safety defect of the host, whatever the cage.

**Independent Test**: a stress test that recycles pids quickly while
ending runs with many short-lived descendants, with sentinel processes
that must survive.

**Acceptance Scenarios**:

1. **Given** a kernel and runtime that allow process file descriptors,
   **When** a run ends while its descendants exit and their pids are
   reused by sentinel processes, **Then** no sentinel is signalled, over
   10,000 runs.
2. **Given** a runtime whose seccomp profile refuses them, **When** a run
   ends, **Then** the 0.8.0 path applies and `linux::probe()` reports it.
3. **Given** a run with descendants, **When** `kill_all` returns, **Then**
   no process of the run is left, on T1 and T2, as before.

---

### User Story 4 - No polling on the spawn and end paths (Priority: P2)

Waiting for a run's end, its violation record or a proxy connection wakes
on the event, not on a timer.

**Why this priority**: sleeps add latency to every run and keep threads
waking in an idle host.

**Independent Test**: time `kill_all` with violation reporting on T1 and
T2; count wake-ups of an idle proxied run.

**Acceptance Scenarios**:

1. **Given** violation reporting on Linux, **When** a run ends, **Then**
   the record is complete as soon as the supervisor ends, and the median
   cost of the reporting case is at most the cached case's + 0.10 ms.
2. **Given** a tokio-managed child, **When** its run ends through the
   blocking path, **Then** the wait returns when the child exits.
3. **Given** an idle proxied run, **When** 1 s passes, **Then** its proxy
   threads have not woken.

---

### User Story 5 - A cheaper macOS link check that misses nothing (Priority: P2)

The link check before each macOS spawn costs at most 0.12 ms (median) on
the reference Mac and finds every finding the per-file walk finds.

**Why this priority**: it is the largest part of the cached spawn; the
check itself must stay, unchanged in what it finds.

**Independent Test**: an equivalence test over generated trees (hard
links inside and outside protected trees, symbolic links, unreadable
directories, walk limit reached); the benchmark's cached case.

**Acceptance Scenarios**:

1. **Given** trees with protected files that have second names, **When**
   the check runs, **Then** its findings, completeness and visited count
   equal the per-file walk's.
2. **Given** a hard link planted between two spawns of one cage, in a
   directory the check never reads, to a protected file, **When** the
   second spawn starts, **Then** it is refused.
3. **Given** a directory that cannot be read in bulk, **When** the check
   runs, **Then** the result is incomplete, never clean.

### Edge Cases

- **A policy reused across cages**: a new cage finds its slot-0 profile in
  the process-wide cache (if among the 32 most recent) and compiles
  nothing.
- **More than 32 policies in rotation**: the least recently used is
  compiled again when needed; correctness is unaffected.
- **Concurrent proxied runs beyond the pool**: the pool grows by one slot
  (bind, compile once) per extra concurrent run; it does not shrink while
  the cage lives.
- **A port the pool wants is taken**: the slot binds new ports and
  compiles for them; nothing else changes.
- **A retired slot**: never reused; its compiled profile is freed and its
  listeners stay bound and unserved until the process exits (one or two
  descriptors per detached proxied run).
- **`Cage::exec`**: no handle and no run end; unchanged, except that a
  proxied cage cannot `exec` (already the case).
- **Process file descriptors refused by the caller's seccomp profile**:
  the 0.8.0 path, reported by the probe.
- **A descendant that exits between listing and opening**: the open fails
  or the start time differs; it is skipped and the next round of the
  listing finds no process of that pid in the run.
- **Linux run ending under `Lifetime::Tree`**: unchanged in what it
  reaches; only how it signals changes.
- **Link check on Linux**: unchanged; its cost on Linux is small (0.04 ms
  of 1.05 ms on T1 in the published numbers).
- **Inside another sandbox**: the benchmark refuses to run, as before.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The process-wide compile cache MUST hold at most 32 compiled
  profiles, evicting the least recently used, and MUST be keyed by a
  SHA-256 digest of the profile text and every parameter (name and value,
  length-prefixed).
- **FR-002**: A cage MUST hold the compiled profiles of its own slots and
  find them on the spawn path without hashing or copying the profile text;
  a retired slot's profile and all of a dropped cage's profiles MUST be
  freed.
- **FR-003**: Profiles bound to a cage's proxy ports MUST NOT enter the
  process-wide cache.
- **FR-004**: A proxied cage on macOS MUST keep a pool of listener slots;
  slot 0 MUST be bound and compiled when the cage is made; a run MUST hold
  its slot until no process of the run is left; a freed slot's pending
  connections MUST be closed unserved before reuse; a retired slot's
  listeners MUST stay bound and unserved until the process exits.
- **FR-005**: Each run MUST reach only its own proxy (R-36), and every
  proxied connection and refusal MUST be attributed to the run that made
  it, under sequential and concurrent runs.
- **FR-006**: The proxy accept loop MUST block until a connection or a
  shutdown, with no timed sleeps, on macOS and Linux.
- **FR-007**: On Linux, ending a run with violation reporting MUST wait
  for the supervisor by notification, keeping today's deadlines as
  timeouts; the blocking wait for a tokio-managed child MUST wait for exit
  without polling.
- **FR-008**: On Linux, where the probe finds process file descriptors
  usable, ending a run MUST signal the child, its descendants and its
  session members only through process file descriptors whose identity
  (start time) was confirmed after opening; elsewhere the 0.8.0 path
  MUST apply and `linux::probe()` MUST report which path is in use.
- **FR-009**: The macOS link check MUST read link counts in bulk per
  directory and MUST return the same findings, completeness and visited
  count as the per-file walk on every input; any bulk read error MUST make
  the result incomplete.
- **FR-010**: No check MAY be skipped or cached between spawns: the link
  check, the handoff snapshot, the service-socket search and the probes
  run as often as in 0.8.0.
- **FR-011**: The spawn benchmark MUST gain a proxied case and a
  run-end case (spawn, then `kill_all`, with violation reporting; every
  case now ends its run with `kill_all`, so the reporting row is that
  case) and the proxy's first-connection latency, and the
  benchmark docs MUST state the new medians with host, build and date, and
  the revised macOS target.
- **FR-012**: No new crate dependency; no new public API beyond the probe
  field of FR-008 and `procage_proxy::Run::close`, which tells the cage
  whether a run's accept loops ended before its listeners are reused
  (added by the plan). The bulk-record parser is reachable as the hidden
  module `procage::audit::bulk` for its fuzz target only; it is not part
  of the documented API.

### Key Entities

- **Slot profile table**: per cage, the compiled profile for each
  (run-marker slot, proxy slot) in use; freed with the slot or the cage.
- **Process-wide compile cache**: at most 32 compiled profiles that any
  cage can reuse, keyed by digest.
- **Proxy listener slot**: one loopback listener per protocol, owned by a
  cage, held by at most one run at a time; free, held or retired.
- **Process handle (Linux)**: a process file descriptor whose identity was
  confirmed against the `/proc` listing before any signal.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): A spawn MUST be caged by the profile compiled for exactly its policy, run-marker slot and proxy slot; the process-wide cache MUST be keyed by a SHA-256 digest over the length-prefixed profile text and every parameter name and value.
  - Mitigates: `threat.cache-wrong-profile` via `mitigation.digest-and-slot-keys`
  - Given two policies whose profiles differ in one parameter value, and two whose parameter boundaries are shifted (name ab value c, name a value bc), when both are compiled and cached, then each spawn applies its own profile, checked by a caged probe the other profile would allow
  - Given one cage with 4 concurrent forking runs, when each run's child probes for its own marker and another run's marker, then each finds only its own
- **SR-002** (P1): The process-wide compile cache MUST hold at most 32 compiled profiles; profiles bound to proxy ports MUST NOT enter it; a cage MUST free the profile of a retired slot and all its slot profiles when dropped.
  - Mitigates: `threat.cache-unbounded` via `mitigation.bounded-cache`
  - Given 10,000 cages from distinct policies, each dropped, when the cache is inspected, then it holds at most 32 profiles
  - Given one proxied cage on macOS, when it runs 10,000 sequential spawns, then no spawn compiles and the number of compiled profiles the process holds does not change
  - Given a cage that ran 8 concurrent runs, one of them detached, when the cage is dropped, then none of its slot profiles remains
- **SR-003** (P1): Each run MUST reach only its own proxy listeners; a proxy slot MUST be held until no process of its run is left, and a retired slot MUST never be reused and its listeners MUST stay bound and unserved until the process exits.
  - Mitigates: `threat.proxy-attribution-lost`, `threat.proxy-slot-crosses-runs`, `threat.retired-slot-reused` via `mitigation.slot-lifecycle`
  - Given two concurrent proxied runs of one cage on macOS, when each child connects to the other's proxy port, then the kernel refuses both, and each run's own proxy works
  - Given a detached proxied run whose child survives, when 20 later runs of the same cage take slots and the survivor connects to every port it can name, then it reaches none of their listeners
- **SR-004** (P2): Every proxied connection and refusal MUST be recorded under the run that made it; connections queued on a freed slot MUST be closed unserved before the slot is reused.
  - Mitigates: `threat.proxy-attribution-lost`, `threat.proxy-slot-crosses-runs`, `threat.retired-slot-reused` via `mitigation.slot-lifecycle`
  - Given a run that ends with a connection queued on its listener, when the next run takes the same slot, then the queued connection is closed without being served and appears in no run's record
  - Given two concurrent proxied runs with violation reporting, each refused one host, when the records are read, then each holds exactly its own refusal
- **SR-005** (P1): On Linux, where process file descriptors are usable, ending a run MUST signal processes only through a process file descriptor whose identity was confirmed after opening, and MUST NOT signal a process outside the run.
  - Mitigates: `threat.pid-reuse-signal` via `mitigation.pidfd-confirmed`
  - Given T1 and T2 with forced pid reuse by sentinel processes, and runs with short-lived descendants, when 10,000 runs end through kill_all, then no sentinel receives a signal and no process of any run is left
  - Given a descendant that exits between the listing and the open, when the run ends, then nothing is signalled for that pid
- **SR-006** (P2): Waits on the run-end and proxy paths MUST wake on their event without timed sleeps and MUST keep a deadline, so no lost event blocks kill_all, drop or proxy shutdown.
  - Mitigates: `threat.lost-wakeup` via `mitigation.bounded-waits`
  - Given violation reporting on T1 and T2 from a parent with 8 threads ending runs concurrently, when 1,000 runs end, then every kill_all returns and every record is complete
  - Given an idle proxied run, when 1 s passes and then the run ends, then its accept threads did not wake during the second and exit at the end
- **SR-007** (P1): The macOS link check MUST walk every target before every spawn and MUST return the same findings, completeness and visited count as the per-file walk; a short or failed bulk read MUST make the result incomplete, and the record reader MUST be bounded and never panic.
  - Mitigates: `threat.hostile-tree-walk`, `threat.link-check-misses` via `mitigation.walk-equivalence`
  - Given a generated corpus of trees with hard links inside and outside protected trees, symbolic links, unreadable directories and the walk limit reached, when both walks run, then their results are equal on every tree
  - Given a cage whose first spawn passed the check, when a hard link to a protected file is made in a directory the check never reads, then the cage spawns again, then the spawn is refused
  - Given arbitrary bytes as a bulk directory buffer (fuzz target), when the reader parses it, then it returns entries or an error, never panics, and reads no byte past the buffer
- **SR-008** (P3): linux::probe() MUST report whether run ending uses process file descriptors, and the fallback MUST be the 0.8.0 run-ending path, unweakened.
  - Mitigates: `threat.pidfd-fallback-silent` via `mitigation.probe-reports-path`
  - Given a container whose seccomp profile refuses pidfd_open, when probe() is read and a run with descendants ends, then the probe reports the fallback and no process of the run is left
- **SR-009** (P3): A retired proxy slot MUST keep only its listeners (one per protocol) and no accept thread, and a slot MUST be retired only after detach, a failed kill, an undelivered record or accept loops that did not stop in time
  - Mitigates: `threat.retired-listeners-exhaust` via `mitigation.bounded-retirement`
  - Given a proxied cage on macOS and a run that is detached, when its slot is retired, then the process holds one more listener per protocol of the policy, no more proxy threads than before the run, and the slot's compiled profile is freed
  - Given a run that ended cleanly, when its slot is released, then the slot is free and the next run reuses its ports
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: After 10,000 distinct policies, the process-wide cache holds
  ≤ 32 compiled profiles; after 10,000 sequential proxied spawns of one
  cage, 0 spawns compiled and the process's compiled profiles did not
  grow. Resident memory growth over the second loop: no growth beyond
  noise (≤ 1 MiB); measured +48 KiB over 10,000 spawns (research.md).
- **SC-002**: macOS cached spawn ≤ 0.55 ms median overhead and the link
  check ≤ 0.12 ms of it, on the idle reference Mac (macOS 26 or 27).
  Before: 0.80 ms and about 0.30 ms on 26.6.2. Not yet shown: measured
  under load on 27.2 (load average about 9) the cached spawn was 1.21 ms
  and the link check 0.34–0.40 ms, against 1.36 ms and 0.50 ms for 0.8.0
  in the same session (research.md); the idle measurement is open.
- **SC-003**: macOS proxied spawn ≤ cached + 0.15 ms median overhead
  (before, a compile, 9–12 ms); first proxied connection accepted within
  1 ms median (before, up to 10 ms). Under load on 27.2: proxied cached
  + 0.25–0.42 ms (bound not yet shown; idle measurement open), first
  connection 0.09–0.17 ms (met).
- **SC-004**: Linux T1 ≤ 1.05 ms and T2 ≤ 0.35 ms cached median overhead
  (no regression from the published numbers), and the reporting case
  ≤ cached + 0.10 ms on both tiers. Measured in Docker on the same Mac:
  T1 1.02 ms, T2 0.32–0.35 ms, reporting + 0.09 and + 0.07 ms (met).
- **SC-005**: 0 unrelated processes signalled in 10,000 run endings under
  forced pid reuse on T1 and T2 with process file descriptors.
- **SC-006**: The bulk link check and the per-file walk agree on 100% of
  the equivalence corpus, and a link planted between two spawns is
  refused in 100% of trials.
- **SC-007**: The R-36 and R-08 escape canaries and every lifetime test
  pass unchanged on macOS, T1 and T2.

## Assumptions

- The reference Mac is the maintainer's Apple M4 Pro, measured idle; the
  numbers of 2026-12-18 above were taken under load and are used only for
  ratios.
- `getattrlistbulk` (macOS 10.10 and later) returns link counts and file
  ids for directory entries without following symbolic links; the plan
  measures it against the per-file walk before relying on it.
- Process file descriptors (`pidfd_open`, Linux 5.3; `pidfd_send_signal`,
  5.1) exist on every supported kernel (5.13 and later); some container
  seccomp profiles refuse them, hence the probe.
- The tokio version procage supports awaits child exit without polling;
  the plan confirms it.
- Bytecode size per compiled profile was measured at 8–10 KiB for the v3
  presets (research.md R1); the bound is by count (32, stated in the
  changelog), which with that size holds about 320 KiB of bytecode.

## Out of Scope

- The cost of violation reporting on macOS (1.53 ms published), which
  comes from the monitor's start-up fence; a separate record.
- A race-free handle for macOS descendants: macOS has no process handle
  that can signal a non-child; the run-marker probe stays.
- Compiling profiles ahead of time or off the spawn thread.
- A PID namespace on Linux T1 (it would change what the child sees).
