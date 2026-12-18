# Implementation Plan: A fast and bounded spawn path

**Branch**: `054-spawn-path` (local planning; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

Five independent changes on the spawn and end paths, none of which removes
a check:

1. **Compile cache in two layers (macOS).** Each cage owns a table of the
   profiles compiled for its (run-marker slot, proxy slot) pairs, found by
   integer key; the process-wide cache keeps at most 32 profiles that a
   new cage can reuse, keyed by SHA-256 over the length-prefixed profile
   text and parameters, least recently used out.
2. **A pool of proxy listener slots per proxied cage (macOS).** Slot 0 is
   bound and compiled with the cage; a run holds the lowest free slot
   until no process of the run is left; a freed slot's queued connections
   are closed unserved; a retired slot keeps its listeners bound, unserved,
   until the process exits. A proxied spawn then costs a cached spawn.
3. **A blocking proxy accept loop** (`procage-proxy`, both platforms): no
   sleeps; shut down by a stop flag plus a wake (a connection to the
   listener on macOS, `shutdown` of the listening socket on Linux, where
   the listener lives in the child's network namespace), with a deadline.
4. **Linux run ending by process file descriptors**, identity confirmed by
   the start time from `/proc`; the supervisor's end and the tokio child's
   exit are waited for by notification (`Condvar`, `waitid` with
   `WNOWAIT`).
5. **A bulk macOS link check** (`getattrlistbulk`): one call per batch of
   directory entries instead of one `lstat` per entry; same findings,
   completeness and visited count as the per-file walk, which stays for
   Linux and as the test oracle.

Plus a memory soak test, two new benchmark cases (proxied; spawn then
`kill_all` with reporting) and re-measured numbers.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024)
**Primary Dependencies**: `libc` 0.2.191 (`getattrlistbulk`, `attrlist`, `waitid`, `WNOWAIT`, `SYS_pidfd_open`, `SYS_pidfd_send_signal`), `sha2` (already a dependency, receipts); no new dependency
**Storage**: N/A (in memory only)
**Testing**: `cargo test` (macOS: lib, `spawn_macos`, `escape_macos`, `proxy`, `tokio`), Docker T1/T2 lanes (`just linux`, `just linux-t1`), kernel facts, `just bench`, a new fuzz target `bulk` (`crates/procage/fuzz`)
**Target Platform**: macOS 26 and 27 (arm64), Linux ≥ 5.13
**Project Type**: library (+ Python and Node.js bindings, unchanged)
**Performance Goals**: SC-002..SC-004 (spec)
**Constraints**: constitution IV (nothing new between fork and exec; `unsafe` only in `sys`); FR-010 (no check skipped); FR-012 (no new crate, public API only the probe field)
**Scale/Scope**: `procage` (macOS and Linux backends, `audit`, `unix`, `proxied`), `procage-proxy`, benches, docs

## Design

### 1. Compiled profiles (macOS) — `macos/profiles.rs` (new)

- **`Bytecode`**: the compiled bytes (`Arc<[u8]>` inside a small struct)
  whose creation and drop update two process counters (compiles, live
  profiles), read by `testing`. Two relaxed atomics: no lock.
- **Process-wide cache**: `Mutex<Vec<([u8; 32], Arc<Bytecode>)>>`, at most
  32 entries, most recent first (a hit moves its entry to the front; an
  insert past 32 drops the last). Linear search over 32 fixed-size keys;
  no extra crate.
- **Key**: SHA-256 over `u64` length + profile bytes, `u64` parameter
  count, then per parameter `u64` length + name + `u64` length + value
  (little-endian lengths). Computed only when a cage is made, never on the
  spawn path.
- **What enters it**: only the profile a cage is made with (slot 0, or no
  slot) of a cage without a proxy. Slot k > 0 profiles and every
  proxy-bound profile go into the cage's own table only (FR-003).
- **Slot table** (per cage, shared by its clones and its runs through
  `Arc<Slots>`): `Mutex<BTreeMap<(u32, u32), Arc<Bytecode>>>`, keyed by
  (run-marker slot, proxy slot); `u32::MAX` stands for "none". The cage's
  own profile is the (0, 0) entry, held in a field, so a sequential run
  takes no lock beyond the slot it takes. A miss compiles with exactly
  that pair's parameters and inserts (filled only from that compile,
  SR-001).
- **Freeing**: a run whose run-marker slot is retired removes that slot's
  entries from its cage's table; every insert also drops entries whose
  run-marker slot another cage's run retired (`lifetime::retired`); the
  table goes with the last `Arc` (cage clones and live runs).

### 2. Run-marker slots — `macos/lifetime.rs`

`taken` becomes a map slot → `InUse | Retired`. `Run` gains a `Drop` that
marks its slot retired unless `free` consumed it (today retirement is
"never removed"; the behaviour is the same, the state is now readable).
`lifetime::retired(slot)` answers the table pruning.

### 3. Proxy listener pool (macOS) — `proxied.rs`

- `Pool` (inside `Slots`): `Mutex<Vec<ProxySlot>>`; a `ProxySlot` is one
  `TcpListener` per protocol (bound to `127.0.0.1:0`), its addresses and
  the profile overrides (`PROXY_HTTP_PARAM`/`PROXY_SOCKS_PARAM` =
  `localhost:<port>`), and a state `Free | Held | Retired`.
- `Cage::with_options` binds slot 0 and compiles the cage's profile with
  slot 0's overrides (and run-marker slot 0 when forking or reporting).
- A spawn takes the lowest `Free` slot (binding a new one when none is
  free: one bind, one compile, once), passes `try_clone`s of its
  listeners to `Proxy::serve`, and keeps a `Lease` (run-marker `Run` and
  proxy slot index) in the `Child`.
- Run end (`Child::end`): the proxy `Run` is closed first
  (`procage_proxy::Run::close`, which reports whether every accept loop
  ended in time); when the run ended (no process left) and the record was
  delivered and the accept loops ended, the slot's queued connections are
  accepted without blocking and closed unserved, then the slot is `Free`.
  Otherwise, and on `detach` or a failed spawn, the slot is `Retired`:
  its listeners are leaked (`mem::forget`), so their ports stay bound and
  unserved until the process exits and can never be handed to a later
  run (R-36).
- Linux is unchanged in shape: each run's listeners are made in the
  child's own network namespace at the policy's ports, so no compile and
  no pool are needed there.

### 4. Blocking accept — `procage-proxy/src/lib.rs`

- `serve` sets each listener blocking and keeps a `try_clone` of it in
  `Run` (for the wake). The accept loop blocks in `accept`; after each
  return it checks the stop flag, and a connection accepted after the
  stop is closed unserved.
- `Run::close(self) -> bool` (new, public) and `Drop`: set the stop flag
  under the connection lock, shut down every connection, wake each loop
  (Linux: `shutdown(SHUT_RDWR)` on the listening socket, which makes a
  blocked `accept` return `EINVAL`; elsewhere: a connection to the
  listener's own address, with a 100 ms connect timeout), then wait until
  the loops have ended, at most 1 s (a `Condvar` counting live loops).
  `close` returns whether they all ended.
- Errors: `ConnectionAborted`/`Interrupted` → accept again; resource
  exhaustion (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`) → wait on the stop
  `Condvar` for 50 ms, woken at once by a stop (the queue still holds the
  connection, so accepting again at once would spin); any other error ends
  the loop. The idle loop never wakes.

### 5. Linux waits — `linux/supervisor.rs`, `linux/child.rs`, `unix.rs`

- `Done` (new, `supervisor.rs`): `Mutex<bool>` + `Condvar`; the supervisor
  thread sets it when no process of the run is left; `Child::end` and
  `settle` wait on it with today's deadlines (2 s, 1 s).
- `Proc::wait` for a tokio child: `sys::wait_exit(pid)` =
  `waitid(P_PID, pid, WEXITED | WNOWAIT)` (retried on `EINTR`), which
  blocks until exit without reaping; then tokio's `try_wait` reaps and
  keeps the status. Both `sys` modules get it (macOS has `waitid` and
  `WNOWAIT` too). `ECHILD` (reaped elsewhere) falls through to `try_wait`.

### 6. Linux run ending — `linux/child.rs`, `linux/sys.rs`, `linux/probe.rs`

- `sys::pidfd_open(pid) -> Result<OwnedFd, i32>` and
  `sys::pidfd_kill(&OwnedFd) -> Result<(), i32>` (`SIGKILL` through
  `pidfd_send_signal`), raw syscalls.
- `Probe` gains `pidfd_errno: Option<i32>`: `None` when
  `pidfd_open(getpid())` and `pidfd_send_signal(fd, 0)` work; otherwise
  the errno (`ENOSYS`/`EPERM` under a seccomp profile that refuses them).
- The `/proc` listing also reads each process's start time (field 22).
  `Child` opens the direct child's descriptor in `adopt` (not reaped yet,
  so not reusable). Ending a run signals the child through it, and each
  descendant and session member by: open its descriptor, read
  `/proc/<pid>/stat` again, signal through the descriptor only when the
  start time equals the listing's; otherwise skip it (it is another
  process, or gone). Without process file descriptors the 0.8.0 path
  (`kill(pid)`) applies, as the probe reports.
- All of this runs in the parent; the child sequence is unchanged.

### 7. Bulk link check (macOS) — `audit.rs`, `macos/sys.rs`, `audit/bulk.rs` (new, safe)

- The link check walk works on a small `Meta` (kind, link count, device,
  inode, owner) instead of `std::fs::Metadata`; the handoff snapshot keeps
  its own walk unchanged (FR-010).
- A directory is listed by a `List` function: per-file (`read_dir` +
  `symlink_metadata`; Linux, and the oracle in tests) or bulk (macOS):
  `open(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, `fstat` (a
  directory on another device is not read, as the per-file walk does by
  the entry's `lstat`, which crosses mount points), then
  `getattrlistbulk` with `ATTR_CMN_RETURNED_ATTRS | NAME | DEVID | OBJTYPE
  | OWNERID | FILEID | ERROR` and `ATTR_FILE_LINKCOUNT`,
  `FSOPT_PACK_INVAL_ATTRS`, into a 32 KiB buffer reused for the walk.
- The parser (`audit::bulk::parse`, safe code, `#[doc(hidden)] pub` for the
  fuzz target) reads each record with bounds checks: record length within
  the buffer and ≥ the fixed part, name reference inside the record and
  NUL-terminated, no byte read past the buffer; any violation is an
  error, which makes the result incomplete. An entry whose `ERROR` is set
  or whose required attributes were not returned counts as an unreadable
  entry (incomplete), as a failed `lstat` does.
- Entries are visited in the order the directory yields them in both
  listers; the equivalence test compares findings, completeness and
  visited count on a generated corpus (research R2).

### 8. Benchmarks, soak, docs

- `benches/spawn.rs`: a proxied case (macOS; Linux T1) under
  `--features proxy` (the `bench` recipe passes it) and a run-end case:
  every case ends its run with `kill_all`, so the reporting case is
  spawn, `kill_all`, with violation reporting; and the proxy's
  first-connection latency.
- Soak test (`tests/soak.rs`, macOS and Linux): 10,000 distinct-policy
  cage creations are not practical in a test (a compile each, ~10 ms), so
  the bound is tested on the cache structure with 10,000 keys and through
  the API with 40 policies; the proxied loop runs `PROCAGE_SOAK` spawns
  (default 2,000; the record's 10,000 measured once for the docs) and
  checks compiles = 0 and live profiles unchanged, and reports resident
  memory growth.
- Docs: testing benchmark table, README performance table, proxy docs
  (listeners per cage, retired slots), `CHANGELOG.md`.

## Child call sequence (principle IV)

Unchanged. Process file descriptors, `waitid`, the bulk walk and the
proxy pool all run in the parent, before the fork or after the spawn
returned.

## Constitution Check

| Principle | Check | Status |
|---|---|---|
| I. Fail closed | No check is skipped or cached between spawns (FR-010); a bulk read error or a malformed record makes the link result incomplete, never clean; a slot whose run did not end cleanly, or whose accept loops did not stop, is retired, never reused; a pidfd mismatch skips the signal (the next listing round finds a live member again) | PASS |
| II. Types | `Meta`, `Bytecode`, slot keys as integers; the digest key is a fixed `[u8; 32]` | PASS |
| III. Kernel oracle | R-36 canaries (concurrent and survivor), R-08 canary with a link planted between spawns, pid-reuse stress on T1/T2, equivalence of the walks on real APFS trees, the probe field read in T2 | PASS |
| IV. fork/exec, unsafe | nothing new in the child; new `unsafe` (`getattrlistbulk`, `fstat`, `open`, `waitid`, `pidfd_*`, resident memory for tests) only in `macos::sys` and `linux::sys`, each with `SAFETY:`; the parser is safe code | PASS |
| V. Hygiene | retired listeners stay bound in the caller; the child gets no new descriptor (listeners are never inherited: close-on-exec, and the child's fd sweep) | PASS |
| VI. Private interfaces | no new private symbol; `getattrlistbulk` and pidfds are documented interfaces | PASS |
| VII. Library | global state: the compile cache (allowed, now bounded, with two counters of compiles and live profiles) and the run-marker slots (retired state readable); the proxy pool is per cage, not global; leaked retired listeners are the proxy's counterpart of retired markers (documented); no runtime needed | PASS |

## Decisions (implementation)

1. The cage's own (slot 0) profile is held in a field, not looked up in
   the table, so the common spawn takes no table lock.
2. The process-wide cache holds only profiles a new cage can reuse: the
   one a cage is made with, without a proxy. A slot k > 0 profile is
   bound to a run-marker slot that the next cage is unlikely to get.
3. Retired proxy listeners are leaked with `mem::forget` rather than kept
   in a global list: the effect (bound, unserved until exit) is the same
   with no new global structure.
4. `procage_proxy::Run::close` is the one public addition outside the
   probe field (FR-012 names only the probe): the cage needs to know that
   the accept loops ended before reusing a listener. It is additive and
   `procage-proxy` is its own crate.
5. Resource-exhaustion accept errors wait up to 50 ms on the stop
   `Condvar`; this is not on the idle path (SR-006 is about waking when
   nothing happens).
6. The soak and distinct-policy bounds are tested at the structure level
   for 10,000 and through the API for what a test can afford; the 10,000
   proxied spawns are run once for the record (spec SC-001).

## Project Structure

### Documentation (this feature)

```text
specs/054-spawn-path/
├── spec.md, plan.md, research.md, data-model.md, quickstart.md
├── contracts/api.md
├── threat-model.yaml, threat-model.md, security/
└── tasks.md
```

### Source Code

```text
crates/procage/src/macos/{mod.rs, profiles.rs (new), lifetime.rs, child.rs, sys.rs}
crates/procage/src/{proxied.rs, unix.rs, audit.rs, audit/bulk.rs (new), lib.rs}
crates/procage/src/linux/{child.rs, supervisor.rs, sys.rs, probe.rs, mod.rs}
crates/procage-proxy/src/lib.rs, crates/procage-proxy/tests/
crates/procage/benches/spawn.rs, crates/procage/tests/{soak.rs (new), proxy.rs, spawn_macos.rs, spawn_linux.rs, escape_macos.rs, audit.rs}
crates/procage/fuzz/ (new: target bulk)
justfile (bench features, fuzz build check), site/content/docs/{testing.md, proxy.md}, README.md, CHANGELOG.md
```
