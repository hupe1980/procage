# Research: A fast and bounded spawn path

Measured 2026-12-18 on an Apple M4 Pro, macOS 27.2.1 (26B131), arm64,
procage 0.8.0 at `7645d27`, unless stated. The host ran other test suites
at the same time; load averages are given with each timing.

## R1. Bytecode size per compiled profile

| Profile | Profile text | Bytecode | With violation reporting |
|---|---|---|---|
| `minimal` v3 | 9,850 bytes | 8,451 bytes | 9,570 bytes |
| `agent_workspace` v3 | 10,356 bytes | 8,651 bytes | 9,842 bytes |

**Decision**: the process-wide bound is a count (32). With profiles of
8–10 KiB, the cache holds at most about 320 KiB of bytecode, and no
profile text (the key is a 32-byte digest). Before this change the map
held each profile text as well (another ~10 KiB per entry), and a proxied
host added one entry per spawn: 100,000 proxied spawns kept about 1.9 GB.

**Alternatives**: a byte bound (needs sizes at insert; the count with the
measured size gives the same bound in the docs); an option for the bound
(rejected in the spec: no host needs to tune it).

## R2. `getattrlistbulk` against the per-file walk

What the link check needs per entry: kind (file, directory, symbolic
link, other), link count, device, inode and, for directories, the owner
(the "closed directory" rule). `getattrlistbulk(2)` (macOS 10.10+) returns
them for a batch of entries of an open directory: `ATTR_CMN_OBJTYPE`,
`ATTR_FILE_LINKCOUNT`, `ATTR_CMN_DEVID`, `ATTR_CMN_FILEID`,
`ATTR_CMN_OWNERID`, and `ATTR_CMN_ERROR` for an entry whose attributes
could not be read. It never follows symbolic links (it reports the link
itself, as `lstat` does).

Differences found, and how the walk keeps the results equal:

- **Mount points.** `lstat` of a mount point reports the mounted file
  system's root (another device); a bulk entry reports the directory it
  covers (same device). The bulk walk therefore checks the device of each
  directory it opens (`fstat` on the descriptor) and does not read one on
  another device, which is the per-file walk's rule. Mount points are
  directories, which the link check counts but never reports.
- **Order.** Both listers return entries in the directory's own order
  (APFS hash order); the equivalence test checks it, so a walk that hits
  the limit stops at the same entry.
- **Unreadable entries.** A failed `lstat` makes the per-file result
  incomplete; a bulk entry with `ATTR_CMN_ERROR` set, or without a
  required attribute in `ATTR_CMN_RETURNED_ATTRS`, does the same.
- **Unreadable directories.** `open` failing is `read_dir` failing; the
  same "closed directory" rule decides incomplete or skipped.

Timing (task T028; Apple M4 Pro, macOS 27.2, release build, the minimal
preset with link audit on, 163 entries in 17 directories, 2026-12-18,
load average about 14 from parallel builds): the walk by entry took
370 µs, the bulk walk 264 µs (0.71×). Of the bulk walk, about 90% is the
17 `open` + `getattrlistbulk` calls (25 µs a directory, the largest
directories 75 µs), so the remaining cost is per directory, not per
entry; the record layout measured on APFS puts `ATTR_CMN_ERROR` first
when present, and a directory's record carries no link count.

**Decision**: bulk on macOS; the per-file walk stays the implementation
on Linux (where the link check is 0.04 ms of 1.05 ms) and the oracle of
the equivalence test.

**Alternatives**: `fts(3)` (one `lstat` per entry underneath); skipping
unchanged directories by modification time (rejected in the spec: a hard
link made elsewhere changes the file's link count and change time, not
its directory's); `searchfs` (volume-wide, needs a volume that supports
it, and returns no link counts).

## R3. Does tokio wait for a child without polling?

tokio 1.54.2 (`src/process/unix/mod.rs`): on Linux with the `rt` feature
(procage enables it), a child is wrapped in a pidfd reaper that registers
the process file descriptor with the reactor and wakes on its
readiness; where `pidfd_open` fails it falls back, as on macOS, to the
`SIGCHLD` signal driver, which tries `waitpid` for the children only when
the signal arrives. Neither polls on a timer.

**Decision**: procage adds no reactor code. The only poll was procage's
own blocking `Proc::wait` for a tokio child (1 ms sleeps); it becomes
`waitid(P_PID, pid, WEXITED | WNOWAIT)`, which blocks until the child
exits without reaping it, then tokio's `try_wait` reaps it and keeps the
status (tokio's later `wait` returns the same status).

## R4. Process file descriptors and identity

- `pidfd_open(pid, 0)` (Linux 5.3) refers to the process that has `pid`
  at the time of the call; `pidfd_send_signal` (5.1) signals exactly that
  process, or fails with `ESRCH` once it has been reaped. Every kernel
  procage supports (5.13+) has both.
- A pid found in `/proc` may be reused between the listing and the open.
  After the open procage reads `/proc/<pid>/stat` again and compares the
  start time (field 22, in clock ticks since boot) with the listing's: a
  different value means the descriptor names another process, which is
  left alone. A reuse inside the same clock tick (10 ms at `HZ=100`)
  would need the pid space (at least 32,768) to wrap within that tick,
  which no host can do.
- The direct child is opened right after the spawn: until procage reaps
  it, its pid cannot be reused.
- Docker's default seccomp profile allows `pidfd_open` and
  `pidfd_send_signal` (since moby 20.10); older or custom profiles may
  return `EPERM` or `ENOSYS`. The probe records it and run ending uses the
  0.8.0 path, as the probe reports.

**Alternatives**: a PID namespace on T1 (out of scope in the spec: it
changes what the child sees); `CLONE_PIDFD` at spawn (std's `Command`
does not expose it on stable, and it covers only the direct child).

## R5. Waking a blocked `accept`

- Linux: `shutdown(fd, SHUT_RDWR)` on a listening socket makes a blocked
  `accept` return `EINVAL` (long-standing, relied on by many servers).
  This is the only wake that works for procage's Linux listeners, which
  live in the child's network namespace and cannot be connected to from
  the caller's.
- macOS: `shutdown` on a listening socket returns `ENOTCONN` and wakes
  nothing (XNU `soshutdown`). A connection to the listener's own address
  wakes it; the listener is on loopback of the caller's own stack.
- Closing the descriptor from another thread wakes neither reliably.

**Decision**: stop flag first, then the platform's wake, then wait for the
loops with a 1 s deadline; a loop that did not end retires the slot
(macOS) and never serves (the flag is checked after every `accept`).

## R6. Proxied spawn and the per-cage pool

A pool of listener slots gives each run its own ports (R-36 needs the
kernel to refuse another run's ports) while letting sequential runs reuse
slot 0's compiled profile. Alternatives rejected in the spec: a profile
without ports (any loopback port, breaks R-36), and one shared listener
telling runs apart by the peer process (macOS gives no reliable peer
identity for loopback TCP).

Held listeners per cage: one per protocol per concurrent run, plus one
per retired (detached) proxied run until exit.

## Measured at implementation (task T028, 2026-12-18)

Release build; macOS 27.2 (26B131) on an Apple M4 Pro, Linux
7.0.14-linuxkit aarch64 in Docker on the same Mac. The host was shared
with other builds (load average about 9 for the macOS runs, 23 for the
Linux runs), so the 0.8.0 build was measured in the same session,
interleaved, as the baseline.

| Median overhead | 0.8.0 build | This feature |
|---|---|---|
| macOS cached cage | 1.36 ms | 1.21–1.24 ms (each run now ends with `kill_all`) |
| macOS link check (cached minus link check off) | 0.50 ms | 0.34–0.40 ms |
| macOS proxied spawn | a compile, ~11.8 ms | 1.49–1.63 ms (cached + 0.25–0.42 ms) |
| macOS first proxied connection | up to 10 ms | 0.09–0.17 ms |
| Linux T1 / T2 cached | 1.05 / 0.35 ms (published) | 1.02 / 0.32–0.35 ms |
| Linux T1 / T2 reporting minus cached | | +0.09 / +0.07 ms |

Soak (macOS): 10,000 proxied spawns in 41.6 s, 0 compiles, compiled
profiles held 33 before and after, resident memory +48 KiB. Linux stress:
10,000 run endings per tier with pid-reusing sentinels on T1 and T2,
none signalled; the same suites pass in a container whose seccomp profile
refuses `pidfd_open` (probe: `EPERM`, run ending by pid).

Not reached under this load: SC-002 (cached ≤ 0.55 ms, link check
≤ 0.12 ms) and SC-003's + 0.15 ms for a proxied spawn. macOS 27.2 itself
is slower than 26.6.2 for the 0.8.0 build (1.36 ms against the published
0.80 ms); both need a measurement on an idle host.
