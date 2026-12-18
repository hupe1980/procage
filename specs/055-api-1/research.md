# Research: The API that 1.0 freezes

Checked 2026-12-18 on an Apple M4 Pro, macOS 27.2.1, Rust 1.99, procage
0.8.0 at `3f74964`, unless stated.

## R1. When std changes the working directory

std's Unix `Command::spawn` (fork path, taken whenever a `pre_exec` hook
is installed, which every caged spawn has) runs in the child: stdio
set-up, groups and user, `chroot`, **`chdir(cwd)`**, process group,
`setsid`, signal reset, then the `pre_exec` closures, then `execvp`.

**Decision**: the policy's `workdir` is set on the command
(`current_dir`) before the spawn; the child changes to it before
procage's child sequence runs, as for any command with a directory. The
child sequence does not change (principle IV). `execvp` of `./tool` then
resolves against the run's directory, and `find_program` already joins a
relative program that has a slash to the command's directory, so the
allowance and the exec name the same file.

**Alternatives**: a `chdir` step in procage's child sequence (leaves the
caller's command untouched, but adds a step to both child sequences
and a new `Step`); resolving the program to an absolute path (std has no
setter for the program).

## R2. Waiting with a deadline

std has no `wait_timeout`. Options measured or read:

- `kqueue` + `EVFILT_PROC`/`NOTE_EXIT` (macOS): one descriptor per call,
  the kernel wakes the waiter at exit; registering on a process that is
  already a zombie fails with `ESRCH`, which reads as "exited" (the
  following `try_wait` reaps it).
- `poll` on a pidfd (Linux ≥ 5.3): readable at exit; the `Child` already
  holds one when the probe found pidfds usable (spec 054).
- A waiter thread with `waitid(WNOWAIT)`: uniform, but a wait that times
  out leaves a thread blocked until the child exits.
- `try_wait` in a sleep loop: no new code, but polling.

**Decision**: `kqueue` on macOS, pidfd `poll` on Linux, a bounded
back-off of `try_wait` (1 ms doubling to 50 ms) only where the probe
found pidfds refused (a seccomp profile without them). `tokio`:
`tokio::time::timeout` around the child's own `wait`, which needs the
runtime's time driver (documented).

## R3. Collecting output without trusting the child

std's `wait_with_output` reads both pipes to end of file, then waits: a
descendant holding a pipe makes it hang, and it buffers without bound.

**Decision**: two reader threads (stdout, stderr), each keeping at most
the cage's limit and draining the rest; the caller's thread waits for
the child, ends the run, then joins the readers with a 2 s bound. Ending
the run kills every process of it, so the write ends close; the bound
covers a process outside the run's reach (Linux `Lifetime::Tree`). A
`poll` loop on both pipes would save one thread but adds `unsafe`; a
thread costs about 33 µs (measured: `std::thread::spawn` + join of an
empty closure, release build, median of 1,000, load average 1.9), so
two stay inside SC-007's 0.2 ms.

## R4. The host parser on `core::net`

`core::net::{IpAddr, Ipv4Addr, Ipv6Addr}` are stable since Rust 1.77;
every method the parser and `is_public` use (`is_private`,
`is_link_local`, `is_documentation`, `is_broadcast`, `to_ipv4_mapped`,
`segments`, `octets`, `FromStr`) is on the `core` types. `core::error::Error`
is stable since 1.81. `String::from_utf8_lossy` and `to_ascii_lowercase`
are in `alloc`. The move needs no dependency and no `std`.

## R5. Proxy ports inside the Linux namespace

Each proxied run on T1 has its own network namespace whose loopback has
nothing else on it, and the child binds the listeners there before it is
restricted, handing them to the parent. Fixed ports cannot collide
there.

**Decision**: 3128 (HTTP) and 1080 (SOCKS5), named constants in
`procage_policy::linux`; Landlock allows connecting to those two only.

## R6. `cargo semver-checks` and an intentional break

`just semver` compares with the published 0.8.0 ("no change; assume
minor" for an unchanged version). A breaking change on an unchanged
0.8.0 is reported as needing a major bump. For 0.x crates cargo treats
the minor number as the breaking one.

**Decision**: the gate runs with `--release-type major`, which
cargo-semver-checks applies to a 0.x crate as 0.8 → 0.9 (its `minor` is
0.8 → 0.8.1, where a break fails): breaking allowed for 0.x, the version stays as it is until the
release commit, and the changelog lists every break (SC-008).

## R7. tokio features

`AsyncChild::output` reads `ChildStdout`/`ChildStderr` with
`AsyncReadExt` (tokio feature `io-util`) and `wait_timeout` uses
`tokio::time::timeout` (feature `time`). Both are features of the tokio
crate procage already depends on: no new crate.

## R8. The quick start on Linux (amendment)

Measured in Docker Desktop (Linux 7.0.14, Landlock ABI 8, errata 7) with
`rust:1.99`, the `quickstart` example as committed before the amendment:

| Tier | Before | After |
|---|---|---|
| T1 (seccomp and AppArmor unconfined) | gap: `hd-trust-handoff` only approximated from the file system as it is at spawn | runs; receipt `approximations: [grant-tmpdir]` |
| T2 (Docker's default profile) | gap: `hd-trust-handoff` not supported; with the lowering fixed alone, the spawn refused the grant (`grant tmpdir reaches paths of the hard-deny class trust-handoff`) | runs; receipt `approximations: [grant-tmpdir]` |

The only rule of `agent_readonly::v4` that reached the class was the
`tmpdir` grant. With it lowered as `grant-tmpdir`, the class is exact on
both tiers (Landlock denies by default outside the workspace's read
rule and the temporary directory).

A workspace on Docker Desktop's host mount (`fakeowner`, the `/src`
bind mount of the lanes) cannot be listed inside any Landlock domain
that grants it ("Permission denied" for `ls .`), while a workspace on
the container's own disk can; the Linux lanes run the quick start in a
fresh directory under `mktemp -d`. GitHub's runners check out on their
own disk.

rustc 1.99, a call of `CageOptions::with_compile_limit` without the
import: "trait `CageOptionsExt` which provides `with_compile_limit` is
implemented but not in scope; perhaps you want to import it … `use
procage::macos::CageOptionsExt;`".

Gates after the amendment (2026-12-18, macOS 27.2.1; Docker, Linux 7.0.14):
`just ci` 786 tests passed (3 ignored), `just escape` 183 (4 ignored),
`just test` 778 (3 ignored), `just python` 35, `just node` 30 (1
skipped), `just linux` (T2) 362 (4 ignored) and `just linux-t1` 375 (4
ignored), each lane with `quick start: ok`. On T1 three tests that pair
a `tmpdir` grant with the trust-handoff class (`r10`, the `tmpdir` spawn
test, the terminal tests) now accept `grant-tmpdir` by name: they had
relied on the class approximation covering the new directory, which the
amendment names separately. A killed orphan in a container stays a zombie
until PID 1 reaps it; the output tests count a zombie as gone.
