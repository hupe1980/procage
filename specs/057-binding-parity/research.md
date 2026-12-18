# Research: Binding parity

Measured or looked up on 2026-12-18 (macOS 27.2, arm64; Docker Desktop
29.10 for the Linux containers).

## R1. Free-threaded wheels: toolchain state

- **PEP 803** defines `abi3t`, the stable ABI for free-threaded CPython,
  from 3.15; a wheel for both builds is tagged `abi3.abi3t`
  ([PEP 803](https://peps.python.org/pep-0803/)).
- **PyO3 0.30** (in the lock file, 0.30.1) has the features `abi3t` and
  `abi3t-py315` (its changelog: "Support the new PEP 803 abi3t ABI",
  #5807). Since 0.28 a `#[pymodule]` defaults to `gil_used = false`; the
  module states it explicitly so the claim is visible in the source.
- **maturin**: 1.14.0 added "Support pyo3 abi3t features on Python3.15";
  the pinned 1.16.0 has it ([changelog](https://maturin.rs/changelog)).
  Its guide: enable `abi3-py3X` and `abi3t-py315` together, and build each
  stable ABI separately (`--interpreter python3.11`, then `--interpreter
  python3.15t`); one build does not reliably emit both
  ([bindings guide](https://maturin.rs/bindings)).
- **Measured locally**: with `pyo3 = { features = ["abi3-py311",
  "abi3t-py315"] }`, maturin 1.16.0 built
  `procage-0.8.0-cp311-abi3-macosx_11_0_arm64.whl` (module
  `_native.abi3.so`) and
  `procage-0.8.0-cp315-abi3.abi3t-macosx_11_0_arm64.whl` (module
  `_native.abi3t-darwin.so`). On CPython 3.15.2t the `abi3t` wheel
  installed and imported with `sys._is_gil_enabled()` false; the `abi3`
  wheel was refused ("not a supported wheel on this platform").

Decision: ship both wheels per platform; test each Python lane (3.11,
3.15, 3.15t) from the wheel pip selects there.

## R2. Node.js 26 and Node-API

Node.js 26.0.0 was released 2026-05-05 and entered LTS in October 2026
([release notes](https://nodejs.org/en/blog/release/v26.0.0)). Node-API is
ABI-stable across major versions; `process.versions.napi` is `10` on
26.15.0 (local). The addon needs Node-API 8 (its napi-rs feature
`napi8`), which Node.js 22.12 has, so 22.12 (the package's floor) and 26
bound the range.

## R3. Where the Node.js binding blocks

napi-rs's `AsyncTask` runs `compute` on libuv's thread pool, four threads
unless `UV_THREADPOOL_SIZE` says otherwise, shared with `fs`, `dns.lookup`,
`crypto` and `zlib`. The binding's `wait` and `output` already occupy a
pool thread for a run's whole life; streaming adds standard input, output,
error and the violation stream. With two streamed runs the pool is full:
a pending read of one run waits behind another's, and every file call of
the host stalls (a child that waits for input its host can no longer
write never ends).

Options:

1. **napi-rs `tokio_rt`** and `spawn_blocking`: an async runtime inside
   the addon for what are blocking calls on threads anyway; adds tokio's
   multi-thread runtime to the addon.
2. **A thread per blocking call, settled through a deferred promise**
   (`Env::create_deferred`, Node-API 4, already in napi 3.16): no new
   dependency; a thread costs about 10–30 µs to start, small beside a
   64 KiB read or a run.

Decision: option 2. Every blocking call of the addon (spawn, wait,
output, reads and writes, the violation stream, the terminal) runs on a
thread of its own; none uses the pool.

Found at implementation: on Linux a caged child gets `SIGKILL` when the
*thread* that spawned it exits (the parent-death signal is per thread,
not per process). The pool's threads lived as long as the process, so
this never showed; a thread per spawn killed every run as its thread
ended (all Linux runs ended by a signal at once). The same holds for a
Python run started from a `threading.Thread` that then exits, a bug the
binding already had. So the spawn itself runs on one process-wide
thread that never exits (Linux only; `procage-bindings::on_spawner`),
in both bindings; the call waits there, everything else keeps its own
thread. Spawns of one process are serialised on Linux, a few
milliseconds each.

## R4. Python streams

`subprocess.Popen` wraps each pipe's descriptor with `open(fd, "rb")` (or
`"wb"`). The binding does the same with the descriptor procage's
`take_stdout` gives (`OwnedFd::from(ChildStdout)`), handed to Python once:
the pipe (64 KiB on both systems) is the only buffer, and a reader that
stops blocks the child's writes. For asyncio, `loop.connect_read_pipe`
sets the descriptor non-blocking and reads through the event loop; the
`StreamReader` pauses the transport above twice its limit (64 KiB by
default), so it stays bounded. A stream read one way cannot also be read
the other (the descriptor's blocking mode differs), so a stream has one
reading mode.

## R5. The violation stream

`Child::violation_receiver` gives a `std::sync::mpsc::Receiver` once,
bounded at 1,024 violations; a lagging reader loses later ones from the
stream only, never from `Child::violations`. On macOS the sender ends
when the record completes, which `Child::violations` does after the
child's exit (waiting at most a second for late reports) and when the
run ends. The binding therefore receives with a short timeout and, once
the child has exited, completes the record and drains what is left.

## R6. Violations given back as data

`suggest` takes a `procage::Violation`. The struct is
`#[non_exhaustive]`, so a binding cannot build one; and the bindings
reported `denied_by` as a sentence, which cannot be read back. Two small
changes make violations round-trip as data: `Violation::new(kind, target,
denied_by)` in procage (its other fields are public), and the bindings
report `denied_by` as a code naming the `DeniedBy` variant.

## R7. The terminal is part of the policy

`Tty` is a field of `procage_policy::Policy`, lowered into the plan (the
session the child sequence sets up) and part of the digest. A cage's
spawn cannot change it, so a spawn-time `tty` option would need a second
cage the caller never sees. The bindings make it a policy change instead
(`with_new_pty`), as `with_proxy` is.

## R8. The proxy test's refused peer

An allowlist entry that is an address (`127.0.0.1`) is a `/32` range and
allows every port of it; an address entry takes no port. So the test's
refused peer is another loopback address (`127.0.0.2`), which the run's
proxy refuses as a non-public address outside every range before any
connection, and reports as a `connect` violation denied by the
allowlist.

## R9. Dependencies

No new external crate or package:

- `bindings/common` (`procage-bindings`, `publish = false`) is in-tree;
  its dependencies are procage, procage-policy and `serde_json`, which
  both bindings already have.
- PyO3 gains only a feature (`abi3t-py315`) of the version in use.
- napi-rs: `create_deferred` is in the `napi4` feature already enabled
  through `napi8`.
- The Python package uses only the standard library (`io`, `asyncio`).
