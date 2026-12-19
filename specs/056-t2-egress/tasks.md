# Tasks: Allowlisted egress on Linux tier T2, and loopback networking on Linux

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/api.md](contracts/api.md), [quickstart.md](quickstart.md)

Tests are part of each story: the constitution (III) requires a caged
test for every enforcement claim, on T2 and T1 lanes, failing (never
skipping) under `PROCAGE_EXPECT_TIER`; every SR has acceptance scenarios.

## Phase 1: Setup

- [x] T001 Record the baseline: the Linux lanes' pass counts and `just bench -- --quick` with the load average — crates/procage/benches/spawn.rs

## Phase 2: Foundational (blocks every story)

- [x] T002 [P] [SR-003] `Syscall` gains `connect`, `bind`, `listen`, `sendto`, `sendmsg`, `sendmmsg`; `Condition::SocketNotTcp { unix }` and `Condition::FlagsAny { arg, mask }` with `matches`; constants `MSG_FASTOPEN`, `SOCK_STREAM`, `SOCK_TYPE_MASK`, `IPPROTO_TCP`; unit tests of `matches` — crates/procage-policy/src/linux.rs
- [x] T003 [P] [SR-004] [SR-005] [SR-008] [SR-012] Tests first, then `linux::endpoint`: `parse` (families, minimum lengths, native-endian family, mapped IPv6), `Rule::allows` for Proxy and Loopback per call (wildcards, `AF_UNSPEC`, privileged ports, port 0, IPv4-compatible IPv6), property tests over random bytes; fuzz target `sockaddr` (never panics, `allows` total) and `just fuzz-all` — crates/procage-policy/src/linux/endpoint.rs, crates/procage-policy/fuzz/fuzz_targets/sockaddr.rs, crates/procage-policy/fuzz/Cargo.toml, justfile
- [x] T004 [SR-002] [SR-003] [SR-010] Lowering: `LinuxNetwork::Supervised(SupervisedNet)` replaces `LoopbackRelay`; T2 `Network::Proxy` and T1/T2 `Network::Loopback` exact with the socket, connect/bind/listen and Fast Open rules and Landlock network rights without port rules; T1 loopback without a network namespace; `unix_off` and the T1 `ipc-unix-sockets` branch extended to loopback; a test that every supervised plan with Unix sockets handles TCP connect and bind; lowering table rows and the table test — crates/procage-policy/src/lower/linux.rs, crates/procage-policy/src/linux.rs, crates/procage-policy/src/lowering.md, crates/procage-policy/src/policy.rs
- [x] T005 [SR-003] Filter: numbers for the six calls; BPF for `SocketNotTcp` and `FlagsAny`; interpreter tests and the `matches` differential over plans with supervised networks — crates/procage/src/linux/seccomp.rs
- [x] T006 [SR-001] [SR-008] `sys`: `pidfd_getfd`, `process_vm_readv` into a fixed buffer, socket options (`SO_DOMAIN`, `SO_TYPE`, `SO_PROTOCOL`), `getsockname`, file status flags, `connect`/`bind`/`listen` on a descriptor with raw address bytes, `answer` with value or errno; the child's hand-over message with pid and a stack address, the confirmation `recvmsg`, the killable-wait listener flag with retry — crates/procage/src/linux/sys.rs

## Phase 3: User Story 1 — A proxy-only agent on stock Ubuntu and in Docker (P1) 🎯 MVP

- [x] T007 [SR-001] [SR-004] [SR-011] [SR-012] [US1] Supervisor: dispatch `connect`/`bind`/`listen` notifications; process lookup, duplicate, kind check, one bounded read, `ID_VALID`, decision by `endpoint::Rule`, performed call with the kernel's result; refusals `EPERM` and recorded (`connect 203.0.113.7:443`, not granted) — crates/procage/src/linux/supervisor.rs
- [x] T008 [SR-007] [US1] Cage and spawn: `CageNet` in the cage (rule, backstop, unprivileged port start); the filter always notifies with a supervised network; T2 proxy runs bind fresh `127.0.0.1:0` listeners in the parent, set the proxy variables, give their addresses to the supervisor's rule, and the supervisor keeps the run's proxy (listeners bound and served) until the run's last process has exited — crates/procage/src/linux/mod.rs, crates/procage/src/proxied.rs
- [x] T009 [SR-001] [SR-003] [SR-004] [SR-007] [SR-011] [SR-012] [US1] R-36 canaries on T2 (and the T2 cage on a T1 host): direct TCP over IPv4, IPv6, IPv4-mapped, a public address, UDP, DNS to `127.0.0.53` and a public resolver, Fast Open on `sendto` and `sendmsg`, MPTCP, SCTP, raw, ping and packet sockets, another loopback port, another run's listener, `bind` and `listen` (bound and unbound), `AF_UNSPEC` bind, `::127.0.0.1`, a family mismatch, a child that made itself non-dumpable; `AF_UNSPEC` connect dissolves; controls: a fetch through the run's HTTP and SOCKS listeners, blocking and non-blocking (`EINPROGRESS`); with violation reporting the refused connect names its target; while the child lives after its proxy stopped serving, binding a listener's port from outside fails — crates/procage/tests/escape_linux.rs

## Phase 4: User Story 2 — The check cannot be raced (P1)

- [x] T010 [SR-001] [SR-002] [SR-008] [US2] Race canaries (100,000 iterations each by default on the T2 lane, `PROCAGE_RACE_ITERATIONS` to change): a sibling thread flipping the address between the run's listener and a forbidden one during `connect`; under `Network::Loopback` with Unix sockets (ABI 9 lanes, else asserting the gap), swapping an unbound and a bound TCP socket onto a Unix socket's descriptor during `connect`, `bind` and `listen`; a thread exiting with its connect pending; the forbidden endpoints count accepts — crates/procage/tests/escape_linux.rs

## Phase 5: User Story 3 — Loopback networking on Linux (P2)

- [x] T011 [SR-005] [US3] Loopback canaries on T1 and T2: `Ports::Any` bind/listen/accept on `127.0.0.1:0` and `::1`, a second caged process and a host process connect; a port list allows 5432 and refuses 6379; `0.0.0.0`, `::`, a privileged port, a non-loopback address, UDP and an unbound listen refused; R-09 updated (loopback no longer a gap); the `build` preset runs a loopback server and client with `net-loopback` exact (SC-004) — crates/procage/tests/escape_linux.rs
- [x] T012 [SR-009] [US3] Blocking connects on the lazily grown, reused worker pool (at most 512 per run, 64 KiB stacks); test: 256 blocking connects to a full-backlog listener, then a connect to the run's own listener is answered at once — crates/procage/src/linux/supervisor.rs, crates/procage/tests/escape_linux.rs

## Phase 6: User Story 4 — Failure is typed and the record is honest (P2)

- [x] T013 [SR-006] [US4] Gaps: cage creation with an enclosing listener (`EBUSY`), Yama `ptrace_scope` 3 or `pidfd_getfd` refused on the parent itself (Docker's default profile without `CAP_SYS_PTRACE`; the subject names the remedy); the spawn's confirmation failing (descriptor or memory access refused) as `SpawnError::Gaps`; `Cage::exec` with a supervised network; a refused listener fails the spawn; tests: a simulated outer listener (cage and spawn), `Cage::exec`, the program never runs — crates/procage/src/linux/mod.rs, crates/procage/src/linux/sys.rs, crates/procage/tests/escape_linux.rs, crates/procage/tests/spawn_linux.rs
- [x] T014 [SR-010] [US4] Receipt `backend.network` (`namespace`, `supervisor`, `filter`); test per setting and tier; `enforced_as_written` for supervised runs — crates/procage/src/receipt.rs, crates/procage/src/linux/mod.rs, crates/procage/tests/receipts.rs
- [x] T015 [SR-010] [US4] Measurements (SC-003): `PROCAGE_MEASURE=1` prints the median added latency of 10,000 supervised loopback connects and of 300 spawns with and without a supervised network; recorded in research.md with the Docker profile, Yama, `EINTR` and backlog findings — crates/procage/tests/spawn_linux.rs, specs/056-t2-egress/research.md

## Phase 7: Polish & cross-cutting

- [x] T016 [SR-010] Docs: `Network` rustdoc, `crate::linux` docs, README tier matrix and known limits, THREAT_MODEL.md R-36 and the loopback contract, site `linux.md`, `proxy.md`, `policies.md`, `presets.md`, `receipts.md`, `threat-model.md`, FAQ; CHANGELOG `[Unreleased]` — crates/procage-policy/src/policy.rs, crates/procage/src/lib.rs, README.md, crates/procage/THREAT_MODEL.md, site/content/docs/*.md, CHANGELOG.md
- [x] T017 Bindings: Python and Node.js tests that expected `net-loopback` as a gap on Linux use another construct; READMEs no longer say "macOS only" — bindings/python/tests/test_procage.py, bindings/nodejs/test/procage.test.js, bindings/*/README.md
- [x] T018 [SR-010] CI: a `container` job that runs `just linux` (T2 under Docker's default seccomp profile: the typed gap) and `just linux-egress` (the same with `CAP_SYS_PTRACE`: every canary), FR-012; `PROCAGE_EXPECT_NET_SUPERVISOR` on every lane; the kernel lane's test list names the current test files — .github/workflows/ci.yml, .github/kernel-lane.sh, .github/kernel-guest.sh, justfile
- [x] T019 Gates: `just ci`, `just linux`, `just linux-egress`, `just linux-t1`, `just linux-no-pidfd`, `just kf-linux`, `just kf-linux-t1`, `just kernel` (oldest and newest), macOS `just test`, `just escape`, `just bench`

## Dependencies

T002 → T004, T005; T003 → T007; T006 → T007, T013; T007 → T008 → T009–T015; T016–T019 last. Stories US1 and US2 share the supervisor (T007); US3 needs T004 (T1 lowering) and T012; US4 needs T008.

## Parallel examples

T002 and T003 (different files); T009, T011, T014 once T008 lands (different test files, except the escape suite, which is one file: sequential).

## Implementation strategy

MVP: Phase 2 + US1 (T2 proxy-only). Then US2 (races), US3 (loopback), US4 (gaps, receipts, measurements), then docs and gates.
