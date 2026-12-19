# Tasks: Transparent egress on Linux T1

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md)

Tests are part of each story: the constitution (III) requires a caged test
for every enforcement claim; the T1 tests fail (never skip) under
`PROCAGE_EXPECT_TIER=T1`; every SR has acceptance scenarios.

## Phase 1: Setup

- [x] T001 Verify the mechanism before building it: a local route `local 0.0.0.0/0 dev lo` in a user-namespace network namespace, a UDP socket on `0.0.0.0:53` answering connected and unconnected clients from the query's destination (`IP_PKTINFO`), UDP and TCP to other addresses refused at once — specs/058-transparent-egress/research.md

## Phase 2: Foundational (blocks every story)

- [x] T002 [P] [SR-003] `Allowlist::allows_host` (a name entry at some port) beside `allows_name`, one matcher; unit tests — crates/procage-policy/src/net.rs
- [x] T003 [P] [SR-001] [SR-003] T1 `Network::Proxy` lowering: `connect` supervised, `AF_INET6` sockets allowed; the lowering test asserts `bind` and `listen` stay unsupervised — crates/procage-policy/src/lower/linux.rs, crates/procage-policy/tests/supervised_net.rs
- [x] T004 [P] [SR-004] `Protocol::Transparent` in the proxy: the SOCKS5 address reader shared, decided by the `CONNECT` path, refused targets closed unanswered and reported; end-to-end test (allowed by name and range, refused name never resolved, address in no range, malformed name, unknown kind, bytes unchanged) — crates/procage-proxy/src/{lib,socks,transparent}.rs, crates/procage-proxy/tests/proxy.rs

## Phase 3: User Story 1 — A program that ignores proxy variables reaches allowed hosts only (P1) 🎯 MVP

- [x] T005 [SR-002] [SR-003] [SR-005] [SR-006] [US1] `linux::transparent`: the name table (16 384 names, `198.18.0.1 + index`), the DNS codec, `Route::decide`, the relay address; unit tests for each SR's codec and routing scenarios, arbitrary bytes — crates/procage/src/linux/transparent.rs
- [x] T006 [SR-008] [US1] Child sequence: the parent-encoded `RTM_NEWROUTE` message and acknowledgement buffer, the transparent listener, the DNS socket on `0.0.0.0:53`, each step checked (`Step::Listener`) — crates/procage/src/linux/sys.rs
- [x] T007 [SR-002] [SR-007] [US1] The answerer: `IP_PKTINFO` receive and reply from the query's destination, 1 s receive timeout, stop by flag and `shutdown`; kept in the run's supervisor keep slot — crates/procage/src/linux/sys.rs, crates/procage/src/linux/transparent.rs, crates/procage/src/linux/mod.rs
- [x] T008 [SR-003] [SR-006] [US1] Supervisor: a routed `connect` (Unix continued, other IP sockets performed as asked, TCP by `Route::decide`); relayed connects on the worker pool (connect, wait when non-blocking, target record, `0`); the address reading shared with the supervised network; refusals `EPERM` with `DeniedBy::Allowlist` — crates/procage/src/linux/supervisor.rs
- [x] T009 [SR-007] [SR-009] [US1] Cage and spawn: the supervisor probe at cage creation (rule kept or dropped), `CageNet::transparent`, per-run name table, the transparent listener served with the proxy, the receipt's `transparent`; `Cage::exec` with a proxy keeps its error — crates/procage/src/linux/mod.rs, crates/procage/src/proxied.rs, crates/procage/src/violation.rs
- [x] T010 [SR-002] [SR-003] [SR-009] [SR-010] [US1] Caged test on T1: a program with no proxy resolves with `getaddrinfo` and connects (allowed name, wildcard name the proxy cannot resolve, refused name, name allowed at another port, an unconnected query to an arbitrary nameserver answered from it, UDP to port 443, loopback, an address in no range, an unknown run address, a mapped run address); receipt `transparent`; the record names every refusal — crates/procage/tests/proxy.rs

## Phase 4: User Story 2 — Nothing leaves the run except through the proxy (P1)

- [x] T011 [SR-001] [US2] R-36 on T1: every datagram stays in the namespace (a host-side receiver gets nothing), every TCP route fails; the proxy test's UDP attempt waits for an answer — crates/procage/tests/escape_linux.rs, crates/procage/tests/proxy.rs
- [x] T012 [SR-007] [SR-008] [US2] Multithreaded parent: 8 threads × 4 transparent runs, each resolving its own first run address and reaching the allowed host — crates/procage/tests/proxy.rs

## Phase 5: User Story 3 — The record is honest (P2)

- [x] T013 [SR-009] [US3] Measurements (SC-003): `PROCAGE_MEASURE=1` spawn medians with and without the routing (an outer listener keeps the supervisor out) and round trips through `CONNECT` and routed; recorded in research.md — crates/procage/tests/proxy.rs, specs/058-transparent-egress/research.md

## Phase 6: Polish & cross-cutting

- [x] T014 [SR-009] Docs: proxy page (T1 row, how programs that ignore the variables are served, residuals), Linux page, receipts page, lowering table `net-proxy`, `Network::Proxy` rustdoc, README feature line, THREAT_MODEL.md R-36, CHANGELOG — site/content/docs/{proxy,linux,receipts}.md, crates/procage-policy/src/lowering.md, crates/procage-policy/src/policy.rs, README.md, crates/procage/THREAT_MODEL.md, CHANGELOG.md
- [x] T015 Gates: `just ci`, `just escape`, `just linux`, `just linux-t1`, `just linux-egress`, `just linux-no-pidfd`, `just python`, `just node`, `just planning-paths`, `just deny`

## Dependencies

T001 → T005–T007; T002, T003, T004 → T008, T009; T005–T009 → T010–T013; T014–T015 last.

## Parallel examples

T002, T003 and T004 (different crates); T010 and T011 once T009 lands (different test files).

## Implementation strategy

MVP: Phases 2–3 (a program that ignores the proxy variables reaches an allowed host on T1). Then the boundary canaries, the measurements, docs and gates.
