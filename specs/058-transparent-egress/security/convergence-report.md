## Security Convergence — 058-transparent-egress

Judged on base `027d0f0`, working tree modified (23 paths, sha256:c61d9c8461a3…) · 2026-12-19T00:28:21Z

The verdicts describe the working tree, not the commit alone. Paths that differ from it (digest `sha256:c61d9c8461a384e63478faa3f70fe399dc95ba7365951a0edd3875f3cbf6f1be`):

- `CHANGELOG.md`
- `README.md`
- `crates/procage-policy/src/lower/linux.rs`
- `crates/procage-policy/src/lowering.md`
- `crates/procage-policy/src/net.rs`
- `crates/procage-policy/src/policy.rs`
- `crates/procage-policy/tests/supervised_net.rs`
- `crates/procage-proxy/src/lib.rs`
- `crates/procage-proxy/src/socks.rs`
- `crates/procage-proxy/src/transparent.rs`
- `crates/procage-proxy/tests/proxy.rs`
- `crates/procage/THREAT_MODEL.md`
- `crates/procage/src/linux/mod.rs`
- `crates/procage/src/linux/supervisor.rs`
- `crates/procage/src/linux/sys.rs`
- `crates/procage/src/linux/transparent.rs`
- `crates/procage/src/proxied.rs`
- `crates/procage/src/violation.rs`
- `crates/procage/tests/escape_linux.rs`
- `crates/procage/tests/proxy.rs`
- `site/content/docs/linux.md`
- `site/content/docs/proxy.md`
- `site/content/docs/receipts.md`

| Metric | Value |
|---|---|
| Threats (active) | 10 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 0  |
| Security requirements | 10 |
| verified | 10 |
| pending CI (passing local run of the CI command) | 0  |
| implemented, unverified | 0  |
| partial | 0  |
| missing | 0  |
| covered by decision (not blocking) | 0  |
| Expired decisions | 0  |
| Planning drift (spec.md, plan.md) | none |

**Status: CONVERGED**

| Requirement | Verdict | Method | Evidence | Judged on | Justification |
|---|---|---|---|---|---|
| SR-001 | verified | test | `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route` | `027d0f0` + modified tree | On the T1 lane with the routing, direct TCP to public, loopback, IPv6 and mapped addresses, Fast Open, MPTCP, SCTP, raw and packet sockets fail and no UDP attempt reaches a host-side receiver; the proxy test's UDP to 192.0.2.1:443 fails at once with ECONNREFUSED (111). |
| SR-002 | verified | test | `crates/procage/tests/proxy.rs::programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1` | `027d0f0` + modified tree | On T1 other.test does not resolve and is recorded, an unconnected query to 203.0.113.53 is answered from that address by the run, and the codec unit test (linux/transparent.rs allowed_names_get_their_own_stable_run_address) answers A with a run address under the query id and AAAA, HTTPS, SVCB and TXT empty. |
| SR-003 | verified | test | `crates/procage/src/linux/transparent.rs::connects_are_routed_by_name_or_range_only` | `027d0f0` + modified tree | Route::decide relays only a handed-out name allowed at the port or an allowlisted range (also mapped), and refuses an unknown run address, out-of-range, unspecified and non-proxy loopback addresses; the T1 caged test sees EPERM for port.test at another port, loopback, 192.0.2.1 and 198.18.200.1, and a mapped run address routed. |
| SR-004 | verified | test | `crates/procage-proxy/tests/proxy.rs::a_routed_connection_is_decided_as_a_connect_and_never_answered` | `027d0f0` + modified tree | Records allowed by name and by range relay 65 536 bytes unchanged; a name off the list (never resolved), an address in no range, a malformed name and an unknown kind are closed unanswered and reported as transparent refusals. |
| SR-005 | verified | test | `crates/procage/src/linux/transparent.rs::malformed_queries_are_answered_without_a_name` | `027d0f0` + modified tree | Two questions, a compression pointer and a truncated question get FORMERR, a non-zero opcode NOTIMP, responses and short datagrams nothing, 2000 arbitrary inputs do not panic, and other_names_are_refused_and_named shows a control byte escaped. |
| SR-006 | verified | test | `crates/procage/src/linux/transparent.rs::the_name_table_is_bounded` | `027d0f0` + modified tree | After 16 384 names a new name gets no address while a known one keeps its own; relayed connects run as jobs on the supervisor's existing bounded worker pool (review of supervisor.rs). |
| SR-007 | verified | test | `crates/procage/tests/proxy.rs::transparent_runs_from_a_multithreaded_parent` | `027d0f0` + modified tree | 32 transparent runs spawned from 8 threads each get 198.18.0.1 as their first run address and reach the allowed host, so every run has its own name table and answerer. |
| SR-008 | verified | test | `crates/procage/tests/proxy.rs::transparent_runs_from_a_multithreaded_parent` | `027d0f0` + modified tree | Review of sys.rs shows the route message and acknowledgement buffer, the listener and the DNS socket are parent-prepared buffers with each call's result checked as a listener step; concurrent spawns from a multithreaded parent all return and route. |
| SR-009 | verified | test | `crates/procage/tests/proxy.rs::programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1` | `027d0f0` + modified tree | The T1 run's receipt says transparent; the namespace fallback is chosen from the same kept rule (facts in linux/mod.rs); site/content/docs/proxy.md and THREAT_MODEL.md name tier T1 only, IPv4 run addresses, getpeername, DNS over TCP and encrypted DNS as residuals. |
| SR-010 | verified | test | `crates/procage/tests/proxy.rs::programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1` | `027d0f0` + modified tree | With violation reporting the record names the refused name other.test, the refused connects port.test, 127.0.0.1 and 192.0.2.1, and the unresolvable routed target api.allowed.test. |
