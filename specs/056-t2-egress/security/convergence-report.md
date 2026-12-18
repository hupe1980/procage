## Security Convergence — 056-t2-egress

Judged on base `f89dc2c`, working tree modified (42 paths, sha256:63e04d85b0dc…) · 2026-12-18T22:23:09Z

The verdicts describe the working tree, not the commit alone. Paths that differ from it (digest `sha256:63e04d85b0dc74be222f4adc69acdf60b8ff3d56aa7e191572be3bfd0d29bfc6`):

- `.github/kernel-guest.sh`
- `.github/kernel-lane.sh`
- `.github/workflows/ci.yml`
- `CHANGELOG.md`
- `README.md`
- `bindings/nodejs/README.md`
- `bindings/nodejs/test/procage.test.js`
- `bindings/python/README.md`
- `bindings/python/tests/test_procage.py`
- `crates/procage-policy/fuzz/Cargo.toml`
- `crates/procage-policy/fuzz/fuzz_targets/sockaddr.rs`
- `crates/procage-policy/src/explain/diff.rs`
- `crates/procage-policy/src/linux.rs`
- `crates/procage-policy/src/linux/endpoint.rs`
- `crates/procage-policy/src/lower/linux.rs`
- `crates/procage-policy/src/lowering.md`
- `crates/procage-policy/src/policy.rs`
- `crates/procage-policy/tests/explain.rs`
- `crates/procage-policy/tests/fit.rs`
- `crates/procage-policy/tests/gaps.rs`
- `crates/procage-policy/tests/sockets.rs`
- `crates/procage-policy/tests/supervised_net.rs`
- `crates/procage/THREAT_MODEL.md`
- `crates/procage/src/lib.rs`
- `crates/procage/src/linux/mod.rs`
- `crates/procage/src/linux/seccomp.rs`
- `crates/procage/src/linux/supervisor.rs`
- `crates/procage/src/linux/sys.rs`
- `crates/procage/src/receipt.rs`
- `crates/procage/tests/escape_linux.rs`
- `crates/procage/tests/proxy.rs`
- `crates/procage/tests/receipts.rs`
- `crates/procage/tests/spawn_linux.rs`
- `justfile`
- `site/content/docs/_index.md`
- `site/content/docs/faq.md`
- `site/content/docs/linux.md`
- `site/content/docs/policies.md`
- `site/content/docs/presets.md`
- `site/content/docs/proxy.md`
- `site/content/docs/receipts.md`
- `site/content/docs/testing.md`

| Metric | Value |
|---|---|
| Threats (active) | 15 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 0  |
| Security requirements | 12 |
| verified | 12 |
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
| SR-001 | verified | test | `crates/procage/tests/escape_linux.rs::r36_the_address_cannot_be_flipped` | `f89dc2c` + modified tree | A sibling thread flips the port between an allowed and a forbidden host listener during 100,000 connects per tier (T1 and T2 lanes); the forbidden listener counts 0 accepts while connects to the allowed port succeed; the non-blocking control (own:nonblock) passes in r36_a_proxy_only_child_has_no_other_route. |
| SR-002 | verified | test | `crates/procage/tests/escape_linux.rs::r36_a_swapped_descriptor_reaches_nothing` | `f89dc2c` + modified tree | Sibling threads swap a TCP and a Unix socket onto the descriptor and flip the address during connect, bind and listen; 0 accepts at the forbidden port and EACCES from the Landlock backstop on raced calls (T1 lane); where Unix sockets with a supervised network are not enforceable the test asserts the ipc-unix-sockets gap (T2 below ABI 9, which also covers every ABI below 4). |
| SR-003 | verified | test | `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route` | `f89dc2c` + modified tree | On T2 the child's UDP, raw, packet, SCTP, MPTCP sockets and MSG_FASTOPEN on sendto and sendmsg each return EPERM (asserted per attempt); io_uring_setup is refused. |
| SR-004 | verified | test | `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route` | `f89dc2c` + modified tree | Direct IPv4, IPv6, mapped, public, DNS and other-port connects, bind, wildcard binds and an unbound listen all fail on T1 and T2 (EPERM on T2) while fetches through the run's HTTP and SOCKS listeners succeed; r36_a_run_reaches_only_its_own_listeners refuses another run's listener. |
| SR-005 | verified | test | `crates/procage/tests/escape_linux.rs::r09_loopback_reaches_only_its_ports` | `f89dc2c` + modified tree | On T1 and T2 a listed port is served and reached (also mapped, non-blocking, by a host process), an unlisted port, wildcard binds, AF_UNSPEC bind, unbound listen, public address, UDP and other kinds are EPERM, a privileged bind follows the host sysctl; r09_loopback_any_port binds 127.0.0.1 and ::1 with Ports::Any. |
| SR-006 | verified | test | `crates/procage/tests/escape_linux.rs::r36_no_supervisor_is_a_gap` | `f89dc2c` + modified tree | Cage::exec with a supervised network returns the net-loopback gap; with an outer listener a cage made before fails the spawn with the gap and one made after is refused; net_supervisor() asserts the pidfd_getfd gap under Docker's default profile (PROCAGE_EXPECT_NET_SUPERVISOR=0 in just linux). |
| SR-007 | verified | test | `crates/procage/tests/escape_linux.rs::r36_the_listeners_outlive_the_proxy` | `f89dc2c` + modified tree | After the T2 run's handle is detached with the child alive, binding each of its proxy listener addresses from the test process fails with EADDRINUSE. |
| SR-008 | verified | test | `crates/procage-policy/src/linux/endpoint.rs::tests::decisions_are_total_and_mapped_addresses_are_ipv4` | `f89dc2c` + modified tree | Property test over random bytes and lengths: parse returns an address or a typed error and allows is total (fuzz target sockaddr does the same); the supervisor reads at most 128 bytes into a fixed buffer and checks NOTIF_ID_VALID before performing (supervisor.rs decide/performed); r36_blocked_connects_do_not_stall_the_run ends a run with connects pending and later calls proceed. |
| SR-009 | verified | test | `crates/procage/tests/escape_linux.rs::r36_blocked_connects_do_not_stall_the_run` | `f89dc2c` + modified tree | With 256 threads blocked connecting to a full backlog, a connect to a listening port is answered in under 2 s (measured 0-4 ms) on T1 and T2; the pool is capped at 512 per run. |
| SR-010 | verified | test | `crates/procage/tests/spawn_linux.rs::the_receipt_names_the_network_mechanism` | `f89dc2c` + modified tree | The receipt's network is filter/namespace/supervisor per setting and tier and enforced_as_written holds for supervised runs; crates/procage-policy/tests/lowering_table.rs compares lowering.md with the lowering (net-proxy, net-loopback rows); CI runs T2 containers with and without CAP_SYS_PTRACE. |
| SR-011 | verified | test | `crates/procage/tests/escape_linux.rs::r36_a_run_reaches_only_its_own_listeners` | `f89dc2c` + modified tree | With violation reporting on T2, the refused connect to another run's listener is recorded with operation connect and target address:port. |
| SR-012 | verified | test | `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route` | `f89dc2c` + modified tree | On T2 an AF_UNSPEC connect returns 0, an IPv6 address on an IPv4 socket EAFNOSUPPORT, an AF_UNSPEC bind EPERM; endpoint.rs::tests::decisions_are_total_and_mapped_addresses_are_ipv4 asserts only IPv4-mapped forms count as IPv4. |
