## Security Convergence — 054-spawn-path

Judged on `405ae9e` (clean) · 2026-12-18T19:13:43Z

| Metric | Value |
|---|---|
| Threats (active) | 11 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 0  |
| Security requirements | 9 |
| verified | 9 |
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
| SR-001 | verified | test | `crates/procage/tests/proxy.rs::concurrent_runs_reach_only_their_own_slot` | `405ae9e` | Two concurrent runs of one cage get profiles that differ only in a proxy parameter; each caged child reaches its own proxy and the kernel refuses the other's port. The digest's boundary shift (name ab value c vs a bc) is covered by profiles.rs tests::shifted_boundaries_give_different_keys, and concurrent forking runs finding only their own marker by escape_macos.rs r23_concurrent_runs_are_separate and spawn_macos.rs the_run_marker_matches_only_its_run (2 runs, not 4). |
| SR-002 | verified | test | `crates/procage/tests/soak.rs::a_long_running_host_stays_bounded` | `405ae9e` | 40 distinct policies leave at most 32 cached (10,000 inserts in profiles.rs tests::the_cache_keeps_the_most_recent); a cage with 8 concurrent runs, one detached, frees its slot profiles and its own drop leaves live profiles at most +1; 10,000 proxied spawns (PROCAGE_SOAK=10000, run 2026-12-18) compiled 0 and held 33 profiles before and after. |
| SR-003 | verified | test | `crates/procage/tests/proxy.rs::a_detached_survivor_reaches_no_later_listener` | `405ae9e` | A detached proxied run's survivor tries every port of 20 later runs and reaches none; its retired port is never handed out again and stays bound and unserved. Cross-run refusal between concurrent runs is concurrent_runs_reach_only_their_own_slot. |
| SR-004 | verified | test | `crates/procage/tests/proxy.rs::a_queued_connection_is_closed_unserved` | `405ae9e` | A connection queued on a free slot is closed without a reply when the next run takes the slot and appears in no record; concurrent_runs_reach_only_their_own_slot asserts each reporting run records exactly its own refused host. |
| SR-005 | verified | test | `crates/procage/tests/spawn_linux.rs::ending_runs_signals_no_stranger` | `405ae9e` | Sentinels churn pids while runs with short-lived descendants end through kill_all; every sentinel dies only of the test's SIGTERM. Run with PROCAGE_STRESS=10000 on T1 and T2 in Docker (2026-12-18). The identity check with a forged start time is child.rs tests::a_reused_pid_is_not_signalled. |
| SR-006 | verified | test | `crates/procage/tests/spawn_linux.rs::reporting_runs_end_from_many_threads` | `405ae9e` | 8 threads end 1,000 reporting runs on T1 and T2; every kill_all returns and every record is complete. The idle proxied run is procage-proxy lib.rs tests::an_idle_run_does_not_wake_and_stops_at_once (no wake during the idle period, loops ended at close). |
| SR-007 | verified | test | `crates/procage/src/audit.rs::tests::the_bulk_walk_equals_the_walk_by_entry` | `405ae9e` | 24 generated trees with hard links inside and outside protected trees, symbolic links, unreadable directories and the limit reached, 3 configurations each: findings, completeness and visited count equal. The planted link is tests/audit.rs a_link_planted_between_spawns_refuses_the_next; the parser's bounds are bulk.rs tests and the bulk fuzz target (2,024,638 runs, no crash). |
| SR-008 | verified | test | `crates/procage/tests/spawn_linux.rs::the_probe_reports_the_expected_tier` | `405ae9e` | In the linux-no-pidfd lane (seccomp refuses pidfd_open) the probe reports EPERM, and the run-ending suites (spawn_linux, escape_linux, child.rs tests::both_paths_end_a_session for both paths) leave no process of a run. |
| SR-009 | verified | test | `crates/procage/tests/soak.rs::a_long_running_host_stays_bounded` | `405ae9e` | Step 4 detaches a proxied run: the slot is retired (census 0,1,1), its slot profile freed (slot_profiles 1 to 0), the thread count returns to the count before the runs, and a cleanly ended slot is reused (census 1,0,1 after a further spawn). |
