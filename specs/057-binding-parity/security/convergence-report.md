## Security Convergence — 057-binding-parity

Judged on base `cc4c48f`, working tree modified (30 paths, sha256:e7023d9af343…) · 2026-12-18T23:45:15Z

The verdicts describe the working tree, not the commit alone. Paths that differ from it (digest `sha256:e7023d9af343eb5779413b9a8ccd91317d60c5cf140f9d131bc3fc389d1344f9`):

- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `CHANGELOG.md`
- `Cargo.lock`
- `Cargo.toml`
- `README.md`
- `bindings/common/Cargo.toml`
- `bindings/common/src/lib.rs`
- `bindings/nodejs/Cargo.toml`
- `bindings/nodejs/README.md`
- `bindings/nodejs/build.sh`
- `bindings/nodejs/examples/shell-tool.js`
- `bindings/nodejs/index.d.ts`
- `bindings/nodejs/index.js`
- `bindings/nodejs/src/lib.rs`
- `bindings/nodejs/test/procage.test.js`
- `bindings/python/Cargo.toml`
- `bindings/python/README.md`
- `bindings/python/examples/shell_tool.py`
- `bindings/python/python/procage/__init__.py`
- `bindings/python/python/procage/_native.pyi`
- `bindings/python/src/lib.rs`
- `bindings/python/tests/test_procage.py`
- `bindings/python/wheel.sh`
- `crates/procage/src/violation.rs`
- `justfile`
- `site/content/docs/linux.md`
- `site/content/docs/nodejs.md`
- `site/content/docs/python.md`
- `site/content/docs/violations.md`

| Metric | Value |
|---|---|
| Threats (active) | 15 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 3 threat.free-threaded-race, threat.new-artifacts-unpinned, threat.proxy-option-ignored |
| Security requirements | 15 |
| verified | 12 |
| pending CI (passing local run of the CI command) | 3 SR-004, SR-012, SR-013 |
| implemented, unverified | 0  |
| partial | 0  |
| missing | 0  |
| covered by decision (not blocking) | 0  |
| Expired decisions | 0  |
| Planning drift (spec.md, plan.md) | none |

**Status: PENDING CI**

Pending CI: after the push, record each CI run: `threatspec.sh record --requirement SR-004 --ci-url <run-url> --result pass`; `threatspec.sh record --requirement SR-012 --ci-url <run-url> --result pass`; `threatspec.sh record --requirement SR-013 --ci-url <run-url> --result pass`

| Requirement | Verdict | Method | Evidence | Judged on | Justification |
|---|---|---|---|---|---|
| SR-001 | verified | test | `bindings/python/tests/test_procage.py::test_with_proxy_refuses_any_other_network` | `cc4c48f` + modified tree | Loopback, ip, all and allowlist networks raise PolicyError naming them, the original policy keeps net none, the proxied policy works in test_only_the_allowlisted_upstream_is_reached, and test_the_cage_takes_no_proxy_option plus the Node.js test 'unknown options are refused, never ignored' reject a proxy cage option. |
| SR-002 | verified | test | `bindings/python/tests/test_procage.py::test_only_the_allowlisted_upstream_is_reached` | `cc4c48f` + modified tree | A caged client reaches the 127.0.0.1 upstream through the run proxy, 127.0.0.2 and a direct connect fail, the refusal is a connect violation denied_by allowlist naming host and port; empty, '*' and '*.com' entries raise PolicyError naming them (test_with_proxy_refuses_any_other_network); the Node.js suite repeats both. |
| SR-003 | verified | test | `bindings/python/tests/test_procage.py::test_the_receipt_shows_and_digests_the_allowlist` | `cc4c48f` + modified tree | Two allowlists give different policy digests and each receipt's policy lists its hosts, in Python and Node.js. |
| SR-004 | pending-ci | ci | `specs/057-binding-parity/security/records/SR-004-20261218T233546Z.json` | `cc4c48f` + modified tree | Both bindings depend on procage with feature proxy; the proxy tests use node or python3 as client and 127.0.0.x peers only and assert instead of skipping; the binding gates passed locally, the CI lanes run them after the push. |
| SR-005 | verified | test | `bindings/python/tests/test_procage.py::test_an_unread_flood_blocks_the_child_not_the_host` | `cc4c48f` + modified tree | dd writes 1 GiB unread for 5 s, the host's max RSS grows less than the bound and the child has not exited; kill ends child and stream; the Node.js test 'an unread flood blocks the child, not the host' does the same. |
| SR-006 | verified | test | `bindings/python/tests/test_procage.py::test_collecting_a_stream_already_read_raises` | `cc4c48f` + modified tree | communicate after taking stdout raises naming the stream; the Node.js output() rejects with ProcageError naming stdout. |
| SR-007 | verified | test | `bindings/python/tests/test_procage.py::test_the_violation_stream_yields_each_violation_once` | `cc4c48f` + modified tree | Three denials yield three streamed violations equal to violations(); a second stream raises; the Node.js test asserts the same. |
| SR-008 | verified | test | `bindings/python/tests/test_procage.py::test_a_denied_write_suggests_that_path_and_the_retry_succeeds` | `cc4c48f` + modified tree | On macOS the denied write's suggestion is applied, a running child stays denied and the new policy's run succeeds; test_a_protect_rule_suggestion_weakens asserts weakens true and test_the_secrets_class_has_no_suggestion asserts None; Node.js repeats all three. |
| SR-009 | verified | test | `bindings/python/tests/test_procage.py::test_a_protected_path_is_explained_denied_and_the_kernel_agrees` | `cc4c48f` + modified tree | explain write under a protect rule is denied by that rule and the caged write fails leaving the file unchanged; test_a_diff_lists_the_added_grant_per_target lists the added rule for macos, linux-t1 and linux-t2. |
| SR-010 | verified | test | `bindings/python/tests/test_procage.py::test_the_shell_tool_keeps_suggestions_for_the_user` | `cc4c48f` + modified tree | The examples return suggestions from a separate for_the_user/forTheUser function for the host's approval prompt; the tool result and the caged command never receive them (bindings/python/examples/shell_tool.py, bindings/nodejs/examples/shell-tool.js reviewed); the docs say to show answers to the user only. |
| SR-011 | verified | test | `bindings/python/tests/test_procage.py::test_the_run_has_a_terminal_of_its_own` | `cc4c48f` + modified tree | A caged tty prints the run's own device, an echoed line and resize reach the child, reading ends after the run; run() and explicit pipes are refused (test_one_shot_runs_and_pipes_are_refused); Node.js repeats it. |
| SR-012 | pending-ci | ci | `specs/057-binding-parity/security/records/SR-012-20261218T234335Z.json` | `cc4c48f` + modified tree | test_sixteen_threads_share_a_cage passed on 3.15t from the abi3t wheel on macOS and Linux T1 with the GIL disabled; publication waits for the CI lanes on every platform. |
| SR-013 | pending-ci | ci | `specs/057-binding-parity/security/records/SR-013-20261218T233423Z.json` | `cc4c48f` + modified tree | ci.yml and release.yml use only SHA-pinned actions; the abi3t wheels go through the existing wheels and pypi trusted-publishing jobs; the workflows gate passed locally. |
| SR-014 | verified | test | `bindings/nodejs/test/procage.test.js::pending streams leave the thread pool to the host` | `cc4c48f` + modified tree | Eight runs with pending wait, stdout read and violation stream; a fs.promises.readFile and a ninth run complete within 3 s; the addon has no AsyncTask (bindings/nodejs/src/lib.rs blocking helper). |
| SR-015 | verified | test | `bindings/python/tests/test_procage.py::test_a_run_outlives_the_thread_that_started_it` | `cc4c48f` + modified tree | A run spawned from a Python thread that has exited prints and exits 0 on macOS and Linux T1 and T2; every Node.js test spawns from a thread of its own, and the Linux Node lanes (T1 and T2, Node 22 and 26) pass, where they failed with every run ended by a signal before the spawner; bindings/common/src/lib.rs::tests::the_spawner_returns_results_and_resumes_panics covers the helper. |
