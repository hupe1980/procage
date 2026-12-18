# Quickstart: 052-base-v4

Run outside any other sandbox (the kernel facts' header must say
`sandboxed: no`).

```sh
cargo test -p procage-policy                                  # V4 = V3 + 3 quiet lines + the trust lookup; list rules; fixtures v1–v4; Linux = V2
just facts KF-M31                                             # info-type: compiles, quiet for its type only
cargo test -p procage --test spawn_macos v4_ -- --nocapture   # bound, release and top ten printed
cargo test -p procage --test spawn_macos v3_ -- --nocapture   # V3 unchanged; per-release bound
just escape                                                   # escape suite, with reporting on base V4
just linux && just linux-t1                                   # V4 lowers as V2 on both tiers
just python && just node                                      # preset version 4 in both bindings
```

Expected: every test passes; the V4 test prints a line like
`reports: V2 1791 outside the hard-deny tier, 392 inside; V4 94 outside, 12 inside`
and `macOS 27.2.1 (26B131): what V4 still reports` followed by ten entries,
none of them a V3 or V4 quiet target.

## Results (2026-12-18, macOS 27.2.1, 26B131; Docker, Linux T2 and T1)

- V4 on the developer-tool set: V2 1,791–2,015 reports outside the
  hard-deny tier and 383–392 inside; V4 94–95 outside and 12–13 inside
  (94.8 % cut outside the tier, first run); every command succeeds; no V3
  or V4 quiet target is reported. V3 on the same host: 650 outside, 392
  inside (64 % outside, 52 % overall), printed, not bounded.
- KF-M31 passes; all 31 kernel facts pass.
- `just ci`: fmt, lint, test (spawn_macos 74 passed, 2 ignored; escape
  34 passed, 1 ignored), doc, package-docs, msrv, no-std, features,
  semver, planning-paths, workflows and versions pass; `deny` fails on
  RustSec advisories and yanked crates in the unchanged `Cargo.lock`
  (`serde_json`, `serde`, `pin-project-lite`), as on `main`.
- `just escape`: 34/34 (1 ignored) on V1, with reporting, and on V4 with
  reporting; async and proxy 36 + 5 + 9.
- Linux T2 and T1 (`just linux`, `just linux-t1`): lib 59, spawn 59 (1
  ignored), escape 43 (1 ignored) without and with reporting, 45 async,
  audit 8, receipts 14, pty 7, oracle 4, native 5, proxy 6, tokio 9: all
  pass.
- `just python`: 32 tests OK; `just node`: 27 pass, 1 skipped.

### After the amendment (HTTPS in a cage)

- `v4_lets_tls_clients_evaluate_trust`: the lookup of
  `com.apple.TrustEvaluationAgent` is refused under V3 and allowed under
  V4; `/usr/bin/curl` over the run's proxy exits 60 under V3 and 0
  (HTTP 200) under V4.
- `just ci` 786 tests passed (3 ignored), `just escape` 183 (4 ignored),
  `just test` 778 (3 ignored), `just linux` 362 and `just linux-t1` 375
  (4 ignored each), `just python` 35, `just node` 30 (1 skipped): all
  pass.
