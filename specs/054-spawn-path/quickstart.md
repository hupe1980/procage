# Quickstart: validating the spawn path

Run outside any other sandbox (the enforcement tests fail inside one).

1. Unit and focused tests (macOS):
   `cargo test -p procage --lib` (cache bound, digest key, bulk parser,
   walk equivalence), `cargo test -p procage --features proxy --test proxy`
   (pool, R-36 concurrent and survivor, queued connections),
   `cargo test -p procage-proxy` (blocking accept, close).
2. Soak: `PROCAGE_SOAK=10000 cargo test -p procage --features proxy --test soak -- --nocapture`
   prints compiles, live profiles and resident memory growth; expected 0
   compiles and no change in live profiles.
3. Escape suite: `just escape` (R-36 and R-08 canaries among them).
4. Linux: `just linux` (T2) and `just linux-t1` (T1); the pid-reuse
   stress test runs in `spawn_linux`; `probe().pidfd_errno` is `None` in
   both lanes (Docker's default profile allows pidfds).
5. Benchmarks: `just bench` on an idle host; compare the proxied and
   run-end rows with the cached row (SC-002..SC-004).
6. Fuzz the bulk parser: `just fuzz bulk 60 procage`.
