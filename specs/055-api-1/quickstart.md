# Quickstart: validating the API change

Run outside any other sandbox (the enforcement tests fail inside one).

1. Policy crate: `cargo test -p procage-policy --all-features` (format
   version 2, `$schema`, version 1 refused, workdir validation,
   allowlist vectors and serde); `just no-std`.
2. Proxy crate: `cargo test -p procage-proxy` (one parser, from the
   policy crate).
3. Core, macOS: `cargo test -p procage --features tokio,proxy` (handle,
   `output` bounds and timeouts, workdir, relative program, errors and
   hints, portable test, violation kinds, proxy fetch through the
   policy's allowlist).
4. Without default features: `cargo test -p procage --no-default-features
   --lib` and the proxy-feature-off test.
5. Examples: `just examples`; README: `just readme`.
6. Escape suite: `just escape`.
7. Linux: `just linux`, `just linux-t1`, `just linux-no-pidfd`.
8. Bindings: `just python`, `just node`.
9. Benchmarks: `just bench` on an idle host; the `output` row against
   spawn + wait (SC-007), the other rows against the previous run.
10. Every gate: `just ci`.
