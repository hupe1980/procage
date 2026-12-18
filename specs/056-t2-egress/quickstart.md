# Quickstart: validating supervised networking on Linux

Run outside any other sandbox (the enforcement tests fail inside one).

1. Policy crate: `cargo test -p procage-policy --all-features` (lowering
   outcomes for `net-proxy` and `net-loopback` on every tier and ABI, the
   filter conditions, the endpoint rule and address parser); `just
   no-std`; `just fuzz sockaddr 60`.
2. Linux T2 in Docker under the default seccomp profile: `just linux`
   (R-36 routes, race canaries, loopback canaries, receipts), with
   violation reporting and the async handle in the same recipe.
3. Linux T1: `just linux-t1` (loopback canaries; T1 proxy unchanged).
4. Without process file descriptors: `just linux-no-pidfd` (the cage or
   spawn fails with the gap).
5. Kernel facts: `just kf-linux`, `just kf-linux-t1`; the kernel matrix:
   `just kernel v5.15=1 v7.3.1=11`.
6. Measurements: `PROCAGE_MEASURE=1` on the T2 lane prints the median
   added latency per supervised connect and per spawn (SC-003).
7. macOS (no regression): `just test`, `just escape`, `just bench`.
8. Every gate: `just ci`.
