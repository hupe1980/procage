+++
title = "Kernel facts and testing"
description = "How procage's sandbox claims are tested: caged escape canaries per escape class, a kernel-checked explain oracle, kernel facts, a kernel matrix and benchmarks."
weight = 110

[extra]
seo_title = "Sandbox escape tests and kernel facts · procage"
group = "Security"
+++

Generated profile text proves nothing about what a kernel enforces, so procage's evidence always comes from **real child processes on a real kernel**.

## The escape suite

For every escape class in the [threat model](@/docs/threat-model.md), the escape suite (`crates/procage/tests/escape_macos.rs` and `escape_linux.rs`) has one or more **canaries**: tests that spawn a caged child, attempt the escape and assert the refusal, next to a control showing the same operation succeeds where the policy allows it. On Linux, a class a tier cannot enforce must be refused before any child runs, which the canary asserts for that tier.

A test gate (`crates/procage/tests/threat_model.rs`) checks the catalog itself: its format, stable ids, a canary for each platform a class applies to, and no class marked handled without passing canaries.

## The explain oracle

`crates/procage/tests/oracle.rs` asks every preset a target can express, and a policy with every rule kind, about 1,280 questions on each lane: once of [`Cage::explain`](@/docs/explain.md), once of the kernel, through a caged child that opens every file and caged spawns of copies of `true`. Any disagreement, or a kernel result that is neither success nor a refusal, fails the suite.

## The kernel-facts suite

`crates/procage-kernel-facts` re-verifies, on the running kernel, the macOS Seatbelt and Linux Landlock, seccomp and namespace behaviour procage builds on. Each fact has an id (`KF-M…` for macOS, `KF-L…` for Linux) and a statement, for example:

- KF-M07: a literal `/etc/hosts` rule does not block reading it; `/private/etc/hosts` does (why procage resolves paths);
- KF-M09: a different second profile fails with `EPERM` and is not enforced (why procage refuses to nest);
- KF-M12: the `no-sandbox` exec modifier runs an executed program unsandboxed (why procage keeps it out of every profile).

Every fact runs a real child through a one-step probe binary and records short, fixed observations. *Enforcement* facts show the kernel refusing something; *observations* show how the OS behaves and never make a class mitigated.

Facts that apply a sandbox **fail rather than skip** inside a Seatbelt sandbox, such as an AI agent's: run them from a plain terminal.

## Running the suites

The repository uses [just](https://just.systems) as its task runner:

```sh
just ci            # the local gates: fmt, clippy, tests, docs, cargo-deny, MSRV, no_std, semver, public API
just test-outside  # the kernel facts, from a terminal outside any sandbox
just escape        # the macOS escape suite
just linux         # the Linux backend's tests in Docker, tier T2 (Docker's defaults)
just linux-egress  # the same with CAP_SYS_PTRACE: loopback and proxy-only networking on T2
just linux-cgroup  # the memory limit for a run in a delegated cgroup, both tiers (a privileged container)
just linux-t1      # the same with seccomp and AppArmor unconfined, tier T1
just linux-no-pidfd # the Linux tests where seccomp refuses process file descriptors
just kf-linux      # the Linux kernel facts in Docker (T2); kf-linux-t1 for T1
just kernel        # the Linux facts and suites on mainline kernels, one per Landlock ABI step (virtme-ng)
just fuzz-all      # fuzz the policy crate (nightly, cargo-fuzz)
just bench         # the spawn benchmark (indicative)
```

`just ci` also holds the public API and every error message to files in the repository: `just api` compares the API of the three crates per target with its snapshot (pinned nightly and `cargo-public-api`, which the recipe names when missing), and the error goldens pin the text of every error and hint. After a deliberate change, `just bless` rewrites the snapshots, goldens and help texts; review the diff. The formats' versions and the MSRV policy are on [Stability and versions](@/docs/stability.md).

## Benchmarks

`just bench` spawns a no-op program 300 times per case and prints median, p90 and p99. Median overhead over a plain spawn, release build, macOS 27.2 on an Apple M4 Pro and Linux 7.0 aarch64 in Docker on the same Mac, host under load (treat as upper bounds):

| Case | macOS 27.2, M4 Pro | Linux 7.0 T1 (Docker) | Linux 7.0 T2 (Docker) |
|---|---|---|---|
| cached cage | 1.21 ms | 1.02 ms | 0.32 ms |
| cached cage, `Exec::Never` | 1.35 ms | 1.12 ms | 0.40 ms |
| cached cage, link check off | 0.85 ms | 1.00 ms | 0.33 ms |
| new policy per spawn | 11.7 ms (profile compiled) | 1.26 ms | 0.64 ms |
| with violation reporting | 2.40 ms | 1.11 ms | 0.39 ms |
| with a proxy | 1.56 ms | 1.10 ms | (not measured: needs `CAP_SYS_PTRACE`) |
| `sandbox-exec -p` (same profile) | 11.1 ms | | |

Ending a forking run on macOS (`end a run`), which searches the user's processes for the run's marker: 1.9 ms with an idle child, 2.4 ms with ten descendants. A one-shot `procage run` with violation reporting, in a fresh process: about 38 ms on macOS, mostly the profile compile and the start of `log stream`; 21 ms with `--no-violations`.

Tier T1 runs every spawn in a [PID namespace](@/docs/linux.md#pid-namespace), which costs about 0.2 ms (`Signals::SameUser` runs without one). A [memory limit for the run](@/docs/linux.md#memory-limit-for-the-run) adds 0.1 to 0.2 ms. A run's first proxied connection is answered within 0.1–0.2 ms. `Cage::explain` takes about 0.56 ms per question on macOS.

## Where they have run

CI runs the kernel facts, the escape suites and the explain oracle on every push and weekly: on GitHub's macOS 26 and 27 (arm64) runners; on Ubuntu 24.04 (x86_64, arm64) and 26.04 (x86_64), each as shipped (tier T2) and with Ubuntu's documented sysctl lifted (tier T1); and in Docker under the default seccomp profile (tier T2), without and with `CAP_SYS_PTRACE`. Each lane asserts the OS version, tier and architecture it expects; the [README](https://github.com/hupe1980/procage#%EF%B8%8F-platforms) lists the measured builds. macOS 15 and Intel Macs are untested.

On Linux, CI also boots Ubuntu mainline kernels with virtme-ng, one job per Landlock ABI step: 5.15 (ABI 1), 6.6 (3), 6.8 (4), 6.12 (6), 7.0 (8), 7.1 (9), 7.2 (10) and 7.3 (11). Each runs the kernel facts with the expected ABI and every Linux suite. `just kernel` boots the same kernels locally under QEMU.
