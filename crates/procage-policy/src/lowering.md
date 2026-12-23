Lowering: from a [`Policy`](crate::Policy) to a plan for one target.

[`lower()`] turns a policy into a [`SeatbeltPlan`] for macOS or a
[`LinuxPlan`](crate::linux::LinuxPlan) for Linux tier T1 or T2. Each
construct of the policy is expressed exactly, approximated, or not at all,
as the table below states. The result is either a complete plan or the
complete list of [`CapabilityGap`]s:

- **exact**: the plan expresses the construct as written.
- **approximated**: the plan can only come close. Lowering returns a gap
  unless the caller names the construct in
  [`LowerOptions::allow_degrade`]. When allowed, the plan lists it in its
  degradations.
- **unsupported**: the target cannot express the construct. It is always a
  gap; no option turns it into a weaker rule.
- **n/a**: the construct has no meaning on the target and adds nothing to the
  plan.

A cell of the form `exact (ABI ≥ 9) / unsupported` depends on the Landlock
ABI the kernel reports. Both tiers need Landlock ABI 1 or later; a lower ABI
is refused, and lowering never substitutes another tier. Below ABI 3,
Landlock cannot deny truncation, so every Linux plan there also denies
`truncate` (EPERM), `open` and `openat` with `O_TRUNC` unless the access
mode is `O_WRONLY` or `O_RDWR` (EPERM), and `openat2` (ENOSYS). These
refuse more than any policy asks: inside writable paths too, a file can then
be truncated only through a descriptor opened for writing.

A plan is data for procage's spawn backends. This crate applies nothing, and
a plan says nothing about enforcement on its own: what a running kernel
enforces is established by procage's tests that cage a real child. Seatbelt
forms marked as compiling were compiled by libsandbox on macOS 26.6.2
(25G83) on 2026-10-30. Compiling only shows that a profile is well-formed.

A Seatbelt profile is written in fixed blocks:

1. `(deny default)`;
2. every allow (file rules, grants, network, process, IPC, raw allows);
3. every deny inside an allow (protect, hide, raw denies);
4. the hard-deny tier, last.

Within a block, rules are sorted, so the order of the policy's rules never
changes the profile.

## Lowering table

| Construct | macOS | Linux T1 | Linux T2 | Note |
|---|---|---|---|---|
| `fs-read-subpath` | exact | exact | exact | |
| `fs-write-subpath` | exact | exact | exact | Write includes read. Write includes Landlock's right to move and link between directories (REFER, from ABI 2), which Landlock withholds from any move that gains rights. |
| `fs-exec-subpath` | exact | exact | exact | Exec includes read. |
| `fs-literal` | exact | approximated | approximated | Linux binds the rule to the file's inode at spawn; a rename-replace loses it. A write rule's file that is missing at spawn while its directory exists is created empty first (mode `0600`, `O_EXCL`: never through a link at its name), so the rule grants that file and not its directory. |
| `fs-glob` | exact | unsupported | unsupported | macOS: one anchored, escaped regex. Linux: expanding globs at spawn is not implemented; protect or hide with a glob is unsupported too. |
| `fs-protect` | exact | exact | unsupported | T1: a read-only bind mount of the path onto itself, keeping the mount flags the kernel locks. |
| `fs-hide` | exact | exact | approximated | T1: a directory is covered by an empty tmpfs with mode 000 and a file by `/dev/null` bound read-only with `nodev`, so the child gets "permission denied" where macOS reports "operation not permitted". T2: the trees around the hidden path are granted entry by entry as listed at spawn (symbolic links are skipped): entries added later on the way are denied, the directories on the way cannot be listed, and `stat` of the hidden path still works. A write rule that reaches the hidden path makes it unsupported on T2, and a write grant bound around it fails the spawn. Accepted by `accept_spawn_snapshot`. |
| `grant` | exact | exact | exact | macOS: a sandbox extension `procage.<name>`. Linux: a Landlock rule for the path bound at spawn. |
| `grant-tmpdir` | exact | approximated | approximated | The `tmpdir` grant, which procage binds to a private directory it creates empty for each run and removes when the run ends. macOS: the hard-deny tier holds inside it. Linux, when it is writable and `trust-handoff` is in force: Landlock cannot keep the class's names out of it (everywhere else the class holds as its own row says; the `tmpdir` grant alone never makes the class approximated or unsupported). Presets accept it in the policy's `accept`; otherwise accepted only by name. |
| `net-none` | exact | exact | exact | Linux: `socket` is denied for every family (`socketpair` stays available); T1 also gets an empty network namespace. |
| `net-loopback` | exact | exact | exact | Linux: TCP only, UDP sockets are refused. No network namespace: the run's seccomp supervisor decides every `connect`, `bind` and `listen` and performs the allowed ones itself on a duplicate of the child's socket (`pidfd_getfd`), with its own copy of the address. Connect to `127.0.0.0/8` and `::1` (an IPv4-mapped address counts as IPv4) at the ports; bind there at those ports, never below the host's first unprivileged port, port 0 only with any port; listen only on a socket bound there. `0.0.0.0` and `::` are refused. `socket()` allows only TCP stream sockets (and Unix sockets with `ipc.unix_sockets`); TCP Fast Open sends are refused; Landlock handles TCP connect and bind with no port rule (ABI 4+). Where no supervisor can run (an enclosing seccomp listener, Yama `ptrace_scope` 3, descriptor access refused, `Cage::exec`) the backend reports this construct as unsupported. |
| `net-proxy` | exact | exact | exact | macOS: outbound to the proxy ports only (profile parameters, so a spawn can bind its own). T1: the run's network namespace, whose only endpoints are the listeners the backend's proxy hands in; Landlock allows the child's own connects to the proxy ports only (ABI 4+), and UDP sends to port 53 only, the run's DNS (ABI 10+; UDP binds are not handled). The run's seccomp supervisor routes every other TCP `connect` to the proxy (transparent egress: a run address the run's own DNS handed out, or an address in an allowlisted range; anything else `EPERM`); IPv6 sockets are allowed; where no supervisor can run the backend builds the cage without the routing. T2: no namespace; the run's seccomp supervisor, as for `net-loopback`, lets the child connect to the run's own proxy listeners only (fresh loopback ports per run) and refuses every IP `bind` and `listen`. |
| `net-ip` | exact | exact | exact | macOS: outbound to remote IP addresses and the system resolver's socket, bind and inbound on local ones. Linux: `socket()` for `AF_INET` and `AF_INET6` only (and `AF_UNIX` with `ipc.unix_sockets`), no network namespace. Unix sockets as with the network off. |
| `net-all` | exact | exact | exact | |
| `exec-any` | exact | exact | exact | |
| `exec-never` | exact | exact | exact | The spawn's program, once; the base executes nothing. macOS: needs a base (unsupported without); an extension `procage.exec.program` per spawn; the program may execute itself again. Linux: a Landlock rule for the program and its ELF interpreter; the run's supervisor passes only the first exec. No supervisor (an enclosing listener, `Cage::exec`): the backend's gap `exec-never`, approximated. |
| `exec-program` | exact | approximated | approximated | The spawn's program, any number of times. macOS: as `exec-never`. Linux: the ELF interpreter stays executable and can start any readable ELF file. |
| `fork-denied` | exact | exact | exact | Linux: seccomp denies `fork`, `vfork` and process-creating `clone`; `clone3` returns ENOSYS. |
| `lifetime-run` | exact | exact | exact | With fork only. Linux: seccomp denies `setsid` (EPERM), installed after the child's own session, so every descendant stays in that session, which ending the run kills. `setpgid` is denied too with `Tty::Inherit` and for `Cage::exec` (both keep the caller's session). macOS: the run-marker block ends the profile; the spawn backend binds `procage-run-prefix` and `procage-run-marker` and finds the run's processes by it. |
| `lifetime-tree` | exact | exact | exact | With fork only. Linux: no lock; the run kills the group and the descendants found from the child. macOS: the same marker block as `lifetime-run`. |
| `signals-self-and-children` | exact | exact | exact | Linux: the Landlock signal scope (ABI 6+), with a process group or an owner given in memory refused as a file's owner (`EPERM`; the scope lets a group through on kernels without the fix of CVE-2026-72183). T1 below ABI 6: the program runs in a PID namespace of the run's own, whose init is procage's (no process outside it has a pid there, and `pidfd_send_signal` refuses one; the spawned process waits outside it, ignores every signal but `SIGKILL` (signal the process group to reach the program) and exits as the program did; the program's children end with it; `Cage::exec` cannot start one: a gap). T2 below ABI 6: the run's seccomp supervisor decides every `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal` and `fcntl(F_SETOWN)`. A process of the run (in the run's session; with `Tty::Inherit`, its process group) gets the signal, sent by the supervisor through a process file descriptor it checked, with the caller's pid and uid (`si_code` `SI_QUEUE`); a call aimed at the caller's own process runs as asked. Any other target is refused (`EPERM`), as are `kill(-1)`, a thread of another process, a forged `si_code`, `F_SETOWN` to anything but the caller or its own group, and an owner given in memory (`F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`). Where no supervisor can run (as for `net-loopback`, or without process file descriptors) the backend reports this construct as unsupported, and a caller may choose `signals-same-user` instead. |
| `signals-same-user` | exact | exact | exact | Signals reach every process the operating system allows: on Linux, every process of the same user. macOS: `signal` allowed; `hd-process-access` still denies signals to processes outside the sandbox. |
| `signals-none` | exact | exact | exact | Linux: every call that sends a signal is refused (`EPERM`), and so is setting a file's owner, who gets the signal chosen with `F_SETSIG` (`F_SETOWN`, `F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`); from ABI 6 also Landlock's signal scope. |
| `posix-shm` | exact | exact | approximated | T1: a private `/dev/shm`. T2 shares the host's `/dev/shm`. |
| `sysv-ipc` | exact | exact | approximated | T1: an IPC namespace. T2 shares the host's System V IPC. |
| `ipc-unix-sockets` | exact | exact (ABI ≥ 9) / approximated | exact (ABI ≥ 9) / unsupported | `ipc.unix_sockets`: create Unix sockets, bind and connect at or under the paths. macOS: `system-socket` plus `network-bind`, `network-inbound`, `network-outbound` with subpath filters (they match Unix-socket addresses only); hidden paths deny those operations. Linux: `socket()` for `AF_UNIX` too (with the network off, for `AF_UNIX` only). ABI ≥ 9: Landlock's Unix-socket right on the paths and the abstract-socket scope. T1 below ABI 9: abstract sockets stay in the cage's network namespace (with `net-ip`, which has none, they are scoped from ABI 6 and unsupported below), and every listening socket outside the paths listed in `/proc/net/unix` at spawn is masked; sockets bound later, or in another network namespace, stay reachable. T2 below ABI 9 has no mount namespace to mask with. Accepted by `accept_spawn_snapshot`. |
| `seatbelt-layer` | exact | approximated | approximated | Ignored on Linux when allowed. |
| `linux-layer` | approximated | exact | exact | Ignored on macOS when allowed. |
| `hygiene` | exact | exact | exact | Environment, limits and terminal are carried into the plan unchanged. |
| `limit-data` | unsupported | exact | exact | `limits.data_bytes`: private writable memory per process (`RLIMIT_DATA`). XNU refuses or ignores the limit, so no allocation would fail on macOS. |
| `limit-run-memory` | unsupported | exact | exact | `limits.run_memory_bytes`: memory of all processes of the run together. Linux: a cgroup v2 of the run's own (`memory.max`, no swap, ended as a whole), and `clone3` returns ENOSYS even with `hd-namespaces` waived (it can start a process in another cgroup). No cgroup the caller names that can hold it, a write rule that reaches a cgroup file system, or `Cage::exec`: the backend's gap `limit-run-memory`. |
| `base-system` | exact | exact | exact | The base (see the `base` module): system code, data, devices and services, the Command Line Tools, Xcode and Homebrew; benign probes (logging and analytics services, `dirhelper`, group membership, the DTrace helper's ioctl, `/dev/tty`, Apple's private `CoreDevice` and `CoreSimulator` bundles, the free-space query) denied quietly, before every allow so a granted target still wins. Quiet denies may change in any release; a new allow is a Security change. Linux: system code, `/etc` and the standard devices. |
| `base-runtime` | exact | exact | exact | The runtime base (see the `base` module): what a dynamically linked program needs to load and start (macOS: `/`, the system and Homebrew libraries as regular files, their metadata, `hw.` and a few `kern.` sysctls, `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/fd`; Linux: the library directories' files without their listings, the loader cache and the standard devices); benign start-up probes (`kern.bootargs`, the cryptexes, the DTrace helper, the system log socket) denied quietly. No shell, no `/etc`, no listings, no services. A new allow is a Security change. |
| `tty-new-pty` | exact | exact | exact | `Tty::NewPty`, under every base: read, write and terminal ioctls on the run's own terminal device and on `/dev/tty`, nothing on any other terminal. macOS: an allow on the extension class `procage.pty.device`, which each spawn issues for its device, and `/dev/tty`. Linux: `/dev/tty` here, the device a Landlock rule each spawn adds (`IOCTL_DEV` from ABI 5). The terminal-injection class still denies TIOCSTI. |
| `hd-fcntl-modify` | exact | n/a | n/a | `(deny system-fcntl (fcntl-command 80 110))`; compiles. |
| `hd-privilege` | exact | exact | exact | macOS: setugid writes and setuid/setgid exec denied; compiles. Linux: `no_new_privs`, which is always set. |
| `hd-service-handoff` | exact | exact | exact | macOS: Launch Services, Apple events, pasteboard and XPC service lookups, `lsopen`, `appleevent-send`; compiles. Linux: connecting to the D-Bus buses and the systemd managers' sockets is denied: with the network off, proxy-only or `net-ip`, and no `ipc.unix_sockets`, by the socket deny; otherwise the backend looks for the sockets at cage creation and at each spawn — T1 covers them (an approximation reported when it finds one: sockets bound later outside the class's directories are not covered), T2 reports a gap per socket found, an abstract bus is scoped from ABI 6. |
| `hd-process-access` | exact | exact | exact | macOS: task ports, `process-info*` outside the sandbox, other processes' arguments (`kern.procargs*` sysctls and `process-info-pidinfo`, the run's own kept), signals to others; compiles. Linux: `ptrace`, `process_vm_*`, `pidfd_getfd`, `kcmp`. |
| `hd-rename-anchors` | exact | exact | exact | macOS: unlink denied on writable roots and on ancestors of protected or hidden paths; compiles. Linux: REFER comes only with write and Landlock refuses a move that gains rights; T1 protect or hide targets are mountpoints, and on T2 nothing protected lies in a writable tree without a gap. |
| `hd-terminal-injection` | exact | exact | exact | macOS: the TIOCSTI ioctl is denied, and it holds (R-22, `escape_macos.rs::r22_terminal_input_injection_is_refused`). Linux: `ioctl` with TIOCSTI or TIOCLINUX. |
| `hd-kernel-surface` | n/a | exact | exact | io_uring, `bpf`, `perf_event_open`, `userfaultfd`, keyrings. |
| `hd-namespaces` | n/a | exact | exact | `unshare`, `setns`, namespace-creating `clone`, `clone3`, mount syscalls. |
| `hd-socket-families` | n/a | exact | exact | `socket` with AF_VSOCK or AF_NETLINK. |
| `hd-secrets` | exact | approximated | unsupported | Read and write denied for credential paths in every home (see the `presets` module). Linux, when a rule can reach them (otherwise exact: Landlock denies by default): T1 masks the paths that exist at spawn, so paths created later are not covered; T2 cannot deny inside an allowed tree. On T2 a grant whose path reaches them is refused at spawn. T2: reached only by read rules, the paths that exist at spawn are hidden like `fs-hide` (approximated); reached by a write rule, unsupported. |
| `hd-trust-handoff` | exact | approximated | unsupported | Write denied for git hooks and config, rc files, editor and agent config, PATH bins; `.git` cannot be removed or renamed. Linux, when a rule can reach them (any write rule or grant can): T1 makes the existing paths read-only and pins every existing `.git` under writable trees at spawn; T2 as for `hd-secrets`. |
| `hd-persistence` | exact | approximated | unsupported | Write denied for launch agents, launch daemons and login items (macOS) and autostart entries, systemd user units and cron directories (Linux). Linux as for `hd-secrets`. |
| `hd-container-engines` | exact | exact | exact | Connecting to the container engines' sockets is denied: macOS by `network-outbound` path rules (the resolved socket, case-folded); Linux as for `hd-service-handoff`. |
| `proc-other-processes` | exact | approximated | approximated | Linux: a rule that reaches `/proc` beyond `/proc/self` and `/proc/thread-self` (a rule on `/` or `/proc`; the backend also counts a rule through a symbolic link and a grant's path at spawn) lets the child read other processes' command lines (no PID namespace); accepted only by name. macOS: no such reach (process information outside the sandbox is a hard deny). |
