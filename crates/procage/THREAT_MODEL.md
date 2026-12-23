# Threat model

This document defines what procage is meant to defend against, what it
trusts and where it stops. It also lists every known escape class with its
status. The same text is published in the repository
and in the crate documentation.

## Release status

This describes procage 0.14.0. The list below states what it does not
contain; the catalog states the evidence for every escape class.

Seatbelt is the macOS kernel sandbox. On Linux, Landlock controls files and
network ports and seccomp filters system calls; tier T1 adds user namespaces
and mounts, tier T2 (where user namespaces are unavailable) has Landlock and
seccomp only. Both tiers need Landlock ABI 1 or later.

procage cages a child on both systems, applying the sandbox in the
child with system calls only; if any step fails, the target never runs. A
construct the host cannot enforce is an error unless the caller accepts it
by name, as an approximation or through `Cage::fit`. On both systems procage
also closes inherited descriptors, drops secret-looking variables, can give
each run a private temporary directory, and kills every process a run
started when it ends. With the network on, the child reaches neither the
user's service manager nor a container engine (R-34). With the `proxy`
feature, a proxy-only child reaches the hosts an allowlist names through a
proxy of its run's own and no other route (R-35, R-36; macOS, Linux tier
T1 by a network namespace, tier T2 by the run's seccomp supervisor). A
caller's decider may allow further hosts, once per host, port and run; it
never overrides a hard refusal (an address that is not public outside a
range, a malformed request, the connection limit), and a decision that
fails denies. Only a caller that opts in has it asked about loopback and
private addresses, and then only as the request's own host: a name that
resolves to one stays refused. An allowed loopback port is the host's,
whatever listens there. On tier T1 the child mounts only the objects the
cage planned, by descriptor, and refuses a spawn whose mount path was
replaced by a link or another directory (R-33); on macOS an allow on a
case-sensitive volume is refused (R-37). `Cage::exec` lets a helper become
the caged command; the lifetime then belongs to whoever started the helper.

It does **not**:

- end the runs of a Python process killed with `SIGKILL` on macOS: the
  Python package ends runs when their objects are collected and at
  interpreter exit, which `SIGKILL` skips (Linux children die with their
  parent);
- protect a helper program from replacement (R-26, won't fix): procage
  installs none, and a `Cage::exec` helper is the caller's own binary, to
  be kept outside every writable path;
- filter what a child writes to its new terminal (`Tty::NewPty`): the
  controller side carries the cage's untrusted bytes, escape sequences
  included;
- keep the base's quiet records exact on every macOS release: a new
  release can add probes that show up as violation records until a later
  procage release quiets them. Quiet rules may change in any release; a new
  allow is a Security entry in the changelog, and each receipt records the
  base's revision;
- deny the `secrets`, `trust-handoff` and `persistence` paths on Linux where
  a rule reaches them, except through approximations the caller accepts
  (masks taken at spawn on T1; entry-by-entry grants for read-only reach on
  T2, where a write rule reaching them is refused unless waived);
- stop a program run under `Exec::Never` on macOS from executing itself
  again, or, on Linux, stop the ELF interpreter from loading a file as a
  program under `Exec::Program` or under `Exec::Never` without a seccomp
  supervisor (`Cage::exec`, an enclosing listener); both are approximations
  the caller accepts by name (`exec-program`, `exec-never`), R-38;
- hide or protect a path inside a writable tree on Linux tier T2;
- stop an IP socket the caller hands over from connecting on tier T2
  below Landlock ABI 4;
- give Linux children a PID namespace on tier T2 (on T1 every spawn has
  one, except with `Signals::SameUser` and `Cage::exec`), UDP on loopback, or loopback or
  proxy-only networking, or keep signals within the run on tier T2 below
  ABI 6, where the parent may not take the child's descriptors
  (`pidfd_getfd` refused: a typed gap), or Unix-socket rules on tier T2
  below Landlock ABI 9 (tier T1 masks the listening sockets outside the allowed paths at
  spawn);
- accept an allow rule or grant on a case-sensitive macOS volume
  (Seatbelt would also allow its case variants), or claim anything about
  Linux case-folding directories, which no lane tests;
- inspect what a proxy-only child sends to an allowed host: the allowlist
  binds host names, not content, so an allowed host that serves other sites
  (shared hosting, domain fronting) is reachable with whatever they serve.
  Nor does it judge a caller's decider: what it allows, the run reaches.

The escape-class catalog below states, per class, the escape-suite
evidence and which variants remain open.

## Adversary

The adversary is arbitrary code running inside the caged child process, with
the same user id as the caller. It is adaptive. Examples are a language model
following injected instructions, or a malicious build script. It can fork and
exec, read and write whatever the policy grants, and use the network as the
policy grants.

## Assets

- Secrets: SSH, cloud and registry credentials, tokens in the environment,
  the Keychain, browser profiles.
- Files outside the paths the policy grants.
- The host session: the terminal, the parent shell, the graphical session.
- Persistence locations: launch agents, cron, login items, shell startup
  files, version-control hooks.
- Other runs, and the calling program's own binary and state.

## Trusted

- The parent process and the policy it passes to procage.
- The kernel.
- The OS sandbox facilities: on macOS, libsandbox and libSystem; on Linux,
  the kernel's Landlock, seccomp and namespace implementations.

## In scope

- Escapes caused by misconfiguration, and the known escape classes listed
  below.
- Leaks through state the child inherits: file descriptors, environment,
  the controlling terminal, Mach ports.
- Persistence, and descendants that outlive the run.

## Out of scope

- Bugs in the kernel, XPC services, TCC or Linux security modules.
- Side channels.
- Denial of service beyond the resource limits a policy sets. On Linux
  `limits.run_memory_bytes` bounds a whole run's memory in a cgroup the
  caller names; the run cannot write that cgroup or start a process outside
  it.
- **Trust handoff beyond the shipped lists**: a program *outside* the
  sandbox later runs or trusts something the sandbox wrote. Every policy
  carries the `trust-handoff` hard-deny class for the known locations. Every
  other such location is the responsibility of the calling harness (see R-07
  below).

## Strength

An OS sandbox (macOS Seatbelt, or Linux Landlock with namespaces and seccomp)
*reduces* the risk from adaptive same-user code. It does not eliminate it: the
kernel and the OS services stay reachable, and a bug in them is an escape. In
exchange, it adds far less start-up latency than a virtual machine, and the
caged process keeps full fidelity with the host's tools.

When a kernel or service escape is unacceptable, for example for code from
unknown parties with access to valuable secrets, use a microVM (a hypervisor
boundary). You can also combine the two: a microVM for the boundary, and
procage inside it for finer-grained policy.

## Dependencies on undocumented interfaces

- **macOS.** procage compiles and applies Seatbelt profiles through
  libsandbox functions that Apple does not document or support. It
  resolves them at run time, before starting a child, and every child
  checks that the kernel enforces its profile before the program runs:
  each profile ends with a rule that denies reading `/private/var/empty`,
  and the child must be refused it with `EPERM`. If the functions are
  missing or behave differently, the result is an "unsupported" error,
  never a silent fallback to running without a sandbox. Any macOS release
  may remove them.
- **Linux.** procage measures what the running kernel offers (Landlock
  ABI, seccomp, unprivileged user namespaces) and assigns a tier. A policy the
  tier cannot enforce is an error that names the missing capability. It
  is never applied best-effort.
- **Finding a run's processes (macOS).** A forking run's profile carries a
  marker no other live run has, and procage asks libsandbox, for every process of
  the caller's user that the kernel created after the run's child, whether
  that process's sandbox allows it (an empty process
  group proves nothing: Seatbelt cannot refuse `setsid`). The marker is
  written into a copy of the compiled profile. Both the query form and the
  kernel's creation count are undocumented. Every forking child therefore
  asks the kernel for its own marker before the program runs, and the spawn
  is an "unsupported" error unless the answer is right; a process whose
  creation count cannot be read is asked like a younger one. Between finding a process and killing it,
  the process could exit and its process id be reused; macOS offers no
  process handle that would close that window. On Linux tier T1 the run's
  PID namespace holds every descendant. On T2 descendants stay in the
  child's session instead (process groups stay inside it), unless the
  policy chooses `Lifetime::Tree`, in which case a descendant that
  double-forks into a session of its own outlives the run. A run with a
  memory limit of its own ends with its cgroup, whatever the tier and
  lifetime.
- **Nesting.** Inside another Seatbelt sandbox (for example an AI agent's
  own), applying a second profile fails or has no effect. procage
  reports this as an error up front instead of running uncaged.
- **Profile size.** libsandbox rejects or aborts on very large profiles, so
  procage bounds profile size and reports a limit error.
- **Violation reports.** On macOS a cage can report the operations the
  sandbox denied, read from the kernel's unified-log messages. The reports
  are diagnostic: a missing report proves nothing (the log helper may be
  unavailable, for example on an account without administrator rights, and
  identical denials are reported once per process), and no decision of the
  sandbox depends on them. Caged code chooses the paths it is denied, so a
  report's target is untrusted text; it cannot change which run a report
  belongs to. On Linux a cage can report the system calls its seccomp
  filter refuses, exactly: the filter hands each to a supervisor in the
  calling process, which answers it with `EPERM` (R-32 covers the
  listener). Landlock denials (files, network, signals) are not reported.

## Non-goals

- Defending against kernel, XPC, TCC and Linux security module bugs, and
  against side channels.
- App Sandbox, entitlements, Endpoint Security, eBPF security modules: they
  need code signing, Apple approval or root.
- TLS interception.
- Windows.

## Escape classes

Each row is one way a caged process could escape or leak. The fields are:

- **Disposition**: how procage intends to handle the class. `mitigate`:
  procage is designed to prevent it. `detect`: procage is designed to report
  it. `harness`: the calling program must handle it, with help from procage.
  `won't fix`: procage will not close it, for the reason under
  [Won't fix](#wont-fix).
- **Status**: what the current release does. `planned` and `documented` make
  no enforcement claim. `mitigated` or `detected` is only used together with
  evidence on every platform the class applies to, and only when no variant
  of the class is known to be open. `partial` means the evidence covers some
  variants or platforms and the rest are listed under
  [Open variants](#open-variants). `retired` marks a class that no longer
  applies.
- **Evidence**: canaries of procage's escape suite: tests that spawn a
  caged child on a real kernel, attempt the escape and assert the refusal,
  next to a control showing the same operation succeeds where the policy
  allows it. They ran on macOS 26.6.2 (25G83, arm64) and Linux
  7.0.14-linuxkit (aarch64, Landlock ABI 8) in containers for tier T1 and
  tier T2. On Linux, a class that a tier cannot enforce is refused before
  any child runs, which the canary asserts for that tier.
- **Observed on**: kernel facts from procage's kernel-facts suite that
  observe the underlying OS behaviour. They were recorded on macOS 26.6.2
  (25G83) and Linux 7.0.14-linuxkit on 2026-10-29. An observation shows how
  the OS behaves; it does not make a class mitigated.

Ids are stable and never reused or renumbered. They share one numbering with
procage's other design risks (private-interface removal, profile limits,
nesting, the Linux tier), which are covered in the sections above. This is
why the numbering has gaps.

| Id | Class | Description | Platforms | Disposition | Status | Evidence | Observed on |
|---|---|---|---|---|---|---|---|
| R-02 | Non-canonical path rules | A rule spelled through an alias or symbolic link (`/etc` instead of `/private/etc`) silently matches nothing. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r02_a_protect_rule_spelled_through_a_symlink_holds, tests/escape_linux.rs::r02_a_rule_spelled_through_a_symlink_binds_its_target | KF-M07, KF-M08 |
| R-03 | Pattern characters in paths | A resolved path that contains glob or regular-expression characters widens a rule beyond the intended file. | macOS | mitigate | mitigated | tests/escape_macos.rs::r03_glob_characters_in_a_path_stay_literal | — |
| R-04 | Ancestor rename | Renaming a parent directory moves protected files out from under path-based rules. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r04_a_protected_ancestor_cannot_be_renamed, tests/escape_linux.rs::r04_a_protected_file_stays_protected_when_an_ancestor_is_renamed, tests/escape_linux.rs::r04_files_move_between_writable_directories_and_gain_no_right | — |
| R-05 | Writes through read-only descriptors | Some file-control operations modify a file through a descriptor that was opened read-only. | macOS | mitigate | mitigated | tests/escape_macos.rs::r05_modifying_fcntl_commands_are_refused | — |
| R-06 | Work handed to unsandboxed services | Launch Services, Apple events, the pasteboard or XPC services act on the child's behalf outside the sandbox. | macOS | mitigate | mitigated | tests/escape_macos.rs::r06_service_handoff_lookups_are_refused | — |
| R-07 | Trust handoff | The child writes files that an unsandboxed program later runs or trusts: version-control config and hooks, hook managers' scripts, shell startup files, agent, editor and dev-container configuration that starts programs, programs on the search path. procage denies writes to the known locations (the `trust-handoff` class); with the handoff audit it also lists, after the run, the trust-handoff files, symbolic links and git directories the run created or changed, for the harness to review. | macOS, Linux | won't fix | documented | tests/escape_macos.rs::r07_trust_handoff_files_are_refused_in_a_writable_workspace, tests/escape_macos.rs::r07_every_handoff_name_is_refused_in_a_writable_workspace, tests/escape_macos.rs::r07_handoff_home_entries_are_refused, tests/escape_linux.rs::r07_trust_handoff_files_are_protected_in_a_writable_workspace, tests/escape_linux.rs::r07_handoff_tool_entries_are_protected | — |
| R-08 | Pre-existing hard links | A hard link created before the run gives a protected file a second name that a literal-path deny does not cover. Before every spawn procage examines the protected and hidden targets and the credential files of the classes, and refuses the spawn (by default) when one has a name outside them or a literal target has become a symbolic link; report mode lists them instead. A subtree the caller exempts by name (a store never rewritten in place, such as `.git/objects`) is not examined for protected files; hidden files are examined everywhere. No second name for a protected or hidden file can be made during the run. Large application data and privacy-guarded folders in the homes (browser profiles, Mail, Messages, Safari, Cookies) are not examined. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r08_a_hard_link_to_a_hidden_file_is_refused, tests/escape_macos.rs::r08_a_hard_link_to_a_protected_file_is_refused, tests/escape_macos.rs::r08_no_hard_link_can_be_made_during_the_run, tests/escape_linux.rs::r08_a_hard_link_to_a_hidden_file_is_refused, tests/escape_linux.rs::r08_a_hard_link_to_a_protected_file_is_refused, tests/escape_linux.rs::r08_no_hard_link_can_be_made_during_the_run | — |
| R-09 | Local daemons | Loopback ports or Unix-domain sockets reach privileged local daemons, such as a container engine's socket. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r09_other_ports_and_daemon_sockets_are_unreachable, tests/escape_macos.rs::r09_unix_sockets_reach_only_their_paths, tests/escape_linux.rs::r09_daemons_are_unreachable_without_network_access, tests/escape_linux.rs::r09_unix_sockets_reach_only_their_paths, tests/escape_linux.rs::r09_loopback_reaches_only_its_ports, tests/escape_linux.rs::r09_loopback_any_port, tests/escape_linux.rs::r09_the_build_preset_serves_on_loopback | — |
| R-10 | Shared temporary directory | Runs that share the per-user temporary directory can read or change each other's files. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r10_runs_do_not_share_temporary_files, tests/escape_linux.rs::r10_runs_do_not_share_temporary_files | — |
| R-11 | Unsandboxed exec modifier | A Seatbelt profile modifier that runs an exec'd program without any sandbox reaches the compiled profile. | macOS | mitigate | mitigated | tests/escape_macos.rs::r11_executed_programs_stay_caged | KF-M12 |
| R-12 | Firmlink spelling | A rule spelled with the data-volume path does not cover the path as programs see it. | macOS | mitigate | mitigated | tests/escape_macos.rs::r12_a_data_volume_spelling_protects_the_visible_path | KF-M21 |
| R-21 | Inherited file descriptors | A descriptor opened before the sandbox was applied reads or writes past every path rule. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r21_an_inherited_descriptor_does_not_reach_the_child, tests/escape_linux.rs::r21_an_inherited_descriptor_does_not_reach_the_child | KF-M19 |
| R-22 | Terminal input injection | A child that shares the caller's terminal pushes keystrokes into its input queue, which the shell then runs outside the sandbox. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r22_terminal_input_injection_is_refused, tests/escape_linux.rs::r22_terminal_input_injection_is_refused, tests/escape_macos.rs::r22_a_new_terminal_keeps_input_injection_inside_the_run, tests/escape_linux.rs::r22_a_new_terminal_keeps_input_injection_inside_the_run | KF-M26 |
| R-23 | Outliving the run | Descendants keep running after the run ends, or register launch agents, cron jobs or login items that later run unsandboxed. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r23_descendants_die_with_the_run, tests/escape_macos.rs::r23_a_double_forked_descendant_dies_with_the_run, tests/escape_macos.rs::r23_descendants_of_an_exited_child_die_with_the_run, tests/escape_macos.rs::r23_descendants_die_when_the_child_was_reaped_elsewhere, tests/escape_macos.rs::r23_concurrent_runs_are_separate, tests/escape_macos.rs::r23_a_launch_agent_cannot_be_planted, tests/escape_macos.rs::r23_a_fork_chain_dies_with_the_run, tests/escape_linux.rs::r23_descendants_die_with_the_run, tests/escape_linux.rs::r23_a_fork_chain_dies_with_the_run, tests/escape_linux.rs::r23_a_double_forked_descendant_dies_with_the_run, tests/escape_linux.rs::r23_descendants_of_an_exited_child_die_with_the_run, tests/escape_linux.rs::r23_descendants_die_when_the_child_was_reaped_elsewhere, tests/escape_linux.rs::r23_sessions_are_locked, tests/escape_linux.rs::r23_a_descendant_in_a_group_of_its_own_dies_with_the_run, tests/escape_linux.rs::r23_a_user_unit_cannot_be_planted | — |
| R-24 | Secrets in the environment | Inherited environment variables carry tokens, keys or agent sockets into the child. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r24_secret_variables_do_not_reach_the_child, tests/escape_linux.rs::r24_secret_variables_do_not_reach_the_child | — |
| R-25 | Process introspection | The child reads other processes' arguments and environment through same-user process information. The process-access class of the hard-deny tier refuses it on macOS on every base (the argument sysctls and other processes' information are denied; the run's own processes stay readable); on Linux the base grants no `/proc`, and a rule that reaches other processes there is an approximation the caller accepts by name (`proc-other-processes`), which exposes their arguments but not their environment. Under `Signals::SelfAndChildren` other processes cannot be signalled: on Linux by Landlock's signal scope from ABI 6, on T1 also by the run's PID namespace (every T1 spawn but `Signals::SameUser` has one) and below ABI 6 on T2 by the run's seccomp supervisor, which sends the run's own signals itself through checked process file descriptors (a typed gap where it cannot take the child's descriptors). A file's owner, whom the kernel signals for the program (`F_SETOWN` with `F_SETSIG`), is covered on Linux: refused under `Signals::None`, never a process group otherwise. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r25_other_processes_cannot_be_signalled, tests/escape_macos.rs::r25_other_processes_arguments_are_unreadable, tests/escape_linux.rs::r25_other_processes_are_opaque, tests/escape_linux.rs::r25_other_processes_cannot_be_signalled, tests/escape_linux.rs::r25_a_file_owner_carries_no_signal_out_of_the_run, tests/escape_linux.rs::r25_proc_through_a_link_or_a_grant_is_an_approximation | — |
| R-26 | Helper replacement | A helper program that procage runs is overwritten from inside the sandbox and runs uncaged at the next start. | macOS, Linux | won't fix | documented | — | — |
| R-28 | Filter-bypassing kernel interfaces | io_uring, VM sockets or netlink perform I/O that socket and file filters do not see. | Linux | mitigate | mitigated | tests/escape_linux.rs::r28_filter_bypassing_interfaces_are_refused | — |
| R-29 | Nested user namespaces | A user namespace created inside the sandbox is used to remount, unmount or remap and so undo the sandbox's mounts. | Linux | mitigate | mitigated | tests/escape_linux.rs::r29_nested_user_namespaces_and_mount_changes_are_refused | KF-L09, KF-L10 |
| R-30 | Landlock rule loss | Landlock rules attach to existing files: replacing a file by rename drops its rule, and paths that do not exist yet cannot be ruled. On a tier without mount isolation this is reported as a capability gap. | Linux | mitigate | mitigated | tests/escape_linux.rs::r30_a_protected_file_cannot_be_replaced | — |
| R-31 | Truncation without write access | Below Landlock ABI 3 the kernel cannot deny truncation: truncating a file by path, or opening it with `O_TRUNC` but no write access, empties any file the child may read. | Linux | mitigate | mitigated | tests/escape_linux.rs::r31_files_outside_the_writable_paths_cannot_be_truncated | KF-L14 |
| R-32 | Seccomp listener hijack | With violation reporting on Linux, the filter reports refused calls to a listener; a process holding it could answer its own refused call with `CONTINUE` and run it. The listener goes to the parent before the exec; the child keeps no copy, and the kernel refuses reopening it through `/proc`. | Linux | mitigate | mitigated | tests/escape_linux.rs::r32_the_seccomp_listener_stays_out_of_reach | KF-L15 |
| R-33 | Setup that follows a planted link | On Linux tier T1 the child makes its mounts after the parent planned them. Another process with write access to the tree (a concurrent caged run on the same workspace) replaces a planned path component with a symbolic link or renames another directory into its place, so a protect, hide, pin or cover mount lands on another object: the protected path stays writable or visible, and an unrelated path is covered. The objects of the declared mounts are fixed when the cage is made, covers when the spawn plans them; the child opens each path without following any link (`openat2` with `RESOLVE_NO_SYMLINKS`), checks its device and inode, and mounts on that descriptor (`open_tree` or `fsmount`, flags set before `move_mount`), or the spawn fails with `SpawnError::MountMoved` naming the path. A host without these calls has no tier T1. | Linux | mitigate | mitigated | tests/escape_linux.rs::r33_a_planted_link_or_directory_cannot_move_a_mount, tests/escape_linux.rs::r33_racing_a_planted_link_never_moves_a_mount | — |
| R-34 | Service handoff over Unix sockets | With the network on, the child asks a program outside the sandbox to run code for it: the user's D-Bus bus or the systemd service manager (`systemd-run --user`), or a container engine (Docker, Podman, containerd, Colima, OrbStack, Lima) that starts a container with the home directory mounted. The `service-handoff` class (Linux buses and service managers; on macOS the Mach services) and the `container-engines` class deny them under every network setting. On Linux tier T1 the sockets found at spawn and the classes' directories are covered, an approximation the caller accepts with the spawn snapshot; tier T2 refuses the cage while such a socket exists, unless the network is `Network::Ip`, under which seccomp refuses Unix sockets outside `ipc.unix_sockets` (macOS keeps the resolver's socket only). Engines at unlisted paths (a custom `DOCKER_HOST`) are the caller's to hide. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r34_container_engines_are_unreachable, tests/escape_linux.rs::r34_service_and_engine_sockets_are_unreachable, tests/escape_linux.rs::r34_an_abstract_bus_is_scoped, tests/escape_linux.rs::r34_a_socket_bound_later_is_refused, tests/escape_macos.rs::r34_the_ip_network_keeps_every_unix_socket_out, tests/escape_linux.rs::r34_the_ip_network_keeps_every_unix_socket_out, tests/escape_linux.rs::r34_fit_keeps_unix_sockets_out_of_a_networked_command | — |
| R-35 | Allowlist parser differential | The proxy's allowlist check and the code that connects read one request's host differently (a NUL byte, percent encoding, a trailing dot or case, an address in another notation, a name that resolves inward), so an allowed name reaches a host the list does not name. `procage-proxy` turns every host into one canonical value that is both checked and connected to, refuses NUL, control bytes, percent encoding, userinfo and non-ASCII names, reads every IPv4 notation as an address that needs an allowlisted range, resolves an allowed name once and connects only to addresses it checked, counts only IPv6 global unicast without its special ranges (6to4, Teredo, documentation) as public, and refuses a too-wide list at construction. A caller's decider is given the same canonical host on every route, decides a host at one port once per run (an answer opens no other port), is not asked about an address that is not public outside a range unless the caller opts in to loopback and private literals (never link-local or known cloud metadata addresses, never a name resolving inward), and decides before the name is resolved; an address is decided as itself, so a denied name is not reached through its address. Its table-driven suite and a fuzz target back the canary. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r35_a_host_is_read_one_way, tests/escape_linux.rs::r35_a_host_is_read_one_way | — |
| R-36 | Direct egress around the proxy | A proxy-only child skips the proxy: a direct TCP or UDP connection, IPv6, TCP Fast Open or MPTCP (which Landlock port rules do not see), a raw socket, its own DNS query, another loopback port, or a listener of another run. On macOS the profile allows outbound connections to the run's own proxy ports only; on Linux tier T1 the child runs in a network namespace whose only endpoints are its proxy listeners, with Landlock as a second layer, and where the run's supervisor routes programs that ignore the proxy variables (every IPv4 address local in the namespace, the run's own DNS answering allowed names, or with a decider every name, with run addresses that grant nothing and never forwarding a query, a connect to a run address, an allowlisted range or an address a decider is asked about relayed to the proxy, which decides it as a `CONNECT`, anything else `EPERM`) every datagram stays in the namespace and every performed connect is on the child's own socket, which belongs to it (residuals: tier T1 only, IPv4 run addresses only, `getpeername` names the relay, DNS over TCP and encrypted DNS are ordinary connects, decided like any other); on tier T2 the run's seccomp supervisor decides every `connect`, `bind` and `listen` and performs the allowed ones itself on a duplicate of the child's socket (no address flip or descriptor swap can race it), the filter allows only TCP stream sockets and refuses Fast Open sends, and the run's listeners stay bound while any process of the run lives. Where the supervisor cannot take the child's sockets the cage is a gap. With no proxy running, nothing is reachable. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r36_a_proxy_only_child_has_no_other_route, tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route, tests/escape_linux.rs::r36_a_run_reaches_only_its_own_listeners, tests/escape_linux.rs::r36_the_listeners_outlive_the_proxy, tests/escape_linux.rs::r36_the_address_cannot_be_flipped, tests/escape_linux.rs::r36_a_swapped_descriptor_reaches_nothing, tests/escape_linux.rs::r36_blocked_connects_do_not_stall_the_run, tests/escape_linux.rs::r36_no_supervisor_is_a_gap| — |
| R-37 | Case variants of an allow | Seatbelt matches every path filter case- and normalization-insensitively, on every volume. On a case-sensitive volume an allow for `work` would also allow `WORK` and `Work`, which are other files. procage refuses an allow rule, an allowed Unix socket, a Seatbelt-layer allow or a grant there (`CageError::CaseSensitive`; a grant at spawn, `GrantError::CaseSensitive`), as the longest existing prefix of its path reports through `pathconf(_PC_CASE_SENSITIVE)`; a deny there also covers the case variants. On the default (case-insensitive) volume a rule in any case or Unicode form enforces on the file. | macOS | mitigate | mitigated | tests/escape_macos.rs::r37_an_allow_on_a_case_sensitive_volume_is_refused | — |
| R-38 | Execution beyond the program | Under `Exec::Never` or `Exec::Program` the child executes another program: base code, a file loaded through the ELF interpreter (`ld.so <file>`), or under `Never` the program again. The base executes nothing, each spawn allows only its program (Linux: bound to the resolved file) and scripts are refused. On Linux the run's seccomp supervisor passes only the exec that starts the program (`Never`). Accepted by name: Linux `Program` and supervisor-less `Never` (the interpreter stays executable). Documented: on macOS `Never` lets the program execute itself again. | macOS, Linux | mitigate | mitigated | tests/escape_macos.rs::r38_only_the_program_executes, tests/escape_macos.rs::r38_never_on_macos_lets_the_program_execute_itself_only, tests/escape_linux.rs::r38_only_the_program_executes, tests/escape_linux.rs::r38_never_refuses_every_exec_after_the_first, tests/escape_linux.rs::r38_the_program_holds_no_supervisor_descriptor | — |
| R-39 | Redirected git metadata | Host git follows a `.git` file or link to a git directory of any name, reads `commondir` in any git directory, and loads the `config` and `hooks` of submodule and worktree git directories under `.git/modules` and `.git/worktrees`; a name rule on `.git/config` holds none of them, and a rename carries the names inside a directory unchecked. No entry named `.git` can be created in any form (file, link, directory, rename or hard link into the name) or rewritten, the control files (`commondir`, `config.worktree`, and `config`, `commondir`, `hooks` of nested git directories) are denied, and `.git/modules`, `.git/worktrees` and the git directories below them cannot be created, renamed or removed. Objects, refs, the index, logs and `HEAD` stay writable. | macOS, Linux | mitigate | partial | tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected, tests/escape_linux.rs::r39_git_metadata_cannot_be_redirected | — |
| R-40 | Repository-shaped directories | Git treats a directory with its layout (`HEAD`, `objects`, `refs`) as a repository whatever its name; a host tool that runs git inside one the child prepared loads its `config`. No name rule can deny a layout, so procage detects it: the handoff audit lists every git directory the run created (by name or by layout) and every control file (`config`, `config.worktree`, `commondir`, `hooks`) of one that the run created or changed. | macOS, Linux | detect | detected | tests/escape_macos.rs::r40_repository_shaped_directories_are_reported, tests/escape_linux.rs::r40_repository_shaped_directories_are_reported | — |

### Harness responsibilities

- **R-07** On macOS, procage denies writes to the known
  trust-handoff locations in every policy, last and waivable only by name:
  version-control hooks and config, hook managers'
  scripts and configuration (husky, lefthook, pre-commit, `.githooks`),
  shell startup files, common tool configuration, agent, editor and
  dev-container configuration that starts programs, user program
  directories. On Linux, tier T1 makes the paths of these locations that
  exist at spawn read-only, and tier T2 refuses a policy whose rules reach
  them unless the class is waived. The calling harness must still treat
  everything the sandbox wrote as untrusted before an unsandboxed program
  uses it. That covers, by decision, what no file rule can tell from
  ordinary work: instruction files (`AGENTS.md`, `CLAUDE.md` and their
  kin, which are text a model reads: prompt injection); project build,
  test and package-manager files (`package.json` scripts, `Makefile`,
  `build.rs`), whose running is running the project; workspace
  interpreters and packages (`.venv/bin/python`, `.pth` files,
  `node_modules/.bin`), which the cage writes on purpose; a hooks path
  that names a directory outside the lists (protect it in the policy);
  generated code; and any location outside these lists. A harness that
  runs git on the host itself, for the child (even an allowlisted
  "read-only" command such as `git show --output=<path>`), acts outside
  procage.
  A profile cache (`CageOptions::with_profile_cache`, macOS) holds what
  later runs are confined by. procage denies its directory to every run that
  keeps the `trust-handoff` class, and refuses one that belongs to another
  user or is open to others. Its digests find damage, not forgery: name a
  directory no other sandbox of your user can write.
- **R-40** The handoff audit reports git directories; acting on them is the
  harness's. Run host git on caged output with
  `safe.bareRepository=explicit` (git then refuses to treat a directory
  as a bare repository unless told) and `core.fsmonitor` off, and do not
  run git inside a directory the audit listed.

### Won't fix

- **R-07** No file rule can tell a handoff from ordinary work: the files an
  unsandboxed program later trusts are, outside the shipped lists, the
  files the run exists to write (instruction files, build scripts,
  workspace packages). procage denies the known locations and its handoff
  audit lists what a run changed; what the harness then trusts stays its
  decision (see Harness responsibilities).
- **R-26** procage installs no helper program, and a `Cage::exec` helper is
  the caller's own binary, to be kept outside every writable path. The
  class would apply only to a helper procage installed.

### Open variants

- **R-39** On Linux tier T1 only what exists at spawn is covered (the
  class's spawn-snapshot approximation, accepted by name): a `.git`, a
  control file or a nested git directory created during the run is not
  denied, and a `.git` symbolic link cannot be covered by a mount, which
  follows it. The handoff audit lists each of them (R-40). A submodule git
  directory whose name holds a slash (`.git/modules/a/b`) can be swapped
  below `a` on macOS; the audit lists its changed `config`. On tier T2 a
  write rule that reaches the class is refused.

Report a suspected escape privately as described in the security policy:
<https://github.com/hupe1980/procage/blob/main/SECURITY.md>.
