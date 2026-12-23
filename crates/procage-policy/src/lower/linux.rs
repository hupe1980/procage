//! Lowering to a Linux plan for tier T1 or T2.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::{
    Construct, Hygiene, Ledger, LowerError, LowerOptions, Outcome, Target, Tier, fs_construct,
    subject_of,
};
use crate::linux::{
    AF_INET, AF_INET6, AF_NETLINK, AF_UNIX, AF_VSOCK, AccessFs, AccessNet, Action, ClassPaths,
    Condition, F_SETOWN, F_SETOWN_EX, FIOSETOWN, Landlock, LandlockRule, LinuxNetwork, LinuxPlan,
    MSG_FASTOPEN, Mount, Namespaces, NetRule, RuleTarget, SIOCSPGRP, Scopes, SeccompRule,
    SupervisedNet, Syscall, SyscallSet, TERMINAL_ACCESS, TIOCLINUX, TIOCSTI, handled_fs,
    handled_net, may_overlap, rights, scopes,
};
use crate::name::Port;
use crate::path::AbsPath;
use crate::policy::{
    Access, Base, Exec, FsTarget, HardDenyClass, Lifetime, Network, Policy, Signals, TMPDIR_GRANT,
    Tty,
};
use crate::sbpl::DenyReason;

fn deny(syscall: Syscall) -> SeccompRule {
    SeccompRule {
        syscall,
        condition: Condition::Always,
        action: Action::Eperm,
        reason: None,
    }
}

fn deny_if(syscall: Syscall, condition: Condition) -> SeccompRule {
    SeccompRule {
        syscall,
        condition,
        action: Action::Eperm,
        reason: None,
    }
}

fn enosys(syscall: Syscall) -> SeccompRule {
    SeccompRule {
        syscall,
        condition: Condition::Always,
        action: Action::Enosys,
        reason: None,
    }
}

/// `syscall`, answered by the run's supervisor.
fn supervise(syscall: Syscall) -> SeccompRule {
    SeccompRule {
        syscall,
        condition: Condition::Always,
        action: Action::Supervise,
        reason: None,
    }
}

/// The rules of a supervised network: TCP stream sockets only (and Unix
/// sockets with `unix`), `connect`, `bind` and `listen` decided and
/// performed by the run's supervisor, TCP Fast Open sends refused.
fn supervised_net(unix: bool) -> Vec<SeccompRule> {
    let mut rules = vec![
        deny_if(Syscall::Socket, Condition::SocketNotTcp { unix }),
        supervise(Syscall::Connect),
        supervise(Syscall::Bind),
        supervise(Syscall::Listen),
    ];
    for (syscall, arg) in [
        (Syscall::Sendto, 3),
        (Syscall::Sendmsg, 2),
        (Syscall::Sendmmsg, 3),
    ] {
        rules.push(deny_if(
            syscall,
            Condition::FlagsAny {
                arg,
                mask: MSG_FASTOPEN,
            },
        ));
    }
    rules
}

/// The calls that send a signal to another process.
const SIGNAL_CALLS: [Syscall; 6] = [
    Syscall::Kill,
    Syscall::Tkill,
    Syscall::Tgkill,
    Syscall::RtSigqueueinfo,
    Syscall::RtTgsigqueueinfo,
    Syscall::PidfdSendSignal,
];

/// The rules of signals kept within the run by its supervisor (tier T2
/// below Landlock ABI 6): every call that sends a signal, and `F_SETOWN`
/// (who receives a file's `SIGIO` and `SIGURG`), decided by the supervisor;
/// the owner given in memory (`F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`)
/// refused.
fn supervised_signals() -> Vec<SeccompRule> {
    let mut rules: Vec<SeccompRule> = SIGNAL_CALLS.iter().cloned().map(supervise).collect();
    rules.push(SeccompRule {
        condition: Condition::ArgIn {
            arg: 1,
            values: vec![F_SETOWN],
        },
        ..supervise(Syscall::Fcntl)
    });
    rules.extend(owner_in_memory());
    rules
}

/// Refuses every call that names a file's owner in memory, which no filter
/// can read: `F_SETOWN_EX`, `FIOSETOWN` and `SIOCSPGRP`. A file's owner gets
/// the signal the program chose with `F_SETSIG` whenever the file is ready:
/// a way to signal without a signal call.
fn owner_in_memory() -> [SeccompRule; 2] {
    [
        deny_if(
            Syscall::Fcntl,
            Condition::ArgIn {
                arg: 1,
                values: vec![F_SETOWN_EX],
            },
        ),
        deny_if(
            Syscall::Ioctl,
            Condition::IoctlCommand(vec![FIOSETOWN, SIOCSPGRP]),
        ),
    ]
}

/// Why `Exec::Program` is an approximation on Linux.
pub const EXEC_PROGRAM_NOTE: &str = "the program's ELF interpreter stays executable, and it can start any \
     ELF file the run can read";

/// `rule`, refused for `reason`.
fn because(mut rule: SeccompRule, reason: DenyReason) -> SeccompRule {
    rule.reason = Some(reason);
    rule
}

fn class_rules(class: HardDenyClass) -> Vec<SeccompRule> {
    match class {
        HardDenyClass::ProcessAccess => vec![
            deny(Syscall::Ptrace),
            deny(Syscall::ProcessVmReadv),
            deny(Syscall::ProcessVmWritev),
            deny(Syscall::PidfdGetfd),
            deny(Syscall::Kcmp),
        ],
        HardDenyClass::TerminalInjection => {
            vec![deny_if(
                Syscall::Ioctl,
                Condition::IoctlCommand(vec![TIOCSTI, TIOCLINUX]),
            )]
        }
        HardDenyClass::KernelSurface => vec![
            deny(Syscall::IoUringSetup),
            deny(Syscall::IoUringEnter),
            deny(Syscall::IoUringRegister),
            deny(Syscall::Bpf),
            deny(Syscall::PerfEventOpen),
            deny(Syscall::Userfaultfd),
            deny(Syscall::Keyctl),
            deny(Syscall::AddKey),
            deny(Syscall::RequestKey),
        ],
        HardDenyClass::Namespaces => vec![
            deny(Syscall::Unshare),
            deny(Syscall::Setns),
            deny_if(Syscall::Clone, Condition::CloneNewNamespace),
            enosys(Syscall::Clone3),
            deny(Syscall::Mount),
            deny(Syscall::Umount2),
            deny(Syscall::PivotRoot),
            deny(Syscall::OpenTree),
            deny(Syscall::MoveMount),
            deny(Syscall::Fsopen),
            deny(Syscall::Fsmount),
        ],
        HardDenyClass::SocketFamilies => {
            vec![deny_if(
                Syscall::Socket,
                Condition::SocketFamily(vec![AF_NETLINK, AF_VSOCK]),
            )]
        }
        // Privilege: `no_new_privs` is always set. RenameAnchors: REFER comes
        // only with write, Landlock refuses a move that gains rights, T1
        // protect/hide targets are mountpoints, and on T2 nothing protected
        // lies in a writable tree without a gap.
        HardDenyClass::Privilege | HardDenyClass::RenameAnchors => vec![],
        // Socket classes are found and handled by the backend (see
        // `service_sockets` in `lower`).
        HardDenyClass::FcntlModify
        | HardDenyClass::ServiceHandoff
        | HardDenyClass::ContainerEngines => vec![],
        // Masked at spawn (T1) or enforced by Landlock's default deny where
        // no rule reaches them (see `covered`).
        HardDenyClass::Secrets | HardDenyClass::TrustHandoff | HardDenyClass::Persistence => vec![],
    }
}

fn class_outcome(class: HardDenyClass) -> Outcome {
    match class {
        HardDenyClass::FcntlModify => Outcome::NotApplicable,
        _ => Outcome::Exact,
    }
}

/// Whether `access` matters for the class of `paths`: write always, read
/// and exec where the class hides its paths (and not `write_only`).
fn matters(paths: &ClassPaths, access: Access, write_only: bool) -> bool {
    match access {
        Access::Read | Access::Exec => paths.hide && !write_only,
        Access::Write => true,
        Access::Protect | Access::Hide => false,
    }
}

/// Whether a rule of `policy` can reach a path of the class: a file rule or
/// raw Landlock rule with an access that matters for the class whose path
/// overlaps one of its patterns, or, for names in any directory, a grant
/// with that access (a grant's path is known only at spawn). The `tmpdir`
/// grant is not counted here: procage binds it to a directory of its own,
/// empty at spawn, and [`tmpdir_reaches`] answers for it.
fn covered(policy: &Policy, paths: &ClassPaths, write_only: bool) -> bool {
    let matters = |access: Access| matters(paths, access, write_only);
    let patterns = paths.patterns();
    let reaches = |path: &AbsPath| patterns.iter().any(|p| may_overlap(p, path.as_bytes()));
    let fs = policy.fs.iter().any(|rule| {
        matters(rule.access)
            && match &rule.target {
                FsTarget::Subpath(p) | FsTarget::Literal(p) => reaches(p),
                FsTarget::Glob(_) => true,
            }
    });
    let extra = policy.linux.as_ref().is_some_and(|layer| {
        layer
            .landlock_extra
            .iter()
            .any(|(p, access)| matters(*access) && reaches(p))
    });
    let grants = (!paths.anywhere.is_empty() || paths.pin_git)
        && policy
            .grants
            .iter()
            .any(|g| g.name.as_str() != TMPDIR_GRANT && matters(g.access));
    fs || extra || grants
}

/// Whether the policy's `tmpdir` grant is the only rule that reaches the
/// names a class denies in any directory (trust-handoff): Landlock cannot
/// keep them out of the run's private temporary directory once it is
/// writable. Where another rule reaches the class too, the class's own
/// outcome (approximated or unsupported) covers the directory.
fn tmpdir_reaches(policy: &Policy) -> bool {
    let Some(grant) = policy
        .grants
        .iter()
        .find(|g| g.name.as_str() == TMPDIR_GRANT)
    else {
        return false;
    };
    HardDenyClass::ALL
        .iter()
        .filter(|class| !policy.waive.contains(class))
        .filter_map(|class| crate::presets::linux_class_paths(*class))
        .any(|paths| {
            (!paths.anywhere.is_empty() || paths.pin_git)
                && matters(&paths, grant.access, false)
                && !covered(policy, &paths, false)
        })
}

/// What [`Construct::GrantTmpdir`] approximates on Linux.
const TMPDIR_NOTE: &str = "the trust-handoff names are not kept out of the run's private \
    temporary directory, which procage creates empty for the run and removes when it ends; \
    everywhere else the class holds";

/// Whether a write rule of `policy` (a file rule or a raw Landlock rule)
/// reaches `hidden`: its path is `hidden` or contains it. Landlock grants
/// creating and removing entries beneath a directory, so a hidden path inside
/// a writable tree cannot be kept out piecewise.
fn written_around(policy: &Policy, hidden: &AbsPath) -> bool {
    let fs = policy.fs.iter().any(|rule| {
        rule.access == Access::Write
            && match &rule.target {
                FsTarget::Subpath(p) | FsTarget::Literal(p) => hidden.starts_with_path(p),
                FsTarget::Glob(_) => true,
            }
    });
    let extra = policy.linux.as_ref().is_some_and(|layer| {
        layer
            .landlock_extra
            .iter()
            .any(|(p, access)| *access == Access::Write && hidden.starts_with_path(p))
    });
    fs || extra
}

/// The paths of `policy`'s rules (file rules and raw Landlock rules, any
/// access) that reach other processes' entries under `/proc`; a grant's
/// path is checked when it is bound at spawn.
fn proc_reach(policy: &Policy) -> Vec<alloc::string::String> {
    let reaches = crate::linux::reaches_other_processes;
    let mut out = Vec::new();
    for rule in &policy.fs {
        if matches!(rule.access, Access::Protect | Access::Hide) {
            continue;
        }
        match &rule.target {
            FsTarget::Subpath(p) | FsTarget::Literal(p) if reaches(p.as_bytes()) => {
                out.push(p.to_string());
            }
            FsTarget::Glob(g) if may_overlap(g.as_str(), b"/proc/1/cmdline") => {
                out.push(g.as_str().into());
            }
            _ => {}
        }
    }
    if let Some(layer) = &policy.linux {
        out.extend(
            layer
                .landlock_extra
                .iter()
                .filter(|(p, _)| reaches(p.as_bytes()))
                .map(|(p, _)| p.to_string()),
        );
    }
    out.sort();
    out.dedup();
    out
}

/// The note for hiding by piecewise grants on tier T2.
const PIECEWISE: &str = "the trees around the hidden path are granted entry by entry as \
    listed at spawn: entries added later on the way are denied, the directories on the way \
    cannot be listed, and the hidden path's metadata stays visible";

pub(super) fn lower(
    policy: &Policy,
    tier: Tier,
    abi: u8,
    options: &LowerOptions,
) -> Result<LinuxPlan, LowerError> {
    let target = Target::Linux {
        tier,
        landlock_abi: abi,
    };
    let t1 = tier == Tier::T1;
    let mut ledger = Ledger::new(target, options, policy);
    let mut handled = handled_fs(abi);
    if policy.process.exec == Exec::Any {
        handled = handled.without(AccessFs::EXECUTE);
    }
    // With `Network::All` every pathname socket stays reachable, as below
    // ABI 9.
    if policy.net == Network::All {
        handled = handled.without(AccessFs::RESOLVE_UNIX);
    }
    let mut landlock = Landlock {
        handled_fs: handled,
        ..Landlock::default()
    };
    let mut mounts = Vec::new();
    let mut seccomp = Vec::new();
    let mut hide_by_siblings: Vec<AbsPath> = Vec::new();
    let mut namespaces = t1.then_some(Namespaces {
        user: true,
        mount: true,
        net: true,
        // Every spawn runs in a PID namespace of the run's own, under an
        // init of procage's: no process outside the run can be named, and
        // ending the run ends every process in it. Not where the policy
        // lets the program signal the user's other processes.
        pid: policy.process.signals != Signals::SameUser,
        ipc: true,
        uts: true,
    });

    for rule in &policy.fs {
        let construct = fs_construct(rule);
        let subject = Some(subject_of(&rule.target));
        match (rule.access, &rule.target) {
            (Access::Protect | Access::Hide, FsTarget::Glob(_)) => {
                ledger.outcome(Construct::FsGlob, Outcome::Unsupported, subject, "");
            }
            (Access::Protect, FsTarget::Subpath(p) | FsTarget::Literal(p)) => {
                let outcome = if t1 {
                    Outcome::Exact
                } else {
                    Outcome::Unsupported
                };
                if ledger.outcome(construct, outcome, subject, "") {
                    mounts.push(Mount::ReadOnlyBind(p.clone()));
                }
            }
            (Access::Hide, FsTarget::Subpath(p) | FsTarget::Literal(p)) if t1 => {
                if ledger.outcome(construct, Outcome::Exact, subject, "") {
                    mounts.push(Mount::Mask(p.clone()));
                }
            }
            (Access::Hide, FsTarget::Subpath(p) | FsTarget::Literal(p)) => {
                if written_around(policy, p) {
                    ledger.outcome(
                        construct,
                        Outcome::Unsupported,
                        subject,
                        "a write rule reaches the hidden path",
                    );
                } else if ledger.outcome(construct, Outcome::Approximated, subject, PIECEWISE) {
                    hide_by_siblings.push(p.clone());
                }
            }
            (access, FsTarget::Subpath(p)) => {
                ledger.outcome(construct, Outcome::Exact, subject, "");
                landlock.rules.push(LandlockRule {
                    target: RuleTarget::Path(p.clone()),
                    access: rights(access, handled),
                });
            }
            (access, FsTarget::Literal(p)) => {
                if ledger.outcome(
                    construct,
                    Outcome::Approximated,
                    subject,
                    "bound to the file's inode at spawn; a rename-replace loses the rule; \
                     a write rule's file missing at spawn is created empty first",
                ) {
                    let target = if access == Access::Write {
                        RuleTarget::WriteFile(p.clone())
                    } else {
                        RuleTarget::Path(p.clone())
                    };
                    landlock.rules.push(LandlockRule {
                        target,
                        access: rights(access, handled).intersect(AccessFs::FILE_RIGHTS),
                    });
                }
            }
            // Expanding globs at spawn is not implemented.
            (_, FsTarget::Glob(_)) => {
                ledger.outcome(construct, Outcome::Unsupported, subject, "");
            }
        }
    }

    if tmpdir_reaches(policy) {
        ledger.outcome(
            Construct::GrantTmpdir,
            Outcome::Approximated,
            Some(TMPDIR_GRANT.into()),
            TMPDIR_NOTE,
        );
    }
    for grant in &policy.grants {
        ledger.outcome(Construct::Grant, Outcome::Exact, None, "");
        landlock.rules.push(LandlockRule {
            target: RuleTarget::Grant(grant.name.clone()),
            access: rights(grant.access, handled),
        });
    }

    let net_handled = handled_net(abi);
    let network = match &policy.net {
        Network::None => {
            ledger.outcome(Construct::NetNone, Outcome::Exact, None, "");
            seccomp.push(if policy.ipc.unix_sockets.is_empty() {
                deny(Syscall::Socket)
            } else {
                deny_if(
                    Syscall::Socket,
                    Condition::SocketFamilyExcept(vec![AF_UNIX]),
                )
            });
            landlock.handled_net = net_handled;
            if t1 {
                LinuxNetwork::Isolated
            } else {
                LinuxNetwork::NoNamespace
            }
        }
        // The host's loopback, without a network namespace on either tier:
        // the run's supervisor decides and performs every IP connect, bind
        // and listen. Landlock handles TCP connect and bind with no port
        // rule (from ABI 4), so none succeeds from the child's own context.
        Network::Loopback(ports) => {
            if ledger.outcome(Construct::NetLoopback, Outcome::Exact, None, "") {
                seccomp.extend(supervised_net(!policy.ipc.unix_sockets.is_empty()));
                landlock.handled_net = net_handled;
            }
            if let Some(ns) = namespaces.as_mut() {
                ns.net = false;
            }
            LinuxNetwork::Supervised(SupervisedNet::Loopback(ports.clone()))
        }
        // T1: the run's own network namespace, in which the backend's proxy
        // listeners are the only endpoints; Landlock allows connecting to
        // their ports only (from ABI 4). The run's supervisor routes the
        // child's other TCP connects to the proxy (transparent egress, for
        // programs that ignore the proxy variables); the namespace stays
        // the boundary, so IPv6 sockets are allowed too. A backend that
        // cannot run the supervisor drops that rule. T2 has no namespace:
        // the run's supervisor lets the child connect to the run's
        // listeners only.
        Network::Proxy(_) if !t1 => {
            if ledger.outcome(Construct::NetProxy, Outcome::Exact, None, "") {
                seccomp.extend(supervised_net(!policy.ipc.unix_sockets.is_empty()));
                landlock.handled_net = net_handled;
            }
            LinuxNetwork::Supervised(SupervisedNet::Proxy)
        }
        Network::Proxy(_) => {
            let ports: Vec<Port> = [super::PROXY_HTTP_PORT, super::PROXY_SOCKS_PORT]
                .into_iter()
                .filter_map(|p| Port::new(p).ok())
                .collect();
            if ledger.outcome(Construct::NetProxy, Outcome::Exact, None, "") {
                let mut families = vec![AF_INET, AF_INET6];
                if !policy.ipc.unix_sockets.is_empty() {
                    families.push(AF_UNIX);
                }
                seccomp.push(deny_if(
                    Syscall::Socket,
                    Condition::SocketFamilyExcept(families),
                ));
                seccomp.push(supervise(Syscall::Connect));
                // UDP (ABI 10+): datagrams to port 53 only, so a resolver
                // that sends unconnected (musl) reaches the run's DNS; its
                // connected sockets are the supervisor's. Binding stays
                // unhandled: a first send or an explicit `bind` to port 0
                // binds, and the namespace holds no other endpoint.
                landlock.handled_net = AccessNet(net_handled.0 & !AccessNet::BIND_UDP.0);
                if net_handled.0 & AccessNet::CONNECT_TCP.0 != 0 {
                    for &port in &ports {
                        landlock.net_rules.push(NetRule {
                            port,
                            access: AccessNet::CONNECT_TCP,
                        });
                    }
                }
                if net_handled.0 & AccessNet::CONNECT_SEND_UDP.0 != 0 {
                    landlock.net_rules.push(NetRule {
                        port: Port::new(53).unwrap_or_else(|_| unreachable!("not 0")),
                        access: AccessNet::CONNECT_SEND_UDP,
                    });
                }
            }
            LinuxNetwork::ProxyBridge { ports }
        }
        // The host's network, without a namespace; IP sockets only, so the
        // Unix sockets are kept as with the network off.
        Network::Ip => {
            if ledger.outcome(Construct::NetIp, Outcome::Exact, None, "") {
                let mut families = vec![AF_INET, AF_INET6];
                if !policy.ipc.unix_sockets.is_empty() {
                    families.push(AF_UNIX);
                }
                seccomp.push(deny_if(
                    Syscall::Socket,
                    Condition::SocketFamilyExcept(families),
                ));
            }
            if let Some(ns) = namespaces.as_mut() {
                ns.net = false;
            }
            LinuxNetwork::NoNamespace
        }
        Network::All => {
            ledger.outcome(Construct::NetAll, Outcome::Exact, None, "");
            if let Some(ns) = namespaces.as_mut() {
                ns.net = false;
            }
            LinuxNetwork::NoNamespace
        }
    };

    let mut mask_unix_sockets = false;
    let mut unix_socket_paths = Vec::new();
    if !policy.ipc.unix_sockets.is_empty() {
        let paths = &policy.ipc.unix_sockets;
        let construct = Construct::IpcUnixSockets;
        if policy.net == Network::All {
            // Every socket is reachable anyway.
            ledger.outcome(construct, Outcome::Exact, None, "");
        } else if abi >= 9 {
            if ledger.outcome(construct, Outcome::Exact, None, "") {
                landlock.scopes = Scopes(landlock.scopes.0 | Scopes::ABSTRACT_UNIX_SOCKET.0);
                for path in paths {
                    landlock.rules.push(LandlockRule {
                        target: RuleTarget::PathIfExists(path.clone()),
                        access: AccessFs::RESOLVE_UNIX,
                    });
                }
            }
        } else if t1 && matches!(policy.net, Network::Ip | Network::Loopback(_)) && abi < 6 {
            ledger.outcome(
                construct,
                Outcome::Unsupported,
                None,
                "without a network namespace, abstract sockets are kept out only from Landlock ABI 6",
            );
        } else if t1 {
            // Pathname sockets cross network namespaces; abstract ones do not
            // (with `Network::Ip` or `Network::Loopback` there is none: the scope
            // keeps them out).
            if ledger.outcome(
                construct,
                Outcome::Approximated,
                None,
                "listening sockets outside the paths that exist at spawn are masked; sockets \
                 bound later, or in another network namespace, stay reachable",
            ) {
                if abi >= 6 {
                    landlock.scopes = Scopes(landlock.scopes.0 | Scopes::ABSTRACT_UNIX_SOCKET.0);
                }
                mask_unix_sockets = true;
                unix_socket_paths.clone_from(paths);
            }
        } else {
            ledger.outcome(
                construct,
                Outcome::Unsupported,
                None,
                "below Landlock ABI 9 only a mount namespace can keep other sockets out",
            );
        }
    }

    match policy.process.exec {
        Exec::Granted => {}
        Exec::Any => {
            ledger.outcome(Construct::ExecAny, Outcome::Exact, None, "");
        }
        // The program of each spawn (and its ELF interpreter, which the kernel
        // opens for execution too), resolved by the backend; the base
        // executes nothing (below).
        Exec::Never | Exec::Program => {
            landlock.rules.push(LandlockRule {
                target: RuleTarget::Program,
                access: AccessFs::READ_FILE
                    .union(AccessFs::EXECUTE)
                    .intersect(handled),
            });
            if policy.process.exec == Exec::Never {
                // One exec per run: the supervisor lets through the one that
                // starts the program and refuses every later one. Where no
                // supervisor can run, the backend raises the gap.
                ledger.outcome(Construct::ExecNever, Outcome::Exact, None, "");
                for syscall in [Syscall::Execve, Syscall::Execveat] {
                    seccomp.push(because(supervise(syscall), DenyReason::Exec));
                }
            } else {
                ledger.outcome(
                    Construct::ExecProgram,
                    Outcome::Approximated,
                    None,
                    EXEC_PROGRAM_NOTE,
                );
            }
        }
    }
    if !policy.process.fork {
        ledger.outcome(Construct::ForkDenied, Outcome::Exact, None, "");
        seccomp.push(deny(Syscall::Fork));
        seccomp.push(deny(Syscall::Vfork));
        seccomp.push(deny_if(Syscall::Clone, Condition::CloneWithoutThread));
        seccomp.push(enosys(Syscall::Clone3));
    } else {
        match policy.process.lifetime {
            // Only `setsid` leaves the child's session, which it starts
            // before the filter and which ends with the run; a new process
            // group stays in it. With the caller's terminal the child
            // shares the caller's session, so its group is the boundary.
            // In a PID namespace every process of the run ends with its
            // init, whatever session it starts: nothing to refuse
            // (`Cage::exec`, which has no namespace, refuses them itself).
            Lifetime::Run => {
                ledger.outcome(Construct::LifetimeRun, Outcome::Exact, None, "");
                if !namespaces.is_some_and(|ns| ns.pid) {
                    seccomp.push(because(deny(Syscall::Setsid), DenyReason::Lifetime));
                    if policy.tty == Tty::Inherit {
                        seccomp.push(because(deny(Syscall::Setpgid), DenyReason::Lifetime));
                    }
                }
            }
            Lifetime::Tree => {
                ledger.outcome(Construct::LifetimeTree, Outcome::Exact, None, "");
            }
        }
    }
    match policy.process.signals {
        // Landlock's signal scope (ABI 6). Below it, T1 runs the program in
        // a PID namespace of the run's own, under an init of procage's: no
        // process outside it can be named (`kill`, process groups,
        // `pidfd_open`), and `pidfd_send_signal` refuses one outside it. T2
        // has no namespace: the run's supervisor decides every call that
        // sends a signal, and sends the allowed ones itself. Where no
        // supervisor can run, the backend raises the gap.
        Signals::SelfAndChildren => {
            if ledger.outcome(Construct::SignalsSelfAndChildren, Outcome::Exact, None, "") {
                if abi >= 6 {
                    landlock.scopes = Scopes(landlock.scopes.0 | Scopes::SIGNAL.0);
                    // The scope checks a file's owner that is a process.
                    // For a process group the caller is in, kernels before
                    // 7.2 (and unpatched stable ones) reach every member,
                    // outside the run too (CVE-2026-72183): no group.
                    seccomp.push(deny_if(Syscall::Fcntl, Condition::FileOwnerGroup));
                    seccomp.extend(owner_in_memory());
                } else if namespaces.is_some_and(|ns| ns.pid) {
                    // The run's PID namespace keeps signals within it.
                } else {
                    seccomp.extend(supervised_signals());
                }
            }
        }
        // The kernel's own permission check decides.
        Signals::SameUser => {
            ledger.outcome(Construct::SignalsSameUser, Outcome::Exact, None, "");
        }
        Signals::None => {
            ledger.outcome(Construct::SignalsNone, Outcome::Exact, None, "");
            seccomp.extend(SIGNAL_CALLS.iter().cloned().map(deny));
            // Nor through a file's owner, whoever it is.
            seccomp.push(deny_if(
                Syscall::Fcntl,
                Condition::ArgIn {
                    arg: 1,
                    values: vec![F_SETOWN],
                },
            ));
            seccomp.extend(owner_in_memory());
            // Whatever else may send one stays within the run.
            if abi >= 6 {
                landlock.scopes = Scopes(landlock.scopes.0 | Scopes::SIGNAL.0);
            }
        }
    }
    landlock.scopes = Scopes(landlock.scopes.0 | (scopes(abi).0 & Scopes::ABSTRACT_UNIX_SOCKET.0));
    if abi < 3 {
        // Landlock cannot deny truncation below ABI 3: `truncate` and an
        // `open` with `O_TRUNC` but no write access would empty any readable
        // file. This refuses them everywhere, inside writable paths too.
        let guard = DenyReason::OlderKernel;
        seccomp.push(because(deny(Syscall::Truncate), guard));
        seccomp.push(because(
            deny_if(Syscall::Open, Condition::TruncWithoutWrite { flags_arg: 1 }),
            guard,
        ));
        seccomp.push(because(
            deny_if(
                Syscall::Openat,
                Condition::TruncWithoutWrite { flags_arg: 2 },
            ),
            guard,
        ));
        // Its flags sit in a structure seccomp cannot read.
        seccomp.push(enosys(Syscall::Openat2));
    }

    let dev_shm = AbsPath::new("/dev/shm").unwrap_or_else(|_| AbsPath::root());
    if policy.ipc.posix_shm {
        let outcome = if t1 {
            Outcome::Exact
        } else {
            Outcome::Approximated
        };
        if ledger.outcome(
            Construct::PosixShm,
            outcome,
            None,
            "the host's /dev/shm is shared",
        ) {
            if t1 {
                mounts.push(Mount::PrivateDevShm);
            }
            landlock.rules.push(LandlockRule {
                target: RuleTarget::Path(dev_shm),
                access: rights(Access::Write, handled),
            });
        }
    }
    if policy.ipc.sysv {
        let outcome = if t1 {
            Outcome::Exact
        } else {
            Outcome::Approximated
        };
        ledger.outcome(
            Construct::SysvIpc,
            outcome,
            None,
            "the host's System V IPC is shared",
        );
    } else {
        for syscall in [
            Syscall::Shmget,
            Syscall::Shmat,
            Syscall::Shmctl,
            Syscall::Shmdt,
            Syscall::Semget,
            Syscall::Semop,
            Syscall::Semtimedop,
            Syscall::Semctl,
            Syscall::Msgget,
            Syscall::Msgsnd,
            Syscall::Msgrcv,
            Syscall::Msgctl,
        ] {
            seccomp.push(deny(syscall));
        }
    }
    ledger.outcome(Construct::Hygiene, Outcome::Exact, None, "");
    if policy.limits.data_bytes.is_some() {
        ledger.outcome(Construct::LimitData, Outcome::Exact, None, "");
    }
    if policy.limits.run_memory_bytes.is_some() {
        ledger.outcome(Construct::LimitRunMemory, Outcome::Exact, None, "");
        // `clone3` can start a process in another cgroup (`CLONE_INTO_CGROUP`)
        // through a descriptor Landlock does not check, so it stays refused
        // where the `namespaces` class is waived.
        if policy.waive.contains(&HardDenyClass::Namespaces) && policy.process.fork {
            seccomp.push(enosys(Syscall::Clone3));
        }
    }
    let base_from = landlock.rules.len();
    match policy.base {
        Base::None => {}
        Base::System => {
            ledger.outcome(Construct::BaseSystem, Outcome::Exact, None, "");
            landlock
                .rules
                .extend(crate::base::linux_allow(policy.tty, handled));
        }
        Base::Runtime => {
            ledger.outcome(Construct::BaseRuntime, Outcome::Exact, None, "");
            landlock
                .rules
                .extend(crate::base::linux_runtime(policy.tty, handled));
        }
    }
    // Under `Never` and `Program` the base keeps reading its code but
    // executes nothing: only the spawn's program runs.
    if policy.process.exec.program_only() {
        for rule in &mut landlock.rules[base_from..] {
            rule.access = rule.access.without(AccessFs::EXECUTE);
        }
    }
    // A new terminal: `/dev/tty`, which names the controlling terminal,
    // under every base; each spawn adds its own device. Seccomp still
    // denies TIOCSTI.
    if policy.tty == Tty::NewPty {
        ledger.outcome(Construct::TtyNewPty, Outcome::Exact, None, "");
        landlock.rules.push(LandlockRule {
            target: RuleTarget::PathIfExists(
                AbsPath::new("/dev/tty").unwrap_or_else(|_| unreachable!("absolute and normal")),
            ),
            access: TERMINAL_ACCESS
                .intersect(AccessFs::FILE_RIGHTS)
                .intersect(handled),
        });
    }

    if policy.seatbelt.is_some() {
        ledger.outcome(
            Construct::SeatbeltLayer,
            Outcome::Approximated,
            None,
            "the Seatbelt layer is ignored on Linux",
        );
    }
    if let Some(layer) = &policy.linux {
        ledger.outcome(Construct::LinuxLayer, Outcome::Exact, None, "");
        for syscall in &layer.syscalls_deny {
            seccomp.push(because(deny(syscall.clone()), DenyReason::Layer));
        }
        for (path, access) in &layer.landlock_extra {
            landlock.rules.push(LandlockRule {
                target: RuleTarget::Path(path.clone()),
                access: rights(*access, handled),
            });
        }
    }

    // The cage mounts no `/proc` of its own (T1's PID namespace leaves the
    // host's in place), so `/proc` shows every process of the user: a rule
    // that reaches other processes' entries is an approximation.
    for subject in proc_reach(policy) {
        ledger.outcome(
            Construct::ProcOtherProcesses,
            Outcome::Approximated,
            Some(subject),
            crate::linux::PROC_OTHER_PROCESSES_NOTE,
        );
    }

    let mut classes = Vec::new();
    let mut service_sockets = Vec::new();
    // With the network off, through the proxy or IP only, and no
    // `ipc.unix_sockets`, seccomp refuses Unix sockets, so the socket classes
    // hold without help; any other setting leaves Unix connects to the
    // backend.
    let unix_off = matches!(
        policy.net,
        Network::None | Network::Proxy(_) | Network::Ip | Network::Loopback(_)
    );
    let unix_reachable = !unix_off || !policy.ipc.unix_sockets.is_empty();
    for &class in HardDenyClass::ALL {
        if policy.waive.contains(&class) {
            continue;
        }
        if let Some(paths) = crate::presets::linux_socket_paths(class) {
            // Whether a socket exists (a gap on T2, an approximation on T1)
            // is known only at spawn; the backend reports it.
            if ledger.outcome(
                Construct::of_class(class),
                Outcome::Exact,
                Some(class.to_string()),
                "",
            ) && unix_reachable
            {
                service_sockets.push(paths);
            }
            continue;
        }
        if let Some(paths) = crate::presets::linux_class_paths(class) {
            // On T2 a hidden class reached only by read rules is hidden
            // piecewise, like `Access::Hide`.
            let (outcome, note) = match (covered(policy, &paths, false), t1) {
                (false, _) => (Outcome::Exact, ""),
                (true, true) => (
                    Outcome::Approximated,
                    "paths that exist at spawn are masked; paths created later are not covered",
                ),
                (true, false) if paths.hide && !covered(policy, &paths, true) => {
                    (Outcome::Approximated, PIECEWISE)
                }
                (true, false) => (Outcome::Unsupported, ""),
            };
            if ledger.outcome(
                Construct::of_class(class),
                outcome,
                Some(class.to_string()),
                note,
            ) {
                classes.push(paths);
            }
            continue;
        }
        if ledger.outcome(
            Construct::of_class(class),
            class_outcome(class),
            Some(class.to_string()),
            "",
        ) {
            seccomp.extend(
                class_rules(class)
                    .into_iter()
                    .map(|r| because(r, DenyReason::HardDeny(class))),
            );
        }
    }

    let degradations = ledger.finish()?;

    mounts.sort();
    mounts.dedup();
    landlock.rules.sort();
    landlock.rules.dedup();
    landlock.net_rules.sort();
    landlock.net_rules.dedup();
    seccomp.sort();
    // One rule per call and condition, as before reasons existed (the filter
    // stays the same); a specific reason wins over "not granted".
    seccomp.dedup_by(|next, kept| {
        let same = next.syscall == kept.syscall
            && next.condition == kept.condition
            && next.action == kept.action;
        if same && kept.reason.is_none() {
            kept.reason = next.reason;
        }
        same
    });
    hide_by_siblings.sort();
    hide_by_siblings.dedup();
    unix_socket_paths.sort();
    unix_socket_paths.dedup();

    Ok(LinuxPlan {
        tier,
        landlock_abi: abi,
        namespaces,
        mounts,
        landlock,
        seccomp,
        seccomp_allow: policy
            .linux
            .as_ref()
            .and_then(|l| l.syscalls_allow.as_ref())
            .map(SyscallSet::calls),
        network,
        no_new_privs: true,
        mask_unix_sockets,
        unix_socket_paths,
        hide_by_siblings,
        degradations,
        waivers: policy.waive.iter().copied().collect(),
        classes,
        service_sockets,
        hygiene: Hygiene::of(policy),
    })
}
