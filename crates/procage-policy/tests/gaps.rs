//! Capability gaps are complete and typed; approximations need permission
//! and are recorded; tiers below their minimum are refused.

mod common;

use common::*;
use procage_policy::*;

const T2: Target = Target::Linux {
    tier: Tier::T2,
    landlock_abi: 6,
};

#[test]
fn every_gap_is_listed_and_no_plan_is_returned() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Write, "/work"));
    p.fs.push(subpath(Access::Protect, "/work/.git"));
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Glob(glob("/src/**/*.rs")),
    ));
    p.net = Network::Loopback(Ports::Any);
    let Err(LowerError::Gaps(gaps)) = lower(&p, T2, &LowerOptions::default()) else {
        panic!("expected gaps");
    };
    let found: Vec<_> = gaps.iter().map(|g| (g.construct, g.kind.clone())).collect();
    assert_eq!(
        found,
        [
            (Construct::FsGlob, GapKind::Unsupported),
            (Construct::FsProtect, GapKind::Unsupported),
            // A glob read rule is taken to reach anything; no write rule
            // reaches the secrets, so T2 hides them piecewise (approximated).
            (Construct::HdSecrets, GapKind::Approximation),
            // A write rule reaches `.git/hooks` and the other names, which
            // T2 cannot deny inside it.
            (Construct::HdTrustHandoff, GapKind::Unsupported),
        ]
    );
    assert!(gaps.iter().all(|g| g.target == T2));
    assert_eq!(gaps[1].subject.as_deref(), Some("/work/.git"));
    let mut sorted = gaps.clone();
    sorted.sort();
    assert_eq!(gaps, sorted);
}

#[test]
fn an_allowed_approximation_is_recorded_once() {
    let mut p = Policy::default();
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Literal(path("/etc/hosts")),
    ));
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Literal(path("/etc/resolv.conf")),
    ));
    let options = LowerOptions::default().allow(Construct::FsLiteral);
    let plan = lower(&p, T2, &options).unwrap();
    assert_eq!(plan.degradations().len(), 1);
    assert_eq!(plan.degradations()[0].construct, Construct::FsLiteral);
    assert_eq!(plan.degradations()[0].target, T2);
    // Unsupported stays a gap even when allowed.
    let mut q = p.clone();
    q.fs.push(subpath(Access::Protect, "/etc/ssh"));
    let options = options.allow(Construct::FsProtect);
    assert!(matches!(lower(&q, T2, &options), Err(LowerError::Gaps(_))));
}

#[test]
fn tiers_below_their_minimum_are_refused() {
    let p = read_only();
    let options = LowerOptions::default();
    for (tier, abi, min) in [(Tier::T2, 0, 1), (Tier::T1, 0, 1)] {
        let target = Target::Linux {
            tier,
            landlock_abi: abi,
        };
        assert_eq!(
            lower(&p, target, &options),
            Err(LowerError::Target(TargetError::LandlockTooOld {
                tier,
                abi,
                min
            }))
        );
    }
    // A plan is for exactly the tier asked for.
    let Ok(Plan::Linux(plan)) = lower(
        &p,
        Target::Linux {
            tier: Tier::T2,
            landlock_abi: 4,
        },
        &options,
    ) else {
        panic!("expected a Linux plan");
    };
    assert_eq!((plan.tier, plan.landlock_abi), (Tier::T2, 4));
    assert!(plan.namespaces.is_none());
}

#[test]
fn contradictions_are_reported_together() {
    let mut p = Policy::default();
    p.process.exec = Exec::Never;
    p.fs.push(subpath(Access::Exec, "/usr/bin"));
    p.grants.push(grant("bad", Access::Protect));
    p.grants.push(grant("twice", Access::Read));
    p.grants.push(grant("twice", Access::Write));
    let Err(LowerError::Invalid(errors)) = lower(&p, Target::MacOs, &LowerOptions::default())
    else {
        panic!("expected invalid");
    };
    assert!(errors.contains(&PolicyError::ExecConflict));
    let mut program = Policy::default();
    program.process.exec = Exec::Program;
    program.grants.push(grant("tool", Access::Exec));
    assert_eq!(program.validate(), Err(vec![PolicyError::ExecConflict]));
    assert!(errors.contains(&PolicyError::GrantAccess {
        name: GrantName::new("bad").unwrap()
    }));
    assert!(errors.contains(&PolicyError::DuplicateGrant {
        name: GrantName::new("twice").unwrap()
    }));
    let mut q = Policy::default();
    q.net = Network::Loopback(Ports::List(Default::default()));
    assert_eq!(q.validate(), Err(vec![PolicyError::EmptyPorts]));
}

#[test]
fn the_empty_policy_denies_everything_on_every_target() {
    let p = Policy::default();
    for target in targets() {
        let plan =
            lower(&p, target, &LowerOptions::default()).unwrap_or_else(|e| panic!("{target}: {e}"));
        assert!(plan.degradations().is_empty());
        match plan {
            Plan::Seatbelt(s) => {
                assert!(s.profile.starts_with("(version 1)\n(deny default)\n"));
                // The only allow: the run's own process information, which
                // the process-access class's early deny would take away.
                let allows: Vec<&str> = s
                    .profile
                    .lines()
                    .filter(|l| l.starts_with("(allow"))
                    .collect();
                assert_eq!(
                    allows,
                    ["(allow process-info-pidinfo (target same-sandbox))"],
                    "{}",
                    s.profile
                );
                assert!(s.profile.contains("(deny system-fcntl"));
            }
            Plan::Linux(l) => {
                assert!(l.landlock.rules.is_empty());
                assert!(l.landlock.handled_fs.0 != 0);
                assert!(l.no_new_privs);
                assert!(
                    l.seccomp
                        .iter()
                        .any(|r| r.syscall == linux::Syscall::Socket)
                );
            }
            _ => unreachable!("two plans"),
        }
    }
}

#[test]
fn a_control_character_is_unrepresentable_on_macos() {
    let mut p = Policy::default();
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Subpath(path("/tmp/a\nb")),
    ));
    p.fs.push(FsRule::new(
        Access::Write,
        FsTarget::Subpath(AbsPath::new(&b"/tmp/\xff"[..]).unwrap()),
    ));
    let Err(LowerError::Gaps(gaps)) = lower(&p, Target::MacOs, &LowerOptions::default()) else {
        panic!("expected gaps");
    };
    assert_eq!(gaps.len(), 2);
    assert!(gaps.iter().any(|g| g.kind
        == GapKind::Unrepresentable(EscapeError::ControlCharacter { at: 6, byte: b'\n' })));
    assert!(
        gaps.iter()
            .any(|g| g.kind == GapKind::Unrepresentable(EscapeError::NotUtf8 { at: 5 }))
    );
    // Linux carries the bytes unchanged.
    let t1 = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 8,
    };
    let options = LowerOptions::default().allow(Construct::HdTrustHandoff);
    assert!(lower(&p, t1, &options).is_ok());
}

#[test]
fn protect_and_hide_by_glob_are_unsupported_on_linux() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Write, "/work"));
    p.fs.push(FsRule::new(
        Access::Protect,
        FsTarget::Glob(glob("/work/**/.git")),
    ));
    let t1 = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 8,
    };
    let Err(LowerError::Gaps(gaps)) = lower(&p, t1, &allow_all()) else {
        panic!("expected gaps");
    };
    assert_eq!(gaps[0].construct, Construct::FsGlob);
    assert_eq!(gaps[0].kind, GapKind::Unsupported);
    assert!(lower(&p, Target::MacOs, &LowerOptions::default()).is_ok());
}

#[test]
fn malformed_backend_layers_are_invalid_on_every_target() {
    use procage_policy::seatbelt::{Effect, Layer, Rule};
    let mut p = Policy::default();
    p.seatbelt = Some(Layer::new(vec![Rule::new(Effect::Allow, vec![], vec![])]));
    p.linux = Some(linux::Layer::new(
        vec![],
        vec![(path("/work"), Access::Protect)],
    ));
    for target in targets() {
        assert_eq!(
            lower(&p, target, &allow_all()),
            Err(LowerError::Invalid(vec![
                PolicyError::EmptyOperations { index: 0 },
                PolicyError::LandlockExtraAccess {
                    path: path("/work")
                },
            ])),
            "{target}"
        );
    }
}

#[test]
fn the_linux_lifetime_lock_follows_the_setting() {
    let locked = |p: &Policy| -> (bool, bool) {
        let Ok(Plan::Linux(plan)) = lower(p, T2, &LowerOptions::default()) else {
            panic!("no Linux plan");
        };
        let has = |s: linux::Syscall| plan.seccomp.iter().any(|r| r.syscall == s);
        (has(linux::Syscall::Setsid), has(linux::Syscall::Setpgid))
    };
    let mut p = Policy::default();
    // Without fork there is nothing to keep in the run.
    assert_eq!(locked(&p), (false, false));
    p.process.fork = true;
    assert_eq!(p.process.lifetime, Lifetime::Run);
    // A new process group stays in the child's own session.
    assert_eq!(locked(&p), (true, false));
    // Sharing the caller's terminal, the child is in the caller's session:
    // its group is the boundary.
    p.tty = procage_policy::Tty::Inherit;
    assert_eq!(locked(&p), (true, true));
    p.process.lifetime = Lifetime::Tree;
    assert_eq!(locked(&p), (false, false));
}

/// Every T1 plan runs in a PID namespace, which keeps the run's processes
/// together whatever session they start: nothing is refused. Not where the
/// policy lets signals reach the user's other processes.
#[test]
fn tier_1_keeps_the_run_in_a_pid_namespace() {
    let t1 = |p: &Policy| -> linux::LinuxPlan {
        let target = Target::Linux {
            tier: Tier::T1,
            landlock_abi: 6,
        };
        let Ok(Plan::Linux(plan)) = lower(p, target, &LowerOptions::default()) else {
            panic!("no Linux plan");
        };
        plan
    };
    let lifetime = |plan: &linux::LinuxPlan| {
        plan.seccomp
            .iter()
            .any(|r| r.reason == Some(procage_policy::DenyReason::Lifetime))
    };
    let mut p = Policy::default();
    p.process.fork = true;
    p.tty = procage_policy::Tty::Inherit;
    let plan = t1(&p);
    assert!(plan.namespaces.is_some_and(|ns| ns.pid));
    assert!(!lifetime(&plan));
    p.process.signals = Signals::SameUser;
    let plan = t1(&p);
    assert!(plan.namespaces.is_some_and(|ns| !ns.pid));
    assert!(lifetime(&plan));
}

/// `limits.data_bytes` is exact on Linux; macOS does not enforce
/// `RLIMIT_DATA`, so there it is the gap `limit-data`, which only
/// `no-data-limit` answers, by dropping the limit.
#[test]
fn the_data_limit_is_a_gap_on_macos_only() {
    let mut p = Policy::default();
    p.limits.data_bytes = Some(1 << 30);
    for tier in [Tier::T1, Tier::T2] {
        let target = Target::Linux {
            tier,
            landlock_abi: 6,
        };
        assert!(
            lower(&p, target, &LowerOptions::default()).is_ok(),
            "{tier}"
        );
    }
    let Err(LowerError::Gaps(gaps)) = lower(&p, Target::MacOs, &LowerOptions::default()) else {
        panic!("expected the limit-data gap");
    };
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        (gaps[0].construct, gaps[0].kind.clone()),
        (Construct::LimitData, GapKind::Unsupported)
    );
    assert_eq!(gaps[0].construct.to_string(), "limit-data");
    for r in Relaxation::all().filter(|r| *r != Relaxation::NoDataLimit) {
        assert!(
            Relax::new().accept(r).apply(&mut p.clone(), &gaps).is_err(),
            "{r:?}"
        );
    }
    let mut relaxed = p.clone();
    let applied = Relax::new()
        .no_data_limit()
        .apply(&mut relaxed, &gaps)
        .unwrap();
    assert_eq!(applied[0].1, Relaxation::NoDataLimit);
    assert_eq!(relaxed.limits.data_bytes, None);
    assert!(lower(&relaxed, Target::MacOs, &LowerOptions::default()).is_ok());
    assert_eq!(
        Relaxation::from_name("no-data-limit"),
        Some(Relaxation::NoDataLimit)
    );
}

/// `limits.run_memory_bytes`: a gap on macOS that only
/// `no-run-memory-limit` answers. On Linux the plan refuses `clone3` with
/// it whatever is waived: that call can leave the run's cgroup.
#[test]
fn the_run_memory_limit_is_a_gap_on_macos_and_refuses_clone3_on_linux() {
    let mut p = Policy::default();
    p.process.fork = true;
    p.waive.insert(HardDenyClass::Namespaces);
    let refuses_clone3 = |p: &Policy, tier| {
        let target = Target::Linux {
            tier,
            landlock_abi: 6,
        };
        let Plan::Linux(plan) = lower(p, target, &LowerOptions::default()).unwrap() else {
            unreachable!()
        };
        plan.seccomp
            .iter()
            .any(|r| r.syscall == linux::Syscall::Clone3 && r.action == linux::Action::Enosys)
    };
    for tier in [Tier::T1, Tier::T2] {
        assert!(!refuses_clone3(&p, tier), "waived: {tier}");
        let mut limited = p.clone();
        limited.limits.run_memory_bytes = Some(1 << 30);
        assert!(refuses_clone3(&limited, tier), "limited: {tier}");
    }
    p.limits.run_memory_bytes = Some(1 << 30);
    let Err(LowerError::Gaps(gaps)) = lower(&p, Target::MacOs, &LowerOptions::default()) else {
        panic!("expected the limit-run-memory gap");
    };
    let found: Vec<_> = gaps.iter().map(|g| (g.construct, g.kind.clone())).collect();
    assert_eq!(found, [(Construct::LimitRunMemory, GapKind::Unsupported)]);
    for r in Relaxation::all().filter(|r| *r != Relaxation::NoRunMemoryLimit) {
        assert!(
            Relax::new().accept(r).apply(&mut p.clone(), &gaps).is_err(),
            "{r:?}"
        );
    }
    Relax::new()
        .no_run_memory_limit()
        .apply(&mut p, &gaps)
        .unwrap();
    assert_eq!(p.limits.run_memory_bytes, None);
}

#[test]
fn reading_everything_needs_exactly_the_spawn_snapshot() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Read, "/"));
    let options = LowerOptions::default().accept_spawn_snapshot();
    let mut accepted: Vec<Construct> = options.allow_degrade.iter().copied().collect();
    accepted.sort();
    let mut snapshot = Construct::SPAWN_SNAPSHOT.to_vec();
    snapshot.sort();
    assert_eq!(accepted, snapshot);
    assert_eq!(snapshot.len(), 8);
    for tier in [Tier::T1, Tier::T2] {
        let target = Target::Linux {
            tier,
            landlock_abi: 6,
        };
        let Err(LowerError::Gaps(gaps)) = lower(&p, target, &LowerOptions::default()) else {
            panic!("{tier}: reading / must need an acceptance");
        };
        let secrets = gaps
            .iter()
            .find(|g| g.construct == Construct::HdSecrets)
            .unwrap_or_else(|| panic!("{tier}: {gaps:?}"));
        assert!(
            secrets.to_string().contains("accept_spawn_snapshot"),
            "{secrets}"
        );
        // Without a PID namespace reading `/` also reads other processes'
        // command lines, which needs its own name.
        assert!(
            gaps.iter()
                .any(|g| g.construct == Construct::ProcOtherProcesses)
        );
        let options = options.clone().allow(Construct::ProcOtherProcesses);
        let plan = lower(&p, target, &options).unwrap();
        let degraded: Vec<Construct> = plan.degradations().iter().map(|d| d.construct).collect();
        assert!(
            degraded.contains(&Construct::HdSecrets),
            "{tier}: {degraded:?}"
        );
        assert!(
            degraded
                .iter()
                .all(|c| snapshot.contains(c) || *c == Construct::ProcOtherProcesses)
        );
    }
    // Any other approximation is still refused.
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Glob(glob("/src/**/*.rs")),
    ));
    assert!(lower(&p, T2, &options).is_err());
}

fn linux_plan(p: &Policy, target: Target) -> Result<LinuxPlan, LowerError> {
    let options = LowerOptions::default()
        .accept_spawn_snapshot()
        .allow(Construct::ProcOtherProcesses);
    match lower(p, target, &options)? {
        Plan::Linux(plan) => Ok(plan),
        _ => unreachable!(),
    }
}

fn refused_construct(result: Result<LinuxPlan, LowerError>) -> Vec<Construct> {
    match result {
        Err(LowerError::Gaps(gaps)) => gaps.iter().map(|g| g.construct).collect(),
        other => panic!("expected gaps, got {other:?}"),
    }
}

#[test]
fn hiding_on_t2_is_piecewise_unless_written_around() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Read, "/data"));
    p.fs.push(subpath(Access::Hide, "/data/secret"));
    let plan = linux_plan(&p, T2).unwrap();
    assert_eq!(plan.hide_by_siblings, [path("/data/secret")]);
    assert!(
        plan.degradations
            .iter()
            .any(|d| d.construct == Construct::FsHide)
    );
    // A write rule around the hidden path, or on it, cannot be kept out.
    for writable in ["/data", "/data/secret"] {
        let mut q = p.clone();
        q.fs.push(subpath(Access::Write, writable));
        assert!(refused_construct(linux_plan(&q, T2)).contains(&Construct::FsHide));
    }
    // A write rule elsewhere, or below the hidden path, is fine (the
    // trust-handoff class, which any write rule reaches on T2, is waived).
    let mut q = p.clone();
    q.waive.insert(HardDenyClass::TrustHandoff);
    q.fs.push(subpath(Access::Write, "/data/secret/inner"));
    q.fs.push(subpath(Access::Write, "/work"));
    assert!(linux_plan(&q, T2).is_ok());
    // T1 masks.
    let t1 = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 6,
    };
    assert!(linux_plan(&p, t1).unwrap().hide_by_siblings.is_empty());
}

#[test]
fn secrets_on_t2_are_hidden_unless_a_write_rule_reaches_them() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Read, "/"));
    let plan = linux_plan(&p, T2).unwrap();
    assert!(
        plan.classes
            .iter()
            .any(|c| c.class == HardDenyClass::Secrets)
    );
    p.fs.push(subpath(Access::Write, "/home"));
    assert!(refused_construct(linux_plan(&p, T2)).contains(&Construct::HdSecrets));
}

#[test]
fn unix_sockets_by_tier_and_abi() {
    let mut p = Policy::default();
    p.ipc.unix_sockets = vec![path("/work/b"), path("/work/a")];
    let target = |tier, landlock_abi| Target::Linux { tier, landlock_abi };
    // T1 below ABI 9: AF_UNIX only, masks at spawn.
    let plan = linux_plan(&p, target(Tier::T1, 8)).unwrap();
    assert!(plan.mask_unix_sockets);
    assert_eq!(plan.unix_socket_paths, [path("/work/a"), path("/work/b")]);
    assert!(
        plan.seccomp
            .iter()
            .any(|r| r.syscall == linux::Syscall::Socket
                && r.condition == linux::Condition::SocketFamilyExcept(vec![1]))
    );
    assert!(!plan.seccomp.iter().any(|r| r.syscall == linux::Syscall::Socket
        && r.condition == linux::Condition::Always));
    assert!(plan.landlock.scopes.0 & linux::Scopes::ABSTRACT_UNIX_SOCKET.0 != 0);
    // T2 below ABI 9: refused, with a message that says why.
    let Err(LowerError::Gaps(gaps)) = lower(&p, target(Tier::T2, 8), &LowerOptions::default())
    else {
        panic!("T2 must refuse");
    };
    assert_eq!(gaps[0].construct, Construct::IpcUnixSockets);
    assert_eq!(gaps[0].kind, GapKind::Unsupported);
    // ABI 9: Landlock's right, on both tiers.
    for tier in [Tier::T1, Tier::T2] {
        let plan = linux_plan(&p, target(tier, 9)).unwrap();
        assert!(!plan.mask_unix_sockets);
        assert!(
            plan.landlock
                .rules
                .iter()
                .any(|r| r.access == linux::AccessFs::RESOLVE_UNIX)
        );
    }
    // With every network, nothing to restrict.
    p.net = Network::All;
    let plan = linux_plan(&p, target(Tier::T2, 8)).unwrap();
    assert!(!plan.mask_unix_sockets);
    // From ABI 9 too: the right is not handled, so every pathname socket
    // stays reachable.
    for tier in [Tier::T1, Tier::T2] {
        let plan = linux_plan(&p, target(tier, 9)).unwrap();
        assert!(
            !plan
                .landlock
                .handled_fs
                .contains(linux::AccessFs::RESOLVE_UNIX)
        );
        let plan = linux_plan(&Policy::default(), target(tier, 9)).unwrap();
        assert!(
            plan.landlock
                .handled_fs
                .contains(linux::AccessFs::RESOLVE_UNIX)
        );
    }
    // Without the setting, no socket at all.
    let plan = linux_plan(&Policy::default(), target(Tier::T1, 8)).unwrap();
    assert!(plan.seccomp.iter().any(|r| r.syscall == linux::Syscall::Socket
        && r.condition == linux::Condition::Always));
}

#[test]
fn unix_sockets_on_macos_are_path_filtered_and_respect_hide() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Write, "/work"));
    p.fs.push(subpath(Access::Hide, "/work/private"));
    p.ipc.unix_sockets = vec![path("/work")];
    let plan = seatbelt_plan(&p, &LowerOptions::default());
    let profile = plan.profile;
    assert!(profile.contains("(allow system-socket)"), "{profile}");
    assert!(
        profile
            .contains("(allow network-bind network-inbound network-outbound (subpath \"/work\"))"),
        "{profile}"
    );
    assert!(
        profile.contains(
            "(deny network-bind network-inbound network-outbound (subpath \"/work/private\"))"
        ),
        "{profile}"
    );
}

#[test]
fn truncation_is_guarded_below_abi_3_on_both_tiers() {
    use linux::{Action, Condition, Syscall};
    let guard = |plan: &LinuxPlan| -> Vec<(Syscall, Condition, Action)> {
        plan.seccomp
            .iter()
            .filter(|r| {
                matches!(
                    r.syscall,
                    Syscall::Truncate | Syscall::Open | Syscall::Openat | Syscall::Openat2
                )
            })
            .map(|r| (r.syscall.clone(), r.condition.clone(), r.action))
            .collect()
    };
    let p = read_only();
    for tier in [Tier::T1, Tier::T2] {
        for abi in [1, 2] {
            let plan = linux_plan(
                &p,
                Target::Linux {
                    tier,
                    landlock_abi: abi,
                },
            )
            .unwrap();
            assert_eq!(
                guard(&plan),
                [
                    (
                        Syscall::Open,
                        Condition::TruncWithoutWrite { flags_arg: 1 },
                        Action::Eperm
                    ),
                    (
                        Syscall::Openat,
                        Condition::TruncWithoutWrite { flags_arg: 2 },
                        Action::Eperm
                    ),
                    (Syscall::Openat2, Condition::Always, Action::Enosys),
                    (Syscall::Truncate, Condition::Always, Action::Eperm),
                ],
                "{tier} ABI {abi}"
            );
        }
        for abi in [3, 8] {
            let plan = linux_plan(
                &p,
                Target::Linux {
                    tier,
                    landlock_abi: abi,
                },
            )
            .unwrap();
            assert!(guard(&plan).is_empty(), "{tier} ABI {abi}");
        }
    }
}

#[test]
fn signals_stay_within_the_run_below_abi_6_on_both_tiers() {
    let mut p = read_only();
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    for tier in [Tier::T1, Tier::T2] {
        let target = |abi| Target::Linux {
            tier,
            landlock_abi: abi,
        };
        // T1 below ABI 6: a PID namespace of the run's own.
        if tier == Tier::T1 {
            for abi in [1, 5] {
                let plan = linux_plan(&p, target(abi)).unwrap();
                assert!(plan.namespaces.is_some_and(|ns| ns.pid), "ABI {abi}");
                assert_eq!(plan.landlock.scopes.0 & linux::Scopes::SIGNAL.0, 0);
            }
        } else {
            // T2 below ABI 6: the run's supervisor decides every call that
            // sends a signal, and `F_SETOWN`; the owner in memory is refused.
            for abi in [1, 5] {
                let plan = linux_plan(&p, target(abi)).unwrap();
                assert_eq!(plan.landlock.scopes.0 & linux::Scopes::SIGNAL.0, 0);
                assert!(plan.namespaces.is_none());
                assert_eq!(signal_rules(&plan), supervised_signals(), "ABI {abi}");
            }
        }
        let at6 = linux_plan(&p, target(6)).unwrap();
        assert!(at6.landlock.scopes.0 & linux::Scopes::SIGNAL.0 != 0);
        // Every T1 spawn runs in a PID namespace of its own anyway.
        assert_eq!(at6.namespaces.is_some_and(|ns| ns.pid), tier == Tier::T1);
        // Landlock does it: nothing is trapped, and what its scope let
        // through (CVE-2026-72183) is refused.
        let mut want = owner_in_memory();
        want.push(("fcntl FileOwnerGroup".to_string(), linux::Action::Eperm));
        want.sort();
        assert_eq!(signal_rules(&at6), want, "{tier}");
        // No signals: no call that sends one, and no file that would.
        let mut none = p.clone();
        none.process.signals = Signals::None;
        for abi in [1, 5, 6, 8] {
            let plan = linux_plan(&none, target(abi)).unwrap();
            let scoped = plan.landlock.scopes.0 & linux::Scopes::SIGNAL.0 != 0;
            assert_eq!(scoped, abi >= 6, "ABI {abi}");
            let want: Vec<_> = supervised_signals()
                .into_iter()
                .map(|(rule, _)| (rule, linux::Action::Eperm))
                .collect();
            assert_eq!(signal_rules(&plan), want, "ABI {abi}");
        }
        let mut q = p.clone();
        q.process.signals = Signals::SameUser;
        for abi in [1, 5, 8] {
            let plan = linux_plan(&q, target(abi)).unwrap();
            assert_eq!(plan.landlock.scopes.0 & linux::Scopes::SIGNAL.0, 0);
            assert!(plan.namespaces.is_none_or(|ns| !ns.pid));
            assert!(signal_rules(&plan).is_empty(), "ABI {abi}");
        }
    }
}

/// The plan's rules for the calls that send a signal or set a file's owner.
fn signal_rules(plan: &linux::LinuxPlan) -> Vec<(String, linux::Action)> {
    use linux::{Condition, Syscall};
    let mut rules: Vec<_> = plan
        .seccomp
        .iter()
        .filter(|r| match (&r.syscall, &r.condition) {
            (
                Syscall::Kill
                | Syscall::Tkill
                | Syscall::Tgkill
                | Syscall::RtSigqueueinfo
                | Syscall::RtTgsigqueueinfo
                | Syscall::PidfdSendSignal
                | Syscall::Fcntl,
                _,
            ) => true,
            (Syscall::Ioctl, Condition::IoctlCommand(c)) => c.contains(&linux::FIOSETOWN),
            _ => false,
        })
        .map(|r| (format!("{} {:?}", r.syscall, r.condition), r.action))
        .collect();
    rules.sort();
    rules
}

fn owner_in_memory() -> Vec<(String, linux::Action)> {
    let eperm = linux::Action::Eperm;
    vec![
        ("fcntl ArgIn { arg: 1, values: [15] }".to_string(), eperm),
        ("ioctl IoctlCommand([35073, 35074])".to_string(), eperm),
    ]
}

fn supervised_signals() -> Vec<(String, linux::Action)> {
    use linux::Action::Supervise;
    let mut want = vec![("fcntl ArgIn { arg: 1, values: [8] }".to_string(), Supervise)];
    want.extend(owner_in_memory());
    for call in [
        "kill",
        "pidfd_send_signal",
        "rt_sigqueueinfo",
        "rt_tgsigqueueinfo",
        "tgkill",
        "tkill",
    ] {
        want.push((format!("{call} Always"), Supervise));
    }
    want.sort();
    want
}
