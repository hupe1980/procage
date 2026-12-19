//! Fitting: only named relaxations of unsupported gaps, each with its
//! effect, and what would lift each gap.

mod common;

use common::*;
use procage_policy::*;

fn t2(abi: u8) -> Target {
    Target::Linux {
        tier: Tier::T2,
        landlock_abi: abi,
    }
}

/// A harness that reads everything accepts the spawn snapshot and, on
/// Linux, that other processes' command lines are readable under `/proc`.
fn options() -> LowerOptions {
    LowerOptions::default()
        .accept_spawn_snapshot()
        .allow(Construct::ProcOtherProcesses)
}

/// The shape of an agent harness's policy: read everything, write a
/// workspace with `.git` protected and `.env` hidden inside it, Unix
/// sockets in the workspace, signals to the command's own processes.
fn harness() -> Policy {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Read, "/"));
    p.fs.push(subpath(Access::Write, "/w"));
    p.fs.push(subpath(Access::Protect, "/w/.git"));
    p.fs.push(subpath(Access::Hide, "/w/.env"));
    p.ipc.unix_sockets = vec![path("/w")];
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    p
}

fn gaps(p: &Policy, target: Target) -> Vec<CapabilityGap> {
    match lower(p, target, &options()) {
        Err(LowerError::Gaps(gaps)) => gaps,
        other => panic!("expected gaps, got {other:?}"),
    }
}

/// The signal gap as the Linux backend reports it on tier T2 below
/// Landlock ABI 6 where the run's supervisor cannot run (lowering keeps
/// signals within the run with the supervisor).
fn signals_gap() -> CapabilityGap {
    CapabilityGap {
        construct: Construct::SignalsSelfAndChildren,
        target: t2(5),
        kind: GapKind::Unsupported,
        subject: Some("pidfd_getfd: Operation not permitted".into()),
    }
}

/// The harness's gaps on T2 at ABI 5 on a host without the supervisor.
fn old_t2_gaps() -> Vec<CapabilityGap> {
    let mut g = gaps(&harness(), t2(5));
    g.push(signals_gap());
    g
}

fn all() -> Relax {
    Relax::new()
        .leave_out_protect()
        .leave_out_hide()
        .waive(HardDenyClass::TrustHandoff)
        .no_unix_sockets()
        .signals_same_user()
}

#[test]
fn the_harness_gets_exactly_these_gaps_on_an_old_t2() {
    let got: Vec<(Construct, Option<String>)> = gaps(&harness(), t2(5))
        .into_iter()
        .map(|g| (g.construct, g.subject))
        .collect();
    println!("{got:?}");
    let has = |c: Construct| got.iter().any(|g| g.0 == c);
    for c in [
        Construct::FsProtect,
        Construct::FsHide,
        Construct::HdTrustHandoff,
        Construct::IpcUnixSockets,
    ] {
        assert!(has(c), "{c} missing from {got:?}");
    }
    // The run's supervisor keeps signals within the run.
    assert!(!has(Construct::SignalsSelfAndChildren), "{got:?}");
}

#[test]
fn all_named_relaxations_fit_and_each_has_its_effect() {
    let mut p = harness();
    let relaxed = all().apply(&mut p, &old_t2_gaps()).unwrap();
    assert_eq!(relaxed.len(), 5, "{relaxed:?}");
    assert!(
        !p.fs
            .iter()
            .any(|r| matches!(r.access, Access::Protect | Access::Hide))
    );
    assert!(p.waive.contains(&HardDenyClass::TrustHandoff));
    assert!(p.ipc.unix_sockets.is_empty());
    assert_eq!(p.process.signals, Signals::SameUser);
    // What was not relaxed is untouched.
    assert!(p.fs.contains(&subpath(Access::Write, "/w")));
    assert_eq!(p.net, Network::None);
    assert!(lower(&p, t2(5), &options()).is_ok());
}

#[test]
fn a_gap_without_a_named_relaxation_changes_nothing() {
    let mut p = harness();
    let relax = Relax::new().leave_out_protect().leave_out_hide();
    let rest = relax.apply(&mut p, &old_t2_gaps()).unwrap_err();
    let constructs: Vec<Construct> = rest.iter().map(|g| g.construct).collect();
    assert!(
        constructs.contains(&Construct::SignalsSelfAndChildren),
        "{constructs:?}"
    );
    assert!(!constructs.contains(&Construct::FsProtect));
    assert_eq!(p, harness());
}

#[test]
fn approximations_are_never_relaxed() {
    let mut p = harness();
    let gap = CapabilityGap {
        construct: Construct::FsHide,
        target: t2(8),
        kind: GapKind::Approximation,
        subject: Some("/w/.env".into()),
    };
    assert_eq!(
        all().apply(&mut p, std::slice::from_ref(&gap)),
        Err(vec![gap])
    );
    assert_eq!(p, harness());
}

#[test]
fn only_the_rule_the_gap_names_is_left_out() {
    let mut p = harness();
    p.fs.push(subpath(Access::Protect, "/other"));
    let gap = CapabilityGap {
        construct: Construct::FsProtect,
        target: t2(8),
        kind: GapKind::Unsupported,
        subject: Some("/w/.git".into()),
    };
    all().apply(&mut p, &[gap]).unwrap();
    assert!(p.fs.contains(&subpath(Access::Protect, "/other")));
    assert!(!p.fs.contains(&subpath(Access::Protect, "/w/.git")));
    // A gap that names no rule of the policy relaxes nothing.
    let stray = CapabilityGap {
        construct: Construct::FsProtect,
        target: t2(8),
        kind: GapKind::Unsupported,
        subject: Some("/nowhere".into()),
    };
    let before = p.clone();
    assert_eq!(
        all().apply(&mut p, std::slice::from_ref(&stray)),
        Err(vec![stray])
    );
    assert_eq!(p, before);
}

#[test]
fn loopback_becomes_no_network_when_named() {
    let mut p = Policy::default();
    p.net = Network::Loopback(Ports::Any);
    // Linux lowers loopback exactly; the backend reports this gap where no
    // supervisor can run (an enclosing seccomp listener).
    assert!(lower(&p, t2(8), &options()).is_ok());
    let g = vec![CapabilityGap {
        construct: Construct::NetLoopback,
        target: t2(8),
        kind: GapKind::Unsupported,
        subject: Some("no seccomp listener".into()),
    }];
    assert!(Relax::new().apply(&mut p.clone(), &g).is_err());
    let relaxed = Relax::new().no_loopback().apply(&mut p, &g).unwrap();
    assert_eq!(relaxed[0].1, Relaxation::NoLoopback);
    assert_eq!(p.net, Network::None);
}

#[test]
fn lifts_come_from_lowering() {
    let p = harness();
    let at5 = gaps(&p, t2(5));
    let lift_of = |c: Construct| {
        let g = at5.iter().find(|g| g.construct == c).unwrap();
        lift(&p, g, &options(), 8)
    };
    assert_eq!(
        lift_of(Construct::FsProtect),
        Lift {
            tier1: true,
            tier1_with_snapshot: false,
            landlock_abi: None
        }
    );
    // ABI 9 would do on T2, but procage's backend stops at 8 here.
    assert_eq!(
        lift_of(Construct::IpcUnixSockets),
        Lift {
            tier1: true,
            tier1_with_snapshot: false,
            landlock_abi: None
        }
    );
    let g = at5
        .iter()
        .find(|g| g.construct == Construct::IpcUnixSockets)
        .unwrap();
    assert_eq!(lift(&p, g, &options(), 12).landlock_abi, Some(9));
    // On macOS, or for a gap lowering does not report, nothing is known.
    let mac = CapabilityGap {
        construct: Construct::FsProtect,
        target: Target::MacOs,
        kind: GapKind::Unsupported,
        subject: None,
    };
    assert!(!lift(&p, &mac, &options(), 8).is_known());
    let unreported = CapabilityGap {
        construct: Construct::HdPersistence,
        target: t2(8),
        kind: GapKind::Unsupported,
        subject: None,
    };
    assert!(!lift(&p, &unreported, &options(), 8).is_known());
    // The signal gap comes from the backend (no supervisor), not lowering:
    // the backend names its lift.
    assert!(!lift(&p, &signals_gap(), &options(), 8).is_known());
}

#[test]
fn a_relaxed_gap_reads_as_one_sentence() {
    // As the Linux backend gives it where the run's supervisor cannot run.
    let mut g = signals_gap();
    g.subject = None;
    let r = Relaxed {
        lift: Lift {
            tier1: true,
            tier1_with_snapshot: false,
            landlock_abi: Some(6),
        },
        gap: g,
        relaxation: Relaxation::SignalsSameUser,
    };
    assert_eq!(
        r.to_string(),
        "signals-self-and-children on Linux T2 (Landlock ABI 5): signals reach every process of \
         the user; tier T1 (user namespaces) or Landlock ABI 6 would enforce it"
    );
}

/// A socket class's gap as the Linux backend reports it at cage creation.
fn socket_gap(construct: Construct, subject: &str) -> CapabilityGap {
    CapabilityGap {
        construct,
        target: t2(8),
        kind: GapKind::Unsupported,
        subject: Some(subject.into()),
    }
}

#[test]
fn no_unix_sockets_answers_the_socket_classes_of_a_networked_policy() {
    let mut p = harness();
    p.net = Network::All;
    let gaps = [
        socket_gap(Construct::HdServiceHandoff, "/run/user/1001/bus"),
        socket_gap(Construct::HdContainerEngines, "/run/docker.sock"),
    ];
    let relaxed = Relax::new().no_unix_sockets().apply(&mut p, &gaps).unwrap();
    assert_eq!(relaxed.len(), 2);
    assert!(relaxed.iter().all(|(_, r)| *r == Relaxation::NoUnixSockets));
    assert_eq!(p.net, Network::Ip);
    assert!(p.ipc.unix_sockets.is_empty());
    assert!(!p.waive.contains(&HardDenyClass::ServiceHandoff));
    assert!(Relaxation::NoUnixSockets.answers(Construct::HdContainerEngines));
    assert!(!Relaxation::Waive(HardDenyClass::Secrets).answers(Construct::HdServiceHandoff));
}

#[test]
fn no_unix_sockets_leaves_a_socket_class_gap_of_another_network() {
    let mut p = harness();
    p.net = Network::Loopback(ports(&[8080]));
    let gap = socket_gap(Construct::HdServiceHandoff, "/run/user/1001/bus");
    assert_eq!(
        Relax::new()
            .no_unix_sockets()
            .apply(&mut p, std::slice::from_ref(&gap)),
        Err(vec![gap])
    );
    assert_eq!(p.net, Network::Loopback(ports(&[8080])));
}

/// A hard-deny class under a writable tree: tier T2 cannot keep it out,
/// tier T1 does through its masks at spawn, so the lift is T1 with the
/// spawn snapshot accepted (and plain T1 once it is).
#[test]
fn a_class_under_a_writable_tree_is_lifted_by_t1_with_the_snapshot() {
    let mut p = Policy::default();
    p.fs.push(subpath(Access::Write, "/w"));
    let strict = LowerOptions::default();
    let g = match lower(&p, t2(8), &strict) {
        Err(LowerError::Gaps(gaps)) => gaps
            .into_iter()
            .find(|g| g.construct == Construct::HdTrustHandoff)
            .unwrap(),
        other => panic!("expected gaps, got {other:?}"),
    };
    let found = lift(&p, &g, &strict, 8);
    assert_eq!(
        found,
        Lift {
            tier1: true,
            tier1_with_snapshot: true,
            landlock_abi: None
        }
    );
    assert_eq!(
        found.to_string(),
        "tier T1 (user namespaces) with the spawn snapshot accepted would enforce it"
    );
    let accepted = LowerOptions::default().accept_spawn_snapshot();
    assert_eq!(
        lift(&p, &g, &accepted, 8),
        Lift {
            tier1: true,
            tier1_with_snapshot: false,
            landlock_abi: None
        }
    );
}
