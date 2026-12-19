//! Supervised networks: `Network::Proxy` on tier T2 and `Network::Loopback`
//! on both Linux tiers, decided by the run's seccomp supervisor.

use procage_policy::linux::{
    AccessNet, Action, Condition, LinuxNetwork, MSG_FASTOPEN, SupervisedNet, Syscall,
};
use procage_policy::*;

fn linux(tier: Tier, landlock_abi: u8) -> Target {
    Target::Linux { tier, landlock_abi }
}

fn proxy() -> Network {
    Network::Proxy(Allowlist::new(["crates.io"]).unwrap())
}

fn plan(p: &Policy, target: Target) -> Result<LinuxPlan, LowerError> {
    let options = LowerOptions::default().accept_spawn_snapshot();
    match lower(p, target, &options) {
        Ok(Plan::Linux(plan)) => Ok(plan),
        Ok(other) => panic!("{other:?}"),
        Err(e) => Err(e),
    }
}

fn rule(plan: &LinuxPlan, syscall: Syscall) -> Vec<(Condition, Action)> {
    plan.seccomp
        .iter()
        .filter(|r| r.syscall == syscall)
        .map(|r| (r.condition.clone(), r.action))
        .collect()
}

/// The rules every supervised network has, and the Landlock backstop.
fn assert_supervised(plan: &LinuxPlan, unix: bool) {
    for syscall in [Syscall::Connect, Syscall::Bind, Syscall::Listen] {
        assert_eq!(
            rule(plan, syscall.clone()),
            [(Condition::Always, Action::Supervise)],
            "{syscall}"
        );
    }
    assert!(
        rule(plan, Syscall::Socket).contains(&(Condition::SocketNotTcp { unix }, Action::Eperm)),
        "{:?}",
        plan.seccomp
    );
    for (syscall, arg) in [
        (Syscall::Sendto, 3),
        (Syscall::Sendmsg, 2),
        (Syscall::Sendmmsg, 3),
    ] {
        assert_eq!(
            rule(plan, syscall),
            [(
                Condition::FlagsAny {
                    arg,
                    mask: MSG_FASTOPEN
                },
                Action::Eperm
            )]
        );
    }
    // The child's own TCP connect and bind fail from ABI 4 (no port rule).
    assert!(plan.landlock.net_rules.is_empty());
    if plan.landlock_abi >= 4 {
        let tcp = AccessNet::CONNECT_TCP.0 | AccessNet::BIND_TCP.0;
        assert_eq!(plan.landlock.handled_net.0 & tcp, tcp);
    }
}

#[test]
fn t2_proxy_is_supervised() {
    let mut p = Policy::default();
    p.net = proxy();
    for abi in [1, 3, 4, 8, 12] {
        let plan = plan(&p, linux(Tier::T2, abi)).unwrap();
        assert_eq!(plan.network, LinuxNetwork::Supervised(SupervisedNet::Proxy));
        assert!(plan.namespaces.is_none());
        assert_supervised(&plan, false);
    }
    // T1 keeps its network namespace; the supervisor only routes
    // `connect` (transparent egress), never `bind` or `listen`.
    let plan = plan(&p, linux(Tier::T1, 8)).unwrap();
    assert!(matches!(plan.network, LinuxNetwork::ProxyBridge { .. }));
    assert_eq!(
        rule(&plan, Syscall::Connect),
        [(Condition::Always, Action::Supervise)]
    );
    assert!(rule(&plan, Syscall::Bind).is_empty());
    assert!(rule(&plan, Syscall::Listen).is_empty());
}

/// T1 `Network::Proxy` from ABI 10: UDP sends reach port 53 only (the
/// run's DNS, for resolvers that send unconnected); UDP binds are not
/// handled, so a first send can bind its ephemeral port.
#[test]
fn t1_proxy_sends_udp_to_the_run_dns_only() {
    let mut p = Policy::default();
    p.net = proxy();
    for abi in [8, 9, 10, 11] {
        let plan = plan(&p, linux(Tier::T1, abi)).unwrap();
        let handled = plan.landlock.handled_net.0;
        assert_eq!(handled & AccessNet::BIND_UDP.0, 0, "ABI {abi}");
        let udp: Vec<u16> = plan
            .landlock
            .net_rules
            .iter()
            .filter(|r| r.access.0 & AccessNet::CONNECT_SEND_UDP.0 != 0)
            .map(|r| r.port.get())
            .collect();
        if abi >= 10 {
            assert_ne!(handled & AccessNet::CONNECT_SEND_UDP.0, 0, "ABI {abi}");
            assert_eq!(udp, [53], "ABI {abi}");
        } else {
            assert!(udp.is_empty(), "ABI {abi}");
        }
    }
}

#[test]
fn loopback_is_supervised_on_both_tiers_without_a_namespace() {
    let ports = Ports::List([Port::new(5432).unwrap()].into());
    let mut p = Policy::default();
    p.net = Network::Loopback(ports.clone());
    for tier in [Tier::T1, Tier::T2] {
        for abi in [1, 4, 8] {
            let plan = plan(&p, linux(tier, abi)).unwrap();
            assert_eq!(
                plan.network,
                LinuxNetwork::Supervised(SupervisedNet::Loopback(ports.clone()))
            );
            assert!(plan.namespaces.is_none_or(|ns| !ns.net), "{tier}");
            assert_supervised(&plan, false);
            assert!(plan.service_sockets.is_empty());
        }
    }
}

/// Unix sockets are left to the kernel only where Landlock refuses the
/// child's own TCP connect and bind: every supervised plan with Unix
/// sockets handles both (the `ipc-unix-sockets` rules demand ABI 6 or 9).
#[test]
fn unix_sockets_come_with_the_tcp_backstop() {
    let mut lowered = 0;
    for net in [proxy(), Network::Loopback(Ports::Any)] {
        let mut p = Policy::default();
        p.net = net;
        p.ipc.unix_sockets.push(AbsPath::new("/work/run").unwrap());
        for tier in [Tier::T1, Tier::T2] {
            for abi in 1..=12 {
                let Ok(plan) = plan(&p, linux(tier, abi)) else {
                    continue;
                };
                if !matches!(plan.network, LinuxNetwork::Supervised(_)) {
                    continue;
                }
                assert_supervised(&plan, true);
                let tcp = AccessNet::CONNECT_TCP.0 | AccessNet::BIND_TCP.0;
                assert_eq!(plan.landlock.handled_net.0 & tcp, tcp, "{tier} {abi}");
                lowered += 1;
            }
        }
    }
    assert!(lowered >= 8, "{lowered}");
}

/// The filter's conditions decide exactly the documented sockets and
/// flags.
#[test]
fn the_conditions_decide_sockets_and_fast_open() {
    let socket = |family: u32, kind: u32, protocol: u32| -> [u64; 6] {
        [family.into(), kind.into(), protocol.into(), 0, 0, 0]
    };
    let not_tcp = Condition::SocketNotTcp { unix: false };
    let with_unix = Condition::SocketNotTcp { unix: true };
    let (inet, inet6, unix, packet) = (2, 10, 1, 17);
    let (stream, dgram, raw, seqpacket) = (1, 2, 3, 5);
    let (nonblock, cloexec) = (0o4000, 0o2000000);
    for allowed in [
        socket(inet, stream, 0),
        socket(inet, stream, 6),
        socket(inet6, stream | nonblock | cloexec, 0),
    ] {
        assert!(!not_tcp.matches(&allowed), "{allowed:?}");
        assert!(!with_unix.matches(&allowed), "{allowed:?}");
    }
    for refused in [
        socket(inet, dgram, 0),
        socket(inet, dgram, 1), // ping
        socket(inet, raw, 1),
        socket(inet, stream, 132), // SCTP
        socket(inet, stream, 262), // MPTCP
        socket(inet6, seqpacket, 132),
        socket(packet, raw, 0),
        socket(16, raw, 0), // netlink
        socket(unix, stream, 0),
    ] {
        assert!(not_tcp.matches(&refused), "{refused:?}");
    }
    assert!(!with_unix.matches(&socket(unix, stream, 0)));
    assert!(!with_unix.matches(&socket(unix, dgram, 0)));
    // The high half of an argument is ignored, as by the kernel (int).
    assert!(!not_tcp.matches(&[2 | (1 << 32), 1, 0, 0, 0, 0]));

    let fast_open = Condition::FlagsAny {
        arg: 3,
        mask: MSG_FASTOPEN,
    };
    assert!(fast_open.matches(&[0, 0, 0, u64::from(MSG_FASTOPEN | 0x40), 0, 0]));
    assert!(!fast_open.matches(&[0, 0, 0, 0x4000, 0, 0]));
    assert!(!fast_open.matches(&[0, 0, 0, 1 << 32, 0, 0]));
}
