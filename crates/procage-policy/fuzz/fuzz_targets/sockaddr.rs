//! The socket-address parser and the endpoint rule of a supervised network:
//! any bytes give an address or an error, never a panic; every address is
//! decided for every call, and an IPv4-mapped address exactly as its IPv4
//! address.

#![no_main]

use std::net::{SocketAddr, SocketAddrV6};

use libfuzzer_sys::fuzz_target;
use procage_policy::linux::SupervisedNet;
use procage_policy::linux::endpoint::{Addr, Call, Rule, parse};
use procage_policy::{Port, Ports};

fuzz_target!(|input: (u16, u16, &[u8])| {
    let (port, from, bytes) = input;
    let Ok(addr) = parse(bytes) else {
        return;
    };
    let list = Port::new(port.max(1)).map(|p| Ports::List([p].into())).unwrap();
    let rules = [
        Rule {
            net: SupervisedNet::Proxy,
            listeners: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            unprivileged_from: from,
        },
        Rule {
            net: SupervisedNet::Loopback(Ports::Any),
            listeners: Vec::new(),
            unprivileged_from: from,
        },
        Rule {
            net: SupervisedNet::Loopback(list),
            listeners: Vec::new(),
            unprivileged_from: from,
        },
    ];
    for rule in &rules {
        for call in [Call::Connect, Call::Bind, Call::Listen] {
            let decided = rule.allows(call, &addr);
            if let Addr::Ip(SocketAddr::V4(a)) = addr {
                let mapped = SocketAddrV6::new(a.ip().to_ipv6_mapped(), a.port(), 0, 0);
                assert_eq!(rule.allows(call, &Addr::Ip(mapped.into())), decided);
            }
            if let Addr::Ip(a) = addr
                && a.ip().is_unspecified()
            {
                assert!(!decided);
            }
        }
    }
});
