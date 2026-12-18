//! The host parser and the allowlist moved into `procage-policy`; this runs
//! the 0.8 copies (frozen under `support/`) against the moved ones on the
//! 0.8 vectors (their unit tests, compiled here) and on random inputs: every
//! input must get the same result from both.
//!
//! `PROCAGE_DIFF_INPUTS` sets the number of random inputs (default 200,000;
//! the record ran 10,000,000 in release mode).

#[path = "support/addr_v08.rs"]
#[allow(dead_code)]
mod addr;
#[path = "support/allow_v08.rs"]
#[allow(dead_code)]
mod allow;
#[path = "support/host_v08.rs"]
#[allow(dead_code)]
mod host;

use std::net::IpAddr;

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Bytes that hosts, wildcards, ports and ranges are made of, plus a few
/// that no host has.
const ALPHABET: &[u8] = b"abcxyzABCX0123456789.-_*:[]/fF%@ \x00\x7f\xc3\xbc";

const PIECES: &[&str] = &[
    "crates.io",
    "*.",
    "127.0.0.1",
    "0x7f",
    "::ffff:",
    "[",
    "]",
    "/",
    ":443",
    ":0",
    "2001:db8::",
    "0177",
    "1.2.3",
    "localhost",
    "..",
    "-",
    "_",
    ".",
    "256",
    "/32",
    "/0",
];

fn input(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.below(6) + 1 {
        if rng.below(3) == 0 {
            out.extend_from_slice(PIECES[rng.below(PIECES.len())].as_bytes());
        } else {
            for _ in 0..rng.below(5) + 1 {
                out.push(ALPHABET[rng.below(ALPHABET.len())]);
            }
        }
    }
    out
}

fn probes() -> Vec<(String, u16, IpAddr)> {
    let ips = [
        "127.0.0.1",
        "10.1.2.3",
        "93.184.215.14",
        "2001:db8::1",
        "::ffff:192.0.2.1",
    ];
    let names = ["crates.io", "a.crates.io", "abc", "x.y.z", "localhost"];
    let mut out = Vec::new();
    for (i, ip) in ips.iter().enumerate() {
        out.push((
            names[i].to_string(),
            [443, 80, 1][i % 3],
            ip.parse().unwrap(),
        ));
    }
    out
}

fn same(bytes: &[u8], probes: &[(String, u16, IpAddr)]) {
    let old = host::Host::parse(bytes)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string());
    let new = procage_proxy::Host::parse(bytes)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string());
    assert_eq!(old, new, "{:?}", String::from_utf8_lossy(bytes));
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let old = allow::Allowlist::new([text]);
    let new = procage_proxy::Allowlist::new([text]);
    match (&old, &new) {
        (Ok(old), Ok(new)) => {
            for (name, port, ip) in probes {
                assert_eq!(
                    old.allows_name(name, *port),
                    new.allows_name(name, *port),
                    "{text:?}"
                );
                assert_eq!(old.in_range(*ip), new.in_range(*ip), "{text:?}");
                assert_eq!(
                    old.address_allowed(*ip),
                    new.address_allowed(*ip),
                    "{text:?}"
                );
            }
            // The canonical entry reads back to the same decisions.
            let entry = new.entries().next().unwrap();
            let again = procage_proxy::Allowlist::new([&entry]).unwrap();
            assert_eq!(&again, new, "{text:?} -> {entry:?}");
        }
        (Err(old), Err(new)) => assert_eq!(old.to_string(), new.to_string(), "{text:?}"),
        _ => panic!("{text:?}: 0.8 {:?}, now {:?}", old.is_ok(), new.is_ok()),
    }
}

#[test]
fn the_moved_parser_decides_as_the_old_one() {
    let n: usize = std::env::var("PROCAGE_DIFF_INPUTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let probes = probes();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..n {
        same(&input(&mut rng), &probes);
    }
    for ip in [
        "8.8.8.8",
        "100.64.0.1",
        "64:ff9b::808:808",
        "fd00:ec2::254",
        "::127.0.0.1",
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(addr::is_public(ip), procage_proxy::is_public(ip), "{ip}");
    }
}
