//! The text of every public error, pinned in `tests/golden/errors.txt`.
//! `PROCAGE_BLESS=1 cargo test -p procage-proxy --lib golden` (or `just
//! bless`) rewrites it; review the diff.

use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr};

use crate::{Protocol, Reason, Refusal};

/// Samples by variant. The name match is exhaustive, so a new variant
/// does not compile until it is listed here with at least one sample.
macro_rules! variants {
    ($ty:ident; $($v:ident => [$($s:expr),+ $(,)?]),+ $(,)?) => {{
        fn name(e: &$ty) -> &'static str {
            match e {
                $($ty::$v { .. } => stringify!($v),)+
            }
        }
        let mut out: Vec<(&'static str, $ty)> = Vec::new();
        $($(
            let sample: $ty = $s;
            assert_eq!(name(&sample), stringify!($v), "a sample under the wrong variant");
            out.push((stringify!($v), sample));
        )+)+
        out
    }};
}

#[derive(Default)]
struct Golden {
    text: String,
    seen: Vec<String>,
}

impl Golden {
    fn add(&mut self, ty: &str, variant: &str, e: &dyn Display) {
        let head = match variant {
            "" => ty.to_string(),
            v => format!("{ty}::{v}"),
        };
        let n = self.seen.iter().filter(|s| **s == head).count();
        self.seen.push(head.clone());
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(&head);
        if n > 0 {
            self.text.push_str(&format!(" #{}", n + 1));
        }
        self.text.push('\n');
        let plain = format!("{e}");
        let alt = format!("{e:#}");
        field(&mut self.text, "plain", &plain);
        if alt != plain {
            field(&mut self.text, "alt", &alt);
        }
    }

    fn all<E: Display>(&mut self, ty: &str, samples: Vec<(&'static str, E)>) {
        for (variant, e) in samples {
            self.add(ty, variant, &e);
        }
    }
}

/// `  label: text`, continuation lines indented to the text.
fn field(out: &mut String, label: &str, text: &str) {
    let indent = " ".repeat(label.len() + 4);
    out.push_str(&format!("  {label}: "));
    out.push_str(&text.replace('\n', &format!("\n{indent}")));
    out.push('\n');
}

fn compare(text: &str) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/errors.txt");
    if std::env::var_os("PROCAGE_BLESS").is_some() {
        std::fs::write(path, text).unwrap();
        return;
    }
    let golden = std::fs::read_to_string(path).unwrap_or_default();
    if golden == text {
        return;
    }
    let (g, t): (Vec<&str>, Vec<&str>) = (golden.lines().collect(), text.lines().collect());
    let at = g.iter().zip(&t).take_while(|(a, b)| a == b).count();
    let window = |lines: &[&str]| lines[at.saturating_sub(2)..(at + 3).min(lines.len())].join("\n");
    panic!(
        "error text differs from {path} at line {}:\n--- pinned\n{}\n+++ now\n{}\n\
         review the change; PROCAGE_BLESS=1 (`just bless`) rewrites the file",
        at + 1,
        window(&g),
        window(&t)
    );
}

fn reasons() -> Vec<(&'static str, Reason)> {
    variants!(Reason;
        NotAllowed => [Reason::NotAllowed],
        Address => [Reason::Address(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))],
        Unresolved => [Reason::Unresolved],
        Malformed => [Reason::Malformed("no Host header".to_string())],
        Busy => [Reason::Busy],
        Denied => [Reason::Denied],
        Unreachable => [Reason::Unreachable(std::io::ErrorKind::ConnectionRefused)],
        Undecided => [Reason::Undecided("the decider timed out".to_string())],
    )
}

#[test]
fn golden() {
    let mut g = Golden::default();
    g.all("Reason", reasons());
    for (protocol, (variant, reason)) in [Protocol::Http, Protocol::Socks5, Protocol::Transparent]
        .into_iter()
        .cycle()
        .zip(reasons())
    {
        let refusal = Refusal {
            host: "example.com".to_string(),
            port: 443,
            protocol,
            reason,
        };
        g.add("Refusal", variant, &refusal);
    }
    compare(&g.text);
}
