//! Egress through an allowlist: a run reaches the hosts its policy names,
//! through a proxy of its own, and nothing else. Needs the network and
//! `curl`; on Linux it needs tier T1 (user namespaces). Plain HTTP keeps
//! the example independent of the host's TLS trust settings.
//!
//! ```text
//! cargo run --example proxy_fetch
//! ```

use std::process::Command;

use procage::policy::{AbsPath, Allowlist, Network, presets};
use procage::{Cage, CageOptions, ViolationKind};

fn main() {
    if let Err(e) = run() {
        eprintln!("proxy_fetch: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = AbsPath::try_from(std::fs::canonicalize(std::env::temp_dir())?)?;
    let mut policy = presets::agent_readonly::v4(&workspace);
    policy.net = Network::Proxy(Allowlist::new(["example.com"])?);
    let cage = Cage::with_options(&policy, &CageOptions::default().with_violations())?;
    for url in ["http://example.com", "http://example.org"] {
        // curl reads the proxy variables the cage sets on the command.
        let out = cage.output(Command::new("curl").args([
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            url,
        ]))?;
        println!(
            "{url}: HTTP {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        for v in out
            .violations
            .iter()
            .filter(|v| v.kind == ViolationKind::Connect)
        {
            println!("  {v}");
        }
    }
    Ok(())
}
