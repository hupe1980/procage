//! A long-running host stays bounded (macOS): the process-wide compile
//! cache keeps at most 32 profiles, a cage frees its slot profiles, and a
//! proxied cage spawns without compiling or growing. One test, so the
//! process-wide counters see no other test's work.
//!
//! `PROCAGE_SOAK=<n>` sets the number of proxied spawns (default 2,000).

#![cfg(target_os = "macos")]

use std::process::{Command, Stdio};

use procage::macos::testing;
use procage::native::{Cage, CageOptions, Grants};
use procage::policy::{AbsPath, Access, FsRule, FsTarget, Network, Policy, Port, presets};
use procage::proxy::{Allowlist, Proxy};

fn quiet(program: &str) -> Command {
    let mut c = Command::new(program);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

fn with_read(dir: &str) -> Policy {
    let mut p = presets::minimal::v3();
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Subpath(AbsPath::new(dir).unwrap()),
    ));
    p
}

#[test]
fn a_long_running_host_stays_bounded() {
    // 1. Distinct policies: the cache keeps the 32 most recent.
    for i in 0..40 {
        let cage = Cage::new(&with_read(&format!("/private/tmp/procage-soak-{i}"))).unwrap();
        assert!(cage.compiled());
    }
    assert!(
        testing::cached_profiles() <= 32,
        "{}",
        testing::cached_profiles()
    );

    // 2. Concurrent runs compile their slots once; one is detached; the
    // cage and its runs gone, so are their profiles.
    let mut p = with_read("/private/tmp/procage-soak-slots");
    p.process.fork = true;
    let live = testing::live_profiles();
    let cage = Cage::new(&p).unwrap();
    let mut runs: Vec<_> = (0..8)
        .map(|_| {
            let mut c = quiet("/bin/sleep");
            c.arg("30");
            cage.spawn(&mut c, &Grants::new()).unwrap()
        })
        .collect();
    assert_eq!(testing::slot_profiles(&cage), 7);
    let mut detached = runs.pop().unwrap().detach();
    // The detached run's slot is retired: its profile goes.
    for mut run in runs {
        run.kill_all().unwrap();
    }
    assert_eq!(testing::slot_profiles(&cage), 6);
    let _ = detached.kill();
    let _ = detached.wait();
    drop(cage);
    // The cage's own profile stays in the process-wide cache.
    assert!(
        testing::live_profiles() <= live + 1,
        "{} > {live} + 1",
        testing::live_profiles()
    );

    // 3. A proxied cage: no compile and no growth over many spawns.
    let n: usize = std::env::var("PROCAGE_SOAK")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let mut p = presets::minimal::v3();
    p.net = Network::Proxy {
        http: Some(Port::new(3128).unwrap()),
        socks: None,
    };
    let proxy = Proxy::new(Allowlist::new(["example.invalid"]).unwrap());
    let cage = Cage::with_options(&p, &CageOptions::default().with_proxy(proxy)).unwrap();
    let spawn = || {
        let mut child = cage
            .spawn(&mut quiet("/usr/bin/true"), &Grants::new())
            .unwrap();
        child.wait().unwrap();
    };
    // Warm up: allocator pools, the first thread stacks.
    for _ in 0..200 {
        spawn();
    }
    let (compiles, live, resident) = (
        testing::compiles(),
        testing::live_profiles(),
        testing::resident_bytes(),
    );
    let start = std::time::Instant::now();
    for _ in 0..n {
        spawn();
    }
    let elapsed = start.elapsed();
    let grown = testing::resident_bytes().saturating_sub(resident);
    println!(
        "soak: {n} proxied spawns in {:.1} s; compiles {}, live profiles {} -> {}, resident +{} KiB",
        elapsed.as_secs_f64(),
        testing::compiles() - compiles,
        live,
        testing::live_profiles(),
        grown / 1024
    );
    assert_eq!(testing::compiles(), compiles, "a proxied spawn compiled");
    assert_eq!(testing::live_profiles(), live);
    assert_eq!(testing::proxy_slots(&cage), (1, 0, 0));
    assert_eq!(testing::slot_profiles(&cage), 0);
    // A leak of a compiled profile per spawn would be ~9 KiB each.
    assert!(grown < 8 << 20, "resident memory grew by {grown} bytes");

    // 4. A detached proxied run: its slot keeps its listener and no thread,
    // and its compiled profile goes; a cleanly ended slot is reused.
    let threads = testing::threads();
    let sleeper = || {
        let mut c = quiet("/bin/sleep");
        c.arg("30");
        cage.spawn(&mut c, &Grants::new()).unwrap()
    };
    let mut first = sleeper();
    let second = sleeper();
    assert_eq!(testing::proxy_slots(&cage), (0, 2, 0));
    assert_eq!(testing::slot_profiles(&cage), 1);
    let mut detached = second.detach();
    assert_eq!(testing::proxy_slots(&cage), (0, 1, 1));
    assert_eq!(testing::slot_profiles(&cage), 0);
    first.kill_all().unwrap();
    drop(first);
    assert_eq!(testing::proxy_slots(&cage), (1, 0, 1));
    // An ended loop's thread may still be leaving.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while testing::threads() > threads && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        testing::threads() <= threads,
        "{} threads, {threads} before",
        testing::threads()
    );
    let _ = detached.kill();
    let _ = detached.wait();
    spawn();
    assert_eq!(testing::proxy_slots(&cage), (1, 0, 1));
}
