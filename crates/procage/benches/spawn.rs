//! Spawn benchmarks: what a caged spawn costs next to a plain one and next to
//! the tools others shell out to.
//!
//! `just bench` (`cargo bench -p procage --features proxy --bench spawn`;
//! add `-- --quick` for a short run). Each case spawns a no-op program,
//! waits for it and ends the run (`kill`); the table gives the median,
//! p90 and p99 and the median's overhead over a plain spawn. Run it outside
//! any other sandbox; numbers are only comparable on one machine.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use procage::linux::CageOptionsExt;
use procage::policy::{Policy, presets};
use procage::{Cage, CageOptions};

#[cfg(target_os = "macos")]
const TRUE: &str = "/usr/bin/true";
#[cfg(target_os = "linux")]
const TRUE: &str = "/bin/true";

fn command() -> Command {
    let mut c = Command::new(TRUE);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

struct Stats {
    median: Duration,
    p90: Duration,
    p99: Duration,
}

fn measure(iterations: usize, mut run: impl FnMut()) -> Stats {
    for _ in 0..iterations.min(20) {
        run();
    }
    let mut times: Vec<Duration> = (0..iterations)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed()
        })
        .collect();
    times.sort();
    let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
    Stats {
        median: at(0.5),
        p90: at(0.9),
        p99: at(0.99),
    }
}

/// Times only `Child::kill` of a run whose child runs `script` in `/bin/sh`,
/// once its processes had time to start.
fn measure_kill(iterations: usize, cage: &Cage, script: &str) -> Stats {
    let mut times: Vec<Duration> = (0..iterations)
        .map(|_| {
            let mut sh = Command::new("/bin/sh");
            sh.args(["-c", script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut child = cage.spawn(&mut sh).expect("spawn");
            std::thread::sleep(Duration::from_millis(30));
            let start = Instant::now();
            child.kill().expect("end the run");
            start.elapsed()
        })
        .collect();
    times.sort();
    let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
    Stats {
        median: at(0.5),
        p90: at(0.9),
        p99: at(0.99),
    }
}

/// Files in the handoff audit's tree.
const TREE_FILES: usize = 2000;

/// A tree for the handoff audit: source directories, a repository with its
/// objects, and a bare repository; [`TREE_FILES`] files in all.
fn audit_tree() -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("procage-bench-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let add = |dir: &std::path::Path, count: usize| {
        std::fs::create_dir_all(dir).expect("bench tree");
        for i in 0..count {
            std::fs::write(dir.join(format!("f{i}")), "x").expect("bench tree");
        }
        count
    };
    let mut files = 0;
    for repo in ["app/.git", "vendor/lib.git"] {
        let git = root.join(repo);
        files += add(&git.join("objects/ab"), 200);
        files += add(&git.join("refs/heads"), 5);
        files += add(&git.join("hooks"), 5);
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main").expect("bench tree");
        std::fs::write(git.join("config"), "[core]").expect("bench tree");
        files += 2;
    }
    let left = TREE_FILES - files;
    for d in 0..10 {
        add(&root.join(format!("app/src/m{d}")), left / 10);
    }
    std::fs::canonicalize(root).expect("bench tree")
}

/// One process that makes a forking cage, runs one command and exits, as a
/// command-line tool does; `cache` as its profile cache.
#[cfg(target_os = "macos")]
fn one_shot(cache: Option<&std::path::Path>) {
    let status = Command::new(std::env::current_exe().expect("own path"))
        .env(ONE_SHOT, cache.map_or("".as_ref(), |c| c.as_os_str()))
        .status()
        .expect("one-shot process");
    assert!(status.success());
}

/// Set in the processes [`one_shot`] starts: the cache directory, or empty.
#[cfg(target_os = "macos")]
const ONE_SHOT: &str = "PROCAGE_BENCH_ONE_SHOT";

#[cfg(target_os = "macos")]
fn run_one_shot(cache: &std::path::Path) {
    let mut policy = presets::minimal();
    policy.process.fork = true;
    let mut options = CageOptions::default();
    if cache.is_absolute() {
        options = options.with_profile_cache(cache);
    }
    spawn_in(&Cage::with_options(&policy, &options).expect("cage"));
}

fn spawn_in(cage: &Cage) {
    let mut child = cage.spawn(&mut command()).expect("spawn");
    child.wait().expect("wait");
    child.kill().expect("end the run");
}

/// The policy with networking through a proxy of the cage's own.
#[cfg(feature = "proxy")]
fn proxied(policy: &Policy) -> Policy {
    let mut p = policy.clone();
    let allow = procage::policy::Allowlist::new(["example.invalid"]).expect("allowlist");
    p.net = procage::policy::Network::Proxy(allow);
    p
}

fn host() -> String {
    let os = |args: &[&str]| {
        Command::new(args[0])
            .args(&args[1..])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    if cfg!(target_os = "macos") {
        format!(
            "{} | macOS {} ({}) | {}",
            os(&["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]),
            os(&["/usr/bin/sw_vers", "-productVersion"]),
            os(&["/usr/bin/sw_vers", "-buildVersion"]),
            std::env::consts::ARCH
        )
    } else {
        format!(
            "{} | Linux {} | {}",
            std::fs::read_to_string("/proc/cpuinfo")
                .ok()
                .and_then(|c| c
                    .lines()
                    .find(|l| l.starts_with("model name") || l.starts_with("CPU part"))
                    .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string()))
                .unwrap_or_default(),
            os(&["uname", "-r"]),
            std::env::consts::ARCH
        )
    }
}

fn main() {
    #[cfg(target_os = "macos")]
    if let Some(cache) = std::env::var_os(ONE_SHOT) {
        run_one_shot(cache.as_ref());
        return;
    }
    let quick = std::env::args().any(|a| a == "--quick");
    let n = if quick { 30 } else { 300 };
    #[cfg(target_os = "macos")]
    if procage::macos::is_sandboxed().unwrap_or(false) {
        eprintln!("refusing to measure inside another sandbox: run from a plain terminal");
        std::process::exit(2);
    }
    let policy: Policy = presets::minimal();
    let mut rows: Vec<(String, Stats)> = Vec::new();
    rows.push((
        "plain spawn".into(),
        measure(n, || {
            command().status().expect("plain");
        }),
    ));
    #[cfg(target_os = "linux")]
    let tiers: Vec<procage::policy::Tier> = match procage::linux::probe().tier {
        Some(procage::policy::Tier::T1) => {
            vec![procage::policy::Tier::T1, procage::policy::Tier::T2]
        }
        Some(t) => vec![t],
        None => vec![],
    };
    #[cfg(target_os = "macos")]
    let tiers: Vec<()> = vec![()];
    let tree = audit_tree();
    for tier in tiers {
        #[cfg(target_os = "linux")]
        let (label, options) = (format!(" ({tier})"), CageOptions::default().with_tier(tier));
        #[cfg(target_os = "macos")]
        let (label, options) = {
            let () = tier;
            (String::new(), CageOptions::default())
        };
        let cage = Cage::with_options(&policy, &options).expect("cage");
        rows.push((
            format!("procage, cached cage{label}"),
            measure(n, || spawn_in(&cage)),
        ));
        rows.push((
            format!("procage, cached cage, output{label}"),
            measure(n, || {
                cage.output(&mut command()).expect("output");
            }),
        ));
        // `Exec::Never`: on Linux every spawn installs the filter with a
        // listener and its supervisor answers the run's exec.
        let mut never = policy.clone();
        never.process.exec = procage::policy::Exec::Never;
        let never = Cage::with_options(&never, &options).expect("cage, exec never");
        rows.push((
            format!("procage, cached cage, exec never{label}"),
            measure(n, || spawn_in(&never)),
        ));
        // `Signals::SameUser` (Linux T1): no PID namespace, one fork less.
        #[cfg(target_os = "linux")]
        if tier == procage::policy::Tier::T1 {
            let mut same = policy.clone();
            same.process.signals = procage::policy::Signals::SameUser;
            let same = Cage::with_options(&same, &options).expect("cage, same user");
            rows.push((
                format!("procage, cached cage, no PID namespace{label}"),
                measure(n, || spawn_in(&same)),
            ));
        }
        // A memory limit for the run (Linux): a cgroup per spawn. It needs a
        // delegated one: `just linux-cgroup cargo bench -p procage --bench spawn`.
        #[cfg(target_os = "linux")]
        if let Some(dir) = std::env::var_os("PROCAGE_TEST_CGROUP") {
            let mut limited = policy.clone();
            limited.limits.run_memory_bytes = Some(256 << 20);
            let limited = Cage::with_options(&limited, &options.clone().with_cgroup(dir))
                .expect("cage, run memory limit");
            rows.push((
                format!("procage, cached cage, run memory limit{label}"),
                measure(n, || spawn_in(&limited)),
            ));
        }
        // A syscall allowlist (Linux): a larger filter per spawn.
        #[cfg(target_os = "linux")]
        {
            let mut listed = policy.clone();
            listed.linux = Some(
                procage::policy::linux::Layer::default()
                    .with_syscalls_allow(procage::policy::linux::SyscallSet::startup()),
            );
            let listed = Cage::with_options(&listed, &options).expect("cage, allowlist");
            rows.push((
                format!("procage, cached cage, @startup allowlist{label}"),
                measure(n, || spawn_in(&listed)),
            ));
        }
        let unchecked = Cage::with_options(
            &policy,
            &options.clone().with_link_audit(procage::LinkAudit::Off),
        )
        .expect("cage");
        rows.push((
            format!("procage, cached cage, link check off{label}"),
            measure(n, || spawn_in(&unchecked)),
        ));
        // A policy no earlier spawn had: the profile is compiled (macOS) or
        // the plan lowered anew for every spawn.
        let mut fresh = 0u64;
        rows.push((
            format!("procage, new policy per spawn{label}"),
            measure(n / 3, || {
                fresh += 1;
                let mut p = policy.clone();
                let dir = std::env::temp_dir()
                    .join(format!("procage-bench-{}-{fresh}", std::process::id()));
                std::fs::create_dir_all(&dir).expect("bench directory");
                p.fs.push(procage::policy::FsRule::new(
                    procage::policy::Access::Read,
                    procage::policy::FsTarget::Subpath(
                        procage::policy::AbsPath::new(dir.to_str().unwrap()).unwrap(),
                    ),
                ));
                let cage = Cage::with_options(&p, &options).expect("cage");
                spawn_in(&cage);
                let _ = std::fs::remove_dir(&dir);
            }),
        ));
        // Ending a forking run: the child, its group and descendants, then
        // the search for every process that carries the run's marker.
        let mut forking = policy.clone();
        forking.process.fork = true;
        let forking = Cage::with_options(&forking, &options).expect("cage, forking");
        rows.push((
            format!("end a run: idle child{label}"),
            measure_kill(n / 3, &forking, "exec sleep 30"),
        ));
        rows.push((
            format!("end a run: ten descendants{label}"),
            measure_kill(
                n / 3,
                &forking,
                "for i in 1 2 3 4 5 6 7 8 9 10; do sleep 30 & done; wait",
            ),
        ));
        let reporting = Cage::with_options(&policy, &options.clone().with_violations())
            .expect("cage with reporting");
        rows.push((
            format!("procage, with violation reporting{label}"),
            measure(n, || spawn_in(&reporting)),
        ));
        // A proxy of the cage's own (Linux: tier T1 only).
        #[cfg(feature = "proxy")]
        {
            #[cfg(target_os = "linux")]
            let t1 = tier == procage::policy::Tier::T1;
            #[cfg(target_os = "macos")]
            let t1 = true;
            if t1 {
                let p = proxied(&policy);
                let cage = Cage::with_options(&p, &options).expect("proxied cage");
                rows.push((
                    format!("procage, with a proxy{label}"),
                    measure(n, || spawn_in(&cage)),
                ));
            }
        }
        // The handoff audit walks the writable tree before and after each
        // run. The class is waived because tier T2 refuses a writable tree
        // otherwise; the walk is the same.
        let mut audited = policy.clone();
        audited.fs.push(procage::policy::FsRule::new(
            procage::policy::Access::Write,
            procage::policy::FsTarget::Subpath(
                procage::policy::AbsPath::new(tree.to_str().unwrap()).unwrap(),
            ),
        ));
        audited
            .waive
            .insert(procage::policy::HardDenyClass::TrustHandoff);
        let audited = Cage::with_options(&audited, &options.clone().with_handoff_audit())
            .expect("cage with the handoff audit");
        rows.push((
            format!("procage, handoff audit, {TREE_FILES} files{label}"),
            measure(n / 3, || {
                let mut child = audited.spawn(&mut command()).expect("spawn");
                child.wait().expect("wait");
                assert!(child.audit().expect("audit").handoff_complete);
            }),
        ));
    }
    let _ = std::fs::remove_dir_all(&tree);
    #[cfg(target_os = "macos")]
    {
        rows.push(("one-shot process".into(), measure(n / 3, || one_shot(None))));
        let cache =
            std::env::temp_dir().join(format!("procage-bench-cache-{}", std::process::id()));
        rows.push((
            "one-shot process, profile cache".into(),
            measure(n / 3, || one_shot(Some(&cache))),
        ));
        let _ = std::fs::remove_dir_all(&cache);
        let cage = Cage::new(&policy).expect("cage");
        let profile = procage::macos::CageExt::plan(&cage).profile.clone();
        rows.push((
            "sandbox-exec -p (same profile)".into(),
            measure(n, || {
                Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &profile, TRUE])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .expect("sandbox-exec");
            }),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let bwrap = ["/usr/bin/bwrap", "/bin/bwrap"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists());
        match bwrap {
            Some(bwrap) => {
                let ok = Command::new(bwrap)
                    .args(["--ro-bind", "/", "/", "--unshare-all", TRUE])
                    .status()
                    .is_ok_and(|s| s.success());
                if ok {
                    rows.push((
                        "bwrap --ro-bind / / --unshare-all".into(),
                        measure(n, || {
                            Command::new(bwrap)
                                .args(["--ro-bind", "/", "/", "--unshare-all", TRUE])
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status()
                                .expect("bwrap");
                        }),
                    ));
                } else {
                    println!("bwrap cannot run here (no user namespaces): skipped");
                }
            }
            None => println!("bwrap is not installed: skipped"),
        }
    }
    let plain = rows[0].1.median;
    let explain = explain_time(n);
    #[cfg(all(feature = "proxy", target_os = "macos"))]
    let first = first_connection(&policy, n / 3);
    println!("{}", host());
    println!(
        "{n} iterations per case{}",
        if quick { " (quick)" } else { "" }
    );
    println!("| case | median | p90 | p99 | overhead (median) |");
    println!("|---|---|---|---|---|");
    for (name, s) in &rows {
        let overhead = s.median.saturating_sub(plain);
        println!(
            "| {name} | {:.3} ms | {:.3} ms | {:.3} ms | {:.3} ms |",
            s.median.as_secs_f64() * 1e3,
            s.p90.as_secs_f64() * 1e3,
            s.p99.as_secs_f64() * 1e3,
            overhead.as_secs_f64() * 1e3
        );
    }
    println!(
        "explain, agent_workspace, a 4,000-byte path: {:.3} ms per question (median)",
        explain.as_secs_f64() * 1e3
    );
    #[cfg(all(feature = "proxy", target_os = "macos"))]
    println!(
        "proxy, a run's first connection answered (refused host): {:.3} ms (median)",
        first.as_secs_f64() * 1e3
    );
}

/// How long a run's first proxied connection takes to be answered: from
/// the connect to the proxy's refusal of a host that is not allowed, on a
/// run just spawned (macOS: the caller can reach the run's listener).
#[cfg(all(feature = "proxy", target_os = "macos"))]
fn first_connection(policy: &Policy, n: usize) -> Duration {
    use std::io::{Read, Write};
    let p = proxied(policy);
    let cage = Cage::with_options(&p, &CageOptions::default()).expect("cage");
    let mut times: Vec<Duration> = (0..n + 10)
        .map(|_| {
            let mut sleeper = Command::new("/bin/sleep");
            sleeper.arg("5").stdin(Stdio::null());
            let mut child = cage.spawn(&mut sleeper).expect("spawn");
            let addr = sleeper
                .get_envs()
                .find(|(k, _)| *k == "HTTPS_PROXY")
                .and_then(|(_, v)| v?.to_str())
                .expect("proxy variable")
                .trim_start_matches("http://")
                .to_string();
            let start = Instant::now();
            let mut s = std::net::TcpStream::connect(&addr).expect("connect");
            s.write_all(b"CONNECT denied.invalid:443 HTTP/1.1\r\n\r\n")
                .expect("request");
            let mut reply = [0u8; 12];
            s.read_exact(&mut reply).expect("reply");
            let took = start.elapsed();
            child.kill().expect("end the run");
            took
        })
        .skip(10)
        .collect();
    times.sort();
    times[times.len() / 2]
}

/// The time `Explainer::explain` takes for the longest path a question
/// can have, on the largest preset without a network.
fn explain_time(n: usize) -> Duration {
    use procage::policy::explain::{Context, Explainer, Op, Question};
    #[cfg(target_os = "macos")]
    let target = procage::policy::Target::MacOs;
    #[cfg(target_os = "linux")]
    let target = procage::policy::Target::Linux {
        tier: procage::policy::Tier::T1,
        landlock_abi: 6,
    };
    let root = procage::policy::AbsPath::new("/work").unwrap();
    let policy = presets::agent_workspace(&root);
    let options = procage::policy::LowerOptions::default().accept_spawn_snapshot();
    let ex = Explainer::new(&policy, target, &options).expect("explainer");
    let path = format!(
        "/work{}",
        "/abcdefghijklmnopqrstuvwxyz0123456789".repeat(110)
    );
    let question = Question::new(Op::Write, path);
    let context = Context::default();
    measure(n, || {
        ex.explain(&question, &context).expect("answer");
    })
    .median
}
