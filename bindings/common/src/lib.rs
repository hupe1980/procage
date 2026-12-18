//! What the Python and Node.js bindings of procage share.
//!
//! procage's values as plain data (JSON values with one-word keys, the same
//! in both languages), the gap and relaxation tables, and the two policy
//! changes the bindings offer. No policy semantics live here: every answer
//! is procage's, converted; every refusal names what the caller gave.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use procage::policy::explain::{
    Answer, Change, Decider, Decision, Diff, DiffEntry, Direction, Op, PathSet,
};
use procage::policy::{
    self as pp, Allowlist, CapabilityGap, Construct, GapKind, HardDenyClass, LowerError,
    LowerOptions, Network, Relax, Relaxation, Target, Tier, Tty,
};
use procage::{DeniedBy, Violation, ViolationKind};
use serde_json::{Value, json};

/// How the options that accept a gap are spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spelling {
    /// `Cage(..., accept_spawn_snapshot=True)`.
    Python,
    /// `new Cage(policy, { acceptSpawnSnapshot: true })`.
    JavaScript,
}

/// The cage options that would accept `gap`: the spawn snapshot, a named
/// relaxation, or, for every approximation, the construct by name.
/// Nothing is accepted unless the caller passes it.
pub fn gap_accepts(gap: &CapabilityGap, spelling: Spelling) -> Vec<String> {
    let construct = gap.construct;
    let py = spelling == Spelling::Python;
    let mut out = Vec::new();
    if Construct::SPAWN_SNAPSHOT.contains(&construct) {
        out.push(if py {
            "accept_spawn_snapshot=True".to_string()
        } else {
            "acceptSpawnSnapshot: true".to_string()
        });
    }
    let named = [
        (Relaxation::LeaveOutProtect, "leave-out-protect".to_string()),
        (Relaxation::LeaveOutHide, "leave-out-hide".to_string()),
        (Relaxation::NoUnixSockets, "no-unix-sockets".to_string()),
        (Relaxation::SignalsSameUser, "signals-same-user".to_string()),
        (Relaxation::NoLoopback, "no-loopback".to_string()),
    ]
    .into_iter()
    .chain(
        HardDenyClass::ALL
            .iter()
            .filter(|c| **c != HardDenyClass::Secrets)
            .map(|c| (Relaxation::Waive(*c), format!("waive:{c}"))),
    );
    for (relaxation, name) in named {
        if relaxation.answers(construct) {
            out.push(if py {
                format!("relax=[\"{name}\"]")
            } else {
                format!("relax: [\"{name}\"]")
            });
        }
    }
    // Every approximation can be accepted by name (`LowerOptions::allow`).
    if gap.kind == GapKind::Approximation {
        out.push(if py {
            format!("allow=[\"{}\"]", construct.as_str())
        } else {
            format!("allow: [\"{}\"]", construct.as_str())
        });
    }
    out
}

/// The gaps as data: `construct`, `target`, `kind`, `subject` and
/// `accept`, the options that would accept each.
pub fn gaps(found: &[CapabilityGap], spelling: Spelling) -> Value {
    Value::Array(
        found
            .iter()
            .map(|g| {
                json!({
                    "construct": g.construct.as_str(),
                    "target": g.target.to_string(),
                    "kind": format!("{:?}", g.kind).to_lowercase(),
                    "subject": g.subject,
                    "accept": gap_accepts(g, spelling),
                })
            })
            .collect(),
    )
}

/// The named relaxations `Cage::fit` accepts: `leave-out-protect`,
/// `leave-out-hide`, `no-unix-sockets`, `signals-same-user`,
/// `no-loopback`, `waive:<class>`.
pub fn relax(names: &[String]) -> Result<Relax, String> {
    let mut out = Relax::new();
    for name in names {
        out = match name.as_str() {
            "leave-out-protect" => out.leave_out_protect(),
            "leave-out-hide" => out.leave_out_hide(),
            "no-unix-sockets" => out.no_unix_sockets(),
            "signals-same-user" => out.signals_same_user(),
            "no-loopback" => out.no_loopback(),
            other => match other.strip_prefix("waive:") {
                Some(class) => out.waive(
                    class
                        .parse::<HardDenyClass>()
                        .map_err(|_| format!("no hard-deny class {class}"))?,
                ),
                None => return Err(format!("no relaxation {other}")),
            },
        };
    }
    Ok(out)
}

/// The lowering options of a cage: the spawn snapshot accepted or not,
/// and the constructs named in `allow` accepted as approximated.
pub fn lower_options(
    accept_spawn_snapshot: bool,
    allow: &[String],
) -> Result<LowerOptions, String> {
    let mut lower = if accept_spawn_snapshot {
        LowerOptions::default().accept_spawn_snapshot()
    } else {
        LowerOptions::default()
    };
    for name in allow {
        let construct = Construct::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == name)
            .ok_or_else(|| format!("no construct {name}"))?;
        lower = lower.allow(construct);
    }
    Ok(lower)
}

/// The network setting's name, for refusals.
fn network_name(net: &Network) -> String {
    match net {
        Network::None => "none".into(),
        Network::Loopback(_) => "loopback".into(),
        Network::Proxy(allow) => format!("proxy (allowlist {allow})"),
        Network::Ip => "ip".into(),
        Network::All => "all".into(),
        _ => "a network setting this version does not know".into(),
    }
}

/// `policy` with its network through the run's proxy to `hosts` only.
/// Only a policy whose network is off takes an allowlist: any other
/// network, an allowlist included, is refused by name, never merged or
/// replaced.
pub fn with_proxy(policy: &pp::Policy, hosts: &[String]) -> Result<pp::Policy, String> {
    if policy.net != Network::None {
        return Err(format!(
            "with_proxy applies only to a policy whose network is none; this policy's network is {}",
            network_name(&policy.net)
        ));
    }
    let allow = Allowlist::new(hosts).map_err(|e| e.to_string())?;
    let mut out = policy.clone();
    out.net = Network::Proxy(allow);
    Ok(out)
}

/// `policy` whose runs get a pseudo-terminal of their own. Only a policy
/// without a terminal takes it; one that inherits the caller's is refused.
pub fn with_new_pty(policy: &pp::Policy) -> Result<pp::Policy, String> {
    match policy.tty {
        Tty::None => {
            let mut out = policy.clone();
            out.tty = Tty::NewPty;
            Ok(out)
        }
        Tty::NewPty => Err("the policy already has a new terminal".into()),
        _ => Err("with_new_pty applies only to a policy without a terminal; \
             this policy inherits the caller's"
            .into()),
    }
}

/// Whether `policy` gives its runs a terminal of their own.
pub fn has_new_pty(policy: &pp::Policy) -> bool {
    policy.tty == Tty::NewPty
}

/// A violation as plain fields; `denied_by` is the rule kind's code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViolationData {
    /// The denied process (0 for the run's proxy).
    pub pid: u32,
    /// Its name.
    pub process: String,
    /// The operation as the OS names it.
    pub operation: String,
    /// `read`, `write`, `exec`, `connect`, `signal` or `other`.
    pub kind: String,
    /// What it aimed at.
    pub target: Option<String>,
    /// The rule kind's code (see [`denied_by_code`]).
    pub denied_by: String,
    /// How often.
    pub repeats: u32,
    /// The whole report as a sentence.
    pub message: String,
}

/// The code of a rule kind: `not-granted`, `hard-deny:<class>`, `protect`,
/// `hide`, `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist`,
/// `unknown:<code>`.
pub fn denied_by_code(d: &DeniedBy) -> String {
    match d {
        DeniedBy::NotGranted => "not-granted".into(),
        DeniedBy::HardDeny(class) => format!("hard-deny:{class}"),
        DeniedBy::Protect => "protect".into(),
        DeniedBy::Hide => "hide".into(),
        DeniedBy::Layer => "layer".into(),
        DeniedBy::Lifetime => "lifetime".into(),
        DeniedBy::OlderKernel => "older-kernel".into(),
        DeniedBy::Exec => "exec".into(),
        DeniedBy::Allowlist => "allowlist".into(),
        DeniedBy::Unknown(code) => format!("unknown:{code}"),
        _ => "unknown:".into(),
    }
}

/// The rule kind a code names.
pub fn denied_by_from(code: &str) -> Result<DeniedBy, String> {
    Ok(match code {
        "not-granted" => DeniedBy::NotGranted,
        "protect" => DeniedBy::Protect,
        "hide" => DeniedBy::Hide,
        "layer" => DeniedBy::Layer,
        "lifetime" => DeniedBy::Lifetime,
        "older-kernel" => DeniedBy::OlderKernel,
        "exec" => DeniedBy::Exec,
        "allowlist" => DeniedBy::Allowlist,
        other => {
            if let Some(class) = other.strip_prefix("hard-deny:") {
                DeniedBy::HardDeny(
                    class
                        .parse()
                        .map_err(|_| format!("no hard-deny class {class}"))?,
                )
            } else if let Some(code) = other.strip_prefix("unknown:") {
                DeniedBy::Unknown(code.to_string())
            } else {
                return Err(format!("no rule kind {other}"));
            }
        }
    })
}

/// The kind a name gives: an unknown name is `other`, as the set is open.
pub fn kind_from(name: &str) -> ViolationKind {
    match name {
        "read" => ViolationKind::Read,
        "write" => ViolationKind::Write,
        "exec" => ViolationKind::Exec,
        "connect" => ViolationKind::Connect,
        "signal" => ViolationKind::Signal,
        _ => ViolationKind::Other,
    }
}

/// `v` as plain fields.
pub fn violation(v: &Violation) -> ViolationData {
    ViolationData {
        pid: v.pid,
        process: v.process.clone(),
        operation: v.operation.clone(),
        kind: v.kind.as_str().into(),
        target: v.target.clone(),
        denied_by: denied_by_code(&v.denied_by),
        repeats: v.repeats,
        message: v.to_string(),
    }
}

/// `v` as data with one key per field (`denied_by` in snake case).
pub fn violation_json(v: &Violation) -> Value {
    let d = violation(v);
    json!({
        "pid": d.pid,
        "process": d.process,
        "operation": d.operation,
        "kind": d.kind,
        "target": d.target,
        "denied_by": d.denied_by,
        "repeats": d.repeats,
        "message": d.message,
    })
}

/// A violation from its data, as a stored or hand-built one: `kind`,
/// `target` and `denied_by` decide; the other fields are kept when given.
pub fn violation_from(
    kind: &str,
    target: Option<String>,
    denied_by: &str,
    pid: Option<u32>,
    process: Option<String>,
    operation: Option<String>,
) -> Result<Violation, String> {
    let mut v = Violation::new(kind_from(kind), target, denied_by_from(denied_by)?);
    if let Some(pid) = pid {
        v.pid = pid;
    }
    if let Some(process) = process {
        v.process = process;
    }
    v.operation = operation.unwrap_or_else(|| kind.to_string());
    Ok(v)
}

/// `read`, `write` or `exec`.
pub fn op(name: &str) -> Result<Op, String> {
    match name {
        "read" => Ok(Op::Read),
        "write" => Ok(Op::Write),
        "exec" => Ok(Op::Exec),
        other => Err(format!(
            "op must be \"read\", \"write\" or \"exec\", not {other:?}"
        )),
    }
}

fn op_name(op: &Op) -> String {
    op.to_string()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn rule(r: &pp::FsRule) -> Value {
    serde_json::to_value(r).unwrap_or(Value::Null)
}

fn decider(d: &Decider) -> Value {
    match d {
        Decider::Rule(r) => json!({ "kind": "rule", "rule": rule(r) }),
        Decider::Grant(name) => json!({ "kind": "grant", "name": name.as_str() }),
        Decider::HardDeny(class) => json!({ "kind": "hard-deny", "class": class.to_string() }),
        Decider::Base(base) => {
            json!({ "kind": "base", "base": serde_json::to_value(base).unwrap_or(Value::Null) })
        }
        Decider::Setting(name) => json!({ "kind": "setting", "name": name }),
        Decider::Layer => json!({ "kind": "layer" }),
        Decider::Unhandled => json!({ "kind": "unhandled" }),
        Decider::Default => json!({ "kind": "default" }),
        _ => Value::Null,
    }
}

fn path_set(p: &PathSet) -> Value {
    match p {
        PathSet::Every => json!({ "kind": "every" }),
        PathSet::Literal(v) => json!({ "kind": "literal", "path": lossy(v) }),
        PathSet::Subpath(v) => json!({ "kind": "subpath", "path": lossy(v) }),
        PathSet::Ancestors(v) => json!({ "kind": "ancestors", "path": lossy(v) }),
        PathSet::Regex(r) => json!({ "kind": "regex", "regex": r }),
        PathSet::Grant(name) => json!({ "kind": "grant", "name": name.as_str() }),
        PathSet::Class(class) => json!({ "kind": "class", "class": class.to_string() }),
        PathSet::Glob(g) => json!({ "kind": "glob", "glob": g.to_string() }),
        PathSet::Other(text) => json!({ "kind": "other", "text": text }),
        _ => json!({ "kind": "other", "text": format!("{p:?}") }),
    }
}

/// The name of a target: `macos`, `linux-t1` or `linux-t2`.
pub fn target_name(t: &Target) -> String {
    match t {
        Target::MacOs => "macos".into(),
        Target::Linux { tier, .. } => format!("linux-{}", tier.to_string().to_lowercase()),
        other => other.to_string(),
    }
}

fn entry(e: &DiffEntry) -> Value {
    json!({
        "target": target_name(&e.target),
        "direction": match e.direction {
            Direction::Loosens => "loosens",
            Direction::Tightens => "tightens",
        },
        "ops": e.ops.iter().map(op_name).collect::<Vec<_>>(),
        "paths": path_set(&e.paths),
        "by": decider(&e.by),
    })
}

/// A diff as data: `entries` and `settings`.
pub fn diff(d: &Diff) -> Value {
    json!({
        "entries": d.entries.iter().map(entry).collect::<Vec<_>>(),
        "settings": d.settings.iter().map(|(t, name)| json!({ "target": target_name(t), "name": name })).collect::<Vec<_>>(),
    })
}

/// An explain answer as data: `decision`, `by`, `caveat`, `remedy`.
pub fn answer(a: &Answer) -> Value {
    let decision = match a.decision {
        Decision::Allowed => "allowed",
        Decision::Denied => "denied",
        _ => "not-modelled",
    };
    let remedy = a.remedy.as_ref().map(|r| {
        json!({
            "changes": r.changes.iter().map(|c| match c {
                Change::Add(x) => json!({ "add": rule(x) }),
                Change::Remove(x) => json!({ "remove": rule(x) }),
                Change::Waive(class) => json!({ "waive": class.to_string() }),
                other => json!({ "other": format!("{other:?}") }),
            }).collect::<Vec<_>>(),
            "accept": r.accept.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            "diff": diff(&r.diff),
        })
    });
    json!({
        "decision": decision,
        "by": decider(&a.by),
        "caveat": a.caveat,
        "remedy": remedy,
    })
}

/// The target this host's cages are lowered for: macOS, or on Linux the
/// strongest tier the probe finds with the Landlock ABI procage uses.
#[cfg(target_os = "macos")]
pub fn host_target() -> Result<Target, String> {
    Ok(Target::MacOs)
}

/// The target this host's cages are lowered for: macOS, or on Linux the
/// strongest tier the probe finds with the Landlock ABI procage uses.
#[cfg(target_os = "linux")]
pub fn host_target() -> Result<Target, String> {
    let probe = procage::linux::probe();
    let tier = probe
        .tier
        .ok_or_else(|| "this host offers no Linux tier".to_string())?;
    Ok(Target::Linux {
        tier,
        landlock_abi: linux_abi(),
    })
}

/// The Landlock ABI a Linux target is lowered for: the host's, capped at
/// what procage uses, on Linux; the newest known elsewhere.
fn linux_abi() -> u8 {
    #[cfg(target_os = "linux")]
    {
        procage::linux::probe()
            .landlock_abi
            .min(procage::linux::BACKEND_MAX_ABI)
    }
    #[cfg(not(target_os = "linux"))]
    {
        pp::linux::NEWEST_KNOWN_ABI
    }
}

/// The targets named (`macos`, `linux-t1`, `linux-t2`), or this host's.
pub fn targets(names: Option<&[String]>) -> Result<Vec<Target>, String> {
    let Some(names) = names else {
        return Ok(vec![host_target()?]);
    };
    if names.is_empty() {
        return Err("targets is empty".into());
    }
    names
        .iter()
        .map(|name| match name.as_str() {
            "macos" => Ok(Target::MacOs),
            "linux-t1" => Ok(Target::Linux {
                tier: Tier::T1,
                landlock_abi: linux_abi(),
            }),
            "linux-t2" => Ok(Target::Linux {
                tier: Tier::T2,
                landlock_abi: linux_abi(),
            }),
            other => Err(format!(
                "a target is \"macos\", \"linux-t1\" or \"linux-t2\", not {other:?}"
            )),
        })
        .collect()
}

/// What `b` allows or denies that `a` does not, on each of `targets`,
/// lowered with `options` (a cage's lowering options) and each policy's
/// own `accept`.
pub fn policy_diff(
    a: &pp::Policy,
    b: &pp::Policy,
    targets: &[Target],
    options: &LowerOptions,
) -> Result<Value, LowerError> {
    pp::explain::diff(a, b, targets, options).map(|d| diff(&d))
}

/// What one wait on a run's violation stream gave.
#[derive(Debug)]
pub enum Next {
    /// The next violation.
    Item(Violation),
    /// None within the time given; the stream goes on.
    Wait,
    /// The stream has ended.
    End,
}

/// Runs `f` where a caged child may be spawned, and returns its result.
///
/// On Linux a caged child gets `SIGKILL` when the *thread* that spawned
/// it exits (the parent-death signal is per thread), so a binding that
/// spawns from a short-lived thread (Node.js's own threads, a Python
/// `threading.Thread`) would lose the run with the thread. There `f` runs
/// on one process-wide thread that never exits; elsewhere it runs here.
/// A panic in `f` is resumed in the caller.
pub fn on_spawner<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    if !cfg!(target_os = "linux") {
        return f();
    }
    type Job = Box<dyn FnOnce() + Send>;
    static SPAWNER: std::sync::OnceLock<std::sync::mpsc::Sender<Job>> = std::sync::OnceLock::new();
    let spawner = SPAWNER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("procage-spawner".into())
            .spawn(move || {
                for job in rx {
                    job();
                }
            })
            .expect("the spawner thread starts");
        tx
    });
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let job: Job = Box::new(move || {
        let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
    });
    spawner.send(job).expect("the spawner thread never exits");
    match rx.recv().expect("the spawner thread answers every job") {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// The next violation from procage's live receiver within `limit`. The
/// receiver ends when the run's record completes; procage completes it
/// when asked for the record after the child's exit, so `step` is called
/// between waits: it returns `None` once the run is closed, `Some(true)`
/// once the child has exited and it asked for the record (which waits at
/// most a second for the denials reported before the exit), `Some(false)`
/// while the child runs. After that, what the receiver still holds is
/// drained and the stream ends.
pub fn next_violation(
    rx: &std::sync::mpsc::Receiver<Violation>,
    completed: &mut bool,
    limit: std::time::Duration,
    mut step: impl FnMut() -> Option<bool>,
) -> Next {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(v) => return Next::Item(v),
            Err(RecvTimeoutError::Disconnected) => return Next::End,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if *completed {
            return match rx.try_recv() {
                Ok(v) => Next::Item(v),
                Err(_) => Next::End,
            };
        }
        match step() {
            None => return Next::End,
            Some(true) => *completed = true,
            Some(false) => {}
        }
        if left.is_zero() && !*completed {
            return Next::Wait;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage::policy::presets;

    #[test]
    fn the_spawner_returns_results_and_resumes_panics() {
        assert_eq!(on_spawner(|| 6 * 7), 42);
        let caught = std::panic::catch_unwind(|| on_spawner(|| panic!("boom")));
        assert!(caught.is_err());
        // The spawner survives a panicking job.
        let here = std::thread::current().id();
        let there = on_spawner(move || std::thread::current().id() != here);
        assert_eq!(there, cfg!(target_os = "linux"));
    }

    fn ws() -> pp::AbsPath {
        pp::AbsPath::new("/work").unwrap()
    }

    #[test]
    fn every_rule_kind_reads_back_from_its_code() {
        let kinds = [
            DeniedBy::NotGranted,
            DeniedBy::HardDeny(HardDenyClass::Secrets),
            DeniedBy::HardDeny(HardDenyClass::TrustHandoff),
            DeniedBy::Protect,
            DeniedBy::Hide,
            DeniedBy::Layer,
            DeniedBy::Lifetime,
            DeniedBy::OlderKernel,
            DeniedBy::Exec,
            DeniedBy::Allowlist,
            DeniedBy::Unknown("x9".into()),
        ];
        for d in kinds {
            let code = denied_by_code(&d);
            assert_eq!(denied_by_from(&code).unwrap(), d, "{code}");
        }
        assert!(denied_by_from("not a code").is_err());
        assert!(denied_by_from("hard-deny:nope").is_err());
    }

    #[test]
    fn a_violation_round_trips_as_data() {
        let v = violation_from(
            "write",
            Some("/work/out".into()),
            "not-granted",
            Some(7),
            Some("sh".into()),
            Some("file-write-create".into()),
        )
        .unwrap();
        let d = violation(&v);
        assert_eq!(
            (d.kind.as_str(), d.denied_by.as_str(), d.pid),
            ("write", "not-granted", 7)
        );
        assert_eq!(kind_from("something new"), ViolationKind::Other);
    }

    #[test]
    fn with_proxy_applies_only_to_a_policy_without_network() {
        let p = presets::agent_workspace::v4(&ws());
        let q = with_proxy(&p, &["crates.io".into()]).unwrap();
        assert!(matches!(q.net, Network::Proxy(_)));
        assert_eq!(p.net, Network::None);
        let again = with_proxy(&q, &["pypi.org".into()]).unwrap_err();
        assert!(again.contains("crates.io"), "{again}");
        for (net, name) in [
            (Network::Ip, "ip"),
            (Network::All, "all"),
            (Network::Loopback(pp::Ports::Any), "loopback"),
        ] {
            let mut r = p.clone();
            r.net = net;
            assert!(
                with_proxy(&r, &["crates.io".into()])
                    .unwrap_err()
                    .contains(name)
            );
        }
        for bad in [vec![], vec!["*".to_string()], vec!["*.com".to_string()]] {
            assert!(with_proxy(&p, &bad).is_err(), "{bad:?}");
        }
        assert!(
            with_proxy(&p, &["*.com".into()])
                .unwrap_err()
                .contains("*.com")
        );
    }

    #[test]
    fn with_new_pty_applies_only_to_a_policy_without_a_terminal() {
        let p = presets::minimal::v4();
        let q = with_new_pty(&p).unwrap();
        assert!(has_new_pty(&q) && !has_new_pty(&p));
        assert!(with_new_pty(&q).is_err());
        let mut inherit = p.clone();
        inherit.tty = Tty::Inherit;
        assert!(with_new_pty(&inherit).unwrap_err().contains("inherits"));
    }

    #[test]
    fn gaps_name_their_accepting_options_in_each_spelling() {
        let gap = |construct, kind| CapabilityGap {
            construct,
            target: Target::Linux {
                tier: Tier::T1,
                landlock_abi: 8,
            },
            kind,
            subject: None,
        };
        let exec = gap(Construct::ExecProgram, GapKind::Approximation);
        assert_eq!(
            gap_accepts(&exec, Spelling::Python),
            ["allow=[\"exec-program\"]"]
        );
        assert_eq!(
            gap_accepts(&exec, Spelling::JavaScript),
            ["allow: [\"exec-program\"]"]
        );
        // Any approximation, by name; nothing accepts what a target cannot express.
        let literal = gap(Construct::FsLiteral, GapKind::Approximation);
        assert_eq!(
            gap_accepts(&literal, Spelling::Python),
            ["allow=[\"fs-literal\"]"]
        );
        assert!(
            gap_accepts(
                &gap(Construct::ExecProgram, GapKind::Unsupported),
                Spelling::Python
            )
            .is_empty()
        );
        assert!(relax(&["waive:secrets".into()]).is_ok());
        assert!(relax(&["bogus".into()]).is_err());
        assert!(lower_options(false, &["bogus".into()]).is_err());
    }

    #[test]
    fn a_diff_lists_the_added_grant_for_each_target() {
        let a = presets::agent_readonly::v4(&ws());
        let mut b = a.clone();
        b.fs.push(pp::FsRule::new(
            pp::Access::Write,
            pp::FsTarget::Subpath(pp::AbsPath::new("/work/out").unwrap()),
        ));
        let names = vec!["macos".to_string()];
        let d = policy_diff(
            &a,
            &b,
            &targets(Some(&names)).unwrap(),
            &LowerOptions::default(),
        )
        .unwrap();
        let entries = d["entries"].as_array().unwrap();
        assert!(entries.iter().any(|e| e["target"] == "macos"
            && e["direction"] == "loosens"
            && e["by"]["kind"] == "rule"));
        assert!(targets(Some(&["windows".to_string()])).is_err());
        assert!(op("delete").is_err());
    }
}
