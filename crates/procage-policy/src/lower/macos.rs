//! Lowering to a Seatbelt profile.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::{
    Construct, GapKind, GrantSlot, Hygiene, Ledger, LowerError, LowerOptions, Outcome,
    SeatbeltPlan, Target, fs_construct, subject_of,
};
use crate::explain::Decider;
use crate::policy::{
    Access, Base, Exec, FsTarget, HardDenyClass, Lifetime, Network, Policy, Ports, Signals, Tty,
};
use crate::sbpl::{self, DenyReason, Filter, Rule};
use crate::seatbelt::{self, Effect};

/// A rule and where it came from.
pub(crate) type Tagged = (Rule, Decider);

/// The rules of a profile before rendering, in blocks of one effect each
/// (the marker block excepted), in profile order: quiet denies, allows,
/// denies inside allowed trees, the hard-deny tier, the run marker, the
/// apply canary.
pub(crate) struct Emitted {
    pub(crate) blocks: [Vec<Tagged>; 6],
    grants: Vec<GrantSlot>,
    degradations: Vec<super::Degradation>,
    /// The proxy addresses' parameters with the policy's ports.
    proxy_params: Vec<(String, String)>,
}

/// Operations an access kind allows (or, for protect and hide, denies).
fn ops(access: Access) -> &'static [&'static str] {
    match access {
        Access::Read => &["file-read*"],
        Access::Write => &["file-read*", "file-write*"],
        Access::Exec => &["file-read*", "process-exec*", "file-map-executable"],
        Access::Protect => &["file-write*"],
        Access::Hide => &[
            "file-read*",
            "file-write*",
            "process-exec*",
            "file-map-executable",
        ],
    }
}

fn path_filter(target: &FsTarget) -> Filter {
    match target {
        FsTarget::Literal(p) => Filter::Literal(p.as_bytes().to_vec()),
        FsTarget::Subpath(p) => Filter::Subpath(p.as_bytes().to_vec()),
        FsTarget::Glob(g) => Filter::Regex(g.to_sbpl_regex()),
    }
}

/// The system resolver's socket (mDNSResponder), which `getaddrinfo` uses.
const RESOLVER_SOCKET: &[u8] = b"/private/var/run/mDNSResponder";

fn loopback(ports: &Ports) -> Vec<String> {
    match ports {
        Ports::Any => vec!["localhost:*".to_string()],
        Ports::List(list) => list.iter().map(|p| format!("localhost:{p}")).collect(),
    }
}

/// Whether `value` contains the run-marker placeholder: compared without
/// case, and without the escapes of a glob's regular expression.
fn holds_marker(value: &[u8]) -> bool {
    let marker = super::RUN_MARKER.as_bytes();
    let plain: Vec<u8> = value.iter().copied().filter(|&b| b != b'\\').collect();
    plain
        .windows(marker.len())
        .any(|w| w.eq_ignore_ascii_case(marker))
}

/// Pushes `rule` unless one of its values cannot be quoted or is reserved, in which case the
/// construct gets an `Unrepresentable` gap.
fn push(
    ledger: &mut Ledger<'_>,
    block: &mut Vec<Tagged>,
    construct: Construct,
    subject: Option<String>,
    rule: Rule,
    by: Decider,
) {
    for value in rule.values() {
        let checked = match sbpl::quote(value) {
            Ok(_) if holds_marker(value) => Err(sbpl::EscapeError::Reserved),
            other => other,
        };
        if let Err(e) = checked {
            ledger.gap(construct, GapKind::Unrepresentable(e), subject);
            return;
        }
    }
    block.push((rule, by));
}

fn raw_filter(filter: &seatbelt::Filter) -> Vec<Filter> {
    use seatbelt::Filter as F;
    match filter {
        F::Literal(p) => vec![Filter::Literal(p.as_bytes().to_vec())],
        F::Subpath(p) => vec![Filter::Subpath(p.as_bytes().to_vec())],
        F::Glob(g) => vec![Filter::Regex(g.to_sbpl_regex())],
        F::Extension(name) => vec![Filter::Extension(format!("procage.{name}"))],
        F::GlobalName(n) => vec![Filter::GlobalName(n.as_str().into())],
        F::GlobalNamePrefix(n) => vec![Filter::GlobalNamePrefix(n.as_str().into())],
        F::TargetSelf => vec![Filter::Target("self")],
        F::TargetChildren => vec![Filter::Target("children")],
        F::TargetOthers => vec![Filter::Target("others")],
        F::RemoteLoopback(ports) => loopback(ports).into_iter().map(Filter::RemoteIp).collect(),
        F::LocalLoopback(ports) => loopback(ports).into_iter().map(Filter::LocalIp).collect(),
        F::UnixSocket(p) => vec![Filter::RemoteUnixSocket(p.as_bytes().to_vec())],
    }
}

/// The hard-deny rules of `class` for `policy`.
fn hard_deny(class: HardDenyClass, policy: &Policy) -> Vec<Rule> {
    let deny = |ops: &[&str], filters: Vec<Filter>| Rule::new(Effect::Deny, ops, filters);
    match class {
        HardDenyClass::FcntlModify => vec![deny(
            &["system-fcntl"],
            vec![Filter::FcntlCommand(vec![80, 110])],
        )],
        HardDenyClass::Privilege => vec![
            deny(&["file-write-setugid"], vec![]),
            deny(&["process-exec*"], vec![Filter::FileMode(0o4000)]),
            deny(&["process-exec*"], vec![Filter::FileMode(0o2000)]),
        ],
        HardDenyClass::ServiceHandoff => vec![
            deny(
                &["mach-lookup"],
                vec![
                    Filter::GlobalName("com.apple.coreservices.launchservicesd".into()),
                    Filter::GlobalNamePrefix("com.apple.lsd.".into()),
                    Filter::GlobalName("com.apple.coreservices.appleevents".into()),
                    Filter::GlobalName("com.apple.pasteboard.1".into()),
                ],
            ),
            deny(
                &["mach-lookup"],
                vec![Filter::XpcServiceNamePrefix(String::new())],
            ),
            deny(&["lsopen"], vec![]),
            deny(&["appleevent-send"], vec![]),
        ],
        HardDenyClass::ProcessAccess => vec![
            deny(
                &[
                    "mach-priv-task-port",
                    "mach-task-name",
                    "mach-task-inspect",
                    "mach-task-read",
                ],
                vec![],
            ),
            deny(&["process-info*"], vec![Filter::OutsideSameSandbox]),
            deny(&["signal"], vec![Filter::Target("others")]),
            // Another process's arguments and environment (`KERN_PROCARGS2`)
            // pass if either `sysctl-read` or `process-info-pidinfo` allows
            // them, and only unfiltered or prefix rules match the numeric
            // query (measured on macOS 26.6.2): the argument sysctls are
            // denied by prefix here, and pidinfo outside the sandbox by the
            // early deny `process_access_early` adds.
            deny(
                &["sysctl-read"],
                vec![Filter::SysctlNamePrefix("kern.procargs".into())],
            ),
        ],
        HardDenyClass::RenameAnchors => {
            let mut rules = Vec::new();
            for rule in &policy.fs {
                match (&rule.access, &rule.target) {
                    (Access::Write, FsTarget::Subpath(root)) => {
                        rules.push(deny(
                            &["file-write-unlink"],
                            vec![Filter::Literal(root.as_bytes().to_vec())],
                        ));
                    }
                    (
                        Access::Protect | Access::Hide,
                        FsTarget::Subpath(p) | FsTarget::Literal(p),
                    ) => {
                        rules.push(deny(
                            &["file-write-unlink"],
                            vec![Filter::PathAncestors(p.as_bytes().to_vec())],
                        ));
                    }
                    _ => {}
                }
            }
            rules
        }
        HardDenyClass::TerminalInjection => vec![deny(
            &["file-ioctl"],
            vec![Filter::IoctlCommand(0x8001_7472)],
        )],
        HardDenyClass::Secrets => {
            vec![deny(&["file-read*", "file-write*"], grouped(folded(class)))]
        }
        // The names and their subtrees, then the git entries themselves: no
        // `.git` in any form, and no swapping a git directory that holds
        // control files (a rename carries the names inside it unchecked).
        HardDenyClass::TrustHandoff => vec![
            deny(&["file-write*"], grouped(folded(class))),
            deny(
                &["file-write*"],
                grouped(
                    crate::presets::git_entries()
                        .iter()
                        .map(|g| Filter::Regex(g.to_sbpl_regex_folded()))
                        .collect(),
                ),
            ),
        ],
        HardDenyClass::Persistence => vec![deny(&["file-write*"], grouped(folded(class)))],
        // A path filter on a network operation matches Unix-socket addresses
        // only, by the socket a path resolves to.
        HardDenyClass::ContainerEngines => {
            vec![deny(&["network-outbound"], grouped(folded(class)))]
        }
        HardDenyClass::KernelSurface
        | HardDenyClass::Namespaces
        | HardDenyClass::SocketFamilies => vec![],
    }
}

/// The longest regular expression [`grouped`] builds: libsandbox refuses a
/// string over 1,024 bytes (measured on macOS 27.2.1).
const GROUP_MAX: usize = 960;

/// `filters` with consecutive glob regular expressions joined into
/// alternations of at most [`GROUP_MAX`] bytes. Expressions that start
/// with "any directories" (`/(.*/)?`) or "in a home" (`/Users/*/`) or end with "and below" (`(/.*)?`)
/// keep those parts once: `^/(.*/)?a(/.*)?$` and `^/(.*/)?b(/.*)?$` become
/// `^/(.*/)?(a|b)(/.*)?$`. The same paths match (a glob's literal text has
/// every regex character escaped, so no part holds a bare `|`); libsandbox
/// compiles a few alternations much faster than many expressions.
fn grouped(filters: Vec<Filter>) -> Vec<Filter> {
    const ANY_DIRS: &str = "/(.*/)?";
    const HOMES: &str = "/[uU][sS][eE][rR][sS]/[^/]*/";
    const BELOW: &str = "(/.*)?";
    struct Group {
        prefix: &'static str,
        suffix: &'static str,
        parts: Vec<String>,
        len: usize,
    }
    let flush = |group: &mut Option<Group>, out: &mut Vec<Filter>| {
        if let Some(g) = group.take() {
            let body = if g.parts.len() == 1 {
                g.parts.concat()
            } else {
                format!("({})", g.parts.join("|"))
            };
            out.push(Filter::Regex(format!("^{}{body}{}$", g.prefix, g.suffix)));
        }
    };
    let mut out = Vec::new();
    let mut group: Option<Group> = None;
    for filter in filters {
        let Some(body) = (match &filter {
            Filter::Regex(r) => r.strip_prefix('^').and_then(|r| r.strip_suffix('$')),
            _ => None,
        }) else {
            flush(&mut group, &mut out);
            out.push(filter);
            continue;
        };
        let (prefix, rest) = [ANY_DIRS, HOMES]
            .into_iter()
            .find_map(|start| Some((start, body.strip_prefix(start)?)))
            .unwrap_or(("", body));
        let (suffix, part) = match rest.strip_suffix(BELOW) {
            Some(part) => (BELOW, part),
            None => ("", rest),
        };
        let fits = group.as_ref().is_some_and(|g| {
            g.prefix == prefix && g.suffix == suffix && g.len + part.len() < GROUP_MAX
        });
        if !fits {
            flush(&mut group, &mut out);
            group = Some(Group {
                prefix,
                suffix,
                parts: Vec::new(),
                len: prefix.len() + suffix.len() + 4,
            });
        }
        if let Some(g) = group.as_mut() {
            g.len += part.len() + 1;
            g.parts.push(part.to_string());
        }
    }
    flush(&mut group, &mut out);
    out
}

/// The case-folded pattern filters of a data-driven class.
fn folded(class: HardDenyClass) -> Vec<Filter> {
    crate::presets::patterns(class)
        .iter()
        .map(|g| Filter::Regex(g.to_sbpl_regex_folded()))
        .collect()
}

fn class_outcome(class: HardDenyClass) -> Outcome {
    match class {
        HardDenyClass::KernelSurface
        | HardDenyClass::Namespaces
        | HardDenyClass::SocketFamilies => Outcome::NotApplicable,
        _ => Outcome::Exact,
    }
}

/// The tagged rules of `policy`, or its gaps.
pub(crate) fn emit(policy: &Policy, options: &LowerOptions) -> Result<Emitted, LowerError> {
    let mut ledger = Ledger::new(Target::MacOs, options, policy);
    // Quiet denies come first, so every later allow wins over them.
    let mut quiet = Vec::new();
    let mut allow = Vec::new();
    let mut within = Vec::new();
    let mut hard = Vec::new();

    for rule in &policy.fs {
        let construct = fs_construct(rule);
        let subject = Some(subject_of(&rule.target));
        ledger.outcome(construct, Outcome::Exact, None, "");
        let block = match rule.access {
            Access::Protect | Access::Hide => &mut within,
            _ => &mut allow,
        };
        let effect = match rule.access {
            Access::Protect | Access::Hide => Effect::Deny,
            _ => Effect::Allow,
        };
        let mut r = Rule::new(effect, ops(rule.access), vec![path_filter(&rule.target)]);
        match rule.access {
            Access::Protect => r = r.because(DenyReason::Protect),
            Access::Hide => r = r.because(DenyReason::Hide),
            _ => {}
        }
        push(
            &mut ledger,
            block,
            construct,
            subject,
            r,
            Decider::Rule(rule.clone()),
        );
    }

    let mut grants = Vec::new();
    for grant in &policy.grants {
        ledger.outcome(Construct::Grant, Outcome::Exact, None, "");
        let class = format!("procage.{}", grant.name);
        allow.push((
            Rule::new(
                Effect::Allow,
                ops(grant.access),
                vec![Filter::Extension(class.clone())],
            ),
            Decider::Grant(grant.name.clone()),
        ));
        grants.push(GrantSlot {
            name: grant.name.clone(),
            class,
            access: grant.access,
        });
    }
    grants.sort();

    let net = |rule: Rule| (rule, Decider::Setting("network"));
    let socket = || net(Rule::new(Effect::Allow, &["system-socket"], vec![]));
    // A proxy's addresses are profile parameters: a spawn may bind its own.
    let mut proxy_params: Vec<(String, String)> = Vec::new();
    match &policy.net {
        Network::None => {
            ledger.outcome(Construct::NetNone, Outcome::Exact, None, "");
        }
        Network::Loopback(ports) => {
            ledger.outcome(Construct::NetLoopback, Outcome::Exact, None, "");
            let addrs = loopback(ports);
            allow.push(net(Rule::new(
                Effect::Allow,
                &["network-outbound"],
                addrs.iter().cloned().map(Filter::RemoteIp).collect(),
            )));
            allow.push(net(Rule::new(
                Effect::Allow,
                &["network-bind", "network-inbound"],
                addrs.into_iter().map(Filter::LocalIp).collect(),
            )));
            allow.push(socket());
        }
        Network::Proxy(_) => {
            ledger.outcome(Construct::NetProxy, Outcome::Exact, None, "");
            let mut filters = Vec::new();
            for (param, port) in [
                (super::PROXY_HTTP_PARAM, super::PROXY_HTTP_PORT),
                (super::PROXY_SOCKS_PARAM, super::PROXY_SOCKS_PORT),
            ] {
                filters.push(Filter::RemoteIpParam(param));
                proxy_params.push((param.to_string(), format!("localhost:{port}")));
            }
            allow.push(net(Rule::new(
                Effect::Allow,
                &["network-outbound"],
                filters,
            )));
            allow.push(socket());
        }
        // Remote and local IP addresses only, so Unix sockets stay as with
        // the network off; the resolver's socket, or no name resolves.
        Network::Ip => {
            ledger.outcome(Construct::NetIp, Outcome::Exact, None, "");
            allow.push(net(Rule::new(
                Effect::Allow,
                &["network-outbound"],
                vec![
                    Filter::RemoteIp("*:*".into()),
                    Filter::RemoteUnixSocket(RESOLVER_SOCKET.to_vec()),
                ],
            )));
            allow.push(net(Rule::new(
                Effect::Allow,
                &["network-bind", "network-inbound"],
                vec![Filter::LocalIp("*:*".into())],
            )));
            allow.push(socket());
        }
        Network::All => {
            ledger.outcome(Construct::NetAll, Outcome::Exact, None, "");
            allow.push(net(Rule::new(Effect::Allow, &["network*"], vec![])));
            allow.push(socket());
        }
    }

    match policy.process.exec {
        Exec::Granted => {}
        Exec::Any => {
            ledger.outcome(Construct::ExecAny, Outcome::Exact, None, "");
            allow.push((
                Rule::new(
                    Effect::Allow,
                    &["process-exec*", "file-map-executable"],
                    vec![],
                ),
                Decider::Setting("exec"),
            ));
        }
        // The program of each spawn, by an extension the spawn issues for it;
        // the base executes nothing (below). macOS cannot count executions,
        // so under `Never` the program may execute itself again: the
        // documented contract of the setting.
        Exec::Never | Exec::Program => {
            let construct = if policy.process.exec == Exec::Never {
                Construct::ExecNever
            } else {
                Construct::ExecProgram
            };
            // Every macOS program maps the system's libraries, which only a
            // base allows when no `Exec` rule may exist: without one, no
            // program could start (dyld aborts).
            let outcome = if policy.base == Base::None {
                Outcome::Unsupported
            } else {
                Outcome::Exact
            };
            ledger.outcome(construct, outcome, None, "");
            allow.push((
                Rule::new(
                    Effect::Allow,
                    ops(Access::Exec),
                    vec![Filter::Extension(
                        super::PROGRAM_EXTENSION_CLASS.to_string(),
                    )],
                ),
                Decider::Setting("exec"),
            ));
        }
    }
    // The run-marker block, last so no other rule overrides it: the run's
    // processes allow looking up the marker and deny every other name with
    // the prefix (see `RUN_MARKER`).
    let mut marker = Vec::new();
    if policy.process.fork {
        allow.push((
            Rule::new(Effect::Allow, &["process-fork"], vec![]),
            Decider::Setting("fork"),
        ));
        let construct = match policy.process.lifetime {
            Lifetime::Run => Construct::LifetimeRun,
            Lifetime::Tree => Construct::LifetimeTree,
        };
        ledger.outcome(construct, Outcome::Exact, None, "");
        marker.push((
            Rule::new(
                Effect::Deny,
                &["mach-lookup"],
                vec![Filter::GlobalNamePrefix(super::RUN_PREFIX.into())],
            ),
            Decider::Setting("lifetime"),
        ));
        marker.push((
            Rule::new(
                Effect::Allow,
                &["mach-lookup"],
                vec![Filter::GlobalName(super::RUN_MARKER.into())],
            ),
            Decider::Setting("lifetime"),
        ));
    } else {
        ledger.outcome(Construct::ForkDenied, Outcome::Exact, None, "");
    }
    match policy.process.signals {
        Signals::SelfAndChildren => {
            ledger.outcome(Construct::SignalsSelfAndChildren, Outcome::Exact, None, "");
            allow.push((
                Rule::new(
                    Effect::Allow,
                    &["signal"],
                    vec![Filter::Target("self"), Filter::Target("children")],
                ),
                Decider::Setting("signals"),
            ));
        }
        // `hd-process-access` still denies signals to processes outside
        // the sandbox: its block comes after this one.
        Signals::SameUser => {
            ledger.outcome(Construct::SignalsSameUser, Outcome::Exact, None, "");
            allow.push((
                Rule::new(Effect::Allow, &["signal"], vec![]),
                Decider::Setting("signals"),
            ));
        }
        Signals::None => {
            ledger.outcome(Construct::SignalsNone, Outcome::Exact, None, "");
        }
    }
    if policy.ipc.posix_shm {
        ledger.outcome(Construct::PosixShm, Outcome::Exact, None, "");
        allow.push((
            Rule::new(Effect::Allow, &["ipc-posix-shm*"], vec![]),
            Decider::Setting("ipc"),
        ));
    }
    if policy.ipc.sysv {
        ledger.outcome(Construct::SysvIpc, Outcome::Exact, None, "");
        allow.push((
            Rule::new(Effect::Allow, &["ipc-sysv*"], vec![]),
            Decider::Setting("ipc"),
        ));
    }
    // A path filter on the network operations matches Unix-socket
    // addresses only, so IP stays as the network setting says.
    const UNIX_OPS: [&str; 3] = ["network-bind", "network-inbound", "network-outbound"];
    if !policy.ipc.unix_sockets.is_empty() {
        ledger.outcome(Construct::IpcUnixSockets, Outcome::Exact, None, "");
        allow.push((
            Rule::new(Effect::Allow, &["system-socket"], vec![]),
            Decider::Setting("ipc.unix_sockets"),
        ));
        for path in &policy.ipc.unix_sockets {
            let r = Rule::new(
                Effect::Allow,
                &UNIX_OPS,
                vec![Filter::Subpath(path.as_bytes().to_vec())],
            );
            push(
                &mut ledger,
                &mut allow,
                Construct::IpcUnixSockets,
                Some(path.to_string()),
                r,
                Decider::Setting("ipc.unix_sockets"),
            );
        }
        // A hidden path stays unreachable through its sockets too.
        for rule in policy.fs.iter().filter(|r| r.access == Access::Hide) {
            let filter = match &rule.target {
                FsTarget::Subpath(p) => Filter::Subpath(p.as_bytes().to_vec()),
                FsTarget::Literal(p) => Filter::Literal(p.as_bytes().to_vec()),
                FsTarget::Glob(_) => continue,
            };
            within.push((
                Rule::new(Effect::Deny, &UNIX_OPS, vec![filter]).because(DenyReason::Hide),
                Decider::Rule(rule.clone()),
            ));
        }
    }
    ledger.outcome(Construct::Hygiene, Outcome::Exact, None, "");
    // XNU refuses or ignores `RLIMIT_DATA`: no allocation would ever fail.
    if policy.limits.data_bytes.is_some() {
        ledger.outcome(Construct::LimitData, Outcome::Unsupported, None, "");
    }
    if policy.limits.run_memory_bytes.is_some() {
        ledger.outcome(Construct::LimitRunMemory, Outcome::Unsupported, None, "");
    }
    // Under `Never` and `Program` the base keeps reading and mapping its code
    // but executes nothing: only the spawn's program runs.
    let program_only = policy.process.exec.program_only();
    let base = |rules: Vec<Rule>| {
        rules
            .into_iter()
            .filter_map(move |mut r| {
                if program_only {
                    r.ops.retain(|op| op != "process-exec*");
                }
                (!r.ops.is_empty()).then_some((r, Decider::Base(policy.base)))
            })
            .collect::<Vec<_>>()
    };
    match policy.base {
        Base::None => {}
        Base::System => {
            ledger.outcome(Construct::BaseSystem, Outcome::Exact, None, "");
            quiet.extend(base(crate::base::macos_quiet()));
            allow.extend(base(crate::base::macos_allow(policy.tty)));
            let paths = policy
                .fs
                .iter()
                .filter_map(|r| match &r.target {
                    FsTarget::Subpath(p) | FsTarget::Literal(p) => Some(p),
                    FsTarget::Glob(_) => None,
                })
                .chain(&policy.ipc.unix_sockets);
            allow.extend(base(
                crate::base::macos_ancestors(paths).into_iter().collect(),
            ));
        }
        Base::Runtime => {
            ledger.outcome(Construct::BaseRuntime, Outcome::Exact, None, "");
            quiet.extend(base(crate::base::macos_runtime_quiet()));
            allow.extend(base(crate::base::macos_runtime(policy.tty)));
        }
    }
    // A new terminal: the run's own device (an extension each spawn issues),
    // `/dev/tty`, which names the controlling terminal, and the listing of
    // `/dev`, under every base. The terminal-injection tier still denies
    // TIOCSTI.
    if policy.tty == Tty::NewPty {
        ledger.outcome(Construct::TtyNewPty, Outcome::Exact, None, "");
        allow.push((
            Rule::new(
                Effect::Allow,
                &["file-read*", "file-write-data", "file-ioctl"],
                vec![
                    Filter::Extension(super::PTY_EXTENSION_CLASS.to_string()),
                    Filter::Literal(b"/dev/tty".to_vec()),
                ],
            ),
            Decider::Setting("tty"),
        ));
        // `ttyname` lists `/dev` to name the terminal (measured on macOS
        // 26.6.2: `tty` fails without it); the listing opens no device.
        allow.push((
            Rule::new(
                Effect::Allow,
                &["file-read*"],
                vec![Filter::Literal(b"/dev".to_vec())],
            ),
            Decider::Setting("tty"),
        ));
    }

    if let Some(layer) = &policy.seatbelt {
        ledger.outcome(Construct::SeatbeltLayer, Outcome::Exact, None, "");
        for raw in &layer.rules {
            let ops: Vec<&str> = raw.ops.iter().map(|op| op.as_str()).collect();
            let filters = raw.filters.iter().flat_map(raw_filter).collect();
            let (block, effect) = match raw.effect {
                Effect::Allow => (&mut allow, Effect::Allow),
                Effect::Deny => (&mut within, Effect::Deny),
            };
            let mut r = Rule::new(effect, &ops, filters);
            if effect == Effect::Deny {
                r = r.because(DenyReason::Layer);
            }
            push(
                &mut ledger,
                block,
                Construct::SeatbeltLayer,
                None,
                r,
                Decider::Layer,
            );
        }
    }
    if policy.linux.is_some() {
        ledger.outcome(
            Construct::LinuxLayer,
            Outcome::Approximated,
            None,
            "the Linux layer is ignored on macOS",
        );
    }

    for &class in HardDenyClass::ALL {
        if policy.waive.contains(&class) {
            continue;
        }
        if ledger.outcome(Construct::of_class(class), class_outcome(class), None, "") {
            hard.extend(hard_deny(class, policy).into_iter().map(|r| {
                (
                    r.because(DenyReason::HardDeny(class)),
                    Decider::HardDeny(class),
                )
            }));
            if class == HardDenyClass::ProcessAccess {
                // An explicit, unfiltered deny first (the default deny does
                // not hold the argument query), then process information
                // for the run's own sandbox again.
                let by = Decider::HardDeny(class);
                quiet.push((
                    Rule::new(Effect::Deny, &["process-info-pidinfo"], vec![]).quietly(),
                    by.clone(),
                ));
                allow.push((
                    Rule::new(
                        Effect::Allow,
                        &["process-info-pidinfo"],
                        vec![Filter::Target("same-sandbox")],
                    ),
                    by,
                ));
            }
        }
    }

    // The apply canary, last of all: whatever the policy allowed, reading it
    // is denied, quietly (no run should record a denial it did not cause).
    let canary = vec![(
        Rule::new(
            Effect::Deny,
            &["file-read*"],
            vec![Filter::Literal(super::APPLY_CANARY.as_bytes().to_vec())],
        )
        .quietly(),
        Decider::Setting("apply-check"),
    )];

    let degradations = ledger.finish()?;
    Ok(Emitted {
        blocks: [quiet, allow, within, hard, marker, canary],
        grants,
        degradations,
        proxy_params,
    })
}

pub(super) fn lower(policy: &Policy, options: &LowerOptions) -> Result<SeatbeltPlan, LowerError> {
    let Emitted {
        blocks: [quiet, allow, within, hard, marker, canary],
        grants,
        degradations,
        proxy_params,
    } = emit(policy, options)?;
    let strip = |block: Vec<Tagged>| block.into_iter().map(|(r, _)| r).collect::<Vec<_>>();
    let marker = strip(marker);
    let run_marker = !marker.is_empty();
    let mut rules =
        Vec::with_capacity(quiet.len() + allow.len() + within.len() + hard.len() + marker.len());
    for block in [quiet, allow, within, hard] {
        let mut block = strip(block);
        if !options.violations {
            // Without reporting, reasons must not keep apart rules that would
            // otherwise be deduplicated or merged.
            for rule in &mut block {
                rule.reason = None;
            }
        }
        block.sort();
        block.dedup();
        rules.extend(block);
    }
    rules.extend(marker);
    let canary = strip(canary);
    let mut merged = false;
    if rules.len() + canary.len() > options.max_rules {
        rules = sbpl::merge_adjacent(rules, sbpl::MAX_MERGED_FILTERS);
        merged = true;
        if rules.len() + canary.len() > options.max_rules {
            return Err(LowerError::LimitExceeded {
                limit: options.max_rules,
                rules: rules.len() + canary.len(),
            });
        }
    }
    rules.extend(canary);

    // Every value was checked by `push` or comes from a validated name, so
    // rendering cannot fail; a failure here is still reported, never ignored.
    let marker = options.violations.then_some(super::RUN_MARKER);
    let rendered = sbpl::write_profile(marker, &rules).map_err(|e| {
        LowerError::Gaps(vec![super::CapabilityGap {
            construct: Construct::Hygiene,
            target: Target::MacOs,
            kind: GapKind::Unrepresentable(e),
            subject: None,
        }])
    })?;

    let mut params = rendered.params;
    params.extend(proxy_params);
    Ok(SeatbeltPlan {
        profile: rendered.text,
        params,
        grants,
        rule_count: rules.len(),
        merged,
        degradations,
        waivers: policy.waive.iter().copied().collect(),
        hygiene: Hygiene::of(policy),
        run_marker,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explain::regex::Regex;

    /// Grouped expressions match a path exactly when one of the single
    /// patterns does.
    #[test]
    fn grouping_changes_no_match() {
        let regexes = |filters: &[Filter]| -> Vec<Regex> {
            filters
                .iter()
                .map(|f| match f {
                    Filter::Regex(r) => {
                        assert!(r.len() <= 1024, "{}", r.len());
                        Regex::new(r).unwrap_or_else(|| panic!("{r}"))
                    }
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        for class in [
            HardDenyClass::Secrets,
            HardDenyClass::TrustHandoff,
            HardDenyClass::Persistence,
            HardDenyClass::ContainerEngines,
        ] {
            let single = regexes(&folded(class));
            let groups = regexes(&grouped(folded(class)));
            assert!(groups.len() < single.len(), "{class:?}");
            let mut hits = 0;
            for pattern in crate::presets::patterns(class) {
                let plain = pattern
                    .as_str()
                    .replace("/Users/*/", "/Users/alice/")
                    .replace("/**/", "/w/d/")
                    .replace("/**", "")
                    .replace('*', "x");
                let upper = plain.to_uppercase();
                for path in [
                    plain.clone(),
                    upper,
                    format!("{plain}/below/it"),
                    format!("{plain}x"),
                    format!("/w{plain}"),
                    plain.replace("/Users/alice/", "/Users/alice/deeper/"),
                    plain.replace("/Users/alice/", "/Users/"),
                    plain.rsplit_once('/').map_or("", |(p, _)| p).to_string(),
                ] {
                    let by = |set: &[Regex]| set.iter().any(|r| r.is_match(path.as_bytes()));
                    assert_eq!(by(&groups), by(&single), "{class:?} {path}");
                    hits += usize::from(by(&single));
                }
            }
            assert!(
                hits >= 2 * crate::presets::patterns(class).len(),
                "{class:?}"
            );
        }
    }
}
