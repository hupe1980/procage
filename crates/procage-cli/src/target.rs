//! Targets, relaxations and approximations by name, and the arguments that
//! accept each capability gap.

use procage::policy::{
    CapabilityGap, Construct, GapKind, HardDenyClass, Lift, LowerError, LowerOptions, Plan, Policy,
    Relax, Relaxation, Relaxed, Target, Tier, lift, lower,
};
use serde_json::{Value, json};

use crate::out::Failure;

/// The Landlock ABI a Linux target names when none is given: the newest
/// the backend uses (`procage::linux::BACKEND_MAX_ABI`, checked by a test
/// on Linux).
pub const DEFAULT_ABI: u8 = 11;

/// `macos`, `linux-t1`, `linux-t2`, optionally with `:ABI`.
pub fn parse_target(text: &str) -> Result<Target, String> {
    let (name, abi) = match text.split_once(':') {
        Some((name, abi)) => {
            let abi: u8 = abi
                .parse()
                .ok()
                .filter(|abi| (1..=99).contains(abi))
                .ok_or_else(|| format!("{text}: the Landlock ABI must be a number from 1"))?;
            (name, Some(abi))
        }
        None => (text, None),
    };
    let tier = match name {
        "macos" if abi.is_none() => return Ok(Target::MacOs),
        "macos" => return Err(format!("{text}: macos takes no Landlock ABI")),
        "linux-t1" => Tier::T1,
        "linux-t2" => Tier::T2,
        _ => {
            return Err(format!(
                "unknown target {text} (macos, linux-t1, linux-t2, optionally with :ABI)"
            ));
        }
    };
    Ok(Target::Linux {
        tier,
        landlock_abi: abi.unwrap_or(DEFAULT_ABI),
    })
}

/// The target's name as `--target` takes it.
pub fn target_name(target: Target) -> String {
    match target {
        Target::Linux { tier, landlock_abi } => {
            let tier = if tier == Tier::T1 { "t1" } else { "t2" };
            format!("linux-{tier}:{landlock_abi}")
        }
        _ => "macos".into(),
    }
}

/// This host's target, as the library would lower for it.
#[cfg(target_os = "macos")]
pub fn host_target() -> Result<Target, Failure> {
    Ok(Target::MacOs)
}

/// This host's target, as the library would lower for it.
#[cfg(target_os = "linux")]
pub fn host_target() -> Result<Target, Failure> {
    let probe = procage::linux::probe();
    match probe.tier {
        Some(tier) => Ok(Target::Linux {
            tier,
            landlock_abi: probe.landlock_abi.min(procage::linux::BACKEND_MAX_ABI),
        }),
        None => Err(Failure::new(format!(
            "this host cannot cage: neither tier T1 (unprivileged user namespaces) nor tier T2 \
             (Landlock, ABI {}) is available",
            probe.landlock_abi
        ))
        .hint(Some(
            "run on Linux 5.13 or later with Landlock enabled; or ask about another host with \
             --target"
                .into(),
        ))),
    }
}

/// The relaxations by the names the bindings use.
pub fn relaxations() -> Vec<(Relaxation, String)> {
    let mut out = vec![
        (Relaxation::LeaveOutProtect, "leave-out-protect".to_string()),
        (Relaxation::LeaveOutHide, "leave-out-hide".to_string()),
        (Relaxation::NoUnixSockets, "no-unix-sockets".to_string()),
        (Relaxation::SignalsSameUser, "signals-same-user".to_string()),
        (Relaxation::NoLoopback, "no-loopback".to_string()),
    ];
    out.extend(
        HardDenyClass::ALL
            .iter()
            .map(|c| (Relaxation::Waive(*c), format!("waive:{c}"))),
    );
    out
}

pub fn parse_relax(name: &str) -> Result<Relaxation, String> {
    relaxations()
        .into_iter()
        .find(|(_, n)| n == name)
        .map(|(r, _)| r)
        .ok_or_else(|| {
            format!(
                "unknown relaxation {name} (leave-out-protect, leave-out-hide, no-unix-sockets, \
                 signals-same-user, no-loopback, waive:CLASS)"
            )
        })
}

pub fn relax_name(relaxation: Relaxation) -> String {
    relaxations()
        .into_iter()
        .find(|(r, _)| *r == relaxation)
        .map(|(_, n)| n)
        .unwrap_or_else(|| format!("{relaxation:?}"))
}

/// A construct name, or `spawn-snapshot` for every spawn-snapshot construct.
pub fn parse_accept(name: &str) -> Result<Vec<Construct>, String> {
    if name == "spawn-snapshot" {
        return Ok(Construct::SPAWN_SNAPSHOT.to_vec());
    }
    name.parse::<Construct>().map(|c| vec![c]).map_err(|_| {
        format!("unknown construct {name} (a name of the lowering table, or spawn-snapshot)")
    })
}

/// The relaxations and approximations named on the command line.
#[derive(Debug, Clone, Default)]
pub struct Consent {
    pub relax: Relax,
    pub accept: Vec<Construct>,
}

impl Consent {
    pub fn lower_options(&self) -> LowerOptions {
        self.accept
            .iter()
            .fold(LowerOptions::default(), |o, &c| o.allow(c))
    }
}

/// The arguments that would accept `gap`: `--accept` for an approximation,
/// `--relax` for each relaxation that answers it. Empty: nothing accepts it.
pub fn accept_args(gap: &CapabilityGap) -> Vec<String> {
    match gap.kind {
        GapKind::Approximation => {
            let mut out = vec![format!("--accept {}", gap.construct)];
            if Construct::SPAWN_SNAPSHOT.contains(&gap.construct) {
                out.push("--accept spawn-snapshot".into());
            }
            out
        }
        GapKind::Unsupported => relaxations()
            .into_iter()
            .filter(|(r, _)| r.answers(gap.construct))
            .map(|(_, name)| format!("--relax {name}"))
            .collect(),
        _ => Vec::new(),
    }
}

/// What lifts `gap`, on a Linux target.
/// What lifts a gap on a Linux target, and whether tier T1 lifts it only
/// with the spawn snapshot accepted (as for a hard-deny class under a
/// writable tree, which T1 enforces through its mount snapshot).
#[derive(Debug, Clone, Copy)]
pub struct LiftOf {
    /// What the library's `lift` found.
    pub lift: Lift,
    /// Tier T1 lifts it only with `--accept spawn-snapshot`.
    pub with_snapshot: bool,
}

impl std::fmt::Display for LiftOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.lift)?;
        if self.with_snapshot {
            f.write_str(" with --accept spawn-snapshot")?;
        }
        Ok(())
    }
}

/// What lifts `gap` (Linux targets only), up to the newest ABI the backend
/// uses.
pub fn lift_of(policy: &Policy, gap: &CapabilityGap, options: &LowerOptions) -> Option<LiftOf> {
    let Target::Linux { tier, .. } = gap.target else {
        return None;
    };
    let mut found = lift(policy, gap, options, DEFAULT_ABI);
    let mut with_snapshot = false;
    if !found.tier1 && tier == Tier::T2 {
        let snapshot = Construct::SPAWN_SNAPSHOT
            .iter()
            .fold(options.clone(), |o, &c| o.allow(c));
        if lift(policy, gap, &snapshot, DEFAULT_ABI).tier1 {
            found.tier1 = true;
            with_snapshot = true;
        }
    }
    Some(LiftOf {
        lift: found,
        with_snapshot,
    })
}

/// A lift as JSON; `null` off Linux.
pub fn lift_json(lift: Option<LiftOf>) -> Value {
    match lift {
        Some(l) => json!({
            "tier1": l.lift.tier1,
            "landlock_abi": l.lift.landlock_abi,
            "tier1_accept": if l.with_snapshot { vec!["--accept spawn-snapshot"] } else { Vec::new() },
        }),
        None => Value::Null,
    }
}

pub fn gap_kind(kind: &GapKind) -> &'static str {
    match kind {
        GapKind::Approximation => "approximation",
        GapKind::Unsupported => "unsupported",
        _ => "unrepresentable",
    }
}

/// Why fitting found no plan.
#[derive(Debug)]
pub enum Unfit {
    /// Gaps no named relaxation or approximation accepts.
    Gaps(Vec<CapabilityGap>),
    /// Any other lowering error.
    Other(LowerError),
}

/// The fitted policy, its plan and what was relaxed: `Cage::fit` without a
/// cage, for a target that is not this host.
pub fn fit(
    policy: &Policy,
    target: Target,
    consent: &Consent,
) -> Result<(Policy, Plan, Vec<Relaxed>), Unfit> {
    let options = consent.lower_options();
    let mut fitted = policy.clone();
    let mut relaxed = Vec::new();
    for _ in 0..5 {
        let gaps = match lower(&fitted, target, &options) {
            Ok(plan) => return Ok((fitted, plan, relaxed)),
            Err(LowerError::Gaps(gaps)) => gaps,
            Err(other) => return Err(Unfit::Other(other)),
        };
        let done = consent
            .relax
            .apply(&mut fitted, &gaps)
            .map_err(Unfit::Gaps)?;
        relaxed.extend(done.into_iter().map(|(gap, relaxation)| {
            Relaxed {
                lift: lift_of(policy, &gap, &options)
                    .map(|l| l.lift)
                    .unwrap_or_default(),
                gap,
                relaxation,
            }
        }));
    }
    match lower(&fitted, target, &options) {
        Ok(plan) => Ok((fitted, plan, relaxed)),
        Err(LowerError::Gaps(gaps)) => Err(Unfit::Gaps(gaps)),
        Err(other) => Err(Unfit::Other(other)),
    }
}

/// One relaxed gap as JSON.
pub fn relaxed_json(r: &Relaxed) -> Value {
    json!({
        "construct": r.gap.construct.as_str(),
        "subject": r.gap.subject,
        "relaxation": relax_name(r.relaxation),
        "lift": lift_json(matches!(r.gap.target, Target::Linux { .. }).then_some(LiftOf {
            lift: r.lift,
            with_snapshot: false,
        })),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_round_trip() {
        for name in ["macos", "linux-t1:11", "linux-t2:6"] {
            assert_eq!(target_name(parse_target(name).unwrap()), name);
        }
        assert_eq!(
            target_name(parse_target("linux-t2").unwrap()),
            "linux-t2:11"
        );
        assert!(parse_target("macos:3").is_err());
        assert!(parse_target("linux-t3").is_err());
        assert!(parse_target("linux-t1:0").is_err());
    }

    #[test]
    fn relaxations_round_trip() {
        for (r, name) in relaxations() {
            assert_eq!(parse_relax(&name).unwrap(), r);
            assert_eq!(relax_name(r), name);
        }
        assert!(parse_relax("everything").is_err());
    }

    #[test]
    fn the_snapshot_expands() {
        assert_eq!(
            parse_accept("spawn-snapshot").unwrap(),
            Construct::SPAWN_SNAPSHOT
        );
        assert_eq!(parse_accept("fs-glob").unwrap(), [Construct::FsGlob]);
        assert!(parse_accept("fs-everything").is_err());
    }
}
