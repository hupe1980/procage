//! `procage check`: is the policy valid, and can this host (or a target)
//! enforce it as written; if not, what accepts or lifts each gap.

use procage::policy::{CapabilityGap, GapKind, LowerError, Plan, Policy, Relaxed, Target};
use procage::{Cage, CageError};
use serde_json::{Value, json};

use crate::args::{Arg, Args, Usage};
use crate::out::{self, Failure, escape};
use crate::source::{self, PolicyArgs};
use crate::target::{self, Consent, Unfit};

#[derive(Debug, Default)]
struct CheckArgs {
    policy: PolicyArgs,
    target: Option<Target>,
    consent: Consent,
    json: bool,
}

fn parse(args: &mut Args) -> Result<CheckArgs, Usage> {
    let mut out = CheckArgs::default();
    while let Some(arg) = args.next_arg()? {
        match arg {
            Arg::Value(v) => out.policy.operand(args, v)?,
            Arg::End => return Err(args.usage("unexpected `--`")),
            Arg::Flag(name, inline) => {
                if out.policy.flag(args, &name, inline.clone())? {
                    continue;
                }
                if consent_flag(args, &name, inline.clone(), &mut out.consent)? {
                    continue;
                }
                match name.as_str() {
                    "--target" => out.target = Some(target_flag(args, &name, inline, out.target)?),
                    "--json" => {
                        args.no_value(&name, inline)?;
                        out.json = true;
                    }
                    _ => return Err(args.unknown(&name)),
                }
            }
        }
    }
    out.policy.require(args)?;
    Ok(out)
}

/// `--relax`, `--accept`, `--cgroup` and `--profile-cache`; `false` for any
/// other flag.
pub fn consent_flag(
    args: &mut Args,
    name: &str,
    inline: Option<std::ffi::OsString>,
    consent: &mut Consent,
) -> Result<bool, Usage> {
    match name {
        "--relax" => {
            let v = args.text(name, inline)?;
            let r = target::parse_relax(&v).map_err(|m| args.usage(m))?;
            consent.relax = consent.relax.clone().accept(r);
        }
        "--accept" => {
            let v = args.text(name, inline)?;
            consent
                .accept
                .extend(target::parse_accept(&v).map_err(|m| args.usage(m))?);
        }
        "--cgroup" => {
            if consent.cgroup.is_some() {
                return Err(args.usage("--cgroup is given twice"));
            }
            consent.cgroup = Some(args.value(name, inline)?);
        }
        "--profile-cache" => {
            if consent.profile_cache.is_some() {
                return Err(args.usage("--profile-cache is given twice"));
            }
            let dir = args.value(name, inline)?;
            // Relative to this directory, not to the command's.
            let dir = std::path::absolute(&dir)
                .map_err(|e| args.usage(format!("--profile-cache {}: {e}", dir.display())))?;
            consent.profile_cache = Some(dir);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// `--target T`, once.
pub fn target_flag(
    args: &mut Args,
    name: &str,
    inline: Option<std::ffi::OsString>,
    set: Option<Target>,
) -> Result<Target, Usage> {
    if set.is_some() {
        return Err(args.usage("--target is given twice"));
    }
    let v = args.text(name, inline)?;
    target::parse_target(&v).map_err(|m| args.usage(m))
}

/// The library's reason for a gap, in the command's terms: the remedies
/// it names as Rust calls are what `accept` and `lift` say for the command,
/// so sentences and parentheses that name a Rust or binding call are left
/// out, and the two base and waiver remedies are said as policy edits.
fn reason(gap: &CapabilityGap) -> String {
    let full = gap.to_string();
    let head = format!("{} on {}: ", gap.construct, gap.target);
    let mut text = full.strip_prefix(&head).unwrap_or(&full).to_string();
    if let Some(subject) = &gap.subject
        && let Some(stripped) = text.strip_suffix(&format!(" ({subject})"))
    {
        text = stripped.to_string();
    }
    let text = text
        .replace(
            "use Base::Runtime or Base::System",
            "set \"base\" to \"runtime\" or \"system\"",
        )
        .replace(
            "(Cage::fit with Relax::waive; lifts the protection everywhere)",
            "(lifts the protection everywhere)",
        )
        .replace(
            "(linux::CageOptionsExt::with_cgroup)",
            "named with --cgroup DIR",
        );
    let api = |t: &str| t.contains("::") || t.contains("Python") || t.contains("allow it by name");
    // Parentheses that name an API.
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(open) = rest.find(" (") {
        let Some(close) = rest[open..].find(')') else {
            break;
        };
        let inner = &rest[open..open + close + 1];
        out.push_str(&rest[..open]);
        if !api(inner) {
            out.push_str(inner);
        }
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out.split(". ")
        .filter(|sentence| !api(sentence))
        .collect::<Vec<_>>()
        .join(". ")
        .trim_end_matches('.')
        .to_string()
}

/// One line for a gap's construct, target, reason and subject.
pub fn gap_text(gap: &CapabilityGap) -> String {
    let why = match &gap.kind {
        GapKind::Approximation | GapKind::Unsupported => reason(gap),
        GapKind::Unrepresentable(e) => e.to_string(),
        _ => "not expressible".to_string(),
    };
    let mut text = format!("{} on {}: {why}", gap.construct, gap.target);
    if let Some(subject) = &gap.subject {
        text.push_str(&format!(" ({subject})"));
    }
    escape(&text)
}

/// Each gap, the arguments that accept it, and what lifts it.
pub fn gap_lines(policy: &Policy, gaps: &[CapabilityGap], consent: &Consent) -> String {
    let options = consent.lower_options();
    let mut s = String::new();
    for gap in gaps {
        s.push_str(&format!("  - {}\n", gap_text(gap)));
        let accept = target::accept_args(gap);
        if accept.is_empty() {
            s.push_str("      accept: no argument accepts it\n");
        } else {
            s.push_str(&format!("      accept: {}\n", accept.join(" or ")));
        }
        if let Some(lift) = target::lift_of(policy, gap, &options) {
            s.push_str(&format!(
                "      lift: {}\n",
                target::command_terms(&lift.to_string())
            ));
        }
    }
    s
}

fn gap_json(policy: &Policy, gap: &CapabilityGap, consent: &Consent) -> Value {
    json!({
        "construct": gap.construct.as_str(),
        "kind": target::gap_kind(&gap.kind),
        "subject": gap.subject,
        "message": gap_text(gap),
        "accept": target::accept_args(gap),
        "lift": target::lift_json(target::lift_of(policy, gap, &consent.lower_options())),
    })
}

/// The answer of a check.
enum Answer {
    Enforceable {
        plan: Option<Box<Plan>>,
        relaxed: Vec<Relaxed>,
    },
    Gaps(Vec<CapabilityGap>),
    Refused(Failure),
}

/// `procage check`.
pub fn main(args: &mut Args) -> i32 {
    let parsed = match parse(args) {
        Ok(p) => p,
        Err(usage) => return crate::usage_error(&usage, 2),
    };
    let json_error = |kind: &str, f: &Failure| {
        out::print_json(
            &json!({"version": 1, "error": {"kind": kind, "message": f.message, "hint": f.hint}}),
        );
    };
    let loaded = match source::load(&parsed.policy) {
        Ok(l) => l,
        Err(e) => {
            if parsed.json {
                json_error("invalid", &e.0);
            } else {
                out::eprint(&e.0.render("check"));
            }
            return 2;
        }
    };
    let policy = &loaded.policy;
    let (target, host) = match parsed.target {
        Some(t) => (Some(t), false),
        None => match target::host_target() {
            Ok(t) => (Some(t), true),
            Err(_) => (None, true),
        },
    };
    let answer = match (target, host) {
        (None, _) => Answer::Refused(
            target::host_target()
                .err()
                .unwrap_or_else(|| Failure::new("no target")),
        ),
        (Some(t), false) => match target::fit(policy, t, &parsed.consent) {
            Ok((_, plan, relaxed)) => Answer::Enforceable {
                plan: Some(Box::new(plan)),
                relaxed,
            },
            Err(Unfit::Gaps(gaps)) => Answer::Gaps(gaps),
            Err(Unfit::Other(e)) => Answer::Refused(Failure::of_error(&e, None)),
        },
        (Some(t), true) => {
            let options = parsed.consent.cage_options();
            match Cage::fit(policy, &options, &parsed.consent.relax) {
                Ok((_cage, relaxed)) => Answer::Enforceable {
                    plan: target::fit(policy, t, &parsed.consent)
                        .ok()
                        .map(|(_, p, _)| Box::new(p)),
                    relaxed,
                },
                Err(CageError::Lower(LowerError::Gaps(gaps))) => Answer::Gaps(gaps),
                Err(e) => Answer::Refused(Failure::of_error(&e, e.hint())),
            }
        }
    };
    let target_name = target.map(target::target_name);
    let code = match &answer {
        Answer::Enforceable { .. } => 0,
        _ => 1,
    };
    if parsed.json {
        let (relaxed, approximated, gaps, error) = match &answer {
            Answer::Enforceable { plan, relaxed } => (
                relaxed.iter().map(target::relaxed_json).collect(),
                degradations(plan.as_deref()),
                Vec::new(),
                Value::Null,
            ),
            Answer::Gaps(gaps) => (
                Vec::new(),
                Vec::new(),
                gaps.iter()
                    .map(|g| gap_json(policy, g, &parsed.consent))
                    .collect(),
                Value::Null,
            ),
            Answer::Refused(f) => (Vec::new(), Vec::new(), Vec::new(), f.json()),
        };
        out::print_json(&json!({
            "version": 1,
            "target": target_name,
            "host": host,
            "enforceable": code == 0,
            "relaxed": relaxed,
            "approximated": approximated,
            "gaps": gaps,
            "error": error,
        }));
        return code;
    }
    let on = match (&target_name, host) {
        (Some(t), true) => format!("this host ({t})"),
        (Some(t), false) => t.clone(),
        (None, _) => "this host".into(),
    };
    let mut s = String::new();
    match &answer {
        Answer::Enforceable { plan, relaxed } => {
            if relaxed.is_empty() && degradations(plan.as_deref()).is_empty() {
                s.push_str(&format!(
                    "{}: enforceable as written on {on}\n",
                    loaded.label
                ));
            } else {
                s.push_str(&format!(
                    "{}: enforceable on {on} with what you accepted:\n",
                    loaded.label
                ));
                for r in relaxed {
                    s.push_str(&format!("  - relaxed: {}\n", escape(&r.to_string())));
                }
                if let Some(plan) = plan {
                    for d in plan.degradations() {
                        s.push_str(&format!(
                            "  - approximated: {}: {}\n",
                            d.construct,
                            escape(d.note)
                        ));
                    }
                }
            }
            out::print(&s);
        }
        Answer::Gaps(gaps) => {
            s.push_str(&format!(
                "{}: not enforceable as written on {on}: {} capability gap(s)\n",
                loaded.label,
                gaps.len()
            ));
            s.push_str(&gap_lines(policy, gaps, &parsed.consent));
            out::print(&s);
        }
        Answer::Refused(f) => {
            out::print(&format!("{}: {on} cannot cage it\n", loaded.label));
            out::eprint(&f.render("check"));
        }
    }
    code
}

fn degradations(plan: Option<&Plan>) -> Vec<Value> {
    plan.map(|p| {
        p.degradations()
            .iter()
            .map(|d| json!({"construct": d.construct.as_str(), "note": d.note}))
            .collect()
    })
    .unwrap_or_default()
}
