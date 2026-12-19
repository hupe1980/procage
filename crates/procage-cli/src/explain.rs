//! `procage explain`: why a path is allowed or denied, and the narrowest
//! policy edit that would change a denial.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

use procage::policy::explain::{
    Answer, Change, Context, Decider, Decision, ExplainError, Explainer, Op, Question,
};
use procage::policy::{Access, FsRule, Target};
use procage::{Cage, CageOptions, SpawnArgs};
use serde_json::{Value, json};

use crate::args::{Arg, Args, Usage, lossy};
use crate::check::{consent_flag, target_flag};
use crate::out::{self, Failure, escape, path_json, path_text};
use crate::source::{self, PolicyArgs};
use crate::target::{self, Consent};

#[derive(Debug, Default)]
struct ExplainArgs {
    policy: PolicyArgs,
    target: Option<Target>,
    consent: Consent,
    grants: Vec<(String, OsString)>,
    json: bool,
    operands: Vec<OsString>,
}

fn parse(args: &mut Args) -> Result<(ExplainArgs, Op, OsString), Usage> {
    let mut out = ExplainArgs::default();
    while let Some(arg) = args.next_arg()? {
        match arg {
            Arg::Value(v) => out.operands.push(v),
            Arg::End => out.operands.extend(args.take_rest()),
            Arg::Flag(name, inline) => {
                if out.policy.flag(args, &name, inline.clone())?
                    || consent_flag(args, &name, inline.clone(), &mut out.consent)?
                {
                    continue;
                }
                match name.as_str() {
                    "--target" => out.target = Some(target_flag(args, &name, inline, out.target)?),
                    "--grant" => out.grants.push(crate::run::grant(args, &name, inline)?),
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
    let [op, path] = <[OsString; 2]>::try_from(std::mem::take(&mut out.operands))
        .map_err(|_| args.usage("give the operation and the path: read|write|exec PATH"))?;
    let op = match op.as_bytes() {
        b"read" => Op::Read,
        b"write" => Op::Write,
        b"exec" => Op::Exec,
        _ => {
            return Err(args.usage(format!(
                "unknown operation {} (read, write or exec)",
                lossy(&op)
            )));
        }
    };
    Ok((out, op, path))
}

/// A policy rule as the policy format writes it.
fn rule_json(rule: &FsRule) -> Value {
    serde_json::to_value(rule).unwrap_or(Value::Null)
}

/// The base's revision on `target` (`sha256:…`), as receipts record it.
fn revision(base: procage::policy::Base, target: Target) -> Option<String> {
    let system = match target {
        Target::MacOs => procage::policy::base::BaseSystem::MacOs,
        _ => procage::policy::base::BaseSystem::Linux,
    };
    procage::base_revision(base, system)
}

pub fn by_json(by: &Decider, target: Target) -> Value {
    match by {
        Decider::Rule(rule) => json!({"kind": "rule", "rule": rule_json(rule)}),
        Decider::Grant(name) => json!({"kind": "grant", "name": name.as_str()}),
        Decider::HardDeny(class) => json!({"kind": "hard-deny", "class": class.to_string()}),
        Decider::Base(base) => {
            json!({
                "kind": "base",
                "base": serde_json::to_value(base).unwrap_or(Value::Null),
                "revision": revision(*base, target),
            })
        }
        Decider::Layer => json!({"kind": "layer"}),
        Decider::Setting(name) => json!({"kind": "setting", "name": name}),
        Decider::Unhandled => json!({"kind": "unhandled"}),
        Decider::Default => json!({"kind": "default"}),
        _ => json!({"kind": "none"}),
    }
}

fn by_text(by: &Decider, target: Target) -> String {
    match by {
        Decider::Rule(rule) => format!("the policy's rule {}", compact(&rule_json(rule))),
        Decider::Grant(name) => format!("the grant {}", name.as_str()),
        Decider::HardDeny(class) => format!("the {class} hard-deny class"),
        Decider::Base(base) => format!(
            "the base {} (revision {})",
            compact(&serde_json::to_value(base).unwrap_or(Value::Null)),
            revision(*base, target).unwrap_or_default()
        ),
        Decider::Layer => "a rule of the policy's raw layer".into(),
        Decider::Setting(name) => format!("the policy's {name} setting"),
        Decider::Unhandled => "nothing: the backend does not handle this access".into(),
        Decider::Default => "the default (nothing in the policy allows it)".into(),
        _ => "nothing".into(),
    }
}

fn compact(value: &Value) -> String {
    escape(&serde_json::to_string(value).unwrap_or_default())
}

fn change_json(change: &Change) -> Value {
    match change {
        Change::Add(rule) => json!({"add": rule_json(rule)}),
        Change::Remove(rule) => json!({"remove": rule_json(rule)}),
        Change::Waive(class) => json!({"waive": class.to_string()}),
        _ => json!({"other": format!("{change:?}")}),
    }
}

/// A change as a policy edit, and the `run` flag that makes it, if any.
fn change_text(change: &Change) -> String {
    match change {
        Change::Add(rule) => {
            let flag = match (rule.access, &rule.target) {
                (Access::Read, procage::policy::FsTarget::Literal(p)) => {
                    format!(" (for one run: --read {})", path_text(p.as_bytes()))
                }
                (Access::Write, procage::policy::FsTarget::Literal(p)) => {
                    format!(" (for one run: --write {})", path_text(p.as_bytes()))
                }
                _ => String::new(),
            };
            format!("add to \"fs\": {}{flag}", compact(&rule_json(rule)))
        }
        Change::Remove(rule) => format!(
            "remove from \"fs\": {} (weakens a protection)",
            compact(&rule_json(rule))
        ),
        Change::Waive(class) => format!("add to \"waive\": \"{class}\" (weakens a hard deny)"),
        _ => escape(&format!("{change:?}")),
    }
}

fn decision_name(d: Decision) -> &'static str {
    match d {
        Decision::Allowed => "allowed",
        Decision::Denied => "denied",
        _ => "not-modelled",
    }
}

/// `path` made absolute against the working directory, with the longest
/// part that exists resolved (links, `..`); the rest is kept as written.
fn resolve(path: &OsString) -> std::path::PathBuf {
    let Ok(abs) = std::path::absolute(path) else {
        return path.into();
    };
    let mut rest = Vec::new();
    let mut head = abs.as_path();
    loop {
        if let Ok(real) = head.canonicalize() {
            return rest.iter().rev().fold(real, |p, c| p.join(c));
        }
        match (head.parent(), head.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                head = parent;
            }
            _ => return abs,
        }
    }
}

/// `procage explain`.
pub fn main(args: &mut Args) -> i32 {
    let (parsed, op, path) = match parse(args) {
        Ok(p) => p,
        Err(usage) => return crate::usage_error(&usage, 2),
    };
    let fail = |f: Failure| {
        out::eprint(&f.render("explain"));
        2
    };
    let loaded = match source::load(&parsed.policy) {
        Ok(l) => l,
        Err(e) => return fail(e.0),
    };
    let mut note = None;
    // Another target's paths are not this host's: made absolute only.
    let path = match parsed.target {
        Some(_) => std::path::absolute(&path).unwrap_or_else(|_| path.into()),
        None => resolve(&path),
    };
    // The cage answers for a path whose directory exists; for a deeper
    // path that does not exist yet, the host's plan answers for its form.
    let target = match parsed.target {
        Some(t) => Some(t),
        None if path.parent().is_some_and(|p| !p.exists()) => {
            note = Some(format!(
                "{} does not exist yet; the answer is for this path once created",
                path_text(path.as_os_str().as_bytes())
            ));
            match target::host_target() {
                Ok(t) => Some(t),
                Err(f) => return fail(f),
            }
        }
        None => None,
    };
    let path = path.into_os_string();
    let (answer, target, asked): (Answer, Target, Vec<u8>) = match target {
        None => {
            let target = match target::host_target() {
                Ok(t) => t,
                Err(f) => return fail(f),
            };
            let options = CageOptions::default().with_lower(parsed.consent.lower_options());
            let cage = match Cage::fit(&loaded.policy, &options, &parsed.consent.relax) {
                Ok((cage, _)) => cage,
                Err(e) => return fail(Failure::of_error(&e, e.hint())),
            };
            let mut spawn_args = SpawnArgs::new();
            for (name, p) in &parsed.grants {
                spawn_args = spawn_args.grant(name, p);
            }
            match cage.explain_with(op.clone(), &path, &spawn_args) {
                Ok(a) => (a, target, path.as_bytes().to_vec()),
                Err(e) => return fail(Failure::of_error(&e, e.hint())),
            }
        }
        Some(target) => {
            let (fitted, _, _) = match target::fit(&loaded.policy, target, &parsed.consent) {
                Ok(x) => x,
                Err(target::Unfit::Gaps(gaps)) => {
                    return fail(Failure::new(format!(
                        "{} has capability gaps on {}:\n{}",
                        loaded.label,
                        target::target_name(target),
                        crate::check::gap_lines(&loaded.policy, &gaps, &parsed.consent).trim_end()
                    )));
                }
                Err(target::Unfit::Other(e)) => return fail(Failure::of_error(&e, None)),
            };
            let explainer = match Explainer::new(&fitted, target, &parsed.consent.lower_options()) {
                Ok(e) => e,
                Err(e) => return fail(Failure::of_error(&e, None)),
            };
            let mut context = Context::default();
            for (name, p) in &parsed.grants {
                let (Ok(name), Ok(p)) = (
                    procage::policy::GrantName::new(name),
                    procage::policy::AbsPath::new(p.as_bytes()),
                ) else {
                    return fail(Failure::new(format!(
                        "--grant {name}: the path must be absolute"
                    )));
                };
                context.grants.push((name, p));
            }
            let mut asked = path.as_bytes().to_vec();
            let answer = loop {
                match explainer.explain(&Question::new(op.clone(), asked.clone()), &context) {
                    Ok(a) => break a,
                    Err(ExplainError::NotCanonical { canonical: Some(c) })
                        if c.as_bytes() != asked =>
                    {
                        note = Some(format!(
                            "asked about {} (the form {} matches)",
                            path_text(c.as_bytes()),
                            target::target_name(target)
                        ));
                        asked = c.as_bytes().to_vec();
                    }
                    Err(e) => return fail(Failure::new(format!("{}: {e}", lossy(&path)))),
                }
            };
            (answer, target, asked)
        }
    };
    let code = match answer.decision {
        Decision::Allowed => 0,
        Decision::Denied => 1,
        _ => 2,
    };
    if parsed.json {
        out::print_json(&json!({
            "version": 1,
            "op": op.to_string(),
            "path": path_json(&asked),
            "target": target::target_name(target),
            "decision": decision_name(answer.decision),
            "by": by_json(&answer.by, target),
            "caveat": answer.caveat,
            "remedy": answer.remedy.as_ref().map(|r| json!({
                "changes": r.changes.iter().map(change_json).collect::<Vec<_>>(),
                "accept": r.accept.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            })),
        }));
        return code;
    }
    let mut s = String::new();
    if let Some(note) = note {
        s.push_str(&format!("note: {note}\n"));
    }
    let verb = match answer.decision {
        Decision::Allowed => "allowed",
        Decision::Denied => "denied",
        _ => "not modelled (no answer is given rather than a guess)",
    };
    s.push_str(&format!(
        "{} {}: {verb} on {}\n  by: {}\n",
        op,
        path_text(&asked),
        target::target_name(target),
        by_text(&answer.by, target)
    ));
    if let Some(caveat) = answer.caveat {
        s.push_str(&format!("  caveat: {}\n", escape(caveat)));
    }
    match &answer.remedy {
        Some(remedy) => {
            let all = if remedy.changes.len() + remedy.accept.len() > 1 {
                " (all of these)"
            } else {
                ""
            };
            s.push_str(&format!("  to allow it, change the policy{all}:\n"));
            for c in &remedy.changes {
                s.push_str(&format!("    - {}\n", change_text(c)));
            }
            for c in &remedy.accept {
                s.push_str(&format!(
                    "    - add to \"accept\": \"{c}\" (or --accept {c})\n"
                ));
            }
        }
        None if answer.decision == Decision::Denied => {
            s.push_str("  no policy change procage knows would allow it\n");
        }
        None => {}
    }
    out::print(&s);
    code
}
