//! `procage diff`: what one policy allows that another does not, per target.

use procage::policy::explain::{DiffEntry, Direction, PathSet, diff};
use procage::policy::{Target, Tier};
use serde_json::{Value, json};

use crate::args::{Arg, Args, Usage};
use crate::check::consent_flag;
use crate::out::{self, Failure, escape, path_json, path_text};
use crate::source::{self, Origin, PolicyArgs};
use crate::target::{self, Consent};

/// The targets compared without `--target`.
fn default_targets() -> Vec<Target> {
    vec![
        Target::MacOs,
        Target::Linux {
            tier: Tier::T1,
            landlock_abi: target::DEFAULT_ABI,
        },
        Target::Linux {
            tier: Tier::T2,
            landlock_abi: target::DEFAULT_ABI,
        },
    ]
}

fn paths_json(paths: &PathSet) -> Value {
    match paths {
        PathSet::Every => json!("every"),
        PathSet::Literal(p) => json!({"literal": path_json(p)}),
        PathSet::Subpath(p) => json!({"subpath": path_json(p)}),
        PathSet::Regex(r) => json!({"regex": r}),
        PathSet::Ancestors(p) => json!({"ancestors": path_json(p)}),
        PathSet::Grant(g) => json!({"grant": g.as_str()}),
        PathSet::Class(c) => json!({"class": c.to_string()}),
        PathSet::Glob(g) => json!({"glob": g.to_string()}),
        PathSet::Other(o) => json!({"other": o}),
        _ => json!({"other": format!("{paths:?}")}),
    }
}

fn paths_text(paths: &PathSet) -> String {
    match paths {
        PathSet::Every => "every path".into(),
        PathSet::Literal(p) => path_text(p),
        PathSet::Subpath(p) => format!("{} and below", path_text(p)),
        PathSet::Regex(r) => format!("paths matching {}", escape(r)),
        PathSet::Ancestors(p) => format!("{} and the directories above it", path_text(p)),
        PathSet::Grant(g) => format!("the path bound to grant {}", g.as_str()),
        PathSet::Class(c) => format!("the {c} class's paths"),
        PathSet::Glob(g) => escape(&g.to_string()),
        PathSet::Other(o) => escape(o),
        _ => escape(&format!("{paths:?}")),
    }
}

fn entry_json(e: &DiffEntry) -> Value {
    json!({
        "direction": if e.direction == Direction::Loosens { "loosens" } else { "tightens" },
        "ops": e.ops.iter().map(|o| o.to_string()).collect::<Vec<_>>(),
        "paths": paths_json(&e.paths),
        "by": crate::explain::by_json(&e.by, e.target),
    })
}

/// The policy a gap list belongs to, for what lifts each gap.
fn a_or_b<'p>(
    gaps: &[procage::policy::CapabilityGap],
    a: &'p procage::policy::Policy,
    b: &'p procage::policy::Policy,
) -> &'p procage::policy::Policy {
    let t = gaps.first().map(|g| g.target);
    match t {
        Some(t)
            if procage::policy::lower(a, t, &procage::policy::LowerOptions::default()).is_ok() =>
        {
            b
        }
        _ => a,
    }
}

/// `procage diff`.
pub fn main(args: &mut Args) -> i32 {
    let mut files = Vec::new();
    let mut targets = Vec::new();
    let mut consent = Consent::default();
    let mut json_out = false;
    let parsed: Result<(), Usage> = (|| {
        while let Some(arg) = args.next_arg()? {
            match arg {
                Arg::Value(v) => files.push(v),
                Arg::End => files.extend(args.take_rest()),
                Arg::Flag(name, inline) => {
                    if name != "--relax" && consent_flag(args, &name, inline.clone(), &mut consent)?
                    {
                        continue;
                    }
                    match name.as_str() {
                        "--target" => {
                            let v = args.text(&name, inline)?;
                            targets.push(target::parse_target(&v).map_err(|m| args.usage(m))?);
                        }
                        "--json" => {
                            args.no_value(&name, inline)?;
                            json_out = true;
                        }
                        _ => return Err(args.unknown(&name)),
                    }
                }
            }
        }
        if files.len() != 2 {
            return Err(args.usage("give two policy files: OLD NEW"));
        }
        if files.iter().filter(|f| *f == "-").count() > 1 {
            return Err(args.usage("only one side can be standard input"));
        }
        Ok(())
    })();
    if let Err(usage) = parsed {
        return crate::usage_error(&usage, 2);
    }
    let mut policies = Vec::new();
    for file in &files {
        let pa = PolicyArgs {
            origin: Some(Origin::File(file.clone())),
            workspace: None,
        };
        match source::load(&pa) {
            Ok(l) => policies.push(l),
            Err(e) => {
                out::eprint(&e.0.render("diff"));
                return 2;
            }
        }
    }
    let explicit = !targets.is_empty();
    if !explicit {
        targets = default_targets();
    }
    let options = consent.lower_options();
    let (a, b) = (&policies[0].policy, &policies[1].policy);
    let mut results = Vec::new();
    let mut compared = 0;
    let mut differs = false;
    for &t in &targets {
        match diff(a, b, &[t], &options) {
            Ok(d) => {
                compared += 1;
                differs |= !d.is_empty();
                results.push((t, Ok(d)));
            }
            Err(procage::policy::LowerError::Gaps(gaps)) => {
                let lines = crate::check::gap_lines(a_or_b(&gaps, a, b), &gaps, &consent);
                results.push((
                    t,
                    Err(Failure::new(format!(
                        "capability gaps:\n{}",
                        lines.trim_end()
                    ))),
                ));
            }
            Err(e) => results.push((t, Err(Failure::of_error(&e, None)))),
        }
    }
    let failed = results.iter().any(|(_, r)| r.is_err());
    let code = if compared == 0 || (explicit && failed) {
        2
    } else if differs {
        1
    } else {
        0
    };
    if json_out {
        let targets: Vec<Value> = results
            .iter()
            .map(|(t, r)| match r {
                Ok(d) => json!({
                    "target": target::target_name(*t),
                    "compared": true,
                    "error": null,
                    "entries": d.entries.iter().map(entry_json).collect::<Vec<_>>(),
                    "settings": d.settings.iter().map(|(_, s)| *s).collect::<Vec<_>>(),
                }),
                Err(f) => json!({
                    "target": target::target_name(*t),
                    "compared": false,
                    "error": f.json(),
                    "entries": [],
                    "settings": [],
                }),
            })
            .collect();
        out::print_json(&json!({"version": 1, "targets": targets}));
        return code;
    }
    let mut s = String::new();
    for (t, r) in &results {
        let name = target::target_name(*t);
        match r {
            Ok(d) if d.is_empty() => s.push_str(&format!("{name}: no difference\n")),
            Ok(d) => {
                s.push_str(&format!("{name}:\n"));
                for e in &d.entries {
                    let sign = if e.direction == Direction::Loosens {
                        "+ NEW allows"
                    } else {
                        "- NEW no longer allows"
                    };
                    let ops: Vec<String> = e.ops.iter().map(|o| escape(&o.to_string())).collect();
                    s.push_str(&format!(
                        "  {sign} {} on {}\n",
                        ops.join(", "),
                        paths_text(&e.paths)
                    ));
                }
                for (_, setting) in &d.settings {
                    s.push_str(&format!("  ~ the {setting} setting differs\n"));
                }
            }
            Err(f) => s.push_str(&format!(
                "{name}: not compared: {}\n",
                f.message.replace('\n', "\n  ")
            )),
        }
    }
    out::print(&s);
    if compared == 0 {
        out::eprint(
            "procage diff: no target could be compared (each needs both policies to lower; --accept may help)\n",
        );
    }
    code
}
