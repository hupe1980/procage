//! `procage lower`: the Seatbelt profile or the Linux plan a policy lowers
//! to. Diagnostic output: it may change in any release.

use procage::policy::{LowerError, Plan, Target, lower};

use crate::args::{Arg, Args, Usage};
use crate::check::{consent_flag, target_flag};
use crate::out::{self, Failure};
use crate::source::{self, PolicyArgs};
use crate::target::{self, Consent};

/// `procage lower`.
pub fn main(args: &mut Args) -> i32 {
    let mut policy = PolicyArgs::default();
    let mut target: Option<Target> = None;
    let mut consent = Consent::default();
    let parsed: Result<(), Usage> = (|| {
        while let Some(arg) = args.next_arg()? {
            match arg {
                Arg::Value(v) => policy.operand(args, v)?,
                Arg::End => return Err(args.usage("unexpected `--`")),
                Arg::Flag(name, inline) => {
                    if policy.flag(args, &name, inline.clone())?
                        || (name == "--accept"
                            && consent_flag(args, &name, inline.clone(), &mut consent)?)
                    {
                        continue;
                    }
                    match name.as_str() {
                        "--target" => target = Some(target_flag(args, &name, inline, target)?),
                        _ => return Err(args.unknown(&name)),
                    }
                }
            }
        }
        policy.require(args)
    })();
    if let Err(usage) = parsed {
        return crate::usage_error(&usage, 2);
    }
    let fail = |f: Failure| {
        out::eprint(&f.render("lower"));
        2
    };
    let loaded = match source::load(&policy) {
        Ok(l) => l,
        Err(e) => return fail(e.0),
    };
    let target = match target.map(Ok).unwrap_or_else(target::host_target) {
        Ok(t) => t,
        Err(f) => return fail(f),
    };
    match lower(&loaded.policy, target, &consent.lower_options()) {
        Ok(Plan::Seatbelt(plan)) => {
            let mut s = format!(
                ";; {} for {} ({} rules); diagnostic output\n",
                loaded.label,
                target::target_name(target),
                plan.rule_count
            );
            for (name, value) in &plan.params {
                s.push_str(&format!(";; param {name} = {}\n", out::escape(value)));
            }
            s.push_str(&plan.profile);
            if !plan.profile.ends_with('\n') {
                s.push('\n');
            }
            out::print(&s);
            0
        }
        Ok(Plan::Linux(plan)) => {
            out::print(&format!(
                "# {} for {}; diagnostic output\n{plan:#?}\n",
                loaded.label,
                target::target_name(target)
            ));
            0
        }
        Ok(_) => fail(Failure::new("no plan for this target")),
        Err(LowerError::Gaps(gaps)) => fail(Failure::new(format!(
            "{} has capability gaps on {}:\n{}",
            loaded.label,
            target::target_name(target),
            crate::check::gap_lines(&loaded.policy, &gaps, &consent).trim_end()
        ))),
        Err(e) => fail(Failure::of_error(&e, None)),
    }
}
