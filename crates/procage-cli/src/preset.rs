//! `procage preset`: the presets and their versions, or one as policy JSON.

use std::ffi::OsString;

use crate::args::{Arg, Args, Usage};
use crate::out::{self};
use crate::source::{self, NEWEST_PRESET, PRESETS};

/// `procage preset`.
pub fn main(args: &mut Args) -> i32 {
    let mut spec: Option<String> = None;
    let mut workspace: Option<OsString> = None;
    let parsed: Result<(), Usage> = (|| {
        while let Some(arg) = args.next_arg()? {
            match arg {
                Arg::Value(v) if spec.is_none() => {
                    spec = Some(
                        v.into_string()
                            .map_err(|_| args.usage("a preset name is text"))?,
                    );
                }
                Arg::Value(_) | Arg::End => return Err(args.usage("give one preset: NAME@V")),
                Arg::Flag(name, inline) => match name.as_str() {
                    "--workspace" => workspace = Some(args.value(&name, inline)?),
                    _ => return Err(args.unknown(&name)),
                },
            }
        }
        Ok(())
    })();
    if let Err(usage) = parsed {
        return crate::usage_error(&usage, 2);
    }
    let Some(spec) = spec else {
        let mut s = String::from("Presets (versioned and frozen; name one as NAME@V):\n\n");
        for (name, takes, what) in PRESETS {
            let ws = if *takes { " --workspace DIR" } else { "" };
            s.push_str(&format!(
                "  {:<18}{what}\n  {:<18}versions 1-{NEWEST_PRESET}; e.g. --preset {name}@{NEWEST_PRESET}{ws}\n\n",
                name, ""
            ));
        }
        s.push_str("`procage preset NAME@V [--workspace DIR]` prints one as a policy file to start from.\n");
        out::print(&s);
        return 0;
    };
    match source::load_preset(&spec, workspace.as_ref()) {
        Ok(policy) => {
            out::print_json(&serde_json::to_value(&policy).unwrap_or_default());
            0
        }
        Err(e) => {
            out::eprint(&e.0.render("preset"));
            2
        }
    }
}
