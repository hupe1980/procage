//! `procage schema`: the JSON Schema of the policy format.

use serde_json::Value;

use crate::args::{Arg, Args, Usage};
use crate::out::{self, Failure};

/// Format version 2.
pub const POLICY_V2: &str = include_str!("../../../schema/policy-v2.json");
/// Any version this build reads.
pub const POLICY: &str = include_str!("../../../schema/policy.json");

/// The version schemas this build reads, by format version.
pub const VERSIONS: &[(u32, &str)] = &[(2, POLICY_V2)];

/// `policy.json` with every version schema embedded under `$defs`, each
/// keeping its `$id`: a 2020-12 bundle that validates without fetching.
pub fn bundled() -> Value {
    let mut umbrella: Value = serde_json::from_str(POLICY).unwrap_or(Value::Null);
    let mut defs = serde_json::Map::new();
    for (version, text) in VERSIONS {
        let mut schema: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        if let Some(map) = schema.as_object_mut() {
            map.remove("$schema");
        }
        defs.insert(format!("policy-v{version}"), schema);
    }
    if let Some(map) = umbrella.as_object_mut() {
        map.insert("$defs".into(), Value::Object(defs));
    }
    umbrella
}

/// `procage schema`.
pub fn main(args: &mut Args) -> i32 {
    let mut version: Option<String> = None;
    let parsed: Result<(), Usage> = (|| {
        while let Some(arg) = args.next_arg()? {
            match arg {
                Arg::Value(v) if version.is_none() => {
                    version = Some(v.to_string_lossy().into_owned());
                }
                Arg::Value(_) | Arg::End => {
                    return Err(args.usage("give at most one format version"));
                }
                Arg::Flag(name, _) => return Err(args.unknown(&name)),
            }
        }
        Ok(())
    })();
    if let Err(usage) = parsed {
        return crate::usage_error(&usage, 2);
    }
    match version {
        None => {
            out::print_json(&bundled());
            0
        }
        Some(v) => match VERSIONS.iter().find(|(n, _)| n.to_string() == v) {
            Some((_, text)) => {
                out::print(text);
                0
            }
            None => {
                let known: Vec<String> = VERSIONS.iter().map(|(n, _)| n.to_string()).collect();
                out::eprint(
                    &Failure::new(format!(
                        "no schema for policy format version {}: this build reads version {}",
                        out::escape(&v),
                        known.join(", ")
                    ))
                    .render("schema"),
                );
                2
            }
        },
    }
}
