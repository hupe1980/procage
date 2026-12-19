//! `procage`: check a sandbox policy, run a command under it and see what
//! was denied, explain a decision, diff two policies, print the lowered
//! profile or plan and the policy JSON Schema.
//!
//! A thin front end over the procage library's public API: it builds the
//! cage in its own process, as any caller does. It holds no state and reads
//! no configuration file and no environment variable.

#[cfg(not(unix))]
compile_error!("procage runs on macOS and Linux");

mod args;
mod check;
mod diff;
mod explain;
mod help;
mod lower;
mod out;
mod preset;
mod run;
mod schema;
mod source;
mod sys;
mod target;

use std::ffi::OsString;

use args::{Args, Usage};

/// Prints a usage error with the subcommand's usage line; `code` is the
/// subcommand's status for one.
pub(crate) fn usage_error(usage: &Usage, code: i32) -> i32 {
    let mut text = out::Failure::new(usage.message.clone()).render(usage.command);
    if let Some(line) = help::usage_line(usage.command) {
        text.push_str(line);
        text.push('\n');
    }
    let cmd = if usage.command.is_empty() {
        String::new()
    } else {
        format!(" {}", usage.command)
    };
    text.push_str(&format!("Try 'procage help{cmd}'.\n"));
    out::eprint(&text);
    code
}

/// Whether `-h` or `--help` comes before any `--`.
fn wants_help(rest: &[OsString]) -> bool {
    rest.iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "-h" || a == "--help")
}

fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();
    std::process::exit(dispatch(argv));
}

/// Runs the command line `argv` (program name first) and gives the exit
/// status.
fn dispatch(argv: Vec<OsString>) -> i32 {
    let mut argv = argv.into_iter().skip(1);
    let Some(first) = argv.next() else {
        out::eprint(help::TOP);
        return 2;
    };
    let rest: Vec<OsString> = argv.collect();
    let Some(command) = first.to_str() else {
        return usage_error(
            &Usage::new("", format!("unknown command {}", args::lossy(&first))),
            2,
        );
    };
    match command {
        "-h" | "--help" => {
            out::print(help::TOP);
            return 0;
        }
        "-V" | "--version" => {
            out::print(&format!(
                "procage {} (policy format version 2)\n",
                env!("CARGO_PKG_VERSION")
            ));
            return 0;
        }
        "help" => {
            let topic = rest.first().and_then(|t| t.to_str()).unwrap_or("");
            return match help::of(topic) {
                Some(text) => {
                    out::print(text);
                    0
                }
                None => usage_error(
                    &Usage::new("", format!("no help for {}", out::escape(topic))),
                    2,
                ),
            };
        }
        _ => {}
    }
    let Some(text) = help::of(command).filter(|_| command != "help") else {
        return usage_error(
            &Usage::new("", format!("unknown command {}", out::escape(command))),
            2,
        );
    };
    if wants_help(&rest) {
        out::print(text);
        return 0;
    }
    let mut args = Args::new(rest);
    match command {
        "run" => {
            args.set_command("run");
            run::main(&mut args)
        }
        "check" => {
            args.set_command("check");
            check::main(&mut args)
        }
        "explain" => {
            args.set_command("explain");
            explain::main(&mut args)
        }
        "diff" => {
            args.set_command("diff");
            diff::main(&mut args)
        }
        "lower" => {
            args.set_command("lower");
            lower::main(&mut args)
        }
        "schema" => {
            args.set_command("schema");
            schema::main(&mut args)
        }
        "preset" => {
            args.set_command("preset");
            preset::main(&mut args)
        }
        _ => usage_error(&Usage::new("", format!("unknown command {command}")), 2),
    }
}
