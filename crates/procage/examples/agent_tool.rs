//! An agent's tool call: run a command in the agent's workspace, and when
//! the sandbox denied something, show what and offer the narrowest grant.
//!
//! ```text
//! cargo run --example agent_tool
//! ```
//!
//! The command writes a file outside the workspace, and `.envrc` in it (a
//! file a shell hook later runs: the trust-handoff class denies it). The
//! first run is denied both; the example lists the violations by kind,
//! asks `suggest` for the change that would allow each, approves only
//! changes that grant a path (never one that lifts a protection: that is
//! the user's call), and runs the command again under the widened policy:
//! the note is written, `.envrc` is still denied. On Linux, file denials
//! come from Landlock, which reports them only to the audit subsystem: the
//! record lists refused system calls only, so there is nothing to suggest.

use std::process::Command;

use procage::policy::{AbsPath, Policy, presets};
use procage::{Cage, CageOptions, Output, ViolationKind, suggest};

fn main() {
    if let Err(e) = run() {
        eprintln!("agent_tool: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::fs::canonicalize(std::env::temp_dir())?
        .join(format!("procage-agent-tool-{}", std::process::id()));
    let workspace = base.join("workspace");
    let outside = base.join("outside");
    std::fs::create_dir_all(&workspace)?;
    std::fs::create_dir_all(&outside)?;
    let target = outside.join("note.txt");
    let script = format!(
        "echo hello > '{}'; echo 'export X=1' > .envrc",
        target.display()
    );

    let mut policy = presets::agent_workspace::v3(&AbsPath::try_from(workspace.as_path())?);
    let first = tool(&policy, &script)?;
    println!("first run: {}", first.status);
    let mut approved = 0;
    for v in &first.violations {
        // `kind` is the same on every OS; `operation` is the OS's own name.
        if v.kind == ViolationKind::Other {
            continue;
        }
        println!("  denied ({}): {v}", v.kind);
        match suggest(&policy, v) {
            Some(s) if !s.weakens() => {
                println!("  approved: {s}");
                policy = s.apply(&policy);
                approved += 1;
            }
            Some(s) => println!("  not approved (lifts a protection): {s}"),
            None => {}
        }
    }
    if approved == 0 {
        println!(
            "nothing to approve ({} violations recorded)",
            first.violations.len()
        );
    } else {
        let second = tool(&policy, &script)?;
        println!("second run: {}", second.status);
        println!("wrote: {}", std::fs::read_to_string(&target)?.trim());
        println!(".envrc written: {}", workspace.join(".envrc").exists());
    }
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// The tool: `script` in a cage of `policy` that reports violations.
fn tool(policy: &Policy, script: &str) -> Result<Output, Box<dyn std::error::Error>> {
    let cage = Cage::with_options(policy, &CageOptions::default().with_violations())?;
    Ok(cage.output(Command::new("/bin/sh").args(["-c", script]))?)
}
