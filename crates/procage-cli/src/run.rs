//! `procage run`: cage a command, pass its status through, show what was
//! denied.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::mpsc;
use std::time::Duration;

use procage::policy::explain::{Decision, Op};
use procage::policy::{AbsPath, Access, Allowlist, FsRule, LowerError, Network, Policy};
use procage::{Cage, CageError, CageOptions, Receipt, SpawnArgs, SpawnError, Violations};
use serde_json::{Value, json};

use crate::args::{Arg, Args, Usage, lossy};
use crate::out::{self, Failure, escape, path_json, path_text};
use crate::source::{self, PolicyArgs};
use crate::sys;
use crate::target::{self, Consent};

/// The status of a run procage could not start under the cage.
pub const CANNOT_RUN: i32 = 125;
/// The program exists but cannot be executed.
pub const NOT_EXECUTABLE: i32 = 126;
/// The program was not found.
pub const NOT_FOUND: i32 = 127;

#[derive(Debug, Default)]
struct RunArgs {
    policy: PolicyArgs,
    grants: Vec<(String, OsString)>,
    read: Vec<OsString>,
    write: Vec<OsString>,
    hosts: Vec<String>,
    consent: Consent,
    no_violations: bool,
    receipt: Option<OsString>,
    report: Option<OsString>,
    quiet: bool,
    dry_run: bool,
    dir: Option<OsString>,
    command: Vec<OsString>,
}

fn parse(args: &mut Args) -> Result<RunArgs, Usage> {
    let mut out = RunArgs::default();
    let mut ended = false;
    while let Some(arg) = args.next_arg()? {
        match arg {
            Arg::End => {
                ended = true;
                break;
            }
            Arg::Value(v) => {
                return Err(args.usage(format!(
                    "unexpected {}: put the command after `--`",
                    lossy(&v)
                )));
            }
            Arg::Flag(name, inline) => {
                if out.policy.flag(args, &name, inline.clone())? {
                    continue;
                }
                match name.as_str() {
                    "--grant" => out.grants.push(grant(args, &name, inline)?),
                    "--read" => out.read.push(args.value(&name, inline)?),
                    "--write" => out.write.push(args.value(&name, inline)?),
                    "--allow-host" => out.hosts.push(args.text(&name, inline)?),
                    "--relax" => {
                        let v = args.text(&name, inline)?;
                        let r = target::parse_relax(&v).map_err(|m| args.usage(m))?;
                        out.consent.relax = out.consent.relax.clone().accept(r);
                    }
                    "--accept" => {
                        let v = args.text(&name, inline)?;
                        out.consent
                            .accept
                            .extend(target::parse_accept(&v).map_err(|m| args.usage(m))?);
                    }
                    "--no-violations" => {
                        args.no_value(&name, inline)?;
                        out.no_violations = true;
                    }
                    "--receipt" => out.receipt = Some(once(args, &name, inline, &out.receipt)?),
                    "--report" => out.report = Some(once(args, &name, inline, &out.report)?),
                    "--quiet" | "-q" => {
                        args.no_value(&name, inline)?;
                        out.quiet = true;
                    }
                    "--dry-run" => {
                        args.no_value(&name, inline)?;
                        out.dry_run = true;
                    }
                    "-C" | "--cwd" => out.dir = Some(once(args, &name, inline, &out.dir)?),
                    _ => return Err(args.unknown(&name)),
                }
            }
        }
    }
    out.policy.require(args)?;
    out.command = args.take_rest();
    if !out.dry_run && (!ended || out.command.is_empty()) {
        return Err(
            args.usage("no command: put it after `--` (procage run -p FILE -- CMD [ARG]...)")
        );
    }
    Ok(out)
}

fn once(
    args: &mut Args,
    name: &str,
    inline: Option<OsString>,
    set: &Option<OsString>,
) -> Result<OsString, Usage> {
    if set.is_some() {
        return Err(args.usage(format!("{name} is given twice")));
    }
    args.value(name, inline)
}

/// `NAME=PATH`, the name checked as the library checks grant names.
pub fn grant(
    args: &mut Args,
    flag: &str,
    inline: Option<OsString>,
) -> Result<(String, OsString), Usage> {
    let value = args.value(flag, inline)?;
    let bytes = value.as_bytes();
    let Some(eq) = bytes.iter().position(|&b| b == b'=') else {
        return Err(args.usage(format!("{flag} takes NAME=PATH, got {}", lossy(&value))));
    };
    let name = std::str::from_utf8(&bytes[..eq])
        .ok()
        .filter(|n| procage::policy::GrantName::new(n).is_ok())
        .ok_or_else(|| args.usage(format!("{flag}: invalid grant name in {}", lossy(&value))))?;
    Ok((
        name.to_string(),
        OsString::from(std::ffi::OsStr::from_bytes(&bytes[eq + 1..])),
    ))
}

/// One rule or host a flag added, as `(flag, value)`.
type Added = Vec<(&'static str, Vec<u8>)>;

/// A flag's path as a policy path: resolved if it exists, else made
/// absolute against the current directory.
fn flag_path(value: &OsString) -> Result<AbsPath, Failure> {
    let path = Path::new(value);
    let full = std::fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .map_err(|e| Failure::new(format!("{}: {e}", lossy(value))))?;
    AbsPath::try_from(full).map_err(|e| Failure::new(format!("{}: {e}", lossy(value))))
}

/// The policy with every flag's addition, and the additions.
fn effective(mut policy: Policy, args: &RunArgs) -> Result<(Policy, Added), Failure> {
    let mut added: Added = Vec::new();
    for (flag, values, access) in [
        ("--read", &args.read, Access::Read),
        ("--write", &args.write, Access::Write),
    ] {
        for value in values {
            let path = flag_path(value)?;
            added.push((flag, path.as_bytes().to_vec()));
            policy.fs.push(FsRule::tree(access, path));
        }
    }
    if !args.hosts.is_empty() {
        let Network::Proxy(list) = &policy.net else {
            return Err(Failure::new(
                "--allow-host adds to the policy's proxy allowlist, and this policy's network is not the proxy",
            )
            .hint(Some(format!(
                "set \"net\": {{\"proxy\": [{}]}} in the policy file",
                args.hosts
                    .iter()
                    .map(|h| format!("\"{}\"", escape(h)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))));
        };
        let entries: Vec<String> = list.entries().chain(args.hosts.iter().cloned()).collect();
        policy.net = Network::Proxy(
            Allowlist::new(entries)
                .map_err(|e| Failure::new(format!("--allow-host: {}", escape(&e.to_string()))))?,
        );
        for host in &args.hosts {
            added.push(("--allow-host", host.as_bytes().to_vec()));
        }
    }
    policy.validate().map_err(|errors| {
        let mut message = "the policy with the flags' additions contradicts itself:".to_string();
        for e in errors {
            message.push_str(&format!("\n  - {}", escape(&e.to_string())));
        }
        Failure::new(message)
    })?;
    Ok((policy, added))
}

/// Everything the report and the summary say.
#[derive(Default)]
struct Outcome {
    started: bool,
    status: Option<ExitStatus>,
    ended_by_signal: Option<i32>,
    violations: Option<Violations>,
    receipt: Option<Receipt>,
    error: Option<Failure>,
    writable_policy: bool,
}

/// `procage run`.
pub fn main(args: &mut Args) -> i32 {
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(usage) => return crate::usage_error(&usage, CANNOT_RUN),
    };
    let fail = |f: Failure| {
        out::eprint(&f.render("run"));
        CANNOT_RUN
    };
    let loaded = match source::load(&parsed.policy) {
        Ok(l) => l,
        Err(e) => return fail(e.0),
    };
    let (policy, added) = match effective(loaded.policy.clone(), &parsed) {
        Ok(x) => x,
        Err(f) => return fail(f),
    };
    if parsed.dry_run {
        if !added.is_empty() && !parsed.quiet {
            out::eprint(&format!(
                "procage run: added by flags: {}\n",
                added_text(&added)
            ));
        }
        out::print_json(&serde_json::to_value(&policy).unwrap_or(Value::Null));
        return 0;
    }
    // Caught from here on, so a signal before the spawn does not end
    // procage without its report.
    let (tx, signals) = mpsc::channel();
    if let Err(e) = sys::catch(tx) {
        return fail(Failure::new(format!("cannot catch signals: {e}")));
    }
    let mut options = CageOptions::default().with_lower(parsed.consent.lower_options());
    if !parsed.no_violations {
        options = options.with_violations();
    }
    let (cage, relaxed) = match Cage::fit(&policy, &options, &parsed.consent.relax) {
        Ok(x) => x,
        Err(CageError::Lower(LowerError::Gaps(gaps))) => {
            let mut text = format!(
                "procage run: nothing ran: this host cannot enforce {} as written\n",
                loaded.label
            );
            text.push_str(&crate::check::gap_lines(&policy, &gaps, &parsed.consent));
            text.push_str("hint: run where the host enforces it, or accept each gap with the argument shown (procage check explains each)\n");
            out::eprint(&text);
            return CANNOT_RUN;
        }
        Err(e) => return fail(Failure::of_error(&e, e.hint())),
    };
    let mut spawn_args = SpawnArgs::new();
    for (name, path) in &parsed.grants {
        spawn_args = spawn_args.grant(name, path);
    }

    // The files: never one the child may write, opened before it starts.
    let mut files: Vec<(File, bool)> = Vec::new();
    for (path, is_report) in [(&parsed.receipt, false), (&parsed.report, true)] {
        let Some(path) = path else { continue };
        match open_output(&cage, path, &spawn_args) {
            Ok(file) => files.push((file, is_report)),
            Err(f) => return fail(f),
        }
    }
    let mut outcome = Outcome::default();
    if let Some(file) = &loaded.file {
        outcome.writable_policy = matches!(
            cage.explain_with(Op::Write, file, &spawn_args)
                .map(|a| a.decision),
            Ok(Decision::Allowed)
        );
    }

    let mut command = Command::new(&parsed.command[0]);
    command.args(&parsed.command[1..]);
    if let Some(dir) = &parsed.dir {
        command.current_dir(dir);
    }
    let code = match cage.spawn_with(&mut command, &spawn_args) {
        Err(e) => {
            let code = spawn_exit(&e);
            outcome.error = Some(spawn_failure(&e, &parsed.command[0]));
            code
        }
        Ok(mut child) => {
            outcome.started = true;
            wait(&mut child, &signals, &mut outcome)
        }
    };
    for (file, is_report) in files {
        let text = if is_report {
            serde_json::to_string_pretty(&report(&outcome, &added, &relaxed, &policy))
                .unwrap_or_default()
        } else {
            match &outcome.receipt {
                Some(r) => r.to_json(),
                None => continue,
            }
        };
        if let Err(e) = write_out(file, &text) {
            out::eprint(
                &Failure::new(format!(
                    "cannot write the {}: {e}",
                    if is_report { "report" } else { "receipt" }
                ))
                .render("run"),
            );
        }
    }
    if let Some(error) = &outcome.error {
        out::eprint(&error.render("run"));
    } else if !parsed.quiet {
        out::eprint(&summary(&outcome, &added, &relaxed, &policy, &loaded.label));
    }
    code
}

/// Waits for the child, passing signals on, and ends the run.
fn wait(child: &mut procage::Child, rx: &mpsc::Receiver<i32>, outcome: &mut Outcome) -> i32 {
    let pid = child.id();
    let mut first = None;
    let mut ended = false;
    let status = loop {
        match child.wait_timeout(Duration::from_millis(100)) {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => {
                outcome.error = Some(Failure::new(format!("cannot wait for the command: {e}")));
                let _ = child.kill();
                break child.try_wait().ok().flatten();
            }
        }
        while let Ok(sig) = rx.try_recv() {
            if first.is_none() {
                first = Some(sig);
                let _ = sys::kill_group(pid, sig);
            } else if !ended {
                ended = true;
                let _ = child.kill();
            }
        }
    };
    // The receipt ends what is left of the run.
    outcome.receipt = child.receipt();
    outcome.violations = Some(child.violations());
    outcome.status = status;
    if ended {
        outcome.ended_by_signal = first;
        return 128 + first.unwrap_or(libc::SIGKILL);
    }
    match status {
        Some(s) => match (s.code(), s.signal()) {
            (Some(code), _) => code,
            (None, Some(sig)) => 128 + sig,
            _ => CANNOT_RUN,
        },
        None => CANNOT_RUN,
    }
}

/// The exit status of a spawn that failed: as a shell reports a program
/// it cannot run, else 125.
pub fn spawn_exit(error: &SpawnError) -> i32 {
    match error {
        SpawnError::Io(e) => match e.kind() {
            std::io::ErrorKind::NotFound => NOT_FOUND,
            std::io::ErrorKind::PermissionDenied => NOT_EXECUTABLE,
            _ if e.raw_os_error() == Some(libc::ENOEXEC) => NOT_EXECUTABLE,
            _ => CANNOT_RUN,
        },
        _ => CANNOT_RUN,
    }
}

fn spawn_failure(error: &SpawnError, program: &OsString) -> Failure {
    let failure = Failure::of_error(error, error.hint());
    match spawn_exit(error) {
        NOT_FOUND => Failure::new(format!("{}: command not found ({})", lossy(program), failure.message))
            .hint(Some("check the name, and that the policy's environment passes PATH (the presets do)".into())),
        NOT_EXECUTABLE => Failure::new(format!("{}: cannot execute ({})", lossy(program), failure.message))
            .hint(Some(
                "the file is not executable, or the policy does not let the command execute it (procage explain ... exec PATH)".into(),
            )),
        _ => failure,
    }
}

/// Opens a report or receipt file before the command starts: refused when
/// the cage lets the child write it, never through a link, a regular file
/// only, mode 0600.
fn open_output(cage: &Cage, path: &OsString, args: &SpawnArgs<'_>) -> Result<File, Failure> {
    let p = std::path::absolute(path).unwrap_or_else(|_| PathBuf::from(path));
    let answer = cage
        .explain_with(Op::Write, &p, args)
        .map_err(|e| Failure::of_error(&e, e.hint()))?;
    if answer.decision != Decision::Denied {
        return Err(Failure::new(format!(
            "{}: the caged command may write this path, so it could plant a link there; refusing",
            lossy(path)
        ))
        .hint(Some(
            "write the report or receipt outside every path the policy lets the command write"
                .into(),
        )));
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(sys::OPEN_FLAGS)
        .open(&p)
        .map_err(|e| {
            let why = if e.raw_os_error() == Some(libc::ELOOP) {
                "it is a symbolic link".to_string()
            } else {
                e.to_string()
            };
            Failure::new(format!("cannot open {}: {why}", lossy(path)))
        })?;
    let meta = file
        .metadata()
        .map_err(|e| Failure::new(format!("{}: {e}", lossy(path))))?;
    if !meta.is_file() {
        return Err(Failure::new(format!(
            "{} is not a regular file",
            lossy(path)
        )));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .and_then(|()| file.set_len(0))
        .map_err(|e| Failure::new(format!("{}: {e}", lossy(path))))?;
    Ok(file)
}

fn write_out(mut file: File, text: &str) -> std::io::Result<()> {
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn added_text(added: &Added) -> String {
    added
        .iter()
        .map(|(flag, v)| format!("{flag} {}", path_text(v)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The violations with the library's suggestion for each.
fn violation_rows(
    violations: &Violations,
    policy: &Policy,
) -> Vec<(procage::Violation, Option<procage::Suggestion>)> {
    violations
        .iter()
        .map(|v| (v.clone(), procage::suggest(policy, v)))
        .collect()
}

fn report(
    outcome: &Outcome,
    added: &Added,
    relaxed: &[procage::policy::Relaxed],
    policy: &Policy,
) -> Value {
    let violations: Vec<Value> = outcome
        .violations
        .as_ref()
        .map(|vs| {
            violation_rows(vs, policy)
                .into_iter()
                .map(|(v, s)| {
                    json!({
                        "process": v.process,
                        "pid": v.pid,
                        "operation": v.operation,
                        "kind": v.kind.as_str(),
                        "target": v.target,
                        "denied_by": v.denied_by.to_string(),
                        "repeats": v.repeats,
                        "suggestion": s.map(|s| json!({"text": s.to_string(), "weakens": s.weakens()})),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "version": 1,
        "started": outcome.started,
        "exit": outcome.status.map(|s| json!({"code": s.code(), "signal": s.signal()})),
        "ended_by_signal": outcome.ended_by_signal,
        "added": added.iter().map(|(f, v)| json!({"flag": f, "value": path_json(v)})).collect::<Vec<_>>(),
        "relaxed": relaxed.iter().map(target::relaxed_json).collect::<Vec<_>>(),
        "policy_writable_by_child": outcome.writable_policy,
        "coverage": outcome.violations.as_ref().map(|v| v.coverage().to_string()),
        "violations": violations,
        "error": outcome.error.as_ref().map(Failure::json),
        "receipt": outcome.receipt.as_ref().and_then(|r| serde_json::from_str::<Value>(&r.to_json()).ok()),
    })
}

fn summary(
    outcome: &Outcome,
    added: &Added,
    relaxed: &[procage::policy::Relaxed],
    policy: &Policy,
    label: &str,
) -> String {
    let mut s = String::new();
    let line = |s: &mut String, text: String| {
        s.push_str("procage: ");
        s.push_str(&text);
        s.push('\n');
    };
    let ended = match (outcome.ended_by_signal, outcome.status) {
        (Some(sig), _) => format!("the run was ended after {}", sys::signal_name(sig)),
        (None, Some(st)) => match (st.code(), st.signal()) {
            (Some(c), _) => format!("exit status {c}"),
            (None, Some(sig)) => format!("ended by {}", sys::signal_name(sig)),
            _ => "ended".into(),
        },
        (None, None) => "ended".into(),
    };
    let state = match &outcome.receipt {
        Some(r) if r.enforced_as_written => "enforced as written".to_string(),
        Some(r) => format!(
            "enforced with {} approximation(s) and {} relaxation(s)",
            r.approximations.len(),
            r.relaxations.len()
        ),
        None => "no receipt".into(),
    };
    line(&mut s, format!("{label}: {ended}; {state}"));
    if !added.is_empty() {
        line(&mut s, format!("added by flags: {}", added_text(added)));
    }
    for r in relaxed {
        line(
            &mut s,
            format!(
                "relaxed: {}",
                escape(&target::command_terms(&r.to_string()))
            ),
        );
    }
    if let Some(r) = &outcome.receipt {
        for a in &r.approximations {
            line(
                &mut s,
                format!("approximated: {}: {}", a.construct, escape(&a.note)),
            );
        }
    }
    if outcome.writable_policy {
        line(
            &mut s,
            "warning: the command may write its own policy file, so it could change what its next run allows".into(),
        );
    }
    if let Some(vs) = &outcome.violations {
        let rows = violation_rows(vs, policy);
        let observed = matches!(vs.coverage(), procage::Coverage::Observed);
        if rows.is_empty() {
            line(
                &mut s,
                format!(
                    "no denials reported ({})",
                    escape(&vs.coverage().to_string())
                ),
            );
        } else {
            let n = rows.len();
            line(
                &mut s,
                format!(
                    "{n} denial{}; each suggestion is shown, never applied (the command chose what to attempt):",
                    if n == 1 { "" } else { "s" }
                ),
            );
            for (v, sug) in rows {
                let mut text = format!(
                    "  {} (pid {}) {}",
                    escape(&v.process),
                    v.pid,
                    escape(&v.operation)
                );
                if let Some(t) = &v.target {
                    text.push_str(&format!(" {}", escape(t)));
                }
                text.push_str(&format!(": {}", escape(&v.denied_by.to_string())));
                if v.repeats > 1 {
                    text.push_str(&format!(" (x{})", v.repeats));
                }
                s.push_str(&text);
                s.push('\n');
                if let Some(sug) = sug {
                    let mark = if sug.weakens() { " [weakens]" } else { "" };
                    s.push_str(&format!(
                        "    suggestion{mark}: {}\n",
                        escape(&sug.to_string())
                    ));
                }
            }
            if !observed {
                line(
                    &mut s,
                    format!("note: {}", escape(&vs.coverage().to_string())),
                );
            }
            if vs.dropped() > 0 {
                line(
                    &mut s,
                    format!("{} more denial(s) were counted but not kept", vs.dropped()),
                );
            }
        }
    }
    s
}
