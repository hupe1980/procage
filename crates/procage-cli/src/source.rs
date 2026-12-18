//! Where a policy comes from: a file, standard input or a frozen preset.
//! Only the library's reader decides what a policy is.

use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;

use procage::policy::{AbsPath, Policy, presets};

use crate::args::{Args, Usage, lossy};
use crate::out::{Failure, escape};

/// The most bytes of a policy document read: policies are small.
pub const MAX_POLICY: u64 = 1 << 20;

/// The newest version of every preset.
pub const NEWEST_PRESET: u32 = 4;

/// The presets: name, whether it takes a workspace, what it allows.
pub const PRESETS: &[(&str, bool, &str)] = &[
    ("minimal", false, "a base profile and nothing else"),
    ("agent_readonly", true, "read a workspace, no network"),
    (
        "agent_workspace",
        true,
        "read, write and execute in a workspace, no network",
    ),
    (
        "build",
        true,
        "as agent_workspace, plus loopback network and Unix sockets in the workspace",
    ),
];

/// A preset by name and version, for `workspace` where it takes one.
pub fn preset(name: &str, version: u32, workspace: Option<&AbsPath>) -> Option<Policy> {
    use presets::{agent_readonly, agent_workspace, build, minimal};
    Some(match (name, version, workspace) {
        ("minimal", 1, None) => minimal::v1(),
        ("minimal", 2, None) => minimal::v2(),
        ("minimal", 3, None) => minimal::v3(),
        ("minimal", 4, None) => minimal::v4(),
        ("agent_readonly", 1, Some(w)) => agent_readonly::v1(w),
        ("agent_readonly", 2, Some(w)) => agent_readonly::v2(w),
        ("agent_readonly", 3, Some(w)) => agent_readonly::v3(w),
        ("agent_readonly", 4, Some(w)) => agent_readonly::v4(w),
        ("agent_workspace", 1, Some(w)) => agent_workspace::v1(w),
        ("agent_workspace", 2, Some(w)) => agent_workspace::v2(w),
        ("agent_workspace", 3, Some(w)) => agent_workspace::v3(w),
        ("agent_workspace", 4, Some(w)) => agent_workspace::v4(w),
        ("build", 1, Some(w)) => build::v1(w),
        ("build", 2, Some(w)) => build::v2(w),
        ("build", 3, Some(w)) => build::v3(w),
        ("build", 4, Some(w)) => build::v4(w),
        _ => return None,
    })
}

/// Where the policy comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A file, or `-` for standard input.
    File(OsString),
    /// `NAME@V`.
    Preset(String),
}

/// The policy arguments every subcommand that takes a policy shares.
#[derive(Debug, Clone, Default)]
pub struct PolicyArgs {
    pub origin: Option<Origin>,
    pub workspace: Option<OsString>,
}

impl PolicyArgs {
    /// Takes `-p`/`--policy`, `--preset` and `--workspace`; `false` for any
    /// other flag.
    pub fn flag(
        &mut self,
        args: &mut Args,
        name: &str,
        inline: Option<OsString>,
    ) -> Result<bool, Usage> {
        match name {
            "-p" | "--policy" => {
                let value = args.value(name, inline)?;
                self.set(args, Origin::File(value))?;
            }
            "--preset" => {
                let value = args.text(name, inline)?;
                self.set(args, Origin::Preset(value))?;
            }
            "--workspace" => {
                if self.workspace.is_some() {
                    return Err(args.usage("--workspace is given twice"));
                }
                self.workspace = Some(args.value(name, inline)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// A positional policy file (`check`).
    pub fn operand(&mut self, args: &Args, value: OsString) -> Result<(), Usage> {
        self.set(args, Origin::File(value))
    }

    fn set(&mut self, args: &Args, origin: Origin) -> Result<(), Usage> {
        if self.origin.is_some() {
            return Err(args.usage("give one policy: a file or --preset NAME@V"));
        }
        self.origin = Some(origin);
        Ok(())
    }

    pub fn require(&self, args: &Args) -> Result<(), Usage> {
        match (&self.origin, &self.workspace) {
            (None, _) => Err(args.usage(
                "no policy: give a policy file (-p FILE) or a preset (--preset NAME@V --workspace DIR)",
            )),
            (Some(Origin::File(_)), Some(_)) => Err(args.usage(
                "--workspace is for presets: a policy file names its own paths",
            )),
            _ => Ok(()),
        }
    }
}

/// A policy read and checked.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub policy: Policy,
    /// The policy file, when it was one (not standard input or a preset).
    pub file: Option<PathBuf>,
    /// What to call it in messages.
    pub label: String,
}

/// Why a policy could not be read: the document is invalid (exit 2 in the
/// analysis subcommands) or something else went wrong.
#[derive(Debug, Clone)]
pub struct LoadError(pub Failure);

/// Reads the policy `args` name.
pub fn load(args: &PolicyArgs) -> Result<Loaded, LoadError> {
    match &args.origin {
        Some(Origin::File(path)) => {
            let (text, file) = read_document(path)?;
            let label = match &file {
                Some(_) => lossy(path),
                None => "standard input".into(),
            };
            let policy = read_policy(&text, &label)?;
            Ok(Loaded {
                policy,
                file,
                label,
            })
        }
        Some(Origin::Preset(spec)) => {
            let policy = load_preset(spec, args.workspace.as_ref())?;
            Ok(Loaded {
                policy,
                file: None,
                label: format!("preset {}", escape(spec)),
            })
        }
        None => Err(LoadError(Failure::new("no policy given"))),
    }
}

/// The bytes of a document: a file, or standard input for `-`, at most
/// [`MAX_POLICY`] bytes.
pub fn read_document(path: &OsString) -> Result<(Vec<u8>, Option<PathBuf>), LoadError> {
    let mut text = Vec::new();
    let file = if path == "-" {
        std::io::stdin()
            .lock()
            .take(MAX_POLICY + 1)
            .read_to_end(&mut text)
            .map_err(|e| LoadError(Failure::new(format!("cannot read standard input: {e}"))))?;
        None
    } else {
        let p = PathBuf::from(path);
        std::fs::File::open(&p)
            .and_then(|f| f.take(MAX_POLICY + 1).read_to_end(&mut text))
            .map_err(|e| LoadError(Failure::new(format!("cannot read {}: {e}", lossy(path)))))?;
        Some(std::path::absolute(&p).unwrap_or(p))
    };
    if text.len() as u64 > MAX_POLICY {
        return Err(LoadError(Failure::new(format!(
            "{} is larger than 1 MiB; a policy is small",
            if file.is_some() {
                lossy(path)
            } else {
                "standard input".into()
            }
        ))));
    }
    Ok((text, file))
}

/// The library's reader, then its validation.
pub fn read_policy(text: &[u8], label: &str) -> Result<Policy, LoadError> {
    let policy: Policy = serde_json::from_slice(text).map_err(|e| {
        LoadError(
            Failure::new(format!(
                "{label} is not a valid policy: {}",
                escape(&e.to_string())
            ))
            .hint(Some(
                "`procage schema` prints the format's JSON Schema; `procage preset NAME@V` \
                     prints a valid policy to start from"
                    .into(),
            )),
        )
    })?;
    policy.validate().map_err(|errors| {
        let mut message = format!("{label} contradicts itself:");
        for e in errors {
            message.push_str(&format!("\n  - {}", escape(&e.to_string())));
        }
        LoadError(Failure::new(message).hint(Some(
            "fix the policy: each item names a contradiction".into(),
        )))
    })?;
    Ok(policy)
}

/// `NAME@V` for `workspace`.
pub fn load_preset(spec: &str, workspace: Option<&OsString>) -> Result<Policy, LoadError> {
    let fail = |m: String, h: String| LoadError(Failure::new(m).hint(Some(h)));
    let (name, version) = match spec.split_once('@') {
        Some((name, v)) => (name, v.parse::<u32>().ok()),
        None => (spec, None),
    };
    let Some(&(name, takes_workspace, _)) = PRESETS.iter().find(|(n, _, _)| *n == name) else {
        return Err(fail(
            format!("unknown preset {}", escape(name)),
            "`procage preset` lists the presets and their versions".into(),
        ));
    };
    let Some(version) = version.filter(|v| (1..=NEWEST_PRESET).contains(v)) else {
        return Err(fail(
            format!(
                "{}: name a preset version from 1 to {NEWEST_PRESET}",
                escape(spec)
            ),
            format!("presets are frozen per version; the newest is {name}@{NEWEST_PRESET}"),
        ));
    };
    let root = match (takes_workspace, workspace) {
        (true, Some(dir)) => Some(workspace_path(dir)?),
        (true, None) => {
            return Err(fail(
                format!("{name} needs a workspace"),
                "add --workspace DIR (for the current directory: --workspace .)".to_string(),
            ));
        }
        (false, Some(_)) => {
            return Err(fail(
                format!("{name} takes no workspace"),
                "drop --workspace".into(),
            ));
        }
        (false, None) => None,
    };
    preset(name, version, root.as_ref())
        .ok_or_else(|| LoadError(Failure::new(format!("no preset {name}@{version}"))))
}

/// A workspace directory: it must exist; links are resolved.
fn workspace_path(dir: &OsString) -> Result<AbsPath, LoadError> {
    let real = std::fs::canonicalize(dir)
        .map_err(|e| LoadError(Failure::new(format!("workspace {}: {e}", lossy(dir)))))?;
    if !real.is_dir() {
        return Err(LoadError(Failure::new(format!(
            "workspace {} is not a directory",
            lossy(dir)
        ))));
    }
    AbsPath::try_from(real)
        .map_err(|e| LoadError(Failure::new(format!("workspace {}: {e}", lossy(dir)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_preset_exists_at_every_version() {
        let w = AbsPath::new("/w").unwrap();
        for &(name, takes, _) in PRESETS {
            for v in 1..=NEWEST_PRESET {
                let p = preset(name, v, takes.then_some(&w)).unwrap();
                assert_eq!(p.preset.unwrap().version, v);
            }
            assert!(preset(name, NEWEST_PRESET + 1, takes.then_some(&w)).is_none());
        }
    }

    #[test]
    fn a_preset_needs_its_version_and_workspace() {
        let err = load_preset("agent_workspace", None).unwrap_err().0;
        assert!(
            err.hint.unwrap().contains("agent_workspace@4"),
            "{:?}",
            err.message
        );
        let err = load_preset("agent_workspace@4", None).unwrap_err().0;
        assert!(err.hint.unwrap().contains("--workspace ."));
        assert!(load_preset("minimal@4", None).is_ok());
        assert!(load_preset("minimal@4", Some(&".".into())).is_err());
        assert!(load_preset("nope@1", None).is_err());
    }

    #[test]
    fn the_reader_decides() {
        assert!(read_policy(br#"{"version": 2}"#, "p").is_ok());
        let err = read_policy(br#"{"version": 2, "fs": 1, "x": 2}"#, "p")
            .unwrap_err()
            .0;
        assert!(err.message.contains("line 1"), "{}", err.message);
        let err = read_policy(br#"{"version": 1}"#, "p").unwrap_err().0;
        assert!(err.message.contains("version 2"), "{}", err.message);
        let err = read_policy(br#"{"version": 2, "workdir": "/w"}"#, "p")
            .unwrap_err()
            .0;
        assert!(err.message.contains("contradicts"), "{}", err.message);
    }
}
