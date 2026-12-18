//! Preparing a spawn in the parent: grant tokens and decoding a failed step.

use std::ffi::CString;
use std::io;

use std::path::PathBuf;

use super::{Cage, canon, sys};
use crate::{CageError, GrantError, SpawnError, Step};

/// Issues one token per binding, for declared grants and existing paths.
pub(super) fn tokens(
    lib: &sys::Libsandbox,
    cage: &Cage,
    grants: &[(String, PathBuf)],
) -> Result<Vec<CString>, SpawnError> {
    let mut out = Vec::with_capacity(grants.len());
    for (name, path) in grants {
        let slot = cage
            .grant_slot(name)
            .ok_or_else(|| SpawnError::Grant(GrantError::Undeclared { name: name.clone() }))?;
        let resolved = canon::resolve_existing(path).map_err(|error| {
            SpawnError::Grant(GrantError::Missing {
                name: name.clone(),
                path: path.clone(),
                error,
            })
        })?;
        canon::exact_allow(&resolved).map_err(|e| match e {
            CageError::CaseSensitive { path } => SpawnError::Grant(GrantError::CaseSensitive {
                name: name.clone(),
                path,
            }),
            other => spawn_error(other),
        })?;
        let token = lib
            .issue_file(&slot.class, resolved.as_bytes())
            .ok_or_else(|| {
                SpawnError::Grant(GrantError::Issue {
                    name: name.clone(),
                    path: resolved.to_string(),
                })
            })?;
        out.push(token);
    }
    Ok(out)
}

/// The extension token for the run's own terminal device.
pub(super) fn terminal_token(
    lib: &sys::Libsandbox,
    device: &std::path::Path,
) -> Result<CString, SpawnError> {
    use std::os::unix::ffi::OsStrExt;
    lib.issue_file(
        procage_policy::PTY_EXTENSION_CLASS,
        device.as_os_str().as_bytes(),
    )
    .ok_or_else(|| {
        SpawnError::Io(io::Error::other(format!(
            "cannot issue the extension for the terminal {}",
            device.display()
        )))
    })
}

/// The extension token for the program a spawn under `Exec::Never` or
/// `Exec::Program` may execute.
pub(super) fn program_token(
    lib: &sys::Libsandbox,
    program: &std::path::Path,
) -> Result<CString, SpawnError> {
    let resolved = canon::resolve_existing(program).map_err(SpawnError::Io)?;
    canon::exact_allow(&resolved).map_err(spawn_error)?;
    lib.issue_file(procage_policy::PROGRAM_EXTENSION_CLASS, resolved.as_bytes())
        .ok_or_else(|| {
            SpawnError::Io(io::Error::other(format!(
                "cannot issue the extension for the program {resolved}"
            )))
        })
}

/// Turns a spawn error carrying a step code into [`SpawnError::Apply`].
pub(super) fn decode(error: io::Error) -> SpawnError {
    if let Some((step, errno)) = error.raw_os_error().and_then(sys::decode_step)
        && let Some(step) = step_of(step)
    {
        return SpawnError::Apply { step, errno };
    }
    SpawnError::Io(error)
}

/// The step a child's failure code names.
fn step_of(code: u32) -> Option<Step> {
    Some(match code {
        sys::steps::SESSION => Step::Session,
        sys::steps::RLIMIT => Step::Rlimit,
        sys::steps::APPLY => Step::Apply,
        sys::steps::VERIFY => Step::Verify,
        sys::steps::CONSUME => Step::Consume,
        sys::steps::FDS => Step::Fds,
        _ => return None,
    })
}

/// A path check of the cage's, met at a spawn (a program or a grant).
fn spawn_error(e: CageError) -> SpawnError {
    match e {
        CageError::Path { path, error } => SpawnError::Path { path, error },
        CageError::CaseSensitive { path } => SpawnError::Path {
            error: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "on a case-sensitive volume, where Seatbelt would also allow its case variants",
            ),
            path,
        },
        other => SpawnError::Io(std::io::Error::other(other.to_string())),
    }
}
