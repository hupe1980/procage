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

/// Turns a spawn error carrying a step code into [`SpawnError::Apply`], or
/// for the canary into [`Unsupported::ApplyMethod`] and for the run marker
/// into [`Unsupported::RunMarker`].
pub(super) fn decode(error: io::Error) -> SpawnError {
    match error.raw_os_error().and_then(sys::decode_step) {
        Some((sys::steps::CANARY, errno)) => {
            SpawnError::Unsupported(crate::Unsupported::ApplyMethod {
                os_build: sys::os_build(),
                detail: canary_detail(errno),
            })
        }
        Some((sys::steps::MARKER, errno)) => {
            SpawnError::Unsupported(crate::Unsupported::RunMarker {
                os_build: sys::os_build(),
                detail: if errno == 0 {
                    "the child's sandbox does not carry the run's marker".into()
                } else {
                    format!(
                        "the child could not ask for the run's marker: {}",
                        io::Error::from_raw_os_error(errno)
                    )
                },
            })
        }
        Some((step, errno)) => match step_of(step) {
            Some(step) => SpawnError::Apply { step, errno },
            None => SpawnError::Io(error),
        },
        None => SpawnError::Io(error),
    }
}

/// What the child saw when it opened the canary: it opened (errno 0), or
/// failed otherwise than with `EPERM`.
fn canary_detail(errno: i32) -> String {
    let canary = sys::canary().to_string_lossy();
    if errno == 0 {
        format!("the profile was applied but {canary} could be opened")
    } else {
        format!(
            "the profile was applied but opening {canary} failed with {}, not EPERM",
            io::Error::from_raw_os_error(errno)
        )
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_canary_step_is_unsupported_and_says_what_was_seen() {
        let opened = decode(io::Error::from_raw_os_error(sys::step_code(
            sys::steps::CANARY,
            0,
        )));
        match opened {
            SpawnError::Unsupported(crate::Unsupported::ApplyMethod { detail, .. }) => {
                assert_eq!(
                    detail,
                    "the profile was applied but /private/var/empty could be opened"
                );
            }
            other => panic!("{other:?}"),
        }
        let absent = decode(io::Error::from_raw_os_error(sys::step_code(
            sys::steps::CANARY,
            libc::ENOENT,
        )));
        assert!(
            matches!(&absent, SpawnError::Unsupported(crate::Unsupported::ApplyMethod { detail, .. })
                if detail.contains("failed with") && detail.contains("not EPERM")),
            "{absent:?}"
        );
        let apply = decode(io::Error::from_raw_os_error(sys::step_code(
            sys::steps::APPLY,
            1,
        )));
        assert!(matches!(
            apply,
            SpawnError::Apply {
                step: Step::Apply,
                errno: 1
            }
        ));
    }
}
