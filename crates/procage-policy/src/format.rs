//! The serialised form (feature `serde`).
//!
//! - A policy is written with `"version": 2`; any other version is refused
//!   (version 1 with the remedy: rewrite it as version 2).
//! - An optional top-level `"$schema"` string (the JSON Schema an editor
//!   validates the file against) is read and ignored, and never written.
//! - Every map refuses unknown fields, because an unknown field may be a
//!   restriction written by a newer writer.
//! - Every value is read through its constructor, so a document cannot hold
//!   a value code could not build.
//! - A path is a string when its bytes are valid UTF-8, otherwise an array of
//!   byte values.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::path::{AbsPath, PathError};
use crate::policy::{
    Base, EnvPolicy, FsRule, Grant, HardDenyClass, Ipc, Network, Policy, PresetTag, Process,
    Rlimits, Tty,
};
use crate::{Construct, linux, seatbelt};

/// How a path is written.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum PathRepr {
    Text(String),
    Bytes(Vec<u8>),
}

impl From<AbsPath> for PathRepr {
    fn from(path: AbsPath) -> Self {
        match String::from_utf8(path.into_bytes()) {
            Ok(text) => PathRepr::Text(text),
            Err(e) => PathRepr::Bytes(e.into_bytes()),
        }
    }
}

impl TryFrom<PathRepr> for AbsPath {
    type Error = PathError;

    fn try_from(repr: PathRepr) -> Result<Self, PathError> {
        match repr {
            PathRepr::Text(text) => AbsPath::new(text.into_bytes()),
            PathRepr::Bytes(bytes) => AbsPath::new(bytes),
        }
    }
}

/// The format version written and read.
pub(crate) const VERSION: u32 = 2;

/// The schema version; only [`VERSION`] is read.
#[derive(Clone, Copy)]
pub(crate) struct Version;

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(VERSION)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let version = u32::deserialize(deserializer)?;
        if version == VERSION {
            Ok(Version)
        } else {
            Err(serde::de::Error::custom(UnsupportedVersion(version)))
        }
    }
}

pub(crate) struct UnsupportedVersion(pub(crate) u32);

impl fmt::Display for UnsupportedVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            1 => write!(
                f,
                "policy format version 1 is not read: rewrite the document as version {VERSION} \
                 (`net.proxy` holds the allowlist; see the policy format reference)"
            ),
            v => write!(
                f,
                "unsupported policy format version {v}: this reader reads version {VERSION}"
            ),
        }
    }
}

/// How a policy is written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyRepr {
    /// The JSON Schema an editor validates against; read and ignored.
    #[serde(rename = "$schema", default, skip_serializing)]
    schema: Option<String>,
    version: Version,
    #[serde(default)]
    fs: Vec<FsRule>,
    #[serde(default)]
    net: Network,
    #[serde(default)]
    process: Process,
    #[serde(default)]
    ipc: Ipc,
    #[serde(default)]
    env: EnvPolicy,
    #[serde(default)]
    limits: Rlimits,
    #[serde(default)]
    tty: Tty,
    #[serde(default)]
    base: Base,
    #[serde(default)]
    preset: Option<PresetTag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workdir: Option<AbsPath>,
    #[serde(default)]
    waive: BTreeSet<HardDenyClass>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    accept: BTreeSet<Construct>,
    #[serde(default)]
    grants: Vec<Grant>,
    #[serde(default)]
    seatbelt: Option<seatbelt::Layer>,
    #[serde(default)]
    linux: Option<linux::Layer>,
}

impl From<Policy> for PolicyRepr {
    fn from(p: Policy) -> Self {
        Self {
            schema: None,
            version: Version,
            fs: p.fs,
            net: p.net,
            process: p.process,
            ipc: p.ipc,
            env: p.env,
            limits: p.limits,
            tty: p.tty,
            base: p.base,
            preset: p.preset,
            workdir: p.workdir,
            waive: p.waive,
            accept: p.accept,
            grants: p.grants,
            seatbelt: p.seatbelt,
            linux: p.linux,
        }
    }
}

impl From<PolicyRepr> for Policy {
    fn from(r: PolicyRepr) -> Self {
        let _ = (r.version, r.schema);
        Policy {
            fs: r.fs,
            net: r.net,
            process: r.process,
            ipc: r.ipc,
            env: r.env,
            limits: r.limits,
            tty: r.tty,
            base: r.base,
            preset: r.preset,
            workdir: r.workdir,
            waive: r.waive,
            accept: r.accept,
            grants: r.grants,
            seatbelt: r.seatbelt,
            linux: r.linux,
        }
    }
}
