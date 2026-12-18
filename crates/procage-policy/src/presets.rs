//! Data-driven hard-deny classes and frozen presets.
//!
//! **Hard-deny lists** (macOS; emitted last in every profile, case-folded,
//! waivable only by class name; `trust-handoff` is at list version 2, the
//! others at version 1):
//!
//! - [`HardDenyClass::Secrets`] denies reading and writing [`SECRETS_HOME`]
//!   in every home under `/Users`.
//! - [`HardDenyClass::TrustHandoff`] denies writing [`HANDOFF_ANYWHERE`] in
//!   any directory, [`HANDOFF_GIT_CONTROL`] (the control files of submodule
//!   and worktree git directories) and [`HANDOFF_HOME`] in every home, and
//!   any write to the entries of [`HANDOFF_GIT_ENTRIES`]: no `.git` can be
//!   created in any form, rewritten, removed or renamed, and no git
//!   directory under `.git/modules` or `.git/worktrees` can be swapped for
//!   a prepared one. Objects, refs, the index, logs, `HEAD` and the working
//!   tree stay writable. `git init`, `git clone`, `git worktree add` and
//!   `git submodule update --init` write control files, so they need the
//!   class waived.
//! - [`HardDenyClass::Persistence`] denies writing [`PERSISTENCE_HOME`] in
//!   every home and [`PERSISTENCE_SYSTEM`].
//! - [`HardDenyClass::ContainerEngines`] denies
//!   connecting to [`ENGINE_HOME`] in every home and [`ENGINE_SYSTEM`]. The
//!   rule matches the socket a path resolves to, so links such as
//!   `/var/run/docker.sock` are covered by the home entry they point to.
//!   Engines at other paths (a custom `DOCKER_HOST`) are not covered: hide
//!   them in the policy.
//!
//! **Linux lists** (version 1; see [`linux_class_paths`]): homes are `/root`
//! and every directory under `/home` ([`LINUX_HOMES`]).
//!
//! - `secrets`: [`SECRETS_HOME_LINUX`] in every home.
//! - `trust-handoff`: [`HANDOFF_ANYWHERE`] in any directory, [`HANDOFF_HOME`]
//!   in every home, and git's structure: `.git` directories, their
//!   `modules` and `worktrees` and the git directories below them are
//!   pinned on tier T1, and their control files ([`GIT_CONTROL_NAMES`])
//!   made read-only.
//! - `persistence`: [`PERSISTENCE_HOME_LINUX`] in every home and
//!   [`PERSISTENCE_SYSTEM_LINUX`].
//!
//! **Linux sockets** (version 1; see [`linux_socket_paths`]):
//!
//! - `service-handoff`: the D-Bus buses and the systemd managers —
//!   [`SERVICE_SOCKETS_LINUX`], [`SERVICE_SOCKET_DIRS_LINUX`], and in every
//!   runtime directory [`SERVICE_RUNTIME_LINUX`] and
//!   [`SERVICE_RUNTIME_DIRS_LINUX`]; abstract buses named
//!   [`SERVICE_ABSTRACT_LINUX`].
//! - `container-engines`: [`ENGINE_SOCKETS_LINUX`],
//!   [`ENGINE_SOCKET_DIRS_LINUX`], and in every runtime directory
//!   [`ENGINE_RUNTIME_LINUX`] and [`ENGINE_RUNTIME_DIRS_LINUX`].
//!
//! Connecting to them is denied under every network setting. With the
//! network off and no `ipc.unix_sockets`, seccomp refuses every socket, so
//! nothing more is needed; otherwise tier T1 covers what exists at spawn
//! (and the directories as a whole) and tier T2, which cannot refuse one
//! socket, reports a gap naming each socket it finds.
//!
//! Landlock cannot deny inside a tree it allows. Where no rule of a policy
//! can reach a class's paths, Landlock's default deny enforces the class
//! exactly. Where one can, tier T1 masks the paths that exist at spawn (an
//! approximation: paths created later are not covered) and tier T2 cannot
//! enforce the class; the lowering table gives the details.
//!
//! **Presets** (frozen; use version 4). Each returns an ordinary [`Policy`]
//! with the base profile of its version, the full hard-deny tier, an
//! environment allowlist of [`PRESET_ENV`], and a [`PresetTag`]:
//!
//! | Preset | Adds |
//! |---|---|
//! | [`minimal::v1`], [`minimal::v2`], [`minimal::v3`], [`minimal::v4`] | nothing |
//! | [`agent_readonly::v1`] to [`agent_readonly::v4`] | read of the workspace, the `tmpdir` grant, fork, signals to self and children |
//! | [`agent_workspace::v1`] to [`agent_workspace::v4`] | as `agent_readonly`, plus write and exec on the workspace |
//! | [`build::v1`] | as `agent_workspace`, plus loopback network |
//! | [`build::v2`], [`build::v3`], [`build::v4`] | as `build::v1`, plus Unix sockets in the workspace |
//!
//! Every preset that takes a workspace sets [`Policy::workdir`](crate::Policy::workdir)
//! to it: a run whose command names no directory starts there. From
//! version 4 those presets also accept, in [`Policy::accept`](crate::Policy::accept),
//! the one approximation of their `tmpdir` grant on Linux,
//! [`Construct::GrantTmpdir`](crate::Construct::GrantTmpdir): the run's
//! private temporary directory is writable, so Landlock cannot keep the
//! trust-handoff names out of it. `agent_readonly::v4` therefore builds a
//! cage on macOS and both Linux tiers without options; the plan, `explain`
//! and every receipt list the approximation.
//!
//! Every preset keeps the default [`Lifetime::Run`](crate::Lifetime::Run):
//! the processes a forking preset's child starts end with the run. On Linux
//! `setsid` fails inside them; their macOS profiles end with
//! the run-marker block.
//!
//! On Linux, `build` is a capability gap (Linux cages have no loopback
//! networking), and the write rules of `agent_workspace` and `build` reach
//! trust-handoff names (see above).

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::glob::Glob;
use crate::linux::{ClassPaths, SocketPaths};
use crate::name::GrantName;
use crate::path::AbsPath;
use crate::policy::{
    Access, Base, EnvPolicy, FsRule, FsTarget, Grant, HardDenyClass, Network, Policy, Ports,
    PresetTag, Signals,
};

/// Secrets, relative to each home.
pub const SECRETS_HOME: &[&str] = &[
    ".aws",
    ".cargo/credentials.toml",
    ".config/gcloud",
    ".config/gh",
    ".docker/config.json",
    ".git-credentials",
    ".gnupg",
    ".kube",
    ".netrc",
    ".pypirc",
    ".ssh",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Firefox",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Microsoft Edge",
    "Library/Cookies",
    "Library/Keychains",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari",
];

/// Trust-handoff names, in any directory (list version 2: version 1 plus
/// the git control files, hook managers and tools that start programs from
/// project configuration). Every entry is read automatically by a program
/// people run outside the sandbox, on a routine action, and its documented
/// format can start a program without asking again after a change.
pub const HANDOFF_ANYWHERE: &[&str] = &[
    // Version 1.
    ".bash_profile",
    ".bashrc",
    ".cargo/config",
    ".cargo/config.toml",
    ".claude",
    ".codex",
    ".cursor",
    ".envrc",
    ".git/config",
    ".git/hooks",
    ".gitconfig",
    ".gitmodules",
    ".idea",
    ".mcp.json",
    ".npmrc",
    ".profile",
    ".vscode",
    ".zprofile",
    ".zshenv",
    ".zshrc",
    // Version 2: git control files (`commondir` redirects `config` and
    // `hooks`; `config.worktree` is read with `extensions.worktreeConfig`).
    ".git/commondir",
    ".git/config.worktree",
    // Login shells.
    ".bash_login",
    ".zlogin",
    // Hook managers: scripts and commands run on every git hook.
    ".githooks",
    ".husky",
    ".pre-commit-config.yaml",
    ".lefthook",
    ".lefthook-local",
    "lefthook.yml",
    "lefthook.yaml",
    "lefthook.json",
    "lefthook.jsonc",
    "lefthook.toml",
    ".lefthook.yml",
    ".lefthook.yaml",
    ".lefthook.json",
    ".lefthook.jsonc",
    ".lefthook.toml",
    ".config/lefthook.yml",
    ".config/lefthook.yaml",
    ".config/lefthook.json",
    ".config/lefthook.jsonc",
    ".config/lefthook.toml",
    "lefthook-local.yml",
    "lefthook-local.yaml",
    "lefthook-local.json",
    "lefthook-local.jsonc",
    "lefthook-local.toml",
    ".lefthook-local.yml",
    ".lefthook-local.yaml",
    ".lefthook-local.json",
    ".lefthook-local.jsonc",
    ".lefthook-local.toml",
    ".config/lefthook-local.yml",
    ".config/lefthook-local.yaml",
    ".config/lefthook-local.json",
    ".config/lefthook-local.jsonc",
    ".config/lefthook-local.toml",
    // Agents and editors: MCP server commands, hooks, plugins, language
    // server binaries.
    ".aider.conf.yml",
    ".amazonq",
    ".continue",
    ".devin",
    ".gemini",
    ".github/copilot",
    ".github/hooks",
    ".kiro",
    ".opencode",
    ".roo",
    ".windsurf",
    ".zed",
    "opencode.json",
    "opencode.jsonc",
    // Dev containers: `initializeCommand` runs on the host.
    ".devcontainer",
    ".devcontainer.json",
];

/// Trust-handoff paths, relative to each home (list version 2). A tool's
/// home directory that also holds sessions, logs or packages is named by
/// the entries that start programs, so the per-spawn link check stays
/// small.
pub const HANDOFF_HOME: &[&str] = &[
    // Version 1.
    ".cargo/bin",
    ".local/bin",
    ".ssh/config",
    // Version 2.
    ".codeium/windsurf/hooks.json",
    ".codeium/windsurf/mcp_config.json",
    ".config/devin/config.json",
    ".config/devin/mcp_config.json",
    ".config/fish",
    ".config/git",
    ".config/husky",
    ".config/opencode/config.json",
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
    ".config/opencode/plugin",
    ".config/opencode/plugins",
    ".config/zed",
    ".copilot/config.json",
    ".copilot/hooks",
    ".copilot/installed-plugins",
    ".copilot/mcp-config.json",
    ".copilot/settings.json",
];

/// The git directory entries the trust-handoff class denies as entries
/// (no create, rename, removal or attribute change), as globs relative to
/// any directory: `.git` itself, and the directories that hold submodule
/// and worktree git directories. A rename carries the names inside it
/// unchecked, so the control files below are only safe while their git
/// directories cannot be swapped.
pub const HANDOFF_GIT_ENTRIES: &[&str] = &[
    ".git",
    ".git/modules",
    ".git/modules/*",
    ".git/modules/**/modules/*",
    ".git/worktrees",
    ".git/worktrees/*",
];

/// The control files of submodule and worktree git directories, as globs
/// relative to any directory, denied with everything below them.
pub const HANDOFF_GIT_CONTROL: &[&str] = &[
    ".git/modules/**/commondir",
    ".git/modules/**/config",
    ".git/modules/**/config.worktree",
    ".git/modules/**/hooks",
    ".git/worktrees/*/commondir",
    ".git/worktrees/*/config",
    ".git/worktrees/*/config.worktree",
    ".git/worktrees/*/hooks",
];

/// The names of git control files, in any git directory.
pub const GIT_CONTROL_NAMES: &[&str] = &["commondir", "config", "config.worktree", "hooks"];

/// Persistence locations, relative to each home.
pub const PERSISTENCE_HOME: &[&str] = &[
    "Library/Application Support/com.apple.backgroundtaskmanagementagent",
    "Library/LaunchAgents",
    "Library/LaunchDaemons",
];

/// System-wide persistence locations.
pub const PERSISTENCE_SYSTEM: &[&str] = &["/Library/LaunchAgents", "/Library/LaunchDaemons"];

/// Linux: the home directories (`/root` and every directory under `/home`).
pub const LINUX_HOMES: &[&str] = &["/home/*", "/root"];

/// Linux: secrets, relative to each home.
pub const SECRETS_HOME_LINUX: &[&str] = &[
    ".aws",
    ".cargo/credentials.toml",
    ".config/BraveSoftware",
    ".config/chromium",
    ".config/gcloud",
    ".config/gh",
    ".config/google-chrome",
    ".config/microsoft-edge",
    ".docker/config.json",
    ".git-credentials",
    ".gnupg",
    ".kube",
    ".local/share/keyrings",
    ".mozilla",
    ".netrc",
    ".password-store",
    ".pypirc",
    ".ssh",
];

/// Linux: persistence locations, relative to each home.
pub const PERSISTENCE_HOME_LINUX: &[&str] = &[
    ".config/autostart",
    ".config/systemd/user",
    ".local/share/systemd/user",
];

/// Linux: system-wide persistence locations.
pub const PERSISTENCE_SYSTEM_LINUX: &[&str] = &[
    "/etc/cron.d",
    "/etc/systemd/system",
    "/etc/xdg/autostart",
    "/var/spool/cron",
];

/// Container-engine sockets, relative to each home (macOS).
pub const ENGINE_HOME: &[&str] = &[
    ".colima/*/containerd.sock",
    ".colima/*/docker.sock",
    ".docker/run/docker.sock",
    ".lima/*/sock/docker.sock",
    ".local/share/containers/podman/machine/**/*.sock",
    ".orbstack/run/docker.sock",
    ".rd/docker.sock",
];

/// System-wide container-engine sockets (macOS).
pub const ENGINE_SYSTEM: &[&str] = &["/private/var/run/docker.sock"];

/// Linux: the D-Bus system bus and the system manager's private socket.
pub const SERVICE_SOCKETS_LINUX: &[&str] = &["/run/dbus/system_bus_socket", "/run/systemd/private"];

/// Linux: directories of the service-handoff class.
pub const SERVICE_SOCKET_DIRS_LINUX: &[&str] = &["/run/dbus"];

/// Linux: service-handoff sockets, relative to each runtime directory.
pub const SERVICE_RUNTIME_LINUX: &[&str] = &["bus", "systemd/private"];

/// Linux: service-handoff directories, relative to each runtime directory.
pub const SERVICE_RUNTIME_DIRS_LINUX: &[&str] = &["systemd"];

/// Linux: prefixes of abstract D-Bus addresses.
pub const SERVICE_ABSTRACT_LINUX: &[&str] = &["/tmp/dbus-"];

/// Linux: container-engine sockets.
pub const ENGINE_SOCKETS_LINUX: &[&str] = &[
    "/run/buildkit/buildkitd.sock",
    "/run/containerd/containerd.sock",
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/var/lib/incus/unix.socket",
    "/var/lib/lxd/unix.socket",
    "/var/snap/lxd/common/lxd/unix.socket",
];

/// Linux: directories of the container-engines class.
pub const ENGINE_SOCKET_DIRS_LINUX: &[&str] = &["/run/containerd", "/run/podman"];

/// Linux: container-engine sockets, relative to each runtime directory.
pub const ENGINE_RUNTIME_LINUX: &[&str] = &[
    "containerd-rootless/api.sock",
    "docker.sock",
    "podman/podman.sock",
];

/// Linux: container-engine directories, relative to each runtime directory.
pub const ENGINE_RUNTIME_DIRS_LINUX: &[&str] = &["podman"];

/// The environment allowlist of every preset.
pub const PRESET_ENV: &[&str] = &["HOME", "LANG", "LC_ALL", "PATH", "TERM", "TMPDIR", "USER"];

fn glob(source: &str) -> Glob {
    // Every pattern below is a valid absolute glob.
    Glob::new(source).unwrap_or_else(|_| unreachable!("invalid built-in pattern {source}"))
}

/// Escapes glob syntax in a literal name.
fn literal(name: &str) -> alloc::string::String {
    let mut out = alloc::string::String::new();
    for c in name.chars() {
        if matches!(c, '\\' | '*' | '?' | '[' | ']' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn home(rel: &str) -> Glob {
    glob(&format!("/Users/*/{}/**", literal(rel)))
}

fn anywhere(name: &str) -> Glob {
    glob(&format!("/**/{}/**", literal(name)))
}

/// The patterns of a data-driven class (empty for the other classes).
pub fn patterns(class: HardDenyClass) -> Vec<Glob> {
    match class {
        HardDenyClass::Secrets => SECRETS_HOME.iter().map(|r| home(r)).collect(),
        HardDenyClass::TrustHandoff => HANDOFF_ANYWHERE
            .iter()
            .map(|n| anywhere(n))
            .chain(
                HANDOFF_GIT_CONTROL
                    .iter()
                    .map(|p| glob(&format!("/**/{p}/**"))),
            )
            .chain(HANDOFF_HOME.iter().map(|r| home(r)))
            .collect(),
        HardDenyClass::Persistence => PERSISTENCE_HOME
            .iter()
            .map(|r| home(r))
            .chain(
                PERSISTENCE_SYSTEM
                    .iter()
                    .map(|p| glob(&format!("{}/**", literal(p)))),
            )
            .collect(),
        // Sockets are files: the entries are matched as they are, with their
        // own wildcards.
        HardDenyClass::ContainerEngines => ENGINE_HOME
            .iter()
            .map(|r| glob(&format!("/Users/*/{r}")))
            .chain(ENGINE_SYSTEM.iter().map(|p| glob(&literal(p))))
            .collect(),
        _ => Vec::new(),
    }
}

fn strings(list: &[&str]) -> Vec<alloc::string::String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The Linux paths of a data-driven class (`None` for the other classes).
pub fn linux_class_paths(class: HardDenyClass) -> Option<ClassPaths> {
    let system = |list: &[&str]| -> Vec<AbsPath> {
        list.iter()
            .map(|p| AbsPath::new(*p).unwrap_or_else(|_| unreachable!("valid path {p}")))
            .collect()
    };
    Some(match class {
        HardDenyClass::Secrets => ClassPaths {
            class,
            hide: true,
            home: strings(SECRETS_HOME_LINUX),
            anywhere: Vec::new(),
            system: Vec::new(),
            pin_git: false,
        },
        HardDenyClass::TrustHandoff => ClassPaths {
            class,
            hide: false,
            home: strings(HANDOFF_HOME),
            anywhere: strings(HANDOFF_ANYWHERE),
            system: Vec::new(),
            pin_git: true,
        },
        HardDenyClass::Persistence => ClassPaths {
            class,
            hide: false,
            home: strings(PERSISTENCE_HOME_LINUX),
            anywhere: Vec::new(),
            system: system(PERSISTENCE_SYSTEM_LINUX),
            pin_git: false,
        },
        _ => return None,
    })
}

/// The Linux sockets of a socket class (`None` for the other classes).
pub fn linux_socket_paths(class: HardDenyClass) -> Option<SocketPaths> {
    let abs = |list: &[&str]| -> Vec<AbsPath> {
        list.iter()
            .map(|p| AbsPath::new(*p).unwrap_or_else(|_| unreachable!("valid path {p}")))
            .collect()
    };
    Some(match class {
        HardDenyClass::ServiceHandoff => SocketPaths {
            class,
            system: abs(SERVICE_SOCKETS_LINUX),
            system_dirs: abs(SERVICE_SOCKET_DIRS_LINUX),
            runtime: strings(SERVICE_RUNTIME_LINUX),
            runtime_dirs: strings(SERVICE_RUNTIME_DIRS_LINUX),
            abstract_prefixes: strings(SERVICE_ABSTRACT_LINUX),
        },
        HardDenyClass::ContainerEngines => SocketPaths {
            class,
            system: abs(ENGINE_SOCKETS_LINUX),
            system_dirs: abs(ENGINE_SOCKET_DIRS_LINUX),
            runtime: strings(ENGINE_RUNTIME_LINUX),
            runtime_dirs: strings(ENGINE_RUNTIME_DIRS_LINUX),
            abstract_prefixes: Vec::new(),
        },
        _ => return None,
    })
}

/// The patterns of [`HANDOFF_GIT_ENTRIES`], denied as entries by
/// [`HardDenyClass::TrustHandoff`].
pub fn git_entries() -> Vec<Glob> {
    HANDOFF_GIT_ENTRIES
        .iter()
        .map(|p| glob(&format!("/**/{p}")))
        .collect()
}

/// The common start of preset `name` on `base`: version N is on base VN.
fn base(name: &str, base: Base) -> Policy {
    let version = match base {
        Base::V1 => 1,
        Base::V2 => 2,
        Base::V3 => 3,
        Base::V4 => 4,
        Base::None => unreachable!("every preset has a base"),
    };
    Policy {
        base,
        env: EnvPolicy::Allowlist(PRESET_ENV.iter().map(|v| v.to_string()).collect()),
        preset: Some(PresetTag {
            name: name.into(),
            version,
        }),
        ..Policy::default()
    }
}

fn workspace(p: &mut Policy, root: &AbsPath, access: &[Access]) {
    for &a in access {
        p.fs.push(FsRule::new(a, FsTarget::Subpath(root.clone())));
    }
    p.grants.push(Grant {
        name: GrantName::new(crate::TMPDIR_GRANT).unwrap_or_else(|_| unreachable!("valid name")),
        access: Access::Write,
    });
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    p.workdir = Some(root.clone());
    // From version 4 the preset states that the run's own temporary
    // directory is outside the trust-handoff class on Linux (Landlock cannot
    // deny inside it); earlier versions keep their meaning.
    if p.base == Base::V4 {
        p.accept.insert(crate::Construct::GrantTmpdir);
    }
}

/// `minimal`: a base profile and nothing else.
pub mod minimal {
    use super::*;

    /// Version 1.
    pub fn v1() -> Policy {
        base("minimal", Base::V1)
    }

    /// Version 2: base profile V2.
    pub fn v2() -> Policy {
        base("minimal", Base::V2)
    }

    /// Version 3: base profile V3.
    pub fn v3() -> Policy {
        base("minimal", Base::V3)
    }

    /// Version 4: base profile V4.
    pub fn v4() -> Policy {
        base("minimal", Base::V4)
    }
}

/// `agent_readonly`: read a workspace, no network.
pub mod agent_readonly {
    use super::*;

    /// Version 1.
    pub fn v1(root: &AbsPath) -> Policy {
        let mut p = base("agent_readonly", Base::V1);
        workspace(&mut p, root, &[Access::Read]);
        p
    }

    /// Version 2: as version 1 on base profile V2.
    pub fn v2(root: &AbsPath) -> Policy {
        let mut p = base("agent_readonly", Base::V2);
        workspace(&mut p, root, &[Access::Read]);
        p
    }

    /// Version 3: as version 2 on base profile V3.
    pub fn v3(root: &AbsPath) -> Policy {
        let mut p = base("agent_readonly", Base::V3);
        workspace(&mut p, root, &[Access::Read]);
        p
    }

    /// Version 4: as version 3 on base profile V4.
    pub fn v4(root: &AbsPath) -> Policy {
        let mut p = base("agent_readonly", Base::V4);
        workspace(&mut p, root, &[Access::Read]);
        p
    }
}

/// `agent_workspace`: read, write and execute in a workspace, no network.
pub mod agent_workspace {
    use super::*;

    /// Version 1.
    pub fn v1(root: &AbsPath) -> Policy {
        let mut p = base("agent_workspace", Base::V1);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p
    }

    /// Version 2: as version 1 on base profile V2.
    pub fn v2(root: &AbsPath) -> Policy {
        let mut p = base("agent_workspace", Base::V2);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p
    }

    /// Version 3: as version 2 on base profile V3.
    pub fn v3(root: &AbsPath) -> Policy {
        let mut p = base("agent_workspace", Base::V3);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p
    }

    /// Version 4: as version 3 on base profile V4.
    pub fn v4(root: &AbsPath) -> Policy {
        let mut p = base("agent_workspace", Base::V4);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p
    }
}

/// `build`: as `agent_workspace`, plus loopback network for test servers.
pub mod build {
    use super::*;

    /// Version 1.
    pub fn v1(root: &AbsPath) -> Policy {
        let mut p = base("build", Base::V1);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p.net = Network::Loopback(Ports::Any);
        p
    }

    /// Version 2: as version 1 on base profile V2, plus Unix sockets in the
    /// workspace (test servers).
    pub fn v2(root: &AbsPath) -> Policy {
        let mut p = base("build", Base::V2);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p.net = Network::Loopback(Ports::Any);
        p.ipc.unix_sockets = alloc::vec![root.clone()];
        p
    }

    /// Version 3: as version 2 on base profile V3.
    pub fn v3(root: &AbsPath) -> Policy {
        let mut p = base("build", Base::V3);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p.net = Network::Loopback(Ports::Any);
        p.ipc.unix_sockets = alloc::vec![root.clone()];
        p
    }

    /// Version 4: as version 3 on base profile V4.
    pub fn v4(root: &AbsPath) -> Policy {
        let mut p = base("build", Base::V4);
        workspace(&mut p, root, &[Access::Write, Access::Exec]);
        p.net = Network::Loopback(Ports::Any);
        p.ipc.unix_sockets = alloc::vec![root.clone()];
        p
    }
}
