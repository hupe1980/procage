//! The bases: what programs need to start, and nothing the user cares
//! about.
//!
//! A policy opts in with one of two bases:
//!
//! - [`Base::System`]: ordinary programs and developer tools (`git`, `cc`,
//!   `python3`, `cargo`): system code and data, Xcode, the Command Line
//!   Tools, Homebrew, listings included. Its rules follow.
//! - [`Base::Runtime`]: one known program (a renderer, a converter): the
//!   dynamic loader's grants and nothing to look around with. See
//!   [the runtime base](#the-runtime-base) below.
//!
//! **Compatibility.** Quiet denies (rules that keep benign probes out of the
//! violation record) are not a security contract: any release may change
//! them. Allows are: every new allow is a Security entry in the changelog.
//! Receipts record the base's revision, a digest of its rules.
//!
//! **macOS allows**:
//!
//! | Entry | Why |
//! |---|---|
//! | read `/` (the directory itself) | dyld aborts without it |
//! | read, exec, map `/usr/lib`, `/System`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/libexec` | system code and the dyld shared cache |
//! | read, exec, map `/Library/Developer/CommandLineTools` and `/Applications/Xcode*.app/Contents` | the developer tools behind Apple's shims (`git`, `clang`, `make`, `python3`, `swift`, `xcrun`) |
//! | read, exec, map `bin`, `sbin`, `lib`, `libexec`, `opt`, `Cellar`, `Caskroom`, `share`, `include`, `Frameworks` under `/opt/homebrew` and `/usr/local` | Homebrew's programs and libraries (not its `etc` or `var`) |
//! | read `/usr/share`, `/private/etc`, `/private/var/db/timezone`, `/private/var/select`, `/Library/Preferences/Logging`, `/Library/Ruby`, `/Library/Perl` | locale and terminfo data, `/etc` files, local time, the `sh` selector, logging preferences, the system Ruby's and Perl's modules |
//! | read `/private/var/db/xcode_select_link`, `/Library/Preferences/com.apple.dt.Xcode.plist`, `/Library/Preferences/.GlobalPreferences.plist`, `/dev/autofs_nowait` | `xcode-select`'s choice, the Xcode license state, system-wide locale preferences, CoreFoundation's automount guard |
//! | read OpenSSL's `openssl.cnf`, `cert.pem`, `certs` and `ca-certificates/cert.pem` under `/opt/homebrew/etc` and `/usr/local/etc` | Homebrew's OpenSSL refuses to start without them; they are public |
//! | read `.CFUserTextEncoding` in each home | CoreFoundation's text encoding (a few bytes) |
//! | metadata of the system symlinks and directories (`/etc`, `/tmp`, `/var`, `/private`, `/usr`, `/Library`, `/Users`, each home itself, `/Applications`, `/opt`, …), the per-user directories under `/private/var/folders`, and every directory on the way to the policy's own paths | path lookup (`stat` of `$HOME` works; listing it does not) |
//! | read/write `/dev/null`, `/dev/zero`, `/dev/dtracehelper`; read `/dev/random`, `/dev/urandom`; read/write under `/dev/fd` | standard devices |
//! | read sysctls | page size, CPU count, OS version |
//! | look up `com.apple.system.opendirectoryd.libinfo`, `com.apple.system.notification_center`, `com.apple.SystemConfiguration.configd`, `com.apple.trustd`, `com.apple.trustd.agent`, `com.apple.TrustEvaluationAgent`, `com.apple.oahd` | user and group names, notifications, system configuration, certificate trust (`curl` fails every HTTPS request without `TrustEvaluationAgent`), Rosetta |
//! | read the shared memory `apple.shm.notification_center` | notifications |
//! | with `Tty::Inherit` only: read, write, ioctl on `/dev/tty` and `/dev/ttys*` | the caller's terminal |
//!
//! It allows nothing else under `/Users`, `/private/var/folders`,
//! `/private/tmp` or `/Volumes`, no network, no writes beyond the devices
//! above, and no process creation or signals beyond the policy's. Left out
//! on purpose: `dirhelper` and group membership (libSystem would report the
//! user's shared temporary directory instead of the run's `TMPDIR`),
//! logging, analytics, the DTrace helper ioctl, other processes'
//! information, LaunchServices, the user's preferences and caches under
//! `~/Library`.
//!
//! **macOS quiet denies** (`(with no-report)`, before every allow, so a
//! policy that grants one of these targets still gets it): the lookups of
//! [`MACOS_QUIET_SERVICES`] (logging, analytics, `dirhelper`, group
//! membership), the DTrace helper's ioctl, `/dev/tty`, reads of
//! [`MACOS_QUIET_BUNDLES`] (Apple's private device and simulator
//! frameworks) and `system-info` of the types [`MACOS_QUIET_INFO_TYPES`]
//! (free space). None silences a hard-deny target or a data class, nor
//! anything under a home directory, `/Volumes` or a temporary directory.
//!
//! **Linux allows**: read and exec for `/usr`, `/bin`, `/sbin`, `/lib`,
//! `/lib64`, `/lib32`; read for `/etc`; read/write `/dev/null`, `/dev/zero`;
//! read `/dev/random`, `/dev/urandom`; with `Tty::Inherit`, read/write
//! `/dev/tty` and `/dev/pts`. Paths a host lacks are skipped. `git`,
//! `python3`, `cc`, `make`, `perl`, `curl`, `cargo` and `rustc` run with it
//! when `TMPDIR` (the `tmpdir` grant) and the toolchain's variables
//! (`RUSTUP_HOME`, `CARGO_HOME`) are set.
//!
//! **Running developer tools** in a cage:
//!
//! - give the child a `TMPDIR` (the `tmpdir` grant, or a writable
//!   directory of your own). Apple's shims cache tool lookups there: the
//!   first call in a fresh `TMPDIR` takes about a second, later calls run at
//!   native speed, so reuse one writable `TMPDIR` across a session's
//!   commands when speed matters;
//! - `git` stops when it cannot read `~/.gitconfig` (macOS reports
//!   "operation not permitted", which git treats as fatal): set
//!   `GIT_CONFIG_GLOBAL` to a file the policy lets it read (or
//!   `/dev/null`), or point `HOME` somewhere readable;
//! - `git init`, `git clone` and `git worktree add` write git's control
//!   files, which the trust-handoff class refuses: create repositories and
//!   worktrees outside the cage, or waive the class for that run;
//! - accept the Xcode license once outside the cage (`xcodebuild -license`);
//! - Unix socket addresses hold at most 104 bytes, so keep socket paths
//!   short.
//!
//! ## The runtime base
//!
//! [`Base::Runtime`] lets a dynamically linked program load and start
//! (measured on macOS 27.2 and Linux 7.0 with glibc; every CI lane runs the
//! caged acceptance test, `tests/runtime_base.rs`). It reads
//! library files but lists no directory but `/`, executes nothing (the
//! policy's `Exec` setting decides the one program), writes nothing but the
//! devices, looks up no service and reaches no network. The program's own
//! data (locale, time zone, fonts, ICU) is the policy's to grant.
//!
//! **macOS allows**:
//!
//! | Entry | Why |
//! |---|---|
//! | read `/` (the directory itself) | dyld aborts without it |
//! | read and map regular files matching [`MACOS_RUNTIME_LIBS`]: under `/usr/lib`, and `Cellar`, `opt`, `lib`, `Frameworks` under `/opt/homebrew` and `/usr/local` | libraries outside the shared cache (the kernel maps the cache at exec); never a directory, so never a listing |
//! | metadata of every name matching [`MACOS_RUNTIME_LIBS`] | dyld follows Homebrew's `opt/<formula>` links and versioned library links |
//! | read OpenSSL's `openssl.cnf`, `cert.pem`, `certs` and `ca-certificates/cert.pem` under `/opt/homebrew/etc` and `/usr/local/etc` | a program linked against Homebrew's OpenSSL (Node.js) refuses to start without them; they are public |
//! | read [`MACOS_RUNTIME_FILES`] (`SystemVersion.plist`) | availability checks read the OS version |
//! | read sysctls with a prefix of [`MACOS_RUNTIME_SYSCTLS`]: `hw.`, `machdep.cpu.`, `kern.os`, `kern.version`, `kern.iossupportversion`, `sysctl.proc_`, `security.mac.lockdown_mode_state` | page size and CPUs (Rust's runtime aborts without the page size), the OS version, Rosetta, Lockdown Mode (V8 reads it to turn off its JIT); not the host name, the host UUID or the boot arguments |
//! | read/write `/dev/null`, `/dev/zero`, `/dev/fd`; read `/dev/random`, `/dev/urandom`; with `Tty::Inherit` the caller's terminal | standard devices |
//!
//! **macOS quiet denies** ([`macos_runtime_quiet`], before every allow):
//! the `kern.bootargs` sysctl, [`MACOS_RUNTIME_QUIET_PATHS`] (the cryptexes
//! where dyld looks for a shared cache on disk, `/dev/dtracehelper`) and
//! the syslog socket [`MACOS_SYSLOG`]. Every program probes them and none
//! needs them.
//!
//! **Linux allows**: read files (no directory listing, no exec) under
//! [`LINUX_RUNTIME_LIBS`] (`/lib`, `/lib32`, `/lib64`, `/usr/lib`,
//! `/usr/lib32`, `/usr/lib64`); read [`LINUX_RUNTIME_FILES`] (the glibc
//! loader's cache, musl's search-path files and OpenSSL's
//! `/etc/ssl/openssl.cnf`); the devices of the system
//! base. Paths a host lacks are skipped. Landlock does not check path walks,
//! so a library opens without any right on its directories.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::linux::{AccessFs, LandlockRule, RuleTarget, rights};
use crate::path::AbsPath;
use crate::policy::{Access, Base, Tty};
use crate::sbpl::{Filter, Rule};
use crate::seatbelt::Effect;

/// macOS: system code (read, exec, map).
pub const MACOS_CODE: &[&str] = &[
    "/System",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/sbin",
];
/// macOS: system data (read).
pub const MACOS_DATA: &[&str] = &[
    "/Library/Preferences/Logging",
    "/private/etc",
    "/private/var/db/timezone",
    "/private/var/select",
    "/usr/share",
];
/// macOS: directories and symlinks whose metadata path lookup needs.
pub const MACOS_METADATA: &[&str] = &[
    "/Library",
    "/etc",
    "/private",
    "/private/var",
    "/tmp",
    "/usr",
    "/var",
];
/// macOS: devices read and written.
pub const MACOS_DEVICES_RW: &[&str] = &["/dev/dtracehelper", "/dev/null", "/dev/zero"];
/// macOS: devices read.
pub const MACOS_DEVICES_R: &[&str] = &["/dev/random", "/dev/urandom"];
/// macOS: Mach services looked up (`TrustEvaluationAgent` gives TLS
/// clients such as `curl` the trust settings; it reads them outside the
/// sandbox, so the child reads no keychain).
pub const MACOS_SERVICES: &[&str] = &[
    "com.apple.SystemConfiguration.configd",
    "com.apple.TrustEvaluationAgent",
    "com.apple.oahd",
    "com.apple.system.notification_center",
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.trustd",
    "com.apple.trustd.agent",
];
/// macOS: POSIX shared memory read.
pub const MACOS_SHM: &[&str] = &["apple.shm.notification_center"];

/// Linux: system code (read, exec); `/lib64` and `/lib32` may be absent.
pub const LINUX_CODE: &[&str] = &["/bin", "/lib", "/lib32", "/lib64", "/sbin", "/usr"];
/// Linux: system data (read).
pub const LINUX_DATA: &[&str] = &["/etc"];
/// Linux: devices read and written.
pub const LINUX_DEVICES_RW: &[&str] = &["/dev/null", "/dev/zero"];
/// Linux: devices read.
pub const LINUX_DEVICES_R: &[&str] = &["/dev/random", "/dev/urandom"];
/// Linux: terminal devices with `Tty::Inherit`.
pub const LINUX_TTY: &[&str] = &["/dev/pts", "/dev/tty"];

fn bytes(paths: &[&str], filter: fn(Vec<u8>) -> Filter) -> Vec<Filter> {
    paths
        .iter()
        .map(|p| filter(p.as_bytes().to_vec()))
        .collect()
}

fn strings(names: &[&str], filter: fn(String) -> Filter) -> Vec<Filter> {
    names.iter().map(|n| filter(n.to_string())).collect()
}

/// macOS: developer-tool and package-manager code (read, exec, map).
pub const MACOS_DEV_CODE: &[&str] = &[
    "/Library/Developer/CommandLineTools",
    "/opt/homebrew/Caskroom",
    "/opt/homebrew/Cellar",
    "/opt/homebrew/Frameworks",
    "/opt/homebrew/bin",
    "/opt/homebrew/include",
    "/opt/homebrew/lib",
    "/opt/homebrew/libexec",
    "/opt/homebrew/opt",
    "/opt/homebrew/sbin",
    "/opt/homebrew/share",
    "/usr/local/Cellar",
    "/usr/local/Frameworks",
    "/usr/local/bin",
    "/usr/local/include",
    "/usr/local/lib",
    "/usr/local/libexec",
    "/usr/local/opt",
    "/usr/local/sbin",
    "/usr/local/share",
];
/// macOS: Xcode bundles (any name starting with `Xcode`), code.
pub const MACOS_XCODE: &str = "^/Applications/Xcode[^/]*\\.app/Contents/";
/// macOS: developer-tool data directories read.
pub const MACOS_DEV_DATA: &[&str] = &["/Library/Perl", "/Library/Ruby"];
/// macOS: single files read.
pub const MACOS_FILES: &[&str] = &[
    "/Library/Preferences/.GlobalPreferences.plist",
    "/Library/Preferences/com.apple.dt.Xcode.plist",
    "/dev/autofs_nowait",
    "/private/var/db/xcode_select_link",
];
/// macOS: OpenSSL's configuration and CA bundle from Homebrew (public
/// data; not its `private` directory).
pub const MACOS_OPENSSL: &str = "^/(opt/homebrew|usr/local)/etc/(openssl@[0-9.]+/(openssl\\.cnf|cert\\.pem|certs(/.*)?)|ca-certificates/cert\\.pem)$";
/// macOS: CoreFoundation's text-encoding setting in each home (a few
/// bytes, such as `0x1F5:0:0`).
pub const MACOS_HOME_DATA: &str = "^/Users/[^/]+/\\.CFUserTextEncoding$";
/// macOS: developer-tool directories whose metadata path lookup needs.
pub const MACOS_DEV_METADATA: &[&str] = &[
    "/Applications",
    "/Library/Developer",
    "/Users",
    "/opt",
    "/opt/homebrew",
    "/opt/homebrew/etc",
    "/private/var/db",
    "/usr/local",
    "/usr/local/etc",
];
/// macOS: each home directory itself (metadata only) and the Xcode
/// bundles' top directories.
pub const MACOS_METADATA_REGEX: &[&str] = &[
    "^/Users/[^/]+$",
    "^/Applications/Xcode[^/]*\\.app(/Contents)?$",
];
/// macOS: the per-user directories on the way to private temporary
/// directories (metadata only).
pub const MACOS_FOLDERS: &str = "^/private/var/folders(/[^/]+){0,3}$";

/// The SBPL allow rules of [`Base::System`] for a
/// child with terminal mode `tty` (without [`macos_ancestors`], which
/// depends on the policy's paths).
pub fn macos_allow(tty: Tty) -> Vec<Rule> {
    let allow = |ops: &[&str], filters: Vec<Filter>| Rule::new(Effect::Allow, ops, filters);
    let mut code = bytes(MACOS_CODE, Filter::Subpath);
    code.extend(bytes(MACOS_DEV_CODE, Filter::Subpath));
    code.push(Filter::Regex(MACOS_XCODE.into()));
    let mut data = bytes(MACOS_DATA, Filter::Subpath);
    data.extend(bytes(MACOS_DEV_DATA, Filter::Subpath));
    data.extend(bytes(MACOS_FILES, Filter::Literal));
    data.push(Filter::Regex(MACOS_HOME_DATA.into()));
    data.push(Filter::Regex(MACOS_OPENSSL.into()));
    let mut metadata = bytes(MACOS_METADATA, Filter::Literal);
    metadata.extend(bytes(MACOS_DEV_METADATA, Filter::Literal));
    metadata.push(Filter::Regex(MACOS_FOLDERS.into()));
    metadata.extend(
        MACOS_METADATA_REGEX
            .iter()
            .map(|r| Filter::Regex((*r).into())),
    );
    let mut rules = vec![
        allow(&["file-read*"], vec![Filter::Literal(b"/".to_vec())]),
        allow(
            &["file-read*", "process-exec*", "file-map-executable"],
            code,
        ),
        allow(&["file-read*"], data),
        allow(&["file-read-metadata"], metadata),
        allow(&["sysctl-read"], vec![]),
        allow(
            &["mach-lookup"],
            strings(MACOS_SERVICES, Filter::GlobalName),
        ),
        allow(
            &["ipc-posix-shm-read*"],
            strings(MACOS_SHM, Filter::IpcPosixName),
        ),
    ];
    rules.extend(macos_devices(tty, MACOS_DEVICES_RW));
    rules
}

/// The metadata rule for the directories on the way to `paths` (the
/// policy's own paths), so that resolving a granted path to its real path
/// works (`git`, `realpath`); `None` when there are none beyond `/`.
pub fn macos_ancestors<'a>(paths: impl IntoIterator<Item = &'a AbsPath>) -> Option<Rule> {
    let mut ancestors: Vec<Vec<u8>> = paths
        .into_iter()
        .flat_map(AbsPath::ancestors)
        .filter(|a| !a.is_root())
        .map(AbsPath::into_bytes)
        .collect();
    ancestors.sort();
    ancestors.dedup();
    if ancestors.is_empty() {
        return None;
    }
    Some(Rule::new(
        Effect::Allow,
        &["file-read-metadata"],
        ancestors.into_iter().map(Filter::Literal).collect(),
    ))
}

/// The Mach services programs ask for that the base denies quietly:
/// logging, analytics, `dirhelper` (each run has its own `TMPDIR`) and
/// group membership. None is needed.
pub const MACOS_QUIET_SERVICES: &[&str] = &[
    "com.apple.analyticsd",
    "com.apple.analyticsd.messagetracer",
    "com.apple.bsd.dirhelper",
    "com.apple.diagnosticd",
    "com.apple.logd",
    "com.apple.system.logger",
    "com.apple.system.opendirectoryd.membership",
];

/// Apple's private device and simulator frameworks, which `xcrun` and
/// `xcodebuild` probe: the base denies reading them quietly. Each bundle is
/// named exactly; the rest of `/Library/Developer` keeps its allows.
pub const MACOS_QUIET_BUNDLES: &[&str] = &[
    "/Library/Developer/PrivateFrameworks/CoreDevice.framework",
    "/Library/Developer/PrivateFrameworks/CoreSimulator.framework",
];

/// The kinds of system information the base denies quietly: the free space
/// of a volume (`statfs`, `getfsstat`, `getattrlist`), which the sandbox
/// rounds when it refuses. Every other kind stays reported.
pub const MACOS_QUIET_INFO_TYPES: &[&str] = &["vfs.disk-space"];

/// The quiet denies of [`Base::System`], emitted
/// before every allow so that a policy that grants one of these targets
/// (`Tty::Inherit` and `/dev/tty`) still gets it.
pub fn macos_quiet() -> Vec<Rule> {
    let deny = |ops: &[&str], filters: Vec<Filter>| Rule::new(Effect::Deny, ops, filters).quietly();
    vec![
        deny(
            &["mach-lookup"],
            strings(MACOS_QUIET_SERVICES, Filter::GlobalName),
        ),
        deny(
            &["file-ioctl"],
            vec![Filter::Literal(b"/dev/dtracehelper".to_vec())],
        ),
        deny(
            &["file-read*", "file-write*"],
            vec![Filter::Literal(b"/dev/tty".to_vec())],
        ),
        deny(&["file-read*"], bytes(MACOS_QUIET_BUNDLES, Filter::Subpath)),
        deny(
            &["system-info"],
            strings(MACOS_QUIET_INFO_TYPES, Filter::InfoType),
        ),
    ]
}

fn path(p: &str) -> AbsPath {
    // The constants above are absolute and normal.
    AbsPath::new(p).unwrap_or_else(|_| AbsPath::root())
}

/// The Landlock rules of [`Base::System`] for a child
/// with terminal mode `tty`, limited to the rights `handled` covers.
pub fn linux_allow(tty: Tty, handled: AccessFs) -> Vec<LandlockRule> {
    let mut rules: Vec<LandlockRule> = LINUX_CODE
        .iter()
        .map(|p| LandlockRule {
            target: RuleTarget::PathIfExists(path(p)),
            access: rights(Access::Exec, handled),
        })
        .collect();
    rules.extend(LINUX_DATA.iter().map(|p| LandlockRule {
        target: RuleTarget::Path(path(p)),
        access: rights(Access::Read, handled),
    }));
    rules.extend(linux_devices(tty, handled));
    rules
}

/// macOS, [`Base::Runtime`]: the library files dyld loads and maps,
/// regular files only, so no directory under these roots can be listed:
/// the system's libraries not in the shared cache, and Homebrew's.
pub const MACOS_RUNTIME_LIBS: &str =
    "^/(usr/lib|(opt/homebrew|usr/local)/(Cellar|opt|lib|Frameworks))/";
/// macOS, [`Base::Runtime`]: the system version file, which availability
/// checks read.
pub const MACOS_RUNTIME_FILES: &[&str] = &["/System/Library/CoreServices/SystemVersion.plist"];
/// macOS, [`Base::Runtime`]: the sysctls read, by prefix: hardware (page
/// size, CPUs, caches, CPU features), the OS version, Rosetta and Lockdown
/// Mode. Not the host's name, its UUID or the boot arguments.
pub const MACOS_RUNTIME_SYSCTLS: &[&str] = &[
    "hw.",
    "kern.iossupportversion",
    "kern.os",
    "kern.version",
    "machdep.cpu.",
    "security.mac.lockdown_mode_state",
    "sysctl.proc_",
];
/// macOS, [`Base::Runtime`]: what every program probes at start and does
/// not need, denied quietly: the boot arguments, dyld's look for a shared
/// cache on disk (the kernel maps it), the DTrace helper and the syslog
/// socket.
pub const MACOS_RUNTIME_QUIET_PATHS: &[&str] = &[
    "/System/Cryptexes",
    "/System/Volumes/Preboot/Cryptexes",
    "/dev/dtracehelper",
];
/// macOS, [`Base::Runtime`]: the syslog socket, denied quietly.
pub const MACOS_SYSLOG: &str = "/private/var/run/syslog";

/// The quiet denies of [`Base::Runtime`], emitted before every allow.
pub fn macos_runtime_quiet() -> Vec<Rule> {
    let deny = |ops: &[&str], filters: Vec<Filter>| Rule::new(Effect::Deny, ops, filters).quietly();
    vec![
        deny(
            &["sysctl-read"],
            vec![Filter::SysctlName("kern.bootargs".into())],
        ),
        deny(
            &["file-read*", "file-write*", "file-ioctl"],
            bytes(MACOS_RUNTIME_QUIET_PATHS, Filter::Subpath),
        ),
        deny(
            &["network-outbound"],
            vec![Filter::RemoteUnixSocket(MACOS_SYSLOG.as_bytes().to_vec())],
        ),
    ]
}

/// The SBPL allow rules of [`Base::Runtime`] for a child with terminal mode
/// `tty`.
pub fn macos_runtime(tty: Tty) -> Vec<Rule> {
    let allow = |ops: &[&str], filters: Vec<Filter>| Rule::new(Effect::Allow, ops, filters);
    let mut rules = vec![
        // dyld aborts (`SIGABRT`) with only the metadata of `/`.
        allow(&["file-read*"], vec![Filter::Literal(b"/".to_vec())]),
        allow(
            &["file-read*", "file-map-executable"],
            vec![Filter::FileRegex(MACOS_RUNTIME_LIBS.into())],
        ),
        // Names under the library roots resolve (Homebrew's `opt` links,
        // versioned library links); listing stays denied.
        allow(
            &["file-read-metadata"],
            vec![Filter::Regex(MACOS_RUNTIME_LIBS.into())],
        ),
        allow(
            &["file-read*"],
            vec![
                Filter::Regex(MACOS_OPENSSL.into()),
                Filter::Literal(MACOS_RUNTIME_FILES[0].as_bytes().to_vec()),
            ],
        ),
        allow(
            &["sysctl-read"],
            strings(MACOS_RUNTIME_SYSCTLS, Filter::SysctlNamePrefix),
        ),
    ];
    rules.extend(macos_devices(tty, &["/dev/null", "/dev/zero"]));
    rules
}

/// The devices of a macOS base: `rw` read and written, the random devices
/// and `/dev/fd`, and with `Tty::Inherit` the caller's terminal.
fn macos_devices(tty: Tty, rw: &[&str]) -> Vec<Rule> {
    let allow = |ops: &[&str], filters: Vec<Filter>| Rule::new(Effect::Allow, ops, filters);
    let mut rules = vec![
        allow(
            &["file-read*", "file-write-data"],
            bytes(rw, Filter::Literal),
        ),
        allow(&["file-read*"], bytes(MACOS_DEVICES_R, Filter::Literal)),
        allow(
            &["file-read*", "file-write-data"],
            vec![Filter::Subpath(b"/dev/fd".to_vec())],
        ),
    ];
    if tty == Tty::Inherit {
        rules.push(allow(
            &["file-read*", "file-write-data", "file-ioctl"],
            vec![
                Filter::Literal(b"/dev/tty".to_vec()),
                Filter::Regex("^/dev/ttys[0-9]+$".into()),
            ],
        ));
    }
    rules
}

/// Linux: the shared-library directories of [`Base::Runtime`] (files read,
/// never listed); a host's missing ones are skipped.
pub const LINUX_RUNTIME_LIBS: &[&str] = &[
    "/lib",
    "/lib32",
    "/lib64",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
];
/// Linux: the files the dynamic loader reads by name, and OpenSSL's
/// configuration (`/usr/lib/ssl/openssl.cnf` links to it on Debian and
/// Ubuntu; a program linked against the system's OpenSSL, such as
/// Debian's Node.js, refuses to start without it).
pub const LINUX_RUNTIME_FILES: &[&str] = &[
    "/etc/ld-musl-aarch64.path",
    "/etc/ld-musl-x86_64.path",
    "/etc/ld.so.cache",
    "/etc/ssl/openssl.cnf",
];

/// The Landlock rules of [`Base::Runtime`] (prototype).
pub fn linux_runtime(tty: Tty, handled: AccessFs) -> Vec<LandlockRule> {
    let file = |access: AccessFs| access.intersect(AccessFs::FILE_RIGHTS).intersect(handled);
    let mut rules: Vec<LandlockRule> = LINUX_RUNTIME_LIBS
        .iter()
        .chain(LINUX_RUNTIME_FILES)
        .map(|p| LandlockRule {
            target: RuleTarget::PathIfExists(path(p)),
            access: file(AccessFs::READ_FILE),
        })
        .collect();
    rules.extend(linux_devices(tty, handled));
    rules
}

/// The standard devices both Linux bases give, and the caller's terminal
/// with `Tty::Inherit`.
fn linux_devices(tty: Tty, handled: AccessFs) -> Vec<LandlockRule> {
    let file = |access: AccessFs| access.intersect(AccessFs::FILE_RIGHTS).intersect(handled);
    let mut rules: Vec<LandlockRule> = LINUX_DEVICES_RW
        .iter()
        .map(|p| LandlockRule {
            target: RuleTarget::Path(path(p)),
            access: file(AccessFs::READ_FILE.union(AccessFs::WRITE_FILE)),
        })
        .collect();
    rules.extend(LINUX_DEVICES_R.iter().map(|p| LandlockRule {
        target: RuleTarget::Path(path(p)),
        access: file(AccessFs::READ_FILE),
    }));
    if tty == Tty::Inherit {
        rules.extend(LINUX_TTY.iter().map(|p| {
            LandlockRule {
                target: RuleTarget::PathIfExists(path(p)),
                access: file(
                    AccessFs::READ_FILE
                        .union(AccessFs::WRITE_FILE)
                        .union(AccessFs::IOCTL_DEV),
                ),
            }
        }));
    }
    rules
}

/// The system a base's rules are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum BaseSystem {
    /// macOS (Seatbelt).
    MacOs,
    /// Linux (Landlock).
    Linux,
}

/// The rules of `base` on `system` as canonical text, every terminal mode
/// and Landlock right included (empty for [`Base::None`]): what the base's
/// revision digests. It changes whenever a rule of the base does.
pub fn rules_text(base: Base, system: BaseSystem) -> String {
    use core::fmt::Write;
    let mut out = String::new();
    let all = crate::linux::handled_fs(crate::linux::NEWEST_KNOWN_ABI);
    match (base, system) {
        (Base::None, _) => {}
        (Base::System, BaseSystem::MacOs) => {
            for rule in macos_quiet().iter().chain(&macos_allow(Tty::Inherit)) {
                let _ = writeln!(out, "{rule:?}");
            }
        }
        (Base::System, BaseSystem::Linux) => {
            for rule in linux_allow(Tty::Inherit, all) {
                let _ = writeln!(out, "{rule:?}");
            }
        }
        (Base::Runtime, BaseSystem::MacOs) => {
            for rule in macos_runtime_quiet()
                .iter()
                .chain(&macos_runtime(Tty::Inherit))
            {
                let _ = writeln!(out, "{rule:?}");
            }
        }
        (Base::Runtime, BaseSystem::Linux) => {
            for rule in linux_runtime(Tty::Inherit, all) {
                let _ = writeln!(out, "{rule:?}");
            }
        }
    }
    out
}
