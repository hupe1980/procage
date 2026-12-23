//! [`CageOptions`]: how a cage is made, the same type on every OS, and
//! [`SpawnArgs`]: what one spawn binds.

use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use procage_policy::LowerOptions;
#[cfg(target_os = "linux")]
use procage_policy::Tier;

/// Options for [`Cage::with_options`](crate::Cage::with_options) and
/// [`Cage::fit`](crate::Cage::fit). Start from `CageOptions::default()`
/// and chain the `with_` methods. Options of one OS are set through its
/// extension trait (`procage::macos::CageOptionsExt`,
/// `procage::linux::CageOptionsExt`).
#[derive(Debug, Clone)]
pub struct CageOptions {
    pub(crate) lower: LowerOptions,
    pub(crate) violations: bool,
    pub(crate) policy_in_receipt: bool,
    pub(crate) link_audit: crate::LinkAudit,
    pub(crate) link_exempt: Vec<PathBuf>,
    pub(crate) handoff_audit: bool,
    pub(crate) walk_limit: usize,
    pub(crate) output_limit: usize,
    #[cfg(target_os = "macos")]
    pub(crate) profile_cache: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    pub(crate) compile_limit: usize,
    #[cfg(target_os = "linux")]
    pub(crate) tier: Option<Tier>,
    #[cfg(target_os = "linux")]
    pub(crate) homes: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    pub(crate) landlock_abi: Option<u8>,
    #[cfg(target_os = "linux")]
    pub(crate) runtime_dirs: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    pub(crate) cgroup: Option<PathBuf>,
    #[cfg(feature = "proxy")]
    pub(crate) proxy_limits: procage_proxy::Limits,
    #[cfg(feature = "proxy")]
    pub(crate) proxy_resolver: Option<ProxyResolver>,
    #[cfg(feature = "proxy")]
    pub(crate) proxy_decider: Option<ProxyDecider>,
    #[cfg(feature = "proxy")]
    pub(crate) proxy_local: bool,
}

/// A resolver for the cage's proxy, shared by its clones.
#[cfg(feature = "proxy")]
#[derive(Clone)]
pub(crate) struct ProxyResolver(pub(crate) std::sync::Arc<dyn procage_proxy::Resolve>);

#[cfg(feature = "proxy")]
impl std::fmt::Debug for ProxyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyResolver")
    }
}

/// A decider for the cage's proxy, shared by its clones and runs.
#[cfg(feature = "proxy")]
#[derive(Clone)]
pub(crate) struct ProxyDecider(pub(crate) std::sync::Arc<dyn procage_proxy::Decide>);

#[cfg(feature = "proxy")]
impl std::fmt::Debug for ProxyDecider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyDecider")
    }
}

#[cfg(feature = "proxy")]
impl procage_proxy::Decide for ProxyDecider {
    fn decide(&self, flow: &procage_proxy::Flow) -> Result<bool, String> {
        self.0.decide(flow)
    }
}

/// The output limit per stream when none is set: 64 MiB.
pub(crate) const OUTPUT_LIMIT: usize = 64 << 20;

impl Default for CageOptions {
    fn default() -> Self {
        Self {
            lower: LowerOptions::default(),
            violations: false,
            policy_in_receipt: false,
            link_audit: crate::LinkAudit::Refuse,
            link_exempt: Vec::new(),
            handoff_audit: false,
            walk_limit: 200_000,
            output_limit: OUTPUT_LIMIT,
            #[cfg(target_os = "macos")]
            profile_cache: None,
            #[cfg(target_os = "macos")]
            compile_limit: 2000,
            #[cfg(target_os = "linux")]
            tier: None,
            #[cfg(target_os = "linux")]
            homes: Vec::new(),
            #[cfg(target_os = "linux")]
            landlock_abi: None,
            #[cfg(target_os = "linux")]
            runtime_dirs: Vec::new(),
            #[cfg(target_os = "linux")]
            cgroup: None,
            #[cfg(feature = "proxy")]
            proxy_limits: procage_proxy::Limits::default(),
            #[cfg(feature = "proxy")]
            proxy_resolver: None,
            #[cfg(feature = "proxy")]
            proxy_decider: None,
            #[cfg(feature = "proxy")]
            proxy_local: false,
        }
    }
}

impl CageOptions {
    /// These options with `lower` as the lowering options (approximations
    /// accepted by name, the spawn snapshot).
    pub fn with_lower(mut self, lower: LowerOptions) -> Self {
        self.lower = lower;
        self
    }

    /// The lowering options: the approximations these options accept.
    /// The policy's own [`accept`](procage_policy::Policy::accept) set
    /// adds to them.
    pub fn lower_options(&self) -> &LowerOptions {
        &self.lower
    }

    /// These options with violation reporting: each run's
    /// [`Child::violations`](crate::Child::violations) lists what the
    /// sandbox denied it, with the kind of rule that denied each (see
    /// [`crate::violation`]). Reporting is diagnostic; enforcement never
    /// depends on it.
    ///
    /// On macOS the first such spawn in a process starts one helper,
    /// `/usr/bin/log stream`, which ends with the process; it needs an
    /// administrator account, and where it cannot start, spawning still
    /// works and the record says why. On Linux each reporting spawn runs one
    /// supervisor thread that answers every system call the seccomp filter
    /// refuses with `EPERM` and records it; Landlock's file, network and
    /// signal denials are not reported (only the privileged audit subsystem
    /// sees them).
    pub fn with_violations(mut self) -> Self {
        self.violations = true;
        self
    }

    /// These options with receipts that hold the policy itself and the
    /// subjects (often paths) of `fit`'s relaxations. Without it a receipt
    /// names the policy by digest only.
    pub fn with_policy_in_receipt(mut self) -> Self {
        self.policy_in_receipt = true;
        self
    }

    /// These options with the link check in `mode` (default:
    /// [`LinkAudit::Refuse`](crate::LinkAudit::Refuse); see
    /// [`crate::audit`]).
    pub fn with_link_audit(mut self, mode: crate::LinkAudit) -> Self {
        self.link_audit = mode;
        self
    }

    /// These options with `path` exempt from the link check for protected
    /// files: a file at or below it may have another name. Meant for a store
    /// whose files are written once and never rewritten in place, such as a
    /// repository's `.git/objects`, which a local `git clone` hard-links to
    /// the source repository's. A protected file there can then be changed
    /// through a name in a writable tree (git notices a changed object when
    /// it checks one, as `git fsck` does); hidden files are examined
    /// everywhere. The path must be absolute (a relative one fails the cage
    /// with [`Unsupported::Setting`](crate::Unsupported::Setting));
    /// [`Audit`](crate::Audit) lists a run's exemptions.
    pub fn with_link_exemption(mut self, path: impl AsRef<Path>) -> Self {
        self.link_exempt.push(path.as_ref().to_path_buf());
        self
    }

    /// These options with the handoff audit: each run notes the trust-handoff
    /// files, symbolic links and repositories of the writable trees, and
    /// [`Child::audit`](crate::Child::audit) lists what it created or
    /// changed (see [`crate::audit`]).
    pub fn with_handoff_audit(mut self) -> Self {
        self.handoff_audit = true;
        self
    }

    /// These options with audit walks (and, on Linux, the search for
    /// hard-deny paths under writable trees) of at most `limit` entries
    /// (default 200,000).
    pub fn with_walk_limit(mut self, limit: usize) -> Self {
        self.walk_limit = limit;
        self
    }

    /// These options keeping at most `bytes` of each stream in
    /// [`Child::output`](crate::Child::output) (default 64 MiB). The rest is
    /// read and dropped, so the child never blocks on a full pipe, and
    /// [`Output::truncated`](crate::Output::truncated) says so.
    pub fn with_output_limit(mut self, bytes: usize) -> Self {
        self.output_limit = bytes;
        self
    }

    /// These options with a cache of compiled profiles on disk, in
    /// `dir/procage-profiles`. For programs that start, run one command and
    /// exit: compiling the policy is most of what such a run costs on macOS,
    /// and with the cache only the first process does it. A program that
    /// makes its cages once gains nothing. No effect on Linux, where nothing
    /// is compiled.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let policy = procage::policy::Policy::default();
    /// use procage::{Cage, CageOptions};
    /// let home = std::env::home_dir().ok_or("no home directory")?;
    /// let options = CageOptions::default().with_profile_cache(home.join("Library/Caches/my-tool"));
    /// let cage = Cage::with_options(&policy, &options)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// **Who can write the directory decides what your runs may do.** The
    /// digest in each file finds damage; it does not protect from a process
    /// that can write the directory. So:
    ///
    /// - missing directories are made for you alone (mode 0700), and a
    ///   `procage-profiles` that is a link, another user's or open to others
    ///   (as one from a checkout is) fails the cage with
    ///   [`CageError::ProfileCache`](crate::CageError::ProfileCache);
    /// - runs of any policy that keeps the
    ///   [trust-handoff](procage_policy::HardDenyClass::TrustHandoff) class
    ///   cannot create, change or move a directory of that name, even in a
    ///   tree they may write. A policy that waives the class cannot use a
    ///   cache;
    /// - name a directory in your home, such as one under `~/Library/Caches`,
    ///   not one in a workspace or checkout;
    /// - other sandboxes of your user (another tool's, or a cage that waives
    ///   the class) must not be able to write it.
    ///
    /// A stored profile is used only for the same policy, macOS build and
    /// procage version. At most 64 are kept. A file that is damaged or
    /// cannot be read or written costs a compile, never the cage. A cage
    /// with a proxy does not use the cache: its ports are in its profile.
    pub fn with_profile_cache(self, dir: impl AsRef<Path>) -> Self {
        #[cfg(target_os = "macos")]
        return Self {
            profile_cache: Some(dir.as_ref().to_path_buf()),
            ..self
        };
        #[cfg(not(target_os = "macos"))]
        {
            let _ = dir;
            self
        }
    }

    /// These options with `limits` for the cage's proxy (feature `proxy`):
    /// the connections a run may hold at once and the handshake and connect
    /// timeout.
    #[cfg(feature = "proxy")]
    pub fn with_proxy_limits(mut self, limits: procage_proxy::Limits) -> Self {
        self.proxy_limits = limits;
        self
    }

    /// These options with `resolver` for the names the cage's proxy
    /// resolves (feature `proxy`; default: the system resolver).
    #[cfg(feature = "proxy")]
    pub fn with_proxy_resolver(mut self, resolver: impl procage_proxy::Resolve) -> Self {
        self.proxy_resolver = Some(ProxyResolver(std::sync::Arc::new(resolver)));
        self
    }

    /// These options with `decider` answering, for each run of a
    /// `Network::Proxy` cage, the flows its allowlist does not allow
    /// (feature `proxy`; see [`Decide`](procage_proxy::Decide)): once per
    /// host and port per run, before the name is resolved, on a proxy
    /// thread. The host is the canonical bare host (`registry.npmjs.org`,
    /// `2001:db8::1`), the same on every route; [`Flow::run`] is
    /// [`Child::id`](crate::Child::id). Addresses that are not public stay
    /// refused unless the allowlist names their range (or
    /// [`with_local_decisions`](Self::with_local_decisions)); a decision
    /// that fails denies the flow. Ignored for any other network; the
    /// receipt says when a decider was in use.
    ///
    /// ```no_run
    /// use procage::proxy::Flow;
    /// use procage::{Cage, CageOptions};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let policy = procage::policy::Policy::default();
    /// let options = CageOptions::default()
    ///     .with_proxy_decider(|flow: &Flow| flow.host.ends_with(".pythonhosted.org"));
    /// let cage = Cage::with_options(&policy, &options)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`Flow::run`]: procage_proxy::Flow::run
    #[cfg(feature = "proxy")]
    pub fn with_proxy_decider(mut self, decider: impl procage_proxy::Decide) -> Self {
        self.proxy_decider = Some(ProxyDecider(std::sync::Arc::new(decider)));
        self
    }

    /// These options offering the proxy decider loopback, private (RFC
    /// 1918) and unique local IPv6 addresses and `localhost` too, instead of
    /// refusing them unasked (feature `proxy`). They are the caller's
    /// host's, on every route. Only as the request's own host: any other
    /// name still reaches none of them, and link-local and known cloud
    /// metadata addresses stay refused. The receipt says when it was in use
    /// ([`Receipt::egress_decider_local`](crate::Receipt::egress_decider_local)).
    #[cfg(feature = "proxy")]
    pub fn with_local_decisions(mut self) -> Self {
        self.proxy_local = true;
        self
    }

    /// Whether these options offer a decider local addresses.
    pub(crate) fn decides_local(&self) -> bool {
        #[cfg(feature = "proxy")]
        return self.proxy_local && self.decides();
        #[cfg(not(feature = "proxy"))]
        false
    }

    /// Whether these options set a proxy decider.
    pub(crate) fn decides(&self) -> bool {
        #[cfg(feature = "proxy")]
        return self.proxy_decider.is_some();
        #[cfg(not(feature = "proxy"))]
        false
    }

    /// The proxy of a `Network::Proxy` policy with these options.
    #[cfg(feature = "proxy")]
    pub(crate) fn proxy(&self, allow: &procage_policy::Allowlist) -> procage_proxy::Proxy {
        let mut proxy = procage_proxy::Proxy::new(allow.clone()).with_limits(self.proxy_limits);
        if let Some(r) = &self.proxy_resolver {
            proxy = proxy.with_resolver(r.0.clone());
        }
        if let Some(d) = &self.proxy_decider {
            proxy = proxy.with_decider(d.clone());
        }
        if self.proxy_local {
            proxy = proxy.with_local_decisions();
        }
        proxy
    }
}

/// What one spawn binds: the policy's grants to paths, and descriptors to
/// hand to the child. `SpawnArgs::new()` binds nothing.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use std::os::fd::AsFd;
/// use procage::{Cage, SpawnArgs};
/// # let policy = procage::policy::Policy::default();
/// let cage = Cage::new(&policy)?;
/// let log = std::fs::File::create("/tmp/run.log")?;
/// let args = SpawnArgs::new().grant("out", "/tmp/out").fd(log.as_fd());
/// let mut child = cage.spawn_with(&mut std::process::Command::new("/bin/ls"), &args)?;
/// child.wait()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default)]
pub struct SpawnArgs<'fd> {
    pub(crate) grants: Vec<(String, PathBuf)>,
    pub(crate) fds: Vec<BorrowedFd<'fd>>,
}

impl<'fd> SpawnArgs<'fd> {
    /// No grant bound, no descriptor handed over.
    pub fn new() -> Self {
        Self::default()
    }

    /// These arguments plus grant `name` bound to `path`, which must exist.
    pub fn grant(mut self, name: &str, path: impl AsRef<Path>) -> Self {
        self.grants
            .push((name.to_string(), path.as_ref().to_path_buf()));
        self
    }

    /// These arguments plus `fd` handed to the child: it stays open across
    /// the exec, at the same number. Every other descriptor numbered 3 or
    /// higher is closed in the child.
    pub fn fd(mut self, fd: BorrowedFd<'fd>) -> Self {
        self.fds.push(fd);
        self
    }

    /// These arguments plus every descriptor of `fds`, as
    /// [`fd`](SpawnArgs::fd) hands one.
    pub fn fds(mut self, fds: impl IntoIterator<Item = BorrowedFd<'fd>>) -> Self {
        self.fds.extend(fds);
        self
    }
}
