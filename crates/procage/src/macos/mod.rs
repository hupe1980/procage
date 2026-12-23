//! The macOS backend (Seatbelt through libsandbox); documented in the
//! public [`crate::macos`] module.

mod canon;
mod child;
mod lifetime;
mod profiles;
mod spawn;
mod store;
mod sys;
pub(crate) use sys::{open_terminal, set_window};
mod violations;

use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use procage_policy::lower::GrantSlot;
use procage_policy::{
    LowerError, Plan, Policy, Relax, Relaxed, SeatbeltPlan, Target, Tty, lift, lower,
};

use crate::unix::{SWEEP, TMPDIR_GRANT, sweep_for};
use crate::{CageError, CageOptions, GrantError, SpawnArgs, SpawnError, Unsupported};
pub use child::Child;

/// See [`crate::end_session`].
pub(crate) fn end_session(pid: u32) {
    let Ok(sid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if sid <= 1 {
        return;
    }
    // Processes that are killed, or were dead before the current look.
    let mut done = std::collections::BTreeSet::new();
    let _ = sweep_for(SWEEP, || {
        let pids = sys::user_pids().map_err(std::io::Error::from_raw_os_error)?;
        let mut clear = true;
        for pid in pids.into_iter().filter(|&p| p > 0) {
            let id = sys::unique_id(pid);
            match sys::session_of(pid) {
                Some(s) if s != sid => {}
                // Gone, or without a session as it exits: it may have
                // started another process.
                None => clear &= id.is_some_and(|id| !done.insert(id)),
                Some(_) => {
                    if id.is_none_or(|id| done.insert(id)) {
                        clear = false;
                        sys::kill(pid);
                    }
                }
            }
        }
        Ok(clear)
    });
    sys::killpg(sid);
}

use crate::unix::TmpdirGuard;

/// A policy path that was rewritten to the spelling the kernel matches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PathRewrite {
    /// As written in the policy.
    pub from: String,
    /// As resolved.
    pub to: String,
}

/// The options only macOS has, for [`CageOptions`]: `use
/// procage::macos::CageOptionsExt;` to call them.
pub trait CageOptionsExt: sealed::Sealed {
    /// These options with an in-process compile limit of `rules` rules
    /// (default 2,000). libsandbox aborts its caller on very large
    /// profiles; a larger one fails with
    /// [`CageError::LimitExceeded`](crate::CageError::LimitExceeded).
    #[must_use]
    fn with_compile_limit(self, rules: usize) -> Self;
}

impl CageOptionsExt for CageOptions {
    fn with_compile_limit(mut self, rules: usize) -> Self {
        self.compile_limit = rules;
        self
    }
}

/// What only a macOS cage shows: `use procage::macos::CageExt;` to call
/// these.
pub trait CageExt: sealed::Sealed {
    /// The lowered plan (profile text, parameters, grant slots, hygiene).
    fn plan(&self) -> &SeatbeltPlan;
    /// The path rewrites made while preparing.
    fn rewrites(&self) -> &[PathRewrite];
    /// Whether preparing this cage compiled the profile (`false`: the
    /// in-memory cache or the
    /// [profile cache](crate::CageOptions::with_profile_cache) held it).
    fn compiled(&self) -> bool;
}

impl CageExt for Cage {
    fn plan(&self) -> &SeatbeltPlan {
        &self.plan
    }

    fn rewrites(&self) -> &[PathRewrite] {
        &self.rewrites
    }

    fn compiled(&self) -> bool {
        self.compiled
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::CageOptions {}
    impl Sealed for crate::Cage {}
}

/// `plan`'s parameters with the proxy's `overrides` (which replace a
/// parameter of the same name).
fn params(plan: &SeatbeltPlan, overrides: &[(String, String)]) -> Vec<(String, String)> {
    let mut params = plan.params.clone();
    for (name, value) in overrides {
        match params.iter_mut().find(|(n, _)| n == name) {
            Some(param) => param.1.clone_from(value),
            None => params.push((name.clone(), value.clone())),
        }
    }
    params
}

/// Compiles `plan`'s profile with `params`.
fn compile(
    lib: &sys::Libsandbox,
    plan: &SeatbeltPlan,
    params: &[(String, String)],
) -> Result<Arc<profiles::Bytecode>, String> {
    lib.compile(&plan.profile, params)
        .map(profiles::Bytecode::compiled)
        .map_err(|message| message.unwrap_or_else(|| "<no error text>".into()))
}

/// The bytecode for `plan`: from the process-wide cache, else from `store`,
/// else compiled (and stored in both); `true` when it was compiled.
fn cached(
    lib: &sys::Libsandbox,
    plan: &SeatbeltPlan,
    store: Option<&store::Store>,
) -> Result<(Arc<profiles::Bytecode>, bool), String> {
    let key = profiles::digest(&plan.profile, &plan.params);
    if let Some(bytecode) = profiles::cache().get(&key) {
        return Ok((bytecode, false));
    }
    let stored = store.zip(store::key(&plan.profile, &plan.params));
    let loaded = stored.and_then(|(store, key)| store.load(&key));
    let (bytecode, compiled) = match loaded {
        Some(bytes) => (profiles::Bytecode::loaded(bytes), false),
        None => {
            let bytecode = compile(lib, plan, &plan.params)?;
            if let Some((store, key)) = stored {
                store.save(&key, bytecode.bytes());
            }
            (bytecode, true)
        }
    };
    profiles::cache().put(key, bytecode.clone());
    Ok((bytecode, compiled))
}

/// The profile cache `options` name for `policy`, opened and checked.
fn open_store(policy: &Policy, options: &CageOptions) -> Result<Option<store::Store>, CageError> {
    let Some(dir) = &options.profile_cache else {
        return Ok(None);
    };
    let refused = |reason: &str| CageError::ProfileCache {
        path: dir.clone(),
        reason: reason.into(),
    };
    if !dir.is_absolute() {
        return Err(refused("is not an absolute path"));
    }
    if policy
        .waive
        .contains(&procage_policy::HardDenyClass::TrustHandoff)
    {
        return Err(refused(
            "could be written by the cage's own runs: the policy waives trust-handoff",
        ));
    }
    store::Store::open(dir).map_err(refused)
}

/// Fails unless a run's marker has a place in `bytecode`.
fn has_marks(bytecode: &profiles::Bytecode) -> Result<(), Unsupported> {
    if bytecode.has_marks() {
        return Ok(());
    }
    Err(Unsupported::RunMarker {
        os_build: sys::os_build(),
        detail: "the compiled profile has no place for the run's marker".into(),
    })
}

/// With a proxy, a cage's listener slots and their compiled profiles;
/// shared by the cage's clones and its runs.
#[derive(Debug, Default)]
pub(crate) struct Slots {
    table: profiles::Table,
    #[cfg(feature = "proxy")]
    pool: Option<crate::proxied::Pool>,
}

/// What one run holds: its marker and its proxy slot. Ended by
/// [`Lease::end`]; dropped without it (detach, a failed spawn), the slot is
/// retired and the marker never used again.
#[derive(Debug)]
pub(crate) struct Lease {
    run: Option<lifetime::Run>,
    proxy: Option<u32>,
    slots: Arc<Slots>,
}

impl Lease {
    pub(crate) fn run(&self) -> Option<&lifetime::Run> {
        self.run.as_ref()
    }

    /// The run ended: the marker and the proxy slot are free for a later run
    /// when their flag says so, otherwise retired.
    pub(crate) fn end(mut self, run_clean: bool, proxy_clean: bool) {
        if let Some(run) = self.run.take()
            && run_clean
        {
            run.free();
        }
        self.release_proxy(proxy_clean);
    }

    fn release_proxy(&mut self, clean: bool) {
        let Some(index) = self.proxy.take() else {
            return;
        };
        #[cfg(feature = "proxy")]
        if let Some(pool) = &self.slots.pool
            && !pool.release(index, clean)
        {
            self.slots.table.retire(index);
        }
        #[cfg(not(feature = "proxy"))]
        let _ = (index, clean, &self.slots);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release_proxy(false);
    }
}

/// Lists directories for the link check in batches (`getattrlistbulk`):
/// one call per batch of entries, where reading them one by one takes a
/// call per entry. Keeps its buffer between directories.
pub(crate) struct BulkLister {
    buf: Vec<u8>,
}

impl BulkLister {
    pub(crate) fn new() -> BulkLister {
        BulkLister {
            buf: vec![0; 32 * 1024],
        }
    }

    /// `dir`'s entries, or `None` when it is not on device `dev`. A batch
    /// that does not parse ends the listing with an unreadable entry.
    pub(crate) fn list(
        &mut self,
        dir: &Path,
        dev: u64,
    ) -> io::Result<Option<crate::audit::Listing>> {
        use crate::audit::bulk::{self, Kind};
        use crate::audit::{Kind as MetaKind, Meta};
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let (fd, on) = sys::open_dir(&path)?;
        if on != dev {
            return Ok(None);
        }
        let mut out = Vec::new();
        loop {
            let n = sys::read_bulk(&fd, &mut self.buf)?;
            if n == 0 {
                return Ok(Some(out));
            }
            let Ok(records) = bulk::parse(&self.buf, n) else {
                out.push(None);
                return Ok(Some(out));
            };
            out.extend(records.into_iter().map(|r| {
                let a = r.meta?;
                let name: &std::ffi::OsStr = OsStrExt::from_bytes(r.name);
                let meta = Meta {
                    kind: match a.kind {
                        Kind::File => MetaKind::File,
                        Kind::Dir => MetaKind::Dir,
                        Kind::Symlink => MetaKind::Symlink,
                        Kind::Other => MetaKind::Other,
                    },
                    links: u64::from(a.links),
                    // As `MetadataExt::dev` widens `dev_t`.
                    #[allow(clippy::cast_sign_loss)]
                    dev: i64::from(a.dev) as u64,
                    ino: a.ino,
                    uid: a.uid,
                };
                Some((dir.join(name), meta))
            }));
        }
    }
}

fn libsandbox() -> Result<&'static sys::Libsandbox, Unsupported> {
    sys::Libsandbox::get().map_err(|symbol| Unsupported::Symbol {
        symbol,
        os_build: sys::os_build(),
    })
}

/// Whether the calling process is sandboxed (by procage or anything else).
pub fn is_sandboxed() -> Result<bool, Unsupported> {
    Ok(libsandbox()?.is_sandboxed())
}

/// A prepared policy, reusable for any number of spawns from any thread
/// (cloning is cheap).
///
/// Make one with [`Cage::new`] (or [`Cage::with_options`], [`Cage::fit`]),
/// then run commands in it: [`Cage::output`] runs one to completion,
/// [`Cage::spawn`] gives a [`Child`] handle, [`Cage::exec`] turns the
/// calling process into the command. A host that cannot enforce part of the
/// policy refuses the cage and names each part (a capability gap): procage
/// never runs a child under a weaker policy on its own.
#[derive(Debug, Clone)]
pub struct Cage {
    plan: SeatbeltPlan,
    /// The profile every run applies, but for those on a later proxy slot.
    bytecode: Arc<profiles::Bytecode>,
    /// The proxy's listener slots and the later ones' profiles.
    slots: Arc<Slots>,
    rewrites: Vec<PathRewrite>,
    compiled: bool,
    violations: bool,
    /// What every run's receipt starts from.
    facts: Arc<crate::receipt::CageFacts>,
    /// The audits every spawn runs.
    audit: Arc<crate::audit::CageAudit>,
    /// Answers [`Cage::explain`].
    explainer: Arc<crate::explain::Lazy>,
    /// The cage's own proxy.
    #[cfg(feature = "proxy")]
    proxied: Option<crate::proxied::Proxied>,
    /// Where a command that names no directory starts.
    workdir: Option<PathBuf>,
    /// The most bytes of each stream `output` keeps.
    pub(crate) output_limit: usize,
}

impl Cage {
    /// Prepares `policy` with default options.
    pub fn new(policy: &Policy) -> Result<Cage, CageError> {
        Cage::with_options(policy, &CageOptions::default())
    }

    /// Prepares `policy`, giving up exactly the constructs this host cannot
    /// enforce and `relax` accepts. Returns the cage and what was relaxed,
    /// each with what would lift it (unknown on macOS, where gaps are rare).
    /// Any other gap fails as [`Cage::with_options`] does, with every
    /// remaining gap, and nothing is relaxed that `relax` does not name.
    pub fn fit(
        policy: &Policy,
        options: &CageOptions,
        relax: &Relax,
    ) -> Result<(Cage, Vec<Relaxed>), CageError> {
        let mut fitted = policy.clone();
        let mut relaxed = Vec::new();
        // Each round relaxes at least one construct; a few always suffice.
        for _ in 0..4 {
            let gaps = match Cage::with_options(&fitted, options) {
                Ok(cage) => return Ok(cage.relaxed(&fitted, options, relaxed)),
                Err(CageError::Lower(LowerError::Gaps(gaps))) => gaps,
                Err(e) => return Err(e),
            };
            let done = relax
                .apply(&mut fitted, &gaps)
                .map_err(|rest| CageError::Lower(LowerError::Gaps(rest)))?;
            relaxed.extend(done.into_iter().map(|(gap, relaxation)| {
                let lift = lift(policy, &gap, &options.lower, 0);
                Relaxed::new(gap, relaxation, lift)
            }));
        }
        Cage::with_options(&fitted, options).map(|cage| cage.relaxed(&fitted, options, relaxed))
    }

    /// This cage with its receipts listing `relaxed`.
    fn relaxed(
        mut self,
        fitted: &Policy,
        options: &CageOptions,
        relaxed: Vec<Relaxed>,
    ) -> (Cage, Vec<Relaxed>) {
        self.facts = Arc::new(facts(fitted, options, &self.plan, &relaxed));
        (self, relaxed)
    }

    /// Prepares `policy` with `options`. Fails with
    /// [`CageError::AlreadySandboxed`] in a process that is itself
    /// sandboxed.
    pub fn with_options(policy: &Policy, options: &CageOptions) -> Result<Cage, CageError> {
        let lib = libsandbox()?;
        // A sandboxed process cannot cage a child (the kernel refuses or
        // ignores a second profile); say so before anything else fails.
        if lib.is_sandboxed() {
            return Err(CageError::AlreadySandboxed);
        }
        let violations = options.violations || options.lower.violations;
        if violations {
            // The log stream takes about 20 ms to connect: let it do so while
            // the policy is resolved and compiled, not at the first spawn.
            violations::warm();
        }
        #[cfg(feature = "proxy")]
        let proxied = crate::proxied::for_policy(policy, options);
        #[cfg(not(feature = "proxy"))]
        crate::unix::no_proxy(policy)?;
        let store = open_store(policy, options)?;
        let (resolved, rewrites) = canon::resolve_policy(policy)?;
        let mut lower_options = options.lower.clone();
        if violations {
            lower_options = lower_options.with_violations();
        }
        let Plan::Seatbelt(plan) = lower(&resolved, Target::MacOs, &lower_options)? else {
            unreachable!("lowering for macOS yields a Seatbelt plan");
        };
        if plan.rule_count > options.compile_limit {
            return Err(CageError::LimitExceeded {
                limit: options.compile_limit,
                rules: plan.rule_count,
            });
        }
        // A proxied policy is compiled for its first listener slot, bound now.
        #[cfg(feature = "proxy")]
        let pool = match &proxied {
            Some(proxied) => Some(crate::proxied::Pool::new(proxied).map_err(CageError::Io)?),
            None => None,
        };
        #[cfg(feature = "proxy")]
        let overrides = pool.as_ref().map(|p| p.overrides(0)).unwrap_or_default();
        #[cfg(not(feature = "proxy"))]
        let overrides = Vec::new();
        // A profile bound to the cage's own ports is of no use to another
        // cage: it stays out of the process-wide cache.
        let (bytecode, compiled) = if overrides.is_empty() {
            cached(lib, &plan, store.as_ref())
        } else {
            compile(lib, &plan, &params(&plan, &overrides)).map(|b| (b, true))
        }
        .map_err(|message| CageError::Compile { message })?;
        if plan.run_marker || violations {
            has_marks(&bytecode)?;
        }
        let slots = Arc::new(Slots {
            table: profiles::Table::default(),
            #[cfg(feature = "proxy")]
            pool,
        });
        let facts = Arc::new(facts(policy, options, &plan, &[]));
        let audit = Arc::new(cage_audit(&resolved, options)?);
        let explainer = Arc::new(crate::explain::Lazy::new(
            resolved,
            Target::MacOs,
            lower_options,
        ));
        Ok(Cage {
            plan,
            bytecode,
            slots,
            rewrites,
            compiled,
            violations,
            facts,
            audit,
            explainer,
            #[cfg(feature = "proxy")]
            proxied,
            workdir: policy.workdir.as_ref().map(crate::unix::path_of),
            output_limit: options.output_limit,
        })
    }

    /// Why a child of this cage may or may not perform `op` on `path` as
    /// the file is now: the deciding rule and what would change it (see
    /// [`procage_policy::explain`]).
    ///
    /// Symbolic links in `path` are resolved, and the file's mode is read
    /// (set-user-ID files are denied). Grants are unbound; see
    /// [`Cage::explain_with`].
    ///
    /// The answer names the policy's rules: show it to the user, do not
    /// relay it into the cage unfiltered.
    pub fn explain(
        &self,
        op: procage_policy::explain::Op,
        path: impl AsRef<Path>,
    ) -> Result<procage_policy::explain::Answer, CageError> {
        self.explain_with(op, path, &SpawnArgs::new())
    }

    /// [`Cage::explain`] for a child spawned with `args`: its grants bound
    /// as a spawn binds them. The grant of the private temporary directory
    /// is left out: its path exists only during a run.
    pub fn explain_with(
        &self,
        op: procage_policy::explain::Op,
        path: impl AsRef<Path>,
        args: &SpawnArgs<'_>,
    ) -> Result<procage_policy::explain::Answer, CageError> {
        let path = path.as_ref();
        let question = crate::explain::question(op, path).map_err(|error| CageError::Path {
            path: path.to_path_buf(),
            error,
        })?;
        let mut bound = Vec::new();
        for (name, p) in &args.grants {
            if self.grant_slot(name).is_none() {
                return Err(CageError::Grant(GrantError::Undeclared {
                    name: name.clone(),
                }));
            }
            let real = canon::resolve_existing(p).map_err(|error| {
                CageError::Grant(GrantError::Missing {
                    name: name.clone(),
                    path: p.clone(),
                    error,
                })
            })?;
            let real: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(real.as_bytes());
            bound.push((name.clone(), PathBuf::from(real)));
        }
        let context = crate::explain::context(bound, &[]).map_err(CageError::Io)?;
        self.explainer
            .get()?
            .explain(&question, &context)
            .map_err(CageError::Explain)
    }

    fn grant_slot(&self, name: &str) -> Option<&GrantSlot> {
        self.plan.grants.iter().find(|g| g.name.as_str() == name)
    }

    /// Spawns `command` in this cage.
    ///
    /// The command's program must be executable under the policy. A command
    /// that names no directory starts in the policy's `workdir`. Fails
    /// without forking when the caller is already sandboxed or when a grant
    /// binding is wrong. The child confirms that the kernel enforces its
    /// profile before anything else runs; when it cannot, the spawn fails
    /// with [`Unsupported::ApplyMethod`]. The child receives only standard
    /// input, output and error.
    ///
    /// The child's environment comes from the policy's
    /// [`EnvPolicy`](procage_policy::EnvPolicy) and the variables set or
    /// removed on `command`, which win (see [`crate::hygiene`]). After
    /// `Command::env_clear`, no variable of the caller is passed under any
    /// policy: the child gets exactly the variables set on `command`. Fails
    /// with [`Unsupported::EnvClear`] before forking when a passthrough
    /// policy is used and the standard library does not show whether
    /// `env_clear` was called.
    pub fn spawn(&self, command: &mut Command) -> Result<Child, SpawnError> {
        self.spawn_with(command, &SpawnArgs::new())
    }

    /// [`Cage::spawn`] with `args`: grants bound and descriptors handed to
    /// the child for this spawn.
    pub fn spawn_with(
        &self,
        command: &mut Command,
        args: &SpawnArgs<'_>,
    ) -> Result<Child, SpawnError> {
        let launch = self.launch(command, args)?;
        let spawned = command.spawn();
        launch.release(command);
        match spawned {
            Ok(inner) => Ok(self.adopt(launch, crate::unix::Proc::Std(inner))),
            Err(e) => Err(launch.abandon(e)),
        }
    }

    /// Everything a spawn does before the fork: the checks, the child
    /// sequence installed on `command`, the link check and the record.
    pub(crate) fn launch(
        &self,
        command: &mut Command,
        args: &SpawnArgs<'_>,
    ) -> Result<Launch, SpawnError> {
        let session = match self.plan.hygiene.tty {
            Tty::Inherit => sys::Session::Group,
            Tty::NewPty => sys::Session::Terminal,
            Tty::None => sys::Session::New,
            _ => {
                return Err(SpawnError::Unsupported(Unsupported::Setting {
                    setting: "a terminal setting this backend does not know",
                }));
            }
        };
        let mut lease = self.lease();
        #[cfg(feature = "proxy")]
        let listeners = self.take_proxy(&mut lease, command)?;
        // The link check is the last step before the fork.
        let checked = self
            .prepare(command, args, session, &mut lease)
            .and_then(|prepared| {
                let run_audit = self.audit.before_spawn().map_err(SpawnError::HardLinks)?;
                Ok((prepared, run_audit))
            });
        let (prepared, run_audit) = match checked {
            Ok(checked) => checked,
            Err(e) => {
                // Nothing was started: marker and slot are free again.
                lease.end(true, true);
                return Err(e);
            }
        };
        // The record is registered before the fork, so no early denial is
        // missed.
        let report = match lease.run() {
            Some(run) if self.violations => Some(violations::register(run.marker())),
            _ => None,
        };
        let names = args.grants.iter().map(|(n, _)| n.clone()).collect();
        Ok(Launch {
            prepared,
            lease,
            run_audit,
            report,
            names,
            #[cfg(feature = "proxy")]
            listeners,
        })
    }

    /// A lease of no slot yet, for one spawn.
    fn lease(&self) -> Lease {
        Lease {
            run: None,
            proxy: None,
            slots: self.slots.clone(),
        }
    }

    /// Takes a proxy listener slot into `lease` and points the proxy
    /// variables on `command` at it: the slot's listeners, for the run's
    /// proxy.
    #[cfg(feature = "proxy")]
    fn take_proxy(
        &self,
        lease: &mut Lease,
        command: &mut Command,
    ) -> Result<Vec<(procage_proxy::Protocol, std::net::TcpListener)>, SpawnError> {
        let Some(pool) = &self.slots.pool else {
            return Ok(Vec::new());
        };
        let taken = pool.take().map_err(SpawnError::Io)?;
        lease.proxy = Some(taken.index);
        crate::proxied::set_env(command, &taken.addrs);
        Ok(taken.listeners)
    }

    /// The handle of the process `launch` was spawned as.
    pub(crate) fn adopt(&self, launch: Launch, inner: crate::unix::Proc) -> Child {
        let Launch {
            prepared,
            mut lease,
            run_audit,
            report,
            mut names,
            #[cfg(feature = "proxy")]
            listeners,
        } = launch;
        if let Some(run) = &mut lease.run {
            run.started(inner.pid());
        }
        let tmpdir = prepared.tmpdir.disarm();
        if tmpdir.is_some() {
            names.push(TMPDIR_GRANT.into());
        }
        #[cfg(feature = "proxy")]
        let proxy_run = self
            .proxied
            .as_ref()
            .and_then(|p| p.serve(listeners, report.clone(), inner.pid()));
        let mut child = Child::new(
            inner,
            prepared.dropped,
            tmpdir,
            lease,
            child::Reporting {
                forking: self.plan.run_marker,
                record: report,
            },
            crate::receipt::RunFacts::new(self.facts.clone(), names),
            run_audit,
        );
        #[cfg(feature = "proxy")]
        child.set_proxy(proxy_run);
        child.set_pty(prepared.pty);
        child.set_output_limit(self.output_limit);
        child
    }

    /// Turns the calling process into `command`, running in this cage: like
    /// std's [`CommandExt::exec`](std::os::unix::process::CommandExt::exec),
    /// it does not fork and returns only on failure.
    ///
    /// This is the entry point for a helper program that other code starts
    /// and owns (an MCP client, a terminal, `tokio::process::Command` with
    /// `kill_on_drop`): after `exec`, the helper's pid, standard streams,
    /// process group and exit status are the command's, so whatever kills
    /// or waits for the helper does so for the command. The confinement is
    /// the one [`Cage::spawn`] gives, except that the session and process
    /// group stay the caller's, and there is no [`Child`] handle:
    ///
    /// - the code that started the helper owns the lifetime. Start the
    ///   helper in its own process group and kill the group to end it;
    /// - descendants that stay in the process group die with that kill.
    ///   A descendant that starts its own session (which the macOS sandbox
    ///   cannot prevent) is not reached: when that matters, use
    ///   [`Cage::spawn`], whose handle finds such descendants.
    ///
    /// Everything that can be checked is checked before the process changes,
    /// and a failure leaves it as it was: a caller that is already
    /// sandboxed, grant bindings, the `tmpdir` grant (refused:
    /// nothing would remove the directory), the environment (see
    /// [`Cage::spawn`]) and a program that cannot be found. A failure after
    /// that ([`SpawnError::Apply`], [`Unsupported::ApplyMethod`] from the
    /// enforcement check, or [`SpawnError::Io`] from `execvp`)
    /// leaves the process partly confined: the caller should exit.
    ///
    /// ```no_run
    /// # fn main() {
    /// use std::process::Command;
    /// use procage::{Cage, SpawnArgs};
    /// use procage::policy::{Base, Policy};
    ///
    /// let mut policy = Policy::default();
    /// policy.base = Base::System;
    /// let cage = Cage::new(&policy).unwrap_or_else(|e| panic!("{e}"));
    /// let err = cage.exec(&mut Command::new("/bin/date"), &SpawnArgs::new());
    /// eprintln!("helper: {err}");
    /// std::process::exit(126);
    /// # }
    /// ```
    ///
    /// For a command whose descendants start process groups of their own
    /// (test runners), see [`Cage::exec_session`].
    pub fn exec(&self, command: &mut Command, args: &SpawnArgs<'_>) -> SpawnError {
        self.exec_as(command, args, sys::Session::Keep)
    }

    /// Like [`Cage::exec`], but the command leads a session of its own: the
    /// helper starts one unless it leads one already, and the owner ends the
    /// run with [`end_session`](crate::end_session) of the helper's pid, before reaping it.
    /// Seatbelt cannot refuse `setsid`, so on macOS a descendant can still
    /// leave the session, as with [`Cage::exec`].
    ///
    /// A helper that leads a process group but no session (started with
    /// `process_group(0)`) cannot start a session: that fails with
    /// [`SpawnError::GroupLeader`], and `Tty::Inherit` with
    /// [`Unsupported::Setting`], before the process changes. Start the
    /// helper as a plain child, or in a session of its own.
    pub fn exec_session(&self, command: &mut Command, args: &SpawnArgs<'_>) -> SpawnError {
        if self.plan.hygiene.tty == Tty::Inherit {
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec_session with Tty::Inherit",
            });
        }
        if let (false, true) = sys::leads() {
            return SpawnError::GroupLeader;
        }
        self.exec_as(command, args, sys::Session::Lead)
    }

    fn exec_as(
        &self,
        command: &mut Command,
        args: &SpawnArgs<'_>,
        session: sys::Session,
    ) -> SpawnError {
        use std::os::unix::process::CommandExt;
        if self.plan.hygiene.tty == Tty::NewPty {
            // No handle would hold the terminal's controller side.
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec with Tty::NewPty",
            });
        }
        if self.grant_slot(TMPDIR_GRANT).is_some() {
            return SpawnError::Grant(GrantError::TmpdirWithExec);
        }
        #[cfg(feature = "proxy")]
        if self.proxied.is_some() {
            // No handle would hold the run's proxy.
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec with Network::Proxy",
            });
        }
        let mut lease = self.lease();
        match self.prepare(command, args, session, &mut lease) {
            // On success `exec` does not return; the run marker (forking
            // policies) is never searched: there is no handle.
            Ok(prepared) => match self.audit.before_spawn() {
                Ok(_) => prepared.failed(command.exec()),
                Err(found) => {
                    lease.end(true, true);
                    SpawnError::HardLinks(found)
                }
            },
            Err(e) => {
                lease.end(true, true);
                e
            }
        }
    }

    /// Everything before the fork (or the exec), without changing the
    /// calling process: checks, grant tokens, the environment, the run
    /// marker and the child sequence installed on `command`.
    fn prepare(
        &self,
        command: &mut Command,
        args: &SpawnArgs<'_>,
        session: sys::Session,
        lease: &mut Lease,
    ) -> Result<Prepared, SpawnError> {
        let lib = libsandbox()?;
        if lib.is_sandboxed() {
            return Err(SpawnError::AlreadySandboxed);
        }
        let keep = kept_fds(args.fds.iter().map(AsRawFd::as_raw_fd))?;
        crate::unix::start_in(command, self.workdir.as_deref())?;
        if args.grants.iter().any(|(name, _)| name == TMPDIR_GRANT) {
            return Err(SpawnError::Grant(GrantError::Reserved {
                name: TMPDIR_GRANT.into(),
            }));
        }
        let tmpdir = match self.grant_slot(TMPDIR_GRANT) {
            Some(_) => Some(crate::unix::private_tmpdir().map_err(SpawnError::Tmpdir)?),
            None => None,
        };
        let removal = TmpdirGuard(tmpdir.clone());
        let mut grants = args.grants.clone();
        if let Some(dir) = &tmpdir {
            grants.push((TMPDIR_GRANT.into(), dir.clone()));
            if !command.get_envs().any(|(k, _)| k == "TMPDIR") {
                command.env("TMPDIR", dir);
            }
        }
        let mut tokens = spawn::tokens(lib, self, &grants)?;
        let pty = if session == sys::Session::Terminal {
            let (pty, device) = crate::Pty::open().map_err(SpawnError::Io)?;
            tokens.push(spawn::terminal_token(lib, pty.device())?);
            crate::unix::terminal_stdio(command, &device).map_err(SpawnError::Io)?;
            Some(pty)
        } else {
            None
        };
        let dropped = crate::unix::environment(command, &self.plan.hygiene.env)
            .map_err(|_| SpawnError::Unsupported(Unsupported::EnvClear))?;
        let mut link = None;
        if self.plan.hygiene.exec.program_only() {
            // The one program the run may execute, for this spawn only.
            let allowance = crate::unix::program_allowance(command)?;
            tokens.push(spawn::program_token(lib, &allowance.program)?);
            link = allowance.link.map(|l| (l, allowance.program));
        } else if matches!(session, sys::Session::Keep | sys::Session::Lead) {
            crate::unix::find_program(command).map_err(SpawnError::Io)?;
        }
        let bytecode = self.take_run(lib, lease)?;
        let marker = lease
            .run
            .as_ref()
            .filter(|_| self.plan.run_marker)
            .map(|run| (run.marker_c().to_owned(), lifetime::PROBE));
        let installed = sys::ChildPlan {
            ops: lib.child_ops(),
            bytecode,
            marker,
            tokens,
            limits: crate::unix::limits(&self.plan.hygiene.limits),
            session,
            keep,
            fd_buffer: sys::fd_buffer(),
            canary: sys::canary(),
        }
        .install(command);
        Ok(Prepared {
            dropped,
            tmpdir: removal,
            pty,
            link,
            _installed: installed,
        })
    }

    /// Puts a new run into `lease` for a forking or reporting policy, and
    /// gives the bytecode its child applies: the profile of the lease's
    /// proxy slot (compiled before the fork the first time a later slot is
    /// used), with the run's marker in its places.
    fn take_run(&self, lib: &sys::Libsandbox, lease: &mut Lease) -> Result<Arc<[u8]>, SpawnError> {
        let bytecode = match lease.proxy {
            None | Some(0) => self.bytecode.clone(),
            Some(slot) => self.slots.table.get_or_compile(slot, || {
                compile(lib, &self.plan, &params(&self.plan, &self.overrides(slot)))
                    .map_err(|message| SpawnError::Compile { message })
            })?,
        };
        if !(self.plan.run_marker || self.violations) {
            return Ok(bytecode.bytes().clone());
        }
        let run = lease.run.insert(lifetime::Run::new());
        Ok(if testing::stamps_another() {
            bytecode.stamped(lifetime::Run::new().marker())
        } else {
            bytecode.stamped(run.marker())
        })
    }

    /// The profile parameters of proxy slot `slot`.
    fn overrides(&self, slot: u32) -> Vec<(String, String)> {
        #[cfg(feature = "proxy")]
        if let Some(pool) = &self.slots.pool {
            return pool.overrides(slot);
        }
        let _ = slot;
        Vec::new()
    }
}

/// A spawn up to the fork ([`Cage::launch`]).
pub(crate) struct Launch {
    prepared: Prepared,
    lease: Lease,
    run_audit: crate::audit::RunAudit,
    report: Option<violations::Sink>,
    names: Vec<String>,
    #[cfg(feature = "proxy")]
    listeners: Vec<(procage_proxy::Protocol, std::net::TcpListener)>,
}

impl Launch {
    /// Closes the parent's copies of the terminal on `command`'s standard
    /// streams once the child has them, so the controller sees the run end.
    pub(crate) fn release(&self, command: &mut Command) {
        if self.prepared.pty.is_some() {
            crate::unix::release_stdio(command);
        }
    }

    /// The spawn failed: no process is left behind, but the run's proxy slot
    /// is retired (dropped) rather than freed, to stay on the safe side.
    pub(crate) fn abandon(self, e: std::io::Error) -> SpawnError {
        if let Some(run) = self.lease.run() {
            violations::unregister(run.marker());
        }
        self.prepared.failed(e)
    }
}

impl Prepared {
    /// The error of a failed spawn or exec. Under program-only exec the
    /// allowance covers the real path only: refused through a link, the
    /// exec fails with `EPERM`, which names the link instead.
    fn failed(&self, e: std::io::Error) -> SpawnError {
        match &self.link {
            Some((link, program)) if e.raw_os_error() == Some(libc::EPERM) => {
                SpawnError::ProgramLink {
                    link: link.clone(),
                    program: program.clone(),
                }
            }
            _ => spawn::decode(e),
        }
    }
}

/// What [`Cage::prepare`] made for one spawn.
struct Prepared {
    dropped: Vec<String>,
    tmpdir: TmpdirGuard,
    /// The controller of the run's new terminal (`Tty::NewPty`).
    pty: Option<crate::Pty>,
    /// The path the command names and the program's real path, when a
    /// symbolic link is on the way (program-only exec).
    link: Option<(PathBuf, PathBuf)>,
    /// Held until the spawn (or exec) returned.
    _installed: crate::unix::Installed,
}

/// The descriptors to hand over: those above the standard three, each of
/// which must be open.
fn kept_fds(fds: impl IntoIterator<Item = i32>) -> Result<Vec<i32>, SpawnError> {
    let keep: Vec<i32> = fds.into_iter().filter(|&fd| fd > 2).collect();
    match keep.iter().find(|&&fd| !sys::fd_is_open(fd)) {
        Some(&fd) => Err(SpawnError::Fd { fd }),
        None => Ok(keep),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_descriptor_that_is_not_open_is_refused() {
        // `BorrowedFd` guarantees an open descriptor in safe code; the check
        // guards against one closed by another thread.
        let closed = 1_000_000;
        assert!(matches!(kept_fds([closed]), Err(SpawnError::Fd { fd }) if fd == closed));
        assert_eq!(kept_fds([0, 1, 2]).unwrap(), Vec::<i32>::new());
        let file = std::fs::File::open("/").unwrap();
        let fd = file.as_raw_fd();
        assert_eq!(kept_fds([fd]).unwrap(), vec![fd]);
    }
}

/// Probes for procage's own tests; not part of the API.
#[doc(hidden)]
pub mod testing {
    use super::{Unsupported, sys};

    /// Resolves `symbol` like the symbol table does.
    pub fn resolve_symbol(symbol: &'static str) -> Result<(), Unsupported> {
        if sys::has_symbol(symbol) {
            Ok(())
        } else {
            Err(Unsupported::Symbol {
                symbol,
                os_build: sys::os_build(),
            })
        }
    }

    /// Ends the violation monitor's helper, as if it had died.
    pub fn stop_violation_monitor() {
        super::violations::stop();
    }

    /// The processes `child`'s run marker finds now (none without a marker).
    pub fn run_members(child: &super::Child) -> std::io::Result<Vec<u32>> {
        let Some(run) = child.run() else {
            return Ok(Vec::new());
        };
        let lib = super::libsandbox().map_err(std::io::Error::other)?;
        let pids = super::lifetime::look(lib, run, |_| {})?.found;
        Ok(pids.into_iter().map(i32::cast_unsigned).collect())
    }

    /// The marker of `child`'s run (none for a policy that neither forks nor
    /// reports).
    pub fn run_marker(child: &super::Child) -> Option<String> {
        child.run().map(|run| run.marker().to_string())
    }

    static ANOTHER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Makes later runs of this process apply a profile with another marker
    /// than their own, as if stamping had gone wrong.
    pub fn stamp_another_marker(on: bool) {
        ANOTHER.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn stamps_another() -> bool {
        ANOTHER.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Empties the process-wide profile cache, as in a new process.
    pub fn forget_profiles() {
        super::profiles::cache().clear();
    }

    /// Calls to libsandbox's compiler in this process so far, for any
    /// profile (a cage's, the violation fence's).
    pub fn libsandbox_compiles() -> usize {
        sys::LIBSANDBOX_COMPILES.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Replaces the canary every later child of this process opens after
    /// applying its profile, once: a path the profile does not deny makes
    /// every spawn fail as on a release that does not enforce. `false` when
    /// it was replaced already.
    pub fn replace_canary(path: &str) -> bool {
        std::ffi::CString::new(path).is_ok_and(sys::replace_canary)
    }

    /// Profiles compiled in this process so far.
    pub fn compiles() -> usize {
        super::profiles::compiles()
    }

    /// Compiled profiles alive in this process.
    pub fn live_profiles() -> usize {
        super::profiles::live()
    }

    /// Profiles in the process-wide cache.
    pub fn cached_profiles() -> usize {
        super::profiles::cache().len()
    }

    /// Profiles in `cage`'s slot table (later proxy slots; its own profile is not counted).
    pub fn slot_profiles(cage: &super::Cage) -> usize {
        cage.slots.table.len()
    }

    /// `cage`'s proxy listener slots: free, held and retired.
    #[cfg(feature = "proxy")]
    pub fn proxy_slots(cage: &super::Cage) -> (usize, usize, usize) {
        cage.slots.pool.as_ref().map_or((0, 0, 0), |p| p.census())
    }

    /// The resident memory of this process, in bytes.
    pub fn resident_bytes() -> u64 {
        sys::task_info().0
    }

    /// The number of threads of this process.
    pub fn threads() -> usize {
        sys::task_info().1
    }

    /// Whether the calling process leads its own session.
    pub fn is_session_leader() -> bool {
        sys::is_session_leader()
    }

    /// Whether the calling process leads its own process group.
    pub fn is_group_leader() -> bool {
        sys::is_group_leader()
    }

    /// Moves the calling process into process group `pgid` of its
    /// session: 0 or the errno.
    pub fn join_group(pgid: u32) -> i32 {
        libc::pid_t::try_from(pgid).map_or(libc::EINVAL, sys::join_group)
    }

    /// Contends for dyld's locks until `stop` is set.
    pub fn dyld_churn(stop: &std::sync::atomic::AtomicBool) {
        sys::dyld_churn(stop);
    }

    /// Clears close-on-exec on `fd`.
    pub fn clear_cloexec(fd: i32) -> bool {
        sys::clear_cloexec(fd).is_ok()
    }

    /// Whether `fd` is open in the calling process.
    pub fn fd_is_open(fd: i32) -> bool {
        sys::fd_is_open(fd)
    }

    /// Whether signal `sig` is ignored in the calling process.
    pub fn signal_ignored(sig: i32) -> bool {
        sys::signal_ignored(sig)
    }

    /// Reaps the caller's child `pid`, blocking; whether it was reaped.
    pub fn reap(pid: u32) -> bool {
        libc::pid_t::try_from(pid).is_ok_and(sys::reap)
    }

    /// Makes `cmd`'s child ignore `signals` before the cage's own steps.
    pub fn ignore_before_spawn(cmd: &mut std::process::Command, signals: &[i32]) {
        sys::ignore_before_spawn(cmd, signals);
    }

    /// Whether process `pid` exists.
    pub fn alive(pid: u32) -> bool {
        libc::pid_t::try_from(pid).is_ok_and(sys::alive)
    }

    /// A chain of processes that each start the next one and exit at once,
    /// for `lasting`, holding the caller's standard output open.
    pub fn fork_chain(lasting: std::time::Duration) -> std::io::Result<()> {
        sys::fork_chain(lasting)
    }

    /// Spawns `/bin/sleep 30`, in a new session when `setsid`.
    pub fn spawn_sleeper(setsid: bool) -> std::io::Result<u32> {
        sys::spawn_sleeper(setsid)
    }

    /// The soft limits for open files and core size.
    pub fn nofile_and_core() -> Option<(u64, u64)> {
        Some((
            sys::getrlimit(libc::RLIMIT_NOFILE)?.0,
            sys::getrlimit(libc::RLIMIT_CORE)?.0,
        ))
    }

    /// Looks up the Mach service `name`; the `kern_return_t` (0: found).
    pub fn mach_lookup(name: &str) -> i32 {
        std::ffi::CString::new(name).map_or(libc::EINVAL, |c| sys::mach_lookup(&c))
    }

    /// `fcntl(fd, cmd, 0)`; the errno, or 0 on success.
    pub fn fcntl_errno(fd: i32, cmd: i32) -> i32 {
        sys::fcntl_errno(fd, cmd)
    }

    /// Reads another process's arguments and environment
    /// (`KERN_PROCARGS2`); the errno, or 0.
    pub fn procargs_errno(pid: u32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, sys::procargs_errno)
    }

    /// Reads another process's arguments through the older `KERN_PROCARGS`
    /// query; the errno, or 0.
    pub fn procargs1_errno(pid: u32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, sys::procargs1_errno)
    }

    /// Reads a process's information (`proc_pidinfo`); the errno, or 0.
    pub fn pidinfo_errno(pid: u32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, sys::pidinfo_errno)
    }

    /// `kill(pid, sig)`; the errno, or 0.
    pub fn kill_errno(pid: u32, sig: i32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, |p| sys::kill_errno(p, sig))
    }

    /// A new pseudo-terminal: the controller and the path of the device.
    pub fn open_pty() -> std::io::Result<(std::os::fd::OwnedFd, std::path::PathBuf)> {
        sys::open_pty()
    }

    /// Makes the terminal `fd` the caller's controlling terminal
    /// (`TIOCSCTTY`); the errno, or 0.
    pub fn make_controlling(fd: i32) -> i32 {
        sys::ioctl_errno(fd, libc::TIOCSCTTY.into())
    }

    /// Pushes `byte` into the input of terminal `fd` (`TIOCSTI`); the
    /// errno, or 0.
    pub fn tiocsti_errno(fd: i32, byte: u8) -> i32 {
        sys::tiocsti_errno(fd, byte)
    }
}

/// What the receipts of a cage made for `policy` start from.
fn facts(
    policy: &Policy,
    options: &CageOptions,
    plan: &SeatbeltPlan,
    relaxed: &[Relaxed],
) -> crate::receipt::CageFacts {
    crate::receipt::CageFacts::new(
        policy,
        options.policy_in_receipt,
        crate::ReceiptBackend::MacOs {
            apply: "path-a".into(),
            os_release: sys::os_release(),
            os_build: sys::os_build(),
        },
        crate::receipt::approximations(&plan.degradations),
        relaxed,
    )
    .with_options(policy, options)
}

/// The audits of a cage for `policy` (resolved): the link check's targets,
/// with the class paths of every home under `/Users`, and the handoff
/// audit's trees.
fn cage_audit(
    policy: &Policy,
    options: &CageOptions,
) -> Result<crate::audit::CageAudit, CageError> {
    use procage_policy::{HardDenyClass, presets};
    use std::os::unix::ffi::OsStrExt;
    let homes: Vec<PathBuf> = std::fs::read_dir("/Users")
        .map(|e| {
            e.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    let mut class_paths = Vec::new();
    if !policy.waive.contains(&HardDenyClass::Secrets) {
        class_paths.extend(crate::audit::class_paths(
            &homes,
            presets::SECRETS_HOME,
            &[],
            true,
        ));
    }
    if !policy.waive.contains(&HardDenyClass::TrustHandoff) {
        class_paths.extend(crate::audit::class_paths(
            &homes,
            presets::HANDOFF_HOME,
            &[],
            false,
        ));
    }
    if !policy.waive.contains(&HardDenyClass::Persistence) {
        let system: Vec<PathBuf> = presets::PERSISTENCE_SYSTEM
            .iter()
            .map(PathBuf::from)
            .collect();
        class_paths.extend(crate::audit::class_paths(
            &homes,
            presets::PERSISTENCE_HOME,
            &system,
            false,
        ));
    }
    let exempt = crate::audit::exemptions(&options.link_exempt, |p| {
        canon::resolve_existing(p)
            .ok()
            .map(|a| PathBuf::from(std::ffi::OsStr::from_bytes(a.as_bytes())))
    })
    .map_err(|setting| CageError::Unsupported(Unsupported::Setting { setting }))?;
    let targets = crate::audit::Targets::new(policy, class_paths, sys::uid()).exempting(exempt);
    let handoff = options.handoff_audit.then(|| {
        let trees = policy
            .fs
            .iter()
            .filter(|r| r.access == procage_policy::Access::Write)
            .filter_map(|r| match &r.target {
                procage_policy::FsTarget::Subpath(p) => {
                    Some(PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes())))
                }
                _ => None,
            })
            .collect();
        let home = homes
            .iter()
            .flat_map(|h| presets::HANDOFF_HOME.iter().map(move |r| h.join(r)))
            .collect();
        (
            trees,
            presets::HANDOFF_ANYWHERE
                .iter()
                .map(|n| n.to_string())
                .collect(),
            home,
        )
    });
    Ok(crate::audit::CageAudit::new(
        options.link_audit,
        targets,
        handoff,
        options.walk_limit,
    ))
}
