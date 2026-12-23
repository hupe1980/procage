//! The Linux backend (Landlock, seccomp, namespaces); documented in the
//! public [`crate::linux`] module.

mod cgroup;
mod child;
mod classes;
mod probe;
mod seccomp;
mod services;
mod signals;
mod spawn;
pub(crate) mod spawner;
mod sys;
pub(crate) use sys::{open_terminal, set_window};
mod supervisor;
#[cfg(feature = "proxy")]
mod transparent;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use procage_policy::linux::{
    Action, LinuxNetwork, RuleTarget, SeccompRule, SupervisedNet, SyscallArch, SyscallSet,
};
use procage_policy::{
    Construct, Degradation, LinuxPlan, LowerError, Plan, Policy, Relax, Relaxed, Target, Tier, Tty,
    lift, lower,
};

use crate::unix::TMPDIR_GRANT;
use crate::violation::Coverage;
use crate::{CageError, CageOptions, GrantError, SpawnArgs, SpawnError, Step, Unsupported};
pub use child::Child;
pub use probe::{Probe, probe};

use crate::unix::TmpdirGuard;

/// The newest Landlock ABI whose rights this backend uses.
pub const BACKEND_MAX_ABI: u8 = 11;

/// See [`crate::end_session`].
pub(crate) fn end_session(pid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pid)
        && pid > 1
    {
        let _ = child::kill_session(pid);
    }
}

/// The options only Linux has, for [`CageOptions`]: `use
/// procage::linux::CageOptionsExt;` to call them.
pub trait CageOptionsExt: sealed::Sealed {
    /// These options for tier `tier` (default: the strongest the host
    /// allows). Asking for T1 where user namespaces are refused fails with
    /// [`Unsupported::Tier`](crate::Unsupported::Tier).
    #[must_use]
    fn with_tier(self, tier: Tier) -> Self;
    /// These options with `home` as one more home directory, besides
    /// `/root`, those under `/home` and `$HOME`: its class paths (secrets,
    /// trust handoff, persistence) are denied too.
    #[must_use]
    fn with_home(self, home: impl AsRef<Path>) -> Self;
    /// These options with `dir` as one more runtime directory (like
    /// `XDG_RUNTIME_DIR`): its bus, service-manager and engine sockets are
    /// kept out of reach like those of the directories procage finds.
    #[must_use]
    fn with_runtime_dir(self, dir: impl AsRef<Path>) -> Self;
    /// These options using at most Landlock ABI `abi`, as on an older
    /// kernel: the policy is lowered and enforced for that ABI, so its gaps
    /// and plan are the ones such a kernel gives. Use it to test a policy
    /// against the kernels your users run, or to give every host of a fleet
    /// the same plan. A cap above the kernel's ABI has no effect.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), procage::CageError> {
    /// use procage::linux::{CageExt, CageOptionsExt};
    /// use procage::{Cage, CageOptions, policy::Policy};
    ///
    /// // What does this policy get on Debian 12 (Linux 6.1, ABI 2)?
    /// let options = CageOptions::default().with_landlock_abi(2);
    /// let cage = Cage::with_options(&Policy::default(), &options)?;
    /// assert_eq!(cage.landlock_abi(), 2);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    fn with_landlock_abi(self, abi: u8) -> Self;
    /// These options with the runs' cgroups below `dir`, a cgroup v2
    /// directory that is the caller's to manage: what
    /// [`limits.run_memory_bytes`](procage_policy::Rlimits::run_memory_bytes)
    /// needs. Without that limit the option does nothing.
    ///
    /// A relative path starts at the caller's own cgroup. A systemd service
    /// with `Delegate=yes` and `DelegateSubgroup=host` runs in a cgroup
    /// below its own, so there `..` is the right directory. `dir` must hold
    /// no process itself, and the caller must be in the same delegated
    /// subtree. procage turns the memory controller on for the children of
    /// `dir` and removes each run's cgroup with the run.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use procage::linux::CageOptionsExt;
    /// use procage::{Cage, CageOptions, policy::presets};
    ///
    /// let mut policy = presets::minimal();
    /// policy.limits.run_memory_bytes = Some(512 << 20);
    /// let cage = Cage::with_options(&policy, &CageOptions::default().with_cgroup(".."))?;
    /// let out = cage.output(&mut std::process::Command::new("/bin/true"))?;
    /// assert!(!out.receipt.run_memory.unwrap().limit_reached);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    fn with_cgroup(self, dir: impl AsRef<Path>) -> Self;
}

impl CageOptionsExt for CageOptions {
    fn with_tier(mut self, tier: Tier) -> Self {
        self.tier = Some(tier);
        self
    }

    fn with_home(mut self, home: impl AsRef<Path>) -> Self {
        self.homes.push(home.as_ref().to_path_buf());
        self
    }

    fn with_runtime_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.runtime_dirs.push(dir.as_ref().to_path_buf());
        self
    }

    fn with_landlock_abi(mut self, abi: u8) -> Self {
        self.landlock_abi = Some(abi);
        self
    }

    fn with_cgroup(mut self, dir: impl AsRef<Path>) -> Self {
        self.cgroup = Some(dir.as_ref().to_path_buf());
        self
    }
}

/// What only a Linux cage shows: `use procage::linux::CageExt;` to call
/// these.
pub trait CageExt: sealed::Sealed {
    /// The lowered plan.
    fn plan(&self) -> &LinuxPlan;
    /// The tier this cage applies.
    fn tier(&self) -> Tier;
    /// The Landlock ABI this cage is lowered and enforced for: the kernel's,
    /// at most [`BACKEND_MAX_ABI`] and the cap of
    /// [`CageOptionsExt::with_landlock_abi`].
    fn landlock_abi(&self) -> u8;
}

impl CageExt for Cage {
    fn plan(&self) -> &LinuxPlan {
        &self.plan
    }

    fn tier(&self) -> Tier {
        self.plan.tier
    }

    fn landlock_abi(&self) -> u8 {
        self.plan.landlock_abi
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::CageOptions {}
    impl Sealed for crate::Cage {}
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
    plan: LinuxPlan,
    filter: Arc<[seccomp::Insn]>,
    homes: Vec<PathBuf>,
    walk_limit: usize,
    /// With violation reporting: the filter whose `EPERM` denies notify.
    notifying: Option<Arc<[seccomp::Insn]>>,
    /// The filter for [`Cage::exec`] under `Lifetime::Run`: the command
    /// keeps the caller's session, so `setpgid` is refused too. Never with
    /// supervised exec: no supervisor runs for an exec.
    exec_filter: Option<Arc<[seccomp::Insn]>>,
    /// The filter for [`Cage::exec_session`] under `Lifetime::Run`, which
    /// refuses `setsid`: an exec starts no PID namespace.
    exec_lead: Option<Arc<[seccomp::Insn]>>,
    /// `Signals::SelfAndChildren` held only by the run's PID namespace (T1
    /// below Landlock ABI 6): an exec, which starts none, is a gap.
    exec_signals_gap: bool,
    /// `Exec::Never` with a supervisor: every spawn installs the filter with
    /// a listener and the exec sentinel.
    supervised_exec: bool,
    /// The policy has a syscall allowlist: a call no rule matches is a miss.
    allowlist: bool,
    /// A supervised network (`Network::Proxy` on T2, `Network::Loopback`):
    /// every spawn installs the filter with a listener and the supervisor
    /// decides and performs the run's `connect`, `bind` and `listen`.
    net: Option<CageNet>,
    /// Signals kept within the run by its supervisor (tier T2 below
    /// Landlock ABI 6): every spawn installs the filter with a listener.
    signals: bool,
    /// With supervised exec: the filter without the exec rules, for
    /// [`Cage::exec_session`] once the approximation is accepted.
    unsupervised: Option<Arc<[seccomp::Insn]>>,
    /// The runtime directories searched for service sockets.
    runtime: Vec<PathBuf>,
    /// The objects the declared T1 mounts name, found when the cage was made.
    declared: Arc<spawn::Declared>,
    /// The approximations the caller accepts, for sockets found at spawn.
    allowed: BTreeSet<Construct>,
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
    output_limit: usize,
    /// With `limits.run_memory_bytes`: where the runs' cgroups are made.
    cgroup: Option<Arc<cgroup::Parent>>,
}

impl Cage {
    /// Prepares `policy` with default options.
    pub fn new(policy: &Policy) -> Result<Cage, CageError> {
        Cage::with_options(policy, &CageOptions::default())
    }

    /// Prepares `policy`, giving up exactly the constructs this host cannot
    /// enforce and `relax` accepts. Returns the cage and what was relaxed,
    /// each with what would lift it (tier T1 or a newer Landlock ABI). Any
    /// other gap fails as [`Cage::with_options`] does, with every remaining
    /// gap, and nothing is relaxed that `relax` does not name.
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
                let lift = backend_lift(&gap, &options.lower)
                    .unwrap_or_else(|| lift(policy, &gap, &options.lower, BACKEND_MAX_ABI));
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

    /// Prepares `policy` with `options`, for the strongest tier the host
    /// allows or the one the options name.
    pub fn with_options(policy: &Policy, options: &CageOptions) -> Result<Cage, CageError> {
        #[cfg(not(feature = "proxy"))]
        crate::unix::no_proxy(policy)?;
        let host = probe();
        let tier = match options.tier {
            Some(Tier::T1) if host.tier != Some(Tier::T1) => {
                return Err(CageError::Unsupported(Unsupported::Tier {
                    requested: Tier::T1,
                    userns_errno: host.userns_errno,
                }));
            }
            Some(tier) => tier,
            None => host.tier.unwrap_or(Tier::T2),
        };
        // One ABI for the tier check, the lowering and the ruleset.
        let abi = host
            .landlock_abi
            .min(BACKEND_MAX_ABI)
            .min(options.landlock_abi.unwrap_or(u8::MAX));
        if abi < tier.min_landlock_abi() {
            return Err(CageError::Unsupported(Unsupported::Landlock {
                abi,
                needed: tier.min_landlock_abi(),
            }));
        }
        let target = Target::Linux {
            tier,
            landlock_abi: abi,
        };
        let Plan::Linux(mut plan) = lower(policy, target, &options.lower)? else {
            unreachable!("lowering for Linux yields a Linux plan");
        };
        // A supervised network needs the run's supervisor, with no
        // approximation: an enclosing listener, or Yama forbidding every
        // descriptor access, is a gap now (other refusals fail the spawn).
        let net = match &plan.network {
            LinuxNetwork::Supervised(supervised) => {
                if let Some(why) = unsupervisable() {
                    return Err(CageError::Lower(LowerError::Gaps(vec![net_gap(
                        supervised, target, why,
                    )])));
                }
                let tcp = procage_policy::linux::AccessNet::CONNECT_TCP.0
                    | procage_policy::linux::AccessNet::BIND_TCP.0;
                Some(CageNet {
                    supervised: supervised.clone(),
                    backstop: plan.landlock.handled_net.0 & tcp == tcp,
                    unprivileged_from: sys::unprivileged_port_start(),
                    transparent: false,
                })
            }
            // T1 `Network::Proxy`: the supervisor routes connects to the
            // proxy (transparent egress). The namespace is the boundary, so
            // where no supervisor can run the cage is built without the
            // routing, as before it existed, and its receipt says so.
            LinuxNetwork::ProxyBridge { .. } if plan.seccomp.iter().any(is_connect_routing) => {
                if sys::probe_listener().is_ok()
                    && sys::yama_ptrace_scope() != Some(3)
                    && sys::probe_getfd().is_ok()
                {
                    Some(CageNet {
                        supervised: SupervisedNet::Proxy,
                        backstop: true,
                        unprivileged_from: 0,
                        transparent: true,
                    })
                } else {
                    None
                }
            }
            _ => None,
        };
        if net.is_none() {
            plan.seccomp.retain(|r| !is_connect_routing(r));
        }
        // Signals kept within the run by its supervisor, which needs a
        // listener, the child's descriptors and process file descriptors:
        // where it cannot run, the gap.
        let signals = plan.seccomp.iter().any(is_signal_supervision);
        if signals {
            let why = unsupervisable().or_else(|| {
                probe()
                    .pidfd_errno
                    .map(|e| format!("pidfd_open: {}", io::Error::from_raw_os_error(e)))
            });
            if let Some(why) = why {
                return Err(CageError::Lower(LowerError::Gaps(vec![signals_gap(
                    target, why,
                )])));
            }
        }
        // `Exec::Never` counts the run's exec in a supervisor, which needs a
        // seccomp listener; an enclosing filter that already has one makes
        // the kernel refuse it. Then only Landlock applies, accepted by name.
        if supervises_exec(&plan.seccomp)
            && let Err(errno) = sys::probe_listener()
        {
            if !options.lower.allow_degrade.contains(&Construct::ExecNever) {
                return Err(CageError::Lower(LowerError::Gaps(vec![exec_never_gap(
                    target,
                    format!(
                        "no seccomp listener: {}",
                        io::Error::from_raw_os_error(errno)
                    ),
                )])));
            }
            plan.seccomp.retain(|r| !is_exec_supervision(r));
            plan.degradations.push(Degradation::new(
                Construct::ExecNever,
                target,
                EXEC_NEVER_UNSUPERVISED,
            ));
            plan.degradations.sort();
        }
        let supervised_exec = supervises_exec(&plan.seccomp);
        let allowlist = plan.seccomp_allow.is_some();
        let allowed = plan
            .seccomp_allow
            .as_deref()
            .map(|calls| seccomp::allowed_numbers(calls, seccomp::START_CALLS, &seccomp::NATIVE))
            .transpose()
            .map_err(|name| CageError::Unsupported(Unsupported::Syscall { name }))?;
        let allowed = allowed.as_deref();
        let build = |notify| {
            seccomp::build(&plan.seccomp, allowed, &seccomp::NATIVE, notify)
                .map_err(|name| CageError::Unsupported(Unsupported::Syscall { name }))
        };
        let unsupervised_rules: Vec<_> = plan
            .seccomp
            .iter()
            .filter(|r| !is_exec_supervision(r))
            .cloned()
            .collect();
        let unsupervised = if supervised_exec {
            Some(Arc::from(
                seccomp::build(&unsupervised_rules, allowed, &seccomp::NATIVE, false)
                    .map_err(|name| CageError::Unsupported(Unsupported::Syscall { name }))?,
            ))
        } else {
            None
        };
        let filter: Arc<[seccomp::Insn]> = build(false)?.into();
        let notifying = if options.violations {
            Some(Arc::from(build(true)?))
        } else {
            None
        };
        // `Cage::exec` and `Cage::exec_session` start no PID namespace, so
        // under `Lifetime::Run` they refuse `setsid` themselves (and
        // `Cage::exec`, which keeps the caller's session, `setpgid`).
        let (exec_lead, exec_filter) =
            if policy.process.fork && policy.process.lifetime == procage_policy::Lifetime::Run {
                use procage_policy::linux::{Condition, SeccompRule, Syscall};
                let lifetime = Some(procage_policy::DenyReason::Lifetime);
                let add = |rules: &mut Vec<SeccompRule>, syscall: Syscall| {
                    if !rules
                        .iter()
                        .any(|r| r.syscall == syscall && r.reason == lifetime)
                    {
                        rules.push(SeccompRule::new(
                            syscall,
                            Condition::Always,
                            Action::Eperm,
                            lifetime,
                        ));
                    }
                };
                let exec_build = |rules: &[SeccompRule]| {
                    seccomp::build(rules, allowed, &seccomp::NATIVE, false)
                        .map(Arc::<[seccomp::Insn]>::from)
                        .map_err(|name| CageError::Unsupported(Unsupported::Syscall { name }))
                };
                let mut rules = unsupervised_rules.clone();
                add(&mut rules, Syscall::Setsid);
                let lead = exec_build(&rules)?;
                add(&mut rules, Syscall::Setpgid);
                (Some(lead), Some(exec_build(&rules)?))
            } else {
                (None, None)
            };
        // Below Landlock ABI 6 on T1, only the run's PID namespace keeps its
        // signals within it, and an exec cannot start one.
        let exec_signals_gap = plan.tier == Tier::T1
            && plan.landlock_abi < 6
            && policy.process.signals == procage_policy::Signals::SelfAndChildren;
        let homes = classes::homes(&options.homes);
        let rules = spawn::rule_paths(&plan);
        let cgroup = match policy.limits.run_memory_bytes {
            Some(limit) => Some(Arc::new(
                run_cgroups(limit, options.cgroup.as_deref(), &rules).map_err(|why| {
                    CageError::Lower(LowerError::Gaps(vec![run_memory_gap(target, why)]))
                })?,
            )),
            None => None,
        };
        classes::home_gaps(&mut plan, &rules, &homes, &options.lower, target)?;
        proc_links(&mut plan, &rules, &options.lower.allow_degrade, target)?;
        let runtime = services::runtime_dirs(&options.runtime_dirs);
        if !plan.service_sockets.is_empty() {
            let found = services::find(&plan.service_sockets, &runtime, abstract_visible(&plan));
            let outcome = services::decide(&plan, &found, &options.lower.allow_degrade);
            if !outcome.gaps.is_empty() {
                return Err(CageError::Lower(LowerError::Gaps(outcome.gaps)));
            }
            if outcome.scope {
                let scopes = &mut plan.landlock.scopes;
                *scopes = procage_policy::linux::Scopes(
                    scopes.0 | procage_policy::linux::Scopes::ABSTRACT_UNIX_SOCKET.0,
                );
            }
            for d in outcome.degradations {
                if !plan.degradations.iter().any(|k| k.construct == d.construct) {
                    plan.degradations.push(d);
                }
            }
            plan.degradations.sort();
        }
        #[cfg(feature = "proxy")]
        let proxied = crate::proxied::for_policy(policy, options);
        let declared = Arc::new(spawn::declare(&mut plan));
        let facts = Arc::new(facts(policy, options, &plan, &[]));
        let audit = Arc::new(cage_audit(policy, options, &plan, &homes)?);
        let explainer = Arc::new(crate::explain::Lazy::new(
            policy.clone(),
            target,
            options.lower.clone(),
        ));
        Ok(Cage {
            plan,
            filter,
            homes,
            walk_limit: options.walk_limit,
            notifying,
            exec_filter,
            exec_lead,
            exec_signals_gap,
            supervised_exec,
            allowlist,
            net,
            signals,
            unsupervised,
            runtime,
            declared,
            allowed: options.lower.allow_degrade.clone(),
            facts,
            audit,
            explainer,
            #[cfg(feature = "proxy")]
            proxied,
            workdir: policy.workdir.as_ref().map(crate::unix::path_of),
            output_limit: options.output_limit,
            cgroup,
        })
    }

    /// Why a child of this cage may or may not perform `op` on `path` as
    /// the file is now: the deciding rule and what would change it (see
    /// [`procage_policy::explain`]).
    ///
    /// Symbolic links in `path` are resolved, and the homes are the cage's.
    /// Grants are unbound; see [`Cage::explain_with`].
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
        let bound = self
            .bind(&args.grants, &self.declared())
            .map_err(|e| match e {
                SpawnError::Grant(e) => CageError::Grant(e),
                SpawnError::Gaps(gaps) => CageError::Lower(LowerError::Gaps(gaps)),
                other => CageError::Io(io::Error::other(other.to_string())),
            })?;
        let context = crate::explain::context(bound, &self.homes).map_err(CageError::Io)?;
        self.explainer
            .get()?
            .explain(&question, &context)
            .map_err(CageError::Explain)
    }

    fn declared(&self) -> BTreeSet<&str> {
        self.plan
            .landlock
            .rules
            .iter()
            .filter_map(|r| match &r.target {
                RuleTarget::Grant(name) => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Spawns `command` in this cage.
    ///
    /// The command's program must be executable under the policy. A command
    /// that names no directory starts in the policy's `workdir`. Fails
    /// without forking when a grant binding is wrong or a policy path is
    /// missing. The child receives only standard input, output and error.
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
        // Forked on a thread of the run's own: the parent-death signal
        // belongs to the thread that forks.
        let spawned = spawner::spawn(command);
        launch.release(command);
        match spawned {
            Ok(inner) => Ok(self.adopt(launch, crate::unix::Proc::Std(inner))),
            Err(e) => Err(launch.abandon(e)),
        }
    }

    /// Everything a spawn does before the fork: the checks, the child
    /// sequence installed on `command` and the link check.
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
        // A run whose filter notifies has a supervisor, started before the
        // spawn: `Command::spawn` returns only after the exec, which the
        // supervisor answers under `Exec::Never`.
        let filter = match &self.notifying {
            Some(filter) => Some(filter),
            None if self.supervised_exec || self.net.is_some() || self.signals => {
                Some(&self.filter)
            }
            None => None,
        };
        // A proxy-only run on T2: fresh listeners on the host's loopback,
        // the only endpoints its supervisor lets it connect to.
        #[cfg(feature = "proxy")]
        let run_listeners = match (&self.proxied, &self.net) {
            (Some(proxied), Some(net))
                if net.supervised == SupervisedNet::Proxy && !net.transparent =>
            {
                let mut listeners = Vec::new();
                for &(protocol, _) in proxied.protocols() {
                    let listener =
                        std::net::TcpListener::bind("127.0.0.1:0").map_err(SpawnError::Io)?;
                    listeners.push((protocol, listener));
                }
                let addrs = listeners
                    .iter()
                    .map(|(p, l)| Ok((*p, l.local_addr()?)))
                    .collect::<io::Result<Vec<_>>>()
                    .map_err(SpawnError::Io)?;
                crate::proxied::set_env(command, &addrs);
                Some(listeners)
            }
            _ => None,
        };
        #[cfg(not(feature = "proxy"))]
        let run_listeners: Option<Vec<((), std::net::TcpListener)>> = None;
        let record = self.notifying.as_ref().map(|_| {
            Arc::new(std::sync::Mutex::new(crate::violation::Record::new(
                Coverage::SystemCalls,
            )))
        });
        let keep = supervisor::Keep::default();
        // Tier T1's transparent egress: the run's names, shared by its DNS
        // answerer and its supervisor.
        #[cfg(feature = "proxy")]
        let run_names = self
            .net
            .as_ref()
            .filter(|n| n.transparent)
            .map(|_| Arc::new(transparent::Names::default()));
        let (pending, notify) = match filter {
            Some(filter) => {
                let (parent_end, child_end) = sys::socket_pair().map_err(SpawnError::Io)?;
                let rules: Arc<[_]> = self.plan.seccomp.clone().into();
                let net =
                    match &self.net {
                        Some(net) => {
                            let listeners: Vec<_> =
                                run_listeners.iter().flatten().map(|(_, l)| l).collect();
                            #[allow(unused_mut, reason = "routed only with the proxy")]
                            let mut net = self.run_net(net, &child_end, &listeners, &keep)?;
                            #[cfg(feature = "proxy")]
                            {
                                net.route = run_names.as_ref().zip(self.proxied.as_ref()).map(
                                    |(names, p)| transparent::Route {
                                        names: names.clone(),
                                        proxy: p.proxy().clone(),
                                        proxy_ports: p
                                            .protocols()
                                            .iter()
                                            .map(|&(_, port)| port)
                                            .collect(),
                                    },
                                );
                            }
                            Some(net)
                        }
                        None => None,
                    };
                // With `Tty::Inherit` the run is a process group in the
                // caller's session.
                let signals = if self.signals {
                    let home = match session {
                        sys::Session::Group => {
                            Some(signals::own_session().map_err(SpawnError::Io)?)
                        }
                        _ => None,
                    };
                    Some(supervisor::Signals {
                        child_socket: child_end.as_raw_fd(),
                        home,
                    })
                } else {
                    None
                };
                let pending = supervisor::start(
                    parent_end,
                    rules,
                    self.allowlist,
                    record.clone(),
                    net,
                    signals,
                )
                .map_err(SpawnError::Io)?;
                (
                    Some(pending),
                    Some(sys::Notify::new(
                        filter.to_vec(),
                        child_end,
                        self.supervised_exec,
                        self.net.is_some() || self.signals,
                    )),
                )
            }
            None => (None, None),
        };
        #[cfg(feature = "proxy")]
        let (bridge_end, bridge) = match &self.proxied {
            Some(proxied) if self.plan.namespaces.as_ref().is_some_and(|ns| ns.net) => {
                let (parent_end, child_end) = sys::socket_pair().map_err(SpawnError::Io)?;
                let mut ports: Vec<u16> = proxied.protocols().iter().map(|&(_, p)| p).collect();
                if run_names.is_some() {
                    ports.push(transparent::RELAY_PORT);
                }
                let addrs: Vec<_> = proxied
                    .protocols()
                    .iter()
                    .map(|&(protocol, port)| {
                        (protocol, std::net::SocketAddr::from(([127, 0, 0, 1], port)))
                    })
                    .collect();
                crate::proxied::set_env(command, &addrs);
                (
                    Some(parent_end),
                    Some(sys::Bridge::new(
                        ports,
                        child_end,
                        run_names.is_some().then(transparent::routes),
                    )),
                )
            }
            _ => (None, None),
        };
        #[cfg(not(feature = "proxy"))]
        let bridge = None;
        // Dropped, and so removed, when a later step fails.
        let group = match &self.cgroup {
            Some(parent) => Some(
                parent
                    .group()
                    .map_err(|why| SpawnError::Gaps(vec![run_memory_gap(self.target(), why)]))?,
            ),
            None => None,
        };
        let entrance = match &group {
            Some(group) => Some(sys::Entrance::new(
                group.entrance().map_err(SpawnError::Io)?,
            )),
            None => None,
        };
        let (dropped, removal, proc, mounts, pty, introduced, installed) =
            self.prepare(command, args, session, entrance, notify, bridge)?;
        // The link check is the last step before the fork.
        let run_audit = self.audit.before_spawn().map_err(SpawnError::HardLinks)?;
        let names = args.grants.iter().map(|(n, _)| n.clone()).collect();
        Ok(Launch {
            pending,
            record,
            dropped,
            removal,
            proc,
            run_audit,
            names,
            mounts,
            pty,
            introduced,
            _installed: installed,
            #[cfg(feature = "proxy")]
            bridge_end,
            #[cfg(feature = "proxy")]
            run_listeners,
            #[cfg(feature = "proxy")]
            run_names,
            keep,
            group,
            net: self
                .net
                .as_ref()
                .map(|n| (n.supervised.clone(), self.target())),
            signals: self.signals.then(|| self.target()),
        })
    }

    /// The target the cage was lowered for.
    fn target(&self) -> Target {
        Target::Linux {
            tier: self.plan.tier,
            landlock_abi: self.plan.landlock_abi,
        }
    }

    /// What a run's supervisor needs for its network: the rule with this
    /// run's listeners, the backstop, the child's end of the hand-over
    /// socket, and where the run's proxy is kept until the run is over.
    fn run_net(
        &self,
        net: &CageNet,
        child_end: &std::os::fd::OwnedFd,
        listeners: &[&std::net::TcpListener],
        keep: &supervisor::Keep,
    ) -> Result<supervisor::Net, SpawnError> {
        let mut addrs = Vec::new();
        for listener in listeners {
            addrs.push(listener.local_addr().map_err(SpawnError::Io)?);
        }
        Ok(supervisor::Net {
            rule: procage_policy::linux::endpoint::Rule::new(
                net.supervised.clone(),
                addrs,
                net.unprivileged_from,
            ),
            backstop: net.backstop,
            child_socket: child_end.as_raw_fd(),
            keep: keep.clone(),
            #[cfg(feature = "proxy")]
            route: None,
        })
    }

    /// The handle of the process `launch` was spawned as.
    pub(crate) fn adopt(&self, launch: Launch, inner: crate::unix::Proc) -> Child {
        let Launch {
            pending,
            record,
            dropped,
            removal,
            proc,
            run_audit,
            mut names,
            pty,
            introduced,
            group,
            #[cfg(feature = "proxy")]
            bridge_end,
            #[cfg(feature = "proxy")]
            run_listeners,
            #[cfg(feature = "proxy")]
            run_names,
            #[cfg(feature = "proxy")]
            keep,
            ..
        } = launch;
        let reporting = supervise(pending, record);
        #[cfg(feature = "proxy")]
        let proxy_run = match (&self.proxied, bridge_end, run_listeners) {
            (Some(proxied), Some(socket), _) => {
                // The child sent one listener per protocol before its exec
                // (with transparent egress the transparent listener, then
                // the DNS socket).
                let mut protocols: Vec<_> = proxied.protocols().iter().map(|&(p, _)| p).collect();
                if run_names.is_some() {
                    protocols.push(procage_proxy::Protocol::Transparent);
                }
                let mut listeners = Vec::new();
                for protocol in protocols {
                    if let Ok(sys::HandOver::Listener { listener, .. }) = sys::receive(&socket) {
                        listeners.push((protocol, std::net::TcpListener::from(listener)));
                    }
                }
                let record = match &reporting {
                    child::Reporting::On { record, .. } => Some(record.clone()),
                    _ => None,
                };
                // The DNS socket comes last.
                let dns = match run_names {
                    Some(names) => match sys::receive(&socket) {
                        Ok(sys::HandOver::Listener { listener, .. }) => Some((names, listener)),
                        _ => None,
                    },
                    None => None,
                };
                let run = proxied.serve(listeners, record.clone(), inner.pid());
                if let (Some((names, listener)), Some(_)) = (dns, &run) {
                    let sink = record;
                    let answerer = transparent::Answerer::start(
                        listener,
                        proxied.proxy().clone(),
                        transparent::Search::of_host(),
                        names,
                        move |name, why| {
                            if let Some(sink) = &sink {
                                crate::violation::lock(sink)
                                    .push(crate::Violation::dns_refused(name, &why));
                            }
                        },
                    );
                    // Served while any process of the run is left.
                    if let Ok(answerer) = answerer {
                        *keep.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(answerer));
                    }
                }
                run
            }
            // T2: the run's own listeners, the only endpoints its
            // supervisor lets it connect to. The supervisor keeps the proxy
            // while any process of the run is left (the child may outlive
            // this handle).
            (Some(proxied), None, Some(listeners)) => {
                let record = match &reporting {
                    child::Reporting::On { record, .. } => Some(record.clone()),
                    _ => None,
                };
                if let Some(run) = proxied.serve(listeners, record, inner.pid()) {
                    *keep.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(run));
                }
                None
            }
            _ => None,
        };
        let tmpdir = removal.disarm();
        if tmpdir.is_some() {
            names.push(TMPDIR_GRANT.into());
        }
        let mut facts = crate::receipt::RunFacts::new(self.facts.clone(), names);
        if proc {
            facts = facts.with_approximation(crate::receipt::ReceiptApproximation {
                construct: Construct::ProcOtherProcesses,
                note: procage_policy::linux::PROC_OTHER_PROCESSES_NOTE.into(),
            });
        }
        let mut child = Child::new(inner, dropped, tmpdir, reporting, facts, run_audit);
        #[cfg(feature = "proxy")]
        child.set_proxy(proxy_run);
        if let Some(socket) = introduced {
            child.set_program(match sys::receive(&socket) {
                Ok(sys::HandOver::Listener { listener: own, .. }) => child::Program::Held(own),
                _ => child::Program::Unknown,
            });
        }
        child.set_pty(pty);
        child.set_output_limit(self.output_limit);
        child.set_group(group);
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
    /// - under the default
    ///   [`Lifetime::Run`](procage_policy::Lifetime::Run), descendants
    ///   cannot leave that process group (`setsid` and `setpgid` fail), so
    ///   the group kill reaches all of them;
    /// - the command receives SIGKILL when the helper's parent exits.
    ///
    /// Everything that can be checked is checked before the process changes,
    /// and a failure leaves it as it was: grant bindings, the `tmpdir` grant
    /// (refused: nothing would remove the directory), on tier T1 a process
    /// with more than one thread (user namespaces refuse it: call `exec`
    /// before starting threads, or choose tier T2), the environment (see
    /// [`Cage::spawn`]) and a program that cannot be found. A failure after
    /// that ([`SpawnError::Apply`], or [`SpawnError::Io`] from `execvp`)
    /// leaves the process partly confined: the caller should exit.
    ///
    /// For a command whose descendants start process groups of their own
    /// (test runners), see [`Cage::exec_session`].
    pub fn exec(&self, command: &mut Command, args: &SpawnArgs<'_>) -> SpawnError {
        self.exec_as(command, args, sys::Session::Keep)
    }

    /// Like [`Cage::exec`], but the command leads a session of its own: the
    /// helper starts one unless it leads one already. Its descendants may
    /// start process groups but not sessions, so the session is the run;
    /// the owner ends it with [`end_session`](crate::end_session) of the helper's pid before
    /// reaping the helper.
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
        if self.declared().contains(TMPDIR_GRANT) {
            return SpawnError::Grant(GrantError::TmpdirWithExec);
        }
        #[cfg(feature = "proxy")]
        if self.proxied.is_some() {
            // No handle would hold the run's proxy.
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec with Network::Proxy",
            });
        }
        // No parent is left to decide and perform the network calls.
        if let Some(net) = &self.net {
            return SpawnError::Gaps(vec![net_gap(
                &net.supervised,
                self.target(),
                "Cage::exec leaves no parent to supervise the network".into(),
            )]);
        }
        // No parent is left to decide and send the run's signals.
        if self.signals {
            return SpawnError::Gaps(vec![signals_gap(
                self.target(),
                "Cage::exec leaves no parent to keep signals within the run".into(),
            )]);
        }
        // No parent is left to end the run at its limit's cgroup.
        if self.cgroup.is_some() {
            return SpawnError::Gaps(vec![run_memory_gap(
                self.target(),
                "Cage::exec leaves no parent to remove the run's cgroup".into(),
            )]);
        }
        // The calling process cannot enter a PID namespace: only its
        // children would.
        if self.exec_signals_gap {
            return SpawnError::Gaps(vec![procage_policy::CapabilityGap::new(
                Construct::SignalsSelfAndChildren,
                self.target(),
                procage_policy::GapKind::Unsupported,
                Some(
                    "Cage::exec cannot start the run's PID namespace, which keeps signals \
                     within the run below Landlock ABI 6"
                        .into(),
                ),
            )]);
        }
        let threads = sys::thread_count();
        if self.plan.namespaces.is_some() && threads > 1 {
            return SpawnError::Unsupported(Unsupported::ExecThreads { threads });
        }
        // No handle and no supervisor: the kernel answers refused calls, and
        // nothing can count the command's exec under `Exec::Never`.
        if self.supervised_exec && !self.allowed.contains(&Construct::ExecNever) {
            return SpawnError::Gaps(vec![exec_never_gap(
                Target::Linux {
                    tier: self.plan.tier,
                    landlock_abi: self.plan.landlock_abi,
                },
                "Cage::exec leaves no parent to supervise the exec".into(),
            )]);
        }
        match self.prepare(command, args, session, None, None, None) {
            Ok((.., mounts, _, _, _installed)) => match self.audit.before_spawn() {
                Ok(_) => mounts.decode(command.exec()),
                Err(found) => SpawnError::HardLinks(found),
            },
            Err(e) => e,
        }
    }

    /// Everything before the fork (or the exec), without changing the
    /// calling process: checks, grant rules, the namespace plan, the
    /// environment and the child sequence installed on `command`. Returns
    /// what was dropped from the environment, the temporary directory's
    /// removal, and whether a grant reaches other processes' `/proc` entries.
    fn prepare(
        &self,
        command: &mut Command,
        args: &SpawnArgs<'_>,
        session: sys::Session,
        cgroup: Option<sys::Entrance>,
        notify: Option<sys::Notify>,
        bridge: Option<sys::Bridge>,
    ) -> Result<Prepared, SpawnError> {
        let keep = kept_fds(args.fds.iter().map(AsRawFd::as_raw_fd))?;
        crate::unix::start_in(command, self.workdir.as_deref())?;
        if args.grants.iter().any(|(name, _)| name == TMPDIR_GRANT) {
            return Err(SpawnError::Grant(GrantError::Reserved {
                name: TMPDIR_GRANT.into(),
            }));
        }
        let declared = self.declared();
        let tmpdir = if declared.contains(TMPDIR_GRANT) {
            Some(crate::unix::private_tmpdir().map_err(SpawnError::Tmpdir)?)
        } else {
            None
        };
        let removal = TmpdirGuard(tmpdir.clone());
        let mut grants = args.grants.clone();
        if let Some(dir) = &tmpdir {
            grants.push((TMPDIR_GRANT.into(), dir.clone()));
            if !command.get_envs().any(|(k, _)| k == "TMPDIR") {
                command.env("TMPDIR", dir);
            }
        }
        let bound = self.bind(&grants, &declared)?;
        // The environment is final before the program is looked up (its
        // `PATH`), as for `execvp`.
        let dropped = crate::unix::environment(command, &self.plan.hygiene.env)
            .map_err(|_| SpawnError::Unsupported(Unsupported::EnvClear))?;
        let exec_session = matches!(session, sys::Session::Keep | sys::Session::Lead);
        let allowance = if self.plan.hygiene.exec.program_only() {
            Some(crate::unix::program_allowance(command)?)
        } else {
            if exec_session {
                crate::unix::find_program(command).map_err(SpawnError::Io)?;
            }
            None
        };
        let service_covers = self.service_covers()?;
        let pty = if session == sys::Session::Terminal {
            let (pty, device) = crate::Pty::open().map_err(SpawnError::Io)?;
            crate::unix::terminal_stdio(command, &device).map_err(SpawnError::Io)?;
            Some(pty)
        } else {
            None
        };
        let ruleset = spawn::ruleset(
            &self.plan,
            &bound,
            pty.as_ref().map(crate::Pty::device),
            &self.hidden_piecewise(),
            self.walk_limit,
            allowance.as_ref(),
        )?;
        let mut introduced = None;
        let isolate = match self.plan.namespaces {
            Some(ns) => {
                let writable = spawn::writable(&self.plan, &bound)?;
                let mut covers = classes::t1_covers(
                    &self.plan.classes,
                    &self.homes,
                    &writable,
                    self.walk_limit,
                )?;
                if self.plan.mask_unix_sockets {
                    covers.extend(self.socket_masks(&covers)?);
                }
                covers.extend(service_covers);
                covers.sort();
                covers.dedup();
                let (uid, gid) = sys::ids();
                let net = if ns.net { libc::CLONE_NEWNET } else { 0 };
                // An exec cannot enter the namespace: only its children would.
                let pid = if ns.pid && !exec_session {
                    libc::CLONE_NEWPID
                } else {
                    0
                };
                let introduce = if pid == 0 {
                    None
                } else {
                    let (ours, childs) = sys::socket_pair().map_err(SpawnError::Io)?;
                    introduced = Some(ours);
                    Some(sys::Introduce::new(childs))
                };
                Some(sys::Isolate {
                    introduce,
                    flags: probe::T1_NAMESPACES | net | pid,
                    uid_map: spawn::id_map(uid),
                    gid_map: spawn::id_map(gid),
                    mounts: spawn::mounts(&self.plan, &self.declared, &covers)?.into(),
                })
            }
            None => None,
        };
        // The death signal refers to the parent of the process that runs the
        // sequence: the caller for a spawn, the caller's parent for an exec.
        let parent = if exec_session {
            sys::parent_pid()
        } else {
            sys::pid()
        };
        let mounts = Mounts(isolate.as_ref().map(|iso| iso.mounts.clone()));
        let installed = sys::ChildPlan {
            cgroup,
            session,
            parent,
            isolate,
            limits: crate::unix::limits(&self.plan.hygiene.limits),
            keep,
            ruleset,
            filter: match session {
                sys::Session::Keep if let Some(exec) = &self.exec_filter => exec.to_vec(),
                sys::Session::Lead if let Some(exec) = &self.exec_lead => exec.to_vec(),
                // An exec has no supervisor (the approximation was accepted).
                _ if exec_session && let Some(plain) = &self.unsupervised => plain.to_vec(),
                _ => self.filter.to_vec(),
            },
            notify,
            bridge,
        }
        .install(command);
        let proc = bound.values().any(|p| proc_gap(&self.plan, p).is_some());
        Ok((dropped, removal, proc, mounts, pty, introduced, installed))
    }

    /// The paths kept out piecewise on tier T2: hidden rules, and the
    /// existing paths of the hidden classes in force.
    fn hidden_piecewise(&self) -> Vec<PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        if self.plan.namespaces.is_some() {
            return Vec::new();
        }
        let to_path =
            |p: &procage_policy::AbsPath| PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes()));
        let mut out: Vec<PathBuf> = self.plan.hide_by_siblings.iter().map(to_path).collect();
        for class in self.plan.classes.iter().filter(|c| c.hide) {
            for home in &self.homes {
                out.extend(class.home.iter().map(|rel| home.join(rel)));
            }
            out.extend(class.system.iter().map(to_path));
        }
        out.retain(|p| std::fs::symlink_metadata(p).is_ok());
        out.sort();
        out.dedup();
        out
    }

    /// Looks for the socket classes' sockets again for this spawn: covers on
    /// tier T1; on tier T2, or for a socket the caller did not accept as
    /// approximated, the spawn is refused, as is an abstract bus that
    /// appeared without the abstract-socket scope.
    fn service_covers(&self) -> Result<Vec<(PathBuf, classes::Cover)>, SpawnError> {
        if self.plan.service_sockets.is_empty() {
            return Ok(Vec::new());
        }
        let found = services::find(
            &self.plan.service_sockets,
            &self.runtime,
            abstract_visible(&self.plan),
        );
        let mut outcome = services::decide(&self.plan, &found, &self.allowed);
        if outcome.scope && !services::scoped(&self.plan) {
            outcome.gaps.push(procage_policy::CapabilityGap::new(
                Construct::HdServiceHandoff,
                Target::Linux {
                    tier: self.plan.tier,
                    landlock_abi: self.plan.landlock_abi,
                },
                procage_policy::GapKind::Unsupported,
                Some("an abstract bus that appeared after the cage was made".into()),
            ));
        }
        if !outcome.gaps.is_empty() {
            outcome.gaps.sort();
            return Err(SpawnError::Gaps(outcome.gaps));
        }
        Ok(outcome.covers)
    }

    /// Masks for the listening sockets outside `ipc.unix_sockets` (tier T1
    /// below Landlock ABI 9), except those under a path already hidden.
    fn socket_masks(
        &self,
        covers: &[(PathBuf, classes::Cover)],
    ) -> Result<Vec<(PathBuf, classes::Cover)>, SpawnError> {
        use std::os::unix::ffi::OsStrExt;
        let to_path =
            |p: &procage_policy::AbsPath| PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes()));
        let allowed: Vec<PathBuf> = self
            .plan
            .unix_socket_paths
            .iter()
            .map(|p| std::fs::canonicalize(to_path(p)).unwrap_or_else(|_| to_path(p)))
            .collect();
        let mut masked: Vec<PathBuf> = covers
            .iter()
            .filter(|(_, c)| matches!(c, classes::Cover::Hide))
            .map(|(p, _)| p.clone())
            .collect();
        masked.extend(self.plan.mounts.iter().filter_map(|m| match m {
            procage_policy::linux::Mount::Mask(p) => Some(to_path(p)),
            _ => None,
        }));
        Ok(spawn::foreign_sockets(&allowed, &masked)?
            .into_iter()
            .map(|p| (p, classes::Cover::Hide))
            .collect())
    }

    /// Resolves each binding: declared, existing, reaching other processes'
    /// `/proc` entries only with `proc-other-processes` accepted, on T2 not
    /// reaching a hard-deny class, and with a run limit not writing cgroups.
    fn bind(
        &self,
        grants: &[(String, PathBuf)],
        declared: &BTreeSet<&str>,
    ) -> Result<BTreeMap<String, PathBuf>, SpawnError> {
        let cgroups = match &self.cgroup {
            Some(_) => cgroup::mounts()
                .map_err(|why| SpawnError::Gaps(vec![run_memory_gap(self.target(), why)]))?,
            None => Vec::new(),
        };
        let mut out = BTreeMap::new();
        for (name, path) in grants {
            if !declared.contains(name.as_str()) {
                return Err(SpawnError::Grant(GrantError::Undeclared {
                    name: name.clone(),
                }));
            }
            let resolved = std::fs::canonicalize(path).map_err(|error| {
                SpawnError::Grant(GrantError::Missing {
                    name: name.clone(),
                    path: path.clone(),
                    error,
                })
            })?;
            if !self.allowed.contains(&Construct::ProcOtherProcesses)
                && let Some(gap) = proc_gap(&self.plan, &resolved)
            {
                return Err(SpawnError::Gaps(vec![gap]));
            }
            let writes = self.plan.landlock.rules.iter().any(|r| {
                matches!(&r.target, RuleTarget::Grant(g) if g.as_str() == name)
                    && r.access
                        .intersect(procage_policy::linux::AccessFs::WRITE_FILE)
                        != procage_policy::linux::AccessFs::NONE
            });
            if writes && cgroup::reached_by(&resolved, &cgroups) {
                return Err(SpawnError::Gaps(vec![run_memory_gap(
                    self.target(),
                    writes_cgroups(&resolved),
                )]));
            }
            // The run's own temporary directory is procage's, created empty
            // for this spawn: the lowering accounted for it (the policy or
            // the options accept `grant-tmpdir`, or the class is waived).
            if self.plan.tier == Tier::T2
                && name != TMPDIR_GRANT
                && let Some(class) =
                    classes::grant_reaches(&self.plan.classes, &self.homes, &resolved, writes)
            {
                return Err(SpawnError::Grant(GrantError::CoversClass {
                    name: name.clone(),
                    class,
                }));
            }
            out.insert(name.clone(), resolved);
        }
        Ok(out)
    }
}

/// The run's reporting once its spawn returned: what the supervisor's
/// hand-over gave, for a run that reports violations.
fn supervise(
    pending: Option<supervisor::Pending>,
    record: Option<crate::violation::Sink>,
) -> child::Reporting {
    let Some(pending) = pending else {
        return child::Reporting::Off;
    };
    let started = pending.started();
    let Some(record) = record else {
        return child::Reporting::Off;
    };
    match started {
        supervisor::Started::Serving(done) => child::Reporting::On { record, done },
        supervisor::Started::Refused(errno) => child::Reporting::Unavailable(format!(
            "the kernel refused a seccomp listener ({}); refused calls still fail",
            io::Error::from_raw_os_error(errno)
        )),
        supervisor::Started::Missing(errno) => child::Reporting::Unavailable(format!(
            "no listener arrived from the child ({})",
            io::Error::from_raw_os_error(errno)
        )),
        // The child was told and did not run: `Launch::abandon` reports it.
        supervisor::Started::Unconfirmed(errno, what) => child::Reporting::Unavailable(format!(
            "{what} failed ({})",
            io::Error::from_raw_os_error(errno)
        )),
    }
}

/// Whether `rule` hands `connect` to the run's supervisor for routing
/// (`Network::Proxy` on tier T1: transparent egress).
fn is_connect_routing(rule: &SeccompRule) -> bool {
    rule.action == Action::Supervise && rule.syscall == procage_policy::linux::Syscall::Connect
}

/// Whether `rule` hands a signal call to the run's supervisor (tier T2
/// below Landlock ABI 6).
fn is_signal_supervision(rule: &SeccompRule) -> bool {
    rule.action == Action::Supervise && signals::traps(&rule.syscall)
}

/// Why the run's supervisor cannot take the child's descriptors on this
/// host, if it cannot: an enclosing listener, Yama, or a seccomp profile.
fn unsupervisable() -> Option<String> {
    match sys::probe_listener() {
        Err(errno) => Some(format!(
            "no seccomp listener: {}",
            io::Error::from_raw_os_error(errno)
        )),
        Ok(()) if sys::yama_ptrace_scope() == Some(3) => {
            Some("Yama ptrace_scope 3 forbids taking the child's descriptors".into())
        }
        Ok(()) => sys::probe_getfd().err().map(getfd_refused),
    }
}

/// The gap of signals kept within the run by its supervisor (tier T2 below
/// Landlock ABI 6) where this host or entry point cannot run one.
fn signals_gap(target: Target, why: String) -> procage_policy::CapabilityGap {
    procage_policy::CapabilityGap::new(
        Construct::SignalsSelfAndChildren,
        target,
        procage_policy::GapKind::Unsupported,
        Some(why),
    )
}

/// Where the runs' cgroups go for `limits.run_memory_bytes`, or why this
/// host or policy cannot hold the limit.
fn run_cgroups(
    limit: u64,
    named: Option<&Path>,
    rules: &[(PathBuf, bool)],
) -> Result<cgroup::Parent, String> {
    let named = named.ok_or("no cgroup is named")?;
    let mounts = cgroup::mounts()?;
    if let Some((path, _)) = rules
        .iter()
        .find(|(path, writes)| *writes && cgroup::reached_by(path, &mounts))
    {
        return Err(writes_cgroups(path));
    }
    cgroup::Parent::open(named, limit)
}

/// Why a write rule or grant on `path` leaves a run limit without effect.
fn writes_cgroups(path: &Path) -> String {
    format!(
        "the run may write {}, which reaches the cgroup file system, so it could lift its \
         own limit",
        path.display()
    )
}

/// The gap of `limits.run_memory_bytes` where this host, policy or entry
/// point cannot hold it.
fn run_memory_gap(target: Target, why: String) -> procage_policy::CapabilityGap {
    procage_policy::CapabilityGap::new(
        Construct::LimitRunMemory,
        target,
        procage_policy::GapKind::Unsupported,
        Some(why),
    )
}

/// Whether `rules` hand `execve` to the run's supervisor (`Exec::Never`).
fn supervises_exec(rules: &[SeccompRule]) -> bool {
    rules.iter().any(is_exec_supervision)
}

/// Whether `rule` hands an exec to the run's supervisor (the network's
/// supervised calls are not exec rules).
fn is_exec_supervision(rule: &SeccompRule) -> bool {
    rule.action == Action::Supervise
        && matches!(
            rule.syscall,
            procage_policy::linux::Syscall::Execve | procage_policy::linux::Syscall::Execveat
        )
}

/// Why a supervised network is a gap when `pidfd_getfd` fails with
/// `errno`, with the remedy where there is one.
fn getfd_refused(errno: i32) -> String {
    let error = io::Error::from_raw_os_error(errno);
    match errno {
        libc::EPERM => format!(
            "pidfd_getfd: {error}: a seccomp profile refuses it (Docker's and containerd's \
             default profiles allow it only with CAP_SYS_PTRACE: run the container with \
             --cap-add SYS_PTRACE, or with a profile that allows pidfd_getfd)"
        ),
        libc::ENOSYS => format!("pidfd_getfd: {error}: the kernel is older than Linux 5.6"),
        _ => format!("pidfd_getfd: {error}"),
    }
}

/// A cage's supervised network: what it allows, whether Landlock backs
/// the Unix `connect` and `bind` the kernel answers, and the host's first
/// unprivileged port.
#[derive(Debug, Clone)]
struct CageNet {
    supervised: SupervisedNet,
    backstop: bool,
    unprivileged_from: u16,
    /// Tier T1's `Network::Proxy`: `connect` only, routed to the proxy.
    #[cfg_attr(not(feature = "proxy"), allow(dead_code))]
    transparent: bool,
}

/// The gap of a supervised network this host or entry point cannot serve.
fn net_gap(net: &SupervisedNet, target: Target, why: String) -> procage_policy::CapabilityGap {
    procage_policy::CapabilityGap::new(
        match net {
            SupervisedNet::Loopback(_) => Construct::NetLoopback,
            _ => Construct::NetProxy,
        },
        target,
        procage_policy::GapKind::Unsupported,
        Some(why),
    )
}

/// Why an unsupervised `Exec::Never` is an approximation, for receipts.
const EXEC_NEVER_UNSUPERVISED: &str = "no seccomp supervisor counts the run's exec: Landlock alone \
     applies, so the program and its ELF interpreter stay executable (the interpreter can start \
     any ELF file the run can read)";

/// The gap of `Exec::Never` where no supervisor can count the run's exec.
fn exec_never_gap(target: Target, why: String) -> procage_policy::CapabilityGap {
    procage_policy::CapabilityGap::new(
        Construct::ExecNever,
        target,
        procage_policy::GapKind::Approximation,
        Some(why),
    )
}

/// The gap of a rule or grant whose resolved `path` reaches other processes'
/// entries under `/proc`.
fn proc_gap(plan: &LinuxPlan, path: &Path) -> Option<procage_policy::CapabilityGap> {
    use std::os::unix::ffi::OsStrExt;
    procage_policy::linux::reaches_other_processes(path.as_os_str().as_bytes()).then(|| {
        procage_policy::CapabilityGap::new(
            Construct::ProcOtherProcesses,
            Target::Linux {
                tier: plan.tier,
                landlock_abi: plan.landlock_abi,
            },
            procage_policy::GapKind::Approximation,
            Some(path.display().to_string()),
        )
    })
}

/// Rules that reach other processes' `/proc` entries only once resolved (a
/// symbolic link to `/proc` or `/`) are the same approximation as a rule on
/// `/proc`: refused unless accepted, then listed in the plan. The lowering
/// already counted rules spelled that way.
fn proc_links(
    plan: &mut LinuxPlan,
    rules: &[(PathBuf, bool)],
    allowed: &BTreeSet<Construct>,
    target: Target,
) -> Result<(), CageError> {
    use std::os::unix::ffi::OsStrExt;
    let gaps: Vec<_> = rules
        .iter()
        .filter(|(p, _)| !procage_policy::linux::reaches_other_processes(p.as_os_str().as_bytes()))
        .filter_map(|(p, _)| {
            let resolved = std::fs::canonicalize(p).ok()?;
            proc_gap(plan, &resolved).map(|mut gap| {
                gap.subject = Some(p.display().to_string());
                gap
            })
        })
        .collect();
    if gaps.is_empty() {
        return Ok(());
    }
    if !allowed.contains(&Construct::ProcOtherProcesses) {
        return Err(CageError::Lower(LowerError::Gaps(gaps)));
    }
    if !plan
        .degradations
        .iter()
        .any(|d| d.construct == Construct::ProcOtherProcesses)
    {
        plan.degradations.push(procage_policy::Degradation::new(
            Construct::ProcOtherProcesses,
            target,
            procage_policy::linux::PROC_OTHER_PROCESSES_NOTE,
        ));
        plan.degradations.sort();
    }
    Ok(())
}

/// The descriptors to hand over: those above the standard three, each of
/// A spawn up to the fork ([`Cage::launch`]).
pub(crate) struct Launch {
    /// The run's supervisor, waiting for the hand-over.
    pending: Option<supervisor::Pending>,
    /// The run's record, with violation reporting.
    record: Option<crate::violation::Sink>,
    dropped: Vec<String>,
    removal: TmpdirGuard,
    proc: bool,
    run_audit: crate::audit::RunAudit,
    names: Vec<String>,
    mounts: Mounts,
    /// The controller of the run's new terminal (`Tty::NewPty`).
    pty: Option<crate::Pty>,
    /// In a PID namespace: where the program names itself.
    introduced: Option<std::os::fd::OwnedFd>,
    /// The run's cgroup, with a memory limit for the run.
    group: Option<cgroup::Group>,
    /// Held until the spawn returned.
    _installed: crate::unix::Installed,
    /// The parent's end of the proxy listeners' socket pair (T1).
    #[cfg(feature = "proxy")]
    bridge_end: Option<std::os::fd::OwnedFd>,
    /// The run's own proxy listeners (T2).
    #[cfg(feature = "proxy")]
    run_listeners: Option<Vec<(procage_proxy::Protocol, std::net::TcpListener)>>,
    /// The run's names (T1 transparent egress).
    #[cfg(feature = "proxy")]
    run_names: Option<Arc<transparent::Names>>,
    /// Where the supervisor keeps the run's proxy (T2).
    #[cfg_attr(
        not(feature = "proxy"),
        expect(dead_code, reason = "only the proxy is kept")
    )]
    keep: supervisor::Keep,
    /// The supervised network, with the cage's target, for the gap of a
    /// spawn its supervisor could not serve.
    net: Option<(SupervisedNet, Target)>,
    /// Signals kept within the run by its supervisor, with the cage's
    /// target, for the gap of a spawn its supervisor could not serve.
    signals: Option<Target>,
}

impl Launch {
    /// Closes the parent's copies of the terminal on `command`'s standard
    /// streams once the child has them, so the controller sees the run end.
    pub(crate) fn release(&self, command: &mut Command) {
        if self.pty.is_some() {
            crate::unix::release_stdio(command);
        }
    }

    /// The spawn failed: no process is left behind.
    pub(crate) fn abandon(self, e: std::io::Error) -> SpawnError {
        // A supervised network (or signals) the supervisor could not serve:
        // the child was told and failed before its exec. That is the host's
        // gap.
        let gaps = |why: String| {
            let net = self.net.as_ref().map(|(n, t)| net_gap(n, *t, why.clone()));
            let signals = self.signals.map(|t| signals_gap(t, why));
            net.into_iter().chain(signals).collect()
        };
        if let (true, Some(pending)) = (self.net.is_some() || self.signals.is_some(), self.pending)
        {
            let started = pending.started();
            let decoded = self.mounts.decode(e);
            let why = match (started, &decoded) {
                (supervisor::Started::Unconfirmed(errno, what), _) => {
                    format!("{what}: {}", io::Error::from_raw_os_error(errno))
                }
                (supervisor::Started::Refused(errno), _)
                | (
                    _,
                    &SpawnError::Apply {
                        step: Step::Listener,
                        errno,
                    },
                ) => format!(
                    "no seccomp listener: {}",
                    io::Error::from_raw_os_error(errno)
                ),
                _ => return decoded,
            };
            return SpawnError::Gaps(gaps(why));
        }
        self.mounts.decode(e)
    }
}

/// What [`Cage::prepare`] made for one spawn: the names dropped from the
/// environment, the temporary directory's removal, whether a grant reaches
/// other processes' `/proc` entries, the T1 mount plan, the new terminal's
/// controller, where the program in a PID namespace names itself and the
/// child sequence's guard.
type Prepared = (
    Vec<String>,
    TmpdirGuard,
    bool,
    Mounts,
    Option<crate::Pty>,
    Option<std::os::fd::OwnedFd>,
    crate::unix::Installed,
);

/// The T1 mount plan a spawn handed to its child, kept to name the path
/// when the child refuses a moved mount.
pub(crate) struct Mounts(Option<std::sync::Arc<[sys::ChildMount]>>);

impl Mounts {
    fn decode(&self, e: std::io::Error) -> SpawnError {
        match spawn::decode(e) {
            SpawnError::Apply {
                step: Step::Mounts,
                errno: libc::ELOOP | libc::ESTALE,
            } if let Some(moved) = self.0.as_deref().and_then(spawn::moved) => moved,
            other => other,
        }
    }
}

/// which must be open, sorted.
fn kept_fds(fds: impl IntoIterator<Item = i32>) -> Result<Vec<i32>, SpawnError> {
    let mut keep: Vec<i32> = fds.into_iter().filter(|&fd| fd > 2).collect();
    keep.sort_unstable();
    keep.dedup();
    match keep.iter().find(|&&fd| !sys::fd_is_open(fd)) {
        Some(&fd) => Err(SpawnError::Fd { fd }),
        None => Ok(keep),
    }
}

/// Probes for procage's own tests; not part of the API.
#[doc(hidden)]
pub mod testing {
    use super::sys;

    /// Whether the calling process leads its own session.
    pub fn is_session_leader() -> bool {
        sys::leadership().0
    }

    /// Whether the calling process leads its own process group.
    pub fn is_group_leader() -> bool {
        sys::leadership().1
    }

    /// Clears close-on-exec on `fd`.
    pub fn clear_cloexec(fd: i32) -> bool {
        sys::clear_cloexec(fd).is_ok()
    }

    /// Calls `name` with six zero arguments: the call's result or errno.
    /// Only calls for which zero arguments change nothing (null pointers
    /// fail with `EFAULT`, zero flags query): `acct`, `execve`, `getpid`,
    /// `listmount`, `mount`, `personality` (`0xffffffff` queries),
    /// `statmount`, `socket` (family 0 is refused by the kernel). Panics
    /// on any other name.
    pub fn zero_args_call(name: &str) -> Result<i64, i32> {
        use procage_policy::linux::{Syscall, SyscallArch};
        assert!(
            [
                "acct",
                "execve",
                "getpid",
                "listmount",
                "mount",
                "personality",
                "statmount",
                "socket"
            ]
            .contains(&name),
            "{name} is not a probe call"
        );
        let arch = SyscallArch::NATIVE.expect("a supported architecture");
        let nr = Syscall::from_name(name)
            .ok()
            .and_then(|s| s.number(arch))
            .expect("a known call");
        let first = if name == "personality" {
            0xffff_ffff
        } else {
            0
        };
        sys::zero_args_call(nr, first)
    }

    /// Whether the calling process can start a child in the cgroup `dir`
    /// with `clone3`: the errno if not.
    pub fn clone_into_cgroup(dir: &std::path::Path) -> Result<(), i32> {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        sys::clone_into_cgroup(&dir)
    }

    /// Whether `fd` is open in the calling process.
    pub fn fd_is_open(fd: i32) -> bool {
        sys::fd_is_open(fd)
    }

    /// Whether signal `sig` is ignored in the calling process.
    pub fn signal_ignored(sig: i32) -> bool {
        sys::signal_ignored(sig)
    }

    /// Whether process `pid` exists and is not a zombie (in a container
    /// whose first process does not reap orphans, killed orphans stay
    /// zombies).
    pub fn alive(pid: u32) -> bool {
        let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            s.rfind(')')
                .and_then(|i| s[i + 1..].split_whitespace().next())
                == Some("Z")
        });
        !zombie && libc::pid_t::try_from(pid).is_ok_and(sys::alive)
    }

    /// Reaps the caller's child `pid`, blocking; whether it was reaped.
    pub fn reap(pid: u32) -> bool {
        libc::pid_t::try_from(pid).is_ok_and(sys::reap)
    }

    /// Makes `cmd`'s child ignore `signals` before the cage's own steps.
    pub fn ignore_before_spawn(cmd: &mut std::process::Command, signals: &[i32]) {
        sys::ignore_before_spawn(cmd, signals);
    }

    /// Makes `cmd`'s child rename `planned` to `aside` and put `replacement`
    /// in its place (a link to it, or the directory renamed) before the
    /// cage's own steps.
    pub fn plant_before_spawn(
        cmd: &mut std::process::Command,
        planned: &std::path::Path,
        aside: &std::path::Path,
        replacement: &std::path::Path,
        link: bool,
    ) -> std::io::Result<()> {
        sys::plant_before_spawn(cmd, planned, aside, replacement, link)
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
            sys::getrlimit(libc::RLIMIT_NOFILE as libc::c_int)?.0,
            sys::getrlimit(libc::RLIMIT_CORE as libc::c_int)?.0,
        ))
    }

    /// The effective, permitted and bounding capability sets.
    pub fn capabilities() -> (u64, u64, u64) {
        sys::capabilities()
    }

    /// The errno of calling `name` with arguments that make it fail without
    /// effect when it is allowed (0 if it succeeded), or `None` for a name
    /// this probe does not know.
    pub fn syscall_errno(name: &str) -> Option<i32> {
        let none = [0; 5];
        let (nr, args) = match name {
            // PTRACE_CONT on ourselves, not traced: ESRCH.
            "ptrace" => (
                libc::SYS_ptrace,
                [7, libc::c_long::from(sys::pid()), 0, 0, 0],
            ),
            // Zero entries and no parameters: EINVAL or EFAULT.
            "io_uring_setup" => (libc::SYS_io_uring_setup, none),
            // An invalid command: EINVAL.
            "bpf" => (libc::SYS_bpf, [-1, 0, 0, 0, 0]),
            // An unknown operation: EOPNOTSUPP.
            "keyctl" => (libc::SYS_keyctl, [9999, 0, 0, 0, 0]),
            // No flags: succeeds.
            "unshare" => (libc::SYS_unshare, none),
            // In a process that leads no group: succeeds (a new session).
            "setsid" => (libc::SYS_setsid, none),
            // In a process that leads no session: succeeds (a new group).
            "setpgid" => (libc::SYS_setpgid, none),
            // A bad descriptor: EBADF.
            "setns" => (libc::SYS_setns, [-1, 0, 0, 0, 0]),
            // No attributes: EFAULT.
            "perf_event_open" => (libc::SYS_perf_event_open, [0, 0, -1, -1, 0]),
            // Invalid flags: EINVAL.
            "userfaultfd" => (libc::SYS_userfaultfd, [-1, 0, 0, 0, 0]),
            // A routing socket needs no privilege: a descriptor.
            "socket_netlink" => (
                libc::SYS_socket,
                [libc::AF_NETLINK.into(), libc::SOCK_RAW.into(), 0, 0, 0],
            ),
            // Without a VM transport: EAFNOSUPPORT.
            "socket_vsock" => (
                libc::SYS_socket,
                [libc::AF_VSOCK.into(), libc::SOCK_STREAM.into(), 0, 0, 0],
            ),
            // A nested user namespace: allowed in a user namespace, EINVAL
            // in a multithreaded process.
            "unshare_user" => (libc::SYS_unshare, [libc::CLONE_NEWUSER.into(), 0, 0, 0, 0]),
            // No arguments: EFAULT or EINVAL; never a process.
            "clone3" => (libc::SYS_clone3, none),
            // No vectors, at the parent: 0 or ESRCH.
            "process_vm_readv" => (
                libc::SYS_process_vm_readv,
                [libc::c_long::from(sys::parent_pid()), 0, 0, 0, 0],
            ),
            // `/` without flags needs no privilege: a descriptor.
            "open_tree" => (
                libc::SYS_open_tree,
                [
                    libc::AT_FDCWD.into(),
                    c"/".as_ptr() as libc::c_long,
                    0,
                    0,
                    0,
                ],
            ),
            _ => return None,
        };
        Some(sys::syscall_errno(nr, args))
    }

    /// The errno of sending `signal` to `pid` (0 if it was sent).
    pub fn kill_errno(pid: u32, signal: i32) -> i32 {
        sys::syscall_errno(
            libc::SYS_kill,
            [libc::c_long::from(pid), libc::c_long::from(signal), 0, 0, 0],
        )
    }

    /// The errno of sending `signal` to `pid` by `call` (0 if it was
    /// sent): `kill`, `tkill`, `tgkill` (`pid` as process and thread),
    /// `sigqueue` (`rt_sigqueueinfo`, `SI_QUEUE`), `sigqueue-user` (a forged
    /// `SI_USER`), `pidfd` (`pidfd_open`, `pidfd_send_signal`),
    /// `pidfd-group` (with `PIDFD_SIGNAL_PROCESS_GROUP`); or of making
    /// `pid` the owner of a pipe: `setown` (`F_SETOWN`, negative: a process
    /// group), `setown-ex` (`F_SETOWN_EX`), `fiosetown` (`FIOSETOWN`); or
    /// of a file that sends `signal` to `pid` (negative: a process group,
    /// joined first) and is made ready: `file`.
    pub fn signal_errno(call: &str, pid: i32, signal: i32) -> i32 {
        sys::signal_errno(call, pid, signal)
    }

    /// The errno of `pidfd_send_signal` with signal 0 to `pid`, through a
    /// process file descriptor (`pidfd`) or the process's `/proc/<pid>`
    /// directory (`proc`); 0 if it was allowed.
    pub fn pidfd_signal_errno(pid: u32, through: &str) -> i32 {
        sys::pidfd_signal_errno(pid, through == "proc")
    }

    /// The errno of emptying the file at `path` by `route` (0 if the call
    /// succeeded): `truncate` (by path), `rdonly` and `noaccess` (`openat`
    /// with `O_TRUNC` and the read-only or the empty access mode), `openat2`
    /// (read-only with `O_TRUNC`), or `open` (read-only with `O_TRUNC`,
    /// x86_64 only). `None` for an unknown route.
    pub fn truncate_errno(route: &str, path: &std::path::Path) -> Option<i32> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let p = path.as_ptr() as libc::c_long;
        let at = libc::c_long::from(libc::AT_FDCWD);
        let trunc = libc::c_long::from(libc::O_TRUNC);
        // `struct open_how`: flags, mode, resolve.
        let how: [u64; 3] = [(libc::O_RDONLY | libc::O_TRUNC) as u64, 0, 0];
        let (nr, args) = match route {
            "truncate" => (libc::SYS_truncate, [p, 0, 0, 0, 0]),
            "rdonly" => (libc::SYS_openat, [at, p, trunc, 0, 0]),
            "noaccess" => (libc::SYS_openat, [at, p, 3 | trunc, 0, 0]),
            "openat2" => (
                libc::SYS_openat2,
                [at, p, how.as_ptr() as libc::c_long, 24, 0],
            ),
            #[cfg(target_arch = "x86_64")]
            "open" => (libc::SYS_open, [p, trunc, 0, 0, 0]),
            _ => return None,
        };
        Some(sys::syscall_errno(nr, args))
    }

    /// A new pseudo-terminal: the controller and the path of the device.
    pub fn open_pty() -> std::io::Result<(std::os::fd::OwnedFd, std::path::PathBuf)> {
        sys::open_pty()
    }

    /// Makes the terminal `fd` the caller's controlling terminal
    /// (`TIOCSCTTY`); the errno, or 0.
    pub fn make_controlling(fd: i32) -> i32 {
        sys::tty_ioctl_errno(fd, None)
    }

    /// Pushes `byte` into the input of terminal `fd` (`TIOCSTI`); the
    /// errno, or 0.
    pub fn tiocsti_errno(fd: i32, byte: u8) -> i32 {
        sys::tty_ioctl_errno(fd, Some(byte))
    }

    /// One network call to `port` on loopback, by `kind` (`tcp`, `tcp6`,
    /// `mapped`, `mptcp`, `sctp`, `udp`, `raw`, `packet`, `fastopen`,
    /// `fastopen-msg`, `nonblock`, `nondumpable`, `unspec`, `mismatch`,
    /// `short`, `long`, `fault`, `notsock`, `badfd`, `bind`, `bind-any`,
    /// `bind6-any`, `bind-unspec`, `serve`, `listen-unbound`); the errno,
    /// or 0 when it got through.
    pub fn net_errno(kind: &str, port: u16) -> i32 {
        sys::net_errno(kind, port)
    }

    /// A TCP connection to `ip:port` on a socket limited to IPv6.
    pub fn connect_only_v6(
        ip: std::net::Ipv6Addr,
        port: u16,
    ) -> std::io::Result<std::net::TcpStream> {
        sys::connect_only_v6(ip, port)
    }

    /// Race canary: `iterations` blocking connects to `127.0.0.1:allowed`
    /// while a sibling thread flips the port in the address to
    /// `forbidden`. How many connects got through, and the others' errnos
    /// with their counts.
    pub fn race_address(
        allowed: u16,
        forbidden: u16,
        iterations: u32,
    ) -> (u32, std::collections::BTreeMap<i32, u32>) {
        sys::race_address(allowed, forbidden, iterations)
    }

    /// Race canary: `iterations` connects, binds and listens on one
    /// descriptor while sibling threads swap a Unix and a TCP socket onto
    /// it and flip the address between the Unix `path` (at most 25 bytes)
    /// and `127.0.0.1:forbidden`. Counted as [`race_address`].
    pub fn race_swap(
        path: &std::path::Path,
        forbidden: u16,
        iterations: u32,
    ) -> (u32, std::collections::BTreeMap<i32, u32>) {
        use std::os::unix::ffi::OsStrExt;
        sys::race_swap(path.as_os_str().as_bytes(), forbidden, iterations)
    }

    /// Sends one byte on the UDP socket `fd` to `127.0.0.1:port`; the
    /// errno, or 0.
    pub fn udp_send_errno(fd: i32, port: u16) -> i32 {
        sys::udp_send_errno(fd, port)
    }

    /// Calls `umount2(path, 0)` and returns the errno (0 on success).
    pub fn umount(path: &str) -> i32 {
        let Ok(c) = std::ffi::CString::new(path) else {
            return libc::EINVAL;
        };
        sys::syscall_errno(libc::SYS_umount2, [c.as_ptr() as libc::c_long, 0, 0, 0, 0])
    }

    /// Calls `mount(NULL, path, NULL, MS_REMOUNT|MS_BIND, NULL)` (a remount
    /// that drops read-only) and returns the errno (0 on success).
    pub fn remount_rw(path: &str) -> i32 {
        let Ok(c) = std::ffi::CString::new(path) else {
            return libc::EINVAL;
        };
        sys::syscall_errno(
            libc::SYS_mount,
            [
                0,
                c.as_ptr() as libc::c_long,
                0,
                (libc::MS_REMOUNT | libc::MS_BIND) as libc::c_long,
                0,
            ],
        )
    }

    /// Installs, on the calling thread, a filter with a listener that
    /// notifies `kcmp` (which nothing here calls), as an outer sandbox using
    /// notification would; children spawned from this thread inherit it.
    /// Returns the listener, which must stay open.
    pub fn install_outer_listener() -> std::io::Result<std::os::fd::OwnedFd> {
        use procage_policy::linux::{Action, Condition, SeccompRule, Syscall};
        let rule = SeccompRule::new(Syscall::Kcmp, Condition::Always, Action::Eperm, None);
        let filter = super::seccomp::build(&[rule], None, &super::seccomp::NATIVE, true)
            .map_err(std::io::Error::other)?;
        sys::install_outer_listener(filter).map_err(std::io::Error::from_raw_os_error)
    }
}

/// Whether the child shares the caller's network namespace, so the caller's
/// abstract sockets are reachable.
fn abstract_visible(plan: &LinuxPlan) -> bool {
    plan.namespaces.is_none_or(|ns| !ns.net)
}

/// What lifts a gap the backend raises and the lowering does not see. A
/// socket class's: tier T2 cannot keep out one socket, tier T1 masks it
/// with the spawn snapshot accepted (these gaps come from the host at
/// spawn); no Landlock ABI lifts it: Unix-socket rules allow, they cannot
/// deny one socket inside an allowed tree. Signals on T2 below Landlock
/// ABI 6 without a supervisor: tier T1 or ABI 6.
fn backend_lift(
    gap: &procage_policy::CapabilityGap,
    options: &procage_policy::LowerOptions,
) -> Option<procage_policy::Lift> {
    // Signals on T2 below ABI 6 where no supervisor can run: tier T1 (a PID
    // namespace) or the Landlock signal scope needs none.
    if gap.construct == Construct::SignalsSelfAndChildren
        && let Target::Linux {
            tier: Tier::T2,
            landlock_abi,
        } = gap.target
        && landlock_abi < 6
    {
        return Some(procage_policy::Lift::new(
            true,
            false,
            (BACKEND_MAX_ABI >= 6).then_some(6),
        ));
    }
    let socket = matches!(
        gap.construct,
        Construct::HdServiceHandoff | Construct::HdContainerEngines
    );
    let t2 = matches!(gap.target, Target::Linux { tier: Tier::T2, .. });
    (socket && t2 && !gap.subject.as_deref().unwrap_or("").starts_with('@')).then_some(
        procage_policy::Lift::new(true, !options.allow_degrade.contains(&gap.construct), None),
    )
}

/// What the receipts of a cage made for `policy` start from.
fn facts(
    policy: &Policy,
    options: &CageOptions,
    plan: &LinuxPlan,
    relaxed: &[Relaxed],
) -> crate::receipt::CageFacts {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|k| k.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    crate::receipt::CageFacts::new(
        policy,
        options.policy_in_receipt,
        crate::ReceiptBackend::Linux {
            tier: plan.tier.to_string(),
            landlock_abi: plan.landlock_abi,
            errata: probe().errata,
            kernel,
            network: match &plan.network {
                LinuxNetwork::Supervised(_) => "supervisor",
                LinuxNetwork::ProxyBridge { .. } if plan.seccomp.iter().any(is_connect_routing) => {
                    "transparent"
                }
                LinuxNetwork::Isolated | LinuxNetwork::ProxyBridge { .. } => "namespace",
                _ => "filter",
            }
            .into(),
            pid_namespace: plan.namespaces.is_some_and(|ns| ns.pid),
        },
        crate::receipt::approximations(&plan.degradations),
        relaxed,
    )
    .with_options(policy, options)
}

/// The audits of a cage for `policy`: the link check's targets, with the
/// class paths in force in every home, and the handoff audit's trees.
fn cage_audit(
    policy: &Policy,
    options: &CageOptions,
    plan: &LinuxPlan,
    homes: &[PathBuf],
) -> Result<crate::audit::CageAudit, CageError> {
    use std::os::unix::ffi::OsStrExt;
    let to_path =
        |p: &procage_policy::AbsPath| PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes()));
    let mut class_paths = Vec::new();
    for class in &plan.classes {
        let rels: Vec<&str> = class.home.iter().map(String::as_str).collect();
        let system: Vec<PathBuf> = class.system.iter().map(to_path).collect();
        class_paths.extend(crate::audit::class_paths(homes, &rels, &system, class.hide));
    }
    let exempt = crate::audit::exemptions(&options.link_exempt, |p| std::fs::canonicalize(p).ok())
        .map_err(|setting| CageError::Unsupported(Unsupported::Setting { setting }))?;
    let targets = crate::audit::Targets::new(policy, class_paths, sys::ids().0).exempting(exempt);
    let handoff = options.handoff_audit.then(|| {
        let trees = policy
            .fs
            .iter()
            .filter(|r| r.access == procage_policy::Access::Write)
            .filter_map(|r| match &r.target {
                procage_policy::FsTarget::Subpath(p) => Some(to_path(p)),
                _ => None,
            })
            .collect();
        let home = homes
            .iter()
            .flat_map(|h| {
                procage_policy::presets::HANDOFF_HOME
                    .iter()
                    .map(move |r| h.join(r))
            })
            .collect();
        (
            trees,
            procage_policy::presets::HANDOFF_ANYWHERE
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

/// What a call outside the allowlist gets after [`restrict_self`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OnRefusal {
    /// The call fails with `ENOSYS` (libc falls back where it can).
    Enosys,
    /// The process is killed by `SIGSYS`: an exploited process gets no
    /// second try, and its death shows.
    KillProcess,
}

/// Why [`restrict_self`] failed. No filter was installed; `no_new_privs`
/// may be set (it only stops setuid programs from gaining privileges).
#[derive(Debug)]
#[non_exhaustive]
pub enum RestrictError {
    /// This architecture has no syscall table (only x86_64 and aarch64).
    UnsupportedArch,
    /// `PR_SET_NO_NEW_PRIVS` failed.
    NoNewPrivs(std::io::Error),
    /// The kernel refused the filter.
    Filter(std::io::Error),
    /// Thread `tid` has a seccomp filter the calling thread lacks, so the
    /// threads cannot be given one filter together; no thread changed.
    Thread {
        /// The thread's id.
        tid: i32,
    },
}

impl std::fmt::Display for RestrictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RestrictError::UnsupportedArch => {
                f.write_str("cannot restrict the process: no syscall table for this architecture")
            }
            RestrictError::NoNewPrivs(e) => write!(f, "cannot set no_new_privs: {e}"),
            RestrictError::Filter(e) => write!(f, "the kernel refused the syscall filter: {e}"),
            RestrictError::Thread { tid } => write!(
                f,
                "thread {tid} has a seccomp filter the calling thread lacks; no thread was \
                 restricted"
            ),
        }
    }
}

impl std::error::Error for RestrictError {}

/// Restricts the calling process, every thread of it, to `set` (and
/// `exit`, `exit_group` and `rt_sigreturn`, so that it can always end and
/// return from a signal handler): every other call fails with `ENOSYS` or
/// kills the process, as `on_refusal` says. For a process that has done its
/// set-up (loaded fonts, started its threads) and from now on only works: a
/// renderer that processes untrusted content.
///
/// Irreversible, and it stacks on any filter the process already has (the
/// kernel applies the strictest answer). Sets `no_new_privs`. All threads
/// change at once or none does (`SECCOMP_FILTER_FLAG_TSYNC`). Calls a
/// spawn makes are in the set's hands: a restricted process can still
/// spawn caged children only if `set` allows `clone`, `execve` and the
/// spawn's other calls.
///
/// ```no_run
/// use procage::linux::{OnRefusal, restrict_self};
/// use procage::policy::linux::SyscallSet;
///
/// // ... load fonts, start the worker threads ...
/// restrict_self(&SyscallSet::renderer(), OnRefusal::KillProcess)?;
/// # Ok::<(), procage::linux::RestrictError>(())
/// ```
pub fn restrict_self(set: &SyscallSet, on_refusal: OnRefusal) -> Result<(), RestrictError> {
    if SyscallArch::NATIVE.is_none() {
        return Err(RestrictError::UnsupportedArch);
    }
    let allowed = seccomp::allowed_numbers(&set.calls(), seccomp::EXIT_CALLS, &seccomp::NATIVE)
        .map_err(|_| RestrictError::UnsupportedArch)?;
    let refusal = match on_refusal {
        OnRefusal::KillProcess => seccomp::RET_KILL_PROCESS,
        _ => seccomp::RET_ENOSYS,
    };
    let mut filter = seccomp::allowlist_only(&allowed, &seccomp::NATIVE, refusal);
    sys::restrict_self(&mut filter).map_err(|failure| match failure {
        sys::RestrictFailure::NoNewPrivs(e) => {
            RestrictError::NoNewPrivs(std::io::Error::from_raw_os_error(e))
        }
        sys::RestrictFailure::Filter(e) => {
            RestrictError::Filter(std::io::Error::from_raw_os_error(e))
        }
        sys::RestrictFailure::Thread(tid) => RestrictError::Thread { tid },
    })
}
