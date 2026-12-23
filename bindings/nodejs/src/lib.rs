//! The native addon of the `procage` npm package.
//!
//! A thin layer over the Rust API: policies come only from the presets and
//! the versioned serialised format, every error carries its kind (the
//! JavaScript module turns it into a class), and collecting a run ends it.
//! Every call that blocks (spawning, waiting, reading, writing, the
//! violation stream) runs on a thread of its own and settles a promise; none
//! occupies libuv's thread pool, which the host's file, DNS and crypto calls
//! share. No JavaScript runs in the child: spawning is procage's own child
//! sequence. Values are converted to plain data by the bindings' shared
//! crate, so Python and Node.js give the same answers.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use napi::bindgen_prelude::{Buffer, FnArgs, Function, Object, ToNapiValue};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::{Env, Error, Result, Status};
use napi_derive::napi;
use procage::policy::path::AbsPath;
use procage::policy::{self as pp, LowerError};
use procage::{CageError, CageOptions, Child, SpawnArgs, SpawnError, Violation};
use procage_bindings::{self as common, Next, Spelling};

/// An error the JavaScript module turns into its class: a marked JSON
/// document with the kind, procage's message and, for a gap, the gaps.
fn fail(kind: &str, message: String, gaps: Option<serde_json::Value>) -> Error {
    hinted(kind, message, gaps, None)
}

/// [`fail`] with the remedy procage gives (`hint`), if any.
fn hinted(
    kind: &str,
    message: String,
    gaps: Option<serde_json::Value>,
    hint: Option<String>,
) -> Error {
    let mut doc = serde_json::json!({ "kind": kind, "message": message, "hint": hint });
    if let Some(gaps) = gaps {
        doc["gaps"] = gaps;
    }
    Error::new(Status::GenericFailure, format!("procage:{doc}"))
}

fn lower_error(e: &LowerError, hint: Option<String>) -> Error {
    match e {
        LowerError::Gaps(found) => hinted(
            "CapabilityGapError",
            e.to_string(),
            Some(common::gaps(found, Spelling::JavaScript)),
            hint,
        ),
        _ => hinted("PolicyError", e.to_string(), None, hint),
    }
}

fn cage_error(e: CageError) -> Error {
    let message = e.to_string();
    let hint = e.hint();
    let kind = match &e {
        CageError::Lower(lower) => return lower_error(lower, hint),
        CageError::Unsupported(_) | CageError::ProxyFeature => "UnsupportedError",
        CageError::AlreadySandboxed => "AlreadySandboxedError",
        CageError::Grant(_) => "GrantError",
        CageError::Path { .. } | CageError::Explain(_) => "PolicyError",
        _ => "SpawnError",
    };
    hinted(kind, message, None, hint)
}

fn spawn_error(e: SpawnError) -> Error {
    let message = e.to_string();
    let hint = e.hint();
    let kind = match &e {
        SpawnError::Gaps(found) => return lower_error(&LowerError::Gaps(found.clone()), hint),
        SpawnError::Unsupported(_) => "UnsupportedError",
        SpawnError::AlreadySandboxed => "AlreadySandboxedError",
        SpawnError::Grant(_) => "GrantError",
        _ => "SpawnError",
    };
    hinted(kind, message, None, hint)
}

/// An I/O error of a running child, as `SpawnError`.
fn io_error(e: std::io::Error) -> Error {
    spawn_error(SpawnError::Io(e))
}

fn policy_error(message: String) -> Error {
    fail("PolicyError", message, None)
}

fn type_error(message: String) -> Error {
    fail("TypeError", message, None)
}

/// Runs `work` on a thread of its own and returns a promise of its
/// result: blocking calls never wait on libuv's thread pool.
fn blocking<T, F>(env: &Env, work: F) -> Result<Object<'_>>
where
    T: ToNapiValue + Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let (deferred, promise) = env.create_deferred()?;
    std::thread::Builder::new()
        .name("procage".into())
        .spawn(move || match work() {
            Ok(value) => deferred.resolve(move |_| Ok(value)),
            Err(e) => deferred.reject(e),
        })
        .map_err(io_error)?;
    Ok(promise)
}

/// A policy: from a preset or from the versioned JSON format.
#[napi]
pub struct Policy {
    inner: pp::Policy,
}

#[napi]
impl Policy {
    /// A preset by name (`minimal`, `agent_readonly`, `agent_workspace`,
    /// `build`); every preset but `minimal` needs an absolute workspace,
    /// which becomes the policy's `workdir`: where its runs start.
    #[napi(factory)]
    pub fn preset(name: String, workspace: Option<String>) -> Result<Policy> {
        use pp::presets;
        let root = || -> Result<AbsPath> {
            let path = workspace
                .as_deref()
                .ok_or_else(|| policy_error(format!("preset {name} needs a workspace")))?;
            AbsPath::new(path).map_err(|e| policy_error(format!("workspace {path}: {e}")))
        };
        let inner = match name.as_str() {
            "minimal" => presets::minimal(),
            "agent_readonly" => presets::agent_readonly(&root()?),
            "agent_workspace" => presets::agent_workspace(&root()?),
            "build" => presets::build(&root()?),
            _ => return Err(policy_error(format!("no preset {name}"))),
        };
        Ok(Policy { inner })
    }

    /// A policy from the versioned JSON format (unknown fields are refused).
    #[napi(factory)]
    pub fn from_json(text: String) -> Result<Policy> {
        serde_json::from_str(&text)
            .map(|inner| Policy { inner })
            .map_err(|e| policy_error(e.to_string()))
    }

    /// The policy in the versioned JSON format.
    #[napi]
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(&self.inner).map_err(|e| policy_error(e.to_string()))
    }

    /// The policy's `workdir` (a preset's workspace), where its runs start
    /// unless `cwd` says otherwise; else `null`.
    #[napi(getter)]
    pub fn workspace(&self) -> Option<String> {
        self.inner
            .workdir
            .as_ref()
            .map(|p| String::from_utf8_lossy(p.as_bytes()).into_owned())
    }

    /// The approximations the policy accepts, by construct name (presets
    /// accept `grant-tmpdir`); a cage also accepts what its options name.
    #[napi(getter)]
    pub fn accept(&self) -> Vec<String> {
        self.inner
            .accept
            .iter()
            .map(|c| c.as_str().to_string())
            .collect()
    }

    /// Whether the policy's runs get a terminal of their own.
    #[napi(getter)]
    pub fn new_pty(&self) -> bool {
        common::has_new_pty(&self.inner)
    }

    /// This policy with its network through the run's proxy to `hosts`
    /// only; only a policy whose network is off takes an allowlist.
    #[napi]
    pub fn with_proxy(&self, hosts: Vec<String>) -> Result<Policy> {
        common::with_proxy(&self.inner, &hosts)
            .map(|inner| Policy { inner })
            .map_err(policy_error)
    }

    /// This policy with a terminal of the run's own; only a policy without
    /// a terminal takes it.
    #[napi]
    pub fn with_new_pty(&self) -> Result<Policy> {
        common::with_new_pty(&self.inner)
            .map(|inner| Policy { inner })
            .map_err(policy_error)
    }

    /// What `other`'s plans allow or deny that this policy's do not, on
    /// `targets` (this host's by default), lowered as a cage with
    /// `acceptSpawnSnapshot` and `allow` would lower them, as JSON.
    #[napi]
    pub fn diff_json(
        &self,
        other: &Policy,
        targets: Option<Vec<String>>,
        accept_spawn_snapshot: Option<bool>,
        allow: Option<Vec<String>>,
    ) -> Result<String> {
        let targets = common::targets(targets.as_deref()).map_err(type_error)?;
        let lower = common::lower_options(
            accept_spawn_snapshot.unwrap_or(false),
            &allow.unwrap_or_default(),
        )
        .map_err(policy_error)?;
        common::policy_diff(&self.inner, &other.inner, &targets, &lower)
            .map(|v| v.to_string())
            .map_err(|e| lower_error(&e, None))
    }
}

/// Options of a cage.
#[napi(object)]
pub struct CageOptionsJs {
    /// Record what the sandbox denied.
    pub violations: Option<bool>,
    /// Named relaxations, applied only where the host needs them.
    pub relax: Option<Vec<String>>,
    /// Accept the Linux approximations taken from the file system at spawn.
    pub accept_spawn_snapshot: Option<bool>,
    /// Constructs accepted as approximated, by name (`exec-program`).
    pub allow: Option<Vec<String>>,
    /// Put the policy into each run's receipt.
    pub policy_in_receipt: Option<bool>,
    /// Linux: the cgroup v2 directory the runs' own go below.
    pub cgroup: Option<String>,
    /// macOS: the directory compiled policies are kept in.
    pub profile_cache: Option<String>,
    /// How long the decider may take, in milliseconds (30 000).
    pub decide_timeout_ms: Option<f64>,
    /// Offer the decider loopback and private addresses too.
    pub decide_local: Option<bool>,
}

/// A flow the egress allowlist does not allow, offered to the cage's
/// decider: the canonical bare host (a name or an IP literal), the port
/// (0 for a DNS query), the protocol and the run's id.
#[napi(object)]
pub struct FlowJs {
    /// The host: lowercase, no trailing dot, A-labels, IPv6 without brackets.
    pub host: String,
    /// The port.
    pub port: u16,
    /// `http`, `socks5` or `transparent`.
    pub protocol: String,
    /// The run's id (its process id).
    pub run: u32,
}

/// The JavaScript module's wrapper of the caller's `decide`: it is given a
/// token and the flow and answers through [`decided`] with that token.
type Ask = ThreadsafeFunction<(u32, FlowJs), (), FnArgs<(u32, FlowJs)>, Status, false, true>;

/// An answer: allowed or not, or why there is none.
type Answer = std::result::Result<bool, String>;

/// Decisions on their way back from JavaScript, by token.
static WAITING: LazyLock<Mutex<HashMap<u32, Sender<Answer>>>> = LazyLock::new(Mutex::default);
static TOKEN: AtomicU32 = AtomicU32::new(0);

/// At most this many decisions of one cage wait for JavaScript at once.
const MAX_PENDING_DECISIONS: usize = 64;

/// The caller's decider: the proxy thread queues the flow on the event loop
/// and waits for the answer, at most `timeout`; anything but `true` in time
/// denies. The function is weak: it never keeps the process alive.
struct JsDecider {
    ask: Ask,
    timeout: Duration,
    pending: AtomicUsize,
}

impl std::panic::RefUnwindSafe for JsDecider {}
impl std::panic::UnwindSafe for JsDecider {}

impl procage::proxy::Decide for JsDecider {
    fn decide(&self, flow: &procage::proxy::Flow) -> Answer {
        if self.pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_DECISIONS {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return Err("too many pending decisions".into());
        }
        let token = TOKEN.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = std::sync::mpsc::channel();
        lock(&WAITING).insert(token, tx);
        let flow = FlowJs {
            host: flow.host.clone(),
            port: flow.port,
            protocol: flow.protocol.to_string(),
            run: flow.run,
        };
        let answer = if self
            .ask
            .call((token, flow), ThreadsafeFunctionCallMode::NonBlocking)
            == Status::Ok
        {
            match rx.recv_timeout(self.timeout) {
                Ok(answer) => answer,
                Err(RecvTimeoutError::Timeout) => Err(format!(
                    "the decider did not answer within {} ms",
                    self.timeout.as_millis()
                )),
                Err(RecvTimeoutError::Disconnected) => {
                    Err("the decider ended without an answer".into())
                }
            }
        } else {
            Err("the JavaScript runtime is gone".into())
        };
        lock(&WAITING).remove(&token);
        self.pending.fetch_sub(1, Ordering::AcqRel);
        answer
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The answer to the decision `token`: `why` names a decider that failed.
/// A token no longer waited for (timed out) is ignored.
#[napi]
pub fn decided(token: u32, allow: bool, why: Option<String>) {
    if let Some(tx) = lock(&WAITING).remove(&token) {
        let _ = tx.send(why.map_or(Ok(allow), |why| Err(format!("the decider failed: {why}"))));
    }
}

/// A prepared policy: spawn any number of runs from it.
#[napi]
pub struct Cage {
    inner: Arc<procage::Cage>,
    relaxed: Vec<String>,
    new_pty: bool,
}

/// What `spawn` is given.
#[napi(object)]
pub struct SpawnOptionsJs {
    /// The working directory; the policy's `workdir` by default.
    pub cwd: Option<String>,
    /// The only variables set explicitly.
    pub env: Option<HashMap<String, String>>,
    /// Paths bound to the policy's declared grants.
    pub grants: Option<HashMap<String, String>>,
    /// Open standard input as a pipe.
    pub stdin: Option<bool>,
}

fn bound(grants: Option<HashMap<String, String>>) -> SpawnArgs<'static> {
    let mut args = SpawnArgs::new();
    for (name, path) in grants.unwrap_or_default() {
        args = args.grant(&name, path);
    }
    args
}

#[napi]
impl Cage {
    /// Lowers `policy` for this host; a gap throws with the options that
    /// would accept it.
    /// `decide` is the module's wrapper of the caller's decider, asked with
    /// a token and a flow and answered through `decided`.
    #[napi(constructor)]
    pub fn new(
        policy: &Policy,
        options: Option<CageOptionsJs>,
        decide: Option<Function<'_, FnArgs<(u32, FlowJs)>, ()>>,
    ) -> Result<Self> {
        let o = options.unwrap_or(CageOptionsJs {
            violations: None,
            relax: None,
            accept_spawn_snapshot: None,
            allow: None,
            policy_in_receipt: None,
            cgroup: None,
            profile_cache: None,
            decide_timeout_ms: None,
            decide_local: None,
        });
        let lower = common::lower_options(
            o.accept_spawn_snapshot.unwrap_or(false),
            &o.allow.unwrap_or_default(),
        )
        .map_err(policy_error)?;
        let mut options = common::with_cgroup(
            CageOptions::default().with_lower(lower),
            o.cgroup.as_deref().map(std::path::Path::new),
        );
        if o.violations.unwrap_or(false) {
            options = options.with_violations();
        }
        if let Some(dir) = &o.profile_cache {
            options = options.with_profile_cache(dir);
        }
        if o.policy_in_receipt.unwrap_or(false) {
            options = options.with_policy_in_receipt();
        }
        if let Some(decide) = decide {
            let ms = o.decide_timeout_ms.unwrap_or(30_000.0);
            if !(ms.is_finite() && ms > 0.0) {
                return Err(Error::new(
                    Status::InvalidArg,
                    "decideTimeoutMs is a positive number",
                ));
            }
            let ask = decide
                .build_threadsafe_function::<(u32, FlowJs)>()
                .weak::<true>()
                .callee_handled::<false>()
                .build_callback(|ctx| Ok(FnArgs::from(ctx.value)))?;
            options = options.with_proxy_decider(JsDecider {
                ask,
                timeout: Duration::from_secs_f64(ms / 1000.0),
                pending: AtomicUsize::new(0),
            });
        }
        if o.decide_local.unwrap_or(false) {
            options = options.with_local_decisions();
        }
        let names = o.relax.unwrap_or_default();
        let (inner, relaxed) = if names.is_empty() {
            (
                procage::Cage::with_options(&policy.inner, &options).map_err(cage_error)?,
                Vec::new(),
            )
        } else {
            let named = common::relax(&names).map_err(policy_error)?;
            let (cage, taken) =
                procage::Cage::fit(&policy.inner, &options, &named).map_err(cage_error)?;
            (cage, taken.iter().map(ToString::to_string).collect())
        };
        Ok(Cage {
            inner: Arc::new(inner),
            relaxed,
            new_pty: common::has_new_pty(&policy.inner),
        })
    }

    /// The relaxations applied, as sentences.
    #[napi(getter)]
    pub fn relaxed(&self) -> Vec<String> {
        self.relaxed.clone()
    }

    /// Whether this cage's runs get a terminal of their own.
    #[napi(getter)]
    pub fn new_pty(&self) -> bool {
        self.new_pty
    }

    /// Why a child of this cage may or may not perform `op` on `path` as
    /// the file is now, with `grants` bound, as JSON.
    #[napi]
    pub fn explain_json(
        &self,
        op: String,
        path: String,
        grants: Option<HashMap<String, String>>,
    ) -> Result<String> {
        let op = common::op(&op).map_err(type_error)?;
        self.inner
            .explain_with(op, PathBuf::from(path), &bound(grants))
            .map(|a| common::answer(&a).to_string())
            .map_err(cage_error)
    }

    /// Spawns `argv` on a thread of its own; resolves to a `Run`.
    #[napi(ts_return_type = "Promise<Run>")]
    pub fn spawn<'env>(
        &self,
        env: &'env Env,
        argv: Vec<String>,
        options: Option<SpawnOptionsJs>,
    ) -> Result<Object<'env>> {
        let cage = self.inner.clone();
        let new_pty = self.new_pty;
        blocking(env, move || {
            let (program, rest) = argv
                .split_first()
                .ok_or_else(|| fail("SpawnError", "the command is empty".into(), None))?;
            let mut cmd = Command::new(program);
            cmd.args(rest);
            let (cwd, vars, grants, stdin) = match options {
                Some(o) => (o.cwd, o.env, o.grants, o.stdin.unwrap_or(false)),
                None => (None, None, None, false),
            };
            if new_pty {
                if stdin {
                    return Err(type_error(
                        "stdin cannot be set: the policy gives the run a terminal of its own, \
                         which is its standard streams (run.pty)"
                            .into(),
                    ));
                }
            } else {
                cmd.stdin(if stdin { Stdio::piped() } else { Stdio::null() })
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            }
            // Without `cwd` the run starts in the policy's `workdir`.
            if let Some(dir) = cwd.map(PathBuf::from) {
                cmd.current_dir(dir);
            }
            for (k, v) in vars.unwrap_or_default() {
                cmd.env(k, v);
            }
            let child = cage
                .spawn_with(&mut cmd, &bound(grants))
                .map_err(spawn_error)?;
            Ok(Run {
                pid: child.id(),
                child: Arc::new(Mutex::new(Some(child))),
                stdin: Arc::new(Mutex::new(None)),
                stdout: Arc::new(Mutex::new(None)),
                stderr: Arc::new(Mutex::new(None)),
                violations: Arc::new(Mutex::new(None)),
                stream_taken: Mutex::new(false),
            })
        })
    }
}

/// How a run ended.
#[napi(object)]
pub struct ExitJs {
    /// The exit code, or `null` when a signal ended it.
    pub exit_code: Option<i32>,
    /// The signal's name (`SIGKILL`, …), or `null`.
    pub signal: Option<String>,
}

/// What `output` read.
#[napi(object)]
pub struct OutputJs {
    /// The exit code, or `null` when a signal ended it.
    pub exit_code: Option<i32>,
    /// The signal's name, or `null`.
    pub signal: Option<String>,
    /// Standard output.
    pub stdout: Buffer,
    /// Standard error.
    pub stderr: Buffer,
    /// The timeout passed first; the run was ended.
    pub timed_out: bool,
}

/// One denial the sandbox reported.
#[napi(object)]
pub struct ViolationJs {
    /// The denied process (0 for the run's proxy).
    pub pid: u32,
    /// Its name.
    pub process: String,
    /// The operation (`file-read-data`, a system call, …).
    pub operation: String,
    /// Its kind: `read`, `write`, `exec`, `connect`, `signal` or `other`
    /// (an open set).
    pub kind: String,
    /// What it aimed at, when the kernel says.
    pub target: Option<String>,
    /// The rule kind's code (`not-granted`, `hard-deny:<class>`,
    /// `protect`, …; an open set).
    pub denied_by: String,
    /// How often.
    pub repeats: u32,
    /// The whole report as a sentence.
    pub message: String,
}

fn violation_js(v: &Violation) -> ViolationJs {
    let d = common::violation(v);
    ViolationJs {
        pid: d.pid,
        process: d.process,
        operation: d.operation,
        kind: d.kind,
        target: d.target,
        denied_by: d.denied_by,
        repeats: d.repeats,
        message: d.message,
    }
}

/// One step of the violation stream.
#[napi(object)]
pub struct NextJs {
    /// The next violation, or `null`.
    pub violation: Option<ViolationJs>,
    /// The stream has ended.
    pub ended: bool,
}

fn signal_name(n: i32) -> String {
    match n {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => return format!("signal {n}"),
    }
    .to_string()
}

fn exit_of(status: std::process::ExitStatus) -> ExitJs {
    use std::os::unix::process::ExitStatusExt;
    ExitJs {
        exit_code: status.code(),
        signal: status.signal().map(signal_name),
    }
}

type Shared = Arc<Mutex<Option<Child>>>;
type Slot<T> = Arc<Mutex<Option<T>>>;

fn with<T>(child: &Shared, f: impl FnOnce(&mut Child) -> T) -> Result<T> {
    let mut guard = child.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(c) => Ok(f(c)),
        None => Err(fail("SpawnError", "the run is closed".into(), None)),
    }
}

/// Polls until exit or `timeout`; the handle's lock is held per poll only,
/// so `kill` gets through.
fn wait_for(child: &Shared, timeout: Option<Duration>) -> Result<Option<std::process::ExitStatus>> {
    let start = Instant::now();
    loop {
        match with(child, |c| c.try_wait())? {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) => {}
            Err(e) => return Err(io_error(e)),
        }
        if timeout.is_some_and(|t| start.elapsed() >= t) {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn read_all(mut r: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = r.read_to_end(&mut out);
    out
}

/// Reads at most `size` bytes from the stream in `slot`: `None` at its end.
fn read_some<R: Read>(slot: &Slot<R>, size: u32) -> Result<Option<Buffer>> {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let Some(stream) = guard.as_mut() else {
        return Ok(None);
    };
    let mut buf = vec![0u8; size.clamp(1, 1 << 20) as usize];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                guard.take();
                return Ok(None);
            }
            Ok(n) => {
                buf.truncate(n);
                return Ok(Some(buf.into()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(e)),
        }
    }
}

/// A running caged command. Collecting it ends the run.
#[napi]
pub struct Run {
    pid: u32,
    child: Shared,
    stdin: Slot<ChildStdin>,
    stdout: Slot<ChildStdout>,
    stderr: Slot<ChildStderr>,
    violations: Slot<(Receiver<Violation>, bool)>,
    stream_taken: Mutex<bool>,
}

#[napi]
impl Run {
    /// The child's process id.
    #[napi(getter)]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Waits for the exit on a thread of its own.
    #[napi(ts_return_type = "Promise<ExitJs>")]
    pub fn wait<'env>(&self, env: &'env Env) -> Result<Object<'env>> {
        let child = self.child.clone();
        blocking(env, move || match wait_for(&child, None)? {
            Some(status) => Ok(exit_of(status)),
            None => Err(fail("SpawnError", "the run did not end".into(), None)),
        })
    }

    /// Writes `input` (then closes standard input), reads standard output
    /// and error to the end and waits; after `timeoutMs` the run is ended
    /// and `timedOut` set.
    #[napi(ts_return_type = "Promise<OutputJs>")]
    pub fn output<'env>(
        &self,
        env: &'env Env,
        input: Option<Buffer>,
        timeout_ms: Option<f64>,
    ) -> Result<Object<'env>> {
        let child = self.child.clone();
        let input = input.map(|b| b.to_vec());
        let timeout = timeout_ms.map(|ms| Duration::from_secs_f64(ms.max(0.0) / 1000.0));
        blocking(env, move || {
            let (stdin, stdout, stderr) = with(&child, |c| {
                (c.take_stdin(), c.take_stdout(), c.take_stderr())
            })?;
            let writer = stdin.map(|mut w| {
                std::thread::spawn(move || {
                    if let Some(data) = input {
                        let _ = w.write_all(&data);
                    }
                })
            });
            let out = stdout.map(|r| std::thread::spawn(move || read_all(r)));
            let err = stderr.map(|r| std::thread::spawn(move || read_all(r)));
            let ended = wait_for(&child, timeout)?;
            if ended.is_none() {
                // Ending the run closes the pipes, so the readers finish.
                let _ = with(&child, |c| c.kill());
            }
            if let Some(w) = writer {
                let _ = w.join();
            }
            let join = |h: Option<std::thread::JoinHandle<Vec<u8>>>| {
                h.map(|h| h.join().unwrap_or_default()).unwrap_or_default()
            };
            let exit = ended.map(exit_of).unwrap_or(ExitJs {
                exit_code: None,
                signal: Some("SIGKILL".into()),
            });
            Ok(OutputJs {
                exit_code: exit.exit_code,
                signal: exit.signal,
                stdout: join(out).into(),
                stderr: join(err).into(),
                timed_out: ended.is_none(),
            })
        })
    }

    /// Takes a piped standard stream (`stdin`, `stdout`, `stderr`) for
    /// streaming, once; whether it was a pipe.
    #[napi]
    pub fn take(&self, which: String) -> Result<bool> {
        match which.as_str() {
            "stdin" => {
                let s = with(&self.child, |c| c.take_stdin())?;
                let piped = s.is_some();
                *self.stdin.lock().unwrap_or_else(|e| e.into_inner()) = s;
                Ok(piped)
            }
            "stdout" => {
                let s = with(&self.child, |c| c.take_stdout())?;
                let piped = s.is_some();
                *self.stdout.lock().unwrap_or_else(|e| e.into_inner()) = s;
                Ok(piped)
            }
            "stderr" => {
                let s = with(&self.child, |c| c.take_stderr())?;
                let piped = s.is_some();
                *self.stderr.lock().unwrap_or_else(|e| e.into_inner()) = s;
                Ok(piped)
            }
            other => Err(type_error(format!("no standard stream {other:?}"))),
        }
    }

    /// Reads at most `size` bytes of a taken `stdout` or `stderr`; `null`
    /// at its end.
    #[napi(ts_return_type = "Promise<Buffer | null>")]
    pub fn read<'env>(&self, env: &'env Env, which: String, size: u32) -> Result<Object<'env>> {
        match which.as_str() {
            "stdout" => {
                let slot = self.stdout.clone();
                blocking(env, move || read_some(&slot, size))
            }
            "stderr" => {
                let slot = self.stderr.clone();
                blocking(env, move || read_some(&slot, size))
            }
            other => Err(type_error(format!("no output stream {other:?}"))),
        }
    }

    /// Writes all of `data` to the taken standard input.
    #[napi(ts_return_type = "Promise<void>")]
    pub fn write<'env>(&self, env: &'env Env, data: Buffer) -> Result<Object<'env>> {
        let slot = self.stdin.clone();
        let data = data.to_vec();
        blocking(env, move || {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_mut() {
                Some(w) => w.write_all(&data).map_err(io_error),
                None => Err(fail("SpawnError", "standard input is closed".into(), None)),
            }
        })
    }

    /// Closes the taken standard input.
    #[napi]
    pub fn end_stdin(&self) {
        drop(self.stdin.lock().unwrap_or_else(|e| e.into_inner()).take());
    }

    /// Takes the run's violation stream, once.
    #[napi]
    pub fn take_violations(&self) -> Result<()> {
        let mut taken = self.stream_taken.lock().unwrap_or_else(|e| e.into_inner());
        if *taken {
            return Err(fail(
                "ProcageError",
                "the run's violation stream was already taken; violations() lists every violation"
                    .into(),
                None,
            ));
        }
        *taken = true;
        let rx = with(&self.child, |c| c.violation_receiver())?.ok_or_else(|| {
            fail(
                "UnsupportedError",
                "the cage does not record violations here (new Cage(policy, { violations: true }); \
                 reporting may be unavailable on this host)"
                    .into(),
                None,
            )
        })?;
        *self.violations.lock().unwrap_or_else(|e| e.into_inner()) = Some((rx, false));
        Ok(())
    }

    /// The next violation of the taken stream, waiting at most `timeoutMs`.
    #[napi(ts_return_type = "Promise<NextJs>")]
    pub fn next_violation<'env>(&self, env: &'env Env, timeout_ms: f64) -> Result<Object<'env>> {
        let slot = self.violations.clone();
        let child = self.child.clone();
        let limit = Duration::from_secs_f64(timeout_ms.max(0.0) / 1000.0);
        blocking(env, move || {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            let Some((rx, completed)) = guard.as_mut() else {
                return Ok(NextJs {
                    violation: None,
                    ended: true,
                });
            };
            let next = common::next_violation(rx, completed, limit, || {
                with(&child, |c| {
                    let exited = matches!(c.try_wait(), Ok(Some(_)));
                    if exited {
                        let _ = c.violations();
                    }
                    exited
                })
                .ok()
            });
            Ok(match next {
                Next::Item(v) => NextJs {
                    violation: Some(violation_js(&v)),
                    ended: false,
                },
                Next::Wait => NextJs {
                    violation: None,
                    ended: false,
                },
                Next::End => {
                    guard.take();
                    NextJs {
                        violation: None,
                        ended: true,
                    }
                }
            })
        })
    }

    /// Stops the violation stream; the run goes on.
    #[napi]
    pub fn close_violations(&self) {
        // A wait in progress holds the slot; it ends within its limit.
        if let Ok(mut guard) = self.violations.try_lock() {
            guard.take();
        }
    }

    /// The controller of the run's terminal, once; `null` unless the
    /// policy gives the run one.
    #[napi]
    pub fn take_pty(&self) -> Result<Option<Pty>> {
        Ok(with(&self.child, |c| c.take_pty())?.map(|pty| Pty {
            device: pty.device().to_string_lossy().into_owned(),
            inner: Arc::new(Mutex::new(Some(Arc::new(pty)))),
        }))
    }

    /// Ends the run: kills the child and every process of the run.
    #[napi]
    pub fn kill(&self) -> Result<()> {
        with(&self.child, |c| c.kill())?.map_err(io_error)
    }

    /// The run's violations, on a thread of its own.
    #[napi(ts_return_type = "Promise<ViolationJs[]>")]
    pub fn violations<'env>(&self, env: &'env Env) -> Result<Object<'env>> {
        let child = self.child.clone();
        blocking(env, move || {
            let record = with(&child, |c| c.violations())?;
            Ok(record.iter().map(violation_js).collect::<Vec<_>>())
        })
    }

    /// The receipt in its JSON form once the child has exited (this ends
    /// the run), else `null`.
    #[napi]
    pub fn receipt_json(&self) -> Result<Option<String>> {
        Ok(with(&self.child, |c| c.receipt())?.map(|r| r.to_json()))
    }

    /// Ends the run and releases the handle.
    #[napi]
    pub fn close(&self) {
        let taken = self.child.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(taken);
    }
}

/// The controller of a run's terminal (procage's `Pty`).
#[napi]
pub struct Pty {
    device: String,
    inner: Slot<Arc<procage::Pty>>,
}

impl Pty {
    fn get(&self) -> Result<Arc<procage::Pty>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| fail("ProcageError", "the terminal is closed".into(), None))
    }
}

#[napi]
impl Pty {
    /// The child's terminal device (`/dev/ttys…`, `/dev/pts/…`).
    #[napi(getter)]
    pub fn device(&self) -> String {
        self.device.clone()
    }

    /// Reads at most `size` bytes of the program's terminal output; `null`
    /// once the run's processes have all exited.
    #[napi(ts_return_type = "Promise<Buffer | null>")]
    pub fn read<'env>(&self, env: &'env Env, size: u32) -> Result<Object<'env>> {
        let pty = self.get()?;
        blocking(env, move || {
            let mut buf = vec![0u8; size.clamp(1, 1 << 20) as usize];
            loop {
                match (&*pty).read(&mut buf) {
                    Ok(0) => return Ok(None),
                    Ok(n) => {
                        buf.truncate(n);
                        return Ok(Some(Buffer::from(buf)));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    // Linux reports the terminal's end as EIO.
                    Err(e) if e.raw_os_error() == Some(5) => return Ok(None),
                    Err(e) => return Err(io_error(e)),
                }
            }
        })
    }

    /// Writes all of `data` as the program's terminal input.
    #[napi(ts_return_type = "Promise<void>")]
    pub fn write<'env>(&self, env: &'env Env, data: Buffer) -> Result<Object<'env>> {
        let pty = self.get()?;
        let data = data.to_vec();
        blocking(env, move || (&*pty).write_all(&data).map_err(io_error))
    }

    /// Sets the terminal's size; the program gets `SIGWINCH`.
    #[napi]
    pub fn resize(&self, rows: u32, cols: u32) -> Result<()> {
        let (rows, cols) = (
            u16::try_from(rows).map_err(|_| type_error(format!("rows {rows} is too large")))?,
            u16::try_from(cols).map_err(|_| type_error(format!("cols {cols} is too large")))?,
        );
        self.get()?.set_size(rows, cols).map_err(io_error)
    }

    /// Closes the controller (once no read is pending); the run's terminal
    /// hangs up.
    #[napi]
    pub fn close(&self) {
        drop(self.inner.lock().unwrap_or_else(|e| e.into_inner()).take());
    }
}

/// A policy change that would allow one denied operation on the next
/// spawn (procage's `Suggestion`).
#[napi]
pub struct Suggestion {
    inner: pp::Suggestion,
}

#[napi]
impl Suggestion {
    /// Whether the change lifts a protection rather than granting a path.
    #[napi(getter)]
    pub fn weakens(&self) -> bool {
        self.inner.weakens()
    }

    /// A new policy: `policy` with exactly this change. Neither `policy`
    /// nor any running child changes.
    #[napi]
    pub fn apply(&self, policy: &Policy) -> Policy {
        Policy {
            inner: self.inner.apply(&policy.inner),
        }
    }

    /// The change as a sentence naming the path and the access.
    #[napi]
    pub fn sentence(&self) -> String {
        self.inner.to_string()
    }
}

/// The fields of a violation `suggest` is given.
#[napi(object)]
pub struct ViolationInJs {
    /// `read`, `write`, `exec`, `connect`, `signal`, `other`.
    pub kind: String,
    /// What it aimed at.
    pub target: Option<String>,
    /// The rule kind's code.
    pub denied_by: String,
    /// The process id.
    pub pid: Option<u32>,
    /// The process name.
    pub process: Option<String>,
    /// The operation.
    pub operation: Option<String>,
}

/// The narrowest change to `policy` that would allow the operation a
/// violation reports.
#[napi]
pub fn suggest(policy: &Policy, violation: ViolationInJs) -> Result<Option<Suggestion>> {
    let v = common::violation_from(
        &violation.kind,
        violation.target,
        &violation.denied_by,
        violation.pid,
        violation.process,
        violation.operation,
    )
    .map_err(type_error)?;
    Ok(procage::suggest(&policy.inner, &v).map(|inner| Suggestion { inner }))
}
