//! The native module of the `procage` Python package (`procage._native`).
//!
//! A thin layer over the Rust API: policies come only from the presets and
//! the versioned serialised format, every error becomes a typed exception,
//! the interpreter lock is released while procage spawns, waits or reads,
//! and dropping a run ends it. No Python code runs in the child: spawning is
//! procage's own child sequence. Values are converted to plain data by the
//! bindings' shared crate, so Python and Node.js give the same answers.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use procage::policy::path::AbsPath;
use procage::policy::{self as pp, LowerError};
use procage::{CageError, CageOptions, Child, SpawnArgs, Violation};
use procage_bindings::{self as common, Next, Spelling};
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes};

create_exception!(_native, Error, PyException, "Every procage error.");
create_exception!(
    _native,
    PolicyError,
    Error,
    "An invalid policy document, preset or relaxation."
);
create_exception!(
    _native,
    CapabilityGapError,
    Error,
    "The host cannot enforce the policy; `gaps` lists what it cannot."
);
create_exception!(
    _native,
    UnsupportedError,
    Error,
    "The host lacks something procage needs, or a setting cannot apply."
);
create_exception!(
    _native,
    AlreadySandboxedError,
    Error,
    "The calling process is itself sandboxed (macOS)."
);
create_exception!(
    _native,
    GrantError,
    Error,
    "A grant binding is undeclared, reserved or missing."
);
create_exception!(
    _native,
    SpawnError,
    Error,
    "The spawn failed (a path, a descriptor, the child sequence, I/O)."
);

/// `text` (JSON this module wrote) as Python data.
fn from_json<'py>(py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyAny>> {
    py.import("json")?.call_method1("loads", (text,))
}

/// The Rust message, then one line per gap that an option would accept.
fn gap_message(e: &LowerError, found: &[pp::CapabilityGap]) -> String {
    let mut message = e.to_string();
    let mut seen = Vec::new();
    for g in found {
        let options = common::gap_accepts(g, Spelling::Python);
        if !options.is_empty() && !seen.contains(&g.construct) {
            seen.push(g.construct);
            message.push_str(&format!(
                "\n  {}: Cage(..., {}) accepts it",
                g.construct.as_str(),
                options.join(" or ")
            ));
        }
    }
    message
}

fn lower_error(py: Python<'_>, e: &LowerError) -> PyErr {
    match e {
        LowerError::Gaps(found) => {
            match from_json(py, &common::gaps(found, Spelling::Python).to_string()) {
                Ok(list) => CapabilityGapError::new_err((gap_message(e, found), list.unbind())),
                Err(err) => err,
            }
        }
        _ => PolicyError::new_err(e.to_string()),
    }
}

/// `err` with its `hint` attribute: what to do about it, or `None`.
fn hinted(py: Python<'_>, err: PyErr, hint: Option<String>) -> PyErr {
    if let Err(e) = err.value(py).setattr("hint", hint) {
        return e;
    }
    err
}

/// The exception for a cage error, with procage's message and hint.
fn cage_error(py: Python<'_>, e: CageError) -> PyErr {
    let message = e.to_string();
    let err = match &e {
        CageError::Lower(lower) => lower_error(py, lower),
        CageError::Unsupported(_) | CageError::ProxyFeature => UnsupportedError::new_err(message),
        CageError::AlreadySandboxed => AlreadySandboxedError::new_err(message),
        CageError::Grant(_) => GrantError::new_err(message),
        CageError::Path { .. } | CageError::Explain(_) => PolicyError::new_err(message),
        _ => SpawnError::new_err(message),
    };
    hinted(py, err, e.hint())
}

/// The exception for a spawn error, with procage's message and hint.
fn spawn_error(py: Python<'_>, e: procage::SpawnError) -> PyErr {
    let message = e.to_string();
    let err = match &e {
        procage::SpawnError::Gaps(found) => lower_error(py, &LowerError::Gaps(found.clone())),
        procage::SpawnError::Unsupported(_) => UnsupportedError::new_err(message),
        procage::SpawnError::AlreadySandboxed => AlreadySandboxedError::new_err(message),
        procage::SpawnError::Grant(_) => GrantError::new_err(message),
        _ => SpawnError::new_err(message),
    };
    hinted(py, err, e.hint())
}

/// An I/O error of a running child, as `SpawnError`.
fn io_error(py: Python<'_>, e: std::io::Error) -> PyErr {
    spawn_error(py, procage::SpawnError::Io(e))
}

/// `path` as an absolute path; a trailing slash (not the root's) is
/// dropped, so `"/abs/project/"` names the project.
fn abs(path: &std::path::Path, what: &str) -> PyResult<AbsPath> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let end = bytes.iter().rposition(|&b| b != b'/').map_or(1, |i| i + 1);
    AbsPath::new(&bytes[..end])
        .map_err(|e| PolicyError::new_err(format!("{what} {}: {e}", path.display())))
}

/// A policy: from a preset or from the versioned JSON format.
#[pyclass(frozen, module = "procage._native")]
struct Policy {
    inner: pp::Policy,
}

#[pymethods]
impl Policy {
    /// A preset by name (`minimal`, `agent_readonly`, `agent_workspace`,
    /// `build`); every preset but `minimal` needs an absolute `workspace`.
    #[staticmethod]
    #[pyo3(signature = (name, workspace=None))]
    fn preset(name: &str, workspace: Option<PathBuf>) -> PyResult<Policy> {
        use pp::presets;
        let root = || -> PyResult<AbsPath> {
            let path = workspace
                .as_deref()
                .ok_or_else(|| PolicyError::new_err(format!("preset {name} needs a workspace")))?;
            abs(path, "workspace")
        };
        let inner = match name {
            "minimal" => presets::minimal(),
            "agent_readonly" => presets::agent_readonly(&root()?),
            "agent_workspace" => presets::agent_workspace(&root()?),
            "build" => presets::build(&root()?),
            _ => return Err(PolicyError::new_err(format!("no preset {name}"))),
        };
        Ok(Policy { inner })
    }

    /// A policy from the versioned JSON format (unknown fields are refused).
    #[staticmethod]
    fn from_json(text: &str) -> PyResult<Policy> {
        serde_json::from_str(text)
            .map(|inner| Policy { inner })
            .map_err(|e| PolicyError::new_err(e.to_string()))
    }

    /// The policy in the versioned JSON format.
    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.inner).map_err(|e| PolicyError::new_err(e.to_string()))
    }

    /// The policy's `workdir`, where its runs start unless `cwd` says
    /// otherwise (a preset's workspace), else `None`.
    #[getter]
    fn workspace(&self) -> Option<PathBuf> {
        self.inner
            .workdir
            .as_ref()
            .map(|p| PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes())))
    }

    /// The approximations the policy accepts, by construct name (presets
    /// accept `grant-tmpdir`); a `Cage` also accepts what its options name.
    #[getter]
    fn accept(&self) -> Vec<String> {
        self.inner
            .accept
            .iter()
            .map(|c| c.as_str().to_string())
            .collect()
    }

    /// Whether the policy's runs get a terminal of their own.
    #[getter]
    fn new_pty(&self) -> bool {
        common::has_new_pty(&self.inner)
    }

    /// This policy with its network through the run's proxy to `hosts`
    /// only; only a policy whose network is off takes an allowlist.
    fn with_proxy(&self, hosts: Vec<String>) -> PyResult<Policy> {
        common::with_proxy(&self.inner, &hosts)
            .map(|inner| Policy { inner })
            .map_err(PolicyError::new_err)
    }

    /// This policy with a terminal of the run's own; only a policy without
    /// a terminal takes it.
    fn with_new_pty(&self) -> PyResult<Policy> {
        common::with_new_pty(&self.inner)
            .map(|inner| Policy { inner })
            .map_err(PolicyError::new_err)
    }

    /// What `other`'s plans allow or deny that this policy's do not, on
    /// `targets` (`"macos"`, `"linux-t1"`, `"linux-t2"`; this host's by
    /// default): `{"entries": [...], "settings": [...]}`. The plans are
    /// lowered as a cage with `accept_spawn_snapshot` and `allow` would
    /// lower them.
    #[pyo3(signature = (other, targets=None, *, accept_spawn_snapshot=false, allow=Vec::new()))]
    fn diff<'py>(
        &self,
        py: Python<'py>,
        other: &Policy,
        targets: Option<Vec<String>>,
        accept_spawn_snapshot: bool,
        allow: Vec<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let targets = common::targets(targets.as_deref()).map_err(PyValueError::new_err)?;
        let lower =
            common::lower_options(accept_spawn_snapshot, &allow).map_err(PolicyError::new_err)?;
        let value = py
            .detach(|| common::policy_diff(&self.inner, &other.inner, &targets, &lower))
            .map_err(|e| lower_error(py, &e))?;
        from_json(py, &value.to_string())
    }

    fn __repr__(&self) -> String {
        format!(
            "Policy(base={:?}, rules={})",
            self.inner.base,
            self.inner.fs.len()
        )
    }
}

/// One stdio setting: `"pipe"`, `"null"` or `"inherit"`; `None` is
/// `default`.
fn stdio(mode: Option<&str>, which: &str, default: fn() -> Stdio) -> PyResult<Stdio> {
    match mode {
        None => Ok(default()),
        Some("pipe") => Ok(Stdio::piped()),
        Some("null") => Ok(Stdio::null()),
        Some("inherit") => Ok(Stdio::inherit()),
        Some(other) => Err(PyValueError::new_err(format!(
            "{which} must be \"pipe\", \"null\" or \"inherit\", not {other:?}"
        ))),
    }
}

/// The spawn arguments that bind `grants`.
fn bound(grants: Option<BTreeMap<String, PathBuf>>) -> SpawnArgs<'static> {
    let mut args = SpawnArgs::new();
    for (name, path) in grants.unwrap_or_default() {
        args = args.grant(&name, path);
    }
    args
}

/// One flow the proxy's allowlist does not allow, as a decider sees it.
#[pyclass(frozen, get_all, module = "procage._native")]
struct Flow {
    /// The canonical bare host: `registry.npmjs.org`, `192.0.2.1`,
    /// `2001:db8::1`.
    host: String,
    /// The port.
    port: u16,
    /// `http`, `socks5` or `transparent`.
    protocol: String,
    /// The run (`Run.pid`).
    run: u32,
}

#[pymethods]
impl Flow {
    fn __repr__(&self) -> String {
        format!(
            "Flow(host={:?}, port={}, protocol={:?}, run={})",
            self.host, self.port, self.protocol, self.run
        )
    }
}

/// Calls at most this many decisions at once; more fail at once.
const MAX_PENDING_DECISIONS: usize = 64;

/// A Python callable as the proxy's decider. Each decision runs the
/// callable on a thread of its own, under the interpreter lock, and the
/// proxy thread waits for it at most `timeout`: a callable that hangs (or
/// an interpreter that is finalizing) holds only that thread, and the flow
/// is denied when the time is up.
struct PyDecider {
    callable: Arc<Py<PyAny>>,
    timeout: Duration,
    pending: Arc<AtomicUsize>,
}

impl std::panic::RefUnwindSafe for PyDecider {}
impl std::panic::UnwindSafe for PyDecider {}

impl procage::proxy::Decide for PyDecider {
    fn decide(&self, flow: &procage::proxy::Flow) -> Result<bool, String> {
        if self.pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_DECISIONS {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return Err("too many pending decisions".into());
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let (callable, pending) = (self.callable.clone(), self.pending.clone());
        let flow = Flow {
            host: flow.host.clone(),
            port: flow.port,
            protocol: flow.protocol.to_string(),
            run: flow.run,
        };
        let spawned = std::thread::Builder::new()
            .name("procage-decide".into())
            .spawn(move || {
                let answer = Python::attach(|py| -> Result<bool, String> {
                    let described = |e: PyErr| {
                        let kind = e
                            .get_type(py)
                            .name()
                            .map_or_else(|_| "exception".into(), |n| n.to_string());
                        format!("the decider raised {kind}: {}", e.value(py))
                    };
                    let value = callable.call1(py, (flow,)).map_err(described)?;
                    // Only `True` allows.
                    Ok(value.bind(py).cast::<PyBool>().is_ok_and(|b| b.is_true()))
                });
                pending.fetch_sub(1, Ordering::AcqRel);
                let _ = tx.send(answer);
            });
        if spawned.is_err() {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return Err("could not start the decider".into());
        }
        match rx.recv_timeout(self.timeout) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(format!(
                "the decider did not answer within {:.1} s",
                self.timeout.as_secs_f64()
            )),
            Err(RecvTimeoutError::Disconnected) => {
                Err("the decider ended without an answer".into())
            }
        }
    }
}

/// A prepared policy: spawn any number of runs from it, from any thread.
#[pyclass(frozen, module = "procage._native")]
struct Cage {
    inner: procage::Cage,
    relaxed: Vec<String>,
    new_pty: bool,
}

#[pymethods]
impl Cage {
    #[new]
    #[pyo3(signature = (policy, *, violations=false, relax=Vec::new(), accept_spawn_snapshot=false, allow=Vec::new(), policy_in_receipt=false, cgroup=None, profile_cache=None, decide=None, decide_timeout=30.0, decide_local=false))]
    #[allow(clippy::too_many_arguments, reason = "the keyword arguments of Cage()")]
    fn new(
        py: Python<'_>,
        policy: &Policy,
        violations: bool,
        relax: Vec<String>,
        accept_spawn_snapshot: bool,
        allow: Vec<String>,
        policy_in_receipt: bool,
        cgroup: Option<std::path::PathBuf>,
        profile_cache: Option<std::path::PathBuf>,
        decide: Option<Py<PyAny>>,
        decide_timeout: f64,
        decide_local: bool,
    ) -> PyResult<Cage> {
        let lower =
            common::lower_options(accept_spawn_snapshot, &allow).map_err(PolicyError::new_err)?;
        let mut options =
            common::with_cgroup(CageOptions::default().with_lower(lower), cgroup.as_deref());
        if violations {
            options = options.with_violations();
        }
        if let Some(dir) = profile_cache {
            options = options.with_profile_cache(dir);
        }
        if policy_in_receipt {
            options = options.with_policy_in_receipt();
        }
        if let Some(decide) = decide {
            if !decide.bind(py).is_callable() {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "decide must be a callable taking a Flow and returning a bool",
                ));
            }
            let timeout = Duration::try_from_secs_f64(decide_timeout)
                .ok()
                .filter(|t| !t.is_zero())
                .ok_or_else(|| {
                    PyValueError::new_err("decide_timeout must be a positive number of seconds")
                })?;
            options = options.with_proxy_decider(PyDecider {
                callable: Arc::new(decide),
                timeout,
                pending: Arc::new(AtomicUsize::new(0)),
            });
        }
        if decide_local {
            options = options.with_local_decisions();
        }
        let new_pty = common::has_new_pty(&policy.inner);
        let policy = &policy.inner;
        if relax.is_empty() {
            let inner = py
                .detach(|| procage::Cage::with_options(policy, &options))
                .map_err(|e| cage_error(py, e))?;
            return Ok(Cage {
                inner,
                relaxed: Vec::new(),
                new_pty,
            });
        }
        let named = common::relax(&relax).map_err(PolicyError::new_err)?;
        let (inner, taken) = py
            .detach(|| procage::Cage::fit(policy, &options, &named))
            .map_err(|e| cage_error(py, e))?;
        Ok(Cage {
            inner,
            relaxed: taken.iter().map(ToString::to_string).collect(),
            new_pty,
        })
    }

    /// The relaxations `relax` applied, as sentences.
    #[getter]
    fn relaxed(&self) -> Vec<String> {
        self.relaxed.clone()
    }

    /// Whether this cage's runs get a terminal of their own.
    #[getter]
    fn new_pty(&self) -> bool {
        self.new_pty
    }

    /// Why a child of this cage may or may not perform `op` (`read`,
    /// `write`, `exec`) on `path` as the file is now, with `grants` bound,
    /// as JSON.
    #[pyo3(signature = (op, path, grants=None))]
    fn explain_json(
        &self,
        py: Python<'_>,
        op: &str,
        path: PathBuf,
        grants: Option<BTreeMap<String, PathBuf>>,
    ) -> PyResult<String> {
        let op = common::op(op).map_err(PyValueError::new_err)?;
        let args = bound(grants);
        py.detach(|| self.inner.explain_with(op, &path, &args))
            .map(|a| common::answer(&a).to_string())
            .map_err(|e| cage_error(py, e))
    }

    /// Spawns `args` in this cage, in `cwd` or else the policy's `workdir`.
    /// Only the variables in `env` are set explicitly; the policy decides
    /// which of the caller's reach the child.
    #[pyo3(signature = (args, *, cwd=None, env=None, grants=None, stdin=None, stdout=None, stderr=None))]
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &self,
        py: Python<'_>,
        args: Vec<String>,
        cwd: Option<PathBuf>,
        env: Option<BTreeMap<String, String>>,
        grants: Option<BTreeMap<String, PathBuf>>,
        stdin: Option<&str>,
        stdout: Option<&str>,
        stderr: Option<&str>,
    ) -> PyResult<Run> {
        let (program, rest) = args
            .split_first()
            .ok_or_else(|| PyValueError::new_err("args is empty"))?;
        let mut cmd = Command::new(program);
        cmd.args(rest);
        if self.new_pty {
            // The run's standard streams are its terminal.
            if let Some((which, _)) = [("stdin", stdin), ("stdout", stdout), ("stderr", stderr)]
                .into_iter()
                .find(|(_, mode)| mode.is_some())
            {
                return Err(PyValueError::new_err(format!(
                    "{which} cannot be set: the policy gives the run a terminal of its own, which is its standard streams (Run.pty)"
                )));
            }
        } else {
            cmd.stdin(stdio(stdin, "stdin", Stdio::null)?)
                .stdout(stdio(stdout, "stdout", Stdio::piped)?)
                .stderr(stdio(stderr, "stderr", Stdio::piped)?);
        }
        // Without `cwd` the run starts in the policy's `workdir`.
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in env.unwrap_or_default() {
            cmd.env(k, v);
        }
        let args = bound(grants);
        let cage = &self.inner;
        let child = py
            .detach(move || cage.spawn_with(&mut cmd, &args))
            .map_err(|e| spawn_error(py, e))?;
        Ok(Run {
            pid: child.id(),
            child: Mutex::new(Some(child)),
            stream_taken: Mutex::new(false),
        })
    }
}

/// A running caged command. Dropping it ends the run: every process of it
/// is killed.
#[pyclass(frozen, module = "procage._native")]
struct Run {
    pid: u32,
    child: Mutex<Option<Child>>,
    stream_taken: Mutex<bool>,
}

impl Run {
    fn with<T>(&self, f: impl FnOnce(&mut Child) -> T) -> PyResult<T> {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            Some(child) => Ok(f(child)),
            None => Err(Error::new_err("the run is closed")),
        }
    }

    /// Polls until the child exits or `timeout` passes; the lock on the
    /// handle is held only per poll, so `kill` gets through.
    fn wait_for(&self, timeout: Option<f64>) -> PyResult<Option<i32>> {
        let start = Instant::now();
        loop {
            let status = self.with(|c| c.try_wait())?;
            match status {
                Ok(Some(status)) => return Ok(Some(code(status))),
                Ok(None) => {}
                Err(e) => return Err(Python::attach(|py| io_error(py, e))),
            }
            if timeout.is_some_and(|t| start.elapsed() >= Duration::from_secs_f64(t)) {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// The exit code, or minus the signal number, as Python's subprocess does.
fn code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(0))
}

/// Standard output and error read by `communicate`.
type Streams<'py> = (Option<Bound<'py, PyBytes>>, Option<Bound<'py, PyBytes>>);

fn read_all(mut r: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = r.read_to_end(&mut out);
    out
}

#[pymethods]
impl Run {
    #[getter]
    fn pid(&self) -> u32 {
        self.pid
    }

    /// The exit code once the child has exited, else `None`.
    fn poll(&self, py: Python<'_>) -> PyResult<Option<i32>> {
        match self.with(|c| c.try_wait())? {
            Ok(status) => Ok(status.map(code)),
            Err(e) => Err(io_error(py, e)),
        }
    }

    /// Waits for the child's exit; `TimeoutError` after `timeout` seconds.
    #[pyo3(signature = (timeout=None))]
    fn wait(&self, py: Python<'_>, timeout: Option<f64>) -> PyResult<i32> {
        py.detach(|| self.wait_for(timeout))?.ok_or_else(|| {
            PyTimeoutError::new_err(format!("the run did not end within {timeout:?} s"))
        })
    }

    /// Ends the run: kills the child and every process of the run.
    fn kill(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| self.with(|c| c.kill()))?
            .map_err(|e| io_error(py, e))
    }

    /// Writes `input` to standard input (then closes it), reads standard
    /// output and error to the end and waits; `(stdout, stderr)` as bytes
    /// (`None` for a stream that is not a pipe).
    #[pyo3(signature = (input=None, timeout=None))]
    fn communicate<'py>(
        &self,
        py: Python<'py>,
        input: Option<Vec<u8>>,
        timeout: Option<f64>,
    ) -> PyResult<Streams<'py>> {
        let (stdin, stdout, stderr) =
            self.with(|c| (c.take_stdin(), c.take_stdout(), c.take_stderr()))?;
        let (out, err, ended) = py.detach(|| {
            let writer = stdin.map(|mut w| {
                std::thread::spawn(move || {
                    if let Some(data) = input {
                        let _ = w.write_all(&data);
                    }
                })
            });
            let out = stdout.map(|r| std::thread::spawn(move || read_all(r)));
            let err = stderr.map(|r| std::thread::spawn(move || read_all(r)));
            let ended = self.wait_for(timeout);
            if let Some(w) = writer {
                let _ = w.join();
            }
            let join = |h: Option<std::thread::JoinHandle<Vec<u8>>>| {
                h.map(|h| h.join().unwrap_or_default())
            };
            match ended {
                Ok(Some(_)) => (join(out), join(err), ended),
                // Readers of a run still going are left to finish with it.
                _ => (None, None, ended),
            }
        });
        match ended? {
            Some(_) => Ok((
                out.map(|b| PyBytes::new(py, &b)),
                err.map(|b| PyBytes::new(py, &b)),
            )),
            None => Err(PyTimeoutError::new_err(format!(
                "the run did not end within {timeout:?} s"
            ))),
        }
    }

    /// The descriptor of a piped standard stream (`stdin`, `stdout`,
    /// `stderr`), handed over once: the caller owns and closes it. `None`
    /// when the stream is not a pipe or was taken.
    fn take_fd(&self, which: &str) -> PyResult<Option<i32>> {
        let fd: Option<OwnedFd> = match which {
            "stdin" => self.with(|c| c.take_stdin().map(OwnedFd::from))?,
            "stdout" => self.with(|c| c.take_stdout().map(OwnedFd::from))?,
            "stderr" => self.with(|c| c.take_stderr().map(OwnedFd::from))?,
            other => {
                return Err(PyValueError::new_err(format!(
                    "no standard stream {other:?}"
                )));
            }
        };
        Ok(fd.map(IntoRawFd::into_raw_fd))
    }

    /// The controller of the run's terminal, once; `None` unless the
    /// policy gives the run one.
    fn take_pty(&self) -> PyResult<Option<Pty>> {
        Ok(self.with(|c| c.take_pty())?.map(|pty| Pty {
            device: pty.device().to_path_buf(),
            fd: pty.as_raw_fd(),
            inner: Mutex::new(Some(pty)),
        }))
    }

    /// The run's violations as they arrive, once.
    fn violation_stream(slf: Bound<'_, Self>) -> PyResult<ViolationStream> {
        let run = slf.get();
        {
            let mut taken = run.stream_taken.lock().unwrap_or_else(|e| e.into_inner());
            if *taken {
                return Err(Error::new_err(
                    "the run's violation stream was already taken; violations() lists every violation",
                ));
            }
            *taken = true;
        }
        let receiver = run.with(|c| c.violation_receiver())?.ok_or_else(|| {
            UnsupportedError::new_err(
                "the cage does not record violations here (Cage(..., violations=True); \
                 reporting may be unavailable on this host)",
            )
        })?;
        Ok(ViolationStream {
            run: slf.unbind(),
            receiver: Mutex::new(Some(receiver)),
            exited: Mutex::new(false),
        })
    }

    /// The run's violations as JSON: a list of objects with `pid`,
    /// `process`, `operation`, `kind`, `target`, `denied_by`, `repeats` and
    /// `message`. Empty unless the cage reports violations.
    fn violations_json(&self, py: Python<'_>) -> PyResult<String> {
        let record = py.detach(|| self.with(|c| c.violations()))?;
        Ok(
            serde_json::Value::Array(record.iter().map(common::violation_json).collect())
                .to_string(),
        )
    }

    /// The run's receipt in its JSON form once the child has exited (this
    /// ends the run), else `None`.
    fn receipt_json(&self, py: Python<'_>) -> PyResult<Option<String>> {
        Ok(py
            .detach(|| self.with(|c| c.receipt()))?
            .map(|r| r.to_json()))
    }

    /// Ends the run and releases the handle.
    fn close(&self, py: Python<'_>) {
        let taken = self.child.lock().unwrap_or_else(|e| e.into_inner()).take();
        py.detach(|| drop(taken));
    }
}

/// A run's violations as they arrive (procage's live receiver). It ends
/// once the child has exited and the run's record is complete.
#[pyclass(frozen, module = "procage._native")]
struct ViolationStream {
    run: Py<Run>,
    receiver: Mutex<Option<Receiver<Violation>>>,
    exited: Mutex<bool>,
}

impl ViolationStream {
    fn next_within(&self, limit: Duration) -> Next {
        let guard = self.receiver.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rx) = guard.as_ref() else {
            return Next::End;
        };
        let mut completed = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        let run = self.run.get();
        common::next_violation(rx, &mut completed, limit, || {
            run.with(|c| {
                let exited = matches!(c.try_wait(), Ok(Some(_)));
                if exited {
                    let _ = c.violations();
                }
                exited
            })
            .ok()
        })
    }
}

#[pymethods]
impl ViolationStream {
    /// The next violation as JSON, waiting at most `timeout` seconds:
    /// `(json, False)`, `(None, False)` when none came in time, or
    /// `(None, True)` at the end.
    fn next(&self, py: Python<'_>, timeout: f64) -> (Option<String>, bool) {
        let limit = Duration::from_secs_f64(timeout.max(0.0));
        match py.detach(|| self.next_within(limit)) {
            Next::Item(v) => (Some(common::violation_json(&v).to_string()), false),
            Next::Wait => (None, false),
            Next::End => {
                self.receiver
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                (None, true)
            }
        }
    }

    /// Stops the stream; later calls end at once.
    fn close(&self) {
        self.receiver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

/// The controller of a run's terminal (procage's `Pty`).
#[pyclass(frozen, module = "procage._native")]
struct Pty {
    device: PathBuf,
    fd: i32,
    inner: Mutex<Option<procage::Pty>>,
}

#[pymethods]
impl Pty {
    /// The descriptor, owned by this object until `close`.
    fn fileno(&self) -> PyResult<i32> {
        match self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            Some(_) => Ok(self.fd),
            None => Err(PyValueError::new_err("the terminal is closed")),
        }
    }

    /// The child's terminal device (`/dev/ttys…`, `/dev/pts/…`).
    #[getter]
    fn device(&self) -> PathBuf {
        self.device.clone()
    }

    /// Sets the terminal's size; the child's foreground group gets
    /// `SIGWINCH`.
    fn resize(&self, py: Python<'_>, rows: u16, cols: u16) -> PyResult<()> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pty = guard
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("the terminal is closed"))?;
        pty.set_size(rows, cols).map_err(|e| io_error(py, e))
    }

    /// Closes the controller; the child's session gets `SIGHUP`.
    fn close(&self) {
        drop(self.inner.lock().unwrap_or_else(|e| e.into_inner()).take());
    }
}

/// A policy change that would allow one denied operation on the next
/// spawn (procage's `Suggestion`).
#[pyclass(frozen, module = "procage._native")]
struct Suggestion {
    inner: pp::Suggestion,
}

#[pymethods]
impl Suggestion {
    /// Whether the change lifts a protection rather than granting a path.
    #[getter]
    fn weakens(&self) -> bool {
        self.inner.weakens()
    }

    /// A new policy: `policy` with exactly this change. Neither `policy`
    /// nor any running child changes.
    fn apply(&self, policy: &Policy) -> Policy {
        Policy {
            inner: self.inner.apply(&policy.inner),
        }
    }

    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    fn __repr__(&self) -> String {
        format!(
            "Suggestion({:?}, weakens={})",
            self.inner.to_string(),
            self.inner.weakens()
        )
    }
}

/// The narrowest change to `policy` that would allow the operation a
/// violation reports, from its fields.
#[pyfunction]
#[pyo3(signature = (policy, kind, target, denied_by, pid=None, process=None, operation=None))]
fn suggest(
    policy: &Policy,
    kind: &str,
    target: Option<String>,
    denied_by: &str,
    pid: Option<u32>,
    process: Option<String>,
    operation: Option<String>,
) -> PyResult<Option<Suggestion>> {
    let violation = common::violation_from(kind, target, denied_by, pid, process, operation)
        .map_err(PyValueError::new_err)?;
    Ok(procage::suggest(&policy.inner, &violation).map(|inner| Suggestion { inner }))
}

#[pymodule(gil_used = false)]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<Policy>()?;
    m.add_class::<Cage>()?;
    m.add_class::<Flow>()?;
    m.add_class::<Run>()?;
    m.add_class::<ViolationStream>()?;
    m.add_class::<Pty>()?;
    m.add_class::<Suggestion>()?;
    m.add_function(wrap_pyfunction!(suggest, m)?)?;
    m.add("Error", py.get_type::<Error>())?;
    m.add("PolicyError", py.get_type::<PolicyError>())?;
    m.add("CapabilityGapError", py.get_type::<CapabilityGapError>())?;
    m.add("UnsupportedError", py.get_type::<UnsupportedError>())?;
    m.add(
        "AlreadySandboxedError",
        py.get_type::<AlreadySandboxedError>(),
    )?;
    m.add("GrantError", py.get_type::<GrantError>())?;
    m.add("SpawnError", py.get_type::<SpawnError>())?;
    Ok(())
}
