//! Spawning on a tokio runtime (feature `tokio`): the std path's child
//! sequence and run handling, with an awaitable child and a violation
//! stream.

use std::io;
use std::path::Path;
use std::process::ExitStatus;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use crate::unix::Proc;
use crate::{
    Audit, Cage, Child, Output, Receipt, SpawnArgs, SpawnError, Violation, ViolationStream,
    Violations,
};

impl Cage {
    /// Spawns `command` in this cage on the current tokio runtime:
    /// [`Cage::spawn`] for async code.
    ///
    /// The checks, the child sequence and the errors are the std path's: the
    /// sequence is installed on the command's std half and tokio spawns it.
    /// Fails with [`SpawnError::NoRuntime`] before forking when no tokio
    /// runtime runs on the calling thread. The runtime needs its I/O driver
    /// (`enable_io`), as every tokio child process does.
    pub fn spawn_async(
        &self,
        command: &mut tokio::process::Command,
    ) -> Result<AsyncChild, SpawnError> {
        self.spawn_async_with(command, &SpawnArgs::new())
    }

    /// [`Cage::spawn_async`] with `args`: grants bound and descriptors
    /// handed to the child for this spawn.
    pub fn spawn_async_with(
        &self,
        command: &mut tokio::process::Command,
        args: &SpawnArgs<'_>,
    ) -> Result<AsyncChild, SpawnError> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(SpawnError::NoRuntime);
        }
        let launch = self.launch(command.as_std_mut(), args)?;
        // On Linux, forked on a thread of the run's own: the parent-death
        // signal belongs to the thread that forks.
        #[cfg(target_os = "linux")]
        let spawned = crate::backend::spawner::spawn_tokio(command);
        #[cfg(not(target_os = "linux"))]
        let spawned = command.spawn();
        launch.release(command.as_std_mut());
        match spawned {
            Ok(inner) => Ok(AsyncChild(
                self.adopt(launch, Proc::Tokio(std::panic::AssertUnwindSafe(inner))),
            )),
            Err(e) => Err(launch.abandon(e)),
        }
    }
}

/// A running caged child on a tokio runtime (feature `tokio`): [`Child`]
/// for async code.
///
/// The run ends when the handle is dropped or [`AsyncChild::kill`] is
/// awaited, not when the child exits by itself, and ending it kills every
/// process of the run. Dropping it works inside and outside a runtime.
#[derive(Debug)]
pub struct AsyncChild(Child);

impl AsyncChild {
    /// The child's process id, as [`Child::id`] (`None` once it was waited
    /// for).
    pub fn id(&self) -> Option<u32> {
        self.tokio().id()
    }

    /// The running program's process id, as [`Child::program_id`].
    pub fn program_id(&mut self) -> Option<u32> {
        self.0.program_id()
    }

    /// Sends a signal to the program alone, as [`Child::signal_program`].
    pub fn signal_program(&mut self, signal: i32) -> io::Result<()> {
        self.0.signal_program(signal)
    }

    /// Waits for the child to exit, as [`Child::wait`].
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.tokio_mut().wait().await
    }

    /// The child's status if it has exited, without blocking.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.tokio_mut().try_wait()
    }

    /// Waits at most `limit` for the child to exit: its status, or `None`
    /// when it still runs.
    pub async fn wait_timeout(&mut self, limit: Duration) -> io::Result<Option<ExitStatus>> {
        match tokio::time::timeout(limit, self.tokio_mut().wait()).await {
            Ok(status) => status.map(Some),
            Err(_) => Ok(None),
        }
    }

    /// The child's standard input, once (`None` unless it was piped).
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.tokio_mut().stdin.take()
    }

    /// The child's standard output, once (`None` unless it was piped).
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.tokio_mut().stdout.take()
    }

    /// The child's standard error, once (`None` unless it was piped).
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.tokio_mut().stderr.take()
    }

    /// Ends the run, as [`Child::kill`] does, awaiting the child's exit.
    /// The last step (the marker search and the record's fence on macOS)
    /// runs on the calling task and takes milliseconds.
    pub async fn kill(&mut self) -> io::Result<()> {
        self.0.signal()?;
        let waited = self.tokio_mut().wait().await.map(drop);
        self.0.end(waited)
    }

    /// [`Child::output`] for async code.
    pub async fn output(self) -> io::Result<Output> {
        self.collect(None).await
    }

    /// [`Child::output_timeout`] for async code.
    pub async fn output_timeout(self, limit: Duration) -> io::Result<Output> {
        self.collect(Some(limit)).await
    }

    async fn collect(mut self, limit: Option<Duration>) -> io::Result<Output> {
        drop(self.take_stdin());
        let cap = self.0.output_limit();
        let out = tokio::spawn(read(self.take_stdout(), cap));
        let err = tokio::spawn(read(self.take_stderr(), cap));
        let timed_out = match limit {
            Some(limit) => self.wait_timeout(limit).await?.is_none(),
            None => {
                self.wait().await?;
                false
            }
        };
        // Ends the run, so no process of it holds a pipe open.
        self.kill().await?;
        let (stdout, cut_out) = finish(out).await;
        let (stderr, cut_err) = finish(err).await;
        let receipt = self
            .receipt()
            .ok_or_else(|| io::Error::other("the run has no receipt after its child exited"))?;
        let violations = self.violations();
        let status = self
            .try_wait()?
            .ok_or_else(|| io::Error::other("no exit status"))?;
        Ok(Output {
            status,
            stdout,
            stderr,
            violations,
            receipt,
            timed_out,
            truncated: cut_out || cut_err,
        })
    }

    /// The run's [audits](crate::audit), as [`Child::audit`].
    pub fn audit(&mut self) -> Option<Audit> {
        self.0.audit()
    }

    /// The run's [receipt](crate::Receipt), as [`Child::receipt`]: `None`
    /// until the child has exited (awaited, or seen by `try_wait`).
    pub fn receipt(&mut self) -> Option<Receipt> {
        self.0.receipt()
    }

    /// The operations the sandbox denied this run so far, as
    /// [`Child::violations`].
    pub fn violations(&mut self) -> Violations {
        self.0.violations()
    }

    /// The run's violations as they arrive, once, as an async stream that
    /// ends when the record is complete or the run ends; `None` when
    /// reporting is off or unavailable, or when this or
    /// [`AsyncChild::violation_receiver`] was called before.
    pub fn violation_stream(&mut self) -> Option<ViolationStream> {
        self.0.violation_stream()
    }

    /// The run's violations on a std channel, once, as
    /// [`Child::violation_receiver`].
    pub fn violation_receiver(&mut self) -> Option<std::sync::mpsc::Receiver<Violation>> {
        self.0.violation_receiver()
    }

    /// Gives up lifetime control, as [`Child::detach`]; the tokio child
    /// then follows its own `kill_on_drop` setting.
    pub fn detach(self) -> tokio::process::Child {
        match self.0.release() {
            Proc::Tokio(c) => c.0,
            Proc::Std(_) => unreachable!("an async handle holds a tokio child"),
        }
    }

    /// The controller side of the run's new terminal (`Tty::NewPty`), once;
    /// see [`Child::take_pty`].
    pub fn take_pty(&mut self) -> Option<crate::Pty> {
        self.0.take_pty()
    }

    /// Environment names the passthrough denylist dropped for this spawn.
    pub fn dropped_env(&self) -> &[String] {
        self.0.dropped_env()
    }

    /// The run's private temporary directory (`TMPDIR`), when the policy
    /// declares the `tmpdir` grant.
    pub fn tmpdir(&self) -> Option<&Path> {
        self.0.tmpdir()
    }

    /// The tokio handle of the direct child, for reading its fields.
    pub fn as_std(&self) -> &tokio::process::Child {
        self.tokio()
    }

    fn tokio(&self) -> &tokio::process::Child {
        match self.0.inner() {
            Proc::Tokio(c) => &c.0,
            Proc::Std(_) => unreachable!("an async handle holds a tokio child"),
        }
    }

    fn tokio_mut(&mut self) -> &mut tokio::process::Child {
        match self.0.inner_mut() {
            Proc::Tokio(c) => &mut c.0,
            Proc::Std(_) => unreachable!("an async handle holds a tokio child"),
        }
    }
}

/// Reads `stream` to its end, keeping at most `cap` bytes; `true` when more
/// came.
async fn read(stream: Option<impl tokio::io::AsyncRead + Unpin>, cap: usize) -> (Vec<u8>, bool) {
    let Some(mut stream) = stream else {
        return (Vec::new(), false);
    };
    let mut kept = Vec::new();
    let mut cut = false;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return (kept, cut),
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
                cut |= n > room;
            }
        }
    }
}

/// What a reader task read; cut short when the stream was still open two
/// seconds after the run ended.
async fn finish(task: tokio::task::JoinHandle<(Vec<u8>, bool)>) -> (Vec<u8>, bool) {
    let abort = task.abort_handle();
    match tokio::time::timeout(Duration::from_secs(2), task).await {
        Ok(Ok(read)) => read,
        Ok(Err(_)) => (Vec::new(), true),
        Err(_) => {
            abort.abort();
            (Vec::new(), true)
        }
    }
}
