//! The handle methods every OS shares: waiting (with a deadline), the
//! child's pipes, and [`Output`]: a run's streams, exit status, violations
//! and receipt in one value.

use std::io::{self, Read};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::unix::Proc;
use crate::{Cage, Child, Receipt, SpawnError, Violations};

/// What a finished run gave: its exit status, what it wrote to standard
/// output and error, the operations the sandbox denied it and its receipt.
///
/// Made by [`Cage::output`], [`Child::output`] and
/// [`Child::output_timeout`] (and their async twins).
#[derive(Debug)]
#[non_exhaustive]
pub struct Output {
    /// How the child exited (killed, when the run was ended for its
    /// deadline).
    pub status: ExitStatus,
    /// Its standard output, up to the cage's output limit.
    pub stdout: Vec<u8>,
    /// Its standard error, up to the cage's output limit.
    pub stderr: Vec<u8>,
    /// What the sandbox denied the run (see [`crate::violation`]).
    pub violations: Violations,
    /// The run's [receipt](crate::receipt).
    pub receipt: Receipt,
    /// The run reached the deadline of `output_timeout` and was ended.
    pub timed_out: bool,
    /// A stream passed the output limit
    /// ([`CageOptions::with_output_limit`](crate::CageOptions::with_output_limit))
    /// and the rest was dropped, or a stream was still open two seconds
    /// after the run ended.
    pub truncated: bool,
}

impl Output {
    /// Whether the child exited with status 0 and was not ended for its
    /// deadline.
    pub fn success(&self) -> bool {
        self.status.success() && !self.timed_out
    }
}

/// How long the readers may take after the run ended.
const DRAIN: Duration = Duration::from_secs(2);

/// How long ending a run waits for its killed child to be reaped. A child
/// still there after that (stuck in the kernel while it exits) is handed to
/// a reaper thread: ending a run never blocks without a bound.
pub(crate) const REAP: Duration = Duration::from_secs(5);

impl Cage {
    /// Runs `command` in this cage to completion and collects its output,
    /// like [`Command::output`]: standard input is `/dev/null`, standard
    /// output and error are read (up to the cage's output limit each), and
    /// the run ends when the child exits. The output also holds the run's
    /// violations and receipt.
    ///
    /// These three settings replace any the command had. To feed the child
    /// input or keep a stream of your own, [`spawn`](Cage::spawn) it and
    /// call [`Child::output`], which collects only the piped streams.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use procage::{Cage, policy::presets};
    ///
    /// let cage = Cage::new(&presets::minimal())?;
    /// let out = cage.output(&mut std::process::Command::new("/bin/echo").arg("hi"))?;
    /// assert_eq!(out.stdout, b"hi\n");
    /// # Ok(())
    /// # }
    /// ```
    pub fn output(&self, command: &mut Command) -> Result<Output, SpawnError> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.spawn(command)?.output().map_err(SpawnError::Io)
    }
}

impl Child {
    /// The process id of the child, the process this handle waits for.
    ///
    /// It is the program's own, except in a PID namespace (every spawn on
    /// Linux tier T1 but with `Signals::SameUser`): there it is procage's
    /// helper, which exits as the program does and passes on the signals it
    /// can catch. `SIGKILL` to it ends the program too, but `SIGSTOP` stops
    /// only the helper. To inspect or signal the program itself, use
    /// [`program_id`](Child::program_id) and
    /// [`signal_program`](Child::signal_program).
    pub fn id(&self) -> u32 {
        self.std().id()
    }

    /// The process id of the running program, as the host names it, on every
    /// tier: for a debugger, a profiler or `/proc`. `None` once it exited,
    /// or in a PID namespace where the host refuses `pidfd_open`.
    ///
    /// The id can be reused once the program exits; to send a signal, use
    /// [`signal_program`](Child::signal_program).
    pub fn program_id(&mut self) -> Option<u32> {
        self.find_program()
    }

    /// Sends `signal` (`SIGTERM`, `SIGSTOP`, …, by number) to the program
    /// alone: not to its process group, nor ever to another process that was
    /// given its id. Unlike [`kill`](Child::kill) it does not end the run:
    /// other processes of the run go on until the handle is dropped.
    ///
    /// Fails with `ESRCH` once the program exited, `EINVAL` for a number
    /// that is no signal, and [`Unsupported`](io::ErrorKind::Unsupported) in
    /// a PID namespace where the host refuses `pidfd_open`.
    pub fn signal_program(&mut self, signal: i32) -> io::Result<()> {
        self.send_to_program(signal)
    }

    /// Waits for the child to exit and gives its status. Closes the child's
    /// standard input first, if the handle still holds it, as std does. The
    /// run itself ends when the handle is dropped or [`Child::kill`] is
    /// called.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.std_mut().wait()
    }

    /// The child's status if it has exited, without blocking.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.std_mut().try_wait()
    }

    /// Waits at most `limit` for the child to exit: its status, or `None`
    /// when it still runs. Woken by the kernel when the child exits (a
    /// kqueue event on macOS, a pidfd on Linux), not by polling, where the
    /// kernel offers that.
    pub fn wait_timeout(&mut self, limit: Duration) -> io::Result<Option<ExitStatus>> {
        self.wait_for(limit)
    }

    /// [`Child::wait_timeout`] on the process itself, std's or tokio's.
    fn wait_for(&mut self, limit: Duration) -> io::Result<Option<ExitStatus>> {
        let deadline = Instant::now() + limit;
        let mut pause = Duration::from_millis(1);
        loop {
            if let Some(status) = self.inner_mut().try_wait()? {
                return Ok(Some(status));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            match self.exit_notice(left) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => {
                    std::thread::sleep(pause.min(left));
                    pause = (pause * 2).min(Duration::from_millis(50));
                }
            }
        }
    }

    /// Reaps the child the run's end just killed, waiting at most
    /// [`REAP`]: `TimedOut` when it is still there.
    pub(crate) fn reap_killed(&mut self) -> io::Result<()> {
        match self.wait_for(REAP)? {
            Some(_) => Ok(()),
            None => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "the child did not exit within {} seconds of SIGKILL",
                    REAP.as_secs()
                ),
            )),
        }
    }

    /// The child's standard input, once (`None` unless it was piped).
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.std_mut().stdin.take()
    }

    /// The child's standard output, once (`None` unless it was piped).
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.std_mut().stdout.take()
    }

    /// The child's standard error, once (`None` unless it was piped).
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.std_mut().stderr.take()
    }

    /// The std handle of the direct child, for reading its fields. It gives
    /// no `kill` or `wait` that would bypass the run:
    ///
    /// ```compile_fail
    /// # fn f(child: &procage::Child) {
    /// child.as_std().kill(); // needs `&mut`: end the run with `Child::kill`
    /// # }
    /// ```
    pub fn as_std(&self) -> &std::process::Child {
        self.std()
    }

    /// Waits for the child, collecting what it writes to standard output and
    /// error (the streams that were piped), then ends the run and gives the
    /// [`Output`]. Standard input, if piped and not taken, is closed first.
    pub fn output(self) -> io::Result<Output> {
        self.collect(None)
    }

    /// [`Child::output`] with a deadline: a run still going after `limit`
    /// is ended (every process of it killed) and its output says
    /// [`timed_out`](Output::timed_out).
    pub fn output_timeout(self, limit: Duration) -> io::Result<Output> {
        self.collect(Some(limit))
    }

    fn collect(mut self, limit: Option<Duration>) -> io::Result<Output> {
        drop(self.take_stdin());
        let cap = self.output_limit();
        let out = self.take_stdout().map(|s| Reader::start(s, cap));
        let err = self.take_stderr().map(|s| Reader::start(s, cap));
        let timed_out = match limit {
            Some(limit) => self.wait_timeout(limit)?.is_none(),
            None => {
                self.wait()?;
                false
            }
        };
        if timed_out {
            self.kill()?;
        }
        // The receipt ends the run (killing what is left of it), so no
        // process of it holds a pipe open while the readers drain.
        let receipt = self
            .receipt()
            .ok_or_else(|| io::Error::other("the run has no receipt after its child exited"))?;
        let violations = self.violations();
        let status = self
            .try_wait()?
            .ok_or_else(|| io::Error::other("no exit status"))?;
        let (stdout, cut_out) = Reader::finish(out)?;
        let (stderr, cut_err) = Reader::finish(err)?;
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

    fn std(&self) -> &std::process::Child {
        match self.inner() {
            Proc::Std(c) => c,
            #[cfg(feature = "tokio")]
            Proc::Tokio(_) => unreachable!("an async handle is an AsyncChild"),
        }
    }

    fn std_mut(&mut self) -> &mut std::process::Child {
        match self.inner_mut() {
            Proc::Std(c) => c,
            #[cfg(feature = "tokio")]
            Proc::Tokio(_) => unreachable!("an async handle is an AsyncChild"),
        }
    }
}

/// A thread reading one stream: up to the limit is kept, the rest read and
/// dropped, so the child never blocks on a full pipe.
struct Reader {
    kept: Arc<Mutex<(Vec<u8>, bool)>>,
    done: mpsc::Receiver<io::Result<()>>,
}

impl Reader {
    fn start(mut stream: impl Read + Send + 'static, cap: usize) -> Reader {
        let kept = Arc::new(Mutex::new((Vec::new(), false)));
        let (tx, done) = mpsc::channel();
        let shared = kept.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            let result = loop {
                match stream.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        let mut kept = shared.lock().unwrap_or_else(|e| e.into_inner());
                        let room = cap.saturating_sub(kept.0.len());
                        kept.0.extend_from_slice(&buf[..n.min(room)]);
                        kept.1 |= n > room;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => break Err(e),
                }
            };
            let _ = tx.send(result);
        });
        Reader { kept, done }
    }

    /// What was read; `true` when it was cut short (the limit, or a stream
    /// still open [`DRAIN`] after the run ended).
    fn finish(reader: Option<Reader>) -> io::Result<(Vec<u8>, bool)> {
        let Some(reader) = reader else {
            return Ok((Vec::new(), false));
        };
        let open = match reader.done.recv_timeout(DRAIN) {
            Ok(result) => {
                result?;
                false
            }
            Err(_) => true,
        };
        let mut kept = reader.kept.lock().unwrap_or_else(|e| e.into_inner());
        Ok((std::mem::take(&mut kept.0), kept.1 || open))
    }
}
