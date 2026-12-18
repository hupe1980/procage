//! The command's only `unsafe` code (constitution IV, 2.5.0): catching
//! `SIGINT`, `SIGTERM` and `SIGHUP` in its own process, and sending a signal
//! to a run's process group. Nothing here runs between `fork` and `exec` on
//! purpose: the library spawns the child. A caught signal's handler is reset
//! to the default by `exec`, and no signal is blocked, so the caged command
//! starts with the dispositions and mask it would have without procage
//! (blocking them instead would leak the mask into the command: tried and
//! measured, research R4).
#![allow(unsafe_code)]

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::Sender;

/// The signals passed on to a run.
pub const FORWARDED: [i32; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// The write end of the signal pipe, for the handler.
static PIPE: AtomicI32 = AtomicI32::new(-1);

/// The handler: one byte, the signal's number, into the pipe. `write` is
/// async-signal-safe; the atomic load is lock-free.
extern "C" fn on_signal(sig: libc::c_int) {
    let fd = PIPE.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = sig as u8;
        // SAFETY: `fd` is the pipe's write end, open for the life of the
        // process (never closed); `byte` is a valid one-byte buffer.
        unsafe {
            libc::write(fd, (&byte as *const u8).cast(), 1);
        }
    }
}

/// Catches the forwarded signals from now on and sends each to `tx`, from
/// a thread that reads the handler's pipe. Call once, before the spawn.
pub fn catch(tx: Sender<i32>) -> io::Result<()> {
    let (mut reader, writer) = io::pipe()?;
    PIPE.store(writer.as_raw_fd(), Ordering::Relaxed);
    // The write end stays open for the life of the process.
    std::mem::forget(writer);
    for sig in FORWARDED {
        // SAFETY: a zeroed `sigaction` is a valid value; the handler is an
        // `extern "C"` function that only calls `write`; `sigemptyset`
        // initialises the mask; a null old-action pointer is allowed.
        let rc = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(sig, &action, std::ptr::null_mut())
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    std::thread::Builder::new()
        .name("procage-signals".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            while let Ok(1) = reader.read(&mut byte) {
                if tx.send(i32::from(byte[0])).is_err() {
                    break;
                }
            }
        })
        .map(drop)
}

/// Sends `sig` to the process group `pid` leads (the library starts every
/// run's child as the leader of its own group).
pub fn kill_group(pid: u32, sig: i32) -> io::Result<()> {
    let pgid = libc::pid_t::try_from(pid).map_err(|_| io::Error::other("pid out of range"))?;
    if pgid <= 1 {
        return Err(io::Error::other("refusing to signal process group 0 or 1"));
    }
    // SAFETY: `kill` has no memory effects; a negative pid names a process
    // group, and `pgid > 1` excludes the caller's own group (0) and every
    // process (-1).
    if unsafe { libc::kill(-pgid, sig) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The name of a signal, for messages (`SIGINT`), or its number.
pub fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGHUP => "SIGHUP".into(),
        libc::SIGINT => "SIGINT".into(),
        libc::SIGQUIT => "SIGQUIT".into(),
        libc::SIGKILL => "SIGKILL".into(),
        libc::SIGPIPE => "SIGPIPE".into(),
        libc::SIGTERM => "SIGTERM".into(),
        libc::SIGSEGV => "SIGSEGV".into(),
        libc::SIGABRT => "SIGABRT".into(),
        libc::SIGSYS => "SIGSYS".into(),
        libc::SIGUSR1 => "SIGUSR1".into(),
        libc::SIGUSR2 => "SIGUSR2".into(),
        n => format!("signal {n}"),
    }
}

/// `O_NOFOLLOW | O_NONBLOCK`: opening a report file never follows a link
/// at its last component and never blocks on a FIFO.
pub const OPEN_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK;
