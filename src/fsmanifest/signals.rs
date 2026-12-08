// SPDX-License-Identifier: LGPL-2.1-or-later
//! The signals that end or stop fsmanifest, caught while a passphrase is
//! asked for on its terminal, as readpassphrase(3) of OpenBSD catches
//! them.
//!
//! The terminal doesn't show what is typed while the passphrase is asked
//! for, and has to show it again before such a signal takes effect.
//! Otherwise a Ctrl-C at the prompt ends fsmanifest with the echo off, and
//! the next program on the terminal doesn't show what is typed either. So
//! the handler of the signals only records them, and writes a byte to a
//! pipe. fsmanifest waits for what is typed with poll(), on the terminal
//! and on that pipe, so a signal ends the wait whether it comes during the
//! wait or right before it. Once the terminal is as it was, each signal
//! gets its old action back and is raised again, and takes effect then.
//!
//! The handler is installed without SA_RESTART, so a system call that a
//! signal interrupts fails with EINTR. fsmanifest has one thread, which
//! waits in that poll(), so a signal of the process is handled on it.
//!
//! SIGPIPE is the other signal of the module. Rust's runtime ignores it
//! before main(), so a write to a pipe whose reader went away fails with
//! EPIPE, and fsmanifest dies of SIGPIPE for that at its end, see
//! [`die_of_sigpipe`].
//!
//! The calls of sigaction(), raise(), write() and pthread_sigmask() and
//! those that fill a sigset_t, errno in the handler, and a sigaction and a
//! sigset_t of zeroes, are the unsafe code of the module.

#![allow(unsafe_code)]

use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::process;
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use libc::c_int;
use rustix::event::{self, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::pipe::{self, PipeFlags};

/// The signals that end or stop fsmanifest unless they are caught: those
/// that the terminal sends, SIGTERM, and those of timers and of limits.
/// Those that stop it come last, so that [`Catch::end`] raises one that
/// ends it first.
const SIGNALS: [c_int; 12] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGALRM,
    libc::SIGVTALRM,
    libc::SIGPROF,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

/// The signals that came while they were caught, by their bits.
static CAME: AtomicU32 = AtomicU32::new(0);

/// The write end of the pipe that the handler writes to while the signals
/// are caught, and -1 while they aren't.
static PIPE: AtomicI32 = AtomicI32::new(-1);

/// The bit of `signal` in [`CAME`]. Each of [`SIGNALS`] has its own, as
/// they are all below 32. A signal of 32 or more has none.
fn bit(signal: c_int) -> u32 {
    u32::try_from(signal)
        .ok()
        .and_then(|signal| 1_u32.checked_shl(signal))
        .unwrap_or(0)
}

/// The handler of the signals: records that `signal` came, and writes a
/// byte to the pipe, which is all it does.
extern "C" fn record(signal: c_int) {
    CAME.fetch_or(bit(signal), Ordering::SeqCst);
    let byte = 0_u8;
    // SAFETY: write() takes the one byte of byte. Where the pipe is full,
    // and readable anyway, it fails and sets errno, which the code that the
    // signal interrupted may be about to read. So errno gets its value
    // back. __errno_location() gives the address of that of this thread.
    unsafe {
        let errno = libc::__errno_location();
        let saved = *errno;
        libc::write(PIPE.load(Ordering::SeqCst), (&raw const byte).cast(), 1);
        *errno = saved;
    }
}

/// An action of a signal: the default one, SIG_DFL, without flags and
/// with an empty mask.
fn default_action() -> libc::sigaction {
    // SAFETY: A sigaction is plain data, and all zeroes is a valid one.
    unsafe { mem::zeroed() }
}

/// The signals of [`SIGNALS`], caught until [`Catch::end`], or until this
/// is dropped. There is one at a time, as there is one handler for each
/// signal in the process.
pub(crate) struct Catch {
    /// Each signal that is caught, with its action from before.
    old: Vec<(c_int, libc::sigaction)>,
    /// The read end of the pipe that the handler writes to.
    reader: OwnedFd,
    /// Its write end, whose number [`PIPE`] holds. It is only kept open
    /// here, and closes after the signals have their old actions back, when
    /// no handler can write to it anymore.
    _writer: OwnedFd,
}

impl Catch {
    /// Catches the signals. One that is ignored, or that has a handler, is
    /// left as it is.
    pub(crate) fn start() -> io::Result<Catch> {
        // Non-blocking, so that the handler never waits for room in it.
        let (reader, writer) = pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        CAME.store(0, Ordering::SeqCst);
        PIPE.store(writer.as_raw_fd(), Ordering::SeqCst);
        let mut catch = Catch {
            old: Vec::with_capacity(SIGNALS.len()),
            reader,
            _writer: writer,
        };
        let mut action = default_action();
        action.sa_sigaction = record as extern "C" fn(c_int) as libc::sighandler_t;
        for signal in SIGNALS {
            let mut old = default_action();
            // SAFETY: With NULL for the new action, sigaction() only stores
            // the action of the signal in old.
            if unsafe { libc::sigaction(signal, ptr::null(), &raw mut old) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if old.sa_sigaction != libc::SIG_DFL {
                continue;
            }
            // SAFETY: The handler of action, record(), may run whenever a
            // signal comes, as all it does is an atomic operation and a
            // write() that leaves errno as it was.
            if unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            catch.old.push((signal, old));
        }
        Ok(catch)
    }

    /// Waits until `file` has something to read, or a hangup or an error to
    /// report. Fails with EINTR once one of the signals came, whether it
    /// came before the wait or during it: its byte in the pipe ends the
    /// wait.
    pub(crate) fn wait(&self, file: impl AsFd) -> io::Result<()> {
        let mut fds = [
            PollFd::new(&self.reader, PollFlags::IN),
            PollFd::new(&file, PollFlags::IN),
        ];
        loop {
            match event::poll(&mut fds, None) {
                Ok(_) if !fds[0].revents().is_empty() => return Err(io::ErrorKind::Interrupted.into()),
                Ok(_) if !fds[1].revents().is_empty() => return Ok(()),
                Ok(_) | Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Whether one of the signals came since they were caught.
    pub(crate) fn came(&self) -> bool {
        CAME.load(Ordering::SeqCst) != 0
    }

    /// Gives the signals their old actions back, and raises each one that
    /// came again: one that ends fsmanifest ends it here, and one that
    /// stops it returns once fsmanifest goes on. Returns whether one
    /// stopped it.
    pub(crate) fn end(mut self) -> bool {
        self.give_back()
    }

    /// What [`Catch::end`] does, for the signals that are still caught.
    fn give_back(&mut self) -> bool {
        for (signal, old) in self.old.drain(..) {
            // SAFETY: old is the action that sigaction() gave for the
            // signal, which it takes back without fail.
            unsafe { libc::sigaction(signal, &raw const old, ptr::null_mut()) };
        }
        // No handler writes to the pipe anymore, which closes when this is
        // dropped.
        PIPE.store(-1, Ordering::SeqCst);
        let came = CAME.swap(0, Ordering::SeqCst);
        let mut stopped = false;
        for signal in SIGNALS {
            let stops = matches!(signal, libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU);
            // One stop is enough. Another one would stop fsmanifest again
            // once it goes on.
            if came & bit(signal) == 0 || (stops && stopped) {
                continue;
            }
            // SAFETY: raise() takes any signal.
            unsafe { libc::raise(signal) };
            stopped |= stops;
        }
        stopped
    }
}

impl Drop for Catch {
    fn drop(&mut self) {
        self.give_back();
    }
}

/// Ends fsmanifest by SIGPIPE, as a write to a pipe whose reader went away
/// ends a program that leaves SIGPIPE at its default, such as cat and the
/// tools of systemd: without a word, and with 141 in a shell. Rust's runtime
/// ignores SIGPIPE, so fsmanifest gets EPIPE instead, and comes here once
/// it cleaned up. Should the signal not end it, it exits with 141 itself, as
/// git's check_pipe() does.
pub(crate) fn die_of_sigpipe() -> ! {
    let action = default_action();
    // SAFETY: action is SIG_DFL, without flags and with an empty mask,
    // which sigaction() takes for any signal.
    unsafe { libc::sigaction(libc::SIGPIPE, &raw const action, ptr::null_mut()) };
    // SAFETY: A sigset_t is plain data, and all zeroes is a valid one.
    let mut pipe: libc::sigset_t = unsafe { mem::zeroed() };
    // SAFETY: pipe is a sigset_t that sigemptyset() and sigaddset() fill,
    // and that pthread_sigmask() only reads.
    unsafe {
        libc::sigemptyset(&raw mut pipe);
        libc::sigaddset(&raw mut pipe, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const pipe, ptr::null_mut());
    }
    // SAFETY: raise() takes any signal.
    unsafe { libc::raise(libc::SIGPIPE) };
    process::exit(128 + libc::SIGPIPE)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::*;

    /// Keeps the other tests that catch the signals waiting, as there is
    /// one Catch at a time, those of other modules too.
    pub(crate) fn alone() -> MutexGuard<'static, ()> {
        static CATCHING: Mutex<()> = Mutex::new(());
        CATCHING.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The handler of `signal` now.
    fn handler(signal: c_int) -> libc::sighandler_t {
        let mut action = default_action();
        // SAFETY: As in Catch::start().
        assert_eq!(unsafe { libc::sigaction(signal, ptr::null(), &raw mut action) }, 0);
        action.sa_sigaction
    }

    #[test]
    fn caught_and_given_back() {
        let _alone = alone();
        let before = SIGNALS.map(handler);
        let catch = Catch::start().unwrap();
        let record = record as extern "C" fn(c_int) as libc::sighandler_t;
        for (signal, before) in SIGNALS.into_iter().zip(before) {
            // A signal that the tests run with ignored stays ignored.
            let caught = if before == libc::SIG_DFL { record } else { before };
            assert_eq!(handler(signal), caught, "{}", signal);
        }
        assert_eq!(CAME.load(Ordering::SeqCst), 0);
        assert!(!catch.end());
        assert_eq!(SIGNALS.map(handler), before);
        assert_eq!(PIPE.load(Ordering::SeqCst), -1);
    }

    #[test]
    fn a_signal_ends_the_wait() {
        let _alone = alone();
        // A file with something to read, which wait() doesn't wait for.
        let (file, writer) = pipe::pipe().unwrap();
        rustix::io::write(&writer, b"x").unwrap();
        let catch = Catch::start().unwrap();
        assert!(catch.wait(&file).is_ok());
        let record = record as extern "C" fn(c_int) as libc::sighandler_t;
        // A signal that the tests run with ignored isn't caught.
        if let Some(signal) = SIGNALS.into_iter().find(|&signal| handler(signal) == record) {
            // SAFETY: raise() takes any signal, and its handler, record(),
            // ran once it returns.
            unsafe { libc::raise(signal) };
            assert_ne!(CAME.load(Ordering::SeqCst) & bit(signal), 0);
            assert!(catch.came());
            assert_eq!(catch.wait(&file).unwrap_err().kind(), io::ErrorKind::Interrupted);
            // And again, as the byte stays in the pipe.
            assert_eq!(catch.wait(&file).unwrap_err().kind(), io::ErrorKind::Interrupted);
            // Forget the signal, which end() would raise again, and which
            // would end the tests or stop them.
            CAME.store(0, Ordering::SeqCst);
        }
        assert!(!catch.end());
    }

    #[test]
    fn errno_stays() {
        let _alone = alone();
        let catch = Catch::start().unwrap();
        // A pipe of a page, which as many signals fill. The write() of the
        // handler fails then, and sets errno.
        let size = pipe::fcntl_setpipe_size(&catch.reader, 4096).unwrap();
        for _ in 0..size {
            record(libc::SIGTERM);
        }
        // SAFETY: __errno_location() gives the address of errno of this
        // thread.
        unsafe { *libc::__errno_location() = libc::EXDEV };
        record(libc::SIGTERM);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EXDEV));
        // Forget the signals, as above.
        CAME.store(0, Ordering::SeqCst);
        assert!(!catch.end());
    }

    #[test]
    fn bits() {
        let bits = SIGNALS.map(bit);
        assert!(bits.iter().all(|bit| bit.count_ones() == 1), "{:?}", bits);
        assert_eq!(
            bits.iter().fold(0, |all, bit| all | bit).count_ones() as usize,
            SIGNALS.len()
        );
    }

    #[test]
    fn stops_last() {
        let stops = [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU];
        assert_eq!(SIGNALS[SIGNALS.len() - stops.len()..], stops);
    }
}
