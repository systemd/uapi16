// SPDX-License-Identifier: LGPL-2.1-or-later
//! The signals that end or stop fsmanifest from its terminal, caught while
//! a passphrase is asked for there, as readpassphrase(3) of OpenBSD
//! catches them.
//!
//! The terminal doesn't show what is typed while the passphrase is asked
//! for, and has to show it again before such a signal takes effect.
//! Otherwise a Ctrl-C at the prompt ends fsmanifest with the echo off, and
//! the next program on the terminal doesn't show what is typed either. So
//! the handler of the signals only records them. It is installed without
//! SA_RESTART, and the read() of the terminal that waits for the
//! passphrase fails with EINTR. Once the terminal is as it was, each
//! signal gets its old action back and is raised again, and takes effect
//! then.
//!
//! fsmanifest has one thread, which waits in that read(), so a signal of
//! the process is handled on it.
//!
//! The calls of sigaction() and raise(), and a sigaction of zeroes, are
//! the unsafe code of the module.

#![allow(unsafe_code)]

use std::io;
use std::mem;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use libc::c_int;

/// The signals that the terminal sends, and SIGTERM: those of
/// readpassphrase(3) but SIGALRM and SIGPIPE, which nothing sends at the
/// prompt.
const SIGNALS: [c_int; 7] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

/// The signals that came while they were caught, by their bits.
static CAME: AtomicU32 = AtomicU32::new(0);

/// The bit of `signal` in [`CAME`]. Each of [`SIGNALS`] has its own, as
/// they are all below 32. A signal of 32 or more has none.
fn bit(signal: c_int) -> u32 {
    u32::try_from(signal)
        .ok()
        .and_then(|signal| 1_u32.checked_shl(signal))
        .unwrap_or(0)
}

/// The handler of the signals: records that `signal` came, which is all it
/// does.
extern "C" fn record(signal: c_int) {
    CAME.fetch_or(bit(signal), Ordering::SeqCst);
}

/// An action of a signal: the default one, SIG_DFL, without flags and
/// with an empty mask.
fn default_action() -> libc::sigaction {
    // SAFETY: A sigaction is plain data, and all zeroes is a valid one.
    unsafe { mem::zeroed() }
}

/// The signals of [`SIGNALS`], caught until [`Catch::end`], or until this
/// is dropped.
pub(crate) struct Catch {
    /// Each signal that is caught, with its action from before.
    old: Vec<(c_int, libc::sigaction)>,
}

impl Catch {
    /// Catches the signals. One that is ignored, or that has a handler, is
    /// left as it is.
    pub(crate) fn start() -> io::Result<Catch> {
        CAME.store(0, Ordering::SeqCst);
        let mut catch = Catch {
            old: Vec::with_capacity(SIGNALS.len()),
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
            // signal comes, as all it does is an atomic operation.
            if unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            catch.old.push((signal, old));
        }
        Ok(catch)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The handler of `signal` now.
    fn handler(signal: c_int) -> libc::sighandler_t {
        let mut action = default_action();
        // SAFETY: As in Catch::start().
        assert_eq!(unsafe { libc::sigaction(signal, ptr::null(), &raw mut action) }, 0);
        action.sa_sigaction
    }

    #[test]
    fn caught_and_given_back() {
        let before = SIGNALS.map(handler);
        let catch = Catch::start().unwrap();
        let record = record as extern "C" fn(c_int) as libc::sighandler_t;
        for (signal, before) in SIGNALS.into_iter().zip(before) {
            // A signal that the tests run with ignored stays ignored.
            let caught = if before == libc::SIG_DFL { record } else { before };
            assert_eq!(handler(signal), caught, "{}", signal);
        }
        assert!(!catch.came());
        assert!(!catch.end());
        assert_eq!(SIGNALS.map(handler), before);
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
}
