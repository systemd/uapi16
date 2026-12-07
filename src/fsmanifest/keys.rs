// SPDX-License-Identifier: LGPL-2.1-or-later
//! The files of keys and certificates that the command line names, and
//! the passphrases of keys.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use rustix::io::Errno;
use rustix::termios::{self, LocalModes, OptionalActions, Termios};

use crate::failure::Failure;
use crate::libcrypto::WipedBytes;
use crate::signals::Catch;

/// The most a file of keys or certificates may hold, far more than a key
/// or a chain of certificates in PEM takes.
const MAX_SIZE: u64 = 16 << 20;

/// The longest passphrase, as OpenSSL takes one for a key in PEM.
const MAX_PASSPHRASE: usize = 1024;

/// What the file of keys or certificates `path` holds. It is read once,
/// and only what was read is used, so a file that changes meanwhile can't
/// make two uses of it differ.
pub(crate) fn read(path: &Path) -> Result<Vec<u8>, Failure> {
    let file = File::open(path).map_err(|error| Failure::open(path, error))?;
    let mut bytes = Vec::new();
    file.take(MAX_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Failure::open(path, error))?;
    if bytes.len() as u64 > MAX_SIZE {
        return Err(Failure::key(path, format!("larger than {} MiB", MAX_SIZE >> 20)));
    }
    Ok(bytes)
}

/// Asks for the passphrase of the encrypted key in the file `path` on the
/// terminal, which doesn't show what is typed, and returns it. Fails
/// without a terminal, where OpenSSL would read standard input. What is
/// typed is wiped once it goes away, whether it is returned or not.
///
/// A signal that ends or stops fsmanifest, such as a Ctrl-C or a SIGTERM,
/// takes effect once the terminal shows what is typed again, see the
/// module signals for which ones. After a stop it asks again.
pub(crate) fn ask_passphrase(path: &Path) -> Result<WipedBytes, String> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|error| {
            format!(
                "an encrypted key, and no terminal to ask for its passphrase on: {}",
                error
            )
        })?;
    let failed = |error: io::Error| format!("can't ask for the passphrase on the terminal: {}", error);
    loop {
        let shown = termios::tcgetattr(&tty).map_err(|error| failed(error.into()))?;
        let mut hidden = shown.clone();
        hidden.local_modes.remove(LocalModes::ECHO);
        // Before the echo goes off, so that no signal comes in between. In
        // the background, the tcsetattr() below fails with EINTR then, and
        // the SIGTTOU stops fsmanifest in catch.end().
        let catch = Catch::start().map_err(failed)?;
        let asked = termios::tcsetattr(&tty, OptionalActions::Flush, &hidden)
            .map_err(io::Error::from)
            .and_then(|()| {
                let asked = write!(tty, "Passphrase of {}: ", path.display()).and_then(|()| read_line(&tty, &catch));
                let restored = restore(&tty, &shown, &catch);
                // The newline that ended the passphrase wasn't shown either.
                let _ = writeln!(tty);
                let passphrase = asked?;
                restored?;
                Ok(passphrase)
            });
        // Stopped, and on again: the terminal may have changed meanwhile,
        // so ask again from the start.
        if catch.end() {
            continue;
        }
        return asked.map_err(failed);
    }
}

/// The line that is typed on the terminal `tty`, without the newline at
/// its end. Fails with EINTR once one of the signals that `catch` catches
/// came.
fn read_line(mut tty: &File, catch: &Catch) -> io::Result<WipedBytes> {
    let mut line = WipedBytes::with_capacity(MAX_PASSPHRASE);
    let mut byte = [0];
    loop {
        catch.wait(tty)?;
        match tty.read(&mut byte) {
            Ok(0) => return Ok(line),
            Ok(_) if byte[0] == b'\n' => return Ok(line),
            Ok(_) if line.len() == MAX_PASSPHRASE => {
                return Err(io::Error::other(format!("longer than {} bytes", MAX_PASSPHRASE)));
            }
            Ok(_) => line.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Gives the terminal `tty` its modes `shown` back. What was typed and not
/// read goes away first, as readpassphrase(3) has it: what was typed ahead,
/// and the rest of a passphrase that is too long, which the shell would
/// show and run otherwise.
///
/// That waits until what was written to the terminal is sent, and a signal
/// that comes meanwhile makes it fail with EINTR. Then it tries again, as
/// readpassphrase(3) does, but not once a SIGTTOU came: in the background
/// each try fails with EINTR for the SIGTTOU that it sends, and
/// `catch.end()` stops fsmanifest for that.
fn restore(tty: &File, shown: &Termios, catch: &Catch) -> io::Result<()> {
    loop {
        match termios::tcsetattr(tty, OptionalActions::Flush, shown) {
            Err(Errno::INTR) if !catch.came(libc::SIGTTOU) => {}
            restored => return restored.map_err(io::Error::from),
        }
    }
}
