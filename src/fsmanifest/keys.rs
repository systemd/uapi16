// SPDX-License-Identifier: LGPL-2.1-or-later
//! The files of keys and certificates that the command line names, and
//! the passphrases of keys.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use rustix::termios::{self, LocalModes, OptionalActions};

use crate::failure::Failure;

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
/// without a terminal, where OpenSSL would read standard input.
pub(crate) fn ask_passphrase(path: &Path) -> Result<Vec<u8>, String> {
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
    let shown = termios::tcgetattr(&tty).map_err(|error| failed(error.into()))?;
    let mut hidden = shown.clone();
    hidden.local_modes.remove(LocalModes::ECHO);
    termios::tcsetattr(&tty, OptionalActions::Flush, &hidden).map_err(|error| failed(error.into()))?;
    let asked = write!(tty, "Passphrase of {}: ", path.display()).and_then(|()| read_line(&tty));
    let restored = termios::tcsetattr(&tty, OptionalActions::Now, &shown);
    // The newline that ended the passphrase wasn't shown either.
    let _ = writeln!(tty);
    let passphrase = asked.map_err(failed)?;
    restored.map_err(|error| failed(error.into()))?;
    Ok(passphrase)
}

/// The line that is typed on the terminal `tty`, without the newline at
/// its end.
fn read_line(mut tty: &File) -> io::Result<Vec<u8>> {
    let mut line = Vec::with_capacity(MAX_PASSPHRASE);
    let mut byte = [0];
    loop {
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
