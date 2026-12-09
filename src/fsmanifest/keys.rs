// SPDX-License-Identifier: LGPL-2.1-or-later
//! The files of keys and certificates that the command line names, and
//! the passphrases of keys.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rustix::termios::{self, InputModes, LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, Termios};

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
/// without a terminal, where OpenSSL would read standard input, and where
/// the input ends without a line, as after a Ctrl-D at the start of one, or
/// anywhere without ICANON. What is typed is wiped once it goes away,
/// whether it is returned or not.
///
/// A signal that ends or stops fsmanifest, such as a Ctrl-C or a SIGTERM,
/// takes effect once the terminal shows what is typed again, see the
/// module signals for which ones. After a stop it asks again.
pub(crate) fn ask_passphrase(path: &Path) -> Result<WipedBytes, String> {
    let tty = OpenOptions::new()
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
    // What is typed is read without blocking, so that only Catch::wait()
    // waits, and from an open of its own, so that writes still block.
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/tty")
        .map_err(failed)?;
    let mut shown = termios::tcgetattr(&tty).map_err(|error| failed(error.into()))?;
    loop {
        let hidden = hidden(&shown);
        let canonical = hidden.local_modes.contains(LocalModes::ICANON);
        // Before the echo goes off, so that no signal comes in between. In
        // the background, the tcsetattr() below fails with EINTR then, and
        // the SIGTTOU stops fsmanifest in catch.end().
        let catch = Catch::start().map_err(failed)?;
        let mut restored = Ok(());
        let asked = termios::tcsetattr(&tty, OptionalActions::Now, &hidden)
            .map_err(io::Error::from)
            .and_then(|()| {
                let asked = termios::tcflush(&tty, QueueSelector::IFlush)
                    .map_err(io::Error::from)
                    .and_then(|()| write_once(&tty, format!("Passphrase of {}: ", path.display()).as_bytes()))
                    .and_then(|()| read_line(&input, &catch, canonical));
                restored = restore(&tty, &shown);
                // The newline that ended the passphrase wasn't shown either.
                let _ = (&tty).write(b"\n");
                asked
            });
        // A signal that came while the line was read takes effect below,
        // without the line.
        let asked = asked.and_then(|line| match catch.came() {
            true => Err(io::Error::from(io::ErrorKind::Interrupted)),
            false => Ok(line),
        });
        // Stopped, and on again: the terminal may have changed meanwhile,
        // so ask again from the start, and give back the modes it has now.
        // Unless it didn't get them back, and still has those of the prompt.
        if catch.end() {
            if restored.is_ok() {
                shown = termios::tcgetattr(&tty).map_err(|error| failed(error.into()))?;
            }
            continue;
        }
        // No line is no passphrase. After a hangup, which ends the input as
        // well, the restore fails, and that is said instead.
        return asked
            .and_then(|line| restored.map(|()| line))
            .map_err(failed)
            .and_then(|line| line.ok_or_else(|| "no passphrase given".to_string()));
    }
}

/// The modes of the terminal while the passphrase is typed, made of those
/// of the user, `shown`.
fn hidden(shown: &Termios) -> Termios {
    let mut hidden = shown.clone();
    // Nothing that is typed shows, not even the newline, which ECHONL shows
    // without ECHO. ask_passphrase() writes one of its own in its place.
    hidden.local_modes.remove(LocalModes::ECHO | LocalModes::ECHONL);
    // In canonical mode Enter ends the line only once its carriage return
    // is a newline, so ICRNL goes on. IGNCR would drop it, and INLCR would
    // make a newline a carriage return, which ends no line there.
    hidden.input_modes.insert(InputModes::ICRNL);
    hidden.input_modes.remove(InputModes::IGNCR | InputModes::INLCR);
    // Each byte as it comes where ICANON is off. With ICANON, VMIN and
    // VTIME are VEOF and VEOL on SPARC.
    if !hidden.local_modes.contains(LocalModes::ICANON) {
        hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
        hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
    }
    hidden
}

/// The line that is typed on the terminal `tty`, which doesn't block,
/// without the newline or the carriage return that ends it, as
/// readpassphrase(3) ends it. None where the input ends instead, which
/// depends on `canonical`, whether the terminal has ICANON. Fails with
/// EINTR where it would wait for what is typed, once one of the signals
/// that `catch` catches came.
fn read_line(mut tty: &File, catch: &Catch, canonical: bool) -> io::Result<Option<WipedBytes>> {
    let mut line = WipedBytes::with_capacity(MAX_PASSPHRASE);
    let mut byte = [0];
    loop {
        match tty.read(&mut byte) {
            // The end of the input, before a newline: a hangup, or with
            // ICANON a Ctrl-D at the start of a line, also right behind one
            // that handed over what was typed before it. That is no line,
            // and what was read of one is dropped.
            Ok(0) => return Ok(None),
            // Without ICANON a Ctrl-D comes as its byte, which ends the
            // input wherever it comes, as in systemd's ask_password_tty().
            // That byte and not VEOF, which is VMIN on SPARC without ICANON.
            Ok(_) if !canonical && byte[0] == 0x04 => return Ok(None),
            Ok(_) if matches!(byte[0], b'\n' | b'\r') => return Ok(Some(line)),
            Ok(_) if line.len() == MAX_PASSPHRASE => {
                return Err(io::Error::other(format!("longer than {} bytes", MAX_PASSPHRASE)));
            }
            Ok(_) => line.push(byte[0]),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                catch.wait(tty)?;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Writes `bytes` to the terminal `tty`, and fails with EINTR where a
/// signal interrupts it, where write_all() would try again.
fn write_once(mut tty: &File, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match tty.write(bytes)? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            written => bytes = &bytes[written..],
        }
    }
    Ok(())
}

/// Gives the terminal `tty` its modes `shown` back, and drops what was typed
/// and not read, as readpassphrase(3) does.
fn restore(tty: &File, shown: &Termios) -> io::Result<()> {
    termios::tcflush(tty, QueueSelector::IFlush)?;
    Ok(termios::tcsetattr(tty, OptionalActions::Now, shown)?)
}

#[cfg(test)]
mod tests {
    use rustix::pipe::{self, PipeFlags};

    use super::*;
    use crate::signals;

    /// What read_line() makes of `typed`, which is all that comes before
    /// the end of the input, as a terminal hands it over with ICANON where
    /// `canonical` is true, and without it where it is false.
    fn line_of(typed: &[u8], canonical: bool) -> io::Result<Option<Vec<u8>>> {
        let (reader, writer) = pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        assert_eq!(rustix::io::write(&writer, typed).unwrap(), typed.len());
        drop(writer);
        let _alone = signals::tests::alone();
        let catch = Catch::start().unwrap();
        let line = read_line(&File::from(reader), &catch, canonical).map(|line| line.as_deref().map(<[u8]>::to_vec));
        assert!(!catch.end());
        line
    }

    /// What read_line() makes of `typed` with ICANON.
    fn line(typed: &[u8]) -> io::Result<Option<Vec<u8>>> {
        line_of(typed, true)
    }

    #[test]
    fn what_the_prompt_hides() {
        // rustix makes no Termios of its own, so this starts from the modes
        // of a pty, and sets those that hidden() changes.
        let ptmx = match OpenOptions::new().read(true).write(true).open("/dev/ptmx") {
            Ok(ptmx) => ptmx,
            Err(error) => {
                eprintln!("skipping what_the_prompt_hides: /dev/ptmx: {}", error);
                return;
            }
        };
        let mut shown = termios::tcgetattr(&ptmx).unwrap();
        shown.local_modes.insert(LocalModes::ECHO | LocalModes::ECHONL);
        shown.input_modes.insert(InputModes::IGNCR | InputModes::INLCR);
        shown.input_modes.remove(InputModes::ICRNL);
        shown.special_codes[SpecialCodeIndex::VMIN] = 0;
        shown.special_codes[SpecialCodeIndex::VTIME] = 5;
        for canonical in [true, false] {
            shown.local_modes.set(LocalModes::ICANON, canonical);
            let mut expected = shown.clone();
            expected.local_modes.remove(LocalModes::ECHO | LocalModes::ECHONL);
            expected.input_modes.insert(InputModes::ICRNL);
            expected.input_modes.remove(InputModes::IGNCR | InputModes::INLCR);
            if !canonical {
                expected.special_codes[SpecialCodeIndex::VMIN] = 1;
                expected.special_codes[SpecialCodeIndex::VTIME] = 0;
            }
            // A Termios can't be compared, but what it prints has every
            // mode, every control character and the speeds.
            assert_eq!(
                format!("{:?}", hidden(&shown)),
                format!("{:?}", expected),
                "ICANON {}",
                canonical
            );
        }
    }

    #[test]
    fn the_end_of_the_line() {
        // A newline or a carriage return ends the line, and isn't part of
        // it. What comes behind it is left for restore() to drop.
        for typed in [&b"secret\n"[..], b"secret\r", b"secret\r\n", b"secret\rmore\n"] {
            assert_eq!(line(typed).unwrap().as_deref(), Some(&b"secret"[..]), "{:?}", typed);
        }
        // Enter alone is the empty passphrase.
        assert_eq!(line(b"\n").unwrap().as_deref(), Some(&b""[..]));
        assert_eq!(line(b"\r").unwrap().as_deref(), Some(&b""[..]));
        // The longest line, and one that is longer.
        let longest = [b'a'; MAX_PASSPHRASE];
        assert_eq!(
            line(&[&longest[..], b"\r"].concat()).unwrap().as_deref(),
            Some(&longest[..])
        );
        let message = line(&[&longest[..], b"a\n"].concat()).unwrap_err().to_string();
        assert_eq!(message, format!("longer than {} bytes", MAX_PASSPHRASE));
    }

    #[test]
    fn the_end_of_the_input() {
        // A Ctrl-D at the start of the line ends the input, which is no
        // line. So does one behind what an earlier Ctrl-D handed over,
        // which is dropped.
        assert_eq!(line(b"").unwrap(), None);
        assert_eq!(line(b"sec").unwrap(), None);
        // Without ICANON a Ctrl-D comes as its byte, which ends the input
        // wherever it comes. With ICANON the byte comes only behind a
        // Ctrl-V, and is part of the line.
        assert_eq!(line_of(b"\x04\r", false).unwrap(), None);
        assert_eq!(line_of(b"secret\x04\r", false).unwrap(), None);
        assert_eq!(line(b"sec\x04ret\n").unwrap().as_deref(), Some(&b"sec\x04ret"[..]));
    }
}
