// SPDX-License-Identifier: LGPL-2.1-or-later
//! fsmanifest, a command-line tool for [UAPI.16 file manifests].
//!
//! `fsmanifest generate` writes the manifest of a directory and everything
//! below it, `fsmanifest check` checks a manifest, and `fsmanifest sign`
//! adds signatures to one. Each command describes itself with `--help`.
//!
//! Unsafe code is denied, but in the module libcrypto, which calls
//! libcrypto of OpenSSL, and in the module signals, which catches signals
//! while a passphrase is asked for, and raises SIGPIPE.
//!
//! [UAPI.16 file manifests]: https://uapi-group.org/specifications/specs/file_manifest/

#![deny(unsafe_code)]

mod check;
mod command;
mod failure;
mod generate;
mod keys;
mod libcrypto;
mod new_file;
mod pkcs7;
mod sign;
mod signals;
mod signers;
mod stdout;
mod verify;

use std::process::ExitCode;

use command::Command;
use failure::{Failure, Status};

/// The name of the tool, which everything it says on standard error starts
/// with.
const NAME: &str = env!("CARGO_PKG_NAME");
/// The version of the tool, which `--version` prints.
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let done = Command::parse(lexopt::Parser::from_env())
        .map_err(Failure::Usage)
        .and_then(Command::run);
    match done {
        Ok(()) => Status::Success.into(),
        // A write to a pipe whose reader went away, which ends a program
        // that leaves SIGPIPE at its default without a word. Only here,
        // once everything that cleans up ran: the terminal has its modes
        // back, and a scratch file in TMPDIR is gone.
        Err(failure) if failure.is_broken_pipe() => signals::die_of_sigpipe(),
        Err(failure) => {
            failure.report();
            Status::Trouble.into()
        }
    }
}
