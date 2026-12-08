// SPDX-License-Identifier: LGPL-2.1-or-later
//! Why the tool fails, and what it exits with.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::check::Input;
use crate::libcrypto::SONAME;
use crate::NAME;

/// What the tool exits with, as diff and cmp have it: 0 on success and 2
/// for trouble. Their 1, for a difference, is not used.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Status {
    /// The command did what it was asked to do.
    Success = 0,
    /// It did not, for one of the reasons of [`Failure`].
    Trouble = 2,
}

impl From<Status> for ExitCode {
    fn from(status: Status) -> ExitCode {
        ExitCode::from(status as u8)
    }
}

/// Why the tool fails. A failure prints as what the tool says about it on
/// standard error.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The command line is not one the tool takes.
    Usage(lexopt::Error),
    /// A file or a directory the command line names can't be opened.
    Open {
        /// Its path, as the command line has it.
        path: PathBuf,
        error: io::Error,
    },
    /// The path of a new file does not end in the name of a file.
    NotFileName(PathBuf),
    /// Something has the path of a new file already.
    Exists(PathBuf),
    /// Standard output can't be written, which the error says itself.
    Stdout(io::Error),
    /// The manifest of a directory can't be written.
    Generate(uapi16::Error),
    /// A manifest is not valid, or can't be read.
    Check {
        /// Where it was read from.
        input: Input,
        error: uapi16::Error,
    },
    /// libcrypto of OpenSSL 3 can't be loaded, for what dlopen() says.
    Libcrypto(String),
    /// A file of keys or certificates that the command line names can't
    /// be used.
    Key {
        /// Its path, as the command line has it.
        path: PathBuf,
        /// Why not.
        problem: String,
    },
    /// What failed, as the message says, such as making or verifying a
    /// signature, or writing a signed manifest.
    Message(String),
    /// No signature of a manifest verifies.
    Unverified {
        /// Where the manifest was read from.
        input: Input,
        /// Why none verifies.
        problem: String,
    },
}

impl Failure {
    /// The failure to open `path` with `error`.
    pub(crate) fn open(path: &Path, error: io::Error) -> Failure {
        Failure::Open {
            path: path.to_path_buf(),
            error,
        }
    }

    /// The failure of the file of keys or certificates `path` for
    /// `problem`.
    pub(crate) fn key(path: &Path, problem: impl Into<String>) -> Failure {
        Failure::Key {
            path: path.to_path_buf(),
            problem: problem.into(),
        }
    }

    /// Whether a write to standard output failed with EPIPE, as its reader
    /// went away, which main() dies of SIGPIPE for.
    pub(crate) fn is_broken_pipe(&self) -> bool {
        let error = match self {
            Failure::Stdout(error) => Some(error),
            Failure::Generate(error) => error.io_error(),
            _ => None,
        };
        error.is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
    }

    /// Says the failure on standard error, behind the name of the tool.
    /// Where that can't be written either, the exit status says it alone.
    pub(crate) fn report(&self) {
        let _ = writeln!(io::stderr().lock(), "{}: {}", NAME, self);
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Usage(error) => error.fmt(f),
            Failure::Open { path, error } => write!(f, "{}: {}", path.display(), error),
            Failure::NotFileName(path) => write!(f, "{}: not the name of a file", path.display()),
            Failure::Exists(path) => write!(f, "{}: exists already", path.display()),
            Failure::Stdout(error) => error.fmt(f),
            Failure::Generate(error) => error.fmt(f),
            // The library names the record that is wrong itself.
            Failure::Check { input, error } => write!(f, "{}: {}", input, error),
            Failure::Libcrypto(error) => write!(f, "pkcs7 signatures need {} of OpenSSL 3: {}", SONAME, error),
            Failure::Key { path, problem } => write!(f, "{}: {}", path.display(), problem),
            Failure::Message(message) => f.write_str(message),
            Failure::Unverified { input, problem } => write!(f, "{}: {}", input, problem),
        }
    }
}
