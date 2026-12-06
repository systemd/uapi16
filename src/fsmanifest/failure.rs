// SPDX-License-Identifier: LGPL-2.1-or-later
//! Why the tool fails, and what it exits with.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use uapi16::ErrorKind;

use crate::check::Input;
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
}

impl Failure {
    /// What the library starts a sentence with that names a record itself,
    /// in front of the number of the record: "manifest record 2 is not
    /// valid JSON", "manifest object 2 (a): the name is listed twice".
    const NAMED_RECORDS: [&'static str; 2] = ["manifest record", "manifest object"];

    /// Whether `message`, a sentence of the library about the record with
    /// the number `record`, names that record itself.
    fn names_record(message: &str, record: u64) -> bool {
        Failure::NAMED_RECORDS.iter().any(|what| {
            let named = format!("{} {}", what, record);
            // "object 1" is not what "object 12" names.
            let ends_there = |at: usize| !message[at + named.len()..].starts_with(|next: char| next.is_ascii_digit());
            message.match_indices(&named).any(|(at, _)| ends_there(at))
        })
    }

    /// The failure to open `path` with `error`.
    pub(crate) fn open(path: &Path, error: io::Error) -> Failure {
        Failure::Open {
            path: path.to_path_buf(),
            error,
        }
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
            Failure::Check { input, error } => {
                let message = error.to_string();
                // The record that is wrong goes in front, unless the
                // sentence of the library names it. An error of the input,
                // such as the one of a directory, is about no record.
                let wrong = matches!(error.kind(), ErrorKind::Manifest(_) | ErrorKind::TooLarge);
                match error.record_number() {
                    Some(record) if wrong && !Failure::names_record(&message, record) => {
                        write!(f, "{}: record {}: {}", input, record, message)
                    }
                    _ => write!(f, "{}: {}", input, message),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_that_name_their_record() {
        assert!(Failure::names_record("manifest record 2 is not valid JSON: EOF", 2));
        assert!(Failure::names_record(
            "manifest object 12 (a/b): the name is listed twice",
            12
        ));
        assert!(Failure::names_record("manifest object 0", 0));
        // Another record, and one whose number only starts the same.
        assert!(!Failure::names_record(
            "manifest object 12 (a): the name is listed twice",
            2
        ));
        assert!(!Failure::names_record(
            "manifest object 12 (a): the name is listed twice",
            1
        ));
        // Sentences without a number.
        assert!(!Failure::names_record("manifest record exceeds 4194304 bytes", 1));
        assert!(!Failure::names_record(
            "manifest contains data after the trailer object",
            3
        ));
        assert!(!Failure::names_record("manifest field 'name' is not a string", 1));
    }
}
