// SPDX-License-Identifier: LGPL-2.1-or-later
//! `fsmanifest check`: whether a manifest is valid.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use lexopt::prelude::*;
use uapi16::{Object, Reader};

use crate::command::Command;
use crate::failure::Failure;

/// Where a manifest is read from.
#[derive(Debug)]
pub(crate) enum Input {
    /// From standard input.
    Stdin,
    /// From a file.
    File(PathBuf),
}

impl Input {
    /// What a command line has in place of a file for standard input.
    const STDIN: &'static str = "-";
}

impl From<OsString> for Input {
    /// The input the argument MANIFEST of a command line names.
    fn from(manifest: OsString) -> Input {
        if manifest == Input::STDIN {
            Input::Stdin
        } else {
            Input::File(manifest.into())
        }
    }
}

impl fmt::Display for Input {
    /// The input as a message names it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Input::Stdin => f.write_str("standard input"),
            Input::File(path) => path.display().fmt(f),
        }
    }
}

/// `check`: checks that a manifest is valid.
#[derive(Debug)]
pub(crate) struct Check {
    /// Where the manifest is read from.
    input: Input,
}

impl Check {
    /// The name of the command.
    pub(crate) const NAME: &'static str = "check";

    /// What `--help` prints for the command.
    pub(crate) const HELP: &'static str = "\
Usage: fsmanifest check [OPTIONS] MANIFEST

Checks the manifest in the file MANIFEST, or the one on standard input
with - for MANIFEST.

Each object is checked on its own and against the one before it: its
fields, where it comes in the manifest, the order of the file objects if
the manifest declares one, and the features the manifest records. So a
name that comes twice is only sure to be found where the manifest
declares an order, and file objects that share an inode token are not
compared with each other. The manifest also has to be one that may be
used now: its root file object is not revoked, and the time is inside
its validity window.

check does not look at the validity of the other file objects, and it
does not verify signatures cryptographically.

Options:
  -h, --help  Show this help.

check prints nothing for a valid manifest. For any other it says on
standard error what is wrong. Where a record is wrong, it names the
record.

Exit status: 0 for a valid manifest, 2 for any other, or when the
manifest can't be read.
";

    /// The command of the arguments behind `check`, which `parser` reads.
    pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
        let mut manifest = None;
        while let Some(arg) = parser.next()? {
            match arg {
                Long("help") => return Command::flag(&mut parser, "--help", Command::Help(Check::HELP)),
                Short('h') => return Command::flag(&mut parser, "-h", Command::Help(Check::HELP)),
                Value(path) if manifest.is_none() => manifest = Some(path),
                unexpected => return Err(unexpected.unexpected()),
            }
        }
        Ok(Command::Check(Check {
            input: Input::from(manifest.ok_or("missing argument MANIFEST")?),
        }))
    }

    /// Checks the manifest.
    pub(crate) fn run(self) -> Result<(), Failure> {
        let checked = match &self.input {
            Input::Stdin => Check::read(io::stdin().lock()),
            Input::File(path) => Check::read(File::open(path).map_err(|error| Failure::open(path, error))?),
        };
        checked.map_err(|error| Failure::Check {
            input: self.input,
            error,
        })
    }

    /// Reads the manifest `input` holds to its end, once, which checks
    /// every object of it, and then checks that it may be used now.
    fn read(input: impl Read) -> Result<(), uapi16::Error> {
        let mut root = None;
        for object in Reader::open(input) {
            if let Object::Root(read) = object? {
                root = Some(read);
            }
        }
        // A reader returns the root file object first, and ends without an
        // error only after the trailer object.
        root.map_or(Ok(()), |root| root.check_validity(Check::now_usec()))
    }

    /// The time now in microseconds since the epoch, as the validity of a
    /// manifest counts it. A clock before the epoch counts as the epoch,
    /// and one past what 64 bits hold as the last time they hold.
    fn now_usec() -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        u64::try_from(now.as_micros()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `check` makes of the arguments `args` behind its name.
    fn parse(args: &[&str]) -> Result<Command, lexopt::Error> {
        Check::parse(lexopt::Parser::from_args(args.iter().copied()))
    }

    /// The file the command the arguments `args` ask for reads its
    /// manifest from, none for standard input.
    fn file(args: &[&str]) -> Option<PathBuf> {
        match parse(args) {
            Ok(Command::Check(Check { input: Input::Stdin })) => None,
            Ok(Command::Check(Check {
                input: Input::File(path),
            })) => Some(path),
            other => panic!("{:?}", other),
        }
    }

    /// What the tool says of the arguments `args`, which it refuses.
    fn refusal(args: &[&str]) -> String {
        parse(args).unwrap_err().to_string()
    }

    #[test]
    fn where_the_manifest_comes_from() {
        assert_eq!(file(&["manifest"]), Some("manifest".into()));
        assert_eq!(file(&["-"]), None);
        assert_eq!(file(&["./-"]), Some("./-".into()));
        assert_eq!(file(&["--", "--help"]), Some("--help".into()));
        assert_eq!(refusal(&[]), "missing argument MANIFEST");
        assert_eq!(refusal(&["manifest", "dir"]), r#"unexpected argument "dir""#);
    }

    #[test]
    fn options() {
        let asks_for_help = |args: &[&str]| matches!(parse(args), Ok(Command::Help(text)) if text == Check::HELP);
        assert!(asks_for_help(&["--help"]));
        assert!(asks_for_help(&["-h"]));
        assert!(asks_for_help(&["manifest", "--help", "--frob"]));
        assert!(asks_for_help(&["manifest", "-h", "--frob"]));
        assert_eq!(
            refusal(&["--help=yes"]),
            r#"unexpected argument for option '--help': "yes""#
        );
        assert_eq!(refusal(&["-h=yes"]), r#"unexpected argument for option '-h': "yes""#);
        // The options of generate are none of check.
        assert_eq!(
            refusal(&["--cross-mounts", "manifest"]),
            "invalid option '--cross-mounts'"
        );
        assert_eq!(refusal(&["--features=help"]), "invalid option '--features'");
    }

    #[test]
    fn inputs_as_messages_name_them() {
        assert_eq!(Input::Stdin.to_string(), "standard input");
        assert_eq!(Input::File("a/manifest".into()).to_string(), "a/manifest");
    }
}
