// SPDX-License-Identifier: LGPL-2.1-or-later
//! The command line of the tool.

use std::io::{self, Write};

use lexopt::prelude::*;

use crate::check::Check;
use crate::failure::Failure;
use crate::generate::Generate;
use crate::sign::Sign;
use crate::stdout::StandardOutput;
use crate::{NAME, VERSION};

/// What a command line asks the tool to do.
#[derive(Debug)]
pub(crate) enum Command {
    /// `generate`: write the manifest of a directory.
    Generate(Generate),
    /// `check`: check a manifest.
    Check(Check),
    /// `sign`: add signatures to a manifest.
    Sign(Sign),
    /// `--help` or `-h`, of the tool or of one of its commands: print that
    /// help text.
    Help(&'static str),
    /// `--features=help`: print the names of the features and the note
    /// below them.
    Features,
    /// `--version`: print the version of the tool.
    Version,
}

impl Command {
    /// What `--help` prints for the tool.
    const HELP: &'static str = "\
Usage: fsmanifest generate [OPTIONS] DIR [MANIFEST]
       fsmanifest check [OPTIONS] MANIFEST
       fsmanifest sign [OPTIONS] IN [OUT]
       fsmanifest -h | --help
       fsmanifest --version

Generates, checks and signs UAPI.16 file manifests.

Commands:
  generate  Write the manifest of a directory and everything below it
  check     Check a manifest
  sign      Add signatures to a manifest

fsmanifest generate --help, fsmanifest check --help and fsmanifest sign
--help describe them.

Exit status: 0 on success, 2 on failure.
";

    /// The command of the command line that `parser` reads. `--help` or
    /// `-h` among the options of a command asks for the help text of that
    /// command, whatever comes behind it.
    pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
        match parser.next()? {
            None => Err("missing command (try --help)".into()),
            Some(Long("help")) => Command::flag(&mut parser, "--help", Command::Help(Command::HELP)),
            Some(Short('h')) => Command::flag(&mut parser, "-h", Command::Help(Command::HELP)),
            Some(Long("version")) => Command::flag(&mut parser, "--version", Command::Version),
            Some(Value(command)) if command == Generate::NAME => Generate::parse(parser),
            Some(Value(command)) if command == Check::NAME => Check::parse(parser),
            Some(Value(command)) if command == Sign::NAME => Sign::parse(parser),
            Some(Value(command)) => Err(format!("unknown command {:?}", command).into()),
            Some(option) => Err(option.unexpected()),
        }
    }

    /// The command `command`, which the flag `option` asks for that
    /// `parser` read last, unless the flag came with a value, as in
    /// `--help=yes` or `-hx`. lexopt refuses the value of a flag when it is
    /// asked for the next argument, and behind these flags nothing asks
    /// for one.
    pub(crate) fn flag(parser: &mut lexopt::Parser, option: &str, command: Command) -> Result<Command, lexopt::Error> {
        match parser.optional_value() {
            Some(value) => Err(lexopt::Error::UnexpectedValue {
                option: option.to_string(),
                value,
            }),
            None => Ok(command),
        }
    }

    /// Does what the command line asks for.
    pub(crate) fn run(self) -> Result<(), Failure> {
        match self {
            Command::Generate(generate) => generate.run(),
            Command::Check(check) => check.run(),
            Command::Sign(sign) => sign.run(),
            Command::Help(text) => Command::print(text),
            Command::Features => Command::print(&Generate::features_help()),
            Command::Version => Command::print(&format!("{} {}\n", NAME, VERSION)),
        }
    }

    /// Prints `text` on standard output. Where its reader went away, the
    /// write fails with EPIPE, and that is no failure: the reader took as
    /// much of the text as it wanted. A manifest that is cut short that way
    /// is one, see generate and sign.
    fn print(text: &str) -> Result<(), Failure> {
        let printed = StandardOutput::open().and_then(|mut out| out.write_all(text.as_bytes()));
        match printed {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            printed => printed.map_err(Failure::Stdout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the tool makes of the arguments `args`.
    fn parse(args: &[&str]) -> Result<Command, lexopt::Error> {
        Command::parse(lexopt::Parser::from_args(args.iter().copied()))
    }

    /// What the tool says of the arguments `args`, which it refuses.
    fn refusal(args: &[&str]) -> String {
        parse(args).unwrap_err().to_string()
    }

    /// Whether the arguments `args` ask for the help text `text`.
    fn asks_for(args: &[&str], text: &str) -> bool {
        matches!(parse(args), Ok(Command::Help(help)) if help == text)
    }

    #[test]
    fn help_and_version() {
        assert!(asks_for(&["--help"], Command::HELP));
        assert!(asks_for(&["-h"], Command::HELP));
        assert!(matches!(parse(&["--version"]), Ok(Command::Version)));
        // What comes behind them is not looked at.
        assert!(asks_for(&["--help", "--frob"], Command::HELP));
        assert!(asks_for(&["-h", "--frob"], Command::HELP));
        assert!(matches!(parse(&["--version", "frob"]), Ok(Command::Version)));
        // Neither takes a value.
        assert_eq!(
            refusal(&["--help=yes"]),
            r#"unexpected argument for option '--help': "yes""#
        );
        assert_eq!(
            refusal(&["--version=1"]),
            r#"unexpected argument for option '--version': "1""#
        );
        // What is joined to `-h` is a value as well.
        for joined in ["-h=yes", "-hyes"] {
            assert_eq!(
                refusal(&[joined]),
                r#"unexpected argument for option '-h': "yes""#,
                "{}",
                joined
            );
        }
    }

    #[test]
    fn no_command() {
        assert_eq!(refusal(&[]), "missing command (try --help)");
        assert_eq!(refusal(&["frob"]), r#"unknown command "frob""#);
        assert_eq!(refusal(&["--frob"]), "invalid option '--frob'");
        // `--version` has no short form, and help and version are no
        // commands.
        assert_eq!(refusal(&["-V"]), "invalid option '-V'");
        assert_eq!(refusal(&["help"]), r#"unknown command "help""#);
        assert_eq!(refusal(&["version"]), r#"unknown command "version""#);
        // An option of a command is none of the tool.
        assert_eq!(
            refusal(&["--graceful", "generate", "dir"]),
            "invalid option '--graceful'"
        );
    }

    #[test]
    fn commands() {
        // A command reads what comes behind its name itself.
        assert!(asks_for(&["generate", "--help"], Generate::HELP));
        assert!(asks_for(&["generate", "-h"], Generate::HELP));
        assert_eq!(refusal(&["generate"]), "missing argument DIR");
        assert!(asks_for(&["check", "--help"], Check::HELP));
        assert!(asks_for(&["check", "-h"], Check::HELP));
        assert_eq!(refusal(&["check"]), "missing argument MANIFEST");
        assert!(asks_for(&["sign", "--help"], Sign::HELP));
        assert!(asks_for(&["sign", "-h"], Sign::HELP));
        assert_eq!(refusal(&["sign"]), "missing argument IN");
    }
}
