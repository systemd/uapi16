// SPDX-License-Identifier: LGPL-2.1-or-later
//! `fsmanifest check`: whether a manifest is valid.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use lexopt::prelude::*;
use uapi16::{ErrorKind, Object, Reader, RootObject, SignatureObject};

use crate::command::Command;
use crate::failure::Failure;
use crate::pkcs7;
use crate::verify::{self, Verifiers};

/// Where a manifest is read from.
#[derive(Clone, Debug)]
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
    /// The files of the keys that a signature has to verify against, of
    /// `--verify`.
    verify: Vec<PathBuf>,
}

/// What check saw of the signature objects of a manifest, for what it
/// says where none verified: how many came, and the first mechanism of one
/// that it doesn't verify, where that can go into a message as it is.
#[derive(Debug, Default)]
struct SignaturesRead {
    signatures: u64,
    other: Option<String>,
}

impl SignaturesRead {
    /// Adds the signature object `signature`, of the mechanism `wanted` or
    /// of another one.
    fn add(&mut self, signature: &SignatureObject, wanted: &str) {
        self.signatures += 1;
        let mechanism = signature.mechanism();
        if self.other.is_none() && mechanism != wanted && verify::is_printable(mechanism) {
            self.other = Some(mechanism.to_string());
        }
    }

    /// What check says where the reader refused the manifest with an error
    /// of the kind `kind` for its signatures, with the mechanism `wanted`,
    /// the keys `against` and the reason `why` where it knows one: none of
    /// the mechanism came, or none of them verified. None for an error of
    /// another kind, which says itself what is wrong.
    fn refusal(&self, kind: ErrorKind, wanted: &str, against: &str, why: Option<&str>) -> Option<String> {
        match kind {
            ErrorKind::Unsigned if self.signatures == 0 => Some("not signed".to_string()),
            ErrorKind::Unsigned => {
                let other = self.other.as_deref().unwrap_or("signatures of other mechanisms");
                Some(format!("no {} signature, only {}", wanted, other))
            }
            ErrorKind::NotVerified => {
                let why = why.map_or_else(String::new, |why| format!(" ({})", why));
                Some(format!(
                    "no {} signature verifies against the keys of {}{}",
                    wanted, against, why
                ))
            }
            _ => None,
        }
    }
}

/// Why a manifest is refused.
enum Problem {
    /// It is not valid, or can't be read.
    Manifest(uapi16::Error),
    /// None of its signatures verifies, for the reason it says.
    Unverified(String),
    /// Its signatures can't be verified.
    Failed(Failure),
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
compared with each other. A manifest whose root says that it is not
complete may leave out directories. In such a manifest, a file object
that comes back to a directory after other file objects is only sure to
be found where the manifest declares an order, and so is one that is
below a file object that is not a directory or comes after file objects
below it, unless it comes right after them. The manifest also has to be
one that may be used now: its root file object is not revoked, and the
time is inside its validity window.

check does not look at the validity of the other file objects. It
verifies signatures only with --verify. A manifest with more than 16
signature objects is refused, whatever their mechanisms, also without
--verify.

Options:
  --verify=FILE  Verify the signatures of the manifest against the keys
                 in FILE, and refuse it unless one of them verifies.
                 FILE has certificates in PEM for pkcs7 signatures. Can
                 be given more than once.
  -h, --help     Show this help.

Each certificate is trusted on its own: no chain of certificates, and no
time of validity. A certificate has to be one for signing, with a key
of at least 112 bits of security, or its file is refused. A signature
counts only over a digest that fsmanifest takes for its key, see SIGNING
in fsmanifest(1). pkcs7 needs libcrypto.so.3 of OpenSSL 3.

check prints nothing for a valid manifest. For any other it says on
standard error what is wrong. Where a record is wrong, it names the
record.

Exit status: 0 for a valid manifest, 2 for any other, or when the
manifest can't be read.
";

    /// The command of the arguments behind `check`, which `parser` reads.
    pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
        let mut manifest = None;
        let mut verify = Vec::new();
        while let Some(arg) = parser.next()? {
            match arg {
                Long("verify") => verify.push(parser.value()?.into()),
                Long("help") => return Command::flag(&mut parser, "--help", Command::Help(Check::HELP)),
                Short('h') => return Command::flag(&mut parser, "-h", Command::Help(Check::HELP)),
                Value(path) if manifest.is_none() => manifest = Some(path),
                unexpected => return Err(unexpected.unexpected()),
            }
        }
        Ok(Command::Check(Check {
            input: Input::from(manifest.ok_or("missing argument MANIFEST")?),
            verify,
        }))
    }

    /// Checks the manifest, and verifies its signatures where --verify asks
    /// for it.
    pub(crate) fn run(self) -> Result<(), Failure> {
        let verifiers = match self.verify.is_empty() {
            true => Verifiers::none(),
            false => Verifiers::load(&self.verify)?,
        };
        let checked = match &self.input {
            Input::Stdin => Check::read(io::stdin().lock(), verifiers),
            Input::File(path) => {
                let file = File::open(path).map_err(|error| Failure::open(path, error))?;
                Check::read(file, verifiers)
            }
        };
        checked.map_err(|problem| match problem {
            Problem::Manifest(error) => Failure::Check {
                input: self.input,
                error,
            },
            Problem::Unverified(problem) => Failure::Unverified {
                input: self.input,
                problem,
            },
            Problem::Failed(failure) => failure,
        })
    }

    /// Reads the manifest `input` holds to its end, once, which checks
    /// every object of it. Where `verifiers` verify anything, the reader
    /// has them judge its signatures, and ends the manifest only where one
    /// of them verified. Last it has to be one that may be used now.
    /// Nothing a manifest says counts before one of its signatures
    /// verified, its validity included.
    fn read(input: impl Read, verifiers: Verifiers) -> Result<(), Problem> {
        let verify = verifiers.verify_any();
        // Without keys to verify with there is no verifier, and the reader
        // verifies nothing.
        let mut reader = match verify {
            true => Reader::open_with_verifier(input, verifiers),
            false => Reader::open_with_tee(input, verifiers),
        };
        let mut root = None;
        let mut seen = SignaturesRead::default();
        while let Some(object) = reader.next() {
            let object = object.map_err(|error| Check::problem(reader.tee_mut(), &seen, error))?;
            match object {
                Object::Root(read) => root = Some(read),
                Object::Signature(signature) => seen.add(&signature, pkcs7::MECHANISM),
                _ => {}
            }
        }
        // A reader returns the root file object first, and None only after
        // the trailer object.
        let root = root.expect("a reader returns the root file object first");
        let root = match verify {
            true => {
                let proof = reader.verified().map_err(Problem::Manifest)?;
                *root
                    .into_verified(&proof)
                    .map_err(|e| Problem::Manifest(e.into_error()))?
            }
            false => RootObject::clone(root.unverified()),
        };
        root.check_validity(Check::now_usec()).map_err(Problem::Manifest)
    }

    /// Why the reader refused the manifest with `error`: what failed in
    /// `verifiers`, where something did, which says it better, what check
    /// says of its signatures, where the error was for them, see
    /// [`SignaturesRead::refusal`], and what the library says otherwise.
    fn problem(verifiers: &mut Verifiers, seen: &SignaturesRead, error: uapi16::Error) -> Problem {
        if let Some(failure) = verifiers.take_failure() {
            return Problem::Failed(failure);
        }
        let why = verifiers.why_unverified();
        match seen.refusal(error.kind(), verifiers.wanted(), &verifiers.against(), why.as_deref()) {
            Some(refusal) => Problem::Unverified(refusal),
            None => Problem::Manifest(error),
        }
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
            Ok(Command::Check(Check {
                input: Input::Stdin, ..
            })) => None,
            Ok(Command::Check(Check {
                input: Input::File(path),
                ..
            })) => Some(path),
            other => panic!("{:?}", other),
        }
    }

    /// What the tool says of the arguments `args`, which it refuses.
    fn argument_refusal(args: &[&str]) -> String {
        parse(args).unwrap_err().to_string()
    }

    /// What check says of the signature objects `signatures`, as their
    /// mechanisms, where the reader refused the manifest with an error of
    /// the kind `kind`.
    fn refusal(kind: ErrorKind, signatures: &[&str], why: Option<&str>) -> Option<String> {
        let mut seen = SignaturesRead::default();
        for mechanism in signatures {
            seen.add(&SignatureObject::new(*mechanism), "pkcs7");
        }
        seen.refusal(kind, "pkcs7", "a.pem", why)
    }

    /// Where none of the signatures verified, check says whether the
    /// manifest has none, none of the mechanism it verifies, which names
    /// the first of another one that can go into a message as it is, or
    /// none that verified against the keys, with why where it knows. The
    /// other errors say for themselves what is wrong.
    #[test]
    fn what_is_said_of_the_signatures() {
        let unsigned = |signatures: &[&str]| refusal(ErrorKind::Unsigned, signatures, None);
        assert_eq!(unsigned(&[]).unwrap(), "not signed");
        assert_eq!(unsigned(&["openpgp"]).unwrap(), "no pkcs7 signature, only openpgp");
        // The name is exact.
        assert_eq!(unsigned(&["PKCS7"]).unwrap(), "no pkcs7 signature, only PKCS7");
        // A name that can't go into a message as it is, and the first that
        // can.
        for name in ["\x1b]0;owned\x07\x1b[2J", "\u{e9}", &"a".repeat(32)] {
            assert_eq!(
                unsigned(&[name]).unwrap(),
                "no pkcs7 signature, only signatures of other mechanisms",
                "{:?}",
                name
            );
            assert_eq!(
                unsigned(&[name, "x509 v2"]).unwrap(),
                "no pkcs7 signature, only x509 v2"
            );
        }
        let against = "no pkcs7 signature verifies against the keys of a.pem";
        assert_eq!(refusal(ErrorKind::NotVerified, &["pkcs7"], None).unwrap(), against);
        assert_eq!(
            refusal(ErrorKind::NotVerified, &["pkcs7", "openpgp"], Some("a reason")).unwrap(),
            format!("{} (a reason)", against)
        );
        for kind in [
            ErrorKind::TooManySignatures,
            ErrorKind::Manifest(uapi16::ManifestProblem::NotJson),
        ] {
            assert_eq!(refusal(kind, &["pkcs7"], Some("a reason")), None);
        }
    }

    #[test]
    fn where_the_manifest_comes_from() {
        assert_eq!(file(&["manifest"]), Some("manifest".into()));
        assert_eq!(file(&["-"]), None);
        assert_eq!(file(&["./-"]), Some("./-".into()));
        assert_eq!(file(&["--", "--help"]), Some("--help".into()));
        assert_eq!(argument_refusal(&[]), "missing argument MANIFEST");
        assert_eq!(argument_refusal(&["manifest", "dir"]), r#"unexpected argument "dir""#);
    }

    #[test]
    fn options() {
        let asks_for_help = |args: &[&str]| matches!(parse(args), Ok(Command::Help(text)) if text == Check::HELP);
        assert!(asks_for_help(&["--help"]));
        assert!(asks_for_help(&["-h"]));
        assert!(asks_for_help(&["manifest", "--help", "--frob"]));
        assert!(asks_for_help(&["manifest", "-h", "--frob"]));
        assert_eq!(
            argument_refusal(&["--help=yes"]),
            r#"unexpected argument for option '--help': "yes""#
        );
        assert_eq!(
            argument_refusal(&["-h=yes"]),
            r#"unexpected argument for option '-h': "yes""#
        );
        // The options of generate are none of check.
        assert_eq!(
            argument_refusal(&["--cross-mounts", "manifest"]),
            "invalid option '--cross-mounts'"
        );
        assert_eq!(argument_refusal(&["--features=help"]), "invalid option '--features'");
        assert_eq!(
            argument_refusal(&["--private-key=k", "m"]),
            "invalid option '--private-key'"
        );
        assert_eq!(
            argument_refusal(&["m", "--verify"]),
            "missing argument for option '--verify'"
        );
    }

    #[test]
    fn keys_to_verify_with() {
        let check = |args: &[&str]| match parse(args) {
            Ok(Command::Check(check)) => check.verify,
            other => panic!("{:?}", other),
        };
        assert!(check(&["m"]).is_empty());
        let verify = check(&["--verify=a.pem", "m", "--verify", "b.pem"]);
        assert_eq!(verify, [PathBuf::from("a.pem"), PathBuf::from("b.pem")]);
    }

    #[test]
    fn inputs_as_messages_name_them() {
        assert_eq!(Input::Stdin.to_string(), "standard input");
        assert_eq!(Input::File("a/manifest".into()).to_string(), "a/manifest");
    }
}
