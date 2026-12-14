// SPDX-License-Identifier: LGPL-2.1-or-later
//! `fsmanifest sign`: signatures for a manifest that exists.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};

use lexopt::prelude::*;
use uapi16::{Object, Reader, Writer};

use crate::check::Input;
use crate::command::Command;
use crate::failure::Failure;
use crate::generate::Output;
use crate::new_file::NewFile;
use crate::signers::{signing_help, Signers, Signing};
use crate::stdout::StandardOutput;
use crate::verify::{self, Verifiers};

/// `sign`: adds signatures to a manifest.
#[derive(Debug)]
pub(crate) struct Sign {
    /// Where the manifest is read from.
    input: Input,
    /// Where the signed manifest goes.
    output: Output,
    /// Who signs it.
    signing: Signing,
}

/// What the signed part of a manifest goes to as it is read: the signed
/// manifest, until the signed part ends, the signers, and the checks of
/// their signatures.
struct Tee<W> {
    out: Option<W>,
    signers: Signers,
    checks: Verifiers,
    /// Why it failed, where it did.
    failed: Option<Failed>,
}

/// Why a [`Tee`] failed.
enum Failed {
    /// Writing the signed manifest failed.
    Out(io::Error),
    /// A signer failed.
    Signer(Failure),
}

impl<W: Write> Write for Tee<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(out) = self.out.as_mut() else {
            return Err(io::Error::other("the signed part ended"));
        };
        if let Err(error) = out.write_all(bytes) {
            // What fails is said with the error itself, and the reader
            // gets one of the same kind.
            let kind = error.kind();
            self.failed = Some(Failed::Out(error));
            return Err(kind.into());
        }
        if let Err(error) = self.signers.write_all(bytes) {
            self.failed = self.signers.take_failure().map(Failed::Signer);
            return Err(error);
        }
        if let Err(error) = self.checks.write_all(bytes) {
            self.failed = self.checks.take_failure().map(Failed::Signer);
            return Err(error);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W> Tee<W> {
    /// The signed manifest, once the signed part ended.
    fn take_out(&mut self) -> W {
        self.out.take().expect("the signed part ends once")
    }
}

/// A writer to `out`, which holds the signed part that the reader copied
/// there, behind that signed part.
fn behind<W: Write>(out: W) -> Result<Writer<W>, uapi16::Error> {
    let mut writer = Writer::open(out);
    writer.begin_signatures()?;
    Ok(writer)
}

impl Sign {
    /// The name of the command.
    pub(crate) const NAME: &'static str = "sign";

    /// What `--help` prints for the command.
    pub(crate) const HELP: &'static str = concat!(
        "\
Usage: fsmanifest sign [OPTIONS] IN [OUT]

Adds signatures to the manifest in the file IN, or the one on standard
input with - for IN, and writes the signed manifest to the new file OUT.
Without OUT, or with - for it, the manifest goes to standard output.

A signature is over everything in front of the first signature object,
which goes to OUT byte for byte. So the signatures the manifest has stay
valid, and the new ones come behind them. A new signature vouches for
all of the signed part, also for what sign passes over and doesn't show.
The signature objects of IN are kept with their extension fields, which
no signature covers. Objects of other media types behind the first
signature object are left out.

sign refuses a manifest that check refuses for what it holds, but not
one that may not be used now. It doesn't verify the signatures the
manifest has, which check --verify does. It fails for a manifest that
has too many signature objects for the new ones.

OUT appears once the whole manifest is written and signed. An OUT that
exists already is an error. Where anything fails before then, nothing is
left under OUT's name. A run that is killed leaves nothing either, where
the file system of OUT has O_TMPFILE, and a file named .#uapi16- and a
random number next to OUT where it has none, as FAT has none.

Options:
  -h, --help       Show this help.

",
        signing_help!(),
        "
sign prints nothing on success.

Exit status: 0 on success, 2 on failure.
"
    );

    /// The command of the arguments behind `sign`, which `parser` reads.
    pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
        let mut signing = Signing::default();
        let mut input = None;
        let mut output: Option<OsString> = None;
        while let Some(arg) = parser.next()? {
            match arg {
                Long(option) if Signing::OPTIONS.contains(&option) => {
                    let option = option.to_string();
                    signing.take(&option, &mut parser)?;
                }
                Long("help") => return Command::flag(&mut parser, "--help", Command::Help(Sign::HELP)),
                Short('h') => return Command::flag(&mut parser, "-h", Command::Help(Sign::HELP)),
                Value(path) if input.is_none() => input = Some(path),
                Value(path) if output.is_none() => output = Some(path),
                unexpected => return Err(unexpected.unexpected()),
            }
        }
        let input = Input::from(input.ok_or("missing argument IN")?);
        signing.check()?;
        if !signing.signs() {
            return Err("missing --private-key".into());
        }
        Ok(Command::Sign(Sign {
            input,
            output: Output::from(output),
            signing,
        }))
    }

    /// Signs the manifest.
    pub(crate) fn run(self) -> Result<(), Failure> {
        match &self.input {
            Input::Stdin => self.write(io::stdin().lock()),
            Input::File(path) => {
                let file = File::open(path).map_err(|error| Failure::open(path, error))?;
                self.write(file)
            }
        }
    }

    /// Writes the manifest `input` holds, signed, to where it goes. A new
    /// file has no name until all of the manifest in it is written and
    /// signed, and it gets it only if nothing has it then, see [`NewFile`].
    /// It is synced, as generate syncs one. The signers start once the new
    /// file is made, so that an OUT that exists fails before a passphrase is
    /// asked for, and before anything is read.
    fn write(&self, input: impl Read) -> Result<(), Failure> {
        let path = match &self.output {
            Output::Stdout => {
                let out = StandardOutput::open().map_err(Failure::Stdout)?;
                // The library writes the signatures, and what is buffered
                // once it finishes. Where that fails with EPIPE, it stays an
                // error of standard output, which main() dies of SIGPIPE for.
                let failed = |error: uapi16::Error| match error.io_error().map(io::Error::kind) {
                    Some(io::ErrorKind::BrokenPipe) => Failure::Stdout(io::Error::from(error)),
                    _ => Failure::Message(error.to_string()),
                };
                let start = || self.signing.start();
                let out = self.sign(input, BufWriter::new(out), start, Failure::Stdout, failed)?;
                return out
                    .into_inner()
                    .map(drop)
                    .map_err(|error| Failure::Stdout(error.into_error()));
            }
            Output::File(path) => path,
        };
        let (dir, name) = Output::location(path)?;
        let io_failed = |error: io::Error| match error.kind() {
            io::ErrorKind::AlreadyExists => Failure::Exists(path.clone()),
            _ => Failure::open(path, error),
        };
        let new_file = NewFile::create(dir, name).map_err(io_failed)?;
        let failed = |error: uapi16::Error| Failure::Message(format!("{}: {}", path.display(), error));
        // Each record goes out in one write, so OUT gets a BufWriter, as
        // standard output does. It is flushed before the file gets its
        // name. What fails before drops the new file, which leaves nothing.
        let start = || self.signing.start();
        let out = self.sign(input, BufWriter::new(new_file.file()), start, io_failed, failed)?;
        out.into_inner().map_err(|error| io_failed(error.into_error()))?;
        new_file.finish().map_err(io_failed)
    }

    /// Writes the manifest `input` holds to `out`, signed, and returns
    /// `out`. `start` starts the signers, and makes what checks the new
    /// signatures, see [`Signing::start`]. `io_failed` and `failed` make
    /// failures of the errors of `out`, as the OS and as the library says
    /// them.
    fn sign<W: Write>(
        &self,
        input: impl Read,
        out: W,
        start: impl FnOnce() -> Result<(Signers, Verifiers), Failure>,
        io_failed: impl Fn(io::Error) -> Failure,
        failed: impl Fn(uapi16::Error) -> Failure,
    ) -> Result<W, Failure> {
        let (signers, checks) = start()?;
        let tee = Tee {
            out: Some(out),
            signers,
            checks,
            failed: None,
        };
        let mut reader = Reader::open_with_tee(input, tee);
        let mut writer = None;
        while let Some(object) = reader.next() {
            let object = object.map_err(|error| match reader.tee_mut().failed.take() {
                Some(Failed::Out(error)) => io_failed(error),
                Some(Failed::Signer(failure)) => failure,
                None => Failure::Check {
                    input: self.input.clone(),
                    error,
                },
            })?;
            // The signed part ended in front of the first signature object,
            // and those of the manifest go behind it as they come.
            if let Object::Signature(signature) = object {
                if writer.is_none() {
                    writer = Some(behind(reader.tee_mut().take_out()).map_err(&failed)?);
                }
                let Some(writer) = writer.as_mut() else {
                    unreachable!("the writer is there");
                };
                writer.write_signature(&signature).map_err(&failed)?;
            }
        }
        // The reader read the trailer: the manifest is whole, and only now
        // is it signed.
        let (_, mut tee) = reader.into_parts();
        let writer = match writer {
            Some(writer) => writer,
            None => behind(tee.take_out()).map_err(&failed)?,
        };
        // The signatures the manifest has went out as they are. The new
        // ones are checked against their certificates before they go out,
        // with what the checks took of the signed part.
        let mut writer = writer.with_verifier(tee.checks);
        for signature in tee.signers.finish()? {
            writer
                .write_signature(&signature)
                .map_err(|error| verify::refused(error, writer.verifier(), &failed))?;
        }
        writer.finish().map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signers::test_key;

    /// What `sign` makes of the arguments `args` behind its name.
    fn parse(args: &[&str]) -> Result<Command, lexopt::Error> {
        Sign::parse(lexopt::Parser::from_args(args.iter().copied()))
    }

    /// What the tool says of the arguments `args`, which it refuses.
    fn refusal(args: &[&str]) -> String {
        parse(args).unwrap_err().to_string()
    }

    /// sign checks each new signature against the certificates of its
    /// checks before the signature goes out: with those of another
    /// certificate than the signer's, it fails with NotVerified, and with
    /// the signer's own, it signs.
    #[test]
    fn new_signatures_are_checked() {
        let manifest = concat!(
            "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
            "\x1e{\"name\":\"a\"}\n",
            "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
        );
        let (key, certificate) = (test_key("ec.key"), test_key("ec.crt"));
        let args = [
            "--private-key",
            key.to_str().unwrap(),
            "--certificate",
            certificate.to_str().unwrap(),
            "-",
        ];
        let Ok(Command::Sign(sign)) = parse(&args) else {
            panic!("{:?}", parse(&args));
        };
        let kind = |error: uapi16::Error| Failure::Message(format!("{:?}", error.kind()));
        for (checked_against, verifies) in [("ec-p384.crt", false), ("ec.crt", true)] {
            let path = test_key(checked_against);
            let start = || Ok((sign.signing.start()?.0, Verifiers::load(&[path])?));
            match sign.sign(manifest.as_bytes(), Vec::new(), start, Failure::Stdout, kind) {
                Err(Failure::Libcrypto(problem)) => {
                    eprintln!("skipping new_signatures_are_checked: {}", problem);
                    return;
                }
                Err(Failure::Message(message)) => assert!(!verifies && message == "NotVerified", "{}", message),
                Ok(signed) => {
                    assert!(verifies);
                    let objects = Reader::open(&signed[..]).collect::<Result<Vec<_>, _>>().unwrap();
                    let signatures = objects.iter().filter(|object| matches!(object, Object::Signature(_)));
                    assert_eq!(signatures.count(), 1);
                }
                Err(other) => panic!("{}", other),
            }
        }
    }

    #[test]
    fn command_lines() {
        let sign = |args: &[&str]| match parse(args) {
            Ok(Command::Sign(sign)) => (sign.input.to_string(), format!("{:?}", sign.output)),
            other => panic!("{:?}", other),
        };
        assert_eq!(
            sign(&["--private-key=k", "--certificate=c", "in"]),
            ("in".to_string(), "Stdout".to_string())
        );
        assert_eq!(
            sign(&["--private-key=k", "--certificate=c", "-", "-"]),
            ("standard input".to_string(), "Stdout".to_string())
        );
        assert_eq!(
            sign(&["in", "out", "--private-key=k", "--certificate=c"]),
            ("in".to_string(), r#"File("out")"#.to_string())
        );
        assert_eq!(refusal(&[]), "missing argument IN");
        assert_eq!(refusal(&["--private-key=k", "--certificate=c"]), "missing argument IN");
        assert_eq!(refusal(&["in"]), "missing --private-key");
        assert_eq!(refusal(&["in", "out", "more"]), r#"unexpected argument "more""#);
        assert_eq!(refusal(&["in", "--features=help"]), "invalid option '--features'");
        assert_eq!(
            refusal(&["in", "--private-key=k"]),
            "every --private-key needs a --certificate, and the other way round"
        );
        let help = |args: &[&str]| matches!(parse(args), Ok(Command::Help(text)) if text == Sign::HELP);
        assert!(help(&["--help"]));
        assert!(help(&["in", "-h", "--frob"]));
    }
}
