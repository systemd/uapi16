// SPDX-License-Identifier: LGPL-2.1-or-later
//! `fsmanifest generate`: the manifest of a directory and everything below
//! it.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use lexopt::prelude::*;
use uapi16::{AddFlags, ErrorKind, Features, ManifestOptions, ManifestReport, ManifestWriter};

use crate::command::Command;
use crate::failure::Failure;
use crate::signers::{signing_help, Signers, Signing};
use crate::stdout::StandardOutput;
use crate::verify::{self, Verifiers};
use crate::NAME;

/// What `--features` asks for.
#[derive(Debug)]
enum FeatureRequest {
    /// `help`: the names of the features, and no manifest.
    Names,
    /// A list of names: a manifest that records these features.
    Record(Features),
}

impl FeatureRequest {
    /// What asks for the names of the features.
    const NAMES: &'static str = "help";
    /// What stands for the default features in a list.
    const DEFAULT: &'static str = "default";
    /// What stands for no features in a list.
    const NONE: &'static str = "none";
    /// What separates the names of a list.
    const SEPARATOR: char = ',';
}

impl FromStr for FeatureRequest {
    type Err = lexopt::Error;

    /// The request of the value `list` of `--features`: `help`, or names
    /// of features as the specification has them, with `default` for the
    /// default ones and `none` for no features. A list without a name in
    /// it is refused, so that no features are recorded only where `none`
    /// asks for it.
    fn from_str(list: &str) -> Result<FeatureRequest, lexopt::Error> {
        if list == FeatureRequest::NAMES {
            return Ok(FeatureRequest::Names);
        }
        list.split(FeatureRequest::SEPARATOR)
            .try_fold(Features::NONE, |features, name| {
                let named = match name {
                    FeatureRequest::DEFAULT => Features::DEFAULT,
                    FeatureRequest::NONE => Features::NONE,
                    name => name.parse().map_err(|_| format!("unknown feature {:?}", name))?,
                };
                Ok(features | named)
            })
            .map(FeatureRequest::Record)
    }
}

/// Where a manifest goes that generate or sign writes.
#[derive(Debug)]
pub(crate) enum Output {
    /// To standard output.
    Stdout,
    /// Into a new file, which gets its name once the whole manifest is
    /// written.
    File(PathBuf),
}

impl Output {
    /// What a command line has in place of a file for standard output.
    const STDOUT: &'static str = "-";

    /// The directory the new file `path` goes into and the name it gets
    /// there.
    pub(crate) fn location(path: &Path) -> Result<(&Path, &Path), Failure> {
        // Path::file_name() passes over a slash and a `.` at the end of a
        // path, which say that it names a directory.
        let name = path
            .file_name()
            .filter(|name| path.as_os_str().as_encoded_bytes().ends_with(name.as_encoded_bytes()))
            .ok_or_else(|| Failure::NotFileName(path.to_path_buf()))?;
        // A name alone is a file in the current directory.
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        Ok((dir, Path::new(name)))
    }
}

impl From<Option<OsString>> for Output {
    /// The output the argument MANIFEST of a command line names.
    fn from(manifest: Option<OsString>) -> Output {
        match manifest {
            Some(path) if path != Output::STDOUT => Output::File(path.into()),
            _ => Output::Stdout,
        }
    }
}

/// `generate`: writes the manifest of a directory and everything below it.
#[derive(Debug)]
pub(crate) struct Generate {
    /// The directory the manifest describes.
    dir: PathBuf,
    /// Where the manifest goes.
    output: Output,
    /// What the manifest records.
    features: Features,
    /// How the directory is walked.
    flags: AddFlags,
    /// Who signs the manifest.
    signing: Signing,
}

impl Generate {
    /// The name of the command.
    pub(crate) const NAME: &'static str = "generate";

    /// What `--help` prints for the command.
    pub(crate) const HELP: &'static str = concat!(
        "\
Usage: fsmanifest generate [OPTIONS] DIR [MANIFEST]

Writes the manifest of the directory DIR and everything below it to the
new file MANIFEST. Without MANIFEST, or with - for it, the manifest goes
to standard output.

MANIFEST appears once the whole manifest is written. A MANIFEST that
exists already is an error. A MANIFEST inside DIR is not listed in the
manifest. A file inside DIR that standard output is redirected to is
listed, so give MANIFEST instead.

A manifest of a large tree takes room on disk while it is built, in a
file without a name next to MANIFEST. Where its file system can't make
one, as FAT, exFAT and NFS can't, and for standard output, it is in the
directory TMPDIR names or, without TMPDIR, in /var/tmp. TMPDIR has to be
a trusted directory, since whoever controls it can change the manifest.

Options:
  --features=LIST  Record the features of LIST, a list of their names
                   with commas between them. default stands for the
                   default features, as in
                   --features=default,mtime,user-xattr, and none for no
                   features. Without the option the manifest records
                   the default features. --features=help lists the
                   names and marks the default ones.
  --cross-mounts   Walk into mount points. Without the option a
                   directory that is a mount point is recorded as an
                   empty directory.
  --graceful       Leave out files that a manifest can't hold as they
                   are, such as one whose name it can't hold, and files
                   that may not be read, a directory with everything
                   below it, instead of failing. A file whose data may
                   not be read is recorded without its hash.
  --only-available-features
                   Record only the features that the file systems
                   provide, and leave out every other one of LIST
                   instead of failing. A feature one of them can't
                   provide is left out for all files.
  -h, --help       Show this help.

",
        signing_help!(),
        "
A field that has no value a manifest can hold is left out, such as a
modification time before 1970. generate prints nothing on success, and
says on standard error how many files and fields it left out.

Exit status: 0 on success, 2 on failure.
"
    );

    /// What `--features=help` prints behind the name of a default feature.
    const DEFAULT_MARK: &'static str = " (default)";

    /// What `--features=help` prints below the names of the features.
    const FEATURES_NOTE: &'static str = "
The gpt-* names are for manifests of partitions, and generate refuses
them for a tree. A list also takes default for the default features and
none for no features.
";

    /// What `--features=help` prints: the name of every feature the
    /// library has, each at the start of a line of its own and the default
    /// ones with the mark behind them, and the note below them.
    pub(crate) fn features_help() -> String {
        // The library lists both in the order of the names.
        let mut defaults = Features::DEFAULT.names().peekable();
        let mut help = String::new();
        for name in Features::ALL.names() {
            help.push_str(name);
            if defaults.next_if_eq(&name).is_some() {
                help.push_str(Generate::DEFAULT_MARK);
            }
            help.push('\n');
        }
        help.push_str(Generate::FEATURES_NOTE);
        help
    }

    /// The command of the arguments behind `generate`, which `parser`
    /// reads.
    pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
        let mut features = Features::DEFAULT;
        let mut flags = AddFlags::NONE;
        let mut signing = Signing::default();
        let mut dir = None;
        let mut manifest = None;
        while let Some(arg) = parser.next()? {
            match arg {
                Long(option) if Signing::OPTIONS.contains(&option) => {
                    let option = option.to_string();
                    signing.take(&option, &mut parser)?;
                }
                Long("features") => match parser.value()?.string()?.parse()? {
                    FeatureRequest::Names => return Ok(Command::Features),
                    FeatureRequest::Record(listed) => features = listed,
                },
                Long("cross-mounts") => flags |= AddFlags::CROSS_MOUNTS,
                Long("graceful") => flags |= AddFlags::GRACEFUL,
                Long("only-available-features") => flags |= AddFlags::ONLY_AVAILABLE_FEATURES,
                Long("help") => return Command::flag(&mut parser, "--help", Command::Help(Generate::HELP)),
                Short('h') => return Command::flag(&mut parser, "-h", Command::Help(Generate::HELP)),
                Value(path) if dir.is_none() => dir = Some(PathBuf::from(path)),
                Value(path) if manifest.is_none() => manifest = Some(path),
                unexpected => return Err(unexpected.unexpected()),
            }
        }
        let dir = dir.ok_or("missing argument DIR")?;
        signing.check()?;
        Ok(Command::Generate(Generate {
            dir,
            output: Output::from(manifest),
            features,
            flags,
            signing,
        }))
    }

    /// Opens the directory `path`, and nothing that is no directory: a path
    /// with a slash at its end is one the kernel takes for a directory
    /// only, as with O_DIRECTORY. So a FIFO fails here instead of blocking,
    /// and a device node is not opened.
    fn open_dir(path: &Path) -> Result<File, Failure> {
        File::open(path.join("")).map_err(|error| Failure::open(path, error))
    }

    /// Writes the manifest, and says on standard error what it leaves out.
    pub(crate) fn run(self) -> Result<(), Failure> {
        let top = Generate::open_dir(&self.dir)?;
        let mut options = ManifestOptions::new();
        options.features(self.features);
        let report = match &self.output {
            Output::Stdout => {
                let out = StandardOutput::open().map_err(Failure::Stdout)?;
                let writer = options.open(out).map_err(Failure::Generate)?;
                self.write(writer, &top, || self.signing.start(), Failure::Generate)?
            }
            Output::File(path) => {
                let (dir, name) = Output::location(path)?;
                let dir = Generate::open_dir(dir)?;
                let failed = |error: uapi16::Error| match error.kind() {
                    ErrorKind::Exists => Failure::Exists(path.clone()),
                    _ => Failure::Generate(error),
                };
                // The file is on disk before it gets its name. Its name can
                // be taken when the writer is made or when the file gets it.
                let writer = options.sync(true).create_at(&dir, name).map_err(failed)?;
                self.write(writer, &top, || self.signing.start(), failed)?
            }
        };
        Generate::report_omitted(&report);
        Ok(())
    }

    /// Writes the manifest of the tree `top` with `writer`, signed where
    /// the command line asks for it, and returns what it lists. `start`
    /// starts the signers, and makes what checks the new signatures, see
    /// [`Signing::start`]. `failed` makes a failure of what the library
    /// says. The signers start once the manifest has a place, and before
    /// the tree is walked, so that a MANIFEST that exists fails before a
    /// passphrase is asked for, and a key that can't be used fails before
    /// the walk.
    fn write<W: Write>(
        &self,
        writer: ManifestWriter<W>,
        top: &File,
        start: impl FnOnce() -> Result<(Signers, Verifiers), Failure>,
        failed: impl Fn(uapi16::Error) -> Failure,
    ) -> Result<ManifestReport, Failure> {
        let signing = match self.signing.signs() {
            true => Some(start()?),
            false => None,
        };
        let writer = writer.add_tree(top, self.flags).map_err(|error| failed(error.into()))?;
        let Some((mut signers, checks)) = signing else {
            return writer.finish().map(|(_, report)| report).map_err(failed);
        };
        // Set before the signed part is written, the checks take it there,
        // and the writer adds no signature that they don't verify.
        let signed = writer.with_verifier(checks).finish_signed_part(&mut signers);
        let (mut writer, report) = signed.map_err(|error| signers.take_failure().unwrap_or_else(|| failed(error)))?;
        for signature in signers.finish()? {
            writer
                .add_signature(&signature)
                .map_err(|error| verify::refused(error, writer.verifier(), &failed))?;
        }
        writer.finish().map_err(failed)?;
        Ok(report)
    }

    /// Says on standard error what the manifest that `report` is of leaves
    /// out: files that a manifest can't hold as they are or that may not be
    /// read, fields that have no value a manifest can hold or that may not
    /// be read, and features that a file system can't provide.
    fn report_omitted(report: &ManifestReport) {
        let mut err = io::stderr().lock();
        let _ = match report.entries_omitted() {
            0 => Ok(()),
            1 => writeln!(
                err,
                "{}: left out 1 file that a manifest can't hold or that may not be read",
                NAME
            ),
            files => writeln!(
                err,
                "{}: left out {} files that a manifest can't hold or that may not be read",
                NAME, files
            ),
        };
        let _ = match report.fields_omitted() {
            0 => Ok(()),
            1 => writeln!(
                err,
                "{}: left out 1 field that has no value a manifest can hold or that may not be read",
                NAME
            ),
            fields => writeln!(
                err,
                "{}: left out {} fields that have no value a manifest can hold or that may not be read",
                NAME, fields
            ),
        };
        let dropped: Vec<&str> = report.features_dropped().names().collect();
        let _ = match dropped.as_slice() {
            [] => Ok(()),
            [feature] => writeln!(
                err,
                "{}: left out the feature {}, which a file system can't provide",
                NAME, feature
            ),
            features => writeln!(
                err,
                "{}: left out the features {}, which a file system can't provide",
                NAME,
                features.join(",")
            ),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signers::test_key;
    use std::fs;

    impl Output {
        /// The file the manifest goes into, none for standard output.
        fn file(&self) -> Option<&Path> {
            match self {
                Output::Stdout => None,
                Output::File(path) => Some(path),
            }
        }
    }

    /// What `generate` makes of the arguments `args` behind its name.
    fn parse(args: &[&str]) -> Result<Command, lexopt::Error> {
        Generate::parse(lexopt::Parser::from_args(args.iter().copied()))
    }

    /// The command the arguments `args` ask for, which writes a manifest.
    fn generate(args: &[&str]) -> Generate {
        match parse(args) {
            Ok(Command::Generate(generate)) => generate,
            other => panic!("{:?}", other),
        }
    }

    /// What the tool says of the arguments `args`, which it refuses.
    fn refusal(args: &[&str]) -> String {
        parse(args).unwrap_err().to_string()
    }

    /// A directory of its own below the temporary directory, removed with
    /// everything in it when the test ends, also where it fails.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let path = std::env::temp_dir().join(format!("fsmanifest-{}-{}", name, std::process::id()));
            // What a test of the same name in a process of the same number
            // left behind.
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// generate checks each new signature against the certificates of its
    /// checks before it adds the signature: with those of another
    /// certificate than the signer's, it fails with NotVerified, and with
    /// the signer's own, it signs.
    #[test]
    fn new_signatures_are_checked() {
        let dir = TempDir::new("checks");
        fs::write(dir.0.join("a"), b"a").unwrap();
        let (key, certificate) = (test_key("ec.key"), test_key("ec.crt"));
        let generate = generate(&[
            "--private-key",
            key.to_str().unwrap(),
            "--certificate",
            certificate.to_str().unwrap(),
            dir.0.to_str().unwrap(),
        ]);
        let top = File::open(&dir.0).unwrap();
        let kind = |error: uapi16::Error| Failure::Message(format!("{:?}", error.kind()));
        for (checked_against, verifies) in [("ec-p384.crt", false), ("ec.crt", true)] {
            let writer = ManifestOptions::new().open(Vec::new()).unwrap();
            let path = test_key(checked_against);
            let start = || Ok((generate.signing.start()?.0, Verifiers::load(&[path])?));
            match generate.write(writer, &top, start, kind) {
                Err(Failure::Libcrypto(problem)) => {
                    eprintln!("skipping new_signatures_are_checked: {}", problem);
                    break;
                }
                Err(Failure::Message(message)) => assert!(!verifies && message == "NotVerified", "{}", message),
                Ok(report) => assert!(verifies && report.files() == 1),
                Err(other) => panic!("{}", other),
            }
        }
    }

    #[test]
    fn where_the_manifest_goes() {
        let file = |args: &[&str]| generate(args).output.file().map(Path::to_path_buf);
        assert_eq!(file(&["dir"]), None);
        assert_eq!(file(&["dir", "-"]), None);
        assert_eq!(file(&["dir", "out"]), Some("out".into()));
        assert_eq!(file(&["dir", "./-"]), Some("./-".into()));
        assert_eq!(generate(&["dir", "out"]).dir, Path::new("dir"));
        // After `--` an argument is no option.
        let dashes = generate(&["--", "--help", "--graceful"]);
        assert_eq!(dashes.dir, Path::new("--help"));
        assert_eq!(dashes.output.file(), Some(Path::new("--graceful")));
        assert_eq!(dashes.flags, AddFlags::NONE);
        assert!(!dashes.signing.signs());
        assert_eq!(refusal(&[]), "missing argument DIR");
        assert_eq!(refusal(&["--graceful"]), "missing argument DIR");
        assert_eq!(refusal(&["dir", "out", "more"]), r#"unexpected argument "more""#);
    }

    #[test]
    fn options() {
        let asked = |args: &[&str]| {
            let generate = generate(args);
            (generate.features, generate.flags)
        };
        assert_eq!(asked(&["dir"]), (Features::DEFAULT, AddFlags::NONE));
        assert_eq!(
            asked(&["--cross-mounts", "dir"]),
            (Features::DEFAULT, AddFlags::CROSS_MOUNTS)
        );
        assert_eq!(asked(&["dir", "--graceful"]), (Features::DEFAULT, AddFlags::GRACEFUL));
        let both = AddFlags::CROSS_MOUNTS | AddFlags::GRACEFUL;
        assert_eq!(
            asked(&["--graceful", "dir", "--cross-mounts"]),
            (Features::DEFAULT, both)
        );
        assert_eq!(
            asked(&["dir", "--only-available-features"]),
            (Features::DEFAULT, AddFlags::ONLY_AVAILABLE_FEATURES)
        );
        let all = both | AddFlags::ONLY_AVAILABLE_FEATURES;
        assert_eq!(
            asked(&["--only-available-features", "--graceful", "dir", "--cross-mounts"]),
            (Features::DEFAULT, all)
        );
        assert_eq!(asked(&["--features=mtime", "dir"]), (Features::MTIME, AddFlags::NONE));
        assert_eq!(asked(&["--features=none", "dir"]), (Features::NONE, AddFlags::NONE));
        assert_eq!(
            asked(&["--features", "mtime", "dir"]),
            (Features::MTIME, AddFlags::NONE)
        );
        // The last list counts.
        let lists = ["--features=mtime", "dir", "--features=size"];
        assert_eq!(asked(&lists), (Features::SIZE, AddFlags::NONE));
        assert_eq!(refusal(&["--frob", "dir"]), "invalid option '--frob'");
        assert_eq!(refusal(&["-g", "dir"]), "invalid option '-g'");
        assert_eq!(refusal(&["--replace", "dir"]), "invalid option '--replace'");
        assert_eq!(
            refusal(&["dir", "--features"]),
            "missing argument for option '--features'"
        );
    }

    #[test]
    fn flags_take_no_value() {
        for (args, option) in [
            (&["--graceful=yes", "dir"][..], "--graceful"),
            (&["dir", "--graceful=yes"], "--graceful"),
            (&["--cross-mounts=yes", "dir"], "--cross-mounts"),
            (&["dir", "--cross-mounts=yes"], "--cross-mounts"),
            (&["--only-available-features=yes", "dir"], "--only-available-features"),
            (&["dir", "--only-available-features=yes"], "--only-available-features"),
            (&["--help=yes"], "--help"),
            (&["dir", "--help=yes"], "--help"),
            (&["-h=yes"], "-h"),
            (&["dir", "-hyes"], "-h"),
        ] {
            let message = format!(r#"unexpected argument for option '{}': "yes""#, option);
            assert_eq!(refusal(args), message, "{:?}", args);
        }
    }

    #[test]
    fn help() {
        let asks_for_help = |args: &[&str]| matches!(parse(args), Ok(Command::Help(text)) if text == Generate::HELP);
        assert!(asks_for_help(&["--help"]));
        assert!(asks_for_help(&["-h"]));
        // Whatever comes behind it, and without a DIR.
        assert!(asks_for_help(&["dir", "out", "--help", "--frob"]));
        assert!(asks_for_help(&["dir", "out", "-h", "--frob"]));
        assert!(matches!(parse(&["--features=help"]), Ok(Command::Features)));
        assert!(matches!(
            parse(&["--features", "help", "--frob"]),
            Ok(Command::Features)
        ));
        // What comes before it is read first.
        assert_eq!(refusal(&["--frob", "--help"]), "invalid option '--frob'");
    }

    #[test]
    fn the_names_of_the_features() {
        let help = Generate::features_help();
        let (names, note) = help.split_once("\n\n").unwrap();
        assert_eq!(format!("\n{}", note), Generate::FEATURES_NOTE);
        // A line starts with the name of a feature, and the default ones
        // have the mark behind it.
        let mut listed = Features::NONE;
        let mut marked = Features::NONE;
        for line in names.lines() {
            let (name, mark) = match line.strip_suffix(Generate::DEFAULT_MARK) {
                Some(name) => (name, true),
                None => (line, false),
            };
            let feature: Features = name.parse().unwrap();
            assert_eq!(listed & feature, Features::NONE, "{}", line);
            listed |= feature;
            if mark {
                marked |= feature;
            }
        }
        assert_eq!((listed, marked), (Features::ALL, Features::DEFAULT));
    }

    #[test]
    fn feature_lists() {
        let record = |list: &str| match list.parse::<FeatureRequest>() {
            Ok(FeatureRequest::Record(features)) => Ok(features),
            Ok(FeatureRequest::Names) => panic!("{} asks for the names", list),
            Err(e) => Err(e.to_string()),
        };
        assert!(matches!("help".parse(), Ok(FeatureRequest::Names)));
        assert_eq!(record("default"), Ok(Features::DEFAULT));
        assert_eq!(record("size"), Ok(Features::SIZE));
        let listed = Features::DEFAULT | Features::MTIME | Features::USER_XATTR;
        assert_eq!(record("default,mtime,user-xattr"), Ok(listed));
        assert_eq!(record("mtime,default,mtime"), Ok(Features::DEFAULT | Features::MTIME));
        // `none` stands for no features, alone and next to names.
        assert_eq!(record("none"), Ok(Features::NONE));
        assert_eq!(record("none,mtime"), Ok(Features::MTIME));
        assert_eq!(record("size,none,mtime"), Ok(Features::SIZE | Features::MTIME));
        assert_eq!(record("default,none"), Ok(Features::DEFAULT));
        assert_eq!(record("none,none"), Ok(Features::NONE));
        // Every name the library has is one a list takes.
        for name in Features::ALL.names() {
            assert_eq!(record(name), Ok(name.parse().unwrap()), "{}", name);
        }
        assert_eq!(record("mtimes"), Err(r#"unknown feature "mtimes""#.into()));
        assert_eq!(record("size,MTIME"), Err(r#"unknown feature "MTIME""#.into()));
        // `help` is the whole value, and no name of a list.
        assert_eq!(record("size,help"), Err(r#"unknown feature "help""#.into()));
        // A list without a name in it is not `none`.
        assert_eq!(record(""), Err(r#"unknown feature """#.into()));
        assert_eq!(record(","), Err(r#"unknown feature """#.into()));
        assert_eq!(record("size,"), Err(r#"unknown feature """#.into()));
        assert_eq!(record("none,"), Err(r#"unknown feature """#.into()));
        assert_eq!(record("None"), Err(r#"unknown feature "None""#.into()));
        assert_eq!(record("size, mtime"), Err(r#"unknown feature " mtime""#.into()));
    }

    #[test]
    fn the_location_of_a_new_file() {
        let location = |path: &'static str| Output::location(Path::new(path)).map_err(|e| e.to_string());
        assert_eq!(location("out"), Ok((Path::new("."), Path::new("out"))));
        assert_eq!(location("./out"), Ok((Path::new("."), Path::new("out"))));
        assert_eq!(location("a/b/out"), Ok((Path::new("a/b"), Path::new("out"))));
        assert_eq!(location("/out"), Ok((Path::new("/"), Path::new("out"))));
        assert_eq!(location("../out"), Ok((Path::new(".."), Path::new("out"))));
        for path in ["", ".", "..", "/", "a/..", "out/", "out/.", "out//", "a/out/./"] {
            let message = format!("{}: not the name of a file", path);
            assert_eq!(location(path), Err(message), "{}", path);
        }
    }
}
