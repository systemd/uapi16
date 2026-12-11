// SPDX-License-Identifier: LGPL-2.1-or-later
//! fsmanifest as a program: what it writes, what it says on standard error
//! and what it exits with.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uapi16::{
    Features, FileObject, InodeType, Object, Order, Reader, RootObject, Sha256, SignatureObject, Writer,
    MAX_RECORD_SIZE,
};

/// What the tool exits with on success.
const SUCCESS: Option<i32> = Some(0);
/// What it exits with when it fails.
const TROUBLE: Option<i32> = Some(2);
/// What every line the tool says on standard error starts with.
const SAYS: &str = "fsmanifest: ";

/// The root file object that says nothing but that this is a manifest.
const ROOT: &str = r#"{"mediaType":"application/vnd.uapi.16.manifest"}"#;
/// The root file object of a manifest that declares the code point order.
const ORDERED_ROOT: &str = r#"{"mediaType":"application/vnd.uapi.16.manifest","order":"codepoint"}"#;
/// The trailer object.
const TRAILER: &str = r#"{"mediaType":"application/vnd.uapi.16.trailer"}"#;
/// A signature object, whose data is the signature of nothing.
const SIGNATURE: &str = r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"pkcs7","data":"AAAA"}"#;

/// A directory of its own below the temporary directory, removed with
/// everything in it when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(test: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("fsmanifest-{}-{}", test, std::process::id()));
        // What a test of the same name in a process of the same number
        // left behind.
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        TempDir(path)
    }

    /// The path of `name` in the directory, as an argument of the tool.
    fn path(&self, name: &str) -> String {
        self.0.join(name).into_os_string().into_string().unwrap()
    }

    /// Makes a tree in the directory and returns its path: a file, a
    /// directory with a file and with a second name of the first file, and
    /// a symbolic link.
    fn tree(&self) -> String {
        let tree = self.0.join("tree");
        fs::create_dir_all(tree.join("dir")).unwrap();
        fs::write(tree.join("file"), "hello\n").unwrap();
        fs::write(tree.join("dir/inner"), "inner\n").unwrap();
        fs::hard_link(tree.join("file"), tree.join("dir/hard")).unwrap();
        symlink("file", tree.join("link")).unwrap();
        self.path("tree")
    }

    /// The names of the entries of the directory, sorted.
    fn entries(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A run of the tool that ended.
#[derive(Debug)]
struct Run {
    /// What it exited with, none if a signal ended it.
    status: Option<i32>,
    /// What it wrote to standard output.
    stdout: Vec<u8>,
    /// What it said on standard error.
    stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Run {
        Run {
            status: output.status.code(),
            stdout: output.stdout,
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

impl Run {
    /// The tool with the arguments `args`, not started yet.
    fn tool<S: AsRef<OsStr>>(args: &[S]) -> Command {
        let mut tool = Command::new(env!("CARGO_BIN_EXE_fsmanifest"));
        tool.args(args);
        tool
    }

    /// Runs `tool` to its end.
    fn ended(tool: &mut Command) -> Run {
        tool.output().unwrap().into()
    }

    /// Runs the tool with the arguments `args` and nothing on standard
    /// input.
    fn new<S: AsRef<OsStr>>(args: &[S]) -> Run {
        Run::ended(Run::tool(args).stdin(Stdio::null()))
    }

    /// Runs the tool with the arguments `args` and with `input` on
    /// standard input, which is a pipe.
    fn fed(args: &[&str], input: &[u8]) -> Run {
        let mut tool = Run::tool(args);
        tool.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut tool = tool.spawn().unwrap();
        let mut stdin = tool.stdin.take().unwrap();
        std::thread::scope(|scope| {
            // A tool that fails stops reading, and the write fails then.
            scope.spawn(move || {
                let _ = stdin.write_all(input);
            });
            tool.wait_with_output().unwrap().into()
        })
    }

    /// What the run wrote to standard output: it succeeded, and said
    /// nothing on standard error.
    #[track_caller]
    fn output(self) -> Vec<u8> {
        assert_eq!((self.status, self.stderr.as_str()), (SUCCESS, ""));
        self.stdout
    }

    /// What the run wrote to standard output: it succeeded, and said the
    /// one line `line` on standard error.
    #[track_caller]
    fn output_with(self, line: &str) -> Vec<u8> {
        let stderr = format!("{}{}\n", SAYS, line);
        assert_eq!((self.status, self.stderr), (SUCCESS, stderr));
        self.stdout
    }

    /// The manifest the run wrote to standard output.
    #[track_caller]
    fn manifest(self) -> Manifest {
        Manifest::read(&self.output())
    }

    /// Asserts that the run succeeded without a word: nothing on standard
    /// output, and nothing on standard error.
    #[track_caller]
    fn silent(self) {
        assert_eq!(self.output(), b"");
    }

    /// What the run said on standard error: it failed, said one line, and
    /// wrote nothing to standard output.
    #[track_caller]
    fn failure(self) -> String {
        assert_eq!(
            (self.status, self.stdout.as_slice()),
            (TROUBLE, &b""[..]),
            "{}",
            self.stderr
        );
        let line = self.stderr.strip_prefix(SAYS).and_then(|line| line.strip_suffix('\n'));
        match line {
            Some(line) if !line.contains('\n') => line.to_string(),
            _ => panic!("{:?}", self.stderr),
        }
    }
}

/// A manifest read to its end.
struct Manifest {
    root: RootObject,
    files: Vec<FileObject>,
}

impl Manifest {
    /// Reads the manifest `bytes`, which has no signature objects, so its
    /// objects say what they say unverified.
    #[track_caller]
    fn read(bytes: &[u8]) -> Manifest {
        let mut reader = Reader::open(bytes);
        let root = match reader.next().map(Result::unwrap) {
            Some(Object::Root(root)) => RootObject::clone(root.unverified()),
            other => panic!("{:?}", other),
        };
        let files = reader.by_ref().map(|object| match object.unwrap() {
            Object::File(file) => FileObject::clone(file.unverified()),
            other => panic!("{:?}", other),
        });
        Manifest {
            root,
            files: files.collect(),
        }
    }

    /// The names of the file objects, in the order of the manifest.
    fn names(&self) -> Vec<&str> {
        self.files.iter().map(|file| file.name().as_str()).collect()
    }

    /// The file object with the name `name`.
    fn file(&self, name: &str) -> &FileObject {
        let named = |file: &&FileObject| file.name().as_str() == name;
        self.files.iter().find(named).unwrap()
    }
}

/// The JSON text sequence of `records`: each behind a record separator and
/// with a newline at its end.
fn sequence(records: &[&str]) -> Vec<u8> {
    let mut sequence = Vec::new();
    for record in records {
        sequence.push(uapi16::RECORD_SEPARATOR);
        sequence.extend_from_slice(record.as_bytes());
        sequence.push(b'\n');
    }
    sequence
}

/// The root file object of a manifest with the fields `fields`.
fn root_with(fields: &str) -> String {
    format!(r#"{{"mediaType":"application/vnd.uapi.16.manifest",{}}}"#, fields)
}

/// A day.
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The time `time` in microseconds since the epoch, as the validity of a
/// manifest counts it.
fn usec(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH).unwrap().as_micros()
}

#[test]
fn describes_itself() {
    let help = String::from_utf8(Run::new(&["--help"]).output()).unwrap();
    assert!(help.starts_with("Usage: fsmanifest generate "), "{}", help);
    // `-h` is short for `--help`.
    assert_eq!(Run::new(&["-h"]).output(), help.as_bytes());
    for (command, usage) in [
        ("generate", "fsmanifest generate [OPTIONS] DIR [MANIFEST]\n"),
        ("check", "fsmanifest check [OPTIONS] MANIFEST\n"),
        ("sign", "fsmanifest sign [OPTIONS] IN [OUT]\n"),
    ] {
        let command_help = String::from_utf8(Run::new(&[command, "--help"]).output()).unwrap();
        assert!(
            command_help.starts_with(&format!("Usage: {}\n", usage)),
            "{}",
            command_help
        );
        assert_eq!(Run::new(&[command, "-h"]).output(), command_help.as_bytes());
        // The help of the tool has the usage of each command.
        assert!(help.contains(usage), "{}", help);
    }
    let version = format!("fsmanifest {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(Run::new(&["--version"]).output(), version.as_bytes());
}

#[test]
fn refuses_a_command_line_it_does_not_take() {
    for (args, message) in [
        (&[][..], "missing command (try --help)"),
        (&["frob"], r#"unknown command "frob""#),
        (&["--frob"], "invalid option '--frob'"),
        (&["-V"], "invalid option '-V'"),
        (&["help"], r#"unknown command "help""#),
        (&["-h=yes"], r#"unexpected argument for option '-h': "yes""#),
        (&["generate", "-hyes"], r#"unexpected argument for option '-h': "yes""#),
        (&["generate"], "missing argument DIR"),
        (&["generate", "a", "b", "c"], r#"unexpected argument "c""#),
        (&["generate", "--replace", "a", "b"], "invalid option '--replace'"),
        (
            &["generate", "--graceful=yes", "a"],
            r#"unexpected argument for option '--graceful': "yes""#,
        ),
        (&["--help=yes"], r#"unexpected argument for option '--help': "yes""#),
        (
            &["--version=yes"],
            r#"unexpected argument for option '--version': "yes""#,
        ),
        (
            &["generate", "--help=yes"],
            r#"unexpected argument for option '--help': "yes""#,
        ),
        (
            &["check", "--help=yes"],
            r#"unexpected argument for option '--help': "yes""#,
        ),
        (
            &["generate", "a", "--features"],
            "missing argument for option '--features'",
        ),
        (
            &["generate", "--features", "mtimes", "a"],
            r#"unknown feature "mtimes""#,
        ),
        (&["check"], "missing argument MANIFEST"),
        (&["check", "a", "b"], r#"unexpected argument "b""#),
        (&["check", "--cross-mounts", "a"], "invalid option '--cross-mounts'"),
        (&["sign"], "missing argument IN"),
        (&["sign", "in"], "missing --private-key"),
        (
            &["generate", "--private-key=k", "a"],
            "every --private-key needs a --certificate, and the other way round",
        ),
        (
            &["sign", "--certificate=c", "in"],
            "every --private-key needs a --certificate, and the other way round",
        ),
        (&["check", "--private-key=k", "a"], "invalid option '--private-key'"),
    ] {
        assert_eq!(Run::new(args).failure(), message, "{:?}", args);
    }
}

#[test]
fn generate_writes_to_standard_output() {
    let tmp = TempDir::new("stdout");
    let tree = tmp.tree();
    let written = Run::new(&["generate", &tree]).output();
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.order(), Some(Order::Codepoint));
    // The default features, which a manifest does not list.
    assert_eq!(manifest.root.features(), Features::DEFAULT);
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    assert_eq!(manifest.file("dir").inode_type(), InodeType::Directory);
    let link = manifest.file("link");
    assert_eq!(link.inode_type(), InodeType::Symlink);
    assert_eq!(link.contents()[0].literal(), Some(&b"file"[..]));
    let file = manifest.file("file");
    assert_eq!(file.size(), Some(6));
    assert_eq!(file.sha256(), Some(Sha256::digest(b"hello\n")));
    assert!(file.inode().mode().is_some() && file.inode().mtime_nsec().is_none());
    // The two names of one file.
    assert!(file.inode_token().is_some());
    assert_eq!(file.inode_token(), manifest.file("dir/hard").inode_token());
    assert_eq!(manifest.file("dir/inner").inode_token(), None);
    // `-` is standard output as well.
    assert_eq!(Run::new(&["generate", &tree, "-"]).output(), written);
    assert_eq!(tmp.entries(), ["tree"]);
}

#[test]
fn generate_writes_a_new_file() {
    let tmp = TempDir::new("file");
    let tree = tmp.tree();
    let out = tmp.path("out.manifest");
    Run::new(&["generate", &tree, &out]).silent();
    // What it writes to standard output for the same tree.
    let written = Run::new(&["generate", &tree]).output();
    assert_eq!(fs::read(&out).unwrap(), written);
    assert_eq!(tmp.entries(), ["out.manifest", "tree"]);
    // A name alone is a file in the current directory.
    let mut here = Run::tool(&["generate", "tree", "here.manifest"]);
    Run::ended(here.current_dir(&tmp.0).stdin(Stdio::null())).silent();
    assert_eq!(fs::read(tmp.path("here.manifest")).unwrap(), written);
}

#[test]
fn generate_refuses_a_file_that_exists() {
    let tmp = TempDir::new("exists");
    let tree = tmp.tree();
    let out = tmp.path("out.manifest");
    fs::write(&out, "what was there").unwrap();
    let message = Run::new(&["generate", &tree, &out]).failure();
    assert_eq!(message, format!("{}: exists already", out));
    assert_eq!(fs::read(&out).unwrap(), b"what was there");
    // A symbolic link has the name too, also one that leads nowhere.
    let link = tmp.path("link.manifest");
    symlink("nowhere", &link).unwrap();
    let message = Run::new(&["generate", &tree, &link]).failure();
    assert_eq!(message, format!("{}: exists already", link));
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("nowhere"));
    assert_eq!(tmp.entries(), ["link.manifest", "out.manifest", "tree"]);
}

#[test]
fn generate_fails_for_paths_it_cannot_use() {
    let tmp = TempDir::new("paths");
    let tree = tmp.tree();
    let missing = tmp.path("missing");
    let not_there = format!("{}: No such file or directory (os error 2)", missing);
    assert_eq!(Run::new(&["generate", &missing]).failure(), not_there);
    // The directory of the new file has to be there as well.
    let below = tmp.path("missing/out.manifest");
    assert_eq!(Run::new(&["generate", &tree, &below]).failure(), not_there);
    // A file is no directory to describe, and none a new file goes into.
    let file = tmp.path("tree/file");
    let not_a_directory = format!("{}: Not a directory (os error 20)", file);
    assert_eq!(Run::new(&["generate", &file]).failure(), not_a_directory);
    let below = tmp.path("tree/file/out.manifest");
    assert_eq!(Run::new(&["generate", &tree, &below]).failure(), not_a_directory);
    // A path that names a directory is none of a new file.
    for directory in [
        format!("{}/", tmp.path("out")),
        format!("{}/.", tree),
        format!("{}/..", tree),
    ] {
        let message = Run::new(&["generate", &tree, &directory]).failure();
        assert_eq!(message, format!("{}: not the name of a file", directory));
    }
    assert_eq!(tmp.entries(), ["tree"]);
}

#[test]
fn generate_records_the_features_asked_for() {
    let tmp = TempDir::new("features");
    let tree = tmp.tree();
    let written = Run::new(&["generate", "--features=size", &tree]).output();
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.features(), Features::SIZE);
    let file = manifest.file("file");
    assert_eq!((file.size(), file.sha256(), file.inode().mode()), (Some(6), None, None));
    // The list can be an argument of its own.
    assert_eq!(Run::new(&["generate", "--features", "size", &tree]).output(), written);
    // `default` stands for the default features.
    let manifest = Run::new(&["generate", "--features=default,mtime", &tree]).manifest();
    assert_eq!(manifest.root.features(), Features::DEFAULT | Features::MTIME);
    let file = manifest.file("file");
    assert!(file.sha256().is_some() && file.inode().mode().is_some());
    assert!(file.inode().mtime_nsec().is_some());
    // `none` stands for no features, which the manifest says with an
    // empty list. The file objects have names and types then.
    let written = Run::new(&["generate", "--features=none", &tree]).output();
    let root = written.split(|&byte| byte == b'\n').next().unwrap();
    let root = std::str::from_utf8(root).unwrap();
    assert!(root.contains(r#""features":[]"#), "{}", root);
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.features(), Features::NONE);
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    let file = manifest.file("file");
    assert_eq!((file.size(), file.sha256(), file.inode().mode()), (None, None, None));
    assert_eq!(manifest.file("link").inode_type(), InodeType::Symlink);
    // With names next to it the manifest records those names.
    let manifest = Run::new(&["generate", "--features=none,mtime", &tree]).manifest();
    assert_eq!(manifest.root.features(), Features::MTIME);
    let file = manifest.file("file");
    assert!(file.inode().mtime_nsec().is_some() && file.size().is_none());
    // A list without a name in it is not `none`.
    for list in ["--features=", "--features=,", "--features=none,"] {
        let message = Run::new(&["generate", list, &tree]).failure();
        assert_eq!(message, r#"unknown feature """#, "{}", list);
    }
    // A feature of partitions is none of a tree, which the library says.
    let message = Run::new(&["generate", "--features=default,gpt-label", &tree]).failure();
    assert_eq!(
        message,
        "'gpt-label' is a feature of partitions and does not apply to a tree of files"
    );
}

#[test]
fn generate_lists_the_features() {
    let tmp = TempDir::new("list");
    let tree = tmp.tree();
    let listed = String::from_utf8(Run::new(&["generate", "--features=help"]).output()).unwrap();
    // A line for every name of the library, an empty line, and a note. A
    // line starts with the name, and the default features have a mark
    // behind it.
    let (lines, note) = listed.split_once("\n\n").unwrap();
    let names: Vec<&str> = lines.lines().map(|line| line.split(' ').next().unwrap()).collect();
    assert_eq!(names, Features::ALL.names().collect::<Vec<_>>());
    let marked = lines.lines().filter_map(|line| line.strip_suffix(" (default)"));
    assert_eq!(
        marked.collect::<Vec<_>>(),
        Features::DEFAULT.names().collect::<Vec<_>>()
    );
    assert!(lines.contains("\nmtime\n") && lines.contains("\nsha256 (default)\n"));
    let message = "\
The gpt-* names are for manifests of partitions, and generate refuses
them for a tree. A list also takes default for the default features and
none for no features.
";
    assert_eq!(note, message);
    // The note holds: every name of the list is one generate knows, and it
    // refuses those of partitions, which are the gpt-* ones.
    for name in names {
        let run = Run::new(&["generate", &format!("--features={}", name), &tree]);
        assert!(!run.stderr.contains("unknown feature"), "{}: {}", name, run.stderr);
        let refused = run.status == TROUBLE && run.stderr.contains("is a feature of partitions");
        assert_eq!(refused, name.starts_with("gpt-"), "{}: {}", name, run.stderr);
    }
}

#[test]
fn generate_leaves_out_what_a_manifest_cannot_hold() {
    let tmp = TempDir::new("graceful");
    let tree = tmp.tree();
    // A name that is not UTF-8, and a directory with a newline in its name.
    let not_utf8 = Path::new(&tree).join(OsStr::from_bytes(b"not-utf8-\xff"));
    fs::write(&not_utf8, "data").unwrap();
    let directory = Path::new(&tree).join("new\nline");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("below"), "data").unwrap();
    let out = tmp.path("out.manifest");
    let message = Run::new(&["generate", &tree, &out]).failure();
    assert!(message.contains("a name a manifest cannot hold"), "{}", message);
    // Nothing is left of the manifest.
    assert_eq!(tmp.entries(), ["tree"]);
    // With --graceful they are left out, the directory with what is below
    // it as one.
    let written = Run::new(&["generate", "--graceful", &tree, &out])
        .output_with("left out 2 files that a manifest can't hold or that may not be read");
    assert_eq!(written, b"");
    let manifest = Manifest::read(&fs::read(&out).unwrap());
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    fs::remove_file(&not_utf8).unwrap();
    let written = Run::new(&["generate", "--graceful", &tree])
        .output_with("left out 1 file that a manifest can't hold or that may not be read");
    assert_eq!(written, fs::read(&out).unwrap());
}

#[test]
fn generate_records_what_the_file_systems_provide() {
    let tmp = TempDir::new("available");
    let tree = tmp.tree();
    // A DOS attribute is none that a file system that is not FAT provides.
    let asked = "--features=default,flag-hidden,flag-archive";
    let run = Run::new(&["generate", asked, &tree]);
    if run.status == SUCCESS {
        eprintln!("skipping: the temporary directory is on FAT");
        return;
    }
    let message = run.failure();
    assert!(message.contains("'flag-archive' cannot be read"), "{}", message);
    // With --only-available-features both are left out, for all files.
    let written = Run::new(&["generate", asked, "--only-available-features", &tree])
        .output_with("left out the features flag-archive,flag-hidden, which a file system can't provide");
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.features(), Features::DEFAULT);
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    // What the file systems provide leaves nothing out.
    let written = Run::new(&["generate", "--only-available-features", &tree]).output();
    assert_eq!(written, Run::new(&["generate", &tree]).output());
}

#[test]
fn generate_says_how_many_fields_it_left_out() {
    let tmp = TempDir::new("fields");
    let tree = tmp.tree();
    // A modification time before 1970 is none a manifest can hold.
    let file = File::options().write(true).open(Path::new(&tree).join("file")).unwrap();
    file.set_modified(UNIX_EPOCH - Duration::from_secs(1)).unwrap();
    // The file has two names, and neither of its file objects has the time.
    let written = Run::new(&["generate", "--features=default,mtime", &tree])
        .output_with("left out 2 fields that have no value a manifest can hold or that may not be read");
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.file("file").inode().mtime_nsec(), None);
    assert_eq!(manifest.file("dir/hard").inode().mtime_nsec(), None);
    assert!(manifest.file("dir/inner").inode().mtime_nsec().is_some());
    fs::remove_file(Path::new(&tree).join("dir/hard")).unwrap();
    Run::new(&["generate", "--features=default,mtime", &tree])
        .output_with("left out 1 field that has no value a manifest can hold or that may not be read");
    // A manifest that does not record the time leaves nothing out.
    assert_eq!(Run::new(&["generate", &tree]).manifest().names().len(), 4);
}

#[test]
fn generate_crosses_mount_points_when_asked() {
    /// What the script exits with where it can't mount.
    const NOT_MOUNTED: i32 = 77;
    let tmp = TempDir::new("mounts");
    let tree = tmp.tree();
    fs::create_dir(Path::new(&tree).join("mount")).unwrap();
    // The mount takes a user and a mount namespace, which unshare(1) makes.
    let unshared = |script: &str, args: &[&str]| {
        let mut unshare = Command::new("unshare");
        unshare.args(["-Urm", "sh", "-c", script]).args(args);
        unshare.stdin(Stdio::null()).output()
    };
    if !unshared("true", &[]).is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: unshare -Urm does not work here");
        return;
    }
    // The script mounts a tmpfs over the directory, makes a file in it, and
    // then runs the command behind its first argument, the tree.
    let script = format!(
        r#"mount -t tmpfs tmpfs "$1/mount" || exit {}; echo data > "$1/mount/below" && shift && exec "$@""#,
        NOT_MOUNTED
    );
    let names_with = |options: &[&str]| {
        let generate = [env!("CARGO_BIN_EXE_fsmanifest"), "generate"];
        let args = [&["sh", &tree], &generate[..], options, &[&tree]].concat();
        let output = unshared(&script, &args).unwrap();
        if output.status.code() == Some(NOT_MOUNTED) {
            return None;
        }
        assert_eq!(output.status.code(), SUCCESS, "{:?}", output);
        let manifest = Manifest::read(&output.stdout);
        Some(manifest.names().join(" "))
    };
    let Some(not_crossed) = names_with(&[]) else {
        eprintln!("skipping: no tmpfs can be mounted here");
        return;
    };
    // A mount point that is not crossed is an empty directory.
    assert_eq!(not_crossed, "dir dir/hard dir/inner file link mount");
    let crossed = names_with(&["--cross-mounts"]).unwrap();
    assert_eq!(crossed, "dir dir/hard dir/inner file link mount mount/below");
}

#[test]
fn generate_writes_a_manifest_into_the_tree_it_describes() {
    let tmp = TempDir::new("inside");
    let tree = tmp.tree();
    // A manifest does not list itself while it is written.
    let inside = tmp.path("tree/dir/out.manifest");
    Run::new(&["generate", &tree, &inside]).silent();
    let manifest = Manifest::read(&fs::read(&inside).unwrap());
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    // Once it is there it is a file like any other.
    let manifest = Run::new(&["generate", &tree]).manifest();
    let with_it = ["dir", "dir/hard", "dir/inner", "dir/out.manifest", "file", "link"];
    assert_eq!(manifest.names(), with_it);
    fs::remove_file(&inside).unwrap();
    // The name the specification has for the manifest at the top of its
    // tree is passed over, also once the manifest is there.
    let at_the_top = tmp.path("tree/Uapi16Manifest");
    Run::new(&["generate", &tree, &at_the_top]).silent();
    let written = fs::read(&at_the_top).unwrap();
    assert_eq!(
        Manifest::read(&written).names(),
        ["dir", "dir/hard", "dir/inner", "file", "link"]
    );
    assert_eq!(Run::new(&["generate", &tree]).output(), written);
}

#[test]
fn says_when_standard_output_cannot_be_written() {
    let tmp = TempDir::new("output");
    let tree = tmp.tree();
    // A device that is full, and a standard output that is open for
    // reading.
    let full = File::options().write(true).open("/dev/full").unwrap();
    let for_reading = File::open("/dev/null").unwrap();
    for (stdout, message) in [
        (full, "standard output: No space left on device (os error 28)"),
        (for_reading, "standard output: Bad file descriptor (os error 9)"),
    ] {
        for args in [
            &["generate", &tree][..],
            &["generate", "--features=help"],
            &["--help"],
            &["--version"],
        ] {
            let mut tool = Run::tool(args);
            tool.stdin(Stdio::null()).stdout(stdout.try_clone().unwrap());
            assert_eq!(Run::ended(&mut tool).failure(), message, "{:?}", args);
        }
    }
}

#[test]
fn dies_of_sigpipe_where_the_reader_went_away() {
    // fsmanifest ignores SIGPIPE, as Rust programs do, so a write to a pipe
    // whose reader went away fails with EPIPE. It dies of SIGPIPE for that
    // without a word, as cat does, which leaves SIGPIPE at its default: for
    // a help text, and for a manifest, signed or not, which is cut short.
    let dies = |args: &[&str]| {
        let output = to_shut_socket(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            (output.status.signal(), stderr.as_ref()),
            (Some(libc::SIGPIPE), ""),
            "{:?}",
            args
        );
    };
    for args in [
        &["--help"][..],
        &["-h"],
        &["--version"],
        &["generate", "--help"],
        &["check", "--help"],
        &["sign", "--help"],
        &["generate", "--features=help"],
    ] {
        dies(args);
    }
    let tmp = TempDir::new("closed");
    let tree = tmp.tree();
    let unsigned = tmp.path("unsigned");
    Run::new(&["generate", &tree, &unsigned]).silent();
    dies(&["generate", &tree]);
    // Any other failure is said, with the status 2.
    let missing = tmp.path("missing");
    let message = Run::from(to_shut_socket(&["generate", &missing])).failure();
    assert_eq!(message, format!("{}: No such file or directory (os error 2)", missing));
    if !has_libcrypto("dies_of_sigpipe_where_the_reader_went_away") {
        return;
    }
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    dies(&["generate", "--private-key", &ec_key, "--certificate", &ec_crt, &tree]);
    dies(&["sign", "--private-key", &ec_key, "--certificate", &ec_crt, &unsigned]);
    // The library writes out what sign buffered at the end of the
    // manifest, as above, and also where a signature doesn't fit into the
    // buffer, of 8 KiB, while it writes the signature.
    let (slh_key, slh_crt) = (key("slh-dsa-sha2-128f.key"), key("slh-dsa-sha2-128f.crt"));
    let signed = tmp.path("signed");
    let run = Run::new(&[
        "sign",
        "--private-key",
        &slh_key,
        "--certificate",
        &slh_crt,
        &unsigned,
        &signed,
    ]);
    if before_openssl_3_5(&run) {
        eprintln!("skipping SLH-DSA: {}", run.stderr);
        return;
    }
    run.silent();
    assert!(fs::metadata(&signed).unwrap().len() > 8 << 10);
    dies(&["sign", "--private-key", &slh_key, "--certificate", &slh_crt, &unsigned]);
}

/// Runs the tool with the arguments `args` and with standard output one end
/// of a pair of sockets, shut down for writing before it started, and
/// returns how it ended. A write to it fails with EPIPE, as one to a pipe
/// whose reader went away does, but for sure: with a pipe, another test
/// that starts a program right while the pipe is made can hand the reader
/// on to its child, which keeps it until it runs its program.
fn to_shut_socket(args: &[&str]) -> Output {
    // The other end stays open, so that the shutdown alone fails the writes.
    let (_other, socket) = UnixStream::pair().unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tool = Run::tool(args);
    tool.stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(socket)))
        .stderr(Stdio::piped());
    tool.output().unwrap()
}

#[test]
fn takes_arguments_that_are_not_utf8() {
    let tmp = TempDir::new("bytes");
    tmp.tree();
    // A DIR and a MANIFEST are paths, whatever their bytes are.
    let dir = tmp.0.join(OsStr::from_bytes(b"tree-\xff"));
    fs::rename(tmp.0.join("tree"), &dir).unwrap();
    let out = tmp.0.join(OsStr::from_bytes(b"out-\xff"));
    Run::new(&[OsStr::new("generate"), dir.as_os_str(), out.as_os_str()]).silent();
    let manifest = Manifest::read(&fs::read(&out).unwrap());
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    Run::new(&[OsStr::new("check"), out.as_os_str()]).silent();
    // What is said of such a path is said in UTF-8.
    let message = Run::new(&[OsStr::new("generate"), dir.as_os_str(), out.as_os_str()]).failure();
    assert_eq!(message, format!("{}: exists already", out.display()));
    let missing = tmp.0.join(OsStr::from_bytes(b"missing-\xff"));
    let not_there = format!("{}: No such file or directory (os error 2)", missing.display());
    let message = Run::new(&[OsStr::new("generate"), missing.as_os_str()]).failure();
    assert_eq!(message, not_there);
    let message = Run::new(&[OsStr::new("check"), missing.as_os_str()]).failure();
    assert_eq!(message, not_there);
    // A list of features and a command are text.
    let list = OsStr::from_bytes(b"--features=size,\xff");
    let message = Run::new(&[OsStr::new("generate"), list, dir.as_os_str()]).failure();
    assert_eq!(message, r#"argument is invalid unicode: "size,\xFF""#);
    let message = Run::new(&[OsStr::from_bytes(b"gener\xffate"), dir.as_os_str()]).failure();
    assert_eq!(message, r#"unknown command "gener\xFFate""#);
}

#[test]
fn check_takes_what_generate_writes() {
    let tmp = TempDir::new("roundtrip");
    let tree = tmp.tree();
    for features in ["default", "default,mtime", "size", "mtime", "none"] {
        let out = tmp.path(features);
        Run::new(&["generate", "--features", features, &tree, &out]).silent();
        Run::new(&["check", &out]).silent();
    }
    // From one to the other through a pipe, which is read once.
    let mut generate = Run::tool(&["generate", &tree]);
    let mut generate = generate.stdin(Stdio::null()).stdout(Stdio::piped()).spawn().unwrap();
    let mut check = Run::tool(&["check", "-"]);
    Run::ended(check.stdin(generate.stdout.take().unwrap())).silent();
    assert!(generate.wait().unwrap().success());
}

#[test]
fn check_takes_a_valid_manifest() {
    let tmp = TempDir::new("valid");
    let path = tmp.path("manifest");
    let file = r#"{"name":"a","size":3}"#;
    let directory = r#"{"name":"b","type":"dir"}"#;
    let below = r#"{"name":"b/c","type":"lnk","contents":[{"literal":"YQ=="}]}"#;
    for records in [
        &[ROOT, TRAILER][..],
        &[ROOT, file, directory, below, TRAILER],
        &[ORDERED_ROOT, file, directory, below, TRAILER],
        // A manifest that declares no order has none to keep.
        &[ROOT, directory, below, file, TRAILER],
        // Signature objects are read, and nothing verifies them.
        &[ROOT, file, SIGNATURE, SIGNATURE, TRAILER],
    ] {
        let manifest = sequence(records);
        Run::fed(&["check", "-"], &manifest).silent();
        fs::write(&path, &manifest).unwrap();
        Run::new(&["check", &path]).silent();
    }
}

#[test]
fn check_refuses_a_manifest_that_may_not_be_used_now() {
    let tmp = TempDir::new("validity");
    let path = tmp.path("manifest");
    let (yesterday, tomorrow) = (usec(SystemTime::now() - DAY), usec(SystemTime::now() + DAY));
    let ended = format!(r#""validUntilUSec":{}"#, yesterday);
    let not_begun = format!(r#""validSinceUSec":{}"#, tomorrow);
    for (fields, message) in [
        (r#""validity":"revoked""#, "the manifest is revoked"),
        (r#""validUntilUSec":1"#, "the manifest has expired"),
        (ended.as_str(), "the manifest has expired"),
        (not_begun.as_str(), "the manifest is not valid yet"),
    ] {
        let manifest = sequence(&[&root_with(fields), r#"{"name":"a"}"#, TRAILER]);
        let from_stdin = Run::fed(&["check", "-"], &manifest).failure();
        assert_eq!(from_stdin, format!("standard input: {}", message));
        fs::write(&path, &manifest).unwrap();
        assert_eq!(Run::new(&["check", &path]).failure(), format!("{}: {}", path, message));
    }
    // The time is inside a window from yesterday to tomorrow.
    let window = format!(r#""validSinceUSec":{},"validUntilUSec":{}"#, yesterday, tomorrow);
    Run::fed(&["check", "-"], &sequence(&[&root_with(&window), TRAILER])).silent();
    // What is wrong with the manifest itself is found first.
    let revoked = root_with(r#""validity":"revoked""#);
    let message = Run::fed(&["check", "-"], &sequence(&[&revoked, r#"{"name":7}"#, TRAILER])).failure();
    assert_eq!(message, "standard input: manifest record 1: 'name' is not a string");
}

#[test]
fn check_looks_at_the_validity_of_the_root_only() {
    for fields in [r#""validity":"revoked""#, r#""validUntilUSec":1"#] {
        let file = format!(r#"{{"name":"a",{}}}"#, fields);
        Run::fed(&["check", "-"], &sequence(&[ROOT, &file, TRAILER])).silent();
    }
}

#[test]
fn check_refuses_a_manifest_out_of_its_declared_order() {
    let (a, b) = (r#"{"name":"a"}"#, r#"{"name":"b"}"#);
    Run::fed(&["check", "-"], &sequence(&[ORDERED_ROOT, a, b, TRAILER])).silent();
    let message = Run::fed(&["check", "-"], &sequence(&[ORDERED_ROOT, b, a, TRAILER])).failure();
    let out_of_order = "manifest record 2 (a): comes after 'b', which it sorts before in the code point ordering";
    assert_eq!(message, format!("standard input: {}", out_of_order));
    // The same file objects in a manifest that declares no order.
    Run::fed(&["check", "-"], &sequence(&[ROOT, b, a, TRAILER])).silent();
}

#[test]
fn check_takes_incomplete_manifests() {
    let root = |complete: &str, order: &str| {
        format!(
            r#"{{"complete":{},"mediaType":"application/vnd.uapi.16.manifest"{}}}"#,
            complete, order
        )
    };
    let ordered = r#","order":"codepoint""#;
    let check = |records: &[&str]| Run::fed(&["check", "-"], &sequence(records));
    let (a_x, a_y, b) = (r#"{"name":"a/x"}"#, r#"{"name":"a/y"}"#, r#"{"name":"b"}"#);
    let (a, dir_a) = (r#"{"name":"a"}"#, r#"{"name":"a","type":"dir"}"#);
    // Files below directories that the manifest leaves out, with an order
    // and without one, and a directory where the manifest lists them.
    for order in ["", ordered] {
        for complete in [r#""no""#, r#""no-dir""#, r#""later""#] {
            check(&[&root(complete, order), r#"{"name":"a/b/x"}"#, a_y, b, TRAILER]).silent();
        }
        check(&[&root(r#""no""#, order), dir_a, r#"{"name":"a/b/x"}"#, a_y, TRAILER]).silent();
    }
    // Without an order, the objects of a directory that do not come
    // together are not found.
    check(&[&root(r#""no""#, ""), a_x, b, a_y, TRAILER]).silent();
    let (no, no_dir, yes) = (
        root(r#""no""#, ordered),
        root(r#""no-dir""#, ordered),
        root(r#""yes""#, ordered),
    );
    let not_a_string = root("1", "");
    let (no, no_dir, yes, not_a_string) = (no.as_str(), no_dir.as_str(), yes.as_str(), not_a_string.as_str());
    for (records, expected) in [
        (
            [ROOT, a_x, TRAILER].to_vec(),
            "manifest record 1 (a/x): does not come right after the object of its directory 'a'",
        ),
        (
            [yes, a_x, TRAILER].to_vec(),
            "manifest record 1 (a/x): does not come right after the object of its directory 'a'",
        ),
        (
            [no_dir, dir_a, TRAILER].to_vec(),
            "manifest record 1 (a): a directory is not permitted in a manifest whose 'complete' is 'no-dir'",
        ),
        (
            [no, a, a_x, TRAILER].to_vec(),
            "manifest record 2 (a/x): is below 'a', which is not a directory",
        ),
        (
            [no, a_x, dir_a, TRAILER].to_vec(),
            "manifest record 2 (a): comes after 'a/x', which is below it",
        ),
        (
            [no, a_x, b, a_y, TRAILER].to_vec(),
            "manifest record 3 (a/y): comes after 'b', which it sorts before in the code point ordering",
        ),
        (
            [not_a_string, TRAILER].to_vec(),
            "manifest record 0: 'complete' is not a string",
        ),
        (
            [ROOT, r#"{"name":"x","complete":"no"}"#, TRAILER].to_vec(),
            "manifest record 1 (x): 'complete' is only permitted on the root file object",
        ),
    ] {
        let message = check(&records).failure();
        assert_eq!(message, format!("standard input: {}", expected));
    }
}

#[test]
fn check_names_the_record_that_is_wrong() {
    let tmp = TempDir::new("records");
    let path = tmp.path("manifest");
    let a = r#"{"name":"a"}"#;
    let unlisted = "'mTimeNSec' is a field of the feature 'mtime', which the manifest does not record";
    for (records, record, message) in [
        // The library names the record in front of what it says, with the
        // name of the file object where it has one.
        (
            &[ROOT, a, r#"{"name":"#, TRAILER][..],
            Some(2),
            "manifest record 2: the record is not valid JSON: ",
        ),
        (
            &[ROOT, a, a, TRAILER],
            Some(2),
            "manifest record 2 (a): the name is listed twice\n",
        ),
        (
            &[ROOT, r#"{"name":"a/b"}"#, TRAILER],
            Some(1),
            "manifest record 1 (a/b): does not come right after the object of its directory 'a'\n",
        ),
        (
            &[ROOT, r#"{"name":"a","mTimeNSec":1}"#, TRAILER],
            Some(1),
            &format!("manifest record 1 (a): {}\n", unlisted),
        ),
        (
            &[ROOT, r#"{"name":7}"#, TRAILER],
            Some(1),
            "manifest record 1: 'name' is not a string\n",
        ),
        (
            &[ROOT, a, TRAILER, a],
            Some(3),
            "manifest record 3: data follows the trailer object\n",
        ),
        (
            &[ROOT, SIGNATURE, a, TRAILER],
            Some(2),
            "manifest record 2: a file object follows a signature object\n",
        ),
        // A manifest that ends early has no record that is wrong.
        (&[ROOT, a], None, "manifest lacks the trailer object, it is truncated\n"),
        (&[], None, "manifest contains no objects\n"),
    ] {
        fs::write(&path, sequence(records)).unwrap();
        let found = Run::new(&["check", &path]).failure() + "\n";
        assert!(found.starts_with(&format!("{}: {}", path, message)), "{}", found);
        // The record is named once.
        if let Some(record) = record {
            assert_eq!(found.matches(&format!("record {}", record)).count(), 1, "{}", found);
        }
    }
}

#[test]
fn check_refuses_a_hostile_manifest() {
    // Names that lead out of the tree, or to nothing below it.
    for name in ["../etc/passwd", "/etc/passwd", "a/../../b", "..", ".", "a//b", "a/"] {
        let file = format!(r#"{{"name":"{}"}}"#, name);
        let message = Run::fed(&["check", "-"], &sequence(&[ROOT, &file, TRAILER])).failure();
        let named = format!("standard input: manifest record 1 ({}): name ", name);
        assert!(message.starts_with(&named), "{}", message);
    }
    // A record larger than a record can be, with an end and without one.
    let too_large = format!(
        "standard input: manifest record 1: the record exceeds {} bytes",
        MAX_RECORD_SIZE
    );
    let long = format!(r#"{{"name":"{}"}}"#, "a".repeat(MAX_RECORD_SIZE));
    assert_eq!(
        Run::fed(&["check", "-"], &sequence(&[ROOT, &long, TRAILER])).failure(),
        too_large
    );
    let mut endless = sequence(&[ROOT]);
    endless.push(uapi16::RECORD_SEPARATOR);
    endless.resize(3 * MAX_RECORD_SIZE, b' ');
    assert_eq!(Run::fed(&["check", "-"], &endless).failure(), too_large);
    // Bytes that are no manifest: the program of this test, as it is and
    // as the one record of a manifest.
    let mut program = fs::read(std::env::current_exe().unwrap()).unwrap();
    let message = Run::fed(&["check", "-"], &program).failure();
    assert!(
        message.starts_with("standard input: manifest record 0: the record does not start with"),
        "{}",
        message
    );
    program.insert(0, uapi16::RECORD_SEPARATOR);
    let message = Run::fed(&["check", "-"], &program).failure();
    assert!(
        message.starts_with("standard input: manifest record 0: "),
        "{}",
        message
    );
}

/// The records of a manifest with `signatures` signature objects of pkcs7
/// and of openpgp in turn, as many of each, behind the root.
fn with_signatures(signatures: usize) -> Vec<&'static str> {
    let openpgp = r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"openpgp","data":"AAAA"}"#;
    let mut records = vec![ROOT];
    records.extend((0..signatures).map(|i| if i % 2 == 0 { SIGNATURE } else { openpgp }));
    records.push(TRAILER);
    records
}

/// check takes 16 signature objects, of any mechanism, and refuses a
/// manifest with more, also without --verify, about the record of the one
/// past them.
#[test]
fn check_refuses_too_many_signature_objects() {
    let sixteen = sequence(&with_signatures(16));
    Run::fed(&["check", "-"], &sixteen).silent();
    let seventeen = sequence(&with_signatures(17));
    assert_eq!(
        Run::fed(&["check", "-"], &seventeen).failure(),
        "standard input: manifest record 17: the reader takes no more signature objects than 16"
    );
}

#[test]
fn check_fails_cleanly_for_a_manifest_changed_anywhere() {
    let valid = sequence(&[
        ORDERED_ROOT,
        r#"{"name":"a","size":3,"mode":420}"#,
        r#"{"name":"b","type":"dir"}"#,
        r#"{"name":"b/c","type":"lnk","contents":[{"literal":"YQ=="}]}"#,
        SIGNATURE,
        TRAILER,
    ]);
    Run::fed(&["check", "-"], &valid).silent();
    // Whatever a byte is changed to, the tool takes the manifest or says in
    // one line why it does not.
    for at in 0..valid.len() {
        for byte in [0x00, b'"', b'{', b'9', uapi16::RECORD_SEPARATOR, 0xff] {
            let mut changed = valid.clone();
            changed[at] = byte;
            let run = Run::fed(&["check", "-"], &changed);
            if run.status == SUCCESS {
                run.silent();
            } else {
                let message = run.failure();
                assert!(
                    message.starts_with("standard input: "),
                    "byte {} as {:#04x}: {}",
                    at,
                    byte,
                    message
                );
            }
        }
    }
    // A manifest cut anywhere fails, unless all it lacks is the newline at
    // its end.
    for len in 0..valid.len() {
        let run = Run::fed(&["check", "-"], &valid[..len]);
        if len == valid.len() - 1 {
            run.silent();
        } else {
            let message = run.failure();
            assert!(message.starts_with("standard input: "), "{} bytes: {}", len, message);
        }
    }
}

#[test]
fn check_fails_for_a_file_it_cannot_read() {
    let tmp = TempDir::new("unreadable");
    let missing = tmp.path("missing");
    let message = Run::new(&["check", &missing]).failure();
    assert_eq!(message, format!("{}: No such file or directory (os error 2)", missing));
    // A directory opens, and can't be read. The error of the input is
    // about the record it was to be read into.
    let directory = tmp.path("");
    let message = Run::new(&["check", &directory]).failure();
    assert_eq!(
        message,
        format!("{}: manifest record 0: Is a directory (os error 21)", directory)
    );
}

/// The key or the certificate `name` of tests/keys.
fn key(name: &str) -> String {
    format!("{}/tests/keys/{}", env!("CARGO_MANIFEST_DIR"), name)
}

/// The SHA-256 of tests/keys/ec.crt in DER, which the key field of its
/// signatures has.
const EC_SHA256: &str = "0032fefb951d37853cde72d23cbbfcccf28fb6f7defed67c97ad7f9ad7743b5c";

/// What the tool says where libcrypto of OpenSSL 3 can't be loaded.
const NO_LIBCRYPTO: &str = "pkcs7 signatures need libcrypto.so.3 of OpenSSL 3";

/// Whether libcrypto of OpenSSL 3 can be loaded, which pkcs7 needs, and
/// which a static binary of musl can't load. Says that `test` skips where
/// it can't.
fn has_libcrypto(test: &str) -> bool {
    let (private_key, certificate) = (key("ec.key"), key("ec.crt"));
    let run = Run::new(&[
        "generate",
        "--private-key",
        &private_key,
        "--certificate",
        &certificate,
        &key(""),
    ]);
    if run.status == TROUBLE && run.stderr.contains(NO_LIBCRYPTO) {
        eprintln!("skipping {}: {}", test, run.stderr.trim_end());
        return false;
    }
    true
}

/// `bytes` in lower case hex digits.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{:02x}", byte);
        hex
    })
}

/// The signed part of the manifest `bytes`, and its signature objects.
fn signatures(bytes: &[u8]) -> (Vec<u8>, Vec<SignatureObject>) {
    let mut reader = Reader::open_with_tee(bytes, Vec::new());
    let mut signatures = Vec::new();
    for object in reader.by_ref() {
        if let Object::Signature(signature) = object.unwrap() {
            signatures.push(signature);
        }
    }
    (reader.into_parts().1, signatures)
}

#[test]
fn generate_signs_with_pkcs7() {
    if !has_libcrypto("generate_signs_with_pkcs7") {
        return;
    }
    let tmp = TempDir::new("pkcs7");
    let tree = tmp.tree();
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let out = tmp.path("signed");
    Run::new(&[
        "generate",
        "--private-key",
        &ec_key,
        "--certificate",
        &ec_crt,
        &tree,
        &out,
    ])
    .silent();
    let (signed, objects) = signatures(&fs::read(&out).unwrap());
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].mechanism(), "pkcs7");
    assert_eq!(hex(objects[0].key().unwrap()), EC_SHA256);
    // What the signature is over is all that the manifest without it has
    // in front of its trailer.
    assert_eq!(signatures(&Run::new(&["generate", &tree]).output()).0, signed);
    Run::new(&["check", "--verify", &ec_crt, &out]).silent();
    Run::new(&["check", &out]).silent();
    let other = key("ed25519.crt");
    let message = Run::new(&["check", &format!("--verify={}", other), &out]).failure();
    assert_eq!(
        message,
        format!("{}: no pkcs7 signature verifies against the keys of {}", out, other)
    );
    // Two signers, to standard output.
    let both = Run::new(&[
        "generate",
        "--private-key",
        &ec_key,
        "--certificate",
        &ec_crt,
        "--private-key",
        &ec_key,
        "--certificate",
        &ec_crt,
        &tree,
    ])
    .output();
    let (_, objects) = signatures(&both);
    assert_eq!(objects.len(), 2);
    Run::fed(&["check", "--verify", &ec_crt, "-"], &both).silent();
    // Ed25519 as systemd signs with it, which needs OpenSSL 3.5.
    let ed = tmp.path("ed25519");
    let ed_crt = key("ed25519.crt");
    let run = Run::new(&[
        "generate",
        "--private-key",
        &key("ed25519.key"),
        "--certificate",
        &ed_crt,
        &tree,
        &ed,
    ]);
    let before_3_5 = run.status == TROUBLE && run.stderr.contains("needs OpenSSL 3.5 or later");
    if before_3_5 {
        // Refused for the certificate, before the key is read.
        let message = run.failure();
        let refused = "the certificate has an Ed25519 key, which needs OpenSSL 3.5 or later";
        assert_eq!(message, format!("{}: {}", ed_crt, refused));
        eprintln!("skipping Ed25519: {}", message);
    } else {
        run.silent();
        Run::new(&["check", "--verify", &ed_crt, &ed]).silent();
    }
    // What openssl cms signed with Ed25519. Before OpenSSL 3.5 check says
    // that Ed25519 needs 3.5, but not where it only tried a certificate of
    // another type of key.
    let openssl = tmp.path("openssl");
    fs::write(&openssl, sequence(&[ROOT, &signature_of("ed25519.cms"), TRAILER])).unwrap();
    let run = Run::new(&["check", "--verify", &ed_crt, &openssl]);
    match before_3_5 {
        true => assert_eq!(
            run.failure(),
            format!(
                "{}: no pkcs7 signature verifies against the keys of {} (Ed25519 needs OpenSSL 3.5 or later)",
                openssl, ed_crt
            )
        ),
        false => run.silent(),
    }
    let message = Run::new(&["check", "--verify", &ec_crt, &openssl]).failure();
    assert_eq!(
        message,
        format!(
            "{}: no pkcs7 signature verifies against the keys of {}",
            openssl, ec_crt
        )
    );
    // Without its key field the signature of the EC key names no key, so
    // check tries it with ed25519.crt too. It isn't one of Ed25519, so
    // check doesn't say that Ed25519 needs 3.5.
    let (signed, mut objects) = signatures(&fs::read(&out).unwrap());
    objects[0].set_key(None);
    let mut writer = Writer::open(signed);
    writer.begin_signatures().unwrap();
    writer.write_signature(&objects[0]).unwrap();
    let keyless = tmp.path("keyless");
    fs::write(&keyless, writer.finish().unwrap()).unwrap();
    let message = Run::new(&["check", "--verify", &ed_crt, &keyless]).failure();
    assert_eq!(
        message,
        format!(
            "{}: no pkcs7 signature verifies against the keys of {}",
            keyless, ed_crt
        )
    );
    // A key field that names none of the keys is another key's, and the
    // signature decides nothing for check, so none verifies. An empty one
    // names no key, and check tries the signature with every key.
    for (key, verifies) in [(b"theirs".to_vec(), false), (Vec::new(), true)] {
        let (signed, mut objects) = signatures(&fs::read(&out).unwrap());
        objects[0].set_key(Some(key));
        let mut writer = Writer::open(signed);
        writer.begin_signatures().unwrap();
        writer.write_signature(&objects[0]).unwrap();
        let keyed = tmp.path("keyed");
        fs::write(&keyed, writer.finish().unwrap()).unwrap();
        let run = Run::new(&["check", "--verify", &ec_crt, &keyed]);
        match verifies {
            true => run.silent(),
            false => assert_eq!(
                run.failure(),
                format!("{}: no pkcs7 signature verifies against the keys of {}", keyed, ec_crt)
            ),
        }
    }
}

/// The signature object of the pkcs7 signature in PEM in the file `name`
/// of the keys of the tests.
fn signature_of(name: &str) -> String {
    let pem = fs::read_to_string(key(name)).unwrap();
    let data: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    format!(
        r#"{{"mediaType":"application/vnd.uapi.16.signature","mechanism":"pkcs7","data":"{}"}}"#,
        data
    )
}

/// Whether `run` failed for a libcrypto before OpenSSL 3.5, which can't
/// read keys of ML-DSA and SLH-DSA. A refusal that names OpenSSL 3.5 is no
/// reason to skip: from 3.5 on it is a check of the version that is wrong,
/// and before then only a provider that brings the keys leads to it.
fn before_openssl_3_5(run: &Run) -> bool {
    run.status == TROUBLE && run.stderr.contains("a key that libcrypto can't read")
}

/// The OIDs of SHA-256, of SHA-384 and of SHA-512 in DER, and the one of
/// the messageDigest attribute, which signed attributes have.
const SHA256_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const MESSAGE_DIGEST_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];

/// Whether `bytes` have `part` anywhere in them.
fn has(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[test]
fn generate_signs_with_ml_dsa_and_slh_dsa() {
    if !has_libcrypto("generate_signs_with_ml_dsa_and_slh_dsa") {
        return;
    }
    let tmp = TempDir::new("pqc");
    let tree = tmp.tree();
    // The digest of RFC 9882 for ML-DSA, and the one of RFC 9814 for the
    // set of SLH-DSA, with signed attributes. Neither certificate has the
    // OID of a digest, so the one the signature has is the one it signed.
    for (name, digest, other_digest) in [
        ("ml-dsa-65", SHA512_OID, SHA256_OID),
        ("slh-dsa-sha2-128f", SHA256_OID, SHA512_OID),
    ] {
        let (private_key, certificate) = (key(&format!("{}.key", name)), key(&format!("{}.crt", name)));
        let out = tmp.path(name);
        let run = Run::new(&[
            "generate",
            "--private-key",
            &private_key,
            "--certificate",
            &certificate,
            &tree,
            &out,
        ]);
        if before_openssl_3_5(&run) {
            eprintln!("skipping {}: {}", name, run.stderr);
            continue;
        }
        run.silent();
        let (_, objects) = signatures(&fs::read(&out).unwrap());
        let der = objects[0].data().unwrap();
        assert!(has(der, MESSAGE_DIGEST_OID), "{}", name);
        assert!(has(der, digest) && !has(der, other_digest), "{}", name);
        Run::new(&["check", "--verify", &certificate, &out]).silent();
        let other = key("ec.crt");
        let message = Run::new(&["check", "--verify", &other, &out]).failure();
        assert_eq!(
            message,
            format!("{}: no pkcs7 signature verifies against the keys of {}", out, other)
        );
    }
    // What openssl cms signed, with the attributes it adds of its own.
    let path = tmp.path("openssl");
    fs::write(&path, sequence(&[ROOT, &signature_of("ml-dsa-65.cms"), TRAILER])).unwrap();
    let run = Run::new(&["check", "--verify", &key("ml-dsa-65.crt"), &path]);
    if before_openssl_3_5(&run) {
        eprintln!("skipping what openssl cms signed: {}", run.stderr);
    } else {
        run.silent();
    }
}

/// A signature counts only over a digest that fsmanifest takes for its
/// key. An EC key of P-384 signs SHA-384, which check verifies, and a
/// signature of that key over SHA-256, which openssl cms made, doesn't
/// verify, and check says why. The same for ML-DSA over SHA-256. A
/// certificate of a key that fsmanifest takes no digest for, as one of
/// RSA-PSS, is taken next to one it takes digests for, and the signature
/// of the other one verifies. A signature that is tried with it doesn't
/// verify, and check says why.
#[test]
fn signatures_count_over_the_digests_of_their_keys() {
    if !has_libcrypto("signatures_count_over_the_digests_of_their_keys") {
        return;
    }
    let tmp = TempDir::new("digests");
    let tree = tmp.tree();
    let (p384_key, p384_crt) = (key("ec-p384.key"), key("ec-p384.crt"));
    let p384 = tmp.path("p384");
    Run::new(&[
        "generate",
        "--private-key",
        &p384_key,
        "--certificate",
        &p384_crt,
        &tree,
        &p384,
    ])
    .silent();
    let (_, objects) = signatures(&fs::read(&p384).unwrap());
    let der = objects[0].data().unwrap();
    assert!(has(der, SHA384_OID) && !has(der, SHA256_OID) && !has(der, SHA512_OID));
    Run::new(&["check", "--verify", &p384_crt, &p384]).silent();
    for (name, certificate) in [
        ("ec-p384-sha256.cms", p384_crt.clone()),
        ("ml-dsa-65-sha256.cms", key("ml-dsa-65.crt")),
    ] {
        let path = tmp.path(name);
        fs::write(&path, sequence(&[ROOT, &signature_of(name), TRAILER])).unwrap();
        let run = Run::new(&["check", "--verify", &certificate, &path]);
        if before_openssl_3_5(&run) {
            eprintln!("skipping {}: {}", name, run.stderr);
            continue;
        }
        assert_eq!(
            run.failure(),
            format!(
                "{}: no pkcs7 signature verifies against the keys of {} (a signature is over SHA-256, which its key doesn't take)",
                path, certificate
            )
        );
    }
    let (ec_key, ec_crt, pss) = (key("ec.key"), key("ec.crt"), key("rsa-pss.crt"));
    let both = tmp.path("both.crt");
    fs::write(&both, [fs::read(&pss).unwrap(), fs::read(&ec_crt).unwrap()].concat()).unwrap();
    let signed = tmp.path("signed");
    Run::new(&[
        "generate",
        "--private-key",
        &ec_key,
        "--certificate",
        &ec_crt,
        &tree,
        &signed,
    ])
    .silent();
    Run::new(&["check", "--verify", &both, &signed]).silent();
    // Without its key field the signature names no key, and is tried with
    // the certificate of RSA-PSS as well.
    let (part, mut objects) = signatures(&fs::read(&signed).unwrap());
    objects[0].set_key(None);
    let mut writer = Writer::open(part);
    writer.begin_signatures().unwrap();
    writer.write_signature(&objects[0]).unwrap();
    let keyless = tmp.path("keyless");
    fs::write(&keyless, writer.finish().unwrap()).unwrap();
    Run::new(&["check", "--verify", &both, &keyless]).silent();
    assert_eq!(
        Run::new(&["check", "--verify", &pss, &keyless]).failure(),
        format!(
            "{}: no pkcs7 signature verifies against the keys of {} (a key of the type RSA-PSS takes no digest that pkcs7 verifies)",
            keyless, pss
        )
    );
}

#[test]
fn check_verifies_against_the_keys_it_is_given() {
    if !has_libcrypto("check_verifies_against_the_keys_it_is_given") {
        return;
    }
    let tmp = TempDir::new("verify");
    let path = tmp.path("manifest");
    let ec = key("ec.crt");
    let verify = format!("--verify={}", ec);
    let openpgp = r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"openpgp","data":"AAAA"}"#;
    let unprintable = r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"é","data":"AAAA"}"#;
    let against = format!("no pkcs7 signature verifies against the keys of {}", ec);
    for (records, message) in [
        (&[ROOT, TRAILER][..], "not signed"),
        (&[ROOT, SIGNATURE, TRAILER], against.as_str()),
        (&[ROOT, openpgp, TRAILER], "no pkcs7 signature, only openpgp"),
        (
            &[ROOT, unprintable, TRAILER],
            "no pkcs7 signature, only signatures of other mechanisms",
        ),
    ] {
        fs::write(&path, sequence(records)).unwrap();
        assert_eq!(
            Run::new(&["check", &verify, &path]).failure(),
            format!("{}: {}", path, message)
        );
    }
    // A manifest with more signature objects than a reader takes is refused
    // before any of them is judged.
    fs::write(&path, sequence(&with_signatures(17))).unwrap();
    assert_eq!(
        Run::new(&["check", &verify, &path]).failure(),
        format!(
            "{}: manifest record 17: the reader takes no more signature objects than 16",
            path
        )
    );
    // What is wrong with the manifest itself is found first.
    let message = Run::fed(&["check", &verify, "-"], &sequence(&[ROOT, r#"{"name":7}"#, TRAILER])).failure();
    assert_eq!(message, "standard input: manifest record 1: 'name' is not a string");
    // Files of keys that can't be used.
    let empty = tmp.path("empty");
    fs::write(&empty, "").unwrap();
    let missing = tmp.path("missing");
    for (file, message) in [
        (key("tls.crt"), "certificate 1 is not for code signing"),
        (
            key("unknown-key.crt"),
            "certificate 1 has a key that libcrypto can't read",
        ),
        (
            key("rsa-1024.crt"),
            "certificate 1 has a key of less than 112 bits of security",
        ),
        (empty, "no certificate in PEM"),
        (missing, "No such file or directory (os error 2)"),
    ] {
        assert_eq!(
            Run::new(&["check", "--verify", &file, &path]).failure(),
            format!("{}: {}", file, message)
        );
    }
}

#[test]
fn generate_refuses_keys_it_cannot_sign_with() {
    if !has_libcrypto("generate_refuses_keys_it_cannot_sign_with") {
        return;
    }
    let tmp = TempDir::new("unusable");
    let tree = tmp.tree();
    let out = tmp.path("out");
    let tls = key("tls.crt");
    let message = Run::new(&[
        "generate",
        "--private-key",
        &key("tls.key"),
        "--certificate",
        &tls,
        &tree,
        &out,
    ])
    .failure();
    assert_eq!(message, format!("{}: the certificate is not for code signing", tls));
    // Certificates of keys that are refused before the key is read: one
    // whose algorithm no libcrypto knows, and one of 80 bits of security.
    for (name, problem) in [
        ("unknown-key.crt", "has a key that libcrypto can't read"),
        ("rsa-1024.crt", "has a key of less than 112 bits of security"),
    ] {
        let certificate = key(name);
        let message = Run::new(&[
            "generate",
            "--private-key",
            &key("ml-dsa-65.key"),
            "--certificate",
            &certificate,
            &tree,
            &out,
        ])
        .failure();
        assert_eq!(message, format!("{}: the certificate {}", certificate, problem));
    }
    // The key of another certificate, both of EC, which any OpenSSL 3 signs
    // with.
    let (tls_key, ec_crt) = (key("tls.key"), key("ec.crt"));
    let message = Run::new(&[
        "generate",
        "--private-key",
        &tls_key,
        "--certificate",
        &ec_crt,
        &tree,
        &out,
    ])
    .failure();
    let mismatch = format!(
        "{} and {}: can't sign with the key and the certificate",
        tls_key, ec_crt
    );
    assert!(message.starts_with(&mismatch), "{}", message);
    // A key file without a key.
    let message = Run::new(&[
        "generate",
        "--private-key",
        &ec_crt,
        "--certificate",
        &ec_crt,
        &tree,
        &out,
    ])
    .failure();
    assert!(
        message.starts_with(&format!("{}: no private key in PEM", ec_crt)),
        "{}",
        message
    );
    // An RSA-PSS key, whose signatures no verifier takes.
    let pss = key("rsa-pss.key");
    let message = Run::new(&[
        "generate",
        "--private-key",
        &pss,
        "--certificate",
        &key("rsa-pss.crt"),
        &tree,
        &out,
    ])
    .failure();
    assert_eq!(
        message,
        format!(
            "{}: a key of the type RSA-PSS, and pkcs7 signs with RSA, EC, Ed25519, ML-DSA and SLH-DSA keys",
            pss
        )
    );
    // An SLH-DSA key of SHAKE, for which RFC 9814 makes a digest of SHAKE
    // mandatory to implement, which check doesn't take.
    let shake = key("slh-dsa-shake-128s.key");
    let run = Run::new(&[
        "generate",
        "--private-key",
        &shake,
        "--certificate",
        &key("slh-dsa-shake-128s.crt"),
        &tree,
        &out,
    ]);
    if before_openssl_3_5(&run) {
        eprintln!("skipping SLH-DSA of SHAKE: {}", run.stderr);
    } else {
        let message = run.failure();
        assert_eq!(
            message,
            format!("{}: an SLH-DSA-SHAKE key, which pkcs7 can't sign with", shake)
        );
    }
    // An encrypted key without a terminal, whose passphrase is on standard
    // input, which is never read for it.
    let encrypted = key("ec-encrypted.key");
    let args = [
        "generate",
        "--private-key",
        &encrypted,
        "--certificate",
        &key("ec.crt"),
        &tree,
        &out,
    ];
    match without_terminal(&args, b"fsmanifest\n") {
        Some(run) => {
            let message = run.failure();
            let refused = format!(
                "{}: an encrypted key, and no terminal to ask for its passphrase on: ",
                encrypted
            );
            assert!(message.starts_with(&refused), "{}", message);
        }
        None => eprintln!("skipping an encrypted key: no setsid"),
    }
    // An encrypted certificate, the same way. A certificate has no
    // passphrase, and the block is broken PEM.
    let encrypted = key("ec-encrypted.crt");
    let args = [
        "generate",
        "--private-key",
        &key("ec.key"),
        "--certificate",
        &encrypted,
        &tree,
        &out,
    ];
    match without_terminal(&args, b"fsmanifest\n") {
        Some(run) => {
            let message = run.failure();
            assert!(
                message.starts_with(&format!("{}: broken PEM: ", encrypted)),
                "{}",
                message
            );
        }
        None => eprintln!("skipping an encrypted certificate: no setsid"),
    }
    assert_eq!(tmp.entries(), ["tree"]);
}

/// Runs the tool with the arguments `args` without a terminal that it
/// controls, as setsid runs it, and with `input` on standard input. None
/// where there is no setsid.
fn without_terminal(args: &[&str], input: &[u8]) -> Option<Run> {
    let mut setsid = Command::new("setsid");
    setsid.arg("--wait").arg(env!("CARGO_BIN_EXE_fsmanifest")).args(args);
    setsid
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut run = setsid.spawn().ok()?;
    let mut stdin = run.stdin.take().unwrap();
    let _ = stdin.write_all(input);
    drop(stdin);
    Some(run.wait_with_output().unwrap().into())
}

/// A certificate is read once, so one that comes through a pipe signs as
/// one in a file does: the signer and the check of its signatures have
/// what was read, for generate and for sign.
#[test]
fn signs_with_a_certificate_through_a_pipe() {
    if !has_libcrypto("signs_with_a_certificate_through_a_pipe") {
        return;
    }
    let tmp = TempDir::new("pipe");
    let tree = tmp.tree();
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let certificate = fs::read(&ec_crt).unwrap();
    let piped = |args: &[&str]| Run::fed(args, &certificate).silent();
    let generated = tmp.path("generated");
    piped(&[
        "generate",
        "--private-key",
        &ec_key,
        "--certificate=/dev/stdin",
        &tree,
        &generated,
    ]);
    Run::new(&["check", "--verify", &ec_crt, &generated]).silent();
    let unsigned = tmp.path("unsigned");
    Run::new(&["generate", &tree, &unsigned]).silent();
    let signed = tmp.path("signed");
    piped(&[
        "sign",
        "--private-key",
        &ec_key,
        "--certificate=/dev/stdin",
        &unsigned,
        &signed,
    ]);
    Run::new(&["check", "--verify", &ec_crt, &signed]).silent();
}

#[test]
fn sign_adds_signatures() {
    if !has_libcrypto("sign_adds_signatures") {
        return;
    }
    let tmp = TempDir::new("sign");
    let tree = tmp.tree();
    let unsigned = tmp.path("unsigned");
    Run::new(&["generate", &tree, &unsigned]).silent();
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let sign =
        |input: &str, out: &str| Run::new(&["sign", "--private-key", &ec_key, "--certificate", &ec_crt, input, out]);
    let signed = tmp.path("signed");
    sign(&unsigned, &signed).silent();
    let twice = tmp.path("twice");
    sign(&signed, &twice).silent();
    let (part, objects) = signatures(&fs::read(&unsigned).unwrap());
    assert!(objects.is_empty());
    let (once, first_objects) = signatures(&fs::read(&signed).unwrap());
    let (again, objects) = signatures(&fs::read(&twice).unwrap());
    // The signed part goes through byte for byte, and the signatures that
    // were there stay in front of the new ones.
    assert_eq!((&once, &again), (&part, &part));
    assert_eq!((first_objects.len(), objects.len()), (1, 2));
    assert_eq!(objects[0], first_objects[0]);
    assert_eq!(hex(objects[1].key().unwrap()), EC_SHA256);
    Run::new(&["check", "--verify", &ec_crt, &twice]).silent();
    // Through pipes.
    let piped = Run::fed(
        &["sign", "--private-key", &ec_key, "--certificate", &ec_crt, "-"],
        &fs::read(&signed).unwrap(),
    )
    .output();
    let (piped_part, piped_objects) = signatures(&piped);
    assert_eq!((&piped_part, piped_objects.len()), (&part, 2));
    assert_eq!(piped_objects[0], first_objects[0]);
    Run::fed(&["check", "--verify", &ec_crt, "-"], &piped).silent();
    // An OUT that exists is refused, and left as it is.
    let message = sign(&unsigned, &signed).failure();
    assert_eq!(message, format!("{}: exists already", signed));
    assert_eq!(signatures(&fs::read(&signed).unwrap()).1, first_objects);
    // Nothing is left of OUT where a signer fails, nor where the manifest
    // is refused.
    let out = tmp.path("out");
    let tls = key("tls.crt");
    let message = Run::new(&[
        "sign",
        "--private-key",
        &key("tls.key"),
        "--certificate",
        &tls,
        &unsigned,
        &out,
    ])
    .failure();
    assert_eq!(message, format!("{}: the certificate is not for code signing", tls));
    let broken = tmp.path("broken");
    fs::write(&broken, sequence(&[ROOT, r#"{"name":7}"#, TRAILER])).unwrap();
    let message = sign(&broken, &out).failure();
    assert_eq!(
        message,
        format!("{}: manifest record 1: 'name' is not a string", broken)
    );
    let truncated = tmp.path("truncated");
    let bytes = fs::read(&unsigned).unwrap();
    fs::write(&truncated, &bytes[..bytes.len() - 3]).unwrap();
    let message = sign(&truncated, &out).failure();
    assert!(message.starts_with(&format!("{}: ", truncated)), "{}", message);
    assert!(!tmp.entries().contains(&"out".to_string()));
}

/// sign takes a manifest with 16 signature objects, as check does, and
/// fails to add one more, as check would refuse it then. Nothing is left
/// of OUT.
#[test]
fn sign_refuses_too_many_signature_objects() {
    if !has_libcrypto("sign_refuses_too_many_signature_objects") {
        return;
    }
    let tmp = TempDir::new("sign-too-many");
    let (input, out) = (tmp.path("in"), tmp.path("out"));
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let sign = || Run::new(&["sign", "--private-key", &ec_key, "--certificate", &ec_crt, &input, &out]);
    fs::write(&input, sequence(&with_signatures(15))).unwrap();
    sign().silent();
    assert_eq!(signatures(&fs::read(&out).unwrap()).1.len(), 16);
    Run::new(&["check", "--verify", &ec_crt, &out]).silent();
    fs::rename(&out, &input).unwrap();
    assert_eq!(
        sign().failure(),
        format!("{}: the writer writes no more signature objects than 16", out)
    );
    assert_eq!(tmp.entries(), ["in"]);
}

/// A record of nothing but whitespace, or of nothing at all, at the end of
/// the signed part of IN is a part of what sign signs, as the
/// specification has it, and goes to OUT byte for byte, right in front of
/// the new signature object, which check verifies. That is a record
/// separator followed by a newline or by blanks, and a record separator
/// right in front of another one. The same holds for IN with a signature
/// object behind such a record, which sign keeps in front of the new one.
#[test]
fn sign_keeps_blank_records_in_front_of_the_signatures() {
    if !has_libcrypto("sign_keeps_blank_records_in_front_of_the_signatures") {
        return;
    }
    let tmp = TempDir::new("sign-blank");
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let (input, out) = (tmp.path("in"), tmp.path("out"));
    let sign = || Run::new(&["sign", "--private-key", &ec_key, "--certificate", &ec_crt, &input, &out]);
    for blank in [&b"\x1e\n"[..], b"\x1e \n", b"\x1e \t\r\n", b"\x1e"] {
        let signed = [&sequence(&[ORDERED_ROOT, r#"{"name":"a","size":0}"#])[..], blank].concat();
        fs::write(&input, [&signed[..], &sequence(&[TRAILER])].concat()).unwrap();
        sign().silent();
        let bytes = fs::read(&out).unwrap();
        assert!(bytes.starts_with(&signed), "{:?}", blank);
        let (part, objects) = signatures(&bytes);
        assert_eq!((part, objects.len()), (signed.clone(), 1), "{:?}", blank);
        Run::new(&["check", "--verify", &ec_crt, &out]).silent();
        // OUT has the record in front of its first signature object now,
        // and keeps it when it is signed once more.
        fs::rename(&out, &input).unwrap();
        sign().silent();
        let (part, objects) = signatures(&fs::read(&out).unwrap());
        assert_eq!((part, objects.len()), (signed, 2), "{:?}", blank);
        Run::new(&["check", "--verify", &ec_crt, &out]).silent();
        fs::remove_file(&out).unwrap();
    }
}

/// Nothing has the name of OUT before sign wrote the whole manifest and
/// signed it. Here sign waits for its input, a FIFO, which it reads once
/// it made OUT and read its key, and looking for OUT meanwhile finds
/// nothing. Where something takes the name in between, sign fails at the
/// end, and leaves what has the name as it is. Nothing else is left in
/// the directory either way.
#[test]
fn sign_names_out_once_it_is_signed() {
    if !has_libcrypto("sign_names_out_once_it_is_signed") {
        return;
    }
    let tmp = TempDir::new("sign-name");
    let tree = tmp.tree();
    let unsigned = tmp.path("unsigned");
    Run::new(&["generate", &tree, &unsigned]).silent();
    let fifo = tmp.path("fifo");
    if !Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|status| status.success())
    {
        eprintln!("skipping sign_names_out_once_it_is_signed: mkfifo fails here");
        return;
    }
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let out = tmp.path("out");
    for taken in [false, true] {
        let mut sign = Run::tool(&["sign", "--private-key", &ec_key, "--certificate", &ec_crt, &fifo, &out]);
        sign.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let sign = sign.spawn().unwrap();
        // The open waits for sign to open the FIFO as well, and sign does
        // the rest while it waits for the manifest.
        let mut input = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        for _ in 0..100 {
            assert!(fs::symlink_metadata(&out).is_err(), "{} has a name already", out);
            std::thread::sleep(Duration::from_millis(5));
        }
        if taken {
            fs::write(&out, b"theirs").unwrap();
        }
        input.write_all(&fs::read(&unsigned).unwrap()).unwrap();
        drop(input);
        let run = Run::from(sign.wait_with_output().unwrap());
        if taken {
            assert_eq!(run.failure(), format!("{}: exists already", out));
            assert_eq!(fs::read(&out).unwrap(), b"theirs");
        } else {
            run.silent();
            Run::new(&["check", "--verify", &ec_crt, &out]).silent();
        }
        assert_eq!(tmp.entries(), ["fifo", "out", "tree", "unsigned"]);
        fs::remove_file(&out).unwrap();
    }
}

/// The control characters a terminal takes for commands, but the record
/// separators and the newlines of a manifest, in `bytes`.
fn controls(bytes: &[u8]) -> Vec<char> {
    let text = String::from_utf8_lossy(bytes);
    text.chars()
        .filter(|&c| c.is_control() && c != '\x1e' && c != '\n')
        .collect()
}

/// What fsmanifest prints of a manifest has no control characters, which
/// a terminal takes as commands. check refuses a name with ESC, and quotes
/// it escaped. check --verify says nothing of a mechanism with ESC or with
/// the control characters of C1, and sign writes them as the escapes of
/// JSON. generate writes the name of a file with those of C1, which a name
/// can have, as escapes.
#[test]
fn prints_no_control_characters() {
    // ESC ] 0 ; ... BEL sets the title of a terminal and ESC [ 2 J clears
    // it, as the one of systemd-14's review does. OSC, ST and CSI of C1 do
    // the same.
    let (esc, c1) = (r"\u001b]0;PWNED\u0007\u001b[2Jx", r"\u009d0;PWNED\u009c\u009b2Jx");
    let tmp = TempDir::new("controls");
    let named = tmp.path("named");
    let name = format!(r#"{{"name":"{}"}}"#, esc);
    fs::write(&named, sequence(&[ORDERED_ROOT, &name, TRAILER])).unwrap();
    assert_eq!(
        Run::new(&["check", &named]).failure(),
        format!(
            r"{}: manifest record 1 (\u{{1b}}]0;PWNED\u{{7}}\u{{1b}}[2Jx): name contains a control character",
            named
        )
    );
    let tree = tmp.path("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(Path::new(&tree).join("a\u{9d}0;PWNED\u{9c}\u{9b}2Jx"), "hello\n").unwrap();
    let run = Run::new(&["generate", &tree]);
    let none: Vec<char> = Vec::new();
    assert_eq!((run.status, controls(run.stderr.as_bytes())), (SUCCESS, none.clone()));
    assert_eq!(controls(&run.stdout), none);
    let written = String::from_utf8(run.stdout).unwrap();
    assert!(written.contains(&format!(r#""name":"a{}""#, c1)), "{}", written);
    if !has_libcrypto("prints_no_control_characters") {
        return;
    }
    let (ec_key, ec_crt) = (key("ec.key"), key("ec.crt"));
    let input = tmp.path("in");
    for mechanism in [esc, c1] {
        let signature = format!(
            r#"{{"mediaType":"application/vnd.uapi.16.signature","mechanism":"{}","data":"AAAA"}}"#,
            mechanism
        );
        fs::write(
            &input,
            sequence(&[ORDERED_ROOT, r#"{"name":"a"}"#, &signature, TRAILER]),
        )
        .unwrap();
        assert_eq!(
            Run::new(&["check", "--verify", &ec_crt, &input]).failure(),
            format!("{}: no pkcs7 signature, only signatures of other mechanisms", input)
        );
        let signed = Run::new(&["sign", "--private-key", &ec_key, "--certificate", &ec_crt, &input]).output();
        assert_eq!(controls(&signed), none);
        let signed = String::from_utf8(signed).unwrap();
        assert!(
            signed.contains(&format!(r#""mechanism":"{}""#, mechanism)),
            "{}",
            signed
        );
    }
}
