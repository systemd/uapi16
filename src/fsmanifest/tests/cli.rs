// SPDX-License-Identifier: LGPL-2.1-or-later
//! fsmanifest as a program: what it writes, what it says on standard error
//! and what it exits with.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use uapi16::{Features, FileObject, InodeType, Object, Order, Reader, RootObject, Sha256};

/// What the tool exits with on success.
const SUCCESS: Option<i32> = Some(0);
/// What it exits with when it fails.
const TROUBLE: Option<i32> = Some(2);
/// What every line the tool says on standard error starts with.
const SAYS: &str = "fsmanifest: ";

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
    fn of<S: AsRef<OsStr>>(args: &[S]) -> Run {
        Run::ended(Run::tool(args).stdin(Stdio::null()))
    }

    /// What the run wrote to standard output: it succeeded, and said
    /// nothing on standard error.
    #[track_caller]
    fn output(self) -> Vec<u8> {
        assert_eq!((self.status, self.stderr.as_str()), (SUCCESS, ""));
        self.stdout
    }

    /// What the run wrote to standard output: it succeeded, and said the
    /// one line `said` on standard error.
    #[track_caller]
    fn output_with(self, said: &str) -> Vec<u8> {
        let stderr = format!("{}{}\n", SAYS, said);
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
        let said = self.stderr.strip_prefix(SAYS).and_then(|said| said.strip_suffix('\n'));
        match said {
            Some(said) if !said.contains('\n') => said.to_string(),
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
    /// Reads the manifest `bytes`, which has no signature objects.
    #[track_caller]
    fn read(bytes: &[u8]) -> Manifest {
        let mut reader = Reader::open(bytes).unwrap();
        let root = reader.root().clone();
        let files = reader.by_ref().map(|object| match object.unwrap() {
            Object::File(file) => *file,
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

#[test]
fn describes_itself() {
    let help = String::from_utf8(Run::of(&["--help"]).output()).unwrap();
    assert!(help.starts_with("Usage: fsmanifest generate "), "{}", help);
    // `-h` is short for `--help`.
    assert_eq!(Run::of(&["-h"]).output(), help.as_bytes());
    let usage = "fsmanifest generate [OPTIONS] DIR [MANIFEST]\n";
    let of_command = String::from_utf8(Run::of(&["generate", "--help"]).output()).unwrap();
    assert!(of_command.starts_with(&format!("Usage: {}\n", usage)), "{}", of_command);
    assert_eq!(Run::of(&["generate", "-h"]).output(), of_command.as_bytes());
    // The help of the tool has the usage of the command.
    assert!(help.contains(usage), "{}", help);
    let version = format!("fsmanifest {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(Run::of(&["--version"]).output(), version.as_bytes());
}

#[test]
fn refuses_a_command_line_it_does_not_take() {
    for (args, said) in [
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
            &["generate", "a", "--features"],
            "missing argument for option '--features'",
        ),
        (
            &["generate", "--features", "mtimes", "a"],
            r#"unknown feature "mtimes""#,
        ),
    ] {
        assert_eq!(Run::of(args).failure(), said, "{:?}", args);
    }
}

#[test]
fn generate_writes_to_standard_output() {
    let tmp = TempDir::new("stdout");
    let tree = tmp.tree();
    let written = Run::of(&["generate", &tree]).output();
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.order(), Some(Order::CodePoint));
    // The default features, which a manifest does not list.
    assert_eq!(manifest.root.features(), None);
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
    assert_eq!(Run::of(&["generate", &tree, "-"]).output(), written);
    assert_eq!(tmp.entries(), ["tree"]);
}

#[test]
fn generate_writes_a_new_file() {
    let tmp = TempDir::new("file");
    let tree = tmp.tree();
    let out = tmp.path("out.manifest");
    Run::of(&["generate", &tree, &out]).silent();
    // What it writes to standard output for the same tree.
    let written = Run::of(&["generate", &tree]).output();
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
    let said = Run::of(&["generate", &tree, &out]).failure();
    assert_eq!(said, format!("{}: exists already", out));
    assert_eq!(fs::read(&out).unwrap(), b"what was there");
    // A symbolic link has the name too, also one that leads nowhere.
    let link = tmp.path("link.manifest");
    symlink("nowhere", &link).unwrap();
    let said = Run::of(&["generate", &tree, &link]).failure();
    assert_eq!(said, format!("{}: exists already", link));
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("nowhere"));
    assert_eq!(tmp.entries(), ["link.manifest", "out.manifest", "tree"]);
}

#[test]
fn generate_fails_for_paths_it_cannot_use() {
    let tmp = TempDir::new("paths");
    let tree = tmp.tree();
    let missing = tmp.path("missing");
    let not_there = format!("{}: No such file or directory (os error 2)", missing);
    assert_eq!(Run::of(&["generate", &missing]).failure(), not_there);
    // The directory of the new file has to be there as well.
    let below = tmp.path("missing/out.manifest");
    assert_eq!(Run::of(&["generate", &tree, &below]).failure(), not_there);
    // A file is no directory to describe, and none a new file goes into.
    let file = tmp.path("tree/file");
    let not_a_directory = format!("{}: Not a directory (os error 20)", file);
    assert_eq!(Run::of(&["generate", &file]).failure(), not_a_directory);
    let below = tmp.path("tree/file/out.manifest");
    assert_eq!(Run::of(&["generate", &tree, &below]).failure(), not_a_directory);
    // A path that names a directory is none of a new file.
    for directory in [
        format!("{}/", tmp.path("out")),
        format!("{}/.", tree),
        format!("{}/..", tree),
    ] {
        let said = Run::of(&["generate", &tree, &directory]).failure();
        assert_eq!(said, format!("{}: not the name of a file", directory));
    }
    assert_eq!(tmp.entries(), ["tree"]);
}

#[test]
fn generate_records_the_features_asked_for() {
    let tmp = TempDir::new("features");
    let tree = tmp.tree();
    let written = Run::of(&["generate", "--features=size", &tree]).output();
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.features(), Some(Features::SIZE));
    let file = manifest.file("file");
    assert_eq!((file.size(), file.sha256(), file.inode().mode()), (Some(6), None, None));
    // The list can be an argument of its own.
    assert_eq!(Run::of(&["generate", "--features", "size", &tree]).output(), written);
    // `default` stands for the default features.
    let manifest = Run::of(&["generate", "--features=default,mtime", &tree]).manifest();
    assert_eq!(manifest.root.features(), Some(Features::DEFAULT | Features::MTIME));
    let file = manifest.file("file");
    assert!(file.sha256().is_some() && file.inode().mode().is_some());
    assert!(file.inode().mtime_nsec().is_some());
    // `none` stands for no features, which the manifest says with an
    // empty list. The file objects have names and types then.
    let written = Run::of(&["generate", "--features=none", &tree]).output();
    let root = written.split(|&byte| byte == b'\n').next().unwrap();
    let root = std::str::from_utf8(root).unwrap();
    assert!(root.contains(r#""features":[]"#), "{}", root);
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.root.features(), Some(Features::NONE));
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    let file = manifest.file("file");
    assert_eq!((file.size(), file.sha256(), file.inode().mode()), (None, None, None));
    assert_eq!(manifest.file("link").inode_type(), InodeType::Symlink);
    // With names next to it the manifest records those names.
    let manifest = Run::of(&["generate", "--features=none,mtime", &tree]).manifest();
    assert_eq!(manifest.root.features(), Some(Features::MTIME));
    let file = manifest.file("file");
    assert!(file.inode().mtime_nsec().is_some() && file.size().is_none());
    // A list without a name in it is not `none`.
    for list in ["--features=", "--features=,", "--features=none,"] {
        let said = Run::of(&["generate", list, &tree]).failure();
        assert_eq!(said, r#"unknown feature """#, "{}", list);
    }
    // A feature of partitions is none of a tree, which the library says.
    let said = Run::of(&["generate", "--features=default,gpt-label", &tree]).failure();
    assert_eq!(
        said,
        "'gpt-label' is a feature of partitions and does not apply to a tree of files"
    );
}

#[test]
fn generate_lists_the_features() {
    let tmp = TempDir::new("list");
    let tree = tmp.tree();
    let listed = String::from_utf8(Run::of(&["generate", "--features=help"]).output()).unwrap();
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
    let said = "\
The gpt-* names are for manifests of partitions, and generate refuses
them for a tree. A list also takes default for the default features and
none for no features.
";
    assert_eq!(note, said);
    // The note holds: every name of the list is one generate knows, and it
    // refuses those of partitions, which are the gpt-* ones.
    for name in names {
        let run = Run::of(&["generate", &format!("--features={}", name), &tree]);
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
    let said = Run::of(&["generate", &tree, &out]).failure();
    assert!(said.contains("a name a manifest cannot hold"), "{}", said);
    // Nothing is left of the manifest.
    assert_eq!(tmp.entries(), ["tree"]);
    // With --graceful they are left out, the directory with what is below
    // it as one.
    let written = Run::of(&["generate", "--graceful", &tree, &out])
        .output_with("left out 2 files whose names a manifest can't hold");
    assert_eq!(written, b"");
    let manifest = Manifest::read(&fs::read(&out).unwrap());
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    fs::remove_file(&not_utf8).unwrap();
    let written =
        Run::of(&["generate", "--graceful", &tree]).output_with("left out 1 file whose name a manifest can't hold");
    assert_eq!(written, fs::read(&out).unwrap());
}

#[test]
fn generate_says_how_many_fields_it_left_out() {
    let tmp = TempDir::new("fields");
    let tree = tmp.tree();
    // A modification time before 1970 is none a manifest can hold.
    let file = File::options().write(true).open(Path::new(&tree).join("file")).unwrap();
    file.set_modified(UNIX_EPOCH - Duration::from_secs(1)).unwrap();
    // The file has two names, and neither of its file objects has the time.
    let written = Run::of(&["generate", "--features=default,mtime", &tree])
        .output_with("left out 2 fields that have no value a manifest can hold");
    let manifest = Manifest::read(&written);
    assert_eq!(manifest.file("file").inode().mtime_nsec(), None);
    assert_eq!(manifest.file("dir/hard").inode().mtime_nsec(), None);
    assert!(manifest.file("dir/inner").inode().mtime_nsec().is_some());
    fs::remove_file(Path::new(&tree).join("dir/hard")).unwrap();
    Run::of(&["generate", "--features=default,mtime", &tree])
        .output_with("left out 1 field that has no value a manifest can hold");
    // A manifest that does not record the time leaves nothing out.
    assert_eq!(Run::of(&["generate", &tree]).manifest().names().len(), 4);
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
    Run::of(&["generate", &tree, &inside]).silent();
    let manifest = Manifest::read(&fs::read(&inside).unwrap());
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    // Once it is there it is a file like any other.
    let manifest = Run::of(&["generate", &tree]).manifest();
    let with_it = ["dir", "dir/hard", "dir/inner", "dir/out.manifest", "file", "link"];
    assert_eq!(manifest.names(), with_it);
    fs::remove_file(&inside).unwrap();
    // The name the specification has for the manifest at the top of its
    // tree is passed over, also once the manifest is there.
    let at_the_top = tmp.path("tree/Uapi16Manifest");
    Run::of(&["generate", &tree, &at_the_top]).silent();
    let written = fs::read(&at_the_top).unwrap();
    assert_eq!(
        Manifest::read(&written).names(),
        ["dir", "dir/hard", "dir/inner", "file", "link"]
    );
    assert_eq!(Run::of(&["generate", &tree]).output(), written);
}

#[test]
fn says_when_standard_output_cannot_be_written() {
    let tmp = TempDir::new("output");
    let tree = tmp.tree();
    // A device that is full, and a standard output that is open for
    // reading.
    let full = File::options().write(true).open("/dev/full").unwrap();
    let for_reading = File::open("/dev/null").unwrap();
    for (stdout, said) in [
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
            assert_eq!(Run::ended(&mut tool).failure(), said, "{:?}", args);
        }
    }
}

#[test]
fn takes_arguments_that_are_not_utf8() {
    let tmp = TempDir::new("bytes");
    tmp.tree();
    // A DIR and a MANIFEST are paths, whatever their bytes are.
    let dir = tmp.0.join(OsStr::from_bytes(b"tree-\xff"));
    fs::rename(tmp.0.join("tree"), &dir).unwrap();
    let out = tmp.0.join(OsStr::from_bytes(b"out-\xff"));
    Run::of(&[OsStr::new("generate"), dir.as_os_str(), out.as_os_str()]).silent();
    let manifest = Manifest::read(&fs::read(&out).unwrap());
    assert_eq!(manifest.names(), ["dir", "dir/hard", "dir/inner", "file", "link"]);
    // What is said of such a path is said in UTF-8.
    let said = Run::of(&[OsStr::new("generate"), dir.as_os_str(), out.as_os_str()]).failure();
    assert_eq!(said, format!("{}: exists already", out.display()));
    let missing = tmp.0.join(OsStr::from_bytes(b"missing-\xff"));
    let not_there = format!("{}: No such file or directory (os error 2)", missing.display());
    let said = Run::of(&[OsStr::new("generate"), missing.as_os_str()]).failure();
    assert_eq!(said, not_there);
    // A list of features and a command are text.
    let list = OsStr::from_bytes(b"--features=size,\xff");
    let said = Run::of(&[OsStr::new("generate"), list, dir.as_os_str()]).failure();
    assert_eq!(said, r#"argument is invalid unicode: "size,\xFF""#);
    let said = Run::of(&[OsStr::from_bytes(b"gener\xffate"), dir.as_os_str()]).failure();
    assert_eq!(said, r#"unknown command "gener\xFFate""#);
}
