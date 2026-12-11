// SPDX-License-Identifier: LGPL-2.1-or-later
//! UAPI.16 file manifests: reading, checking and writing them.
//!
//! A [UAPI.16 file manifest] describes a tree of files. It is an RFC 7464
//! JSON text sequence: one JSON object per record, each record after an
//! ASCII record separator. The first object describes the root of the
//! tree, and says whether the manifest lists every file of it, see
//! [`Complete`]. One object for each file that the manifest lists
//! follows, with its name, its type and what else is known of it: size,
//! hash, owner, mode, time. Signature objects can come after the file
//! objects, and a trailer object ends the manifest.
//!
//! - [`Reader`] reads a manifest record by record from a [`Read`]. It
//!   checks every object against the rules of the specification, and
//!   where it comes: right after the object of its directory, which a
//!   manifest that is not complete, see [`Complete`], may leave out, in
//!   the order the manifest declares, and with the fields of the
//!   [`Features`] the manifest records.
//! - [`Writer`] writes a manifest record by record to a [`Write`], and
//!   checks it the way the reader does. [`Sha256Context`] computes the
//!   hash of data the caller passes it, such as a file while the caller
//!   copies it, and does no I/O of its own. [`Sha256Context::finish`]
//!   returns the hash.
//! - [`ManifestOptions`] builds the manifest of a tree of files on the
//!   host, which it reads through descriptors, and [`ManifestWriter`] one
//!   of file objects that the caller made. [`ManifestReport`] says what it
//!   lists.
//! - [`RootObject`], [`FileObject`], [`ContentsObject`] and
//!   [`SignatureObject`] are the objects, and [`Name`], [`InodeType`],
//!   [`Mode`], [`Sha256`] and [`Uuid`] what their fields hold. Each field
//!   has a getter named after it, and most have a setter. The inode
//!   attributes and the identity of the file system are changed in place
//!   instead, through [`FileObject::inode_mut`], [`RootObject::inode_mut`]
//!   and [`RootObject::file_system_mut`], and the marks of what a reader
//!   filled in, [`FilledIn`], can only be read. What the root file object
//!   and a file object both have is in [`InodeAttributes`] and
//!   [`ValidityWindow`]. The fields a vendor adds to an object, its
//!   extension fields, have an [`ExtensionName`] and an [`ExtensionValue`]
//!   each.
//! - [`FileObject::sources`] hands out the [`Source`]s of a file object:
//!   the places its data can be taken from, a file next to the manifest, a
//!   URL or the bytes the manifest carries. Each says what it knows of the
//!   data, whether a consumer that takes what an [`Accept`] says can take
//!   it, and the [`SourcePlan`] for that: what to read, what to check it
//!   against, what to decode and where the data is in it.
//!
//! A consumer that takes the data of a file reads it itself: it opens a
//! file next to the manifest, fetches a URL, decodes what is encoded and
//! hashes what it reads with a [`Sha256Context`], as the plan of its source
//! says. The crate opens no file of a source, and checks no data but what
//! the manifest carries itself: a [`Reader`] checks a literal as far as
//! that takes no decoding, see [`SourcePlan`].
//!
//! The manifest of a tree of files on the host is written by a
//! [`ManifestWriter`]. [`ManifestOptions`] says what it records and makes
//! the writer: [`ManifestOptions::create_at`] for a new file, and
//! [`ManifestOptions::open`] for a [`Write`]. The writer takes the file
//! objects of a caller in any order, with [`ManifestWriter::add_root`] and
//! [`ManifestWriter::add_object`], and walks a directory and everything
//! below it with [`ManifestWriter::add_tree`]. [`ManifestWriter::finish`]
//! writes the manifest:
//!
//! ```no_run
//! use std::fs::File;
//! use std::path::Path;
//! use uapi16::{AddFlags, Features, ManifestOptions};
//!
//! let esp = File::open("/efi")?;
//! let out_dir = File::open("/var/lib/manifests")?;
//! let writer = ManifestOptions::new()
//!     .features(Features::DEFAULT | Features::MTIME)
//!     .create_at(&out_dir, Path::new("esp.manifest"))?;
//! let (_, report) = writer.add_tree(&esp, AddFlags::NONE)?.finish()?;
//! println!("{} files, {} bytes", report.files(), report.bytes());
//! # Ok::<(), uapi16::Error>(())
//! ```
//!
//! The new file appears once the whole manifest is written.
//!
//! The feature `capi` adds the C API of the crate, which uapi16.h
//! declares. build.sh and install.sh, which come with the crate, build it
//! as the C library libuapi16 and install it, see the README. The feature
//! adds nothing to the Rust API.
//!
//! A manifest is input from outside and can be very large. Reading one
//! takes time in proportion to its size, and keeps one record without its
//! separator and the name of the file object before it in memory: less
//! than [`MAX_RECORD_SIZE`] and at most [`Name::MAX_LEN`] bytes. Besides
//! those it keeps the window of validity of each directory that object is
//! in and that has one of its own or is revoked, with the length of its
//! name: a few dozen bytes for each component of the name, and a buffer of
//! 64 KiB that it reads its input through. Nothing grows with the manifest.
//! A manifest in memory, a slice of its bytes, is read through that buffer
//! as well, and the reader never keeps all of it. Writing one keeps the
//! record it puts together, its separator included, and the name of the
//! file object before it. Building a large manifest takes room on disk
//! instead of memory, see [`ManifestOptions::create_at`] and
//! [`ManifestOptions::open`].
//!
//! Three checks are up to the caller: whether a manifest declares the order
//! of its file objects, [`RootObject::order`], whether it lists every file
//! of its tree, [`RootObject::complete`], and whether an object may be used
//! at a given time, [`RootObject::check_validity`] and
//! [`FileObject::check_validity`]. The window of a directory carries over
//! to everything in it, as the specification has it, and so does a
//! revocation. Those of the root carry over to the whole manifest. A
//! reader notes in each object it hands out what the object inherits, and
//! [`FileObject::check_validity`] holds the object against it.
//!
//! Strings of a manifest can have control characters, which a terminal
//! takes as commands: a name those of C1, U+0080 to U+009F, and a string
//! such as a mechanism any but NUL. A caller escapes them before it prints
//! them, with `escape_debug()` or `{:?}`: the Display of [`Name`],
//! [`NameBuf`] and [`ExtensionValue`] prints them as they are. The messages
//! of an [`Error`] have them escaped, and a [`Writer`] writes them as
//! escapes.
//!
//! Signature objects are read and not verified, and written and not made:
//! that takes an OpenPGP or an X.509 implementation. The library hands
//! the bytes they sign to the caller, who verifies or signs them:
//! [`Reader::open_with_tee`] while the reader reads them,
//! [`Writer::open_with_tee`] while a writer of records writes them, and
//! [`ManifestWriter::finish_signed_part`] for a manifest of a tree, whose
//! [`SignedManifestWriter`] takes the signature objects behind them.
//! [`Writer::begin_signatures`] adds a signature to a manifest that was
//! signed before. A writer that handed the signed part to a signer
//! finishes only with a signature object, or with `finish_unsigned()`,
//! which says that it signs nothing after all.
//!
//! A [`SignatureVerifier`] of the caller takes the signed part as the tee
//! of a reader of [`Reader::open_with_verifier`], and judges its signature
//! objects. The reader counts the [`Verdict`]s, and ends the manifest only
//! where they allow it: the caller verifies, the library refuses what
//! nobody verified. Until the end, the reader hands out the root file
//! object and the file objects as [`Unverified`], and the
//! [`ManifestVerified`] of [`Reader::verified`] takes them out.
//!
//! The reader takes every field the specification has. It keeps the
//! extension fields of the objects it hands out, the fields a vendor adds,
//! see [`ExtensionName`]. Any other field it does not know is passed over,
//! as the specification asks, unless it holds a number too large for a
//! double, such as 1E400, or more arrays and objects inside each other
//! than serde_json reads. serde_json reads 127, the object of the record
//! included. The value of an extension field has 124 at most, see
//! [`ExtensionValue::parse`]. The extension fields of the trailer, and of
//! an object of a media type the reader does not know, are passed over as
//! well. The reader refuses a key that only differs from one that the
//! specification defines for its object by the case of ASCII letters, such
//! as `Size`, see [`ManifestProblem::FieldCase`]. In an object that the
//! specification defines keys for, it refuses a key that is not printable
//! ASCII as well, see [`ManifestProblem::KeyNotPrintable`].
//!
//! The reader reads JSON with serde_json. The features of serde_json are
//! the same for every crate of a build, and uapi16 cannot turn one off that
//! another crate turns on. With arbitrary_precision, serde_json hands every
//! number with a fraction or an exponent, -0 and every integer that does
//! not fit into 64 bits to the reader as an object. Then a field the reader
//! does not know may hold a number too large for a double. The value of an
//! extension field may not, wherever the field is, the trailer included:
//! the reader checks its numbers in its bytes, as
//! [`ExtensionValue::parse`] does. A field it knows that holds such a
//! number has a value of the wrong type instead of not being JSON. A record
//! that is one of these numbers, such as 1.5 or -0, is read as an object
//! without a name.
//!
//! [UAPI.16 file manifest]: https://uapi-group.org/specifications/specs/file_manifest/
//! [`Read`]: std::io::Read
//! [`Write`]: std::io::Write

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(not(target_os = "linux"))]
compile_error!("uapi16 supports Linux only");

mod base64;
// The C API, which is unsafe code as well: C hands over pointers that nothing
// checks. The module says what it relies on.
#[cfg(feature = "capi")]
#[allow(unsafe_code)]
mod capi;
mod decoder;
mod digest;
mod encoder;
mod error;
mod extension;
mod feature_reader;
mod features;
mod hardlink;
mod hex;
// The ioctls rustix has no call for, the lookups in the user database and
// the wipe of the values of HTTP header fields are the only unsafe code of
// the crate without the C API, but for the one cast of the module name.
// Each is in a module of its own, which says what it makes sure of. Only
// the module sys calls the first two.
#[allow(unsafe_code)]
mod ioctl;
mod listing;
mod manifest;
mod metadata;
mod name;
#[allow(unsafe_code)]
mod nss;
mod object;
mod packed;
mod reader;
mod record_decoder;
mod scratch;
// The seeded cases of the gate, which the tests of the reader and of the C
// API share. They are in tests/support/, with the other files of the
// tests, and not directly in tests/, where Cargo makes a test of its own
// of every .rs file.
#[cfg(test)]
#[path = "tests/support/seeded.rs"]
mod seeded;
mod sequence;
mod sort;
mod source;
mod strict;
mod sys;
mod tree;
mod verify;
mod walk;
#[allow(unsafe_code)]
mod wipe;
mod writer;

pub use digest::{Sha256, Sha256Context};
pub use error::{Error, ErrorKind, Field, InvalidValue, ManifestProblem};
pub use extension::{ExtensionName, ExtensionNameError, ExtensionValue, ExtensionValueError};
pub use features::{Complete, Features, Order};
pub use manifest::{
    AddTreeError, FinishUnsignedError, ManifestOptions, ManifestReport, ManifestWriter, SignedManifestWriter,
};
pub use name::{FilePath, FilePathBuf, Name, NameBuf, NameError, NameProblem};
pub use object::{
    ContentsLocation, ContentsObject, FatSerial, FileObject, FileSystemIdentity, FilledIn, GptPartition,
    InodeAttributes, InodeType, Mode, RootObject, SignatureObject, Uuid, Validity, ValidityWindow,
};
pub use reader::{Fed, Object, Reader};
pub use source::{Accept, Refused, Source, SourceLocation, SourcePlan};
pub use verify::{
    IntoVerifiedError, ManifestVerified, NoVerifier, SignatureVerified, SignatureVerifier, Unverified, Verdict,
    VerifyFlags,
};
pub use walk::AddFlags;
pub use writer::Writer;

/// The media type of a manifest, which its first object carries.
pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.uapi.16.manifest";
/// The media type of a signature object.
pub const SIGNATURE_MEDIA_TYPE: &str = "application/vnd.uapi.16.signature";
/// The media type of the trailer object.
pub const TRAILER_MEDIA_TYPE: &str = "application/vnd.uapi.16.trailer";
/// The name of a manifest that is stored in the tree it describes.
pub const FILE_NAME: &str = "Uapi16Manifest";
/// What the name of a manifest ends in that is stored next to what it
/// describes.
pub const FILE_NAME_SUFFIX: &str = ".Uapi16Manifest";
/// The byte every record starts with, the ASCII record separator.
pub const RECORD_SEPARATOR: u8 = 0x1E;
/// The byte that ends a record behind its JSON text, a newline.
pub(crate) const RECORD_END: u8 = b'\n';
/// The namespace of the extended attributes of a file object, the one the
/// specification defines.
pub(crate) const USER_NAMESPACE: &str = "user";
/// The largest record a reader takes and a writer writes, from its record
/// separator up to the next one as the specification counts it, the same
/// as systemd's.
pub const MAX_RECORD_SIZE: usize = 4 * 1024 * 1024;
/// The most contents objects a file object can have, the same as for
/// systemd.
pub const MAX_CONTENTS: usize = 256;
/// The most signature objects a reader takes and a writer writes unless
/// told otherwise, see [`Reader::set_max_signatures`]: 16, the most that
/// systemd, erofs-utils and fsmanifest try.
pub const DEFAULT_MAX_SIGNATURES: u64 = 16;

/// What the strings of a manifest may not hold beyond what JSON forbids:
/// noncharacters and the NUL character, escaped or not.
pub(crate) const STRING_RULES: strict::StringRules =
    strict::StringRules::NO_NONCHARACTERS.union(strict::StringRules::NO_NUL);

/// What the tests of this crate build manifests from.
#[cfg(test)]
pub(crate) mod testing {
    use super::reader::READ_SIZE;
    use super::{
        ContentsLocation, ContentsObject, Error, Features, FileObject, FilePathBuf, GptPartition, InodeType, Mode,
        NameBuf, Object, Reader, RootObject, Sha256, SignatureObject, SignatureVerified, SignatureVerifier, Uuid,
        Validity, Verdict, Writer, RECORD_END, RECORD_SEPARATOR,
    };
    use crate::tree::{InodeId, Status};
    use rustix::fs::OFlags;
    use std::collections::BTreeMap;
    use std::fs;
    use std::num::NonZeroU64;
    use std::os::fd::{AsFd, AsRawFd, RawFd};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Mutex, PoisonError};

    /// Whether the kernel has O_EMPTYPATH, asked of the kernel itself. What
    /// the process found out about it is no answer while tests run: those
    /// that open a file both ways set it for a while.
    pub(crate) fn has_empty_path() -> bool {
        use rustix::fs::{Mode, OFlags};
        let handle = rustix::fs::open(".", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::from_bits_retain(crate::sys::EmptyPath::FLAG);
        match rustix::fs::openat(&handle, "", flags, Mode::empty()) {
            Ok(_) => true,
            Err(rustix::io::Errno::NOENT) => false,
            Err(e) => panic!("{}", e),
        }
    }

    /// A directory of its own below the temporary directory, removed with
    /// everything in it when the test ends.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    /// The unit `st_blocks` counts the room of a file in, in bytes.
    pub(crate) const ST_BLOCKS_UNIT: u64 = 512;

    impl TempDir {
        /// What the script of [`TempDir::rerun_on`] exits with where it
        /// cannot mount the file system.
        const NOT_MOUNTED: i32 = 77;

        pub(crate) fn new(name: &str) -> TempDir {
            let path = std::env::temp_dir().join(format!("uapi16-{}-{}", name, std::process::id()));
            // What a test of the same name in a process of the same number
            // left behind.
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            TempDir(path)
        }

        /// Runs the test `test` of the test binary again in a process for
        /// which a file system of the type `file_system` is mounted over
        /// this directory, with the mount options `options` if there are
        /// any, and with the directory as the value of the variable
        /// `variable`.
        ///
        /// The mount takes a user and a mount namespace, which unshare(1)
        /// makes. Where it cannot, or where the file system can't be
        /// mounted in them, the test is skipped.
        pub(crate) fn rerun_on(&self, file_system: &str, options: Option<&str>, test: &str, variable: &str) {
            let works = Command::new("unshare").args(["-Urm", "true"]).output();
            if !works.is_ok_and(|output| output.status.success()) {
                eprintln!("skipping: unshare -Urm does not work here");
                return;
            }
            // What is mounted has the name of its type, as for every file
            // system without a device, and -o is there only with options.
            let script = format!(
                r#"mount -t "$1" ${{2:+-o "$2"}} "$1" "$3" || exit {}; exec "$4" --exact "$5" --nocapture"#,
                TempDir::NOT_MOUNTED
            );
            let output = Command::new("unshare")
                .args(["-Urm", "sh", "-c", &script, "sh", file_system])
                .arg(options.unwrap_or_default())
                .arg(&self.0)
                .arg(std::env::current_exe().unwrap())
                .arg(test)
                .env(variable, &self.0)
                .output()
                .unwrap();
            if output.status.code() == Some(TempDir::NOT_MOUNTED) {
                eprintln!("skipping: no {} can be mounted here", file_system);
                return;
            }
            // A test binary that runs no test succeeds as well.
            let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
            assert!(output.status.success() && ran, "{:?}", output);
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A file this process has open: its status, as a walk finds it, with
    /// the inode and the size the status has.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct OpenFile {
        pub(crate) inode: InodeId,
        pub(crate) size: u64,
        pub(crate) status: Status,
        /// The descriptor the process has of it.
        pub(crate) descriptor: RawFd,
    }

    impl OpenFile {
        /// The files this process has open that were made in the directory
        /// `dir`, which are the scratch files made there where a test opens
        /// nothing else in it. procfs says of every descriptor where its
        /// file was made.
        ///
        /// Looking takes a handle of every file the process has open, for
        /// a moment. So one test looks at a time: another one would take
        /// such a handle for one more descriptor of a file of its own.
        pub(crate) fn made_in(dir: &Path) -> Vec<OpenFile> {
            static LOOKING: Mutex<()> = Mutex::new(());
            let _looking = LOOKING.lock().unwrap_or_else(PoisonError::into_inner);
            let dir = fs::canonicalize(dir).unwrap();
            let flags = OFlags::PATH | OFlags::CLOEXEC;
            let mut files = Vec::new();
            for entry in fs::read_dir("/proc/self/fd").unwrap() {
                let entry = entry.unwrap();
                // Other tests close their descriptors meanwhile. A handle
                // of the file stays the file it is while it is looked at.
                let Ok(handle) = rustix::fs::open(entry.path(), flags, rustix::fs::Mode::empty()) else {
                    continue;
                };
                // Another test can have a file open that is so deep in a
                // tree that procfs cannot say where: that is none of these.
                let Ok(made_at) = fs::read_link(format!("/proc/self/fd/{}", handle.as_raw_fd())) else {
                    continue;
                };
                if made_at.parent() == Some(dir.as_path()) {
                    let status = Status::stat(handle.as_fd()).unwrap();
                    files.push(OpenFile {
                        inode: status.identity.inode_id(),
                        size: status.size,
                        status,
                        descriptor: entry.file_name().to_str().unwrap().parse().unwrap(),
                    });
                }
            }
            files
        }
    }

    /// The root file object that says nothing but that this is a manifest.
    pub(crate) const ROOT: &str = r#"{"mediaType":"application/vnd.uapi.16.manifest"}"#;

    /// The root file object of [`ROOT`], as a reader reads it and a writer
    /// writes it: one that declares no order, unlike a new one.
    pub(crate) fn unordered_root() -> RootObject {
        RootObject {
            order: None,
            ..RootObject::default()
        }
    }
    /// The trailer object.
    pub(crate) const TRAILER: &str = r#"{"mediaType":"application/vnd.uapi.16.trailer"}"#;
    /// A signature object.
    pub(crate) const SIGNATURE: &str =
        r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"pkcs7","data":"AAAA"}"#;
    /// The two values quarry hands over for the extension fields of its
    /// file objects: a raw <, > and &, a raw U+2028, the escapes their
    /// publisher wrote, an integer that no double holds, a field that is
    /// null, and a key that is no extension name.
    pub(crate) const QUARRY: [&str; 2] = [
        concat!(
            r#"{"url":"https://example.com/?a=1&b=<2>","sep":"x"#,
            "\u{2028}",
            r#"y","esc":"\u003c\/\u00e9","n":9007199254740993,"null":null}"#
        ),
        concat!(
            r#"{"custom":{"other":{"k":"<&>"#,
            "\u{2028}",
            r#""}},"x-foo":"a<b\u2028c"}"#
        ),
    ];
    /// The hash of "hello", in hex.
    pub(crate) const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    /// The hash of "world", in hex.
    pub(crate) const WORLD: &str = "486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7";
    /// The hash of no data, in hex.
    pub(crate) const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    /// How many bytes the tests feed a decoder at a time. The pieces end
    /// anywhere: inside a record, inside a character, right in front of a
    /// separator, and around the size a reader reads at a time.
    pub(crate) const PIECES: [usize; 8] = [1, 2, 3, 7, 4096, READ_SIZE - 1, READ_SIZE, READ_SIZE + 1];

    /// Fails every write with an error of the kind `kind`, once it took
    /// `room` bytes.
    #[derive(Debug)]
    pub(crate) struct FullTee {
        pub(crate) room: usize,
        pub(crate) kind: std::io::ErrorKind,
    }

    impl std::io::Write for FullTee {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if data.len() > self.room {
                return Err(self.kind.into());
            }
            self.room -= data.len();
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The JSON text sequence of `records`.
    pub(crate) fn sequence(records: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for record in records {
            out.push(RECORD_SEPARATOR);
            out.extend_from_slice(record.as_bytes());
            out.push(RECORD_END);
        }
        out
    }

    /// The manifest with the file objects `records` between the root file
    /// object and the trailer.
    pub(crate) fn manifest(records: &[&str]) -> Vec<u8> {
        sequence(&[&[ROOT][..], records, &[TRAILER]].concat())
    }

    /// A manifest read to its end: what the tests look at.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Whole {
        pub(crate) root: RootObject,
        pub(crate) objects: Vec<FileObject>,
        pub(crate) signatures: Vec<SignatureObject>,
    }

    pub(crate) use crate::strict::MAX_NESTING;

    /// The JSON value of `text`, none for a text a reader refuses, see
    /// [`read_json`]: one with a key twice in an object too, which
    /// serde_json's own Value takes.
    ///
    /// [`read_json`]: crate::strict::read_json
    pub(crate) fn json(text: &str) -> Option<serde_json::Value> {
        crate::strict::read_json(text).ok()?;
        serde_json::from_str(text).ok()
    }

    /// Pairs of JSON texts, each with whether the specification calls their
    /// values equivalent: strings once their escapes are decoded, without
    /// normalization, numbers by their exact decimal value, objects field by
    /// field without the fields that are null, at every depth, and arrays
    /// element by element, in their order, with their nulls. Nothing else is
    /// interpreted, as the examples of the specification have it.
    pub(crate) fn equivalent_values() -> Vec<(String, String, bool)> {
        let mut values: Vec<(String, String, bool)> = [
            // Strings, once their escapes are decoded, by their code points.
            ("\"\u{e9}\"", r#""\u00e9""#, true),
            ("\"\u{e9}\"", "\"e\u{301}\"", false),
            (r#""a/b""#, r#""a\/b""#, true),
            ("\"\u{1f600}\"", r#""\ud83d\uDE00""#, true),
            (r#""\"\\\n""#, r#""\u0022\u005c\u000A""#, true),
            // Numbers by their exact decimal value.
            ("1", "1.0", true),
            ("1", "1e0", true),
            ("1", "1E0", true),
            ("1", "10e-1", true),
            ("1", "0.1e1", true),
            ("1", "-1", false),
            ("-0", "0", true),
            ("0", "0.0", true),
            ("0", "0e7", true),
            ("-0.0e-7", "0", true),
            ("9007199254740993", "9007199254740992", false),
            ("1e-400", "0", false),
            ("1e-400", "0.1e-399", true),
            ("1e-99999999999999999999", "1e-99999999999999999998", false),
            ("1e-99999999999999999999", "10e-100000000000000000000", true),
            ("1e-99999999999999999999", "0", false),
            ("1e-99999999999999999998", "0", false),
            ("1", "\"1\"", false),
            // Objects field by field, in any order, and a field that is
            // null is none, at every depth.
            (r#"{"a":1,"b":2}"#, r#"{"b":2,"a":1}"#, true),
            (r#"{"\u0062":1,"a":2}"#, r#"{"a":2,"b":1}"#, true),
            (r#"{"a":null}"#, "{}", true),
            (r#"{"a":{"b":null}}"#, r#"{"a":{}}"#, true),
            (r#"[{"a":[{"b":null}],"c":null}]"#, r#"[{"a":[{}]}]"#, true),
            (r#"{"a":{}}"#, "{}", false),
            (r#"{"a":1}"#, r#"{"a":1,"b":false}"#, false),
            // Arrays element by element, in their order, with their nulls.
            ("[1,2]", "[2,1]", false),
            ("[null]", "[]", false),
            ("[1,[2]]", "[1.0, [ 2e0 ]]", true),
            // Nothing else is interpreted: case, and the two alphabets of
            // Base64.
            (r#""ab""#, r#""AB""#, false),
            (r#""/w==""#, r#""_w==""#, false),
            ("true", "false", false),
            ("true", "1", false),
        ]
        .into_iter()
        .map(|(one, other, equivalent)| (one.to_owned(), other.to_owned(), equivalent))
        .collect();
        // Numbers of 300 digits, and exponents that no i128 holds.
        let long = "1".repeat(300);
        let big = "1234567890123456789012345678901234567890";
        values.extend([
            (long.clone(), long.clone(), true),
            (long.clone(), format!("{}.0e0", long), true),
            (long.clone(), format!("{}2", &long[1..]), false),
            (format!("1e-{}", big), format!("0.1e-{}89", &big[..38]), true),
            (format!("1e-{}", big), format!("100e-{}2", &big[..39]), true),
            (format!("1e-{}", big), format!("1e-{}1", &big[..39]), false),
        ]);
        values
    }

    /// A reader of the manifest that `input` holds, which read its root
    /// file object, or the error it read instead.
    pub(crate) fn with_root<R: std::io::Read>(input: R) -> Result<Reader<R>, Error> {
        let mut reader = Reader::open(input);
        match reader.next() {
            Some(Ok(Object::Root(_))) => Ok(reader),
            Some(Err(e)) => Err(e),
            other => panic!("the reader did not return the root first, but {:?}", other),
        }
    }

    /// Reads the manifest `bytes` to its end.
    pub(crate) fn read_whole(bytes: &[u8]) -> Result<Whole, Error> {
        read_whole_from(bytes)
    }

    /// Reads the manifest that `input` holds to its end.
    pub(crate) fn read_whole_from(input: impl std::io::Read) -> Result<Whole, Error> {
        let mut reader = with_root(input)?;
        let mut whole = Whole {
            root: reader
                .root()
                .map(|root| RootObject::clone(root.unverified()))
                .unwrap_or_default(),
            objects: Vec::new(),
            signatures: Vec::new(),
        };
        for object in &mut reader {
            match object? {
                Object::File(object) => whole.objects.push(*object.into_value()),
                Object::Signature(signature) => whole.signatures.push(signature),
                Object::Root(_) => panic!("the reader returned the root twice"),
            }
        }
        Ok(whole)
    }

    /// The names of the full tree in which every directory has an entry
    /// for each of `pieces`, down to `depth` components: every name of at
    /// most `depth` components made of `pieces`, the root among them.
    pub(crate) fn full_tree_names(pieces: &[&str], depth: usize) -> Vec<NameBuf> {
        let mut names = vec![NameBuf::default()];
        let mut level = vec![NameBuf::default()];
        for _ in 0..depth {
            level = level
                .iter()
                .flat_map(|parent| pieces.iter().map(move |piece| parent.join(piece).unwrap()))
                .collect();
            names.extend(level.iter().cloned());
        }
        names
    }

    /// A writer to `out` that began its manifest with the root file object
    /// `root`, as [`Writer::open`] and [`Writer::begin`] make one, or the
    /// error of the root it refused.
    pub(crate) fn begun<W: std::io::Write>(out: W, root: &RootObject) -> Result<Writer<W>, Error> {
        let mut writer = Writer::open(out);
        writer.begin(root)?;
        Ok(writer)
    }

    /// The same with the tee `tee`, as [`Writer::open_with_tee`] makes one.
    pub(crate) fn begun_with_tee<W: std::io::Write, T: std::io::Write>(
        out: W,
        root: &RootObject,
        tee: T,
    ) -> Result<Writer<W, T>, Error> {
        let mut writer = Writer::open_with_tee(out, tee);
        writer.begin(root)?;
        Ok(writer)
    }

    /// A writer to `out` behind a signed part that the caller wrote there,
    /// as [`Writer::begin_signatures`] begins one.
    pub(crate) fn behind<W: std::io::Write>(out: W) -> Writer<W> {
        let mut writer = Writer::open(out);
        writer.begin_signatures().unwrap();
        writer
    }

    /// The number that splitmix64 adds to its state for each number.
    const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;

    /// A number that is as good as random, from the number `seed`: the
    /// first number of [`Random`] of that seed.
    pub(crate) fn mix(seed: u64) -> u64 {
        let mut x = seed.wrapping_add(GOLDEN);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    /// Numbers that are as good as random, the same ones for the same seed:
    /// the splitmix64 sequence, which the tests that make up their input
    /// take their numbers from.
    #[derive(Debug)]
    pub(crate) struct Random(u64);

    impl Random {
        pub(crate) fn new(seed: u64) -> Random {
            Random(seed)
        }

        pub(crate) fn next(&mut self) -> u64 {
            let next = mix(self.0);
            self.0 = self.0.wrapping_add(GOLDEN);
            next
        }

        /// The next number below `bound`, which is not 0.
        pub(crate) fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// A verifier of `mechanisms` that judges a signature object by its
    /// data alone: "good" is verified, "declined" declined, "fail" an error
    /// of EPERM, "block" one that would block, and anything else bad. It
    /// notes each signature object it judges, as its mechanism and its data,
    /// and the signed part it takes.
    #[derive(Debug, Default)]
    pub(crate) struct Script {
        pub(crate) mechanisms: Vec<String>,
        pub(crate) judged: Vec<String>,
        pub(crate) signed: Vec<u8>,
    }

    impl Script {
        pub(crate) fn new(mechanisms: &[&str]) -> Script {
            Script {
                mechanisms: mechanisms.iter().map(|mechanism| mechanism.to_string()).collect(),
                ..Script::default()
            }
        }
    }

    impl std::io::Write for Script {
        fn write(&mut self, piece: &[u8]) -> std::io::Result<usize> {
            self.signed.extend_from_slice(piece);
            Ok(piece.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SignatureVerifier for Script {
        fn mechanisms(&self) -> Vec<String> {
            self.mechanisms.clone()
        }

        fn verify(&mut self, signature: &SignatureObject) -> std::io::Result<Verdict> {
            let data = String::from_utf8_lossy(signature.data().unwrap_or_default()).into_owned();
            self.judged.push(format!("{}:{}", signature.mechanism(), data));
            match data.as_str() {
                "good" => Ok(Verdict::Verified(SignatureVerified::assertion())),
                "declined" => Ok(Verdict::Declined),
                "fail" => Err(std::io::Error::from_raw_os_error(libc::EPERM)),
                "block" => Err(std::io::ErrorKind::WouldBlock.into()),
                _ => Ok(Verdict::Bad),
            }
        }
    }

    /// What the tee and the verifier of a writer took, piece by piece, each
    /// with the name of what took it, see [`Logging`].
    pub(crate) type Log = std::rc::Rc<std::cell::RefCell<Vec<(&'static str, Vec<u8>)>>>;

    /// A tee or a verifier of pkcs7 that notes each piece it takes in the
    /// [`Log`] it shares with the other, under its name. It judges every
    /// signature object bad.
    pub(crate) struct Logging(pub(crate) &'static str, pub(crate) Log);

    impl std::io::Write for Logging {
        fn write(&mut self, piece: &[u8]) -> std::io::Result<usize> {
            self.1.borrow_mut().push((self.0, piece.to_vec()));
            Ok(piece.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SignatureVerifier for Logging {
        fn mechanisms(&self) -> Vec<String> {
            vec!["pkcs7".to_string()]
        }

        fn verify(&mut self, _: &SignatureObject) -> std::io::Result<Verdict> {
            Ok(Verdict::Bad)
        }
    }

    /// Holds `log` to each piece going to the tee first, and then the same
    /// piece to the verifier.
    pub(crate) fn in_pairs(log: &Log) {
        let log = log.borrow();
        assert!(!log.is_empty());
        for pair in log.chunks(2) {
            let paired = matches!(pair, [("tee", tee), ("verifier", verifier)] if tee == verifier);
            assert!(paired, "{:?}", log);
        }
    }

    /// Writes the manifest `whole`.
    pub(crate) fn write_whole(whole: &Whole) -> Result<Vec<u8>, Error> {
        let mut writer = begun(Vec::new(), &whole.root)?;
        for object in &whole.objects {
            writer.write_file(object)?;
        }
        for signature in &whole.signatures {
            writer.write_signature(signature)?;
        }
        writer.finish()
    }

    pub(crate) fn name(name: &str) -> NameBuf {
        NameBuf::new(name).unwrap()
    }

    /// The path `path` of a file next to a manifest, which the test knows
    /// to be one.
    pub(crate) fn path(path: &str) -> FilePathBuf {
        FilePathBuf::new(path).unwrap()
    }

    /// The records `writer` wrote after `root`, without the frame of
    /// each: the separator in front and the newline behind.
    pub(crate) fn written(root: &RootObject, write: impl FnOnce(&mut Writer<Vec<u8>>)) -> Vec<String> {
        let mut writer = begun(Vec::new(), root).unwrap();
        write(&mut writer);
        let text = String::from_utf8(writer.finish().unwrap()).unwrap();
        let separator = char::from(RECORD_SEPARATOR);
        assert!(text.starts_with(separator));
        text.split(separator)
            .skip(1)
            .map(|record| record.strip_suffix(char::from(RECORD_END)).unwrap().to_string())
            .collect()
    }

    /// The root file object of a manifest that records every feature and
    /// declares no order, and its record.
    pub(crate) fn recording_all() -> (RootObject, String) {
        let root = RootObject {
            features: Features::ALL,
            ..unordered_root()
        };
        let names: Vec<String> = Features::ALL.names().map(|name| format!("\"{}\"", name)).collect();
        let text = format!(
            r#"{{"features":[{}],"mediaType":"application/vnd.uapi.16.manifest"}}"#,
            names.join(",")
        );
        (root, text)
    }

    /// A directory that says nothing else about itself.
    pub(crate) fn directory(name_of: &str) -> FileObject {
        let mut directory = FileObject::new(name(name_of));
        directory.set_inode_type(InodeType::Directory);
        directory
    }

    /// The record the writer writes for `object`, in a manifest that
    /// records every feature, after the objects of the directories it is
    /// in.
    pub(crate) fn record(object: &FileObject) -> String {
        let (root, root_text) = recording_all();
        let directories: Vec<FileObject> = object
            .name()
            .as_str()
            .match_indices('/')
            .map(|(end, _)| directory(&object.name().as_str()[..end]))
            .collect();
        let mut records = written(&root, |writer| {
            for directory in &directories {
                writer.write_file(directory).unwrap();
            }
            writer.write_file(object).unwrap();
        });
        assert_eq!(records.len(), directories.len() + 3);
        assert_eq!(records[0], root_text);
        assert_eq!(records.pop().as_deref(), Some(TRAILER));
        records.pop().unwrap()
    }

    /// The file object `name_of` with as many of the shortest extension
    /// fields as its record holds: "xA":0 to "xZ":0, then the same with
    /// one more letter or digit to their names, and so on. Its record, with
    /// the separator and the newline, is at most MAX_RECORD_SIZE bytes long,
    /// and one more field would make it longer.
    pub(crate) fn full_of_extension_fields(name_of: &str) -> FileObject {
        let zero = crate::ExtensionValue::parse("0").unwrap();
        let suffixes: Vec<char> = ('0'..='9').chain('A'..='Z').chain('a'..='z').collect();
        let mut extensions = BTreeMap::new();
        // The record as it is without them, and the room each takes in it:
        // its name, its quotes, its colon, its value and its comma.
        let mut size = record(&FileObject::new(name(name_of))).len() + 2;
        let mut names: Vec<String> = ('A'..='Z').map(|capital| format!("x{}", capital)).collect();
        'filled: loop {
            for field in &names {
                let room = field.len() + 5;
                if size + room > crate::MAX_RECORD_SIZE {
                    break 'filled;
                }
                size += room;
                extensions.insert(crate::ExtensionName::new(field.clone()).unwrap(), zero.clone());
            }
            names = names
                .iter()
                .flat_map(|field| suffixes.iter().map(move |suffix| format!("{}{}", field, suffix)))
                .collect();
        }
        let mut object = FileObject::new(name(name_of));
        object.set_extensions(extensions);
        object
    }

    /// An object with every field there is, and one of its contents
    /// objects with every field.
    pub(crate) fn everything() -> FileObject {
        let uuid = |last: u8| {
            let mut bytes = [0x11; Uuid::SIZE];
            bytes[Uuid::SIZE - 1] = last;
            Uuid::new(bytes)
        };
        let mut encoded = ContentsObject::new(ContentsLocation::File(path("blob.gz")));
        encoded.encoding = Some("gzip".into());
        encoded.encoded_size = Some(3);
        encoded.encoded_sha256 = Some(Sha256::digest(b"gz"));
        encoded.original_size = Some(9);
        encoded.original_sha256 = Some(Sha256::digest(b"original"));
        encoded.offset = 4;
        let mut object = FileObject::new(name("a/\u{e9} \"quoted\"\\"));
        object.set_size(Some(5));
        object.inode_mut().set_mode(Some(Mode::new(0o440).unwrap()));
        object.inode_mut().set_uid(Some(1));
        object.inode_mut().set_gid(Some(2));
        object.inode_mut().set_user_name(Some("user".into()));
        object.inode_mut().set_group_name(Some("group".into()));
        object.inode_mut().set_mtime_nsec(Some(u64::MAX - 1));
        object.set_inode_token(NonZeroU64::new(3));
        object.inode_mut().set_user_xattrs(Some(BTreeMap::from([
            ("text".to_string(), b"value".to_vec()),
            ("empty".to_string(), Vec::new()),
            ("binary".to_string(), vec![0xff, 0x00]),
            ("nul".to_string(), b"a\0b".to_vec()),
            ("noncharacter".to_string(), "a\u{fffe}".as_bytes().to_vec()),
        ])));
        // Flags of both kinds, which mix in the order of their names.
        object.inode_mut().set_flag_append_only(Some(true));
        object.set_flag_archive(Some(false));
        object.set_flag_hidden(Some(true));
        object.inode_mut().set_flag_immutable(Some(true));
        object.inode_mut().set_flag_no_cow(Some(false));
        object.set_flag_system(Some(true));
        // The partition is read-only, which gptFlags says as well where the
        // manifest records both. gptFlags has bit 0 of UEFI set too, which
        // no field gives, so that a writer does not leave it out.
        object.set_gpt(Some(GptPartition {
            label: Some("label".into()),
            uuid: Some(uuid(1)),
            type_uuid: Some(uuid(2)),
            flags: Some(
                GptPartition::FLAG_NO_AUTO | GptPartition::FLAG_GROW_FILE_SYSTEM | GptPartition::FLAG_READ_ONLY | 1,
            ),
            flag_no_auto: Some(true),
            flag_grow_file_system: Some(true),
            ..GptPartition::default()
        }));
        object.inode_mut().set_read_only(Some(true));
        object.put_contents(vec![
            encoded,
            ContentsObject {
                http_headers: vec![
                    ("X-Foo".into(), "bar".into()),
                    ("Authorization".into(), "Bearer x".into()),
                ]
                .into(),
                ..ContentsObject::new(ContentsLocation::Url("https://example.com/blob".into()))
            },
            ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec())),
            ContentsObject::default(),
        ]);
        object.set_sha256(HELLO.parse().ok());
        object.validity_window_mut().valid_since_usec = 6;
        object.validity_window_mut().valid_until_usec = Some(7);
        object.validity_window_mut().validity = Validity::Revoked;
        object
    }
}
