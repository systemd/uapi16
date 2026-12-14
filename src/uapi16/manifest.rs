// SPDX-License-Identifier: LGPL-2.1-or-later
//! Building the manifest of a tree of files on the host.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::ops::ControlFlow;
#[cfg(feature = "capi")]
use std::os::fd::OwnedFd;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
#[cfg(feature = "capi")]
use std::sync::Arc;

use crate::encoder::Encoder;
use crate::error::{Error, ErrorKind};
use crate::listing::{Listing, Totals, Writing};
use crate::scratch::Scratch;
use crate::sys::NewFile;
use crate::tree::Failure;
use crate::verify::{NoVerifier, SignatureVerifier, Untaken, WriterVerifier};
use crate::walk::{Add, AddFlags, Omitted, Walker, STEP_BUDGET};
use crate::{Complete, Features, FileObject, Order, RootObject, SignatureObject, MAX_RECORD_SIZE};

/// How to write the manifest of a tree of files on the host: the features
/// it records, which files of the tree it lists and whether a new file is
/// synced. [`ManifestOptions::new`] gives the default features of the
/// specification, [`Features::DEFAULT`], and a manifest that lists every
/// file. The manifest lists its file objects in the code point order, and
/// declares it.
///
/// [`ManifestOptions::create_at`] writes a manifest to a new file, and
/// [`ManifestOptions::open`] to any [`Write`]. Both give a
/// [`ManifestWriter`], which takes the files the manifest lists, a tree of
/// them with [`ManifestWriter::add_tree`], and whose
/// [`ManifestWriter::finish`] writes it. A signer finishes the signed part
/// with [`ManifestWriter::finish_signed_part`] instead, and adds its
/// signature objects to the [`SignedManifestWriter`] that gives.
///
/// Every feature that systemd-manifest make records can be asked for.
/// [`Features::USER_XATTR`] reads the extended attributes of every file but
/// symbolic links, which have none. A file whose attributes make its record
/// larger than [`MAX_RECORD_SIZE`](crate::MAX_RECORD_SIZE) is
/// [`ErrorKind::TooLarge`], naming the file: the walk fails where the
/// attributes alone take more than that, and [`ManifestWriter::finish`]
/// otherwise. [`Features::READ_ONLY`] takes the read-only attribute of a
/// regular file on FAT, and the access mode of anything else. The root has no
/// DOS attributes. The label, the UUID and the volume serial number of the
/// file system are read from the directory that is the root, and an empty
/// label gives none.
///
/// No file is opened for its extended attributes. Those of a file that is
/// open anyway are read from the open file: a directory that is walked
/// into, a regular file whose data is hashed, and a regular file or a
/// directory that is opened for its inode flags, its DOS attributes or the
/// identity of its file system. Those of any other file are read through
/// /proc. Without a /proc they can't be read, and it has to be the one of
/// the kernel: whoever can mount something else there can have such a file
/// recorded with the attributes of another one.
///
/// A regular file whose data is hashed, or that is opened for its inode
/// flags or its DOS attributes, is opened again through its handle: with
/// O_EMPTYPATH where the kernel has it, and through the link /proc has for
/// the handle where it does not, which has to lead to the file. Without
/// either, the walk fails at the file with an [`ErrorKind::Io`] error of
/// ENOSYS. A directory is opened by its name, and the one of a descriptor
/// of the caller as `.` in itself, which takes no /proc.
///
/// The data of a regular file of more than 1 TiB is not hashed. Where the
/// manifest records hashes, or hard links and the file has more than one
/// name, the walk fails at such a file with an [`ErrorKind::Io`] error of
/// EFBIG, before anything is read of it. A sparse file is read in full.
///
/// A feature that can't be read of a file fails the walk at that file,
/// naming the feature, such as [`Features::FLAG_HIDDEN`] of a file system
/// without DOS attributes. Three things are left out instead, and counted
/// in [`ManifestReport::fields_omitted`]: the name of an owner that the
/// user database of the host does not have, the user and group IDs 65535
/// and 4294967295, which the specification does not permit, and a
/// modification time before 1970 or after 2554, which `mTimeNSec` can't
/// express. The names of owners are those of the host.
/// [`Features::FS_UUID`] and [`Features::FAT_SERIAL`] are read from the
/// root. A root whose file system has no UUID is written without one, as
/// FAT and exFAT have none, and so is one whose file system has no volume
/// serial number, which only FAT and exFAT have. That leaves nothing out.
/// A UUID or a volume serial number the file system has and the kernel
/// doesn't tell is left out as well, and counted in
/// [`ManifestReport::fields_omitted`]: the UUID of btrfs, any UUID before
/// Linux 6.9, and the volume serial number of exFAT. A manifest without a
/// root has neither. The features of partitions, such as
/// [`Features::GPT_LABEL`], don't apply to a tree of files:
/// [`ManifestOptions::create_at`] and [`ManifestOptions::open`] fail with
/// [`ErrorKind::InvalidArgument`] for them, naming the feature.
///
/// Building a manifest needs Linux 5.10 or newer.
///
/// ```no_run
/// use std::fs::File;
/// use std::os::fd::AsFd;
/// use std::path::Path;
/// use uapi16::{AddFlags, Features, ManifestOptions};
///
/// let esp = File::open("/efi")?;
/// let out_dir = File::open("/var/lib/manifests")?;
/// let writer = ManifestOptions::new()
///     .features(Features::DEFAULT | Features::MTIME)
///     .create_at(out_dir.as_fd(), Path::new("esp.manifest"))?;
/// let (_, report) = writer.add_tree(&esp, AddFlags::NONE)?.finish()?;
/// println!("{} files", report.files());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct ManifestOptions {
    pub(crate) features: Features,
    complete: Complete,
    sync: bool,
}

impl ManifestOptions {
    /// The features of partitions, in the order of their names, the first
    /// of which an error names.
    const FOR_PARTITIONS: [Features; 7] = [
        Features::GPT_DISK_UUID,
        Features::GPT_FLAG_GROW_FILE_SYSTEM,
        Features::GPT_FLAG_NO_AUTO,
        Features::GPT_FLAGS,
        Features::GPT_LABEL,
        Features::GPT_TYPE_UUID,
        Features::GPT_UUID,
    ];

    /// Options with the default features of the specification.
    pub fn new() -> ManifestOptions {
        ManifestOptions {
            features: Features::DEFAULT,
            complete: Complete::Yes,
            sync: false,
        }
    }

    /// The features to record, [`Features::DEFAULT`] unless set.
    pub fn features(&mut self, features: Features) -> &mut Self {
        self.features = features;
        self
    }

    /// Which files of the tree the manifest lists, [`Complete::Yes`] unless
    /// set, see [`ManifestWriter`]. With [`Complete::NoDir`] no directory
    /// below the top of a walk drops a feature or fails the walk with
    /// [`ErrorKind::FeatureUnavailable`], since nothing that the manifest
    /// lists of it needs one, see [`ManifestWriter::add_tree`].
    pub fn complete(&mut self, complete: Complete) -> &mut Self {
        self.complete = complete;
        self
    }

    /// Whether the new file of [`ManifestOptions::create_at`] is written to
    /// disk before [`ManifestWriter::finish`] returns, so that a crash after
    /// that does not lose it. False unless set. The file is synced before it
    /// gets its name, so that the name never leads to a manifest that is not
    /// all on disk, and once more after it got it, with the directory it is
    /// in, so that the name is on disk as well. Nothing else is synced, and
    /// [`ManifestOptions::open`] writes to a writer of the caller, which the
    /// caller syncs.
    pub fn sync(&mut self, sync: bool) -> &mut Self {
        self.sync = sync;
        self
    }

    /// A new manifest file `name` in the directory `dir`. It appears at
    /// [`ManifestWriter::finish`] or [`SignedManifestWriter::finish`], with
    /// the whole manifest in it. Until then nothing has the name, and a
    /// writer that is dropped instead leaves nothing behind. The file holds
    /// the signed part from [`ManifestWriter::finish_signed_part`] on, see
    /// there.
    ///
    /// A name with more than one component names a file in a directory
    /// below `dir`. The components on the way are opened one at a time,
    /// each without following a symbolic link, and the file goes into the
    /// directory its last component is in. A symbolic link on the way fails
    /// with an [`ErrorKind::Io`] error of ELOOP. A name that names no file
    /// below `dir` fails with [`ErrorKind::InvalidArgument`] before anything
    /// is looked up: one that is empty or absolute, that ends in a slash, `.`
    /// or `..`, or that has `.` or `..` on the way. For a file in a directory
    /// that is not below `dir`, open that directory and pass it as `dir`.
    ///
    /// This never replaces a file: where something has the name already,
    /// this fails with [`ErrorKind::Exists`]. The name is checked again when
    /// the file gets it. To write over a file, open it and use
    /// [`ManifestOptions::open`].
    ///
    /// On FAT the new file gets the mode the mount gives every file, and
    /// it can't be larger than 4 GiB, so a manifest there holds about 2e7
    /// file objects at most: [`ManifestWriter::finish`] fails with EFBIG
    /// for more.
    ///
    /// A manifest of a large tree takes room on disk while it is built, in
    /// one file without a name. That file is in the directory the new file
    /// goes to where the file system there makes it with O_TMPFILE, and it
    /// never has a name there. Where the file system can't make it without a
    /// name, as FAT, exFAT and NFS can't, it is in the directory `TMPDIR`
    /// names, or in /var/tmp where it names none, as for
    /// [`ManifestOptions::open`]. That directory needs the room then, and it
    /// has to be one the caller trusts, since whoever controls it can change
    /// the manifest. On a file system without O_TMPFILE the new file itself
    /// is in its directory under a temporary name until
    /// [`ManifestWriter::finish`].
    pub fn create_at(&self, dir: impl AsFd, name: &Path) -> Result<ManifestWriter<File>, Error> {
        self.create_at_dir(dir.as_fd(), name)
    }

    /// A manifest that is written to `out`. Nothing is written to `out`
    /// before [`ManifestWriter::finish`], or before
    /// [`ManifestWriter::finish_signed_part`], which writes the signed part,
    /// and what that wrote stays there, whatever comes after. The whole
    /// manifest is written once `finish()` returns. A manifest that
    /// `finish()` fails to write is truncated, and readers refuse it, unless
    /// all it lacks is the newline at its end.
    ///
    /// A manifest of a large tree takes room on disk while it is built, in
    /// one file in the directory `TMPDIR` names, or in /var/tmp where it
    /// names none. Where that is on FAT, which can't hold a file of more than
    /// 4 GiB, the file holds about 3e7 file objects, and fewer where files
    /// have several names, which take room of their own: about 5e6 files with
    /// two names each fill it. An add that finds no room fails with EFBIG. A
    /// `TMPDIR` that is set is used as it is. It has to be a directory the
    /// caller trusts, since whoever controls it can change the manifest.
    ///
    /// Where the file system of that directory has no O_TMPFILE, as FAT
    /// has none, the file has a name there for a moment, and gets it only
    /// where the file system keeps it to its owner: the file has to be the
    /// caller's, and its mode may give nobody else anything. On one that
    /// doesn't, such as FAT mounted with a mask that lets others in, the add
    /// that needs the file fails.
    pub fn open<W: Write>(&self, out: W) -> Result<ManifestWriter<W>, Error> {
        self.check()?;
        let walker = self.walker(Scratch::temporary());
        Ok(ManifestWriter {
            walker,
            out,
            new_file: None,
            walked: false,
            max_signatures: crate::DEFAULT_MAX_SIGNATURES,
            verifier: NoVerifier,
            judging: None,
            refused: None,
            failed: None,
        })
    }

    /// Fails for a feature of partitions, which a tree of files does not
    /// have. Every way to make a writer asks this before it takes a
    /// descriptor, so that it fails the same way where the process has none
    /// left.
    pub(crate) fn check(&self) -> Result<(), Error> {
        let Some(feature) = ManifestOptions::FOR_PARTITIONS
            .into_iter()
            .find(|&feature| self.features.contains(feature))
        else {
            return Ok(());
        };
        let message = format!(
            "'{}' is a feature of partitions and does not apply to a tree of files",
            feature.names().next().unwrap_or_default()
        );
        Err(Error::new(ErrorKind::InvalidArgument, message).about_feature(feature))
    }

    /// The walker of a manifest that keeps in `scratch` what does not fit
    /// into memory.
    fn walker(&self, scratch: Scratch) -> Walker {
        let listing = Listing::new(self.features, Order::Codepoint, self.complete, scratch);
        Walker::new(self.features, listing)
    }

    /// What [`ManifestOptions::create_at`] does.
    fn create_at_dir(&self, dir: BorrowedFd<'_>, name: &Path) -> Result<ManifestWriter<File>, Error> {
        self.create_with(NewFile::create_at, dir, name)
    }

    /// [`ManifestOptions::create_at`] for a caller of the C API, which
    /// lends the library its directory `dir` until the writer is dropped,
    /// see [`NewFile::create_at_lent`].
    #[cfg(feature = "capi")]
    pub(crate) fn create_at_lent(&self, dir: &Arc<OwnedFd>, name: &Path) -> Result<ManifestWriter<File>, Error> {
        self.create_with(NewFile::create_at_lent, dir, name)
    }

    /// What [`ManifestOptions::create_at`] does, for a directory of any
    /// kind: `create` makes the new file `name` below `dir`, and is told
    /// whether the file is synced. A name that names no file below a
    /// directory is refused first, as C refuses it, before the options are
    /// checked and anything is looked up.
    fn create_with<D>(
        &self,
        create: impl FnOnce(D, &Path, bool) -> io::Result<(File, NewFile)>,
        dir: D,
        name: &Path,
    ) -> Result<ManifestWriter<File>, Error> {
        if NewFile::split(name).is_none() {
            let message = format!(
                "the manifest file '{}': names no file below the directory",
                name.display()
            );
            return Err(Error::new(ErrorKind::InvalidArgument, message));
        }
        self.check()?;
        let (out, new_file) = create(dir, name, self.sync)?;
        let mut walker = self.walker(Scratch::beside(new_file.directory()));
        // A file with a name of its own until all of it is written is in
        // the directory it is created in, which can be in the tree.
        let named = new_file.named_file().map_err(Failure::into_unnamed_error)?;
        if let Some((inode, file)) = named {
            walker.pass_over(inode, file);
        }
        Ok(ManifestWriter {
            walker,
            out,
            new_file: Some(new_file),
            walked: false,
            max_signatures: crate::DEFAULT_MAX_SIGNATURES,
            verifier: NoVerifier,
            judging: None,
            refused: None,
            failed: None,
        })
    }
}

impl Default for ManifestOptions {
    /// [`ManifestOptions::new`].
    fn default() -> ManifestOptions {
        ManifestOptions::new()
    }
}

/// Takes the files a manifest lists, and writes the manifest once it has
/// them all, see [`ManifestOptions`].
///
/// [`ManifestWriter::add_object`] takes a file object that the caller made,
/// and [`ManifestWriter::add_root`] the root directory, as the caller
/// describes it.
///
/// The manifest lists its file objects in the code point order, and
/// declares it in `order`, whatever order the adds came in. No add is
/// refused because of its order. The same name can be added more than
/// once. A file object equal to one added before is listed once. A
/// directory added more than once is listed with what the first add said
/// of it, but for its window of validity and its extension fields, which
/// come from the add that has them: a walk reads neither. So a directory a
/// caller adds with a window or with extension fields after a walk keeps
/// what the walk read of it, and gets them. A directory that was added
/// beats one that is only there because files were added below it. Two
/// other files with one name, and a directory added with two different
/// windows or with two different sets of extension fields, are
/// [`ErrorKind::Duplicate`], from [`ManifestWriter::finish`]. A walk gives
/// no file extension fields, and a caller's file object for a file it
/// found, that is not a directory, is a second file of that name.
///
/// Two adds of a name compare the values of extension fields by the
/// equivalence of the specification, see [`ExtensionValue`], and where
/// they are one, the text of the first add goes out. They compare the
/// fields this crate knows by what they hold: a hash written in either
/// case is one hash, and so is a literal or the value of an extended
/// attribute in either alphabet of Base64, which the specification calls
/// two values.
///
/// [`ExtensionValue`]: crate::ExtensionValue
///
/// The root file object comes from [`ManifestWriter::add_root`], with the
/// attributes of the root directory, the identity of its file system and
/// the window of the manifest. A manifest without one has a root that only
/// says that it is a directory, as has every directory files were added
/// below that was not added itself. Where the features give a missing
/// field a meaning, such as [`Features::READ_ONLY`],
/// [`Features::USER_XATTR`], the flags and, for the root,
/// [`Features::FS_LABEL`], such a directory would claim what nobody read,
/// and [`ManifestWriter::finish`] fails with
/// [`ErrorKind::MissingParent`] instead.
///
/// The manifest lists the files of its tree that
/// [`ManifestOptions::complete`] says, and declares that in its root,
/// whatever the root that [`ManifestWriter::add_root`] adds declares of it,
/// as it declares the code point order. With [`Complete::No`], a directory
/// that files were added below and that was not added itself is left out
/// instead of made up, and [`ManifestWriter::finish`] doesn't fail with
/// [`ErrorKind::MissingParent`] for it. With [`Complete::NoDir`], the
/// manifest lists no directory but the root: [`ManifestWriter::add_tree`]
/// lists what is in the directories it walks, but not the directories, and
/// [`ManifestWriter::add_object`] refuses a directory with
/// [`ManifestProblem::DirectoryNotPermitted`].
///
/// [`ManifestProblem::DirectoryNotPermitted`]: crate::ManifestProblem::DirectoryNotPermitted
///
/// An add that fails leaves the writer as it was, as if the add had not
/// been. A walk that fails is the one exception, see
/// [`ManifestWriter::add_tree`]. A writer that is dropped before
/// [`ManifestWriter::finish`] or [`ManifestWriter::finish_signed_part`] writes
/// nothing.
///
/// A writer takes one walk, see [`ManifestWriter::add_tree`]. A second one
/// fails with [`ErrorKind::InvalidArgument`], and its error hands the
/// writer back as it was.
pub struct ManifestWriter<W, V = NoVerifier> {
    walker: Walker,
    out: W,
    /// The file of [`ManifestOptions::create_at`], which gets its name once
    /// the whole manifest is written.
    new_file: Option<NewFile>,
    /// Whether [`ManifestWriter::add_tree`] walked a tree into the writer,
    /// which takes no other walk then.
    walked: bool,
    /// How many signature objects the [`SignedManifestWriter`] adds at
    /// most, see [`ManifestWriter::set_max_signatures`].
    max_signatures: u64,
    /// What takes the signed part and judges the signature objects the
    /// [`SignedManifestWriter`] is given, see
    /// [`ManifestWriter::with_verifier`], and [`NoVerifier`] for a writer
    /// that has none.
    verifier: V,
    /// How the writer judges with it, once it took it.
    judging: Option<WriterVerifier<V>>,
    /// The error of a verifier that the writer can't take, which its next
    /// call returns.
    refused: Option<Error>,
    /// The error that every call fails with once that call ended the
    /// writer.
    failed: Option<Error>,
}

/// The error of [`ManifestWriter::add_tree`], which took the writer: what
/// the call failed with, and the writer, where the call gives it back. As
/// [`IntoInnerError`](std::io::IntoInnerError) hands back the
/// [`BufWriter`](std::io::BufWriter) whose flush failed, this hands back
/// the writer where nothing was walked: for a second walk, and for a `top`
/// that no walk can start at. A walk that began and failed ended the
/// writer, and then there is none.
///
/// It converts into the [`Error`] it holds, so `?` takes it where the
/// writer is not needed.
///
/// ```no_run
/// use std::os::fd::AsFd;
/// use uapi16::{AddFlags, ErrorKind, ManifestOptions};
///
/// let not_a_directory = std::fs::File::open("/dev/null")?;
/// let esp = std::fs::File::open("/efi")?;
/// let writer = ManifestOptions::new().open(Vec::new())?;
/// let e = writer.add_tree(not_a_directory.as_fd(), AddFlags::NONE).unwrap_err();
/// assert_eq!(e.error().kind(), ErrorKind::NotDirectory);
/// // Nothing was walked, and the writer comes back as it was.
/// let writer = e.into_inner().expect("a writer that walked nothing");
/// let (manifest, _) = writer.add_tree(&esp, AddFlags::NONE)?.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AddTreeError<W, V = NoVerifier> {
    error: Error,
    /// The writer, in a box of its own, so that the error stays small:
    /// a writer has a kilobyte and more.
    writer: Option<Box<ManifestWriter<W, V>>>,
}

impl<W, V> AddTreeError<W, V> {
    /// What the call failed with.
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// The writer the call took, as it was, where nothing was walked: None
    /// for a walk that began and failed, which ended the writer.
    pub fn into_inner(self) -> Option<ManifestWriter<W, V>> {
        self.writer.map(|writer| *writer)
    }

    /// What the call failed with, without the writer.
    pub fn into_error(self) -> Error {
        self.error
    }

    /// What the call failed with, and the writer of
    /// [`AddTreeError::into_inner`].
    pub fn into_parts(self) -> (Error, Option<ManifestWriter<W, V>>) {
        (self.error, self.writer.map(|writer| *writer))
    }
}

impl<W: fmt::Debug, V> fmt::Debug for AddTreeError<W, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddTreeError")
            .field("error", &self.error)
            .field("writer", &self.writer)
            .finish()
    }
}

impl<W, V> fmt::Display for AddTreeError<W, V> {
    /// What the error the call failed with says.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl<W: fmt::Debug, V> std::error::Error for AddTreeError<W, V> {
    /// The source of the error the call failed with, as [`Error`] has it.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

impl<W, V> From<AddTreeError<W, V>> for Error {
    /// What the call failed with. The writer goes.
    fn from(error: AddTreeError<W, V>) -> Error {
        error.error
    }
}

/// The error of [`Writer::finish_unsigned`](crate::Writer::finish_unsigned)
/// and [`SignedManifestWriter::finish_unsigned`]: what the call failed with,
/// and the writer, where the call gives it back. As [`AddTreeError`] hands
/// back a writer that walked nothing, this hands back a writer that wrote
/// or added a signature object, as it was: that is no call to finish
/// unsigned, and it changes nothing. A finish that failed otherwise, by a
/// write, on a writer that ended or on a writer of records that never
/// began, leaves no writer.
///
/// It converts into the [`Error`] it holds, so `?` takes it where the
/// writer is not needed.
///
/// ```
/// use uapi16::{ErrorKind, ManifestOptions, SignatureObject};
///
/// let writer = ManifestOptions::new().open(Vec::new())?;
/// let mut signed = Vec::new();
/// let (mut writer, _) = writer.finish_signed_part(&mut signed)?;
/// let mut signature = SignatureObject::new("x-example");
/// signature.set_data(Some(format!("{} bytes", signed.len()).into_bytes()));
/// writer.add_signature(&signature)?;
/// // A signature object was added, which an unsigned finish would drop.
/// let e = writer.finish_unsigned().unwrap_err();
/// assert_eq!(e.error().kind(), ErrorKind::InvalidArgument);
/// let writer = e.into_inner().expect("a writer that added a signature object");
/// let (manifest, _) = writer.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FinishUnsignedError<X> {
    error: Error,
    /// The writer, in a box of its own, so that the error stays small.
    writer: Option<Box<X>>,
}

impl<X> FinishUnsignedError<X> {
    /// The error `error` of a finish, which gives back `writer`, where
    /// there is one.
    pub(crate) fn new(error: Error, writer: Option<X>) -> FinishUnsignedError<X> {
        FinishUnsignedError {
            error,
            writer: writer.map(Box::new),
        }
    }

    /// What the call failed with.
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// The writer the call took, as it was, where it gives it back: for a
    /// writer that wrote or added a signature object, and None for a
    /// finish that failed otherwise, also for a writer of records that
    /// never began, whose error is of the kind
    /// [`ErrorKind::InvalidArgument`] as well.
    pub fn into_inner(self) -> Option<X> {
        self.writer.map(|writer| *writer)
    }

    /// What the call failed with, without the writer.
    pub fn into_error(self) -> Error {
        self.error
    }

    /// What the call failed with, and the writer of
    /// [`FinishUnsignedError::into_inner`].
    pub fn into_parts(self) -> (Error, Option<X>) {
        (self.error, self.writer.map(|writer| *writer))
    }
}

impl<X: fmt::Debug> fmt::Debug for FinishUnsignedError<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FinishUnsignedError")
            .field("error", &self.error)
            .field("writer", &self.writer)
            .finish()
    }
}

impl<X> fmt::Display for FinishUnsignedError<X> {
    /// What the error the call failed with says.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl<X: fmt::Debug> std::error::Error for FinishUnsignedError<X> {
    /// The source of the error the call failed with, as [`Error`] has it.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

impl<X> From<FinishUnsignedError<X>> for Error {
    /// What the call failed with. The writer goes.
    fn from(error: FinishUnsignedError<X>) -> Error {
        error.error
    }
}

impl<W: fmt::Debug, V> fmt::Debug for ManifestWriter<W, V> {
    /// The writer the manifest goes to, but not what the writer keeps of
    /// the files until the manifest is written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestWriter")
            .field("out", &self.out)
            .finish_non_exhaustive()
    }
}

impl<W, V> ManifestWriter<W, V> {
    /// The same writer, writing to what `wrap` makes of what it writes to:
    /// the C API has one type for the new file and for the descriptor of
    /// its caller that its writers write to.
    #[cfg(feature = "capi")]
    pub(crate) fn map_out<O>(self, wrap: impl FnOnce(W) -> O) -> ManifestWriter<O, V> {
        let ManifestWriter {
            walker,
            out,
            new_file,
            walked,
            max_signatures,
            verifier,
            judging,
            refused,
            failed,
        } = self;
        ManifestWriter {
            walker,
            out: wrap(out),
            new_file,
            walked,
            max_signatures,
            verifier,
            judging,
            refused,
            failed,
        }
    }
}

impl<W> ManifestWriter<W> {
    /// The same writer, with `verifier`, a verifier of the C API, which it
    /// takes for none until uapi16_manifest_writer_set_verifier() sets it
    /// in place, see [`ManifestWriter::set_c_verifier`]: the C API has one
    /// type for its verifier.
    #[cfg(feature = "capi")]
    pub(crate) fn with_inert_verifier<V>(self, verifier: V) -> ManifestWriter<W, V> {
        let ManifestWriter {
            walker,
            out,
            new_file,
            walked,
            max_signatures,
            failed,
            ..
        } = self;
        ManifestWriter {
            walker,
            out,
            new_file,
            walked,
            max_signatures,
            verifier,
            judging: None,
            refused: None,
            failed,
        }
    }
}

impl<W: Write> ManifestWriter<W> {
    /// The writer, with `verifier` to judge the signature objects that the
    /// [`SignedManifestWriter`] of [`ManifestWriter::finish_signed_part`]
    /// is given, as [`Writer::with_verifier`](crate::Writer::with_verifier)
    /// says for a writer of records. It takes the signed part as
    /// [`ManifestWriter::finish_signed_part`] writes it, after the tee of
    /// that call, and goes on to the [`SignedManifestWriter`]. Where the
    /// writer finishes without that call, [`ManifestWriter::finish`] writes
    /// the signed part, and the verifier takes it there: one whose write
    /// fails then fails the finish with an error of the kind
    /// [`ErrorKind::Callback`]. A verifier of no mechanism, or of one that
    /// no signature object can have, is refused at the next call of the
    /// writer, which fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] and ends the writer: every later call
    /// fails with an error of the kind [`ErrorKind::Ended`], and the file of
    /// [`ManifestOptions::create_at`] goes.
    pub fn with_verifier<V: Write + SignatureVerifier>(self, verifier: V) -> ManifestWriter<W, V> {
        // The writer asks the verifier for its mechanisms once, here. It
        // writes no signed part before finish_signed_part(), so the verifier
        // takes all of it.
        let (judging, refused) = match WriterVerifier::new(&verifier, true) {
            Ok(judging) => (Some(judging), None),
            Err(e) => (None, Some(e)),
        };
        let ManifestWriter {
            walker,
            out,
            new_file,
            walked,
            max_signatures,
            failed,
            ..
        } = self;
        ManifestWriter {
            walker,
            out,
            new_file,
            walked,
            max_signatures,
            verifier,
            judging,
            refused,
            failed,
        }
    }
}

impl<W: Write, V> ManifestWriter<W, V> {
    /// The directory `top` and everything below it, with `top` as the
    /// root. [`ManifestWriter::add_object`] and [`ManifestWriter::add_root`]
    /// may come before and after, and a writer takes one walk: a second one
    /// fails with [`ErrorKind::InvalidArgument`] before `top` is looked at,
    /// and its error hands the writer back as it was.
    ///
    /// Where the features record [`Features::FLAG_HIDDEN`],
    /// [`Features::FLAG_SYSTEM`] or [`Features::FLAG_ARCHIVE`], a tree on a
    /// file system without DOS attributes fails before anything is read,
    /// unless `flags` has [`AddFlags::ONLY_AVAILABLE_FEATURES`], which drops
    /// them.
    ///
    /// A file below `top` is listed as what it is: a regular file, a
    /// directory, a symbolic link, a device node, a FIFO or a socket. Where
    /// the manifest lists no directory but the root, see
    /// [`ManifestOptions::complete`], the walk goes into the directories and
    /// lists what is in them, but not the directories, and it reads nothing
    /// of a directory below `top` but its status and its entries: not its
    /// extended attributes, its inode flags, its DOS attributes or the names
    /// of its owners. So the walk doesn't fail where it can't read those,
    /// nor does a graceful one leave out the directory with what is in it,
    /// and no field of the directory counts in
    /// [`ManifestReport::fields_omitted`]. Such a directory drops no feature
    /// with [`AddFlags::ONLY_AVAILABLE_FEATURES`] either, and fails no walk
    /// with [`ErrorKind::FeatureUnavailable`] without it, since nothing that
    /// the manifest lists of it needs one.
    ///
    /// The walk does not leave the mount `top` is on unless `flags` has
    /// [`AddFlags::CROSS_MOUNTS`]. A mount point, a bind mount as well, is
    /// found by the mount ID statx() gives. A mount point that is a
    /// directory and is not crossed is an empty directory with the
    /// attributes of the mounted root. A file that is mounted over another
    /// one is the file the mount shows, as there is nothing to walk into: a
    /// regular file with its attributes and the hash of its data, and a
    /// device node with its attributes and its device numbers. A btrfs
    /// subvolume is a directory like any other. Where the walk crosses
    /// mount points, a mount can show a directory again inside itself: a
    /// directory that is one of the directories it is in is
    /// [`ErrorKind::Loop`], naming the one below.
    ///
    /// The walk mounts nothing. An automount point that nothing is mounted
    /// on yet, such as the mount point of a systemd automount unit that was
    /// not used so far, is an empty directory with its own attributes,
    /// whether mount points are crossed or not. It is not opened, so what
    /// is read from the open file, such as an inode flag, can't be read of
    /// it: where the features record that, it is
    /// [`ErrorKind::FeatureUnavailable`], unless `flags` has
    /// [`AddFlags::GRACEFUL`], which leaves it out, but for the root of the
    /// walk, which is never left out. There is one known limit. The walk
    /// looks at a directory before it opens it, and a directory that
    /// becomes an automount point in between has its file system mounted by
    /// that open. The walk fails with [`ErrorKind::Changed`] then. That
    /// takes someone who can mount in the mount namespace of the caller, or
    /// an automount unit that is started at that moment.
    ///
    /// Symbolic links are listed with their targets and never followed. A
    /// target that can't be read is an error.
    ///
    /// A file with more than one name that is not a directory is identified
    /// by its mount, its device and its inode, and its subvolume where
    /// statx() reports one. Its names get one `inodeToken`, numbered in the
    /// order of the manifest. Every name of it after the first is held
    /// against the first: its type, mode, owner, device numbers, size,
    /// modification time and birth time have to be the same, but not its
    /// change time, and so do the hash of its data and the fields the
    /// specification wants the names of one inode to share. A name that is
    /// not the same is [`ErrorKind::HardlinkMismatch`]. A file reached
    /// through a bind mount is another file than the one reached through
    /// its source. On a file system that gives two files the same device
    /// and inode, as NFS can for btrfs snapshots, two files that are the
    /// same in everything held against each other are taken for one, and
    /// two that are not are [`ErrorKind::HardlinkMismatch`]. An overlayfs
    /// over btrfs before Linux 6.10 does that as well: it reports its own
    /// device with the inode numbers of btrfs, which repeat from one
    /// subvolume to the next, and no subvolume. Where the walk crosses
    /// mount points there, a subvolume below another one is
    /// [`ErrorKind::Loop`], since the roots of all subvolumes have the
    /// same inode number.
    ///
    /// A name a manifest can't hold, one that is not UTF-8, that is too long,
    /// or that has a control character or a noncharacter, is
    /// [`ErrorKind::UnwritableName`], unless `flags` has
    /// [`AddFlags::GRACEFUL`]. The names the specification reserves for the
    /// manifest at the top of a tree, such as `Uapi16Manifest`, are passed
    /// over.
    ///
    /// A file below `top` that the walk may not open, list or read, which
    /// fails with EACCES or EPERM, is an [`Io`](ErrorKind::Io) error, unless
    /// `flags` has [`AddFlags::GRACEFUL`], which says what it leaves out.
    ///
    /// A feature the options ask for and that a file system of the walk
    /// can't provide, such as the DOS attributes of a file system that is
    /// not FAT, is [`ErrorKind::FeatureUnavailable`], unless `flags` has
    /// [`AddFlags::ONLY_AVAILABLE_FEATURES`], which drops it from the
    /// manifest.
    ///
    /// A file that changes while it is read is [`ErrorKind::Changed`],
    /// where the change shows: its size, its modification time, its change
    /// time and how many names it has are compared before and after, and
    /// the data of a regular file has to end at its size. A directory is
    /// compared before each of its entries and once more at the end of its
    /// listing, so a rename in it that moves its times stops the walk
    /// before the next entry, and then nothing is read twice. A file that
    /// its directory lists and that is gone when it is opened is
    /// [`ErrorKind::Changed`] as well. [`Changed`](ErrorKind::Changed)
    /// is a best effort. A tree that other processes change while it is
    /// walked can also fail the walk with another error, such as an
    /// [`Io`](ErrorKind::Io) error of ENOENT or ESTALE.
    ///
    /// Not every change shows in these fields. A write through a shared
    /// writable mapping to a page that is already dirty, as a database or a
    /// log can make, moves no time at all, and changes neither the size nor
    /// the number of links. Such a change goes unnoticed: a file can be
    /// recorded with the hash of data it never held as a whole.
    ///
    /// A walk passes over what the manifest keeps on disk, and over the new
    /// file of [`ManifestOptions::create_at`] under its temporary name,
    /// wherever it comes to them in the tree. Where the directory for
    /// temporary files is in the tree, on a file system without O_TMPFILE,
    /// the file the manifest keeps there has a name for a moment, which
    /// changes that directory, and a large walk can fail with
    /// [`ErrorKind::Changed`] there.
    ///
    /// A `top` that no walk can start at fails before anything is walked:
    /// one whose status can't be read, and one that is not a directory,
    /// which is [`ErrorKind::NotDirectory`]. The error hands the writer
    /// back as it was then, see [`AddTreeError::into_inner`], as
    /// [`BufWriter::into_inner`](std::io::BufWriter::into_inner) hands back
    /// its writer.
    ///
    /// A walk that fails ends the writer, the one add that does not leave
    /// it as it was: a walk can't be undone. It gives back what it kept of
    /// the tree in its scratch file, which empties the file, and gives up
    /// the file of [`ManifestOptions::create_at`], at once, so that nothing
    /// of a manifest of half a tree is written or signed. Its error hands
    /// back no writer.
    ///
    /// ```no_run
    /// use uapi16::{AddFlags, FileObject, ManifestOptions, NameBuf};
    ///
    /// let esp = std::fs::File::open("/efi")?;
    /// let mut writer = ManifestOptions::new().open(Vec::new())?;
    /// writer.add_object(&FileObject::new(NameBuf::new("loader.conf")?))?;
    /// let writer = writer.add_tree(&esp, AddFlags::NONE)?;
    /// let (manifest, report) = writer.finish()?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn add_tree(mut self, top: impl AsFd, flags: AddFlags) -> Result<ManifestWriter<W, V>, AddTreeError<W, V>> {
        if let Err(error) = self.check_ended() {
            self.give_up();
            return Err(AddTreeError { error, writer: None });
        }
        if self.walked {
            let message = "the writer walked a tree already, and takes one walk";
            let error = Error::new(ErrorKind::InvalidArgument, message.to_owned());
            return Err(AddTreeError {
                error,
                writer: Some(Box::new(self)),
            });
        }
        let top = top.as_fd();
        if let Err(error) = Walker::top_entry(top) {
            return Err(AddTreeError {
                error,
                writer: Some(Box::new(self)),
            });
        }
        if let Err(error) = self.run(Add::Tree { top, flags }) {
            self.give_up();
            return Err(AddTreeError { error, writer: None });
        }
        self.walked = true;
        Ok(self)
    }

    /// The root directory, as the root file object `root` of a caller
    /// describes it: its inode attributes, the identity of its file system,
    /// its window of validity, which is that of the whole manifest, and its
    /// extension fields. The manifest records the features of the options,
    /// declares the code point order and lists the files the options say,
    /// see [`ManifestOptions::complete`], whatever the root declares of
    /// them. A root with other features than those of the options or the
    /// default ones, which a root that lists none has, is refused with
    /// [`ManifestProblem::FieldNotPermitted`], and so is one with a GPT disk
    /// UUID, which a tree has none of. So the root that a
    /// [`Reader`](crate::Reader) read goes in as it is where the options
    /// record its features. A root is checked as
    /// [`ManifestWriter::add_object`] checks a file object: one with a field
    /// of a feature the manifest does not record is refused. A root that is
    /// refused is not added, and the writer is as it was. The first root that
    /// is added says what the root is like, as for every directory, and the
    /// window and the extension fields come from the root that has them. So a
    /// root with a window or with extension fields that is added after
    /// [`ManifestWriter::add_tree`] keeps what the walk read of the root. Two
    /// roots compare as two adds of a name do, see [`ManifestWriter`].
    ///
    /// [`ManifestProblem::FieldNotPermitted`]: crate::ManifestProblem::FieldNotPermitted
    pub fn add_root(&mut self, root: &RootObject) -> Result<(), Error> {
        self.check_ended()?;
        self.run(Add::Root(root))
    }

    /// The file object `object`, which a caller made. It is held to what
    /// [`Writer::write_file`](crate::Writer::write_file) holds a file object
    /// to here, but for where it comes, which [`ManifestWriter::finish`]
    /// checks. An object that is refused is not added, and the writer is as it
    /// was. Its `inodeToken` says which of the other file objects of a caller
    /// it shares an inode with, and the manifest numbers them in its own
    /// order. Those file objects have to have the fields the specification
    /// wants the names of one inode to share. One that doesn't fails the add
    /// with [`ErrorKind::HardlinkMismatch`], and [`Error::hardlink_name`]
    /// names the first of them.
    pub fn add_object(&mut self, object: &FileObject) -> Result<(), Error> {
        self.check_ended()?;
        self.run(Add::Object(object))
    }

    /// Sets how many signature objects the [`SignedManifestWriter`] of
    /// [`ManifestWriter::finish_signed_part`] adds at most, as
    /// [`SignedManifestWriter::set_max_signatures`] does:
    /// [`DEFAULT_MAX_SIGNATURES`](crate::DEFAULT_MAX_SIGNATURES) unless
    /// set, as a reader takes that many.
    pub fn set_max_signatures(&mut self, max: u64) {
        self.max_signatures = max;
    }

    /// Takes `verifier`, a verifier of the C API, which judges as `judging`
    /// says, in place of the one that the writer was made with, which judged
    /// nothing, see [`ManifestWriter::with_inert_verifier`]. `judging` has the
    /// mechanisms checked already, as in C, where what the call is given
    /// comes first. A writer takes one verifier.
    #[cfg(feature = "capi")]
    pub(crate) fn set_c_verifier(&mut self, verifier: V, judging: WriterVerifier<V>) -> Result<(), Error> {
        self.check_ended()?;
        if self.judging.is_some() {
            let message = "the writer has a verifier, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        self.verifier = verifier;
        self.judging = Some(judging);
        Ok(())
    }

    /// The verifier of the writer, see [`ManifestWriter::with_verifier`].
    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    /// The verifier of the writer, to change it, see
    /// [`ManifestWriter::with_verifier`].
    pub fn verifier_mut(&mut self) -> &mut V {
        &mut self.verifier
    }

    /// Fails where a call ended the writer, with the error every call fails
    /// with then, and with the error of a verifier that the writer can't
    /// take, see [`ManifestWriter::with_verifier`], the first time, which
    /// ends the writer: the file of [`ManifestOptions::create_at`] goes
    /// then. A writer that ended before keeps saying what ended it.
    fn check_ended(&mut self) -> Result<(), Error> {
        if let Some(error) = self.refused.take() {
            if self.failed.is_none() {
                let message = format!("an earlier call failed: {}", error.message());
                self.failed = Some(Error::new(ErrorKind::Ended, message));
            }
            if let Some(new_file) = &self.new_file {
                new_file.give_up();
            }
            return Err(error);
        }
        match &self.failed {
            Some(failed) => Err(Error::new(ErrorKind::Ended, failed.message().to_string())),
            None => Ok(()),
        }
    }

    /// Does the add `add` from its beginning to its end, a step at a time.
    /// The add borrows what it was given for that long, and duplicates
    /// none of it: it takes no descriptor but for what it opens of the
    /// tree.
    fn run(&mut self, add: Add<'_>) -> Result<(), Error> {
        let mut task = Walker::begin(add);
        while self.walker.step(&mut task, STEP_BUDGET)?.is_continue() {}
        Ok(())
    }

    /// Writes the manifest and returns what it was written to and what it
    /// lists: [`ManifestWriter::finish_signed_part`] without a tee, and
    /// [`SignedManifestWriter::finish_unsigned`]. With
    /// [`ManifestOptions::create_at`] the file gets its name now, unless
    /// something else took it since, which is [`ErrorKind::Exists`]. Where
    /// something fails once the file has its name, such as the sync of its
    /// directory, the file keeps the name, and this fails all the same.
    ///
    /// What the adds left open fails here: two files with one name, a
    /// directory that is missing from a complete manifest, see
    /// [`ManifestWriter`], a file that is not a directory below which files
    /// were added, which is [`ErrorKind::NotDirectory`], a record that is
    /// larger than [`MAX_RECORD_SIZE`](crate::MAX_RECORD_SIZE), which is
    /// [`ErrorKind::TooLarge`], and what
    /// [`Writer::write_file`](crate::Writer::write_file) refuses of a file
    /// object of a caller where it comes.
    pub fn finish(self) -> Result<(W, ManifestReport), Error> {
        let (signed, _) = self.finish_signed_part(io::sink())?;
        Ok(signed.finish_unsigned()?)
    }

    /// Writes the signed part of the manifest, the root and the file
    /// objects, and hands it to `tee` as it goes, in pieces of at most
    /// [`MAX_RECORD_SIZE`](crate::MAX_RECORD_SIZE) bytes. `tee` is taken by
    /// value, as [`Reader::open_with_tee`](crate::Reader::open_with_tee)
    /// takes it, so a caller that keeps it passes a `&mut` of it, as the
    /// example does. Returns a writer that takes the signature objects of
    /// the manifest, and the report of what the manifest lists, which is the
    /// one [`SignedManifestWriter::finish`] returns: a caller can refuse a
    /// manifest by its counts before it signs it, such as one that
    /// [`ManifestReport::entries_omitted`] says a graceful walk left
    /// something out of.
    ///
    /// A signer takes the signed part in `tee`, makes its signatures over
    /// it, and adds their signature objects with
    /// [`SignedManifestWriter::add_signature`].
    /// [`SignedManifestWriter::finish`] writes them and the trailer. A real
    /// signer signs the signed part itself, as fsmanifest does with CMS, see
    /// SIGNING in fsmanifest(1). In the example the tee keeps the signed
    /// part, and a stand-in under the mechanism `x-example` puts its length
    /// where a signature would be, which vouches for nothing. Verifying a
    /// signature, and which keys to trust, is up to the caller.
    ///
    /// What fails here is what [`ManifestWriter::finish`] fails with but for
    /// the name of a new file, and a tee that fails, with an error of the
    /// kind [`ErrorKind::Callback`]. Either ends the writer, and gives up
    /// the file of [`ManifestOptions::create_at`]. The writer empties its
    /// scratch file here, and keeps no more than it needs for the records
    /// behind the signed part.
    ///
    /// The signed part is in the file of [`ManifestOptions::create_at`]
    /// now, which still has no name until [`SignedManifestWriter::finish`]:
    /// where the file system has O_TMPFILE, the file goes away if the
    /// process dies in between. Where it has not, as on FAT, the file has a
    /// temporary name until then, which stays behind if the process dies.
    /// The signer, and any prompt for a PIN it shows, run in between. The
    /// signed part is written to the writer of [`ManifestOptions::open`]
    /// now as well, and stays there whatever comes after.
    ///
    /// ```
    /// use uapi16::{FileObject, ManifestOptions, NameBuf, SignatureObject};
    ///
    /// let mut writer = ManifestOptions::new().open(Vec::new())?;
    /// writer.add_object(&FileObject::new(NameBuf::new("a")?))?;
    /// let mut signed = Vec::new();
    /// let (mut writer, report) = writer.finish_signed_part(&mut signed)?;
    /// assert_eq!(report.files(), 1);
    /// let mut signature = SignatureObject::new("x-example");
    /// signature.set_data(Some(format!("{} bytes", signed.len()).into_bytes()));
    /// writer.add_signature(&signature)?;
    /// let (manifest, _) = writer.finish()?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn finish_signed_part(
        mut self,
        mut tee: impl Write,
    ) -> Result<(SignedManifestWriter<W, V>, ManifestReport), Error> {
        if let Err(e) = self.check_ended() {
            self.give_up();
            return Err(e);
        }
        let ManifestWriter {
            walker,
            mut out,
            new_file,
            max_signatures,
            mut verifier,
            judging,
            ..
        } = self;
        // No add comes any more. The walker goes here, and nothing is
        // closed with it: the scratch file stays open until the signed part
        // is written.
        let (mut writing, omitted) = walker.finish();
        let written = Self::write_signed_part(
            &mut writing,
            &mut out,
            &new_file,
            &mut tee,
            judging.as_ref(),
            &mut verifier,
        );
        let encoder = writing.take_encoder();
        // The signed part is written, or it failed. Either way the blocks of
        // the scratch file go back before it is closed, which empties it: a
        // file system can keep an unlinked file in its directory until it is
        // released, with what it holds.
        writing.give_back();
        let totals = match written {
            Ok(totals) => totals,
            Err(e) => {
                // The new file never gets its name. What was written of
                // it goes as well.
                if let Some(new_file) = &new_file {
                    new_file.give_up();
                }
                return Err(e);
            }
        };
        let report = ManifestReport::new(totals, omitted);
        let signed = SignedManifestWriter {
            out,
            new_file,
            encoder: encoder.expect("the signed part ends behind the root"),
            report,
            records: Vec::new(),
            added: HashSet::new(),
            max_signatures,
            verifier,
            judging,
            refused: None,
            failed: None,
        };
        Ok((signed, report))
    }

    /// What [`ManifestWriter::finish_signed_part`] does with what writes the
    /// manifest, `writing`: writes the signed part to `out`, a step at a
    /// time, and hands it to `tee`. Returns what the manifest lists.
    fn write_signed_part(
        writing: &mut Writing,
        out: &mut W,
        new_file: &Option<NewFile>,
        tee: &mut impl Write,
        judging: Option<&WriterVerifier<V>>,
        verifier: &mut V,
    ) -> Result<Totals, Error> {
        let mut text = String::new();
        loop {
            let step = writing.step(STEP_BUDGET, &mut text)?;
            out.write_all(text.as_bytes()).map_err(|e| failed(new_file, e))?;
            // A step appends records until its budget is spent, so it can
            // have more than one record holds.
            for piece in text.as_bytes().chunks(MAX_RECORD_SIZE) {
                tee.write_all(piece).map_err(Error::callback)?;
                // A verifier that came before takes it after the tee.
                if let Some(judging) = judging {
                    judging.take(verifier, piece).map_err(Error::callback)?;
                }
            }
            text.clear();
            if let ControlFlow::Break(totals) = step {
                return Ok(totals);
            }
        }
    }

    /// Ends a writer that failed for good: gives back what it has in its
    /// scratch file, which empties it, and gives up the file of
    /// [`ManifestOptions::create_at`], so that nothing is left of a
    /// manifest that is never written.
    fn give_up(self) {
        let (writing, _) = self.walker.finish();
        writing.give_back();
        if let Some(new_file) = &self.new_file {
            new_file.give_up();
        }
    }

    /// Drops the writer in a process that did not make it, such as the child
    /// of a fork() of a caller of the C API. Nothing changes for the process
    /// that made the writer, which has the writer still. Where the file of
    /// [`ManifestOptions::create_at`] has a name until all of it is
    /// written, the name is left alone: that process removes it or gives
    /// the file its own. The file the writer keeps on disk is closed and not
    /// emptied, as with every writer that is dropped, so that process reads
    /// it still.
    #[cfg(feature = "capi")]
    pub(crate) fn abandon(mut self) {
        if let Some(new_file) = self.new_file.take() {
            new_file.abandon();
        }
    }
}

/// The error `error` of a write of a manifest, which says which file it is
/// of, where the writer knows the file: the new file `new_file` of
/// [`ManifestOptions::create_at`].
fn failed(new_file: &Option<NewFile>, error: io::Error) -> io::Error {
    match new_file {
        Some(new_file) => new_file.failed(error),
        None => error,
    }
}

/// A [`ManifestWriter`] that wrote the signed part of its manifest, see
/// [`ManifestWriter::finish_signed_part`]: it takes the signature objects,
/// and [`SignedManifestWriter::finish`] writes them and the trailer object
/// behind the signed part.
///
/// A writer that is dropped before [`SignedManifestWriter::finish`] leaves
/// what [`ManifestWriter::finish_signed_part`] wrote to the writer of
/// [`ManifestOptions::open`], which is no manifest: it has no trailer. The
/// file of [`ManifestOptions::create_at`] goes away with it, as it never
/// got its name.
///
/// The order of the calls is in the types: no signature object comes
/// before the signed part is written, and no file object after.
///
/// ```compile_fail
/// # use uapi16::{ManifestOptions, SignatureObject};
/// let mut writer = ManifestOptions::new().open(Vec::new())?;
/// writer.add_signature(&SignatureObject::new("pkcs7"))?;
/// # Ok::<(), uapi16::Error>(())
/// ```
///
/// ```compile_fail
/// # use uapi16::{FileObject, ManifestOptions, NameBuf};
/// let writer = ManifestOptions::new().open(Vec::new())?;
/// let (mut writer, _) = writer.finish_signed_part(std::io::sink())?;
/// writer.add_object(&FileObject::new(NameBuf::new("a")?))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SignedManifestWriter<W, V = NoVerifier> {
    out: W,
    /// The file of [`ManifestOptions::create_at`], which gets its name once
    /// the whole manifest is written.
    new_file: Option<NewFile>,
    /// What puts together the records behind the signed part. It counts
    /// them on from the last file object.
    encoder: Encoder,
    report: ManifestReport,
    /// The records of the signature objects that were added, in the order
    /// they were added in, which [`SignedManifestWriter::finish`] writes.
    records: Vec<u8>,
    /// The signature objects that were added, to find one that is added
    /// again.
    added: HashSet<SignatureObject>,
    /// How many it adds at most, see
    /// [`SignedManifestWriter::set_max_signatures`].
    max_signatures: u64,
    /// What judges the signature objects before they are added, see
    /// [`SignedManifestWriter::with_verifier`], and [`NoVerifier`] for a
    /// writer that has none.
    verifier: V,
    /// How the writer judges with it, once it took it.
    judging: Option<WriterVerifier<V>>,
    /// The error of a verifier that the writer can't take, which its next
    /// call returns.
    refused: Option<Error>,
    /// The error of the verifier that failed, which ended the writer, see
    /// [`SignedManifestWriter::check_ended`].
    failed: Option<Error>,
}

impl<W: fmt::Debug, V> fmt::Debug for SignedManifestWriter<W, V> {
    /// The writer the manifest goes to, what the manifest lists and how
    /// many signature objects were added.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedManifestWriter")
            .field("out", &self.out)
            .field("report", &self.report)
            .field("signatures", &self.added.len())
            .finish_non_exhaustive()
    }
}

impl<W: Write> SignedManifestWriter<W> {
    /// The writer, with `verifier` to judge the signature objects that
    /// [`SignedManifestWriter::add_signature`] is given from now on, as
    /// [`Writer::with_verifier`](crate::Writer::with_verifier) says for a
    /// writer of records. The signed part is written by now, so the verifier
    /// takes none of it: it judges against what the tee of
    /// [`ManifestWriter::finish_signed_part`] took. A verifier of no
    /// mechanism, or of one that no signature object can have, is refused
    /// at the next call of the writer, which fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] and ends the writer.
    pub fn with_verifier<V: Write + SignatureVerifier>(self, verifier: V) -> SignedManifestWriter<W, V> {
        // The writer asks the verifier for its mechanisms once, here.
        let (judging, refused) = match WriterVerifier::new(&verifier, false) {
            Ok(judging) => (Some(judging), None),
            Err(e) => (None, Some(e)),
        };
        let SignedManifestWriter {
            out,
            new_file,
            encoder,
            report,
            records,
            added,
            max_signatures,
            failed,
            ..
        } = self;
        SignedManifestWriter {
            out,
            new_file,
            encoder,
            report,
            records,
            added,
            max_signatures,
            verifier,
            judging,
            refused,
            failed,
        }
    }
}

impl<W: Write, V> SignedManifestWriter<W, V> {
    /// Adds the signature object `signature`, which
    /// [`SignedManifestWriter::finish`] writes behind the signed part. It is
    /// put together now, so one that makes a record larger than
    /// [`MAX_RECORD_SIZE`](crate::MAX_RECORD_SIZE) fails here with
    /// [`ErrorKind::TooLarge`], and one whose mechanism has a NUL or a
    /// noncharacter with
    /// [`ManifestProblem::InvalidString`](crate::ManifestProblem::InvalidString),
    /// naming the record it would have been. One that is refused is not added,
    /// and the writer is as it was. One that is the same as one added before
    /// is not added again, and the first one stays. They compare as `==` has
    /// it: the values of extension fields by the equivalence of the
    /// specification, and the key and the data by their bytes, whichever case
    /// and alphabet a reader read them in.
    ///
    /// The writer adds [`DEFAULT_MAX_SIGNATURES`] of them at most, as a
    /// reader takes no more, see [`SignedManifestWriter::set_max_signatures`],
    /// and refuses one more with an error of the kind
    /// [`ErrorKind::TooManySignatures`], which is not added and doesn't
    /// count. One that is not added again doesn't count either.
    ///
    /// [`DEFAULT_MAX_SIGNATURES`]: crate::DEFAULT_MAX_SIGNATURES
    pub fn add_signature(&mut self, signature: &SignatureObject) -> Result<(), Error> {
        self.add_signature_by(signature, WriterVerifier::judge)
    }

    /// What [`SignedManifestWriter::add_signature`] does, where `judge`
    /// judges the signature object for the verifier, for the manifest
    /// writer of the C API, whose ops->verify judges the object of its
    /// caller, which it has in hand.
    #[cfg(feature = "capi")]
    pub(crate) fn add_signature_judged(
        &mut self,
        signature: &SignatureObject,
        judge: impl FnOnce(&mut V, &SignatureObject) -> Result<crate::Verdict, Error>,
    ) -> Result<(), Error> {
        self.add_signature_by(signature, |judging, verifier, signature, record| {
            judging.judge_with(verifier, signature, record, judge)
        })
    }

    /// What [`SignedManifestWriter::add_signature`] does, where `judge`
    /// judges the signature object with the verifier, if the writer has
    /// one.
    fn add_signature_by(
        &mut self,
        signature: &SignatureObject,
        judge: impl FnOnce(&WriterVerifier<V>, &mut V, &SignatureObject, Option<u64>) -> Result<(), Untaken>,
    ) -> Result<(), Error> {
        self.check_ended()?;
        if self.added.contains(signature) {
            return Ok(());
        }
        let record_number = self.encoder.next_record_number;
        self.encoder.put_signature_together(signature)?;
        if self.added.len() as u64 >= self.max_signatures {
            self.encoder.clear_record();
            return Err(Error::too_many_written(self.max_signatures).in_record(record_number));
        }
        if let Some(judging) = &self.judging {
            let judged = judge(judging, &mut self.verifier, signature, record_number);
            if judged.is_err() {
                self.encoder.clear_record();
            }
            match judged {
                Ok(()) => {}
                Err(Untaken::Refused(e)) => return Err(e),
                Err(Untaken::Failed(e)) => {
                    let message = format!("an earlier add failed: {}", e.message());
                    self.failed = Some(Error::new(ErrorKind::Ended, message).in_record(e.record_number()));
                    return Err(e);
                }
            }
        }
        self.records.extend_from_slice(&self.encoder.record);
        self.encoder.clear_record();
        self.encoder.commit_signature();
        self.added.insert(signature.clone());
        Ok(())
    }

    /// Sets how many signature objects the writer adds at most, as
    /// [`Writer::set_max_signatures`](crate::Writer::set_max_signatures)
    /// says for a writer of records. Fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] once a signature object was added.
    pub fn set_max_signatures(&mut self, max: u64) -> Result<(), Error> {
        self.check_ended()?;
        if !self.added.is_empty() {
            let message = "the writer added a signature object, and how many it adds is set before the first";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        self.max_signatures = max;
        Ok(())
    }

    /// Writes the signature objects that were added and the trailer object
    /// behind the signed part, flushes what the manifest was written to,
    /// and returns it with the report of
    /// [`ManifestWriter::finish_signed_part`]. With
    /// [`ManifestOptions::create_at`] the file gets its name now, as
    /// [`ManifestWriter::finish`] says, and a write that fails gives the
    /// file up.
    ///
    /// The signed part went to a signer, so the writer finishes only with a
    /// signature object: without one this fails with an error of the kind
    /// [`ErrorKind::Unsigned`], and writes nothing more. No reader takes
    /// what [`ManifestWriter::finish_signed_part`] wrote, and the file of
    /// [`ManifestOptions::create_at`] goes. A writer that signs nothing
    /// after all says so with [`SignedManifestWriter::finish_unsigned`].
    pub fn finish(mut self) -> Result<(W, ManifestReport), Error> {
        if let Err(e) = self.check_ended() {
            if let Some(new_file) = &self.new_file {
                new_file.give_up();
            }
            return Err(e);
        }
        if self.added.is_empty() {
            if let Some(new_file) = &self.new_file {
                new_file.give_up();
            }
            return Err(Error::unsigned("added"));
        }
        self.finished()
    }

    /// Writes the trailer object behind the signed part without a
    /// signature object, as [`SignedManifestWriter::finish`] does with one,
    /// whose call fails with an error of the kind [`ErrorKind::Unsigned`]
    /// without a signature object: for a caller that wanted the report of
    /// [`ManifestWriter::finish_signed_part`] first, and signs nothing after
    /// all. Fails with an error of the kind [`ErrorKind::InvalidArgument`]
    /// after [`SignedManifestWriter::add_signature`] added one, and hands
    /// the writer back then, as it was, see [`FinishUnsignedError`]: that is
    /// no call to finish unsigned, and a signature that was added is not
    /// dropped.
    pub fn finish_unsigned(mut self) -> Result<(W, ManifestReport), FinishUnsignedError<SignedManifestWriter<W, V>>> {
        if let Err(error) = self.check_ended() {
            if let Some(new_file) = &self.new_file {
                new_file.give_up();
            }
            return Err(FinishUnsignedError::new(error, None));
        }
        if let Err(error) = self.check_unsigned() {
            return Err(FinishUnsignedError::new(error, Some(self)));
        }
        self.finished().map_err(|error| FinishUnsignedError::new(error, None))
    }

    /// Takes `verifier`, a verifier of the C API, which judges as `judging`
    /// says, as [`ManifestWriter::set_c_verifier`] does. The signed part is
    /// written by now, so the verifier takes none of it. A writer takes one
    /// verifier, also where the [`ManifestWriter`] had one, and none once
    /// its verifier failed.
    #[cfg(feature = "capi")]
    pub(crate) fn set_c_verifier(&mut self, verifier: V, judging: WriterVerifier<V>) -> Result<(), Error> {
        self.check_ended()?;
        if self.judging.is_some() {
            let message = "the writer has a verifier, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        self.verifier = verifier;
        self.judging = Some(judging);
        Ok(())
    }

    /// The verifier of the writer, see
    /// [`SignedManifestWriter::with_verifier`], such as to ask it why it
    /// refused a signature object.
    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    /// The verifier of the writer, to change it, see
    /// [`SignedManifestWriter::with_verifier`].
    pub fn verifier_mut(&mut self) -> &mut V {
        &mut self.verifier
    }

    /// Fails where a verifier that failed ended the writer, with the error
    /// every call fails with then, which says what the verifier failed
    /// with, and with the error of a verifier that the writer can't take,
    /// see [`SignedManifestWriter::with_verifier`], the first time, which
    /// ends the writer as well. A writer that ended before keeps saying
    /// what ended it. The C API asks it before it looks at the object of a
    /// call.
    pub(crate) fn check_ended(&mut self) -> Result<(), Error> {
        if let Some(error) = self.refused.take() {
            if self.failed.is_none() {
                let message = format!("an earlier call failed: {}", error.message());
                self.failed = Some(Error::new(ErrorKind::Ended, message));
            }
            return Err(error);
        }
        match &self.failed {
            Some(failed) => {
                Err(Error::new(ErrorKind::Ended, failed.message().to_string()).in_record(failed.record_number()))
            }
            None => Ok(()),
        }
    }

    /// Fails where a signature object was added, which no finish without
    /// one drops.
    pub(crate) fn check_unsigned(&self) -> Result<(), Error> {
        if !self.added.is_empty() {
            let message = "the writer added a signature object, and finishes with it";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        Ok(())
    }

    /// What the finishes do: writes the signature objects that were added
    /// and the trailer object, and gives the file up where that failed.
    fn finished(mut self) -> Result<(W, ManifestReport), Error> {
        let written = self.write_end();
        // A new file that is still here was never to get its name: the
        // manifest failed first. What was written of it goes as well.
        if let Some(new_file) = &self.new_file {
            new_file.give_up();
        }
        written?;
        Ok((self.out, self.report))
    }

    /// What [`SignedManifestWriter::finish`] does: writes the records of
    /// the signature objects and the trailer object, and gives the file of
    /// [`ManifestOptions::create_at`] its name, which takes it from here.
    fn write_end(&mut self) -> Result<(), Error> {
        let mut trailer = String::new();
        self.encoder.finish(&mut trailer)?;
        let new_file = &self.new_file;
        self.out.write_all(&self.records).map_err(|e| failed(new_file, e))?;
        self.out
            .write_all(trailer.as_bytes())
            .map_err(|e| failed(new_file, e))?;
        self.out.flush().map_err(|e| failed(new_file, e))?;
        if let Some(new_file) = self.new_file.take() {
            new_file.link()?;
        }
        Ok(())
    }

    /// [`ManifestWriter::abandon`].
    #[cfg(feature = "capi")]
    pub(crate) fn abandon(mut self) {
        if let Some(new_file) = self.new_file.take() {
            new_file.abandon();
        }
    }
}

/// What a manifest lists, counted per file object: a file with three names
/// counts three times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestReport {
    files: u64,
    directories: u64,
    others: u64,
    bytes: u64,
    entries_omitted: u64,
    fields_omitted: u64,
    features_dropped: Features,
}

impl Default for ManifestReport {
    /// The report of a manifest that lists nothing, of adds that left out
    /// nothing and dropped no feature.
    fn default() -> ManifestReport {
        ManifestReport::new(Totals::default(), Omitted::default())
    }
}

impl ManifestReport {
    /// The report of a manifest that lists `totals`, of adds that left out
    /// `omitted`.
    fn new(totals: Totals, omitted: Omitted) -> ManifestReport {
        ManifestReport {
            files: totals.files,
            directories: totals.directories,
            others: totals.others,
            bytes: totals.bytes,
            entries_omitted: omitted.entries,
            fields_omitted: omitted.fields,
            features_dropped: omitted.features_dropped,
        }
    }

    /// How many regular files the manifest lists.
    pub fn files(&self) -> u64 {
        self.files
    }

    /// How many directories the manifest lists, the root among them.
    pub fn directories(&self) -> u64 {
        self.directories
    }

    /// How many other files the manifest lists: symbolic links, FIFOs,
    /// device nodes and sockets.
    pub fn others(&self) -> u64 {
        self.others
    }

    /// The sizes of the regular files, added up: those statx() gives for
    /// the files of a tree, also where the manifest does not record sizes,
    /// and those of the file objects of a caller. The data of a file with
    /// more than one name counts for each.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// How many files [`AddFlags::GRACEFUL`] left out, a directory with
    /// everything below it as one: those a manifest can't hold as they are,
    /// with a name or the name of an extended attribute it can't hold, or
    /// automount points of which the open file is to be read, those the
    /// walk may not open, list or read, and those whose extended
    /// attributes, inode flags or DOS attributes it may not read where the
    /// manifest records them, but no directory where the manifest lists
    /// none. The manifest still declares what [`ManifestOptions::complete`]
    /// says, so a caller that needs a complete manifest refuses one where
    /// this is not 0.
    pub fn entries_omitted(&self) -> u64 {
        self.entries_omitted
    }

    /// How many fields were left out of the file objects, which have a
    /// value that can't be read or that a manifest can't hold: the names of
    /// owners that the user database does not have, the user and group IDs
    /// 65535 and 4294967295, modification times before 1970 or after 2554,
    /// the hash of the data of a regular file that a walk with
    /// [`AddFlags::GRACEFUL`] may not read, and a UUID or a volume serial
    /// number of a file system that the kernel doesn't tell, see
    /// [`ManifestOptions`]. One that the file system doesn't have is not
    /// counted, and neither is a field of a feature that
    /// [`AddFlags::ONLY_AVAILABLE_FEATURES`] dropped.
    pub fn fields_omitted(&self) -> u64 {
        self.fields_omitted
    }

    /// The features that were asked for and that
    /// [`AddFlags::ONLY_AVAILABLE_FEATURES`] dropped from the manifest, as a
    /// file system of the walk can't provide them. The manifest does not
    /// declare them, and no file object has their fields. None without the
    /// flag.
    pub fn features_dropped(&self) -> Features {
        self.features_dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ManifestProblem;
    use crate::sys::{FsKind, FsUuid};
    use crate::testing::{self, read_whole, sequence, OpenFile, TempDir, QUARRY, TRAILER};
    use crate::tree::{Entry, InodeId, Status};
    use crate::{
        ExtensionName, ExtensionValue, FileSystemIdentity, InodeAttributes, InodeType, Object, Reader, Sha256,
        ValidityWindow,
    };
    use rustix::fs::OFlags;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::process::Command;
    use std::sync::Arc;

    /// Opens `path` as a handle, the link itself where it is a symbolic
    /// link.
    fn open_path(path: &Path) -> OwnedFd {
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        rustix::fs::open(path, flags, rustix::fs::Mode::empty()).unwrap()
    }

    /// The names of the files in the directory `dir`, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The errno of the I/O error `error`.
    fn errno(error: &Error) -> Option<i32> {
        assert_eq!(error.kind(), ErrorKind::Io, "{}", error);
        error.io_error().and_then(io::Error::raw_os_error)
    }

    /// The errno of `error`, which is an error of a name that is taken.
    fn exists(error: &Error) -> Option<i32> {
        assert_eq!(error.kind(), ErrorKind::Exists, "{}", error);
        error.io_error().and_then(io::Error::raw_os_error)
    }

    impl ManifestOptions {
        /// The manifest of the directory `top`, written to `out` with the
        /// walk of `flags`: open(), add_tree() and finish().
        fn write_manifest<W: Write>(
            &self,
            out: W,
            top: impl AsFd,
            flags: AddFlags,
        ) -> Result<(W, ManifestReport), Error> {
            self.open(out)?.add_tree(top, flags)?.finish()
        }

        /// The manifest of the directory `top` in a new file `name` in the
        /// directory `dir`, with the walk of `flags`: create_at(),
        /// add_tree() and finish().
        fn create_manifest(
            &self,
            dir: impl AsFd,
            name: &Path,
            top: impl AsFd,
            flags: AddFlags,
        ) -> Result<ManifestReport, Error> {
            let (_, report) = self.create_at(dir, name)?.add_tree(top, flags)?.finish()?;
            Ok(report)
        }
    }

    /// A tree with a directory, files, a hard link and a symbolic link.
    fn tree(name: &str) -> TempDir {
        let tmp = TempDir::new(name);
        let dir = &tmp.0;
        fs::create_dir(dir.join("a")).unwrap();
        fs::write(dir.join("a/file"), b"hello").unwrap();
        fs::write(dir.join("linked"), b"twice").unwrap();
        fs::hard_link(dir.join("linked"), dir.join("a/linked-too")).unwrap();
        symlink("a", dir.join("link")).unwrap();
        tmp
    }

    /// The options of a manifest writer say which files the manifest lists,
    /// and the manifest declares that, whatever a root that is added says.
    /// With `no` it lists what was added and nothing it would make up, and
    /// with `no-dir` the walk lists what is in the directories and not the
    /// directories, and a directory of a caller is refused. A reader reads
    /// back what the options said.
    #[test]
    fn incomplete_manifests_of_trees() {
        let tmp = tree("manifest-incomplete");
        // A file of a caller below a directory that nothing adds.
        let mut given = FileObject::new(testing::name("b/c"));
        given.set_size(Some(0));
        for (complete, names, directories) in [
            (
                Complete::Yes,
                &["a", "a/file", "a/linked-too", "b", "b/c", "link", "linked"][..],
                3,
            ),
            (
                Complete::No,
                &["a", "a/file", "a/linked-too", "b/c", "link", "linked"],
                2,
            ),
            (Complete::NoDir, &["a/file", "a/linked-too", "b/c", "link", "linked"], 1),
        ] {
            for declared in [Complete::Yes, Complete::No, Complete::NoDir] {
                let mut root = RootObject::default();
                root.set_complete(declared);
                let mut writer = ManifestOptions::new().complete(complete).open(Vec::new()).unwrap();
                writer.add_root(&root).unwrap();
                writer.add_object(&given).unwrap();
                let writer = writer.add_tree(File::open(&tmp.0).unwrap(), AddFlags::NONE).unwrap();
                let (out, report) = writer.finish().unwrap();
                let whole = read_whole(&out).unwrap();
                let listed: Vec<&str> = whole.objects.iter().map(|object| object.name().as_str()).collect();
                assert_eq!((whole.root.complete(), listed.as_slice()), (complete, names));
                assert_eq!((report.files(), report.directories()), (4, directories));
            }
        }
        let mut writer = ManifestOptions::new()
            .complete(Complete::NoDir)
            .open(Vec::new())
            .unwrap();
        let mut directory = FileObject::new(testing::name("x"));
        directory.set_inode_type(InodeType::Directory);
        let e = writer.add_object(&directory).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::DirectoryNotPermitted));
    }

    /// The root of a caller with the inode attributes `inode` in the file
    /// system `file_system`, which says nothing else.
    fn root_with(inode: &InodeAttributes, file_system: &FileSystemIdentity) -> RootObject {
        let mut root = RootObject::default();
        *root.inode_mut() = inode.clone();
        *root.file_system_mut() = file_system.clone();
        root
    }

    /// A new manifest file appears once all of it is written, as what the
    /// same manifest written to a stream holds, and the file that comes back
    /// is it. Until then nothing has its name, and the descriptor of the
    /// directory need not stay open.
    #[test]
    fn creates_the_file_once_written() {
        let tree = tree("manifest-create");
        let out = TempDir::new("manifest-create-out");
        let options = ManifestOptions::new();
        let dir = File::open(&out.0).unwrap();
        let writer = options.create_at(&dir, Path::new("m")).unwrap();
        drop(dir);
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        assert!(!out.0.join("m").exists());
        let (file, report) = writer.finish().unwrap();
        let written = fs::read(out.0.join("m")).unwrap();
        let (streamed, streamed_report) = options
            .write_manifest(Vec::new(), open_path(&tree.0), AddFlags::NONE)
            .unwrap();
        assert_eq!((&written, report), (&streamed, streamed_report));
        let meta = fs::metadata(out.0.join("m")).unwrap();
        assert_eq!(file.metadata().unwrap().ino(), meta.ino());
        assert_eq!(meta.len(), written.len() as u64);
        // Read and write for everybody, less what the umask takes away.
        let created = out.0.join("created");
        File::create(&created).unwrap();
        assert_eq!(meta.mode(), fs::metadata(&created).unwrap().mode());
    }

    /// A new manifest file never replaces anything: a name that is taken
    /// fails when the writer is made, and one that is taken while the
    /// manifest is written fails at the end, leaving the file that took it.
    /// A writer that is dropped leaves nothing.
    #[test]
    fn never_replaces() {
        let tree = tree("manifest-replace");
        let out = TempDir::new("manifest-replace-out");
        let dir = &out.0;
        fs::write(dir.join("file"), b"mine").unwrap();
        fs::create_dir(dir.join("directory")).unwrap();
        symlink("nowhere", dir.join("dangling")).unwrap();
        let options = ManifestOptions::new();
        let taken = ["file", "directory", "dangling"];
        for name in taken {
            let created = options.create_at(File::open(dir).unwrap(), Path::new(name));
            let e = created.map(drop).unwrap_err();
            assert_eq!(exists(&e), Some(libc::EEXIST), "{}", name);
            let message = format!(
                "the manifest file '{}': {}",
                name,
                io::Error::from_raw_os_error(libc::EEXIST)
            );
            assert_eq!(e.to_string(), message);
        }
        let writer = options.create_at(File::open(dir).unwrap(), Path::new("later")).unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        fs::write(dir.join("later"), b"mine as well").unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!(exists(&e), Some(libc::EEXIST));
        let message = format!(
            "the manifest file 'later': {}",
            io::Error::from_raw_os_error(libc::EEXIST)
        );
        assert_eq!(e.to_string(), message);
        assert_eq!(fs::read(dir.join("later")).unwrap(), b"mine as well");
        let writer = options
            .create_at(File::open(dir).unwrap(), Path::new("dropped"))
            .unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        drop(writer);
        assert_eq!(names_in(dir), ["dangling", "directory", "file", "later"]);
    }

    /// A name with more than one component names a file in a directory
    /// below the directory, which is opened one component at a time. A
    /// symbolic link on the way is not followed, wherever it leads, and an
    /// absolute name and one with `.` or `..` on the way are no names below
    /// a directory. So no name sends a manifest, or what is kept next to it
    /// while it is built, out of the directory, also not one the owner of
    /// the tree made. A name that is empty or that ends in a slash, `.` or
    /// `..` is no name of a file, and a directory that is not there, or
    /// that is none, fails. Each error says which file it is of. A name
    /// that is none is refused before the options are checked.
    #[test]
    fn names_of_new_files() {
        let out = TempDir::new("manifest-names");
        let elsewhere = TempDir::new("manifest-names-elsewhere");
        let dir = &out.0;
        fs::create_dir_all(dir.join("sub/deeper")).unwrap();
        fs::write(dir.join("file"), b"").unwrap();
        symlink(&elsewhere.0, dir.join("meta")).unwrap();
        symlink("sub", dir.join("inside")).unwrap();
        let options = ManifestOptions::new();
        for name in ["sub/m", "sub/deeper/m", "sub//deeper///again"] {
            let writer = options.create_at(File::open(dir).unwrap(), Path::new(name)).unwrap();
            writer.finish().unwrap();
        }
        assert_eq!(names_in(&dir.join("sub")), ["deeper", "m"]);
        assert_eq!(names_in(&dir.join("sub/deeper")), ["again", "m"]);
        let absolute = elsewhere.0.join("absolute");
        // None is a name that names no file below the directory, which is
        // refused before anything is looked up.
        let failures = [
            ("", None),
            ("x/", None),
            (".", None),
            ("..", None),
            ("sub/.", None),
            ("sub/..", None),
            ("./m", None),
            ("sub/./m", None),
            ("../m", None),
            ("sub/../m", None),
            ("sub/deeper/../../../elsewhere/m", None),
            (absolute.to_str().unwrap(), None),
            ("meta/m", Some(libc::ELOOP)),
            ("inside/m", Some(libc::ELOOP)),
            ("sub/../meta/m", None),
            ("file/m", Some(libc::ENOTDIR)),
            ("missing/m", Some(libc::ENOENT)),
            ("sub/missing/m", Some(libc::ENOENT)),
        ];
        for (name, expected) in failures {
            let created = options.create_at(File::open(dir).unwrap(), Path::new(name));
            let e = created.map(drop).unwrap_err();
            let why = match expected {
                Some(expected) => {
                    assert_eq!(errno(&e), Some(expected), "{:?}", name);
                    io::Error::from_raw_os_error(expected).to_string()
                }
                None => {
                    assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{:?}", name);
                    "names no file below the directory".to_string()
                }
            };
            assert_eq!(e.to_string(), format!("the manifest file '{}': {}", name, why));
        }
        // The name is checked before the options, as C checks it: options
        // with a feature of partitions refuse such a name for the name, and
        // name no feature.
        let mut partitions = ManifestOptions::new();
        partitions.features(Features::DEFAULT | Features::GPT_LABEL);
        let created = partitions.create_at(File::open(dir).unwrap(), Path::new("x/"));
        let e = created.map(drop).unwrap_err();
        assert_eq!((e.kind(), e.feature()), (ErrorKind::InvalidArgument, None));
        assert_eq!(
            e.to_string(),
            "the manifest file 'x/': names no file below the directory"
        );
        assert!(names_in(&elsewhere.0).is_empty());
        assert_eq!(names_in(dir), ["file", "inside", "meta", "sub"]);
        // The owner of a tree can't send its manifest elsewhere with a
        // directory of the tree that became a symbolic link.
        let tree = tree("manifest-names-tree");
        symlink(&elsewhere.0, tree.0.join("meta")).unwrap();
        let top = || open_path(&tree.0);
        for (name, expected) in [
            ("meta/root.manifest", Some(libc::ELOOP)),
            ("a/../../elsewhere/root.manifest", None),
            (absolute.to_str().unwrap(), None),
        ] {
            let e = options.create_at(top(), Path::new(name)).map(drop).unwrap_err();
            match expected {
                Some(expected) => assert_eq!(errno(&e), Some(expected), "{:?}", name),
                None => assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{:?}", name),
            }
        }
        assert!(names_in(&elsewhere.0).is_empty());
        assert_eq!(names_in(&tree.0), ["a", "link", "linked", "meta"]);
    }

    /// The variable that tells the test binary, run again by
    /// [`refuses_the_current_directory`], where the directory of the test
    /// is, which is the current directory of that process.
    const CURRENT_DIR: &str = "UAPI16_TEST_MANIFEST_CURRENT_DIR";

    /// rustix's `CWD` is no descriptor: it is AT_FDCWD, which stands for
    /// the current directory only where a path is looked up. A new file
    /// below it is refused with EBADF, whether its name has one component
    /// or more, and so is a walk of it, and nothing is made in the current
    /// directory. That is the directory of the process, so the test binary
    /// runs this test again in a process of its own, whose current
    /// directory is the directory of the test.
    #[test]
    fn refuses_the_current_directory() {
        let Some(dir) = std::env::var_os(CURRENT_DIR) else {
            let tmp = TempDir::new("manifest-current-directory");
            let dir = fs::canonicalize(&tmp.0).unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "manifest::tests::refuses_the_current_directory",
                    "--nocapture",
                ])
                .env(CURRENT_DIR, &dir)
                .current_dir(&dir)
                .output()
                .unwrap();
            // A test binary that runs no test succeeds as well.
            let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
            assert!(output.status.success() && ran, "{:?}", output);
            return;
        };
        let dir = Path::new(&dir);
        assert_eq!(std::env::current_dir().unwrap(), dir);
        fs::create_dir_all(dir.join("sub/deeper")).unwrap();
        let options = ManifestOptions::new();
        for name in ["m", "sub/m", "sub/deeper/m"] {
            let name = Path::new(name);
            let created = options.create_at(rustix::fs::CWD, name).map(drop);
            let e = created.unwrap_err();
            assert_eq!(errno(&e), Some(libc::EBADF), "{:?}", name);
            let message = format!(
                "the manifest file '{}': {}",
                name.display(),
                io::Error::from_raw_os_error(libc::EBADF)
            );
            assert_eq!(e.to_string(), message);
        }
        // The top of a walk is a descriptor as well, for a writer of
        // either kind.
        let walked = options
            .write_manifest(Vec::new(), rustix::fs::CWD, AddFlags::NONE)
            .map(drop);
        let sub = File::open(dir.join("sub")).unwrap();
        let created = options
            .create_manifest(sub, Path::new("m"), rustix::fs::CWD, AddFlags::NONE)
            .map(drop);
        for e in [walked.unwrap_err(), created.unwrap_err()] {
            assert_eq!(errno(&e), Some(libc::EBADF));
            let message = format!("the root of the tree: {}", io::Error::from_raw_os_error(libc::EBADF));
            assert_eq!(e.to_string(), message);
        }
        assert_eq!(names_in(dir), ["sub"]);
        assert_eq!(names_in(&dir.join("sub")), ["deeper"]);
        assert!(names_in(&dir.join("sub/deeper")).is_empty());
    }

    /// The scratch file of a manifest that is created as a file is made
    /// through the descriptor the new file has of its directory: the two
    /// share it, and no second one is taken.
    #[test]
    fn shares_the_directory_of_the_new_file() {
        let out = TempDir::new("manifest-shared-directory");
        let options = ManifestOptions::new();
        let writer = options.create_at(File::open(&out.0).unwrap(), Path::new("m")).unwrap();
        let directory = writer.new_file.as_ref().unwrap().directory();
        // The new file, the scratch space and this one.
        assert_eq!(Arc::strong_count(&directory), 3);
    }

    /// The variable that tells the test binary, run again by
    /// [`write_errors_name_the_file`] with a limit on the size of files,
    /// where its directories are.
    const FILE_SIZE_LIMIT_DIR: &str = "UAPI16_TEST_MANIFEST_FILE_SIZE_LIMIT_DIR";

    /// A write of the manifest that fails says which file it is of, where
    /// the writer made the file, and nothing has the name then. A writer of
    /// the caller is not named. The test binary runs this test again with a
    /// limit on the size of files that a manifest of a few files is over,
    /// and with SIGXFSZ ignored, so that the write fails with EFBIG.
    #[test]
    fn write_errors_name_the_file() {
        if let Some(dir) = std::env::var_os(FILE_SIZE_LIMIT_DIR) {
            return check_write_errors_name_the_file(Path::new(&dir));
        }
        let tmp = TempDir::new("manifest-write-errors");
        let dir = &tmp.0;
        fs::create_dir(dir.join("out")).unwrap();
        fs::create_dir(dir.join("tree")).unwrap();
        for number in 0..64 {
            fs::write(dir.join(format!("tree/file-{}", number)), b"").unwrap();
        }
        let script = concat!(
            r#"trap '' XFSZ; ulimit -f 1 || exit 1; "#,
            r#"exec "$1" --exact manifest::tests::write_errors_name_the_file"#
        );
        let output = Command::new("sh")
            .args(["-c", script, "sh"])
            .arg(std::env::current_exe().unwrap())
            .env(FILE_SIZE_LIMIT_DIR, dir)
            .output()
            .unwrap();
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
    }

    /// The checks of [`write_errors_name_the_file`] below `dir`.
    fn check_write_errors_name_the_file(dir: &Path) {
        let (out, tree) = (dir.join("out"), dir.join("tree"));
        let too_large = io::Error::from_raw_os_error(libc::EFBIG).to_string();
        let options = ManifestOptions::new();
        let created = options.create_manifest(
            File::open(&out).unwrap(),
            Path::new("m"),
            open_path(&tree),
            AddFlags::NONE,
        );
        let e = created.unwrap_err();
        assert_eq!(errno(&e), Some(libc::EFBIG));
        assert_eq!(e.to_string(), format!("the manifest file 'm': {}", too_large));
        assert!(names_in(&out).is_empty());
        let file = File::create(out.join("stream")).unwrap();
        let e = options
            .write_manifest(file, open_path(&tree), AddFlags::NONE)
            .unwrap_err();
        assert_eq!(errno(&e), Some(libc::EFBIG));
        assert_eq!(e.to_string(), too_large);
    }

    /// The variable that tells the test binary, run again inside the
    /// namespaces of [`new_files_below_mount_points`], where the directory
    /// with the mount is.
    const MOUNT_DIR: &str = "UAPI16_TEST_MANIFEST_MOUNT_DIR";

    /// A mount point on the way to a new file is gone through: the file
    /// can be in a directory of another file system below the directory.
    /// The mount needs a user and a mount namespace, which unshare(1)
    /// makes, and the test binary runs this test again inside them.
    #[test]
    fn new_files_below_mount_points() {
        if let Some(dir) = std::env::var_os(MOUNT_DIR) {
            let dir = Path::new(&dir);
            let options = ManifestOptions::new();
            let writer = options.create_at(File::open(dir).unwrap(), Path::new("mount/sub/m"));
            writer.unwrap().finish().unwrap();
            assert_eq!(names_in(&dir.join("mount/sub")), ["m"]);
            return;
        }
        let tmp = TempDir::new("manifest-mount");
        let dir = &tmp.0;
        fs::create_dir(dir.join("mount")).unwrap();
        let works = Command::new("unshare").args(["-Urm", "true"]).output();
        if !works.is_ok_and(|output| output.status.success()) {
            eprintln!("skipping: unshare -Urm does not work here");
            return;
        }
        let script = concat!(
            r#"set -e; mount -t tmpfs tmpfs "$1/mount"; mkdir "$1/mount/sub"; "#,
            r#"exec "$2" --exact manifest::tests::new_files_below_mount_points"#
        );
        let output = Command::new("unshare")
            .args(["-Urm", "sh", "-c", script, "sh"])
            .arg(dir)
            .arg(std::env::current_exe().unwrap())
            .env(MOUNT_DIR, dir)
            .output()
            .unwrap();
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
    }

    /// The variable that names an automount point for
    /// [`new_files_below_automount_points`], which the test has something
    /// mounted on.
    const AUTOMOUNT_OUT: &str = "UAPI16_TEST_AUTOMOUNT_OUT";

    /// An automount point on the way to a new file has its file system
    /// mounted, as for any path a file is created at, and the file is in
    /// what is mounted. Only root can make an automount point, so the test
    /// takes one that is there: `UAPI16_TEST_AUTOMOUNT_OUT` names a
    /// directory that is one, that nothing is mounted on yet, and that
    /// mounts a file system files can be created in, such as the mount
    /// point of an automount unit of systemd for a tmpfs. Without the
    /// variable the test is skipped.
    #[test]
    fn new_files_below_automount_points() {
        let Some(point) = std::env::var_os(AUTOMOUNT_OUT) else {
            eprintln!("skipping: {} names no automount point", AUTOMOUNT_OUT);
            return;
        };
        let point = Path::new(&point);
        let parent = File::open(point.parent().unwrap()).unwrap();
        let name = Path::new(point.file_name().unwrap());
        let mounted = || {
            let handle = rustix::fs::openat(
                &parent,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            );
            let attributes = rustix::fs::statx(
                handle.unwrap(),
                c"",
                rustix::fs::AtFlags::EMPTY_PATH,
                rustix::fs::StatxFlags::MNT_ID,
            );
            attributes.unwrap().stx_mnt_id
        };
        let before = mounted();
        let options = ManifestOptions::new();
        let writer = options.create_at(&parent, &name.join("m")).unwrap();
        assert_ne!(mounted(), before, "nothing was mounted on {}", point.display());
        writer.finish().unwrap();
        assert!(names_in(point).contains(&"m".to_owned()));
        fs::remove_file(point.join("m")).unwrap();
    }

    /// What a test writes to, which counts the writes.
    #[derive(Default)]
    struct Counted {
        data: Vec<u8>,
        writes: usize,
        /// The most bytes one write brought.
        largest: usize,
        flushes: usize,
    }

    impl Write for Counted {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            self.largest = self.largest.max(data.len());
            self.data.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    /// A manifest written to a stream gets nothing before finish(), and the
    /// whole manifest then. It lists its file objects in the order of their
    /// names whatever the order of the adds, and declares the order.
    #[test]
    fn writes_nothing_before_the_end() {
        let mut writer = ManifestOptions::new().open(Counted::default()).unwrap();
        for name in ["linked", "a/file", "link", "a/linked-too"] {
            writer.add_object(&FileObject::new(testing::name(name))).unwrap();
        }
        assert_eq!(writer.out.writes, 0);
        let (out, report) = writer.finish().unwrap();
        let whole = read_whole(&out.data).unwrap();
        let names: Vec<&str> = whole.objects.iter().map(|object| object.name().as_str()).collect();
        assert_eq!(names, ["a", "a/file", "a/linked-too", "link", "linked"]);
        assert_eq!(whole.root.order(), Some(Order::Codepoint));
        assert_eq!((report.files(), report.directories(), report.others()), (4, 2, 0));
    }

    /// The end writes the manifest a slice at a time, none larger than a
    /// step puts together, so that it never has more of the manifest in
    /// memory than that, and flushes what it wrote to once.
    #[test]
    fn writes_a_slice_at_a_time() {
        /// How many directories the tree has, how many files each of them
        /// has, and how long the names of the files are: a manifest of
        /// several slices, and of more than a step's budget. The files are
        /// in several directories, since a directory of FAT has room for
        /// 65,536 entries and a name that long takes 17 of them.
        const DIRECTORIES: usize = 4;
        const FILES: usize = 2_000;
        const NAME: usize = 200;
        let tmp = TempDir::new("manifest-slices");
        for directory in 0..DIRECTORIES {
            let directory = tmp.0.join(directory.to_string());
            fs::create_dir(&directory).unwrap();
            for number in 0..FILES {
                fs::write(directory.join(format!("{:0width$}", number, width = NAME)), b"").unwrap();
            }
        }
        let (out, report) = ManifestOptions::new()
            .write_manifest(Counted::default(), open_path(&tmp.0), AddFlags::NONE)
            .unwrap();
        assert_eq!(report.files(), (DIRECTORIES * FILES) as u64);
        assert!(out.data.len() > STEP_BUDGET as usize, "{}", out.data.len());
        assert!(
            out.writes > 2 && out.largest <= STEP_BUDGET as usize,
            "{} {}",
            out.writes,
            out.largest
        );
        assert_eq!(out.flushes, 1);
    }

    /// The signed part of a sorting writer is the manifest up to its last
    /// file object. finish_signed_part() writes it, and hands it to the tee in
    /// pieces no larger than a record, and the report it gives is the one
    /// of the manifest. The writer it gives takes signature objects, each
    /// once, and refuses one whose record would be too large, naming the
    /// record it would have been. Its finish() writes them and the trailer
    /// behind the signed part, which a reader hands its tee the same bytes
    /// of. Without signature objects, the manifest of its finish_unsigned()
    /// is what finish() writes alone. A tee that fails ends the writer, and
    /// one that would block is no error that says to come again. One that
    /// is interrupted is asked again, as write_all() does.
    #[test]
    fn signs_the_signed_part() {
        let objects: Vec<FileObject> = large_objects()
            .into_iter()
            .chain(["a", "b/c"].map(|name| FileObject::new(testing::name(name))))
            .collect();
        let writer = || {
            let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
            for object in &objects {
                writer.add_object(object).unwrap();
            }
            writer
        };
        let (plain, plain_report) = writer().finish().unwrap();
        let trailer = sequence(&[TRAILER]);
        let signed_part = &plain[..plain.len() - trailer.len()];
        let records = 1 + read_whole(&plain).unwrap().objects.len() as u64;

        let mut tee = Counted::default();
        let (mut signed, report) = writer().finish_signed_part(&mut tee).unwrap();
        assert_eq!(report, plain_report);
        assert!(tee.data == signed_part);
        assert!(tee.largest <= MAX_RECORD_SIZE, "{}", tee.largest);
        let mut first = SignatureObject::new("pkcs7");
        first.set_data(Some(Sha256::digest(signed_part).as_bytes().to_vec()));
        let second = SignatureObject::new("openpgp");
        let mut large = SignatureObject::new("x");
        large.set_data(Some(vec![0; MAX_RECORD_SIZE]));
        signed.add_signature(&first).unwrap();
        signed.add_signature(&first).unwrap();
        let e = signed.add_signature(&large).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooLarge);
        assert_eq!(e.record_number(), Some(records + 1));
        signed.add_signature(&second).unwrap();
        let (out, finished) = signed.finish().unwrap();
        assert_eq!(finished, report);
        let mut reader = Reader::open_with_tee(&out[..], Vec::new());
        let signatures: Vec<SignatureObject> = reader
            .by_ref()
            .filter_map(|object| match object.unwrap() {
                Object::Signature(signature) => Some(signature),
                _ => None,
            })
            .collect();
        assert_eq!(signatures, [first, second]);
        assert!(reader.into_parts().1 == signed_part);

        let (signed, _) = writer().finish_signed_part(io::sink()).unwrap();
        assert!(signed.finish_unsigned().unwrap().0 == plain);

        for kind in [io::ErrorKind::Other, io::ErrorKind::WouldBlock] {
            let e = writer().finish_signed_part(Refusing(kind)).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Callback);
            assert_eq!(e.io_error().map(io::Error::kind), Some(io::ErrorKind::Other));
        }
    }

    /// A signature object that was added before is not added again, also
    /// among many. One that differs from it in its mechanism, in its key or
    /// in its data alone is another one, also where one of them has an
    /// empty key or data and the other none. They are written in the order
    /// they were first added in.
    #[test]
    fn adds_a_signature_object_once() {
        let signature = |mechanism: &str, key: Option<&[u8]>, data: Option<&[u8]>| {
            let mut signature = SignatureObject::new(mechanism);
            signature.set_key(key.map(<[u8]>::to_vec));
            signature.set_data(data.map(<[u8]>::to_vec));
            signature
        };
        let mut distinct = Vec::new();
        for i in 0..64_u8 {
            let i = &[i][..];
            distinct.push(signature("pkcs7", None, Some(i)));
            distinct.push(signature("pkcs7", Some(i), Some(i)));
            distinct.push(signature("pkcs7", Some(i), None));
            distinct.push(signature("openpgp", None, Some(i)));
        }
        distinct.push(signature("pkcs7", None, None));
        distinct.push(signature("pkcs7", Some(&[]), None));
        distinct.push(signature("pkcs7", None, Some(&[])));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.set_max_signatures(u64::MAX);
        let (mut signed, _) = writer.finish_signed_part(io::sink()).unwrap();
        for signature in distinct.iter().chain(distinct.iter().rev()) {
            signed.add_signature(signature).unwrap();
            signed.add_signature(signature).unwrap();
        }
        let (out, _) = signed.finish().unwrap();
        let mut reader = Reader::open(&out[..]);
        reader.set_max_signatures(u64::MAX).unwrap();
        let written: Vec<SignatureObject> = reader
            .filter_map(|object| match object.unwrap() {
                Object::Signature(signature) => Some(signature),
                _ => None,
            })
            .collect();
        assert_eq!(written, distinct);
    }

    /// A manifest writer adds 16 signature objects unless it is told
    /// otherwise, before its signed part or after it, and refuses one more
    /// about the record it would have been. That is not added and doesn't
    /// count, and neither does one that was added before. How many it adds
    /// is set before the first one.
    #[test]
    fn signature_objects_past_the_most() {
        let numbered = |i: u32| {
            let mut signature = SignatureObject::new("pkcs7");
            signature.set_data(Some(i.to_be_bytes().to_vec()));
            signature
        };
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let (mut signed, _) = writer.finish_signed_part(io::sink()).unwrap();
        for i in 0..16 {
            signed.add_signature(&numbered(i)).unwrap();
            signed.add_signature(&numbered(i)).unwrap();
        }
        // The root is record 0, and the 16 come behind it.
        let e = signed.add_signature(&numbered(16)).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, Some(17)));
        assert_eq!(
            e.to_string(),
            "manifest record 17: the writer writes no more signature objects than 16"
        );
        signed.add_signature(&numbered(15)).unwrap();
        assert_eq!(
            signed.set_max_signatures(17).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        let (out, _) = signed.finish().unwrap();
        assert_eq!(read_whole(&out).unwrap().signatures.len(), 16);

        // How many it adds is set before the signed part or after it, and
        // a refused one moves the number of no record.
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.set_max_signatures(1);
        let (mut signed, _) = writer.finish_signed_part(io::sink()).unwrap();
        signed.add_signature(&numbered(0)).unwrap();
        let e = signed.add_signature(&numbered(1)).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, Some(2)));
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let (mut signed, _) = writer.finish_signed_part(io::sink()).unwrap();
        signed.set_max_signatures(0).unwrap();
        let e = signed.add_signature(&numbered(0)).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, Some(1)));
        signed.set_max_signatures(1).unwrap();
        signed.add_signature(&numbered(1)).unwrap();
        let (out, _) = signed.finish().unwrap();
        assert_eq!(read_whole(&out).unwrap().signatures, [numbered(1)]);
    }

    /// A writer that wrote its signed part for a signer finishes only with
    /// a signature object: without one finish() fails, writes nothing more,
    /// and the new file of create_at() goes. finish_unsigned() writes the
    /// manifest that ManifestWriter::finish() writes. After a signature
    /// object it fails, changes nothing, and hands the writer back, whose
    /// finish() writes it. A signature object that was refused doesn't
    /// count.
    #[test]
    fn finishes_only_with_a_signature() {
        let out = TempDir::new("manifest-unsigned");
        let dir = File::open(&out.0).unwrap();
        let writer = |name: &str| {
            let mut writer = ManifestOptions::new().create_at(&dir, Path::new(name)).unwrap();
            writer.add_object(&FileObject::new(testing::name("a"))).unwrap();
            writer
        };
        let (signed, _) = writer("m").finish_signed_part(io::sink()).unwrap();
        let e = signed.finish().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsigned);
        assert_eq!(
            e.to_string(),
            "the signed part went to a signer, and the writer added no signature object"
        );
        assert!(names_in(&out.0).is_empty());

        let (_, report) = writer("plain").finish().unwrap();
        let (signed, signed_report) = writer("m").finish_signed_part(io::sink()).unwrap();
        let (_, unsigned_report) = signed.finish_unsigned().unwrap();
        assert_eq!((signed_report, unsigned_report), (report, report));
        assert_eq!(
            fs::read(out.0.join("m")).unwrap(),
            fs::read(out.0.join("plain")).unwrap()
        );

        let signature = SignatureObject::new("x-example");
        let (mut signed, _) = writer("signed").finish_signed_part(io::sink()).unwrap();
        signed.add_signature(&signature).unwrap();
        let e = signed.finish_unsigned().unwrap_err();
        assert_eq!(e.error().kind(), ErrorKind::InvalidArgument);
        assert_eq!(
            e.to_string(),
            "the writer added a signature object, and finishes with it"
        );
        let signed = e.into_inner().unwrap();
        signed.finish().unwrap();
        let read = read_whole(&fs::read(out.0.join("signed")).unwrap()).unwrap();
        assert_eq!(read.signatures, [signature]);

        // One that was refused doesn't count.
        let mut writer = writer("refused");
        writer.set_max_signatures(0);
        let (mut signed, _) = writer.finish_signed_part(io::sink()).unwrap();
        let refused = signed.add_signature(&SignatureObject::new("x-example")).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::TooManySignatures);
        assert_eq!(signed.finish().unwrap_err().kind(), ErrorKind::Unsigned);
        assert_eq!(names_in(&out.0), ["m", "plain", "signed"]);
    }

    /// A manifest writer with a verifier adds a signature object only where
    /// the verifier judged it verified, and refuses the others, which are
    /// not added and don't count. A verifier set before the signed part
    /// takes it from finish_signed_part(), after the tee, and goes on to
    /// the writer of the signature objects. One set on that writer takes
    /// none of the signed part. A signature object that is not added again
    /// reaches no verifier. A verifier that fails ends the writer, whose
    /// finish leaves no file then, and so does one that the writer can't
    /// take, at its next call.
    #[test]
    fn manifest_writers_check_what_they_are_given_to_sign() {
        let out = TempDir::new("manifest-verifier");
        let dir = File::open(&out.0).unwrap();
        let judged_by = |mechanism: &str, data: &str| {
            let mut signature = SignatureObject::new(mechanism);
            signature.set_data(Some(data.as_bytes().to_vec()));
            signature
        };
        let writer = |name: &str| {
            let mut writer = ManifestOptions::new().create_at(&dir, Path::new(name)).unwrap();
            writer.add_object(&FileObject::new(testing::name("a"))).unwrap();
            writer
        };
        let invalid = |e: Error| assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{}", e);
        let before = writer("before").with_verifier(testing::Script::new(&["pkcs7"]));
        let mut tee = Vec::new();
        let (mut signed, _) = before.finish_signed_part(&mut tee).unwrap();
        assert_eq!(signed.verifier().signed, tee);
        for (mechanism, data) in [("pkcs7", "bad"), ("pkcs7", "declined"), ("openpgp", "good")] {
            let e = signed.add_signature(&judged_by(mechanism, data)).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotVerified, "{}", e);
        }
        let good = judged_by("pkcs7", "good");
        signed.add_signature(&good).unwrap();
        signed.add_signature(&good).unwrap();
        assert_eq!(signed.verifier().judged, ["pkcs7:bad", "pkcs7:declined", "pkcs7:good"]);
        signed.finish().unwrap();
        let read = read_whole(&fs::read(out.0.join("before")).unwrap()).unwrap();
        assert_eq!(read.signatures, std::slice::from_ref(&good));

        // Set once the signed part is written, as a second signer does: it
        // takes none of the signed part.
        let (mut signed, _) = writer("after").finish_signed_part(io::sink()).unwrap();
        signed.add_signature(&judged_by("pkcs7", "bad")).unwrap();
        let mut signed = signed.with_verifier(testing::Script::new(&["pkcs7"]));
        let e = signed.add_signature(&judged_by("pkcs7", "declined")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotVerified);
        signed.add_signature(&good).unwrap();
        assert!(signed.verifier().signed.is_empty());
        signed.finish().unwrap();

        // What it refused doesn't count.
        let refused = writer("refused").with_verifier(testing::Script::new(&["pkcs7"]));
        let (mut signed, _) = refused.finish_signed_part(io::sink()).unwrap();
        assert_eq!(
            signed.add_signature(&judged_by("pkcs7", "bad")).unwrap_err().kind(),
            ErrorKind::NotVerified
        );
        assert_eq!(signed.finish().unwrap_err().kind(), ErrorKind::Unsigned);

        // A verifier that fails ends the writer.
        let (signed, _) = writer("failed").finish_signed_part(io::sink()).unwrap();
        let mut signed = signed.with_verifier(testing::Script::new(&["pkcs7"]));
        let e = signed.add_signature(&judged_by("pkcs7", "fail")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Callback);
        let ended = signed.add_signature(&good).unwrap_err();
        assert!(
            ended.kind() == ErrorKind::Ended && ended.to_string().contains("judging"),
            "{}",
            ended
        );
        assert_eq!(signed.set_max_signatures(1).unwrap_err().kind(), ErrorKind::Ended);
        assert_eq!(signed.finish().unwrap_err().kind(), ErrorKind::Ended);
        assert_eq!(names_in(&out.0), ["after", "before"]);

        // A verifier of no mechanism, or of one that no signature object can
        // have, takes nothing: the next call fails, and ends the writer, and
        // the new file goes. That comes first, before what the call is
        // given.
        for mechanisms in [&[][..], &["pkcs7\u{fffe}"][..]] {
            let mut none = writer("none").with_verifier(testing::Script::new(mechanisms));
            invalid(none.add_object(&FileObject::new(testing::name("b"))).unwrap_err());
            let e = none.add_root(&RootObject::default()).unwrap_err();
            assert!(
                e.kind() == ErrorKind::Ended && e.to_string().contains("an earlier call failed"),
                "{}",
                e
            );
            assert_eq!(none.finish().unwrap_err().kind(), ErrorKind::Ended);
            let none = writer("none").with_verifier(testing::Script::new(mechanisms));
            invalid(none.finish_signed_part(io::sink()).unwrap_err());
            let none = writer("none").with_verifier(testing::Script::new(mechanisms));
            let e = none.add_tree(&dir, AddFlags::NONE).unwrap_err();
            assert_eq!(e.error().kind(), ErrorKind::InvalidArgument, "{}", e);
            assert!(e.into_inner().is_none());
            let (signed, _) = writer("none").finish_signed_part(io::sink()).unwrap();
            let mut signed = signed.with_verifier(testing::Script::new(mechanisms));
            invalid(signed.add_signature(&good).unwrap_err());
            assert_eq!(signed.add_signature(&good).unwrap_err().kind(), ErrorKind::Ended);
            assert_eq!(
                signed.finish_unsigned().unwrap_err().into_error().kind(),
                ErrorKind::Ended
            );
        }
        assert_eq!(names_in(&out.0), ["after", "before"]);
    }

    /// A manifest writer hands each piece of the signed part to the tee of
    /// [`ManifestWriter::finish_signed_part`] first, and then the same piece
    /// to its verifier.
    #[test]
    fn manifest_writer_tee_before_verifier() {
        let log = testing::Log::default();
        let writer = ManifestOptions::new()
            .open(Vec::new())
            .unwrap()
            .with_verifier(testing::Logging("verifier", log.clone()));
        let _ = writer.finish_signed_part(testing::Logging("tee", log.clone())).unwrap();
        testing::in_pairs(&log);
    }

    /// A step of the signed part that is larger than a record goes to the
    /// tee in pieces no larger than one: a record a few bytes short of
    /// MAX_RECORD_SIZE goes out in the same step as a small one, which the
    /// writer writes in one write. What the tee gets is the signed part all
    /// the same.
    #[test]
    fn hands_over_a_large_step_in_pieces() {
        let large = |size: usize| {
            let mut object = FileObject::new(testing::name("b"));
            object.set_size(Some(size as u64));
            let contents = crate::ContentsObject::new(crate::ContentsLocation::Literal(vec![7; size]));
            object.put_contents(vec![contents]);
            object
        };
        let record = |object: &FileObject| {
            let mut writer = testing::begun(Vec::new(), &RootObject::default()).unwrap();
            let before = writer.get_ref().len();
            writer.write_file(object).map(|()| writer.get_ref().len() - before)
        };
        let mut size = MAX_RECORD_SIZE / 4 * 3;
        while record(&large(size)).is_err() {
            size -= 3;
        }
        let b = large(size);
        assert!(record(&b).unwrap() > MAX_RECORD_SIZE - 16);
        let mut writer = ManifestOptions::new().open(Counted::default()).unwrap();
        for object in [
            FileObject::new(testing::name("a")),
            b,
            FileObject::new(testing::name("c")),
        ] {
            writer.add_object(&object).unwrap();
        }
        let mut tee = Counted::default();
        let (signed, _) = writer.finish_signed_part(&mut tee).unwrap();
        let (out, _) = signed.finish_unsigned().map_err(Error::from).unwrap();
        assert!(out.largest > MAX_RECORD_SIZE, "{}", out.largest);
        assert!(tee.largest <= MAX_RECORD_SIZE, "{}", tee.largest);
        let trailer = sequence(&[TRAILER]);
        assert!(tee.data == out.data[..out.data.len() - trailer.len()]);
    }

    /// A writer takes one walk, with adds before and after it, and lists
    /// them all. A second walk fails and hands the writer back. The walk
    /// that fails is the one add that ends the writer, see
    /// gives_its_scratch_files_back().
    #[test]
    fn walks_one_tree() {
        let tree = tree("manifest-one-tree");
        let not_a_directory = File::open("/dev/null").unwrap();
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&FileObject::new(testing::name("before"))).unwrap();
        // A top that is not a directory fails before the walk, and the
        // error hands the writer back as it was, with what was added.
        let e = writer.add_tree(not_a_directory.as_fd(), AddFlags::NONE).unwrap_err();
        assert_eq!(e.error().kind(), ErrorKind::NotDirectory);
        assert_eq!(e.to_string(), e.error().to_string());
        let (error, writer) = e.into_parts();
        assert_eq!(error.name(), Some(""));
        let writer = writer.unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        // A second walk fails before its top is looked at, here one that
        // no walk can start at, and the error hands the writer back as it
        // was.
        let e = writer.add_tree(not_a_directory.as_fd(), AddFlags::NONE).unwrap_err();
        assert_eq!(e.error().kind(), ErrorKind::InvalidArgument);
        assert_eq!(e.to_string(), "the writer walked a tree already, and takes one walk");
        let mut writer = e.into_inner().unwrap();
        writer.add_object(&FileObject::new(testing::name("zzz"))).unwrap();
        let (out, report) = writer.finish().unwrap();
        let (walked, walked_report) = ManifestOptions::new()
            .write_manifest(Vec::new(), open_path(&tree.0), AddFlags::NONE)
            .unwrap();
        let names = |manifest: &[u8]| -> Vec<String> {
            let whole = read_whole(manifest).unwrap();
            whole
                .objects
                .iter()
                .map(|object| object.name().as_str().to_owned())
                .collect()
        };
        let mut expected = names(&walked);
        expected.push("before".into());
        expected.push("zzz".into());
        expected.sort();
        assert_eq!(names(&out), expected);
        assert_eq!(report.files(), walked_report.files() + 2);
        // Into an Error, which `?` makes of it, the writer goes.
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let error = Error::from(writer.add_tree(not_a_directory.as_fd(), AddFlags::NONE).unwrap_err());
        assert_eq!(error.kind(), ErrorKind::NotDirectory);
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let error = writer
            .add_tree(not_a_directory.as_fd(), AddFlags::NONE)
            .unwrap_err()
            .into_error();
        assert_eq!(error.kind(), ErrorKind::NotDirectory);
    }

    /// The features of partitions don't apply to a tree, and nothing is made
    /// for them. The error names the first of them.
    #[test]
    fn features_of_partitions() {
        let out = TempDir::new("manifest-gpt-out");
        for feature in ManifestOptions::FOR_PARTITIONS {
            let mut options = ManifestOptions::new();
            options.features(Features::DEFAULT | feature);
            let dir = File::open(&out.0).unwrap();
            let errors = [
                options.create_at(dir, Path::new("m")).map(drop).unwrap_err(),
                options.open(Vec::new()).map(drop).unwrap_err(),
            ];
            for e in errors {
                assert_eq!(e.kind(), ErrorKind::InvalidArgument);
                assert_eq!(e.feature(), Some(feature));
            }
        }
        let mut options = ManifestOptions::new();
        options.features(Features::DEFAULT | Features::GPT_UUID | Features::GPT_LABEL);
        let e = options.open(Vec::new()).map(drop).unwrap_err();
        assert_eq!(e.feature(), Some(Features::GPT_LABEL));
        assert!(names_in(&out.0).is_empty());
    }

    /// The options start with the default features, and say what the root
    /// file object says of the manifest, which declares the code point
    /// order.
    #[test]
    fn options() {
        assert_eq!(
            format!("{:?}", ManifestOptions::default()),
            format!("{:?}", ManifestOptions::new())
        );
        let tree = tree("manifest-options");
        let (out, _) = ManifestOptions::new()
            .write_manifest(Vec::new(), open_path(&tree.0), AddFlags::NONE)
            .unwrap();
        let root = read_whole(&out).unwrap().root;
        assert_eq!(
            (root.features(), root.order()),
            (Features::DEFAULT, Some(Order::Codepoint))
        );
        let (out, _) = ManifestOptions::new()
            .features(Features::DEFAULT | Features::MTIME)
            .write_manifest(Vec::new(), open_path(&tree.0), AddFlags::NONE)
            .unwrap();
        let root: RootObject = read_whole(&out).unwrap().root;
        assert_eq!(root.features(), Features::DEFAULT | Features::MTIME);
        assert!(root.inode().mtime().is_some());
    }

    /// The report counts every name of a file, the root among the
    /// directories, and what was left out. The volume serial number of a
    /// file system that has none, which only FAT and exFAT have, is no
    /// field that was left out.
    #[test]
    fn reports() {
        let tree = tree("manifest-report");
        let dir = &tree.0;
        fs::write(dir.join("\u{1}control"), b"").unwrap();
        let old = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        File::options()
            .write(true)
            .open(dir.join("a/file"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        let mut options = ManifestOptions::new();
        options.features(Features::DEFAULT | Features::MTIME | Features::FAT_SERIAL);
        let graceful = AddFlags::GRACEFUL;
        let (_, report) = options.write_manifest(Vec::new(), open_path(dir), graceful).unwrap();
        assert_eq!(
            (report.files(), report.directories(), report.others(), report.bytes()),
            (3, 2, 1, 5 + 5 + 5)
        );
        assert_eq!((report.entries_omitted(), report.fields_omitted()), (1, 1));
        let e = options
            .write_manifest(Vec::new(), open_path(dir), AddFlags::NONE)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnwritableName);
        // The walk of a writer of a new file goes by the flags it is given
        // as well, and a walk that fails leaves no file.
        let out = TempDir::new("manifest-report-out");
        let e = options
            .create_manifest(
                File::open(&out.0).unwrap(),
                Path::new("m"),
                open_path(dir),
                AddFlags::NONE,
            )
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnwritableName);
        assert!(names_in(&out.0).is_empty());
        let in_file = options
            .create_manifest(File::open(&out.0).unwrap(), Path::new("m"), open_path(dir), graceful)
            .unwrap();
        assert_eq!(in_file, report);
        assert_eq!(names_in(&out.0), ["m"]);
    }

    /// Two different files with one name are an error, the same file twice
    /// is one, and a directory that was not added fails where the features
    /// need what it would say.
    #[test]
    fn what_finish_decides() {
        let file = FileObject::new(testing::name("x"));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&file).unwrap();
        writer.add_object(&file).unwrap();
        let (out, report) = writer.finish().unwrap();
        assert_eq!((read_whole(&out).unwrap().objects.len(), report.files()), (1, 1));
        let mut other = FileObject::new(testing::name("x"));
        other.set_size(Some(1));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&file).unwrap();
        writer.add_object(&other).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("x")));
        let mut options = ManifestOptions::new();
        options.features(Features::DEFAULT | Features::READ_ONLY);
        let mut writer = options.open(Vec::new()).unwrap();
        writer.add_object(&FileObject::new(testing::name("parent/x"))).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::MissingParent);
    }

    /// The variable that names a directory without O_TMPFILE, the one
    /// fuse-overlayfs mounts, in which the test binary runs
    /// [`created_in_the_tree`] again.
    const NO_TMPFILE_DIR: &str = "UAPI16_TEST_NO_TMPFILE_DIR";

    /// A manifest that is created in the tree it lists, on a file system
    /// without O_TMPFILE, has a name of its own until all of it is written,
    /// which the walk passes over. The test binary runs this test again in a
    /// user and mount namespace from unshare(1), on a mount of
    /// fuse-overlayfs, which has no O_TMPFILE. It is skipped where there is
    /// none.
    #[test]
    fn created_in_the_tree() {
        if let Some(dir) = std::env::var_os(NO_TMPFILE_DIR) {
            return check_created_in_the_tree(Path::new(&dir));
        }
        let tmp = TempDir::new("manifest-in-the-tree");
        let dir = &tmp.0;
        for part in ["lower/a", "upper", "work", "merged"] {
            fs::create_dir_all(dir.join(part)).unwrap();
        }
        fs::write(dir.join("lower/a/file"), b"hello").unwrap();
        fs::write(dir.join("lower/file"), b"world").unwrap();
        let works = Command::new("unshare").args(["-Urm", "true"]).output();
        if !works.is_ok_and(|output| output.status.success()) {
            eprintln!("skipping: unshare -Urm does not work here");
            return;
        }
        // The script exits with 77 where it can't mount the file system,
        // and unmounts it once the test is done, which ends fuse-overlayfs.
        let script = concat!(
            r#"d=$1; "#,
            r#"fuse-overlayfs -o "lowerdir=$d/lower,upperdir=$d/upper,workdir=$d/work" "$d/merged" || exit 77; "#,
            r#""$2" --exact manifest::tests::created_in_the_tree; status=$?; "#,
            r#"umount "$d/merged"; exit $status"#
        );
        let output = Command::new("unshare")
            .args(["-Urm", "sh", "-c", script, "sh"])
            .arg(dir)
            .arg(std::env::current_exe().unwrap())
            .env(NO_TMPFILE_DIR, dir.join("merged"))
            .output()
            .unwrap();
        if output.status.code() == Some(77) {
            eprintln!("skipping: fuse-overlayfs can't mount a file system here");
            return;
        }
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
    }

    /// The variable that names the merged directory of fuse-overlayfs in
    /// which the test binary runs [`files_with_the_inode_of_the_manifest`]
    /// again.
    const SAME_INODE_DIR: &str = "UAPI16_TEST_SAME_INODE_DIR";

    /// How many files the lower layer of that test has: more than the
    /// upper layer has inodes by the time the manifest is made there, so
    /// that one of them has the inode number the manifest gets.
    const LOWER_FILES: usize = 40;

    /// A file of the tree that has the device and the inode number of the
    /// manifest is listed, where the manifest itself is passed over. On
    /// fuse-overlayfs the files of both layers show under one device with
    /// the inode numbers they have in their layers. So with each layer on
    /// a file system of its own, a manifest that is created in the tree,
    /// which is made in the upper layer and has a name of its own there
    /// until all of it is written, gets the number of a file of the lower
    /// one.
    /// The test binary runs this test again in a user and mount namespace
    /// from unshare(1), where the two layers are a tmpfs each. It is
    /// skipped where there is no fuse-overlayfs, and where no file has the
    /// number of the manifest.
    #[test]
    fn files_with_the_inode_of_the_manifest() {
        if let Some(dir) = std::env::var_os(SAME_INODE_DIR) {
            return check_same_inode(Path::new(&dir));
        }
        let tmp = TempDir::new("manifest-same-inode");
        rerun_on_two_layers(
            &tmp.0,
            "manifest::tests::files_with_the_inode_of_the_manifest",
            SAME_INODE_DIR,
        );
    }

    /// Runs the test `test` of the test binary again in a user and mount
    /// namespace from unshare(1), on a mount of fuse-overlayfs below the
    /// directory `dir` whose two layers are a tmpfs each, with
    /// [`LOWER_FILES`] files in the lower one, and with the merged
    /// directory as the value of the variable `variable`. The test is
    /// skipped where that can't be mounted.
    fn rerun_on_two_layers(dir: &Path, test: &str, variable: &str) {
        for part in ["lower", "upper", "merged"] {
            fs::create_dir(dir.join(part)).unwrap();
        }
        let works = Command::new("unshare").args(["-Urm", "true"]).output();
        if !works.is_ok_and(|output| output.status.success()) {
            eprintln!("skipping: unshare -Urm does not work here");
            return;
        }
        // The script exits with 77 where it can't mount the file systems.
        // The files of the lower layer are made on its tmpfs, where a new
        // file system numbers them from its first inodes on.
        let script = concat!(
            r#"d=$1; mount -t tmpfs tmpfs "$d/lower" && mount -t tmpfs tmpfs "$d/upper" || exit 77; "#,
            r#"mkdir "$d/lower/files" "$d/upper/files" "$d/upper/work" || exit 77; "#,
            r#"i=0; while [ "$i" -lt "$3" ]; do echo "$i" > "$d/lower/files/f$i"; i=$((i + 1)); done; "#,
            r#"fuse-overlayfs -o "lowerdir=$d/lower/files,upperdir=$d/upper/files,workdir=$d/upper/work" "$d/merged" "#,
            r#"|| exit 77; "#,
            r#""$2" --exact "$4" --nocapture; status=$?; "#,
            r#"umount "$d/merged"; exit $status"#
        );
        let output = Command::new("unshare")
            .args(["-Urm", "sh", "-c", script, "sh"])
            .arg(dir)
            .arg(std::env::current_exe().unwrap())
            .arg(LOWER_FILES.to_string())
            .arg(test)
            .env(variable, dir.join("merged"))
            .output()
            .unwrap();
        if output.status.code() == Some(77) {
            eprintln!("skipping: fuse-overlayfs can't mount a file system here");
            return;
        }
        // What the test said where it ran again, such as that it skipped.
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Some(skipped) = stderr.lines().find(|line| line.starts_with("skipping")) {
            eprintln!("{}", skipped);
        }
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
    }

    /// The checks of [`files_with_the_inode_of_the_manifest`] in `dir`.
    fn check_same_inode(dir: &Path) {
        let report = ManifestOptions::new()
            .create_manifest(File::open(dir).unwrap(), Path::new("m"), open_path(dir), AddFlags::NONE)
            .unwrap();
        // The manifest has the inode it was made with, under its name now.
        let numbers = |name: &str| {
            let meta = fs::symlink_metadata(dir.join(name)).unwrap();
            (meta.dev(), meta.ino())
        };
        let mut files: Vec<String> = (0..LOWER_FILES).map(|i| format!("f{}", i)).collect();
        files.sort();
        let same: Vec<&String> = files.iter().filter(|name| numbers(name) == numbers("m")).collect();
        if same.is_empty() {
            eprintln!("skipping: no file of the lower layer has the inode number of the manifest here");
            return;
        }
        let names: Vec<String> = read_whole(&fs::read(dir.join("m")).unwrap())
            .unwrap()
            .objects
            .iter()
            .map(|object| object.name().to_string())
            .collect();
        assert_eq!(names, files, "{:?}", same);
        assert_eq!((report.files(), report.directories()), (LOWER_FILES as u64, 1));
    }

    /// The variable that names the merged directory of fuse-overlayfs in
    /// which the test binary runs
    /// [`own_files_with_the_inode_of_the_manifest`] again.
    const OWN_SAME_INODE_DIR: &str = "UAPI16_TEST_OWN_SAME_INODE_DIR";

    /// Two files of the manifest's own that have one device and one inode
    /// number are both passed over, and both are kept open. On
    /// fuse-overlayfs with each layer on a file system of its own, a
    /// manifest that is created in the tree gets the number of a file of
    /// the lower layer, see [`files_with_the_inode_of_the_manifest`]. Here
    /// that file is made a file of the manifest's own as well, as a scratch
    /// file with the number of the manifest would be. The walk lists
    /// neither of the two, and every other file. The test binary runs this
    /// test again as it does that one, and it is skipped where that one
    /// is.
    #[test]
    fn own_files_with_the_inode_of_the_manifest() {
        if let Some(dir) = std::env::var_os(OWN_SAME_INODE_DIR) {
            return check_own_same_inode(Path::new(&dir));
        }
        let tmp = TempDir::new("manifest-own-same-inode");
        rerun_on_two_layers(
            &tmp.0,
            "manifest::tests::own_files_with_the_inode_of_the_manifest",
            OWN_SAME_INODE_DIR,
        );
    }

    /// The checks of [`own_files_with_the_inode_of_the_manifest`] in `dir`.
    fn check_own_same_inode(dir: &Path) {
        let mut writer = ManifestOptions::new()
            .create_at(File::open(dir).unwrap(), Path::new("m"))
            .unwrap();
        // The inode the manifest is kept with, under the name it has until
        // all of it is written.
        let new_file = writer.new_file.as_ref().unwrap();
        let (inode, _) = new_file.named_file().unwrap().expect("fuse-overlayfs has no O_TMPFILE");
        let inode_of = |name: &str| {
            let status = Status::stat(open_path(&dir.join(name)).as_fd()).unwrap();
            status.identity.inode_id()
        };
        let mut files: Vec<String> = (0..LOWER_FILES).map(|i| format!("f{}", i)).collect();
        files.sort();
        let Some(same) = files.iter().position(|name| inode_of(name) == inode) else {
            eprintln!("skipping: no file of the lower layer has the inode number of the manifest here");
            return;
        };
        let same = files.remove(same);
        let other = Arc::new(File::open(dir.join(&same)).unwrap());
        writer.walker.pass_over(inode, Arc::clone(&other));
        let writer = writer.add_tree(open_path(dir), AddFlags::NONE).unwrap();
        // What the writer has of that file, next to the test.
        let held = Arc::strong_count(&other) - 1;
        let (_, report) = writer.finish().unwrap();
        let names: Vec<String> = read_whole(&fs::read(dir.join("m")).unwrap())
            .unwrap()
            .objects
            .iter()
            .map(|object| object.name().to_string())
            .collect();
        assert_eq!(names, files, "{:?}", same);
        assert_eq!((report.files(), report.directories()), (LOWER_FILES as u64 - 1, 1));
        assert_eq!(held, 1);
    }

    /// The checks of [`created_in_the_tree`] in `dir`.
    fn check_created_in_the_tree(dir: &Path) {
        let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
        let unnamed = rustix::fs::open(dir, flags, rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR);
        assert_eq!(unnamed.unwrap_err(), rustix::io::Errno::OPNOTSUPP);
        let report = ManifestOptions::new()
            .sync(true)
            .create_manifest(File::open(dir).unwrap(), Path::new("m"), open_path(dir), AddFlags::NONE)
            .unwrap();
        let names: Vec<String> = read_whole(&fs::read(dir.join("m")).unwrap())
            .unwrap()
            .objects
            .iter()
            .map(|object| object.name().to_string())
            .collect();
        assert_eq!(names, ["a", "a/file", "file"]);
        assert_eq!((report.files(), report.directories()), (2, 2));
        assert_eq!(names_in(dir), ["a", "file", "m"]);
    }

    /// The variable that tells the test binary, run again by
    /// [`no_descriptor_left`] with few descriptors, where the tree is.
    const NO_DESCRIPTORS_DIR: &str = "UAPI16_TEST_MANIFEST_NO_DESCRIPTORS_DIR";

    /// Where the process has no descriptor left, an add that opens nothing
    /// is done all the same, as that of a file object of a caller, and a
    /// walk fails with EMFILE where it first opens something, which is the
    /// directory it starts at. What fails for a reason of its own fails for
    /// it there as well: options with a feature of partitions fail with
    /// ErrorKind::InvalidArgument, whichever way the writer is made,
    /// before a descriptor is taken. The test binary runs this test again
    /// with 64 descriptors at most, and the test takes what is left of
    /// them.
    #[test]
    fn no_descriptor_left() {
        if let Some(dir) = std::env::var_os(NO_DESCRIPTORS_DIR) {
            return check_no_descriptor_left(Path::new(&dir));
        }
        let tree = tree("manifest-no-descriptors");
        let dir = &tree.0;
        let script = r#"ulimit -n 64 || exit 1; exec "$1" --exact manifest::tests::no_descriptor_left"#;
        let output = Command::new("sh")
            .args(["-c", script, "sh"])
            .arg(std::env::current_exe().unwrap())
            .env(NO_DESCRIPTORS_DIR, dir)
            .output()
            .unwrap();
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
    }

    /// The checks of [`no_descriptor_left`] in the tree `dir`.
    fn check_no_descriptor_left(dir: &Path) {
        let top = open_path(dir);
        let mut partitions = ManifestOptions::new();
        partitions.features(Features::DEFAULT | Features::GPT_LABEL);
        let mut usable = ManifestOptions::new().open(Vec::new()).unwrap();
        let mut taken = Vec::new();
        loop {
            match rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, rustix::fs::Mode::empty()) {
                Ok(fd) => taken.push(fd),
                Err(rustix::io::Errno::MFILE) => break,
                Err(e) => panic!("{}", e),
            }
        }
        usable.add_object(&FileObject::new(testing::name("given"))).unwrap();
        // The directory a walk starts at is opened for its listing.
        let no_listing = ManifestOptions::new().write_manifest(Vec::new(), &top, AddFlags::NONE);
        let refused = [
            partitions.open(Vec::new()).map(drop),
            partitions.create_at(&top, Path::new("m")).map(drop),
        ];
        drop(taken);
        let e = no_listing.unwrap_err();
        assert_eq!((errno(&e), e.name()), (Some(libc::EMFILE), Some("")), "{}", e);
        let (out, report) = usable.finish().unwrap();
        let names: Vec<String> = read_whole(&out)
            .unwrap()
            .objects
            .iter()
            .map(|object| object.name().to_string())
            .collect();
        assert_eq!(names, ["given"]);
        assert_eq!((report.directories(), report.files()), (1, 1));
        for e in refused {
            assert_eq!(e.unwrap_err().kind(), ErrorKind::InvalidArgument);
        }
    }

    /// A file object of a caller that a writer refuses is refused when it
    /// is added, and the writer is as it was: it takes the next file
    /// object, and what it writes then is what it writes without the one
    /// it refused. That holds for what its contents objects say of
    /// themselves as well: a literal that is not the data its hash is of,
    /// and a file that is the root.
    #[test]
    fn refused_file_objects() {
        let mut refused = FileObject::new(testing::name("x"));
        refused.inode_mut().set_uid(Some(65535));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let e = writer.add_object(&refused).unwrap_err();
        assert_eq!(
            (e.kind(), e.name()),
            (ErrorKind::Manifest(ManifestProblem::FieldOutOfRange), Some("x"))
        );
        let literal = crate::ContentsObject {
            original_sha256: Some(Sha256::digest(b"abc")),
            ..crate::ContentsObject::new(crate::ContentsLocation::Literal(b"xyz".to_vec()))
        };
        let contents = [(literal, ManifestProblem::Contradiction, crate::Field::Literal)];
        for (contents, problem, field) in contents {
            let mut refused = FileObject::new(testing::name("x"));
            refused.set_size(Some(3));
            refused.put_contents(vec![contents]);
            let e = writer.add_object(&refused).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.name()),
                (ErrorKind::Manifest(problem), Some(field), Some("x")),
                "{}",
                e
            );
        }
        // A name of an inode that does not have what the first name of
        // that inode has is refused as well, and the first name stays.
        let linked = |name: &str, size| {
            let mut object = FileObject::new(testing::name(name));
            object.set_inode_token(std::num::NonZeroU64::new(1));
            object.set_size(Some(size));
            object
        };
        writer.add_object(&linked("first", 1)).unwrap();
        let e = writer.add_object(&linked("other", 2)).unwrap_err();
        assert_eq!(
            (e.kind(), e.name(), e.hardlink_name()),
            (ErrorKind::HardlinkMismatch, Some("other"), Some("first"))
        );
        let added = FileObject::new(testing::name("added"));
        writer.add_object(&added).unwrap();
        let (out, _) = writer.finish().unwrap();
        let mut clean = ManifestOptions::new().open(Vec::new()).unwrap();
        clean.add_object(&linked("first", 1)).unwrap();
        clean.add_object(&added).unwrap();
        let (clean, _) = clean.finish().unwrap();
        assert_eq!(out, clean);
    }

    /// The root a caller describes is the root file object of the manifest,
    /// with the features of the options and the code point order, and the
    /// first root that is added says what the root is like. A root with a
    /// field of a feature the manifest does not record is refused when it
    /// is added, and so is one with a field or a string no manifest may
    /// have, and one whose record is too large. The writer is as it was
    /// then: what it writes is what it writes without the roots it refused.
    #[test]
    fn roots_of_a_caller() {
        let mode = |bits| {
            let mut inode = InodeAttributes::default();
            inode.set_mode(Some(crate::Mode::new(bits).unwrap()));
            inode
        };
        let labeled = |label: &str| FileSystemIdentity {
            label: Some(label.to_string()),
            ..FileSystemIdentity::default()
        };
        let unlabeled = FileSystemIdentity::default();
        let features = Features::MODE | Features::MTIME | Features::FS_LABEL;
        let mut options = ManifestOptions::new();
        options.features(features);
        let mut inode = mode(0o750);
        inode.set_mtime_nsec(Some(1_000_000_007));
        let file = FileObject::new(testing::name("x"));
        let mut writer = options.open(Vec::new()).unwrap();
        writer.add_object(&file).unwrap();
        writer.add_root(&root_with(&inode, &labeled("ESP"))).unwrap();
        writer.add_root(&root_with(&mode(0o700), &labeled("other"))).unwrap();
        let (out, report) = writer.finish().unwrap();
        let whole = read_whole(&out).unwrap();
        assert!(whole.root.inode().eq_ignore_filled_in(&inode));
        assert_eq!(whole.root.file_system(), &labeled("ESP"));
        assert_eq!(
            (whole.root.features(), whole.root.order()),
            (features, Some(Order::Codepoint))
        );
        assert_eq!((whole.objects.len(), report.files(), report.directories()), (1, 1, 1));
        // Roots that are refused: the label is recorded and the
        // modification time is not.
        options.features(Features::MODE | Features::UID | Features::FS_LABEL | Features::USER_XATTR);
        let mut owned = mode(0o755);
        owned.set_uid(Some(65535));
        let mut large = mode(0o755);
        large.set_user_xattrs(Some([("large".to_string(), vec![0; MAX_RECORD_SIZE])].into()));
        let refused = [
            (
                &inode,
                &unlabeled,
                ErrorKind::Manifest(ManifestProblem::UnlistedFeature),
                Some(crate::Field::MtimeNsec),
            ),
            (
                &owned,
                &unlabeled,
                ErrorKind::Manifest(ManifestProblem::FieldOutOfRange),
                Some(crate::Field::Uid),
            ),
            (
                &mode(0o755),
                &labeled("a\0b"),
                ErrorKind::Manifest(ManifestProblem::InvalidString),
                Some(crate::Field::FsLabel),
            ),
            (&large, &unlabeled, ErrorKind::TooLarge, None),
        ];
        let mut writer = options.open(Vec::new()).unwrap();
        for (inode, file_system, kind, field) in refused {
            let e = writer.add_root(&root_with(inode, file_system)).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.name(), e.record_number()),
                (kind, field, Some(""), None),
                "{}",
                e
            );
        }
        writer.add_root(&root_with(&mode(0o711), &labeled("ESP"))).unwrap();
        writer.add_object(&file).unwrap();
        let (out, _) = writer.finish().unwrap();
        let mut clean = options.open(Vec::new()).unwrap();
        clean.add_root(&root_with(&mode(0o711), &labeled("ESP"))).unwrap();
        clean.add_object(&file).unwrap();
        assert_eq!(out, clean.finish().unwrap().0);
        assert_eq!(read_whole(&out).unwrap().root.inode().mode(), mode(0o711).mode());
        // A root whose record is as large as a record may be is taken, and
        // one byte more is refused when it is added: the record that is
        // checked is the one the manifest gets, with the features of the
        // options and the code point order.
        let sized = |value: usize| {
            let mut inode = mode(0o755);
            inode.set_user_xattrs(Some([("large".to_string(), vec![b'a'; value])].into()));
            inode
        };
        let root_record = |out: &[u8]| out.iter().position(|&byte| byte == crate::RECORD_END).unwrap() + 1;
        let mut writer = options.open(Vec::new()).unwrap();
        writer.add_root(&root_with(&sized(1), &unlabeled)).unwrap();
        let fits = MAX_RECORD_SIZE - (root_record(&writer.finish().unwrap().0) - 1);
        let mut writer = options.open(Vec::new()).unwrap();
        let e = writer.add_root(&root_with(&sized(fits + 1), &unlabeled)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooLarge);
        writer.add_root(&root_with(&sized(fits), &unlabeled)).unwrap();
        assert_eq!(root_record(&writer.finish().unwrap().0), MAX_RECORD_SIZE);
    }

    /// The window of the root a caller adds is that of the manifest. The
    /// first root that is added says what the root is like, and the window
    /// comes from the root that has one, as a walk reads none: a root with
    /// a window that is added after the walk leaves what the walk read of
    /// the root as it is. A directory gets its window the same way. A
    /// directory, the root included, that is added with two different
    /// windows is two different directories. A root with features the
    /// options do not give, or with a GPT disk UUID, is refused when it is
    /// added, and so is a window no manifest may have.
    #[test]
    fn windows_of_roots_and_directories() {
        let tree = tree("manifest-windows");
        let until = |usec| {
            let mut window = ValidityWindow::default();
            window.set_valid_until_usec(Some(usec));
            window
        };
        let expiring = |usec| {
            let mut root = RootObject::default();
            root.set_validity_window(until(usec));
            root
        };
        let directory = |name, usec| {
            let mut object = FileObject::new(testing::name(name));
            object.set_inode_type(InodeType::Directory);
            object.set_validity_window(until(usec));
            object
        };
        // The root and the directory "a" of a manifest.
        let root_and_a = |manifest: &[u8]| {
            let whole = read_whole(manifest).unwrap();
            let a = whole.objects.into_iter().find(|object| object.name().as_str() == "a");
            (whole.root, a.unwrap())
        };
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        let (walked_root, walked_a) = root_and_a(&writer.finish().unwrap().0);
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let mut writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        writer.add_root(&expiring(2000)).unwrap();
        writer.add_object(&directory("a", 1000)).unwrap();
        let (root, a) = root_and_a(&writer.finish().unwrap().0);
        assert!(root.inode().eq_ignore_filled_in(walked_root.inode()));
        assert_eq!(root.validity_window(), until(2000));
        let mut expected = walked_a;
        expected.set_validity_window(until(1000));
        assert_eq!(a, expected);
        // Before the walk, the root of the caller says what the root is
        // like, with its window.
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_root(&expiring(2000)).unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        let (root, _) = root_and_a(&writer.finish().unwrap().0);
        assert!(root.inode().eq_ignore_filled_in(&InodeAttributes::default()));
        assert_eq!(root.validity_window(), until(2000));
        // One window twice is one, and two different ones are two
        // different directories.
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_root(&expiring(2000)).unwrap();
        writer.add_root(&expiring(2000)).unwrap();
        writer.add_root(&RootObject::default()).unwrap();
        writer.add_object(&directory("a", 1000)).unwrap();
        writer.add_object(&directory("a", 1000)).unwrap();
        let (root, a) = root_and_a(&writer.finish().unwrap().0);
        assert_eq!(
            (root.validity_window(), a.validity_window()),
            (until(2000), until(1000))
        );
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_root(&expiring(2000)).unwrap();
        writer.add_root(&expiring(3000)).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("")));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&directory("a", 1000)).unwrap();
        writer.add_object(&directory("a", 3000)).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("a")));
        // Features the options do not give, a GPT disk UUID and a window
        // no manifest may have are refused, and the writer is as it was.
        let mut refused = [RootObject::default(), RootObject::default()];
        refused[0].set_features(Features::DEFAULT | Features::MTIME);
        refused[1].set_gpt_disk_uuid(Some(crate::Uuid::new([1; 16])));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let fields = [crate::Field::Features, crate::Field::GptDiskUuid];
        for (root, field) in refused.iter().zip(fields) {
            let e = writer.add_root(root).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.name(), e.record_number()),
                (
                    ErrorKind::Manifest(ManifestProblem::FieldNotPermitted),
                    Some(field),
                    Some(""),
                    None
                ),
                "{}",
                e
            );
        }
        let e = writer.add_root(&expiring(u64::MAX)).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::FieldOutOfRange),
                Some(crate::Field::ValidUntilUsec)
            ),
            "{}",
            e
        );
        let (out, _) = writer.finish().unwrap();
        assert_eq!(
            read_whole(&out).unwrap().root.validity_window(),
            ValidityWindow::default()
        );
    }

    /// The manifest records the features of the options and declares the
    /// code point order. A root that lists those features, or none, which
    /// is the default ones, is taken whatever order it declares, and so is
    /// the root a reader read of such a manifest. A root with other
    /// features is refused, also one with fewer, and the writer is as it
    /// was.
    #[test]
    fn features_and_orders_of_roots() {
        let features = Features::DEFAULT | Features::MTIME;
        let mut options = ManifestOptions::new();
        options.features(features);
        let mut mtime = InodeAttributes::default();
        mtime.set_mtime_nsec(Some(1));
        let written = |root: &RootObject| {
            let mut writer = options.open(Vec::new()).unwrap();
            writer.add_root(root).unwrap();
            writer.finish().unwrap().0
        };
        let expected = written(&root_with(&mtime, &FileSystemIdentity::default()));
        let read = read_whole(&expected).unwrap().root;
        assert_eq!((read.features(), read.order()), (features, Some(Order::Codepoint)));
        assert_eq!(read.inode().mtime_nsec(), Some(1));
        assert_eq!(written(&read), expected);
        for listed in [Features::DEFAULT, features] {
            for order in [None, Some(Order::Codepoint)] {
                let mut root = read.clone();
                root.set_features(listed);
                root.set_order(order);
                assert_eq!(written(&root), expected, "{:?} {:?}", listed, order);
            }
        }
        let mut writer = options.open(Vec::new()).unwrap();
        for other in [Features::NONE, Features::MTIME, features | Features::FS_LABEL] {
            let mut root = read.clone();
            root.set_features(other);
            let e = writer.add_root(&root).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.name(), e.record_number()),
                (
                    ErrorKind::Manifest(ManifestProblem::FieldNotPermitted),
                    Some(crate::Field::Features),
                    Some(""),
                    None
                ),
                "{:?}",
                other
            );
        }
        writer.add_root(&read).unwrap();
        assert_eq!(writer.finish().unwrap().0, expected);
    }

    /// A manifest that records the UUID or the volume serial number of its
    /// file system need not have one. Without a root it is written with a
    /// plain one, a root a caller describes without them is taken as it
    /// is, and the walk of a tree leaves out the one its file system does
    /// not have. Only the walk counts what it leaves out.
    #[test]
    fn roots_without_a_uuid_or_a_serial() {
        let features = Features::DEFAULT | Features::FS_UUID | Features::FAT_SERIAL;
        let mut options = ManifestOptions::new();
        options.features(features);
        let file = FileObject::new(testing::name("x"));
        let root_of = |out: &[u8]| read_whole(out).unwrap().root;
        let mut writer = options.open(Vec::new()).unwrap();
        writer.add_object(&file).unwrap();
        let (plain, report) = writer.finish().unwrap();
        assert_eq!(
            (root_of(&plain).features(), root_of(&plain).file_system()),
            (features, &FileSystemIdentity::default())
        );
        assert_eq!(report.fields_omitted(), 0);
        let mut writer = options.open(Vec::new()).unwrap();
        writer.add_root(&RootObject::default()).unwrap();
        writer.add_object(&file).unwrap();
        let (given, report) = writer.finish().unwrap();
        assert_eq!((&given, report.fields_omitted()), (&plain, 0));
        // A root with one of the two has it.
        let with_uuid = FileSystemIdentity {
            uuid: Some("1234abcd-5678-4ef0-9abc-def012345678".parse().unwrap()),
            ..FileSystemIdentity::default()
        };
        let mut writer = options.open(Vec::new()).unwrap();
        writer
            .add_root(&root_with(&InodeAttributes::default(), &with_uuid))
            .unwrap();
        assert_eq!(root_of(&writer.finish().unwrap().0).file_system(), &with_uuid);
        // The walk of a tree records what its file system has of the two,
        // and fails for neither: a file system with a UUID is no FAT, and
        // FAT has none. The one the file system does not have is not there,
        // and leaves nothing out. One the kernel doesn't tell is left out.
        let tree = tree("manifest-identity");
        let walk = |recorded| {
            let mut options = ManifestOptions::new();
            options.features(recorded);
            let (out, report) = options
                .write_manifest(Vec::new(), open_path(&tree.0), AddFlags::NONE)
                .unwrap();
            (root_of(&out), report.fields_omitted())
        };
        let (root, omitted) = walk(features);
        assert_eq!((root.features(), root.file_system().label()), (features, None));
        let (uuid, serial) = (root.file_system().uuid(), root.file_system().fat_serial());
        assert!(uuid.is_none() || serial.is_none());
        let asked = Entry::from_fd(open_path(&tree.0).as_fd())
            .unwrap()
            .reopen(None)
            .unwrap();
        let unread = asked.fs_kind().unwrap().can_have_uuid() && asked.fs_uuid().unwrap().is_none();
        assert_eq!(omitted, u64::from(unread));
        let (root, omitted) = walk(Features::DEFAULT | Features::FS_UUID);
        assert_eq!((root.file_system().uuid(), omitted), (uuid, u64::from(unread)));
        let (root, omitted) = walk(Features::DEFAULT | Features::FAT_SERIAL);
        assert_eq!((root.file_system().fat_serial(), omitted), (serial, 0));
        assert_eq!(walk(Features::DEFAULT).1, 0);
    }

    /// The variables that name the root directory of a btrfs, an ext4 and
    /// an exFAT file system for [`identities_of_file_systems`], each with
    /// the type statfs(2) gives for it, and its kind. Making one takes
    /// privileges, so the test skips those that are not set.
    const FILE_SYSTEM_DIRS: [(&str, u32, FsKind); 3] = [
        ("UAPI16_TEST_BTRFS_DIR", 0x9123_683e, FsKind::Other),
        ("UAPI16_TEST_EXT4_DIR", 0xef53, FsKind::Other),
        ("UAPI16_TEST_EXFAT_DIR", 0x2011_bab0, FsKind::ExFat),
    ];

    /// btrfs has a UUID that the kernel doesn't tell, and exFAT a volume
    /// serial number that nothing reads: the walk of a tree on one leaves
    /// it out, and counts it. ext4 tells its UUID since Linux 6.9. Neither
    /// has a volume serial number, and exFAT has no UUID, which leaves
    /// nothing out.
    #[test]
    fn identities_of_file_systems() {
        for (variable, magic, kind) in FILE_SYSTEM_DIRS {
            let Some(dir) = std::env::var_os(variable) else {
                eprintln!("skipping: {} names no directory", variable);
                continue;
            };
            let tree = Path::new(&dir);
            let file_system = rustix::fs::statfs(tree).unwrap();
            assert_eq!(crate::sys::fs_magic(file_system.f_type), magic, "{}", variable);
            let asked = Entry::from_fd(open_path(tree).as_fd()).unwrap().reopen(None).unwrap();
            assert_eq!(asked.fs_kind().unwrap(), kind, "{}", variable);
            // What the kernel tells: nothing of btrfs and exFAT, and the
            // UUID of ext4 since Linux 6.9.
            let told = asked.fs_uuid().unwrap();
            let uuid = match told {
                Some(FsUuid::Uuid(uuid)) if kind.can_have_uuid() => Some(uuid),
                _ => None,
            };
            let serial = if kind == FsKind::ExFat {
                asked.fat_serial().unwrap()
            } else {
                None
            };
            let left_out = u64::from(kind.can_have_uuid() && told.is_none())
                + u64::from(kind == FsKind::ExFat && serial.is_none());
            let mut options = ManifestOptions::new();
            options.features(Features::DEFAULT | Features::FS_UUID | Features::FAT_SERIAL);
            let (out, report) = options
                .write_manifest(Vec::new(), open_path(tree), AddFlags::NONE)
                .unwrap();
            let root: RootObject = read_whole(&out).unwrap().root;
            assert_eq!(
                (
                    root.file_system().uuid(),
                    root.file_system().fat_serial(),
                    report.fields_omitted()
                ),
                (uuid, serial, left_out),
                "{}",
                variable
            );
            // Of the volume serial number alone nothing is left out but on
            // exFAT.
            options.features(Features::DEFAULT | Features::FAT_SERIAL);
            let (_, report) = options
                .write_manifest(Vec::new(), open_path(tree), AddFlags::NONE)
                .unwrap();
            assert_eq!(
                report.fields_omitted(),
                u64::from(kind == FsKind::ExFat && serial.is_none()),
                "{}",
                variable
            );
            // Where only what the file systems provide is recorded, one that
            // the kernel doesn't tell drops its feature instead, and nothing
            // counts as left out. One the file system has none of stays
            // declared, as that it has none is an answer.
            let asked = Features::DEFAULT | Features::FS_UUID | Features::FAT_SERIAL;
            options.features(asked);
            let only_available = AddFlags::ONLY_AVAILABLE_FEATURES;
            let (out, report) = options
                .write_manifest(Vec::new(), open_path(tree), only_available)
                .unwrap();
            let root: RootObject = read_whole(&out).unwrap().root;
            let unknown = [
                (kind.can_have_uuid() && told.is_none(), Features::FS_UUID),
                (kind == FsKind::ExFat && serial.is_none(), Features::FAT_SERIAL),
            ];
            let dropped = unknown
                .into_iter()
                .filter(|&(gone, _)| gone)
                .fold(Features::NONE, |dropped, (_, feature)| dropped | feature);
            assert_eq!(
                (report.features_dropped(), report.fields_omitted(), root.features()),
                (dropped, 0, asked.without(dropped)),
                "{}",
                variable
            );
            assert_eq!(
                (root.file_system().uuid(), root.file_system().fat_serial()),
                (uuid, serial),
                "{}",
                variable
            );
        }
    }

    /// The variable that tells the test binary, run again inside the
    /// namespaces of [`trees_without_a_uuid_or_a_serial`], where the
    /// directory with the mount is.
    const RAMFS_DIR: &str = "UAPI16_TEST_MANIFEST_RAMFS_DIR";

    /// The walk of a tree whose file system has neither a UUID nor a volume
    /// serial number writes neither, and the report counts neither as left
    /// out. A ramfs is such a file system. It does not answer
    /// FS_IOC_GETFSUUID, as one with a UUID that it doesn't tell doesn't
    /// either, and statfs(2) tells the two apart. Mounting one takes a user
    /// and a mount namespace, which unshare(1) makes, and the test binary
    /// runs this test again inside them. It is skipped where the kernel
    /// gives a ramfs a UUID, which the mount is asked for first.
    #[test]
    fn trees_without_a_uuid_or_a_serial() {
        if let Some(dir) = std::env::var_os(RAMFS_DIR) {
            let tree = Path::new(&dir).join("mount");
            // The mount is asked as a walk asks the root of a tree.
            let asked = Entry::from_fd(open_path(&tree).as_fd()).unwrap().reopen(None).unwrap();
            if matches!(asked.fs_uuid().unwrap(), Some(FsUuid::Uuid(_))) {
                eprintln!("skipping: a ramfs has a UUID here");
                return;
            }
            fs::write(tree.join("file"), b"hello").unwrap();
            for features in [
                Features::FS_UUID,
                Features::FAT_SERIAL,
                Features::FS_UUID | Features::FAT_SERIAL,
                Features::NONE,
            ] {
                let mut options = ManifestOptions::new();
                options.features(features);
                let (out, report) = options
                    .write_manifest(Vec::new(), open_path(&tree), AddFlags::NONE)
                    .unwrap();
                let root: RootObject = read_whole(&out).unwrap().root;
                assert_eq!(
                    (root.file_system(), report.fields_omitted(), report.files()),
                    (&FileSystemIdentity::default(), 0, 1),
                    "{:?}",
                    features
                );
                // That it has neither is an answer, which drops nothing
                // where only what the file system provides is recorded.
                let only_available = AddFlags::ONLY_AVAILABLE_FEATURES;
                let (out, report) = options
                    .write_manifest(Vec::new(), open_path(&tree), only_available)
                    .unwrap();
                let root: RootObject = read_whole(&out).unwrap().root;
                assert_eq!(
                    (report.features_dropped(), root.features(), root.file_system()),
                    (Features::NONE, features, &FileSystemIdentity::default()),
                    "{:?}",
                    features
                );
            }
            return;
        }
        let tmp = TempDir::new("manifest-ramfs");
        let dir = &tmp.0;
        fs::create_dir(dir.join("mount")).unwrap();
        let works = Command::new("unshare").args(["-Urm", "true"]).output();
        if !works.is_ok_and(|output| output.status.success()) {
            eprintln!("skipping: unshare -Urm does not work here");
            return;
        }
        let script = concat!(
            r#"set -e; mount -t ramfs ramfs "$1/mount"; "#,
            r#"exec "$2" --exact manifest::tests::trees_without_a_uuid_or_a_serial --nocapture"#
        );
        let output = Command::new("unshare")
            .args(["-Urm", "sh", "-c", script, "sh"])
            .arg(dir)
            .arg(std::env::current_exe().unwrap())
            .env(RAMFS_DIR, dir)
            .output()
            .unwrap();
        // What the test said where it ran again, such as that it skipped.
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Some(skipped) = stderr.lines().find(|line| line.starts_with("skipping")) {
            eprintln!("{}", skipped);
        }
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
    }

    /// A writer shows what it writes to.
    #[test]
    fn debug() {
        let tree = tree("manifest-debug");
        let writer = ManifestOptions::new().open(Vec::<u8>::new()).unwrap();
        assert_eq!(format!("{:?}", writer), "ManifestWriter { out: [], .. }");
        let out = TempDir::new("manifest-debug-out");
        let writer = ManifestOptions::new()
            .create_at(File::open(&out.0).unwrap(), Path::new("m"))
            .unwrap();
        let shown = format!("{:?}", writer);
        assert!(shown.starts_with("ManifestWriter { out: File {"), "{}", shown);
        assert!(shown.ends_with(" }, .. }"), "{}", shown);
        drop(tree);
    }

    /// A manifest file is not synced unless asked for, and one that is
    /// comes out the same as the manifest written to a stream.
    #[test]
    fn synced_files() {
        assert!(!ManifestOptions::new().sync);
        assert!(!ManifestOptions::default().sync);
        let tree = tree("manifest-sync");
        let out = TempDir::new("manifest-sync-out");
        let (expected, _) = ManifestOptions::new()
            .write_manifest(Vec::new(), open_path(&tree.0), AddFlags::NONE)
            .unwrap();
        let mut options = ManifestOptions::new();
        options.sync(true);
        let writer = options.create_at(File::open(&out.0).unwrap(), Path::new("m")).unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        writer.finish().unwrap();
        assert_eq!(fs::read(out.0.join("m")).unwrap(), expected);
    }

    /// A finish() that fails after the call that gave the file its name
    /// leaves the manifest in the file, which keeps the name. Here the
    /// directory takes the name and can't be opened for the sync of it,
    /// since it may not be read. It is skipped where the tests may read any
    /// directory.
    #[test]
    fn keeps_the_manifest_where_the_sync_fails() {
        let tmp = TempDir::new("manifest-sync-fails");
        let dir = &tmp.0;
        let mut options = ManifestOptions::new();
        options.sync(true);
        let mut writer = options.create_at(File::open(dir).unwrap(), Path::new("m")).unwrap();
        writer.add_object(&FileObject::new(testing::name("file"))).unwrap();
        // A directory that may be written and searched, and not read.
        let locked = fs::set_permissions(dir, fs::Permissions::from_mode(0o300)).is_ok() && fs::read_dir(dir).is_err();
        let finished = writer.finish();
        let manifest = fs::read(dir.join("m"));
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        if !locked {
            eprintln!("skipping the directory that can't be synced: the tests may read any");
            return;
        }
        assert_eq!(errno(&finished.unwrap_err()), Some(libc::EACCES));
        let whole = read_whole(&manifest.unwrap()).unwrap();
        let listed: Vec<&str> = whole.objects.iter().map(|object| object.name().as_str()).collect();
        assert_eq!((listed, names_in(dir)), (vec!["file"], vec!["m".to_string()]));
    }

    /// The variable that names a directory of a FAT file system, as for
    /// the tests of the optional features.
    const FAT_DIR: &str = "UAPI16_TEST_FAT_DIR";

    /// File objects of a caller that take more room than the 32 MiB the
    /// sort keeps in memory, so that a manifest that lists them writes
    /// runs to a scratch file.
    fn large_objects() -> Vec<FileObject> {
        (0..40u8)
            .map(|i| {
                let mut object = FileObject::new(testing::name(&format!("large/{:02}", i)));
                let data = vec![i; 1 << 20];
                object.set_size(Some(data.len() as u64));
                object.put_contents(vec![crate::ContentsObject::new(crate::ContentsLocation::Literal(data))]);
                object
            })
            .collect()
    }

    /// On FAT, which has no O_TMPFILE, a new manifest file has a name of its
    /// own until all of it is written and gets its own with RENAME_NOREPLACE,
    /// and the scratch file goes to the directory for temporary files. Where
    /// that is on FAT as well, as the tests on FAT have it, it gets a name
    /// there that it loses right away. File objects that take more room than
    /// the sort keeps in memory make it write runs to it. The manifest is the
    /// one written to a stream, and nothing else is left behind. FAT has a
    /// volume serial number and no UUID, which the walk of a tree there
    /// leaves out and counts.
    #[test]
    fn on_fat() {
        let Some(dir) = std::env::var_os(FAT_DIR) else {
            eprintln!("skipping: {} names no directory of a FAT file system", FAT_DIR);
            return;
        };
        fn fill<W: Write + fmt::Debug>(
            writer: ManifestWriter<W>,
            tree: &Path,
            large: &[FileObject],
        ) -> ManifestWriter<W> {
            let mut writer = writer.add_tree(open_path(tree), AddFlags::NONE).unwrap();
            for object in large {
                writer.add_object(object).unwrap();
            }
            writer
        }
        let fat = Path::new(&dir).join("manifest-on-fat");
        let _ = fs::remove_dir_all(&fat);
        let tree = fat.join("tree");
        fs::create_dir_all(tree.join("a")).unwrap();
        fs::write(tree.join("a/file"), b"hello").unwrap();
        fs::write(tree.join("file"), b"world").unwrap();
        let large = large_objects();
        let mut options = ManifestOptions::new();
        options.sync(true);
        let writer = options.create_at(File::open(&fat).unwrap(), Path::new("m")).unwrap();
        fill(writer, &tree, &large).finish().unwrap();
        let writer = options.open(Vec::new()).unwrap();
        let (streamed, report) = fill(writer, &tree, &large).finish().unwrap();
        assert_eq!((report.files(), report.directories()), (42, 3));
        assert_eq!(fs::read(fat.join("m")).unwrap(), streamed);
        assert_eq!(names_in(&fat), ["m", "tree"]);
        let scratch = std::env::temp_dir();
        assert!(names_in(&scratch).iter().all(|name| !name.starts_with(".uapi16-")));
        for features in [
            Features::FS_UUID,
            Features::FS_UUID | Features::FAT_SERIAL,
            Features::FAT_SERIAL,
        ] {
            let mut options = ManifestOptions::new();
            options.features(Features::DEFAULT | features);
            let (out, report) = options
                .write_manifest(Vec::new(), open_path(&tree), AddFlags::NONE)
                .unwrap();
            let root: RootObject = read_whole(&out).unwrap().root;
            let identity = root.file_system();
            assert_eq!(
                (
                    identity.uuid(),
                    identity.fat_serial().is_some(),
                    report.fields_omitted()
                ),
                (None, features.contains(Features::FAT_SERIAL), 0),
                "{:?}",
                features
            );
        }
        // Where only what the file system provides is recorded, FAT keeps
        // its DOS attributes and its volume serial number. That it has no
        // UUID is an answer, which keeps the feature declared, and its label
        // goes where it can't tell it.
        let asked = Entry::from_fd(open_path(&tree).as_fd()).unwrap().reopen(None).unwrap();
        let labelled = matches!(
            asked.fs_label().unwrap(),
            Some(crate::sys::FsLabel::Label(_) | crate::sys::FsLabel::Empty)
        );
        let dos = Features::FLAG_HIDDEN | Features::FLAG_SYSTEM | Features::FLAG_ARCHIVE;
        let features = Features::DEFAULT | dos | Features::FS_UUID | Features::FAT_SERIAL | Features::FS_LABEL;
        let mut options = ManifestOptions::new();
        options.features(features);
        let only_available = AddFlags::ONLY_AVAILABLE_FEATURES;
        let (out, report) = options
            .write_manifest(Vec::new(), open_path(&tree), only_available)
            .unwrap();
        let root: RootObject = read_whole(&out).unwrap().root;
        let dropped = if labelled { Features::NONE } else { Features::FS_LABEL };
        assert_eq!((report.features_dropped(), report.fields_omitted()), (dropped, 0));
        assert_eq!(root.features(), features.without(dropped));
        assert!(root.file_system().fat_serial().is_some());
        assert_eq!(root.file_system().uuid(), None);
        fs::remove_dir_all(&fat).unwrap();
    }

    /// A manifest that is created on a file system without O_TMPFILE makes
    /// no scratch file with a name next to it. Whoever may open files there
    /// could open it while it has the name, and write into the runs of the
    /// sort, which become the signed part of the manifest. The scratch file
    /// goes to the directory for temporary files instead. File objects that
    /// take more room than the sort keeps in memory make it write runs. The
    /// test takes O_TMPFILE away from the directory of the manifest, and
    /// then from every directory, which gives the scratch file a name in the
    /// directory for temporary files, which it loses at once. The new file
    /// itself has no name until all of it is written either way, and the
    /// two manifests are one. It is skipped where the directory for
    /// temporary files can't be opened.
    #[test]
    fn no_scratch_file_with_a_name_beside_a_manifest() {
        use crate::sys::faults::{inode_of, Call, Faults};
        let temporary = Scratch::directory_for_temporary_files();
        if let Err(e) = crate::sys::ScratchFile::open_directory(&temporary) {
            eprintln!(
                "skipping: the directory for temporary files, '{}': {}",
                temporary.display(),
                e
            );
            return;
        }
        let tmp = TempDir::new("manifest-scratch-without-a-name");
        let dir = &tmp.0;
        let large = large_objects();
        let mut written = Vec::new();
        for everywhere in [false, true] {
            let faults = Faults::new();
            faults.without_tmpfile((!everywhere).then_some(dir.as_path()));
            let mut writer = ManifestOptions::new()
                .create_at(File::open(dir).unwrap(), Path::new("m"))
                .unwrap();
            // The new file, which is all the writer has open in the
            // directory before the first add.
            let new_file = OpenFile::made_in(dir);
            for object in &large {
                writer.add_object(object).unwrap();
            }
            // The scratch file was made once O_TMPFILE failed next to the
            // manifest, and not there: the new file is still all the writer
            // has open in the directory.
            assert_eq!(faults.calls(Call::Create), 2, "{}", everywhere);
            assert!(open_but(dir, &new_file).is_empty(), "{}", everywhere);
            let named = faults.named();
            assert!(named.iter().all(|(inode, _)| *inode != inode_of(dir)), "{:?}", named);
            if everywhere {
                assert_eq!(named.len(), 1, "{:?}", named);
                assert_eq!(named[0].0, inode_of(&temporary));
            }
            let (_, report) = writer.finish().unwrap();
            assert_eq!(report.files(), large.len() as u64);
            assert_eq!(names_in(dir), ["m"]);
            written.push(fs::read(dir.join("m")).unwrap());
            fs::remove_file(dir.join("m")).unwrap();
        }
        assert!(written[0] == written[1]);
    }

    /// The variable that names a directory of a file system that keeps a
    /// file that is unlinked while it is open in its directory, under a
    /// name of its own, until the file is closed: NFS does, and so does
    /// libfuse for a FUSE file system on its high-level interface that does
    /// not set hard_remove.
    const SILLY_RENAME_DIR: &str = "UAPI16_TEST_SILLY_RENAME_DIR";

    /// Whether the directory `dir` comes to hold the names `names` and no
    /// others. A file system that keeps a file that was unlinked takes a
    /// moment to remove it once it was closed.
    fn comes_to_hold(dir: &Path, names: &[&str]) -> bool {
        const TRIES: u32 = 500;
        const PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
        (0..TRIES).any(|_| {
            let there = names_in(dir) == names;
            if !there {
                std::thread::sleep(PAUSE);
            }
            there
        })
    }

    /// The variable that tells the test binary, run again by
    /// [`scratch_files_in_the_tree`], that its directory for temporary
    /// files is the one that test creates its manifest in.
    const SILLY_RENAME_RERUN: &str = "UAPI16_TEST_SILLY_RENAME_RERUN";

    /// A manifest lists none of the files it made itself. On a file system
    /// that keeps a file that was unlinked while it is open, the scratch
    /// files of a manifest whose directory for temporary files is in the tree
    /// it lists are in a directory of that tree, under the names the file
    /// system gave them, where it has no O_TMPFILE, as NFS has none. The walk
    /// passes over them, and over the manifest, which has a name of its own
    /// there until all of it is written. Nothing but the manifest is left
    /// behind. The test binary runs this test again with that directory as
    /// its directory for temporary files, where the manifest is created as
    /// well. It is skipped unless the variable names a directory of such a
    /// file system.
    #[test]
    fn scratch_files_in_the_tree() {
        let Some(dir) = std::env::var_os(SILLY_RENAME_DIR) else {
            eprintln!(
                "skipping: {} names no directory of a file system that keeps unlinked files",
                SILLY_RENAME_DIR
            );
            return;
        };
        let top = Path::new(&dir).join("manifest-scratch-in-the-tree");
        let out = top.join("out");
        if std::env::var_os(SILLY_RENAME_RERUN).is_some() {
            return check_scratch_files_in_the_tree(&top, &out);
        }
        // What an earlier run left behind: its directories, where the file
        // system removes none, see below.
        let _ = fs::remove_file(out.join("m"));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("a")).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(top.join("a/file"), b"hello").unwrap();
        // The file system is one that keeps such a file, until it is closed.
        let unlinked = File::create(out.join("unlinked")).unwrap();
        fs::remove_file(out.join("unlinked")).unwrap();
        assert_eq!(names_in(&out).len(), 1, "{:?} keeps no file that was unlinked", out);
        drop(unlinked);
        assert!(comes_to_hold(&out, &[]));
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "manifest::tests::scratch_files_in_the_tree", "--nocapture"])
            .env(SILLY_RENAME_RERUN, "1")
            .env("TMPDIR", &out)
            .output()
            .unwrap();
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
        // A FUSE file system need not be able to remove a directory, which
        // is ENOSYS then. The files go, and the directories are left behind.
        fs::remove_file(out.join("m")).unwrap();
        fs::remove_file(top.join("a/file")).unwrap();
        if let Err(e) = fs::remove_dir_all(&top) {
            assert_eq!(e.raw_os_error(), Some(libc::ENOSYS), "{}", e);
        }
    }

    /// The checks of [`scratch_files_in_the_tree`], with the manifest and
    /// the directory for temporary files in `out`, in the tree `top`.
    fn check_scratch_files_in_the_tree(top: &Path, out: &Path) {
        let mut writer = ManifestOptions::new()
            .create_at(File::open(out).unwrap(), Path::new("m"))
            .unwrap();
        for object in &large_objects() {
            writer.add_object(object).unwrap();
        }
        // The scratch file of the sort is in the directory now, under the
        // name the file system gave it, next to the manifest where that has
        // a name of its own, where the file system has no O_TMPFILE.
        let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
        match rustix::fs::open(out, flags, rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR) {
            Err(rustix::io::Errno::OPNOTSUPP) => {
                let kept = names_in(out);
                assert!(kept.iter().any(|name| !name.starts_with(".#uapi16-")), "{:?}", kept);
            }
            other => eprintln!(
                "skipping the scratch file in the tree: O_TMPFILE in {:?} gives {:?}",
                out,
                other.map(drop)
            ),
        }
        let writer = writer.add_tree(open_path(top), AddFlags::NONE).unwrap();
        let (_, report) = writer.finish().unwrap();
        let whole = read_whole(&fs::read(out.join("m")).unwrap()).unwrap();
        let listed: Vec<&str> = whole
            .objects
            .iter()
            .map(|object| object.name().as_str())
            .filter(|name| !name.starts_with("large"))
            .collect();
        assert_eq!(listed, ["a", "a/file", "out"]);
        assert_eq!((report.files(), report.directories()), (41, 4));
        assert!(comes_to_hold(out, &["m"]));
    }

    /// Two file objects of a caller that are hard links of each other, by
    /// the token `token`.
    fn linked(token: u64) -> [FileObject; 2] {
        ["a", "b"].map(|side| {
            let mut object = FileObject::new(testing::name(&format!("links/{}-{}", token, side)));
            object.set_inode_token(std::num::NonZeroU64::new(token));
            object
        })
    }

    /// The files this process has open that were made in the directory
    /// `dir`, but for the files `others`: the scratch file of a writer that
    /// makes it there, where `others` is its new file.
    fn open_but(dir: &Path, others: &[OpenFile]) -> Vec<OpenFile> {
        let mut files = OpenFile::made_in(dir);
        files.retain(|file| others.iter().all(|other| other.inode != file.inode));
        files
    }

    /// A writer has every scratch file it made open for as long as it is
    /// there. The table of the hard links keeps its pages and its names in
    /// blocks of the one scratch file of the writer, which grows as the
    /// table does. So the writer has one scratch file however large the
    /// table gets. A writer that is dropped closes it, and so does finish().
    #[test]
    fn keeps_its_scratch_files_open() {
        /// Far more hard links than move the table of the hard links to
        /// disk and make it grow there.
        const MOST: u64 = 500_000;
        /// How many hard links are added before the scratch file is looked
        /// at again.
        const BATCH: u64 = 1000;
        /// The scratch files of a writer whose table is on disk: the one
        /// that has its pages and its names.
        const FILES: usize = 1;
        let tmp = TempDir::new("manifest-kept");
        let dir = &tmp.0;
        for finish in [false, true] {
            let mut writer = ManifestOptions::new()
                .create_at(File::open(dir).unwrap(), Path::new("m"))
                .unwrap();
            // What the writer has open in the directory but for the new
            // file, which is all it has there before the first add.
            let new_file = OpenFile::made_in(dir);
            let scratch_files = || open_but(dir, &new_file);
            assert!(scratch_files().is_empty());
            // Until the scratch file holds four times what it held when it
            // first held something, and is the same file all along.
            let mut token = 0;
            let mut first: Option<(InodeId, u64)> = None;
            let files = loop {
                let files = scratch_files();
                assert!(files.len() <= FILES, "{:?}", files);
                if let Some(largest) = files.iter().max_by_key(|file| file.size).filter(|file| file.size > 0) {
                    let (inode, held) = *first.get_or_insert((largest.inode, largest.size));
                    assert_eq!(largest.inode, inode, "{:?}", files);
                    if largest.size >= 4 * held {
                        break files;
                    }
                }
                assert!(token < MOST, "{:?}", files);
                for _ in 0..BATCH {
                    token += 1;
                    for object in linked(token) {
                        writer.add_object(&object).unwrap();
                    }
                }
            };
            // The scratch file, and no other one.
            assert_eq!(files.len(), FILES, "{:?}", files);
            if finish {
                writer.finish().unwrap();
                assert!(OpenFile::made_in(dir).is_empty());
                assert!(comes_to_hold(dir, &["m"]));
                fs::remove_file(dir.join("m")).unwrap();
            } else {
                drop(writer);
                assert!(OpenFile::made_in(dir).is_empty());
                assert!(comes_to_hold(dir, &[]));
            }
        }
    }

    /// The variable that tells the test binary, run again by
    /// [`gives_its_scratch_files_back`], where the directory of the test
    /// is, which is the temporary directory of that process.
    const GIVEN_BACK_DIR: &str = "UAPI16_TEST_MANIFEST_GIVEN_BACK_DIR";

    /// How the writer of [`gives_its_scratch_files_back`] ends.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum End {
        Finished,
        StepFailed,
        NameTaken,
        WalkFailed,
        Dropped,
        /// finish_signed_part(), and then finish_unsigned().
        Signed,
        /// finish_signed_part() with a tee that fails.
        TeeFailed,
    }

    /// A tee that takes nothing, and fails with an error of the kind `0`.
    struct Refusing(io::ErrorKind);

    impl Write for Refusing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// finish() gives the scratch file of its writer back before it closes
    /// it, which empties it, also where it fails, and so do an add_tree()
    /// whose walk fails, and finish_signed_part(), before the signature
    /// objects come, and where its tee fails. A finish() that fails before
    /// the new file has its name empties it as well, and so do a walk and a
    /// tee that fail. A writer that is dropped closes its file as it is. A
    /// writer of open(), which has no new file, gives its scratch file back
    /// as one of create_at() does. It keeps it in the temporary directory,
    /// where other tests have theirs. So the test binary runs this test again
    /// in a process of its own, whose temporary directory is the directory of
    /// the test. The test has a handle of its own of the file, which keeps
    /// the file, and so sees what it is left with. A walk that fills it itself
    /// does that within add_tree(), so another thread takes the handle of its
    /// file while it walks a tree, and fails the walk then.
    #[test]
    fn gives_its_scratch_files_back() {
        /// More hard links than take the table of the hard links to disk.
        const LINKS: u64 = 20_000;
        /// The scratch files that hold something then: the one file, with
        /// the pages and the names of the table, and the runs of the sort
        /// where there are any.
        const FILES: usize = 1;
        /// The variable that names the temporary directory.
        const TMPDIR: &str = "TMPDIR";
        /// The size of a sparse file that takes a walk seconds to hash, and
        /// a minute in a build that is not optimized.
        const BRAKE: u64 = 4 << 30;
        /// How long the thread that looks at the descriptors of the process
        /// waits between two looks.
        const PAUSE: std::time::Duration = std::time::Duration::from_millis(1);
        let Some(dir) = std::env::var_os(GIVEN_BACK_DIR) else {
            let tmp = TempDir::new("manifest-given-back");
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "manifest::tests::gives_its_scratch_files_back",
                    "--nocapture",
                ])
                .env(GIVEN_BACK_DIR, &tmp.0)
                .env(TMPDIR, &tmp.0)
                .output()
                .unwrap();
            // A test binary that runs no test succeeds as well.
            let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
            assert!(output.status.success() && ran, "{:?}", output);
            return;
        };
        let dir = Path::new(&dir);
        let handle = |file: &OpenFile| {
            let descriptor = format!("/proc/self/fd/{}", file.descriptor);
            rustix::fs::open(descriptor, OFlags::PATH | OFlags::CLOEXEC, rustix::fs::Mode::empty()).unwrap()
        };
        let size = |handle: &OwnedFd| Status::stat(handle.as_fd()).unwrap().size;
        // Every end of a writer of create_at(), and two of a writer of
        // open(), which give back where there is no new file: a finish()
        // that returns, and a walk that fails.
        for case @ (created, end) in [
            (true, End::Finished),
            (true, End::StepFailed),
            (true, End::NameTaken),
            (true, End::WalkFailed),
            (true, End::Dropped),
            (true, End::Signed),
            (true, End::TeeFailed),
            (false, End::Finished),
            (false, End::WalkFailed),
            (false, End::Signed),
        ] {
            let options = ManifestOptions::new();
            let mut writer = if created {
                options.create_at(File::open(dir).unwrap(), Path::new("m")).unwrap()
            } else {
                // What it writes is not looked at.
                options.open(File::create("/dev/null").unwrap()).unwrap()
            };
            // The new file, which is all a writer has open in the directory
            // before the first add: a writer of open() has nothing there.
            let new_file = OpenFile::made_in(dir);
            assert_eq!(new_file.is_empty(), !created);
            for object in (1..=LINKS).flat_map(linked) {
                writer.add_object(&object).unwrap();
            }
            // One of them has runs of the sort in the scratch file as well.
            // That takes file objects of more than 32 MiB, and a while.
            let runs = created && end == End::WalkFailed;
            if runs {
                for object in &large_objects() {
                    writer.add_object(object).unwrap();
                }
            }
            let held: Vec<OwnedFd> = open_but(dir, &new_file).iter().map(handle).collect();
            let manifest = new_file.first().map(handle);
            let sizes = || -> Vec<u64> { held.iter().map(size).collect() };
            let before = sizes();
            let with_data = before.iter().filter(|&&size| size > 0).count();
            assert_eq!(with_data, FILES, "{:?}", before);
            match end {
                End::Finished => drop(writer.finish().unwrap()),
                End::StepFailed => {
                    // Two files with one name, which the last step of the
                    // manifest comes to, once most of it is written.
                    for size in [1, 2] {
                        let mut object = FileObject::new(testing::name("twice"));
                        object.set_size(Some(size));
                        writer.add_object(&object).unwrap();
                    }
                    let e = writer.finish().unwrap_err();
                    assert_eq!(e.kind(), ErrorKind::Duplicate);
                    assert_eq!(manifest.as_ref().map(size), Some(0));
                }
                End::NameTaken => {
                    // Something else has the name by now. So finish()
                    // writes the manifest and fails where the file is to
                    // get the name.
                    fs::write(dir.join("m"), b"").unwrap();
                    assert_eq!(exists(&writer.finish().unwrap_err()), Some(libc::EEXIST));
                    assert_eq!(manifest.as_ref().map(size), Some(0));
                }
                End::WalkFailed => {
                    // What is no directory is no tree to walk: nothing is
                    // walked, and the writer comes back with its files as
                    // they are.
                    let top = File::open("/dev/null").unwrap();
                    let e = writer.add_tree(top.as_fd(), AddFlags::NONE).unwrap_err();
                    assert_eq!(e.error().kind(), ErrorKind::NotDirectory);
                    let writer = e.into_inner().unwrap();
                    assert_eq!(sizes(), before);
                    // A walk that begins and fails, at a name that a
                    // manifest can't hold, ends the writer.
                    let unwritable = dir.join("unwritable");
                    fs::create_dir_all(&unwritable).unwrap();
                    File::create(unwritable.join("a\u{1}b")).unwrap();
                    let top = File::open(&unwritable).unwrap();
                    let e = writer.add_tree(top.as_fd(), AddFlags::NONE).unwrap_err();
                    assert_eq!(e.error().kind(), ErrorKind::UnwritableName);
                    assert!(e.into_inner().is_none());
                    assert!(manifest.as_ref().is_none_or(|manifest| size(manifest) == 0));
                }
                End::Dropped => drop(writer),
                End::Signed => {
                    let (signed, _) = writer.finish_signed_part(io::sink()).unwrap();
                    assert!(sizes().iter().all(|&size| size == 0), "{:?}: {:?}", case, sizes());
                    // The new file has the signed part, and gets the rest.
                    assert!(manifest.as_ref().is_none_or(|manifest| size(manifest) > 0));
                    drop(signed.finish_unsigned().unwrap());
                    assert!(manifest.as_ref().is_none_or(|manifest| size(manifest) > 0));
                }
                End::TeeFailed => {
                    let e = writer.finish_signed_part(Refusing(io::ErrorKind::Other)).unwrap_err();
                    assert_eq!(e.kind(), ErrorKind::Callback);
                    assert_eq!(manifest.as_ref().map(size), Some(0));
                }
            }
            if end == End::Dropped {
                assert_eq!(sizes(), before);
            } else {
                assert!(sizes().iter().all(|&size| size == 0), "{:?}: {:?}", case, sizes());
            }
            let _ = fs::remove_file(dir.join("m"));
        }
        // A walk that fills the scratch file itself does that within
        // add_tree(), so another thread takes the handles while it walks a
        // tree. The tree has two directories. The one readdir() gives first
        // has the files with two names, which take the table to disk, and
        // the other one a sparse file that takes long to hash. So the
        // scratch file holds something from then on, and the walk can't be
        // over before the thread looked at the descriptors once. It takes
        // its handles and only then fails the walk: with a file it puts
        // into the tree, for a walk that is still at the files with two
        // names and comes back to the top, and by cutting the sparse file
        // off, for one that hashes it.
        let top = dir.join("tree/top");
        for half in ["a", "b"] {
            fs::create_dir_all(top.join(half)).unwrap();
        }
        let halves: Vec<_> = fs::read_dir(&top).unwrap().map(|half| half.unwrap().path()).collect();
        let (links, brake) = (&halves[0], halves[1].join("brake"));
        // The sparse file is made before the links: FAT takes neither, and
        // this is skipped there.
        if let Err(e) = File::create(&brake).unwrap().set_len(BRAKE) {
            eprintln!(
                "skipping the walk of add_tree(): the temporary directory takes no file of that size: {}",
                e
            );
            return;
        }
        for number in 0..LINKS {
            let name = links.join(number.to_string());
            fs::write(&name, b"").unwrap();
            fs::hard_link(&name, name.with_extension("b")).unwrap();
        }
        let over = std::sync::atomic::AtomicBool::new(false);
        let (walked, held) = std::thread::scope(|scope| {
            let looking = scope.spawn(|| {
                while !over.load(std::sync::atomic::Ordering::Relaxed) {
                    let files = OpenFile::made_in(dir);
                    if files.iter().filter(|file| file.size > 0).count() >= FILES {
                        let held: Vec<OwnedFd> = files.iter().map(handle).collect();
                        File::create(top.join("late")).unwrap();
                        File::create(&brake).unwrap();
                        return Some(held);
                    }
                    std::thread::sleep(PAUSE);
                }
                None
            });
            let (into, tree) = (File::open(dir).unwrap(), File::open(&top).unwrap());
            let writer = ManifestOptions::new().create_at(into, Path::new("m")).unwrap();
            let walked = writer.add_tree(tree, AddFlags::NONE).map(drop);
            over.store(true, std::sync::atomic::Ordering::Relaxed);
            (walked, looking.join().unwrap())
        });
        assert_eq!(walked.unwrap_err().error().kind(), ErrorKind::Changed);
        // The new file and the scratch file, each as the walk left it.
        let held = held.expect("the scratch file of the walk never held anything");
        let left: Vec<u64> = held.iter().map(size).collect();
        assert!(left.len() > FILES && left.iter().all(|&size| size == 0), "{:?}", left);
    }

    /// A writer can go to another thread, and be shared between threads,
    /// where what it writes to and its verifier can, and so can the
    /// options, the report and the errors.
    #[test]
    fn send_and_sync() {
        fn send_sync<T: Send + Sync>() {}
        fn send_sync_static<T: Send + Sync + 'static>() {}
        send_sync::<ManifestWriter<File>>();
        send_sync::<ManifestWriter<Vec<u8>, testing::Script>>();
        send_sync::<SignedManifestWriter<File>>();
        send_sync::<SignedManifestWriter<File, testing::Script>>();
        send_sync::<crate::Writer<File, File>>();
        send_sync::<crate::Writer<File, File, testing::Script>>();
        send_sync::<AddTreeError<File>>();
        send_sync::<AddTreeError<File, testing::Script>>();
        send_sync::<ManifestOptions>();
        send_sync::<ManifestReport>();
        send_sync::<AddFlags>();
        send_sync_static::<Error>();
    }

    /// The extension fields `fields`, each a name and the text of a value.
    fn extension_fields(fields: &[(&str, &str)]) -> BTreeMap<ExtensionName, ExtensionValue> {
        let field =
            |&(name, text): &(&str, &str)| (ExtensionName::new(name).unwrap(), ExtensionValue::parse(text).unwrap());
        fields.iter().map(field).collect()
    }

    /// The text of the extension field `name` of `fields`, if there is one.
    fn text_of<'a>(
        mut fields: impl Iterator<Item = (&'a ExtensionName, &'a ExtensionValue)>,
        name: &str,
    ) -> Option<&'a str> {
        fields
            .find(|(field, _)| field.as_str() == name)
            .map(|(_, value)| value.as_str())
    }

    /// The directory `name` with the extension fields `fields`.
    fn directory_with(name: &str, fields: &[(&str, &str)]) -> FileObject {
        let mut object = FileObject::new(testing::name(name));
        object.set_inode_type(InodeType::Directory);
        object.set_extensions(extension_fields(fields));
        object
    }

    /// The root with the extension fields `fields`.
    fn root_with_fields(fields: &[(&str, &str)]) -> RootObject {
        let mut root = RootObject::default();
        root.set_extensions(extension_fields(fields));
        root
    }

    /// The manifest of the roots `roots` and the file objects `objects`,
    /// added in this order.
    fn written(roots: &[RootObject], objects: &[FileObject]) -> Result<Vec<u8>, Error> {
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        for root in roots {
            writer.add_root(root).unwrap();
        }
        for object in objects {
            writer.add_object(object).unwrap();
        }
        writer.finish().map(|(out, _)| out)
    }

    /// The extension fields of what a caller adds go into the manifest:
    /// those of the root, of a file object and of its contents objects,
    /// which the sort carries, each value as it was written. A directory,
    /// the root among them, gets them from the add that has some, as it gets
    /// its window, and a directory added with two different sets of them is
    /// two different directories. Two adds whose extension fields are
    /// equivalent are one, and the text of the first one goes out. The names
    /// of one inode can have different ones.
    #[test]
    fn extension_fields_of_adds() {
        let one = [("xA", r#"{"a":1,"b":2}"#)];
        let other = [("xA", r#"{ "b" : 2, "a" : 1.0 }"#)];
        let different = [("xA", r#"{"a":2}"#)];
        let mut file = FileObject::new(testing::name("d/f"));
        let nested = r#"{"z":1.0,"a":{"n":null},"e":"\u00e9\/"}"#;
        file.set_extensions(extension_fields(&[("xF", "[null]"), ("xE", "0.10"), ("xG", nested)]));
        let mut contents = crate::ContentsObject::default();
        contents.set_extensions(extension_fields(&[("xC", r#""c""#)]));
        file.add_contents_object(contents);
        let out = written(&[root_with_fields(&one)], &[directory_with("d", &[]), file]).unwrap();
        let whole = read_whole(&out).unwrap();
        assert_eq!(text_of(whole.root.extensions(), "xA"), Some(one[0].1));
        let texts: Vec<&str> = whole.objects[1].extensions().map(|(_, value)| value.as_str()).collect();
        assert_eq!(texts, ["0.10", "[null]", nested]);
        assert_eq!(
            text_of(whole.objects[1].contents()[0].extensions(), "xC"),
            Some(r#""c""#)
        );
        // The root and a directory added twice, with equivalent fields or
        // with fields in one add only.
        let none: [(&str, &str); 0] = [];
        for (first, second, text) in [
            (&one[..], &other[..], one[0].1),
            (&other[..], &one[..], r#"{"b":2,"a":1.0}"#),
            (&none[..], &one[..], one[0].1),
            (&one[..], &none[..], one[0].1),
        ] {
            let roots = [root_with_fields(first), root_with_fields(second)];
            let objects = [directory_with("d", first), directory_with("d", second)];
            let whole = read_whole(&written(&roots, &objects).unwrap()).unwrap();
            assert_eq!(text_of(whole.root.extensions(), "xA"), Some(text));
            assert_eq!(text_of(whole.objects[0].extensions(), "xA"), Some(text));
        }
        let e = written(&[root_with_fields(&one), root_with_fields(&different)], &[]).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("")));
        assert!(
            e.to_string()
                .ends_with("was added twice, with two different sets of extension fields"),
            "{}",
            e
        );
        let e = written(&[], &[directory_with("d", &one), directory_with("d", &different)]).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("d")));
        // A file object of a caller added twice.
        let file_with = |fields: &[(&str, &str)]| {
            let mut object = FileObject::new(testing::name("f"));
            object.set_extensions(extension_fields(fields));
            object
        };
        let out = written(&[], &[file_with(&other), file_with(&one)]).unwrap();
        let whole = read_whole(&out).unwrap();
        assert_eq!(text_of(whole.objects[0].extensions(), "xA"), Some(r#"{"b":2,"a":1.0}"#));
        let e = written(&[], &[file_with(&one), file_with(&different)]).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("f")));
        // Two names of one inode.
        let [mut a, mut b] = linked(7);
        a.set_extensions(extension_fields(&one));
        b.set_extensions(extension_fields(&different));
        let whole = read_whole(&written(&[], &[directory_with("links", &[]), a, b]).unwrap()).unwrap();
        assert_eq!(text_of(whole.objects[1].extensions(), "xA"), Some(one[0].1));
        assert_eq!(text_of(whole.objects[2].extensions(), "xA"), Some(different[0].1));
        assert_eq!(whole.objects[1].inode_token(), whole.objects[2].inode_token());
        // Extension fields count toward the size of the record, which an
        // add refuses where it is too large, as it is with the largest
        // value there is, of MAX_RECORD_SIZE bytes.
        let large = format!(r#""{}""#, "a".repeat(MAX_RECORD_SIZE - 2));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let e = writer.add_object(&file_with(&[("xA", &large)])).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::TooLarge, Some("f")));
        let e = writer.add_root(&root_with_fields(&[("xA", &large)])).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::TooLarge, Some("")));
    }

    /// A walk gives no file extension fields. A caller gives them to a
    /// directory of a tree, the root among them, by adding it with them,
    /// before the walk or after it. As for its window, the first add says
    /// what the directory is like. A file object of a caller with them at
    /// the name of a file of the tree that is not a directory is a second
    /// file of that name.
    #[test]
    fn extension_fields_of_walked_directories() {
        let tree = tree("manifest-extensions");
        let fields = [("xA", "[1]")];
        let (root, a) = (root_with_fields(&fields), directory_with("a", &fields));
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let walked = read_whole(
            &writer
                .add_tree(open_path(&tree.0), AddFlags::NONE)
                .unwrap()
                .finish()
                .unwrap()
                .0,
        );
        let walked = walked.unwrap();
        let walked_a = walked
            .objects
            .iter()
            .find(|object| object.name().as_str() == "a")
            .unwrap();
        for before in [true, false] {
            let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
            if before {
                writer.add_root(&root).unwrap();
                writer.add_object(&a).unwrap();
            }
            let mut writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
            if !before {
                writer.add_root(&root).unwrap();
                writer.add_object(&a).unwrap();
            }
            let whole = read_whole(&writer.finish().unwrap().0).unwrap();
            let read_a = whole
                .objects
                .iter()
                .find(|object| object.name().as_str() == "a")
                .unwrap();
            assert_eq!(text_of(whole.root.extensions(), "xA"), Some("[1]"));
            assert_eq!(text_of(read_a.extensions(), "xA"), Some("[1]"));
            if before {
                assert!(whole.root.inode().eq_ignore_filled_in(&InodeAttributes::default()));
                assert_eq!(read_a.inode().mode(), None);
            } else {
                assert!(whole.root.inode().eq_ignore_filled_in(walked.root.inode()));
                let mut expected = walked_a.clone();
                expected.set_extensions(extension_fields(&fields));
                assert_eq!(*read_a, expected);
            }
        }
        let mut file = FileObject::new(testing::name("a/file"));
        file.set_extensions(extension_fields(&fields));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&file).unwrap();
        let writer = writer.add_tree(open_path(&tree.0), AddFlags::NONE).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::Duplicate, Some("a/file")));
    }

    /// A signature object is added once: two that differ in their extension
    /// fields alone are two, and of two whose extension fields are
    /// equivalent, the first one stays.
    #[test]
    fn signatures_with_extension_fields() {
        let signature = |fields: &[(&str, &str)]| {
            let mut signature = SignatureObject::new("pkcs7");
            signature.set_extensions(extension_fields(fields));
            signature
        };
        let writer = ManifestOptions::new().open(Vec::new()).unwrap();
        let (mut writer, _) = writer.finish_signed_part(io::sink()).unwrap();
        for fields in [
            &[("xA", "1.0")][..],
            &[("xA", "1")],
            &[("xA", "2")],
            &[],
            &[("xA", "10e-1")],
        ] {
            writer.add_signature(&signature(fields)).unwrap();
        }
        let whole = read_whole(&writer.finish().unwrap().0).unwrap();
        let texts: Vec<Option<&str>> = whole.signatures.iter().map(|s| text_of(s.extensions(), "xA")).collect();
        assert_eq!(texts, [Some("1.0"), Some("2"), None]);
    }

    /// What quarry hands over comes back byte for byte from the sorting
    /// writer as well. The extension fields are part of the signed part of
    /// the manifest, as every field of its records is.
    #[test]
    fn quarry_values_through_the_sort() {
        let mut object = FileObject::new(testing::name("a"));
        let fields = [("xAmutableQuarry", QUARRY[0]), ("xAmutableTufExt", QUARRY[1])];
        object.set_extensions(extension_fields(&fields));
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&object).unwrap();
        let mut signed = Vec::new();
        let (writer, _) = writer.finish_signed_part(&mut signed).unwrap();
        let (out, _) = writer.finish_unsigned().unwrap();
        let expected = format!(
            r#"{{"name":"a","xAmutableQuarry":{},"xAmutableTufExt":{}}}"#,
            QUARRY[0], QUARRY[1]
        );
        let text = String::from_utf8(signed.clone()).unwrap();
        assert!(text.contains(&expected), "{}", text);
        let mut reader = Reader::open_with_tee(&out[..], Vec::new());
        let objects: Vec<Object> = reader.by_ref().map(Result::unwrap).collect();
        assert_eq!(reader.into_parts().1, signed);
        let Object::File(read) = &objects[1] else {
            panic!("{:?}", objects[1]);
        };
        let texts: Vec<&str> = read
            .unverified()
            .extensions()
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(texts, QUARRY);
    }

    /// Two adds of a directory that each fit into a record can make one that
    /// doesn't: one with large extended attributes and no extension fields,
    /// and one with a large extension field. Both adds are taken, and
    /// finish() fails with ErrorKind::TooLarge for the record they make, for
    /// a directory as for the root.
    #[test]
    fn adds_that_merge_into_too_large_a_record() {
        let size = MAX_RECORD_SIZE / 2;
        let xattrs = Some(BTreeMap::from([("big".to_owned(), vec![b'a'; size])]));
        let value = format!("\"{}\"", "a".repeat(size + size / 2));
        let fields = [("xA", value.as_str())];
        let open = || {
            let mut options = ManifestOptions::new();
            options.features(Features::DEFAULT | Features::USER_XATTR);
            options.open(Vec::new()).unwrap()
        };

        let mut first = directory_with("d", &[]);
        first.inode_mut().set_user_xattrs(xattrs.clone());
        let mut root = RootObject::default();
        root.inode_mut().set_user_xattrs(Some(BTreeMap::new()));
        let mut writer = open();
        writer.add_root(&root).unwrap();
        writer.add_object(&first).unwrap();
        writer.add_object(&directory_with("d", &fields)).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::TooLarge, Some("d")), "{}", e);

        root.inode_mut().set_user_xattrs(xattrs);
        let mut writer = open();
        writer.add_root(&root).unwrap();
        writer.add_root(&root_with_fields(&fields)).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooLarge, Some(0)), "{}", e);
    }

    /// A record full of the shortest extension fields that a record may
    /// hold goes through the sort, though they take more room there than in
    /// the record, and comes back as it went in.
    #[test]
    fn a_record_full_of_extension_fields() {
        let object = testing::full_of_extension_fields("a");
        let out = written(&[], std::slice::from_ref(&object)).unwrap();
        // The record with its separator in front of it.
        let record = out.split(|&byte| byte == crate::RECORD_SEPARATOR).nth(2).unwrap();
        let size = 1 + record.len();
        assert!(size <= MAX_RECORD_SIZE && size > MAX_RECORD_SIZE - 16, "{}", size);
        let whole = read_whole(&out).unwrap();
        assert!(whole.objects[0].eq_ignore_filled_in(&object));
        assert_eq!(whole.objects[0].extensions().len(), object.extensions().len());
    }
}
