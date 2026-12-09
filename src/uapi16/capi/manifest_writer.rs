// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_manifest_writer, the writer of a manifest of a tree of files, and
//! its functions.

use super::*;

/// Summary: write the manifest of a tree of files
///
/// Takes the files a manifest lists, and writes the manifest once it has
/// them all. Made by uapi16_manifest_writer_create_at() and
/// uapi16_manifest_writer_open(), and freed by
/// uapi16_manifest_writer_free().
///
/// The calls come in an order: the adds, of which the walk of
/// uapi16_manifest_writer_add_tree() comes once, then
/// uapi16_manifest_writer_finish_signed_part() where the manifest is signed,
/// and uapi16_manifest_writer_add_signature() any number of times, then
/// uapi16_manifest_writer_finish(), or uapi16_manifest_writer_finish_unsigned()
/// where it is not signed after all. A call out of that order fails with
/// -EINVAL, and changes nothing. uapi16_manifest_writer_set_max_signatures()
/// comes before the finish.
///
/// The manifest lists its file objects in the code point order, and
/// declares it, whatever order the adds came in. Two equal file objects
/// under one name are listed once. A directory added twice is listed with
/// what the first add said of it. Two other files under one name, also a
/// directory and a file that is none, are UAPI16_ERROR_DUPLICATE, from
/// uapi16_manifest_writer_finish(). Two adds of a name compare the values of
/// extension fields by the equivalence of the specification, where 1 and
/// 1.0 are one value, and keep the text of the first add. They compare the
/// fields of the specification by what they hold: a hash written in either
/// case is one hash, and so is a literal or the value of an extended
/// attribute in either alphabet of Base64, which the specification calls
/// two values.
///
/// An add that fails leaves the writer as it was, as if the add had not
/// been.
pub(super) struct uapi16_manifest_writer {
    /// The writer, until uapi16_manifest_writer_finish() takes it, and
    /// what that came to after that. A walk that failed ends it, and
    /// uapi16_manifest_writer_finish_signed_part() that failed finishes it
    /// with its error.
    writer: Finishing<WriterStage, ManifestReport>,
    /// The directory the caller lent to uapi16_manifest_writer_create_at(),
    /// in which the new file gets its name. The writer shares it, and is
    /// dropped before it: it comes first.
    // Only a test reads it. It is here for its drop, which gives the
    // descriptor back to the caller once the writer is gone.
    #[allow(dead_code)]
    pub(super) directory: Option<Lent<Arc<OwnedFd>>>,
    /// What uapi16_manifest_writer_finish_signed_part() came to, once it was
    /// called, which a call that comes again returns.
    signed_part: Option<Result<ManifestReport, uapi16_error>>,
    /// The callback of the caller for the signed part, see
    /// uapi16_manifest_writer_set_signed_part_fn(), until the call that
    /// writes the signed part takes it.
    own: SignedPartFn,
    /// What every call fails with once the verifier failed and ended the
    /// writer: UAPI16_ERROR_ENDED, which says what the verifier failed with,
    /// about its record.
    failed: Option<uapi16_error>,
    pub(super) process: Process,
}

/// What a writer of a manifest of the C API writes to.
#[derive(Debug)]
pub(super) enum Output {
    /// The new file of uapi16_manifest_writer_create_at(), which gets its
    /// name when the writer finishes.
    NewFile(File),
    /// The descriptor the caller lent to uapi16_manifest_writer_open().
    Descriptor(Lent<File>),
}

impl Output {
    /// The file the manifest goes to. A `&File` writes as a `File` does.
    fn file(&self) -> &File {
        match self {
            Output::NewFile(file) => file,
            Output::Descriptor(file) => file,
        }
    }
}

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.file().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file().flush()
    }
}

/// A writer of a manifest of the C API, at the stage its calls brought it
/// to. The Rust API has the order of the calls in its types, and the C
/// API checks it here.
// Adding is more than three times the size of Signed, which clippy
// warns about. A writer of the C API has one stage at a time, and is in
// a box already, so the room Signed leaves unused costs nothing that
// matters.
#[allow(clippy::large_enum_variant)]
pub(super) enum WriterStage {
    /// It takes adds and one walk, see uapi16_manifest_writer_add_tree().
    Adding(ManifestWriter<Output, WriterOps>),
    /// Its signed part is written, see
    /// uapi16_manifest_writer_finish_signed_part(), and it takes signature
    /// objects.
    Signed(SignedManifestWriter<Output, WriterOps>),
}

impl WriterStage {
    /// [`ManifestWriter::add_object`], which comes before the signed part.
    fn add_object(&mut self, object: &FileObject) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Adding(writer) => Ok(writer.add_object(object)?),
            WriterStage::Signed(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::add_root`], which comes before the signed part.
    pub(super) fn add_root(&mut self, root: &RootObject) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Adding(writer) => Ok(writer.add_root(root)?),
            WriterStage::Signed(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::finish_signed_part`] with `callback`: the
    /// writer of [`WriterStage::Signed`] and its report.
    fn finish_signed_part(
        self,
        callback: SignedPartFn,
    ) -> Result<(SignedManifestWriter<Output, WriterOps>, ManifestReport), Error> {
        match self {
            WriterStage::Adding(writer) => writer.finish_signed_part(callback),
            WriterStage::Signed(_) => unreachable!("a writer finishes its signed part once"),
        }
    }

    /// [`SignedManifestWriter::add_signature`], which comes once the
    /// signed part is written, where ops->verify of the verifier, where the
    /// writer has one, judges the object `object` of the caller, whose
    /// signature object it is.
    fn add_signature(&mut self, object: &uapi16_signature_object) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Signed(writer) => {
                Ok(writer.add_signature_judged(&object.signature, |ops, _| ops.verdict_of(object))?)
            }
            WriterStage::Adding(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::finish`], or [`SignedManifestWriter::finish`]
    /// where the signed part is written, or where the callback `own` of the
    /// caller takes it: a writer for a signer finishes only with a signature
    /// object, which none was added before the signed part. Returns the
    /// report. What the manifest was written to is done with here: the new
    /// file is closed, and the descriptor of the caller is left open.
    fn finish(self, own: SignedPartFn) -> Result<ManifestReport, Error> {
        let finished = match self {
            WriterStage::Adding(writer) if own.is_none() => writer.finish(),
            WriterStage::Adding(writer) => writer.finish_signed_part(own)?.0.finish(),
            WriterStage::Signed(writer) => writer.finish(),
        };
        Ok(finished?.1)
    }

    /// [`WriterStage::finish`] without a signature object: the same before
    /// the signed part is written, but for the callback `own` of the
    /// caller, which takes it, and [`SignedManifestWriter::finish_unsigned`]
    /// after.
    fn finish_unsigned(self, own: SignedPartFn) -> Result<ManifestReport, Error> {
        let finished = match self {
            WriterStage::Adding(writer) if own.is_none() => writer.finish(),
            WriterStage::Adding(writer) => {
                let (signed, _) = writer.finish_signed_part(own)?;
                signed.finish_unsigned().map_err(FinishUnsignedError::into_error)
            }
            WriterStage::Signed(writer) => writer.finish_unsigned().map_err(FinishUnsignedError::into_error),
        };
        Ok(finished?.1)
    }

    /// [`ManifestWriter::abandon`] and [`SignedManifestWriter::abandon`].
    fn abandon(self) {
        match self {
            WriterStage::Adding(writer) => writer.abandon(),
            WriterStage::Signed(writer) => writer.abandon(),
        }
    }
}

impl Object for uapi16_manifest_writer {}

impl uapi16_manifest_writer {
    /// The writer of this process for `writer`, which writes to a new file
    /// in the directory `directory` that the caller lent, or to the
    /// descriptor of the caller where that is None.
    pub(super) fn new(writer: ManifestWriter<Output>, directory: Option<Lent<Arc<OwnedFd>>>) -> uapi16_manifest_writer {
        uapi16_manifest_writer {
            writer: Finishing::Open(WriterStage::Adding(writer.with_inert_verifier(WriterOps::none()))),
            directory,
            signed_part: None,
            own: SignedPartFn::none(),
            failed: None,
            process: Process::current(),
        }
    }

    /// The writer, unless it is finished: one that is takes nothing more,
    /// and one whose verifier ended it says what the verifier failed with.
    fn writer(&mut self) -> Result<&mut WriterStage, uapi16_error> {
        self.check_failed()?;
        self.writer.working()
    }

    /// Fails where the verifier ended the writer, with the error that says
    /// what it failed with.
    fn check_failed(&self) -> Result<(), uapi16_error> {
        match &self.failed {
            Some(failed) => Err(failed.clone()),
            None => Ok(()),
        }
    }

    /// What uapi16_manifest_writer_add_object() does. A call that is not
    /// valid fails for that in another process and on a writer that is
    /// finished as well.
    pub(super) fn add_object(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        if object.is_root() {
            writer.add_root(&object.to_root(None)?)
        } else {
            writer.add_object(object.as_file(None)?)
        }
    }

    /// What uapi16_manifest_writer_add_tree() does. A writer that wrote its
    /// signed part takes no walk, and one that took a walk takes no other,
    /// which the writer of the crate refuses. A `top` that no walk can start
    /// at, such as one that is not a directory, fails before the walk, and
    /// the writer comes back as it was. A walk that fails ends the writer. A
    /// flag of a later library comes after a descriptor that is none, which
    /// no library takes.
    pub(super) fn add_tree(&mut self, top: Descriptor<'_>, flags: uapi16_add_flags_t) -> Result<(), uapi16_error> {
        let top = top.borrow()?;
        let flags = AddFlags::from_bits(flags)?;
        self.process.check()?;
        let writer = match self.writer.take()? {
            WriterStage::Adding(writer) => writer,
            stage => {
                self.writer = Finishing::Open(stage);
                return Err(uapi16_error::misuse());
            }
        };
        match writer.add_tree(top, flags) {
            Ok(walked) => {
                self.writer = Finishing::Open(WriterStage::Adding(walked));
                Ok(())
            }
            Err(e) => {
                let (error, writer) = e.into_parts();
                if let Some(writer) = writer {
                    self.writer = Finishing::Open(WriterStage::Adding(writer));
                }
                Err(error.into())
            }
        }
    }

    /// What uapi16_manifest_writer_set_signed_part_fn() does, with the
    /// callback `callback`. The checks come in the order of the header: what
    /// the call is given, the process, and then the writer.
    pub(super) fn set_signed_part_fn(&mut self, callback: SignedPartFn) -> Result<(), uapi16_error> {
        if callback.is_none() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        if let WriterStage::Signed(_) = self.writer()? {
            let message = "the writer wrote its signed part, and takes a callback for it before";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()).into());
        }
        if !self.own.is_none() {
            let message = "the writer has a callback for the signed part, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()).into());
        }
        self.own = callback;
        Ok(())
    }

    /// What uapi16_manifest_writer_finish_signed_part() does, with the
    /// callback of the caller, where it has one. One that comes again
    /// returns what the first one came to. One that fails finishes the
    /// writer with its error.
    fn finish_signed_part(&mut self) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        // A writer whose verifier failed takes nothing more, also no call
        // that comes again.
        self.check_failed()?;
        if matches!(self.writer, Finishing::Ended) {
            return Err(uapi16_error::ended());
        }
        if let Some(ended) = &self.signed_part {
            return Ok(uapi16_manifest_report { report: ended.clone()? });
        }
        let callback = mem::replace(&mut self.own, SignedPartFn::none());
        match self.writer.take()?.finish_signed_part(callback) {
            Ok((writer, report)) => {
                self.writer = Finishing::Open(WriterStage::Signed(writer));
                self.signed_part = Some(Ok(report));
                Ok(uapi16_manifest_report { report })
            }
            Err(e) => {
                let e = uapi16_error::from(e);
                self.writer = Finishing::Finished(Err(e.clone()));
                self.signed_part = Some(Err(e.clone()));
                Err(e)
            }
        }
    }

    /// What uapi16_manifest_writer_add_signature() does. The verifier
    /// judges the object of the caller, which the call holds for it. A
    /// verifier that failed ends the writer, as a walk that failed does,
    /// and the new file of uapi16_manifest_writer_create_at() goes with it.
    fn add_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        self.check_failed()?;
        let writer = self.writer.working()?;
        let added = writer.add_signature(signature);
        if let WriterStage::Signed(signed) = writer {
            if let Err(e) = signed.check_ended() {
                self.failed = Some(e.into());
                self.writer = Finishing::Ended;
            }
        }
        added
    }

    /// What uapi16_manifest_writer_set_verifier() does, with the copies of
    /// what it is given, as uapi16_writer_set_verifier() has them. Before
    /// the signed part is written, the verifier takes it there where it has
    /// a callback for it, and after, it takes none.
    pub(super) fn set_verifier(
        &mut self,
        mechanisms: Vec<String>,
        signed_part: SignedPartFn,
        verify: VerifyFn,
        later: bool,
    ) -> Result<(), uapi16_error> {
        let mechanisms = Gate::checked_mechanisms(mechanisms)?;
        // A writer's verifier judges.
        if verify.is_none() {
            return Err(uapi16_error::misuse());
        }
        if later {
            return Err(uapi16_error::later_struct());
        }
        self.process.check()?;
        match self.writer()? {
            WriterStage::Adding(writer) => {
                let judging = WriterVerifier::from_mechanisms(mechanisms, !signed_part.is_none())?;
                writer.set_c_verifier(WriterOps::new(signed_part, verify), judging)?;
            }
            WriterStage::Signed(writer) => {
                writer.check_ended()?;
                if !signed_part.is_none() {
                    return Err(uapi16_error::misuse());
                }
                let judging = WriterVerifier::from_mechanisms(mechanisms, false)?;
                writer.set_c_verifier(WriterOps::new(signed_part, verify), judging)?;
            }
        }
        Ok(())
    }

    /// What uapi16_manifest_writer_set_max_signatures() does: for the
    /// writer of the signature objects that
    /// uapi16_manifest_writer_finish_signed_part() makes, or for that
    /// writer. A writer that is finished, or that a walk ended, takes it no
    /// more.
    pub(super) fn set_max_signatures(&mut self, max: u64) -> Result<(), uapi16_error> {
        self.process.check()?;
        match self.writer()? {
            WriterStage::Adding(writer) => writer.set_max_signatures(max),
            WriterStage::Signed(writer) => writer.set_max_signatures(max)?,
        }
        Ok(())
    }

    /// What uapi16_manifest_writer_finish() does. The writer is finished
    /// after that, also where it failed, and a finish that comes again
    /// returns what the first one came to, as does one after
    /// uapi16_manifest_writer_finish_signed_part() that failed.
    pub(super) fn finish(&mut self) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        self.check_failed()?;
        let own = mem::replace(&mut self.own, SignedPartFn::none());
        let report = self.writer.finish(|writer| Ok(writer.finish(own)?))?;
        Ok(uapi16_manifest_report { report })
    }

    /// What uapi16_manifest_writer_finish_unsigned() does: what
    /// uapi16_manifest_writer_finish() does, without a signature object. A
    /// writer that added one is refused before the finish takes it, and
    /// stays as it was.
    pub(super) fn finish_unsigned(&mut self) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        self.check_failed()?;
        if let Ok(WriterStage::Signed(writer)) = self.writer.working() {
            writer.check_unsigned()?;
        }
        let own = mem::replace(&mut self.own, SignedPartFn::none());
        let report = self.writer.finish(|writer| Ok(writer.finish_unsigned(own)?))?;
        Ok(uapi16_manifest_report { report })
    }
}

impl Drop for uapi16_manifest_writer {
    /// A writer that is freed in the process that made it is dropped as
    /// any writer. In another one, the child of a fork(), nothing of it is
    /// removed: a file that has a name until it is complete is the
    /// parent's, which has the writer still.
    fn drop(&mut self) {
        let Finishing::Open(writer) = mem::replace(&mut self.writer, Finishing::Ended) else {
            return;
        };
        if !self.process.is(Process::current()) {
            writer.abandon();
        }
    }
}

/// Makes a writer for a new manifest file `name` in the directory
/// `dir_fd`, and stores it in `ret_writer`. The file appears when
/// uapi16_manifest_writer_finish() gives it its name, with the whole
/// manifest in it. Until then nothing has the name, and a writer that is
/// freed instead leaves nothing behind. The file holds the signed part from
/// uapi16_manifest_writer_finish_signed_part() on, see there.
///
/// The writer borrows `dir_fd` until it is freed: the caller keeps it open
/// until then, and closes it itself.
///
/// `name` is a path, and is taken as the bytes it is, which need not be
/// UTF-8. One with more than one component names a file in a directory
/// below `dir_fd`. The components on the way are opened one at a time,
/// each without following a symbolic link, and the file goes into the
/// directory its last component is in. A symbolic link on the way fails
/// with -ELOOP, and anything else on the way that is no directory with
/// -ENOTDIR. A name that names no file below `dir_fd` fails with -EINVAL
/// before anything is looked up: one that is empty or that ends in a
/// slash, "." or "..", an absolute one, and one with "." or ".." on the
/// way. For a file in a directory that is not below `dir_fd`, open that
/// directory and pass it as `dir_fd`.
///
/// This never replaces a file: where something has the name already, it
/// fails with UAPI16_ERROR_EXISTS. The name is checked again when the file
/// gets it. To write over a file, open it and use
/// uapi16_manifest_writer_open().
///
/// On FAT the new file gets the mode the mount gives every file, and it
/// can't be larger than 4 GiB, so a manifest there holds about 2e7 file
/// objects at most: uapi16_manifest_writer_finish() fails with EFBIG for
/// more.
///
/// The manifest of a large tree takes room on disk while it is built, in
/// one file without a name. That file is in the directory the new file goes
/// to where the file system there makes it with O_TMPFILE, and it never has
/// a name there. Where the file system can't make it without a name, as FAT,
/// exFAT and NFS can't, it is in the directory TMPDIR names, or in /var/tmp
/// where it names none, as for uapi16_manifest_writer_open(). That directory
/// needs the room then, and it has to be one the caller trusts, since
/// whoever controls it can change the manifest. On a file system without
/// O_TMPFILE the new file itself is in its directory under a temporary name
/// until uapi16_manifest_writer_finish().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_create_at(
    options: *const uapi16_manifest_options,
    dir_fd: c_int,
    name: *const c_char,
    ret_writer: *mut *mut uapi16_manifest_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing changes during the call.
    let options = unsafe { options.as_ref() };
    // SAFETY: by the rules of the caller `dir_fd` is open during the call
    // unless it is negative.
    let dir = unsafe { Descriptor::new(dir_fd) };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = uapi16_manifest_options::file_name(name);
    // A writer that nobody takes would be dropped, so a `ret_writer` of
    // NULL is no call. Neither is a `reterr_error` that holds something.
    let made = match options {
        Some(options) if !ret_writer.is_null() && reterr_error.is_clear() => name.and_then(|name| {
            // SAFETY: by the rules of the caller `dir_fd` stays open until
            // the writer is freed, which is when it is dropped.
            unsafe { options.create_at(dir, name) }
        }),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_writer::returned(made, ret_writer, reterr_error) }
}

/// Makes a writer for a manifest that is written to the descriptor `fd`, and
/// stores it in `ret_writer`. Nothing is written before
/// uapi16_manifest_writer_finish(), or before
/// uapi16_manifest_writer_finish_signed_part(), which writes the signed part,
/// and what that wrote stays on `fd` whatever comes after. The manifest is
/// complete once uapi16_manifest_writer_finish() returns 0. The writer borrows
/// `fd` until it is freed: the caller keeps it open until then, and closes it
/// itself.
///
/// The manifest of a large tree takes room on disk while it is built, in one
/// file in the directory TMPDIR names, or in /var/tmp where it names none.
/// Where that is on FAT, which can't hold a file of more than 4 GiB, the
/// file holds about 3e7 file objects, and fewer where files have several
/// names, which take room of their own: about 5e6 files with two names each
/// fill it. An add that finds no room fails with EFBIG. A TMPDIR that is
/// set is used as it is. It has to be a directory the caller trusts, since
/// whoever controls it can change the manifest.
///
/// Where the file system of that directory has no O_TMPFILE, as FAT has
/// none, the file has a name there for a moment, and gets it only where the
/// file system keeps it to its owner: the file has to be the caller's, and
/// its mode may give nobody else anything. On one that doesn't, such as FAT
/// mounted with a mask that lets others in, the add that needs the file
/// fails with UAPI16_ERROR_IO and EIO.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_open(
    options: *const uapi16_manifest_options,
    fd: c_int,
    ret_writer: *mut *mut uapi16_manifest_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing changes during the call.
    let options = unsafe { options.as_ref() };
    // SAFETY: by the rules of the caller `fd` is open during the call
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // A writer that nobody takes would be dropped, so a `ret_writer` of
    // NULL is no call. Neither is a `reterr_error` that holds something.
    let made = match options {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        Some(options) if !ret_writer.is_null() && reterr_error.is_clear() => unsafe { options.open(fd) },
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_writer::returned(made, ret_writer, reterr_error) }
}

/// Adds the file object `object`. It is checked as a writer of records checks
/// a file object, but for where it comes, which
/// uapi16_manifest_writer_finish() checks. An object that is refused is not
/// added, and the writer is as it was. The writer keeps a copy: the caller
/// can change the object, add it again under another name, or free it.
///
/// The objects can come in any order. The object with the empty name is the
/// root, and says what the root directory and its file system are like, and
/// when the manifest may be used: the window of the root is that of the
/// whole manifest. The manifest records the features of the options and
/// declares the code point order, whatever order the root declares. A root
/// with other features than those of the options or the default ones, which
/// a root that lists none has, is refused with UAPI16_ERROR_MANIFEST, and so
/// is one with a GPT disk UUID, as a tree has none: uapi16_writer_begin()
/// writes one. So the root of a reader goes in as it is where the options
/// record its features. The first object of a directory says what the
/// directory is like, but for its window and its extension fields, which
/// come from the object that has them: the walk of
/// uapi16_manifest_writer_add_tree() reads neither, so a root or a directory
/// with a window or with extension fields that is added after the walk keeps
/// what the walk read of it. Two equal objects of one name are listed once,
/// and two that differ and are not both directories are
/// UAPI16_ERROR_DUPLICATE, from uapi16_manifest_writer_finish(), as are two
/// objects of a directory with different windows or with different extension
/// fields. Their extension fields compare as the writer has them compared,
/// see uapi16_manifest_writer, and the first object keeps the text of its
/// own.
///
/// Objects with the same token are names of one file, and say the same
/// about it. One that does not fails the add with
/// UAPI16_ERROR_HARDLINK_MISMATCH, and uapi16_error_hardlink_path() names the
/// first of them.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_add_object(
    writer: *mut uapi16_manifest_writer,
    object: *const uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `object` is NULL or an object
    // that nothing changes during it.
    let (writer, object) = unsafe { (writer.as_mut(), object.as_ref()) };
    let added = match (writer, object) {
        (Some(writer), Some(object)) if reterr_error.is_clear() => writer.add_object(object),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Walks the directory `top_fd` and everything below it as the root, and
/// adds what it finds. `flags` is a set of uapi16_add_flag_t, and a bit that
/// is no flag of this library fails with -EOPNOTSUPP, as a flag of a later
/// one, after a `top_fd` that is negative fails with -EBADF.
/// uapi16_manifest_writer_add_object() may come before and after, and a
/// writer takes one walk: a second one fails with -EINVAL, as does one after
/// uapi16_manifest_writer_finish_signed_part(). The writer reads `top_fd`
/// during the call only.
///
/// Symbolic links are recorded and never followed. Mount points are not
/// crossed unless UAPI16_ADD_CROSS_MOUNTS is given: one that is a
/// directory is written as an empty directory. The walk mounts nothing: an
/// automount point that nothing is mounted on yet is written as an empty
/// directory with its own attributes, with any flags. There is one known
/// limit. The walk looks at a directory before it opens it, and a
/// directory that becomes an automount point in between has its file
/// system mounted by that open. The walk fails with UAPI16_ERROR_CHANGED
/// then. That takes someone who can mount in the mount namespace of the
/// caller, or an automount unit that is started at that moment.
///
/// A file that changes while it is read fails with UAPI16_ERROR_CHANGED,
/// where its size, its times or its number of links show the change. Not
/// every change shows in those. A write through a shared writable mapping
/// to a page that is already dirty, as a database or a log can make, moves
/// no time at all, and changes neither the size nor the number of links.
/// Such a change goes unnoticed: a file can be recorded with the hash of
/// data it never held as a whole.
///
/// Where the features record UAPI16_FEATURE_FLAG_HIDDEN,
/// UAPI16_FEATURE_FLAG_SYSTEM or UAPI16_FEATURE_FLAG_ARCHIVE, a tree on a
/// file system without DOS attributes fails before anything is read, unless
/// `flags` has UAPI16_ADD_ONLY_AVAILABLE_FEATURES, which drops them.
///
/// A regular file whose data is hashed, or that is opened for its inode
/// flags or its DOS attributes, is opened again through its handle: with
/// O_EMPTYPATH where the kernel has it, and through the link /proc has for
/// the handle where it does not, which has to lead to the file. Without
/// either, the walk fails at the file with UAPI16_ERROR_IO and ENOSYS. A
/// directory is opened by its name, and `top_fd` as "." in itself, which
/// takes no /proc.
///
/// The data of a regular file of more than 1 TiB is not hashed. Where the
/// manifest records hashes, or hard links and the file has more than one
/// name, the walk fails at such a file with UAPI16_ERROR_IO and EFBIG,
/// before anything is read of it.
///
/// A walk passes over what the manifest keeps on disk, and over the new file
/// of uapi16_manifest_writer_create_at() under its temporary name, wherever
/// it comes to them in the tree. Where the directory for temporary files is
/// in the tree, on a file system without O_TMPFILE, such as FAT, the file
/// the manifest keeps there has a name for a moment, which changes that
/// directory, and the walk of a large tree can fail with
/// UAPI16_ERROR_CHANGED.
///
/// A `top_fd` that is not a directory fails with UAPI16_ERROR_NOT_DIRECTORY
/// before the walk, and one whose status can't be read with UAPI16_ERROR_IO.
/// Both are about the root, the empty name, and the writer is as it was:
/// nothing was walked. A walk that fails ends the writer, the one add that
/// does not leave it as it was: a walk can't be undone. It gives back what it
/// kept of the tree in its scratch file, which empties the file, and gives up
/// the new file of uapi16_manifest_writer_create_at(), at once, so that
/// nothing of a manifest of half a tree is written or signed. Every later call
/// but uapi16_manifest_writer_free() fails with UAPI16_ERROR_ENDED,
/// uapi16_manifest_writer_finish() included.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_add_tree(
    writer: *mut uapi16_manifest_writer,
    top_fd: c_int,
    flags: uapi16_add_flags_t,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    // SAFETY: by the rules of the caller `top_fd` is open during the call
    // unless it is negative.
    let top = unsafe { Descriptor::new(top_fd) };
    let added = match writer {
        Some(writer) if reterr_error.is_clear() => writer.add_tree(top, flags),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Has the writer hand the signed part of the manifest to `fn` with
/// `userdata` as it writes it: in order, each byte once, in pieces that are
/// never empty and never larger than UAPI16_RECORD_SIZE_MAX. A signer takes
/// the signed part in `fn`, makes its signatures over it, and adds their
/// signature objects with uapi16_manifest_writer_add_signature().
/// uapi16_manifest_writer_finish() writes them and the trailer. Where
/// uapi16_manifest_writer_finish() or uapi16_manifest_writer_finish_unsigned()
/// write the signed part, as uapi16_manifest_writer_finish_signed_part()
/// never came, `fn` gets it there. `fn` runs inside the call that writes the
/// signed part only, and returns and fails as
/// uapi16_reader_set_signed_part_fn() says: a negative errno fails that call
/// with UAPI16_ERROR_CALLBACK. `userdata` lives until then. `fn` may use the
/// library on other objects, but not on the writer, its free function
/// included, as the rules at the top say.
///
/// A writer with an `fn` writes for a signer: uapi16_manifest_writer_finish()
/// fails with UAPI16_ERROR_UNSIGNED where no signature object was added,
/// also where it wrote the signed part itself, see
/// uapi16_manifest_writer_finish_unsigned().
///
/// A writer takes one, before uapi16_manifest_writer_finish_signed_part():
/// a signer needs all of the signed part. Fails with -EINVAL for a `writer`
/// or an `fn` that is NULL, with -ECHILD in a child after fork(), with
/// -ESTALE for a writer that takes nothing more, and with -EINVAL for one
/// that has one, and once the signed part was written.
///
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_set_signed_part_fn(
    writer: *mut uapi16_manifest_writer,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
) -> c_int {
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the call
    // that writes the signed part returns.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    unsafe { uapi16_manifest_writer::change(writer, |writer| writer.set_signed_part_fn(callback)) }
}

/// Writes the signed part of the manifest, the root and the file objects,
/// after the checks of uapi16_manifest_writer_finish(), and stores a report
/// of what the manifest lists in `ret_report`, unless that is NULL. A caller
/// can refuse an incomplete manifest by its counts before it signs it, such
/// as one that uapi16_manifest_report_entries_omitted() says a graceful
/// walk left something out of. The report is the one
/// uapi16_manifest_writer_finish() gives.
///
/// The writer hands the signed part to the callback of the caller, see
/// uapi16_manifest_writer_set_signed_part_fn(), as it writes it, and to its
/// verifier. A signer takes it there, makes its signatures over it, and
/// adds their signature objects with uapi16_manifest_writer_add_signature().
/// uapi16_manifest_writer_finish() writes them and the trailer.
///
/// Adds fail with -EINVAL after this. A second call does nothing, never calls
/// the callback, and returns what the first one returned: 0 with a report of
/// its own, or the error of the first one. A call that fails finishes the
/// writer: uapi16_manifest_writer_finish() returns its error too, and
/// anything else fails with UAPI16_ERROR_ENDED. It gives back the scratch
/// files, as a successful call does, and gives up the new file of
/// uapi16_manifest_writer_create_at().
///
/// After this, uapi16_manifest_writer_finish() needs a signature object, see
/// there, and uapi16_manifest_writer_finish_unsigned() writes the manifest
/// without one, for a caller that wanted the report first and signs nothing
/// after all. That holds for a writer without a callback as well: this is
/// the step for a signer.
///
/// The signed part is in the new file of uapi16_manifest_writer_create_at()
/// now, which still has no name until uapi16_manifest_writer_finish():
/// where the file system has O_TMPFILE, the file goes away if the process
/// dies in between. Where it has not, as on FAT, the file has a temporary
/// name until then, which stays behind if the process dies. The signer, and
/// any prompt for a PIN it shows, run in between. The signed part is on the
/// descriptor of uapi16_manifest_writer_open() now as well, and stays there
/// whatever comes after.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_finish_signed_part(
    writer: *mut uapi16_manifest_writer,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let ended = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish_signed_part(),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(ended, ret_report, reterr_error) }
}

/// Adds the signature object `signature`, which
/// uapi16_manifest_writer_finish() writes behind the signed part. It is
/// encoded now, so one that makes a record too large fails here with
/// UAPI16_ERROR_TOO_LARGE, naming the record it would have been, and one that
/// is refused is not added. One that is the same as one added before is not
/// added again, and the first one stays: the values of their extension fields
/// compare by the equivalence of the specification, and their keys and their
/// data by their bytes. The writer keeps a copy: the caller can change the
/// signature object, or free it. Fails with -EINVAL before
/// uapi16_manifest_writer_finish_signed_part().
///
/// The writer adds UAPI16_SIGNATURES_MAX_DEFAULT of them at most, see
/// uapi16_manifest_writer_set_max_signatures(), and refuses one more with
/// UAPI16_ERROR_TOO_MANY_SIGNATURES. A refused object is not added and
/// doesn't count, and neither does one that is not added again.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_add_signature(
    writer: *mut uapi16_manifest_writer,
    signature: *const uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `signature` is NULL or an
    // object that nothing changes during it.
    let (writer, signature) = unsafe { (writer.as_mut(), signature.as_ref()) };
    let added = match (writer, signature) {
        (Some(writer), Some(signature)) if reterr_error.is_clear() => writer.add_signature(signature),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Has a verifier judge every signature object that
/// uapi16_manifest_writer_add_signature() is given from now on, before it is
/// added, as uapi16_writer_set_verifier() says for a writer of records: one
/// that ops->verify doesn't judge UAPI16_VERDICT_VERIFIED is refused with
/// UAPI16_ERROR_NOT_VERIFIED, and so is one of another mechanism. A
/// signature object that the writer doesn't add again, as it added it
/// before, reaches no verifier. A callback that fails ends the writer: every
/// later call fails with UAPI16_ERROR_ENDED, which says what the callback
/// failed with, about the record of the signature object, and the new file
/// of uapi16_manifest_writer_create_at() goes.
///
/// A verifier that comes before uapi16_manifest_writer_finish_signed_part()
/// gets the signed part there, through ops->signed_part, after the callback
/// of uapi16_manifest_writer_set_signed_part_fn(), or, with an
/// ops->signed_part that is NULL, judges against what that callback took.
/// One that comes after it gets none of it, and its ops->signed_part is
/// NULL. Where the writer finishes without that call,
/// uapi16_manifest_writer_finish() or uapi16_manifest_writer_finish_unsigned()
/// writes the signed part, and the verifier gets it there: a callback that
/// fails then fails that finish with UAPI16_ERROR_CALLBACK.
///
/// A writer takes one verifier, at any time before it takes nothing more.
/// Fails as uapi16_writer_set_verifier() does, with -EINVAL for an
/// ops->signed_part that is not NULL once the signed part is written.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_set_verifier(
    writer: *mut uapi16_manifest_writer,
    mechanisms: *const *const c_char,
    n_mechanisms: usize,
    ops: *const uapi16_verifier_ops_t,
    size: usize,
    userdata: *mut c_void,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanisms` is NULL or valid for
    // the read of `n_mechanisms` strings, which are copied here, before the
    // call borrows the writer, and `ops` is NULL or valid for the read of
    // `size` bytes, which are copied here as well.
    let (mechanisms, ops) = unsafe {
        (
            TextList::new(mechanisms, n_mechanisms).copy(),
            CallerOps::new(ops, size).read(),
        )
    };
    let verifier = ops.map(|(ops, later)| {
        // SAFETY: by the rules of the caller the callbacks of `ops` are NULL
        // or as uapi16_verifier_ops_t says, which take `userdata` until the
        // writer is freed or ended, and a writer that ended calls them no
        // more.
        let callbacks = unsafe {
            (
                SignedPartFn::new(ops.signed_part, userdata),
                VerifyFn::new(ops.verify, userdata),
            )
        };
        (callbacks, later)
    });
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_manifest_writer::change(writer, |writer| {
            let ((signed_part, verify), later) = verifier?;
            writer.set_verifier(mechanisms?, signed_part, verify, later)
        })
    }
}

/// Sets how many signature objects the writer adds at most to `max`, as
/// uapi16_writer_set_max_signatures() says for a writer of records. Fails
/// with -EINVAL for NULL, with -ECHILD in a child after fork(), with -ESTALE
/// for a writer that takes nothing more, and with -EINVAL once a signature
/// object was added.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_set_max_signatures(
    writer: *mut uapi16_manifest_writer,
    max: u64,
) -> c_int {
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    unsafe { uapi16_manifest_writer::change(writer, |writer| writer.set_max_signatures(max)) }
}

/// Writes the manifest, and stores a report of what it lists in `ret_report`,
/// unless that is NULL: the signed part, where
/// uapi16_manifest_writer_finish_signed_part() did not write it, then the
/// signature objects of uapi16_manifest_writer_add_signature() and the
/// trailer. With uapi16_manifest_writer_create_at() the file gets its name
/// now, unless something took the name since, which is
/// UAPI16_ERROR_EXISTS. Where something fails once the file has its name,
/// such as the sync of its directory, the file keeps the name, and the
/// call fails all the same.
///
/// What the adds left open fails here: two different files under one
/// name, a directory that was not added where the features need it, a file
/// that is not a directory and that files were added below, and a record
/// that is too large.
///
/// After uapi16_manifest_writer_finish_signed_part(), a writer to which no
/// signature object was added fails with UAPI16_ERROR_UNSIGNED and writes
/// nothing more: no reader takes what that wrote, and the new file of
/// uapi16_manifest_writer_create_at() goes.
/// uapi16_manifest_writer_finish_unsigned() writes such a manifest without a
/// signature object.
///
/// The writer is finished after this, whether it succeeded or failed. A
/// later finish writes nothing and returns what this one returned, with a
/// report of its own in `ret_report`. Every later add fails with
/// UAPI16_ERROR_ENDED, and uapi16_manifest_writer_free() frees it. After
/// uapi16_manifest_writer_finish_signed_part() that failed, this returns its
/// error, and after a walk that failed, UAPI16_ERROR_ENDED.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_finish(
    writer: *mut uapi16_manifest_writer,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish(),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(finished, ret_report, reterr_error) }
}

/// Writes the manifest without a signature object, as
/// uapi16_manifest_writer_finish() does, and stores a report of what it
/// lists in `ret_report`, unless that is NULL. It is for a writer that wrote
/// its signed part with uapi16_manifest_writer_finish_signed_part(), such as
/// for its report, and signs nothing after all: then
/// uapi16_manifest_writer_finish() fails without a signature object. Before
/// uapi16_manifest_writer_finish_signed_part() it is
/// uapi16_manifest_writer_finish(). Fails with -EINVAL after
/// uapi16_manifest_writer_add_signature() added one, and changes nothing
/// then. Otherwise the writer is finished after this, as after
/// uapi16_manifest_writer_finish().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_finish_unsigned(
    writer: *mut uapi16_manifest_writer,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish_unsigned(),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(finished, ret_report, reterr_error) }
}

/// Frees a writer. One that was not finished writes nothing more and leaves
/// no file behind. What uapi16_manifest_writer_finish_signed_part() wrote to
/// the descriptor of uapi16_manifest_writer_open() stays there, and is no
/// manifest: it has no trailer. NULL is fine. Returns NULL. The descriptor
/// of the caller stays open.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_free(
    writer: *mut uapi16_manifest_writer,
) -> *mut uapi16_manifest_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_writer::free(writer) }
}
