// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_manifest_writer, the writer of a manifest of a tree of files, and
//! its functions.

use super::*;

/// Summary: write the manifest of a tree of files
///
/// A uapi16_manifest_writer collects the file objects of a manifest, and
/// writes the manifest once it has them all.
/// uapi16_manifest_writer_create_at() and uapi16_manifest_writer_open()
/// create one, and uapi16_manifest_writer_free() frees it.
///
/// The functions must be called in this order:
///
/// - uapi16_manifest_writer_add_object() any number of times, and
///   uapi16_manifest_writer_add_tree() at most once.
/// - For a signed manifest, uapi16_manifest_writer_finish_signed_part(),
///   then uapi16_manifest_writer_add_signature() for each signature.
/// - uapi16_manifest_writer_finish(), or
///   uapi16_manifest_writer_finish_unsigned() for a manifest that ends up
///   unsigned.
///
/// A call out of order fails with EINVAL and changes nothing.
/// uapi16_manifest_writer_set_verifier() must be called before the manifest
/// is finished, and uapi16_manifest_writer_set_max_signatures() before the
/// first signature object is added.
///
/// The manifest lists its file objects in code point order, whatever the order
/// in which they were added, and declares that order. A file object that is
/// equal to one that was added before, field by field, is listed once. If two
/// different files are added under the same name, such as a directory and a
/// regular file, uapi16_manifest_writer_finish() fails with EEXIST. A directory
/// that is added more than once is described by its first file object, see
/// uapi16_manifest_writer_add_object() below.
///
/// An add that fails leaves the writer unchanged. The exception is a failed
/// walk, see uapi16_manifest_writer_add_tree() below.
///
/// Return value: On failure, the functions that take `reterr_error` also
/// store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
/// kind is the one given in parentheses after the errno below. The caller
/// frees it with uapi16_error_free().
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `writer` or `options` is NULL,
///   or one of the `ret_` arguments is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
///   pointer that is not NULL, such as an error that was not freed. In that
///   case, the function stores no error.
/// - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
///   child of a fork(2) with an object that the parent created.
/// - ESTALE (UAPI16_ERROR_ENDED): The writer is finished, or an earlier
///   walk, write or callback failed and ended it. A later call to a finish
///   function returns the result of the first instead.
/// - UAPI16_ERROR_IO: uapi16_manifest_writer_create_at(),
///   uapi16_manifest_writer_add_object(), uapi16_manifest_writer_add_tree(),
///   uapi16_manifest_writer_finish_signed_part(),
///   uapi16_manifest_writer_finish() and
///   uapi16_manifest_writer_finish_unsigned() can also fail with any error of
///   the system calls that they use to create, read, write, sync and name
///   files, such as open(2), read(2), write(2) and fsync(2). The kind of such
///   an error is UAPI16_ERROR_IO.
/// - UAPI16_ERROR_CALLBACK: If a callback of the writer or of its verifier
///   fails, the function that ran it fails with the errno that the callback
///   returned. The kind of such an error is UAPI16_ERROR_CALLBACK. The writer
///   is ended, and the new file of uapi16_manifest_writer_create_at() is
///   removed. See uapi16_signed_part_fn_t(3) and uapi16_verify_fn_t(3).
///
/// Notes: While it builds the manifest, the writer keeps its records in a
/// temporary file. For uapi16_manifest_writer_create_at(), this is an
/// O_TMPFILE file in the directory of the new file, see open(2). For
/// uapi16_manifest_writer_open(), and where the file system of the new file
/// has no O_TMPFILE, such as FAT, exFAT and NFS, it is in the directory that
/// the environment variable TMPDIR names, or in /var/tmp. That directory
/// needs room for the manifest, and the caller must trust it, since whoever
/// controls it can change the manifest. If the file system of that
/// directory has no O_TMPFILE either, the writer refuses a temporary file
/// that other users can access, and the add that needs the file fails with
/// EIO.
///
/// On FAT, a file cannot be larger than 4 GiB. So a manifest file on FAT
/// holds about 20 million file objects at most, and a temporary file on FAT
/// about 30 million, fewer if files have several names. Beyond that, the
/// add or uapi16_manifest_writer_finish() fails with EFBIG.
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
    /// removed: a file that has a name of its own until all of it is
    /// written is the parent's, which has the writer still.
    fn drop(&mut self) {
        let Finishing::Open(writer) = mem::replace(&mut self.writer, Finishing::Ended) else {
            return;
        };
        if !self.process.is(Process::current()) {
            writer.abandon();
        }
    }
}

/// uapi16_manifest_writer_create_at() creates a writer that writes a new
/// manifest file named `name` in the directory `dir_fd`, with the options in
/// `options`, and stores it in `*ret_writer`. The file appears when
/// uapi16_manifest_writer_finish() gives it its name, with the whole
/// manifest in it. Until then no file has the name, and a writer that is
/// freed instead leaves nothing behind. After
/// uapi16_manifest_writer_finish_signed_part(), the file holds the signed
/// part.
///
/// The writer uses `dir_fd` until uapi16_manifest_writer_free() returns,
/// and never closes it. The caller must keep `dir_fd` open until then. The
/// options can be freed once the function returns.
///
/// `name` is a path and need not be UTF-8. A name with more than one
/// component names a file in a directory below `dir_fd`. The writer opens
/// the intermediate directories one at a time, without following symbolic
/// links, and creates the file in the directory of the last component. For
/// a file in a directory that is not below `dir_fd`, the caller opens that
/// directory and passes it as `dir_fd`.
///
/// uapi16_manifest_writer_create_at() never replaces a file. The writer
/// checks again that the name is free when the file gets it. To write over
/// a file, the caller opens it and uses uapi16_manifest_writer_open().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is NULL, or names no
///   file below `dir_fd`: it is empty or absolute, ends in a slash, "." or
///   "..", or has "." or ".." as an intermediate component.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `options` record a partition
///   feature, see uapi16_feature_name(3). uapi16_error_feature() returns
///   it.
/// - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `dir_fd` is negative.
/// - EEXIST (UAPI16_ERROR_EXISTS): A file named `name` exists.
/// - ELOOP (UAPI16_ERROR_IO): An intermediate component is a symbolic link.
/// - ENOTDIR (UAPI16_ERROR_IO): An intermediate component is not a
///   directory.
///
/// Notes: On a file system without O_TMPFILE, such as FAT, exFAT and NFS,
/// the new file has a temporary name in its directory until
/// uapi16_manifest_writer_finish() gives it its name. If the process dies
/// before then, the file stays behind under that name.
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

/// uapi16_manifest_writer_open() creates a writer that writes a manifest to
/// the file descriptor `fd`, with the options in `options`, and stores it in
/// `*ret_writer`. The writer writes nothing to `fd` before
/// uapi16_manifest_writer_finish_signed_part(),
/// uapi16_manifest_writer_finish() or
/// uapi16_manifest_writer_finish_unsigned(), and never removes what it has
/// written. The whole manifest is written once
/// uapi16_manifest_writer_finish() returns 0.
///
/// The writer uses `fd` until uapi16_manifest_writer_free() returns, and
/// never closes it. The caller must keep `fd` open until then. The options
/// can be freed once the function returns.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `options` record a partition
///   feature, see uapi16_feature_name(3). uapi16_error_feature() returns
///   it.
/// - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `fd` is negative.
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

/// uapi16_manifest_writer_add_object() adds the file object `object`. The
/// writer checks it as uapi16_writer_write_file(3) does, except for its
/// position, which uapi16_manifest_writer_finish() checks. An object that
/// the writer refuses is not added. The writer keeps a copy, so the caller
/// can change the object, add it again under another name, or free it.
///
/// The file object with the empty name is the root. It describes the root
/// directory and its file system, and when the manifest may be used: the
/// window of validity of the root applies to the whole manifest. The
/// manifest records the features of the options, declares the code point
/// order and lists the files that the options say, see
/// uapi16_manifest_options_set_complete(), whatever the root declares of
/// them. The writer refuses a root whose features are neither those of the
/// options nor the default ones (a root that lists no features has the
/// default ones), and a root with a GPT disk UUID. So the root of a reader
/// can be added unchanged if the options record its features.
///
/// When a directory is added more than once, the first file object
/// describes it, except for the window of validity and the extension
/// fields, which can come from a later one. So adding the root or a
/// directory again after the walk of uapi16_manifest_writer_add_tree() can
/// only give it a window of validity or extension fields. If two file
/// objects of a directory have different windows or different extension
/// fields, uapi16_manifest_writer_finish() fails with EEXIST.
///
/// File objects with the same inode token are names of one file, and must
/// describe it the same way.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The signed part has already
///   been written.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): `object` breaks a rule of the
///   specification, or is a root that the writer refuses.
///   uapi16_error_manifest_problem() and uapi16_error_field() return the
///   rule and the field.
/// - ESTALE (UAPI16_ERROR_HARDLINK_MISMATCH): `object` has the inode token
///   of an object that was added before, but describes the file
///   differently. uapi16_error_hardlink_path() returns the name of the
///   earlier object.
/// - EFBIG (UAPI16_ERROR_IO): The temporary file has reached the maximum
///   file size of its file system, see NOTES.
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

/// uapi16_manifest_writer_add_tree() walks the directory `top_fd` and
/// everything below it as the root of the manifest, and adds what it finds.
/// `flags` is a set of uapi16_add_flag_t flags.
/// uapi16_manifest_writer_add_object() can be called before and after the
/// walk. A writer allows one walk. `top_fd` is used only during the call.
///
/// The walk records symbolic links and never follows them. It does not
/// cross mount points unless `flags` has UAPI16_ADD_CROSS_MOUNTS, and
/// records a directory that is a mount point as an empty directory. It
/// mounts nothing. An automount point that nothing is mounted on yet is
/// recorded as an empty directory with its own attributes, regardless of
/// the flags.
///
/// If a file changes while the walk reads it, and its size, its times or
/// its number of links show the change, the walk fails with ESTALE. A
/// change that leaves the size, the times and the number of links alone,
/// such as a write through a shared mapping, goes unnoticed.
///
/// If the options record UAPI16_FEATURE_FLAG_HIDDEN,
/// UAPI16_FEATURE_FLAG_SYSTEM or UAPI16_FEATURE_FLAG_ARCHIVE, the walk of a
/// tree on a file system without DOS attributes fails before it reads
/// anything, unless `flags` has UAPI16_ADD_ONLY_AVAILABLE_FEATURES, which
/// drops them.
///
/// To hash a regular file or read its flags, the walk opens it again, which
/// needs O_EMPTYPATH or a mounted /proc. The walk reads the extended
/// attributes of some files through /proc, which must be the proc file
/// system of the kernel. The walk skips the files that the writer itself
/// created. If the options declare UAPI16_COMPLETE_NO_DIR, see
/// uapi16_manifest_options_set_complete(), the walk adds no directory below
/// `top`, and reads nothing of one but its status and its entries: not its
/// extended attributes, its inode flags, its DOS attributes or the names of
/// its owners. So the walk does not fail, and a walk with
/// UAPI16_ADD_GRACEFUL does not leave the directory out, where it cannot
/// read those, and no field of the directory counts in
/// uapi16_manifest_report_fields_omitted(). Such a directory drops no
/// feature with UAPI16_ADD_ONLY_AVAILABLE_FEATURES either, and fails no walk
/// with EOPNOTSUPP (UAPI16_ERROR_FEATURE_UNAVAILABLE) without it, since
/// nothing that the manifest lists of it needs one.
///
/// A walk that fails ends the writer, unlike any other add, since a walk
/// cannot be undone. The writer removes its temporary file and the new file
/// of uapi16_manifest_writer_create_at(), so that no manifest of part of a
/// tree is written or signed. Every later call except
/// uapi16_manifest_writer_free() fails with ESTALE. If the walk cannot
/// start at `top_fd`, the writer is unchanged.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `top_fd` is negative.
/// - EOPNOTSUPP (UAPI16_ERROR_INVALID_ARGUMENT): `flags` contains a bit that
///   this version of the library does not define.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has already walked
///   a tree, or the signed part has already been written.
/// - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): `top_fd` is not a directory. The
///   writer is not changed.
/// - ESTALE (UAPI16_ERROR_CHANGED): A file changed while the walk read it,
///   or was removed after its directory listed it.
/// - ESTALE (UAPI16_ERROR_HARDLINK_MISMATCH): Two names of one inode do not
///   describe the same file, see uapi16_manifest_writer_add_object().
/// - ELOOP (UAPI16_ERROR_LOOP): A directory contains itself through a
///   mount, such as a bind mount of one of its parents.
/// - EILSEQ (UAPI16_ERROR_UNWRITABLE_NAME): A name is not UTF-8, and `flags`
///   does not have UAPI16_ADD_GRACEFUL.
/// - ENAMETOOLONG (UAPI16_ERROR_UNWRITABLE_NAME): A name is longer than
///   UAPI16_NAME_MAX, and `flags` does not have UAPI16_ADD_GRACEFUL.
/// - EINVAL (UAPI16_ERROR_UNWRITABLE_NAME): A name has a control character
///   or a Unicode noncharacter, or is otherwise a name that a manifest
///   cannot hold, and `flags` does not have UAPI16_ADD_GRACEFUL.
///   uapi16_error_name_problem() returns the reason.
/// - EOPNOTSUPP (UAPI16_ERROR_FEATURE_UNAVAILABLE): A file system of the
///   walk cannot provide a feature that the options record, and `flags` does
///   not have UAPI16_ADD_ONLY_AVAILABLE_FEATURES. uapi16_error_feature()
///   returns the feature.
/// - EFBIG (UAPI16_ERROR_IO): A regular file is larger than 1 TiB, and the
///   manifest records hashes, or records hard links and the file has more
///   than one name.
/// - ENOSYS (UAPI16_ERROR_IO): The kernel has no O_EMPTYPATH and no /proc
///   is mounted, so the walk cannot open a regular file again.
/// - EACCES (UAPI16_ERROR_IO): The walk may not open, list or read a file,
///   and `flags` does not have UAPI16_ADD_GRACEFUL.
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

/// uapi16_manifest_writer_set_signed_part_fn() sets `fn` as the callback
/// that receives the signed part of the manifest as the writer writes it,
/// with `userdata` as its last argument. `fn` receives the bytes in order,
/// each byte once, in nonempty pieces of at most UAPI16_RECORD_SIZE_MAX
/// bytes. A signer signs the signed part in `fn`, and adds its signature
/// objects with uapi16_manifest_writer_add_signature(), which
/// uapi16_manifest_writer_finish() writes with the trailer. If
/// uapi16_manifest_writer_finish_signed_part() is not called,
/// uapi16_manifest_writer_finish() or
/// uapi16_manifest_writer_finish_unsigned() writes the signed part, and
/// `fn` receives it there.
///
/// `fn` runs only inside the function that writes the signed part, and
/// returns and fails as uapi16_signed_part_fn_t(3) describes. If `fn`
/// fails, that function fails with an error of the kind
/// UAPI16_ERROR_CALLBACK. `userdata` must stay valid until that function
/// returns. `fn` must not use the writer, see uapi16_verifier_ops_t(3).
///
/// A writer with such a callback expects a signature.
/// uapi16_manifest_writer_finish() then fails with ENOKEY if no signature
/// object was added, even if it wrote the signed part itself, see
/// uapi16_manifest_writer_finish_unsigned().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `fn` is NULL.
/// - EINVAL: The writer already has a callback.
/// - EINVAL: The signed part has already been written.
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

/// uapi16_manifest_writer_finish_signed_part() writes the signed part of
/// the manifest, the root and the file objects, after the same checks as
/// uapi16_manifest_writer_finish(), and stores a report of what the
/// manifest lists in `*ret_report`, unless `ret_report` is NULL. The report
/// is the one that uapi16_manifest_writer_finish() stores. A caller can
/// refuse a manifest by its counts before it signs it, for example one
/// from which a walk with UAPI16_ADD_GRACEFUL left files out, see
/// uapi16_manifest_report_entries_omitted().
///
/// The writer passes the signed part to the callback of
/// uapi16_manifest_writer_set_signed_part_fn() and to its verifier as it
/// writes it.
///
/// After this, uapi16_manifest_writer_finish() needs a signature object,
/// and uapi16_manifest_writer_finish_unsigned() writes the manifest without
/// one. This also holds for a writer without a callback. A second call
/// writes nothing and runs no callback. It returns the same result as the
/// first, and stores a new report. uapi16_manifest_writer_add_object() and
/// uapi16_manifest_writer_add_tree() fail with EINVAL afterwards.
///
/// A failure ends the writer. uapi16_manifest_writer_finish(),
/// uapi16_manifest_writer_finish_unsigned() and a second call to this
/// function then return the same error, and every other later call fails
/// with ESTALE. The writer removes its temporary file and the new file of
/// uapi16_manifest_writer_create_at().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EEXIST (UAPI16_ERROR_DUPLICATE): Two different files were added under
///   the same name, or two file objects of a directory differ in their
///   windows of validity or their extension fields.
/// - ENOENT (UAPI16_ERROR_MISSING_PARENT): Files were added below a
///   directory that was not added itself, the manifest is complete, and the
///   features of the manifest need its file object.
/// - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): Files were added below a file
///   that is not a directory.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): A file object is out of place in the
///   manifest.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): A record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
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

/// uapi16_manifest_writer_add_signature() adds the signature object
/// `signature`, which uapi16_manifest_writer_finish() writes after the
/// signed part. The writer encodes it now, so a signature object whose
/// record is too large fails here. A signature object that is the same as
/// one that was added before is not added again, and the first one stays.
/// The writer keeps a copy, so the caller can change the signature object,
/// or free it.
///
/// If the writer has a verifier, see uapi16_manifest_writer_set_verifier(),
/// the writer adds only signature objects for which the verifier returns
/// UAPI16_VERDICT_VERIFIED. The writer adds at most the number of signature
/// objects that uapi16_manifest_writer_set_max_signatures() sets. A
/// duplicate is not passed to the verifier. Neither a duplicate nor a
/// refused object counts toward the maximum.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT):
///   uapi16_manifest_writer_finish_signed_part() has not been called.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): `signature` breaks a rule of the
///   specification.
/// - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The writer has a verifier, and
///   the verifier did not return UAPI16_VERDICT_VERIFIED for `signature`, or
///   `signature` has a mechanism that is not one of the verifier's.
/// - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The writer has already added
///   the maximum number of signature objects.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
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

/// uapi16_manifest_writer_set_verifier() sets a verifier, the callbacks in
/// `ops`, for every signature object that
/// uapi16_manifest_writer_add_signature() is given from then on, as
/// uapi16_writer_set_verifier(3) does for a uapi16_writer. The writer
/// refuses a signature object for which `ops->verify` does not return
/// UAPI16_VERDICT_VERIFIED, and a signature object whose mechanism is not
/// among the `n_mechanisms` in `mechanisms`. A callback that fails ends the
/// writer, and the new file of uapi16_manifest_writer_create_at() is
/// removed.
///
/// A verifier that is set before uapi16_manifest_writer_finish_signed_part()
/// receives the signed part there, through `ops->signed_part`, after the
/// callback of uapi16_manifest_writer_set_signed_part_fn(). If
/// `ops->signed_part` is NULL, the verifier must check signatures against
/// the data that the callback of uapi16_manifest_writer_set_signed_part_fn()
/// received. A verifier that is set later receives none of the signed part,
/// and its `ops->signed_part` must be NULL. If the writer finishes without
/// uapi16_manifest_writer_finish_signed_part(),
/// uapi16_manifest_writer_finish() or uapi16_manifest_writer_finish_unsigned()
/// writes the signed part, and the verifier receives it there.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `mechanisms` or `ops` is NULL, or `n_mechanisms` is 0.
/// - EINVAL: A mechanism is NULL, is not UTF-8, or contains a Unicode
///   noncharacter.
/// - EINVAL: `ops->verify` is NULL.
/// - EINVAL: `size` is smaller than the first version of
///   uapi16_verifier_ops_t, or larger than PTRDIFF_MAX.
/// - E2BIG: `size` is larger than the uapi16_verifier_ops_t of this library,
///   and `*ops` sets a field that this library does not know.
/// - EINVAL: The writer already has a verifier.
/// - EINVAL: `ops->signed_part` is not NULL, and the signed part has already
///   been written.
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

/// uapi16_manifest_writer_set_max_signatures() limits to `max` the number
/// of signature objects that the writer adds, as
/// uapi16_writer_set_max_signatures(3) does for a uapi16_writer.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: A signature object has already been added.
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

/// uapi16_manifest_writer_finish() writes the rest of the manifest: the
/// signed part, unless uapi16_manifest_writer_finish_signed_part() wrote
/// it, then the signature objects and the trailer. It stores a report of
/// what the manifest lists in `*ret_report`, unless `ret_report` is NULL.
/// The new file of uapi16_manifest_writer_create_at() gets its name now. If
/// something fails once the file has its name, such as the sync of its
/// directory, the file keeps the name, and the function fails anyway.
///
/// After uapi16_manifest_writer_finish_signed_part(), or for a writer with
/// a callback of uapi16_manifest_writer_set_signed_part_fn(),
/// uapi16_manifest_writer_finish() fails with ENOKEY if no signature object
/// was added. It then writes no trailer, and removes the new file of
/// uapi16_manifest_writer_create_at(). To finish without a signature
/// object, call uapi16_manifest_writer_finish_unsigned() instead.
///
/// The writer is finished afterwards, whether the function succeeded or
/// failed. A later call to uapi16_manifest_writer_finish() or
/// uapi16_manifest_writer_finish_unsigned() writes nothing and returns the
/// same result, with a new report, and every other later call except
/// uapi16_manifest_writer_free() fails with ESTALE. After a failed
/// uapi16_manifest_writer_finish_signed_part(), this function returns the
/// error of that call, and after a failed walk ESTALE.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EEXIST (UAPI16_ERROR_DUPLICATE): Two different files were added under
///   the same name, or two file objects of a directory differ in their
///   windows of validity or their extension fields.
/// - EEXIST (UAPI16_ERROR_EXISTS): Another file with the name given to
///   uapi16_manifest_writer_create_at() was created in the meantime.
/// - ENOENT (UAPI16_ERROR_MISSING_PARENT): Files were added below a
///   directory that was not added itself, the manifest is complete, and the
///   features of the manifest need its file object.
/// - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): Files were added below a file
///   that is not a directory.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): A file object is out of place in the
///   manifest.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): A record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
/// - ENOKEY (UAPI16_ERROR_UNSIGNED): The writer expects a signature, or
///   uapi16_manifest_writer_finish_signed_part() was called, and no
///   signature object was added.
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

/// uapi16_manifest_writer_finish_unsigned() writes the rest of the manifest
/// without a signature object, and stores a report of what the manifest
/// lists in `*ret_report`, unless `ret_report` is NULL. It is for a writer
/// that wrote its signed part with
/// uapi16_manifest_writer_finish_signed_part(), or that has a callback of
/// uapi16_manifest_writer_set_signed_part_fn(), and does not sign after
/// all. For a writer without such a callback, and before
/// uapi16_manifest_writer_finish_signed_part(), it is the same as
/// uapi16_manifest_writer_finish(). The writer is finished afterwards, as
/// after uapi16_manifest_writer_finish().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A signature object was added
///   with uapi16_manifest_writer_add_signature(). In that case, the writer
///   is not changed.
/// - EEXIST (UAPI16_ERROR_DUPLICATE): Two different files were added under
///   the same name, or two file objects of a directory differ in their
///   windows of validity or their extension fields.
/// - EEXIST (UAPI16_ERROR_EXISTS): Another file with the name given to
///   uapi16_manifest_writer_create_at() was created in the meantime.
/// - ENOENT (UAPI16_ERROR_MISSING_PARENT): Files were added below a
///   directory that was not added itself, the manifest is complete, and the
///   features of the manifest need its file object.
/// - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): Files were added below a file
///   that is not a directory.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): A file object is out of place in the
///   manifest.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): A record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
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

/// uapi16_manifest_writer_free() frees `writer`. `writer` may be NULL. A
/// writer that is not finished writes nothing more, and leaves no new file
/// of uapi16_manifest_writer_create_at() behind. What
/// uapi16_manifest_writer_finish_signed_part() wrote to the file descriptor
/// of uapi16_manifest_writer_open() stays there, without a trailer. The
/// function does not close the file descriptor.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_manifest_writer_free(
    writer: *mut uapi16_manifest_writer,
) -> *mut uapi16_manifest_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_writer::free(writer) }
}
