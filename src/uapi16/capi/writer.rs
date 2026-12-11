// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_writer, the writer of the records of a manifest, and its
//! functions.

use super::*;

/// Summary: write a manifest record by record
///
/// A uapi16_writer writes a manifest record by record, for a caller that
/// already has its file objects in manifest order: each directory directly
/// followed by everything below it, and the entries of a directory sorted
/// by the bytes of their names.
///
/// uapi16_writer_open() creates a writer, and uapi16_writer_free() frees it.
/// uapi16_writer_set_signed_part_fn(), uapi16_writer_set_verifier() and
/// uapi16_writer_set_max_signatures() configure it. uapi16_writer_begin()
/// then writes the root, or uapi16_writer_begin_signatures() lets the
/// writer continue after a signed part that the caller wrote itself.
/// uapi16_writer_write_file() writes the file objects,
/// uapi16_writer_write_signature() the signature objects, and
/// uapi16_writer_finish() the trailer.
///
/// With a root whose order is UAPI16_ORDER_NONE, the manifest declares no
/// order, and the file objects are written in the caller's order.
/// Everything below a directory must still follow it directly.
///
/// Each function writes its record before it returns. The writer uses no
/// temporary file. A writer that is freed before it is finished leaves a
/// manifest without a trailer, which a reader rejects. A write that fails
/// ends the writer, and so does a callback that fails. Every later call
/// except uapi16_writer_free() then fails with ESTALE.
///
/// Return value: On failure, the functions that take `reterr_error` also
/// store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
/// kind is the one given in parentheses after the errno below. The caller
/// frees it with uapi16_error_free().
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `writer` is NULL, or one of
///   the `ret_` arguments is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
///   pointer that is not NULL, such as an error that was not freed. In that
///   case, the function stores no error.
/// - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
///   child of a fork(2) with an object that the parent created.
/// - ESTALE (UAPI16_ERROR_ENDED): The writer is finished, or an earlier
///   write or callback failed and ended it. A later call to a finish
///   function returns the result of the first instead. The error of a
///   failed write describes that failure, with its record.
/// - UAPI16_ERROR_IO: uapi16_writer_begin(), uapi16_writer_write_file(),
///   uapi16_writer_write_signature(), uapi16_writer_finish() and
///   uapi16_writer_finish_unsigned() can also fail with any error of
///   write(2). The kind of such an error is UAPI16_ERROR_IO.
/// - UAPI16_ERROR_CALLBACK: If a callback of the writer or of its verifier
///   fails, the function that ran it fails with the errno that the callback
///   returned, and the writer is ended. The kind of such an error is
///   UAPI16_ERROR_CALLBACK. See uapi16_signed_part_fn_t(3) and
///   uapi16_verify_fn_t(3).
#[derive(Debug)]
pub(super) struct uapi16_writer {
    /// The writer, of the descriptor the caller lent to
    /// uapi16_writer_open(), with the callback of the caller as its tee,
    /// see uapi16_writer_set_signed_part_fn(), until uapi16_writer_finish()
    /// takes it, and what that came to after that.
    pub(super) writer: Finishing<Writer<Lent<File>, SignedPartFn, WriterOps>, ()>,
    pub(super) process: Process,
}

impl Object for uapi16_writer {}

impl uapi16_writer {
    /// What uapi16_writer_open() does. The writer has `fd` on loan, and
    /// writes the manifest to it once it began. It has no callback for the
    /// signed part yet, and writes for no signer then.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    pub(super) unsafe fn open(fd: Descriptor<'_>) -> Result<uapi16_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        let writer = Writer::open_with_tee_for(out, SignedPartFn::none(), false, WriterOps::none());
        Ok(uapi16_writer {
            writer: Finishing::Open(writer),
            process: Process::current(),
        })
    }

    /// What uapi16_writer_set_signed_part_fn() does, with the callback
    /// `callback`. The checks come in the order of the header: what the
    /// call is given, the process, and then the writer.
    pub(super) fn set_signed_part_fn(&mut self, callback: SignedPartFn) -> Result<(), uapi16_error> {
        if callback.is_none() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let writer = self.writer()?;
        writer.check_ended()?;
        writer.check_new()?;
        if !writer.tee_mut().is_none() {
            let message = "the writer has a callback for the signed part, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()).into());
        }
        writer.set_tee_for_signer(callback);
        Ok(())
    }

    /// What uapi16_writer_begin() does. The root says what the root
    /// directory and its file system are like, what the manifest records
    /// and in which order. No root is a new one, which declares the code
    /// point order. A root that is refused leaves the writer as it was.
    pub(super) fn begin(&mut self, root: Option<&uapi16_file_object>) -> Result<(), uapi16_error> {
        if root.is_some_and(|root| !root.is_root()) {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        root.map_or(Ok(()), |root| root.process.check())?;
        let writer = self.writer()?;
        writer.check_ended()?;
        writer.check_new()?;
        // A root that is refused here would have been the first record, as
        // one that the writer refuses.
        let root = root.map_or_else(|| Ok(RootObject::default()), |root| root.to_root(Some(ROOT_RECORD)))?;
        Ok(writer.begin(&root)?)
    }

    /// What uapi16_writer_begin_signatures() does: the writer goes behind
    /// the signed part that the caller wrote to its descriptor. It writes
    /// nothing of the signed part, so a writer with a callback, which would
    /// get nothing, is refused.
    fn begin_signatures(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        let writer = self.writer()?;
        writer.check_ended()?;
        writer.check_new()?;
        if !writer.tee_mut().is_none() {
            return Err(uapi16_error::misuse());
        }
        Ok(writer.begin_behind_signed_part()?)
    }

    /// The writer, unless it is finished: one that is takes nothing more.
    fn writer(&mut self) -> Result<&mut Writer<Lent<File>, SignedPartFn, WriterOps>, uapi16_error> {
        self.writer.working()
    }

    /// What uapi16_writer_write_file() does. The object is one of this process
    /// as well, as every object a call is given. An object that is refused
    /// here is refused as the record it would have been, as one that the
    /// writer refuses, but by a writer that a write ended, which refuses
    /// every call first.
    pub(super) fn write_file(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        writer.check_ended()?;
        writer.check_begun()?;
        let file = object.as_file(writer.next_record_number())?;
        Ok(writer.write_file(file)?)
    }

    /// What uapi16_writer_write_signature() does. The verifier judges the
    /// object of the caller, which the call holds for it.
    pub(super) fn write_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        let writer = self.writer.working()?;
        // A writer without a verifier judges nothing, and calls nothing.
        let written = writer.write_signature_judged(&signature.signature, |ops, _| ops.verdict_of(signature));
        Ok(written?)
    }

    /// What uapi16_writer_set_verifier() does, with the copies of what it
    /// is given: the mechanisms `mechanisms`, and the callbacks
    /// `signed_part` and `verify` of its ops, which take their `userdata`,
    /// of a struct that sets a field this library doesn't know where
    /// `later` says so. The checks come in the order of the header: what
    /// the call is given, -E2BIG, the process, and then the writer. A
    /// verifier takes the signed part from its first byte where it comes
    /// before the writer began and has a callback for it, and none after.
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
        let writer = self.writer.working()?;
        writer.check_ended()?;
        if writer.has_begun() && !signed_part.is_none() {
            return Err(uapi16_error::misuse());
        }
        let judging = WriterVerifier::from_mechanisms(mechanisms, !signed_part.is_none())?;
        Ok(writer.set_c_verifier(WriterOps::new(signed_part, verify), judging)?)
    }

    /// What uapi16_writer_set_max_signatures() does. A writer that is
    /// finished, or that a write ended, takes it no more.
    pub(super) fn set_max_signatures(&mut self, max: u64) -> Result<(), uapi16_error> {
        self.process.check()?;
        Ok(self.writer()?.set_max_signatures(max)?)
    }

    /// What uapi16_writer_finish() does. The writer is finished after
    /// that, also where the finish failed, and the descriptor of the caller
    /// is done with here, and is left open. A finish that comes again
    /// writes nothing and returns what the first one came to. A writer that
    /// a write ended is never finished: its finish fails as every other
    /// call does.
    pub(super) fn finish(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        if let Ok(writer) = self.writer.working() {
            writer.check_ended()?;
        }
        self.writer.finish(|writer| {
            writer.finish()?;
            Ok(())
        })
    }

    /// What uapi16_writer_finish_unsigned() does: what uapi16_writer_finish()
    /// does, without a signature object, also for a writer for a signer. A
    /// writer that wrote one is refused before the finish takes it, and
    /// stays as it was.
    pub(super) fn finish_unsigned(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        if let Ok(writer) = self.writer.working() {
            writer.check_ended()?;
            writer.check_unsigned()?;
        }
        self.writer.finish(|writer| {
            writer.finish_unsigned().map_err(FinishUnsignedError::into_error)?;
            Ok(())
        })
    }
}

/// uapi16_writer_open() creates a writer that writes a manifest to the file
/// descriptor `fd`, and stores it in `*ret_writer`. It does not write to
/// `fd`. Until uapi16_writer_begin() or uapi16_writer_begin_signatures() is
/// called, the writer can be configured, and the functions that write fail
/// with EINVAL.
///
/// The writer uses `fd` until uapi16_writer_free() returns, and never
/// closes it. The caller must keep `fd` open until then.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `fd` is negative.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_open(
    fd: c_int,
    ret_writer: *mut *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    let made = if !ret_writer.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        unsafe { uapi16_writer::open(fd) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_writer::returned(made, ret_writer, reterr_error) }
}

/// uapi16_writer_set_signed_part_fn() sets `fn` as the callback that
/// receives the signed part of the manifest as the writer writes it, with
/// `userdata` as its last argument. The signed part is the record of the
/// root, which uapi16_writer_begin() writes, and the record of each file
/// object, which uapi16_writer_write_file() writes. `fn` receives each
/// record whole, once the writer has written it. Signature objects and the
/// trailer are not part of the signed part. So `fn` has received the whole
/// signed part before the first call to uapi16_writer_write_signature(). A
/// signer signs it then, and passes the signature object to that function.
///
/// `fn` returns and fails as uapi16_signed_part_fn_t(3) describes, and must
/// not use the writer or change the root or the file object that is being
/// written. If `fn` fails, the writer ends. The record is written anyway,
/// and the function that wrote it fails with an error of the kind
/// UAPI16_ERROR_CALLBACK. `userdata` must stay valid until the writer is
/// freed or ended.
///
/// A writer with such a callback expects a signature. uapi16_writer_finish()
/// then fails with ENOKEY if no signature object was written, and
/// uapi16_writer_finish_unsigned() finishes the manifest without one.
/// uapi16_writer_begin_signatures() fails with EINVAL on such a writer,
/// since it writes no signed part.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `fn` is NULL.
/// - EINVAL: The writer already has a callback.
/// - EINVAL: The writer has already begun, see uapi16_writer_begin().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_set_signed_part_fn(
    writer: *mut uapi16_writer,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
) -> c_int {
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the writer
    // is freed or ended, and a writer that ended calls it no more.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_writer::change(writer, |writer| writer.set_signed_part_fn(callback)) }
}

/// uapi16_writer_begin() starts the manifest with the root `root`, and
/// writes its record. `root` is a file object with the empty name. It
/// states what the manifest records, the order in which it lists its file
/// objects and which files it lists, see uapi16_file_object_has_feature(),
/// uapi16_file_object_order() and uapi16_file_object_complete(). If `root`
/// is NULL, the writer writes the root that uapi16_file_object_new() creates
/// for the empty name, which records the default features and declares the
/// code point order. With the root of a reader, the new manifest records the
/// same features and declares the same order and the same completeness as
/// the one that was read. A root that the writer refuses is not written,
/// and the writer is not changed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `root` is not a root: its name
///   is not empty.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has already begun.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): The root breaks a rule of the
///   specification. uapi16_error_manifest_problem() and uapi16_error_field()
///   return the rule and the field.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_begin(
    writer: *mut uapi16_writer,
    root: *const uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `root` is NULL or an object
    // that nothing changes during it.
    let (writer, root) = unsafe { (writer.as_mut(), root.as_ref()) };
    let begun = match writer {
        Some(writer) if reterr_error.is_clear() => writer.begin(root),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(begun)
}

/// uapi16_writer_begin_signatures() tells the writer that the caller has
/// already written the signed part to the file descriptor, byte for byte
/// as a reader passed it to its callback. The writer continues after it.
/// This is for a signer that adds a signature to a manifest that another
/// program wrote, or that was signed before. The caller's
/// uapi16_reader_set_signed_part_fn() callback writes the signed part to the
/// file descriptor, and once the reader has read the trailer, the writer
/// writes the signature objects that the reader read, the signature object
/// of the signer, and then the trailer.
///
/// Such a writer writes only signature objects and the trailer, and
/// uapi16_writer_write_file() fails on it with EBADMSG, as after a
/// signature object. uapi16_writer_begin_signatures() itself writes
/// nothing. uapi16_writer_finish() then needs a signature object.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has already begun.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has a callback, see
///   uapi16_writer_set_signed_part_fn(), or a verifier with an
///   `ops->signed_part` callback, see uapi16_writer_set_verifier(). Neither
///   would receive the signed part.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_begin_signatures(
    writer: *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let begun = match writer {
        Some(writer) if reterr_error.is_clear() => writer.begin_signatures(),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(begun)
}

/// uapi16_writer_write_file() writes the file object `object`. The writer
/// checks it as a reader does: it has no field of a feature that the
/// manifest does not record, it follows its directory with nothing from
/// outside that directory in between, and it is in the order that the
/// manifest declares. A manifest that is not complete may leave out the
/// directory, see uapi16_reader_next(). A refused object is not written,
/// and the writer is not changed.
///
/// In a manifest that declares no order, the writer does not check the
/// order of the names. It still refuses a name that repeats the name
/// directly before it, or the name of the directory whose entries it
/// follows, but no other duplicate. In a manifest that is not complete, it
/// does not detect the file objects of a directory that are not together
/// either.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): `object` breaks a rule of the
///   specification, or is out of place in the manifest, such as after a
///   signature object. uapi16_error_manifest_problem() and
///   uapi16_error_field() return the rule and the field.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_write_file(
    writer: *mut uapi16_writer,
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
    let written = match (writer, object) {
        (Some(writer), Some(object)) if reterr_error.is_clear() => writer.write_file(object),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(written)
}

/// uapi16_writer_write_signature() writes the signature object `signature`.
/// No file object can follow it, since the signature would not cover it.
///
/// If the writer has a verifier, see uapi16_writer_set_verifier(), the
/// writer first passes `signature` to the verifier, and refuses it unless
/// the verifier returns UAPI16_VERDICT_VERIFIED. It also refuses a
/// signature object of a mechanism that is not one of the verifier's. A
/// refused object is not written and does not count, and the writer is not
/// changed. A file object can still follow.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): `signature` breaks a rule of the
///   specification. uapi16_error_manifest_problem() and uapi16_error_field()
///   return the rule and the field.
/// - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The writer has a verifier,
///   and the verifier did not return UAPI16_VERDICT_VERIFIED for `signature`,
///   or `signature` has a mechanism that is not one of the verifier's.
/// - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The writer has already
///   written the maximum number of signature objects, see
///   uapi16_writer_set_max_signatures().
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
///   UAPI16_RECORD_SIZE_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_write_signature(
    writer: *mut uapi16_writer,
    signature: *const uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `signature` is NULL or an object
    // that nothing changes during it.
    let (writer, signature) = unsafe { (writer.as_mut(), signature.as_ref()) };
    let written = match (writer, signature) {
        (Some(writer), Some(signature)) if reterr_error.is_clear() => writer.write_signature(signature),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(written)
}

/// uapi16_writer_set_verifier() sets a verifier, the callbacks in `ops`,
/// for every signature object that uapi16_writer_write_signature() is given
/// from then on. The callbacks receive `userdata` as their last argument.
/// The writer writes only the signature objects of the `n_mechanisms`
/// mechanisms in `mechanisms` for which the verifier returns
/// UAPI16_VERDICT_VERIFIED, see uapi16_writer_write_signature(). Unlike the
/// verifier of a reader, the verifier of a writer should check each
/// signature object on its own, and return UAPI16_VERDICT_VERIFIED for each
/// one that is valid with a key that it trusts.
///
/// A verifier that is set before uapi16_writer_begin() receives the signed
/// part from its first byte through `ops->signed_part`, after the callback
/// of uapi16_writer_set_signed_part_fn(). If `ops->signed_part` is NULL,
/// the verifier must check signatures against the data that the callback
/// of uapi16_writer_set_signed_part_fn() received. A verifier that is set
/// later, or before uapi16_writer_begin_signatures(), which writes no
/// signed part, receives none of it, and its `ops->signed_part` must be
/// NULL.
///
/// The callbacks return and fail as uapi16_signed_part_fn_t(3) and
/// uapi16_verify_fn_t(3) describe, and a callback that fails ends the
/// writer. `userdata` must stay valid until the writer is freed or ended.
/// The function copies `*ops` and the mechanisms. `size` is sizeof(*ops) as
/// compiled by the caller, as for uapi16_reader_set_verifier().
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
/// - EINVAL: `ops->signed_part` is not NULL, and the writer has already
///   begun.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_set_verifier(
    writer: *mut uapi16_writer,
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
        uapi16_writer::change(writer, |writer| {
            let ((signed_part, verify), later) = verifier?;
            writer.set_verifier(mechanisms?, signed_part, verify, later)
        })
    }
}

/// uapi16_writer_set_max_signatures() limits to `max` the number of
/// signature objects that the writer writes. The default is
/// UAPI16_SIGNATURES_MAX_DEFAULT, which is also the default of a reader,
/// see uapi16_reader_set_max_signatures().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The writer has already written a signature object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_set_max_signatures(writer: *mut uapi16_writer, max: u64) -> c_int {
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_writer::change(writer, |writer| writer.set_max_signatures(max)) }
}

/// uapi16_writer_finish() ends the manifest with its trailer. The writer is
/// finished afterwards, whether the function succeeded or failed. A later
/// call to uapi16_writer_finish() or uapi16_writer_finish_unsigned() writes
/// nothing and returns the same result, and every other later call except
/// uapi16_writer_free() fails with ESTALE. A writer that was ended by a
/// failed write cannot be finished, and uapi16_writer_finish() fails on it
/// with ESTALE like every other function.
///
/// If the writer expects a signature, see uapi16_writer_set_signed_part_fn()
/// and uapi16_writer_begin_signatures(), and no signature object was
/// written, uapi16_writer_finish() fails with ENOKEY and writes no trailer.
/// To end such a manifest without a signature object, call
/// uapi16_writer_finish_unsigned() instead.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun. It is
///   finished anyway.
/// - ENOKEY (UAPI16_ERROR_UNSIGNED): The writer expects a signature, and no
///   signature object was written.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_finish(
    writer: *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish(),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(finished)
}

/// uapi16_writer_finish_unsigned() ends the manifest with its trailer and
/// without a signature object. Unlike uapi16_writer_finish(), it also
/// succeeds on a writer that expects a signature, for a caller that decides
/// not to sign. The writer is finished afterwards, as after
/// uapi16_writer_finish().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has written a
///   signature object. In that case, the writer is not changed.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun. It is
///   finished anyway.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_finish_unsigned(
    writer: *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish_unsigned(),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(finished)
}

/// uapi16_writer_free() frees `writer`. `writer` may be NULL. It does not
/// close the file descriptor of uapi16_writer_open().
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_writer_free(writer: *mut uapi16_writer) -> *mut uapi16_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_writer::free(writer) }
}
