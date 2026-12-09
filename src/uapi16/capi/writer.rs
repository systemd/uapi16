// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_writer, the writer of the records of a manifest, and its
//! functions.

use super::*;

/// Summary: write a manifest record by record
///
/// Writes a manifest record by record, for a caller that has its file
/// objects in the order of the manifest already: every directory before
/// what is in it, and the names of a directory in the order of their bytes.
/// Made by uapi16_writer_open(), which writes nothing, begun by
/// uapi16_writer_begin(), or by uapi16_writer_begin_signatures() behind a
/// signed part that the caller wrote, and freed by uapi16_writer_free(). In
/// between, the writer takes its configuration, such as
/// uapi16_writer_set_max_signatures(), and every call that writes fails with
/// UAPI16_ERROR_INVALID_ARGUMENT and EINVAL.
///
/// With a root whose order is UAPI16_ORDER_NONE the manifest declares no
/// order, and the file objects are written in the order of the caller. Each
/// still comes right after the object of its directory.
///
/// Every call writes its record before it returns, and nothing is kept on
/// disk. A manifest without its trailer is one a reader takes as
/// incomplete, so a writer that is freed before it finished leaves nothing
/// that passes for a manifest. A write that fails ends the writer, and so
/// does a callback that fails to take what the writer wrote.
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

/// Makes a writer of records that writes a manifest to the descriptor `fd`,
/// and stores it in `ret_writer`. It writes nothing yet:
/// uapi16_writer_begin() starts the manifest with its root, and
/// uapi16_writer_begin_signatures() behind a signed part that the caller
/// wrote to `fd`. Until then the writer is configured, such as with
/// uapi16_writer_set_max_signatures(), and every call that writes fails with
/// UAPI16_ERROR_INVALID_ARGUMENT and EINVAL. The writer borrows `fd` until it
/// is freed: the caller keeps it open until then, and closes it itself.
///
/// A writer hands what it writes of the signed part to a callback of the
/// caller, see uapi16_writer_set_signed_part_fn(), and to its verifier.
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

/// Has the writer hand what it writes of the signed part to `fn` with
/// `userdata`: the record of the root, which uapi16_writer_begin() writes,
/// and the record of each file object, which uapi16_writer_write_file()
/// writes. `fn` gets each record once it went out, whole, and no signature
/// object and no trailer, which are no part of the signed part. So `fn`
/// has all of the signed part before the first
/// uapi16_writer_write_signature(): a signer makes its signature over it
/// then, and passes the signature object to that call. `fn` returns and
/// has `userdata` live as uapi16_reader_set_signed_part_fn() says, here
/// until the writer is freed or ended. It may use the library on other
/// objects, but not on the writer, its free function included, and it does
/// not change the root or the file object of the call that runs it, as the
/// rules at the top say. A negative errno fails the call that handed the
/// record over with UAPI16_ERROR_CALLBACK, and ends the writer as a write
/// that fails does: the record is on the descriptor all the same, and
/// every later call fails with UAPI16_ERROR_ENDED, uapi16_writer_finish()
/// included. A callback that fails in uapi16_writer_begin() fails that
/// call, and the root stays on the descriptor.
///
/// A writer with an `fn` writes for a signer: uapi16_writer_finish() fails
/// with UAPI16_ERROR_UNSIGNED where no signature object was written, see
/// uapi16_writer_finish_unsigned(), and uapi16_writer_begin_signatures(),
/// which writes no signed part, refuses it.
///
/// A writer takes one, before uapi16_writer_begin() and
/// uapi16_writer_begin_signatures(): a signer needs all of the signed part.
/// Fails with -EINVAL for a `writer` or an `fn` that is NULL, with -ECHILD
/// in a child after fork(), with -ESTALE for a writer that takes nothing
/// more, and with -EINVAL for one that has one, and once it began.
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

/// Starts the manifest of `writer` with the root `root`, and writes its
/// record. `root` is an object with the empty name, and says what the
/// manifest records and the order it lists its file objects in, see
/// uapi16_file_object_has_feature() and uapi16_file_object_order(). A root
/// whose order is UAPI16_ORDER_NONE makes a manifest that declares no order.
/// NULL is a new root, see uapi16_file_object_new(), which says nothing
/// else: the manifest records the default features and declares the code
/// point order. So the root of a reader starts a manifest that records and
/// declares what the one it read does. A root that the writer refuses is
/// not written, and the writer stays as it was: it begins with another one.
/// A write or a callback that fails ends the writer.
///
/// A writer begins once: fails with UAPI16_ERROR_INVALID_ARGUMENT and EINVAL
/// for one that began, with uapi16_writer_begin_signatures() as well.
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

/// Starts `writer` behind a signed part that the caller wrote to its
/// descriptor itself, byte for byte as the callback of a reader got it. It
/// is for a signer that adds a signature to a manifest that another program
/// wrote, or that was signed before: the callback of its reader writes the
/// signed part to the descriptor, and once the reader read the trailer,
/// which says that the manifest is whole, the writer writes the signature
/// objects that the reader read and the one of the signer, then the
/// trailer. It writes signature objects and the trailer only:
/// uapi16_writer_write_file() fails on it as after a signature object. This
/// call writes nothing. The writer does not know how many records the
/// signed part has, so its errors name no record. Its uapi16_writer_finish()
/// needs a signature object as well, as for a writer with an `fn`.
///
/// A writer begins once: fails with UAPI16_ERROR_INVALID_ARGUMENT and EINVAL
/// for one that began, and for one with a callback, see
/// uapi16_writer_set_signed_part_fn(), or a verifier with an
/// ops->signed_part, see uapi16_writer_set_verifier(), which would get
/// nothing.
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

/// Writes the file object `object`. The writer checks it as a reader does: it
/// has no field of a feature the manifest does not record, it comes right
/// after the object of its directory, and it keeps to the order. An object
/// that is refused is not written, and the writer goes on as if it had not
/// been given it.
///
/// In a manifest that declares no order, the order of the names is not
/// checked. A name that comes again right after the entries of the directory
/// it names is still refused. One that comes again later is not found.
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

/// Writes the signature object `signature`. No file object can follow it: it
/// would be one the signature does not cover. The signature objects of a
/// manifest sign the manifest up to the first of them, which is all that the
/// writer wrote to its descriptor before the first call of this.
///
/// Where the writer has a verifier, see uapi16_writer_set_verifier(), the
/// verifier judges it first: one that it doesn't judge
/// UAPI16_VERDICT_VERIFIED is refused with UAPI16_ERROR_NOT_VERIFIED, and so
/// is one of a mechanism that is none of the verifier's. The writer writes
/// UAPI16_SIGNATURES_MAX_DEFAULT of them at most, see
/// uapi16_writer_set_max_signatures(), and refuses one more with
/// UAPI16_ERROR_TOO_MANY_SIGNATURES. A refused object is not written and
/// doesn't count, and the writer goes on as if it had not been given it: a
/// file object can still follow, and the next record has the number this
/// one would have had.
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

/// Has a verifier judge every signature object that
/// uapi16_writer_write_signature() is given from now on, before it is
/// written: the callbacks of `ops`, with `userdata`, for the `n_mechanisms`
/// mechanisms at `mechanisms`. One of them that ops->verify doesn't judge
/// UAPI16_VERDICT_VERIFIED is refused with UAPI16_ERROR_NOT_VERIFIED, and so
/// is one of another mechanism: it is not written and doesn't count, and the
/// writer goes on as if it had not been given it. A writer judges each
/// signature object on its own: its verifier says UAPI16_VERDICT_VERIFIED
/// for every one that holds with a key it trusts, unlike a verifier of a
/// reader that needs several. A callback that fails ends the writer, as the
/// callback of uapi16_writer_set_signed_part_fn() does.
///
/// A verifier that comes before uapi16_writer_begin() gets the signed part
/// from its first byte through ops->signed_part, after the callback of
/// uapi16_writer_set_signed_part_fn(), or, with an ops->signed_part that is
/// NULL, judges against what that callback took. One that comes after it,
/// or that comes before uapi16_writer_begin_signatures(), which writes no
/// signed part, gets none of it, and its ops->signed_part is NULL.
/// ops->verify is needed: it reads the signature object of the call, which
/// the call holds, with the getters of uapi16_signature_object, and neither
/// changes nor frees it. The callbacks return and fail as
/// uapi16_signed_part_fn_t and uapi16_verify_fn_t say, and get `userdata`,
/// which lives until the writer is freed or ended. The call copies `*ops`
/// and the mechanisms, as uapi16_reader_set_verifier() does.
///
/// A writer takes one verifier, at any time before it takes nothing more.
/// Fails with -EINVAL for a `writer`, a list, a mechanism or `ops` that is
/// NULL, for no mechanism, a mechanism that is not UTF-8 or that no
/// signature object can have, an ops->verify that is NULL, and a `size`
/// below that of the first uapi16_verifier_ops_t; with -E2BIG for a larger
/// uapi16_verifier_ops_t that sets a field this library doesn't know; with
/// -ECHILD in a child after fork(); with -ESTALE for a writer that takes
/// nothing more; and with -EINVAL for a writer that has a verifier, and for
/// an ops->signed_part that is not NULL on a writer that began.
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

/// Sets how many signature objects the writer writes at most to `max`,
/// UAPI16_SIGNATURES_MAX_DEFAULT unless set, as a reader takes that many, see
/// uapi16_reader_set_max_signatures(). Fails with -EINVAL for NULL, with
/// -ECHILD in a child after fork(), with -ESTALE for a writer that takes
/// nothing more, and with -EINVAL once a signature object was written.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_set_max_signatures(writer: *mut uapi16_writer, max: u64) -> c_int {
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_writer::change(writer, |writer| writer.set_max_signatures(max)) }
}

/// Ends the manifest with its trailer. The writer is finished after this,
/// whether it succeeded or failed: a later finish writes nothing and
/// returns what this one returned, every other later call fails with
/// UAPI16_ERROR_ENDED, and uapi16_writer_free() frees it. A writer that a
/// write ended takes no finish either: it fails with UAPI16_ERROR_ENDED as
/// every other call does.
///
/// A writer for a signer, see uapi16_writer_set_signed_part_fn(), that wrote
/// no signature object fails with UAPI16_ERROR_UNSIGNED, and writes no
/// trailer: no reader takes what it wrote. uapi16_writer_finish_unsigned()
/// ends such a manifest without one. A writer that did not begin fails with
/// UAPI16_ERROR_INVALID_ARGUMENT and EINVAL, and is finished all the same.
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

/// Ends the manifest with its trailer and without a signature object, as
/// uapi16_writer_finish() does, also for a writer for a signer, which says
/// so this way that it signs nothing. Fails with -EINVAL where a signature
/// object was written, and changes nothing then. Otherwise the writer is
/// finished after this, as after uapi16_writer_finish().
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

/// Frees a writer of records. NULL is fine. Returns NULL. The descriptor of
/// the caller stays open.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_writer_free(writer: *mut uapi16_writer) -> *mut uapi16_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_writer::free(writer) }
}
