// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_writer, the writer of the records of a manifest, and its
//! functions.

use super::*;

/// Writes a manifest record by record, for a caller that has its file
/// objects in the order of the manifest already: every directory before
/// what is in it, and the names of a directory in the order of their bytes.
/// Made by uapi16_writer_begin(), or by uapi16_writer_begin_signatures()
/// behind a signed part that the caller wrote, and freed by
/// uapi16_writer_free().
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
    /// uapi16_writer_begin(), with the callback of the caller as its tee,
    /// until uapi16_writer_finish() takes it, and what that came to after
    /// that.
    pub(super) writer: Finishing<Writer<Lent<File>, SignedPartFn>, ()>,
    pub(super) process: Process,
}

impl Object for uapi16_writer {}

impl uapi16_writer {
    /// What uapi16_writer_begin() does. The root says what the root
    /// directory and its file system are like, what the manifest records
    /// and in which order. No root is a new one, which declares the code
    /// point order. The writer has `fd` on loan, and writes the manifest to
    /// it. It hands the signed part to `callback`.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    pub(super) unsafe fn begin(
        fd: Descriptor<'_>,
        root: Option<&uapi16_file_object>,
        callback: SignedPartFn,
    ) -> Result<uapi16_writer, uapi16_error> {
        if root.is_some_and(|root| !root.is_root()) {
            return Err(uapi16_error::misuse());
        }
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        root.map_or(Ok(()), |root| root.process.check())?;
        // A root that is refused here would have been the first record, as
        // one that the writer refuses.
        let root = root.map_or_else(|| Ok(RootObject::default()), uapi16_file_object::to_root);
        let root = root.map_err(|e| e.in_record(ROOT_RECORD))?;
        let writer = Writer::begin_with_tee(out, &root, callback).map_err(|e| uapi16_error::from(e).of_root())?;
        Ok(uapi16_writer {
            writer: Finishing::Open(writer),
            process: Process::current(),
        })
    }

    /// What uapi16_writer_begin_signatures() does: a writer behind the
    /// signed part that the caller wrote to `fd`, which it has on loan.
    /// There is no callback: the writer writes nothing of the signed part.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    unsafe fn begin_signatures(fd: Descriptor<'_>) -> Result<uapi16_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        let callback = SignedPartFn::none();
        Ok(uapi16_writer {
            writer: Finishing::Open(Writer::behind_signed_part(out, callback)),
            process: Process::current(),
        })
    }

    /// The writer, unless it is finished: one that is takes nothing more.
    fn writer(&mut self) -> Result<&mut Writer<Lent<File>, SignedPartFn>, uapi16_error> {
        self.writer.working()
    }

    /// What uapi16_writer_write_file() does. The object is one of this process
    /// as well, as every object a call is given. An object that is refused
    /// here is refused as the record it would have been, as one that the
    /// writer refuses.
    pub(super) fn write_file(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        let file = object.as_file(writer.next_record_number())?;
        let written = writer.write_file(file);
        let ended = writer.has_failed();
        self.written(written, ended)
    }

    /// What uapi16_writer_write_signature() does.
    pub(super) fn write_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        let writer = self.writer()?;
        let written = writer.write_signature(&signature.signature);
        let ended = writer.has_failed();
        self.written(written, ended)
    }

    /// What a write of a record came to, where `ended` says whether it ended
    /// the writer of the crate. A write that failed ends it, and so does a
    /// callback that failed to take the record: it takes nothing more, as
    /// after uapi16_writer_finish(). The writer has counted the record as
    /// written before its bytes went out, so what was written lacks the
    /// record, or has a part of it, and whatever came after that would pass
    /// for a manifest that has it. A record that the writer refuses is no
    /// write, and leaves the writer as it was.
    fn written(&mut self, written: Result<(), Error>, ended: bool) -> Result<(), uapi16_error> {
        if ended {
            self.writer = Finishing::Ended;
        }
        Ok(written?)
    }

    /// What uapi16_writer_finish() does. The writer is finished after
    /// that, also where it failed. The descriptor of the caller is done
    /// with here, and is left open. A finish that comes again writes
    /// nothing and returns what the first one came to. A writer that a
    /// write ended was never finished, and takes nothing more.
    pub(super) fn finish(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.writer.finish(|writer| {
            writer.finish()?;
            Ok(())
        })
    }
}

/// Starts a manifest on the descriptor `fd` with the root `root`, and stores
/// the writer in `ret_writer`. `root` is an object with the empty name, and
/// says what the manifest records and the order it lists its file objects
/// in, see uapi16_file_object_has_feature() and uapi16_file_object_order(). A
/// root whose order is UAPI16_ORDER_NONE makes a manifest that declares no
/// order. NULL is a new root, see uapi16_file_object_new(), which says
/// nothing else: the manifest records the default features and declares the
/// code point order. So the root of a reader starts a manifest that records
/// and declares what the one it read does. The writer borrows `fd` until it
/// is freed: the caller keeps it open until then, and closes it itself.
///
/// Unless `fn` is NULL, the writer hands what it writes of the signed part
/// to `fn` with `userdata`: the record of the root, which this call writes,
/// and the record of each file object, which uapi16_writer_write_file()
/// writes. `fn` gets each record once it went out, whole, and no signature
/// object and no trailer, which are no part of the signed part. So `fn` has
/// all of the signed part before the first uapi16_writer_write_signature(): a
/// signer finishes its digest then, and passes the signature it made to that
/// call. `fn` returns and has `userdata` live as uapi16_reader_open()
/// says, here until the writer is freed or ended. It may use the library
/// on other objects, but not on the writer, its free function included,
/// and it does not change the root or the file object of the call that
/// runs it, as the rules at the top say. A negative errno fails the call that
/// handed the record over with UAPI16_ERROR_CALLBACK, and ends the writer as a
/// write that fails does: the record is on the descriptor all the same, and
/// every later call fails with UAPI16_ERROR_ENDED, uapi16_writer_finish()
/// included. A callback that fails here fails this call, and the root stays on
/// the descriptor.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_begin(
    fd: c_int,
    root: *const uapi16_file_object,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_writer: *mut *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `root` is NULL or an object that
    // nothing changes during the call.
    let root = unsafe { root.as_ref() };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the writer
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if !ret_writer.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        unsafe { uapi16_writer::begin(fd, root, callback) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_writer::returned(made, ret_writer, reterr_error) }
}

/// Starts a writer of records on the descriptor `fd` behind a signed part
/// that the caller wrote there itself, byte for byte as the callback of a
/// reader got it, and stores the writer in `ret_writer`. It is for a signer
/// that adds a signature to a manifest that another program wrote, or that
/// was signed before: the callback of its reader writes the signed part to
/// `fd`, and once the reader read the trailer, which says that the manifest
/// is whole, the writer writes the signature objects that the reader read
/// and the one of the signer, then the trailer. It writes signature objects
/// and the trailer only: uapi16_writer_write_file() fails on it as after a
/// signature object. This call writes nothing. The writer does not know
/// how many records the signed part has, so its errors name no record. It
/// borrows `fd` as uapi16_writer_begin() does.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_begin_signatures(
    fd: c_int,
    ret_writer: *mut *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    let made = if !ret_writer.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        unsafe { uapi16_writer::begin_signatures(fd) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_writer::returned(made, ret_writer, reterr_error) }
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
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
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
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_write_signature(
    writer: *mut uapi16_writer,
    signature: *const uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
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

/// Ends the manifest with its trailer. The writer is finished after this,
/// whether it succeeded or failed: a later finish writes nothing and
/// returns what this one returned, every other later call fails with
/// UAPI16_ERROR_ENDED, and uapi16_writer_free() frees it. A writer that a
/// write ended takes no finish either.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_writer_finish(
    writer: *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish(),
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
