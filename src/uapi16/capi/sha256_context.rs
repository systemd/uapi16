// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_sha256_context, a computation of a SHA-256 hash, and its
//! functions.

use super::*;

/// Summary: compute SHA-256 hashes
///
/// A uapi16_sha256_context computes the SHA-256 hash of data that comes in
/// pieces, such as the data of a file while it is copied into an image.
/// uapi16_sha256_context_new() creates one, and
/// uapi16_sha256_context_free() frees it.
///
/// It computes the hashes of the data of files, both for a manifest that
/// records them and for a caller that checks data against a manifest. A caller
/// does not need it to sign a manifest or to verify a signature: a signer signs
/// the signed part itself, see uapi16_reader_set_signed_part_fn().
///
/// Errors:
///
/// - EINVAL: `sha256` is NULL, or one of the `ret_` arguments is NULL.
/// - ECHILD: The function was called in the child of a fork(2) with an
///   object that the parent created.
#[derive(Debug)]
pub(super) struct uapi16_sha256_context {
    /// The computation, until uapi16_sha256_context_finish() takes it, and the
    /// hash of all the data after that.
    context: Finishing<Sha256Context, [u8; Sha256::SIZE]>,
    pub(super) process: Process,
}

impl Object for uapi16_sha256_context {}

impl uapi16_sha256_context {
    /// A computation of this process that has taken no data yet.
    pub(super) fn new() -> uapi16_sha256_context {
        uapi16_sha256_context {
            context: Finishing::Open(Sha256Context::new()),
            process: Process::current(),
        }
    }

    /// The computation in the process that made it, unless it is finished:
    /// one that is takes nothing more.
    fn context(&mut self) -> Result<&mut Sha256Context, uapi16_error> {
        self.process.check()?;
        self.context.working()
    }

    /// What uapi16_sha256_context_update() does with the bytes it is given.
    pub(super) fn update(&mut self, data: &[u8]) -> Result<(), uapi16_error> {
        self.context()?.update(data);
        Ok(())
    }

    /// What uapi16_sha256_context_finish() does: the hash of all the data,
    /// also for a finish that comes again.
    pub(super) fn finish(&mut self) -> Result<[u8; Sha256::SIZE], uapi16_error> {
        self.process.check()?;
        self.context.finish(|context| Ok(context.finish().into()))
    }
}

/// uapi16_sha256_context_new() creates a context that has received no data
/// yet, and stores it in `*ret_sha256`.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_sha256_context_new(ret_sha256: *mut *mut uapi16_sha256_context) -> c_int {
    let made = if ret_sha256.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_sha256_context::new())
    };
    // SAFETY: by the rules of the caller `ret_sha256` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_sha256_context::returned(made, ret_sha256, ErrorOut::NONE) }
}

/// uapi16_sha256_context_update() adds the `size` bytes at `data` to the
/// data whose hash the context computes. `data` may be NULL if `size` is 0.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `data` is NULL and `size` is not 0, or `size` is larger than
///   PTRDIFF_MAX.
/// - ESTALE: The context is finished.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_sha256_context_update(
    sha256: *mut uapi16_sha256_context,
    data: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `data` is NULL or valid for the
    // read of `size` bytes, unless `size` is 0.
    let data = unsafe { Bytes::new(data, size) };
    // The bytes are hashed where they are: a caller passes as many as it
    // likes, and a copy would take as much memory again.
    // SAFETY: nothing frees the bytes during the call: it changes the
    // computation alone, which hands out no bytes they could be.
    let data = unsafe { data.borrow() };
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing else uses during the call.
    let sha256 = unsafe { sha256.as_mut() };
    let updated = sha256
        .ok_or_else(uapi16_error::misuse)
        .and_then(|sha256| sha256.update(data?));
    ErrorOut::NONE.returned(updated)
}

/// uapi16_sha256_context_finish() finishes the computation, and stores the
/// hash of all the data in `*ret_digest`. A later call to
/// uapi16_sha256_context_finish() stores the same hash, and a later call to
/// uapi16_sha256_context_update() fails with ESTALE.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_sha256_context_finish(
    sha256: *mut uapi16_sha256_context,
    ret_digest: *mut uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing else uses during the call.
    let sha256 = unsafe { sha256.as_mut() };
    // SAFETY: by the rules of the caller `ret_digest` is NULL or valid for the
    // write of a hash, which is its bytes.
    let ret_digest = unsafe { Out::new(ret_digest.cast::<[u8; UAPI16_SHA256_SIZE]>()) };
    let finished = match (sha256, ret_digest.needed()) {
        (Some(sha256), Ok(ret_digest)) => sha256.finish().map(|hash| ret_digest.store(hash)),
        _ => Err(uapi16_error::misuse()),
    };
    ErrorOut::NONE.returned(finished)
}

/// uapi16_sha256_context_free() frees `sha256`. `sha256` may be NULL.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_sha256_context_free(
    sha256: *mut uapi16_sha256_context,
) -> *mut uapi16_sha256_context {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_sha256_context::free(sha256) }
}
