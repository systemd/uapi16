// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_sha256_context, a computation of a SHA-256 hash, and its
//! functions.

use super::*;

/// Computes the SHA-256 hash of data that comes in pieces, such as the data
/// of a file while it is copied into an image. Made by
/// uapi16_sha256_context_new(), and freed by uapi16_sha256_context_free().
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

    /// What uapi16_sha256_context_update() does.
    pub(super) fn update(&mut self, data: Bytes<'_>) -> Result<(), uapi16_error> {
        let data = data.get()?;
        self.context()?.update(data);
        Ok(())
    }

    /// What uapi16_sha256_context_update_zeros() does.
    pub(super) fn update_zeros(&mut self, size: u64) -> Result<(), uapi16_error> {
        self.context()?.update_zeros(size);
        Ok(())
    }

    /// What uapi16_sha256_context_finish() does: the hash of all the data,
    /// also for a finish that comes again.
    pub(super) fn finish(&mut self) -> Result<[u8; Sha256::SIZE], uapi16_error> {
        self.process.check()?;
        self.context.finish(|context| Ok(context.finish().into()))
    }
}

/// Makes a computation that has taken no data yet, and stores it in
/// `ret_sha256`. It is freed with uapi16_sha256_context_free().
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
    unsafe { uapi16_sha256_context::returned(made, ret_sha256, ErrorPlace::NONE) }
}

/// Takes the `size` bytes at `data` as more of the data.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_sha256_context_update(
    sha256: *mut uapi16_sha256_context,
    data: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing else uses during the call.
    let sha256 = unsafe { sha256.as_mut() };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the
    // read of `size` bytes, unless `size` is 0.
    let data = unsafe { Bytes::new(data, size) };
    let updated = sha256
        .ok_or_else(uapi16_error::misuse)
        .and_then(|sha256| sha256.update(data));
    ErrorPlace::NONE.returned(updated)
}

/// Takes `size` zero bytes as more of the data, such as a hole of a sparse
/// file that the caller did not read.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_sha256_context_update_zeros(sha256: *mut uapi16_sha256_context, size: u64) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing else uses during the call.
    let sha256 = unsafe { sha256.as_mut() };
    let updated = sha256
        .ok_or_else(uapi16_error::misuse)
        .and_then(|sha256| sha256.update_zeros(size));
    ErrorPlace::NONE.returned(updated)
}

/// Ends the computation and stores the hash of all the data in `ret_digest`. A
/// later finish stores the same hash, and a later update fails with
/// -ESTALE.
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
    let ret_digest = unsafe { Place::new(ret_digest.cast::<[u8; UAPI16_SHA256_SIZE]>()) };
    let finished = match (sha256, ret_digest.needed()) {
        (Some(sha256), Ok(ret_digest)) => sha256.finish().map(|hash| ret_digest.store(hash)),
        _ => Err(uapi16_error::misuse()),
    };
    ErrorPlace::NONE.returned(finished)
}

/// Frees a computation. NULL is fine. Returns NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_sha256_context_free(
    sha256: *mut uapi16_sha256_context,
) -> *mut uapi16_sha256_context {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_sha256_context::free(sha256) }
}
