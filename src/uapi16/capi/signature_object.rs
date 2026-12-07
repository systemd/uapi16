// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_signature_object, a signature of a manifest, and its functions.

use super::*;

/// A signature object: a signature over the manifest up to the first
/// signature object. Made by uapi16_signature_object_new() and by
/// uapi16_reader_next_signature(), and freed by
/// uapi16_signature_object_free().
///
/// A manifest can carry several. The library reads and writes them, and
/// neither makes nor verifies a signature: that takes an OpenPGP or an X.509
/// implementation.
#[derive(Debug)]
pub(super) struct uapi16_signature_object {
    pub(super) signature: SignatureObject,
    /// The mechanism as C takes it, from when a caller first asks for it.
    mechanism: OnceBox<Option<CString>>,
    pub(super) process: Process,
}

impl Object for uapi16_signature_object {}

impl uapi16_signature_object {
    /// The object of this process for the signature object `signature`.
    pub(super) fn of(signature: SignatureObject) -> uapi16_signature_object {
        uapi16_signature_object {
            signature,
            mechanism: OnceBox::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_signature_object_new() does.
    pub(super) fn new(mechanism: Text<'_>) -> Result<uapi16_signature_object, uapi16_error> {
        let mechanism = mechanism.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        Ok(uapi16_signature_object::of(SignatureObject::new(mechanism)))
    }

    /// What uapi16_signature_object_set_mechanism() does. The mechanism is
    /// copied before anything changes, as it can be the one the object
    /// handed out.
    fn set_mechanism(&mut self, mechanism: Text<'_>) -> Result<(), uapi16_error> {
        let mechanism = text_in(mechanism)?;
        self.signature_mut()?.set_mechanism(mechanism);
        self.mechanism.reset();
        Ok(())
    }

    /// What uapi16_signature_object_mechanism() stores.
    fn mechanism(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.mechanism, Some(self.signature()?.mechanism()))
    }

    /// The signature object, to change it, in the process that made the
    /// object.
    fn signature_mut(&mut self) -> Result<&mut SignatureObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.signature)
    }

    /// The signature object, in the process that made the object.
    fn signature(&self) -> Result<&SignatureObject, uapi16_error> {
        self.process.check()?;
        Ok(&self.signature)
    }
}

/// Makes a signature object of the mechanism `mechanism`, without a key and
/// without data, and stores it in `ret_signature`. The specification has
/// "openpgp" and "pkcs7".
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_new(
    mechanism: *const c_char,
    ret_signature: *mut *mut uapi16_signature_object,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanism` is NULL or a string
    // that does not change during the call.
    let mechanism = unsafe { Text::new(mechanism) };
    let made = if ret_signature.is_null() {
        Err(uapi16_error::misuse())
    } else {
        uapi16_signature_object::new(mechanism)
    };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_signature_object::returned(made, ret_signature, ErrorPlace::NONE) }
}

/// Sets how the signature was made, its mechanism, to `mechanism`, such as
/// "openpgp" or "pkcs7". Every signature object has one, so NULL fails with
/// -EINVAL, as for the name of a file object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_mechanism(
    signature: *mut uapi16_signature_object,
    mechanism: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanism` is NULL or a string
    // that does not change during the call.
    let mechanism = unsafe { Text::new(mechanism) };
    // SAFETY: by the rules of the caller `signature` is NULL or an object
    // that nothing else uses during the call.
    unsafe { uapi16_signature_object::change(signature, |signature| signature.set_mechanism(mechanism)) }
}

/// Stores how the signature was made in `ret_mechanism`: its mechanism. The
/// string belongs to the object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_mechanism(
    signature: *const uapi16_signature_object,
    ret_mechanism: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and `ret_mechanism` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_signature_object::read(signature, ret_mechanism, uapi16_signature_object::mechanism) }
}

/// Sets what identifies the key, such as its fingerprint: the `size` bytes
/// at `key`. A `key` of NULL takes it away.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_key(
    signature: *mut uapi16_signature_object,
    key: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing else uses during the call.
    let signature = unsafe { signature.as_mut() };
    // SAFETY: by the rules of the caller `key` is NULL or valid for the
    // read of `size` bytes.
    let key = unsafe { Bytes::optional(key, size) };
    let set = signature.ok_or_else(uapi16_error::misuse).and_then(|signature| {
        let key = key.map(Bytes::get).transpose()?.map(<[u8]>::to_vec);
        signature.signature_mut().map(|signature| signature.set_key(key))
    });
    ErrorPlace::NONE.returned(set)
}

/// Stores what identifies the key in `ret_key`, and its size in `ret_size`. No
/// NUL ends the bytes. -ENODATA where the object has none. The bytes belong
/// to the object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_key(
    signature: *const uapi16_signature_object,
    ret_key: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and each of `ret_key` and `ret_size` is
    // NULL or valid for the write of what is stored there.
    unsafe {
        uapi16_signature_object::read_bytes(signature, ret_key, ret_size, |signature| {
            signature.signature()?.key().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the signature: the `size` bytes at `data`. A `data` of NULL takes it
/// away.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_data(
    signature: *mut uapi16_signature_object,
    data: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing else uses during the call.
    let signature = unsafe { signature.as_mut() };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the
    // read of `size` bytes.
    let data = unsafe { Bytes::optional(data, size) };
    let set = signature.ok_or_else(uapi16_error::misuse).and_then(|signature| {
        let data = data.map(Bytes::get).transpose()?.map(<[u8]>::to_vec);
        signature.signature_mut().map(|signature| signature.set_data(data))
    });
    ErrorPlace::NONE.returned(set)
}

/// Stores the signature in `ret_data`, and its size in `ret_size`. No NUL ends
/// the bytes. -ENODATA where the object has none. The bytes belong to the
/// object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_data(
    signature: *const uapi16_signature_object,
    ret_data: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and each of `ret_data` and `ret_size`
    // is NULL or valid for the write of what is stored there.
    unsafe {
        uapi16_signature_object::read_bytes(signature, ret_data, ret_size, |signature| {
            signature.signature()?.data().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Frees a signature object. NULL is fine. Returns NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_signature_object_free(
    signature: *mut uapi16_signature_object,
) -> *mut uapi16_signature_object {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_signature_object::free(signature) }
}
