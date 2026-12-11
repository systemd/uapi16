// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_signature_object, a signature of a manifest, and its functions.

use super::*;

/// Summary: create, get and set signature objects
///
/// A uapi16_signature_object holds a signature over the signed part of a
/// manifest, see uapi16_reader_set_signed_part_fn(). It also holds the
/// name of its mechanism, such as "pkcs7", and data that identifies the
/// key, such as its fingerprint. A manifest can carry several signature
/// objects after its file objects. uapi16_signature_object_new() creates
/// one, uapi16_reader_next_signature() reads one, and
/// uapi16_signature_object_free() frees it. The library reads and writes
/// signature objects, but does not create or verify signatures itself.
///
/// No signature covers a signature object. Anyone can add, change or remove
/// its mechanism, its key and its extension fields without breaking a
/// signature, so a caller must not let them change what a verified
/// manifest means. The mechanism and the key only help to pick the
/// verifier and the key for a signature. Metadata that a signature should
/// cover, such as the purpose of a manifest, belongs in the root, which is
/// signed, see uapi16_file_object_add_extension().
///
/// A setter stores what it is given, and checks only its arguments. A
/// writer checks the whole object when it writes it.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `signature` is NULL, or one of
///   the `ret_` arguments is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
///   pointer that is not NULL, such as an error that was not freed. In that
///   case, the function stores no error.
/// - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
///   child of a fork(2) with an object that the parent created.
///
/// Notes: A key that signs manifests should not also sign data or digests
/// that others choose, as a service that signs submitted build artifacts
/// does. A signature does not say what it was made for, so whoever gets the
/// key to sign the bytes of a manifest, or their digest, has a valid
/// signature of that manifest.
#[derive(Debug)]
pub(super) struct uapi16_signature_object {
    pub(super) signature: SignatureObject,
    /// The mechanism as C takes it, from when a caller first asks for it.
    mechanism: OnceBox<Option<CString>>,
    /// The extension fields as C takes them, see [`ExtensionTexts`].
    extensions: ExtensionTexts,
    pub(super) process: Process,
}

impl Object for uapi16_signature_object {}

impl From<SignatureObject> for uapi16_signature_object {
    /// The object of this process for the signature object `signature`.
    fn from(signature: SignatureObject) -> uapi16_signature_object {
        uapi16_signature_object {
            signature,
            mechanism: OnceBox::new(),
            extensions: ExtensionTexts::default(),
            process: Process::current(),
        }
    }
}

impl uapi16_signature_object {
    /// What uapi16_signature_object_new() does with the copy of the
    /// mechanism it is given.
    pub(super) fn new(mechanism: String) -> uapi16_signature_object {
        uapi16_signature_object::from(SignatureObject::new(mechanism))
    }

    /// What uapi16_signature_object_set_mechanism() does with the copy of
    /// the mechanism it is given, which can be a copy of the one the object
    /// handed out.
    fn set_mechanism(&mut self, mechanism: String) -> Result<(), uapi16_error> {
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

    /// What uapi16_signature_object_set_extensions() does with the copies
    /// of the extension fields it is given: the object has them and no
    /// other.
    fn set_extensions(&mut self, extensions: BTreeMap<ExtensionName, ExtensionValue>) -> Result<(), uapi16_error> {
        self.signature_mut()?.set_extensions(extensions);
        self.extensions.reset();
        Ok(())
    }

    /// What uapi16_signature_object_add_extension() does with the copies of
    /// the name and the value it is given.
    fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.extensions.added(&name);
        self.signature.add_extension(name, value);
        Ok(())
    }

    /// What uapi16_signature_object_extensions() stores.
    fn extension_count(&self) -> Result<usize, uapi16_error> {
        Ok(self.signature()?.extensions().len())
    }

    /// What uapi16_signature_object_extension() stores: extension field
    /// number `index`.
    fn extension(&self, index: usize) -> Result<uapi16_extension_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        if index >= self.signature.extensions().len() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.extensions.field(&self.signature.extensions, index)
    }

    /// What uapi16_signature_object_extension_value() stores, for the
    /// name `name`, which the call was given as UTF-8.
    fn extension_value(&self, name: &str) -> Result<*const c_char, uapi16_error> {
        self.process.check()?;
        self.extensions.value_of(&self.signature.extensions, name)
    }
}

/// uapi16_signature_object_new() creates a signature object with the
/// mechanism `mechanism` and without a key or data, and stores it in
/// `*ret_signature`. The specification defines the mechanisms "openpgp" and
/// "pkcs7".
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `mechanism` is NULL or not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_new(
    mechanism: *const c_char,
    ret_signature: *mut *mut uapi16_signature_object,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanism` is NULL or a string
    // that does not change during the call.
    let mechanism = unsafe { Text::new(mechanism) };
    let mechanism = text_in(mechanism);
    let made = if ret_signature.is_null() {
        Err(uapi16_error::misuse())
    } else {
        mechanism.map(uapi16_signature_object::new)
    };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_signature_object::returned(made, ret_signature, ErrorOut::NONE) }
}

/// uapi16_signature_object_set_mechanism() sets the mechanism of the
/// signature to `mechanism`, such as "openpgp" or "pkcs7". Every signature
/// object has a mechanism, so it cannot be removed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `mechanism` is NULL or not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_mechanism(
    signature: *mut uapi16_signature_object,
    mechanism: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanism` is NULL or a string
    // that does not change during the call.
    let mechanism = unsafe { Text::new(mechanism) };
    let mechanism = text_in(mechanism);
    // SAFETY: by the rules of the caller `signature` is NULL or an object
    // that nothing else uses during the call.
    unsafe { uapi16_signature_object::change(signature, |signature| signature.set_mechanism(mechanism?)) }
}

/// uapi16_signature_object_mechanism() stores the mechanism of the
/// signature in `*ret_mechanism`.
///
/// Return value: 0 on success, or a negative errno value on failure.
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

/// uapi16_signature_object_set_key() sets the data that identifies the key
/// of the signature, such as its fingerprint, to the `size` bytes at `key`.
/// If `key` is NULL, it removes the key.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `size` is larger than PTRDIFF_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_key(
    signature: *mut uapi16_signature_object,
    key: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `key` is NULL or valid for the
    // read of `size` bytes.
    let key = unsafe { Bytes::optional(key, size) };
    let key = key.map(Bytes::get).transpose();
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing else uses during the call.
    let signature = unsafe { signature.as_mut() };
    let set = signature.ok_or_else(uapi16_error::misuse).and_then(|signature| {
        let key = key?;
        signature.signature_mut().map(|signature| signature.set_key(key))
    });
    ErrorOut::NONE.returned(set)
}

/// uapi16_signature_object_key() stores a pointer to the data that
/// identifies the key in `*ret_key`, and its size in `*ret_size`. The data
/// is not null-terminated.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no key.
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

/// uapi16_signature_object_set_data() sets the signature itself to the
/// `size` bytes at `data`. If `data` is NULL, it removes the signature.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `size` is larger than PTRDIFF_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_data(
    signature: *mut uapi16_signature_object,
    data: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `data` is NULL or valid for the
    // read of `size` bytes.
    let data = unsafe { Bytes::optional(data, size) };
    let data = data.map(Bytes::get).transpose();
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing else uses during the call.
    let signature = unsafe { signature.as_mut() };
    let set = signature.ok_or_else(uapi16_error::misuse).and_then(|signature| {
        let data = data?;
        signature.signature_mut().map(|signature| signature.set_data(data))
    });
    ErrorOut::NONE.returned(set)
}

/// uapi16_signature_object_data() stores a pointer to the signature itself
/// in `*ret_data`, and its size in `*ret_size`. The data is not
/// null-terminated. For the mechanism "openpgp" it is an OpenPGP signature
/// of a binary document, signature type 0x00, without ASCII armor. For
/// "pkcs7" it is a signature in DER.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no signature.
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

/// uapi16_signature_object_set_extensions() replaces the extension fields
/// of the signature object with the `n_extensions` fields at `extensions`,
/// as uapi16_file_object_set_extensions() does for a file object. If
/// `extensions` is NULL or `n_extensions` is 0, the object has no extension
/// fields afterwards. On failure, the object is unchanged.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A field has a name or a value
///   that uapi16_signature_object_add_extension() refuses, or two fields
///   have the same name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_set_extensions(
    signature: *mut uapi16_signature_object,
    extensions: *const uapi16_extension_t,
    n_extensions: usize,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `extensions` is NULL, or aligned and
    // valid for the read of `n_extensions` extension fields unless that count
    // is 0 or more than anything in memory holds. Their names and values are
    // strings, and none of it changes during the call, but for what the call
    // frees itself.
    let extensions = unsafe { ExtensionList::new(extensions, n_extensions) };
    let extensions = extensions.copy();
    // SAFETY: by the rules of the caller `signature` is NULL or an object
    // that nothing else uses during the call.
    let object = unsafe { signature.as_mut() };
    let set = match object {
        Some(object) if reterr_error.is_clear() => extensions.and_then(|extensions| object.set_extensions(extensions)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// uapi16_signature_object_add_extension() adds the extension field `name`
/// with the JSON text `value` as its value, or sets the value of the field
/// if the object already has it, as uapi16_file_object_add_extension() does
/// for a file object.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` or `value` is NULL,
///   `name` is not the name of an extension field, or `value` is not a JSON
///   value that a reader accepts. uapi16_error_name_problem() and
///   uapi16_error_manifest_problem() return what they return for
///   uapi16_file_object_add_extension().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_add_extension(
    signature: *mut uapi16_signature_object,
    name: *const c_char,
    value: *const c_char,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `name` and `value` are NULL or
    // strings that do not change during the call.
    let (name, value) = unsafe { (Text::new(name), Text::new(value)) };
    let field = extension_in(name, value);
    // SAFETY: by the rules of the caller `signature` is NULL or an object
    // that nothing else uses during the call.
    let object = unsafe { signature.as_mut() };
    let added = match object {
        Some(object) if reterr_error.is_clear() => field.and_then(|(name, value)| object.add_extension(name, value)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// uapi16_signature_object_extensions() stores the number of extension
/// fields of the signature object in `*ret_count`.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_extensions(
    signature: *const uapi16_signature_object,
    ret_count: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_signature_object::read(signature, ret_count, uapi16_signature_object::extension_count) }
}

/// uapi16_signature_object_extension() stores the extension field at
/// `index` in `*ret_extension`, counting from 0 in the order of the names.
/// The name and the value belong to the object, and stay valid until the
/// extension fields are changed or the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `index` is not smaller than the number that
///   uapi16_signature_object_extensions() stores.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_extension(
    signature: *const uapi16_signature_object,
    index: usize,
    ret_extension: *mut uapi16_extension_t,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and `ret_extension` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_signature_object::read(signature, ret_extension, |signature| signature.extension(index)) }
}

/// uapi16_signature_object_extension_value() stores the value of the
/// extension field `name` in `*ret_value`. The value belongs to the object,
/// and stays valid until the extension fields are changed or the object is
/// freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is NULL or not UTF-8.
/// - ENODATA: The object has no extension field of that name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_signature_object_extension_value(
    signature: *const uapi16_signature_object,
    name: *const c_char,
    ret_value: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: the call changes nothing and makes strings of the object for
    // the caller, which frees none, so nothing frees the string while it is
    // borrowed, also where it is one that the object handed out.
    let name = unsafe { name.borrow() }.ok_or_else(uapi16_error::misuse);
    let name = name.and_then(|name| name.to_str().map_err(|_| uapi16_error::misuse()));
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and `ret_value` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_signature_object::read(signature, ret_value, |signature| signature.extension_value(name?)) }
}

/// uapi16_signature_object_free() frees `signature`. `signature` may be
/// NULL.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_signature_object_free(
    signature: *mut uapi16_signature_object,
) -> *mut uapi16_signature_object {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_signature_object::free(signature) }
}
