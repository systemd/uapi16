// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_signature_object, a signature of a manifest, and its functions.

use super::*;

/// Summary: signature objects of a manifest
///
/// A signature object: a signature over the manifest up to the first
/// signature object. Made by uapi16_signature_object_new() and by
/// uapi16_reader_next_signature(), and freed by
/// uapi16_signature_object_free().
///
/// A manifest can carry several. The library reads and writes them, and
/// neither makes nor verifies a signature: that takes an OpenPGP or an X.509
/// implementation.
///
/// No signature covers a signature object itself. Its mechanism, its key and
/// its extension fields are outside of the signed part, and anyone can add,
/// change or remove them without breaking a signature. The key is only for
/// picking the certificate a signature is verified with, and the extension
/// fields are for nothing a signature is to vouch for. Metadata that a
/// signature is to vouch for, such as what a manifest is for, goes into the
/// root object, which is signed, see uapi16_file_object_add_extension().
///
/// A key that signs manifests should sign nothing else. Nothing in a
/// signature of the mechanism "pkcs7" marks it as the signature of a
/// manifest: a detached signature of CMS that the key makes for another
/// purpose over the same bytes, as for a kernel module, would verify as one.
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
    let mechanism = text_in(mechanism);
    // SAFETY: by the rules of the caller `signature` is NULL or an object
    // that nothing else uses during the call.
    unsafe { uapi16_signature_object::change(signature, |signature| signature.set_mechanism(mechanism?)) }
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

/// Puts the `n_extensions` extension fields at `extensions` in place of
/// those of the signature object, as uapi16_file_object_set_extensions()
/// does for a file object.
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

/// Adds the extension field `name` with the JSON text `value` as its value
/// to the signature object, or gives it that value, as
/// uapi16_file_object_add_extension() does for a file object, which says
/// what it takes and how it refuses the rest.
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

/// Stores in `ret_count` how many extension fields the signature object
/// has, 0 for none. No signature covers them: anyone can add, change or
/// remove them without breaking one, see uapi16_signature_object.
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

/// Stores in `ret_extension` the extension field number `index` of the
/// signature object, counting from 0 in the order of the names. An `index`
/// that is not below the count of uapi16_signature_object_extensions() fails
/// with -EINVAL. The name and the value belong to the object and live until
/// it is changed or freed. No signature covers the field, see
/// uapi16_signature_object.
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

/// Stores in `ret_value` the value of the extension field `name` of the
/// signature object. -ENODATA where it has no field of that name, which is
/// so for every name that is not of the form x<Vendor>Foobar, and -EINVAL
/// for a name that is not UTF-8. The value belongs to the object and lives
/// until it is changed or freed. No signature covers the field, see
/// uapi16_signature_object.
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

/// Frees a signature object. NULL is fine. Returns NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_signature_object_free(
    signature: *mut uapi16_signature_object,
) -> *mut uapi16_signature_object {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_signature_object::free(signature) }
}
