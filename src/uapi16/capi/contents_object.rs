// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_contents_object, where the data of a file is, and its functions.

use super::*;

/// The strings of a contents object as C takes them, made when a caller
/// first asks for them, as those of a file object are, see [`Texts`].
#[derive(Debug, Default)]
struct ContentsTexts {
    file: OnceBox<Option<CString>>,
    url: OnceBox<Option<CString>>,
    encoding: OnceBox<Option<CString>>,
    /// The names and the values of the header fields, in their order. A
    /// value is overwritten with zeroes when it goes, as the one of the
    /// contents object is. An add puts those of a new field after them, or
    /// those of the field it gives a value in their place, and the others
    /// stay where they are.
    http_headers: OnceBox<Vec<(CString, WipedCString)>>,
    extensions: ExtensionTexts,
}

/// Summary: create, get and set contents objects
///
/// A uapi16_contents_object describes one place where the data of a file
/// object is stored, and how it is stored there.
/// uapi16_contents_object_new() creates one, and
/// uapi16_contents_object_free() frees it.
/// uapi16_file_object_add_contents_object() gives a contents object to a
/// file object, and uapi16_file_object_contents_object() returns one of the
/// contents objects of a file object.
///
/// A contents object names one place at most: a file next to the manifest,
/// a URL, or a literal, which is the data itself, carried in the manifest.
/// A contents object that names none has the data in the file of the file
/// object's own name next to the manifest. The data can be stored in an
/// encoding, an HTTP content coding such as gzip. The encoded size and hash
/// are those of the stored data, and the original size and hash are those
/// of all of the decoded data. The data of the file object is the part of
/// the decoded data that starts at the offset.
///
/// A setter stores what it is given, and checks only its arguments. A
/// writer checks the contents objects together with their file object. A
/// reader fills in the sizes and hashes that follow from other fields, and
/// getters return them like any other value. A setter of the place, the
/// encoding, a size or a hash removes the values that a reader filled in,
/// since they may no longer be correct.
///
/// The object keeps a copy of every string and all bytes that it is given.
///
/// Return value: On failure, the functions that take `reterr_error` also
/// store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
/// kind is the one given in parentheses after the errno below. The caller
/// frees it with uapi16_error_free().
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `contents` is NULL, or one of
///   the `ret_` arguments is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
///   pointer that is not NULL, such as an error that was not freed. In that
///   case, the function stores no error.
/// - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
///   child of a fork(2) with an object that the parent created.
#[derive(Debug)]
pub(super) struct uapi16_contents_object {
    pub(super) contents: ContentsObject,
    texts: ContentsTexts,
    pub(super) process: Process,
}

impl Object for uapi16_contents_object {}

impl From<ContentsObject> for uapi16_contents_object {
    /// The object of this process for the contents object `contents`.
    fn from(contents: ContentsObject) -> uapi16_contents_object {
        uapi16_contents_object {
            contents,
            texts: ContentsTexts::default(),
            process: Process::current(),
        }
    }
}

impl uapi16_contents_object {
    /// The contents object, to change it, in the process that made the
    /// object.
    pub(super) fn contents_mut(&mut self) -> Result<&mut ContentsObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.contents)
    }

    /// The contents object, in the process that made the object.
    pub(super) fn contents(&self) -> Result<&ContentsObject, uapi16_error> {
        self.process.check()?;
        Ok(&self.contents)
    }

    /// Makes `location` the place the object names, in place of the one it
    /// named. The strings of that one go with it.
    fn set_location(&mut self, location: ContentsLocation) -> Result<(), uapi16_error> {
        self.contents_mut()?.set_location(location);
        self.texts.file.reset();
        self.texts.url.reset();
        Ok(())
    }

    /// What uapi16_contents_object_set_file() does with the copy of the
    /// file it is given. None names no place.
    pub(super) fn set_file(&mut self, file: Option<FilePathBuf>) -> Result<(), uapi16_error> {
        self.set_location(file.map_or(ContentsLocation::Implied, ContentsLocation::File))
    }

    /// What uapi16_contents_object_file() stores.
    pub(super) fn file(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.file, self.contents()?.file().map(FilePath::as_str))
    }

    /// What uapi16_contents_object_set_url() does with the copy of the URL
    /// it is given. None takes the URL away, and names no place, as it does
    /// for a file.
    pub(super) fn set_url(&mut self, url: Option<String>) -> Result<(), uapi16_error> {
        self.set_location(url.map_or(ContentsLocation::Implied, ContentsLocation::Url))
    }

    /// What uapi16_contents_object_url() stores.
    pub(super) fn url(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.url, self.contents()?.url())
    }

    /// What uapi16_contents_object_set_literal() does with the copy of the
    /// bytes it is given. None takes the literal away, and names no place,
    /// as it does for a file.
    pub(super) fn set_literal(&mut self, data: Option<Vec<u8>>) -> Result<(), uapi16_error> {
        self.set_location(data.map_or(ContentsLocation::Implied, ContentsLocation::Literal))
    }

    /// What uapi16_contents_object_literal() stores.
    fn literal(&self) -> Result<&[u8], uapi16_error> {
        self.contents()?.literal().ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_contents_object_set_encoding() does with the copy of
    /// the encoding it is given. None takes the encoding away.
    pub(super) fn set_encoding(&mut self, encoding: Option<String>) -> Result<(), uapi16_error> {
        self.contents_mut()?.set_encoding(encoding);
        self.texts.encoding.reset();
        Ok(())
    }

    /// What uapi16_contents_object_encoding() stores.
    fn encoding(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.encoding, self.contents()?.encoding())
    }

    /// What uapi16_contents_object_set_http_headers() does with the copy
    /// of the header fields it is given: the object has them in place of
    /// those it had.
    pub(super) fn set_http_headers(&mut self, headers: Vec<(String, WipedString)>) -> Result<(), uapi16_error> {
        self.contents_mut()?.set_wiped_http_headers(headers)?;
        // The strings that were handed out are those of the fields it had.
        // The next call that hands one out makes them anew.
        self.texts.http_headers.reset();
        Ok(())
    }

    /// What uapi16_contents_object_add_http_header() does with the copies
    /// of the name and the value it is given.
    pub(super) fn add_http_header(&mut self, name: String, value: WipedString) -> Result<(), uapi16_error> {
        let field = self.contents_mut()?.add_http_header_numbered(name, value);
        // The strings of the other fields that were handed out stay where
        // they are.
        if let Some(headers) = self.texts.http_headers.get_mut() {
            let (name, value) = &self.contents.http_headers[field];
            let texts = Texts::header_field((name, value));
            match headers.get_mut(field) {
                Some(had) => *had = texts,
                None => headers.push(texts),
            }
        }
        Ok(())
    }

    /// What uapi16_contents_object_http_headers() does.
    pub(super) fn http_headers(&self) -> Result<usize, uapi16_error> {
        Ok(self.contents()?.http_headers().len())
    }

    /// What uapi16_contents_object_http_header() stores: header field number
    /// `index`. The header fields are copied once for all of them, and an
    /// add copies the field it adds alone.
    pub(super) fn http_header(&self, index: usize) -> Result<uapi16_http_header_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        if index >= self.contents.http_headers().len() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let listed = || self.contents.http_headers().map(Texts::header_field).collect();
        let headers = self.texts.http_headers.get_or_init(listed);
        let (name, value) = headers.get(index).ok_or_else(uapi16_error::misuse)?;
        Ok(uapi16_http_header_t {
            name: name.as_ptr(),
            value: value.as_ptr(),
        })
    }

    /// What uapi16_contents_object_set_extensions() does with the copies of
    /// the extension fields it is given: the object has them and no other.
    pub(super) fn set_extensions(
        &mut self,
        extensions: BTreeMap<ExtensionName, ExtensionValue>,
    ) -> Result<(), uapi16_error> {
        self.contents_mut()?.set_extensions(extensions);
        self.texts.extensions.reset();
        Ok(())
    }

    /// What uapi16_contents_object_add_extension() does with the copies of
    /// the name and the value it is given.
    pub(super) fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.texts.extensions.added(&name);
        self.contents.add_extension(name, value);
        Ok(())
    }

    /// What uapi16_contents_object_extensions() stores.
    pub(super) fn extensions(&self) -> Result<usize, uapi16_error> {
        Ok(self.contents()?.extensions().len())
    }

    /// What uapi16_contents_object_extension() stores: extension field
    /// number `index`.
    pub(super) fn extension(&self, index: usize) -> Result<uapi16_extension_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        if index >= self.contents.extensions().len() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.texts.extensions.field(&self.contents.extensions, index)
    }

    /// What uapi16_contents_object_extension_value() stores, for the name
    /// `name`, which the call was given as UTF-8.
    pub(super) fn extension_value(&self, name: &str) -> Result<*const c_char, uapi16_error> {
        self.process.check()?;
        self.texts.extensions.value_of(&self.contents.extensions, name)
    }
}

impl uapi16_contents_object {
    /// What a setter of a size, a hash or the offset returns that stores
    /// `set` of what it is given in the contents object `contents` points to.
    ///
    /// # Safety
    ///
    /// As for [`Object::change`].
    unsafe fn put(contents: *mut uapi16_contents_object, set: impl FnOnce(&mut ContentsObject)) -> c_int {
        // SAFETY: `contents` is NULL or an object that nothing else uses
        // during the call, as the caller says.
        unsafe { uapi16_contents_object::change(contents, |object| object.contents_mut().map(set)) }
    }

    /// A hash as a setter takes it: the one at `sha256`, where NULL is
    /// none.
    ///
    /// # Safety
    ///
    /// `sha256` is NULL or valid for the read of a hash.
    unsafe fn sha256_in(sha256: *const uapi16_sha256_digest_t) -> Option<Sha256> {
        // SAFETY: `sha256` is NULL or valid for the read of a hash, which is
        // its bytes, as the caller says.
        let sha256 = unsafe { sha256.cast::<[u8; UAPI16_SHA256_SIZE]>().as_ref() };
        sha256.copied().map(Sha256::from)
    }
}

/// uapi16_contents_object_new() creates a contents object that names no
/// place and has no other fields, and stores it in `*ret_contents`. The
/// data is then in the file of the file object's own name next to the
/// manifest, from its start, without an encoding.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_new(ret_contents: *mut *mut uapi16_contents_object) -> c_int {
    let made = if ret_contents.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_contents_object::from(ContentsObject::default()))
    };
    // SAFETY: by the rules of the caller `ret_contents` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_contents_object::returned(made, ret_contents, ErrorOut::NONE) }
}

/// uapi16_contents_object_free() frees `contents`. `contents` may be NULL.
/// A contents object that uapi16_file_object_contents_object() returned
/// belongs to its file object, and must not be freed with
/// uapi16_contents_object_free().
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_contents_object_free(
    contents: *mut uapi16_contents_object,
) -> *mut uapi16_contents_object {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_contents_object::free(contents) }
}

/// uapi16_contents_object_set_file() sets the place of the data to the file
/// `file` next to the manifest. `file` is a path relative to the directory
/// of the manifest, and follows the rules for the name of a file object:
/// UTF-8 of 1 to UAPI16_NAME_MAX bytes without control characters and
/// Unicode noncharacters, and components separated by single slashes, none
/// of them empty, "." or "..". So it cannot lead out of that directory. Its
/// first component can be "Uapi16Manifest" or start with "Uapi16Manifest.",
/// which no name of a file object can: such a file belongs to the manifest,
/// and can hold the data of file objects. If `file` is NULL, the object
/// names no place, and the data is in the file of the file object's own
/// name.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `file` is not a path that a
///   contents object can name. uapi16_error_name_problem() returns the
///   reason.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_file(
    contents: *mut uapi16_contents_object,
    file: *const c_char,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `file` is NULL or a string that
    // does not change during the call.
    let file = unsafe { Text::new(file) };
    let file = file.optional().map(FilePathBuf::from_text).transpose();
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { contents.as_mut() };
    let set = match object {
        Some(object) if reterr_error.is_clear() => file.and_then(|file| object.set_file(file)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// uapi16_contents_object_file() stores in `*ret_file` the path of the file
/// next to the manifest that holds the data.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object names no file.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_file(
    contents: *const uapi16_contents_object,
    ret_file: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_file` is NULL or valid for the
    // write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_file, uapi16_contents_object::file) }
}

/// uapi16_contents_object_set_url() sets the place of the data to the URL
/// `url`. The specification has only http and https URLs, but a writer
/// accepts any absolute URI, as a reader does. A consumer refuses what it
/// cannot fetch, see uapi16_file_object_next_source(). If `url` is NULL,
/// the object names no place, as with a NULL `file`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `url` is not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_url(
    contents: *mut uapi16_contents_object,
    url: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `url` is NULL or a string that does
    // not change during the call.
    let url = unsafe { Text::new(url) };
    let url = url.optional().map(text_in).transpose();
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_url(url?)) }
}

/// uapi16_contents_object_url() stores in `*ret_url` the URL of the data.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object names no URL.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_url(
    contents: *const uapi16_contents_object,
    ret_url: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_url` is NULL or valid for the
    // write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_url, uapi16_contents_object::url) }
}

/// uapi16_contents_object_set_literal() sets the data to the `size` bytes
/// at `data`, which the manifest carries itself as a literal. The bytes
/// need not be UTF-8, and are not null-terminated. If `data` is NULL, the
/// object names no place, as with a NULL `file`, regardless of `size`. An
/// empty literal is set with a `data` pointer that is not NULL and a `size`
/// of 0.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `size` is larger than PTRDIFF_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_literal(
    contents: *mut uapi16_contents_object,
    data: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes, unless `size` is 0.
    let data = unsafe { Bytes::optional(data, size) };
    let data = data.map(Bytes::get).transpose();
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_literal(data?)) }
}

/// uapi16_contents_object_literal() stores a pointer to the data that the
/// manifest carries itself in `*ret_literal`, and its size in `*ret_size`.
/// The bytes are not null-terminated.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object names no literal.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_literal(
    contents: *const uapi16_contents_object,
    ret_literal: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and each of `ret_literal` and
    // `ret_size` is NULL or valid for the write of what is stored there.
    unsafe { uapi16_contents_object::read_bytes(contents, ret_literal, ret_size, uapi16_contents_object::literal) }
}

/// uapi16_contents_object_set_encoding() sets the encoding of the stored
/// data to `encoding`, an HTTP content coding such as "gzip". A writer
/// accepts any nonempty lowercase name. Like a reader, it also accepts
/// "identity", which stands for no encoding, but a consumer refuses it. If
/// `encoding` is NULL, the function removes the encoding, and the data is
/// stored unencoded.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `encoding` is not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_encoding(
    contents: *mut uapi16_contents_object,
    encoding: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `encoding` is NULL or a string that
    // does not change during the call.
    let encoding = unsafe { Text::new(encoding) };
    let encoding = encoding.optional().map(text_in).transpose();
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_encoding(encoding?)) }
}

/// uapi16_contents_object_encoding() stores in `*ret_encoding` the encoding
/// of the stored data.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The data is stored without an encoding.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_encoding(
    contents: *const uapi16_contents_object,
    ret_encoding: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_encoding` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_encoding, uapi16_contents_object::encoding) }
}

/// uapi16_contents_object_set_encoded_size() sets the size of the stored
/// data to `size` bytes. UAPI16_SIZE_NONE removes the size.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_set_encoded_size(
    contents: *mut uapi16_contents_object,
    size: u64,
) -> c_int {
    let size = size_in(size);
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::put(contents, |contents| contents.set_encoded_size(size)) }
}

/// uapi16_contents_object_encoded_size() stores in `*ret_encoded_size` the
/// size of the stored data, in bytes.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no encoded size.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_encoded_size(
    contents: *const uapi16_contents_object,
    ret_encoded_size: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_encoded_size` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_contents_object::read(contents, ret_encoded_size, |object| {
            object.contents()?.encoded_size().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_contents_object_set_encoded_sha256() sets the SHA-256 hash of the
/// stored data to the hash at `sha256`. If `sha256` is NULL, it removes the
/// hash.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_set_encoded_sha256(
    contents: *mut uapi16_contents_object,
    sha256: *const uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or valid for the
    // read of a hash.
    let sha256 = unsafe { uapi16_contents_object::sha256_in(sha256) };
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::put(contents, |contents| contents.set_encoded_sha256(sha256)) }
}

/// uapi16_contents_object_encoded_sha256() stores in `*ret_encoded_sha256`
/// the SHA-256 hash of the stored data.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no encoded hash.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_encoded_sha256(
    contents: *const uapi16_contents_object,
    ret_encoded_sha256: *mut uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_encoded_sha256` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_contents_object::read(
            contents,
            ret_encoded_sha256.cast::<[u8; UAPI16_SHA256_SIZE]>(),
            |object| {
                let sha256 = object.contents()?.encoded_sha256();
                sha256.map(<[u8; Sha256::SIZE]>::from).ok_or_else(uapi16_error::absent)
            },
        )
    }
}

/// uapi16_contents_object_set_original_size() sets the size of all of the
/// decoded data to `size` bytes. The data of the file object can be a part
/// of it. UAPI16_SIZE_NONE removes the size.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_original_size(
    contents: *mut uapi16_contents_object,
    size: u64,
) -> c_int {
    let size = size_in(size);
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::put(contents, |contents| contents.set_original_size(size)) }
}

/// uapi16_contents_object_original_size() stores in `*ret_original_size`
/// the size of all of the decoded data, in bytes.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no original size.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_original_size(
    contents: *const uapi16_contents_object,
    ret_original_size: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_original_size` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_contents_object::read(contents, ret_original_size, |object| {
            object.contents()?.original_size().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_contents_object_set_original_sha256() sets the SHA-256 hash of
/// all of the decoded data to the hash at `sha256`. If `sha256` is NULL, it
/// removes the hash.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_set_original_sha256(
    contents: *mut uapi16_contents_object,
    sha256: *const uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or valid for the
    // read of a hash.
    let sha256 = unsafe { uapi16_contents_object::sha256_in(sha256) };
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::put(contents, |contents| contents.set_original_sha256(sha256)) }
}

/// uapi16_contents_object_original_sha256() stores in
/// `*ret_original_sha256` the SHA-256 hash of all of the decoded data.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no original hash.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_original_sha256(
    contents: *const uapi16_contents_object,
    ret_original_sha256: *mut uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_original_sha256` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_contents_object::read(
            contents,
            ret_original_sha256.cast::<[u8; UAPI16_SHA256_SIZE]>(),
            |object| {
                let sha256 = object.contents()?.original_sha256();
                sha256.map(<[u8; Sha256::SIZE]>::from).ok_or_else(uapi16_error::absent)
            },
        )
    }
}

/// uapi16_contents_object_set_offset() sets the offset of the data of the
/// file object within the decoded data to `offset`. 0 is the start, which
/// is also where the data starts in an object without an offset. So 0
/// removes the offset, and a writer then writes none.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_offset(
    contents: *mut uapi16_contents_object,
    offset: u64,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::put(contents, |contents| contents.set_offset(offset)) }
}

/// uapi16_contents_object_offset() stores in `*ret_offset` the offset of
/// the data of the file object within the decoded data. For an object
/// without an offset, the function stores 0.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_offset(
    contents: *const uapi16_contents_object,
    ret_offset: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_offset` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_offset, |object| Ok(object.contents()?.offset())) }
}

/// uapi16_contents_object_set_http_headers() replaces the header fields of
/// the HTTP requests for the data with the `n_headers` fields at `headers`,
/// in their order. If `headers` is NULL or `n_headers` is 0, the function
/// removes all header fields, and the requests have none. The function
/// checks each field as uapi16_contents_object_add_http_header() checks its
/// arguments. On failure, the object is unchanged. `headers` may point to
/// names and values that the object itself returned.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: A field has a name or a value that is NULL or not UTF-8.
/// - EINVAL: Two fields have the same name, ignoring case.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_http_headers(
    contents: *mut uapi16_contents_object,
    headers: *const uapi16_http_header_t,
    n_headers: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `headers` is NULL, or aligned and
    // valid for the read of `n_headers` header fields unless that count is 0
    // or more than anything in memory holds. Their names and values are
    // strings, and none of it changes during the call, but for what the
    // call frees itself.
    let headers = unsafe { HttpHeaders::new(headers, n_headers) };
    let headers = headers.copy();
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_http_headers(headers?)) }
}

/// uapi16_contents_object_add_http_header() adds the header field `name`
/// with the value `value` to the HTTP requests for the data at the URL. If
/// the object already has a field of that name, ignoring case, the function
/// sets the name of that field to `name` and its value to `value`. A writer
/// accepts header fields only with a URL, and only names that HTTP allows
/// and values without a line break. It writes them in the order of their
/// names, so a reader returns them in that order.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` or `value` is NULL or not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_add_http_header(
    contents: *mut uapi16_contents_object,
    name: *const c_char,
    value: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `name` and `value` are NULL or
    // strings that do not change during the call.
    let (name, value) = unsafe { (Text::new(name), Text::new(value)) };
    let (name, value) = (text_in(name), value.wiped());
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.add_http_header(name?, value?)) }
}

/// uapi16_contents_object_http_headers() stores in `*ret_count` the number
/// of header fields that the object has for the HTTP requests for the data.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_http_headers(
    contents: *const uapi16_contents_object,
    ret_count: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_count, uapi16_contents_object::http_headers) }
}

/// uapi16_contents_object_http_header() stores in `*ret_http_header` the
/// header field at `index`, counting from 0 in their order. The strings
/// belong to the object, and stay valid until its header fields change or
/// the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `index` is not smaller than the number that
///   uapi16_contents_object_http_headers() stores.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_http_header(
    contents: *const uapi16_contents_object,
    index: usize,
    ret_http_header: *mut uapi16_http_header_t,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_http_header` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_http_header, |object| object.http_header(index)) }
}

/// uapi16_contents_object_set_extensions() replaces the extension fields of
/// the contents object with the `n_extensions` fields at `extensions`, as
/// uapi16_file_object_set_extensions() does for a file object.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A field has a name or a value
///   that uapi16_contents_object_add_extension() refuses, or two fields have
///   the same name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_extensions(
    contents: *mut uapi16_contents_object,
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
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { contents.as_mut() };
    let set = match object {
        Some(object) if reterr_error.is_clear() => extensions.and_then(|extensions| object.set_extensions(extensions)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// uapi16_contents_object_add_extension() adds the extension field `name`
/// with the JSON text `value` as its value, or sets the value if the object
/// already has the field, as uapi16_file_object_add_extension() does for a
/// file object.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` or `value` is NULL,
///   `name` is not the name of an extension field, or `value` is not a JSON
///   value that a reader accepts, see uapi16_file_object_add_extension().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_add_extension(
    contents: *mut uapi16_contents_object,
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
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { contents.as_mut() };
    let added = match object {
        Some(object) if reterr_error.is_clear() => field.and_then(|(name, value)| object.add_extension(name, value)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// uapi16_contents_object_extensions() stores in `*ret_count` the number of
/// extension fields of the object.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_extensions(
    contents: *const uapi16_contents_object,
    ret_count: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_count, uapi16_contents_object::extensions) }
}

/// uapi16_contents_object_extension() stores in `*ret_extension` the
/// extension field at `index`, counting from 0 in the order of the names.
/// The name and the value belong to the object, and stay valid until its
/// extension fields change or the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `index` is not smaller than the number that
///   uapi16_contents_object_extensions() stores.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_extension(
    contents: *const uapi16_contents_object,
    index: usize,
    ret_extension: *mut uapi16_extension_t,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_extension` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_extension, |object| object.extension(index)) }
}

/// uapi16_contents_object_extension_value() stores in `*ret_value` the value
/// of the extension field `name`. The value belongs to the object, and
/// stays valid until its extension fields change or the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is NULL or not UTF-8.
/// - ENODATA: The object has no extension field of that name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_extension_value(
    contents: *const uapi16_contents_object,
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
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_value` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_value, |object| object.extension_value(name?)) }
}
