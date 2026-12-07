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
}

/// A contents object: one place the data of a file object can be taken
/// from, and how the data is stored there. Made by
/// uapi16_contents_object_new(), and freed by uapi16_contents_object_free().
/// A file object lends its own, see uapi16_file_object_contents_object().
///
/// It names one place at most: a file next to the manifest, a URL, or the
/// data itself, which the manifest carries as a literal. One that names
/// none has the data in the file of the file object's own name next to the
/// manifest. The data can be stored in an encoding, such as gzip. The
/// encoded size and hash are those of the data as it is stored, and the
/// original ones those of all of the decoded data. The data of the file
/// object is the part of the decoded data that starts at the offset.
///
/// A setter stores what it is given and checks the call alone, as a setter
/// of a file object does, and a writer checks the contents objects with the
/// file object they belong to. A getter of a field that the object does not
/// have fails with -ENODATA and stores nothing. What a reader filled in
/// reads like any other value: the sizes and the hashes that follow from
/// other fields. A setter of the place, the encoding, a size or a hash
/// takes those away, as they may no longer follow. A setter says what takes
/// its field away, where the object can do without it.
///
/// The object keeps a copy of every string and of all bytes it is given.
#[derive(Debug)]
pub(super) struct uapi16_contents_object {
    pub(super) contents: ContentsObject,
    texts: ContentsTexts,
    pub(super) process: Process,
}

impl Object for uapi16_contents_object {}

impl uapi16_contents_object {
    /// The object of this process for the contents object `contents`.
    pub(super) fn of(contents: ContentsObject) -> uapi16_contents_object {
        uapi16_contents_object {
            contents,
            texts: ContentsTexts::default(),
            process: Process::current(),
        }
    }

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

    /// What uapi16_contents_object_set_file() does. NULL names no place,
    /// and the empty name is that of the root, which is no file next to a
    /// manifest.
    pub(super) fn set_file(&mut self, file: Text<'_>) -> Result<(), uapi16_error> {
        let Some(file) = file.optional() else {
            return self.set_location(ContentsLocation::Implied);
        };
        let file = FilePath::from_text(file)?;
        self.set_location(ContentsLocation::File(file.to_owned()))
    }

    /// What uapi16_contents_object_file() stores.
    pub(super) fn file(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.file, self.contents()?.file().map(FilePath::as_str))
    }

    /// What uapi16_contents_object_set_url() does. NULL takes the URL
    /// away, and names no place, as it does for a file.
    pub(super) fn set_url(&mut self, url: Text<'_>) -> Result<(), uapi16_error> {
        let Some(url) = url.optional() else {
            return self.set_location(ContentsLocation::Implied);
        };
        let url = text_in(url)?;
        self.set_location(ContentsLocation::Url(url))
    }

    /// What uapi16_contents_object_url() stores.
    pub(super) fn url(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.url, self.contents()?.url())
    }

    /// What uapi16_contents_object_set_literal() does. None for NULL takes
    /// the literal away, and names no place, as it does for a file.
    pub(super) fn set_literal(&mut self, data: Option<Bytes<'_>>) -> Result<(), uapi16_error> {
        let Some(data) = data else {
            return self.set_location(ContentsLocation::Implied);
        };
        let data = data.get()?.to_vec();
        self.set_location(ContentsLocation::Literal(data))
    }

    /// What uapi16_contents_object_literal() stores.
    fn literal(&self) -> Result<&[u8], uapi16_error> {
        self.contents()?.literal().ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_contents_object_set_encoding() does: NULL takes the
    /// encoding away.
    pub(super) fn set_encoding(&mut self, encoding: Text<'_>) -> Result<(), uapi16_error> {
        let encoding = encoding.optional().map(text_in).transpose()?;
        self.contents_mut()?.set_encoding(encoding);
        self.texts.encoding.reset();
        Ok(())
    }

    /// What uapi16_contents_object_encoding() stores.
    fn encoding(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.encoding, self.contents()?.encoding())
    }

    /// What uapi16_contents_object_set_http_headers() does: the object has
    /// the header fields `headers` in place of those it had, and none for
    /// NULL. What the call is given is checked first, then the process, and
    /// the names and the values are copied only after both, and before
    /// anything changes, as they can be the object's own: a call that fails
    /// leaves no copy of a value behind.
    pub(super) fn set_http_headers(&mut self, headers: HttpHeaders<'_>) -> Result<(), uapi16_error> {
        let headers = headers.checked()?;
        let contents = self.contents_mut()?;
        let headers = headers
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        contents.set_http_headers(headers.collect())?;
        // The strings that were handed out are those of the fields it had.
        // The next call that hands one out makes them anew.
        self.texts.http_headers.reset();
        Ok(())
    }

    /// What uapi16_contents_object_add_http_header() does. What the call is
    /// given is checked first, then the process, and the value is copied
    /// only after both, into the copy the object keeps: a call that fails
    /// leaves no copy of it behind.
    pub(super) fn add_http_header(&mut self, name: Text<'_>, value: Text<'_>) -> Result<(), uapi16_error> {
        let name = text_in(name)?;
        let value = value.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        let contents = self.contents_mut()?;
        let field = contents.add_http_header_numbered(name, value.to_owned());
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

/// Makes a contents object that names no place and says nothing else, and
/// stores it in `ret_contents`: the data is in the file of the file object's
/// own name next to the manifest, from its start, as it is stored.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_new(ret_contents: *mut *mut uapi16_contents_object) -> c_int {
    let made = if ret_contents.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_contents_object::of(ContentsObject::default()))
    };
    // SAFETY: by the rules of the caller `ret_contents` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_contents_object::returned(made, ret_contents, ErrorPlace::NONE) }
}

/// Frees a contents object. NULL is fine. Returns NULL. A contents object
/// of uapi16_file_object_contents_object() belongs to its file object and
/// is not freed with this.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_contents_object_free(
    contents: *mut uapi16_contents_object,
) -> *mut uapi16_contents_object {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_contents_object::free(contents) }
}

/// Says that the data is in the file `file` next to the manifest, in place
/// of the place the object named. `file` is a path relative to the
/// directory of the manifest, which follows the rules of the name of a file
/// object: UTF-8 of 1 to UAPI16_NAME_MAX bytes without control characters
/// and without Unicode noncharacters, and components separated by single
/// slashes, none of them empty, "." or "..". So it never leads out of that
/// directory. Its first component can be "Uapi16Manifest" or begin with
/// "Uapi16Manifest.", which no name of a file object can: such a file
/// belongs to the manifest, and can hold the data of file objects. One that
/// breaks a rule fails with UAPI16_ERROR_INVALID_ARGUMENT, and
/// uapi16_error_name_problem() says which. A `file` of NULL names no place:
/// the data is in the file of the file object's own name then.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_file(
    contents: *mut uapi16_contents_object,
    file: *const c_char,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { contents.as_mut() };
    // SAFETY: by the rules of the caller `file` is NULL or a string that
    // does not change during the call.
    let file = unsafe { Text::new(file) };
    let set = match object {
        Some(object) if reterr_error.is_clear() => object.set_file(file),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// Stores the file next to the manifest that the data is in in `ret_file`.
/// -ENODATA where the object names none. The string belongs to the object.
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

/// Says that the data is at the URL `url`, in place of the place the object
/// named. The specification has http and https URLs alone, but a writer
/// takes a URL of any scheme, as a reader does: an absolute URI, a scheme
/// and a colon in front of what else it has. A consumer refuses what it
/// can't fetch. A `url` of NULL names no place, as a `file` of NULL does.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_url(
    contents: *mut uapi16_contents_object,
    url: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `url` is NULL or a string that does
    // not change during the call.
    let url = unsafe { Text::new(url) };
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_url(url)) }
}

/// Stores the URL the data is at in `ret_url`. -ENODATA where the object names
/// none. The string belongs to the object.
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

/// Says that the data is the `size` bytes at `data`, which the manifest
/// carries itself, in place of the place the object named. The bytes need
/// not be UTF-8, and no NUL ends them. A `data` of NULL names no place, as a
/// `file` of NULL does, whatever the size is. Data of no bytes is any other
/// pointer with the size 0.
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
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_literal(data)) }
}

/// Stores the data that the manifest carries itself in `ret_literal`, and its
/// size in `ret_size`. No NUL ends the bytes. -ENODATA where the object names
/// no literal. The bytes belong to the object.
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

/// Sets the encoding the data is stored in, an HTTP content coding such as
/// "gzip". A writer takes a name in lower case, but not an empty one. It
/// takes "identity", which stands for no encoding, as a reader does, and a
/// consumer refuses it. An `encoding` of NULL takes it away: the data is
/// stored as it is then.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_encoding(
    contents: *mut uapi16_contents_object,
    encoding: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `encoding` is NULL or a string that
    // does not change during the call.
    let encoding = unsafe { Text::new(encoding) };
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_encoding(encoding)) }
}

/// Stores the encoding the data is stored in in `ret_encoding`. -ENODATA where
/// it is stored as it is. The string belongs to the object.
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

/// Sets the size of the data as it is stored, in bytes. UAPI16_SIZE_NONE, a
/// size no manifest has, takes it away.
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

/// Stores the size of the data as it is stored in `ret_encoded_size`, in
/// bytes.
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

/// Sets the SHA-256 hash of the data as it is stored to the one at
/// `sha256`. A `sha256` of NULL takes it away.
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

/// Stores the SHA-256 hash of the data as it is stored in
/// `ret_encoded_sha256`.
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

/// Sets the size of all of the decoded data, in bytes. The data of the file
/// object can be a part of it. UAPI16_SIZE_NONE, a size no manifest has,
/// takes it away.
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

/// Stores the size of all of the decoded data in `ret_original_size`, in
/// bytes.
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

/// Sets the SHA-256 hash of all of the decoded data to the one at `sha256`.
/// A `sha256` of NULL takes it away.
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

/// Stores the SHA-256 hash of all of the decoded data in
/// `ret_original_sha256`.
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

/// Sets where the data of the file object starts in the decoded data. 0 is
/// the start, which is where it starts in an object that was given no
/// offset, and takes the offset away: a writer writes none then.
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

/// Stores where the data of the file object starts in the decoded data in
/// `ret_offset`. An object without an offset stores 0, the start, which
/// uapi16_contents_object_set_offset() takes as none.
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

/// Sets the header fields of the HTTP requests for the data to the
/// `n_headers` at `headers`, in their order, in place of those the object
/// has. NULL takes them all away, whatever `n_headers` is, and so does an
/// `n_headers` of 0: the requests have none then. Each field is checked as
/// uapi16_contents_object_add_http_header() checks its arguments, and a
/// name that comes twice, whatever its case, fails with -EINVAL. A call
/// that fails changes nothing. The object keeps a copy of every name and
/// value, and they can be those it handed out. A value can carry a
/// credential, so the object overwrites the values it replaces with
/// zeroes, and so it does with every value it frees.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_contents_object_set_http_headers(
    contents: *mut uapi16_contents_object,
    headers: *const uapi16_http_header_t,
    n_headers: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `headers` is NULL or valid for the
    // read of `n_headers` header fields, whose names and values are
    // strings, and none of it changes during the call, but for what the
    // call frees itself.
    let headers = unsafe { HttpHeaders::new(headers, n_headers) };
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.set_http_headers(headers)) }
}

/// Adds the header field `name` with the value `value` to the HTTP requests
/// for the data at the URL, or gives the field of that name, whatever its
/// case, the name `name` and the value `value` where the object has it
/// already. A writer takes header fields only with a URL, with names that
/// HTTP allows and values without a line break. It writes them in the order
/// of their names, so a reader hands them out in that order. A value can
/// carry a credential, so the object overwrites the one it replaces with
/// zeroes, and so it does with every value it frees.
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
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::change(contents, |object| object.add_http_header(name, value)) }
}

/// Stores in `ret_count` how many header fields the object has for the HTTP
/// requests for the data.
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

/// Stores in `ret_http_header` header field number `index`, counting from 0 in
/// their order. An `index` that is not below the count of
/// uapi16_contents_object_http_headers() fails with -EINVAL. The strings
/// belong to the object and live until it is changed or freed. The value
/// is overwritten with zeroes then, as the one the object keeps is.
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
