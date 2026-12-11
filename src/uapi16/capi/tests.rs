// SPDX-License-Identifier: LGPL-2.1-or-later
//! The tests of the C API.

use super::*;
use super::{sha256_context::*, writer::*};
use crate::seeded::{self, Case, Judging, Manifest};
use crate::testing::{Random, TempDir};
use crate::{ExtensionName, ExtensionValue, NameBuf, SignatureVerifier};
use std::fs;
use std::io::Seek;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};

impl Process {
    /// A process that is not the one that is running. None where
    /// nothing tells the one that is running from another, as under
    /// Miri, which has no page for that.
    fn elsewhere() -> Option<Process> {
        match Process::current() {
            Process::Known(generation) => generation.checked_add(1).map(Process::Known),
            Process::Spent | Process::Untold => None,
        }
    }
}

impl uapi16_manifest_options {
    /// The features the options record.
    fn features(&self) -> Features {
        self.options.features
    }

    /// The manifest of the tree `top`, written to `fd` with the walk of
    /// `flags`: what uapi16_manifest_writer_open(),
    /// uapi16_manifest_writer_add_tree() and
    /// uapi16_manifest_writer_finish() do.
    fn write_manifest(
        &self,
        fd: Descriptor<'_>,
        top: Descriptor<'_>,
        flags: uapi16_add_flags_t,
    ) -> Result<uapi16_manifest_report, uapi16_error> {
        // SAFETY: the writer is dropped before this returns, and the
        // descriptor is open for that long, as whoever made `fd` said.
        let mut writer = unsafe { self.open(fd) }?;
        writer.add_tree(top, flags)?;
        writer.finish()
    }

    /// The manifest of the tree `top` in a new file `name` in the
    /// directory `dir`, with the walk of `flags`: what
    /// uapi16_manifest_writer_create_at(),
    /// uapi16_manifest_writer_add_tree() and
    /// uapi16_manifest_writer_finish() do.
    fn create_manifest(
        &self,
        dir: Descriptor<'_>,
        name: Text<'_>,
        top: Descriptor<'_>,
        flags: uapi16_add_flags_t,
    ) -> Result<uapi16_manifest_report, uapi16_error> {
        let name = uapi16_manifest_options::file_name(name)?;
        // SAFETY: the writer is dropped before this returns, and the
        // descriptor is open for that long, as whoever made `dir` said.
        let mut writer = unsafe { self.create_at(dir, name) }?;
        writer.add_tree(top, flags)?;
        writer.finish()
    }
}

impl uapi16_writer {
    /// A writer of records of the manifest it writes to `fd`, which began
    /// it with `root`: what uapi16_writer_open() and uapi16_writer_begin()
    /// do, or the error of the first of them that failed.
    ///
    /// # Safety
    ///
    /// As for [`uapi16_writer::open`].
    unsafe fn begun(
        fd: Descriptor<'_>,
        root: Option<&uapi16_file_object>,
        callback: SignedPartFn,
    ) -> Result<uapi16_writer, uapi16_error> {
        // SAFETY: as the caller says.
        let mut writer = unsafe { uapi16_writer::open(fd) }?;
        if !callback.is_none() {
            writer.set_signed_part_fn(callback)?;
        }
        writer.begin(root)?;
        Ok(writer)
    }
}

/// What uapi16_writer_open() and uapi16_writer_begin() do together, for the
/// tests of what a writer writes once it began: returns what the first of
/// them that fails returns, with its error in `reterr_error`, and stores
/// the writer in `ret_writer` only where both worked.
///
/// # Safety
///
/// As for the two calls.
unsafe fn new_and_begin(
    fd: c_int,
    root: *const uapi16_file_object,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_writer: *mut *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    let mut writer = ptr::null_mut();
    let out = if ret_writer.is_null() {
        ptr::null_mut()
    } else {
        &mut writer
    };
    // SAFETY: as the caller says, and the writer is freed once, where the
    // caller does not get it.
    unsafe {
        let made = uapi16_writer_open(fd, out, reterr_error);
        if made < 0 {
            return made;
        }
        if r#fn.is_some() {
            let set = uapi16_writer_set_signed_part_fn(writer, r#fn, userdata);
            if set < 0 {
                uapi16_writer_free(writer);
                return set;
            }
        }
        let begun = uapi16_writer_begin(writer, root, reterr_error);
        if begun < 0 {
            uapi16_writer_free(writer);
            return begun;
        }
        *ret_writer = writer;
        begun
    }
}

/// What uapi16_writer_open() and uapi16_writer_begin_signatures() do
/// together, for a writer without a callback, as [`new_and_begin`] has it.
///
/// # Safety
///
/// As for the two calls.
unsafe fn new_behind(fd: c_int, ret_writer: *mut *mut uapi16_writer, reterr_error: *mut *mut uapi16_error) -> c_int {
    let mut writer = ptr::null_mut();
    let out = if ret_writer.is_null() {
        ptr::null_mut()
    } else {
        &mut writer
    };
    // SAFETY: as the caller says.
    unsafe {
        let made = uapi16_writer_open(fd, out, reterr_error);
        if made < 0 {
            return made;
        }
        let begun = uapi16_writer_begin_signatures(writer, reterr_error);
        if begun < 0 {
            uapi16_writer_free(writer);
            return begun;
        }
        *ret_writer = writer;
        begun
    }
}

/// The descriptor of `file` as a caller in C passes it.
fn descriptor(file: &File) -> Descriptor<'_> {
    Descriptor::from(file.as_fd())
}

/// The string `text` as a caller in C passes it.
fn text(text: &CStr) -> Text<'_> {
    // SAFETY: the string ends in a NUL and stays as it is for as long as
    // it is borrowed.
    unsafe { Text::new(text.as_ptr()) }
}

/// The numbers C has for the features `features`, in their order.
fn numbers_of(features: Features) -> Vec<FeatureNumber> {
    let held = uapi16_feature_t::ALL
        .into_iter()
        .filter(|c| c.rust().is_some_and(|rust| features.contains(rust)));
    held.map(|c| c as FeatureNumber).collect()
}

/// The flags `stated`, of which those in `set` are set.
fn flags(stated: u64, set: u64) -> uapi16_flags_t {
    uapi16_flags_t { stated, set }
}

/// The bytes `bytes` as a caller in C passes them.
fn bytes(bytes: &[u8]) -> Bytes<'_> {
    // SAFETY: the bytes stay as they are for as long as they are
    // borrowed.
    unsafe { Bytes::new(bytes.as_ptr().cast(), bytes.len()) }
}

/// The extended attributes `xattrs` as a caller in C passes them.
fn xattrs(xattrs: &[uapi16_xattr_t]) -> Xattrs<'_> {
    // SAFETY: the attributes stay as they are for as long as they are
    // borrowed, and so do the names and values of those attribute()
    // makes, and of those an object hands out, which a test passes
    // before it changes the object.
    unsafe { Xattrs::new(xattrs.as_ptr(), xattrs.len()) }
}

/// The extended attribute `name` with the value `value`, as a caller
/// in C makes it.
fn attribute(name: &'static CStr, value: &'static [u8]) -> uapi16_xattr_t {
    uapi16_xattr_t {
        name: name.as_ptr(),
        value: value.as_ptr().cast(),
        size: value.len(),
    }
}

/// The header fields `headers` as a caller in C passes them.
fn headers(headers: &[uapi16_http_header_t]) -> HttpHeaders<'_> {
    // SAFETY: the header fields stay as they are for as long as they are
    // borrowed, and so do the names and values of those http_header()
    // makes, and of those an object hands out, which a test passes
    // before it changes the object.
    unsafe { HttpHeaders::new(headers.as_ptr(), headers.len()) }
}

/// The header field `name` with the value `value`, as a caller in C
/// makes it.
fn http_header(name: &'static CStr, value: &'static CStr) -> uapi16_http_header_t {
    uapi16_http_header_t {
        name: name.as_ptr(),
        value: value.as_ptr(),
    }
}

/// The extension fields `extensions` as a caller in C passes them.
fn extension_list(extensions: &[uapi16_extension_t]) -> ExtensionList<'_> {
    // SAFETY: the fields stay as they are for as long as they are
    // borrowed, and so do the names and values of those extension()
    // makes.
    unsafe { ExtensionList::new(extensions.as_ptr(), extensions.len()) }
}

/// The extension field `name` with the JSON text `value`, as a caller in C
/// makes it.
fn extension(name: &'static CStr, value: &'static CStr) -> uapi16_extension_t {
    uapi16_extension_t {
        name: name.as_ptr(),
        value: value.as_ptr(),
    }
}

/// The five extension calls of one kind of object, as C calls them.
struct ExtensionCalls<O> {
    set: unsafe extern "C" fn(*mut O, *const uapi16_extension_t, usize, *mut *mut uapi16_error) -> c_int,
    add: unsafe extern "C" fn(*mut O, *const c_char, *const c_char, *mut *mut uapi16_error) -> c_int,
    count: unsafe extern "C" fn(*const O, *mut usize) -> c_int,
    get: unsafe extern "C" fn(*const O, usize, *mut uapi16_extension_t) -> c_int,
    value: unsafe extern "C" fn(*const O, *const c_char, *mut *const c_char) -> c_int,
}

/// Those of file objects.
const FILE_EXTENSIONS: ExtensionCalls<uapi16_file_object> = ExtensionCalls {
    set: uapi16_file_object_set_extensions,
    add: uapi16_file_object_add_extension,
    count: uapi16_file_object_extensions,
    get: uapi16_file_object_extension,
    value: uapi16_file_object_extension_value,
};

/// Those of contents objects.
const CONTENTS_EXTENSIONS: ExtensionCalls<uapi16_contents_object> = ExtensionCalls {
    set: uapi16_contents_object_set_extensions,
    add: uapi16_contents_object_add_extension,
    count: uapi16_contents_object_extensions,
    get: uapi16_contents_object_extension,
    value: uapi16_contents_object_extension_value,
};

/// Those of signature objects.
const SIGNATURE_EXTENSIONS: ExtensionCalls<uapi16_signature_object> = ExtensionCalls {
    set: uapi16_signature_object_set_extensions,
    add: uapi16_signature_object_add_extension,
    count: uapi16_signature_object_extensions,
    get: uapi16_signature_object_extension,
    value: uapi16_signature_object_extension_value,
};

impl<O> ExtensionCalls<O> {
    /// The extension fields of the object `object` points to, by number,
    /// each as the getter by number and the one by name hand it out, which
    /// are one string for the value.
    ///
    /// # Safety
    ///
    /// `object` is an object of the C API of this kind, which nothing
    /// changes during the call.
    unsafe fn fields(&self, object: *const O) -> Vec<(String, String)> {
        // SAFETY: `object` is as the caller says, and what the calls
        // store into are locals. The strings the getters hand out are
        // read before anything changes the object.
        unsafe {
            let count = got(self.count, object).unwrap();
            let mut fields = Vec::new();
            for index in 0..count {
                let mut field = MaybeUninit::uninit();
                assert_eq!((self.get)(object, index, field.as_mut_ptr()), 0);
                let field = field.assume_init();
                let mut value = ptr::null();
                assert_eq!((self.value)(object, field.name, &mut value), 0);
                assert_eq!(value, field.value);
                let text = |text| CStr::from_ptr(text).to_str().unwrap().to_owned();
                fields.push((text(field.name), text(field.value)));
            }
            fields
        }
    }

    /// Runs the calls through the pointer `object`, of an object of this
    /// kind without extension fields, and leaves it none.
    ///
    /// # Safety
    ///
    /// `object` is an object of the C API of this kind, which nothing else
    /// uses during the call.
    unsafe fn check(&self, object: *mut O) {
        let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let mut handed_out = uapi16_extension_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        let mut value: *const c_char = ptr::null();
        let mut count = 77;
        // SAFETY: `object` is as the caller says, the lists are as long as
        // they say, the strings are literals or those the object handed
        // out, which a call reads before it changes the object, and what the
        // calls store into are locals.
        unsafe {
            assert!(self.fields(object).is_empty());
            assert_eq!((self.get)(object, 0, &mut handed_out), -libc::EINVAL);
            assert_eq!((self.value)(object, c"xA".as_ptr(), &mut value), -libc::ENODATA);

            // A list in place of the fields, which come in the order of
            // their names, and an add.
            let list = [extension(c"xB", c" [ 2 ] "), extension(c"xA", c"1")];
            assert_eq!((self.set)(object, list.as_ptr(), list.len(), ptr::null_mut()), 0);
            assert_eq!(
                (self.add)(object, c"xC".as_ptr(), c"{ \"a\" : null }".as_ptr(), ptr::null_mut()),
                0
            );
            assert_eq!((self.add)(object, c"xA".as_ptr(), c"1.0".as_ptr(), ptr::null_mut()), 0);
            let fields = [field("xA", "1.0"), field("xB", "[2]"), field("xC", r#"{"a":null}"#)];
            assert_eq!(self.fields(object), fields);

            // What is not valid fails, and changes nothing: a name that
            // is not of the form x<Vendor>Foobar, a value that a reader
            // refuses, either not UTF-8, NULL, a name twice in a list and
            // a count that nothing in memory has, for which nothing is
            // read.
            for (name, value) in [(c"xa", c"1"), (c"xD", c"null"), (c"\xff", c"1"), (c"xD", c"\"\xff\"")] {
                assert_eq!(
                    (self.add)(object, name.as_ptr(), value.as_ptr(), ptr::null_mut()),
                    -libc::EINVAL
                );
                let list = [extension(c"xE", c"1"), extension(name, value)];
                assert_eq!(
                    (self.set)(object, list.as_ptr(), list.len(), ptr::null_mut()),
                    -libc::EINVAL
                );
            }
            assert_eq!(
                (self.add)(object, ptr::null(), c"1".as_ptr(), ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                (self.add)(object, c"xD".as_ptr(), ptr::null(), ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                (self.add)(ptr::null_mut(), c"xD".as_ptr(), c"1".as_ptr(), ptr::null_mut()),
                -libc::EINVAL
            );
            let twice = [extension(c"xE", c"1"), extension(c"xE", c"2")];
            assert_eq!(
                (self.set)(object, twice.as_ptr(), twice.len(), ptr::null_mut()),
                -libc::EINVAL
            );
            let nameless = [uapi16_extension_t {
                name: ptr::null(),
                value: c"1".as_ptr(),
            }];
            assert_eq!((self.set)(object, nameless.as_ptr(), 1, ptr::null_mut()), -libc::EINVAL);
            for huge in [usize::MAX / size_of::<uapi16_extension_t>() + 1, usize::MAX] {
                assert_eq!((self.set)(object, twice.as_ptr(), huge, ptr::null_mut()), -libc::EINVAL);
            }
            assert_eq!(
                (self.set)(ptr::null_mut(), list.as_ptr(), list.len(), ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(self.fields(object), fields);

            // A getter needs a pointer to store into, and a name that is UTF-8,
            // and one that is not valid stores nothing.
            assert_eq!((self.count)(object, ptr::null_mut()), -libc::EINVAL);
            assert_eq!((self.count)(ptr::null(), &mut count), -libc::EINVAL);
            assert_eq!((self.get)(object, 0, ptr::null_mut()), -libc::EINVAL);
            assert_eq!((self.get)(object, 3, &mut handed_out), -libc::EINVAL);
            assert_eq!((self.get)(ptr::null(), 0, &mut handed_out), -libc::EINVAL);
            assert_eq!((self.value)(object, c"xA".as_ptr(), ptr::null_mut()), -libc::EINVAL);
            assert_eq!((self.value)(object, ptr::null(), &mut value), -libc::EINVAL);
            assert_eq!((self.value)(object, c"xA\xff".as_ptr(), &mut value), -libc::EINVAL);
            assert_eq!((self.value)(ptr::null(), c"xA".as_ptr(), &mut value), -libc::EINVAL);
            assert_eq!((self.value)(object, c"xa".as_ptr(), &mut value), -libc::ENODATA);
            assert!(count == 77 && handed_out.name.is_null() && value.is_null());

            // After its x and its capital letter a name can hold any
            // printable ASCII character, a space and a tilde too.
            for name in [c"xA ", c"xA~"] {
                assert_eq!((self.add)(object, name.as_ptr(), c"1".as_ptr(), ptr::null_mut()), 0);
            }
            assert_eq!(self.fields(object).len(), fields.len() + 2);

            // NULL takes the fields away, whatever the count is, and so
            // does a count of 0, for which nothing is read.
            assert_eq!((self.set)(object, ptr::null(), 5, ptr::null_mut()), 0);
            assert!(self.fields(object).is_empty());
            assert_eq!((self.add)(object, c"xA".as_ptr(), c"1".as_ptr(), ptr::null_mut()), 0);
            let dangling = NonNull::<uapi16_extension_t>::dangling();
            assert_eq!((self.set)(object, dangling.as_ptr(), 0, ptr::null_mut()), 0);
            assert!(self.fields(object).is_empty());
        }
    }

    /// Hands the object `object` points to its own names and values: a
    /// list that fails, and one with the values swapped, which frees all
    /// of them, then a field that gets its own value again, which frees
    /// that, and another field that gets it by its name.
    ///
    /// # Safety
    ///
    /// `object` is an object of the C API of this kind, which nothing else
    /// uses during the call.
    unsafe fn own_strings(&self, object: *mut O) {
        let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let mut handed_out = uapi16_extension_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        let mut value: *const c_char = ptr::null();
        // SAFETY: `object` is as the caller says, the lists are as long as
        // they say, the strings are literals or those the object handed
        // out, which a call reads before it changes the object, and what the
        // calls store into are locals.
        unsafe {
            let list = [extension(c"xA", c"1.0"), extension(c"xB", c" [ 2 ] ")];
            assert_eq!((self.set)(object, list.as_ptr(), list.len(), ptr::null_mut()), 0);
            let mut own = [handed_out; 2];
            for (index, own) in own.iter_mut().enumerate() {
                assert_eq!((self.get)(object, index, own), 0);
            }
            let twice = [own[0], own[0]];
            assert_eq!(
                (self.set)(object, twice.as_ptr(), twice.len(), ptr::null_mut()),
                -libc::EINVAL
            );
            let swapped = [
                uapi16_extension_t {
                    value: own[1].value,
                    ..own[0]
                },
                uapi16_extension_t {
                    value: own[0].value,
                    ..own[1]
                },
            ];
            assert_eq!((self.set)(object, swapped.as_ptr(), swapped.len(), ptr::null_mut()), 0);
            assert_eq!(self.fields(object), [field("xA", "[2]"), field("xB", "1.0")]);
            assert_eq!((self.get)(object, 1, &mut handed_out), 0);
            assert_eq!(
                (self.add)(object, handed_out.name, handed_out.value, ptr::null_mut()),
                0
            );
            assert_eq!((self.value)(object, c"xB".as_ptr(), &mut value), 0);
            assert_eq!((self.add)(object, c"xA".as_ptr(), value, ptr::null_mut()), 0);
            assert_eq!(self.fields(object), [field("xA", "1.0"), field("xB", "1.0")]);
        }
    }

    /// Runs the add and the set calls through the pointer `object`, of an
    /// object of this kind without extension fields, with what they refuse,
    /// and checks each error: its problems, and what it says, with the byte
    /// where a value breaks a rule and the field of a list. The object keeps
    /// none.
    ///
    /// # Safety
    ///
    /// `object` is an object of the C API of this kind, which nothing else
    /// uses during the call.
    unsafe fn check_errors(&self, object: *mut O) {
        use uapi16_manifest_problem_t::*;
        let deep = CString::new(format!("{}{}", "[".repeat(125), "]".repeat(125))).unwrap();
        // A string one byte longer than a record, with `first` behind its
        // quote.
        let too_large = |first: u8| {
            let mut text = vec![b'a'; UAPI16_RECORD_SIZE_MAX + 1];
            (text[0], text[1], text[UAPI16_RECORD_SIZE_MAX]) = (b'"', first, b'"');
            CString::new(text).unwrap()
        };
        let not_utf8 = uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NOT_UTF8 as u64;
        let control = uapi16_name_problem_t::UAPI16_NAME_PROBLEM_CONTROL_CHARACTER as u64;
        let (json, twice, string, record) = (
            UAPI16_MANIFEST_PROBLEM_NOT_JSON as u64,
            UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY as u64,
            UAPI16_MANIFEST_PROBLEM_INVALID_STRING as u64,
            UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE as u64,
        );
        // Each name and value, the field a list names in its error, the name
        // problem and the manifest problem of the error, and what it says.
        let refused: [(&CStr, &CStr, &str, u64, u64, &str); 14] = [
            (c"xa", c"1", "1", 0, 0, "'xa' is not an extension name"),
            // A key that only differs from a field by case, which a reader
            // refuses, is no name either: a name has an x and a capital
            // letter in front, and no field starts with an x.
            (c"Size", c"1", "1", 0, 0, "'Size' is not an extension name"),
            // A name is printable ASCII, as every key of an object that the
            // specification defines keys for is. A string of the form, x, a
            // capital letter and then ASCII, that contains a control
            // character breaks the rule of a name that the name of a file
            // object would break.
            (c"xA\xc3\xa9", c"1", "1", 0, 0, "'xA\u{e9}' is not an extension name"),
            (
                c"xA\x01",
                c"1",
                "1",
                control,
                0,
                "'xA\\u{1}' is not an extension name: name contains a control character",
            ),
            (
                c"xA\x1f",
                c"1",
                "1",
                control,
                0,
                "'xA\\u{1f}' is not an extension name: name contains a control character",
            ),
            (
                c"xA\x7f",
                c"1",
                "1",
                control,
                0,
                "'xA\\u{7f}' is not an extension name: name contains a control character",
            ),
            (
                c"xA\xef\xbf\xbf",
                c"1",
                "1",
                0,
                0,
                "'xA\\u{ffff}' is not an extension name",
            ),
            (
                c"xA\xff",
                c"1",
                "1",
                not_utf8,
                0,
                "not an extension name: name is not UTF-8",
            ),
            (
                c"xA",
                c"null",
                "xA",
                0,
                0,
                "the value is null, which no extension field has",
            ),
            (
                c"xA",
                c" [1,\xff]",
                "xA",
                0,
                UAPI16_MANIFEST_PROBLEM_NOT_UTF8 as u64,
                "the value is not UTF-8 at byte 4",
            ),
            (
                c"xA",
                c"[1,]",
                "xA",
                0,
                json,
                "the value is not valid JSON: trailing comma at byte 3",
            ),
            (
                c"xA",
                c"[1e400]",
                "xA",
                0,
                json,
                "the value is not valid JSON: number out of range at byte 5",
            ),
            (
                c"xA",
                c"{\"a\":1,\"a\":2}",
                "xA",
                0,
                twice,
                "the value has a key twice in an object: duplicate key at byte 10",
            ),
            (
                c"xA",
                c"[\"\\u0000\"]",
                "xA",
                0,
                string,
                "the value has an invalid string: NUL in string at byte 9",
            ),
        ];
        let mut e: *mut uapi16_error = ptr::null_mut();
        // SAFETY: `object` is as the caller says, the lists are as long as
        // they say, the strings are literals or locals, and what the calls
        // store into are locals. Each error is freed once.
        unsafe {
            for (name, value, field, name_problem, problem, message) in refused {
                assert_eq!((self.add)(object, name.as_ptr(), value.as_ptr(), &mut e), -libc::EINVAL);
                check_refused(&mut e, name_problem, problem, message);
                let list = [
                    extension(c"xE", c"1"),
                    uapi16_extension_t {
                        name: name.as_ptr(),
                        value: value.as_ptr(),
                    },
                ];
                assert_eq!((self.set)(object, list.as_ptr(), list.len(), &mut e), -libc::EINVAL);
                check_refused(
                    &mut e,
                    name_problem,
                    problem,
                    &format!("extension field {}: {}", field, message),
                );
            }
            assert_eq!((self.add)(object, c"xA".as_ptr(), deep.as_ptr(), &mut e), -libc::EINVAL);
            check_refused(
                &mut e,
                0,
                json,
                "the value is not valid JSON: recursion limit exceeded at byte 124",
            );

            // A string that no record holds is refused before it is read,
            // also where it is not UTF-8. Miri would take minutes to copy
            // it, and the copy is the one of every value above.
            let message = "the value exceeds 4194304 bytes";
            let firsts: &[u8] = if cfg!(miri) { &[] } else { &[b'a', 0xff] };
            for &first in firsts {
                let large = too_large(first);
                assert_eq!(
                    (self.add)(object, c"xA".as_ptr(), large.as_ptr(), &mut e),
                    -libc::EINVAL
                );
                check_refused(&mut e, 0, record, message);
                let list = [
                    extension(c"xE", c"1"),
                    uapi16_extension_t {
                        name: c"xA".as_ptr(),
                        value: large.as_ptr(),
                    },
                ];
                assert_eq!((self.set)(object, list.as_ptr(), list.len(), &mut e), -libc::EINVAL);
                check_refused(&mut e, 0, record, &format!("extension field xA: {}", message));
            }

            // A name that comes twice, and a field with a name or a value
            // of NULL, which is refused as any NULL is, behind the field.
            let twice = [extension(c"xE", c"1"), extension(c"xE", c"2")];
            assert_eq!((self.set)(object, twice.as_ptr(), twice.len(), &mut e), -libc::EINVAL);
            check_refused(&mut e, 0, 0, "extension field xE: the name comes twice");
            let null = uapi16_error::misuse().message.to_str().unwrap().to_owned();
            for (name, value, field) in [(ptr::null(), c"1".as_ptr(), "1"), (c"xF".as_ptr(), ptr::null(), "xF")] {
                let list = [extension(c"xE", c"1"), uapi16_extension_t { name, value }];
                assert_eq!((self.set)(object, list.as_ptr(), list.len(), &mut e), -libc::EINVAL);
                check_refused(&mut e, 0, 0, &format!("extension field {}: {}", field, null));
            }

            // A `reterr_error` that holds an error takes no other, and the call
            // changes nothing.
            assert_eq!((self.add)(object, c"xa".as_ptr(), c"1".as_ptr(), &mut e), -libc::EINVAL);
            let held = e;
            assert_eq!((self.add)(object, c"xA".as_ptr(), c"1".as_ptr(), &mut e), -libc::EINVAL);
            assert_eq!((self.set)(object, twice.as_ptr(), 1, &mut e), -libc::EINVAL);
            assert_eq!(e, held);
            assert!(uapi16_error_free(e).is_null());
            assert!(self.fields(object).is_empty());
        }
    }
}

/// Checks that the error `error` holds is an error of an argument, which
/// has the name problem `name_problem` and the manifest problem `problem`
/// and says `message`, and frees it, which leaves `error` NULL.
///
/// # Safety
///
/// `error` holds an error of the C API, which nothing else frees.
unsafe fn check_refused(error: &mut *mut uapi16_error, name_problem: u64, problem: u64, message: &str) {
    // SAFETY: the error is as the caller says, and the message is read
    // before it is freed.
    unsafe {
        let error = mem::replace(error, ptr::null_mut());
        assert_eq!(
            uapi16_error_kind(error),
            uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT as u64
        );
        assert_eq!(uapi16_error_errno(error), libc::EINVAL);
        assert_eq!(uapi16_error_name_problem(error), name_problem);
        assert_eq!(uapi16_error_manifest_problem(error), problem);
        assert!(uapi16_error_field(error).is_null());
        assert_eq!(CStr::from_ptr(uapi16_error_message(error)).to_str(), Ok(message));
        assert!(uapi16_error_free(error).is_null());
    }
}

/// What the getter `get` of C stores for the object `object` points to, or
/// the errno it fails with.
///
/// # Safety
///
/// `get` is a getter of the C API, which stores a `T` where it
/// returns 0. `object` is NULL, or an object that nothing changes during
/// the call.
unsafe fn got<O, T>(get: unsafe extern "C" fn(*const O, *mut T) -> c_int, object: *const O) -> Result<T, c_int> {
    let mut value = MaybeUninit::uninit();
    // SAFETY: `object` is as the caller says, and `value` is room for a
    // `T`.
    match unsafe { get(object, value.as_mut_ptr()) } {
        // SAFETY: a getter that returns 0 stored a `T`.
        0 => Ok(unsafe { value.assume_init() }),
        r => Err(-r),
    }
}

/// The features the object `object` points to records, as
/// uapi16_file_object_has_feature() answers for each number from
/// UAPI16_FEATURE_NONE to one past the last feature, lowest first.
///
/// # Safety
///
/// `object` is NULL, or an object of the C API that nothing changes during
/// the call.
unsafe fn recorded(object: *const uapi16_file_object) -> Vec<FeatureNumber> {
    let numbers = 0..=uapi16_feature_t::ALL.len() as FeatureNumber + 1;
    numbers
        .filter(|&feature| {
            // SAFETY: `object` is as the caller says.
            unsafe { uapi16_file_object_has_feature(object, feature) }
        })
        .collect()
}

/// The same for the features whose fields the object `object` points to
/// has, as uapi16_file_object_has_stated_feature() answers for them.
///
/// # Safety
///
/// As for [`recorded`].
unsafe fn stated(object: *const uapi16_file_object) -> Vec<FeatureNumber> {
    let numbers = 0..=uapi16_feature_t::ALL.len() as FeatureNumber + 1;
    numbers
        .filter(|&feature| {
            // SAFETY: `object` is as the caller says.
            unsafe { uapi16_file_object_has_stated_feature(object, feature) }
        })
        .collect()
}

/// A copy of the bytes the getter `get` of C stores for the object
/// `object` points to, or the errno it fails with.
///
/// # Safety
///
/// `get` is a getter of the C API, which stores where `size` bytes of
/// the object are where it returns 0. `object` is NULL, or an object that
/// nothing changes during the call.
unsafe fn got_bytes<O>(
    get: unsafe extern "C" fn(*const O, *mut *const c_void, *mut usize) -> c_int,
    object: *const O,
) -> Result<Vec<u8>, c_int> {
    let (mut data, mut size) = (ptr::null(), 0);
    // SAFETY: `object` is as the caller says, and the two are room for a
    // pointer and a size.
    match unsafe { get(object, &mut data, &mut size) } {
        // SAFETY: a getter that returns 0 stored where `size` bytes of
        // the object are, and nothing changed the object since.
        0 => Ok(unsafe { slice::from_raw_parts(data.cast(), size) }.to_vec()),
        r => Err(-r),
    }
}

/// A tree with a directory and two files.
fn tree(name: &str) -> (TempDir, File) {
    let tmp = TempDir::new(name);
    fs::create_dir(tmp.0.join("a")).unwrap();
    fs::write(tmp.0.join("a/file"), b"hello").unwrap();
    fs::write(tmp.0.join("top"), b"top").unwrap();
    let top = File::open(&tmp.0).unwrap();
    (tmp, top)
}

/// The kind and the errno of the error of the C API for `error`.
fn kind_and_errno(error: Error) -> (uapi16_error_kind_t, c_int) {
    let error = uapi16_error::from(error);
    (error.kind, error.errno)
}

/// A file object of the C API with the name `name`.
fn object(name: &CStr) -> uapi16_file_object {
    uapi16_file_object::new(NameBuf::from_text(text(name)).unwrap())
}

/// A new root of the C API that records `features`.
fn root_recording(features: Features) -> uapi16_file_object {
    let mut root = object(c"");
    root.set_features(features).unwrap();
    root
}

/// A contents object of the C API that names the file `file`.
fn in_file(file: &CStr) -> uapi16_contents_object {
    let mut contents = uapi16_contents_object::from(ContentsObject::default());
    contents
        .set_file(Some(FilePathBuf::from_text(text(file)).unwrap()))
        .unwrap();
    contents
}

/// Hands `contents` over to `object`, as a caller in C does with
/// uapi16_file_object_add_contents_object(). Where the call fails, it
/// gives the contents object back with the error.
fn hand_over(
    object: &mut uapi16_file_object,
    contents: uapi16_contents_object,
) -> Result<(), Box<(uapi16_error, uapi16_contents_object)>> {
    let mut held = contents.into_raw();
    // SAFETY: `held` is a local that holds an object nothing else has,
    // and it is not used after the call took the object.
    let handed = unsafe { Handover::new(&mut held) }.unwrap();
    match object.add_contents_object(handed) {
        Ok(()) => {
            assert!(held.is_null());
            Ok(())
        }
        // SAFETY: a call that fails leaves the object where it was,
        // so `held` still holds it, and nothing else has it.
        Err(e) => Err(Box::new((e, *unsafe { Box::from_raw(held) }))),
    }
}

/// Hands the contents objects `contents` over to `object` at once, in
/// place of those it has, as a caller in C does with
/// uapi16_file_object_set_contents(). Where the call fails, it gives
/// them back with the error, in their order.
fn hand_over_all(
    object: &mut uapi16_file_object,
    contents: Vec<uapi16_contents_object>,
) -> Result<(), Box<(uapi16_error, Vec<uapi16_contents_object>)>> {
    let mut held: Vec<_> = contents.into_iter().map(Object::into_raw).collect();
    // SAFETY: `held` is a local that holds objects nothing else has,
    // each once, and none of them is used after the call took them.
    let handed = unsafe { Handovers::new(held.as_mut_ptr(), held.len()) }.unwrap();
    match object.set_contents(handed) {
        Ok(()) => {
            assert!(held.iter().all(|c| c.is_null()));
            Ok(())
        }
        Err(e) => {
            // SAFETY: a call that fails leaves the objects where they
            // were, so `held` still holds them, and nothing else has
            // them.
            let back = held.into_iter().map(|c| *unsafe { Box::from_raw(c) });
            Err(Box::new((e, back.collect())))
        }
    }
}

/// The numbers of the enums, which never change: C callers are built
/// with them.
#[test]
fn numbers() {
    use uapi16_error_kind_t::*;
    use uapi16_name_problem_t::*;
    for (i, c) in uapi16_feature_t::ALL.into_iter().enumerate() {
        assert_eq!(c as u64, i as u64 + 1);
        // An enumerator has the name of its feature, as the header
        // says: in upper case, with an underscore for a dash.
        let names: Vec<&str> = c.rust().unwrap().names().collect();
        assert_eq!(names.len(), 1);
        let spelled = names[0].to_uppercase().replace('-', "_");
        assert_eq!(format!("{:?}", c), format!("UAPI16_FEATURE_{}", spelled));
    }
    assert_eq!(uapi16_feature_t::UAPI16_FEATURE_NONE.rust(), None);
    assert_eq!(uapi16_feature_t::UAPI16_FEATURE_NONE as u64, 0);
    assert_eq!(uapi16_order_t::UAPI16_ORDER_NONE as u64, 0);
    assert_eq!(uapi16_order_t::UAPI16_ORDER_CODEPOINT as u64, 1);
    assert_eq!(uapi16_complete_t::UAPI16_COMPLETE_YES as u64, 0);
    assert_eq!(uapi16_complete_t::UAPI16_COMPLETE_NO_DIR as u64, 1);
    assert_eq!(uapi16_complete_t::UAPI16_COMPLETE_NO as u64, 2);
    assert_eq!(uapi16_read_only_t::UAPI16_READ_ONLY_UNSTATED as u64, 0);
    assert_eq!(uapi16_read_only_t::UAPI16_READ_ONLY_NO as u64, 1);
    assert_eq!(uapi16_read_only_t::UAPI16_READ_ONLY_YES as u64, 2);
    // The numbers of an order of two names are those qsort() takes.
    assert_eq!(uapi16_name_order_t::UAPI16_NAME_BEFORE as i64, -1);
    assert_eq!(uapi16_name_order_t::UAPI16_NAME_SAME as i64, 0);
    assert_eq!(uapi16_name_order_t::UAPI16_NAME_AFTER as i64, 1);
    assert_eq!(uapi16_add_flag_t::UAPI16_ADD_NONE as u64, 0);
    assert_eq!(uapi16_add_flag_t::UAPI16_ADD_CROSS_MOUNTS as u64, 1);
    assert_eq!(uapi16_add_flag_t::UAPI16_ADD_GRACEFUL as u64, 2);
    assert_eq!(uapi16_add_flag_t::UAPI16_ADD_ONLY_AVAILABLE_FEATURES as u64, 4);
    assert_eq!(UAPI16_INODE_TOKEN_NONE, 0);
    let kinds = [
        (UAPI16_ERROR_IO, 1),
        (UAPI16_ERROR_EXISTS, 2),
        (UAPI16_ERROR_DUPLICATE, 3),
        (UAPI16_ERROR_CHANGED, 4),
        (UAPI16_ERROR_HARDLINK_MISMATCH, 5),
        (UAPI16_ERROR_UNWRITABLE_NAME, 6),
        (UAPI16_ERROR_NOT_DIRECTORY, 7),
        (UAPI16_ERROR_FEATURE_UNAVAILABLE, 8),
        (UAPI16_ERROR_INVALID_ARGUMENT, 9),
        (UAPI16_ERROR_LOOP, 10),
        (UAPI16_ERROR_MISSING_PARENT, 11),
        (UAPI16_ERROR_TOO_LARGE, 12),
        (UAPI16_ERROR_ENDED, 13),
        (UAPI16_ERROR_MANIFEST, 14),
        (UAPI16_ERROR_REVOKED, 19),
        (UAPI16_ERROR_NOT_YET_VALID, 20),
        (UAPI16_ERROR_EXPIRED, 21),
        (UAPI16_ERROR_CALLBACK, 22),
        (UAPI16_ERROR_UNSIGNED, 23),
        (UAPI16_ERROR_NOT_VERIFIED, 24),
        (UAPI16_ERROR_TOO_MANY_SIGNATURES, 25),
    ];
    for (kind, number) in kinds {
        assert_eq!(kind as u64, number, "{:?}", kind);
    }
    let problems = [
        (UAPI16_NAME_PROBLEM_NOT_UTF8, 1),
        (UAPI16_NAME_PROBLEM_EMPTY, 2),
        (UAPI16_NAME_PROBLEM_TOO_LONG, 3),
        (UAPI16_NAME_PROBLEM_RESERVED, 4),
        (UAPI16_NAME_PROBLEM_CONTROL_CHARACTER, 5),
        (UAPI16_NAME_PROBLEM_NONCHARACTER, 6),
        (UAPI16_NAME_PROBLEM_EMPTY_COMPONENT, 7),
        (UAPI16_NAME_PROBLEM_DOT_COMPONENT, 8),
    ];
    for (problem, number) in problems {
        assert_eq!(problem as u64, number, "{:?}", problem);
    }
    // Those of the sources.
    assert_eq!(uapi16_source_kind_t::UAPI16_SOURCE_KIND_FILE as u64, 0);
    assert_eq!(uapi16_source_kind_t::UAPI16_SOURCE_KIND_URL as u64, 1);
    assert_eq!(uapi16_source_kind_t::UAPI16_SOURCE_KIND_LITERAL as u64, 2);
    assert_eq!(uapi16_source_flag_t::UAPI16_SOURCE_FLAG_IMPLIED as u64, 1 << 0);
    assert_eq!(uapi16_source_flag_t::UAPI16_SOURCE_FLAG_RANGE as u64, 1 << 1);
    assert_eq!(uapi16_source_flag_t::UAPI16_SOURCE_FLAG_CUT as u64, 1 << 2);
    let has = [
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_FILE, 0),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_URL, 1),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_LITERAL, 2),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_ENCODING, 3),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_ENCODED_SIZE, 4),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_ENCODED_SHA256, 5),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_ORIGINAL_SIZE, 6),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_ORIGINAL_SHA256, 7),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_STORED_SIZE, 8),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_STORED_SHA256, 9),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_DECODED_SIZE, 10),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_DECODED_SHA256, 11),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_DATA_SIZE, 12),
        (uapi16_source_has_t::UAPI16_SOURCE_HAS_DATA_SHA256, 13),
    ];
    for (bit, number) in has {
        assert_eq!(bit as u64, 1 << number, "{:?}", bit);
    }
    for (number, (refused, _)) in uapi16_refused_t::ALL.into_iter().enumerate() {
        assert_eq!(refused as u64, number as u64, "{:?}", refused);
    }
    let accepted = [
        (uapi16_accept_flag_t::UAPI16_ACCEPT_FILE, 0),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_URL, 1),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_LITERAL, 2),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_UNVERIFIABLE, 3),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_RANGE, 4),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_CUT, 5),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_URL_OTHER, 6),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_ENCODING_OTHER, 7),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_GZIP, 16),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_DEFLATE, 17),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_BR, 18),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_ZSTD, 19),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_COMPRESS, 20),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_DCB, 21),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_DCZ, 22),
    ];
    for (bit, number) in accepted {
        assert_eq!(bit as u64, 1 << number, "{:?}", bit);
    }
    // The states of validity.
    let states = uapi16_validity_t::ALL.map(|(c, _)| c as u64);
    assert_eq!(states, [0, 1]);
    for (c, rust) in uapi16_validity_t::ALL {
        assert_eq!(uapi16_validity_t::from(rust), c);
        assert_eq!(uapi16_validity_t::rust_of(c as u64).ok(), Some(rust));
    }
    // A state of a later library is none of this one.
    for number in [2, u64::MAX] {
        assert_eq!(uapi16_validity_t::rust_of(number).unwrap_err().errno, libc::EOPNOTSUPP);
    }
    // The flags of a partition, at the bits the Discoverable Partitions
    // Specification has for them.
    for (flag, bit) in [
        (uapi16_gpt_flag_t::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM, 59),
        (uapi16_gpt_flag_t::UAPI16_GPT_FLAG_READ_ONLY, 60),
        (uapi16_gpt_flag_t::UAPI16_GPT_FLAG_NO_AUTO, 63),
    ] {
        assert_eq!(flag as u64, 1 << bit, "{:?}", flag);
    }
    assert_eq!(uapi16_read_t::UAPI16_READ_END as u64, 0);
    assert_eq!(uapi16_read_t::UAPI16_READ_FILE as u64, 1);
    assert_eq!(uapi16_read_t::UAPI16_READ_SIGNATURES_BEGIN as u64, 2);
    assert_eq!(uapi16_read_t::UAPI16_READ_SIGNATURE as u64, 3);
    // The verdicts: no `return 0`, `1` or `true` verifies by accident, and
    // no int that a callback stores does either, as the number of
    // UAPI16_VERDICT_VERIFIED is above 32 bits.
    let magic = uapi16_verdict_t::UAPI16_VERDICT_VERIFIED as u64;
    assert_eq!(uapi16_verdict_t::ALL.map(|c| c as u64), [0, 1, magic]);
    assert!(magic > u64::from(u32::MAX));
    for c in uapi16_verdict_t::ALL {
        let verified = matches!(uapi16_verdict_t::rust_of(c as u64), Some(Verdict::Verified(_)));
        assert_eq!(verified, c == uapi16_verdict_t::UAPI16_VERDICT_VERIFIED);
    }
    for number in [2, magic - 1, magic + 1, magic & u64::from(u32::MAX), u64::MAX] {
        assert!(uapi16_verdict_t::rust_of(number).is_none());
    }
    assert_eq!(uapi16_verify_flag_t::UAPI16_VERIFY_NONE as u64, 0);
    assert_eq!(uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM as u64, 1);
    // What a manifest has of the two kinds of flags is what the kernel
    // has for them.
    let inode_flags = uapi16_file_object::INODE_FLAGS.map(|(flag, _, _)| flag.bits());
    assert_eq!(inode_flags, [0x20, 0x10, 0x80, 0x0080_0000, 0x40]);
    let dos_attributes = uapi16_file_object::DOS_ATTRIBUTES.map(|(attribute, _, _)| attribute);
    assert_eq!(dos_attributes, [0x02, 0x04, 0x20]);
}

/// Every kind of error of the crate is the kind C has of the same name, one
/// for one, with its errno.
#[test]
fn kinds_and_errnos() {
    use uapi16_error_kind_t::*;
    let error = |kind| Error::new(kind, String::new());
    let kinds = [
        (ErrorKind::Io, UAPI16_ERROR_IO, libc::EIO),
        (ErrorKind::Exists, UAPI16_ERROR_EXISTS, libc::EEXIST),
        (ErrorKind::Duplicate, UAPI16_ERROR_DUPLICATE, libc::EEXIST),
        (ErrorKind::Changed, UAPI16_ERROR_CHANGED, libc::ESTALE),
        (
            ErrorKind::HardlinkMismatch,
            UAPI16_ERROR_HARDLINK_MISMATCH,
            libc::ESTALE,
        ),
        (ErrorKind::UnwritableName, UAPI16_ERROR_UNWRITABLE_NAME, libc::EINVAL),
        (ErrorKind::NotDirectory, UAPI16_ERROR_NOT_DIRECTORY, libc::ENOTDIR),
        (
            ErrorKind::FeatureUnavailable,
            UAPI16_ERROR_FEATURE_UNAVAILABLE,
            libc::EOPNOTSUPP,
        ),
        (ErrorKind::InvalidArgument, UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL),
        (ErrorKind::Loop, UAPI16_ERROR_LOOP, libc::ELOOP),
        (ErrorKind::MissingParent, UAPI16_ERROR_MISSING_PARENT, libc::ENOENT),
        (ErrorKind::TooLarge, UAPI16_ERROR_TOO_LARGE, libc::E2BIG),
        (ErrorKind::Ended, UAPI16_ERROR_ENDED, libc::ESTALE),
        (
            ErrorKind::Manifest(ManifestProblem::NotJson),
            UAPI16_ERROR_MANIFEST,
            libc::EBADMSG,
        ),
        (ErrorKind::Revoked, UAPI16_ERROR_REVOKED, libc::EKEYREVOKED),
        (ErrorKind::NotYetValid, UAPI16_ERROR_NOT_YET_VALID, libc::EKEYEXPIRED),
        (ErrorKind::Expired, UAPI16_ERROR_EXPIRED, libc::EKEYEXPIRED),
        (ErrorKind::Callback, UAPI16_ERROR_CALLBACK, libc::EIO),
        (ErrorKind::Unsigned, UAPI16_ERROR_UNSIGNED, libc::ENOKEY),
        (ErrorKind::NotVerified, UAPI16_ERROR_NOT_VERIFIED, libc::EKEYREJECTED),
        (
            ErrorKind::TooManySignatures,
            UAPI16_ERROR_TOO_MANY_SIGNATURES,
            libc::E2BIG,
        ),
    ];
    for (kind, c, errno) in kinds {
        assert_eq!(kind_and_errno(error(kind)), (c, errno), "{:?}", kind);
    }
    // Each number of uapi16_error_kind_t once.
    let numbers: BTreeSet<u64> = kinds.iter().map(|&(_, c, _)| c as u64).collect();
    assert_eq!(numbers, (1..=14).chain(19..=25).collect());
    // A manifest without a signature, one whose signatures don't verify
    // and one with too many signature objects break no rule of the
    // specification, which lets a tool pick a signature and says nothing
    // of how many there may be.
    for kind in [
        ErrorKind::Unsigned,
        ErrorKind::NotVerified,
        ErrorKind::TooManySignatures,
    ] {
        assert_eq!(uapi16_error::from(error(kind)).problem, None, "{:?}", kind);
    }
    // Every rule of the specification is the one kind, with the name of
    // the rule. A record that is too large is a kind of its own, which
    // names the rule of the size of a record.
    for &problem in ManifestProblem::ALL {
        let manifest = uapi16_error::from(error(ErrorKind::Manifest(problem)));
        let expected = (UAPI16_ERROR_MANIFEST, libc::EBADMSG);
        assert_eq!((manifest.kind, manifest.errno), expected, "{:?}", problem);
        assert_eq!(manifest.problem, Some(problem));
        assert_eq!(problem.c_name().unwrap().to_str(), Ok(problem.as_str()));
    }
    let too_large = uapi16_error::from(error(ErrorKind::TooLarge));
    assert_eq!(too_large.problem, Some(ManifestProblem::RecordTooLarge));
    // The errno of a name a manifest cannot hold says which rule it
    // breaks.
    for (problem, errno) in [
        (NameProblem::NotUtf8, libc::EILSEQ),
        (NameProblem::TooLong, libc::ENAMETOOLONG),
        (NameProblem::ControlCharacter, libc::EINVAL),
    ] {
        let unwritable_name = error(ErrorKind::UnwritableName).because(problem);
        assert_eq!(
            kind_and_errno(unwritable_name),
            (UAPI16_ERROR_UNWRITABLE_NAME, errno),
            "{:?}",
            problem
        );
    }
    // An I/O error has the errno of its system call, where it has one.
    let io = |errno| io::Error::from_raw_os_error(errno);
    assert_eq!(
        kind_and_errno(Error::from(io(libc::ENOSPC))),
        (UAPI16_ERROR_IO, libc::ENOSPC)
    );
    let other = Error::from(io::Error::other("no errno"));
    assert_eq!(kind_and_errno(other), (UAPI16_ERROR_IO, libc::EIO));
    assert_eq!(uapi16_error::ended().errno, libc::ESTALE);
    assert_eq!(uapi16_error::absent().errno, libc::ENODATA);
    assert_eq!(uapi16_error::misuse().errno, libc::EINVAL);
    // A value of a later library is an argument this one does not take.
    let unknown = uapi16_error::unknown();
    assert_eq!(
        (unknown.kind, unknown.errno),
        (UAPI16_ERROR_INVALID_ARGUMENT, libc::EOPNOTSUPP)
    );
}

/// The header gives the name of each rule at the end of the comment of
/// its enumerator, in parentheses: every one of [`ManifestProblem::ALL`],
/// in its order, and no other.
#[test]
fn the_header_names_every_rule() {
    let header = include_str!("../uapi16.h");
    let (_, body) = header.split_once("enum uapi16_manifest_problem_t\n").unwrap();
    let (body, _) = body.split_once("\n};\n").unwrap();
    let listed: Vec<&str> = body
        .split("*/")
        .filter_map(|comment| comment.rsplit_once("(\""))
        .map(|(_, name)| name.split_once("\")").unwrap().0)
        .collect();
    let rules: Vec<&str> = ManifestProblem::ALL.iter().map(|problem| problem.as_str()).collect();
    assert_eq!(listed, rules);
}

/// The header has the strings of the format as macros, which
/// cbindgen.toml writes, as cbindgen writes no constant that is a string:
/// each one the constant Rust has, as a plain string literal, which C
/// puts together with others and systemd spells the same.
#[test]
fn the_header_has_the_strings_of_the_format() {
    let header = include_str!("../uapi16.h");
    for (name, value) in [
        ("UAPI16_MANIFEST_MEDIA_TYPE", crate::MANIFEST_MEDIA_TYPE),
        ("UAPI16_SIGNATURE_MEDIA_TYPE", crate::SIGNATURE_MEDIA_TYPE),
        ("UAPI16_TRAILER_MEDIA_TYPE", crate::TRAILER_MEDIA_TYPE),
        ("UAPI16_FILE_NAME", crate::FILE_NAME),
        ("UAPI16_FILE_NAME_SUFFIX", crate::FILE_NAME_SUFFIX),
    ] {
        let line = format!("\n#define {} \"{}\"\n", name, value);
        assert_eq!(header.matches(&line).count(), 1, "{}", line.trim());
    }
}

/// Every rule of the specification is an enumerator of
/// uapi16_manifest_problem_t, numbered from 1 in the order of
/// [`ManifestProblem::ALL`], and its name is the one Rust has for it. A
/// number that is no rule has no name, 0 among them.
#[test]
fn manifest_problems() {
    for (i, &problem) in ManifestProblem::ALL.iter().enumerate() {
        let c = uapi16_manifest_problem_t::from(problem);
        assert_eq!(c as u64, i as u64 + 1, "{:?}", problem);
        // SAFETY: the name is a constant of the library, which lives as
        // long as the process does.
        let name = unsafe { CStr::from_ptr(uapi16_manifest_problem_name(c as u64)) };
        assert_eq!(name.to_str(), Ok(problem.as_str()));
        assert_eq!(uapi16_manifest_problem_name(c as u64), name.as_ptr());
    }
    let after = ManifestProblem::ALL.len() as u64 + 1;
    for number in [0, after, u64::MAX] {
        assert!(uapi16_manifest_problem_name(number).is_null(), "{}", number);
    }
}

/// The C reader refuses each manifest of tests/refused.jsonl as the Rust
/// reader does, see record_decoder.rs: with an error of the kind
/// UAPI16_ERROR_MANIFEST that names the same rule, record, object and
/// field, and says the same. The signature objects are read with
/// uapi16_reader_next_signature(). This test needs no file system, so it
/// runs under Miri as well, with the manifests that have a key that only
/// differs from a field by case or that is not printable ASCII, or an
/// empty record.
#[test]
fn refused_manifests_in_c() {
    use uapi16_read_t::*;
    let vectors = include_str!("../tests/refused.jsonl");
    let mut refused = 0;
    for line in vectors.lines() {
        if cfg!(miri)
            && ![r#""fieldCase""#, r#""keyNotPrintable""#, r#""emptyRecord""#]
                .iter()
                .any(|problem| line.contains(problem))
        {
            continue;
        }
        let vector: serde_json::Value = serde_json::from_str(line).unwrap();
        let [records, problem, record_number, name, field, message] = vector.as_array().unwrap().as_slice() else {
            panic!("{}", line);
        };
        let records: Vec<&str> = records
            .as_array()
            .unwrap()
            .iter()
            .map(|record| match record.as_str().unwrap() {
                "@root" => crate::testing::ROOT,
                "@trailer" => crate::testing::TRAILER,
                "@signature" => crate::testing::SIGNATURE,
                record => record,
            })
            .collect();
        let manifest = crate::testing::sequence(&records);
        // SAFETY: the reader, the objects and the error are made once and
        // freed once, the manifest stays as it is until the reader is
        // freed, and the strings of the error are read while it is there.
        unsafe {
            let mut reader = ptr::null_mut();
            let (data, size) = (manifest.as_ptr().cast(), manifest.len());
            assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
            let (mut object, mut signature, mut e) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            let mut read = uapi16_reader_next(reader, &mut object, &mut e);
            while read == UAPI16_READ_ROOT as c_int || read == UAPI16_READ_FILE as c_int {
                read = uapi16_reader_next(reader, &mut object, &mut e);
            }
            while read == UAPI16_READ_SIGNATURES_BEGIN as c_int || read == UAPI16_READ_SIGNATURE as c_int {
                read = uapi16_reader_next_signature(reader, &mut signature, &mut e);
            }
            assert_eq!(read, -libc::EBADMSG, "{}", line);
            let text = |s: *const c_char| (!s.is_null()).then(|| CStr::from_ptr(s).to_str().unwrap());
            assert_eq!(
                uapi16_error_kind(e),
                uapi16_error_kind_t::UAPI16_ERROR_MANIFEST as u64,
                "{}",
                line
            );
            let rule = uapi16_manifest_problem_name(uapi16_error_manifest_problem(e));
            assert_eq!(text(rule), problem.as_str(), "{}", line);
            assert_eq!(
                got(uapi16_error_record_number, e).ok(),
                record_number.as_u64(),
                "{}",
                line
            );
            let path = (*e).path.as_deref().map(|path| path.to_str().unwrap());
            assert_eq!(path, name.as_str(), "{}", line);
            assert_eq!(text(uapi16_error_field(e)), field.as_str(), "{}", line);
            assert_eq!(text(uapi16_error_message(e)), message.as_str(), "{}", line);
            assert!(uapi16_error_free(e).is_null());
            assert!(uapi16_signature_object_free(signature).is_null());
            assert!(uapi16_file_object_free(object).is_null());
            assert!(uapi16_reader_free(reader).is_null());
        }
        refused += 1;
    }
    assert!(refused > 0);
}

/// An error says in C what it says in Rust: the names, the feature, the
/// name as its directory has it with the rule it breaks, the field, the
/// record and the rule. The names of fields, rules and features are
/// constants: the same string every time.
#[test]
fn what_an_error_is_about() {
    let error = Error::new(ErrorKind::HardlinkMismatch, String::new())
        .named("a/second")
        .linked(NameBuf::new("a/first").unwrap());
    let error = uapi16_error::from(error);
    assert_eq!(error.path.as_deref(), Some(c"a/second"));
    assert_eq!(error.hardlink_path.as_deref(), Some(c"a/first"));
    assert_eq!((error.field, error.record_number, error.problem), (None, None, None));

    let error = Error::new(ErrorKind::FeatureUnavailable, String::new()).about_feature(Features::USER_XATTR);
    let error = uapi16_error::from(error);
    assert_eq!(error.feature, Some(uapi16_feature_t::UAPI16_FEATURE_USER_XATTR));

    let error = Error::new(ErrorKind::UnwritableName, String::new())
        .named("a")
        .raw_named(std::ffi::OsStr::from_bytes(b"\xff"))
        .because(NameProblem::NotUtf8);
    let error = uapi16_error::from(error);
    assert_eq!(error.raw_name.as_deref(), Some(&b"\xff"[..]));
    assert_eq!(
        error.name_problem,
        Some(uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NOT_UTF8)
    );

    let refused = || {
        let error = Error::manifest(ManifestProblem::FieldNotPermitted, String::new());
        uapi16_error::from(error.at(Field::InodeToken).in_record(7).named("x"))
    };
    let error = refused();
    assert_eq!(error.field, Some(Field::InodeToken));
    assert_eq!(error.record_number, Some(7));
    assert_eq!(error.problem, Some(ManifestProblem::FieldNotPermitted));
    // The record as C gets it: 0 is the record of the root, and an
    // error about no record stores none.
    for number in [0, 7] {
        let about = Error::manifest(ManifestProblem::FieldNotPermitted, String::new()).in_record(number);
        let e = uapi16_error::from(about).into_raw();
        let mut record_number = 77u64;
        // SAFETY: `e` is an error that is freed once, here, and
        // `record_number` is a local.
        unsafe {
            assert_eq!(uapi16_error_record_number(e, &mut record_number), 0);
            assert_eq!(record_number, number);
            assert_eq!(uapi16_error_record_number(e, ptr::null_mut()), -libc::EINVAL);
            assert_eq!(
                uapi16_error_record_number(ptr::null(), &mut record_number),
                -libc::EINVAL
            );
            assert!(uapi16_error_free(e).is_null());
        }
    }
    let e = uapi16_error::misuse().into_raw();
    let mut record_number = 77u64;
    // SAFETY: as above.
    unsafe {
        assert_eq!(uapi16_error_record_number(e, &mut record_number), -libc::ENODATA);
        assert_eq!(record_number, 77);
        assert!(uapi16_error_free(e).is_null());
    }
    assert_eq!(Field::InodeToken.c_name(), Some(c"inodeToken"));
    assert_eq!(ManifestProblem::FieldNotPermitted.c_name(), Some(c"fieldNotPermitted"));
    let again = |name: Option<&CStr>| name.map(CStr::as_ptr);
    assert_eq!(again(Field::InodeToken.c_name()), again(Field::InodeToken.c_name()));
    assert_eq!(
        again(ManifestProblem::FieldNotPermitted.c_name()),
        again(ManifestProblem::FieldNotPermitted.c_name())
    );

    for c in uapi16_feature_t::ALL {
        let name = uapi16_feature_t::name_of(c as FeatureNumber).unwrap();
        assert_eq!(name.to_str().unwrap().parse::<Features>().ok(), c.rust());
        assert_eq!(
            uapi16_feature_t::name_of(c as FeatureNumber).map(CStr::as_ptr),
            Some(name.as_ptr())
        );
    }
    assert_eq!(
        uapi16_feature_t::name_of(uapi16_feature_t::UAPI16_FEATURE_USER_XATTR as FeatureNumber),
        Some(c"user-xattr")
    );
    for none in [
        0,
        uapi16_feature_t::ALL.len() as FeatureNumber + 1,
        1 << 31,
        FeatureNumber::MAX,
    ] {
        assert_eq!(uapi16_feature_t::name_of(none), None, "{:#x}", none);
    }
}

/// What a caller passes is checked before it is used: names, flags,
/// bits, orders, descriptors, bytes and what calls store into.
#[test]
fn checks_what_a_caller_passes() {
    let misuse = |e: uapi16_error| {
        assert_eq!(
            (e.kind, e.errno),
            (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL)
        );
        e.name_problem
    };
    // A flag or an order that a later library can have.
    let unknown = |e: uapi16_error| {
        assert_eq!(
            (e.kind, e.errno),
            (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EOPNOTSUPP)
        );
    };
    assert_eq!(NameBuf::from_text(text(c"")).unwrap(), Name::ROOT);
    assert_eq!(NameBuf::from_text(text(c"a/b")).unwrap().as_str(), "a/b");
    assert_eq!(
        // SAFETY: NULL is no string.
        misuse(NameBuf::from_text(unsafe { Text::new(ptr::null()) }).unwrap_err()),
        None
    );
    for (name, problem) in [
        (c"a//b", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY_COMPONENT),
        (c"a/../b", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_DOT_COMPONENT),
        (c"\xff", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NOT_UTF8),
        (c"Uapi16Manifest", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_RESERVED),
        (c"a\x01", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_CONTROL_CHARACTER),
    ] {
        assert_eq!(
            misuse(NameBuf::from_text(text(name)).unwrap_err()),
            Some(problem),
            "{:?}",
            name
        );
    }

    assert_eq!(AddFlags::from_bits(0).unwrap(), AddFlags::NONE);
    assert_eq!(
        AddFlags::from_bits(3).unwrap(),
        AddFlags::CROSS_MOUNTS | AddFlags::GRACEFUL
    );
    assert_eq!(
        AddFlags::from_bits(7).unwrap(),
        AddFlags::CROSS_MOUNTS | AddFlags::GRACEFUL | AddFlags::ONLY_AVAILABLE_FEATURES
    );
    for bits in [1 << 3, 1 << 63, u64::MAX] {
        unknown(AddFlags::from_bits(bits).unwrap_err());
    }
    assert_eq!(uapi16_order_t::rust_of(1).unwrap(), Some(Order::Codepoint));
    assert_eq!(uapi16_order_t::rust_of(0).unwrap(), None);
    for number in [2, u64::MAX] {
        unknown(uapi16_order_t::rust_of(number).unwrap_err());
    }
    for (c, rust) in uapi16_order_t::ALL {
        assert_eq!(uapi16_order_t::from(rust), c);
    }
    assert_eq!(uapi16_complete_t::rust_of(0).unwrap(), Complete::Yes);
    assert_eq!(uapi16_complete_t::rust_of(1).unwrap(), Complete::NoDir);
    assert_eq!(uapi16_complete_t::rust_of(2).unwrap(), Complete::No);
    for number in [3, u64::MAX] {
        unknown(uapi16_complete_t::rust_of(number).unwrap_err());
    }
    for (c, rust) in uapi16_complete_t::ALL {
        assert_eq!(uapi16_complete_t::from(rust), c);
    }

    for none in [-1, libc::AT_FDCWD, c_int::MIN] {
        // SAFETY: the number is negative, and only one that is not has to
        // be open.
        let e = unsafe { Descriptor::new(none) }.borrow().unwrap_err();
        assert_eq!(
            (e.kind, e.errno),
            (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EBADF)
        );
    }

    // The name of a new file is bytes, and names a file below a
    // directory.
    let file_name = |name| uapi16_manifest_options::file_name(text(name));
    assert_eq!(
        file_name(c"sub/caf\xe9").unwrap().as_os_str().as_bytes(),
        b"sub/caf\xe9"
    );
    for name in [c"", c"/m", c"./m", c"../m", c"sub/../m", c"sub/"] {
        misuse(file_name(name).unwrap_err());
    }
    // SAFETY: NULL is no string.
    misuse(uapi16_manifest_options::file_name(unsafe { Text::new(ptr::null()) }).unwrap_err());

    // No bytes are no pointer to look at. Some bytes need one.
    // SAFETY: nothing is read for a size of 0, and NULL is not read
    // through either.
    let (none, missing) = unsafe { (Bytes::new(ptr::null(), 0), Bytes::new(ptr::null(), 1)) };
    assert_eq!(none.get().unwrap(), b"");
    misuse(missing.get().unwrap_err());
    let three = *b"abc";
    // SAFETY: `three` is three bytes, which stay as they are.
    let some = unsafe { Bytes::new(three.as_ptr().cast(), three.len()) };
    assert_eq!(some.get().unwrap(), b"abc");
    // A size that nothing in memory has is refused like bytes that are
    // missing.
    for size in [isize::MAX.unsigned_abs() + 1, usize::MAX] {
        // SAFETY: nothing is read through the pointer for such a size.
        let huge = unsafe { Bytes::new(three.as_ptr().cast(), size) };
        misuse(huge.get().unwrap_err());
    }
    // SAFETY: as above. NULL takes the bytes of a signature away, and
    // an empty key is a key.
    let (gone, empty) = unsafe {
        (
            Bytes::optional(ptr::null(), 3),
            Bytes::optional(three.as_ptr().cast(), 0),
        )
    };
    assert!(gone.is_none());
    assert_eq!(empty.unwrap().get().unwrap(), b"");

    // An Out is written to once, and one that is needed is not NULL.
    let mut number = 0u64;
    // SAFETY: `number` is a local that nothing else uses.
    unsafe { Out::new(&mut number) }.needed().unwrap().store(7);
    assert_eq!(number, 7);
    // SAFETY: nothing is written to NULL.
    let nowhere = unsafe { Out::<u64>::new(ptr::null_mut()) };
    misuse(nowhere.needed().unwrap_err());
    // SAFETY: as above.
    unsafe { Out::<u64>::new(ptr::null_mut()) }.store(1);

    // A string that is no UTF-8 has an order all the same.
    // SAFETY: NULL is no string, and the other one stays as it is.
    unsafe {
        assert_eq!(Text::new(ptr::null()).lossy(), "");
        assert_eq!(text(c"a\xffb").lossy(), "a\u{fffd}b");
    }
    // The safe readers hand out copies, and the unsafe one the string or
    // the bytes themselves.
    let some = c"some";
    let copy = text(some).get().unwrap();
    assert_eq!(copy.as_c_str(), some);
    assert_ne!(copy.as_ptr(), some.as_ptr());
    // SAFETY: the string stays as it is.
    assert_eq!(unsafe { text(some).borrow() }.map(CStr::as_ptr), Some(some.as_ptr()));
    // SAFETY: as above.
    assert_eq!(unsafe { bytes(b"abc").borrow() }.unwrap(), b"abc");
    // A copy that is wiped when it goes, of a string that has to be UTF-8.
    let wiped = text(some).wiped().unwrap();
    assert_eq!(wiped.as_str(), "some");
    assert_ne!(wiped.as_ptr(), some.as_ptr().cast());
    misuse(text(c"\xff").wiped().unwrap_err());
    // SAFETY: NULL is no string.
    misuse(unsafe { Text::new(ptr::null()) }.wiped().unwrap_err());

    // An extension field has a name of the form x<Vendor>Foobar and a
    // value a reader takes, which loses the whitespace between its tokens.
    // A list has each name once, and NULL or a count of 0 is none.
    let (name, value) = extension_in(text(c"xA"), text(c" [ 1 ] ")).unwrap();
    assert_eq!((name.as_str(), value.as_str()), ("xA", "[1]"));
    for (name, value) in [(c"xa", c"1"), (c"xA", c"null"), (c"\xff", c"1"), (c"xA", c"\"\xff\"")] {
        misuse(extension_in(text(name), text(value)).unwrap_err());
    }
    // SAFETY: NULL is no string.
    misuse(extension_in(unsafe { Text::new(ptr::null()) }, text(c"1")).unwrap_err());
    let list = [extension(c"xB", c"2"), extension(c"xA", c"1")];
    let copy = extension_list(&list).copy().unwrap();
    let names: Vec<_> = copy.keys().map(ExtensionName::as_str).collect();
    assert_eq!(names, ["xA", "xB"]);
    misuse(extension_list(&[list[0], list[1], list[0]]).copy().unwrap_err());
    assert!(extension_list(&[]).copy().unwrap().is_empty());
    for count in [usize::MAX / size_of::<uapi16_extension_t>() + 1, usize::MAX] {
        // SAFETY: nothing is read for a count that nothing in memory has,
        // and NULL is not read through either.
        let (huge, none) = unsafe {
            (
                ExtensionList::new(list.as_ptr(), count),
                ExtensionList::new(ptr::null(), count),
            )
        };
        misuse(huge.copy().unwrap_err());
        assert!(none.copy().unwrap().is_empty());
    }

    // The calls that configure a reader or a writer take no NULL.
    // SAFETY: NULL is no object, and nothing is read through it.
    unsafe {
        assert_eq!(uapi16_reader_set_max_signatures(ptr::null_mut(), 1), -libc::EINVAL);
        // A callback of the signed part takes no NULL either.
        let reader_fn = uapi16_reader_set_signed_part_fn(ptr::null_mut(), Some(take), ptr::null_mut());
        assert_eq!(reader_fn, -libc::EINVAL);
        let manifest_fn = uapi16_manifest_writer_set_signed_part_fn(ptr::null_mut(), Some(take), ptr::null_mut());
        assert_eq!(manifest_fn, -libc::EINVAL);
        assert_eq!(uapi16_reader_set_verify_flags(ptr::null_mut(), 0), -libc::EINVAL);
        let mechanisms = [c"pkcs7".as_ptr()];
        let ops = size_of::<uapi16_verifier_ops_t>();
        let set = uapi16_reader_set_verifier(
            ptr::null_mut(),
            mechanisms.as_ptr(),
            1,
            &JUDGE_OPS,
            ops,
            ptr::null_mut(),
        );
        assert_eq!(set, -libc::EINVAL);
        assert_eq!(uapi16_writer_set_max_signatures(ptr::null_mut(), 1), -libc::EINVAL);
        let writer_fn = uapi16_writer_set_signed_part_fn(ptr::null_mut(), Some(take), ptr::null_mut());
        assert_eq!(writer_fn, -libc::EINVAL);
        assert_eq!(
            uapi16_manifest_writer_set_max_signatures(ptr::null_mut(), 1),
            -libc::EINVAL
        );
    }
}

/// The features a caller passes as a list, and one at a time.
/// UAPI16_FEATURE_NONE and a number above INT_MAX are no feature of any
/// library, and fail as arguments that are not valid. Any other number
/// this library doesn't have can be a feature of a later one, and fails
/// for that, but only where the list has nothing that is not valid. A
/// list is NULL or empty for none, and a feature that comes twice is
/// there once.
#[test]
fn feature_lists() {
    let errno = |list: &[FeatureNumber]| {
        // SAFETY: the list is as long as it says, and stays as it is.
        let list = unsafe { FeatureList::new(list.as_ptr(), list.len()) };
        list.features().map_err(|e| e.errno)
    };
    let known = |list: &[FeatureNumber]| {
        // SAFETY: the list is as long as it says, and stays as it is.
        let list = unsafe { FeatureList::new(list.as_ptr(), list.len()) };
        list.known_features().map_err(|e| e.errno)
    };
    let mode = uapi16_feature_t::UAPI16_FEATURE_MODE as FeatureNumber;
    let last = uapi16_feature_t::ALL.len() as FeatureNumber;
    let int_max = c_int::MAX.unsigned_abs();
    assert_eq!(errno(&[]), Ok(Features::NONE));
    assert_eq!(errno(&[mode]), Ok(Features::MODE));
    assert_eq!(errno(&[mode, mode, mode]), Ok(Features::MODE));
    assert_eq!(errno(&numbers_of(Features::ALL)), Ok(Features::ALL));
    let mut reversed = numbers_of(Features::DEFAULT);
    reversed.reverse();
    assert_eq!(errno(&reversed), Ok(Features::DEFAULT));
    for none in [0, int_max + 1, 1 << 31, FeatureNumber::MAX] {
        assert_eq!(errno(&[none]), Err(libc::EINVAL), "{}", none);
        assert_eq!(errno(&[mode, none]), Err(libc::EINVAL), "{}", none);
        assert_eq!(errno(&[none, last + 1]), Err(libc::EINVAL), "{}", none);
        assert_eq!(errno(&[last + 1, none]), Err(libc::EINVAL), "{}", none);
        assert_eq!(known(&[last + 1, none]), Err(libc::EINVAL), "{}", none);
    }
    // A call that keeps the fields of the features of a list leaves out
    // one of a later library, which an object has no fields of.
    for later in [last + 1, 64, 128, int_max] {
        assert_eq!(errno(&[later]), Err(libc::EOPNOTSUPP), "{}", later);
        assert_eq!(errno(&[mode, later, mode]), Err(libc::EOPNOTSUPP), "{}", later);
        assert_eq!(known(&[later]), Ok(Features::NONE), "{}", later);
        assert_eq!(known(&[mode, later, mode]), Ok(Features::MODE), "{}", later);
    }
    // NULL is no features, whatever the count is, and so is a count of
    // 0, whatever the pointer is. A count that nothing in memory has
    // is not valid: nothing is read for it.
    let one = [mode];
    let size_max = isize::MAX.unsigned_abs() / size_of::<FeatureNumber>();
    // SAFETY: nothing is read for NULL, for a count of 0 and for a count
    // that nothing in memory has, and `one` is a list of one.
    unsafe {
        assert_eq!(FeatureList::new(ptr::null(), 3).features().unwrap(), Features::NONE);
        assert_eq!(FeatureList::new(one.as_ptr(), 0).features().unwrap(), Features::NONE);
        assert_eq!(
            FeatureList::new(ptr::null(), 3).known_features().unwrap(),
            Features::NONE
        );
        for count in [size_max + 1, usize::MAX] {
            let e = FeatureList::new(one.as_ptr(), count).features().unwrap_err();
            assert_eq!(e.errno, libc::EINVAL);
            let e = FeatureList::new(one.as_ptr(), count).known_features().unwrap_err();
            assert_eq!(e.errno, libc::EINVAL);
        }
    }

    // One at a time: a call that turns a feature on fails for one of a
    // later library, and one that turns it off does not, as it is off
    // anyway.
    for (feature, added, removed) in [
        (mode, Ok(Features::MODE), Ok(Some(Features::MODE))),
        (
            last,
            Ok(Features::GPT_FLAG_GROW_FILE_SYSTEM),
            Ok(Some(Features::GPT_FLAG_GROW_FILE_SYSTEM)),
        ),
        (last + 1, Err(libc::EOPNOTSUPP), Ok(None)),
        (int_max, Err(libc::EOPNOTSUPP), Ok(None)),
        (0, Err(libc::EINVAL), Err(libc::EINVAL)),
        (int_max + 1, Err(libc::EINVAL), Err(libc::EINVAL)),
        (FeatureNumber::MAX, Err(libc::EINVAL), Err(libc::EINVAL)),
    ] {
        assert_eq!(uapi16_feature_t::added(feature).map_err(|e| e.errno), added);
        assert_eq!(uapi16_feature_t::removed(feature).map_err(|e| e.errno), removed);
    }

    // New options record the default features. A list takes their
    // place, and a feature is added to and taken out of what they
    // record. A call that fails changes nothing.
    let mut options = uapi16_manifest_options::new();
    assert_eq!(options.features(), Features::DEFAULT);
    let mtime = uapi16_feature_t::UAPI16_FEATURE_MTIME as FeatureNumber;
    options.add_feature(mtime).unwrap();
    options.add_feature(mtime).unwrap();
    assert_eq!(options.features(), Features::DEFAULT | Features::MTIME);
    options.remove_feature(mode).unwrap();
    options.remove_feature(mode).unwrap();
    options.remove_feature(last + 1).unwrap();
    let expected = Features::DEFAULT.without(Features::MODE) | Features::MTIME;
    assert_eq!(options.features(), expected);
    assert_eq!(options.add_feature(last + 1).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(options.add_feature(0).unwrap_err().errno, libc::EINVAL);
    assert_eq!(options.remove_feature(0).unwrap_err().errno, libc::EINVAL);
    assert_eq!(options.features(), expected);
    // The features of partitions as well: they are refused when a
    // manifest writer is made.
    let gpt_label = uapi16_feature_t::UAPI16_FEATURE_GPT_LABEL as FeatureNumber;
    options.add_feature(gpt_label).unwrap();
    assert_eq!(options.features(), expected | Features::GPT_LABEL);
    // SAFETY: each list is as long as it says, and the options are
    // these, which nothing else uses.
    unsafe {
        let list = [mode, last + 1];
        assert_eq!(
            uapi16_manifest_options_set_features(&mut options, list.as_ptr(), 2),
            -libc::EOPNOTSUPP
        );
        assert_eq!(options.features(), expected | Features::GPT_LABEL);
        let list = [mode, 0];
        assert_eq!(
            uapi16_manifest_options_set_features(&mut options, list.as_ptr(), 2),
            -libc::EINVAL
        );
        assert_eq!(options.features(), expected | Features::GPT_LABEL);
        assert_eq!(uapi16_manifest_options_set_features(&mut options, list.as_ptr(), 1), 0);
        assert_eq!(options.features(), Features::MODE);
        assert_eq!(uapi16_manifest_options_set_features(&mut options, ptr::null(), 1), 0);
        assert_eq!(options.features(), Features::NONE);
        assert_eq!(
            uapi16_manifest_options_set_features(ptr::null_mut(), list.as_ptr(), 1),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_manifest_options_add_feature(ptr::null_mut(), mode),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_manifest_options_remove_feature(ptr::null_mut(), mode),
            -libc::EINVAL
        );
    }

    // A new root records the default features, and lists none. The
    // default features take its list away, as every setter takes its
    // field away with what the object has without it. An empty list is
    // a list of no features.
    let mut root = object(c"");
    assert_eq!((root.features, root.recorded_features()), (None, Features::DEFAULT));
    root.add_feature(mtime).unwrap();
    assert_eq!(root.features, Some(Features::DEFAULT | Features::MTIME));
    root.remove_feature(mtime).unwrap();
    assert_eq!(root.features, None);
    root.remove_feature(mode).unwrap();
    assert_eq!(root.features, Some(Features::DEFAULT.without(Features::MODE)));
    root.set_features(Features::DEFAULT).unwrap();
    assert_eq!(root.features, None);
    root.set_features(Features::NONE).unwrap();
    assert_eq!(
        (root.features, root.recorded_features()),
        (Some(Features::NONE), Features::NONE)
    );
    root.remove_feature(last + 1).unwrap();
    assert_eq!(root.add_feature(last + 1).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(root.features, Some(Features::NONE));
    // A root that a reader read lists exactly what it records, but for
    // the default features, which it lists as none.
    let mut read = RootObject::default();
    assert_eq!(uapi16_file_object::from(&read).features, None);
    read.set_features(Features::NONE);
    assert_eq!(uapi16_file_object::from(&read).features, Some(Features::NONE));
    // Any other object records none, and lists none where it has no
    // features. A setter stores them all the same, and a writer
    // refuses them.
    let mut file = object(c"file");
    assert_eq!((file.features, file.recorded_features()), (None, Features::NONE));
    file.add_feature(mtime).unwrap();
    assert_eq!(file.features, Some(Features::MTIME));
    assert_eq!(file.root_only_field(), Some(Field::Features));
    file.remove_feature(mtime).unwrap();
    assert_eq!(file.features, None);
    file.set_features(Features::DEFAULT).unwrap();
    assert_eq!(file.features, Some(Features::DEFAULT));
    file.set_features(Features::NONE).unwrap();
    assert_eq!((file.features, file.root_only_field()), (None, None));
}

/// The features asked for one at a time: whether a root records one,
/// whether an object has its fields, and whether a report has it
/// dropped. Each is false for a number that is no feature of this
/// library and for NULL. A walk over the features of this library gives
/// each of them once, and the default ones are those a root records
/// that lists none. An object keeps the fields of a list of features.
#[test]
fn features_one_at_a_time() {
    let mode = uapi16_feature_t::UAPI16_FEATURE_MODE as FeatureNumber;
    let mtime = uapi16_feature_t::UAPI16_FEATURE_MTIME as FeatureNumber;
    let sha256 = uapi16_feature_t::UAPI16_FEATURE_SHA256 as FeatureNumber;
    let last = uapi16_feature_t::ALL.len() as FeatureNumber;
    let none = [0, last + 1, 64, c_int::MAX.unsigned_abs(), FeatureNumber::MAX];

    // The walk gives every feature of this library, in the order of
    // their numbers, and none after the last one, nor after a number
    // that is none.
    let mut walked = Vec::new();
    let mut next = uapi16_feature_next(0);
    while next != 0 {
        assert!(walked.len() < uapi16_feature_t::ALL.len());
        walked.push(next);
        next = uapi16_feature_next(next);
    }
    assert_eq!(walked, numbers_of(Features::ALL));
    assert_eq!(uapi16_feature_next(last), 0);
    for after in none.into_iter().skip(1) {
        assert_eq!(uapi16_feature_next(after), 0, "{}", after);
    }
    let defaults: Vec<_> = (0..=last + 1)
        .filter(|&feature| uapi16_feature_is_default(feature))
        .collect();
    assert_eq!(defaults, numbers_of(Features::DEFAULT));
    for feature in none {
        assert!(!uapi16_feature_is_default(feature));
    }

    // What a root records, and what any other object does, which it
    // has only from a setter. What an object has fields of.
    let mut root = object(c"");
    let mut file = object(c"file");
    file.set_mode(0o644).unwrap();
    let report = uapi16_manifest_report {
        report: ManifestReport::default(),
    };
    // SAFETY: the objects and the report are these, which nothing
    // changes during the calls, and NULL is none.
    unsafe {
        assert_eq!(recorded(&root), numbers_of(Features::DEFAULT));
        assert!(recorded(&file).is_empty());
        assert_eq!(stated(&file), [mode]);
        assert!(stated(&root).is_empty());
        for feature in none {
            assert!(!uapi16_file_object_has_feature(&root, feature));
            assert!(!uapi16_file_object_has_stated_feature(&file, feature));
        }
        assert!(!uapi16_file_object_has_feature(ptr::null(), mode));
        assert!(!uapi16_file_object_has_stated_feature(ptr::null(), mode));
        root.set_features(Features::NONE).unwrap();
        assert!(recorded(&root).is_empty());
        root.add_feature(mtime).unwrap();
        assert_eq!(recorded(&root), [mtime]);
        file.add_feature(mtime).unwrap();
        assert_eq!((recorded(&file), stated(&file)), (vec![mtime], vec![mode]));
        // A report of nothing dropped, and no report.
        for feature in (0..=last + 1).chain(none) {
            assert!(!uapi16_manifest_report_feature_dropped(&report, feature));
        }
        assert!(!uapi16_manifest_report_feature_dropped(ptr::null(), mode));
    }

    // An object keeps the fields of a list of features, and of none for
    // NULL or a count of 0. A list with a number that is no feature at
    // all fails, also behind a feature of a later library, and changes
    // nothing. A feature of a later library is one the object has no
    // fields of.
    let mut file = object(c"file");
    file.set_mode(0o644).unwrap();
    file.file_mut().unwrap().set_size(Some(1));
    file.inode_mut().unwrap().set_mtime_nsec(Some(1));
    let had = file.stated_features();
    // SAFETY: each list is as long as it says, the object is this one,
    // which nothing else uses, and NULL is none.
    unsafe {
        for list in [[mode, 0], [last + 1, FeatureNumber::MAX], [last + 1, 0]] {
            assert_eq!(
                uapi16_file_object_retain_features(&mut file, list.as_ptr(), 2),
                -libc::EINVAL
            );
            assert_eq!(file.stated_features(), had);
        }
        let kept = [mode, mtime, sha256, mtime, last + 1];
        assert_eq!(uapi16_file_object_retain_features(&mut file, kept.as_ptr(), 5), 0);
        assert_eq!(file.stated_features(), Features::MODE | Features::MTIME);
        // What an object has fields of goes back into it.
        let own = stated(&file);
        assert_eq!(own, [mode, mtime]);
        assert_eq!(
            uapi16_file_object_retain_features(&mut file, own.as_ptr(), own.len()),
            0
        );
        assert_eq!(file.stated_features(), Features::MODE | Features::MTIME);
        assert_eq!(uapi16_file_object_retain_features(&mut file, kept.as_ptr(), 0), 0);
        assert_eq!(file.stated_features(), Features::NONE);
        assert_eq!(
            uapi16_file_object_retain_features(ptr::null_mut(), kept.as_ptr(), 1),
            -libc::EINVAL
        );
        file.set_mode(0o644).unwrap();
        assert_eq!(uapi16_file_object_retain_features(&mut file, ptr::null(), 4), 0);
        assert_eq!(file.stated_features(), Features::NONE);
    }
}

/// A file object stores what it is given and gives it back, and what it
/// was not given is not there. The strings it hands out end in a NUL
/// and stay where they are until the object is given others.
#[test]
fn file_objects() {
    let absent = |e: uapi16_error| assert_eq!(e.errno, libc::ENODATA);
    let mut o = object(c"dir/file");
    // SAFETY: name() returns a string of the object, which is not
    // changed while it is read.
    let name = |o: &uapi16_file_object| unsafe { CStr::from_ptr(o.name().unwrap()) }.to_owned();
    assert_eq!(name(&o).as_c_str(), c"dir/file");
    assert_eq!(o.name().unwrap(), o.name().unwrap());
    assert_eq!(o.file.inode_type().st_mode(), libc::S_IFREG);
    assert!(!o.is_root());

    o.set_name(NameBuf::new("dir/other").unwrap()).unwrap();
    assert_eq!(name(&o).as_c_str(), c"dir/other");
    assert_eq!(o.set_name(Name::ROOT.to_owned()).unwrap_err().errno, libc::EINVAL);
    // SAFETY: `o` is an object that nothing else uses, and the name is a
    // string.
    let set = unsafe { uapi16_file_object_set_name(&mut o, c"a//b".as_ptr(), ptr::null_mut()) };
    assert_eq!(set, -libc::EINVAL);
    assert_eq!(name(&o).as_c_str(), c"dir/other");

    for (inode_type, st_mode) in [
        (InodeType::Regular, libc::S_IFREG),
        (InodeType::Directory, libc::S_IFDIR),
        (InodeType::Symlink, libc::S_IFLNK),
        (InodeType::Fifo, libc::S_IFIFO),
        (InodeType::CharDevice, libc::S_IFCHR),
        (InodeType::BlockDevice, libc::S_IFBLK),
        (InodeType::Socket, libc::S_IFSOCK),
    ] {
        o.set_type(st_mode | 0o777).unwrap();
        assert_eq!(o.file.inode_type(), inode_type);
        assert_eq!(inode_type.st_mode(), st_mode);
    }
    assert_eq!(o.set_type(0).unwrap_err().errno, libc::EINVAL);
    assert_eq!(o.set_type(0o777).unwrap_err().errno, libc::EINVAL);
    o.set_type(libc::S_IFREG).unwrap();

    absent(o.inode().unwrap().mode().ok_or_else(uapi16_error::absent).unwrap_err());
    o.set_mode(libc::S_IFREG | 0o4755).unwrap();
    assert_eq!(o.file.inode().mode().map(Mode::bits), Some(0o4755));
    assert_eq!(o.file.inode_type(), InodeType::Regular);
    // A bit that is neither of the file type nor of the mode is refused.
    for no_mode in [(libc::S_IFMT | 0o7777) + 1, !libc::S_IFMT] {
        assert_eq!(o.set_mode(no_mode).unwrap_err().errno, libc::EINVAL);
    }
    assert_eq!(o.file.inode().mode().map(Mode::bits), Some(0o4755));

    absent(o.user_name().unwrap_err());
    absent(o.group_name().unwrap_err());
    absent(o.fs_label().unwrap_err());
    o.set_user_name(Some("root".into())).unwrap();
    o.set_group_name(Some("wheel".into())).unwrap();
    let (user, group) = (o.user_name().unwrap(), o.group_name().unwrap());
    // SAFETY: the two are strings of the object, which is not changed
    // while they are read.
    let (user, group) = unsafe { (CStr::from_ptr(user), CStr::from_ptr(group)) };
    assert_eq!((user, group), (c"root", c"wheel"));
    assert_eq!(o.user_name().unwrap(), o.user_name().unwrap());
    // SAFETY: `o` is an object that nothing else uses, and the name is a
    // string.
    let set = unsafe { uapi16_file_object_set_user_name(&mut o, c"\xff".as_ptr()) };
    assert_eq!(set, -libc::EINVAL);
    assert_eq!(o.file.inode().user_name(), Some("root"));
    // NULL takes the name away.
    // SAFETY: as above, and NULL is no string.
    assert_eq!(unsafe { uapi16_file_object_set_user_name(&mut o, ptr::null()) }, 0);
    assert_eq!(o.file.inode().user_name(), None);
    absent(o.user_name().unwrap_err());
    o.set_user_name(Some("root".into())).unwrap();

    o.set_inode_token(7).unwrap();
    assert_eq!(o.file.inode_token().map(NonZeroU64::get), Some(7));
    o.set_inode_token(UAPI16_INODE_TOKEN_NONE).unwrap();
    assert_eq!(o.file.inode_token(), None);

    // Extended attributes: none said, none there, and some, in the
    // order of their names.
    absent(o.user_xattrs().unwrap_err());
    assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
    assert_eq!(o.user_xattrs().unwrap(), 0);
    o.add_user_xattr("b".into(), b"two".to_vec()).unwrap();
    o.add_user_xattr("a".into(), b"".to_vec()).unwrap();
    o.add_user_xattr("b".into(), b"2\x00".to_vec()).unwrap();
    assert_eq!(o.user_xattrs().unwrap(), 2);
    let xattr = |o: &uapi16_file_object, i| {
        let uapi16_xattr_t { name, value, size } = o.user_xattr(i).unwrap();
        // SAFETY: the name is a string of the object and the value
        // `size` of its bytes, and the object is not changed meanwhile.
        unsafe {
            (
                CStr::from_ptr(name).to_owned(),
                slice::from_raw_parts(value.cast::<u8>(), size).to_vec(),
            )
        }
    };
    assert_eq!(xattr(&o, 0), (c"a".to_owned(), b"".to_vec()));
    assert_eq!(xattr(&o, 1), (c"b".to_owned(), b"2\x00".to_vec()));
    assert_eq!(o.user_xattr(2).unwrap_err().errno, libc::EINVAL);
    // The number of an attribute is checked before the process is, as
    // what a call is given comes first.
    if let Some(elsewhere) = Process::elsewhere() {
        let made = mem::replace(&mut o.process, elsewhere);
        assert_eq!(o.user_xattr(2).unwrap_err().errno, libc::EINVAL);
        assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::ECHILD);
        o.process = made;
    }
    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
    assert_eq!(o.user_xattrs().unwrap(), 0);
    // None of the names that were handed out is one of its attributes.
    assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
    // The names that were handed out are made anew after every change:
    // of all the attributes, and of one that is added.
    o.add_user_xattr("z".into(), b"1".to_vec()).unwrap();
    assert_eq!(xattr(&o, 0), (c"z".to_owned(), b"1".to_vec()));
    o.add_user_xattr("y".into(), b"2".to_vec()).unwrap();
    assert_eq!(xattr(&o, 0), (c"y".to_owned(), b"2".to_vec()));
    assert_eq!(xattr(&o, 1), (c"z".to_owned(), b"1".to_vec()));
    // A list takes the place of what the object listed. An attribute
    // that add_user_xattr() refuses and a name that comes twice fail,
    // and change nothing, also in another process, where what the
    // call is given comes first.
    let list = [attribute(c"b", b"2"), attribute(c"a", b"")];
    o.set_user_xattrs(xattrs(&list).copy().unwrap()).unwrap();
    assert_eq!(o.user_xattrs().unwrap(), 2);
    assert_eq!(xattr(&o, 0), (c"a".to_owned(), b"".to_vec()));
    assert_eq!(xattr(&o, 1), (c"b".to_owned(), b"2".to_vec()));
    let no_name = uapi16_xattr_t {
        name: ptr::null(),
        ..attribute(c"c", b"1")
    };
    let no_value = uapi16_xattr_t {
        value: ptr::null(),
        ..attribute(c"c", b"1")
    };
    let wrong: [&[uapi16_xattr_t]; 4] = [
        &[attribute(c"c", b"1"), attribute(c"c", b"2")],
        &[attribute(c"c", b"1"), no_name],
        &[no_value],
        &[attribute(c"\xff", b"1")],
    ];
    // SAFETY: `o` is an object that nothing else uses, and each list is
    // valid for the read of its attributes, whose names are strings or
    // NULL and whose values are valid for the read of their sizes or NULL.
    let set = |o: &mut uapi16_file_object, list: &[uapi16_xattr_t]| unsafe {
        uapi16_file_object_set_user_xattrs(o, list.as_ptr(), list.len())
    };
    for list in wrong {
        assert_eq!(set(&mut o, list), -libc::EINVAL);
        assert_eq!(o.user_xattrs().unwrap(), 2);
        assert_eq!(xattr(&o, 1), (c"b".to_owned(), b"2".to_vec()));
    }
    if let Some(elsewhere) = Process::elsewhere() {
        let made = mem::replace(&mut o.process, elsewhere);
        assert_eq!(set(&mut o, wrong[0]), -libc::EINVAL);
        assert_eq!(set(&mut o, &list), -libc::ECHILD);
        o.process = made;
    }
    // NULL takes the list away, whatever the count is, and an empty
    // one lists none.
    // SAFETY: `o` is an object that nothing else uses, and NULL is no
    // attributes.
    assert_eq!(unsafe { uapi16_file_object_set_user_xattrs(&mut o, ptr::null(), 2) }, 0);
    absent(o.user_xattrs().unwrap_err());
    assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
    assert_eq!(o.user_xattrs().unwrap(), 0);

    // Whether it is read-only has three answers, and a setter for
    // each.
    for (c, rust) in uapi16_read_only_t::ALL {
        o.set_read_only(c as u64).unwrap();
        assert_eq!(o.file.inode().read_only(), rust);
        assert_eq!(uapi16_read_only_t::from(rust), c);
    }
    assert_eq!(o.set_read_only(3).unwrap_err().errno, libc::EINVAL);
    assert_eq!(o.file.inode().read_only(), Some(true));

    // The flags of the two kinds: what is stated, and what of it is
    // set. A flag that is not stated is taken away, and a bit of `set`
    // that is not stated is not read. A stated bit that is no flag of a
    // manifest can be one of a later library. A bit past the field, the
    // bits of DOS for the kind of an entry and the read-only attribute
    // of DOS, which has a setter of its own, are no valid ones. Either
    // fails and changes nothing.
    assert_eq!(o.inode_flags().unwrap(), flags(0, 0));
    o.set_inode_flags(flags(0x20 | 0x10, 0x20 | 0x40)).unwrap();
    assert_eq!(o.inode_flags().unwrap(), flags(0x20 | 0x10, 0x20));
    for (unknown, errno) in [
        (0x1, libc::EOPNOTSUPP),
        (0x8, libc::EOPNOTSUPP),
        (1 << 31, libc::EOPNOTSUPP),
        (1 << 32, libc::EINVAL),
        (0x8 | (1 << 32), libc::EINVAL),
        (u64::MAX, libc::EINVAL),
    ] {
        let e = o.set_inode_flags(flags(0x0080_0000 | unknown, 0)).unwrap_err();
        assert_eq!(e.errno, errno, "{:x}", unknown);
        assert_eq!(o.inode_flags().unwrap(), flags(0x20 | 0x10, 0x20));
    }
    o.set_inode_flags(flags(0x0080_0000, 0)).unwrap();
    assert_eq!(o.inode_flags().unwrap(), flags(0x0080_0000, 0));
    assert_eq!(o.dos_attributes().unwrap(), flags(0, 0));
    o.set_dos_attributes(flags(0x02 | 0x20, 0x20 | 0x04 | 0x01)).unwrap();
    assert_eq!(o.dos_attributes().unwrap(), flags(0x02 | 0x20, 0x20));
    for (unknown, errno) in [
        (0x40, libc::EOPNOTSUPP),
        (0x80, libc::EOPNOTSUPP),
        (0x01, libc::EINVAL),
        (0x08, libc::EINVAL),
        (0x10, libc::EINVAL),
        (0x40 | 0x10, libc::EINVAL),
        (0x100, libc::EINVAL),
        (1 << 63, libc::EINVAL),
        (u64::MAX, libc::EINVAL),
    ] {
        let e = o.set_dos_attributes(flags(0x04 | unknown, 0)).unwrap_err();
        assert_eq!(e.errno, errno, "{:x}", unknown);
        assert_eq!(o.dos_attributes().unwrap(), flags(0x02 | 0x20, 0x20));
    }
    assert_eq!(o.file.inode().read_only(), Some(true));

    // Where the data can be taken from. A regular file without contents
    // objects has it in the file of its own name. The object takes the
    // contents objects it is given, in their order, and lends them.
    let kinds = Accept::FILE | Accept::URL | Accept::LITERAL;
    let implied = |o: &uapi16_file_object| {
        let sources: Vec<_> = o.file.sources(kinds).map(|source| source.is_implied()).collect();
        sources == [true]
    };
    assert!(implied(&o));
    assert_eq!(o.contents().unwrap(), 0);
    assert_eq!(o.contents_object(0).unwrap_err().errno, libc::EINVAL);
    let mut part = in_file(c"blobs/1");
    part.contents_mut().unwrap().set_offset(2);
    hand_over(&mut o, part).unwrap();
    hand_over(&mut o, in_file(c"blobs/2")).unwrap();
    assert!(!implied(&o));
    assert_eq!(o.file.sources(kinds).count(), 2);
    assert_eq!(o.contents().unwrap(), 2);
    let named = |o: &uapi16_file_object, i| {
        let contents = o.contents_object(i).unwrap();
        // SAFETY: the name is a string of the contents object, which is
        // not changed while this reads it.
        let file = unsafe { CStr::from_ptr(contents.file().unwrap()) }.to_owned();
        (file, contents.contents().unwrap().offset())
    };
    assert_eq!(named(&o, 0), (c"blobs/1".to_owned(), 2));
    assert_eq!(named(&o, 1), (c"blobs/2".to_owned(), 0));
    assert_eq!(o.contents_object(2).unwrap_err().errno, libc::EINVAL);
    // Each stays where it is when another field changes.
    let lent = ptr::from_ref(o.contents_object(0).unwrap());
    o.set_mode(0o600).unwrap();
    assert!(ptr::eq(o.contents_object(0).unwrap(), lent));
    // The strings of a contents object stay until it names another
    // place.
    let mut own = in_file(c"blobs/1");
    assert_eq!(own.file().unwrap(), own.file().unwrap());
    absent(own.url().unwrap_err());
    own.set_url(Some("https://example.com/1".into())).unwrap();
    absent(own.file().unwrap_err());
    // SAFETY: the URL is a string of the contents object, which is not
    // changed while this reads it.
    assert_eq!(unsafe { CStr::from_ptr(own.url().unwrap()) }, c"https://example.com/1");
    // A list takes the place of the contents objects, in its order. No
    // list takes them all away.
    hand_over_all(&mut o, vec![in_file(c"blobs/3"), in_file(c"blobs/2")]).unwrap();
    assert_eq!(o.contents().unwrap(), 2);
    assert_eq!(named(&o, 0), (c"blobs/3".to_owned(), 0));
    assert_eq!(named(&o, 1), (c"blobs/2".to_owned(), 0));
    hand_over_all(&mut o, Vec::new()).unwrap();
    assert_eq!(o.contents().unwrap(), 0);
    assert!(implied(&o));
    let empty = FilePathBuf::from_text(text(c"")).unwrap_err();
    assert_eq!(
        empty.name_problem,
        Some(uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY)
    );
    o.set_type(libc::S_IFLNK).unwrap();
    o.set_symlink_target(Some(b"to\xff".to_vec())).unwrap();
    assert_eq!(o.symlink_target().unwrap(), b"to\xff");
    let sources: Vec<_> = o.file.sources(kinds).map(|source| source.location()).collect();
    assert_eq!(sources, [SourceLocation::Literal(b"to\xff")]);
    let mut fifo = object(c"fifo");
    fifo.set_type(libc::S_IFIFO).unwrap();
    assert_eq!(fifo.file.sources(kinds).count(), 0);

    // The header fields of a contents object: a list takes the place of
    // those it has, in its order. A field that add_http_header()
    // refuses, here the third of four, and a name that comes twice,
    // whatever its case, fail, and change nothing, also in another
    // process, where what the call is given comes first. NULL takes
    // them away, whatever the count is, and so does an empty list.
    let field = |c: &uapi16_contents_object, i| {
        let uapi16_http_header_t { name, value } = c.http_header(i).unwrap();
        // SAFETY: the name and the value are strings of the contents
        // object, which is not changed while this reads them.
        unsafe { (CStr::from_ptr(name).to_owned(), CStr::from_ptr(value).to_owned()) }
    };
    own.add_http_header("Gone".into(), "1".into()).unwrap();
    let list = [http_header(c"X-B", c"2"), http_header(c"X-A", c"")];
    own.set_http_headers(headers(&list).copy().unwrap()).unwrap();
    assert_eq!(own.http_headers().unwrap(), 2);
    assert_eq!(field(&own, 0), (c"X-B".to_owned(), c"2".to_owned()));
    assert_eq!(field(&own, 1), (c"X-A".to_owned(), c"".to_owned()));
    let (a, b, d) = (
        http_header(c"A", c"1"),
        http_header(c"B", c"2"),
        http_header(c"D", c"4"),
    );
    let no_name = uapi16_http_header_t {
        name: ptr::null(),
        ..http_header(c"C", c"3")
    };
    let no_value = uapi16_http_header_t {
        value: ptr::null(),
        ..http_header(c"C", c"3")
    };
    let wrong = [
        [a, b, no_name, d],
        [a, b, no_value, d],
        [a, b, http_header(c"\xff", c"3"), d],
        [a, b, http_header(c"C", c"\xff"), d],
        [a, b, http_header(c"b", c"3"), d],
    ];
    // SAFETY: `own` is an object that nothing else uses, and each list is
    // valid for the read of its header fields, whose names and values are
    // strings or NULL.
    let set = |own: &mut uapi16_contents_object, list: &[uapi16_http_header_t]| unsafe {
        uapi16_contents_object_set_http_headers(own, list.as_ptr(), list.len())
    };
    for list in &wrong {
        assert_eq!(set(&mut own, list), -libc::EINVAL);
        assert_eq!(own.http_headers().unwrap(), 2);
        assert_eq!(field(&own, 0), (c"X-B".to_owned(), c"2".to_owned()));
    }
    if let Some(elsewhere) = Process::elsewhere() {
        let made = mem::replace(&mut own.process, elsewhere);
        assert_eq!(set(&mut own, &wrong[4]), -libc::EINVAL);
        assert_eq!(set(&mut own, &list), -libc::ECHILD);
        own.process = made;
    }
    // SAFETY: `own` is an object that nothing else uses, and NULL is no
    // header fields.
    let set = unsafe { uapi16_contents_object_set_http_headers(&mut own, ptr::null(), 2) };
    assert_eq!(set, 0);
    assert_eq!(own.http_headers().unwrap(), 0);
    assert_eq!(own.http_header(0).unwrap_err().errno, libc::EINVAL);
    own.set_http_headers(headers(&list).copy().unwrap()).unwrap();
    own.set_http_headers(Vec::new()).unwrap();
    assert_eq!(own.http_headers().unwrap(), 0);

    // What the object states, as the features of its fields.
    let mut plain = object(c"plain");
    assert_eq!(plain.stated_features(), Features::NONE);
    plain.set_mode(0o644).unwrap();
    plain.file_mut().unwrap().set_size(Some(1));
    assert_eq!(plain.stated_features(), Features::MODE | Features::SIZE);
    plain.check_validity(0).unwrap();
    plain.as_file(None).unwrap();
    assert_eq!(plain.to_root(None).unwrap_err().errno, libc::EINVAL);
}

/// The root is the object with the empty name, a directory. A setter
/// stores what it is given there as well, and a writer refuses a root
/// with what only another file object has, and any other object with
/// what only the root has.
#[test]
fn roots() {
    let refused = |e: uapi16_error, field: &CStr| {
        assert_eq!(
            (e.kind, e.errno),
            (uapi16_error_kind_t::UAPI16_ERROR_MANIFEST, libc::EBADMSG)
        );
        assert_eq!(e.problem, Some(ManifestProblem::FieldNotPermitted));
        assert_eq!(e.field.and_then(Field::c_name), Some(field));
        e.path
    };
    let mut root = object(c"");
    assert!(root.is_root());
    assert_eq!(root.file.inode_type().st_mode(), libc::S_IFDIR);
    root.set_type(libc::S_IFDIR).unwrap();
    assert_eq!(root.set_type(libc::S_IFREG).unwrap_err().errno, libc::EINVAL);
    assert_eq!(
        root.set_name(NameBuf::new("a").unwrap()).unwrap_err().errno,
        libc::EINVAL
    );
    root.set_mode(0o755).unwrap();
    root.set_fs_label(Some("label".into())).unwrap();
    root.file_system_mut().unwrap().set_fat_serial(Some(FatSerial::new(7)));
    // SAFETY: fs_label() returns a string of the object, which is not
    // changed while it is read.
    assert_eq!(unsafe { CStr::from_ptr(root.fs_label().unwrap()) }, c"label");
    assert_eq!(
        root.stated_features(),
        Features::MODE | Features::FS_LABEL | Features::FAT_SERIAL
    );
    let written = root.to_root(None).unwrap();
    assert_eq!(written.inode().mode().map(Mode::bits), Some(0o755));
    assert_eq!(written.file_system().label(), Some("label"));
    assert_eq!(written.file_system().fat_serial().map(FatSerial::get), Some(7));

    // What a root can't have is stored, and refused when it is written.
    type Setter = fn(&mut uapi16_file_object);
    let setters: [(&CStr, Setter); 6] = [
        (c"size", |o| o.file_mut().unwrap().set_size(Some(1))),
        (c"sha256", |o| o.file_mut().unwrap().set_sha256(Some(Sha256::EMPTY))),
        (c"contents", |o| {
            let literal = ContentsObject::new(ContentsLocation::Literal(b"t".to_vec()));
            o.file_mut().unwrap().add_contents_object(literal)
        }),
        (c"inodeToken", |o| o.set_inode_token(1).unwrap()),
        (c"major", |o| o.file_mut().unwrap().set_major(Some(1))),
        (c"flagHidden", |o| o.set_dos_attributes(flags(0x02, 0)).unwrap()),
    ];
    for (field, set) in setters {
        let mut root = object(c"");
        set(&mut root);
        assert_eq!(refused(root.to_root(None).unwrap_err(), field).as_deref(), Some(c""));
    }
    // A root with several of them is refused for the one a reader refuses
    // such a record for: the field of a partition comes before the DOS
    // attribute.
    let mut both = object(c"");
    both.set_dos_attributes(flags(0x02, 0x02)).unwrap();
    let gpt = both.file_mut().unwrap().gpt_or_insert_default();
    gpt.set_label(Some("label".to_owned()));
    assert_eq!(
        refused(both.to_root(None).unwrap_err(), c"gptLabel").as_deref(),
        Some(c"")
    );
    let record = concat!(
        r#"{"features":["flag-hidden","gpt-label"],"flagHidden":true,"gptLabel":"label","#,
        r#""mediaType":"application/vnd.uapi.16.manifest"}"#,
    );
    let in_memory = crate::testing::sequence(&[record]);
    let e = Reader::open(&in_memory[..]).next().unwrap().unwrap_err();
    assert_eq!(e.field(), Some(Field::GptLabel));
    // It says what a reader says of such a record, as the root in no
    // record yet or as the first record.
    let mut sized = object(c"");
    sized.file_mut().unwrap().set_size(Some(1));
    let e = sized.to_root(None).unwrap_err();
    assert_eq!(
        e.message.as_ref(),
        c"root file object: 'size' is not permitted on the root file object"
    );
    assert_eq!(e.record_number, None);
    let e = sized.to_root(Some(ROOT_RECORD)).unwrap_err();
    assert_eq!(
        e.message.as_ref(),
        c"manifest record 0: 'size' is not permitted on the root file object"
    );
    assert_eq!(e.record_number, Some(ROOT_RECORD));

    // The other way round, in a record and in none yet.
    let mut file = object(c"a/file");
    file.as_file(Some(3)).unwrap();
    file.set_fs_label(Some("label".into())).unwrap();
    assert_eq!(
        refused(file.as_file(None).unwrap_err(), c"fsLabel").as_deref(),
        Some(c"a/file")
    );
    let e = file.as_file(Some(3)).unwrap_err();
    assert_eq!(
        e.message.as_ref(),
        c"manifest record 3 (a/file): 'fsLabel' is only permitted on the root file object"
    );
    assert_eq!(e.record_number, Some(3));
    let e = file.as_file(None).unwrap_err();
    assert_eq!(
        e.message.as_ref(),
        c"file object (a/file): 'fsLabel' is only permitted on the root file object"
    );
    assert_eq!(e.record_number, None);
    let mut file = object(c"a/file");
    file.file_system_mut()
        .unwrap()
        .set_uuid(Some(Uuid::new([1; Uuid::SIZE])));
    refused(file.as_file(None).unwrap_err(), c"fsUUID");
    // `complete` of yes is no field, and any other value is one.
    let mut file = object(c"a/file");
    let yes = uapi16_complete_t::UAPI16_COMPLETE_YES as CompleteNumber;
    file.set_complete(yes).unwrap();
    file.as_file(None).unwrap();
    for complete in [
        uapi16_complete_t::UAPI16_COMPLETE_NO_DIR,
        uapi16_complete_t::UAPI16_COMPLETE_NO,
    ] {
        file.set_complete(complete as CompleteNumber).unwrap();
        refused(file.as_file(None).unwrap_err(), c"complete");
    }

    // A root that a reader read keeps all it says, its features, its
    // order, its `complete` and its extension fields too, also where it
    // declares no order.
    let mut read = RootObject::default();
    read.inode_mut().set_uid(Some(1));
    read.set_gpt_disk_uuid(Some(Uuid::new([2; Uuid::SIZE])));
    read.set_features(Features::UID);
    read.set_complete(Complete::NoDir);
    read.add_extension(
        ExtensionName::new("xA").unwrap(),
        ExtensionValue::parse(r#"{"b":[1.0]}"#).unwrap(),
    );
    let mut handed_out = uapi16_file_object::from(&read);
    assert!(handed_out.is_root());
    assert_eq!(handed_out.to_root(None).unwrap(), read);
    read.set_order(None);
    assert_eq!(uapi16_file_object::from(&read).to_root(None).unwrap(), read);
    // A manifest writer takes the root directory, its file system and
    // the window of the manifest, with the features of the options or
    // the default ones and any order, and no more: it refuses a root
    // with what only a manifest that was read can say of it, as in Rust.
    let stage = || {
        let out = File::options().write(true).open("/dev/null").unwrap();
        let writer = ManifestOptions::new().open(Output::NewFile(out)).unwrap();
        WriterStage::Adding(writer.with_inert_verifier(WriterOps::none()))
    };
    let e = stage().add_root(&handed_out.to_root(None).unwrap()).unwrap_err();
    assert_eq!(
        e.message.as_ref(),
        c"root file object: 'features' lists other features than the manifest writer records"
    );
    assert_eq!(refused(e, c"features").as_deref(), Some(c""));
    handed_out.set_features(Features::DEFAULT).unwrap();
    let e = stage().add_root(&handed_out.to_root(None).unwrap()).unwrap_err();
    assert_eq!(
        e.message.as_ref(),
        c"root file object: 'gptDiskUuid' is not permitted on the root file object of a manifest writer"
    );
    assert_eq!(refused(e, c"gptDiskUuid").as_deref(), Some(c""));
    type Window = fn(&mut ValidityWindow);
    let windows: [Window; 3] = [
        |window| window.set_valid_since_usec(1),
        |window| window.set_valid_until_usec(Some(2)),
        |window| window.set_validity(Validity::Revoked),
    ];
    for set in windows {
        let mut read = RootObject::default();
        let mut window = read.validity_window();
        set(&mut window);
        read.set_validity_window(window);
        let handed_out = uapi16_file_object::from(&read);
        stage().add_root(&handed_out.to_root(None).unwrap()).unwrap();
    }
    root.to_root(None).unwrap().check_tree_root(Features::DEFAULT).unwrap();
}

/// An error about the root names it: the empty string. A reader says so
/// for a field of the root record that it refuses, and not for a record
/// that is no root at all. So does the check of when a root may be
/// used.
#[test]
fn errors_about_the_root() {
    let out = TempDir::new("capi-root-errors");
    let open = |root: &str| {
        let mut file = tempfile(&out);
        file.write_all(format!("\x1e{}\n", root).as_bytes()).unwrap();
        file.rewind().unwrap();
        // SAFETY: the reader is dropped before the file.
        let reader = unsafe { uapi16_reader::open(descriptor(&file)) };
        reader.unwrap().next(Kept::new().out()).unwrap_err().into_error()
    };
    let refused = open("{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"size\":1}");
    assert_eq!(refused.problem, Some(ManifestProblem::FieldNotPermitted));
    assert_eq!((refused.field, refused.record_number), (Some(Field::Size), Some(0)));
    assert_eq!(refused.path.as_deref(), Some(c""));
    let no_directory = open("{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"type\":\"reg\"}");
    assert_eq!(no_directory.problem, Some(ManifestProblem::RootNotDirectory));
    assert_eq!(no_directory.path.as_deref(), Some(c""));
    // A root with a name has that name.
    let named = open("{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"name\":\"x\"}");
    assert_eq!(named.path.as_deref(), Some(c"x"));
    // What is no root record is about no file.
    for no_root in ["{\"mediaType\":\"nope\"}", "nope"] {
        let e = open(no_root);
        assert_eq!(e.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
        assert_eq!((e.path, e.record_number), (None, Some(0)));
    }
    let mut revoked = RootObject::default();
    let mut window = revoked.validity_window();
    window.set_validity(Validity::Revoked);
    revoked.set_validity_window(window);
    let e = uapi16_file_object::from(&revoked).check_validity(0).unwrap_err();
    assert_eq!(e.kind, uapi16_error_kind_t::UAPI16_ERROR_REVOKED);
    assert_eq!(e.path.as_deref(), Some(c""));
}

/// A manifest writer takes the root as the object with the empty name:
/// the manifest says of its root directory and its file system what
/// that object says. The first root that is added counts, and one with
/// a field the manifest does not record is refused and adds nothing.
#[test]
fn root_adds() {
    let out = TempDir::new("capi-root-adds");
    let mut options = uapi16_manifest_options::new();
    let features = Features::MODE | Features::FS_LABEL | Features::FS_UUID;
    options.set_features(features).unwrap();
    let into = tempfile(&out);
    {
        // SAFETY: `into` is open until the writer was dropped.
        let mut writer = unsafe { options.open(descriptor(&into)) }.unwrap();
        let mut refused = object(c"");
        refused.set_features(features).unwrap();
        refused.set_mode(0o700).unwrap();
        refused
            .file_system_mut()
            .unwrap()
            .set_fat_serial(Some(FatSerial::new(7)));
        let unlisted = writer.add_object(&refused).unwrap_err();
        assert_eq!(unlisted.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
        assert_eq!(unlisted.problem, Some(ManifestProblem::UnlistedFeature));
        assert_eq!(unlisted.field, Some(Field::FatSerial));
        // An error about the root names it: the empty string. It is
        // about no record: a manifest writer has none until it finishes.
        assert_eq!(unlisted.path.as_deref(), Some(c""));
        assert_eq!(unlisted.record_number, None);
        // A writer of records refuses the root as the record it would
        // have been, the first one, whoever finds what is wrong with it.
        // SAFETY: no writer is made, so nothing keeps `into`.
        let begun = unsafe { uapi16_writer::begun(descriptor(&into), Some(&refused), SignedPartFn::none()) };
        let begun = begun.unwrap_err();
        assert_eq!(begun.problem, Some(ManifestProblem::UnlistedFeature));
        assert_eq!(begun.path.as_deref(), Some(c""));
        assert_eq!(begun.record_number, Some(ROOT_RECORD));
        let mut with_size = object(c"");
        with_size.file_mut().unwrap().set_size(Some(1));
        // SAFETY: as above.
        let begun = unsafe { uapi16_writer::begun(descriptor(&into), Some(&with_size), SignedPartFn::none()) };
        let begun = begun.unwrap_err();
        assert_eq!(begun.problem, Some(ManifestProblem::FieldNotPermitted));
        assert_eq!(begun.record_number, Some(ROOT_RECORD));
        let not_permitted = writer.add_object(&with_size).unwrap_err();
        assert_eq!(not_permitted.problem, Some(ManifestProblem::FieldNotPermitted));
        assert_eq!(not_permitted.path.as_deref(), Some(c""));
        assert_eq!(not_permitted.record_number, None);

        writer.add_object(&object(c"file")).unwrap();
        let mut root = object(c"");
        root.set_mode(0o750).unwrap();
        root.set_fs_label(Some("label".into())).unwrap();
        let uuid = Uuid::new([3; Uuid::SIZE]);
        root.file_system_mut().unwrap().set_uuid(Some(uuid));
        writer.add_object(&root).unwrap();
        // Added twice, the first one says what the root is like.
        let mut again = object(c"");
        again.set_mode(0o755).unwrap();
        writer.add_object(&again).unwrap();
        let report = writer.finish().unwrap().report;
        assert_eq!((report.files(), report.directories()), (1, 1));
    }
    (&into).rewind().unwrap();
    // SAFETY: the reader is dropped before `into`.
    let reader = unsafe { reader_of(&into) };
    let read = reader.reader.root().unwrap().unverified();
    assert_eq!(read.inode().mode().map(Mode::bits), Some(0o750));
    assert_eq!(read.file_system().label(), Some("label"));
    assert_eq!(read.file_system().uuid(), Some(Uuid::new([3; Uuid::SIZE])));
    assert_eq!(read.file_system().fat_serial(), None);
    assert_eq!(read.features(), features);
}

/// The C writer of records writes the extension fields of the objects it
/// is given, those of the root among them, and the C reader hands them
/// out again.
#[test]
fn extension_fields_written_and_read() {
    let out = TempDir::new("capi-extension-fields");
    let field = |name: &str, text: &str| (ExtensionName::new(name).unwrap(), ExtensionValue::parse(text).unwrap());
    let mut read = RootObject::default();
    read.set_order(None);
    read.set_extensions([field("xRoot", "[ 1.0 ]")].into());
    let root = uapi16_file_object::from(&read);
    let mut file = FileObject::new(NameBuf::new("a").unwrap());
    file.set_extensions([field("xFile", r#"{"b":null}"#)].into());
    let file = uapi16_file_object::from(file);
    let mut signature = SignatureObject::new("pkcs7");
    signature.set_extensions([field("xSig", "true")].into());
    let signature = uapi16_signature_object::from(signature);
    let into = tempfile(&out);
    {
        // SAFETY: `into` is open until the writer was dropped.
        let writer = unsafe { uapi16_writer::begun(descriptor(&into), Some(&root), SignedPartFn::none()) };
        let mut writer = writer.unwrap();
        writer.write_file(&file).unwrap();
        writer.write_signature(&signature).unwrap();
        writer.finish().unwrap();
    }
    (&into).rewind().unwrap();
    let mut text = String::new();
    (&into).read_to_string(&mut text).unwrap();
    for record in [
        r#"{"mediaType":"application/vnd.uapi.16.manifest","xRoot":[1.0]}"#,
        r#"{"name":"a","xFile":{"b":null}}"#,
        r#"{"mechanism":"pkcs7","mediaType":"application/vnd.uapi.16.signature","xSig":true}"#,
    ] {
        assert!(text.contains(record), "{}", text);
    }
    (&into).rewind().unwrap();
    // SAFETY: the reader is dropped before `into`.
    let reader = unsafe { reader_of(&into) };
    let handed_out = reader.reader.root().unwrap().unverified();
    assert_eq!(
        handed_out.extension_value("xRoot").map(ExtensionValue::as_str),
        Some("[1.0]")
    );
    let again = uapi16_file_object::from(&**handed_out);
    assert_eq!(again.unchecked_root().extensions().len(), 1);
}

/// What the add and the set calls refuse on file objects, contents objects
/// and signature objects, and the error of each: the rule of a manifest a
/// value breaks and at which byte, the problem of a name that is not UTF-8,
/// and the field of a list, by its name or by its number. This test needs
/// no file system, so it runs under Miri as well.
#[test]
fn extension_errors_through_pointers() {
    // SAFETY: every object is made once, used as the functions say, and
    // freed once.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        FILE_EXTENSIONS.check_errors(o);
        assert!(uapi16_file_object_free(o).is_null());
        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        CONTENTS_EXTENSIONS.check_errors(c);
        assert!(uapi16_contents_object_free(c).is_null());
        let mut s: *mut uapi16_signature_object = ptr::null_mut();
        assert_eq!(uapi16_signature_object_new(c"pkcs7".as_ptr(), &mut s), 0);
        SIGNATURE_EXTENSIONS.check_errors(s);
        assert!(uapi16_signature_object_free(s).is_null());
    }
}

/// The extension fields of file objects, of contents objects and of
/// signature objects through their pointers: a list in place of the fields,
/// an add, and the getters of a field by its number and of a value by its
/// name. The fields a reader read are handed out the same way, those of the
/// root and those of the contents objects a file object lends among them.
/// This test needs no file system, so it runs under Miri as well.
#[test]
fn extensions_through_pointers() {
    use uapi16_read_t::*;
    let manifest = concat!(
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"xRoot\":[ 1.0 ]}\n",
        "\x1e{\"contents\":[{\"file\":\"blobs/1\",\"xContents\":{\"b\":null}}],\"name\":\"a\",",
        "\"xFile\":\"\\u00e9\",\"xNumber\":-0.5E-3}\n",
        "\x1e{\"mechanism\":\"pkcs7\",\"mediaType\":\"application/vnd.uapi.16.signature\",\"xSig\":true}\n",
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    );
    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    // SAFETY: every object is made once, used as the functions say, and
    // freed once. The manifest stays as it is until the reader is freed,
    // and a string that was handed out is read only while its object has
    // it.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        FILE_EXTENSIONS.check(o);
        assert!(uapi16_file_object_free(o).is_null());
        assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut o, ptr::null_mut()), 0);
        FILE_EXTENSIONS.check(o);
        assert!(uapi16_file_object_free(o).is_null());
        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        CONTENTS_EXTENSIONS.check(c);
        assert!(uapi16_contents_object_free(c).is_null());
        let mut s: *mut uapi16_signature_object = ptr::null_mut();
        assert_eq!(uapi16_signature_object_new(c"pkcs7".as_ptr(), &mut s), 0);
        SIGNATURE_EXTENSIONS.check(s);
        assert!(uapi16_signature_object_free(s).is_null());

        let mut reader = ptr::null_mut();
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        let (mut object, mut signature) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(
            uapi16_reader_next(reader, &mut object, ptr::null_mut()),
            UAPI16_READ_ROOT as c_int
        );
        let root = got(uapi16_reader_root, reader).unwrap();
        assert_eq!(FILE_EXTENSIONS.fields(root), [field("xRoot", "[1.0]")]);
        assert_eq!(
            uapi16_reader_next(reader, &mut object, ptr::null_mut()),
            UAPI16_READ_FILE as c_int
        );
        let fields = [field("xFile", r#""\u00e9""#), field("xNumber", "-0.5E-3")];
        assert_eq!(FILE_EXTENSIONS.fields(object), fields);
        let mut lent = ptr::null();
        assert_eq!(uapi16_file_object_contents_object(object, 0, &mut lent), 0);
        assert_eq!(CONTENTS_EXTENSIONS.fields(lent), [field("xContents", r#"{"b":null}"#)]);
        assert_eq!(
            uapi16_reader_next(reader, &mut object, ptr::null_mut()),
            UAPI16_READ_SIGNATURES_BEGIN as c_int
        );
        assert_eq!(
            uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut()),
            UAPI16_READ_SIGNATURE as c_int
        );
        assert_eq!(SIGNATURE_EXTENSIONS.fields(signature), [field("xSig", "true")]);
        assert_eq!(
            uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut()),
            UAPI16_READ_END as c_int
        );
        assert!(uapi16_signature_object_free(signature).is_null());
        assert!(uapi16_file_object_free(object).is_null());
        assert!(uapi16_reader_free(reader).is_null());
    }
}

/// The features an object states are those of its file object and of
/// the root it would be. The two getters answer from the fields that
/// are there, without a copy of what is in them, so the answer is held
/// against that of a whole root here: for every set of the fields that
/// only the root has, with and without inode attributes, under the
/// name of the root and under another one.
#[test]
fn stated_features() {
    type Setter = fn(&mut uapi16_file_object);
    let root_only_fields: [(Features, Setter); 4] = [
        (Features::FS_LABEL, |o| o.set_fs_label(Some("label".into())).unwrap()),
        (Features::FS_UUID, |o| {
            o.file_system_mut().unwrap().set_uuid(Some(Uuid::new([1; Uuid::SIZE])))
        }),
        (Features::FAT_SERIAL, |o| {
            o.file_system_mut().unwrap().set_fat_serial(Some(FatSerial::new(7)))
        }),
        (Features::GPT_DISK_UUID, |o| {
            o.gpt_disk_uuid = Some(Uuid::new([2; Uuid::SIZE]))
        }),
    ];
    for name in [c"", c"dir/file"] {
        for chosen in 0..1usize << root_only_fields.len() {
            for with_inode_attributes in [false, true] {
                let mut o = object(name);
                let mut expected = Features::NONE;
                if with_inode_attributes {
                    o.set_mode(0o755).unwrap();
                    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
                    o.add_user_xattr("key".into(), b"value".to_vec()).unwrap();
                    expected |= Features::MODE | Features::USER_XATTR;
                }
                for (place, (feature, set)) in root_only_fields.iter().enumerate() {
                    if chosen & (1 << place) != 0 {
                        set(&mut o);
                        expected |= *feature;
                    }
                }
                assert_eq!(o.stated_features(), expected);
                assert_eq!(
                    o.stated_features(),
                    o.file.stated_features() | o.unchecked_root().stated_features()
                );
            }
        }
    }
}

/// The check of when an object may be used answers for the root what a
/// whole root answers, with the same error, and without a copy of what
/// the object holds: for every window, at times before, in and after
/// it, for a root with and without inode attributes and a label. A file
/// is checked as itself.
#[test]
fn validity_checks() {
    const TIMES: [u64; 4] = [0, 15, 25, u64::MAX];
    type Window = fn(&mut ValidityWindow);
    // Each with the times of TIMES at which it holds.
    let windows: [(Window, [bool; TIMES.len()]); 4] = [
        (|_| {}, [true, true, true, true]),
        (|window| window.set_valid_since_usec(10), [false, true, true, true]),
        (
            |window| window.set_valid_until_usec(Some(20)),
            [true, true, false, false],
        ),
        (
            |window| window.set_validity(Validity::Revoked),
            [false, false, false, false],
        ),
    ];
    // Every field of an error, to hold one error against another.
    let outcome = |checked: Result<(), uapi16_error>| checked.map_err(|e| format!("{:?}", e));
    for (set, holds) in windows {
        let mut window = ValidityWindow::default();
        set(&mut window);
        for with_fields in [false, true] {
            let mut read = RootObject::default();
            read.set_validity_window(window);
            let mut root = uapi16_file_object::from(&read);
            let mut file = object(c"dir/file");
            file.file.set_validity_window(window);
            if with_fields {
                for o in [&mut root, &mut file] {
                    o.set_mode(0o755).unwrap();
                    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
                    o.add_user_xattr("key".into(), b"value".to_vec()).unwrap();
                    o.set_fs_label(Some("label".into())).unwrap();
                }
            }
            for (now, valid) in TIMES.into_iter().zip(holds) {
                let whole = root.unchecked_root().check_validity(now);
                let whole = whole.map_err(uapi16_error::from);
                assert_eq!(root.check_validity(now).is_ok(), valid);
                assert_eq!(outcome(root.check_validity(now)), outcome(whole));
                let itself = file.file.check_validity(now).map_err(uapi16_error::from);
                assert_eq!(file.check_validity(now).is_ok(), valid);
                assert_eq!(outcome(file.check_validity(now)), outcome(itself));
            }
        }
    }
}

/// An object keeps the fields of the features it is told to retain, and
/// loses the others, also what only the root has. The name, the type
/// and what belongs to no feature stay. A string the object handed out
/// stays where it is as long as its field does.
#[test]
fn retained_features() {
    let mut o = object(c"dir/file");
    o.set_mode(libc::S_IFREG | 0o644).unwrap();
    o.inode_mut().unwrap().set_uid(Some(1));
    o.set_user_name(Some("user".into())).unwrap();
    o.set_group_name(Some("group".into())).unwrap();
    o.file_mut().unwrap().set_size(Some(3));
    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
    o.add_user_xattr("key".into(), b"value".to_vec()).unwrap();
    o.set_inode_token(4).unwrap();
    hand_over(&mut o, in_file(c"blobs/1")).unwrap();
    let (name, user, group) = (o.name().unwrap(), o.user_name().unwrap(), o.group_name().unwrap());
    assert_eq!(o.user_xattr(0).map(|xattr| xattr.name.is_null()).ok(), Some(false));
    let all = o.stated_features();
    assert!(all.contains(Features::MODE | Features::UID | Features::USER_NAME | Features::GROUP_NAME));

    // Every feature it has: nothing changes.
    o.retain_features(all).unwrap();
    assert_eq!(o.stated_features(), all);
    assert_eq!(
        (o.name().unwrap(), o.user_name().unwrap(), o.group_name().unwrap()),
        (name, user, group)
    );

    let kept = Features::MODE | Features::USER_NAME | Features::SIZE;
    o.retain_features(kept).unwrap();
    assert_eq!(o.stated_features(), kept);
    assert_eq!(o.file.inode().mode().map(Mode::bits), Some(0o644));
    assert_eq!((o.file.inode().uid(), o.file.size()), (None, Some(3)));
    assert_eq!(o.file.inode_token(), None);
    // The name of the user stays where it was, and the name of the
    // group is gone, with the extended attributes.
    assert_eq!((o.name().unwrap(), o.user_name().unwrap()), (name, user));
    assert_eq!(o.group_name().unwrap_err().errno, libc::ENODATA);
    assert_eq!(o.user_xattrs().unwrap_err().errno, libc::ENODATA);
    assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
    // The names of the attributes that went are not handed out for the
    // ones that come after them.
    o.add_user_xattr("later".into(), b"1".to_vec()).unwrap();
    let later = o.user_xattr(0).unwrap().name;
    // SAFETY: the name is a string of the object, which is there.
    assert_eq!(unsafe { CStr::from_ptr(later) }, c"later");
    o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
    o.retain_features(kept).unwrap();
    // What belongs to no feature stays.
    assert_eq!(o.file.inode_type(), InodeType::Regular);
    assert_eq!(o.file.contents().len(), 1);

    // No feature at all.
    o.retain_features(Features::NONE).unwrap();
    assert_eq!(o.stated_features(), Features::NONE);
    assert_eq!(o.user_name().unwrap_err().errno, libc::ENODATA);
    assert_eq!(o.name().unwrap(), name);

    // The root loses what only it has the same way.
    let mut root = object(c"");
    root.set_mode(0o755).unwrap();
    root.set_fs_label(Some("label".into())).unwrap();
    root.file_system_mut().unwrap().set_fat_serial(Some(FatSerial::new(7)));
    root.file_system_mut()
        .unwrap()
        .set_uuid(Some(Uuid::new([1; Uuid::SIZE])));
    let label = root.fs_label().unwrap();
    root.retain_features(Features::FS_LABEL | Features::FS_UUID).unwrap();
    assert_eq!(root.stated_features(), Features::FS_LABEL | Features::FS_UUID);
    assert_eq!(root.fs_label().unwrap(), label);
    assert_eq!(root.file_system.fat_serial(), None);
    root.retain_features(Features::FS_UUID).unwrap();
    assert_eq!(root.fs_label().unwrap_err().errno, libc::ENODATA);
    assert_eq!(root.stated_features(), Features::FS_UUID);
    // The UUID goes like the label and the serial.
    let mut other = object(c"");
    other
        .file_system_mut()
        .unwrap()
        .set_uuid(Some(Uuid::new([1; Uuid::SIZE])));
    other.retain_features(Features::FS_LABEL).unwrap();
    assert_eq!(other.file_system.uuid(), None);
    assert_eq!(other.stated_features(), Features::NONE);
    // The UUID of a disk, which only a root that was read has, stays
    // with its feature and goes without it.
    let mut read = RootObject::default();
    read.set_gpt_disk_uuid(Some(Uuid::new([2; Uuid::SIZE])));
    let mut handed_out = uapi16_file_object::from(&read);
    assert!(handed_out.gpt_disk_uuid.is_some());
    handed_out.retain_features(Features::GPT_DISK_UUID).unwrap();
    assert_eq!(handed_out.gpt_disk_uuid, read.gpt_disk_uuid());
    handed_out.retain_features(Features::MODE).unwrap();
    assert_eq!(handed_out.gpt_disk_uuid, None);

    // Another process.
    if let Some(elsewhere) = Process::elsewhere() {
        root.process = elsewhere;
        assert_eq!(root.retain_features(Features::NONE).unwrap_err().errno, libc::ECHILD);
        assert_eq!(root.stated_features(), Features::FS_UUID);
    }
}

/// In another process than the one that made it, an object only fails
/// where it can, and a writer that is dropped there leaves the file of
/// its manifest to its parent. A call fails for what it is given first,
/// then for the process, and only then for what the object says.
#[test]
fn another_process() {
    let child = |e: uapi16_error| {
        assert_eq!(
            (e.kind, e.errno),
            (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::ECHILD)
        )
    };
    // Where nothing tells a process from another one, there is nothing
    // to refuse.
    let Some(elsewhere) = Process::elsewhere() else {
        return;
    };
    let out = TempDir::new("capi-process-out");
    let dir = File::open(&out.0).unwrap();

    let mut options = uapi16_manifest_options::new();
    // SAFETY: here and below, `dir` and `nowhere` stay open until the
    // test ends, and what borrows them is dropped before that.
    let mut created = unsafe { options.create_at(descriptor(&dir), "m".into()) }.unwrap();
    // The name the new file has until it gets its own, where the file
    // system makes no file without a name.
    let names = || fs::read_dir(&out.0).unwrap().map(|entry| entry.unwrap().file_name());
    let temporary: Vec<_> = names().collect();
    let nowhere = File::options().write(true).open("/dev/null").unwrap();
    // SAFETY: as above.
    let mut finished = unsafe { options.open(descriptor(&nowhere)) }.unwrap();
    finished.finish().unwrap();
    let mut file = object(c"a");
    let mut link = object(c"l");
    link.set_type(libc::S_IFLNK).unwrap();
    let mut fetched = object(c"f");
    let mut at_url = uapi16_contents_object::from(ContentsObject::default());
    at_url.set_url(Some("https://example.com/f".into())).unwrap();
    at_url.add_http_header("Accept".into(), "*/*".into()).unwrap();
    hand_over(&mut fetched, at_url).unwrap();
    let mut contents = in_file(c"blobs/1");
    let mut sha256 = uapi16_sha256_context::new();
    // SAFETY: as above.
    let records = unsafe { uapi16_writer::begun(descriptor(&nowhere), None, SignedPartFn::none()) };
    let mut records = records.unwrap();
    let mut root = object(c"");
    // A reader at the end of its manifest, which has its root.
    let scratch = TempDir::new("capi-process-reader");
    let mut manifest = tempfile(&scratch);
    let least = concat!(
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    );
    manifest.write_all(least.as_bytes()).unwrap();
    manifest.rewind().unwrap();
    // SAFETY: `manifest` stays open until the test ends, and the reader
    // is dropped before that.
    let mut reader = unsafe { reader_of(&manifest) };
    let read = reader.next(Kept::new().out()).unwrap();
    assert_eq!(read, uapi16_read_t::UAPI16_READ_END);
    let mut read_only = object(c"r");
    let yes = uapi16_read_only_t::UAPI16_READ_ONLY_YES as ReadOnlyNumber;
    read_only.set_read_only(yes).unwrap();

    options.process = elsewhere;
    created.process = elsewhere;
    finished.process = elsewhere;
    file.process = elsewhere;
    link.process = elsewhere;
    fetched.process = elsewhere;
    contents.process = elsewhere;
    sha256.process = elsewhere;
    records.process = elsewhere;
    reader.process = elsewhere;
    reader.root.process = elsewhere;
    root.process = elsewhere;
    read_only.process = elsewhere;

    child(options.set_features(Features::NONE).unwrap_err());
    child(
        options
            .add_feature(uapi16_feature_t::UAPI16_FEATURE_MTIME as FeatureNumber)
            .unwrap_err(),
    );
    child(
        options
            .remove_feature(uapi16_feature_t::UAPI16_FEATURE_MODE as FeatureNumber)
            .unwrap_err(),
    );
    // A feature this library doesn't have is off anyway, but the call
    // that turns it off fails for the process as well.
    child(options.remove_feature(64).unwrap_err());
    child(options.set_sync(true).unwrap_err());
    child(
        options
            .set_complete(uapi16_complete_t::UAPI16_COMPLETE_NO as CompleteNumber)
            .unwrap_err(),
    );
    // SAFETY: as above.
    unsafe {
        child(options.create_at(descriptor(&dir), "n".into()).err().unwrap());
        child(options.open(descriptor(&nowhere)).err().unwrap());
        child(uapi16_writer::begun(descriptor(&nowhere), Some(&root), SignedPartFn::none()).unwrap_err());
    }
    child(created.add_object(&object(c"x")).unwrap_err());
    child(created.finish().unwrap_err());
    // A writer that is finished says so only in its own process.
    child(finished.finish().unwrap_err());
    child(file.set_mode(0o644).unwrap_err());
    child(file.set_name(NameBuf::new("b").unwrap()).unwrap_err());
    child(file.user_xattrs().unwrap_err());
    child(file.contents().unwrap_err());
    // SAFETY: NULL is no pointers.
    let no_pointers = unsafe { Handovers::new(ptr::null_mut(), 0) }.unwrap();
    child(file.set_contents(no_pointers).unwrap_err());
    child(file.check_validity(0).unwrap_err());
    child(root.set_features(Features::DEFAULT).unwrap_err());
    child(
        root.add_feature(uapi16_feature_t::UAPI16_FEATURE_MTIME as FeatureNumber)
            .unwrap_err(),
    );
    child(root.remove_feature(64).unwrap_err());
    child(
        root.set_order(uapi16_order_t::UAPI16_ORDER_NONE as OrderNumber)
            .unwrap_err(),
    );
    child(root.order().unwrap_err());
    child(
        root.set_complete(uapi16_complete_t::UAPI16_COMPLETE_NO as CompleteNumber)
            .unwrap_err(),
    );
    child(root.complete().unwrap_err());
    // A target goes to a symbolic link alone, which a call checks for
    // after the process: the type is a field, which set_type() changes.
    child(link.set_symlink_target(Some(b"to".to_vec())).unwrap_err());
    child(link.symlink_target().unwrap_err());
    child(file.symlink_target().unwrap_err());
    child(file.set_symlink_target(Some(b"to".to_vec())).unwrap_err());
    // So do the sources, and a header field that is not there fails
    // for that first.
    let mut source = MaybeUninit::<uapi16_source_t>::uninit();
    // SAFETY: `source` is a local, as large as a source.
    let out = unsafe { SourceOut::new(source.as_mut_ptr(), size_of::<uapi16_source_t>()) }.unwrap();
    child(fetched.next_source(Accept::URL, &mut 0, out).unwrap_err());
    child(fetched.source_http_header(0, 0).unwrap_err());
    assert_eq!(fetched.source_http_header(0, 1).unwrap_err().errno, libc::EINVAL);
    // A file object of this process takes no contents object of
    // another one, and one of another process takes none of this one.
    // Each gives back what it was handed. A contents object of another
    // process changes and says nothing. One that is not given what it
    // takes fails for that first.
    let (e, contents) = *hand_over(&mut object(c"b"), contents).unwrap_err();
    child(e);
    // Nor a list with one, here the second of three, of which it takes
    // none: it gives back all of them, in their order.
    let list = vec![in_file(c"c"), contents, in_file(c"e")];
    let (e, list) = *hand_over_all(&mut object(c"b"), list).unwrap_err();
    child(e);
    let files: Vec<_> = list.iter().map(|c| c.contents.file().map(FilePath::as_str)).collect();
    assert_eq!(files, [Some("c"), Some("blobs/1"), Some("e")]);
    let contents = list.into_iter().nth(1).unwrap();
    child(hand_over_all(&mut file, vec![in_file(c"c")]).unwrap_err().0);
    child(hand_over(&mut file, in_file(c"c")).unwrap_err().0);
    let mut no_contents: *mut uapi16_contents_object = ptr::null_mut();
    // SAFETY: `no_contents` is a local that holds NULL.
    let handed = unsafe { Handover::new(&mut no_contents) }.unwrap();
    assert_eq!(file.add_contents_object(handed).unwrap_err().errno, libc::EINVAL);
    let mut contents = contents;
    child(contents.set_file(Some(FilePathBuf::new("d").unwrap())).unwrap_err());
    child(contents.set_url(Some("https://example.com/".into())).unwrap_err());
    child(contents.set_literal(Some(b"x".to_vec())).unwrap_err());
    child(contents.set_encoding(Some("gzip".into())).unwrap_err());
    child(contents.add_http_header("Accept".into(), "*/*".into()).unwrap_err());
    let accept = [http_header(c"Accept", c"*/*")];
    child(contents.set_http_headers(headers(&accept).copy().unwrap()).unwrap_err());
    child(contents.set_http_headers(Vec::new()).unwrap_err());
    child(contents.contents().unwrap_err());
    child(contents.http_headers().unwrap_err());
    let (name, value) = (ExtensionName::new("xA").unwrap(), ExtensionValue::parse("1").unwrap());
    child(contents.set_extensions(BTreeMap::new()).unwrap_err());
    child(contents.add_extension(name.clone(), value.clone()).unwrap_err());
    child(contents.extensions().unwrap_err());
    child(contents.extension_value("xA").unwrap_err());
    assert_eq!(contents.extension(0).unwrap_err().errno, libc::EINVAL);
    child(file.set_extensions(BTreeMap::new()).unwrap_err());
    child(file.add_extension(name, value).unwrap_err());
    child(file.extensions().unwrap_err());
    child(file.extension_value("xA").unwrap_err());
    assert_eq!(file.extension(0).unwrap_err().errno, libc::EINVAL);
    // What a call is given is checked first, and copied before the call
    // gets to the object.
    // SAFETY: `contents` is an object that nothing else uses, and the file
    // is a string.
    let set = unsafe { uapi16_contents_object_set_file(&mut contents, c"".as_ptr(), ptr::null_mut()) };
    assert_eq!(set, -libc::EINVAL);
    let twice = [http_header(c"Accept", c"*/*"), http_header(c"accept", c"*/*")];
    // SAFETY: as above, and the list is valid for the read of its header
    // fields, whose names and values are strings.
    let refused = unsafe { uapi16_contents_object_set_http_headers(&mut contents, twice.as_ptr(), twice.len()) };
    assert_eq!(refused, -libc::EINVAL);
    assert_eq!(contents.http_header(0).unwrap_err().errno, libc::EINVAL);
    // So are an extension field, a list of them and a name to look for.
    let twice = [extension(c"xA", c"1"), extension(c"xA", c"2")];
    // SAFETY: as above, the list is valid for the read of its fields, whose
    // names and values are strings, and what the call stores into is a
    // local.
    let refused = unsafe {
        let mut value = ptr::null();
        (
            uapi16_contents_object_add_extension(&mut contents, c"xa".as_ptr(), c"1".as_ptr(), ptr::null_mut()),
            uapi16_contents_object_add_extension(&mut contents, c"xA".as_ptr(), c"null".as_ptr(), ptr::null_mut()),
            uapi16_contents_object_set_extensions(&mut contents, twice.as_ptr(), twice.len(), ptr::null_mut()),
            uapi16_contents_object_extension_value(&contents, c"\xff".as_ptr(), &mut value),
            uapi16_contents_object_extension_value(&contents, c"xA".as_ptr(), &mut value),
            uapi16_file_object_add_extension(&mut file, c"xa".as_ptr(), c"1".as_ptr(), ptr::null_mut()),
            uapi16_file_object_set_extensions(&mut file, twice.as_ptr(), twice.len(), ptr::null_mut()),
            uapi16_file_object_extension_value(&file, c"\xff".as_ptr(), &mut value),
            uapi16_file_object_extension_value(&file, c"xA".as_ptr(), &mut value),
        )
    };
    let (misuse, other) = (-libc::EINVAL, -libc::ECHILD);
    assert_eq!(
        refused,
        (misuse, misuse, misuse, misuse, other, misuse, misuse, misuse, other)
    );
    assert_eq!(file.contents_object(0).unwrap_err().errno, libc::EINVAL);
    child(sha256.update(b"x").unwrap_err());
    child(sha256.finish().unwrap_err());
    child(records.write_file(&object(c"x")).unwrap_err());
    child(records.set_max_signatures(1).unwrap_err());
    // SAFETY: the callback is not called here.
    let callback = unsafe { SignedPartFn::new(Some(take), ptr::null_mut()) };
    child(records.set_signed_part_fn(callback).unwrap_err());
    child(records.finish().unwrap_err());
    child(records.finish_unsigned().unwrap_err());
    // The calls that configure an object fail for the process first, also
    // where the object takes no configuration any more.
    child(reader.set_max_signatures(1).unwrap_err());
    // SAFETY: the callbacks are not called here.
    let (own, ours) = unsafe {
        (
            SignedPartFn::new(Some(take), ptr::null_mut()),
            SignedPartFn::new(Some(take), ptr::null_mut()),
        )
    };
    child(reader.set_signed_part_fn(own).unwrap_err());
    child(created.set_signed_part_fn(ours).unwrap_err());
    child(reader.set_verify_flags(0).unwrap_err());
    // SAFETY: the callbacks are those of a Judge, and are not called here.
    let (signed_part, verify) = unsafe {
        (
            SignedPartFn::new(Some(judge_signed_part), ptr::null_mut()),
            VerifyFn::new(Some(judge_verify), ptr::null_mut()),
        )
    };
    child(
        reader
            .set_verifier(vec!["pkcs7".into()], signed_part, verify, false)
            .unwrap_err(),
    );
    child(created.set_max_signatures(1).unwrap_err());
    child(created.finish_unsigned().unwrap_err());
    // The root of a reader fails for the process where it is asked its
    // order. Whether the manifest records a feature can't fail, and is
    // answered as in its own process.
    child(reader.root.order().unwrap_err());
    // So is whether a file is read-only for DOS.
    // SAFETY: `read_only` is an object of the test, which nothing changes
    // now.
    assert!(unsafe { uapi16_file_object_is_dos_read_only(&read_only) });
    // An object of another process is none to give to an object of
    // this one either: a file object to the two writers, a root to a
    // writer of records that begins, and a signature object.
    {
        let here = uapi16_manifest_options::new();
        // SAFETY: as above.
        let mut to_descriptor = unsafe { here.open(descriptor(&nowhere)) }.unwrap();
        // SAFETY: as above.
        let record_writer = unsafe { uapi16_writer::begun(descriptor(&nowhere), None, SignedPartFn::none()) };
        let mut record_writer = record_writer.unwrap();
        let mut foreign = object(c"");
        foreign.process = elsewhere;
        child(to_descriptor.add_object(&file).unwrap_err());
        child(to_descriptor.add_object(&foreign).unwrap_err());
        child(record_writer.write_file(&file).unwrap_err());
        // SAFETY: as above.
        let refused = unsafe { uapi16_writer::begun(descriptor(&nowhere), Some(&foreign), SignedPartFn::none()) };
        child(refused.unwrap_err());
        let mut signature = uapi16_signature_object::new("openpgp".into());
        signature.process = elsewhere;
        child(record_writer.write_signature(&signature).unwrap_err());
        // A signature object of another process takes no extension field
        // either, and a field that is not valid fails for that first.
        // SAFETY: the signature object is this one, which nothing else
        // uses, and the strings are literals.
        let added = unsafe {
            let mut count = 77;
            (
                uapi16_signature_object_add_extension(&mut signature, c"xA".as_ptr(), c"1".as_ptr(), ptr::null_mut()),
                uapi16_signature_object_add_extension(&mut signature, c"xa".as_ptr(), c"1".as_ptr(), ptr::null_mut()),
                uapi16_signature_object_extensions(&signature, &mut count),
                count,
            )
        };
        assert_eq!(added, (-libc::ECHILD, -libc::EINVAL, -libc::ECHILD, 77));
        record_writer.write_file(&object(c"x")).unwrap();
        to_descriptor.add_object(&object(c"x")).unwrap();
    }
    // What a call is given is looked at first: a number that is no
    // feature at all, then a feature of a later library, and only then
    // the process.
    let (no_feature, later, mode) = ([0, 1], [64, 1], [1]);
    // SAFETY: the options are these, which nothing else uses, and each
    // list is as long as it says.
    let set = unsafe {
        (
            uapi16_manifest_options_set_features(&mut options, no_feature.as_ptr(), 2),
            uapi16_manifest_options_set_features(&mut options, later.as_ptr(), 2),
            uapi16_manifest_options_set_features(&mut options, mode.as_ptr(), 1),
            uapi16_manifest_options_set_features(&mut options, ptr::null(), 0),
            uapi16_manifest_options_add_feature(&mut options, 0),
            uapi16_manifest_options_add_feature(&mut options, 64),
            uapi16_manifest_options_remove_feature(&mut options, 0),
        )
    };
    let expected = (
        -libc::EINVAL,
        -libc::EOPNOTSUPP,
        -libc::ECHILD,
        -libc::ECHILD,
        -libc::EINVAL,
        -libc::EOPNOTSUPP,
        -libc::EINVAL,
    );
    assert_eq!(set, expected);
    // SAFETY: the root is this one, which nothing else uses, and each
    // list is as long as it says.
    let set = unsafe {
        (
            uapi16_file_object_set_features(&mut root, no_feature.as_ptr(), 2),
            uapi16_file_object_set_features(&mut root, later.as_ptr(), 2),
            uapi16_file_object_set_features(&mut root, mode.as_ptr(), 1),
            uapi16_file_object_set_features(&mut root, ptr::null(), 0),
            uapi16_file_object_add_feature(&mut root, 0),
            uapi16_file_object_add_feature(&mut root, 64),
            uapi16_file_object_remove_feature(&mut root, 0),
        )
    };
    assert_eq!(set, expected);
    // A value of a later library is one of what a call is given, and
    // so is one that is never valid, which comes before it.
    assert_eq!(root.set_order(9).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(root.set_complete(3).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(options.set_complete(3).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(file.set_validity(2).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(file.set_inode_flags(flags(0x8, 0)).unwrap_err().errno, libc::EOPNOTSUPP);
    assert_eq!(file.set_inode_flags(flags(1 << 32, 0)).unwrap_err().errno, libc::EINVAL);
    assert_eq!(
        file.set_dos_attributes(flags(0x40, 0)).unwrap_err().errno,
        libc::EOPNOTSUPP
    );
    assert_eq!(file.set_dos_attributes(flags(0x10, 0)).unwrap_err().errno, libc::EINVAL);
    assert_eq!(file.set_dos_attributes(flags(0x11, 0)).unwrap_err().errno, libc::EINVAL);
    let read_only = uapi16_gpt_flag_t::UAPI16_GPT_FLAG_READ_ONLY as u64;
    assert_eq!(
        file.set_gpt_named_flags(flags(1, 0)).unwrap_err().errno,
        libc::EOPNOTSUPP
    );
    assert_eq!(
        file.set_gpt_named_flags(flags(read_only | 1, 0)).unwrap_err().errno,
        libc::EINVAL
    );
    child(file.set_inode_flags(flags(0, 0)).unwrap_err());
    // SAFETY: as above.
    let (unknown_flag, no_descriptor) = unsafe {
        (
            created.add_tree(descriptor(&dir), 1 << 5).unwrap_err(),
            created.add_tree(Descriptor::new(-1), 1 << 5).unwrap_err(),
        )
    };
    assert_eq!(
        (unknown_flag.errno, no_descriptor.errno),
        (libc::EOPNOTSUPP, libc::EBADF)
    );
    let mut cursor = 0;
    // SAFETY: the object is this one, which nothing changes, and `source`
    // is a local, as large as a source.
    let found = unsafe {
        (
            uapi16_file_object_next_source(
                &fetched,
                1 << 63,
                &mut cursor,
                source.as_mut_ptr(),
                size_of::<uapi16_source_t>(),
            ),
            uapi16_file_object_next_source(
                &fetched,
                0,
                &mut cursor,
                source.as_mut_ptr(),
                size_of::<uapi16_source_t>(),
            ),
        )
    };
    assert_eq!(found, (-libc::EOPNOTSUPP, -libc::ECHILD));
    assert_eq!(file.set_type(0).unwrap_err().errno, libc::EINVAL);
    // SAFETY: `file` is an object that nothing else uses, and the name is
    // a string.
    let set = unsafe { uapi16_file_object_set_name(&mut file, c"a//b".as_ptr(), ptr::null_mut()) };
    assert_eq!(set, -libc::EINVAL);
    // SAFETY: `sha256` is an object that nothing else uses, and NULL is no
    // bytes, whatever the size.
    let updated = unsafe { uapi16_sha256_context_update(&mut sha256, ptr::null(), 1) };
    assert_eq!(updated, -libc::EINVAL);
    // SAFETY: -1 is negative, and only a number that is not has to be
    // open.
    let nowhere_to = unsafe { Descriptor::new(-1) };
    // SAFETY: it is no descriptor, so nothing borrows it.
    let no_descriptor = unsafe { options.open(nowhere_to) }.err().unwrap();
    assert_eq!(no_descriptor.errno, libc::EBADF);
    // A getter fails there as well, and what can't fail gives what the
    // object has: whether it records a feature, and whether it has its
    // fields.
    child(file.name().unwrap_err());
    assert_eq!(file.stated_features(), Features::NONE);
    // SAFETY: the objects are these, which nothing changes during the
    // calls.
    unsafe {
        assert_eq!(recorded(&root), numbers_of(Features::DEFAULT));
        assert_eq!(recorded(&reader.root), numbers_of(Features::DEFAULT));
        assert!(recorded(&file).is_empty());
        assert!(stated(&file).is_empty());
        assert!(stated(&link).is_empty());
    }

    // Dropped here they leave the directory as it is: nothing was
    // made, and the name the new file has is its parent's.
    drop((created, finished, records));
    assert_eq!(names().collect::<Vec<_>>(), temporary);
}

/// The functions of the builder as C calls them: the manifest of a tree
/// goes to a new file and to a descriptor, and file objects of a caller
/// make the manifest a record writer writes for them.
#[test]
fn the_functions() {
    let (tmp, top) = tree("capi-functions");
    let out = TempDir::new("capi-functions-out");
    let dir = File::open(&out.0).unwrap();
    let read = |mut file: File| {
        let mut data = Vec::new();
        file.rewind().unwrap();
        file.read_to_end(&mut data).unwrap();
        data
    };

    let options = uapi16_manifest_options::new();
    let report = options.create_manifest(descriptor(&dir), text(c"m"), descriptor(&top), 0);
    let report = report.unwrap().report;
    assert_eq!((report.files(), report.directories()), (2, 2));
    let generated = fs::read(out.0.join("m")).unwrap();
    let into = tempfile(&out);
    options.write_manifest(descriptor(&into), descriptor(&top), 0).unwrap();
    assert_eq!(read(into), generated);
    let exists = options.create_manifest(descriptor(&dir), text(c"m"), descriptor(&top), 0);
    let exists = exists.unwrap_err();
    assert_eq!(exists.kind, uapi16_error_kind_t::UAPI16_ERROR_EXISTS);
    // A flag that only a later library can have.
    let unknown = options.write_manifest(descriptor(&dir), descriptor(&top), 1 << 3);
    assert_eq!(unknown.unwrap_err().errno, libc::EOPNOTSUPP);
    // A DOS attribute of a file system that is not FAT fails a walk,
    // unless only what the file systems provide is recorded, which
    // drops it, as the report says.
    let mut hidden = uapi16_manifest_options::new();
    hidden.set_features(Features::DEFAULT | Features::FLAG_HIDDEN).unwrap();
    let into = tempfile(&out);
    match hidden.write_manifest(descriptor(&into), descriptor(&top), 0) {
        Ok(_) => eprintln!("skipping the features dropped: the temporary directory is on FAT"),
        Err(e) => {
            assert_eq!(e.kind, uapi16_error_kind_t::UAPI16_ERROR_FEATURE_UNAVAILABLE);
            let only_available = uapi16_add_flag_t::UAPI16_ADD_ONLY_AVAILABLE_FEATURES as u64;
            let made = hidden
                .write_manifest(descriptor(&into), descriptor(&top), only_available)
                .unwrap();
            let hidden = uapi16_feature_t::UAPI16_FEATURE_FLAG_HIDDEN as FeatureNumber;
            let later = uapi16_feature_t::ALL.len() as FeatureNumber + 1;
            // SAFETY: the report is there, and NULL is none.
            unsafe {
                let dropped: Vec<_> = (0..=later)
                    .filter(|&feature| uapi16_manifest_report_feature_dropped(&made, feature))
                    .collect();
                assert_eq!(dropped, [hidden]);
                assert!(!uapi16_manifest_report_feature_dropped(ptr::null(), hidden));
                assert!(!uapi16_manifest_report_feature_dropped(&made, FeatureNumber::MAX));
            }
        }
    }

    // The same manifest from file objects, which come in any order.
    let mut objects = Vec::new();
    for (name, st_mode, data) in [
        (c"top", libc::S_IFREG, Some(&b"top"[..])),
        (c"a/file", libc::S_IFREG, Some(&b"hello"[..])),
        (c"a", libc::S_IFDIR, None),
    ] {
        let mut object = object(name);
        object.set_type(st_mode).unwrap();
        if let Some(data) = data {
            let mut sha256 = uapi16_sha256_context::new();
            sha256.update(data).unwrap();
            let hash = Sha256::from(sha256.finish().unwrap());
            assert_eq!(Sha256::from(sha256.finish().unwrap()), hash);
            assert_eq!(sha256.update(data).unwrap_err().errno, libc::ESTALE);
            let file = object.file_mut().unwrap();
            file.set_size(Some(data.len() as u64));
            file.set_sha256(Some(hash));
        }
        objects.push(object);
    }
    let mut options = uapi16_manifest_options::new();
    let features = Features::SIZE | Features::SHA256;
    options.set_features(features).unwrap();
    let into = tempfile(&out);
    // SAFETY: `into` is open until the writer was dropped.
    let mut writer = unsafe { options.open(descriptor(&into)) }.unwrap();
    writer.set_max_signatures(0).unwrap();
    for object in &objects {
        writer.add_object(object).unwrap();
    }
    // An object that is refused is not added, and the writer is as it
    // was.
    let mut with_mode = object(c"refused");
    with_mode.set_mode(0o644).unwrap();
    let refused = writer.add_object(&with_mode).unwrap_err();
    assert_eq!(refused.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
    assert_eq!(refused.field, Some(Field::Mode));
    let report = writer.finish().unwrap().report;
    assert_eq!((report.files(), report.directories(), report.bytes()), (2, 2, 8));
    assert_eq!(writer.finish().unwrap().report, report);
    assert_eq!(writer.finish_unsigned().unwrap().report, report);
    assert_eq!(writer.add_object(&objects[0]).unwrap_err().errno, libc::ESTALE);
    assert_eq!(writer.set_max_signatures(0).unwrap_err().errno, libc::ESTALE);
    drop(writer);
    // A manifest writer with a callback of the signed part writes for a
    // signer: its finish writes the signed part, which the callback gets,
    // and fails without a signature object.
    let signed = tempfile(&out);
    let taken = Box::into_raw(Box::<Taken>::default());
    // SAFETY: `signed` is open until the writer was dropped, and the Taken
    // is there until then, which only the callback uses meanwhile.
    unsafe {
        let mut writer = options.open(descriptor(&signed)).unwrap();
        writer.add_object(&objects[0]).unwrap();
        assert_eq!(
            uapi16_manifest_writer_set_signed_part_fn(&mut writer, Some(take), taken.cast()),
            0
        );
        assert_eq!(writer.finish().unwrap_err().errno, libc::ENOKEY);
        drop(writer);
        assert!((*taken).calls > 0);
        drop(Box::from_raw(taken));
    }
    let built = read(into);

    // The record writer takes them in the order of the manifest.
    let records = tempfile(&out);
    let root = root_recording(features);
    // SAFETY: `records` is open until the writer was dropped.
    let record_writer = unsafe { uapi16_writer::begun(descriptor(&records), Some(&root), SignedPartFn::none()) };
    let mut record_writer = record_writer.unwrap();
    record_writer.set_max_signatures(0).unwrap();
    // An object that is refused is not written, and the writer goes
    // on as if it had not been given it.
    let misplaced = record_writer.write_file(&objects[1]).unwrap_err();
    assert_eq!(misplaced.problem, Some(ManifestProblem::Misplaced));
    record_writer.write_file(&objects[2]).unwrap();
    record_writer.write_file(&objects[1]).unwrap();
    record_writer.write_file(&objects[0]).unwrap();
    record_writer.finish().unwrap();
    record_writer.finish().unwrap();
    record_writer.finish_unsigned().unwrap();
    assert_eq!(record_writer.write_file(&objects[0]).unwrap_err().errno, libc::ESTALE);
    assert_eq!(record_writer.set_max_signatures(0).unwrap_err().errno, libc::ESTALE);
    drop(record_writer);
    let written = read(records);
    assert_eq!(String::from_utf8_lossy(&written), String::from_utf8_lossy(&built));

    // A reader of it, which takes no signature object, as the writers
    // wrote none.
    // SAFETY: the reader is made once and freed once, and the bytes are
    // there until then. What the reads store into is a local, whose object
    // is freed once.
    unsafe {
        let mut reader = ptr::null_mut();
        let (data, size) = (written.as_ptr().cast(), written.len());
        let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
        assert_eq!(opened, 0);
        // The callback of the signed part gets what the writers wrote.
        let taken = Box::into_raw(Box::<Taken>::default());
        assert_eq!(uapi16_reader_set_signed_part_fn(reader, Some(take), taken.cast()), 0);
        assert_eq!(uapi16_reader_set_max_signatures(reader, 0), 0);
        let mut object = ptr::null_mut();
        let end = uapi16_read_t::UAPI16_READ_END as c_int;
        let mut read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        while read > 0 && read != end {
            read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        }
        assert_eq!(read, end);
        uapi16_file_object_free(object);
        uapi16_reader_free(reader);
        drop(Box::from_raw(taken));
    }

    // With a verifier, which needs a signature object of each of its
    // mechanisms, the reader of it fails at the trailer: it has none.
    let (_names, list) = mechanism_list(&["pkcs7"]);
    let judge = Box::into_raw(Box::<Judge>::default());
    // SAFETY: as above, and the Judge is there until the reader is freed.
    unsafe {
        let mut reader = ptr::null_mut();
        let (data, size) = (written.as_ptr().cast(), written.len());
        let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
        assert_eq!(opened, 0);
        let ops = size_of::<uapi16_verifier_ops_t>();
        assert_eq!(
            uapi16_reader_set_verifier(reader, list.as_ptr(), 1, &JUDGE_OPS, ops, judge.cast()),
            0
        );
        let every = uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM as u64;
        assert_eq!(uapi16_reader_set_verify_flags(reader, every), 0);
        let mut object = ptr::null_mut();
        let mut read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        while read > 0 {
            read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        }
        assert_eq!(read, -libc::ENOKEY);
        uapi16_file_object_free(object);
        uapi16_reader_free(reader);
        drop(Box::from_raw(judge));
    }

    // A writer of records is made first, and begins after, to write the
    // same.
    let again = tempfile(&out);
    // SAFETY: the writer is made once and freed once, and the descriptor
    // and the root are there until then.
    unsafe {
        let mut writer = ptr::null_mut();
        assert_eq!(uapi16_writer_open(again.as_raw_fd(), &mut writer, ptr::null_mut()), 0);
        // With a callback of the signed part, the writer writes for a signer,
        // and finishes without a signature object only unsigned.
        let taken = Box::into_raw(Box::<Taken>::default());
        assert_eq!(uapi16_writer_set_signed_part_fn(writer, Some(take), taken.cast()), 0);
        assert_eq!(uapi16_writer_begin(writer, &root, ptr::null_mut()), 0);
        for object in [&objects[2], &objects[1], &objects[0]] {
            assert_eq!(uapi16_writer_write_file(writer, object, ptr::null_mut()), 0);
        }
        assert_eq!(uapi16_writer_finish_unsigned(writer, ptr::null_mut()), 0);
        uapi16_writer_free(writer);
        assert!((*taken).calls > 0);
        drop(Box::from_raw(taken));
    }
    assert_eq!(read(again), written);

    // Writers with a verifier, set before they write the signed part,
    // which it takes: a writer of records, and a manifest writer that
    // writes it in its finish.
    let (verifies, verified) = (tempfile(&out), tempfile(&out));
    let judges = [
        Box::into_raw(Box::<Judge>::default()),
        Box::into_raw(Box::<Judge>::default()),
    ];
    // SAFETY: each writer is made once and freed once, and the
    // descriptors, the root, the options and the Judges are there until
    // then, which only the callbacks of the writers use meanwhile.
    unsafe {
        let ops = size_of::<uapi16_verifier_ops_t>();
        let mut writer = ptr::null_mut();
        assert_eq!(
            uapi16_writer_open(verifies.as_raw_fd(), &mut writer, ptr::null_mut()),
            0
        );
        assert_eq!(
            uapi16_writer_set_verifier(writer, list.as_ptr(), 1, &JUDGE_OPS, ops, judges[0].cast()),
            0
        );
        assert_eq!(uapi16_writer_begin(writer, &root, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        uapi16_writer_free(writer);
        let mut manifest_writer = ptr::null_mut();
        let opened = uapi16_manifest_writer_open(&options, verified.as_raw_fd(), &mut manifest_writer, ptr::null_mut());
        assert_eq!(opened, 0);
        let set =
            uapi16_manifest_writer_set_verifier(manifest_writer, list.as_ptr(), 1, &JUDGE_OPS, ops, judges[1].cast());
        assert_eq!(set, 0);
        let finished = uapi16_manifest_writer_finish(manifest_writer, ptr::null_mut(), ptr::null_mut());
        assert_eq!(finished, 0);
        uapi16_manifest_writer_free(manifest_writer);
        for (judge, file) in judges.into_iter().zip([verifies, verified]) {
            let judge = Box::from_raw(judge);
            let written = read(file);
            assert!(!judge.signed.is_empty() && written.starts_with(&judge.signed));
        }
    }
    drop(tmp);
}

/// A file in `dir` that is there to be written to and read back.
fn tempfile(dir: &TempDir) -> File {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let path = dir.0.join(format!("scratch-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
}

/// Where a caller keeps the object that a reader fills: a pointer, which
/// is NULL until a read stored an object there. The object is freed
/// with it.
struct Kept<T: Object>(*mut T);

impl<T: Object> Kept<T> {
    /// One without an object.
    fn new() -> Kept<T> {
        Kept(ptr::null_mut())
    }

    /// Where the two read functions of a reader store the object, as they
    /// take it.
    fn out(&mut self) -> Refill<'_, T> {
        // SAFETY: the pointer is a field of this, and is NULL or the
        // object a read stored there, which nothing else has.
        unsafe { Refill::new(&mut self.0) }.unwrap()
    }

    /// The object, if a read stored one.
    fn get(&self) -> Option<&T> {
        // SAFETY: as in out().
        unsafe { self.0.as_ref() }
    }
}

impl<T: Object> Drop for Kept<T> {
    fn drop(&mut self) {
        // SAFETY: as in out(), and nothing uses the object after this.
        unsafe { T::free(self.0) };
    }
}

/// A reader of the manifest in `file` that read the root.
///
/// # Safety
///
/// `file` stays open until the reader is dropped.
unsafe fn reader_of(file: &File) -> uapi16_reader {
    // SAFETY: `file` stays open until the reader is dropped, as the
    // caller says.
    let mut reader = unsafe { opened(file) };
    assert_eq!(reader.next(Kept::new().out()).unwrap(), uapi16_read_t::UAPI16_READ_ROOT);
    reader
}

/// A reader of the manifest in `file` that read nothing yet.
///
/// # Safety
///
/// `file` stays open until the reader is dropped.
unsafe fn opened(file: &File) -> uapi16_reader {
    // SAFETY: `file` stays open until the reader is dropped, as the
    // caller says.
    unsafe { uapi16_reader::open(descriptor(file)) }.unwrap()
}

impl Unread {
    /// The error of a read that failed, which the test expects.
    fn into_error(self) -> uapi16_error {
        match self {
            Unread::Failed(error) => error,
            Unread::Again => panic!("the read found nothing to read yet"),
        }
    }
}

/// The descriptor that the reader `reader` reads from, which its
/// caller lent it.
fn lent_fd(reader: &uapi16_reader) -> c_int {
    match reader.reader.get_ref() {
        Input::Lent(file) => file.as_raw_fd(),
        Input::Memory(_) | Input::Fed(_) => panic!("the reader reads from no descriptor"),
    }
}

/// A reader of memory borrows the bytes, which stay until it is freed,
/// and reads the manifest as a reader of a descriptor does. What it
/// hands out owns what it has, and stays once the reader and the bytes
/// are gone. No bytes are no manifest. This test needs no file system,
/// so it runs under Miri as well, which finds a read of the bytes after
/// they are gone.
#[test]
fn readers_of_memory() {
    use uapi16_read_t::*;
    let manifest = crate::testing::manifest(&[r#"{"name":"a","type":"dir"}"#, r#"{"name":"a/b","size":0}"#]);
    // SAFETY: what the calls store into are locals, each object is made once,
    // freed once, and not used after that, and the bytes are there and as
    // they are until the reader that borrows them is freed.
    unsafe {
        let mut reader = ptr::null_mut();
        let lent = manifest.clone();
        assert_eq!(
            uapi16_reader_open_memory(lent.as_ptr().cast(), lent.len(), &mut reader, ptr::null_mut()),
            0
        );
        match (*reader).reader.get_ref() {
            Input::Memory(bytes) => assert_eq!(bytes.lent(), (lent.as_ptr(), lent.len())),
            Input::Lent(_) | Input::Fed(_) => panic!("the reader reads from no memory"),
        }
        // It has no root before it read it.
        assert_eq!(got(uapi16_reader_root, reader), Err(libc::ENODATA));
        let mut object = ptr::null_mut();
        let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        assert_eq!(read, UAPI16_READ_ROOT as c_int);
        assert!(object.is_null());
        let root = got(uapi16_reader_root, reader).unwrap();
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, root).unwrap()), c"");
        let mut first: *mut uapi16_file_object = ptr::null_mut();
        for name in [c"a", c"a/b"] {
            let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
            assert_eq!(read, UAPI16_READ_FILE as c_int);
            assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, object).unwrap()), name);
            if first.is_null() {
                first = mem::replace(&mut object, ptr::null_mut());
            }
        }
        let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        assert_eq!(read, UAPI16_READ_END as c_int);
        assert!(uapi16_file_object_free(object).is_null());
        reader = uapi16_reader_free(reader);
        drop(lent);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, first).unwrap()), c"a");
        assert!(uapi16_file_object_free(first).is_null());
        // No bytes are no manifest, which the first read finds, and NULL
        // with a size is no bytes.
        let mut error = ptr::null_mut();
        assert_eq!(uapi16_reader_open_memory(ptr::null(), 0, &mut reader, &mut error), 0);
        assert!(error.is_null());
        let mut none: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_reader_next(reader, &mut none, &mut error), -libc::EBADMSG);
        assert!(none.is_null());
        assert_eq!(
            uapi16_error_kind(error),
            uapi16_error_kind_t::UAPI16_ERROR_MANIFEST as u64
        );
        assert!(uapi16_error_free(error).is_null());
        reader = uapi16_reader_free(reader);
        assert_eq!(
            uapi16_reader_open_memory(ptr::null(), 1, &mut reader, ptr::null_mut()),
            -libc::EINVAL
        );
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        assert_eq!(
            uapi16_reader_open_memory(data, size, ptr::null_mut(), ptr::null_mut()),
            -libc::EINVAL
        );
        assert!(reader.is_null());
    }
}

/// A reader hands out the file objects, says when signature objects
/// follow, and reads those for a caller that asks for them, or passes
/// over them. The manifest is read to its end once a read returns
/// UAPI16_READ_END. A read fills the object of its caller, and one that
/// reads no object leaves it as it is.
#[test]
fn reading() {
    use uapi16_read_t::*;
    let out = TempDir::new("capi-reading");
    let manifest = |signatures: &[&str], after: &str| {
        let mut text = String::from(concat!(
            "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\"}\n",
            "\x1e{\"name\":\"a\",\"type\":\"dir\"}\n",
            "\x1e{\"name\":\"a/b\",\"size\":0}\n",
        ));
        for signature in signatures {
            text.push_str(&format!(
                "\x1e{{\"mediaType\":\"application/vnd.uapi.16.signature\",\"mechanism\":\"{}\"}}\n",
                signature
            ));
        }
        text.push_str(after);
        let mut file = tempfile(&out);
        file.write_all(text.as_bytes()).unwrap();
        file.rewind().unwrap();
        file
    };
    let trailer = "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    // The names of the file objects that come, read into one object,
    // and what came after them.
    let files = |reader: &mut uapi16_reader| {
        let mut kept = Kept::new();
        let mut names = Vec::new();
        loop {
            match reader.next(kept.out()).unwrap() {
                UAPI16_READ_FILE => names.push(kept.get().unwrap().file.name().as_str().to_owned()),
                other => return (names, other),
            }
        }
    };
    let next = |reader: &mut uapi16_reader| reader.next(Kept::new().out()).map_err(Unread::into_error);
    let next_signature =
        |reader: &mut uapi16_reader| reader.next_signature(Kept::new().out()).map_err(Unread::into_error);

    // No signature objects: the file objects, and the end.
    {
        let file = manifest(&[], trailer);
        // SAFETY: here and below, a reader is dropped before its file.
        let mut reader = unsafe { reader_of(&file) };
        assert!(reader.has_root && reader.root.is_root());
        assert_eq!(reader.root.order().unwrap(), uapi16_order_t::UAPI16_ORDER_CODEPOINT);
        reader.root.check_validity(0).unwrap();
        assert_eq!(next_signature(&mut reader).unwrap_err().errno, libc::EINVAL);
        assert_eq!(
            files(&mut reader),
            (vec!["a".to_owned(), "a/b".to_owned()], UAPI16_READ_END)
        );
        // It stays at its end, also for a caller that asks for signature
        // objects, of which it has none. That caller keeps the object
        // it has, as it is.
        assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
        let mut kept = Kept::new();
        assert_eq!(reader.next_signature(kept.out()).unwrap(), UAPI16_READ_END);
        assert!(kept.get().is_none());
        kept.out().store(uapi16_signature_object::new("mine".into()));
        let mine = kept.0;
        for _ in 0..2 {
            assert_eq!(reader.next_signature(kept.out()).unwrap(), UAPI16_READ_END);
            assert_eq!(kept.0, mine);
            assert_eq!(kept.get().unwrap().signature.mechanism(), "mine");
        }
        assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
    }

    // Signature objects that are passed over.
    {
        let file = manifest(&["openpgp", "pkcs7"], trailer);
        // SAFETY: as above.
        let mut reader = unsafe { reader_of(&file) };
        assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES_BEGIN);
        assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
    }

    // Signature objects that are read, each once, into one object. The
    // end leaves that object as it is.
    {
        let file = manifest(&["openpgp", "pkcs7"], trailer);
        // SAFETY: as above.
        let mut reader = unsafe { reader_of(&file) };
        assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES_BEGIN);
        let mut kept = Kept::new();
        for mechanism in ["openpgp", "pkcs7"] {
            assert_eq!(reader.next_signature(kept.out()).unwrap(), UAPI16_READ_SIGNATURE);
            assert_eq!(kept.get().unwrap().signature.mechanism(), mechanism);
        }
        let last = kept.0;
        assert_eq!(reader.next_signature(kept.out()).unwrap(), UAPI16_READ_END);
        assert_eq!(kept.0, last);
        assert_eq!(kept.get().unwrap().signature.mechanism(), "pkcs7");
        assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
    }

    // One that is read and the rest passed over.
    {
        let file = manifest(&["openpgp", "pkcs7"], trailer);
        // SAFETY: as above.
        let mut reader = unsafe { reader_of(&file) };
        assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES_BEGIN);
        assert_eq!(next_signature(&mut reader).unwrap(), UAPI16_READ_SIGNATURE);
        assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
    }

    // A file object after a signature object is refused, also where the
    // signature objects are passed over, and the reader takes nothing
    // more after that.
    let late = "\x1e{\"name\":\"c\"}\n";
    for take in [false, true] {
        let file = manifest(&["openpgp"], late);
        // SAFETY: as above.
        let mut reader = unsafe { reader_of(&file) };
        assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES_BEGIN);
        let failed = if take {
            assert_eq!(next_signature(&mut reader).unwrap(), UAPI16_READ_SIGNATURE);
            next_signature(&mut reader).unwrap_err()
        } else {
            next(&mut reader).unwrap_err()
        };
        assert_eq!(failed.problem, Some(ManifestProblem::FileAfterSignature));
        assert_eq!(failed.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
        let ended = uapi16_error_kind_t::UAPI16_ERROR_ENDED;
        assert_eq!(next(&mut reader).unwrap_err().kind, ended);
        assert_eq!(next_signature(&mut reader).unwrap_err().kind, ended);
    }

    // A manifest that ends without its trailer is truncated. The
    // read that finds that out leaves the object of the caller as the
    // read before left it, and so does every read after it.
    let file = manifest(&[], "");
    // SAFETY: as above.
    let mut reader = unsafe { reader_of(&file) };
    let mut kept = Kept::new();
    let mut names = Vec::new();
    let failed = loop {
        match reader.next(kept.out()) {
            Ok(UAPI16_READ_FILE) => names.push(kept.get().unwrap().file.name().as_str().to_owned()),
            Ok(other) => panic!("{:?}", other),
            Err(e) => break e.into_error(),
        }
    };
    assert_eq!(names, ["a", "a/b"]);
    assert_eq!(failed.problem, Some(ManifestProblem::NoTrailer));
    let last = kept.0;
    assert_eq!(kept.get().unwrap().file.name().as_str(), "a/b");
    assert_eq!(reader.next(kept.out()).unwrap_err().into_error().errno, libc::ESTALE);
    assert_eq!(kept.0, last);
    assert_eq!(kept.get().unwrap().file.name().as_str(), "a/b");
}

/// A reader fills the object of a caller again as getline() fills its
/// buffer: the object stays where it is, and nothing of the record
/// before is left in it, also not the strings it handed out. An object
/// of another process is not one a read fills.
#[test]
fn refilled_objects() {
    use uapi16_read_t::*;
    let out = TempDir::new("capi-refill");
    // A file object that says what an object can say, and one after it
    // that says nothing.
    let mut full = object(c"full");
    full.set_mode(libc::S_IFREG | 0o440).unwrap();
    let inode = full.inode_mut().unwrap();
    inode.set_uid(Some(1));
    inode.set_gid(Some(2));
    inode.set_mtime_nsec(Some(3));
    full.set_user_name(Some("user".into())).unwrap();
    full.set_group_name(Some("group".into())).unwrap();
    let file = full.file_mut().unwrap();
    file.set_size(Some(0));
    file.set_sha256(Some(Sha256::digest(b"")));
    full.set_inode_token(9).unwrap();
    full.set_user_xattrs(Some(BTreeMap::new())).unwrap();
    full.add_user_xattr("key".into(), b"value".to_vec()).unwrap();
    full.set_read_only(uapi16_read_only_t::UAPI16_READ_ONLY_YES as u64)
        .unwrap();
    full.set_inode_flags(flags(0x20 | 0x10, 0x20)).unwrap();
    full.set_dos_attributes(flags(0x02 | 0x20, 0x20)).unwrap();
    hand_over(&mut full, in_file(c"blobs/1")).unwrap();
    let root = root_recording(full.stated_features());
    let manifest = tempfile(&out);
    {
        // SAFETY: `manifest` is open until the writer was dropped.
        let writer = unsafe { uapi16_writer::begun(descriptor(&manifest), Some(&root), SignedPartFn::none()) };
        let mut writer = writer.unwrap();
        writer.write_file(&full).unwrap();
        writer.write_file(&object(c"plain")).unwrap();
        writer.finish().unwrap();
    }

    // Each record read into an object of its own.
    (&manifest).rewind().unwrap();
    let fresh = {
        // SAFETY: here and below, a reader is dropped before `manifest`.
        let mut reader = unsafe { reader_of(&manifest) };
        let mut objects = Vec::new();
        loop {
            let mut kept = Kept::new();
            match reader.next(kept.out()).unwrap() {
                UAPI16_READ_FILE => objects.push(kept),
                UAPI16_READ_END => break objects,
                other => panic!("{:?}", other),
            }
        }
    };
    assert_eq!(fresh.len(), 2);
    let same = |a: &uapi16_file_object, b: &uapi16_file_object| {
        assert_eq!(a.file, b.file);
        assert_eq!(a.file_system, b.file_system);
        assert_eq!(a.gpt_disk_uuid, b.gpt_disk_uuid);
    };
    // The strings an object hands out, which it keeps until it is
    // filled again.
    let strings = |o: &uapi16_file_object| {
        // SAFETY: a string that is not NULL is one of the object, which
        // is not changed while it is copied.
        let copy = |text: *const c_char| (!text.is_null()).then(|| unsafe { CStr::from_ptr(text) }.to_owned());
        let xattrs = o.user_xattrs().ok().map(|count| {
            let names = (0..count).map(|i| copy(o.user_xattr(i).unwrap().name));
            names.collect::<Vec<_>>()
        });
        let (name, label) = (o.name().ok().and_then(copy), o.fs_label().ok().and_then(copy));
        let (user, group) = (o.user_name().ok().and_then(copy), o.group_name().ok().and_then(copy));
        (name, user, group, label, xattrs)
    };

    // Both records read into one object.
    (&manifest).rewind().unwrap();
    // SAFETY: as above.
    let mut reader = unsafe { reader_of(&manifest) };
    let mut kept = Kept::new();
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_FILE);
    let first = kept.0;
    same(kept.get().unwrap(), fresh[0].get().unwrap());
    let handed_out = strings(kept.get().unwrap());
    assert_eq!(handed_out, strings(&full));
    assert_eq!(handed_out.1.as_deref(), Some(c"user"));
    assert_eq!(handed_out.4, Some(vec![Some(c"key".to_owned())]));
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_FILE);
    assert_eq!(kept.0, first);
    let plain = kept.get().unwrap();
    same(plain, fresh[1].get().unwrap());
    assert_eq!(strings(plain), strings(fresh[1].get().unwrap()));
    assert_eq!(strings(plain).0.as_deref(), Some(c"plain"));
    assert_eq!(plain.user_name().unwrap_err().errno, libc::ENODATA);
    assert_eq!(plain.group_name().unwrap_err().errno, libc::ENODATA);
    let inode = plain.file.inode();
    assert_eq!(
        (inode.mode(), inode.uid(), inode.gid(), inode.mtime_nsec()),
        (None, None, None, None)
    );
    assert_eq!((plain.file.size(), plain.file.sha256()), (None, None));
    assert_eq!(plain.file.inode_token(), None);
    assert!(plain.file.contents().is_empty());
    // What the manifest records and the object does not say is filled
    // in, as for an object of its own.
    assert_eq!(plain.user_xattrs().unwrap(), 0);
    assert_eq!(inode.read_only(), Some(false));
    // The end leaves the object as it is.
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_END);
    assert_eq!(kept.0, first);
    same(kept.get().unwrap(), fresh[1].get().unwrap());
    drop(reader);

    // An object of another process is not filled, and nothing is read
    // for it.
    (&manifest).rewind().unwrap();
    // SAFETY: as above.
    let mut reader = unsafe { reader_of(&manifest) };
    // SAFETY: the object is the one the reads stored, which nothing
    // else uses.
    if let Some(elsewhere) = Process::elsewhere() {
        // SAFETY: as above.
        unsafe { (*kept.0).process = elsewhere };
        assert_eq!(reader.next(kept.out()).unwrap_err().into_error().errno, libc::ECHILD);
        same(kept.get().unwrap(), fresh[1].get().unwrap());
    }
    let mut other = Kept::new();
    assert_eq!(reader.next(other.out()).unwrap(), UAPI16_READ_FILE);
    same(other.get().unwrap(), fresh[0].get().unwrap());

    // One object for two records whose attributes have other names: the
    // names of the first record are not those of the second.
    let named = |name: &CStr, attribute: &CStr| {
        let mut o = object(name);
        o.set_user_xattrs(Some(BTreeMap::new())).unwrap();
        o.add_user_xattr(attribute.to_str().unwrap().into(), b"1".to_vec())
            .unwrap();
        o
    };
    let root = root_recording(Features::USER_XATTR);
    let attributes = tempfile(&out);
    {
        // SAFETY: `attributes` is open until the writer was dropped.
        let writer = unsafe { uapi16_writer::begun(descriptor(&attributes), Some(&root), SignedPartFn::none()) };
        let mut writer = writer.unwrap();
        writer.write_file(&named(c"a", c"one")).unwrap();
        writer.write_file(&named(c"b", c"two")).unwrap();
        writer.finish().unwrap();
    }
    (&attributes).rewind().unwrap();
    // SAFETY: `attributes` is open until the reader was dropped.
    let mut reader = unsafe { reader_of(&attributes) };
    let mut kept = Kept::new();
    for attribute in [c"one", c"two"] {
        assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_FILE);
        let name = kept.get().unwrap().user_xattr(0).unwrap().name;
        // SAFETY: the name is a string of the object, which is there.
        assert_eq!(unsafe { CStr::from_ptr(name) }, attribute);
    }
}

/// An object that keeps a descriptor has it on loan from its caller: it
/// uses that descriptor and no duplicate of it, and leaves it open when
/// it is dropped, also where it could not be made and in another
/// process.
#[test]
fn lent_descriptors() {
    let out = TempDir::new("capi-lent");
    let dir = File::open(&out.0).unwrap();
    fs::create_dir(out.0.join("sub")).unwrap();
    let open = |file: &File| rustix::io::fcntl_getfd(file).is_ok();
    let options = uapi16_manifest_options::new();
    let mut manifest = tempfile(&out);
    let root = "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n";
    let trailer = "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    manifest.write_all(root.as_bytes()).unwrap();
    manifest.write_all(trailer.as_bytes()).unwrap();
    manifest.rewind().unwrap();
    let empty = tempfile(&out);
    let records = tempfile(&out);
    let listing = tempfile(&out);

    // SAFETY: every object is dropped before the file it has on loan,
    // which is open until the test ends.
    unsafe {
        let reader = opened(&manifest);
        assert_eq!(lent_fd(&reader), manifest.as_raw_fd());
        drop(reader);
        assert!(open(&manifest));
        // A file that is no manifest makes a reader all the same, whose
        // first read fails, and stays open.
        let mut no_manifest = opened(&empty);
        let failed = no_manifest.next(Kept::new().out()).unwrap_err().into_error();
        assert_eq!(failed.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
        drop(no_manifest);
        assert!(open(&empty));

        let mut writer = uapi16_writer::begun(descriptor(&records), None, SignedPartFn::none()).unwrap();
        let lent = writer.writer.working().unwrap().get_ref().as_raw_fd();
        assert_eq!(lent, records.as_raw_fd());
        writer.finish().unwrap();
        assert!(open(&records));
        drop(writer);
        assert!(open(&records));
        // What it wrote went to the file of the caller.
        assert!(records.metadata().unwrap().len() > 0);

        let mut writer = options.open(descriptor(&listing)).unwrap();
        writer.add_object(&object(c"a")).unwrap();
        writer.finish().unwrap();
        assert!(open(&listing));
        drop(writer);
        assert!(open(&listing));
        // One that is dropped before it finished leaves it open too.
        drop(options.open(descriptor(&listing)).unwrap());
        assert!(open(&listing));

        // A new file whose name has one component is made in the
        // directory of the caller, which the writer shares with what it
        // keeps there. For a longer name the writer opens the
        // directory of the file itself.
        for (name, shared) in [(c"m", true), (c"sub/m", false)] {
            let name = uapi16_manifest_options::file_name(text(name)).unwrap();
            let writer = options.create_at(descriptor(&dir), name.clone()).unwrap();
            let lent = writer.directory.as_ref().expect("the directory of a new file");
            assert_eq!(lent.as_raw_fd(), dir.as_raw_fd());
            assert_eq!(Arc::strong_count(lent) > 1, shared, "{:?}", name);
            drop(writer);
            assert!(open(&dir));
        }
        let mut writer = options.create_at(descriptor(&dir), "m".into()).unwrap();
        writer.finish().unwrap();
        assert!(open(&dir));
        drop(writer);
        assert!(open(&dir));
        // A name that is taken makes no writer.
        let exists = options.create_at(descriptor(&dir), "m".into()).err().unwrap();
        assert_eq!(exists.kind, uapi16_error_kind_t::UAPI16_ERROR_EXISTS);
        assert!(open(&dir));
        // In another process the writer leaves the descriptor open as
        // well.
        let mut writer = options.create_at(descriptor(&dir), "n".into()).unwrap();
        if let Some(elsewhere) = Process::elsewhere() {
            writer.process = elsewhere;
        }
        drop(writer);
        assert!(open(&dir));
    }

    // A walk borrows the top of its tree for the call, and leaves it
    // open as well.
    let top = File::open(out.0.join("sub")).unwrap();
    options
        .create_manifest(descriptor(&dir), text(c"g"), descriptor(&top), 0)
        .unwrap();
    options
        .write_manifest(descriptor(&listing), descriptor(&top), 0)
        .unwrap();
    assert!(open(&dir) && open(&listing) && open(&top));
    // What was lent is still what it was: the manifest reads again.
    manifest.rewind().unwrap();
    // SAFETY: the reader is dropped before `manifest`.
    let mut reader = unsafe { reader_of(&manifest) };
    let read = reader.next(Kept::new().out()).unwrap();
    assert_eq!(read, uapi16_read_t::UAPI16_READ_END);
}

/// A manifest goes through a pipe, from a writer of records to a reader
/// and into one object of the caller. The writer and the reader have
/// their ends of the pipe on loan, and leave them open. So does a
/// descriptor that was shared for a while. This test needs no file
/// system, so it runs under Miri as well.
#[test]
fn through_a_pipe() {
    use uapi16_read_t::*;
    let mut ends = [0; 2];
    // SAFETY: pipe2() stores two descriptors in the array.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the two are new descriptors, which nothing else has.
    let (from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    let open = |file: &File| rustix::io::fcntl_getfd(file).is_ok();
    {
        // SAFETY: `into` is open until the writer was dropped.
        let writer = unsafe { uapi16_writer::begun(descriptor(&into), None, SignedPartFn::none()) };
        let mut writer = writer.unwrap();
        let lent = writer.writer.working().unwrap().get_ref().as_raw_fd();
        assert_eq!(lent, into.as_raw_fd());
        for name in [c"a", c"b"] {
            writer.write_file(&object(name)).unwrap();
        }
        // An object that is refused would have been the next record,
        // whether the writer finds what is wrong with it or this does:
        // one that is out of order, and one with a field of the root.
        let out_of_order = writer.write_file(&object(c"a")).unwrap_err();
        assert_eq!(out_of_order.problem, Some(ManifestProblem::OutOfOrder));
        let mut labeled = object(c"c");
        labeled.set_fs_label(Some("label".into())).unwrap();
        let not_permitted = writer.write_file(&labeled).unwrap_err();
        assert_eq!(not_permitted.problem, Some(ManifestProblem::FieldNotPermitted));
        assert_eq!(
            (out_of_order.record_number, not_permitted.record_number),
            (Some(3), Some(3))
        );
        writer.write_file(&object(c"c")).unwrap();
        writer
            .write_signature(&uapi16_signature_object::new("openpgp".into()))
            .unwrap();
        writer.finish().unwrap();
    }
    assert!(open(&into));
    drop(into);

    // SAFETY: the reader is dropped before `from`.
    let mut reader = unsafe { reader_of(&from) };
    assert_eq!(lent_fd(&reader), from.as_raw_fd());
    let mut kept = Kept::new();
    let mut names = Vec::new();
    let mut objects = Vec::new();
    while reader.next(kept.out()).unwrap() == UAPI16_READ_FILE {
        names.push(kept.get().unwrap().file.name().as_str().to_owned());
        objects.push(kept.0);
    }
    assert_eq!(names, ["a", "b", "c"]);
    // One object took all three, where the first read made it.
    assert!(!objects[0].is_null() && objects.iter().all(|object| *object == objects[0]));
    let mut signature = Kept::new();
    assert_eq!(reader.next_signature(signature.out()).unwrap(), UAPI16_READ_SIGNATURE);
    assert_eq!(signature.get().unwrap().signature.mechanism(), "openpgp");
    assert_eq!(reader.next_signature(signature.out()).unwrap(), UAPI16_READ_END);
    assert_eq!(signature.get().unwrap().signature.mechanism(), "openpgp");
    drop(reader);
    assert!(open(&from));

    // SAFETY: what borrows `from` is dropped before it.
    unsafe {
        let lent = descriptor(&from).lend::<Arc<OwnedFd>>().unwrap();
        let shared = Arc::clone(&lent);
        assert_eq!(shared.as_raw_fd(), from.as_raw_fd());
        drop(shared);
        drop(lent);
        assert!(open(&from));
    }
}

/// Two ends of a channel that does not block: the one a reader reads, and
/// the one the test writes into. A stream socket, as a child that another
/// test forks while this one runs inherits a copy of the end the test
/// writes into, which can keep a pipe from its end, while shutdown() ends
/// a socket for every copy. Under Miri, which has no shutdown() and runs
/// one test at a time, a pipe.
fn channel() -> (File, File) {
    let mut ends = [0; 2];
    #[cfg(not(miri))]
    // SAFETY: socketpair() stores two descriptors in the array.
    let made = unsafe {
        let socket = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        libc::socketpair(libc::AF_UNIX, socket, 0, ends.as_mut_ptr())
    };
    #[cfg(miri)]
    // SAFETY: pipe2() stores two descriptors in the array.
    let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    assert_eq!(made, 0);
    // SAFETY: the two are new descriptors, which nothing else has.
    unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) }
}

/// Ends the channel of [`channel`] whose end the test writes into is
/// `into`: the reader of the other one finds its end once it read all.
fn end_channel(into: File) {
    #[cfg(not(miri))]
    // SAFETY: the descriptor is the socket of `into`, which is open.
    assert_eq!(unsafe { libc::shutdown(into.as_raw_fd(), libc::SHUT_WR) }, 0);
    drop(into);
}

/// A reader of a channel that does not block fails with EAGAIN while
/// nothing is there to read, from the first byte on. That does not end
/// it: it lost nothing, and it reads on with the next call, also where
/// half a record came in between. The object of the caller stays as it
/// is until then, and the error pointer as well: EAGAIN stores no error.
#[test]
fn no_blocking() {
    use uapi16_read_t::*;
    let (from, mut into) = channel();
    let begin = concat!(
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\"}\n",
        "\x1e{\"name\":\"a\"}\n",
        "\x1e",
    );
    let rest = concat!(
        "\"size\":7}\n",
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    );
    // SAFETY: the reader is dropped before `from`.
    let mut reader = unsafe { opened(&from) };
    let mut kept = Kept::new();
    // Nothing is there yet, not even the root, and the reader takes the
    // record of the root in two pieces.
    assert!(matches!(reader.next(kept.out()), Err(Unread::Again)));
    let (root, rest_of_begin) = begin.split_at(begin.len() / 3);
    into.write_all(root.as_bytes()).unwrap();
    assert!(matches!(reader.next(kept.out()), Err(Unread::Again)));
    into.write_all(rest_of_begin.as_bytes()).unwrap();
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_ROOT);
    assert!(kept.get().is_none());
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_FILE);
    for half in [None, Some("{\"name\":\"b\",")] {
        if let Some(half) = half {
            into.write_all(half.as_bytes()).unwrap();
        }
        assert!(matches!(reader.next(kept.out()), Err(Unread::Again)));
        assert_eq!(kept.get().unwrap().file.name().as_str(), "a");
    }
    // As C sees it: -EAGAIN, and the error pointer stays NULL, so
    // that the next call takes it again.
    let mut error = ptr::null_mut();
    for _ in 0..2 {
        // SAFETY: the reader is one that nothing else uses, the object
        // is the one the reads stored, and `error` is a local.
        let read = unsafe { uapi16_reader_next(&mut reader, &mut kept.0, &mut error) };
        assert_eq!(read, -libc::EAGAIN);
        assert!(error.is_null());
    }
    into.write_all(rest.as_bytes()).unwrap();
    end_channel(into);
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_FILE);
    let read = &kept.get().unwrap().file;
    assert_eq!((read.name().as_str(), read.size()), ("b", Some(7)));
    assert_eq!(reader.next(kept.out()).unwrap(), UAPI16_READ_END);
}

/// What the callback of a test was given, and the call it fails, which
/// counts from 1, with what it returns there.
#[derive(Debug, Default)]
struct Taken {
    bytes: Vec<u8>,
    calls: usize,
    fail_at: usize,
    returns: c_int,
}

/// A callback that keeps what it is given in the [`Taken`] that
/// `userdata` points to, and holds each piece to what a piece is: not
/// empty, and no larger than a record.
unsafe extern "C-unwind" fn take(data: *const c_void, size: usize, userdata: *mut c_void) -> c_int {
    assert!(size > 0 && size <= UAPI16_RECORD_SIZE_MAX, "{}", size);
    // SAFETY: `userdata` is the Taken of the test, which nothing else
    // uses during the call, and `data` holds the `size` bytes of the
    // piece.
    let (taken, piece) = unsafe { (&mut *userdata.cast::<Taken>(), slice::from_raw_parts(data.cast(), size)) };
    taken.calls += 1;
    if taken.calls == taken.fail_at {
        return taken.returns;
    }
    taken.bytes.extend_from_slice(piece);
    // A number that is not negative is no failure, whatever it is.
    c_int::try_from(taken.calls % 3).unwrap()
}

/// The signed part of a manifest as C takes it: the callback of a reader
/// gets all of it, from the first byte on, each byte once and nothing
/// behind it, whether or not the manifest is signed. Making the reader
/// reads nothing, so the callback runs inside a read alone. One that fails
/// ends the reader with its errno, or EIO for one that says that nothing
/// was lost and for one that is no errno, and the reader never says that it
/// read the manifest to its end after that. This test needs no file system,
/// so it runs under Miri as well, with the callback of a caller on a reader
/// of memory.
#[test]
fn signed_part_callbacks() {
    use uapi16_read_t::*;
    let signed = concat!(
        "\x1e \n{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
        "\x1e{\"name\":\"a\"}\n",
        "\x1e{\"mediaType\":\"application/x-other\"}\n",
        "\x1e{\"name\":\"b\"}\n",
    );
    let signature = "\x1e{\"mediaType\":\"application/vnd.uapi.16.signature\",\"mechanism\":\"pkcs7\"}\n";
    let trailer = "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    let manifests = [
        format!("{}{}{}", signed, signature, trailer),
        format!("{}{}", signed, trailer),
    ];
    // SAFETY: each object is made once, freed once, and not used after
    // that. The bytes of a reader are there until it is freed, and so is
    // the Taken of its callback, which only the callback uses meanwhile.
    unsafe {
        for manifest in &manifests {
            let taken = Box::into_raw(Box::<Taken>::default());
            let mut reader = ptr::null_mut();
            let (data, size) = (manifest.as_ptr().cast(), manifest.len());
            let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
            assert_eq!(opened, 0);
            assert_eq!(uapi16_reader_set_signed_part_fn(reader, Some(take), taken.cast()), 0);
            assert_eq!((*taken).calls, 0);
            let mut object = ptr::null_mut();
            let mut reads = Vec::new();
            let mut error = ptr::null_mut();
            loop {
                let read = uapi16_reader_next(reader, &mut object, &mut error);
                reads.push(read);
                if read == UAPI16_READ_SIGNATURES_BEGIN as c_int || read == UAPI16_READ_END as c_int {
                    break;
                }
            }
            assert!(error.is_null());
            assert_eq!(reads[..3], [4, 1, 1]);
            // All of the signed part is there, and nothing behind it, also
            // where the signature objects are read or passed over.
            assert_eq!((*taken).bytes, signed.as_bytes());
            while uapi16_reader_next(reader, &mut object, ptr::null_mut()) != UAPI16_READ_END as c_int {}
            assert_eq!((*taken).bytes, signed.as_bytes());
            uapi16_file_object_free(object);
            uapi16_reader_free(reader);
            drop(Box::from_raw(taken));
        }

        // The root takes the calls 1 and 2, "a" 3 and 4, the object of
        // another media type 5 and 6, and "b" 7 and 8.
        let manifest = &manifests[0];
        for (fail_at, before) in [(1, 0), (2, 0), (3, 1), (8, 2)] {
            for (returns, errno) in [
                (-libc::EPERM, libc::EPERM),
                (-libc::EAGAIN, libc::EIO),
                (-libc::EINTR, libc::EIO),
                (-4096, libc::EIO),
                (c_int::MIN, libc::EIO),
            ] {
                let taken = Box::into_raw(Box::new(Taken {
                    fail_at,
                    returns,
                    ..Taken::default()
                }));
                let mut reader = ptr::null_mut();
                let (data, size) = (manifest.as_ptr().cast(), manifest.len());
                let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
                assert_eq!(opened, 0);
                assert_eq!(uapi16_reader_set_signed_part_fn(reader, Some(take), taken.cast()), 0);
                let mut object = ptr::null_mut();
                for _ in 0..before {
                    assert!(uapi16_reader_next(reader, &mut object, ptr::null_mut()) > 0);
                }
                let mut error = ptr::null_mut();
                let read = uapi16_reader_next(reader, &mut object, &mut error);
                assert_eq!(read, -errno, "{} {}", fail_at, returns);
                let kind = uapi16_error_kind_t::UAPI16_ERROR_CALLBACK as u64;
                assert_eq!(uapi16_error_kind(error), kind, "{} {}", fail_at, returns);
                assert_eq!(uapi16_error_errno(error), errno);
                let message = CStr::from_ptr(uapi16_error_message(error)).to_str().unwrap();
                if errno == libc::EIO {
                    let expected = format!("the callback returned {}, which is taken as EIO", returns);
                    assert!(message.ends_with(&expected), "{}", message);
                }
                uapi16_error_free(error);
                // The reader is ended, and never says that it read the
                // manifest to its end.
                for _ in 0..2 {
                    let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
                    assert_eq!(read, -libc::ESTALE);
                    let mut signature = ptr::null_mut();
                    let read = uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut());
                    assert_eq!(read, -libc::ESTALE);
                }
                assert_eq!((*taken).calls, fail_at, "{} {}", fail_at, returns);
                uapi16_file_object_free(object);
                uapi16_reader_free(reader);
                drop(Box::from_raw(taken));
            }
        }
    }
}

/// The callback of a caller in the writers: a writer of records hands
/// it each record of the signed part once the record went out, and a
/// sorting writer the signed part in pieces no larger than a record.
/// One that fails ends the writer of records, also with -EINTR, which
/// is taken as EIO, so that no piece is handed over twice.
#[test]
fn writer_callbacks() {
    let root = RootObject::default();
    let file = FileObject::new(NameBuf::new("a").unwrap());
    let trailer = b"\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    // SAFETY: the Taken of each callback is there until the writer that
    // calls it is dropped, and only the callback uses it meanwhile.
    unsafe {
        let taken = Box::into_raw(Box::<Taken>::default());
        let callback = SignedPartFn::new(Some(take), taken.cast());
        let mut writer = crate::testing::begun_with_tee(Vec::new(), &root, callback).unwrap();
        writer.write_file(&file).unwrap();
        let signed = writer.get_ref().clone();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        writer.finish().unwrap();
        assert_eq!(((*taken).bytes.as_slice(), (*taken).calls), (signed.as_slice(), 2));
        drop(Box::from_raw(taken));

        let taken = Box::into_raw(Box::new(Taken {
            fail_at: 2,
            returns: -libc::EINTR,
            ..Taken::default()
        }));
        let callback = SignedPartFn::new(Some(take), taken.cast());
        let mut writer = crate::testing::begun_with_tee(Vec::new(), &root, callback).unwrap();
        let e = uapi16_error::from(writer.write_file(&file).unwrap_err());
        assert_eq!(
            (e.kind, e.errno),
            (uapi16_error_kind_t::UAPI16_ERROR_CALLBACK, libc::EIO)
        );
        assert_eq!(writer.check_ended().unwrap_err().kind(), ErrorKind::Ended);
        assert_eq!(writer.write_file(&file).unwrap_err().kind(), ErrorKind::Ended);
        assert_eq!((*taken).calls, 2);
        drop(writer);
        drop(Box::from_raw(taken));

        let taken = Box::into_raw(Box::<Taken>::default());
        let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&file).unwrap();
        let callback = SignedPartFn::new(Some(take), taken.cast());
        let (signed, _) = writer.finish_signed_part(callback).unwrap();
        let (manifest, _) = signed.finish_unsigned().unwrap();
        assert_eq!((*taken).bytes, manifest[..manifest.len() - trailer.len()]);
        drop(Box::from_raw(taken));
    }
}

/// The writers of the C API that take a callback, through the pointers
/// C passes: a writer of records, one behind a signed part, and a
/// sorting writer that finishes its signed part with a callback, twice,
/// takes a signature object, twice, and takes no walk after that. They
/// write to a pipe, so this test needs no file system, and runs under
/// Miri as well.
#[test]
fn writers_through_pointers() {
    let root = "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\"}\n";
    let a = "\x1e{\"name\":\"a\"}\n";
    let signature = "\x1e{\"mechanism\":\"pkcs7\",\"mediaType\":\"application/vnd.uapi.16.signature\"}\n";
    let trailer = "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    let signed = format!("{}{}", root, a);
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for the two descriptors pipe2() makes.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the descriptors are new, and nothing else owns them.
    let (mut from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    // SAFETY: each object is made once, freed once, and not used after
    // that. The Taken of a callback is there until its writer is freed,
    // and only the callback uses it meanwhile. The pipe is open until
    // the writers are freed.
    unsafe {
        let (mut options, mut object, mut pkcs7) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(uapi16_manifest_options_new(ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_manifest_options_new(&mut options), 0);
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut object, ptr::null_mut()), 0);
        assert_eq!(uapi16_signature_object_new(c"pkcs7".as_ptr(), &mut pkcs7), 0);
        let fd = into.as_raw_fd();

        let taken = Box::into_raw(Box::<Taken>::default());
        let mut writer = ptr::null_mut();
        let begun = new_and_begin(fd, ptr::null(), Some(take), taken.cast(), &mut writer, ptr::null_mut());
        assert_eq!(begun, 0);
        assert_eq!(uapi16_writer_write_file(writer, object, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_write_signature(writer, pkcs7, ptr::null_mut()), 0);
        // One that wrote a signature object finishes with it.
        let mut error = ptr::null_mut();
        assert_eq!(uapi16_writer_finish_unsigned(writer, &mut error), -libc::EINVAL);
        assert_eq!(
            uapi16_error_kind(error),
            uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT as u64
        );
        uapi16_error_free(error);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_finish_unsigned(writer, ptr::null_mut()), 0);
        uapi16_writer_free(writer);
        assert_eq!(((*taken).bytes.as_slice(), (*taken).calls), (signed.as_bytes(), 2));
        drop(Box::from_raw(taken));

        let mut behind = ptr::null_mut();
        assert_eq!(new_behind(fd, &mut behind, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_write_signature(behind, pkcs7, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_finish(behind, ptr::null_mut()), 0);
        uapi16_writer_free(behind);

        let taken = Box::into_raw(Box::<Taken>::default());
        let mut sorting = ptr::null_mut();
        assert_eq!(
            uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
            0
        );
        assert_eq!(uapi16_manifest_writer_add_object(sorting, object, ptr::null_mut()), 0);
        let mut error = ptr::null_mut();
        assert_eq!(
            uapi16_manifest_writer_add_tree(sorting, -1, 0, &mut error),
            -libc::EBADF
        );
        uapi16_error_free(error);
        let mut reports = [ptr::null_mut(); 2];
        assert_eq!(
            uapi16_manifest_writer_set_signed_part_fn(sorting, Some(take), taken.cast()),
            0
        );
        for report in &mut reports {
            let ended = uapi16_manifest_writer_finish_signed_part(sorting, report, ptr::null_mut());
            assert_eq!(ended, 0);
            let mut files = 0;
            assert_eq!(uapi16_manifest_report_files(*report, &mut files), 0);
            assert_eq!(files, 1);
        }
        assert_eq!(
            uapi16_manifest_writer_add_tree(sorting, fd, 0, ptr::null_mut()),
            -libc::EINVAL
        );
        for _ in 0..2 {
            assert_eq!(uapi16_manifest_writer_add_signature(sorting, pkcs7, ptr::null_mut()), 0);
        }
        assert_eq!(
            uapi16_manifest_writer_finish(sorting, ptr::null_mut(), ptr::null_mut()),
            0
        );
        uapi16_manifest_writer_free(sorting);
        assert_eq!(((*taken).bytes.as_slice(), (*taken).calls), (signed.as_bytes(), 1));
        drop(Box::from_raw(taken));

        for report in reports {
            uapi16_manifest_report_free(report);
        }
        uapi16_signature_object_free(pkcs7);
        uapi16_file_object_free(object);
        uapi16_manifest_options_free(options);
    }
    drop(into);
    // A read at a time, as read_to_end() asks the size of a file first,
    // which Miri can't.
    let (mut written, mut buffer) = (Vec::new(), [0; 4096]);
    loop {
        let n = from.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        written.extend_from_slice(&buffer[..n]);
    }
    let whole = format!("{}{}{}", signed, signature, trailer);
    assert_eq!(
        written,
        format!("{}{}{}{}", whole, signature, trailer, whole).as_bytes()
    );
}

/// Reads the end `from` of a pipe to its end, a read at a time, as
/// read_to_end() asks the size of a file first, which Miri can't.
fn drained(mut from: File) -> Vec<u8> {
    let (mut drained, mut buffer) = (Vec::new(), [0; 4096]);
    loop {
        let n = from.read(&mut buffer).unwrap();
        if n == 0 {
            return drained;
        }
        drained.extend_from_slice(&buffer[..n]);
    }
}

/// What `write` writes to a pipe of its own, whose end it gets: all of it,
/// read once `write` is done and the end is closed.
fn written_by(write: impl FnOnce(c_int)) -> Vec<u8> {
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for the two descriptors pipe2() makes.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the descriptors are new, and nothing else owns them.
    let (from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    write(into.as_raw_fd());
    drop(into);
    drained(from)
}

/// The writers of C that wrote their signed part for a signer finish only
/// with a signature object: a writer of records with a callback, one behind
/// a signed part and a sorting writer after its signed part, with a
/// callback or without one. Their finish fails with UAPI16_ERROR_UNSIGNED
/// and ENOKEY, writes no trailer, and is the end of the writer. The finish
/// without one writes the trailer, and fails with -EINVAL and changes
/// nothing after a signature object. This test needs no file system, so it
/// runs under Miri as well.
#[test]
fn unsigned_finishes() {
    let root = "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\"}\n";
    let signature = "\x1e{\"mechanism\":\"pkcs7\",\"mediaType\":\"application/vnd.uapi.16.signature\"}\n";
    let trailer = "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    let unsigned = uapi16_error_kind_t::UAPI16_ERROR_UNSIGNED as u64;
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for the two descriptors pipe2() makes.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the descriptors are new, and nothing else owns them.
    let (from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    let fd = into.as_raw_fd();
    // SAFETY: each object is made once, freed once, and not used after
    // that, and what the calls store into are locals. The Taken of a
    // callback is there until its writer is freed, and only the callback
    // uses it meanwhile. The pipe is open until the writers are freed.
    unsafe {
        let (mut options, mut pkcs7) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(uapi16_manifest_options_new(&mut options), 0);
        assert_eq!(uapi16_signature_object_new(c"pkcs7".as_ptr(), &mut pkcs7), 0);
        let taken = Box::into_raw(Box::<Taken>::default());

        // A writer of records takes one callback, never NULL, and only
        // before it began: uapi16_writer_begin_signatures() refuses a
        // writer with one, whose callback would get nothing.
        let written = written_by(|fd| {
            let set = |writer: *mut uapi16_writer, r#fn: uapi16_signed_part_fn_t| {
                uapi16_writer_set_signed_part_fn(writer, r#fn, taken.cast())
            };
            let mut writer = ptr::null_mut();
            assert_eq!(set(writer, Some(take)), -libc::EINVAL);
            assert_eq!(uapi16_writer_open(fd, &mut writer, ptr::null_mut()), 0);
            assert_eq!(set(writer, None), -libc::EINVAL);
            assert_eq!(set(writer, Some(take)), 0);
            assert_eq!(set(writer, Some(take)), -libc::EINVAL);
            assert_eq!(uapi16_writer_begin_signatures(writer, ptr::null_mut()), -libc::EINVAL);
            writer = uapi16_writer_free(writer);
            assert_eq!(uapi16_writer_open(fd, &mut writer, ptr::null_mut()), 0);
            assert_eq!(uapi16_writer_begin(writer, ptr::null(), ptr::null_mut()), 0);
            assert_eq!(set(writer, Some(take)), -libc::EINVAL);
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
        });
        assert_eq!(written, [root, trailer].concat().as_bytes());

        // A writer of records with a callback: the root, and then no
        // trailer. The finish is the end of the writer, and a finish that
        // comes again, either one, returns what it returned.
        let mut writer = ptr::null_mut();
        let begun = new_and_begin(fd, ptr::null(), Some(take), taken.cast(), &mut writer, ptr::null_mut());
        assert_eq!(begun, 0);
        let mut error = ptr::null_mut();
        assert_eq!(uapi16_writer_finish(writer, &mut error), -libc::ENOKEY);
        assert_eq!(uapi16_error_kind(error), unsigned);
        assert!(got(uapi16_error_record_number, error).is_err());
        error = uapi16_error_free(error);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), -libc::ENOKEY);
        assert_eq!(uapi16_writer_finish_unsigned(writer, ptr::null_mut()), -libc::ENOKEY);
        assert_eq!(
            uapi16_writer_write_signature(writer, pkcs7, ptr::null_mut()),
            -libc::ESTALE
        );
        writer = uapi16_writer_free(writer);
        // Without a signature object, and as without a callback.
        let begun = new_and_begin(fd, ptr::null(), Some(take), taken.cast(), &mut writer, ptr::null_mut());
        assert_eq!(begun, 0);
        assert_eq!(uapi16_writer_finish_unsigned(writer, ptr::null_mut()), 0);
        writer = uapi16_writer_free(writer);
        let begun = new_and_begin(fd, ptr::null(), None, ptr::null_mut(), &mut writer, ptr::null_mut());
        assert_eq!(begun, 0);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        writer = uapi16_writer_free(writer);
        // Behind a signed part: the signature objects alone.
        assert_eq!(new_behind(fd, &mut writer, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), -libc::ENOKEY);
        writer = uapi16_writer_free(writer);
        assert_eq!(new_behind(fd, &mut writer, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_write_signature(writer, pkcs7, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_finish_unsigned(writer, &mut error), -libc::EINVAL);
        error = uapi16_error_free(error);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        uapi16_writer_free(writer);
        assert_eq!(
            uapi16_writer_finish_unsigned(ptr::null_mut(), ptr::null_mut()),
            -libc::EINVAL
        );

        // A sorting writer, after its signed part, with a callback and
        // without one. Before it, the finish without a signature is the
        // finish.
        for with_callback in [true, false] {
            let mut sorting = ptr::null_mut();
            assert_eq!(
                uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
                0
            );
            // A manifest writer takes one callback, never NULL, and only
            // before its signed part.
            let set =
                |r#fn: uapi16_signed_part_fn_t| uapi16_manifest_writer_set_signed_part_fn(sorting, r#fn, taken.cast());
            if with_callback {
                assert_eq!(set(None), -libc::EINVAL);
                assert_eq!(set(Some(take)), 0);
                assert_eq!(set(Some(take)), -libc::EINVAL);
            }
            let (no_report, no_error) = (ptr::null_mut(), ptr::null_mut());
            let ended = uapi16_manifest_writer_finish_signed_part(sorting, no_report, no_error);
            assert_eq!(ended, 0);
            assert_eq!(set(Some(take)), -libc::EINVAL);
            let finished = uapi16_manifest_writer_finish(sorting, ptr::null_mut(), &mut error);
            assert_eq!(finished, -libc::ENOKEY);
            assert_eq!(uapi16_error_kind(error), unsigned);
            error = uapi16_error_free(error);
            let again = uapi16_manifest_writer_finish_unsigned(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(again, -libc::ENOKEY);
            uapi16_manifest_writer_free(sorting);
        }
        assert_eq!(
            uapi16_manifest_writer_set_signed_part_fn(ptr::null_mut(), Some(take), taken.cast()),
            -libc::EINVAL
        );
        // Where uapi16_manifest_writer_finish_signed_part() never came, the
        // finish without a signature hands the signed part to the callback.
        let before = (*taken).bytes.len();
        let written = written_by(|fd| {
            let mut sorting = ptr::null_mut();
            assert_eq!(
                uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
                0
            );
            let set = uapi16_manifest_writer_set_signed_part_fn(sorting, Some(take), taken.cast());
            assert_eq!(set, 0);
            let finished = uapi16_manifest_writer_finish_unsigned(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(finished, 0);
            uapi16_manifest_writer_free(sorting);
        });
        assert_eq!(written, [root, trailer].concat().as_bytes());
        let bytes = &(*taken).bytes;
        assert_eq!(&bytes[before..], root.as_bytes());
        let mut sorting = ptr::null_mut();
        assert_eq!(
            uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
            0
        );
        let mut report = ptr::null_mut();
        assert_eq!(
            uapi16_manifest_writer_finish_unsigned(sorting, &mut report, ptr::null_mut()),
            0
        );
        assert!(!report.is_null());
        uapi16_manifest_report_free(report);
        uapi16_manifest_writer_free(sorting);
        assert_eq!(
            uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
            0
        );
        let ended = uapi16_manifest_writer_finish_signed_part(sorting, ptr::null_mut(), ptr::null_mut());
        assert_eq!(ended, 0);
        assert_eq!(
            uapi16_manifest_writer_finish_unsigned(sorting, ptr::null_mut(), ptr::null_mut()),
            0
        );
        uapi16_manifest_writer_free(sorting);
        assert_eq!(
            uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
            0
        );
        let ended = uapi16_manifest_writer_finish_signed_part(sorting, ptr::null_mut(), ptr::null_mut());
        assert_eq!(ended, 0);
        assert_eq!(uapi16_manifest_writer_add_signature(sorting, pkcs7, ptr::null_mut()), 0);
        let refused = uapi16_manifest_writer_finish_unsigned(sorting, ptr::null_mut(), &mut error);
        assert_eq!(refused, -libc::EINVAL);
        uapi16_error_free(error);
        assert_eq!(
            uapi16_manifest_writer_finish(sorting, ptr::null_mut(), ptr::null_mut()),
            0
        );
        uapi16_manifest_writer_free(sorting);
        assert_eq!(
            uapi16_manifest_writer_finish_unsigned(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()),
            -libc::EINVAL
        );

        // A writer with a verifier writes a signature object that its
        // ops->verify judges verified, and refuses one that it doesn't with
        // -EKEYREJECTED: it writes it not, and doesn't count it. Once the
        // root went out, a verifier with an ops->signed_part would get none
        // of it, and is refused. The Judge is there until the writers that
        // use it are freed, and only their callbacks use it meanwhile.
        let judge = Box::into_raw(Box::<Judge>::default());
        let (list, size) = ([c"pkcs7".as_ptr()], size_of::<uapi16_verifier_ops_t>());
        let verify_only = uapi16_verifier_ops_t {
            signed_part: None,
            verify: Some(judge_verify),
        };
        let noted = |data: &str| {
            let mut signature = SignatureObject::new("pkcs7");
            signature.set_data(Some(data.as_bytes().to_vec()));
            signature.add_extension(
                ExtensionName::new("xNote").unwrap(),
                ExtensionValue::parse("1").unwrap(),
            );
            uapi16_signature_object::from(signature)
        };
        let (bad, good, failing) = (noted("bad"), noted("good"), noted("EPERM"));
        let mut expected = crate::testing::begun(Vec::new(), &RootObject::default()).unwrap();
        expected.write_signature(&good.signature).unwrap();
        let expected = expected.finish().unwrap();
        let written = written_by(|fd| {
            for before_root in [true, false] {
                let mut writer = ptr::null_mut();
                assert_eq!(uapi16_writer_open(fd, &mut writer, ptr::null_mut()), 0);
                let verifier = |ops: &uapi16_verifier_ops_t| {
                    uapi16_writer_set_verifier(writer, list.as_ptr(), 1, ops, size, judge.cast())
                };
                if before_root {
                    assert_eq!(verifier(&JUDGE_OPS), 0);
                }
                assert_eq!(uapi16_writer_begin(writer, ptr::null(), ptr::null_mut()), 0);
                if !before_root {
                    assert_eq!(verifier(&JUDGE_OPS), -libc::EINVAL);
                    assert_eq!(verifier(&verify_only), 0);
                }
                let refused = uapi16_writer_write_signature(writer, &bad, ptr::null_mut());
                assert_eq!(refused, -libc::EKEYREJECTED);
                assert_eq!(uapi16_writer_write_signature(writer, &good, ptr::null_mut()), 0);
                assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
                uapi16_writer_free(writer);
            }
        });
        assert_eq!(written, [&expected[..], &expected[..]].concat());
        let ended = uapi16_error_kind_t::UAPI16_ERROR_ENDED as u64;
        let written = written_by(|fd| {
            let mut sorting = ptr::null_mut();
            assert_eq!(
                uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
                0
            );
            let set = uapi16_manifest_writer_set_verifier(sorting, list.as_ptr(), 1, &JUDGE_OPS, size, judge.cast());
            assert_eq!(set, 0);
            let signed = uapi16_manifest_writer_finish_signed_part(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(signed, 0);
            let refused = uapi16_manifest_writer_add_signature(sorting, &bad, ptr::null_mut());
            assert_eq!(refused, -libc::EKEYREJECTED);
            assert_eq!(uapi16_manifest_writer_add_signature(sorting, &good, ptr::null_mut()), 0);
            let finished = uapi16_manifest_writer_finish(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(finished, 0);
            uapi16_manifest_writer_free(sorting);

            // A verify that fails ends the manifest writer: every call
            // after it says what the verify failed with, about the record
            // of its signature object.
            assert_eq!(
                uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
                0
            );
            let signed = uapi16_manifest_writer_finish_signed_part(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(signed, 0);
            let set = uapi16_manifest_writer_set_verifier(sorting, list.as_ptr(), 1, &verify_only, size, judge.cast());
            assert_eq!(set, 0);
            let failed = uapi16_manifest_writer_add_signature(sorting, &failing, ptr::null_mut());
            assert_eq!(failed, -libc::EPERM);
            let mut error = ptr::null_mut();
            let after = uapi16_manifest_writer_add_signature(sorting, &good, &mut error);
            assert_eq!(after, -libc::ESTALE);
            assert_eq!(uapi16_error_kind(error), ended);
            assert_eq!(got(uapi16_error_record_number, error), Ok(1));
            uapi16_error_free(error);
            assert_eq!(uapi16_manifest_writer_set_max_signatures(sorting, 1), -libc::ESTALE);
            let again = uapi16_manifest_writer_finish_signed_part(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(again, -libc::ESTALE);
            uapi16_manifest_writer_free(sorting);
        });
        let root_alone = crate::testing::begun(Vec::new(), &RootObject::default())
            .unwrap()
            .get_ref()
            .clone();
        assert_eq!(written, [&expected[..], &root_alone[..]].concat());
        assert_eq!(
            (*judge).judged,
            [
                "pkcs7:bad",
                "pkcs7:good",
                "pkcs7:bad",
                "pkcs7:good",
                "pkcs7:bad",
                "pkcs7:good",
                "pkcs7:EPERM"
            ]
        );
        drop(Box::from_raw(judge));

        uapi16_signature_object_free(pkcs7);
        uapi16_manifest_options_free(options);
        drop(Box::from_raw(taken));
    }
    drop(into);
    // The writers of records: the root without a trailer, the root with
    // one twice, nothing, and a signature object with the trailer. The
    // sorting writers: twice the root without a trailer, then twice with
    // one, and the root with a signature object and the trailer.
    let records = [root, root, trailer, root, trailer, signature, trailer].concat();
    let sorting = [root, root, root, trailer, root, trailer, root, signature, trailer].concat();
    assert_eq!(drained(from), format!("{}{}", records, sorting).as_bytes());
}

/// The manifest of the root with `signatures` signature objects, of the
/// mechanisms pkcs7, openpgp and x-other in turn.
fn with_signatures(signatures: usize) -> String {
    let mut manifest = "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n".to_string();
    for i in 0..signatures {
        let mechanism = ["pkcs7", "openpgp", "x-other"][i % 3];
        manifest += &format!(
            "\x1e{{\"mediaType\":\"application/vnd.uapi.16.signature\",\"mechanism\":\"{}\"}}\n",
            mechanism
        );
    }
    manifest + "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n"
}

/// What a reader of C makes of `manifest`, with the most signature objects
/// `max` where that is not None: how many signature objects
/// uapi16_reader_next_signature() handed out, and what the read after them
/// returned, with the kind and the record of its error.
fn read_signatures(manifest: &str, max: Option<u64>) -> (usize, c_int, u64, Option<u64>) {
    use uapi16_read_t::*;
    // SAFETY: what the calls store into are locals, each object is made
    // once, freed once, and not used after that, and the bytes are there
    // and as they are until the reader that borrows them is freed.
    unsafe {
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        let mut reader = ptr::null_mut();
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        if let Some(max) = max {
            assert_eq!(uapi16_reader_set_max_signatures(reader, max), 0);
        }
        let (mut object, mut signature, mut error) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        let mut read = uapi16_reader_next(reader, &mut object, &mut error);
        assert_eq!(read, UAPI16_READ_ROOT as c_int);
        read = uapi16_reader_next(reader, &mut object, &mut error);
        let mut signatures = 0;
        if read == UAPI16_READ_SIGNATURES_BEGIN as c_int {
            loop {
                read = uapi16_reader_next_signature(reader, &mut signature, &mut error);
                if read != UAPI16_READ_SIGNATURE as c_int {
                    break;
                }
                signatures += 1;
            }
        }
        let kind = uapi16_error_kind(error);
        let record = got(uapi16_error_record_number, error).ok();
        if read < 0 {
            // The reader is ended, and never says -EAGAIN.
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::ESTALE);
            let again = uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut());
            assert_eq!(again, -libc::ESTALE);
        }
        uapi16_error_free(error);
        uapi16_signature_object_free(signature);
        uapi16_file_object_free(object);
        uapi16_reader_free(reader);
        (signatures, read, kind, record)
    }
}

/// The most signature objects as C has them: a reader takes 16 unless it
/// is told otherwise before its first read, of any mechanism, and fails
/// the read of one more with UAPI16_ERROR_TOO_MANY_SIGNATURES about its
/// record, which ends the reader. The writers write as many, refuse one
/// more and go on, and take how many before the first one. This test
/// needs no file system, so it runs under Miri as well.
#[test]
fn signature_objects_past_the_most() {
    let too_many = uapi16_error_kind_t::UAPI16_ERROR_TOO_MANY_SIGNATURES as u64;
    let end = uapi16_read_t::UAPI16_READ_END as c_int;
    assert_eq!(read_signatures(&with_signatures(16), None), (16, end, 0, None));
    let past = (16, -libc::E2BIG, too_many, Some(17));
    assert_eq!(read_signatures(&with_signatures(17), None), past);
    assert_eq!(read_signatures(&with_signatures(1), Some(1)), (1, end, 0, None));
    assert_eq!(read_signatures(&with_signatures(2), Some(1)).1, -libc::E2BIG);
    assert_eq!(read_signatures(&with_signatures(40), Some(u64::MAX)).0, 40);
    assert_eq!(read_signatures(&with_signatures(0), Some(0)), (0, end, 0, None));
    let (_, read, kind, record) = read_signatures(&with_signatures(1), Some(0));
    assert_eq!((read, kind, record), (-libc::E2BIG, too_many, Some(1)));

    let manifest = with_signatures(2);
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for the two descriptors pipe2() makes.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the descriptors are new, and nothing else owns them.
    let (from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    let fd = into.as_raw_fd();
    // SAFETY: each object is made once, freed once, and not used after
    // that, and what the calls store into are locals. The bytes of a reader
    // are there until it is freed, and the pipe until the writers are.
    unsafe {
        // A reader is configured before its first read, whatever that
        // returned: -EAGAIN of a fed reader as well. Feeding it reads
        // nothing, and neither does a call that is not valid.
        let (mut reader, mut object) = (ptr::null_mut(), ptr::null_mut());
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
        assert_eq!(opened, 0);
        assert_eq!(uapi16_reader_set_max_signatures(reader, 1), 0);
        assert_eq!(uapi16_reader_set_max_signatures(reader, 1), 0);
        // So is the callback of its signed part, which it takes once, and
        // never NULL.
        let taken = Box::into_raw(Box::<Taken>::default());
        let set = |reader: *mut uapi16_reader, r#fn: uapi16_signed_part_fn_t| {
            uapi16_reader_set_signed_part_fn(reader, r#fn, taken.cast())
        };
        assert_eq!(set(ptr::null_mut(), Some(take)), -libc::EINVAL);
        assert_eq!(set(reader, None), -libc::EINVAL);
        assert_eq!(set(reader, Some(take)), 0);
        assert_eq!(set(reader, Some(take)), -libc::EINVAL);
        assert!(uapi16_reader_next(reader, &mut object, ptr::null_mut()) > 0);
        assert_eq!(uapi16_reader_set_max_signatures(reader, 2), -libc::EINVAL);
        uapi16_reader_free(reader);
        assert_eq!(uapi16_reader_new(&mut reader), 0);
        let mut fed = 0;
        assert_eq!(uapi16_reader_feed(reader, data, 1, &mut fed, ptr::null_mut()), 0);
        assert_eq!(
            uapi16_reader_next(reader, ptr::null_mut(), ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(uapi16_reader_set_max_signatures(reader, 1), 0);
        assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::EAGAIN);
        assert_eq!(uapi16_reader_set_max_signatures(reader, 2), -libc::EINVAL);
        assert_eq!(set(reader, Some(take)), -libc::EINVAL);
        uapi16_reader_free(reader);
        assert!(object.is_null());
        assert!(!(*taken).bytes.is_empty());
        drop(Box::from_raw(taken));

        // A writer of records refuses the one past the most, about the
        // record it would have been, and goes on: a file object can
        // follow it.
        let (mut pkcs7, mut openpgp, mut a) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(uapi16_signature_object_new(c"pkcs7".as_ptr(), &mut pkcs7), 0);
        assert_eq!(uapi16_signature_object_new(c"openpgp".as_ptr(), &mut openpgp), 0);
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut a, ptr::null_mut()), 0);
        let mut writer = ptr::null_mut();
        let begun = new_and_begin(fd, ptr::null(), None, ptr::null_mut(), &mut writer, ptr::null_mut());
        assert_eq!(begun, 0);
        assert_eq!(uapi16_writer_set_max_signatures(writer, 0), 0);
        let mut error = ptr::null_mut();
        assert_eq!(uapi16_writer_write_signature(writer, pkcs7, &mut error), -libc::E2BIG);
        assert_eq!(uapi16_error_kind(error), too_many);
        assert_eq!(got(uapi16_error_record_number, error), Ok(1));
        error = uapi16_error_free(error);
        assert_eq!(uapi16_writer_write_file(writer, a, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_set_max_signatures(writer, 1), 0);
        assert_eq!(uapi16_writer_write_signature(writer, pkcs7, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_write_signature(writer, openpgp, &mut error), -libc::E2BIG);
        assert_eq!(got(uapi16_error_record_number, error), Ok(3));
        uapi16_error_free(error);
        assert_eq!(uapi16_writer_set_max_signatures(writer, 2), -libc::EINVAL);
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        assert_eq!(uapi16_writer_set_max_signatures(writer, 2), -libc::ESTALE);
        uapi16_writer_free(writer);

        // A manifest writer takes how many before its signed part and
        // after it, and none once it added one or finished. The same
        // signature object again is not added, and doesn't count.
        let mut options = ptr::null_mut();
        assert_eq!(uapi16_manifest_options_new(&mut options), 0);
        for before in [true, false] {
            let mut sorting = ptr::null_mut();
            assert_eq!(
                uapi16_manifest_writer_open(options, fd, &mut sorting, ptr::null_mut()),
                0
            );
            if before {
                assert_eq!(uapi16_manifest_writer_set_max_signatures(sorting, 1), 0);
            }
            let (no_report, no_error) = (ptr::null_mut(), ptr::null_mut());
            let ended = uapi16_manifest_writer_finish_signed_part(sorting, no_report, no_error);
            assert_eq!(ended, 0);
            if !before {
                assert_eq!(uapi16_manifest_writer_set_max_signatures(sorting, 1), 0);
            }
            for _ in 0..2 {
                assert_eq!(uapi16_manifest_writer_add_signature(sorting, pkcs7, ptr::null_mut()), 0);
            }
            let mut error = ptr::null_mut();
            assert_eq!(
                uapi16_manifest_writer_add_signature(sorting, openpgp, &mut error),
                -libc::E2BIG
            );
            assert_eq!(got(uapi16_error_record_number, error), Ok(2));
            uapi16_error_free(error);
            assert_eq!(uapi16_manifest_writer_set_max_signatures(sorting, 2), -libc::EINVAL);
            let finished = uapi16_manifest_writer_finish(sorting, ptr::null_mut(), ptr::null_mut());
            assert_eq!(finished, 0);
            assert_eq!(uapi16_manifest_writer_set_max_signatures(sorting, 2), -libc::ESTALE);
            uapi16_manifest_writer_free(sorting);
        }
        uapi16_manifest_options_free(options);
        uapi16_file_object_free(a);
        uapi16_signature_object_free(openpgp);
        uapi16_signature_object_free(pkcs7);
    }
    drop((from, into));
}

/// A manifest of a file object with the signature objects `signatures`
/// behind it, each a mechanism and its data, where data of the form
/// "KEY:DATA" gives the signature object the key KEY as well. Each has an
/// extension field, which a verifier can read.
fn signed_by(signatures: &[(&str, &str)]) -> Vec<u8> {
    let mut writer = crate::testing::begun(Vec::new(), &crate::testing::unordered_root()).unwrap();
    writer.set_max_signatures(u64::MAX).unwrap();
    writer.write_file(&FileObject::new(crate::testing::name("a"))).unwrap();
    for &(mechanism, data) in signatures {
        let mut signature = SignatureObject::new(mechanism);
        let (key, data) = data
            .split_once(':')
            .map_or((None, data), |(key, data)| (Some(key), data));
        signature.set_key(key.map(|key| key.as_bytes().to_vec()));
        signature.set_data(Some(data.as_bytes().to_vec()));
        signature.add_extension(
            ExtensionName::new("xNote").unwrap(),
            ExtensionValue::parse("1").unwrap(),
        );
        writer.write_signature(&signature).unwrap();
    }
    writer.finish().unwrap()
}

/// The signed part of `manifest`, as the tee of a reader gets it.
fn signed_part_of(manifest: &[u8]) -> Vec<u8> {
    let mut reader = Reader::open_with_tee(manifest, Vec::new());
    reader.by_ref().for_each(drop);
    reader.into_parts().1
}

/// Where the two callbacks of a reader with a verifier note the pieces of
/// the signed part they take, in order: that of uapi16_reader_open() as
/// "own", and the one of the verifier as "verifier". The own one fails its
/// piece `fail_at`, which counts from 1, with -EPERM.
#[derive(Debug, Default)]
struct PieceLog {
    pieces: Vec<(&'static str, Vec<u8>)>,
    own: usize,
    fail_at: usize,
}

/// The callback of uapi16_reader_open() of the test of the pair, which
/// notes each piece in the [`PieceLog`] that `userdata` points to.
unsafe extern "C-unwind" fn log_own(data: *const c_void, size: usize, userdata: *mut c_void) -> c_int {
    // SAFETY: `userdata` is the PieceLog of the test, which nothing else
    // uses during the call, and `data` holds the `size` bytes of the piece.
    let (log, piece) = unsafe {
        (
            &mut *userdata.cast::<PieceLog>(),
            slice::from_raw_parts(data.cast::<u8>(), size),
        )
    };
    log.own += 1;
    if log.own == log.fail_at {
        return -libc::EPERM;
    }
    log.pieces.push(("own", piece.to_vec()));
    0
}

/// What a verifier of the tests keeps, which its callbacks get as
/// `userdata`: the signed part it took and in how many pieces, and each
/// signature object it judged, as its mechanism and its data. Its
/// signed_part fails its piece `fail_at`, which counts from 1, with
/// `returns`, and notes each piece in `log` as well, where the test has
/// one. Its verify judges as [`judge_verify`] says.
#[derive(Debug, Default)]
struct Judge {
    signed: Vec<u8>,
    pieces: usize,
    fail_at: usize,
    returns: c_int,
    judged: Vec<String>,
    log: Option<*mut PieceLog>,
    /// Whether the verifier needs four keys that all have to sign, and
    /// which of them signed so far, as bits.
    four: bool,
    signed_by: u8,
    /// Whether the verifier reads another manifest and hashes the data
    /// of each signature object it judges.
    nested: bool,
}

/// The signed_part of a [`Judge`], which holds each piece to what a piece
/// is: not empty, and no larger than a record.
unsafe extern "C-unwind" fn judge_signed_part(data: *const c_void, size: usize, userdata: *mut c_void) -> c_int {
    assert!(size > 0 && size <= UAPI16_RECORD_SIZE_MAX, "{}", size);
    // SAFETY: `userdata` is the Judge of the test, which nothing else uses
    // during the call, and `data` holds the `size` bytes of the piece.
    let (judge, piece) = unsafe {
        (
            &mut *userdata.cast::<Judge>(),
            slice::from_raw_parts(data.cast::<u8>(), size),
        )
    };
    judge.pieces += 1;
    if judge.pieces == judge.fail_at {
        return judge.returns;
    }
    judge.signed.extend_from_slice(piece);
    if let Some(log) = judge.log {
        // SAFETY: the PieceLog of the test is there, and only the callbacks
        // of the reader use it while the reader reads.
        unsafe { (*log).pieces.push(("verifier", piece.to_vec())) };
    }
    0
}

/// The verify of a [`Judge`]. It reads the signature object with the
/// getters, its key and its extension field as well, which fills the
/// caches of the object the reader hands to it, notes it, and judges it by
/// its data: "good" is UAPI16_VERDICT_VERIFIED and "declined"
/// UAPI16_VERDICT_DECLINED, "one" and "true" store 1, "nothing" stores
/// nothing, "positive" is UAPI16_VERDICT_VERIFIED with a return of 7,
/// "two" stores 2, which is no verdict, "EPERM", "EAGAIN", "EINTR" and
/// "low" return -EPERM, -EAGAIN, -EINTR and -4096, and anything else is
/// UAPI16_VERDICT_BAD. A verifier of four keys takes the data "good" as a
/// signature that holds, by the key "k1" to "k4" that made it, and says
/// UAPI16_VERDICT_DECLINED for it until the four signed, and
/// UAPI16_VERDICT_VERIFIED for the one that completes them, as the docs of
/// uapi16_reader_set_verifier() have it.
unsafe extern "C-unwind" fn judge_verify(
    signature: *const uapi16_signature_object,
    userdata: *mut c_void,
    ret_verdict: *mut VerdictNumber,
) -> c_int {
    use uapi16_verdict_t::*;
    // SAFETY: `userdata` is the Judge of the test, which nothing else uses
    // during the call, and `ret_verdict` is where the call takes the
    // verdict from, which only the callback uses meanwhile.
    let (judge, verdict) = unsafe { (&mut *userdata.cast::<Judge>(), &mut *ret_verdict) };
    assert_eq!(*verdict, UAPI16_VERDICT_BAD as VerdictNumber);
    // SAFETY: the signature object is there during the call, and the
    // callback only reads it, with its getters.
    let (mechanism, key, data) = unsafe {
        let mut mechanism = ptr::null();
        assert_eq!(uapi16_signature_object_mechanism(signature, &mut mechanism), 0);
        let mechanism = CStr::from_ptr(mechanism).to_str().unwrap().to_string();
        let key = got_bytes(uapi16_signature_object_key, signature).unwrap_or_default();
        let data = got_bytes(uapi16_signature_object_data, signature).unwrap_or_default();
        assert_eq!(got(uapi16_signature_object_extensions, signature), Ok(1));
        let mut value = ptr::null();
        assert_eq!(
            uapi16_signature_object_extension_value(signature, c"xNote".as_ptr(), &mut value),
            0
        );
        assert_eq!(CStr::from_ptr(value), c"1");
        (mechanism, key, String::from_utf8(data).unwrap())
    };
    judge.judged.push(format!("{}:{}", mechanism, data));
    if judge.nested {
        // The callback may use the library on other objects: another
        // reader, and a computation of a hash.
        let other = signed_by(&[]);
        // SAFETY: the reader is the callback's own, freed before it
        // returns, and the bytes are there until then.
        unsafe {
            let mut reader = ptr::null_mut();
            let (bytes, size) = (other.as_ptr().cast(), other.len());
            assert_eq!(uapi16_reader_open_memory(bytes, size, &mut reader, ptr::null_mut()), 0);
            let mut object = ptr::null_mut();
            while uapi16_reader_next(reader, &mut object, ptr::null_mut()) != uapi16_read_t::UAPI16_READ_END as c_int {}
            uapi16_file_object_free(object);
            uapi16_reader_free(reader);
        }
        let mut sha256 = uapi16_sha256_context::new();
        sha256.update(data.as_bytes()).unwrap();
        sha256.finish().unwrap();
    }
    if judge.four {
        if data == "good" {
            let index = match &key[..] {
                b"k1" => 0,
                b"k2" => 1,
                b"k3" => 2,
                b"k4" => 3,
                // A signature by another key decides nothing here.
                _ => {
                    *verdict = UAPI16_VERDICT_DECLINED as VerdictNumber;
                    return 0;
                }
            };
            judge.signed_by |= 1 << index;
            // Good, but only the signature that completes the four decides.
            *verdict = if judge.signed_by == 0xf {
                UAPI16_VERDICT_VERIFIED as VerdictNumber
            } else {
                UAPI16_VERDICT_DECLINED as VerdictNumber
            };
        }
        return 0;
    }
    match data.as_str() {
        "good" => *verdict = UAPI16_VERDICT_VERIFIED as VerdictNumber,
        "declined" => *verdict = UAPI16_VERDICT_DECLINED as VerdictNumber,
        "one" => *verdict = 1,
        "true" => *verdict = VerdictNumber::from(true),
        "nothing" => {}
        "positive" => {
            *verdict = UAPI16_VERDICT_VERIFIED as VerdictNumber;
            return 7;
        }
        "two" => *verdict = 2,
        "EPERM" => return -libc::EPERM,
        "EAGAIN" => return -libc::EAGAIN,
        "EINTR" => return -libc::EINTR,
        "low" => return -4096,
        _ => *verdict = UAPI16_VERDICT_BAD as VerdictNumber,
    }
    0
}

/// The callbacks of a [`Judge`] as one static table, which every reader of
/// the tests shares, each with a Judge of its own.
static JUDGE_OPS: uapi16_verifier_ops_t = uapi16_verifier_ops_t {
    signed_part: Some(judge_signed_part),
    verify: Some(judge_verify),
};

/// How a test reads the signature objects of a manifest in C: with
/// uapi16_reader_next(), which passes over them, or with
/// uapi16_reader_next_signature(), which hands them out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Through {
    Next,
    NextSignature,
}

/// Why a reader came to no end: the errno of a configuration that it
/// refused, or the kind, the errno, the record and the message of the
/// error of the read that ended it.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    Refused(c_int),
    Failed(u64, c_int, Option<u64>, String),
}

impl Ending {
    /// The ending of a reader that the error `error` of C ended.
    ///
    /// # Safety
    ///
    /// `error` is an error of the C API, which nothing changes during the
    /// call.
    unsafe fn from_error(error: *const uapi16_error) -> Ending {
        // SAFETY: `error` is as the caller says, and its message lives as
        // long as it does.
        unsafe {
            let message = CStr::from_ptr(uapi16_error_message(error))
                .to_str()
                .unwrap()
                .to_string();
            let record = got(uapi16_error_record_number, error).ok();
            Ending::Failed(uapi16_error_kind(error), uapi16_error_errno(error), record, message)
        }
    }
}

/// The mechanisms `mechanisms` as C passes them: copies of the strings,
/// which live as long as the first, and the list of pointers to them.
fn mechanism_list(mechanisms: &[&str]) -> (Vec<CString>, Vec<*const c_char>) {
    let names: Vec<_> = mechanisms
        .iter()
        .map(|mechanism| CString::new(*mechanism).unwrap())
        .collect();
    let list = names.iter().map(|name| name.as_ptr()).collect();
    (names, list)
}

/// Reads the reader `reader`, whose first read this is, to the end of its
/// manifest, through `through`, and says how many signature objects it
/// handed out, or the error that ended it. Either way every read after
/// that says the same, and a reader that failed is never -EAGAIN.
///
/// # Safety
///
/// `reader` is a reader of the C API that nothing else uses during the
/// call, and whose input has the whole manifest.
unsafe fn read_through(reader: *mut uapi16_reader, through: Through) -> Result<usize, Ending> {
    use uapi16_read_t::*;
    // SAFETY: `reader` is as the caller says, what the calls store into are
    // whose objects are freed once, here.
    unsafe {
        let (mut object, mut signature, mut error) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        let mut handed_out = 0;
        let mut read = uapi16_reader_next(reader, &mut object, &mut error);
        while read == UAPI16_READ_ROOT as c_int || read == UAPI16_READ_FILE as c_int {
            read = uapi16_reader_next(reader, &mut object, &mut error);
        }
        if read == UAPI16_READ_SIGNATURES_BEGIN as c_int {
            read = match through {
                Through::Next => uapi16_reader_next(reader, &mut object, &mut error),
                Through::NextSignature => loop {
                    let read = uapi16_reader_next_signature(reader, &mut signature, &mut error);
                    if read != UAPI16_READ_SIGNATURE as c_int {
                        break read;
                    }
                    handed_out += 1;
                },
            };
        }
        let ended = if read == UAPI16_READ_END as c_int {
            assert!(error.is_null());
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), read);
            assert_eq!(
                uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut()),
                read
            );
            Ok(handed_out)
        } else {
            assert!(read < 0 && read != -libc::EAGAIN, "{}", read);
            assert_eq!(read, -uapi16_error_errno(error));
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::ESTALE);
            let again = uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut());
            assert_eq!(again, -libc::ESTALE);
            Err(Ending::from_error(error))
        };
        uapi16_error_free(error);
        uapi16_signature_object_free(signature);
        uapi16_file_object_free(object);
        ended
    }
}

/// What a reader of C with the [`Judge`] `judge` as the verifier of
/// `mechanisms`, and the verify flags `flags`, comes to for `manifest`,
/// read through `through`, and the Judge after it.
fn judged_in_c(
    manifest: &[u8],
    mechanisms: &[&str],
    flags: uapi16_verify_flags_t,
    through: Through,
    judge: Judge,
) -> (Result<usize, Ending>, Judge) {
    let (_names, list) = mechanism_list(mechanisms);
    let judge = Box::into_raw(Box::new(judge));
    // SAFETY: the reader is made once and freed once, the bytes are there
    // until then, and so is the Judge, which only the callbacks use
    // meanwhile. The list and its strings are there during the call that
    // copies them.
    let read = unsafe {
        let mut reader = ptr::null_mut();
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
        assert_eq!(opened, 0);
        let size = size_of::<uapi16_verifier_ops_t>();
        let mut set = uapi16_reader_set_verifier(reader, list.as_ptr(), list.len(), &JUDGE_OPS, size, judge.cast());
        if set == 0 {
            set = uapi16_reader_set_verify_flags(reader, flags);
        }
        let read = match set {
            0 => read_through(reader, through),
            _ => Err(Ending::Refused(-set)),
        };
        uapi16_reader_free(reader);
        read
    };
    // SAFETY: the reader that used the Judge is gone.
    (read, *unsafe { Box::from_raw(judge) })
}

/// The verifier of Rust that judges as [`judge_verify`] does with "good",
/// "declined" and anything else, for the tests that hold the verifiers of
/// C and of Rust to the same ends.
#[derive(Debug, Default)]
struct RustJudge {
    mechanisms: Vec<String>,
    signed: Vec<u8>,
    judged: Vec<String>,
}

impl Write for RustJudge {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.signed.extend_from_slice(piece);
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SignatureVerifier for RustJudge {
    fn mechanisms(&self) -> Vec<String> {
        self.mechanisms.clone()
    }

    fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
        let data = String::from_utf8(signature.data().unwrap_or_default().to_vec()).unwrap();
        self.judged.push(format!("{}:{}", signature.mechanism(), data));
        Ok(match data.as_str() {
            "good" => Verdict::Verified(SignatureVerified::assertion()),
            "declined" => Verdict::Declined,
            _ => Verdict::Bad,
        })
    }
}

/// What a reader of Rust with a [`RustJudge`] of `mechanisms` and the
/// flags of C `flags` comes to for `manifest`, as [`judged_in_c`] has it,
/// and the RustJudge after it. A verifier it refuses is the errno C has
/// for that.
fn judged_in_rust(
    manifest: &[u8],
    mechanisms: &[&str],
    flags: uapi16_verify_flags_t,
) -> (Result<usize, Ending>, RustJudge) {
    let judge = RustJudge {
        mechanisms: mechanisms.iter().map(|mechanism| mechanism.to_string()).collect(),
        ..RustJudge::default()
    };
    let mut reader = Reader::open_with_verifier(manifest, judge);
    reader.set_verify_flags(VerifyFlags::from_bits(flags).unwrap()).unwrap();
    let mut signatures = 0;
    let read = loop {
        match reader.next() {
            Some(Ok(ReadObject::Signature(_))) => signatures += 1,
            Some(Ok(_)) => {}
            Some(Err(e)) => break Err(e),
            None => break Ok(signatures),
        }
    };
    assert!(reader.next().is_none());
    assert_eq!(reader.is_at_end(), read.is_ok());
    let read = read.map_err(|e| {
        let e = uapi16_error::from(e);
        match e.kind {
            uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT => Ending::Refused(e.errno),
            kind => Ending::Failed(
                kind as u64,
                e.errno,
                e.record_number,
                e.message.to_str().unwrap().to_string(),
            ),
        }
    });
    (read, reader.into_parts().1)
}

/// The verifier in C and in Rust come to the same end for the same
/// manifests and configurations, with the same verdicts on the same
/// signature objects, also where they refuse the configuration: one
/// signature object that verified is enough, unless every mechanism needs
/// one, and without one the read of the trailer fails, unsigned before
/// not verified, and says what came. A verifier judges each signature
/// object of its mechanisms in the order of the manifest, until the end
/// is decided, also where C passes over them, and gets all of the signed
/// part.
#[test]
fn verifiers_of_c_and_rust_agree() {
    let manifests: [&[(&str, &str)]; 12] = [
        &[],
        &[("pkcs7", "good")],
        &[
            ("pkcs7", "bad"),
            ("x-other", "good"),
            ("pkcs7", "declined"),
            ("pkcs7", "good"),
            ("pkcs7", "good"),
        ],
        &[("pkcs7", "bad"), ("pkcs7", "bad")],
        &[("pkcs7", "declined"), ("pkcs7", "declined")],
        &[("pkcs7", "bad"), ("pkcs7", "declined"), ("openpgp", "bad")],
        &[("x-other", "good"), ("x-other", "bad")],
        &[
            ("openpgp", "good"),
            ("pkcs7", "bad"),
            ("pkcs7", "good"),
            ("openpgp", "good"),
        ],
        &[("pkcs7", "good"), ("pkcs7", "good"), ("openpgp", "declined")],
        &[("", "good")],
        &[("PKCS7", "good"), ("pkcs7", "declined")],
        &[
            ("openpgp", "bad"),
            ("x-other", "bad"),
            ("pkcs7", "good"),
            ("openpgp", "good"),
        ],
    ];
    let every = uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM as u64;
    let configurations: [(&[&str], u64); 10] = [
        (&["pkcs7"], 0),
        (&["pkcs7"], every),
        (&["pkcs7", "openpgp"], 0),
        (&["pkcs7", "openpgp"], every),
        (&["openpgp", "pkcs7", "openpgp"], every),
        (&["x-none"], 0),
        (&[""], 0),
        (&[], 0),
        (&["pkcs7\u{fffe}"], 0),
        (&["pkcs7\u{10ffff}", "pkcs7"], 0),
    ];
    for signatures in manifests {
        let manifest = signed_by(signatures);
        for (mechanisms, flags) in configurations {
            let (rust, judge) = judged_in_rust(&manifest, mechanisms, flags);
            for through in [Through::Next, Through::NextSignature] {
                let (c, judged) = judged_in_c(&manifest, mechanisms, flags, through, Judge::default());
                let at = (signatures, mechanisms, flags, through);
                match (&c, &rust) {
                    (Ok(handed_out), Ok(signatures)) => {
                        let handed = if through == Through::Next { 0 } else { *signatures };
                        assert_eq!(*handed_out, handed, "{:?}", at);
                    }
                    _ => assert_eq!(c, rust, "{:?}", at),
                }
                assert_eq!(judged.judged, judge.judged, "{:?}", at);
                assert_eq!(judged.signed, judge.signed, "{:?}", at);
            }
        }
    }
}

/// What a reader of C with a [`Judge`] of `mechanisms` and the flags
/// `flags` comes to for `manifest` as [`judged_in_c`] has it, where the
/// manifest comes through a channel that does not block, see [`channel`],
/// one byte each time the reader found nothing, so that it finds nothing
/// at every place, or is fed to a reader of uapi16_reader_new() in pieces
/// of `piece` bytes where that is not None.
fn judged_in_pieces(
    manifest: &[u8],
    mechanisms: &[&str],
    flags: uapi16_verify_flags_t,
    through: Through,
    piece: Option<usize>,
) -> (Result<usize, Ending>, Judge) {
    let (_names, list) = mechanism_list(mechanisms);
    let (from, into) = channel();
    let judge = Box::into_raw(Box::<Judge>::default());
    // SAFETY: the reader is made once and freed once, and the channel and
    // the Judge are there until then, which only the callbacks use
    // meanwhile.
    let read = unsafe {
        let mut reader = ptr::null_mut();
        match piece {
            Some(_) => assert_eq!(uapi16_reader_new(&mut reader), 0),
            None => {
                let opened = uapi16_reader_open(from.as_raw_fd(), &mut reader, ptr::null_mut());
                assert_eq!(opened, 0);
            }
        }
        let size = size_of::<uapi16_verifier_ops_t>();
        assert_eq!(
            uapi16_reader_set_verifier(reader, list.as_ptr(), list.len(), &JUDGE_OPS, size, judge.cast()),
            0
        );
        assert_eq!(uapi16_reader_set_verify_flags(reader, flags), 0);
        let read = match piece {
            Some(piece) => fed_through(reader, manifest, piece, through),
            None => {
                let (mut at, mut into) = (0, Some(into));
                read_in_pieces(reader, through, &mut |_| {
                    let file = into.as_mut().expect("the reader found nothing after the end");
                    file.write_all(&manifest[at..at + 1]).unwrap();
                    at += 1;
                    if at == manifest.len() {
                        end_channel(into.take().unwrap());
                    }
                })
            }
        };
        uapi16_reader_free(reader);
        read
    };
    drop(from);
    // SAFETY: the reader that used the Judge is gone.
    (read, *unsafe { Box::from_raw(judge) })
}

/// A verifier in C judges the same signature objects in the same order,
/// and a reader with it comes to the same end, whether the manifest comes
/// whole, through a channel that does not block and has nothing at every
/// place, or fed in pieces of any size.
#[test]
fn verifiers_in_pieces() {
    let every = uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM as u64;
    let manifests = [
        signed_by(&[
            ("pkcs7", "bad"),
            ("x-other", "good"),
            ("pkcs7", "declined"),
            ("pkcs7", "good"),
            ("pkcs7", "good"),
        ]),
        signed_by(&[("pkcs7", "bad"), ("openpgp", "good"), ("pkcs7", "EPERM")]),
        signed_by(&[("openpgp", "bad")]),
    ];
    for manifest in &manifests {
        for (mechanisms, flags) in [(&["pkcs7"][..], 0), (&["pkcs7", "openpgp"][..], every)] {
            for through in [Through::Next, Through::NextSignature] {
                let (whole, judge) = judged_in_c(manifest, mechanisms, flags, through, Judge::default());
                for piece in [None, Some(1), Some(2), Some(3), Some(7), Some(64), Some(manifest.len())] {
                    let (read, judged) = judged_in_pieces(manifest, mechanisms, flags, through, piece);
                    let at = (mechanisms, flags, through, piece);
                    assert_eq!(read, whole, "{:?}", at);
                    assert_eq!(judged.judged, judge.judged, "{:?}", at);
                    assert_eq!(judged.signed, judge.signed, "{:?}", at);
                }
            }
        }
    }
}

/// Reads the reader `reader` as [`read_through`] does, for a reader whose
/// input comes in pieces: wherever it says -EAGAIN, `more` gives it the
/// next one.
///
/// # Safety
///
/// As for [`read_through`], but for a reader whose input has the next
/// piece once `more` returned.
unsafe fn read_in_pieces(
    reader: *mut uapi16_reader,
    through: Through,
    more: &mut dyn FnMut(*mut uapi16_reader),
) -> Result<usize, Ending> {
    use uapi16_read_t::*;
    // SAFETY: `reader` is as the caller says, what the calls store into are
    // whose objects are freed once, here.
    unsafe {
        let (mut object, mut signature, mut error) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        let (mut handed_out, mut begun) = (0, false);
        let read = loop {
            let read = match (begun, through) {
                (true, Through::NextSignature) => uapi16_reader_next_signature(reader, &mut signature, &mut error),
                _ => uapi16_reader_next(reader, &mut object, &mut error),
            };
            match read {
                r if r == -libc::EAGAIN => {
                    assert!(error.is_null());
                    more(reader);
                }
                r if r == UAPI16_READ_SIGNATURES_BEGIN as c_int => begun = true,
                r if r == UAPI16_READ_SIGNATURE as c_int => handed_out += 1,
                r if r == UAPI16_READ_ROOT as c_int || r == UAPI16_READ_FILE as c_int => {}
                r => break r,
            }
        };
        let ended = if read == UAPI16_READ_END as c_int {
            assert!(error.is_null());
            Ok(handed_out)
        } else {
            assert!(read < 0, "{}", read);
            assert_eq!(read, -uapi16_error_errno(error));
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::ESTALE);
            let again = uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut());
            assert_eq!(again, -libc::ESTALE);
            Err(Ending::from_error(error))
        };
        uapi16_error_free(error);
        uapi16_signature_object_free(signature);
        uapi16_file_object_free(object);
        ended
    }
}

/// Feeds the reader of uapi16_reader_new() `reader` the bytes `bytes`
/// wherever it needs them, in pieces of `piece` bytes at most, and reads
/// the manifest as [`read_through`] does. A reader that failed takes
/// nothing more.
///
/// # Safety
///
/// As for [`read_through`], but for a reader that its caller feeds.
unsafe fn fed_through(
    reader: *mut uapi16_reader,
    bytes: &[u8],
    piece: usize,
    through: Through,
) -> Result<usize, Ending> {
    let mut at = 0;
    let mut feed = |reader| {
        let size = piece.min(bytes.len() - at);
        let mut fed = 0;
        // SAFETY: `reader` is as the caller of fed_through() says, and the
        // bytes are there during the call, which copies what it takes.
        unsafe {
            let fed_now = uapi16_reader_feed(reader, bytes[at..].as_ptr().cast(), size, &mut fed, ptr::null_mut());
            assert_eq!(fed_now, 0);
            at += fed;
            if at == bytes.len() {
                assert_eq!(uapi16_reader_feed_end(reader), 0);
            }
        }
    };
    // SAFETY: as the caller says.
    let read = unsafe { read_in_pieces(reader, through, &mut feed) };
    if read.is_err() {
        let mut fed = 0;
        // SAFETY: as above.
        let r = unsafe { uapi16_reader_feed(reader, bytes.as_ptr().cast(), 1, &mut fed, ptr::null_mut()) };
        assert_eq!(
            r,
            if at == bytes.len() {
                -libc::EINVAL
            } else {
                -libc::ESTALE
            }
        );
    }
    read
}

/// The callback form in C: the verifier gets the signed part and judges
/// each signature object of its mechanisms as the call that consumes it
/// runs, the first one as well, which waited for that since the read
/// that said that signature objects follow. What a callback stores counts
/// only where it is UAPI16_VERDICT_VERIFIED, and a number that is no
/// verdict fails as a callback that fails does: the read fails with
/// UAPI16_ERROR_CALLBACK, about the record of the signature object, which
/// the call stores nowhere, and the reader is ended. The two callbacks of
/// a reader get the same pieces, its own first, and one that fails ends
/// the reader before the other has the piece. One static table serves
/// readers that read side by side, each with its own state, and a
/// verifier may use the library on other objects. A verifier of four keys
/// that all have to sign ends a manifest only once all four did. This
/// test needs no file system, so it runs under Miri as well, which finds
/// a read of the signature object a verifier is given after it moved on.
#[test]
fn verifier_callbacks() {
    use uapi16_read_t::*;
    let callback = uapi16_error_kind_t::UAPI16_ERROR_CALLBACK as u64;
    let not_verified = uapi16_error_kind_t::UAPI16_ERROR_NOT_VERIFIED as u64;
    let pkcs7 = &["pkcs7"][..];

    // What a callback stores, and what it returns where it judged.
    let manifest = signed_by(&[
        ("pkcs7", "nothing"),
        ("pkcs7", "one"),
        ("pkcs7", "true"),
        ("pkcs7", "positive"),
    ]);
    let (read, judge) = judged_in_c(&manifest, pkcs7, 0, Through::NextSignature, Judge::default());
    assert_eq!(read, Ok(4));
    assert_eq!(judge.judged.len(), 4);
    let manifest = signed_by(&[("pkcs7", "nothing"), ("pkcs7", "one"), ("pkcs7", "true")]);
    let (read, _) = judged_in_c(&manifest, pkcs7, 0, Through::Next, Judge::default());
    let expected = "no signature object of pkcs7 verified: 3 came, 1 bad, 2 declined";
    match read {
        Err(Ending::Failed(kind, errno, Some(5), message)) => {
            assert_eq!((kind, errno), (not_verified, libc::EKEYREJECTED));
            assert!(message.contains(expected), "{}", message);
        }
        other => panic!("{:?}", other),
    }

    // A verdict this library doesn't have, and a callback that fails,
    // fail the read that consumes the signature object, about its record,
    // and end the reader. The first signature object, record 2, waited
    // since the read that returned UAPI16_READ_SIGNATURES_BEGIN.
    for (data, errno) in [
        ("two", libc::EOPNOTSUPP),
        ("EPERM", libc::EPERM),
        ("EAGAIN", libc::EIO),
        ("EINTR", libc::EIO),
        ("low", libc::EIO),
    ] {
        for first in [true, false] {
            let signatures = if first {
                vec![("pkcs7", data), ("pkcs7", "good")]
            } else {
                vec![("pkcs7", "bad"), ("pkcs7", data), ("pkcs7", "good")]
            };
            let manifest = signed_by(&signatures);
            let record = if first { 2 } else { 3 };
            for through in [Through::Next, Through::NextSignature] {
                let (read, judge) = judged_in_c(&manifest, pkcs7, 0, through, Judge::default());
                match read {
                    Err(Ending::Failed(kind, got, at, message)) => {
                        assert_eq!((kind, got, at), (callback, errno, Some(record)), "{}", data);
                        assert!(message.contains("judging a signature object failed"), "{}", message);
                    }
                    other => panic!("{} {:?}", data, other),
                }
                assert_eq!(judge.judged.last().unwrap(), &format!("pkcs7:{}", data));
            }
        }
    }

    // The first signature object is judged by the call that consumes it,
    // and a read that fails stores no signature object: the caller's is
    // as it was.
    let manifest = signed_by(&[("pkcs7", "EPERM")]);
    let judge = Box::into_raw(Box::<Judge>::default());
    let (_names, list) = mechanism_list(pkcs7);
    // SAFETY: each object is made once, freed once, and not used after
    // that. The bytes are there until the reader is freed, and so is the
    // Judge, which only the callbacks use meanwhile.
    unsafe {
        let mut reader = ptr::null_mut();
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        let size = size_of::<uapi16_verifier_ops_t>();
        assert_eq!(
            uapi16_reader_set_verifier(reader, list.as_ptr(), 1, &JUDGE_OPS, size, judge.cast()),
            0
        );
        let mut object = ptr::null_mut();
        for read in [UAPI16_READ_ROOT, UAPI16_READ_FILE, UAPI16_READ_SIGNATURES_BEGIN] {
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), read as c_int);
        }
        assert!((*judge).judged.is_empty());
        let mut mine = ptr::null_mut();
        assert_eq!(uapi16_signature_object_new(c"mine".as_ptr(), &mut mine), 0);
        let kept = mine;
        assert_eq!(
            uapi16_reader_next_signature(reader, &mut mine, ptr::null_mut()),
            -libc::EPERM
        );
        assert_eq!(mine, kept);
        let mut mechanism = ptr::null();
        assert_eq!(uapi16_signature_object_mechanism(mine, &mut mechanism), 0);
        assert_eq!(CStr::from_ptr(mechanism), c"mine");
        assert_eq!((*judge).judged, ["pkcs7:EPERM"]);
        assert_eq!(
            uapi16_reader_next_signature(reader, &mut mine, ptr::null_mut()),
            -libc::ESTALE
        );
        uapi16_signature_object_free(mine);
        uapi16_file_object_free(object);
        uapi16_reader_free(reader);
        drop(Box::from_raw(judge));
    }

    // A fed reader whose verifier failed takes nothing more either, and
    // one that is fed in pieces is judged the same.
    for (signatures, piece) in [
        (&[("pkcs7", "EPERM"), ("pkcs7", "good")][..], 7),
        (&[("pkcs7", "good")][..], 1),
    ] {
        let manifest = signed_by(signatures);
        let judge = Box::into_raw(Box::<Judge>::default());
        // SAFETY: as above.
        let read = unsafe {
            let mut reader = ptr::null_mut();
            assert_eq!(uapi16_reader_new(&mut reader), 0);
            let size = size_of::<uapi16_verifier_ops_t>();
            assert_eq!(
                uapi16_reader_set_verifier(reader, list.as_ptr(), 1, &JUDGE_OPS, size, judge.cast()),
                0
            );
            let read = fed_through(reader, &manifest, piece, Through::NextSignature);
            uapi16_reader_free(reader);
            read
        };
        // SAFETY: the reader that used the Judge is gone.
        let judge = unsafe { Box::from_raw(judge) };
        assert_eq!(judge.signed, signed_part_of(&manifest));
        match signatures[0].1 {
            "good" => assert_eq!(read, Ok(1)),
            _ => assert!(matches!(read, Err(Ending::Failed(kind, libc::EPERM, Some(2), _)) if kind == callback)),
        }
    }

    // The two callbacks of a reader get the same pieces, its own first.
    // One that fails ends the reader with its errno, before the other
    // got the piece where the own one failed.
    let manifest = signed_by(&[("pkcs7", "good")]);
    let signed_part = signed_part_of(&manifest);
    for (own_fails, verifier_fails) in [(0, 0), (2, 0), (0, 2)] {
        let log = Box::into_raw(Box::new(PieceLog {
            fail_at: own_fails,
            ..PieceLog::default()
        }));
        let judge = Box::into_raw(Box::new(Judge {
            log: Some(log),
            fail_at: verifier_fails,
            returns: -libc::EPERM,
            ..Judge::default()
        }));
        // SAFETY: as above, with the PieceLog, which only the callbacks
        // use while the reader reads.
        let read = unsafe {
            let mut reader = ptr::null_mut();
            let (data, size) = (manifest.as_ptr().cast(), manifest.len());
            assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
            assert_eq!(uapi16_reader_set_signed_part_fn(reader, Some(log_own), log.cast()), 0);
            let size = size_of::<uapi16_verifier_ops_t>();
            assert_eq!(
                uapi16_reader_set_verifier(reader, list.as_ptr(), 1, &JUDGE_OPS, size, judge.cast()),
                0
            );
            let read = read_through(reader, Through::Next);
            uapi16_reader_free(reader);
            read
        };
        // SAFETY: the reader that used them is gone.
        let (log, judge) = unsafe { (Box::from_raw(log), Box::from_raw(judge)) };
        let own: Vec<_> = log
            .pieces
            .iter()
            .filter(|(who, _)| *who == "own")
            .map(|(_, piece)| piece.clone())
            .collect();
        let theirs: Vec<_> = log
            .pieces
            .iter()
            .filter(|(who, _)| *who == "verifier")
            .map(|(_, piece)| piece.clone())
            .collect();
        match (own_fails, verifier_fails) {
            (0, 0) => {
                assert_eq!(read, Ok(0));
                assert_eq!(own, theirs);
                assert_eq!(own.concat(), signed_part);
                // Each piece goes to the own callback first.
                for pair in log.pieces.chunks(2) {
                    assert_eq!((pair[0].0, pair[1].0), ("own", "verifier"));
                    assert_eq!(pair[0].1, pair[1].1);
                }
            }
            (2, 0) => {
                assert!(matches!(read, Err(Ending::Failed(kind, libc::EPERM, _, _)) if kind == callback));
                // The verifier never had the piece the own callback failed.
                assert_eq!((own.len(), theirs.len()), (1, 1));
            }
            _ => {
                assert!(matches!(read, Err(Ending::Failed(kind, libc::EPERM, _, _)) if kind == callback));
                // The own callback had that piece, as it comes first.
                assert_eq!((own.len(), theirs.len()), (2, 1));
            }
        }
        assert_eq!(judge.signed, theirs.concat());
    }

    // One static table, two readers read side by side, each with its
    // own Judge, and each verdict of its own manifest.
    let good = signed_by(&[("pkcs7", "bad"), ("pkcs7", "good")]);
    let bad = signed_by(&[("pkcs7", "declined"), ("pkcs7", "bad")]);
    let (a, b) = (
        Box::into_raw(Box::<Judge>::default()),
        Box::into_raw(Box::<Judge>::default()),
    );
    // SAFETY: as above.
    unsafe {
        let (mut first, mut second) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(
            uapi16_reader_open_memory(good.as_ptr().cast(), good.len(), &mut first, ptr::null_mut()),
            0
        );
        assert_eq!(
            uapi16_reader_open_memory(bad.as_ptr().cast(), bad.len(), &mut second, ptr::null_mut()),
            0
        );
        let size = size_of::<uapi16_verifier_ops_t>();
        assert_eq!(
            uapi16_reader_set_verifier(first, list.as_ptr(), 1, &JUDGE_OPS, size, a.cast()),
            0
        );
        assert_eq!(
            uapi16_reader_set_verifier(second, list.as_ptr(), 1, &JUDGE_OPS, size, b.cast()),
            0
        );
        let (mut object, mut signature) = (ptr::null_mut(), ptr::null_mut());
        for _ in 0..3 {
            assert!(uapi16_reader_next(first, &mut object, ptr::null_mut()) > 0);
            assert!(uapi16_reader_next(second, &mut object, ptr::null_mut()) > 0);
        }
        for _ in 0..2 {
            assert_eq!(
                uapi16_reader_next_signature(first, &mut signature, ptr::null_mut()),
                UAPI16_READ_SIGNATURE as c_int
            );
            assert_eq!(
                uapi16_reader_next_signature(second, &mut signature, ptr::null_mut()),
                UAPI16_READ_SIGNATURE as c_int
            );
        }
        assert_eq!(
            uapi16_reader_next_signature(first, &mut signature, ptr::null_mut()),
            UAPI16_READ_END as c_int
        );
        assert_eq!(
            uapi16_reader_next_signature(second, &mut signature, ptr::null_mut()),
            -libc::EKEYREJECTED
        );
        assert_eq!((*a).judged, ["pkcs7:bad", "pkcs7:good"]);
        assert_eq!((*b).judged, ["pkcs7:declined", "pkcs7:bad"]);
        uapi16_signature_object_free(signature);
        uapi16_file_object_free(object);
        uapi16_reader_free(first);
        uapi16_reader_free(second);
        drop((Box::from_raw(a), Box::from_raw(b)));
    }

    // A verifier may use the library on other objects while it judges.
    let manifest = signed_by(&[("pkcs7", "bad"), ("pkcs7", "good")]);
    let nested = Judge {
        nested: true,
        ..Judge::default()
    };
    let (read, judge) = judged_in_c(&manifest, pkcs7, 0, Through::NextSignature, nested);
    assert_eq!((read, judge.judged.len()), (Ok(2), 2));

    // Four keys that all have to sign, in any order, with signatures by
    // other keys and bad ones between them, and a key that signed twice.
    // With three of them, the good signatures count among the declined.
    let four = || Judge {
        four: true,
        ..Judge::default()
    };
    let all = signed_by(&[
        ("pkcs7", "k3:good"),
        ("pkcs7", "k1:bad"),
        ("pkcs7", "k9:good"),
        ("pkcs7", "k1:good"),
        ("pkcs7", "k3:good"),
        ("pkcs7", "k4:good"),
        ("pkcs7", "k2:good"),
        ("pkcs7", "k2:good"),
    ]);
    let (read, judge) = judged_in_c(&all, pkcs7, 0, Through::Next, four());
    assert_eq!((read, judge.judged.len(), judge.signed_by), (Ok(0), 7, 0xf));
    let three = signed_by(&[
        ("pkcs7", "k1:good"),
        ("pkcs7", "k2:bad"),
        ("pkcs7", "k2:good"),
        ("pkcs7", "k4:good"),
    ]);
    let (read, judge) = judged_in_c(&three, pkcs7, 0, Through::NextSignature, four());
    let expected = "no signature object of pkcs7 verified: 4 came, 1 bad, 3 declined";
    assert!(
        matches!(&read, Err(Ending::Failed(kind, _, _, message)) if *kind == not_verified && message.contains(expected)),
        "{:?}",
        read
    );
    assert_eq!(judge.signed_by, 0xb);
}

/// The verifier of a caller in C, as uapi16_reader_set_verifier() takes
/// it: its ops are read by their size, as copy_struct_from_user() reads a
/// struct, so a size below that of the first struct fails, and a larger
/// struct of a later header fails with -E2BIG where it sets a field this
/// library doesn't know, after what fails with -EINVAL and before the
/// process, and sets nothing. Its mechanisms are copied, so the caller can
/// free them once the call returned: no mechanism, NULL, and one that is
/// not UTF-8 or that no signature object can have fail, and one that comes
/// twice counts once. A reader takes one verifier, which gets the signed
/// part and judges, before its first read, -EAGAIN included, and the same
/// goes for its flags, of which a later library may have more. This test
/// needs no file system, so it runs under Miri as well, which finds a read
/// past what the caller passed.
#[test]
fn verifier_ops() {
    /// The ops of a later header, with a field this library doesn't know.
    #[repr(C)]
    struct Later {
        ops: uapi16_verifier_ops_t,
        later: [u8; 16],
    }
    let every = uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM as u64;
    let manifest = signed_by(&[("pkcs7", "good")]);
    let (data, size) = (manifest.as_ptr().cast::<c_void>(), manifest.len());
    let (_names, pkcs7) = mechanism_list(&["pkcs7"]);
    let ops = size_of::<uapi16_verifier_ops_t>();
    let judge = Box::into_raw(Box::<Judge>::default());
    let userdata = judge.cast::<c_void>();
    // SAFETY: each reader is made once, freed once, and not used after
    // that, and the bytes are there until then, and so is the Judge, which
    // only the callbacks use meanwhile. The ops and the lists are there
    // during the calls that copy them, and as long as they say.
    unsafe {
        let open = || {
            let mut reader = ptr::null_mut();
            let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
            assert_eq!(opened, 0);
            reader
        };
        let set = |reader, list: &[*const c_char], ops: *const uapi16_verifier_ops_t, size| {
            uapi16_reader_set_verifier(reader, list.as_ptr(), list.len(), ops, size, userdata)
        };

        // The size: below that of the first struct, or more than memory
        // has, and NULL fail.
        assert_eq!(set(ptr::null_mut(), &pkcs7, &JUDGE_OPS, ops), -libc::EINVAL);
        let reader = open();
        for size in [0, 1, CallerOps::SIZE_VER0 - 1, isize::MAX as usize + 1, usize::MAX] {
            assert_eq!(set(reader, &pkcs7, &JUDGE_OPS, size), -libc::EINVAL);
        }
        assert_eq!(set(reader, &pkcs7, ptr::null(), ops), -libc::EINVAL);
        // A larger struct with a byte past the fields of this library that
        // is not 0, in each place, is one of a later header that sets a
        // field this library doesn't know. A NULL list fails first.
        let mut later = Later {
            ops: JUDGE_OPS,
            later: [0; 16],
        };
        for at in 0..later.later.len() {
            later.later[at] = 0x80;
            let later_ops = (&raw const later).cast::<uapi16_verifier_ops_t>();
            assert_eq!(set(reader, &pkcs7, later_ops, size_of::<Later>()), -libc::E2BIG);
            let null_list = uapi16_reader_set_verifier(reader, ptr::null(), 1, later_ops, size_of::<Later>(), userdata);
            assert_eq!(null_list, -libc::EINVAL);
            later.later[at] = 0;
        }
        // Those set nothing, so a call with the zeros of a later struct
        // works, and the reader takes one verifier.
        let later_ops = (&raw const later).cast::<uapi16_verifier_ops_t>();
        assert_eq!(set(reader, &pkcs7, later_ops, size_of::<Later>()), 0);
        assert_eq!(set(reader, &pkcs7, later_ops, size_of::<Later>()), -libc::EINVAL);
        assert_eq!(set(reader, &pkcs7, &JUDGE_OPS, ops), -libc::EINVAL);
        assert_eq!(read_through(reader, Through::NextSignature), Ok(1));
        uapi16_reader_free(reader);

        // The list, and the callbacks the reader needs.
        let reader = open();
        let not_utf8 = CString::new(b"pkcs\xff".to_vec()).unwrap();
        let noncharacter = CString::new("pkcs7\u{fffe}").unwrap();
        for list in [
            &[][..],
            &[ptr::null()],
            &[not_utf8.as_ptr()],
            &[pkcs7[0], noncharacter.as_ptr()],
        ] {
            assert_eq!(set(reader, list, &JUDGE_OPS, ops), -libc::EINVAL);
        }
        assert_eq!(set(reader, &pkcs7[..1], &JUDGE_OPS, ops).min(0), 0);
        uapi16_reader_free(reader);
        let reader = open();
        let too_many = uapi16_reader_set_verifier(reader, pkcs7.as_ptr(), usize::MAX, &JUDGE_OPS, ops, userdata);
        assert_eq!(too_many, -libc::EINVAL);
        let without_part = uapi16_verifier_ops_t {
            signed_part: None,
            ..JUDGE_OPS
        };
        assert_eq!(set(reader, &pkcs7, &without_part, ops), -libc::EINVAL);
        let without_verify = uapi16_verifier_ops_t {
            verify: None,
            ..JUDGE_OPS
        };
        assert_eq!(set(reader, &pkcs7, &without_verify, ops), -libc::EINVAL);
        // A mechanism that comes twice counts once, also where every
        // mechanism needs a signature object of its own. The list and its
        // strings can go once the call returned.
        let (names, twice) = mechanism_list(&["pkcs7", "pkcs7"]);
        assert_eq!(set(reader, &twice, &JUDGE_OPS, ops), 0);
        drop((names, twice));
        assert_eq!(uapi16_reader_set_verify_flags(reader, every), 0);
        assert_eq!(read_through(reader, Through::Next), Ok(0));
        uapi16_reader_free(reader);

        // The flags, which a later library may have more of.
        assert_eq!(uapi16_reader_set_verify_flags(ptr::null_mut(), 0), -libc::EINVAL);
        let reader = open();
        assert_eq!(uapi16_reader_set_verify_flags(reader, 1 << 1), -libc::EOPNOTSUPP);
        assert_eq!(
            uapi16_reader_set_verify_flags(reader, every | (1 << 63)),
            -libc::EOPNOTSUPP
        );
        assert_eq!(uapi16_reader_set_verify_flags(reader, every), 0);
        assert_eq!(uapi16_reader_set_verify_flags(reader, every), 0);
        assert_eq!(uapi16_reader_set_verify_flags(reader, 0), 0);
        // The first read closes the configuration, whatever it returns.
        let mut object = ptr::null_mut();
        assert!(uapi16_reader_next(reader, &mut object, ptr::null_mut()) > 0);
        assert_eq!(set(reader, &pkcs7, &JUDGE_OPS, ops), -libc::EINVAL);
        assert_eq!(uapi16_reader_set_verify_flags(reader, 0), -libc::EINVAL);
        uapi16_reader_free(reader);
        let mut reader = ptr::null_mut();
        assert_eq!(uapi16_reader_new(&mut reader), 0);
        assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::EAGAIN);
        assert_eq!(set(reader, &pkcs7, &JUDGE_OPS, ops), -libc::EINVAL);
        assert_eq!(uapi16_reader_set_verify_flags(reader, 0), -libc::EINVAL);
        uapi16_reader_free(reader);
        assert!(object.is_null());

        // In another process, what the call is given is checked first:
        // -EINVAL, then -E2BIG and -EOPNOTSUPP, then -ECHILD.
        if let Some(elsewhere) = Process::elsewhere() {
            let reader = open();
            (*reader).process = elsewhere;
            later.later[0] = 1;
            let later_ops = (&raw const later).cast::<uapi16_verifier_ops_t>();
            assert_eq!(set(reader, &[], later_ops, size_of::<Later>()), -libc::EINVAL);
            assert_eq!(set(reader, &pkcs7, later_ops, size_of::<Later>()), -libc::E2BIG);
            assert_eq!(set(reader, &pkcs7, &JUDGE_OPS, ops), -libc::ECHILD);
            assert_eq!(uapi16_reader_set_verify_flags(reader, 1 << 1), -libc::EOPNOTSUPP);
            assert_eq!(uapi16_reader_set_verify_flags(reader, 0), -libc::ECHILD);
            uapi16_reader_free(reader);
        }
        drop(Box::from_raw(judge));
    }
}

/// The calls of a reader of C in each of its states, with what each
/// returns and the state it leaves, which the call after it shows: a
/// reader takes its configuration until its first read, also one that
/// found nothing to read yet, reads the signature objects once the file
/// objects are done, and says how it ended to every call after the end.
/// In another process every call fails with -ECHILD first, and changes
/// nothing.
#[test]
fn reader_orders() {
    use uapi16_read_t::*;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum State {
        Made,
        Started,
        Files,
        Waiting,
        Signatures,
        End,
        Failed,
    }
    #[derive(Clone, Copy, Debug)]
    enum Call {
        SetVerifier,
        SetVerifyFlags,
        SetMaxSignatures,
        Next,
        NextSignature,
        Root,
    }
    use Call::*;
    let (root, file, begin) = (
        UAPI16_READ_ROOT as c_int,
        UAPI16_READ_FILE as c_int,
        UAPI16_READ_SIGNATURES_BEGIN as c_int,
    );
    let (signature, end) = (UAPI16_READ_SIGNATURE as c_int, UAPI16_READ_END as c_int);
    let (invalid, again, ended, no_root) = (-libc::EINVAL, -libc::EAGAIN, -libc::ESTALE, -libc::ENODATA);
    let verified = signed_by(&[("pkcs7", "bad"), ("pkcs7", "good")]);
    let refused = signed_by(&[("pkcs7", "bad")]);
    let (_names, pkcs7) = mechanism_list(&["pkcs7"]);
    let ops = size_of::<uapi16_verifier_ops_t>();
    // Each call in each state: what it returns, and a call after it, with
    // what that returns in the state the first one left.
    type Row = [(Call, c_int, Call, c_int); 6];
    let configured = |result, then, after| -> [(Call, c_int, Call, c_int); 3] {
        [
            (SetVerifier, result, then, after),
            (SetVerifyFlags, result, then, after),
            (SetMaxSignatures, result, then, after),
        ]
    };
    let row = |configuring: [(Call, c_int, Call, c_int); 3], reading: [(Call, c_int, Call, c_int); 3]| -> Row {
        [
            configuring[0],
            configuring[1],
            configuring[2],
            reading[0],
            reading[1],
            reading[2],
        ]
    };
    let mut made = configured(0, Next, root);
    made[0] = (SetVerifier, 0, SetVerifier, invalid);
    let table: [(State, Row, (Call, c_int)); 7] = [
        (
            State::Made,
            row(
                made,
                [
                    (Next, root, Next, file),
                    (NextSignature, invalid, Next, root),
                    (Root, no_root, Next, root),
                ],
            ),
            (Next, root),
        ),
        (
            State::Started,
            row(
                configured(invalid, Next, again),
                [
                    (Next, again, Root, no_root),
                    (NextSignature, invalid, Next, again),
                    (Root, no_root, Next, again),
                ],
            ),
            (Next, again),
        ),
        (
            State::Files,
            row(
                configured(invalid, Next, file),
                [
                    (Next, file, Next, begin),
                    (NextSignature, invalid, Next, file),
                    (Root, 0, Next, file),
                ],
            ),
            (Next, file),
        ),
        (
            State::Waiting,
            row(
                configured(invalid, NextSignature, signature),
                [
                    (Next, end, Next, end),
                    (NextSignature, signature, NextSignature, signature),
                    (Root, 0, NextSignature, signature),
                ],
            ),
            (NextSignature, signature),
        ),
        (
            State::Signatures,
            row(
                configured(invalid, NextSignature, signature),
                [
                    (Next, end, NextSignature, end),
                    (NextSignature, signature, NextSignature, end),
                    (Root, 0, NextSignature, signature),
                ],
            ),
            (NextSignature, signature),
        ),
        (
            State::End,
            row(
                configured(invalid, Next, end),
                [
                    (Next, end, NextSignature, end),
                    (NextSignature, end, Next, end),
                    (Root, 0, Next, end),
                ],
            ),
            (Next, end),
        ),
        (
            State::Failed,
            row(
                configured(invalid, Next, ended),
                [
                    (Next, ended, NextSignature, ended),
                    (NextSignature, ended, Next, ended),
                    (Root, 0, Next, ended),
                ],
            ),
            (Next, ended),
        ),
    ];
    let judge = Box::into_raw(Box::<Judge>::default());
    // SAFETY: each reader is made once, freed once, and not used after
    // that, and the bytes are there until then, and so is the Judge, which
    // only the callbacks use meanwhile. What the reads store into are
    // locals, and the objects stored there are freed once.
    unsafe {
        let call = |reader: *mut uapi16_reader, call: Call| match call {
            SetVerifier => uapi16_reader_set_verifier(reader, pkcs7.as_ptr(), 1, &JUDGE_OPS, ops, judge.cast()),
            SetVerifyFlags => uapi16_reader_set_verify_flags(reader, 0),
            SetMaxSignatures => uapi16_reader_set_max_signatures(reader, 16),
            Next => {
                let mut object = ptr::null_mut();
                let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
                uapi16_file_object_free(object);
                read
            }
            NextSignature => {
                let mut signature = ptr::null_mut();
                let read = uapi16_reader_next_signature(reader, &mut signature, ptr::null_mut());
                uapi16_signature_object_free(signature);
                read
            }
            Root => {
                let mut root = ptr::null();
                uapi16_reader_root(reader, &mut root)
            }
        };
        // A reader in the state `state`: one with a verifier but in Made,
        // and in Started a fed one that has nothing yet.
        let reader_in = |state: State| {
            let mut reader = ptr::null_mut();
            let manifest = if state == State::Failed { &refused } else { &verified };
            if state == State::Started {
                assert_eq!(uapi16_reader_new(&mut reader), 0);
            } else {
                let (data, size) = (manifest.as_ptr().cast(), manifest.len());
                let opened = uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut());
                assert_eq!(opened, 0);
            }
            if state != State::Made {
                assert_eq!(call(reader, SetVerifier), 0);
            }
            let steps: &[(Call, c_int)] = match state {
                State::Made => &[],
                State::Started => &[(Next, again)],
                State::Files => &[(Next, root)],
                State::Waiting => &[(Next, root), (Next, file), (Next, begin)],
                State::Signatures => &[(Next, root), (Next, file), (Next, begin), (NextSignature, signature)],
                State::End => &[(Next, root), (Next, file), (Next, begin), (Next, end)],
                State::Failed => &[(Next, root), (Next, file), (Next, begin), (Next, -libc::EKEYREJECTED)],
            };
            for &(step, read) in steps {
                assert_eq!(call(reader, step), read, "{:?}", state);
            }
            reader
        };
        for (state, calls, stays) in table {
            for (first, read, then, after) in calls {
                let reader = reader_in(state);
                assert_eq!(call(reader, first), read, "{:?} {:?}", state, first);
                assert_eq!(call(reader, then), after, "{:?} {:?} {:?}", state, first, then);
                uapi16_reader_free(reader);
            }
            // In another process each call fails for that first, and
            // changes nothing.
            if let Some(elsewhere) = Process::elsewhere() {
                let reader = reader_in(state);
                (*reader).process = elsewhere;
                for each in [SetVerifier, SetVerifyFlags, SetMaxSignatures, Next, NextSignature, Root] {
                    assert_eq!(call(reader, each), -libc::ECHILD, "{:?} {:?}", state, each);
                }
                (*reader).process = Process::current();
                assert_eq!(call(reader, stays.0), stays.1, "{:?}", state);
                uapi16_reader_free(reader);
            }
        }
        drop(Box::from_raw(judge));
    }
}

/// The verify of a [`Judge`] for the seeded cases of the gate, see
/// crate::seeded: it notes each signature object it judges as its
/// mechanism and its data, which it reads with the getters, and judges it
/// by its data as a [`Script`](crate::testing::Script) does: "good" is
/// UAPI16_VERDICT_VERIFIED and "declined" UAPI16_VERDICT_DECLINED, "fail"
/// returns -EPERM and "block" -EAGAIN, which fails the read with EIO, and
/// anything else is UAPI16_VERDICT_BAD.
unsafe extern "C-unwind" fn seeded_verify(
    signature: *const uapi16_signature_object,
    userdata: *mut c_void,
    ret_verdict: *mut VerdictNumber,
) -> c_int {
    use uapi16_verdict_t::*;
    // SAFETY: `userdata` is the Judge of the test, which nothing else uses
    // during the call, and `ret_verdict` is where the call takes the
    // verdict from, which only the callback uses meanwhile.
    let (judge, verdict) = unsafe { (&mut *userdata.cast::<Judge>(), &mut *ret_verdict) };
    assert_eq!(*verdict, UAPI16_VERDICT_BAD as VerdictNumber);
    // SAFETY: the signature object is there during the call, and the
    // callback only reads it, with its getters.
    let noted = unsafe { noted(signature) };
    let returned = match noted.split_once(':').map(|(_, data)| data) {
        Some("good") => {
            *verdict = UAPI16_VERDICT_VERIFIED as VerdictNumber;
            0
        }
        Some("declined") => {
            *verdict = UAPI16_VERDICT_DECLINED as VerdictNumber;
            0
        }
        Some("fail") => -libc::EPERM,
        Some("block") => -libc::EAGAIN,
        _ => 0,
    };
    judge.judged.push(noted);
    returned
}

/// The callbacks of a [`Judge`] that judges the seeded cases of the gate.
static SEEDED_OPS: uapi16_verifier_ops_t = uapi16_verifier_ops_t {
    signed_part: Some(judge_signed_part),
    verify: Some(seeded_verify),
};

/// The signature object `signature` as a Script notes one that it judges:
/// "MECHANISM:DATA".
///
/// # Safety
///
/// `signature` is a signature object of the C API that nothing changes
/// during the call.
unsafe fn noted(signature: *const uapi16_signature_object) -> String {
    // SAFETY: `signature` is as the caller says, and the string and the
    // bytes the getters store live as long as it does.
    unsafe {
        let mut mechanism = ptr::null();
        assert_eq!(uapi16_signature_object_mechanism(signature, &mut mechanism), 0);
        let mechanism = CStr::from_ptr(mechanism).to_str().unwrap();
        let data = got_bytes(uapi16_signature_object_data, signature).unwrap_or_default();
        format!("{}:{}", mechanism, String::from_utf8(data).unwrap())
    }
}

/// The name of the file object `object`.
///
/// # Safety
///
/// `object` is a file object of the C API that nothing changes during the
/// call.
unsafe fn name_of(object: *const uapi16_file_object) -> String {
    // SAFETY: `object` is as the caller says, and its name lives as long
    // as it does.
    unsafe {
        let mut name = ptr::null();
        assert_eq!(uapi16_file_object_name(object, &mut name), 0);
        CStr::from_ptr(name).to_str().unwrap().to_string()
    }
}

/// One of the objects `pool` holds, taken out of it, for a read to fill
/// again, or NULL for a new one, as `random` picks.
fn out_from<T>(pool: &mut Vec<*mut T>, random: &mut Random) -> *mut T {
    match pool.is_empty() || random.below(2) == 0 {
        true => ptr::null_mut(),
        false => pool.swap_remove(random.below(pool.len() as u64) as usize),
    }
}

/// Frees one of the file objects `files` or of the signature objects
/// `signatures`, as `random` picks, where there is one.
///
/// # Safety
///
/// The objects are objects of the C API that nothing else uses.
unsafe fn free_one(
    files: &mut Vec<*mut uapi16_file_object>,
    signatures: &mut Vec<*mut uapi16_signature_object>,
    random: &mut Random,
) {
    let file = match (files.is_empty(), signatures.is_empty()) {
        (true, true) => return,
        (empty_files, empty_signatures) => !empty_files && (empty_signatures || random.below(2) == 0),
    };
    // SAFETY: the object is as the caller says, and it leaves its list.
    unsafe {
        match file {
            true => {
                uapi16_file_object_free(files.swap_remove(random.below(files.len() as u64) as usize));
            }
            false => {
                uapi16_signature_object_free(signatures.swap_remove(random.below(signatures.len() as u64) as usize));
            }
        }
    }
}

/// Where a reader of the C API of a seeded case reads its manifest from: a
/// channel that does not block, see [`channel`], which has all of it, or
/// which the test writes a piece of up to `largest` bytes into each time
/// the reader found it empty, and ends after the last, or the test, which
/// feeds a reader of uapi16_reader_new() a piece of up to `largest` bytes
/// each time it needs more.
enum Source<'a> {
    Channel {
        from: File,
        into: Option<File>,
        rest: &'a [u8],
        largest: u64,
    },
    Fed {
        rest: &'a [u8],
        largest: u64,
        ended: bool,
    },
}

impl Source<'_> {
    /// Gives the reader `reader`, which found nothing, the next piece of
    /// its input or its end. A reader of a channel finds nothing only where
    /// the channel is empty and its writer has more, as it makes no -EAGAIN
    /// of its own, and a fed reader never wants more after the end.
    ///
    /// # Safety
    ///
    /// `reader` is the reader of the C API of this source, which nothing
    /// else uses during the call.
    unsafe fn more(&mut self, reader: *mut uapi16_reader, random: &mut Random) {
        match self {
            Source::Channel {
                from,
                into,
                rest,
                largest,
            } => {
                // Miri has no FIONREAD.
                #[cfg(not(miri))]
                {
                    let mut queued: c_int = 0;
                    // SAFETY: FIONREAD stores an int there.
                    assert_eq!(unsafe { libc::ioctl(from.as_raw_fd(), libc::FIONREAD, &mut queued) }, 0);
                    assert_eq!(queued, 0, "the reader of a channel that is not empty found nothing");
                }
                #[cfg(miri)]
                let _ = from;
                let file = into
                    .as_mut()
                    .expect("the reader of a channel that has all of the manifest found nothing");
                let piece = (1 + random.below(*largest) as usize).min(rest.len());
                file.write_all(&rest[..piece]).unwrap();
                *rest = &rest[piece..];
                if rest.is_empty() {
                    end_channel(into.take().unwrap());
                }
            }
            Source::Fed { rest, largest, ended } => {
                assert!(!*ended, "a fed reader wants more after the end of its input");
                // SAFETY: `reader` is as the caller says, and the bytes are
                // there during the call, which copies what it takes.
                unsafe {
                    if rest.is_empty() {
                        assert_eq!(uapi16_reader_feed_end(reader), 0);
                        *ended = true;
                        return;
                    }
                    let piece = (1 + random.below(*largest) as usize).min(rest.len());
                    let mut taken = 0;
                    let fed = uapi16_reader_feed(reader, rest.as_ptr().cast(), piece, &mut taken, ptr::null_mut());
                    assert_eq!(fed, 0);
                    assert!(taken > 0, "a fed reader that wants more took nothing");
                    *rest = &rest[taken..];
                }
            }
        }
    }
}

/// What a reader of the C API of a seeded case came to, see
/// [`read_in_c`]: the kind, the errno and the message of the error that
/// ended it, if one did, the signature objects that
/// uapi16_reader_next_signature() handed out, as a Script notes them, the
/// Judge of its verifier, and the log of its own callback, where it had
/// one.
#[derive(Debug)]
struct SeenInC {
    error: Option<(u64, c_int, String)>,
    handed: Vec<String>,
    judge: Judge,
    log: Option<PieceLog>,
}

/// How a read of a reader of the C API ended: with an object, or what it
/// says of the reader, -EAGAIN, a call that came too early, which changes
/// nothing, or the end, with the kind, the errno and the message of the
/// error where an error ended it.
enum Step {
    On,
    Again,
    Early,
    Ended(Option<(u64, c_int, String)>),
}

/// Reads the manifest `input` of the seeded case `case` with a reader of
/// the C API, as a C caller does, with the numbers `random` picks. The
/// reader reads a channel that does not block or is fed, see [`Source`], and
/// has a callback of its own now and then. Its verifier judges with
/// [`SEEDED_OPS`], or it has none, as the case says. The reads are
/// uapi16_reader_next() and, once signature objects come,
/// uapi16_reader_next_signature() as often, which fails with -EINVAL and
/// changes nothing before. Each read fills one of the objects that the
/// caller was handed, or makes a new one, and the caller frees them in an
/// order of its own.
///
/// A read that hands out nothing leaves what it stores into as it was, and
/// stores no error where it returns -EAGAIN. The verify hands on what it
/// judged to `*ret_signature` as it was, and the signature objects come
/// out in the order of the case: the next one, or a later one after a pass
/// over them that -EAGAIN cut short. Nothing comes after the end: the
/// reads say the same again, a fed reader takes nothing, and no callback
/// runs. `at` names the case where an assertion fails.
fn read_in_c(case: &Case, input: &[u8], random: &mut Random, at: &str) -> SeenInC {
    use uapi16_error_kind_t::*;
    use uapi16_read_t::*;
    let script: Vec<String> = case
        .signatures
        .iter()
        .map(|(mechanism, data)| format!("{}:{}", mechanism, data))
        .collect();
    let (_names, list) = mechanism_list(case.mechanisms);
    let log = (random.below(2) == 0).then(|| Box::into_raw(Box::<PieceLog>::default()));
    let judge = Box::into_raw(Box::new(Judge {
        log,
        ..Judge::default()
    }));
    let mut source = match case.input {
        seeded::Input::Fed { largest } => Source::Fed {
            rest: input,
            largest,
            ended: false,
        },
        seeded::Input::Whole | seeded::Input::Pieces { .. } => {
            let (from, mut into) = channel();
            let (rest, largest) = match case.input {
                seeded::Input::Pieces { largest, .. } => (input, largest),
                _ => {
                    into.write_all(input).unwrap();
                    (&input[input.len()..], 1)
                }
            };
            let into = match rest.is_empty() {
                true => {
                    end_channel(into);
                    None
                }
                false => Some(into),
            };
            Source::Channel {
                from,
                into,
                rest,
                largest,
            }
        }
    };
    let (own, own_data): (uapi16_signed_part_fn_t, *mut c_void) = match log {
        Some(log) => (Some(log_own), log.cast()),
        None => (None, ptr::null_mut()),
    };
    // SAFETY: the reader is made once and freed once, here, and the
    // source, the Judge and the log are there until then, which only the
    // callbacks of the reader use while it reads. The objects the reads
    // were given to fill are those they stored, and each is freed once.
    let seen = unsafe {
        let mut reader = ptr::null_mut();
        match &source {
            Source::Channel { from, .. } => {
                let opened = uapi16_reader_open(from.as_raw_fd(), &mut reader, ptr::null_mut());
                assert_eq!(opened, 0);
            }
            Source::Fed { .. } => assert_eq!(uapi16_reader_new(&mut reader), 0),
        }
        if own.is_some() {
            assert_eq!(uapi16_reader_set_signed_part_fn(reader, own, own_data), 0);
        }
        let ops = match case.judging {
            Judging::Callback => Some(&SEEDED_OPS),
            Judging::Unjudged => None,
        };
        if let Some(ops) = ops {
            let size = size_of::<uapi16_verifier_ops_t>();
            let set = uapi16_reader_set_verifier(reader, list.as_ptr(), list.len(), ops, size, judge.cast());
            assert_eq!(set, 0);
        }
        let flags = match case.flags.contains(VerifyFlags::EVERY_MECHANISM) {
            true => uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM as u64,
            false => 0,
        };
        assert_eq!(uapi16_reader_set_verify_flags(reader, flags), 0);
        if let Some(max) = case.max {
            assert_eq!(uapi16_reader_set_max_signatures(reader, max), 0);
        }
        let (mut files, mut signatures) = (Vec::new(), Vec::new());
        let (mut begun, mut handed) = (false, Vec::new());
        // Where in the case the next signature object can come: right
        // after the last one handed out, or later where a pass over them
        // that -EAGAIN cut short passed over some. Signature objects of a
        // case can be alike, so this is a set of places.
        let (mut nexts, mut unsure) = (vec![0], false);
        let error = loop {
            if random.below(4) == 0 {
                free_one(&mut files, &mut signatures, random);
            }
            let by_signature = random.below(if begun { 2 } else { 16 }) == 0;
            let mut error = ptr::null_mut();
            let read = if by_signature {
                let mut out = out_from(&mut signatures, random);
                let before = (out, (!out.is_null()).then(|| noted(out)));
                let judged = (*judge).judged.len();
                let read = uapi16_reader_next_signature(reader, &mut out, &mut error);
                if read == UAPI16_READ_SIGNATURE as c_int {
                    assert!(begun && error.is_null() && !out.is_null(), "{}", at);
                    let got = noted(out);
                    // The verify judged what the caller got, if anything.
                    let all_judged: &Vec<String> = &(*judge).judged;
                    let now = &all_judged[judged..];
                    assert!(now.is_empty() || now == [got.clone()], "{}: {:?} {}", at, now, got);
                    let mut after = Vec::new();
                    for &next in &nexts {
                        let rest = script.iter().enumerate().skip(next);
                        for (index, noted) in rest.take(if unsure { usize::MAX } else { 1 }) {
                            if *noted == got && !after.contains(&(index + 1)) {
                                after.push(index + 1);
                            }
                        }
                    }
                    assert!(!after.is_empty(), "{}: {} comes nowhere after {:?}", at, got, handed);
                    (nexts, unsure) = (after, false);
                    handed.push(got);
                    signatures.push(out);
                } else {
                    assert_eq!(out, before.0, "{}", at);
                    if let Some(noted_before) = before.1 {
                        assert_eq!(noted(out), noted_before, "{}", at);
                        signatures.push(out);
                    }
                }
                read
            } else {
                let mut out = out_from(&mut files, random);
                let before = (out, (!out.is_null()).then(|| name_of(out)));
                let read = uapi16_reader_next(reader, &mut out, &mut error);
                if read == UAPI16_READ_FILE as c_int {
                    assert!(!begun && error.is_null() && !out.is_null(), "{}", at);
                    files.push(out);
                } else {
                    assert_eq!(out, before.0, "{}", at);
                    if let Some(name) = before.1 {
                        assert_eq!(name_of(out), name, "{}", at);
                        files.push(out);
                    }
                }
                if read == UAPI16_READ_SIGNATURES_BEGIN as c_int {
                    assert!(!begun, "{}", at);
                    begun = true;
                }
                // A pass over the signature objects that -EAGAIN cut short
                // passed over some of them, or none.
                unsure |= begun && read == -libc::EAGAIN;
                read
            };
            let step = match read {
                r if r == -libc::EAGAIN => {
                    assert!(error.is_null(), "{}", at);
                    Step::Again
                }
                r if r == UAPI16_READ_END as c_int => {
                    assert!(error.is_null(), "{}", at);
                    Step::Ended(None)
                }
                r if r < 0 => {
                    assert_eq!(r, -uapi16_error_errno(error), "{}", at);
                    let kind = uapi16_error_kind(error);
                    let message = CStr::from_ptr(uapi16_error_message(error))
                        .to_str()
                        .unwrap()
                        .to_string();
                    uapi16_error_free(error);
                    // Before signature objects came, the call is not one
                    // to make yet, and changes nothing.
                    match by_signature && !begun {
                        true => {
                            assert_eq!(
                                (kind, r),
                                (UAPI16_ERROR_INVALID_ARGUMENT as u64, -libc::EINVAL),
                                "{}",
                                at
                            );
                            Step::Early
                        }
                        false => Step::Ended(Some((kind, -r, message))),
                    }
                }
                r => {
                    assert!(error.is_null() && r > 0, "{}: {}", at, r);
                    Step::On
                }
            };
            match step {
                Step::Again => source.more(reader, random),
                Step::Ended(end) => break end,
                Step::On | Step::Early => {}
            }
        };
        // Nothing comes after the end: the reads say the same again, and
        // no callback runs.
        let callbacks = ((*judge).pieces, (*judge).judged.len(), log.map(|log| (*log).own));
        for _ in 0..2 {
            let (mut object, mut signature, mut failed) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            for by_signature in [false, true] {
                let read = match by_signature {
                    false => uapi16_reader_next(reader, &mut object, &mut failed),
                    true => uapi16_reader_next_signature(reader, &mut signature, &mut failed),
                };
                match &error {
                    None => assert_eq!((read, failed), (UAPI16_READ_END as c_int, ptr::null_mut()), "{}", at),
                    Some(_) => {
                        assert_eq!(read, -libc::ESTALE, "{}", at);
                        assert_eq!(uapi16_error_kind(failed), UAPI16_ERROR_ENDED as u64, "{}", at);
                        failed = uapi16_error_free(failed);
                    }
                }
            }
            assert!(object.is_null() && signature.is_null(), "{}", at);
        }
        let after = ((*judge).pieces, (*judge).judged.len(), log.map(|log| (*log).own));
        assert_eq!(after, callbacks, "{}", at);
        if let Source::Fed { ended, .. } = source {
            let mut taken = 0;
            let fed = uapi16_reader_feed(reader, input.as_ptr().cast(), 0, &mut taken, ptr::null_mut());
            assert_eq!(fed, if ended { -libc::EINVAL } else { -libc::ESTALE }, "{}", at);
        }
        while !files.is_empty() || !signatures.is_empty() {
            free_one(&mut files, &mut signatures, random);
        }
        uapi16_reader_free(reader);
        SeenInC {
            error,
            handed,
            judge: Judge::default(),
            log: None,
        }
    };
    drop(source);
    // SAFETY: the reader that used the Judge and the log is gone.
    let (judge, log) = unsafe { (*Box::from_raw(judge), log.map(|log| *Box::from_raw(log))) };
    SeenInC { judge, log, ..seen }
}

/// The kind and the errno of C of the error of the kind `kind` that ends a
/// reader of a seeded case, whose verify judged `judged` last, where it
/// failed: -EAGAIN says that nothing was lost, which is not so, and fails
/// the read with EIO.
fn in_c(kind: ErrorKind, judged: &[String]) -> (u64, c_int) {
    use uapi16_error_kind_t::*;
    match kind {
        ErrorKind::Unsigned => (UAPI16_ERROR_UNSIGNED as u64, libc::ENOKEY),
        ErrorKind::NotVerified => (UAPI16_ERROR_NOT_VERIFIED as u64, libc::EKEYREJECTED),
        ErrorKind::TooManySignatures => (UAPI16_ERROR_TOO_MANY_SIGNATURES as u64, libc::E2BIG),
        ErrorKind::Callback => {
            let errno = match judged.last().is_some_and(|last| last.ends_with(":fail")) {
                true => libc::EPERM,
                false => libc::EIO,
            };
            (UAPI16_ERROR_CALLBACK as u64, errno)
        }
        kind => panic!("a seeded case ends with no error of the kind {:?}", kind),
    }
}

/// Readers of the C API of manifests that seeds make up, see
/// crate::seeded, read as a C caller reads them, see [`read_in_c`], come
/// to what the model of the gate says from the script alone:
/// UAPI16_READ_END only where the cap was kept and the verdicts allow it,
/// and else the error of the model, with its errno: ENOKEY for unsigned
/// before EKEYREJECTED for not verified, E2BIG past the cap, and the
/// errno of a verify that failed. The error says what the gate counted. A
/// verify judges exactly the signature objects the model says, in their
/// order. The verifier takes the signed part whole, in the pieces the
/// callback of the reader takes, each right after it. A manifest cut in
/// front of the brace that closes its trailer never ends, and is judged
/// up to where it is cut at most. A modest number of cases runs, which
/// come to every end the gate has, a few hundred under Miri, and
/// UAPI16_FUZZ_ITERATIONS makes them as many as it says.
#[test]
fn seeded_c_gates() {
    use uapi16_error_kind_t::*;
    let iterations = match std::env::var("UAPI16_FUZZ_ITERATIONS") {
        Ok(iterations) => iterations.parse().expect("UAPI16_FUZZ_ITERATIONS is a number"),
        Err(_) if cfg!(miri) => 300,
        Err(_) => 2000,
    };
    let mut seeds = Random::new(0x6361_7069_3136);
    let mut ends = Vec::new();
    for _ in 0..iterations {
        let seed = seeds.next();
        let mut random = Random::new(seed);
        let case = Case::random(&mut random);
        let Manifest {
            bytes,
            signed_part,
            first_signature,
            brace,
        } = case.manifest(&mut random);
        let model = case.model();
        let cut = match random.below(4) {
            0 => random.below(brace as u64 + 1) as usize,
            _ => bytes.len(),
        };
        let input = &bytes[..cut];
        let at = format!("seed {:#x}, cut to {} of {} bytes: {:?}", seed, cut, bytes.len(), case);
        let seen = read_in_c(&case, input, &mut Random::new(random.next()), &at);
        // The verifier takes each piece right after the callback of the
        // reader, the same piece.
        let own = seen.log.as_ref().map(|log| {
            if case.judging != Judging::Unjudged {
                for pair in log.pieces.chunks(2) {
                    let same = matches!(pair, [("own", own), ("verifier", verifier)] if own == verifier);
                    assert!(same, "{}: {:?}", at, log.pieces);
                }
            }
            log.pieces
                .iter()
                .filter(|(by, _)| *by == "own")
                .flat_map(|(_, piece)| piece.iter().copied())
                .collect::<Vec<u8>>()
        });
        let signed = match case.judging {
            Judging::Unjudged => own,
            Judging::Callback => Some(seen.judge.signed.clone()),
        };
        let error = seen.error.as_ref().map(|(kind, errno, _)| (*kind, *errno));
        if cut < bytes.len() {
            // An error ends it, and not the one of a trailer.
            let (kind, _) = error.unwrap_or_else(|| panic!("{}: a manifest without a trailer ended", at));
            let trailer = [UAPI16_ERROR_UNSIGNED as u64, UAPI16_ERROR_NOT_VERIFIED as u64];
            assert!(!trailer.contains(&kind), "{}: {:?}", at, seen.error);
            if [UAPI16_ERROR_TOO_MANY_SIGNATURES as u64, UAPI16_ERROR_CALLBACK as u64].contains(&kind) {
                assert_eq!(error, model.kind.map(|kind| in_c(kind, &model.judged)), "{}", at);
            }
            assert!(
                model.judged.starts_with(&seen.judge.judged),
                "{}: {:?}",
                at,
                seen.judge.judged
            );
            // The tee takes the bytes in their order, and once the text of
            // the first signature object is whole, the signed part and no
            // more, see seeded_gates().
            if let Some(signed) = signed {
                assert!(input.starts_with(&signed), "{}", at);
                if first_signature.is_some_and(|end| cut >= end) {
                    assert_eq!(signed, &bytes[..signed_part], "{}", at);
                }
            }
            continue;
        }
        assert_eq!(
            error,
            model.kind.map(|kind| in_c(kind, &model.judged)),
            "{}: {:?}",
            at,
            seen.handed
        );
        if let (Some((_, _, error_message)), Some(message)) = (&seen.error, &model.message) {
            assert!(
                error_message.ends_with(message),
                "{}: {:?} is not {:?}",
                at,
                error_message,
                message
            );
        }
        assert_eq!(seen.judge.judged, model.judged, "{}", at);
        if let Some(signed) = signed {
            assert_eq!(signed, &bytes[..signed_part], "{}", at);
        }
        let kind = error.map(|(kind, _)| kind);
        if !ends.contains(&kind) {
            ends.push(kind);
        }
    }
    // The cases come to every end there is.
    if iterations >= 2000 {
        for kind in [
            None,
            Some(UAPI16_ERROR_UNSIGNED as u64),
            Some(UAPI16_ERROR_NOT_VERIFIED as u64),
            Some(UAPI16_ERROR_TOO_MANY_SIGNATURES as u64),
            Some(UAPI16_ERROR_CALLBACK as u64),
        ] {
            assert!(ends.contains(&kind), "{:?}", kind);
        }
    }
}

/// The verifier of a writer of the C API, as the writer of the crate holds
/// it: ops->verify judges the signature object of the caller, which the
/// call holds as shared while it runs, through its getters, which fill the
/// caches of that object, and ops->signed_part takes the signed part where
/// the verifier came before the root. What it refuses is not written, and
/// a verdict this library doesn't have, or a callback that fails, ends the
/// writer. This test needs no file system, so it runs under Miri as well.
#[test]
fn writer_verifiers() {
    let judge = Box::into_raw(Box::<Judge>::default());
    let signature = |data: &str| {
        let mut signature = SignatureObject::new("pkcs7");
        signature.set_data(Some(data.as_bytes().to_vec()));
        signature.add_extension(
            ExtensionName::new("xNote").unwrap(),
            ExtensionValue::parse("1").unwrap(),
        );
        uapi16_signature_object::from(signature)
    };
    // SAFETY: the Judge is there until the writers that use it are
    // dropped, and only their callbacks use it meanwhile, and the test
    // after them.
    unsafe {
        // The verifier of the C API, set in place, as
        // uapi16_writer_set_verifier() sets it.
        let set = |writer: &mut Writer<Vec<u8>, io::Sink, WriterOps>, signed_part: uapi16_signed_part_fn_t| {
            let takes_signed_part = signed_part.is_some();
            let judging = WriterVerifier::from_mechanisms(vec!["pkcs7".to_string()], takes_signed_part).unwrap();
            let ops = WriterOps::new(
                SignedPartFn::new(signed_part, judge.cast()),
                VerifyFn::new(Some(judge_verify), judge.cast()),
            );
            writer.set_c_verifier(ops, judging)
        };
        let mut writer = Writer::open_with_tee_for(Vec::new(), io::sink(), false, WriterOps::none());
        set(&mut writer, Some(judge_signed_part)).unwrap();
        writer.begin(&crate::testing::unordered_root()).unwrap();
        writer.write_file(&FileObject::new(crate::testing::name("a"))).unwrap();
        assert_eq!((*judge).signed, *writer.get_ref());
        let written = writer.get_ref().len();
        for (data, kind) in [("bad", ErrorKind::NotVerified), ("declined", ErrorKind::NotVerified)] {
            let refused = signature(data);
            let e = writer
                .write_signature_judged(&refused.signature, |ops, _| ops.verdict_of(&refused))
                .unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (kind, Some(2)));
        }
        assert_eq!(writer.get_ref().len(), written);
        let good = signature("good");
        writer
            .write_signature_judged(&good.signature, |ops, _| ops.verdict_of(&good))
            .unwrap();
        // The callback read the object of the caller through the getters,
        // which keep what they made in it.
        let mut mechanism = ptr::null();
        assert_eq!(uapi16_signature_object_mechanism(&good, &mut mechanism), 0);
        assert_eq!(CStr::from_ptr(mechanism), c"pkcs7");
        assert_eq!((*judge).judged, ["pkcs7:bad", "pkcs7:declined", "pkcs7:good"]);
        writer.finish().unwrap();

        // A verdict this library doesn't have ends the writer, as a
        // callback that fails does, about the record the object would
        // have been.
        for (data, errno) in [("two", libc::EOPNOTSUPP), ("EPERM", libc::EPERM), ("EINTR", libc::EIO)] {
            let mut writer = Writer::open_with_tee_for(Vec::new(), io::sink(), false, WriterOps::none());
            writer.begin(&crate::testing::unordered_root()).unwrap();
            set(&mut writer, None).unwrap();
            let failing = signature(data);
            let e = writer
                .write_signature_judged(&failing.signature, |ops, _| ops.verdict_of(&failing))
                .unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (ErrorKind::Callback, Some(1)));
            assert_eq!(uapi16_error::from(e).errno, errno);
            let e = writer
                .write_file(&FileObject::new(crate::testing::name("a")))
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Ended);
        }
        drop(Box::from_raw(judge));
    }
}

/// A fed reader keeps no buffer of what it is fed: it takes it up to the
/// end of the record it reads, and the decoder holds that.
#[test]
fn fed_readers_have_no_buffer() {
    let fed = uapi16_reader::new();
    assert_eq!(fed.reader.buffer_capacity(), 0);
}

/// A reader of uapi16_reader_new() as C feeds it: in pieces of every
/// size, with -EAGAIN and no error where it needs more, and the signed
/// part to its callback. It ends the manifest only once its input ended.
/// It takes nothing once its input ended or a read failed, and no reader
/// with an input of its own is fed. This test needs no file system, so
/// it runs under Miri as well.
#[test]
fn fed_readers() {
    use uapi16_read_t::*;
    let signed = concat!(
        "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
        "\x1e \n{\"name\":\"a\"}\n",
    );
    let manifest = format!("{}\x1e{{\"mediaType\":\"application/vnd.uapi.16.trailer\"}}\n", signed);
    let x: *const c_void = c"x\x1e".as_ptr().cast();
    // SAFETY: each object is made once, freed once, and not used after
    // that. The Taken of a callback is there until its reader is freed,
    // and only the callback uses it meanwhile. The bytes that are fed
    // are there during each call.
    unsafe {
        for size in 1..=manifest.len() {
            let taken = Box::into_raw(Box::<Taken>::default());
            let mut reader = ptr::null_mut();
            assert_eq!(uapi16_reader_new(&mut reader), 0);
            assert_eq!(uapi16_reader_set_signed_part_fn(reader, Some(take), taken.cast()), 0);
            let (mut object, mut error) = (ptr::null_mut(), ptr::null_mut());
            let mut reads = Vec::new();
            for mut piece in manifest.as_bytes().chunks(size) {
                while !piece.is_empty() {
                    let mut fed = usize::MAX;
                    let r = uapi16_reader_feed(reader, piece.as_ptr().cast(), piece.len(), &mut fed, ptr::null_mut());
                    assert_eq!(r, 0);
                    assert!(fed <= piece.len());
                    piece = &piece[fed..];
                    loop {
                        let read = uapi16_reader_next(reader, &mut object, &mut error);
                        if read == -libc::EAGAIN {
                            break;
                        }
                        assert!(read > 0, "{} at a time: {}", size, read);
                        reads.push(read);
                    }
                    assert!(error.is_null());
                }
            }
            assert_eq!(reads, [UAPI16_READ_ROOT as c_int, UAPI16_READ_FILE as c_int]);
            assert_eq!(uapi16_reader_feed_end(reader), 0);
            assert_eq!(uapi16_reader_feed_end(reader), 0);
            assert_eq!(
                uapi16_reader_next(reader, &mut object, &mut error),
                UAPI16_READ_END as c_int
            );
            assert_eq!((*taken).bytes, signed.as_bytes());
            let mut fed = usize::MAX;
            assert_eq!(
                uapi16_reader_feed(reader, x, 1, &mut fed, ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(fed, usize::MAX);
            uapi16_file_object_free(object);
            uapi16_reader_free(reader);
            drop(Box::from_raw(taken));
        }

        // What is not valid.
        let mut reader = ptr::null_mut();
        let mut fed = usize::MAX;
        assert_eq!(uapi16_reader_new(ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_reader_new(&mut reader), 0);
        assert_eq!(
            uapi16_reader_feed(ptr::null_mut(), x, 1, &mut fed, ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_reader_feed(reader, x, 1, ptr::null_mut(), ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_reader_feed(reader, ptr::null(), 1, &mut fed, ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(fed, usize::MAX);
        assert_eq!(uapi16_reader_feed(reader, ptr::null(), 0, &mut fed, ptr::null_mut()), 0);
        assert_eq!(fed, 0);
        assert_eq!(uapi16_reader_feed_end(ptr::null_mut()), -libc::EINVAL);
        // A reader whose read failed takes nothing more: what comes
        // before the first record separator is no manifest.
        assert_eq!(uapi16_reader_feed(reader, x, 2, &mut fed, ptr::null_mut()), 0);
        assert_eq!(fed, 2);
        let mut object = ptr::null_mut();
        assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::EBADMSG);
        assert_eq!(
            uapi16_reader_feed(reader, x, 1, &mut fed, ptr::null_mut()),
            -libc::ESTALE
        );
        assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::ESTALE);
        assert!(object.is_null());
        uapi16_reader_free(reader);
        // A reader with an input of its own is not fed.
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        assert_eq!(
            uapi16_reader_feed(reader, x, 1, &mut fed, ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(uapi16_reader_feed_end(reader), -libc::EINVAL);
        uapi16_reader_free(reader);
    }
}

/// uapi16_reader_feed() stores the error of every failure in
/// `reterr_error`, that of an argument it does not take as well, but where
/// that holds one already: it fails for that, and leaves it as it is. A read
/// that fails ends the reader, and every later feed and read fails with
/// UAPI16_ERROR_ENDED about the record of the read, which says what the
/// read failed with. This test needs no file system, so it runs under Miri
/// as well.
#[test]
fn errors_of_fed_readers() {
    use uapi16_error_kind_t::*;
    let x: *const c_void = c"x\x1e".as_ptr().cast();
    let failed = "the record does not start with a record separator but with byte 0x78";
    // SAFETY: each object is made once, freed once, and not used after
    // that. The bytes that are fed are there during each call.
    unsafe {
        let mut reader = ptr::null_mut();
        assert_eq!(uapi16_reader_new(&mut reader), 0);
        let (mut fed, mut error) = (usize::MAX, ptr::null_mut());
        assert_eq!(
            uapi16_reader_feed(ptr::null_mut(), x, 1, &mut fed, &mut error),
            -libc::EINVAL
        );
        assert_eq!((*error).kind, UAPI16_ERROR_INVALID_ARGUMENT);
        let held = error;
        assert_eq!(uapi16_reader_feed(reader, x, 1, &mut fed, &mut error), -libc::EINVAL);
        assert!(error == held && fed == usize::MAX);
        uapi16_error_free(error);
        // What comes before the first record separator is no manifest.
        error = ptr::null_mut();
        assert_eq!(uapi16_reader_feed(reader, x, 2, &mut fed, &mut error), 0);
        assert!(error.is_null() && fed == 2);
        let (mut object, mut signature) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(uapi16_reader_next(reader, &mut object, &mut error), -libc::EBADMSG);
        let expected = format!("manifest record 0: {}", failed);
        assert_eq!(
            ((*error).record_number, (*error).message.to_str()),
            (Some(0), Ok(expected.as_str()))
        );
        error = uapi16_error_free(error);
        let expected = format!("manifest record 0: an earlier read failed: {}", failed);
        for call in [0, 1, 2, 0, 1, 2] {
            let r = match call {
                0 => uapi16_reader_feed(reader, x, 1, &mut fed, &mut error),
                1 => uapi16_reader_next(reader, &mut object, &mut error),
                _ => uapi16_reader_next_signature(reader, &mut signature, &mut error),
            };
            assert_eq!(r, -libc::ESTALE, "{}", call);
            assert_eq!(((*error).kind, (*error).record_number), (UAPI16_ERROR_ENDED, Some(0)));
            assert_eq!((*error).message.to_str(), Ok(expected.as_str()));
            error = uapi16_error_free(error);
        }
        assert!(object.is_null() && signature.is_null() && fed == 2);
        uapi16_reader_free(reader);
    }
}

/// The root of a reader as C uses it: the pointer is taken once, and the
/// root is read through it while the reader reads on, until the reader
/// is freed. This test needs no file system, so it runs under Miri as
/// well, which finds a pointer that a later call on the reader ended.
#[test]
fn the_root_of_a_reader() {
    const LABEL: FeatureNumber = uapi16_feature_t::UAPI16_FEATURE_FS_LABEL as FeatureNumber;
    let mut ends = [0; 2];
    // SAFETY: pipe2() stores two descriptors in the array.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the two are new descriptors, which nothing else has.
    let (from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    // SAFETY: the pointers are locals, the strings are literals, and
    // every object is used as the functions say: made once, freed once,
    // and not used after that. The ends of the pipe are open for as
    // long as the writer and the reader are there.
    unsafe {
        let features = numbers_of(Features::DEFAULT | Features::FS_LABEL);
        let mut root: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut root, ptr::null_mut()), 0);
        // A new root records the default features and declares the code
        // point order, which a setter takes away and gives back.
        let none = uapi16_order_t::UAPI16_ORDER_NONE as OrderNumber;
        let codepoint = uapi16_order_t::UAPI16_ORDER_CODEPOINT as OrderNumber;
        assert_eq!(uapi16_file_object_set_order(root, none), 0);
        assert_eq!(uapi16_file_object_order(root, &mut 7), -libc::ENODATA);
        // An order of a later library changes nothing.
        assert_eq!(uapi16_file_object_set_order(root, 2), -libc::EOPNOTSUPP);
        assert_eq!(uapi16_file_object_order(root, &mut 7), -libc::ENODATA);
        assert_eq!(uapi16_file_object_set_order(root, codepoint), 0);
        assert_eq!(uapi16_file_object_set_order(root, u64::MAX), -libc::EOPNOTSUPP);
        assert_eq!(got(uapi16_file_object_order, root), Ok(codepoint));
        assert_eq!(uapi16_file_object_set_order(ptr::null_mut(), none), -libc::EINVAL);
        assert_eq!(uapi16_file_object_set_order(ptr::null_mut(), 2), -libc::EINVAL);
        // A new root declares the manifest complete, as a root without the
        // field does. A setter changes that, and gives it back.
        let yes = uapi16_complete_t::UAPI16_COMPLETE_YES as CompleteNumber;
        let no_dir = uapi16_complete_t::UAPI16_COMPLETE_NO_DIR as CompleteNumber;
        assert_eq!(got(uapi16_file_object_complete, root), Ok(yes));
        assert_eq!(uapi16_file_object_set_complete(root, no_dir), 0);
        assert_eq!(uapi16_file_object_set_complete(root, yes), 0);
        assert_eq!(got(uapi16_file_object_complete, root), Ok(yes));
        assert_eq!(uapi16_file_object_set_complete(root, no_dir), 0);
        assert_eq!(got(uapi16_file_object_complete, root), Ok(no_dir));
        // A value of a later library changes nothing.
        for later in [3, u64::MAX] {
            assert_eq!(uapi16_file_object_set_complete(root, later), -libc::EOPNOTSUPP);
        }
        assert_eq!(got(uapi16_file_object_complete, root), Ok(no_dir));
        assert_eq!(uapi16_file_object_set_complete(ptr::null_mut(), yes), -libc::EINVAL);
        assert_eq!(uapi16_file_object_set_complete(ptr::null_mut(), 3), -libc::EINVAL);
        // The default features and one more, and without that one the
        // default ones again, which the root lists none for. NULL is no
        // features at all.
        assert_eq!(
            uapi16_file_object_set_features(root, features.as_ptr(), features.len()),
            0
        );
        assert_eq!(uapi16_file_object_remove_feature(root, LABEL), 0);
        assert_eq!((*root).features, None);
        assert_eq!(recorded(root), numbers_of(Features::DEFAULT));
        assert_eq!(uapi16_file_object_set_features(root, ptr::null(), features.len()), 0);
        assert_eq!((*root).features, Some(Features::NONE));
        assert_eq!(uapi16_file_object_add_feature(root, LABEL), 0);
        assert_eq!((*root).features, Some(Features::FS_LABEL));
        assert_eq!(
            uapi16_file_object_set_features(root, features.as_ptr(), features.len()),
            0
        );
        assert_eq!(uapi16_file_object_set_fs_label(root, c"label".as_ptr()), 0);
        let mut writer: *mut uapi16_writer = ptr::null_mut();
        let begun = new_and_begin(
            into.as_raw_fd(),
            root,
            None,
            ptr::null_mut(),
            &mut writer,
            ptr::null_mut(),
        );
        assert_eq!(begun, 0);
        for name in [c"a", c"b"] {
            let mut file: *mut uapi16_file_object = ptr::null_mut();
            assert_eq!(uapi16_file_object_new(name.as_ptr(), &mut file, ptr::null_mut()), 0);
            assert_eq!(uapi16_writer_write_file(writer, file, ptr::null_mut()), 0);
            uapi16_file_object_free(file);
        }
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        uapi16_writer_free(writer);
        uapi16_file_object_free(root);
        drop(into);

        let mut reader: *mut uapi16_reader = ptr::null_mut();
        assert_eq!(uapi16_reader_open(from.as_raw_fd(), &mut reader, ptr::null_mut()), 0);
        // Before the first read the reader has no root.
        assert_eq!(got(uapi16_reader_root, reader), Err(libc::ENODATA));
        let mut kept: *mut uapi16_file_object = ptr::null_mut();
        let read = uapi16_reader_next(reader, &mut kept, ptr::null_mut());
        assert_eq!(read, uapi16_read_t::UAPI16_READ_ROOT as c_int);
        assert!(kept.is_null());
        let root = got(uapi16_reader_root, reader).unwrap();
        let check_root = || {
            assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, root).unwrap()), c"");
            assert_eq!(got(uapi16_file_object_type, root), Ok(libc::S_IFDIR));
            assert_eq!(
                CStr::from_ptr(got(uapi16_file_object_fs_label, root).unwrap()),
                c"label"
            );
            assert_eq!(stated(root), [LABEL]);
            assert_eq!(recorded(root), numbers_of(Features::DEFAULT | Features::FS_LABEL));
            let codepoint = uapi16_order_t::UAPI16_ORDER_CODEPOINT as OrderNumber;
            assert_eq!(got(uapi16_file_object_order, root), Ok(codepoint));
            assert_eq!(got(uapi16_file_object_complete, root), Ok(no_dir));
        };
        check_root();
        for name in [c"a", c"b"] {
            let read = uapi16_reader_next(reader, &mut kept, ptr::null_mut());
            assert_eq!(read, uapi16_read_t::UAPI16_READ_FILE as c_int);
            assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, kept).unwrap()), name);
            check_root();
            assert_eq!(got(uapi16_reader_root, reader), Ok(root));
        }
        let read = uapi16_reader_next(reader, &mut kept, ptr::null_mut());
        assert_eq!(read, uapi16_read_t::UAPI16_READ_END as c_int);
        check_root();
        // A number that is no feature of this library is none that the
        // manifest records, and NULL records none.
        for none in [0, LABEL + 64, FeatureNumber::MAX] {
            assert!(!uapi16_file_object_has_feature(root, none));
            assert!(!uapi16_file_object_has_stated_feature(root, none));
        }
        assert!(!uapi16_file_object_has_feature(ptr::null(), LABEL));
        assert!(!uapi16_file_object_has_stated_feature(ptr::null(), LABEL));
        assert_eq!(uapi16_file_object_order(root, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_complete(root, ptr::null_mut()), -libc::EINVAL);
        check_root();
        uapi16_reader_free(reader);
        uapi16_file_object_free(kept);
        assert_eq!(got(uapi16_reader_root, ptr::null()), Err(libc::EINVAL));
        assert_eq!(uapi16_file_object_order(ptr::null(), &mut 7), -libc::EINVAL);
        assert_eq!(uapi16_file_object_complete(ptr::null(), &mut 7), -libc::EINVAL);
    }
}

/// A root of C can have no order. A writer of records takes it: it
/// writes the file objects in the order they come in and declares
/// none. It still wants every object right after its directory, and
/// finds a name that comes again right after the objects of the
/// directory it names, but not every name that comes twice, as it does
/// with an order. A new root declares the code point order, and so does
/// no root. A writer that sorts declares it whatever its root declares.
#[test]
fn no_order() {
    let (tmp, top) = tree("capi-no-order");
    let out = TempDir::new("capi-no-order-out");
    // File objects as a caller that does not sort has them, and what
    // the writer says to each.
    let write = |root: Option<&uapi16_file_object>, into: &File| {
        // SAFETY: `into` is open until the writer was dropped.
        let writer = unsafe { uapi16_writer::begun(descriptor(into), root, SignedPartFn::none()) };
        let mut writer = writer.unwrap();
        let mut problems = Vec::new();
        for (name, st_mode) in [
            (c"b", libc::S_IFDIR),
            (c"b/z", libc::S_IFREG),
            (c"b/y", libc::S_IFREG),
            (c"b/z", libc::S_IFREG),
            (c"b", libc::S_IFDIR),
            (c"a", libc::S_IFREG),
            (c"a", libc::S_IFREG),
            (c"b/x", libc::S_IFREG),
        ] {
            let mut object = object(name);
            object.set_type(st_mode).unwrap();
            problems.push(writer.write_file(&object).err().and_then(|e| e.problem));
        }
        writer.finish().unwrap();
        problems
    };

    let mut unordered = object(c"");
    let none = uapi16_order_t::UAPI16_ORDER_NONE as OrderNumber;
    unordered.set_order(none).unwrap();
    assert_eq!(unordered.order().unwrap_err().errno, libc::ENODATA);
    let unsorted = tempfile(&out);
    assert_eq!(
        write(Some(&unordered), &unsorted),
        [
            None,
            None,
            // After b/z, which it sorts before.
            None,
            // A name that comes twice, with another one in between.
            None,
            // The directory again, right after its objects.
            Some(ManifestProblem::DuplicateName),
            None,
            // The same name again, right away.
            Some(ManifestProblem::DuplicateName),
            // Not right after the object of its directory.
            Some(ManifestProblem::Misplaced),
        ]
    );
    // The manifest declares no order, and a reader takes it as it is.
    // The root it hands out has none either.
    (&unsorted).rewind().unwrap();
    {
        // SAFETY: the reader is dropped before `unsorted`.
        let mut reader = unsafe { reader_of(&unsorted) };
        assert_eq!(reader.root.order().unwrap_err().errno, libc::ENODATA);
        let mut kept = Kept::new();
        let mut names = Vec::new();
        while reader.next(kept.out()).unwrap() == uapi16_read_t::UAPI16_READ_FILE {
            names.push(kept.get().unwrap().file.name().as_str().to_owned());
        }
        assert_eq!(names, ["b", "b/z", "b/y", "b/z", "a"]);
    }

    // With the code point order of a new root, and of no root, the
    // names have to be in it, and every name that comes twice is found.
    for root in [Some(&object(c"")), None] {
        let sorted = tempfile(&out);
        assert_eq!(
            write(root, &sorted),
            [
                None,
                None,
                Some(ManifestProblem::OutOfOrder),
                Some(ManifestProblem::DuplicateName),
                Some(ManifestProblem::DuplicateName),
                Some(ManifestProblem::OutOfOrder),
                Some(ManifestProblem::OutOfOrder),
                Some(ManifestProblem::OutOfOrder),
            ]
        );
    }
    // With it set again, too.
    unordered
        .set_order(uapi16_order_t::UAPI16_ORDER_CODEPOINT as OrderNumber)
        .unwrap();
    let sorted = tempfile(&out);
    assert_eq!(write(Some(&unordered), &sorted)[2], Some(ManifestProblem::OutOfOrder));

    // A writer that sorts takes a root without an order, and declares
    // the code point order all the same.
    unordered.set_order(none).unwrap();
    let options = uapi16_manifest_options::new();
    let into = tempfile(&out);
    {
        // SAFETY: `into` is open until the writer was dropped.
        let mut writer = unsafe { options.open(descriptor(&into)) }.unwrap();
        writer.add_object(&unordered).unwrap();
        writer.add_tree(descriptor(&top), 0).unwrap();
        writer.finish().unwrap();
    }
    (&into).rewind().unwrap();
    // SAFETY: the reader is dropped before `into`.
    let reader = unsafe { reader_of(&into) };
    assert_eq!(reader.root.order().unwrap(), uapi16_order_t::UAPI16_ORDER_CODEPOINT);
    drop(reader);
    drop(tmp);
}

/// A value that is made once: the first one who asks has it made, and
/// whoever asks after that gets the same one. A thread that asks while
/// another one is still making its value does not wait for it: it makes
/// one itself, and the thread whose value comes second drops it and
/// takes the first. A value that was made can be changed in place. A
/// cell that is reset has its value made anew, and one that is dropped
/// drops its value.
#[test]
fn once_boxes() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::mpsc;
    /// How many values there are.
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    /// How long an answer may take that has nothing to wait for.
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);
    struct Counted(usize);
    impl Counted {
        fn new(number: usize) -> Counted {
            LIVE.fetch_add(1, SeqCst);
            Counted(number)
        }
    }
    impl Drop for Counted {
        fn drop(&mut self) {
            LIVE.fetch_sub(1, SeqCst);
        }
    }

    let mut cell = OnceBox::new();
    assert!(cell.get_mut().is_none());
    assert_eq!(cell.get_or_init(|| Counted::new(1)).0, 1);
    assert_eq!(cell.get_or_init(|| Counted::new(2)).0, 1);
    assert_eq!(LIVE.load(SeqCst), 1);
    cell.get_mut().unwrap().0 = 7;
    assert_eq!(cell.get_or_init(|| Counted::new(2)).0, 7);
    assert_eq!(LIVE.load(SeqCst), 1);
    cell.reset();
    assert_eq!(LIVE.load(SeqCst), 0);
    assert!(cell.get_mut().is_none());
    cell.reset();
    assert_eq!(cell.get_or_init(|| Counted::new(3)).0, 3);
    assert_eq!(LIVE.load(SeqCst), 1);
    drop(cell);
    assert_eq!(LIVE.load(SeqCst), 0);

    // A thread is making its value, and another one asks meanwhile. It
    // gets its answer while the first one is still at it. A thread that
    // waited for the first one would wait forever here, so the wait for
    // its answer ends after a while.
    let cell = Arc::new(OnceBox::new());
    let (making, is_making) = mpsc::channel();
    let (go_on, may_go_on) = mpsc::channel();
    let (answer, answered) = mpsc::channel();
    let first = {
        let cell = Arc::clone(&cell);
        std::thread::spawn(move || {
            let slow = move || {
                making.send(()).unwrap();
                may_go_on.recv().unwrap();
                Counted::new(4)
            };
            cell.get_or_init(slow).0
        })
    };
    is_making.recv().unwrap();
    let second = {
        let cell = Arc::clone(&cell);
        std::thread::spawn(move || answer.send(cell.get_or_init(|| Counted::new(5)).0).unwrap())
    };
    assert_eq!(answered.recv_timeout(PATIENCE), Ok(5));
    go_on.send(()).unwrap();
    assert_eq!(first.join().unwrap(), 5);
    second.join().unwrap();
    assert_eq!(cell.get_or_init(|| Counted::new(6)).0, 5);
    assert_eq!(LIVE.load(SeqCst), 1);
    drop(cell);
    assert_eq!(LIVE.load(SeqCst), 0);
}

/// A process is known by its generation, which is the same each time
/// it is asked for. A page of zeroes, as a child of a fork() has it,
/// gets the next generation: one above every generation before it, and
/// the same for threads that ask at the same time. An object is one of
/// the process with its generation, and of no other. Where a process
/// has no page, nothing tells it from another, and nothing is refused.
///
/// Under Miri the process has no page, so what a page does is shown on
/// one of the test's own, which nothing wipes but the test.
#[test]
fn generations() {
    static PAGE: AtomicUsize = AtomicUsize::new(0);
    const CHILDREN: usize = 3;
    const THREADS: usize = 8;

    let check = ForkCheck::with_page(&PAGE);
    let parent = check.generation().unwrap();
    assert_eq!(check.generation(), Some(parent));
    let mut last = parent;
    for _ in 0..CHILDREN {
        PAGE.store(0, atomic::Ordering::Release);
        let child = check.generation().unwrap();
        assert!(child > last);
        assert_eq!(check.generation(), Some(child));
        last = child;
    }
    PAGE.store(0, atomic::Ordering::Release);
    let agreed: Vec<Option<NonZeroUsize>> = std::thread::scope(|scope| {
        let asking: Vec<_> = (0..THREADS).map(|_| scope.spawn(|| check.generation())).collect();
        asking.into_iter().map(|thread| thread.join().unwrap()).collect()
    });
    assert!(agreed.iter().all(|generation| *generation == agreed[0]));
    assert!(agreed[0].unwrap() > last);
    assert_eq!(check.generation(), agreed[0]);

    // The object of a parent, in the parent and in its child.
    let (parent, child) = (Process::Known(parent), Process::Known(last));
    assert!(parent.is(parent));
    assert!(child.is(child));
    assert!(!parent.is(child));
    assert!(!child.is(parent));
    // Without a page there is no telling, and nothing is refused: not
    // an object of such a process, and not in such a process.
    assert!(Process::Untold.is(Process::Untold));
    assert!(Process::Untold.is(child));
    assert!(parent.is(Process::Untold));

    // The process that is running is itself, and where it has a page it
    // is no other.
    let running = Process::current();
    assert_eq!(Process::current(), running);
    assert!(running.is(running));
    running.check().unwrap();
    match Process::elsewhere() {
        Some(elsewhere) => {
            assert!(!elsewhere.is(running));
            assert_eq!(elsewhere.check().unwrap_err().errno, libc::ECHILD);
        }
        None => assert_eq!(running, Process::Untold),
    }
    if cfg!(miri) {
        assert_eq!(running, Process::Untold);
    }
}

/// The count of the generations stops at its end: the last generation
/// is handed out once, and a page that is wiped after that gets none,
/// however often it asks. A process without a generation is no process
/// of any object, also of none it made itself.
#[test]
fn spent_generations() {
    static PAGE: AtomicUsize = AtomicUsize::new(0);
    static NEXT: AtomicUsize = AtomicUsize::new(usize::MAX - 1);
    let last = ForkCheck::generation_of(&PAGE, &NEXT);
    assert_eq!(last, NonZeroUsize::new(usize::MAX - 1));
    assert_eq!(ForkCheck::generation_of(&PAGE, &NEXT), last);
    for _ in 0..2 {
        PAGE.store(0, atomic::Ordering::Release);
        assert_eq!(ForkCheck::generation_of(&PAGE, &NEXT), None);
        assert_eq!(PAGE.load(atomic::Ordering::Acquire), 0);
        assert_eq!(NEXT.load(atomic::Ordering::Acquire), usize::MAX);
    }

    let spent = Process::Spent;
    let known = Process::Known(last.unwrap());
    assert!(!spent.is(spent));
    assert!(!spent.is(known));
    assert!(!known.is(spent));
    assert!(!spent.is(Process::Untold));
    assert!(!Process::Untold.is(spent));
    assert_eq!(spent.check().unwrap_err().errno, libc::ECHILD);
}

/// An ErrorOut takes one error: it is written to once, by a call that
/// fails, and one that holds something keeps it, whatever it is. An object
/// that a caller passes no pointer for is dropped.
#[test]
fn error_pointers() {
    assert!(ErrorOut::NONE.is_clear());
    assert_eq!(ErrorOut::NONE.returned(Ok(())), 0);
    assert_eq!(ErrorOut::NONE.returned(Err(uapi16_error::ended())), -libc::ESTALE);
    let mut e: *mut uapi16_error = ptr::null_mut();
    // SAFETY: `e` is a local that nothing else uses while an ErrorOut has
    // it.
    let out = unsafe { ErrorOut::new(&mut e) };
    assert!(out.is_clear());
    assert_eq!(out.returned(Ok(())), 0);
    assert!(e.is_null());
    // SAFETY: as above.
    let out = unsafe { ErrorOut::new(&mut e) };
    assert_eq!(out.returned(Err(uapi16_error::ended())), -libc::ESTALE);
    let held = e;
    assert!(!held.is_null());
    // SAFETY: as above.
    let out = unsafe { ErrorOut::new(&mut e) };
    assert!(!out.is_clear());
    assert_eq!(out.returned(Err(uapi16_error::misuse())), -libc::EINVAL);
    assert_eq!(e, held);
    // SAFETY: `e` is the error returned() stored, which is freed once.
    unsafe {
        assert_eq!(uapi16_error_kind(e), uapi16_error_kind_t::UAPI16_ERROR_ENDED as u64);
        assert!(uapi16_error_field(e).is_null());
        assert_eq!(uapi16_error_manifest_problem(e), 0);
        // It is about no record, and says so without storing one.
        let mut record_number = 77u64;
        assert_eq!(uapi16_error_record_number(e, &mut record_number), -libc::ENODATA);
        assert_eq!(record_number, 77);
        assert!(uapi16_error_free(e).is_null());
    }
    // What is no error at all is kept as well, and not read through.
    let mut no_error = ptr::dangling_mut::<uapi16_error>();
    // SAFETY: `no_error` is a local that nothing else uses while an
    // ErrorOut has it.
    let out = unsafe { ErrorOut::new(&mut no_error) };
    assert!(!out.is_clear());
    assert_eq!(out.returned(Err(uapi16_error::misuse())), -libc::EINVAL);
    assert_eq!(no_error, ptr::dangling_mut());

    // A caller that passes no pointer for an object does not want it, and
    // the object is dropped. Miri finds one that is not.
    // SAFETY: NULL is a `ret` that nothing is written to.
    let unwanted = unsafe { uapi16_file_object::returned(Ok(object(c"unwanted")), ptr::null_mut(), ErrorOut::NONE) };
    assert_eq!(unwanted, 0);
}

/// The functions as C calls them, with pointers: an object is made,
/// changed, read and freed, NULL is no object, and a getter stores
/// nothing where it fails.
#[test]
fn through_pointers() {
    let mut o: *mut uapi16_file_object = ptr::null_mut();
    let mut e: *mut uapi16_error = ptr::null_mut();
    // SAFETY: the pointers are locals, the strings are literals, and
    // every object is used as the functions say: made once, freed once,
    // and not used after that.
    unsafe {
        assert_eq!(uapi16_file_object_new(c"a//b".as_ptr(), &mut o, &mut e), -libc::EINVAL);
        assert!(o.is_null());
        assert_eq!(
            uapi16_error_name_problem(e),
            uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY_COMPONENT as u64
        );
        // A `reterr_error` that holds an error takes no other.
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, &mut e), -libc::EINVAL);
        assert!(o.is_null());
        e = uapi16_error_free(e);
        assert_eq!(
            uapi16_file_object_new(c"a".as_ptr(), ptr::null_mut(), &mut e),
            -libc::EINVAL
        );
        e = uapi16_error_free(e);
        assert_eq!(
            uapi16_file_object_new(ptr::null(), &mut o, ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, &mut e), 0);
        assert!(!o.is_null() && e.is_null());

        let mut number = 77u32;
        assert_eq!(uapi16_file_object_uid(o, &mut number), -libc::ENODATA);
        assert_eq!(number, 77);
        assert_eq!(uapi16_file_object_set_uid(o, 1000), 0);
        assert_eq!(uapi16_file_object_uid(o, &mut number), 0);
        assert_eq!(number, 1000);
        assert_eq!(uapi16_file_object_uid(o, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_uid(ptr::null(), &mut number), -libc::EINVAL);
        assert_eq!(uapi16_file_object_set_uid(ptr::null_mut(), 1), -libc::EINVAL);
        // The NONE of a number takes its field away, and NULL that of
        // the serial number, of which every number is one.
        assert_eq!(uapi16_file_object_set_uid(o, UAPI16_ID_NONE), 0);
        assert_eq!(uapi16_file_object_uid(o, &mut number), -libc::ENODATA);
        assert_eq!(number, 1000);
        assert_eq!(uapi16_file_object_set_uid(o, 1000), 0);
        assert_eq!(uapi16_file_object_set_gid(o, UAPI16_ID_NONE - 1), 0);
        assert_eq!(got(uapi16_file_object_gid, o), Ok(UAPI16_ID_NONE - 1));
        assert_eq!(uapi16_file_object_set_gid(o, UAPI16_ID_NONE), 0);
        assert_eq!(got(uapi16_file_object_gid, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_mode(o, 0o640), 0);
        assert_eq!(got(uapi16_file_object_mode, o), Ok(0o640));
        assert_eq!(uapi16_file_object_set_mode(o, UAPI16_MODE_NONE - 1), -libc::EINVAL);
        assert_eq!(uapi16_file_object_set_mode(o, UAPI16_MODE_NONE), 0);
        assert_eq!(got(uapi16_file_object_mode, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_mtime_nsec(o, UAPI16_TIME_NONE - 1), 0);
        assert_eq!(got(uapi16_file_object_mtime_nsec, o), Ok(UAPI16_TIME_NONE - 1));
        assert_eq!(uapi16_file_object_set_mtime_nsec(o, UAPI16_TIME_NONE), 0);
        assert_eq!(got(uapi16_file_object_mtime_nsec, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_major(o, UAPI16_DEVICE_NONE - 1), 0);
        assert_eq!(uapi16_file_object_set_minor(o, 0), 0);
        assert_eq!(got(uapi16_file_object_major, o), Ok(UAPI16_DEVICE_NONE - 1));
        assert_eq!(uapi16_file_object_set_major(o, UAPI16_DEVICE_NONE), 0);
        assert_eq!(uapi16_file_object_set_minor(o, UAPI16_DEVICE_NONE), 0);
        assert_eq!(got(uapi16_file_object_major, o), Err(libc::ENODATA));
        assert_eq!(got(uapi16_file_object_minor, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_fat_serial(o, &u32::MAX), 0);
        assert_eq!(got(uapi16_file_object_fat_serial, o), Ok(u32::MAX));
        assert_eq!(uapi16_file_object_set_fat_serial(o, ptr::null()), 0);
        assert_eq!(got(uapi16_file_object_fat_serial, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_fat_serial(ptr::null_mut(), &1), -libc::EINVAL);

        let hash = uapi16_sha256_digest_t {
            bytes: [7; UAPI16_SHA256_SIZE],
        };
        let mut read = uapi16_sha256_digest_t {
            bytes: [0; UAPI16_SHA256_SIZE],
        };
        assert_eq!(uapi16_file_object_sha256(o, &mut read), -libc::ENODATA);
        assert_eq!(uapi16_file_object_set_sha256(o, &hash), 0);
        assert_eq!(uapi16_file_object_sha256(o, &mut read), 0);
        assert_eq!(read.bytes, hash.bytes);
        // NULL takes the hash away.
        assert_eq!(uapi16_file_object_set_sha256(o, ptr::null()), 0);
        assert_eq!(uapi16_file_object_sha256(o, &mut read), -libc::ENODATA);
        assert_eq!(uapi16_file_object_set_sha256(o, &hash), 0);

        assert_eq!(got(uapi16_file_object_read_only, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_read_only(o, 5), -libc::EINVAL);
        assert_eq!(uapi16_file_object_set_read_only(o, 2), 0);
        assert_eq!(got(uapi16_file_object_read_only, o), Ok(2));
        assert_eq!(uapi16_file_object_set_read_only(o, 0), 0);
        assert_eq!(got(uapi16_file_object_read_only, o), Err(libc::ENODATA));
        assert_eq!(got(uapi16_file_object_read_only, ptr::null()), Err(libc::EINVAL));
        assert_eq!(uapi16_file_object_read_only(o, ptr::null_mut()), -libc::EINVAL);
        let mut token = 77u64;
        assert_eq!(uapi16_file_object_inode_token(o, &mut token), -libc::ENODATA);
        assert_eq!(token, 77);
        assert_eq!(uapi16_file_object_set_inode_token(o, 9), 0);
        assert_eq!(uapi16_file_object_inode_token(o, &mut token), 0);
        assert_eq!(token, 9);
        assert_eq!(uapi16_file_object_set_inode_token(o, UAPI16_INODE_TOKEN_NONE), 0);
        assert_eq!(uapi16_file_object_inode_token(o, &mut token), -libc::ENODATA);

        assert_eq!(uapi16_file_object_add_user_xattr(o, c"k".as_ptr(), ptr::null(), 0), 0);
        assert_eq!(
            uapi16_file_object_add_user_xattr(o, c"k".as_ptr(), ptr::null(), 1),
            -libc::EINVAL
        );
        let mut xattr = uapi16_xattr_t {
            name: ptr::null(),
            value: ptr::null(),
            size: 9,
        };
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut xattr), 0);
        assert_eq!((CStr::from_ptr(xattr.name), xattr.size), (c"k", 0));
        assert_eq!(uapi16_file_object_user_xattr(o, 0, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_user_xattr(o, 1, &mut xattr), -libc::EINVAL);
        // A list takes the place of what the object listed. A name that
        // comes twice and a count that nothing in memory has fail, and
        // change nothing. NULL takes the list away, whatever the count
        // is, and a pointer with the count 0 lists none.
        let list = [attribute(c"b", b"2"), attribute(c"a", b"1")];
        assert_eq!(uapi16_file_object_set_user_xattrs(o, list.as_ptr(), 2), 0);
        assert_eq!(got(uapi16_file_object_user_xattrs, o), Ok(2));
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut xattr), 0);
        assert_eq!((CStr::from_ptr(xattr.name), xattr.size), (c"a", 1));
        let twice = [attribute(c"c", b"1"), attribute(c"c", b"2")];
        assert_eq!(uapi16_file_object_set_user_xattrs(o, twice.as_ptr(), 2), -libc::EINVAL);
        assert_eq!(
            uapi16_file_object_set_user_xattrs(o, list.as_ptr(), usize::MAX),
            -libc::EINVAL
        );
        assert_eq!(got(uapi16_file_object_user_xattrs, o), Ok(2));
        assert_eq!(uapi16_file_object_set_user_xattrs(o, twice.as_ptr(), 1), 0);
        assert_eq!(got(uapi16_file_object_user_xattrs, o), Ok(1));
        assert_eq!(uapi16_file_object_set_user_xattrs(o, list.as_ptr(), 0), 0);
        assert_eq!(got(uapi16_file_object_user_xattrs, o), Ok(0));
        assert_eq!(uapi16_file_object_set_user_xattrs(o, ptr::null(), 2), 0);
        assert_eq!(got(uapi16_file_object_user_xattrs, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut xattr), -libc::EINVAL);
        assert_eq!(
            uapi16_file_object_set_user_xattrs(ptr::null_mut(), list.as_ptr(), 2),
            -libc::EINVAL
        );
        let k = [attribute(c"k", b"")];
        assert_eq!(uapi16_file_object_set_user_xattrs(o, k.as_ptr(), 1), 0);

        let (mut literal, mut literal_size) = (ptr::null(), 9usize);
        assert_eq!(
            uapi16_file_object_symlink_target(o, &mut literal, &mut literal_size),
            -libc::ENODATA
        );
        assert_eq!((literal, literal_size), (ptr::null(), 9));
        // Only a symbolic link takes a target.
        let to = c"to".as_ptr().cast();
        assert_eq!(got(uapi16_file_object_type, o), Ok(libc::S_IFREG));
        assert_eq!(uapi16_file_object_set_symlink_target(o, to, 2), -libc::EINVAL);
        assert_eq!(got_bytes(uapi16_file_object_symlink_target, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_type(o, libc::S_IFLNK), 0);
        assert_eq!(uapi16_file_object_set_symlink_target(o, to, 2), 0);
        assert_eq!(got_bytes(uapi16_file_object_symlink_target, o), Ok(b"to".to_vec()));
        // NULL takes it away, whatever the size is.
        assert_eq!(uapi16_file_object_set_symlink_target(o, ptr::null(), 2), 0);
        assert_eq!(got_bytes(uapi16_file_object_symlink_target, o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_symlink_target(o, to, 2), 0);
        assert_eq!(
            uapi16_file_object_set_symlink_target(ptr::null_mut(), to, 2),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_symlink_target(o, &mut literal, ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_symlink_target(o, ptr::null_mut(), &mut literal_size),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_symlink_target(ptr::null(), &mut literal, &mut literal_size),
            -libc::EINVAL
        );
        assert_eq!((literal, literal_size), (ptr::null(), 9));
        assert_eq!(got(uapi16_file_object_type, o), Ok(libc::S_IFLNK));
        assert_eq!(got(uapi16_file_object_type, ptr::null()), Err(libc::EINVAL));
        assert_eq!(uapi16_file_object_inode_token(ptr::null(), &mut token), -libc::EINVAL);
        assert_eq!(got(uapi16_file_object_name, ptr::null()), Err(libc::EINVAL));
        assert_eq!(uapi16_file_object_name(o, ptr::null_mut()), -libc::EINVAL);

        assert!(uapi16_file_object_free(o).is_null());

        // The header fields of a contents object: a list takes the place
        // of those it has, in its order. A field that
        // uapi16_contents_object_add_http_header() refuses, here the
        // third of four, a name that comes twice, whatever its case, and
        // a count that nothing in memory has fail, and change nothing,
        // so what was handed out stays. NULL takes the fields away,
        // whatever the count is, and so does a pointer with the count 0.
        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        let mut field = uapi16_http_header_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        let list = [http_header(c"X-B", c"2"), http_header(c"X-A", c"1")];
        assert_eq!(uapi16_contents_object_set_http_headers(c, list.as_ptr(), 2), 0);
        assert_eq!(got(uapi16_contents_object_http_headers, c), Ok(2));
        assert_eq!(uapi16_contents_object_http_header(c, 0, &mut field), 0);
        assert_eq!(
            (CStr::from_ptr(field.name), CStr::from_ptr(field.value)),
            (c"X-B", c"2")
        );
        let no_value = uapi16_http_header_t {
            value: ptr::null(),
            ..http_header(c"C", c"3")
        };
        let third = [
            http_header(c"A", c"1"),
            http_header(c"B", c"2"),
            no_value,
            http_header(c"D", c"4"),
        ];
        assert_eq!(
            uapi16_contents_object_set_http_headers(c, third.as_ptr(), 4),
            -libc::EINVAL
        );
        let twice = [http_header(c"Accept", c"*/*"), http_header(c"ACCEPT", c"*/*")];
        assert_eq!(
            uapi16_contents_object_set_http_headers(c, twice.as_ptr(), 2),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_contents_object_set_http_headers(c, list.as_ptr(), usize::MAX),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_contents_object_set_http_headers(ptr::null_mut(), list.as_ptr(), 2),
            -libc::EINVAL
        );
        assert_eq!(got(uapi16_contents_object_http_headers, c), Ok(2));
        assert_eq!(
            (CStr::from_ptr(field.name), CStr::from_ptr(field.value)),
            (c"X-B", c"2")
        );
        assert_eq!(uapi16_contents_object_set_http_headers(c, twice.as_ptr(), 1), 0);
        assert_eq!(got(uapi16_contents_object_http_headers, c), Ok(1));
        assert_eq!(uapi16_contents_object_set_http_headers(c, ptr::null(), 2), 0);
        assert_eq!(got(uapi16_contents_object_http_headers, c), Ok(0));
        assert_eq!(uapi16_contents_object_http_header(c, 0, &mut field), -libc::EINVAL);
        assert_eq!(uapi16_contents_object_set_http_headers(c, list.as_ptr(), 2), 0);
        assert_eq!(uapi16_contents_object_set_http_headers(c, list.as_ptr(), 0), 0);
        assert_eq!(got(uapi16_contents_object_http_headers, c), Ok(0));
        assert!(uapi16_contents_object_free(c).is_null());

        assert_eq!(uapi16_sha256_context_new(ptr::null_mut()), -libc::EINVAL);
        let mut sha256: *mut uapi16_sha256_context = ptr::null_mut();
        assert_eq!(uapi16_sha256_context_new(&mut sha256), 0);
        assert_eq!(uapi16_sha256_context_update(sha256, c"hello".as_ptr().cast(), 5), 0);
        assert_eq!(uapi16_sha256_context_finish(sha256, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_sha256_context_finish(sha256, &mut read), 0);
        assert_eq!(read.bytes, *Sha256::digest(b"hello").as_bytes());
        read.bytes = [0; UAPI16_SHA256_SIZE];
        assert_eq!(uapi16_sha256_context_finish(sha256, &mut read), 0);
        assert_eq!(read.bytes, *Sha256::digest(b"hello").as_bytes());
        assert_eq!(
            uapi16_sha256_context_update(sha256, c"x".as_ptr().cast(), 1),
            -libc::ESTALE
        );
        assert!(uapi16_sha256_context_free(sha256).is_null());

        let mut signature: *mut uapi16_signature_object = ptr::null_mut();
        assert_eq!(uapi16_signature_object_new(ptr::null(), &mut signature), -libc::EINVAL);
        assert_eq!(
            uapi16_signature_object_new(c"openpgp".as_ptr(), ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(uapi16_signature_object_new(c"openpgp".as_ptr(), &mut signature), 0);
        assert_eq!(
            CStr::from_ptr(got(uapi16_signature_object_mechanism, signature).unwrap()),
            c"openpgp"
        );
        assert_eq!(got_bytes(uapi16_signature_object_key, signature), Err(libc::ENODATA));
        assert_eq!(uapi16_signature_object_set_key(signature, c"id".as_ptr().cast(), 2), 0);
        assert_eq!(got_bytes(uapi16_signature_object_key, signature), Ok(b"id".to_vec()));
        assert_eq!(uapi16_signature_object_set_key(signature, ptr::null(), 2), 0);
        assert_eq!(got_bytes(uapi16_signature_object_key, signature), Err(libc::ENODATA));
        assert_eq!(got_bytes(uapi16_signature_object_data, signature), Err(libc::ENODATA));
        assert_eq!(uapi16_signature_object_set_data(signature, c"".as_ptr().cast(), 0), 0);
        // Bytes that are there and empty are not NULL.
        let (mut data, mut data_size) = (ptr::null(), 9usize);
        assert_eq!(uapi16_signature_object_data(signature, &mut data, &mut data_size), 0);
        assert!(!data.is_null() && data_size == 0);
        assert_eq!(got(uapi16_signature_object_mechanism, ptr::null()), Err(libc::EINVAL));
        assert!(uapi16_signature_object_free(signature).is_null());

        assert_eq!(uapi16_name_compare(c"a/x".as_ptr(), c"a-b".as_ptr()), -1);
        assert_eq!(uapi16_name_compare(c"a-b".as_ptr(), c"a/x".as_ptr()), 1);
        assert_eq!(uapi16_name_compare(ptr::null(), c"".as_ptr()), 0);
        assert_eq!(uapi16_name_compare(ptr::null(), c"a".as_ptr()), -1);
        // What is not UTF-8 is replaced before two strings are compared,
        // so two different ones can be the same.
        assert_eq!(uapi16_name_compare(c"a\xffb".as_ptr(), c"a\xfeb".as_ptr()), 0);
        assert_eq!(uapi16_name_compare(c"\xff".as_ptr(), c"\u{fffd}".as_ptr()), 0);
        assert_eq!(uapi16_name_compare(c"\xff".as_ptr(), c"a".as_ptr()), 1);
        let user_xattr = uapi16_feature_t::UAPI16_FEATURE_USER_XATTR as FeatureNumber;
        let no_feature = uapi16_feature_t::ALL.len() as FeatureNumber + 1;
        assert_eq!(uapi16_feature_from_name(c"user-xattr".as_ptr()), user_xattr);
        assert_eq!(uapi16_feature_from_name(c"none".as_ptr()), 0);
        assert_eq!(uapi16_feature_from_name(ptr::null()), 0);
        assert_eq!(CStr::from_ptr(uapi16_feature_name(user_xattr)), c"user-xattr");
        assert!(uapi16_feature_name(0).is_null());
        assert!(uapi16_feature_name(no_feature).is_null());
    }
}

/// The features of options and of a root as C sets them: as a list of
/// the caller, which is read as far as it is long and no further, and
/// one at a time. Each list here is as long as it says, so Miri finds a
/// call that reads past one.
#[test]
fn features_through_pointers() {
    let mode = uapi16_feature_t::UAPI16_FEATURE_MODE as FeatureNumber;
    let mtime = uapi16_feature_t::UAPI16_FEATURE_MTIME as FeatureNumber;
    let later = uapi16_feature_t::ALL.len() as FeatureNumber + 1;
    let every: Box<[FeatureNumber]> = numbers_of(Features::ALL).into();
    let twice: Box<[FeatureNumber]> = Box::new([mtime, mode, mtime]);
    let refused: Box<[FeatureNumber]> = Box::new([mode, later]);
    let not_valid: Box<[FeatureNumber]> = Box::new([mode, later, 0]);
    // SAFETY: the pointers are locals, every list is as long as it says,
    // and every object is used as the functions say: made once, freed
    // once, and not used after that.
    unsafe {
        let mut options: *mut uapi16_manifest_options = ptr::null_mut();
        assert_eq!(uapi16_manifest_options_new(&mut options), 0);
        assert_eq!((*options).features(), Features::DEFAULT);
        assert_eq!(
            uapi16_manifest_options_set_features(options, every.as_ptr(), every.len()),
            0
        );
        assert_eq!((*options).features(), Features::ALL);
        assert_eq!(
            uapi16_manifest_options_set_features(options, twice.as_ptr(), twice.len()),
            0
        );
        assert_eq!((*options).features(), Features::MODE | Features::MTIME);
        // A list that is refused changes nothing, whatever it has
        // first.
        let set = uapi16_manifest_options_set_features(options, refused.as_ptr(), refused.len());
        assert_eq!(set, -libc::EOPNOTSUPP);
        let set = uapi16_manifest_options_set_features(options, not_valid.as_ptr(), not_valid.len());
        assert_eq!(set, -libc::EINVAL);
        assert_eq!((*options).features(), Features::MODE | Features::MTIME);
        // As many as fit in memory are read no further than the end of
        // the list, where the one that is refused fails the call first.
        let set = uapi16_manifest_options_set_features(options, refused.as_ptr(), 1);
        assert_eq!(set, 0);
        assert_eq!((*options).features(), Features::MODE);
        let set = uapi16_manifest_options_set_features(options, refused.as_ptr(), usize::MAX);
        assert_eq!(set, -libc::EINVAL);
        assert_eq!(uapi16_manifest_options_set_features(options, ptr::null(), 2), 0);
        assert_eq!((*options).features(), Features::NONE);
        assert_eq!(uapi16_manifest_options_add_feature(options, mtime), 0);
        assert_eq!(uapi16_manifest_options_add_feature(options, later), -libc::EOPNOTSUPP);
        assert_eq!(uapi16_manifest_options_remove_feature(options, later), 0);
        assert_eq!(uapi16_manifest_options_remove_feature(options, 0), -libc::EINVAL);
        assert_eq!((*options).features(), Features::MTIME);
        assert_eq!(uapi16_manifest_options_remove_feature(options, mtime), 0);
        assert_eq!((*options).features(), Features::NONE);
        // Which files the manifest lists, and not a value of a later
        // library.
        for (complete, _) in uapi16_complete_t::ALL {
            assert_eq!(
                uapi16_manifest_options_set_complete(options, complete as CompleteNumber),
                0
            );
        }
        assert_eq!(uapi16_manifest_options_set_complete(options, 3), -libc::EOPNOTSUPP);
        assert_eq!(uapi16_manifest_options_set_complete(ptr::null_mut(), 0), -libc::EINVAL);
        assert!(uapi16_manifest_options_free(options).is_null());

        let mut root: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut root, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_features(root, every.as_ptr(), every.len()), 0);
        assert_eq!((*root).recorded_features(), Features::ALL);
        let set = uapi16_file_object_set_features(root, refused.as_ptr(), refused.len());
        assert_eq!(set, -libc::EOPNOTSUPP);
        let set = uapi16_file_object_set_features(root, not_valid.as_ptr(), not_valid.len());
        assert_eq!(set, -libc::EINVAL);
        assert_eq!((*root).recorded_features(), Features::ALL);
        assert_eq!(uapi16_file_object_set_features(root, twice.as_ptr(), 0), 0);
        assert_eq!((*root).features, Some(Features::NONE));
        assert_eq!(uapi16_file_object_add_feature(root, mode), 0);
        assert_eq!(uapi16_file_object_add_feature(root, mode), 0);
        assert_eq!((*root).features, Some(Features::MODE));
        assert_eq!(uapi16_file_object_add_feature(root, later), -libc::EOPNOTSUPP);
        assert_eq!(uapi16_file_object_remove_feature(root, later), 0);
        assert_eq!(uapi16_file_object_remove_feature(root, mode), 0);
        assert_eq!((*root).features, Some(Features::NONE));
        assert_eq!(
            uapi16_file_object_set_features(ptr::null_mut(), every.as_ptr(), 1),
            -libc::EINVAL
        );
        assert_eq!(uapi16_file_object_add_feature(ptr::null_mut(), mode), -libc::EINVAL);
        assert_eq!(uapi16_file_object_remove_feature(ptr::null_mut(), mode), -libc::EINVAL);
        // Asked for one at a time, which is false for a number that is
        // no feature of this library.
        assert!(!uapi16_file_object_has_feature(root, mode));
        assert_eq!(uapi16_file_object_set_features(root, twice.as_ptr(), twice.len()), 0);
        assert!(uapi16_file_object_has_feature(root, mode) && uapi16_file_object_has_feature(root, mtime));
        assert!(!uapi16_file_object_has_feature(root, later) && !uapi16_file_object_has_feature(root, 0));
        assert!(uapi16_file_object_free(root).is_null());

        // An object keeps the fields of a list, which is read as far as
        // it is long, and changes nothing where the list is refused.
        let mut file: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"file".as_ptr(), &mut file, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_mode(file, 0o644), 0);
        assert_eq!(uapi16_file_object_set_mtime_nsec(file, 1), 0);
        assert_eq!(uapi16_file_object_set_size(file, 1), 0);
        let stated = |o| {
            (0..=later)
                .filter(|&f| uapi16_file_object_has_stated_feature(o, f))
                .collect::<Vec<_>>()
        };
        let size = uapi16_feature_t::UAPI16_FEATURE_SIZE as FeatureNumber;
        assert_eq!(stated(file), [mode, size, mtime]);
        let set = uapi16_file_object_retain_features(file, not_valid.as_ptr(), not_valid.len());
        assert_eq!(set, -libc::EINVAL);
        let set = uapi16_file_object_retain_features(file, every.as_ptr(), usize::MAX);
        assert_eq!(set, -libc::EINVAL);
        assert_eq!(stated(file), [mode, size, mtime]);
        assert_eq!(uapi16_file_object_retain_features(file, every.as_ptr(), every.len()), 0);
        assert_eq!(stated(file), [mode, size, mtime]);
        assert_eq!(uapi16_file_object_retain_features(file, twice.as_ptr(), twice.len()), 0);
        assert_eq!(stated(file), [mode, mtime]);
        // A feature of a later library is one the object has no fields
        // of, so the list keeps what it keeps without it.
        let set = uapi16_file_object_retain_features(file, refused.as_ptr(), refused.len());
        assert_eq!(set, 0);
        assert_eq!(stated(file), [mode]);
        assert_eq!(uapi16_file_object_retain_features(file, refused.as_ptr(), 1), 0);
        assert_eq!(stated(file), [mode]);
        assert_eq!(uapi16_file_object_retain_features(file, ptr::null(), 1), 0);
        assert!(stated(file).is_empty());
        assert!(!uapi16_file_object_has_stated_feature(ptr::null(), mode));
        assert!(uapi16_file_object_free(file).is_null());
    }
}

/// Two threads read one file object that nothing changes, and the contents
/// object it lends, at once, as the rules of the caller allow: both get the
/// same one, and the same strings of it, those of the extension fields
/// among them, whichever asks first. Miri runs
/// this as well, which holds the first asks that race to that.
#[test]
fn threads_read_lent_contents_objects() {
    let mut contents: *mut uapi16_contents_object = ptr::null_mut();
    let mut file: *mut uapi16_file_object = ptr::null_mut();
    // SAFETY: what the calls store into are locals, the strings are
    // strings, and the objects are those the calls made.
    unsafe {
        assert_eq!(uapi16_contents_object_new(&mut contents), 0);
        assert_eq!(
            uapi16_contents_object_set_url(contents, c"https://example.com/f".as_ptr()),
            0
        );
        let added = uapi16_contents_object_add_http_header(contents, c"Accept".as_ptr(), c"*/*".as_ptr());
        assert_eq!(added, 0);
        let added = uapi16_contents_object_add_extension(contents, c"xC".as_ptr(), c"[1]".as_ptr(), ptr::null_mut());
        assert_eq!(added, 0);
        assert_eq!(uapi16_file_object_new(c"f".as_ptr(), &mut file, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_add_contents_object(file, &mut contents), 0);
        assert_eq!(
            uapi16_file_object_add_extension(file, c"xF".as_ptr(), c"2".as_ptr(), ptr::null_mut()),
            0
        );
    }
    // SAFETY: the file object stays until it is freed below, and nothing
    // changes it before that.
    let object = unsafe { &*file };
    let read = || {
        let mut lent: *const uapi16_contents_object = ptr::null();
        let mut url: *const c_char = ptr::null();
        let mut header = uapi16_http_header_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        let mut field = uapi16_extension_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        let (mut value, mut own_value): (*const c_char, *const c_char) = (ptr::null(), ptr::null());
        // SAFETY: nothing changes the file object while the threads read
        // it, and what the calls store into are locals. The contents
        // object is one the file object lends, which lives as long as
        // nothing changes the file object, and so do its strings.
        unsafe {
            assert_eq!(uapi16_file_object_contents_object(object, 0, &mut lent), 0);
            assert_eq!(uapi16_contents_object_url(lent, &mut url), 0);
            assert_eq!(uapi16_contents_object_http_header(lent, 0, &mut header), 0);
            assert_eq!(
                uapi16_contents_object_extension_value(lent, c"xC".as_ptr(), &mut value),
                0
            );
            assert_eq!(uapi16_contents_object_extension(lent, 0, &mut field), 0);
            assert_eq!(
                uapi16_file_object_extension_value(object, c"xF".as_ptr(), &mut own_value),
                0
            );
            assert_eq!(CStr::from_ptr(url), c"https://example.com/f");
            assert_eq!(CStr::from_ptr(header.value), c"*/*");
            assert_eq!((CStr::from_ptr(field.name), CStr::from_ptr(value)), (c"xC", c"[1]"));
            assert_eq!((field.value, CStr::from_ptr(own_value)), (value, c"2"));
        }
        [
            lent.addr(),
            url.addr(),
            header.name.addr(),
            header.value.addr(),
            field.name.addr(),
            value.addr(),
            own_value.addr(),
        ]
    };
    let read: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..2).map(|_| scope.spawn(read)).collect();
        threads.into_iter().map(|thread| thread.join().unwrap()).collect()
    });
    assert_eq!(read[0], read[1]);
    // SAFETY: the file object is one the call made, and the threads are
    // done with it.
    assert!(unsafe { uapi16_file_object_free(file) }.is_null());
}

/// A file object lends its contents objects, each from one place, which
/// stays as long as the contents objects do: a call that changes another
/// field, and one that fails, leave it where it is. A call that changes
/// them, and a reader that fills the object again, free what was lent, as
/// the file object frees it with itself. The strings a lent contents
/// object hands out are its own. This test needs no file system, so it
/// runs under Miri as well, which holds every read of a lent object to
/// that, and finds one that is freed twice or never.
#[test]
fn lent_contents_objects() {
    use uapi16_read_t::*;
    let manifest = crate::testing::manifest(&[
        r#"{"name":"a","contents":[{"literal":"aGk="}]}"#,
        r#"{"name":"b","contents":[{"literal":"aG8="}]}"#,
    ]);
    // SAFETY: the pointers are locals, the strings are literals, every
    // object is made once and freed once by whoever has it then, and a
    // contents object that a file object lends is read only until a call
    // changes the contents objects of the file object or frees it. The
    // bytes of the manifest are there until the reader is freed.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_literal(c, c"hello".as_ptr().cast(), 5), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        let url = c"https://example.com/a";
        assert_eq!(uapi16_contents_object_set_url(c, url.as_ptr()), 0);
        assert_eq!(
            uapi16_contents_object_add_http_header(c, c"Accept".as_ptr(), c"*/*".as_ptr()),
            0
        );
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        let lend = |o: *const uapi16_file_object, index| {
            let mut lent: *const uapi16_contents_object = ptr::null();
            match uapi16_file_object_contents_object(o, index, &mut lent) {
                0 => Ok(lent),
                r => Err(-r),
            }
        };
        let literal = |lent| got_bytes(uapi16_contents_object_literal, lent).unwrap();
        let first = lend(o, 0).unwrap();
        let second = lend(o, 1).unwrap();
        assert_eq!(literal(first), b"hello");
        let lent_url = got(uapi16_contents_object_url, second).unwrap();
        assert_eq!(CStr::from_ptr(lent_url), url);
        let mut header = uapi16_http_header_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        assert_eq!(uapi16_contents_object_http_header(second, 0, &mut header), 0);
        assert_eq!(CStr::from_ptr(header.name), c"Accept");
        // Asked again, each comes from where it was. A call that changes
        // another field, and calls that fail, leave both there, and so the
        // strings they handed out.
        assert_eq!(lend(o, 0), Ok(first));
        assert_eq!(uapi16_file_object_set_mode(o, 0o644), 0);
        assert_eq!(uapi16_file_object_set_name(o, c"b".as_ptr(), ptr::null_mut()), 0);
        let mut none: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut none), -libc::EINVAL);
        let mut twice = [ptr::null_mut(); 2];
        assert_eq!(uapi16_contents_object_new(&mut twice[0]), 0);
        twice[1] = twice[0];
        assert_eq!(uapi16_file_object_set_contents(o, twice.as_mut_ptr(), 2), -libc::EINVAL);
        assert!(uapi16_contents_object_free(twice[0]).is_null());
        assert_eq!(lend(o, 2), Err(libc::EINVAL));
        assert_eq!((lend(o, 0), lend(o, 1)), (Ok(first), Ok(second)));
        assert_eq!(literal(first), b"hello");
        assert_eq!(CStr::from_ptr(lent_url), url);
        assert_eq!(CStr::from_ptr(header.name), c"Accept");
        // A call that sets the type frees them, as a type with data can
        // fill in what follows from them, and the next ask lends them
        // anew.
        assert_eq!(uapi16_file_object_set_type(o, libc::S_IFREG), 0);
        assert_eq!(literal(lend(o, 0).unwrap()), b"hello");
        // So do an add and a list.
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_literal(c, c"world".as_ptr().cast(), 5), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(literal(lend(o, 2).unwrap()), b"world");
        let mut list = [ptr::null_mut()];
        assert_eq!(uapi16_contents_object_new(&mut list[0]), 0);
        assert_eq!(uapi16_contents_object_set_literal(list[0], c"x".as_ptr().cast(), 1), 0);
        assert_eq!(uapi16_file_object_set_contents(o, list.as_mut_ptr(), 1), 0);
        assert_eq!(literal(lend(o, 0).unwrap()), b"x");
        assert_eq!(lend(o, 1), Err(libc::EINVAL));
        // So does the target of a symbolic link, set and taken away by a
        // call that keeps no feature.
        assert_eq!(uapi16_file_object_set_type(o, libc::S_IFLNK), 0);
        assert_eq!(uapi16_file_object_set_symlink_target(o, c"to".as_ptr().cast(), 2), 0);
        assert_eq!(literal(lend(o, 0).unwrap()), b"to");
        assert_eq!(uapi16_file_object_retain_features(o, ptr::null(), 0), 0);
        assert_eq!(lend(o, 0), Err(libc::EINVAL));
        assert_eq!(uapi16_file_object_set_symlink_target(o, c"to".as_ptr().cast(), 2), 0);
        lend(o, 0).unwrap();
        assert!(uapi16_file_object_free(o).is_null());

        // A string that a lent contents object handed out can go to a call
        // that frees the lent object, which copies it first: here the
        // value of a header field, as the target of a symbolic link.
        assert_eq!(uapi16_file_object_new(c"l".as_ptr(), &mut o, ptr::null_mut()), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_url(c, url.as_ptr()), 0);
        let (authorization, bearer) = (c"Authorization", c"Bearer t");
        assert_eq!(
            uapi16_contents_object_add_http_header(c, authorization.as_ptr(), bearer.as_ptr()),
            0
        );
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(uapi16_file_object_set_type(o, libc::S_IFLNK), 0);
        assert_eq!(
            uapi16_contents_object_http_header(lend(o, 0).unwrap(), 0, &mut header),
            0
        );
        let length = CStr::from_ptr(header.value).count_bytes();
        assert_eq!(uapi16_file_object_set_symlink_target(o, header.value.cast(), length), 0);
        assert_eq!(literal(lend(o, 0).unwrap()), b"Bearer t");
        assert!(uapi16_file_object_free(o).is_null());

        // A reader that fills the object again frees what it lent, and the
        // object lends what it was filled with.
        let mut reader = ptr::null_mut();
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        let mut object = ptr::null_mut();
        let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        assert_eq!(read, UAPI16_READ_ROOT as c_int);
        for expected in [b"hi", b"ho"] {
            let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
            assert_eq!(read, UAPI16_READ_FILE as c_int);
            assert_eq!(literal(lend(object, 0).unwrap()), expected);
        }
        assert!(uapi16_file_object_free(object).is_null());
        assert!(uapi16_reader_free(reader).is_null());
    }
}

/// Contents objects that a caller hands over, as C hands them over, one
/// at a time and in a list: the file object takes them and leaves NULL
/// where they were, where the call succeeds, and leaves all of them
/// alone where it fails. Miri finds an object that is freed twice or
/// never.
#[test]
fn handed_over() {
    // SAFETY: the pointers are locals, the strings are literals, and
    // every object is used as the functions say: made once, freed once
    // by whoever has it then, and not used after that.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_literal(c, c"hi".as_ptr().cast(), 2), 0);
        // A call that is not valid takes nothing.
        assert_eq!(
            uapi16_file_object_add_contents_object(ptr::null_mut(), &mut c),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_add_contents_object(o, ptr::null_mut()),
            -libc::EINVAL
        );
        let mut none: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut none), -libc::EINVAL);
        assert!(!c.is_null());
        assert_eq!(got_bytes(uapi16_contents_object_literal, c), Ok(b"hi".to_vec()));
        // One that is takes it.
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert!(c.is_null());
        assert_eq!(got(uapi16_file_object_contents, o), Ok(1));
        let mut lent: *const uapi16_contents_object = ptr::null();
        assert_eq!(uapi16_file_object_contents_object(o, 0, &mut lent), 0);
        assert_eq!(got_bytes(uapi16_contents_object_literal, lent), Ok(b"hi".to_vec()));
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(got(uapi16_file_object_contents, o), Ok(2));

        // A list takes the place of all of them, in its order, and leaves
        // NULL in every pointer of it. One that is not valid takes nothing
        // and changes nothing: one with a NULL pointer or with an object in
        // two pointers, here the second of three, one of a count that
        // nothing in memory has, and one for no object.
        let mut list: [*mut uapi16_contents_object; 3] = [ptr::null_mut(); 3];
        for (pointer, literal) in list.iter_mut().zip([c"1", c"2", c"3"]) {
            assert_eq!(uapi16_contents_object_new(pointer), 0);
            assert_eq!(
                uapi16_contents_object_set_literal(*pointer, literal.as_ptr().cast(), 1),
                0
            );
        }
        let [first, second, third] = list;
        let mut no_second = [first, ptr::null_mut(), third];
        assert_eq!(
            uapi16_file_object_set_contents(o, no_second.as_mut_ptr(), 3),
            -libc::EINVAL
        );
        let mut twice = [first, first, third];
        assert_eq!(uapi16_file_object_set_contents(o, twice.as_mut_ptr(), 3), -libc::EINVAL);
        assert_eq!(
            uapi16_file_object_set_contents(o, list.as_mut_ptr(), usize::MAX),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_set_contents(ptr::null_mut(), list.as_mut_ptr(), 3),
            -libc::EINVAL
        );
        assert_eq!(no_second, [first, ptr::null_mut(), third]);
        assert_eq!(twice, [first, first, third]);
        assert_eq!(list, [first, second, third]);
        assert_eq!(got(uapi16_file_object_contents, o), Ok(2));
        assert_eq!(uapi16_file_object_set_contents(o, list.as_mut_ptr(), 3), 0);
        assert_eq!(list, [ptr::null_mut(); 3]);
        assert_eq!(got(uapi16_file_object_contents, o), Ok(3));
        // So a call that comes again with the same pointers takes nothing.
        assert_eq!(uapi16_file_object_set_contents(o, list.as_mut_ptr(), 3), -libc::EINVAL);
        assert_eq!(got(uapi16_file_object_contents, o), Ok(3));
        for (index, literal) in [b"1", b"2", b"3"].into_iter().enumerate() {
            assert_eq!(uapi16_file_object_contents_object(o, index, &mut lent), 0);
            assert_eq!(got_bytes(uapi16_contents_object_literal, lent), Ok(literal.to_vec()));
        }
        // NULL takes all of them away, whatever the count is, and so does
        // the count 0, for which the pointers are not read.
        assert_eq!(uapi16_file_object_set_contents(o, ptr::null_mut(), 3), 0);
        assert_eq!(got(uapi16_file_object_contents, o), Ok(0));
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(uapi16_file_object_set_contents(o, NonNull::dangling().as_ptr(), 0), 0);
        assert_eq!(got(uapi16_file_object_contents, o), Ok(0));
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert!(uapi16_file_object_free(o).is_null());
    }
}

/// The sources of a file object as C reads them: into a struct of any
/// size from the first one on, which is filled as far as it goes and
/// cleared after that, with a cursor, and with the header fields of a
/// URL. Miri holds the calls to the size of the struct of the caller.
#[test]
fn sources_through_pointers() {
    use uapi16_source_has_t as Has;
    /// The size of the struct of this library.
    const SIZE: usize = size_of::<uapi16_source_t>();
    /// Room for a struct of a caller that is larger than that of the
    /// library, aligned for one.
    #[repr(C)]
    struct Larger {
        source: MaybeUninit<uapi16_source_t>,
        more: [u8; 24],
    }
    let accept = |bits: &[uapi16_accept_flag_t]| bits.iter().fold(0, |all, bit| all | *bit as u64);
    let file = uapi16_accept_flag_t::UAPI16_ACCEPT_FILE;
    let url = uapi16_accept_flag_t::UAPI16_ACCEPT_URL;
    let literal = uapi16_accept_flag_t::UAPI16_ACCEPT_LITERAL;
    let kinds = accept(&[file, url, literal]);
    let hash = uapi16_sha256_digest_t {
        bytes: *Sha256::digest(b"hello").as_bytes(),
    };
    // SAFETY: the pointers are locals, the strings are literals, and
    // every object is used as the functions say: made once, freed once
    // by whoever has it then, and not used after that. What an object
    // hands out is read while the object is as it was.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"x".as_ptr(), &mut o, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_size(o, 5), 0);
        assert_eq!(uapi16_file_object_set_sha256(o, &hash), 0);
        let mut source = MaybeUninit::<uapi16_source_t>::uninit();
        // A regular file without contents objects has the file of its
        // own name.
        let mut cursor = 0usize;
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, &mut cursor, source.as_mut_ptr(), SIZE),
            1
        );
        let s = source.assume_init_read();
        assert_eq!(cursor, 1);
        assert_eq!(
            (s.index, s.kind),
            (0, uapi16_source_kind_t::UAPI16_SOURCE_KIND_FILE as u64)
        );
        assert_eq!(s.flags, uapi16_source_flag_t::UAPI16_SOURCE_FLAG_IMPLIED as u64);
        assert_eq!(s.refused, uapi16_refused_t::UAPI16_REFUSED_NONE as u64);
        let has = Has::UAPI16_SOURCE_HAS_FILE as u64
            | Has::UAPI16_SOURCE_HAS_STORED_SIZE as u64
            | Has::UAPI16_SOURCE_HAS_STORED_SHA256 as u64
            | Has::UAPI16_SOURCE_HAS_DATA_SIZE as u64;
        assert_eq!(s.mask, has);
        assert_eq!(CStr::from_ptr(s.file), c"x");
        assert!(s.url.is_null() && s.literal.is_null() && s.encoding.is_null());
        assert_eq!(
            (s.stored_offset, s.stored_size, s.cut_offset, s.data_size),
            (0, 5, 0, 5)
        );
        assert_eq!(s.stored_sha256.bytes, hash.bytes);
        assert_eq!(s.data_sha256.bytes, [0; UAPI16_SHA256_SIZE]);
        // There are no more, and the cursor stays where it is.
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, &mut cursor, source.as_mut_ptr(), SIZE),
            0
        );
        assert_eq!(cursor, 1);
        cursor = usize::MAX;
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, &mut cursor, source.as_mut_ptr(), SIZE),
            0
        );

        // A file, a URL with header fields, a literal and one that names
        // no place, each after the one before.
        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_file(c, c"blob".as_ptr(), ptr::null_mut()), 0);
        assert_eq!(uapi16_contents_object_set_original_size(c, 9), 0);
        assert_eq!(uapi16_contents_object_set_offset(c, 2), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_url(c, c"ftp://example.com/x".as_ptr()), 0);
        assert_eq!(uapi16_contents_object_set_encoding(c, c"gzip".as_ptr()), 0);
        assert_eq!(
            uapi16_contents_object_add_http_header(c, c"A".as_ptr(), c"1".as_ptr()),
            0
        );
        assert_eq!(
            uapi16_contents_object_add_http_header(c, c"B".as_ptr(), c"2".as_ptr()),
            0
        );
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_literal(c, c"hello".as_ptr().cast(), 5), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_file_object_add_contents_object(o, &mut c), 0);

        // All of them in their order, with a struct of the size of the
        // library and one that is larger, whose rest is cleared.
        let mut larger = Larger {
            source: MaybeUninit::uninit(),
            more: [0xff; 24],
        };
        ptr::write_bytes(larger.source.as_mut_ptr(), 0xff, 1);
        cursor = 0;
        let mut seen = Vec::new();
        loop {
            // What the call stores into is all of `larger`.
            let out = ptr::addr_of_mut!(larger).cast::<uapi16_source_t>();
            if uapi16_file_object_next_source(o, kinds, &mut cursor, out, size_of::<Larger>()) != 1 {
                break;
            }
            assert_eq!(larger.more, [0; 24]);
            let s = larger.source.assume_init_read();
            seen.push((s.index, s.kind, cursor));
            larger.more = [0xff; 24];
        }
        let (file_kind, url_kind, literal_kind) = (
            uapi16_source_kind_t::UAPI16_SOURCE_KIND_FILE as u64,
            uapi16_source_kind_t::UAPI16_SOURCE_KIND_URL as u64,
            uapi16_source_kind_t::UAPI16_SOURCE_KIND_LITERAL as u64,
        );
        assert_eq!(
            seen,
            [
                (0, file_kind, 1),
                (1, url_kind, 2),
                (2, literal_kind, 3),
                (3, file_kind, 4)
            ]
        );
        // The kinds that are not taken are passed over.
        cursor = 0;
        assert_eq!(
            uapi16_file_object_next_source(o, accept(&[url]), &mut cursor, source.as_mut_ptr(), SIZE),
            1
        );
        let s = source.assume_init_read();
        assert_eq!((s.index, cursor), (1, 2));
        assert_eq!(
            s.mask & Has::UAPI16_SOURCE_HAS_URL as u64,
            Has::UAPI16_SOURCE_HAS_URL as u64
        );
        assert_eq!(CStr::from_ptr(s.url), c"ftp://example.com/x");
        assert_eq!(CStr::from_ptr(s.encoding), c"gzip");
        assert_eq!(s.n_http_headers, 2);
        // A URL of another scheme than http and https comes first.
        assert_eq!(s.refused, uapi16_refused_t::UAPI16_REFUSED_URL_SCHEME as u64);
        assert_eq!(
            uapi16_file_object_next_source(o, accept(&[url]), &mut cursor, source.as_mut_ptr(), SIZE),
            0
        );
        let other = accept(&[url, uapi16_accept_flag_t::UAPI16_ACCEPT_URL_OTHER]);
        cursor = 1;
        assert_eq!(
            uapi16_file_object_next_source(o, other, &mut cursor, source.as_mut_ptr(), SIZE),
            1
        );
        let s = source.assume_init_read();
        assert_eq!(s.refused, uapi16_refused_t::UAPI16_REFUSED_ENCODING as u64);
        cursor = 0;
        assert_eq!(
            uapi16_file_object_next_source(o, accept(&[literal]), &mut cursor, source.as_mut_ptr(), SIZE),
            1
        );
        let s = source.assume_init_read();
        assert_eq!(
            s.mask & Has::UAPI16_SOURCE_HAS_LITERAL as u64,
            Has::UAPI16_SOURCE_HAS_LITERAL as u64
        );
        assert_eq!(slice::from_raw_parts(s.literal.cast::<u8>(), s.literal_size), b"hello");

        // The header fields of the URL, by its number.
        let mut field = uapi16_http_header_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        assert_eq!(uapi16_file_object_source_http_header(o, 1, 1, &mut field), 0);
        assert_eq!((CStr::from_ptr(field.name), CStr::from_ptr(field.value)), (c"B", c"2"));
        field.name = ptr::null();
        assert_eq!(
            uapi16_file_object_source_http_header(o, 1, 2, &mut field),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_source_http_header(o, 0, 0, &mut field),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_source_http_header(o, 4, 0, &mut field),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_source_http_header(o, 1, 0, ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_source_http_header(ptr::null(), 1, 0, &mut field),
            -libc::EINVAL
        );
        assert!(field.name.is_null());

        // A call that is not valid stores nothing: a size below the
        // first one, no source to store into, no cursor, no object, and
        // a bit that is none.
        let mut pattern = MaybeUninit::<uapi16_source_t>::uninit();
        ptr::write_bytes(pattern.as_mut_ptr(), 0x5a, 1);
        cursor = 0;
        for size in [0, 1, SIZE - 1] {
            assert_eq!(
                uapi16_file_object_next_source(o, kinds, &mut cursor, pattern.as_mut_ptr(), size),
                -libc::EINVAL
            );
        }
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, &mut cursor, ptr::null_mut(), SIZE),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, ptr::null_mut(), pattern.as_mut_ptr(), SIZE),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_next_source(ptr::null(), kinds, &mut cursor, pattern.as_mut_ptr(), SIZE),
            -libc::EINVAL
        );
        // A bit that a later library can have fails after what is not
        // valid, and stores nothing either.
        for accept in [1 << 8, 1 << 23, 1 << 63, u64::MAX] {
            assert_eq!(
                uapi16_file_object_next_source(o, accept, &mut cursor, pattern.as_mut_ptr(), SIZE),
                -libc::EOPNOTSUPP,
                "{:x}",
                accept
            );
        }
        assert_eq!(
            uapi16_file_object_next_source(o, 1 << 63, &mut cursor, pattern.as_mut_ptr(), 1),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_next_source(o, 1 << 63, ptr::null_mut(), pattern.as_mut_ptr(), SIZE),
            -libc::EINVAL
        );
        assert_eq!(cursor, 0);
        let bytes = slice::from_raw_parts(pattern.as_ptr().cast::<u8>(), SIZE);
        assert!(bytes.iter().all(|&byte| byte == 0x5a));

        // A struct of a caller that is smaller than this one gets the
        // fields that fit into it, with their bits of the mask and no
        // others, and nothing past its end. No call takes a struct that
        // small, which is a struct of a caller of a later library that
        // has more fields: the struct is made for it here.
        let full = || uapi16_source_t {
            mask: (1 << 14) - 1,
            index: 1,
            kind: uapi16_source_kind_t::UAPI16_SOURCE_KIND_URL as u64,
            flags: uapi16_source_flag_t::UAPI16_SOURCE_FLAG_CUT as u64,
            refused: uapi16_refused_t::UAPI16_REFUSED_PART as u64,
            file: c"file".as_ptr(),
            url: c"url".as_ptr(),
            n_http_headers: 2,
            literal: c"literal".as_ptr().cast(),
            literal_size: 7,
            encoding: c"gzip".as_ptr(),
            encoded_size: 3,
            encoded_sha256: hash,
            original_size: 4,
            original_sha256: hash,
            offset: 5,
            stored_offset: 6,
            stored_size: 7,
            stored_sha256: hash,
            decoded_size: 8,
            decoded_sha256: hash,
            cut_offset: 9,
            data_size: 10,
            data_sha256: hash,
        };
        let made = full();
        macro_rules! end {
            ($field:ident) => {
                mem::offset_of!(uapi16_source_t, $field) + size_of_val(&made.$field)
            };
        }
        // Where the last field of each bit ends.
        let ends = [
            (Has::UAPI16_SOURCE_HAS_FILE, end!(file)),
            (Has::UAPI16_SOURCE_HAS_URL, end!(n_http_headers)),
            (Has::UAPI16_SOURCE_HAS_LITERAL, end!(literal_size)),
            (Has::UAPI16_SOURCE_HAS_ENCODING, end!(encoding)),
            (Has::UAPI16_SOURCE_HAS_ENCODED_SIZE, end!(encoded_size)),
            (Has::UAPI16_SOURCE_HAS_ENCODED_SHA256, end!(encoded_sha256)),
            (Has::UAPI16_SOURCE_HAS_ORIGINAL_SIZE, end!(original_size)),
            (Has::UAPI16_SOURCE_HAS_ORIGINAL_SHA256, end!(original_sha256)),
            (Has::UAPI16_SOURCE_HAS_STORED_SIZE, end!(stored_size)),
            (Has::UAPI16_SOURCE_HAS_STORED_SHA256, end!(stored_sha256)),
            (Has::UAPI16_SOURCE_HAS_DECODED_SIZE, end!(decoded_size)),
            (Has::UAPI16_SOURCE_HAS_DECODED_SHA256, end!(decoded_sha256)),
            (Has::UAPI16_SOURCE_HAS_DATA_SIZE, end!(data_size)),
            (Has::UAPI16_SOURCE_HAS_DATA_SHA256, end!(data_sha256)),
        ];
        assert_eq!(ends.iter().fold(0, |all, &(bit, _)| all | bit as u64), made.mask);
        for size in (size_of::<u64>()..=SIZE).step_by(4) {
            let mut bytes = [0x5a_u8; SIZE + 8];
            let out = SourceOut::from(&mut bytes[..size]);

            out.store(full());
            let fitting = ends.iter().filter(|&&(_, end)| end <= size);
            let expected = fitting.fold(0, |all, &(bit, _)| all | bit as u64);
            let mask = u64::from_ne_bytes(bytes[..size_of::<u64>()].try_into().unwrap());
            assert_eq!(mask, expected, "{}", size);
            assert!(bytes[size..].iter().all(|&byte| byte == 0x5a), "{}", size);
        }

        // The strings stay until the contents objects change.
        cursor = 0;
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, &mut cursor, source.as_mut_ptr(), SIZE),
            1
        );
        let first = source.assume_init_read().file;
        assert_eq!(
            uapi16_file_object_next_source(o, kinds, &mut cursor, source.as_mut_ptr(), SIZE),
            1
        );
        assert_eq!(CStr::from_ptr(first), c"blob");
        assert_eq!(uapi16_file_object_set_contents(o, ptr::null_mut(), 0), 0);
        assert!(uapi16_file_object_free(o).is_null());

        // The bits of the codings, and the names of the refusals.
        let mut bit = 77u64;
        assert_eq!(uapi16_accept_from_encoding(c"GZip".as_ptr(), &mut bit), 0);
        assert_eq!(bit, uapi16_accept_flag_t::UAPI16_ACCEPT_GZIP as u64);
        bit = 77;
        assert_eq!(uapi16_accept_from_encoding(c"xz".as_ptr(), &mut bit), -libc::ENODATA);
        assert_eq!(uapi16_accept_from_encoding(c"\xff".as_ptr(), &mut bit), -libc::EINVAL);
        assert_eq!(uapi16_accept_from_encoding(ptr::null(), &mut bit), -libc::EINVAL);
        assert_eq!(
            uapi16_accept_from_encoding(c"gzip".as_ptr(), ptr::null_mut()),
            -libc::EINVAL
        );
        assert_eq!(bit, 77);
        assert_eq!(CStr::from_ptr(uapi16_refused_name(0)), c"none");
        assert_eq!(CStr::from_ptr(uapi16_refused_name(6)), c"unverifiable");
        assert_eq!(CStr::from_ptr(uapi16_refused_name(8)), c"shortLiteral");
        assert_eq!(CStr::from_ptr(uapi16_refused_name(9)), c"unknown");
    }
}

/// The numbers and the names of the refusals in C are those of Rust,
/// and the codings of C those of Rust.
#[test]
fn refusals_and_codings() {
    let rust = [
        None,
        Some(Refused::UrlScheme),
        Some(Refused::IdentityEncoding),
        Some(Refused::NoFile),
        Some(Refused::Encoding),
        Some(Refused::ClientHeaderField),
        Some(Refused::Unverifiable),
        Some(Refused::Part),
        Some(Refused::ShortLiteral),
    ];
    for (number, ((c, name), refused)) in uapi16_refused_t::ALL.into_iter().zip(rust).enumerate() {
        assert_eq!(c as u64, number as u64);
        assert_eq!(uapi16_refused_t::from(refused), c);
        assert_eq!(name.to_str().unwrap(), refused.map_or("none", Refused::as_str));
        assert_eq!(uapi16_refused_t::name_of(number as u64), name);
    }
    assert_eq!(uapi16_refused_t::name_of(u64::MAX), c"unknown");
    for (name, c) in [
        ("gzip", uapi16_accept_flag_t::UAPI16_ACCEPT_GZIP),
        ("deflate", uapi16_accept_flag_t::UAPI16_ACCEPT_DEFLATE),
        ("br", uapi16_accept_flag_t::UAPI16_ACCEPT_BR),
        ("zstd", uapi16_accept_flag_t::UAPI16_ACCEPT_ZSTD),
        ("compress", uapi16_accept_flag_t::UAPI16_ACCEPT_COMPRESS),
        ("dcb", uapi16_accept_flag_t::UAPI16_ACCEPT_DCB),
        ("dcz", uapi16_accept_flag_t::UAPI16_ACCEPT_DCZ),
    ] {
        assert_eq!(
            Accept::from_encoding(name).map(Accept::bits),
            Some(c as u64),
            "{}",
            name
        );
    }
    // The first struct is the one of this library.
    assert_eq!(SourceOut::SIZE_VER0, size_of::<uapi16_source_t>());
}

/// The objects go from thread to thread: a caller uses one from one
/// thread at a time, and reads reports, errors and file objects that
/// nothing changes from any.
#[test]
fn send_and_sync() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    send::<uapi16_manifest_options>();
    send::<uapi16_manifest_writer>();
    send::<uapi16_manifest_report>();
    sync::<uapi16_manifest_report>();
    send::<uapi16_error>();
    sync::<uapi16_error>();
    send::<uapi16_file_object>();
    sync::<uapi16_file_object>();
    send::<uapi16_reader>();
    send::<SignedPartFns>();
    send::<VerifyFn>();
    send::<uapi16_writer>();
    send::<uapi16_signature_object>();
    send::<uapi16_sha256_context>();
}

/// Whether a file object is read-only for DOS, through its pointer: what
/// readOnly says, and else whether its mode lets nobody write, and not for
/// NULL. The serial number of FAT that a UUID gives is its first four
/// bytes, the first of them the highest. This test needs no file system,
/// so it runs under Miri as well.
#[test]
fn dos_rules_through_pointers() {
    let uuid = uapi16_uuid_t {
        bytes: [0x12, 0x34, 0xab, 0xcd, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    };
    let (yes, no) = (
        uapi16_read_only_t::UAPI16_READ_ONLY_YES as ReadOnlyNumber,
        uapi16_read_only_t::UAPI16_READ_ONLY_NO as ReadOnlyNumber,
    );
    let mut serial = 77;
    // SAFETY: the pointers are locals, the string is a literal, and the
    // object is made once, freed once, and not used after that.
    unsafe {
        let mut o = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        assert!(!uapi16_file_object_is_dos_read_only(o));
        assert_eq!(uapi16_file_object_set_mode(o, 0o444), 0);
        assert!(uapi16_file_object_is_dos_read_only(o));
        assert_eq!(uapi16_file_object_set_mode(o, 0o200), 0);
        assert!(!uapi16_file_object_is_dos_read_only(o));
        assert_eq!(uapi16_file_object_set_read_only(o, yes), 0);
        assert!(uapi16_file_object_is_dos_read_only(o));
        assert_eq!(uapi16_file_object_set_mode(o, 0o444), 0);
        assert_eq!(uapi16_file_object_set_read_only(o, no), 0);
        assert!(!uapi16_file_object_is_dos_read_only(o));
        assert!(!uapi16_file_object_is_dos_read_only(ptr::null()));
        assert!(uapi16_file_object_free(o).is_null());

        assert_eq!(uapi16_fat_serial_from_uuid(&uuid, &mut serial), 0);
        assert_eq!(serial, 0x1234_abcd);
        serial = 77;
        assert_eq!(uapi16_fat_serial_from_uuid(ptr::null(), &mut serial), -libc::EINVAL);
        assert_eq!(uapi16_fat_serial_from_uuid(&uuid, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(serial, 77);
    }
}

/// NULL takes the UUID of a file system away, as None does in Rust.
#[test]
fn fs_uuid_taken_away() {
    let uuid = uapi16_uuid_t {
        bytes: [7; UAPI16_UUID_SIZE],
    };
    // SAFETY: the pointers are locals, the string is a literal, and the
    // object is made once, freed once, and not used after that.
    unsafe {
        let mut o = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut o, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_fs_uuid(o, &uuid), 0);
        let got_uuid = || got(uapi16_file_object_fs_uuid, o).map(|uuid| uuid.bytes);
        assert_eq!(got_uuid(), Ok([7; UAPI16_UUID_SIZE]));
        assert_eq!(uapi16_file_object_set_fs_uuid(o, ptr::null()), 0);
        assert_eq!(got_uuid(), Err(libc::ENODATA));
        assert!(uapi16_file_object_free(o).is_null());
    }
}

/// An error says in C what it says in Rust, a NUL in it as an escape,
/// and one that only C makes says what is wrong with the call. The
/// message belongs to the error. This test needs no file system, so it
/// runs under Miri as well.
#[test]
fn error_messages() {
    let bytes = crate::testing::sequence(&["{not json}"]);
    let rust = Reader::open(&bytes[..]).next().unwrap().unwrap_err();
    let expected = rust.to_string();
    let with_nul = Error::manifest(ManifestProblem::NotJson, "a\0b".to_string());
    // SAFETY: what the calls store into are locals, and each error is
    // made once, freed once, and not used after that.
    unsafe {
        let error = uapi16_error::from(rust).into_raw();
        let message = uapi16_error_message(error);
        assert_eq!(CStr::from_ptr(message).to_str(), Ok(expected.as_str()));
        assert_eq!(uapi16_error_message(error), message);
        assert!(uapi16_error_message(ptr::null()).is_null());
        // The rule it breaks, and the name of that.
        let problem = uapi16_error_manifest_problem(error);
        let not_json = uapi16_manifest_problem_t::UAPI16_MANIFEST_PROBLEM_NOT_JSON;
        assert_eq!(problem, not_json as ManifestProblemNumber);
        assert_eq!(CStr::from_ptr(uapi16_manifest_problem_name(problem)), c"notJson");
        assert_eq!(uapi16_error_manifest_problem(ptr::null()), 0);
        assert!(uapi16_error_free(error).is_null());
        let error = uapi16_error::from(with_nul).into_raw();
        assert_eq!(CStr::from_ptr(uapi16_error_message(error)), c"a\\0b");
        assert!(uapi16_error_free(error).is_null());
        // Those of calls that are not valid, which only C has.
        let mut error = ptr::null_mut();
        let mut reader = ptr::null_mut();
        assert_eq!(uapi16_reader_open(-1, &mut reader, &mut error), -libc::EBADF);
        assert_eq!(
            CStr::from_ptr(uapi16_error_message(error)),
            c"a descriptor is negative, which is no descriptor"
        );
        assert!(uapi16_error_free(error).is_null());
        let mut error = ptr::null_mut();
        let mut object = ptr::null_mut();
        assert_eq!(
            uapi16_file_object_new(c"a//b".as_ptr(), &mut object, &mut error),
            -libc::EINVAL
        );
        assert_eq!(
            CStr::from_ptr(uapi16_error_message(error)),
            c"not the name of a file object: name has an empty component"
        );
        assert!(uapi16_error_free(error).is_null());
        for error in [uapi16_error::misuse(), uapi16_error::unknown(), uapi16_error::ended()] {
            let error = error.into_raw();
            assert!(!CStr::from_ptr(uapi16_error_message(error)).is_empty());
            assert!(uapi16_error_free(error).is_null());
        }
    }
}

/// The `gpt` fields of a file object go in and out one by one, each
/// through a pointer of its own, and NULL takes each away. A getter of a
/// field that is not there fails with -ENODATA and stores nothing, but
/// for the flags with a field of their own, which come as bits. A setter
/// changes its own fields and no others. This test needs no file system,
/// so it runs under Miri as well.
#[test]
fn partitions_through_pointers() {
    use uapi16_feature_t::*;
    use uapi16_gpt_flag_t as Flag;
    let uuid = |byte| uapi16_uuid_t {
        bytes: [byte; UAPI16_UUID_SIZE],
    };
    let flags = |stated, set| uapi16_flags_t { stated, set };
    let (no_auto, grow) = (
        Flag::UAPI16_GPT_FLAG_NO_AUTO as u64,
        Flag::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM as u64,
    );
    let read_only = Flag::UAPI16_GPT_FLAG_READ_ONLY as u64;
    let partitions = [
        UAPI16_FEATURE_GPT_LABEL,
        UAPI16_FEATURE_GPT_UUID,
        UAPI16_FEATURE_GPT_TYPE_UUID,
        UAPI16_FEATURE_GPT_FLAGS,
        UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
        UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM,
    ]
    .map(|feature| feature as FeatureNumber);
    // SAFETY: the pointers are locals, the strings are literals, and the
    // object is used as the functions say: made once, freed once, and
    // not used after that. A label that a getter handed out is read while
    // the object keeps it.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"esp".as_ptr(), &mut o, ptr::null_mut()), 0);
        let stated = |o| partitions.map(|feature| uapi16_file_object_has_stated_feature(o, feature));
        let label = |o| got(uapi16_file_object_gpt_label, o).map(|label| CStr::from_ptr(label));
        let uuid_of = |get, o| got(get, o).map(|uuid: uapi16_uuid_t| uuid.bytes);
        let gpt_uuid = |o| uuid_of(uapi16_file_object_gpt_uuid, o);
        let gpt_type_uuid = |o| uuid_of(uapi16_file_object_gpt_type_uuid, o);
        let gpt_flags = |o| got(uapi16_file_object_gpt_flags, o);
        let named = |o| got(uapi16_file_object_gpt_named_flags, o);

        // A new object has none of the fields, and nothing is stored but
        // for the flags with a field of their own, of which it has none.
        let mut text = c"untouched".as_ptr();
        assert_eq!(uapi16_file_object_gpt_label(o, &mut text), -libc::ENODATA);
        assert_eq!(CStr::from_ptr(text), c"untouched");
        let mut untouched = uuid(0xff);
        assert_eq!(uapi16_file_object_gpt_uuid(o, &mut untouched), -libc::ENODATA);
        assert_eq!(uapi16_file_object_gpt_type_uuid(o, &mut untouched), -libc::ENODATA);
        assert_eq!(untouched.bytes, [0xff; UAPI16_UUID_SIZE]);
        let mut number = 77;
        assert_eq!(uapi16_file_object_gpt_flags(o, &mut number), -libc::ENODATA);
        assert_eq!(number, 77);
        assert_eq!(named(o), Ok(flags(0, 0)));
        assert_eq!(stated(o), [false; 6]);

        // It takes every field, and hands each out as it is, with its
        // feature. gptFlags are all 64 bits, and the flags with a field
        // of their own are fields of their own.
        assert_eq!(uapi16_file_object_set_gpt_label(o, c"esp".as_ptr()), 0);
        assert_eq!(uapi16_file_object_set_gpt_uuid(o, &uuid(1)), 0);
        assert_eq!(uapi16_file_object_set_gpt_type_uuid(o, &uuid(2)), 0);
        assert_eq!(uapi16_file_object_set_gpt_flags(o, &u64::MAX), 0);
        assert_eq!(
            uapi16_file_object_set_gpt_named_flags(o, flags(no_auto | grow, no_auto)),
            0
        );
        assert_eq!(label(o), Ok(c"esp"));
        assert_eq!(gpt_uuid(o), Ok([1; UAPI16_UUID_SIZE]));
        assert_eq!(gpt_type_uuid(o), Ok([2; UAPI16_UUID_SIZE]));
        assert_eq!(gpt_flags(o), Ok(u64::MAX));
        assert_eq!(named(o), Ok(flags(no_auto | grow, no_auto)));
        assert_eq!(stated(o), [true; 6]);
        let disk_uuid = UAPI16_FEATURE_GPT_DISK_UUID as FeatureNumber;
        assert!(!uapi16_file_object_has_stated_feature(o, disk_uuid));

        // The label stays where it is until it is set again, and the
        // setter takes the label of its own object.
        let kept = got(uapi16_file_object_gpt_label, o).unwrap();
        assert_eq!(uapi16_file_object_set_gpt_uuid(o, &uuid(3)), 0);
        assert_eq!(got(uapi16_file_object_gpt_label, o), Ok(kept));
        assert_eq!(uapi16_file_object_set_gpt_label(o, kept), 0);
        assert_eq!(label(o), Ok(c"esp"));
        // The empty string is a label.
        assert_eq!(uapi16_file_object_set_gpt_label(o, c"".as_ptr()), 0);
        assert_eq!(label(o), Ok(c""));
        assert!(stated(o)[0]);

        // A setter changes its own fields and no others.
        assert_eq!(uapi16_file_object_set_gpt_flags(o, &0), 0);
        assert_eq!(gpt_flags(o), Ok(0));
        assert_eq!(named(o), Ok(flags(no_auto | grow, no_auto)));
        assert_eq!(
            uapi16_file_object_set_gpt_named_flags(o, flags(no_auto | grow, grow)),
            0
        );
        assert_eq!(gpt_flags(o), Ok(0));
        assert_eq!(gpt_uuid(o), Ok([3; UAPI16_UUID_SIZE]));
        assert_eq!(gpt_type_uuid(o), Ok([2; UAPI16_UUID_SIZE]));
        assert_eq!(label(o), Ok(c""));

        // A flag that is not in `stated` is taken away, and the bits of
        // `set` that are not are not read: `set` can be all of gptFlags.
        let all = u64::MAX;
        assert_eq!(uapi16_file_object_set_gpt_named_flags(o, flags(no_auto, all)), 0);
        assert_eq!(named(o), Ok(flags(no_auto, no_auto)));
        assert_eq!(stated(o)[4..], [true, false]);
        assert_eq!(
            uapi16_file_object_set_gpt_named_flags(o, flags(grow, no_auto | read_only)),
            0
        );
        assert_eq!(named(o), Ok(flags(grow, 0)));
        assert_eq!(stated(o)[4..], [false, true]);
        // Any other bit of `stated` fails, and changes nothing: that of
        // readOnly as no valid one, which no library takes here, and any
        // other as one a later library can have a field for. A call
        // with both is not valid.
        for (other, errno) in [
            (read_only, libc::EINVAL),
            (read_only | 1, libc::EINVAL),
            (1, libc::EOPNOTSUPP),
            (1 << 48, libc::EOPNOTSUPP),
            (1 << 62, libc::EOPNOTSUPP),
        ] {
            let set = uapi16_file_object_set_gpt_named_flags(o, flags(no_auto | other, all));
            assert_eq!(set, -errno, "{:#x}", other);
        }
        assert_eq!(named(o), Ok(flags(grow, 0)));

        // A label that is not UTF-8 fails, and changes nothing.
        assert_eq!(uapi16_file_object_set_gpt_label(o, c"\xff".as_ptr()), -libc::EINVAL);
        assert_eq!(label(o), Ok(c""));

        // NULL takes each away, and the flags with a field of their own
        // go without their bits in `stated`. An object without any of the
        // fields describes no partition.
        assert_eq!(uapi16_file_object_set_gpt_label(o, ptr::null()), 0);
        assert_eq!(label(o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_gpt_uuid(o, ptr::null()), 0);
        assert_eq!(gpt_uuid(o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_gpt_type_uuid(o, ptr::null()), 0);
        assert_eq!(gpt_type_uuid(o), Err(libc::ENODATA));
        assert_eq!(uapi16_file_object_set_gpt_flags(o, ptr::null()), 0);
        assert_eq!(gpt_flags(o), Err(libc::ENODATA));
        assert!((*o).file.gpt().is_some());
        assert_eq!(uapi16_file_object_set_gpt_named_flags(o, flags(0, all)), 0);
        assert_eq!(named(o), Ok(flags(0, 0)));
        assert!((*o).file.gpt().is_none());
        assert_eq!(stated(o), [false; 6]);

        // A call that is not valid fails, and stores nothing.
        assert_eq!(
            uapi16_file_object_set_gpt_label(ptr::null_mut(), c"esp".as_ptr()),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_set_gpt_uuid(ptr::null_mut(), &uuid(1)),
            -libc::EINVAL
        );
        assert_eq!(
            uapi16_file_object_set_gpt_type_uuid(ptr::null_mut(), &uuid(2)),
            -libc::EINVAL
        );
        assert_eq!(uapi16_file_object_set_gpt_flags(ptr::null_mut(), &0), -libc::EINVAL);
        let none = flags(0, 0);
        assert_eq!(
            uapi16_file_object_set_gpt_named_flags(ptr::null_mut(), none),
            -libc::EINVAL
        );
        assert_eq!(label(ptr::null()), Err(libc::EINVAL));
        assert_eq!(gpt_uuid(ptr::null()), Err(libc::EINVAL));
        assert_eq!(gpt_type_uuid(ptr::null()), Err(libc::EINVAL));
        assert_eq!(gpt_flags(ptr::null()), Err(libc::EINVAL));
        assert_eq!(named(ptr::null()), Err(libc::EINVAL));
        assert_eq!(uapi16_file_object_gpt_label(o, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_gpt_uuid(o, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_gpt_type_uuid(o, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_gpt_flags(o, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_gpt_named_flags(o, ptr::null_mut()), -libc::EINVAL);

        // The fields go with their features, and the label with its
        // string, and with none of them the partition goes.
        assert_eq!(uapi16_file_object_set_gpt_label(o, c"esp".as_ptr()), 0);
        assert_eq!(uapi16_file_object_set_gpt_uuid(o, &uuid(1)), 0);
        assert_eq!(uapi16_file_object_set_gpt_flags(o, &1), 0);
        assert_eq!(uapi16_file_object_set_gpt_named_flags(o, flags(no_auto, 0)), 0);
        let kept = &partitions[1..];
        assert_eq!(uapi16_file_object_retain_features(o, kept.as_ptr(), kept.len()), 0);
        assert_eq!(label(o), Err(libc::ENODATA));
        assert_eq!(gpt_uuid(o), Ok([1; UAPI16_UUID_SIZE]));
        assert_eq!(gpt_flags(o), Ok(1));
        assert_eq!(named(o), Ok(flags(no_auto, 0)));
        assert_eq!(uapi16_file_object_retain_features(o, kept.as_ptr(), 0), 0);
        assert!((*o).file.gpt().is_none());
        assert_eq!(named(o), Ok(flags(0, 0)));

        // The UUID of the disk.
        let mut disk = uuid(0xff);
        assert_eq!(uapi16_file_object_gpt_disk_uuid(o, &mut disk), -libc::ENODATA);
        assert_eq!(uapi16_file_object_set_gpt_disk_uuid(o, &uuid(9)), 0);
        assert_eq!(uapi16_file_object_gpt_disk_uuid(o, &mut disk), 0);
        assert_eq!(disk.bytes, [9; UAPI16_UUID_SIZE]);
        assert!(uapi16_file_object_has_stated_feature(o, disk_uuid));
        assert_eq!(
            uapi16_file_object_set_gpt_disk_uuid(ptr::null_mut(), &uuid(9)),
            -libc::EINVAL
        );
        assert_eq!(uapi16_file_object_gpt_disk_uuid(ptr::null(), &mut disk), -libc::EINVAL);
        assert_eq!(uapi16_file_object_gpt_disk_uuid(o, ptr::null_mut()), -libc::EINVAL);
        assert_eq!(uapi16_file_object_set_gpt_disk_uuid(o, ptr::null()), 0);
        assert_eq!(uapi16_file_object_gpt_disk_uuid(o, &mut disk), -libc::ENODATA);

        // An object of another process takes nothing, and has nothing to
        // give, but a call that is not valid fails for that first.
        if let Some(elsewhere) = Process::elsewhere() {
            let made_here = mem::replace(&mut (*o).process, elsewhere);
            let other = flags(read_only, 0);
            assert_eq!(uapi16_file_object_set_gpt_named_flags(o, other), -libc::EINVAL);
            let later = flags(1, 0);
            assert_eq!(uapi16_file_object_set_gpt_named_flags(o, later), -libc::EOPNOTSUPP);
            assert_eq!(uapi16_file_object_set_gpt_label(o, c"\xff".as_ptr()), -libc::EINVAL);
            assert_eq!(uapi16_file_object_gpt_flags(o, ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_file_object_set_gpt_label(o, c"esp".as_ptr()), -libc::ECHILD);
            assert_eq!(uapi16_file_object_set_gpt_label(o, ptr::null()), -libc::ECHILD);
            assert_eq!(uapi16_file_object_set_gpt_uuid(o, &uuid(1)), -libc::ECHILD);
            assert_eq!(uapi16_file_object_set_gpt_type_uuid(o, ptr::null()), -libc::ECHILD);
            assert_eq!(uapi16_file_object_set_gpt_flags(o, &0), -libc::ECHILD);
            assert_eq!(uapi16_file_object_set_gpt_named_flags(o, none), -libc::ECHILD);
            assert_eq!(label(o), Err(libc::ECHILD));
            assert_eq!(gpt_uuid(o), Err(libc::ECHILD));
            assert_eq!(gpt_type_uuid(o), Err(libc::ECHILD));
            assert_eq!(gpt_flags(o), Err(libc::ECHILD));
            assert_eq!(named(o), Err(libc::ECHILD));
            assert_eq!(uapi16_file_object_set_gpt_disk_uuid(o, &uuid(9)), -libc::ECHILD);
            assert_eq!(uapi16_file_object_gpt_disk_uuid(o, &mut disk), -libc::ECHILD);
            (*o).process = made_here;
        }
        assert!(uapi16_file_object_free(o).is_null());
    }
}

/// When a file object may be used goes in and out one field at a time,
/// for the root as for any other object, and the value of no limit
/// takes each away. The getters of validSinceUSec and validity store 0
/// and UAPI16_VALIDITY_GOOD for an object without them, and never fail
/// with -ENODATA. validUntilUSec is there where it was set, and 0 is an
/// end like any other. The getters hand out the object's own fields and
/// nothing it inherits, which only uapi16_file_object_check_validity()
/// holds it to. This test needs no file system, so it runs under Miri
/// as well.
#[test]
fn validity_through_pointers() {
    let good = uapi16_validity_t::UAPI16_VALIDITY_GOOD as ValidityNumber;
    let revoked = uapi16_validity_t::UAPI16_VALIDITY_REVOKED as ValidityNumber;
    let mut window = ValidityWindow::default();
    window.set_valid_since_usec(10);
    window.set_valid_until_usec(Some(20));
    window.set_validity(Validity::Revoked);
    let bytes = crate::testing::sequence(&[
        r#"{"mediaType":"application/vnd.uapi.16.manifest","validity":"revoked"}"#,
        r#"{"name":"d","type":"dir","validUntilUSec":100}"#,
        r#"{"name":"d/f","size":0}"#,
        crate::testing::TRAILER,
    ]);
    // SAFETY: the pointers are locals, the strings are literals, each
    // object is used as the functions say: made once, freed once, and
    // not used after that, and the bytes are there and as they are until
    // the reader that borrows them is freed.
    unsafe {
        let since = |o: *const uapi16_file_object| got(uapi16_file_object_valid_since_usec, o);
        let until = |o: *const uapi16_file_object| got(uapi16_file_object_valid_until_usec, o);
        let state = |o: *const uapi16_file_object| got(uapi16_file_object_validity, o);
        for name in [c"a", c""] {
            let mut o: *mut uapi16_file_object = ptr::null_mut();
            assert_eq!(uapi16_file_object_new(name.as_ptr(), &mut o, ptr::null_mut()), 0);
            // A new object says nothing and inherits nothing: it may be
            // used at any time. A getter of a field that is not there
            // stores nothing.
            assert_eq!((since(o), state(o)), (Ok(0), Ok(good)));
            let mut usec = 77;
            assert_eq!(uapi16_file_object_valid_until_usec(o, &mut usec), -libc::ENODATA);
            assert_eq!(usec, 77);
            assert_eq!(uapi16_file_object_check_validity(o, 0, ptr::null_mut()), 0);

            // It takes every field, and hands each out as it is.
            assert_eq!(uapi16_file_object_set_valid_since_usec(o, 10), 0);
            assert_eq!(uapi16_file_object_set_valid_until_usec(o, 20), 0);
            assert_eq!(uapi16_file_object_set_validity(o, revoked), 0);
            assert_eq!((*o).file.validity_window(), window);
            assert_eq!((since(o), until(o), state(o)), (Ok(10), Ok(20), Ok(revoked)));
            assert_eq!(
                uapi16_file_object_check_validity(o, 15, ptr::null_mut()),
                -libc::EKEYREVOKED
            );
            // A setter changes its own field and no other.
            assert_eq!(uapi16_file_object_set_validity(o, good), 0);
            assert_eq!((since(o), until(o), state(o)), (Ok(10), Ok(20), Ok(good)));
            assert_eq!(uapi16_file_object_check_validity(o, 15, ptr::null_mut()), 0);
            assert_eq!(
                uapi16_file_object_check_validity(o, 9, ptr::null_mut()),
                -libc::EKEYEXPIRED
            );
            // 0 is an end like any other, and so is the last time before
            // UAPI16_TIME_NONE, which takes the end away.
            assert_eq!(uapi16_file_object_set_valid_until_usec(o, 0), 0);
            assert_eq!(until(o), Ok(0));
            assert_eq!(
                uapi16_file_object_check_validity(o, 15, ptr::null_mut()),
                -libc::EKEYEXPIRED
            );
            assert_eq!(uapi16_file_object_set_valid_until_usec(o, UAPI16_TIME_NONE - 1), 0);
            assert_eq!(until(o), Ok(UAPI16_TIME_NONE - 1));
            assert_eq!(uapi16_file_object_set_valid_until_usec(o, UAPI16_TIME_NONE), 0);
            assert_eq!(until(o), Err(libc::ENODATA));
            assert_eq!(uapi16_file_object_check_validity(o, u64::MAX, ptr::null_mut()), 0);
            // 0 takes the start away, and the object says nothing again.
            assert_eq!(uapi16_file_object_set_valid_since_usec(o, 0), 0);
            assert_eq!(since(o), Ok(0));
            assert_eq!((*o).file.validity_window(), ValidityWindow::default());

            // A state that this library doesn't have can be one of a
            // later library. It fails, and changes nothing. So does a call
            // that is not valid, which stores nothing.
            assert_eq!(uapi16_file_object_set_validity(o, revoked), 0);
            assert_eq!(uapi16_file_object_set_validity(o, 2), -libc::EOPNOTSUPP);
            assert_eq!(state(o), Ok(revoked));
            assert_eq!(uapi16_file_object_set_validity(ptr::null_mut(), 2), -libc::EINVAL);
            assert_eq!(
                uapi16_file_object_set_valid_since_usec(ptr::null_mut(), 1),
                -libc::EINVAL
            );
            assert_eq!(
                uapi16_file_object_set_valid_until_usec(ptr::null_mut(), 1),
                -libc::EINVAL
            );
            assert_eq!(uapi16_file_object_set_validity(ptr::null_mut(), good), -libc::EINVAL);
            assert_eq!(since(ptr::null()), Err(libc::EINVAL));
            assert_eq!(until(ptr::null()), Err(libc::EINVAL));
            assert_eq!(state(ptr::null()), Err(libc::EINVAL));
            assert_eq!(uapi16_file_object_valid_since_usec(o, ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_file_object_valid_until_usec(o, ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_file_object_validity(o, ptr::null_mut()), -libc::EINVAL);

            // An object of another process takes nothing, and has
            // nothing to give, but a call that is not valid fails for
            // that first.
            if let Some(elsewhere) = Process::elsewhere() {
                let made_here = mem::replace(&mut (*o).process, elsewhere);
                assert_eq!(uapi16_file_object_set_validity(o, 2), -libc::EOPNOTSUPP);
                assert_eq!(uapi16_file_object_validity(o, ptr::null_mut()), -libc::EINVAL);
                assert_eq!(uapi16_file_object_set_valid_since_usec(o, 1), -libc::ECHILD);
                assert_eq!(uapi16_file_object_set_valid_until_usec(o, 1), -libc::ECHILD);
                assert_eq!(
                    uapi16_file_object_set_valid_until_usec(o, UAPI16_TIME_NONE),
                    -libc::ECHILD
                );
                assert_eq!(uapi16_file_object_set_validity(o, good), -libc::ECHILD);
                assert_eq!(since(o), Err(libc::ECHILD));
                assert_eq!(until(o), Err(libc::ECHILD));
                assert_eq!(state(o), Err(libc::ECHILD));
                (*o).process = made_here;
            }
            assert!(uapi16_file_object_free(o).is_null());
        }

        // What an object inherits from the directories it is in and from
        // the root is in none of its own fields. A revoked root revokes
        // it all the same.
        let mut reader = ptr::null_mut();
        let (data, size) = (bytes.as_ptr().cast(), bytes.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        let read = uapi16_reader_next(reader, &mut o, ptr::null_mut());
        assert_eq!(read, uapi16_read_t::UAPI16_READ_ROOT as c_int);
        let root = got(uapi16_reader_root, reader).unwrap();
        assert_eq!(
            (since(root), until(root), state(root)),
            (Ok(0), Err(libc::ENODATA), Ok(revoked))
        );
        let read = uapi16_reader_next(reader, &mut o, ptr::null_mut());
        assert_eq!(read, uapi16_read_t::UAPI16_READ_FILE as c_int);
        assert_eq!((since(o), until(o), state(o)), (Ok(0), Ok(100), Ok(good)));
        let read = uapi16_reader_next(reader, &mut o, ptr::null_mut());
        assert_eq!(read, uapi16_read_t::UAPI16_READ_FILE as c_int);
        assert_eq!((since(o), until(o), state(o)), (Ok(0), Err(libc::ENODATA), Ok(good)));
        assert_eq!(
            uapi16_file_object_check_validity(o, 0, ptr::null_mut()),
            -libc::EKEYREVOKED
        );
        assert!(uapi16_file_object_free(o).is_null());
        assert!(uapi16_reader_free(reader).is_null());
    }
}

/// A writer of records writes the `gpt` fields that C sets, the empty
/// label as well, and a reader reads them back. The writer leaves out
/// flags that are cleared, which a manifest that lists their features
/// has cleared where they are not there, and a reader fills them in as
/// cleared. One that is there and cleared is read as such. The root
/// keeps the UUID of its disk. A setter stores the fields on any
/// object, but a writer refuses a root and a file that is no regular
/// file with any of them, and any other object than the root with the
/// UUID of a disk.
#[test]
fn partitions_written_and_read() {
    use uapi16_feature_t::*;
    use uapi16_gpt_flag_t as Flag;
    let uuid = |byte| uapi16_uuid_t {
        bytes: [byte; UAPI16_UUID_SIZE],
    };
    let flags = |stated, set| uapi16_flags_t { stated, set };
    let (no_auto, grow) = (
        Flag::UAPI16_GPT_FLAG_NO_AUTO as u64,
        Flag::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM as u64,
    );
    let both = no_auto | grow;
    let partitions = [
        UAPI16_FEATURE_GPT_LABEL,
        UAPI16_FEATURE_GPT_UUID,
        UAPI16_FEATURE_GPT_TYPE_UUID,
        UAPI16_FEATURE_GPT_DISK_UUID,
        UAPI16_FEATURE_GPT_FLAGS,
        UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
        UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM,
    ];
    let fields = [
        c"gptLabel",
        c"gptUuid",
        c"gptTypeUuid",
        c"gptFlags",
        c"gptFlagNoAuto",
        c"gptFlagGrowFileSystem",
    ];
    let mut ends = [0; 2];
    // SAFETY: pipe2() stores two descriptors in the array.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the two are new descriptors, which nothing else has.
    let (from, into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    // SAFETY: the pointers are locals, the strings are literals, and
    // every object is used as the functions say: made once, freed once,
    // and not used after that. The ends of the pipe are open for as long
    // as the writer and the reader are there.
    unsafe {
        // Gives `o` the field `field` of a partition, and no other.
        let set = |o: *mut uapi16_file_object, field: &CStr| match field.to_bytes() {
            b"gptLabel" => uapi16_file_object_set_gpt_label(o, c"esp".as_ptr()),
            b"gptUuid" => uapi16_file_object_set_gpt_uuid(o, &uuid(1)),
            b"gptTypeUuid" => uapi16_file_object_set_gpt_type_uuid(o, &uuid(2)),
            b"gptFlags" => uapi16_file_object_set_gpt_flags(o, &(both | 1)),
            b"gptFlagNoAuto" => uapi16_file_object_set_gpt_named_flags(o, flags(no_auto, no_auto)),
            _ => uapi16_file_object_set_gpt_named_flags(o, flags(grow, grow)),
        };
        let mut features = numbers_of(Features::DEFAULT);
        features.extend(partitions.map(|feature| feature as FeatureNumber));
        let mut writer: *mut uapi16_writer = ptr::null_mut();
        let mut e: *mut uapi16_error = ptr::null_mut();
        // The root takes each field, and is no partition.
        for field in fields {
            let mut root: *mut uapi16_file_object = ptr::null_mut();
            assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut root, ptr::null_mut()), 0);
            assert_eq!(
                uapi16_file_object_set_features(root, features.as_ptr(), features.len()),
                0
            );
            assert_eq!(set(root, field), 0);
            let begun = new_and_begin(into.as_raw_fd(), root, None, ptr::null_mut(), &mut writer, &mut e);
            assert_eq!(begun, -libc::EBADMSG);
            assert_eq!(CStr::from_ptr(uapi16_error_field(e)), field);
            e = uapi16_error_free(e);
            uapi16_file_object_free(root);
        }
        let mut root: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut root, ptr::null_mut()), 0);
        for feature in partitions {
            assert_eq!(uapi16_file_object_add_feature(root, feature as FeatureNumber), 0);
        }
        assert_eq!(uapi16_file_object_set_gpt_disk_uuid(root, &uuid(9)), 0);
        let begun = new_and_begin(
            into.as_raw_fd(),
            root,
            None,
            ptr::null_mut(),
            &mut writer,
            ptr::null_mut(),
        );
        assert_eq!(begun, 0);
        // Neither is a file that is no regular file.
        for field in fields {
            let mut directory: *mut uapi16_file_object = ptr::null_mut();
            assert_eq!(
                uapi16_file_object_new(c"d".as_ptr(), &mut directory, ptr::null_mut()),
                0
            );
            assert_eq!(uapi16_file_object_set_type(directory, libc::S_IFDIR), 0);
            assert_eq!(set(directory, field), 0);
            assert_eq!(uapi16_writer_write_file(writer, directory, &mut e), -libc::EBADMSG);
            assert_eq!(CStr::from_ptr(uapi16_error_field(e)), field);
            e = uapi16_error_free(e);
            uapi16_file_object_free(directory);
        }
        // Only the root has the UUID of a disk.
        let mut other: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut other, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_gpt_disk_uuid(other, &uuid(9)), 0);
        assert_eq!(uapi16_writer_write_file(writer, other, &mut e), -libc::EBADMSG);
        assert_eq!(CStr::from_ptr(uapi16_error_field(e)), c"gptDiskUuid");
        uapi16_error_free(e);
        uapi16_file_object_free(other);
        // A file with every field, one whose flags are cleared, one
        // without any, and one with the empty label.
        let mut files = [c"a", c"b", c"c", c"d"].map(|name| {
            let mut file: *mut uapi16_file_object = ptr::null_mut();
            assert_eq!(uapi16_file_object_new(name.as_ptr(), &mut file, ptr::null_mut()), 0);
            file
        });
        for &field in &fields[..4] {
            assert_eq!(set(files[0], field), 0);
        }
        assert_eq!(uapi16_file_object_set_gpt_named_flags(files[0], flags(both, both)), 0);
        assert_eq!(uapi16_file_object_set_gpt_named_flags(files[1], flags(both, 0)), 0);
        assert_eq!(uapi16_file_object_set_gpt_label(files[3], c"".as_ptr()), 0);
        for file in &mut files {
            assert_eq!(uapi16_writer_write_file(writer, *file, ptr::null_mut()), 0);
            *file = uapi16_file_object_free(*file);
        }
        assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
        uapi16_writer_free(writer);
        uapi16_file_object_free(root);
        drop(into);

        let mut reader: *mut uapi16_reader = ptr::null_mut();
        assert_eq!(uapi16_reader_open(from.as_raw_fd(), &mut reader, ptr::null_mut()), 0);
        let mut file: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 4);
        let root = got(uapi16_reader_root, reader).unwrap();
        assert_eq!(
            got(uapi16_file_object_gpt_disk_uuid, root).map(|uuid| uuid.bytes),
            Ok([9; UAPI16_UUID_SIZE])
        );
        let label = |o| got(uapi16_file_object_gpt_label, o).map(|label| CStr::from_ptr(label));
        let named = |o| got(uapi16_file_object_gpt_named_flags, o);
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 1);
        assert_eq!(label(file), Ok(c"esp"));
        assert_eq!(
            got(uapi16_file_object_gpt_uuid, file).map(|uuid| uuid.bytes),
            Ok([1; UAPI16_UUID_SIZE])
        );
        assert_eq!(
            got(uapi16_file_object_gpt_type_uuid, file).map(|uuid| uuid.bytes),
            Ok([2; UAPI16_UUID_SIZE])
        );
        assert_eq!(got(uapi16_file_object_gpt_flags, file), Ok(both | 1));
        assert_eq!(named(file), Ok(flags(both, both)));
        for name in [c"b", c"c"] {
            assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 1);
            assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, file).unwrap()), name);
            assert_eq!(got(uapi16_file_object_gpt_flags, file), Ok(0));
            assert_eq!(named(file), Ok(flags(both, 0)));
        }
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 1);
        assert_eq!(label(file), Ok(c""));
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 0);
        uapi16_reader_free(reader);
        drop(from);

        // A manifest that has the flags as false.
        let text = concat!(
            "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",",
            "\"features\":[\"gpt-flag-no-auto\",\"gpt-flag-grow-file-system\"]}\n",
            "\x1e{\"name\":\"a\",\"gptFlagNoAuto\":false,\"gptFlagGrowFileSystem\":false}\n",
            "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
        );
        assert_eq!(libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC), 0);
        let (from, mut into) = (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1]));
        into.write_all(text.as_bytes()).unwrap();
        drop(into);
        let mut reader: *mut uapi16_reader = ptr::null_mut();
        assert_eq!(uapi16_reader_open(from.as_raw_fd(), &mut reader, ptr::null_mut()), 0);
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 4);
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 1);
        assert_eq!(named(file), Ok(flags(both, 0)));
        assert_eq!(got(uapi16_file_object_gpt_flags, file), Err(libc::ENODATA));
        assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 0);
        uapi16_file_object_free(file);
        uapi16_reader_free(reader);
    }
}

/// Where a manifest records gptFlags, a regular file without them has only
/// those flags set whose fields are true: the read-only state and the two
/// flags with a field of their own. A reader fills that in, which states
/// no feature, and the getter hands it out. A writer leaves out gptFlags
/// that have no other flags set, also those that C sets, and writes those
/// that have more. Only a reader fills them in. Where retaining the
/// features removes a field whose flag is set, gptFlags that a reader
/// filled in keep it, and count as stated. This test needs no file system,
/// so it runs under Miri as well.
#[test]
fn default_gpt_flags_through_pointers() {
    use crate::testing::{sequence, TRAILER};
    use uapi16_gpt_flag_t as Flag;
    use uapi16_read_t::*;
    let (no_auto, grow, read_only) = (
        Flag::UAPI16_GPT_FLAG_NO_AUTO as u64,
        Flag::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM as u64,
        Flag::UAPI16_GPT_FLAG_READ_ONLY as u64,
    );
    let root_record = concat!(
        r#"{"features":["gpt-flag-grow-file-system","gpt-flag-no-auto","gpt-flags","read-only"],"#,
        r#""mediaType":"application/vnd.uapi.16.manifest"}"#
    );
    let f_record = format!(r#"{{"gptFlags":{},"name":"f","readOnly":true}}"#, read_only | 1);
    let g_record = format!(r#"{{"gptFlagNoAuto":true,"gptFlags":{},"name":"g"}}"#, no_auto);
    let i_record = format!(
        r#"{{"gptFlagNoAuto":true,"gptFlags":{},"name":"i","readOnly":true}}"#,
        no_auto | read_only
    );
    let manifest = sequence(&[
        root_record,
        r#"{"name":"a"}"#,
        r#"{"name":"b","readOnly":true}"#,
        r#"{"gptFlagNoAuto":true,"name":"c"}"#,
        r#"{"gptFlagGrowFileSystem":true,"name":"d"}"#,
        r#"{"gptFlagGrowFileSystem":true,"gptFlagNoAuto":true,"name":"e","readOnly":true}"#,
        &f_record,
        &g_record,
        r#"{"gptFlagGrowFileSystem":false,"gptFlagNoAuto":true,"name":"h","readOnly":true}"#,
        &i_record,
        TRAILER,
    ]);
    // Written back, "g" and "i" go without their gptFlags, which have no
    // other flags set than those of their fields, and "h" without the
    // field that is false.
    let copy = String::from_utf8(manifest.clone())
        .unwrap()
        .replace(&g_record, r#"{"gptFlagNoAuto":true,"name":"g"}"#)
        .replace(r#""gptFlagGrowFileSystem":false,"#, "")
        .replace(&i_record, r#"{"gptFlagNoAuto":true,"name":"i","readOnly":true}"#);
    // The name of each file, its flags, and whether it states them.
    let files = [
        (c"a", 0, false),
        (c"b", read_only, false),
        (c"c", no_auto, false),
        (c"d", grow, false),
        (c"e", no_auto | grow | read_only, false),
        (c"f", read_only | 1, true),
        (c"g", no_auto, true),
        (c"h", no_auto | read_only, false),
        (c"i", no_auto | read_only, true),
    ];
    let gpt_flags = uapi16_feature_t::UAPI16_FEATURE_GPT_FLAGS as FeatureNumber;
    let yes = uapi16_read_only_t::UAPI16_READ_ONLY_YES as ReadOnlyNumber;
    // SAFETY: the pointers are locals, the strings are literals, and every
    // object is used as the functions say: made once, freed once, and not
    // used after that. The bytes of each manifest are there until the
    // reader that borrows them is freed, and so is the root of the reader.
    unsafe {
        let mut reader = ptr::null_mut();
        let (data, size) = (manifest.as_ptr().cast(), manifest.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut reader, ptr::null_mut()), 0);
        let mut object: *mut uapi16_file_object = ptr::null_mut();
        let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        assert_eq!(read, UAPI16_READ_ROOT as c_int);
        let root = got(uapi16_reader_root, reader).unwrap();
        let written = written_by(|fd| {
            let mut writer = ptr::null_mut();
            assert_eq!(
                new_and_begin(fd, root, None, ptr::null_mut(), &mut writer, ptr::null_mut()),
                0
            );
            for (name, flags, stated) in files {
                let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
                assert_eq!(read, UAPI16_READ_FILE as c_int);
                assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, object).unwrap()), name);
                assert_eq!(got(uapi16_file_object_gpt_flags, object), Ok(flags), "{:?}", name);
                assert_eq!(
                    uapi16_file_object_has_stated_feature(object, gpt_flags),
                    stated,
                    "{:?}",
                    name
                );
                assert_eq!(uapi16_writer_write_file(writer, object, ptr::null_mut()), 0);
            }
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
        });
        let read = uapi16_reader_next(reader, &mut object, ptr::null_mut());
        assert_eq!(read, UAPI16_READ_END as c_int);
        assert_eq!(String::from_utf8(written).as_deref(), Ok(copy.as_str()));

        // In the copy, the reader filled in the gptFlags of "i" as no auto
        // and read-only. They keep both flags where the features of the two
        // fields go, and count as stated from then on, so a writer of a
        // manifest that records gptFlags alone writes them.
        let mut copied = ptr::null_mut();
        let (data, size) = (copy.as_ptr().cast(), copy.len());
        assert_eq!(uapi16_reader_open_memory(data, size, &mut copied, ptr::null_mut()), 0);
        let mut i = ptr::null_mut();
        while uapi16_reader_next(copied, &mut i, ptr::null_mut()) > 0 {}
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, i).unwrap()), c"i");
        assert!(!uapi16_file_object_has_stated_feature(i, gpt_flags));
        assert_eq!(uapi16_file_object_retain_features(i, &gpt_flags, 1), 0);
        assert_eq!(got(uapi16_file_object_gpt_flags, i), Ok(no_auto | read_only));
        assert!(uapi16_file_object_has_stated_feature(i, gpt_flags));
        let mut only = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"".as_ptr(), &mut only, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_features(only, &gpt_flags, 1), 0);
        let none = uapi16_order_t::UAPI16_ORDER_NONE as OrderNumber;
        assert_eq!(uapi16_file_object_set_order(only, none), 0);
        let written = written_by(|fd| {
            let mut writer = ptr::null_mut();
            assert_eq!(
                new_and_begin(fd, only, None, ptr::null_mut(), &mut writer, ptr::null_mut()),
                0
            );
            assert_eq!(uapi16_writer_write_file(writer, i, ptr::null_mut()), 0);
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
        });
        let kept = format!(r#"{{"gptFlags":{},"name":"i"}}"#, no_auto | read_only);
        let only_record = r#"{"features":["gpt-flags"],"mediaType":"application/vnd.uapi.16.manifest"}"#;
        assert_eq!(
            String::from_utf8(written),
            String::from_utf8(sequence(&[only_record, &kept, TRAILER]))
        );
        assert!(uapi16_file_object_free(only).is_null());
        assert!(uapi16_file_object_free(i).is_null());
        assert!(uapi16_reader_free(copied).is_null());

        // A read-only file that C makes has no gptFlags. Those it is given
        // go out where they have other flags set than the read-only flag,
        // and contradict it without that flag.
        let mut x = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"x".as_ptr(), &mut x, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_read_only(x, yes), 0);
        assert_eq!(got(uapi16_file_object_gpt_flags, x), Err(libc::ENODATA));
        let mut e = ptr::null_mut();
        let written = written_by(|fd| {
            let mut writer = ptr::null_mut();
            assert_eq!(
                new_and_begin(fd, root, None, ptr::null_mut(), &mut writer, ptr::null_mut()),
                0
            );
            for (name, flags) in [(c"x", read_only), (c"y", 0), (c"z", read_only | 1)] {
                assert_eq!(uapi16_file_object_set_name(x, name.as_ptr(), ptr::null_mut()), 0);
                assert_eq!(uapi16_file_object_set_gpt_flags(x, &flags), 0);
                let wrote = uapi16_writer_write_file(writer, x, &mut e);
                if flags == 0 {
                    assert_eq!(wrote, -libc::EBADMSG);
                    assert_eq!(CStr::from_ptr(uapi16_error_field(e)), c"gptFlags");
                    e = uapi16_error_free(e);
                } else {
                    assert_eq!(wrote, 0);
                }
            }
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
        });
        let z = format!(r#"{{"gptFlags":{},"name":"z","readOnly":true}}"#, read_only | 1);
        let expected = sequence(&[root_record, r#"{"name":"x","readOnly":true}"#, &z, TRAILER]);
        assert_eq!(String::from_utf8(written), String::from_utf8(expected));
        assert!(uapi16_file_object_free(x).is_null());
        assert!(uapi16_file_object_free(object).is_null());
        assert!(uapi16_reader_free(reader).is_null());
    }
}

/// The first source of the file object `object`, of any kind.
///
/// # Safety
///
/// `object` is an object, which has a source.
unsafe fn first_source(object: *const uapi16_file_object) -> uapi16_source_t {
    let mut source = MaybeUninit::<uapi16_source_t>::uninit();
    let mut cursor = 0;
    let kinds = Accept::FILE.bits() | Accept::URL.bits() | Accept::LITERAL.bits();
    let size = size_of::<uapi16_source_t>();
    // SAFETY: `object` is an object, as the caller says, and the source
    // and the cursor are locals.
    let found = unsafe { uapi16_file_object_next_source(object, kinds, &mut cursor, source.as_mut_ptr(), size) };
    assert_eq!(found, 1);
    // SAFETY: the call filled the source.
    unsafe { source.assume_init() }
}

/// A call takes a string or bytes of the object it changes, and copies
/// them before it frees them: the name, the owners, the label, an
/// extended attribute and the target of a file object, the strings of
/// its sources, the file, the URL, the encoding, a header field and the
/// literal of a contents object, the mechanism, the key and the signature
/// of a signature object, and the names and the values of the extension
/// fields of all three. Miri holds the calls to that, as no reference to
/// what they are given may last into the change.
#[test]
fn own_strings() {
    let (mut data, mut size): (*const c_void, usize) = (ptr::null(), 0);
    let mut xattr = uapi16_xattr_t {
        name: ptr::null(),
        value: ptr::null(),
        size: 0,
    };
    let mut header = uapi16_http_header_t {
        name: ptr::null(),
        value: ptr::null(),
    };
    // SAFETY: every object is made once, used as the functions say, and
    // freed once. What an object hands out is its own when it is passed
    // back, and read again only after the call that changed it.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        let name = got(uapi16_file_object_name, o).unwrap();
        assert_eq!(uapi16_file_object_set_name(o, name, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, o).unwrap()), c"a");
        assert_eq!(uapi16_file_object_set_user_name(o, c"user".as_ptr()), 0);
        let user = got(uapi16_file_object_user_name, o).unwrap();
        assert_eq!(uapi16_file_object_set_user_name(o, user), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_user_name, o).unwrap()), c"user");
        assert_eq!(uapi16_file_object_set_group_name(o, c"group".as_ptr()), 0);
        let group = got(uapi16_file_object_group_name, o).unwrap();
        assert_eq!(uapi16_file_object_set_group_name(o, group), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_group_name, o).unwrap()), c"group");
        assert_eq!(uapi16_file_object_set_fs_label(o, c"label".as_ptr()), 0);
        let label = got(uapi16_file_object_fs_label, o).unwrap();
        assert_eq!(uapi16_file_object_set_fs_label(o, label), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_fs_label, o).unwrap()), c"label");
        let first = [attribute(c"k", b"value")];
        assert_eq!(uapi16_file_object_set_user_xattrs(o, first.as_ptr(), 1), 0);
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut xattr), 0);
        assert_eq!(
            uapi16_file_object_add_user_xattr(o, xattr.name, xattr.value.cast::<u8>().add(1).cast(), xattr.size - 1),
            0
        );
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut xattr), 0);
        assert_eq!(CStr::from_ptr(xattr.name), c"k");
        assert_eq!(slice::from_raw_parts(xattr.value.cast::<u8>(), xattr.size), b"alue");
        // A whole list of what the object handed out: the two attributes
        // swap their values. A list that fails changes nothing, so what
        // was handed out stays.
        assert_eq!(
            uapi16_file_object_add_user_xattr(o, c"l".as_ptr(), c"other".as_ptr().cast(), 5),
            0
        );
        let mut own = [xattr; 2];
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut own[0]), 0);
        assert_eq!(uapi16_file_object_user_xattr(o, 1, &mut own[1]), 0);
        let twice = [own[0], own[0]];
        assert_eq!(uapi16_file_object_set_user_xattrs(o, twice.as_ptr(), 2), -libc::EINVAL);
        let swapped = [
            uapi16_xattr_t {
                value: own[1].value,
                size: own[1].size,
                ..own[0]
            },
            uapi16_xattr_t {
                value: own[0].value,
                size: own[0].size,
                ..own[1]
            },
        ];
        assert_eq!(uapi16_file_object_set_user_xattrs(o, swapped.as_ptr(), 2), 0);
        let expected: [(&CStr, &[u8]); 2] = [(c"k", b"other"), (c"l", b"alue")];
        for (index, (name, value)) in expected.into_iter().enumerate() {
            assert_eq!(uapi16_file_object_user_xattr(o, index, &mut xattr), 0);
            assert_eq!(CStr::from_ptr(xattr.name), name);
            assert_eq!(slice::from_raw_parts(xattr.value.cast::<u8>(), xattr.size), value);
        }
        assert_eq!(uapi16_file_object_set_type(o, libc::S_IFLNK), 0);
        assert_eq!(
            uapi16_file_object_set_symlink_target(o, c"target".as_ptr().cast(), 6),
            0
        );
        assert_eq!(uapi16_file_object_symlink_target(o, &mut data, &mut size), 0);
        assert_eq!(
            uapi16_file_object_set_symlink_target(o, data.cast::<u8>().add(1).cast(), size - 1),
            0
        );
        assert_eq!(uapi16_file_object_symlink_target(o, &mut data, &mut size), 0);
        assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"arget");
        FILE_EXTENSIONS.own_strings(o);
        assert!(uapi16_file_object_free(o).is_null());

        // The strings of the sources, which go when the contents objects
        // or the name change: those of a file, an encoding and a URL, and
        // the name and the value of a header field.
        let mut p: *mut uapi16_file_object = ptr::null_mut();
        let mut blob: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"b".as_ptr(), &mut p, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_set_name(p, first_source(p).file, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, p).unwrap()), c"b");
        assert_eq!(uapi16_contents_object_new(&mut blob), 0);
        assert_eq!(
            uapi16_contents_object_set_file(blob, c"blobs/1".as_ptr(), ptr::null_mut()),
            0
        );
        assert_eq!(uapi16_file_object_add_contents_object(p, &mut blob), 0);
        assert_eq!(uapi16_file_object_set_name(p, first_source(p).file, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, p).unwrap()), c"blobs/1");
        assert_eq!(uapi16_file_object_set_contents(p, ptr::null_mut(), 0), 0);
        assert_eq!(uapi16_contents_object_new(&mut blob), 0);
        assert_eq!(
            uapi16_contents_object_set_url(blob, c"https://example.com/x".as_ptr()),
            0
        );
        assert_eq!(uapi16_contents_object_set_encoding(blob, c"gzip".as_ptr()), 0);
        assert_eq!(
            uapi16_contents_object_add_http_header(blob, c"Authorization".as_ptr(), c"Bearer t".as_ptr()),
            0
        );
        assert_eq!(uapi16_file_object_add_contents_object(p, &mut blob), 0);
        let encoding = first_source(p).encoding;
        assert_eq!(uapi16_file_object_set_name(p, encoding, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, p).unwrap()), c"gzip");
        assert_eq!(uapi16_file_object_source_http_header(p, 0, 0, &mut header), 0);
        assert_eq!(uapi16_file_object_set_name(p, header.name, ptr::null_mut()), 0);
        assert_eq!(uapi16_file_object_source_http_header(p, 0, 0, &mut header), 0);
        assert_eq!(uapi16_file_object_set_name(p, header.value, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_file_object_name, p).unwrap()), c"Bearer t");
        assert_eq!(uapi16_file_object_set_type(p, libc::S_IFLNK), 0);
        let url = first_source(p).url;
        let length = CStr::from_ptr(url).count_bytes();
        assert_eq!(uapi16_file_object_set_symlink_target(p, url.cast(), length), 0);
        assert_eq!(uapi16_file_object_symlink_target(p, &mut data, &mut size), 0);
        assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"https://example.com/x");
        assert!(uapi16_file_object_free(p).is_null());

        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(
            uapi16_contents_object_set_file(c, c"blobs/1".as_ptr(), ptr::null_mut()),
            0
        );
        let file = got(uapi16_contents_object_file, c).unwrap();
        assert_eq!(uapi16_contents_object_set_file(c, file, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(got(uapi16_contents_object_file, c).unwrap()), c"blobs/1");
        assert_eq!(uapi16_contents_object_set_url(c, c"https://example.com/".as_ptr()), 0);
        let url = got(uapi16_contents_object_url, c).unwrap();
        assert_eq!(uapi16_contents_object_set_url(c, url), 0);
        assert_eq!(
            CStr::from_ptr(got(uapi16_contents_object_url, c).unwrap()),
            c"https://example.com/"
        );
        assert_eq!(uapi16_contents_object_set_encoding(c, c"gzip".as_ptr()), 0);
        let encoding = got(uapi16_contents_object_encoding, c).unwrap();
        assert_eq!(uapi16_contents_object_set_encoding(c, encoding), 0);
        assert_eq!(
            CStr::from_ptr(got(uapi16_contents_object_encoding, c).unwrap()),
            c"gzip"
        );
        assert_eq!(
            uapi16_contents_object_add_http_header(c, c"Accept".as_ptr(), c"*/*".as_ptr()),
            0
        );
        assert_eq!(uapi16_contents_object_http_header(c, 0, &mut header), 0);
        assert_eq!(uapi16_contents_object_add_http_header(c, header.name, header.value), 0);
        assert_eq!(uapi16_contents_object_http_header(c, 1, &mut header), -libc::EINVAL);
        assert_eq!(uapi16_contents_object_http_header(c, 0, &mut header), 0);
        assert_eq!(
            (CStr::from_ptr(header.name), CStr::from_ptr(header.value)),
            (c"Accept", c"*/*")
        );
        // A whole list of what the object handed out: the two fields
        // swap their values. A list that fails changes nothing, so what
        // was handed out stays.
        assert_eq!(
            uapi16_contents_object_add_http_header(c, c"Range".as_ptr(), c"bytes=1-".as_ptr()),
            0
        );
        let mut own = [header; 2];
        assert_eq!(uapi16_contents_object_http_header(c, 0, &mut own[0]), 0);
        assert_eq!(uapi16_contents_object_http_header(c, 1, &mut own[1]), 0);
        let twice = [own[0], own[0]];
        assert_eq!(
            uapi16_contents_object_set_http_headers(c, twice.as_ptr(), 2),
            -libc::EINVAL
        );
        let swapped = [
            uapi16_http_header_t {
                value: own[1].value,
                ..own[0]
            },
            uapi16_http_header_t {
                value: own[0].value,
                ..own[1]
            },
        ];
        assert_eq!(uapi16_contents_object_set_http_headers(c, swapped.as_ptr(), 2), 0);
        let expected = [(c"Accept", c"bytes=1-"), (c"Range", c"*/*")];
        for (index, (name, value)) in expected.into_iter().enumerate() {
            assert_eq!(uapi16_contents_object_http_header(c, index, &mut header), 0);
            assert_eq!(
                (CStr::from_ptr(header.name), CStr::from_ptr(header.value)),
                (name, value)
            );
        }
        assert_eq!(uapi16_contents_object_set_literal(c, c"literal".as_ptr().cast(), 7), 0);
        assert_eq!(uapi16_contents_object_literal(c, &mut data, &mut size), 0);
        assert_eq!(
            uapi16_contents_object_set_literal(c, data.cast::<u8>().add(1).cast(), size - 1),
            0
        );
        assert_eq!(uapi16_contents_object_literal(c, &mut data, &mut size), 0);
        assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"iteral");
        CONTENTS_EXTENSIONS.own_strings(c);
        assert!(uapi16_contents_object_free(c).is_null());

        let mut s: *mut uapi16_signature_object = ptr::null_mut();
        assert_eq!(uapi16_signature_object_new(c"openpgp".as_ptr(), &mut s), 0);
        let mechanism = got(uapi16_signature_object_mechanism, s).unwrap();
        assert_eq!(uapi16_signature_object_set_mechanism(s, mechanism.add(1)), 0);
        assert_eq!(
            CStr::from_ptr(got(uapi16_signature_object_mechanism, s).unwrap()),
            c"penpgp"
        );
        assert_eq!(uapi16_signature_object_set_key(s, c"key".as_ptr().cast(), 3), 0);
        assert_eq!(uapi16_signature_object_key(s, &mut data, &mut size), 0);
        assert_eq!(
            uapi16_signature_object_set_key(s, data.cast::<u8>().add(1).cast(), size - 1),
            0
        );
        assert_eq!(uapi16_signature_object_key(s, &mut data, &mut size), 0);
        assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"ey");
        assert_eq!(uapi16_signature_object_set_data(s, c"data".as_ptr().cast(), 4), 0);
        assert_eq!(uapi16_signature_object_data(s, &mut data, &mut size), 0);
        assert_eq!(
            uapi16_signature_object_set_data(s, data.cast::<u8>().add(1).cast(), size - 1),
            0
        );
        assert_eq!(uapi16_signature_object_data(s, &mut data, &mut size), 0);
        assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"ata");
        SIGNATURE_EXTENSIONS.own_strings(s);
        assert!(uapi16_signature_object_free(s).is_null());
    }
}

/// An add keeps the strings of a list that were handed out where they
/// are, and the getters hand out those of what it added with them: the
/// name of a new extended attribute or extension field goes where it is
/// in the order of the names, a header field that an add gives a value
/// has new strings, an extension field a new value, and the first
/// contents object takes the place of the source of the object's own
/// name. There are enough attributes and extension fields that the runs
/// of their names split. Miri holds the strings that stay to that.
#[test]
fn lists_after_adds() {
    let mut xattr = uapi16_xattr_t {
        name: ptr::null(),
        value: ptr::null(),
        size: 0,
    };
    let none = uapi16_http_header_t {
        name: ptr::null(),
        value: ptr::null(),
    };
    let mut header = none;
    let kinds = Accept::FILE.bits() | Accept::URL.bits();
    // SAFETY: every object is made once, used as the functions say, and
    // freed once. A string that was handed out is read only while the
    // object has it.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        // The names that are added, some of them twice, each with a value
        // of its own.
        let added: Vec<(CString, CString)> = (0..48)
            .map(|i| {
                (
                    CString::new(format!("{:02}", i * 29 % 40)).unwrap(),
                    CString::new(format!("{}", i)).unwrap(),
                )
            })
            .collect();
        // The names in their order, each with the string handed out for
        // it.
        let mut names: BTreeMap<&CStr, *const c_char> = BTreeMap::new();
        for (name, value) in &added {
            let (name, value) = (name.as_c_str(), value.to_bytes());
            assert_eq!(
                uapi16_file_object_add_user_xattr(o, name.as_ptr(), value.as_ptr().cast(), value.len()),
                0
            );
            names.entry(name).or_insert(ptr::null());
            for (index, (&name, handed_out)) in names.iter_mut().enumerate() {
                assert_eq!(uapi16_file_object_user_xattr(o, index, &mut xattr), 0);
                assert_eq!(CStr::from_ptr(xattr.name), name);
                if !handed_out.is_null() {
                    assert_eq!((xattr.name, CStr::from_ptr(*handed_out)), (*handed_out, name));
                }
                *handed_out = xattr.name;
            }
        }
        // The last value of "00", which comes first.
        assert_eq!(uapi16_file_object_user_xattr(o, 0, &mut xattr), 0);
        assert_eq!(slice::from_raw_parts(xattr.value.cast::<u8>(), xattr.size), b"40");

        // The extension fields in the order of their names, each with its
        // value and the strings handed out for it. A field that an add
        // gives a value keeps its name.
        let mut fields: BTreeMap<&CStr, (&CStr, *const c_char, *const c_char)> = BTreeMap::new();
        let mut field = uapi16_extension_t {
            name: ptr::null(),
            value: ptr::null(),
        };
        let added: Vec<(CString, CString)> = added
            .iter()
            .map(|(name, value)| {
                (
                    CString::new(format!("xN{}", name.to_str().unwrap())).unwrap(),
                    value.clone(),
                )
            })
            .collect();
        for (name, value) in &added {
            let (name, value) = (name.as_c_str(), value.as_c_str());
            assert_eq!(
                uapi16_file_object_add_extension(o, name.as_ptr(), value.as_ptr(), ptr::null_mut()),
                0
            );
            let added = fields.entry(name).or_insert((value, ptr::null(), ptr::null()));
            (added.0, added.2) = (value, ptr::null());
            for (index, (&name, (value, handed_out_name, handed_out_value))) in fields.iter_mut().enumerate() {
                assert_eq!(uapi16_file_object_extension(o, index, &mut field), 0);
                assert_eq!(
                    (CStr::from_ptr(field.name), CStr::from_ptr(field.value)),
                    (name, *value)
                );
                if !handed_out_name.is_null() {
                    assert_eq!((field.name, CStr::from_ptr(*handed_out_name)), (*handed_out_name, name));
                }
                if !handed_out_value.is_null() {
                    assert_eq!(
                        (field.value, CStr::from_ptr(*handed_out_value)),
                        (*handed_out_value, *value)
                    );
                }
                (*handed_out_name, *handed_out_value) = (field.name, field.value);
            }
        }
        assert!(uapi16_file_object_free(o).is_null());

        let mut c: *mut uapi16_contents_object = ptr::null_mut();
        assert_eq!(uapi16_contents_object_new(&mut c), 0);
        assert_eq!(uapi16_contents_object_set_url(c, c"https://example.com/".as_ptr()), 0);
        // The fields, each with the strings handed out for it. The one
        // of the name "a" is the one of "A".
        let mut fields: Vec<(&CStr, &CStr, uapi16_http_header_t)> = Vec::new();
        for (name, value) in [(c"A", c"1"), (c"B", c"2"), (c"a", c"3"), (c"C", c"4")] {
            assert_eq!(
                uapi16_contents_object_add_http_header(c, name.as_ptr(), value.as_ptr()),
                0
            );
            let same = |(had, _, _): &(&CStr, &CStr, _)| had.to_bytes().eq_ignore_ascii_case(name.to_bytes());
            match fields.iter().position(same) {
                Some(field) => fields[field] = (name, value, none),
                None => fields.push((name, value, none)),
            }
            for (index, (name, value, handed_out)) in fields.iter_mut().enumerate() {
                assert_eq!(uapi16_contents_object_http_header(c, index, &mut header), 0);
                assert_eq!(
                    (CStr::from_ptr(header.name), CStr::from_ptr(header.value)),
                    (*name, *value)
                );
                if !handed_out.name.is_null() {
                    assert_eq!((header.name, header.value), (handed_out.name, handed_out.value));
                }
                *handed_out = header;
            }
        }
        let names: Vec<&CStr> = fields.iter().map(|&(name, _, _)| name).collect();
        assert_eq!(names, [c"a", c"B", c"C"]);
        assert!(uapi16_contents_object_free(c).is_null());

        // The sources: the file of its own name, then one contents
        // object after the other, one at a URL with a header field.
        let mut p: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"f".as_ptr(), &mut p, ptr::null_mut()), 0);
        assert_eq!(CStr::from_ptr(first_source(p).file), c"f");
        let mut handed_out: Vec<(*const c_char, *const c_char)> = Vec::new();
        for (number, file) in [c"blobs/1", c"blobs/2", c"blobs/3"].into_iter().enumerate() {
            let mut blob: *mut uapi16_contents_object = ptr::null_mut();
            assert_eq!(uapi16_contents_object_new(&mut blob), 0);
            if number == 1 {
                assert_eq!(
                    uapi16_contents_object_set_url(blob, c"https://example.com/".as_ptr()),
                    0
                );
                assert_eq!(
                    uapi16_contents_object_add_http_header(blob, c"Accept".as_ptr(), c"*/*".as_ptr()),
                    0
                );
            } else {
                assert_eq!(uapi16_contents_object_set_file(blob, file.as_ptr(), ptr::null_mut()), 0);
            }
            assert_eq!(uapi16_file_object_add_contents_object(p, &mut blob), 0);
            handed_out.push((ptr::null(), ptr::null()));
            for (index, had) in handed_out.iter_mut().enumerate() {
                let mut source = MaybeUninit::<uapi16_source_t>::uninit();
                let mut cursor = index;
                let size = size_of::<uapi16_source_t>();
                assert_eq!(
                    uapi16_file_object_next_source(p, kinds, &mut cursor, source.as_mut_ptr(), size),
                    1
                );
                let source = source.assume_init();
                let place = if index == 1 { source.url } else { source.file };
                if index == 1 {
                    assert_eq!(uapi16_file_object_source_http_header(p, 1, 0, &mut header), 0);
                }
                let strings = (place, if index == 1 { header.name } else { ptr::null() });
                if !had.0.is_null() {
                    assert_eq!(strings, *had);
                }
                *had = strings;
            }
        }
        let (url, accept) = handed_out[1];
        assert_eq!(
            (CStr::from_ptr(url), CStr::from_ptr(accept)),
            (c"https://example.com/", c"Accept")
        );
        let files: Vec<&CStr> = [0, 2].map(|index| CStr::from_ptr(handed_out[index].0)).into();
        assert_eq!(files, [c"blobs/1", c"blobs/3"]);
        assert!(uapi16_file_object_free(p).is_null());
    }
}

/// Extension fields and extended attributes that a set gives an object all
/// at once, so that the first getter makes several runs of their names,
/// then adds before, between and after them, which split those runs. Every
/// name and value that was handed out stays where it is, but for the value
/// of a field that an add gives a value anew, and every entry is at its
/// number. Miri holds every read through a string that was handed out to
/// that.
#[test]
fn lists_after_set() {
    /// The numbers of a xorshift generator.
    struct Random(u64);

    impl Random {
        /// A number below `bound`.
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    let mut random = Random(3);
    let adds = if cfg!(miri) { 40 } else { 400 };
    // SAFETY: the object is made once and freed once, the lists are as long
    // as they say, the strings are locals or literals, and a string that was
    // handed out is read only while the object has it.
    unsafe {
        let mut o: *mut uapi16_file_object = ptr::null_mut();
        assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut o, ptr::null_mut()), 0);
        let set: Vec<CString> = (0..20)
            .map(|i| CString::new(format!("xN{:03}", i * 10)).unwrap())
            .collect();
        let list: Vec<uapi16_extension_t> = set
            .iter()
            .map(|name| uapi16_extension_t {
                name: name.as_ptr(),
                value: c"1".as_ptr(),
            })
            .collect();
        assert_eq!(
            uapi16_file_object_set_extensions(o, list.as_ptr(), list.len(), ptr::null_mut()),
            0
        );
        // The names in their order, each with the strings of its first hand
        // out and its value.
        let mut fields: BTreeMap<CString, (*const c_char, *const c_char, CString)> = BTreeMap::new();
        for (index, name) in set.iter().enumerate() {
            let mut field = uapi16_extension_t {
                name: ptr::null(),
                value: ptr::null(),
            };
            assert_eq!(uapi16_file_object_extension(o, index, &mut field), 0);
            assert_eq!(CStr::from_ptr(field.name), name.as_c_str());
            fields.insert(name.clone(), (field.name, field.value, c"1".to_owned()));
        }
        for round in 0..adds {
            let name = CString::new(format!("xN{:03}", random.below(300))).unwrap();
            let value = CString::new(format!("{}", round + 2)).unwrap();
            assert_eq!(
                uapi16_file_object_add_extension(o, name.as_ptr(), value.as_ptr(), ptr::null_mut()),
                0
            );
            // A field that an add gives a value anew keeps its name, and its
            // value is made anew when a caller asks for it.
            let had = fields.get(&name).map(|&(name, _, _)| name);
            fields.insert(name.clone(), (had.unwrap_or(ptr::null()), ptr::null(), value));
            // Every string that was handed out, read through the pointer of
            // its first hand out, before a getter runs again.
            for (expected, (name, value, text)) in &fields {
                if !name.is_null() {
                    assert_eq!(CStr::from_ptr(*name), expected.as_c_str());
                }
                if !value.is_null() {
                    assert_eq!(CStr::from_ptr(*value), text.as_c_str());
                }
            }
            for (index, (expected, (name, value, text))) in fields.iter_mut().enumerate() {
                let mut field = uapi16_extension_t {
                    name: ptr::null(),
                    value: ptr::null(),
                };
                assert_eq!(uapi16_file_object_extension(o, index, &mut field), 0);
                assert_eq!(CStr::from_ptr(field.name), expected.as_c_str());
                assert_eq!(CStr::from_ptr(field.value), text.as_c_str());
                if !name.is_null() {
                    assert_eq!(field.name, *name);
                }
                if !value.is_null() {
                    assert_eq!(field.value, *value);
                }
                // The pointers of the first hand out stay, so that the next
                // round reads through them.
                if name.is_null() {
                    *name = field.name;
                }
                if value.is_null() {
                    *value = field.value;
                }
            }
        }

        // The same for extended attributes.
        let set: Vec<CString> = (0..20)
            .map(|i| CString::new(format!("a{:03}", i * 10)).unwrap())
            .collect();
        let list: Vec<uapi16_xattr_t> = set
            .iter()
            .map(|name| uapi16_xattr_t {
                name: name.as_ptr(),
                value: b"v".as_ptr().cast(),
                size: 1,
            })
            .collect();
        assert_eq!(uapi16_file_object_set_user_xattrs(o, list.as_ptr(), list.len()), 0);
        let mut names: BTreeMap<CString, *const c_char> = BTreeMap::new();
        let mut xattr = uapi16_xattr_t {
            name: ptr::null(),
            value: ptr::null(),
            size: 0,
        };
        for (index, name) in set.iter().enumerate() {
            assert_eq!(uapi16_file_object_user_xattr(o, index, &mut xattr), 0);
            assert_eq!(CStr::from_ptr(xattr.name), name.as_c_str());
            names.insert(name.clone(), xattr.name);
        }
        for _ in 0..adds {
            let name = CString::new(format!("a{:03}", random.below(300))).unwrap();
            assert_eq!(
                uapi16_file_object_add_user_xattr(o, name.as_ptr(), b"w".as_ptr().cast(), 1),
                0
            );
            names.entry(name).or_insert(ptr::null());
            for (expected, name) in &names {
                if !name.is_null() {
                    assert_eq!(CStr::from_ptr(*name), expected.as_c_str());
                }
            }
            for (index, (expected, name)) in names.iter_mut().enumerate() {
                assert_eq!(uapi16_file_object_user_xattr(o, index, &mut xattr), 0);
                assert_eq!(CStr::from_ptr(xattr.name), expected.as_c_str());
                if !name.is_null() {
                    assert_eq!(xattr.name, *name);
                } else {
                    *name = xattr.name;
                }
            }
        }
        assert!(uapi16_file_object_free(o).is_null());
    }
}
