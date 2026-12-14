// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_error, why a call failed, and its functions.

use super::*;

/// Summary: get the details of a failed call
///
/// A uapi16_error describes why a call failed. A function that takes
/// `reterr_error` stores one in `*reterr_error` when it fails, unless
/// `reterr_error` is NULL, and uapi16_error_free() frees it.
/// `*reterr_error` must be NULL. A function that finds anything else there,
/// such as an error that was not freed, fails with EINVAL before it does
/// anything else, and leaves `*reterr_error` unchanged.
///
/// An error has a kind, see uapi16_error_kind_t, an errno, which the
/// function returned as a negative value, and a human-readable message.
/// Depending on the error, it also names a file, a feature, a rule, a field
/// or a record. The strings and bytes that the functions on this page
/// return belong to the error and stay valid until it is freed, or are
/// constants of the library.
#[derive(Clone, Debug)]
pub(super) struct uapi16_error {
    pub(super) kind: uapi16_error_kind_t,
    /// The errno, a positive number.
    pub(super) errno: c_int,
    pub(super) path: Option<CString>,
    pub(super) hardlink_path: Option<CString>,
    /// The one feature it is about.
    pub(super) feature: Option<uapi16_feature_t>,
    pub(super) raw_name: Option<Box<[u8]>>,
    pub(super) name_problem: Option<uapi16_name_problem_t>,
    /// The field it is about.
    pub(super) field: Option<Field>,
    /// The record it is about, counting from 0.
    pub(super) record_number: Option<u64>,
    /// The rule of the specification that is broken.
    pub(super) problem: Option<ManifestProblem>,
    /// What the error says, see [`uapi16_error_message`].
    pub(super) message: Cow<'static, CStr>,
}

impl Object for uapi16_error {}

// What the description of the C API leaves open about errors. These are
// the answers until it says.
impl uapi16_error {
    /// The errno of an I/O error that no system call gave one: a link of
    /// procfs that leads to another file than the one it is for, a scratch
    /// file that was changed, one with a name that its file system doesn't
    /// keep to its owner, and a file of no type a manifest has.
    const WITHOUT_ERRNO: c_int = libc::EIO;
    /// The errno of a descriptor that is negative.
    pub(super) const NO_DESCRIPTOR: c_int = libc::EBADF;
    /// The errno of a getter of what its object does not have: a field of
    /// a file object, and the record of an error that is about none.
    const NO_DATA: c_int = libc::ENODATA;
}

impl uapi16_error {
    /// The kind and the errno of a call on an object that takes nothing
    /// more: a writer or a computation that is finished, and a reader that
    /// failed.
    const ENDED: (uapi16_error_kind_t, c_int) = (uapi16_error_kind_t::UAPI16_ERROR_ENDED, libc::ESTALE);

    /// An error of the kind `kind` with the errno `errno`, about nothing in
    /// particular, which says `message`.
    fn new(kind: uapi16_error_kind_t, errno: c_int, message: &'static CStr) -> uapi16_error {
        uapi16_error {
            kind,
            errno,
            path: None,
            hardlink_path: None,
            feature: None,
            raw_name: None,
            name_problem: None,
            field: None,
            record_number: None,
            problem: None,
            message: Cow::Borrowed(message),
        }
    }

    /// The error of a call that is refused for how it was made, before it
    /// did anything, with the errno `errno`, which says `message`.
    pub(super) fn invalid_argument(errno: c_int, message: &'static CStr) -> uapi16_error {
        uapi16_error::new(uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, errno, message)
    }

    /// The error of a call with an object, a string or a `ret_` argument that
    /// is NULL, or with a flag, a bit or a number that is never valid there.
    pub(super) fn misuse() -> uapi16_error {
        uapi16_error::invalid_argument(
            libc::EINVAL,
            c"the call is not valid: an object, a string or a pointer for a result is NULL, or a flag, a bit, a number or a size is none the call takes",
        )
    }

    /// The error of a call with a value that this library doesn't know and
    /// a later one may: a feature, an order, a state of validity, a flag or
    /// a bit of flags that a later header names. A call is checked for it
    /// after what fails with EINVAL and EBADF, so it fails with it only
    /// where everything else the call is given is valid, and before its
    /// process.
    pub(super) fn unknown() -> uapi16_error {
        uapi16_error::invalid_argument(
            libc::EOPNOTSUPP,
            c"the call has a feature, an order, a validity state, a flag or a bit that this library does not know, and a later one may",
        )
    }

    /// The error of a call with a struct of a later header that sets a
    /// field this library doesn't know, uapi16_verifier_ops_t, which the
    /// call refuses as copy_struct_from_user() does, rather than have what
    /// the field is for go unused. A call is checked for it after what
    /// fails with EINVAL and EBADF, as for a value of a later library.
    pub(super) fn later_struct() -> uapi16_error {
        uapi16_error::invalid_argument(
            libc::E2BIG,
            c"the call has a struct of a later header that sets a field this library does not know",
        )
    }

    /// The error of a getter of what its object does not have. Such a
    /// getter takes no `reterr_error`, so only its errno gets to a caller.
    pub(super) fn absent() -> uapi16_error {
        uapi16_error::invalid_argument(uapi16_error::NO_DATA, c"the object does not have what was asked for")
    }

    /// The error of a call on an object that takes nothing more: a writer
    /// or a computation that is finished, and a writer that failed.
    pub(super) fn ended() -> uapi16_error {
        let (kind, errno) = uapi16_error::ENDED;
        uapi16_error::new(
            kind,
            errno,
            c"the object accepts no further calls: it is finished, or a write, a walk or its callback failed",
        )
    }

    /// The error of a call with a name that is not the name of a file
    /// object, for `problem`.
    pub(super) fn bad_name(problem: NameProblem) -> uapi16_error {
        let message = format!("not the name of a file object: {}", problem);
        uapi16_error {
            name_problem: uapi16_name_problem_t::from_problem(problem),
            message: Cow::Owned(CString::new(message).unwrap_or_default()),
            ..uapi16_error::misuse()
        }
    }

    /// The error of a setter with a string that is no name of an extension
    /// field, for the problem `name_problem`, where it has one, which says
    /// `message`.
    pub(super) fn bad_extension_name(name_problem: Option<NameProblem>, message: String) -> uapi16_error {
        uapi16_error {
            name_problem: name_problem.and_then(uapi16_name_problem_t::from_problem),
            message: Cow::Owned(CString::new(message).unwrap_or_default()),
            ..uapi16_error::misuse()
        }
    }

    /// The error of a setter with a string that is no value of an extension
    /// field, for the rule of a manifest `problem` that it breaks, where it
    /// breaks one, which says `message`.
    pub(super) fn bad_extension_value(problem: Option<ManifestProblem>, message: String) -> uapi16_error {
        uapi16_error {
            problem,
            message: Cow::Owned(CString::new(message).unwrap_or_default()),
            ..uapi16_error::misuse()
        }
    }

    /// The error about the extension field `field` of a list, its name or
    /// its number: what the error says, with the field in front.
    pub(super) fn in_extension_field(self, field: impl std::fmt::Display) -> uapi16_error {
        let message = format!("extension field {}: {}", field, self.message.to_string_lossy());
        uapi16_error {
            message: Cow::Owned(CString::new(message).unwrap_or_default()),
            ..self
        }
    }

    /// The kind and the errno C has for the error `error` of the builder:
    /// the kind of the same name. The match has every kind, so one that is
    /// added does not build until it is here.
    fn kind_of(error: &Error) -> (uapi16_error_kind_t, c_int) {
        match error.kind() {
            ErrorKind::Io => uapi16_error::io_kind_of(error),
            ErrorKind::Exists => (uapi16_error_kind_t::UAPI16_ERROR_EXISTS, libc::EEXIST),
            ErrorKind::Duplicate => (uapi16_error_kind_t::UAPI16_ERROR_DUPLICATE, libc::EEXIST),
            ErrorKind::Changed => (uapi16_error_kind_t::UAPI16_ERROR_CHANGED, libc::ESTALE),
            ErrorKind::HardlinkMismatch => (uapi16_error_kind_t::UAPI16_ERROR_HARDLINK_MISMATCH, libc::ESTALE),
            ErrorKind::UnwritableName => {
                let errno = match error.name_problem() {
                    Some(NameProblem::NotUtf8) => libc::EILSEQ,
                    Some(NameProblem::TooLong) => libc::ENAMETOOLONG,
                    _ => libc::EINVAL,
                };
                (uapi16_error_kind_t::UAPI16_ERROR_UNWRITABLE_NAME, errno)
            }
            ErrorKind::NotDirectory => (uapi16_error_kind_t::UAPI16_ERROR_NOT_DIRECTORY, libc::ENOTDIR),
            ErrorKind::FeatureUnavailable => (uapi16_error_kind_t::UAPI16_ERROR_FEATURE_UNAVAILABLE, libc::EOPNOTSUPP),
            ErrorKind::InvalidArgument => (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL),
            ErrorKind::Loop => (uapi16_error_kind_t::UAPI16_ERROR_LOOP, libc::ELOOP),
            ErrorKind::MissingParent => (uapi16_error_kind_t::UAPI16_ERROR_MISSING_PARENT, libc::ENOENT),
            ErrorKind::TooLarge => (uapi16_error_kind_t::UAPI16_ERROR_TOO_LARGE, libc::E2BIG),
            ErrorKind::Ended => uapi16_error::ENDED,
            ErrorKind::Manifest(_) => (uapi16_error_kind_t::UAPI16_ERROR_MANIFEST, libc::EBADMSG),
            ErrorKind::Revoked => (uapi16_error_kind_t::UAPI16_ERROR_REVOKED, libc::EKEYREVOKED),
            ErrorKind::NotYetValid => (uapi16_error_kind_t::UAPI16_ERROR_NOT_YET_VALID, libc::EKEYEXPIRED),
            ErrorKind::Expired => (uapi16_error_kind_t::UAPI16_ERROR_EXPIRED, libc::EKEYEXPIRED),
            ErrorKind::Callback => (
                uapi16_error_kind_t::UAPI16_ERROR_CALLBACK,
                uapi16_error::io_kind_of(error).1,
            ),
            ErrorKind::Unsigned => (uapi16_error_kind_t::UAPI16_ERROR_UNSIGNED, libc::ENOKEY),
            ErrorKind::NotVerified => (uapi16_error_kind_t::UAPI16_ERROR_NOT_VERIFIED, libc::EKEYREJECTED),
            ErrorKind::TooManySignatures => (uapi16_error_kind_t::UAPI16_ERROR_TOO_MANY_SIGNATURES, libc::E2BIG),
        }
    }

    /// The rule of the specification that C names for the error `error` of
    /// the builder: the problem of a malformed manifest, and
    /// [`ManifestProblem::RecordTooLarge`] for a record that is too large,
    /// which Rust has as a kind of its own.
    fn problem_of(error: &Error) -> Option<ManifestProblem> {
        match error.kind() {
            ErrorKind::Manifest(problem) => Some(problem),
            ErrorKind::TooLarge => Some(ManifestProblem::RecordTooLarge),
            _ => None,
        }
    }

    /// The kind and the errno of the error `error` of a system call: the
    /// errno it failed with, or [`uapi16_error::WITHOUT_ERRNO`] where it
    /// has none.
    fn io_kind_of(error: &Error) -> (uapi16_error_kind_t, c_int) {
        let errno = error.io_error().and_then(io::Error::raw_os_error);
        let errno = errno.filter(|errno| *errno > 0);
        (
            uapi16_error_kind_t::UAPI16_ERROR_IO,
            errno.unwrap_or(uapi16_error::WITHOUT_ERRNO),
        )
    }
}

impl From<Error> for uapi16_error {
    /// The error C has for the error `error` of the builder: its kind and
    /// its errno, and what it is about and what it says as strings C can
    /// take.
    fn from(error: Error) -> uapi16_error {
        let (kind, errno) = uapi16_error::kind_of(&error);
        // No name of a file object has a NUL, which is a control character.
        let text = |text: Option<&str>| text.and_then(|text| CString::new(text).ok());
        // A message quotes what was wrong, a NUL as well, which C takes as
        // an escape.
        let message = CString::new(error.to_string().replace('\0', "\\0")).unwrap_or_default();
        uapi16_error {
            message: Cow::Owned(message),
            kind,
            errno,
            path: text(error.name()),
            hardlink_path: text(error.hardlink_name()),
            feature: error.feature().and_then(uapi16_feature_t::from_features),
            raw_name: error.raw_name().map(|name| name.as_bytes().into()),
            name_problem: error.name_problem().and_then(uapi16_name_problem_t::from_problem),
            field: error.field(),
            record_number: error.record_number(),
            problem: uapi16_error::problem_of(&error),
        }
    }
}

/// uapi16_error_kind() returns the kind of the error, see
/// uapi16_error_kind_t.
///
/// Return value: the kind, or 0 if `error` is NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_error_kind(error: *const uapi16_error) -> ErrorKindNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    error.map_or(0, |error| error.kind as u64)
}

/// uapi16_error_errno() returns the errno of `error`, as a positive number.
/// The function that failed returned it negated.
///
/// Return value: the errno, or 0 if `error` is NULL.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_error_errno(error: *const uapi16_error) -> c_int {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    error.map_or(0, |error| error.errno)
}

/// uapi16_error_path() returns the name of the file that `error` is about,
/// as in the manifest. The name of the root is the empty string. For a name
/// that a manifest cannot hold, it is the name of the directory that the
/// file is in, see uapi16_error_raw_name().
///
/// Return value: the name, or NULL if the error is not about a file, or if
/// `error` is NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_error_path(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let path = error.and_then(|error| error.path.as_deref());
    path.map_or(ptr::null(), CStr::as_ptr)
}

/// uapi16_error_hardlink_path() returns, for an error of the kind
/// UAPI16_ERROR_HARDLINK_MISMATCH, the other name of the inode, with which
/// the file of uapi16_error_path() was compared.
///
/// Return value: the name, or NULL for an error of another kind, or if
/// `error` is NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_error_hardlink_path(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let path = error.and_then(|error| error.hardlink_path.as_deref());
    path.map_or(ptr::null(), CStr::as_ptr)
}

/// uapi16_error_feature() returns the feature that `error` is about: for
/// UAPI16_ERROR_FEATURE_UNAVAILABLE the feature that cannot be read, and
/// for options that record a partition feature, that feature.
///
/// Return value: the feature, or UAPI16_FEATURE_NONE if the error is not
/// about a feature, or if `error` is NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_error_feature(error: *const uapi16_error) -> FeatureNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let feature = error.and_then(|error| error.feature);
    feature.unwrap_or(uapi16_feature_t::UAPI16_FEATURE_NONE) as FeatureNumber
}

/// uapi16_error_raw_name() returns, for an error of the kind
/// UAPI16_ERROR_UNWRITABLE_NAME, the name of the file as its directory lists
/// it: one component. The bytes need not be UTF-8, and are not
/// null-terminated. The function stores their number in `*ret_size`, unless
/// `ret_size` is NULL.
///
/// Return value: a pointer to the bytes, or NULL for an error of another
/// kind, or if `error` is NULL. `*ret_size` is 0 in that case.
#[no_mangle]
unsafe extern "C" fn uapi16_error_raw_name(error: *const uapi16_error, ret_size: *mut usize) -> *const c_void {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let name = error.and_then(|error| error.raw_name.as_deref());
    if !ret_size.is_null() {
        // SAFETY: `ret_size` is not NULL, so it is valid for the write of a
        // size by the rules of the caller.
        unsafe { ret_size.write(name.map_or(0, <[u8]>::len)) };
    }
    name.map_or(ptr::null(), |name| name.as_ptr().cast())
}

/// uapi16_error_name_problem() returns the naming rule that a name breaks,
/// for these errors:
///
/// - UAPI16_ERROR_UNWRITABLE_NAME, for the name of uapi16_error_raw_name().
/// - UAPI16_ERROR_MANIFEST with UAPI16_MANIFEST_PROBLEM_INVALID_NAME, for
///   the name of the record.
/// - UAPI16_ERROR_MANIFEST with UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS
///   about the field "file", for the file that a contents object names.
/// - UAPI16_ERROR_INVALID_ARGUMENT, for a name or a path that a function
///   was given and refused. For the name of an extension field, it is
///   UAPI16_NAME_PROBLEM_NOT_UTF8 for a name that is not UTF-8,
///   UAPI16_NAME_PROBLEM_CONTROL_CHARACTER for a name of the form that
///   contains a control character, and 0 for any other, see
///   uapi16_file_object_add_extension().
///
/// Return value: the rule, or 0 for any other error, or if `error` is
/// NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_error_name_problem(error: *const uapi16_error) -> NameProblemNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let problem = error.and_then(|error| error.name_problem);
    problem.map_or(0, |problem| problem as u64)
}

/// uapi16_error_manifest_problem() returns the rule of the specification
/// that a manifest or a file object breaks, for an error of the kind
/// UAPI16_ERROR_MANIFEST or UAPI16_ERROR_TOO_LARGE. For
/// UAPI16_ERROR_INVALID_ARGUMENT, it returns the rule that the value of an
/// extension field breaks, which a setter refused, see
/// uapi16_file_object_add_extension(). uapi16_manifest_problem_name()
/// returns the name of the rule.
///
/// Return value: the rule, or 0 for any other error, or if `error` is
/// NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_error_manifest_problem(error: *const uapi16_error) -> ManifestProblemNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let problem = error.and_then(|error| error.problem);
    problem.map_or(0, |problem| {
        uapi16_manifest_problem_t::from(problem) as ManifestProblemNumber
    })
}

/// uapi16_error_field() returns the name of the field that `error` is
/// about, as the specification spells it, such as "mode" or "inodeToken".
///
/// Return value: the name, or NULL if the error is not about a field, or if
/// `error` is NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_error_field(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let field = error.and_then(|error| error.field).and_then(Field::c_name);
    field.map_or(ptr::null(), CStr::as_ptr)
}

/// uapi16_error_record_number() stores in `*ret_record_number` the number
/// of the record that `error` is about, counting from 0 for the record of
/// the root. For a reader, it is the record that failed. For a
/// uapi16_writer, it is the number that the refused record would have had.
/// The same holds for a manifest writer, which writes its records when it
/// finishes: for a signature object that
/// uapi16_manifest_writer_add_signature() refuses, and for a file object
/// that one of the finish functions refuses when it writes it.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `error` or `ret_record_number` is NULL.
/// - ENODATA: The error is not about a record, such as an error of
///   uapi16_manifest_writer_add_object() or of
///   uapi16_manifest_writer_add_tree().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_error_record_number(
    error: *const uapi16_error,
    ret_record_number: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed, which nothing changes, and `ret_record_number` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_error::read(error, ret_record_number, |error| {
            error.record_number.ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_error_message() returns the human-readable message of `error`. An
/// error about a record of a manifest names the record first, as
/// uapi16_error_record_number() returns it, and the name of the file if it
/// has one, with control characters escaped, such as \n and \u{1b}:
/// "manifest record 5 (EFI/BOOT): ...", and "manifest record 0: ..." for
/// the root. An error that the C API itself creates states what is wrong
/// with the call: an argument that it does not accept, a name that it
/// refuses and why, a negative file descriptor, an object of the parent
/// process, or an object that accepts no further calls.
///
/// Return value: the message, which is NULL only if `error` is NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_error_message(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    error.map_or(ptr::null(), |error| error.message.as_ptr())
}

/// uapi16_error_free() frees `error`. `error` may be NULL.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_error_free(error: *mut uapi16_error) -> *mut uapi16_error {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_error::free(error) }
}
