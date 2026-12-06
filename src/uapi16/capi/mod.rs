// SPDX-License-Identifier: LGPL-2.1-or-later
//! The C API of the crate, which the feature `capi` adds: what uapi16.h
//! declares. cbindgen writes that header from this module, see cbindgen.toml:
//! the types, the enums with their numbers, the functions, and the comments
//! on them, which are written for callers in C. The rules that hold for
//! every function are in the comment at the top of the header, which
//! cbindgen.toml has.
//!
//! With the feature, this module has unsafe code as well, next to the
//! modules ioctl, nss and wipe and the one cast of the module name. A
//! caller in C hands over pointers and numbers, and nothing can check what
//! a pointer leads to. So every function takes this on trust, which the
//! SAFETY comments call the rules of the caller:
//!
//! - An object is NULL, or a pointer that a function of this module
//!   returned and that was not freed since. No two calls use an object at
//!   the same time, except for calls that only read it: those of reports
//!   and errors, and of a file object that nothing changes.
//! - A string is NULL, or points to bytes that end in a NUL and that do
//!   not change during the call.
//! - Bytes are a pointer and a size. Unless the size is 0, the pointer is
//!   NULL or valid for the read of that many bytes, which do not change
//!   during the call.
//! - An object that a caller hands over, the `contents` of
//!   uapi16_file_object_add_contents_object(), is NULL, or valid for the read
//!   and the write of a pointer, and that pointer is NULL or an object, as
//!   above. The `contents` of uapi16_file_object_set_contents(), which
//!   hands over `n_contents` objects at once, is the same with `n_contents`
//!   pointers in a row, unless that count is 0 or more than anything in
//!   memory holds. The caller uses an object no more once a call took it.
//! - A list of features, the `features` of
//!   uapi16_manifest_options_set_features() and of the calls like it, is
//!   NULL, or aligned as a uapi16_feature_t and valid for the read of
//!   `n_features` features, unless that count is 0 or more than anything
//!   in memory holds. They do not change during the call.
//! - Every `ret_` argument is NULL, or valid for the write of what it is
//!   for. The `ret_object` and the `ret_signature` of the two functions
//!   that read from a reader are valid for the read of a pointer as well,
//!   and that pointer is NULL or an object, as above. The `ret_source` of
//!   uapi16_file_object_next_source() is valid for the write of the
//!   `size` bytes the call is given, and its `cursor` is NULL or valid for
//!   the read and the write of a size, which is none of those bytes.
//!   Nothing else reads or writes either during the call.
//! - `reterr_error` is NULL, or valid for the read and the write of a
//!   pointer that nothing else uses during the call. A caller is told that
//!   it points to NULL then.
//! - A descriptor that is not negative is open and stays open during the
//!   call. One that an object keeps stays open until the object is freed.
//!
//! Everything else is checked before it is used: an object, a string,
//! bytes, a list, an object handed over or a `ret_` argument that is NULL,
//! a `reterr_error` that points to anything but NULL, a descriptor that is
//! negative, the size of a source, a feature, a flag, a bit or a number
//! that nothing here knows, a name of a file object that is not UTF-8 or
//! that is none for another reason, a name of a new file that names none,
//! and an object that is handed over twice at once. The pointers are
//! turned into references, borrowed descriptors, strings and slices where
//! a function begins, a string, bytes and a list of features where a call
//! reads them, in [`Descriptor`], [`Text`], [`Bytes`], [`FeatureList`],
//! [`Place`], [`Refill`], [`Handover`], [`Handovers`], [`ErrorPlace`] and
//! [`Object`], and everything after that is safe code. The exceptions are
//! [`Lent`], which holds a descriptor that a caller lends to an object,
//! [`SourcePlace`], which writes a source of a caller a part at a time,
//! since it can be shorter or longer than the library's, and two types
//! that have nothing of a caller: [`ForkCheck`], which maps the page that
//! tells a child of a fork(), and [`OnceBox`], which keeps what is made
//! once.
//!
//! A panic does not unwind into C: a function with the C ABI aborts the
//! process instead. So does an allocation that fails.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]
// The types, the enumerators and the functions have the names C has for
// them.
#![allow(non_camel_case_types)]

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::mem;
use std::num::{NonZeroU64, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::{self, AtomicBool, AtomicPtr, AtomicUsize};
use std::sync::Arc;

use rustix::fs::IFlags;

use crate::decoder::Object as ReadObject;
use crate::error::{Error, ErrorKind, Field, ManifestProblem, TreeProblem, ValidityProblem};
use crate::ioctl::DosAttributes;
use crate::name::NamePair;
use crate::record_decoder::{Subject, ROOT_RECORD};
use crate::sys::NewFile;
use crate::wipe::WipedCString;
use crate::{
    Accept, AddFlags, ContentsLocation, ContentsObject, FatSerial, Features, Fed, FileObject, FilePath,
    FileSystemIdentity, GptPartition, InodeAttributes, InodeType, ManifestOptions, ManifestReport, ManifestWriter,
    Mode, Name, NameProblem, Order, Reader, Refused, RootObject, Sha256, Sha256Context, SignatureObject,
    SignedManifestWriter, Source, SourceLocation, Uuid, Validity, ValidityWindow, WithTree, Writer,
};

use lend::{Descriptor, Lent};

#[cfg(test)]
mod tests;

/// A feature of a manifest: what its file objects record. The features
/// are those of the specification, which spells them in lower case with
/// dashes: UAPI16_FEATURE_USER_XATTR is user-xattr. A feature is a number.
/// Later versions add features after the last one, with the next numbers,
/// and never renumber one: a number keeps its feature. A call takes one
/// feature, or a list of them, and says whether an object has one.
///
/// The features of partitions, UAPI16_FEATURE_GPT_LABEL to
/// UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, don't apply to a tree of
/// files. No manifest writer is made for options that have one of them. The
/// writer of records takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum uapi16_feature_t {
    /// No feature. uapi16_feature_from_name() returns it for a name that no
    /// feature of this library has.
    UAPI16_FEATURE_NONE = 0,
    /// The access mode.
    UAPI16_FEATURE_MODE = 1,
    /// The user ID of the owner.
    UAPI16_FEATURE_UID = 2,
    /// The group ID of the owner.
    UAPI16_FEATURE_GID = 3,
    /// The name of the owning user, as the user database of the host has
    /// it.
    UAPI16_FEATURE_USER_NAME = 4,
    /// The name of the owning group, as the user database of the host has
    /// it.
    UAPI16_FEATURE_GROUP_NAME = 5,
    /// The size of the data of a regular file.
    UAPI16_FEATURE_SIZE = 6,
    /// The SHA-256 hash of the data of a regular file.
    UAPI16_FEATURE_SHA256 = 7,
    /// The targets of symbolic links.
    UAPI16_FEATURE_SYMLINK = 8,
    /// The major and minor numbers of device nodes.
    UAPI16_FEATURE_DEVICE = 9,
    /// Which file objects are names of one file.
    UAPI16_FEATURE_HARDLINK = 10,
    /// The modification time.
    UAPI16_FEATURE_MTIME = 11,
    /// The extended attributes of the user namespace.
    ///
    /// The walk of uapi16_manifest_writer_add_tree() opens no file for its
    /// extended attributes. Those of a file that is open anyway are read
    /// from the open file: a directory that is walked into, a regular file
    /// whose data is hashed, and a regular file or a directory that is
    /// opened for its inode flags, its DOS attributes or the identity of
    /// its file system. Those of any other file are read through /proc.
    /// Without a /proc they can't be read, and it has to be the one of the
    /// kernel: whoever can mount something else there can have such a file
    /// recorded with the attributes of another one.
    UAPI16_FEATURE_USER_XATTR = 12,
    /// The DOS attribute hidden.
    UAPI16_FEATURE_FLAG_HIDDEN = 13,
    /// The DOS attribute system.
    UAPI16_FEATURE_FLAG_SYSTEM = 14,
    /// The DOS attribute archive.
    UAPI16_FEATURE_FLAG_ARCHIVE = 15,
    /// The inode flag append only.
    UAPI16_FEATURE_FLAG_APPEND_ONLY = 16,
    /// The inode flag immutable.
    UAPI16_FEATURE_FLAG_IMMUTABLE = 17,
    /// The inode flag no atime updates.
    UAPI16_FEATURE_FLAG_NO_ATIME = 18,
    /// The inode flag no copy on write.
    UAPI16_FEATURE_FLAG_NO_COW = 19,
    /// The inode flag no dump.
    UAPI16_FEATURE_FLAG_NO_DUMP = 20,
    /// Whether a file is read-only.
    UAPI16_FEATURE_READ_ONLY = 21,
    /// The UUID of the file system of the root.
    ///
    /// UAPI16_FEATURE_FS_UUID and UAPI16_FEATURE_FAT_SERIAL are read from the
    /// root. A root whose file system has no UUID is written without one,
    /// as FAT and exFAT have none, and so is one whose file system has no
    /// volume serial number, which only FAT and exFAT have. That leaves
    /// nothing out. A UUID or a volume serial number the file system has
    /// and the kernel doesn't tell is left out as well, and counted in
    /// uapi16_manifest_report_fields_omitted(): the UUID of btrfs, any UUID
    /// before Linux 6.9, and the volume serial number of exFAT. A manifest
    /// without a root has neither.
    UAPI16_FEATURE_FS_UUID = 22,
    /// The label of the file system of the root.
    UAPI16_FEATURE_FS_LABEL = 23,
    /// The volume serial number of the FAT file system of the root.
    UAPI16_FEATURE_FAT_SERIAL = 24,
    /// The label of a partition.
    UAPI16_FEATURE_GPT_LABEL = 25,
    /// The UUID of a partition.
    UAPI16_FEATURE_GPT_UUID = 26,
    /// The type UUID of a partition.
    UAPI16_FEATURE_GPT_TYPE_UUID = 27,
    /// The disk UUID of a partition table.
    UAPI16_FEATURE_GPT_DISK_UUID = 28,
    /// The attribute flags of a partition.
    UAPI16_FEATURE_GPT_FLAGS = 29,
    /// The partition attribute flag no auto.
    UAPI16_FEATURE_GPT_FLAG_NO_AUTO = 30,
    /// The partition attribute flag grow file system.
    UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM = 31,
}

/// The order a manifest lists its file objects in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_order_t {
    /// No order. uapi16_file_object_set_order() takes the order of the root
    /// away with it, and uapi16_file_object_order() fails with -ENODATA for
    /// a root without one. With such a root uapi16_writer_begin() writes a
    /// manifest that declares none.
    UAPI16_ORDER_NONE = 0,
    /// The order of the code points of the names, component by component:
    /// codepoint in the specification.
    UAPI16_ORDER_CODEPOINT = 1,
}

/// A flag of uapi16_manifest_writer_add_tree(). A set of them is a
/// uapi16_add_flags_t.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_add_flag_t {
    /// No flag.
    // Only C names it: a set without a flag is 0 here.
    #[allow(dead_code)]
    UAPI16_ADD_NONE = 0,
    /// Walk into mount points instead of writing them as empty
    /// directories.
    UAPI16_ADD_CROSS_MOUNTS = 1 << 0,
    /// Leave out what the walk can't list as it is, a directory with
    /// everything below it, and count it in
    /// uapi16_manifest_report_entries_omitted(), instead of failing: a file
    /// whose name a manifest can't hold, a file with an extended attribute
    /// whose name a manifest can't hold, where the manifest records extended
    /// attributes, since a manifest lists all of them or none, an automount
    /// point, which the walk never opens, where the manifest records what is
    /// read from the open file, its inode flags or its DOS attributes, a
    /// file the walk may not open or
    /// take the status of, which fails with EACCES or EPERM, a directory it
    /// may not list, such as lost+found of ext4 for anybody but root, as a
    /// directory is never listed without what is in it, and a file whose
    /// extended attributes, inode flags or DOS attributes it may not read
    /// where the manifest records them. Its object without them would say
    /// that it has none, or that its flags are cleared. The extended
    /// attributes of a regular file whose data is hashed are read through
    /// the file opened for that, so one the walk may not open is left out
    /// where the manifest records them. A regular file whose data the walk
    /// may not read is listed without its hash, which the specification
    /// gives no meaning, and that counts in
    /// uapi16_manifest_report_fields_omitted() where the manifest records
    /// hashes. Any other error fails the walk still, such as EIO or a file
    /// that was removed while the walk read its directory. So does one at
    /// the root of the walk, which is never left out.
    UAPI16_ADD_GRACEFUL = 1 << 1,
    /// Record only the features the file systems of the walk provide.
    /// Without the flag a feature that was asked for and that a file system
    /// can't provide fails the walk with UAPI16_ERROR_FEATURE_UNAVAILABLE.
    /// With it the feature is dropped from the whole manifest, since a
    /// manifest records a feature for all of its files: it is not declared,
    /// and no file object has its fields, not even those collected before it
    /// was dropped, the root's among them. One file system that can't provide
    /// it drops it, also below a mount point the walk crosses. A file system
    /// can't provide the inode flags where it has none, which drops every
    /// inode flag that was asked for, the DOS attributes where it has none,
    /// which drops every one of hidden, system and archive that was asked
    /// for, extended attributes where it has none, or where /proc is not
    /// mounted to read them through, the label of the root where it can't
    /// tell it, or where a manifest can't hold it, since the root is never
    /// left out, and a UUID or a volume serial number of the root where the
    /// kernel doesn't tell it, the UUID of btrfs and of any file system before
    /// Linux 6.9 and the volume serial number of exFAT, which drops
    /// UAPI16_FEATURE_FS_UUID or UAPI16_FEATURE_FAT_SERIAL instead of counting
    /// it in uapi16_manifest_report_fields_omitted(). So a feature is dropped
    /// only where what it records is unknown. One that a file system has none
    /// of says so: the root of a file system without a UUID or a volume serial
    /// number, such as FAT or ext4, has none in the manifest, which declares
    /// its feature all the same, as without the flag. A caller can pass the
    /// flag always, and take a feature it asked for among those dropped for an
    /// error.
    /// uapi16_manifest_report_feature_dropped() says what was dropped.
    /// Nothing else that was asked for is dropped: not what a manifest can't
    /// hold of one file, an extended attribute whose name it can't hold or
    /// what is read from the open file of an automount point, which fails the
    /// walk as before, and which UAPI16_ADD_GRACEFUL leaves out with the
    /// file. An automount point at the root fails the walk for that, and the
    /// UUID and the volume serial number of one count in
    /// uapi16_manifest_report_fields_omitted() as before. The flag is about
    /// what a file system provides and UAPI16_ADD_GRACEFUL about what the walk
    /// may read and what a manifest can hold of one file, and the two are
    /// independent of each other.
    UAPI16_ADD_ONLY_AVAILABLE_FEATURES = 1 << 2,
}

/// What kind of error a uapi16_error is, with the errno of each kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_error_kind_t {
    /// Reading or writing failed. The errno is that of the system call
    /// that failed, or EIO where none did.
    UAPI16_ERROR_IO = 1,
    /// The name of the file to create is taken. EEXIST.
    UAPI16_ERROR_EXISTS = 2,
    /// The same name was added for two different files that are not both
    /// directories. EEXIST.
    UAPI16_ERROR_DUPLICATE = 3,
    /// A file changed while it was read. ESTALE.
    UAPI16_ERROR_CHANGED = 4,
    /// Two names of one inode don't show the same file. ESTALE.
    UAPI16_ERROR_HARDLINK_MISMATCH = 5,
    /// A file has a name that a manifest can't hold. EILSEQ for a name that
    /// is not UTF-8, ENAMETOOLONG for one that is too long, and EINVAL for
    /// any other.
    UAPI16_ERROR_UNWRITABLE_NAME = 6,
    /// A file that is not a directory is where a directory is needed.
    /// ENOTDIR.
    UAPI16_ERROR_NOT_DIRECTORY = 7,
    /// A feature that was asked for can't be read here. EOPNOTSUPP.
    UAPI16_ERROR_FEATURE_UNAVAILABLE = 8,
    /// The call is not a valid one. EINVAL for a NULL object or string, no
    /// place for an object other than a report and a name that is none.
    /// EBADF for a negative descriptor. EOPNOTSUPP for a flag that this
    /// library doesn't know and a later one may, which is checked after
    /// those. ECHILD in a child of fork(). EINVAL for options with a feature
    /// of partitions, which a call that makes a manifest writer checks after
    /// the process.
    UAPI16_ERROR_INVALID_ARGUMENT = 9,
    /// A directory is one of the directories it is in, because a mount
    /// shows it again. ELOOP.
    UAPI16_ERROR_LOOP = 10,
    /// A directory that files were added below was not added itself, and
    /// the features need what it would record. ENOENT.
    UAPI16_ERROR_MISSING_PARENT = 11,
    /// What a manifest records of a file is more than one of its records
    /// has room for, such as more than 4 MiB of extended attributes. E2BIG.
    UAPI16_ERROR_TOO_LARGE = 12,
    /// The object takes nothing more: a writer or a computation that is
    /// finished, a writer that failed to write a record or whose callback
    /// failed, a manifest writer whose walk failed, or a reader that failed
    /// to read an object or whose callback failed. ESTALE. A finish that
    /// comes again is no such call: it returns what the first one returned.
    /// A call is checked for what it is given first and for its process
    /// next, so one that is UAPI16_ERROR_INVALID_ARGUMENT is that on such an
    /// object as well.
    UAPI16_ERROR_ENDED = 13,
    /// A manifest is malformed, or a file object is not one a manifest can
    /// hold. uapi16_error_problem() names the rule that is broken,
    /// uapi16_error_field() the field and uapi16_error_record_number() the
    /// record. EBADMSG.
    UAPI16_ERROR_MANIFEST = 14,
    // 15 to 18 were kinds of errors of the data of files, which the library
    // reads no more. A later kind takes none of their numbers.
    /// A file object or a manifest is revoked. EKEYREVOKED.
    UAPI16_ERROR_REVOKED = 19,
    /// The time is before the one a file object or a manifest may be used
    /// from. EKEYEXPIRED.
    UAPI16_ERROR_NOT_YET_VALID = 20,
    /// The time is not before the one a file object or a manifest may be
    /// used until. EKEYEXPIRED.
    UAPI16_ERROR_EXPIRED = 21,
    /// The callback of the caller failed, which took the signed part of a
    /// manifest, see uapi16_reader_open(). The errno is the one it returned,
    /// or EIO for one that says that nothing was lost and for a number that
    /// is no errno.
    UAPI16_ERROR_CALLBACK = 22,
}

/// Which rule of the names of a manifest a name breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_name_problem_t {
    /// It is not UTF-8.
    UAPI16_NAME_PROBLEM_NOT_UTF8 = 1,
    /// It is empty.
    UAPI16_NAME_PROBLEM_EMPTY = 2,
    /// It is longer than 4095 bytes.
    UAPI16_NAME_PROBLEM_TOO_LONG = 3,
    /// Its first component is Uapi16Manifest or begins with
    /// Uapi16Manifest., which the specification reserves for the manifest
    /// and what belongs to it. No file object has such a name, but the
    /// file a contents object names can.
    UAPI16_NAME_PROBLEM_RESERVED = 4,
    /// It has a control character: ASCII 0 to 31 or 127.
    UAPI16_NAME_PROBLEM_CONTROL_CHARACTER = 5,
    /// It has a Unicode noncharacter.
    UAPI16_NAME_PROBLEM_NONCHARACTER = 6,
    /// One of its components is empty: it begins or ends with a slash, or
    /// has two slashes in a row.
    UAPI16_NAME_PROBLEM_EMPTY_COMPONENT = 7,
    /// One of its components is "." or "..".
    UAPI16_NAME_PROBLEM_DOT_COMPONENT = 8,
}

/// Whether a file object says that its file is read-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_read_only_t {
    /// The object does not say. uapi16_file_object_set_read_only() takes
    /// the field away with it, and uapi16_file_object_read_only() fails
    /// with -ENODATA for an object that does not say.
    UAPI16_READ_ONLY_UNSTATED = 0,
    /// The file is not read-only.
    UAPI16_READ_ONLY_NO = 1,
    /// The file is read-only.
    UAPI16_READ_ONLY_YES = 2,
}

/// Where one name comes to another in the code point order, as
/// uapi16_name_compare() returns it. This is the one signed enum: its
/// numbers are those a comparison function of qsort() returns.
#[derive(Clone, Copy, Debug)]
#[repr(i64)]
enum uapi16_name_order_t {
    /// The first name comes before the second.
    UAPI16_NAME_BEFORE = -1,
    /// The two names are the same.
    UAPI16_NAME_SAME = 0,
    /// The first name comes after the second.
    UAPI16_NAME_AFTER = 1,
}

/// What uapi16_reader_next() and uapi16_reader_next_signature() read. Each
/// returns one of these as an int, or a negative errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_read_t {
    /// The trailer was read and checked, and the input ended. The manifest
    /// is complete, and the callback of the reader has had all of its
    /// signed part, see uapi16_reader_open().
    UAPI16_READ_END = 0,
    /// One file object was read, and is in `ret_object`.
    UAPI16_READ_FILE = 1,
    /// The file objects have ended, and signature objects follow. The
    /// callback of the reader has had all that they sign, see
    /// uapi16_reader_open().
    UAPI16_READ_SIGNATURES_BEGIN = 2,
    /// One signature object was read, and is in `ret_signature`. Only
    /// uapi16_reader_next_signature() returns this.
    UAPI16_READ_SIGNATURE = 3,
    /// The root was read and checked. uapi16_reader_next() returns this
    /// first, once, and uapi16_reader_root() has the root from now on.
    UAPI16_READ_ROOT = 4,
}

/// Where a source has its data, see uapi16_source_t. Enums only grow, so
/// a switch over one needs a default case.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_source_kind_t {
    /// A file below the directory of the manifest.
    UAPI16_SOURCE_KIND_FILE = 0,
    /// A URL, an absolute URI, which the caller fetches.
    UAPI16_SOURCE_KIND_URL = 1,
    /// Bytes that the manifest carries.
    UAPI16_SOURCE_KIND_LITERAL = 2,
}

/// A flag of uapi16_source_t.flags.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_source_flag_t {
    /// No contents object: the source a regular file without any has, the
    /// file of the object's own name.
    UAPI16_SOURCE_FLAG_IMPLIED = 1 << 0,
    /// The data is known to be a part of the stored bytes: read just
    /// [stored_offset, stored_offset + stored_size).
    UAPI16_SOURCE_FLAG_RANGE = 1 << 1,
    /// The data is known to be a part of the source: read all of it, check
    /// it, decode it if it is encoded, and cut out
    /// [cut_offset, cut_offset + data_size).
    UAPI16_SOURCE_FLAG_CUT = 1 << 2,
}

/// A bit of uapi16_source_t.mask: a field the library filled in. A field
/// without a bit is always filled in.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_source_has_t {
    /// `file`.
    UAPI16_SOURCE_HAS_FILE = 1 << 0,
    /// `url` and `n_http_headers`.
    UAPI16_SOURCE_HAS_URL = 1 << 1,
    /// `literal` and `literal_size`.
    UAPI16_SOURCE_HAS_LITERAL = 1 << 2,
    /// `encoding`.
    UAPI16_SOURCE_HAS_ENCODING = 1 << 3,
    /// `encoded_size`.
    UAPI16_SOURCE_HAS_ENCODED_SIZE = 1 << 4,
    /// `encoded_sha256`.
    UAPI16_SOURCE_HAS_ENCODED_SHA256 = 1 << 5,
    /// `original_size`.
    UAPI16_SOURCE_HAS_ORIGINAL_SIZE = 1 << 6,
    /// `original_sha256`.
    UAPI16_SOURCE_HAS_ORIGINAL_SHA256 = 1 << 7,
    /// `stored_size`. Without it the stored range reaches to the end.
    UAPI16_SOURCE_HAS_STORED_SIZE = 1 << 8,
    /// `stored_sha256`.
    UAPI16_SOURCE_HAS_STORED_SHA256 = 1 << 9,
    /// `decoded_size`.
    UAPI16_SOURCE_HAS_DECODED_SIZE = 1 << 10,
    /// `decoded_sha256`.
    UAPI16_SOURCE_HAS_DECODED_SHA256 = 1 << 11,
    /// `data_size`. Without it the data reaches to the end.
    UAPI16_SOURCE_HAS_DATA_SIZE = 1 << 12,
    /// `data_sha256`.
    UAPI16_SOURCE_HAS_DATA_SHA256 = 1 << 13,
}

/// Why the caller can't take a source, as uapi16_source_t.refused has it:
/// the first of these that applies. uapi16_refused_name() names each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_refused_t {
    /// The caller can take it.
    UAPI16_REFUSED_NONE = 0,
    /// `url` is neither an http nor an https URL, and UAPI16_ACCEPT_URL_OTHER
    /// is not in `accept`.
    UAPI16_REFUSED_URL_SCHEME = 1,
    /// `encoding` is identity, which stands for none. The specification
    /// has consumers refuse it.
    UAPI16_REFUSED_IDENTITY_ENCODING = 2,
    /// A contents object that names no place on the root: the object's own
    /// name is that of the directory of the manifest, which is no file.
    UAPI16_REFUSED_NO_FILE = 3,
    /// The bit of the content coding is not in `accept`, or it has none and
    /// UAPI16_ACCEPT_ENCODING_OTHER is not.
    UAPI16_REFUSED_ENCODING = 4,
    /// The HTTP header fields have one that the HTTP client sets itself,
    /// such as Host or Range, whatever its case.
    UAPI16_REFUSED_CLIENT_HEADER_FIELD = 5,
    /// No hash covers the data, and UAPI16_ACCEPT_UNVERIFIABLE is not in
    /// `accept`. The manifest covers a literal.
    UAPI16_REFUSED_UNVERIFIABLE = 6,
    /// The plan has UAPI16_SOURCE_FLAG_RANGE and `accept` lacks
    /// UAPI16_ACCEPT_RANGE, or it has UAPI16_SOURCE_FLAG_CUT and `accept`
    /// lacks UAPI16_ACCEPT_CUT. A literal never needs UAPI16_ACCEPT_RANGE.
    UAPI16_REFUSED_PART = 7,
    /// The source is a literal that is too short for the plan:
    /// [stored_offset, stored_offset + stored_size) does not lie inside
    /// it. Nothing waives it. A reader refuses a manifest with such a
    /// literal, so only an object a caller changed has one, such as one
    /// given a size larger than its literal.
    UAPI16_REFUSED_SHORT_LITERAL = 8,
}

/// What a caller can take of the sources of a file object. The bits of the
/// kinds select the sources uapi16_file_object_next_source() hands out, and
/// the rest judge them. A caller can refuse more on its own, but it waives
/// a refusal of the library only with a bit here: UAPI16_ACCEPT_URL_OTHER,
/// UAPI16_ACCEPT_ENCODING_OTHER, UAPI16_ACCEPT_UNVERIFIABLE,
/// UAPI16_ACCEPT_RANGE or UAPI16_ACCEPT_CUT. A set of them is a
/// uapi16_accept_flags_t.
// Only C names them: the library passes a set on as Accept, see the
// assertion below, which rustc 1.85 does not count as a use.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_accept_flag_t {
    /// Sources that are files below the directory of the manifest.
    UAPI16_ACCEPT_FILE = 1 << 0,
    /// Sources at a URL, which the caller fetches.
    UAPI16_ACCEPT_URL = 1 << 1,
    /// Sources that the manifest carries.
    UAPI16_ACCEPT_LITERAL = 1 << 2,
    /// Sources that no hash covers.
    UAPI16_ACCEPT_UNVERIFIABLE = 1 << 3,
    /// The caller can read a range of the stored bytes: pread(), an HTTP
    /// range request. Literals never need it.
    UAPI16_ACCEPT_RANGE = 1 << 4,
    /// The caller can read all of a source, check it, decode it, and cut
    /// the data out.
    UAPI16_ACCEPT_CUT = 1 << 5,
    /// URLs of other schemes than http and https. The caller vets them.
    UAPI16_ACCEPT_URL_OTHER = 1 << 6,
    /// Content codings that have no bit here. The caller vets their names.
    UAPI16_ACCEPT_ENCODING_OTHER = 1 << 7,
    /// The content coding gzip, which the caller decodes. Bit 16 and up are
    /// content codings by their names in the IANA registry, which
    /// uapi16_accept_from_encoding() gives.
    UAPI16_ACCEPT_GZIP = 1 << 16,
    /// The content coding deflate.
    UAPI16_ACCEPT_DEFLATE = 1 << 17,
    /// The content coding br.
    UAPI16_ACCEPT_BR = 1 << 18,
    /// The content coding zstd.
    UAPI16_ACCEPT_ZSTD = 1 << 19,
    /// The content coding compress.
    UAPI16_ACCEPT_COMPRESS = 1 << 20,
    /// The content coding dcb.
    UAPI16_ACCEPT_DCB = 1 << 21,
    /// The content coding dcz.
    UAPI16_ACCEPT_DCZ = 1 << 22,
}

/// A flag of uapi16_gpt_flags_t that a field of a file object stands for,
/// as the Discoverable Partitions Specification defines it for its
/// partition types.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_gpt_flag_t {
    /// gptFlagGrowFileSystem.
    UAPI16_GPT_FLAG_GROW_FILE_SYSTEM = 1u64 << 59,
    /// readOnly, see uapi16_file_object_set_read_only().
    UAPI16_GPT_FLAG_READ_ONLY = 1u64 << 60,
    /// gptFlagNoAuto.
    UAPI16_GPT_FLAG_NO_AUTO = 1u64 << 63,
}

const _: () = {
    assert!(uapi16_gpt_flag_t::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM as u64 == GptPartition::FLAG_GROW_FILE_SYSTEM);
    assert!(uapi16_gpt_flag_t::UAPI16_GPT_FLAG_READ_ONLY as u64 == GptPartition::FLAG_READ_ONLY);
    assert!(uapi16_gpt_flag_t::UAPI16_GPT_FLAG_NO_AUTO as u64 == GptPartition::FLAG_NO_AUTO);
};

/// A set of uapi16_add_flag_t: their bitwise OR.
type uapi16_add_flags_t = u64;

/// A set of uapi16_accept_flag_t: their bitwise OR.
type uapi16_accept_flags_t = u64;

/// gptFlags: the attribute field of a GPT partition entry, all 64 bits of
/// it. Bits 0 to 2 are defined by UEFI, bits 3 to 47 are reserved, and bits
/// 48 to 63 are defined by the partition type. uapi16_gpt_flag_t names the
/// three of the latter that a field of a file object stands for.
type uapi16_gpt_flags_t = u64;

/// The token of a file, see uapi16_file_object_set_inode_token().
type uapi16_inode_token_t = u64;

/// The number that is no token, see uapi16_file_object_set_inode_token().
// cbindgen writes only the constants that are pub.
#[allow(unreachable_pub)]
pub const UAPI16_INODE_TOKEN_NONE: uapi16_inode_token_t = 0;

/// The number that is no size, see uapi16_file_object_set_size() and
/// uapi16_contents_object_set_encoded_size(). No data is that long, and a
/// reader and a writer refuse it as a size.
#[allow(unreachable_pub)]
pub const UAPI16_SIZE_NONE: u64 = u64::MAX;

/// A string as a setter takes it: UTF-8, which a caller is told to pass.
fn text_in(text: Text<'_>) -> Result<String, uapi16_error> {
    let text = text.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
    Ok(text.to_owned())
}

/// A size as a setter takes it, where UAPI16_SIZE_NONE is none.
fn size_in(size: u64) -> Option<u64> {
    (size != UAPI16_SIZE_NONE).then_some(size)
}

/// The number that is no user or group ID, see
/// uapi16_file_object_set_uid() and uapi16_file_object_set_gid(). A
/// manifest holds no ID of that number.
#[allow(unreachable_pub)]
pub const UAPI16_ID_NONE: u32 = u32::MAX;

/// The number that is no mode, see uapi16_file_object_set_mode(). No mode
/// has its bits.
#[allow(unreachable_pub)]
pub const UAPI16_MODE_NONE: u32 = u32::MAX;

/// The number that is no time, see uapi16_file_object_set_mtime_nsec() and
/// uapi16_file_object_set_valid_until_usec(). A reader and a writer refuse
/// it as a time.
#[allow(unreachable_pub)]
pub const UAPI16_TIME_NONE: u64 = u64::MAX;

/// The number that is no major or minor number of a device node, see
/// uapi16_file_object_set_major() and uapi16_file_object_set_minor(). A
/// reader and a writer refuse it as either.
#[allow(unreachable_pub)]
pub const UAPI16_DEVICE_NONE: u64 = u64::MAX;

/// The most contents objects a writer takes for a file object, see
/// uapi16_file_object_add_contents_object().
// It is for C, and Rust has MAX_CONTENTS, which the assertion below holds it
// to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_CONTENTS_MAX: usize = 256;

const _: () = assert!(UAPI16_CONTENTS_MAX == crate::MAX_CONTENTS);

/// The largest record a reader takes and a writer writes, from its record
/// separator up to the next one, 4 MiB. No piece of the signed part that a
/// callback gets is larger, see uapi16_reader_open().
// It is for C, and Rust has MAX_RECORD_SIZE, which the assertion below holds
// it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_RECORD_SIZE_MAX: usize = 4 * 1024 * 1024;

const _: () = assert!(UAPI16_RECORD_SIZE_MAX == crate::MAX_RECORD_SIZE);

/// Takes a piece of the signed part of a manifest: the `size` bytes at
/// `data`, which are there during the call only, with the `userdata` its
/// caller passed with it. Returns 0, or a negative errno, see
/// uapi16_reader_open().
type uapi16_signed_part_fn_t =
    Option<unsafe extern "C-unwind" fn(data: *const c_void, size: usize, userdata: *mut c_void) -> c_int>;

/// The callback of a caller that takes the signed part of a manifest, as
/// the tee of a reader or a writer of the crate, with the pointer the
/// caller passed with it. Without a callback it takes everything.
///
/// It is declared "C-unwind": a callback that unwinds, such as one that a
/// C++ exception leaves, which the caller rules out, unwinds the frames of
/// the crate, and the process aborts where the unwinding meets the extern
/// "C" function of the library that the caller called, instead of anything
/// undefined happening.
#[derive(Debug)]
struct SignedPartFn {
    callback: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
}

// SAFETY: the callback runs on the thread that uses the object that has it,
// which is one thread at a time. That thread may call it with the pointer,
// as the caller arranges where it passes the object to another one.
unsafe impl Send for SignedPartFn {}

impl SignedPartFn {
    /// The callback `callback` of a caller with its `userdata`, or none
    /// where `callback` is NULL.
    ///
    /// # Safety
    ///
    /// Unless `callback` is NULL, it takes a piece and `userdata` as
    /// uapi16_signed_part_fn_t says, returns as a function does, and while
    /// it runs uses neither the object this goes to nor anything that
    /// object owns, nor what the call that runs it holds, as the rules at
    /// the top of uapi16.h say. `userdata` is what it takes for as long as
    /// this lives.
    unsafe fn new(callback: uapi16_signed_part_fn_t, userdata: *mut c_void) -> SignedPartFn {
        SignedPartFn { callback, userdata }
    }

    /// No callback: every piece is taken, and goes nowhere.
    fn none() -> SignedPartFn {
        SignedPartFn {
            callback: None,
            userdata: ptr::null_mut(),
        }
    }

    /// What the callback returned, `returned`, a negative number, as the
    /// error of the piece it failed to take. -EAGAIN, -EWOULDBLOCK and
    /// -EINTR say to a caller of the library that nothing was lost and the
    /// call can come again, which it can't: what the callback missed is
    /// gone. They become EIO, and so does a number that is no errno. That
    /// happens before the error is an io::Error, so write_all() never takes
    /// it for an interrupted write and hands the piece over again.
    fn failure(returned: c_int) -> io::Error {
        if returned < -MAX_ERRNO || [-libc::EAGAIN, -libc::EWOULDBLOCK, -libc::EINTR].contains(&returned) {
            io::Error::other(format!("the callback returned {}, which is taken as EIO", returned))
        } else {
            io::Error::from_raw_os_error(-returned)
        }
    }
}

/// The largest errno, as the kernel has it.
const MAX_ERRNO: c_int = 4095;

impl Write for SignedPartFn {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        let Some(callback) = self.callback else {
            return Ok(piece.len());
        };
        // SAFETY: the callback takes the bytes of a piece for the call and
        // the pointer it was passed with, returns, and uses nothing the
        // library holds now, as whoever made this said.
        let returned = unsafe { callback(piece.as_ptr().cast(), piece.len(), self.userdata) };
        if returned < 0 {
            return Err(SignedPartFn::failure(returned));
        }
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// How many bytes a UUID has, and how many uint64_t that is. cbindgen writes
// only the constants that are pub, and it takes a number or one name as
// the length of an array, so the second one is a constant of its own.
/// The size of a UUID in bytes: the length of uapi16_uuid_t's bytes.
#[allow(unreachable_pub)]
pub const UAPI16_UUID_SIZE: usize = 16;
/// The number of 64-bit words of a UUID: the length of uapi16_uuid_t's
/// qwords.
#[allow(unreachable_pub)]
pub const UAPI16_UUID_QWORDS: usize = 2;

const _: () = assert!(UAPI16_UUID_QWORDS * size_of::<u64>() == UAPI16_UUID_SIZE);

/// A UUID, as the fields fsUUID, gptUuid, gptTypeUuid and gptDiskUuid carry
/// one.
#[repr(C)]
union uapi16_uuid_t {
    bytes: [u8; UAPI16_UUID_SIZE],
    qwords: [u64; UAPI16_UUID_QWORDS],
}

// The same for a SHA-256 hash.
/// The size of a SHA-256 hash in bytes: the length of
/// uapi16_sha256_digest_t's bytes.
#[allow(unreachable_pub)]
pub const UAPI16_SHA256_SIZE: usize = 32;
/// The number of 64-bit words of a SHA-256 hash: the length of
/// uapi16_sha256_digest_t's qwords.
#[allow(unreachable_pub)]
pub const UAPI16_SHA256_QWORDS: usize = 4;

const _: () = assert!(UAPI16_SHA256_QWORDS * size_of::<u64>() == UAPI16_SHA256_SIZE);

/// A SHA-256 hash.
#[repr(C)]
#[derive(Clone, Copy)]
union uapi16_sha256_digest_t {
    bytes: [u8; UAPI16_SHA256_SIZE],
    qwords: [u64; UAPI16_SHA256_QWORDS],
}

/// Flags or attributes as bits: those that an object says something about,
/// and those of them that are set. A bit of `set` that is not in `stated`
/// means nothing.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct uapi16_flags_t {
    /// The bits the object says something about.
    stated: u64,
    /// Those of them that are set.
    set: u64,
}

/// An extended attribute of the user namespace, as
/// uapi16_file_object_user_xattr() hands it out and
/// uapi16_file_object_set_user_xattrs() takes it. The name and the value
/// that a file object hands out belong to it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct uapi16_xattr_t {
    /// The name, without "user." in front.
    name: *const c_char,
    /// The value, which no NUL ends.
    value: *const c_void,
    /// How many bytes the value has.
    size: usize,
}

/// A header field of the HTTP requests for the data at the URL of a
/// contents object, as uapi16_contents_object_http_header() hands it out
/// and uapi16_contents_object_set_http_headers() takes it. The strings that
/// a contents object hands out belong to it. A value can carry a
/// credential, so the library overwrites the copies an object keeps with
/// zeroes before it frees them. Copies elsewhere are not overwritten:
/// those of the caller, those in the buffers a reader reads a manifest
/// into and in those of its JSON parser, what a writer writes, and the
/// records a manifest writer sorts.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct uapi16_http_header_t {
    /// The name of the field.
    name: *const c_char,
    /// Its value.
    value: *const c_char,
}

/// One place the data of a file object can be taken from, as
/// uapi16_file_object_next_source() hands it out: a contents object, or
/// for a regular file without any, the file of its own name, which the
/// specification implies. It says where the data is, how it is stored, and
/// the plan to take it: read [stored_offset, stored_offset + stored_size)
/// and check it against stored_sha256, decode it where the source has an
/// encoding and check all of that against decoded_size and decoded_sha256,
/// take [cut_offset, cut_offset + data_size) of it and check that against
/// data_sha256. A size the mask doesn't have reaches to the end, and a hash
/// it doesn't have checks nothing. Each hash is in the plan once, so a
/// caller that checks each one it has checks nothing twice.
///
/// | Source | Read | stored_sha256 | Decode | Cut | data_sha256 | Flag |
/// |---|---|---|---|---|---|---|
/// | encoded | all of it | encodedSha256 | yes | the data | the object's | CUT |
/// | unencoded, with a hash of the object, or a literal | the data | the hash of all of it where the data is all of it, else the object's | no | none | the object's, unless stored_sha256 is it | RANGE |
/// | unencoded, without, with a hash of all of it | all of it | originalSha256 | no | the data | none | CUT |
/// | unencoded, without any hash | the data | none | no | none | none | RANGE |
///
/// decoded_size and decoded_sha256 are originalSize and originalSha256 of
/// an encoded source, the hash where it is not that of the data. The data
/// starts at `offset` in the decoded source, which is stored_offset +
/// cut_offset, and is data_size long. A consumer that hands the work to
/// systemd-pull passes those as --source-offset and --source-size.
///
/// UAPI16_SOURCE_FLAG_RANGE is set where the data is known to be a part of the
/// stored bytes: it starts past 0, or the size of all of them is known and
/// larger. A plan without it reads the stored bytes from their start, as
/// many as stored_size says, and stored_sha256 finds more where the mask
/// has it. UAPI16_SOURCE_FLAG_CUT is set where the plan reads all of the
/// source and the data is not known to be all of what that gives: it starts
/// past 0, or it has a size and all of it has none or another one. Where
/// data_sha256 checks the data, UAPI16_SOURCE_FLAG_CUT is set only where the
/// data is known to be a part, as UAPI16_SOURCE_FLAG_RANGE is: a caller that
/// does not cut keeps all of what it read and decoded, and data_sha256
/// finds more. Without it, a caller that does not cut would keep more than
/// the data and nothing would find it, so the source is refused to it with
/// UAPI16_REFUSED_PART.
///
/// The reader checks a literal as far as it can without decoding it: the
/// stored bytes against encodedSize and encodedSha256, and those of one
/// without an encoding against originalSize and originalSha256 as well,
/// and against the hash of the object the data in it, from the offset on,
/// as long as the object is. So a caller does not hash a literal without an
/// encoding again. One that decodes a literal checks what that gives
/// against decoded_size, decoded_sha256 and data_sha256 itself, as it does
/// for every source with an encoding.
///
/// Every plan keeps to these rules, so a caller need not check them:
///
/// - UAPI16_SOURCE_FLAG_RANGE comes neither with an encoding nor with
///   UAPI16_SOURCE_FLAG_CUT.
/// - A plan with UAPI16_SOURCE_FLAG_CUT has stored_offset 0, and one without
///   it cut_offset 0. So at most one of the two is not 0, and with neither
///   flag both are 0: the data starts at the start of the source, as it
///   does for the implied one.
/// - Only a source with an encoding has decoded_size and decoded_sha256.
/// - A literal without an encoding has stored_size and data_size, and
///   cut_offset 0: its data is [stored_offset, stored_offset + stored_size)
///   of the literal. An encoded one has stored_offset 0 and stored_size.
///   The bytes to read lie inside the literal, or the source is refused
///   with UAPI16_REFUSED_SHORT_LITERAL, whatever the caller takes.
///
/// The caller opens a file source below the directory of the manifest
/// itself, and nowhere else: with openat2() and RESOLVE_BENEATH,
/// RESOLVE_NO_SYMLINKS and RESOLVE_NO_MAGICLINKS, and with O_RDONLY,
/// O_NONBLOCK, O_NOCTTY and O_CLOEXEC, so that a FIFO there can't block the
/// open. A symbolic link planted in the directory could otherwise make a
/// privileged copy read what the planter can't. Then fstat() says whether
/// it is a regular file of a size that fits: for an unencoded source at
/// least offset + data_size long, and original_size long where the mask
/// has that, and for an encoded one encoded_size long where the mask has
/// that. A caller that looks at the file with O_PATH first passes O_PATH
/// with O_CLOEXEC alone: openat2() fails with EINVAL where O_PATH comes
/// with another flag than O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW and, since
/// Linux 7.2, O_EMPTYPATH.
///
/// The strings, the literal and the header fields belong to the object.
/// They live until its contents objects or its name are set again, a
/// reader fills it again, or it is freed. The hashes are values. The copy
/// of the value of a header field that the object keeps is overwritten
/// with zeroes when it goes, as it can carry a credential, see
/// uapi16_http_header_t.
///
/// New fields go at the end, each with a new UAPI16_SOURCE_HAS_* bit. The
/// caller passes the size of its struct to the call that fills it, and
/// tests the bit of a field, never its value.
#[repr(C)]
struct uapi16_source_t {
    /// UAPI16_SOURCE_HAS_* of the fields the library filled in.
    mask: u64,
    /// Always: the number of its contents object, counting from 0, and 0
    /// for the implied source.
    index: usize,
    /// Always: a uapi16_source_kind_t.
    kind: SourceKindNumber,
    /// Always: UAPI16_SOURCE_FLAG_IMPLIED, UAPI16_SOURCE_FLAG_RANGE and
    /// UAPI16_SOURCE_FLAG_CUT.
    flags: u64,
    /// Always: why the caller can't take it, or UAPI16_REFUSED_NONE.
    refused: RefusedNumber,
    /// UAPI16_SOURCE_HAS_FILE: the path of the file of a source of
    /// UAPI16_SOURCE_KIND_FILE, relative to the directory of the manifest. It
    /// is UTF-8 without a NUL or another control character, at most 4095
    /// bytes long, and none of its components is "", "." or "..".
    file: *const c_char,
    /// UAPI16_SOURCE_HAS_URL: the URL of a source of UAPI16_SOURCE_KIND_URL,
    /// an absolute URI of any scheme.
    url: *const c_char,
    /// UAPI16_SOURCE_HAS_URL: how many header fields the HTTP requests for
    /// the data have, see uapi16_file_object_source_http_header().
    n_http_headers: usize,
    /// UAPI16_SOURCE_HAS_LITERAL: the bytes of a source of
    /// UAPI16_SOURCE_KIND_LITERAL, as they are stored.
    literal: *const c_void,
    /// UAPI16_SOURCE_HAS_LITERAL: how many there are.
    literal_size: usize,
    /// UAPI16_SOURCE_HAS_ENCODING: the HTTP content coding the data is
    /// stored in.
    encoding: *const c_char,
    /// UAPI16_SOURCE_HAS_ENCODED_SIZE: the size of all of it as it is
    /// stored.
    encoded_size: u64,
    /// UAPI16_SOURCE_HAS_ENCODED_SHA256: the hash of that.
    encoded_sha256: uapi16_sha256_digest_t,
    /// UAPI16_SOURCE_HAS_ORIGINAL_SIZE: the size of all of the decoded
    /// data, of which the data of the file object can be a part.
    original_size: u64,
    /// UAPI16_SOURCE_HAS_ORIGINAL_SHA256: the hash of that.
    original_sha256: uapi16_sha256_digest_t,
    /// Always: where the data starts in the decoded source, and so in the
    /// file of an unencoded one.
    offset: u64,
    /// Always: where the bytes to read start in the stored bytes.
    stored_offset: u64,
    /// UAPI16_SOURCE_HAS_STORED_SIZE: how many there are.
    stored_size: u64,
    /// UAPI16_SOURCE_HAS_STORED_SHA256: the hash of exactly those bytes.
    stored_sha256: uapi16_sha256_digest_t,
    /// UAPI16_SOURCE_HAS_DECODED_SIZE: the size of all of the decoded
    /// bytes, of an encoded source only.
    decoded_size: u64,
    /// UAPI16_SOURCE_HAS_DECODED_SHA256: their hash, of an encoded source
    /// only.
    decoded_sha256: uapi16_sha256_digest_t,
    /// Always: where the data starts in what was read and decoded.
    cut_offset: u64,
    /// UAPI16_SOURCE_HAS_DATA_SIZE: how long the data is.
    data_size: u64,
    /// UAPI16_SOURCE_HAS_DATA_SHA256: the hash of the data.
    data_sha256: uapi16_sha256_digest_t,
}

// This is for C, and Rust has it in GptPartition, which the assertion
// below holds it to. rustc 1.85 doesn't count that as a use.
/// The longest label of a partition, in UTF-16 units.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_GPT_LABEL_MAX: usize = 36;

const _: () = assert!(UAPI16_GPT_LABEL_MAX == GptPartition::MAX_LABEL_LEN);

/// Whether a file may be used: the field validity of a file object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum uapi16_validity_t {
    /// good, and any value the specification adds later.
    UAPI16_VALIDITY_GOOD = 0,
    /// revoked: the file is not to be used anymore.
    UAPI16_VALIDITY_REVOKED = 1,
}

impl uapi16_validity_t {
    /// Every state, as C has it and as Rust has it.
    const ALL: [(uapi16_validity_t, Validity); 2] = [
        (uapi16_validity_t::UAPI16_VALIDITY_GOOD, Validity::Good),
        (uapi16_validity_t::UAPI16_VALIDITY_REVOKED, Validity::Revoked),
    ];

    /// What C has for the state `validity`. The match has every state, so
    /// one that is added does not build until it is here.
    fn of(validity: Validity) -> uapi16_validity_t {
        match validity {
            Validity::Good => uapi16_validity_t::UAPI16_VALIDITY_GOOD,
            Validity::Revoked => uapi16_validity_t::UAPI16_VALIDITY_REVOKED,
        }
    }

    /// The state a caller in C passes as `validity`, a number of
    /// uapi16_validity_t. One that this library doesn't have can be a state
    /// of a later one.
    fn rust_of(validity: ValidityNumber) -> Result<Validity, uapi16_error> {
        let mut all = uapi16_validity_t::ALL.into_iter();
        let found = all.find(|(c, _)| *c as ValidityNumber == validity);
        found.map(|(_, rust)| rust).ok_or_else(uapi16_error::unknown)
    }
}

/// A number of uapi16_order_t as a caller passes it: any number, since
/// nothing holds C to those of the enum. uapi16.h has it as
/// uapi16_order_t, see cbindgen.toml.
/// cbindgen:no-export
type OrderNumber = u64;
/// A number of uapi16_error_kind_t as a caller gets it, or 0 for none.
/// uapi16.h has it as uapi16_error_kind_t.
/// cbindgen:no-export
type ErrorKindNumber = u64;
/// A number of uapi16_feature_t as a caller passes it and gets it, or 0 for
/// none: any number of 32 bits, since nothing holds C to those of the enum.
/// uapi16.h has it as uapi16_feature_t, the one enum that is a plain enum
/// of C and not 64 bits wide.
/// cbindgen:no-export
type FeatureNumber = u32;
/// A number of uapi16_name_problem_t as a caller gets it, or 0 for none.
/// uapi16.h has it as uapi16_name_problem_t.
/// cbindgen:no-export
type NameProblemNumber = u64;
/// A number of uapi16_read_only_t as a caller passes it and gets it.
/// uapi16.h has it as uapi16_read_only_t.
/// cbindgen:no-export
type ReadOnlyNumber = u64;
/// A number of uapi16_source_kind_t as the library stores it. uapi16.h has
/// it as uapi16_source_kind_t.
/// cbindgen:no-export
type SourceKindNumber = u64;
/// A number of uapi16_refused_t as a caller gets it and passes it.
/// uapi16.h has it as uapi16_refused_t.
/// cbindgen:no-export
type RefusedNumber = u64;
/// A number of uapi16_validity_t as a caller passes it and gets it.
/// uapi16.h has it as uapi16_validity_t.
/// cbindgen:no-export
type ValidityNumber = u64;

impl uapi16_read_only_t {
    /// Every answer, as C has it and as Rust has it.
    const ALL: [(uapi16_read_only_t, Option<bool>); 3] = [
        (uapi16_read_only_t::UAPI16_READ_ONLY_UNSTATED, None),
        (uapi16_read_only_t::UAPI16_READ_ONLY_NO, Some(false)),
        (uapi16_read_only_t::UAPI16_READ_ONLY_YES, Some(true)),
    ];

    /// What C has for what a file object says of `readOnly`.
    fn of(read_only: Option<bool>) -> uapi16_read_only_t {
        let mut all = uapi16_read_only_t::ALL.into_iter();
        let found = all.find(|(_, rust)| *rust == read_only);
        found.map_or(uapi16_read_only_t::UAPI16_READ_ONLY_UNSTATED, |(c, _)| c)
    }

    /// What a file object says of `readOnly` for the number `read_only` of
    /// a caller. A number that is none of the enum fails.
    fn rust_of(read_only: ReadOnlyNumber) -> Result<Option<bool>, uapi16_error> {
        let mut all = uapi16_read_only_t::ALL.into_iter();
        let found = all.find(|(c, _)| *c as ReadOnlyNumber == read_only);
        found.map(|(_, rust)| rust).ok_or_else(uapi16_error::misuse)
    }
}

impl uapi16_refused_t {
    /// Every refusal, as C has it, with its name, which is the one Rust
    /// has for it, and "none" for no refusal.
    const ALL: [(uapi16_refused_t, &'static CStr); 9] = [
        (uapi16_refused_t::UAPI16_REFUSED_NONE, c"none"),
        (uapi16_refused_t::UAPI16_REFUSED_URL_SCHEME, c"urlScheme"),
        (uapi16_refused_t::UAPI16_REFUSED_IDENTITY_ENCODING, c"identityEncoding"),
        (uapi16_refused_t::UAPI16_REFUSED_NO_FILE, c"noFile"),
        (uapi16_refused_t::UAPI16_REFUSED_ENCODING, c"encoding"),
        (
            uapi16_refused_t::UAPI16_REFUSED_CLIENT_HEADER_FIELD,
            c"clientHeaderField",
        ),
        (uapi16_refused_t::UAPI16_REFUSED_UNVERIFIABLE, c"unverifiable"),
        (uapi16_refused_t::UAPI16_REFUSED_PART, c"part"),
        (uapi16_refused_t::UAPI16_REFUSED_SHORT_LITERAL, c"shortLiteral"),
    ];

    /// What C has for the refusal `refused`, or for none. The match has
    /// every refusal, so one that is added does not build until it is
    /// here.
    fn of(refused: Option<Refused>) -> uapi16_refused_t {
        match refused {
            None => uapi16_refused_t::UAPI16_REFUSED_NONE,
            Some(Refused::UrlScheme) => uapi16_refused_t::UAPI16_REFUSED_URL_SCHEME,
            Some(Refused::IdentityEncoding) => uapi16_refused_t::UAPI16_REFUSED_IDENTITY_ENCODING,
            Some(Refused::NoFile) => uapi16_refused_t::UAPI16_REFUSED_NO_FILE,
            Some(Refused::Encoding) => uapi16_refused_t::UAPI16_REFUSED_ENCODING,
            Some(Refused::ClientHeaderField) => uapi16_refused_t::UAPI16_REFUSED_CLIENT_HEADER_FIELD,
            Some(Refused::Unverifiable) => uapi16_refused_t::UAPI16_REFUSED_UNVERIFIABLE,
            Some(Refused::Part) => uapi16_refused_t::UAPI16_REFUSED_PART,
            Some(Refused::ShortLiteral) => uapi16_refused_t::UAPI16_REFUSED_SHORT_LITERAL,
        }
    }

    /// The name of the refusal with the number `refused`, and "unknown"
    /// for a number that is none.
    fn name_of(refused: RefusedNumber) -> &'static CStr {
        let mut all = uapi16_refused_t::ALL.into_iter();
        let found = all.find(|(c, _)| *c as RefusedNumber == refused);
        found.map_or(c"unknown", |(_, name)| name)
    }
}

// The bits C has for what a caller can take are those Rust has, which the
// C API passes on as they are. Every bit of C is one Rust knows, and the
// other way around.
const _: () = {
    let all = [
        (uapi16_accept_flag_t::UAPI16_ACCEPT_FILE, Accept::FILE),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_URL, Accept::URL),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_LITERAL, Accept::LITERAL),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_UNVERIFIABLE, Accept::UNVERIFIABLE),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_RANGE, Accept::RANGE),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_CUT, Accept::CUT),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_URL_OTHER, Accept::URL_OTHER),
        (
            uapi16_accept_flag_t::UAPI16_ACCEPT_ENCODING_OTHER,
            Accept::ENCODING_OTHER,
        ),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_GZIP, Accept::GZIP),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_DEFLATE, Accept::DEFLATE),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_BR, Accept::BR),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_ZSTD, Accept::ZSTD),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_COMPRESS, Accept::COMPRESS),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_DCB, Accept::DCB),
        (uapi16_accept_flag_t::UAPI16_ACCEPT_DCZ, Accept::DCZ),
    ];
    let mut every = 0;
    let mut next = 0;
    while next < all.len() {
        let (c, rust) = all[next];
        assert!(c as u64 == rust.bits());
        every |= c as u64;
        next += 1;
    }
    assert!(Accept::from_bits(every).is_some());
    let mut bit = 0;
    while bit < u64::BITS {
        assert!(Accept::from_bits(1 << bit).is_some() == (every & (1 << bit) != 0));
        bit += 1;
    }
};

impl uapi16_name_order_t {
    /// What C has for the ordering `ordering` of two names.
    fn of(ordering: Ordering) -> uapi16_name_order_t {
        match ordering {
            Ordering::Less => uapi16_name_order_t::UAPI16_NAME_BEFORE,
            Ordering::Equal => uapi16_name_order_t::UAPI16_NAME_SAME,
            Ordering::Greater => uapi16_name_order_t::UAPI16_NAME_AFTER,
        }
    }
}

/// A value that is made when it is first asked for, and kept: what a
/// OnceLock is, without its lock.
///
/// A lock would be held while the value is made. Another thread can fork at
/// any time, and its child has that one thread: there the lock is never
/// released, and whoever asks for the same value waits for it forever. So
/// no thread waits for another here. Threads that ask at the same time make
/// a value each. The one that is stored first is the value, and the others
/// drop theirs.
#[derive(Debug)]
struct OnceBox<T> {
    /// The value, which was a Box, or null as long as there is none.
    value: AtomicPtr<T>,
    /// The cell owns the value, though it holds it as a pointer.
    owned: PhantomData<Box<T>>,
}

impl<T> OnceBox<T> {
    /// A cell without a value.
    const fn new() -> OnceBox<T> {
        OnceBox {
            value: AtomicPtr::new(ptr::null_mut()),
            owned: PhantomData,
        }
    }

    /// Forgets the value, so that the next one who asks has it made anew.
    fn reset(&mut self) {
        let value = mem::replace(self.value.get_mut(), ptr::null_mut());
        if !value.is_null() {
            // SAFETY: `value` came from Box::into_raw() in get_or_init() and
            // was stored, so the cell owns it. Nothing borrows it any more:
            // every borrow of it is one of the cell, which is borrowed
            // mutably here. A caller that passes it back to a call has it
            // read and copied before, see Text.
            drop(unsafe { Box::from_raw(value) });
        }
    }
}

// A value can be made by one thread and dropped by another, and several
// threads can read it at once.
impl<T: Send + Sync> OnceBox<T> {
    /// The value, which `make` makes where there is none yet.
    fn get_or_init(&self, make: impl FnOnce() -> T) -> &T {
        let mut value = self.value.load(atomic::Ordering::Acquire);
        if value.is_null() {
            let made = Box::into_raw(Box::new(make()));
            let stored = self.value.compare_exchange(
                ptr::null_mut(),
                made,
                atomic::Ordering::AcqRel,
                atomic::Ordering::Acquire,
            );
            value = match stored {
                Ok(_) => made,
                Err(theirs) => {
                    // SAFETY: `made` came from Box::into_raw() just now and
                    // was not stored, so nothing else has it.
                    drop(unsafe { Box::from_raw(made) });
                    theirs
                }
            };
        }
        // SAFETY: `value` came from Box::into_raw() and was stored, so the
        // cell owns it, and it is dropped by reset() and by drop() alone.
        // Both borrow the cell mutably, which they can't while this borrow
        // of it lasts.
        unsafe { &*value }
    }
}

impl<T> Default for OnceBox<T> {
    fn default() -> OnceBox<T> {
        OnceBox::new()
    }
}

impl<T> Drop for OnceBox<T> {
    fn drop(&mut self) {
        self.reset();
    }
}

/// The names the library hands out as constants: those the specification
/// has for a field, for a rule and for a feature. Rust has each as a
/// `&'static str`, and C takes a string that ends in a NUL. So a copy of a
/// name is made when it is first asked for, and stays for as long as the
/// process runs.
#[derive(Debug)]
struct Constants<const N: usize>([OnceBox<Option<CString>>; N]);

impl<const N: usize> Constants<N> {
    /// Room for `N` names, none of which was asked for yet.
    const fn new() -> Constants<N> {
        Constants([const { OnceBox::new() }; N])
    }

    /// The name `name`, which is number `index` of these, as C takes it.
    /// None for a number these have no room for, and for a name with a NUL,
    /// which the specification has none of.
    fn get(&'static self, index: usize, name: &'static str) -> Option<&'static CStr> {
        let slot = self.0.get(index)?;
        slot.get_or_init(|| CString::new(name).ok()).as_deref()
    }
}

/// The names of the fields, each at the number of its field. They have
/// room for more fields than there are.
static FIELD_NAMES: Constants<{ u8::MAX as usize + 1 }> = Constants::new();
/// The names of the rules of the specification, each at the number of its
/// rule.
static PROBLEM_NAMES: Constants<{ ManifestProblem::ALL.len() }> = Constants::new();
/// The names of the features, each at the place of its feature in
/// [`uapi16_feature_t::ALL`].
static FEATURE_NAMES: Constants<{ uapi16_feature_t::ALL.len() }> = Constants::new();

impl Field {
    /// The field as the specification spells it, as C takes it.
    fn c_name(self) -> Option<&'static CStr> {
        FIELD_NAMES.get(self as usize, self.as_str())
    }
}

impl ManifestProblem {
    /// The name of the rule, which never changes, as C takes it.
    fn c_name(self) -> Option<&'static CStr> {
        PROBLEM_NAMES.get(self as usize, self.as_str())
    }
}

impl uapi16_feature_t {
    /// Every single feature as C has it, in the order of their numbers. It
    /// has as many entries as Rust has features, so one that is missing
    /// does not build.
    const ALL: [uapi16_feature_t; Features::count()] = [
        uapi16_feature_t::UAPI16_FEATURE_MODE,
        uapi16_feature_t::UAPI16_FEATURE_UID,
        uapi16_feature_t::UAPI16_FEATURE_GID,
        uapi16_feature_t::UAPI16_FEATURE_USER_NAME,
        uapi16_feature_t::UAPI16_FEATURE_GROUP_NAME,
        uapi16_feature_t::UAPI16_FEATURE_SIZE,
        uapi16_feature_t::UAPI16_FEATURE_SHA256,
        uapi16_feature_t::UAPI16_FEATURE_SYMLINK,
        uapi16_feature_t::UAPI16_FEATURE_DEVICE,
        uapi16_feature_t::UAPI16_FEATURE_HARDLINK,
        uapi16_feature_t::UAPI16_FEATURE_MTIME,
        uapi16_feature_t::UAPI16_FEATURE_USER_XATTR,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_HIDDEN,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_SYSTEM,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_ARCHIVE,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_APPEND_ONLY,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_IMMUTABLE,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_NO_ATIME,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_NO_COW,
        uapi16_feature_t::UAPI16_FEATURE_FLAG_NO_DUMP,
        uapi16_feature_t::UAPI16_FEATURE_READ_ONLY,
        uapi16_feature_t::UAPI16_FEATURE_FS_UUID,
        uapi16_feature_t::UAPI16_FEATURE_FS_LABEL,
        uapi16_feature_t::UAPI16_FEATURE_FAT_SERIAL,
        uapi16_feature_t::UAPI16_FEATURE_GPT_LABEL,
        uapi16_feature_t::UAPI16_FEATURE_GPT_UUID,
        uapi16_feature_t::UAPI16_FEATURE_GPT_TYPE_UUID,
        uapi16_feature_t::UAPI16_FEATURE_GPT_DISK_UUID,
        uapi16_feature_t::UAPI16_FEATURE_GPT_FLAGS,
        uapi16_feature_t::UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
        uapi16_feature_t::UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM,
    ];

    /// The feature of Rust that the enumerator is: the one of its name.
    /// None for UAPI16_FEATURE_NONE. The match has every enumerator, so
    /// one that is added to the enum does not build until it is here.
    const fn rust(self) -> Option<Features> {
        match self {
            uapi16_feature_t::UAPI16_FEATURE_NONE => None,
            uapi16_feature_t::UAPI16_FEATURE_MODE => Some(Features::MODE),
            uapi16_feature_t::UAPI16_FEATURE_UID => Some(Features::UID),
            uapi16_feature_t::UAPI16_FEATURE_GID => Some(Features::GID),
            uapi16_feature_t::UAPI16_FEATURE_USER_NAME => Some(Features::USER_NAME),
            uapi16_feature_t::UAPI16_FEATURE_GROUP_NAME => Some(Features::GROUP_NAME),
            uapi16_feature_t::UAPI16_FEATURE_SIZE => Some(Features::SIZE),
            uapi16_feature_t::UAPI16_FEATURE_SHA256 => Some(Features::SHA256),
            uapi16_feature_t::UAPI16_FEATURE_SYMLINK => Some(Features::SYMLINK),
            uapi16_feature_t::UAPI16_FEATURE_DEVICE => Some(Features::DEVICE),
            uapi16_feature_t::UAPI16_FEATURE_HARDLINK => Some(Features::HARDLINK),
            uapi16_feature_t::UAPI16_FEATURE_MTIME => Some(Features::MTIME),
            uapi16_feature_t::UAPI16_FEATURE_USER_XATTR => Some(Features::USER_XATTR),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_HIDDEN => Some(Features::FLAG_HIDDEN),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_SYSTEM => Some(Features::FLAG_SYSTEM),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_ARCHIVE => Some(Features::FLAG_ARCHIVE),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_APPEND_ONLY => Some(Features::FLAG_APPEND_ONLY),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_IMMUTABLE => Some(Features::FLAG_IMMUTABLE),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_NO_ATIME => Some(Features::FLAG_NO_ATIME),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_NO_COW => Some(Features::FLAG_NO_COW),
            uapi16_feature_t::UAPI16_FEATURE_FLAG_NO_DUMP => Some(Features::FLAG_NO_DUMP),
            uapi16_feature_t::UAPI16_FEATURE_READ_ONLY => Some(Features::READ_ONLY),
            uapi16_feature_t::UAPI16_FEATURE_FS_UUID => Some(Features::FS_UUID),
            uapi16_feature_t::UAPI16_FEATURE_FS_LABEL => Some(Features::FS_LABEL),
            uapi16_feature_t::UAPI16_FEATURE_FAT_SERIAL => Some(Features::FAT_SERIAL),
            uapi16_feature_t::UAPI16_FEATURE_GPT_LABEL => Some(Features::GPT_LABEL),
            uapi16_feature_t::UAPI16_FEATURE_GPT_UUID => Some(Features::GPT_UUID),
            uapi16_feature_t::UAPI16_FEATURE_GPT_TYPE_UUID => Some(Features::GPT_TYPE_UUID),
            uapi16_feature_t::UAPI16_FEATURE_GPT_DISK_UUID => Some(Features::GPT_DISK_UUID),
            uapi16_feature_t::UAPI16_FEATURE_GPT_FLAGS => Some(Features::GPT_FLAGS),
            uapi16_feature_t::UAPI16_FEATURE_GPT_FLAG_NO_AUTO => Some(Features::GPT_FLAG_NO_AUTO),
            uapi16_feature_t::UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM => Some(Features::GPT_FLAG_GROW_FILE_SYSTEM),
        }
    }

    /// The number C has for the single feature `feature`, as an error
    /// names one.
    fn of(feature: Features) -> Option<uapi16_feature_t> {
        let mut all = uapi16_feature_t::ALL.into_iter();
        all.find(|c| c.rust() == Some(feature))
    }

    /// The place in [`uapi16_feature_t::ALL`] of the feature with the number
    /// `feature`, which is that place and one more. None for
    /// UAPI16_FEATURE_NONE and for a number that is no feature.
    fn place_of(feature: FeatureNumber) -> Option<usize> {
        let place = usize::try_from(feature.checked_sub(1)?).ok()?;
        (place < uapi16_feature_t::ALL.len()).then_some(place)
    }

    /// The name the specification has for the feature with the number
    /// `feature`, as C takes it. None for a number that is not one feature.
    fn name_of(feature: FeatureNumber) -> Option<&'static CStr> {
        let place = uapi16_feature_t::place_of(feature)?;
        let name = uapi16_feature_t::ALL[place].rust()?.names().next()?;
        FEATURE_NAMES.get(place, name)
    }

    /// The feature Rust has for the number `feature`. None for
    /// UAPI16_FEATURE_NONE and for a number that is no feature of this
    /// library.
    fn rust_of(feature: FeatureNumber) -> Option<Features> {
        uapi16_feature_t::place_of(feature).and_then(|place| uapi16_feature_t::ALL[place].rust())
    }

    /// Whether the number `feature` is no feature of any library:
    /// UAPI16_FEATURE_NONE, or a number above INT_MAX, which no enumerator
    /// of the plain enum of C has. A later library numbers its features on
    /// from the last one, so any other number can be one of its features.
    fn is_none(feature: FeatureNumber) -> bool {
        feature == uapi16_feature_t::UAPI16_FEATURE_NONE as FeatureNumber || feature > c_int::MAX.unsigned_abs()
    }

    /// The feature that a call that turns it on is given as the number
    /// `feature`. A number that is no feature at all fails as an argument
    /// that the call can't take, and one that this library doesn't have as
    /// a feature of a later library.
    fn added(feature: FeatureNumber) -> Result<Features, uapi16_error> {
        if uapi16_feature_t::is_none(feature) {
            return Err(uapi16_error::misuse());
        }
        uapi16_feature_t::rust_of(feature).ok_or_else(uapi16_error::unknown)
    }

    /// The feature that a call that turns it off is given as the number
    /// `feature`, or None for one that this library doesn't have, which is
    /// off anyway. A number that is no feature at all fails as an argument
    /// that the call can't take.
    fn removed(feature: FeatureNumber) -> Result<Option<Features>, uapi16_error> {
        if uapi16_feature_t::is_none(feature) {
            return Err(uapi16_error::misuse());
        }
        Ok(uapi16_feature_t::rust_of(feature))
    }
}

// A feature goes between C and Rust as its number, which is its place in
// the table and one more. What holds the enum of C, the table and the
// features of Rust together where the crate is built:
// - The table has an entry for each feature of Rust, since it is an array
//   of as many.
// - The match of uapi16_feature_t::rust() gives an enumerator the feature
//   of Rust of its name. It has every enumerator, so one that is added
//   does not build until it is there.
// - Entry i of the table has the number i + 1, and no two entries have
//   the same feature of Rust. All of them together are every feature of
//   Rust.
// So the numbers of the table have no gap, and C has every feature Rust
// has, each once. The plain enum C has for a feature is as wide as the
// number the module capi takes for one. None of that builds otherwise.
const _: () = {
    assert!(uapi16_feature_t::UAPI16_FEATURE_NONE as u64 == 0);
    assert!(uapi16_feature_t::UAPI16_FEATURE_NONE.rust().is_none());
    let mut all = Features::NONE;
    let mut next = 0;
    while next < uapi16_feature_t::ALL.len() {
        let c = uapi16_feature_t::ALL[next];
        assert!(c as u64 == next as u64 + 1);
        let rust = match c.rust() {
            Some(rust) => rust,
            None => panic!("an enumerator of the table is no feature"),
        };
        assert!(!all.contains(rust), "two enumerators of the table are one feature");
        all = all.union(rust);
        next += 1;
    }
    assert!(all.contains(Features::ALL) && Features::ALL.contains(all));
    assert!(size_of::<uapi16_feature_t>() == size_of::<FeatureNumber>());
};

impl uapi16_name_problem_t {
    /// The number C has for `problem`. A name with more than one component
    /// where one is taken has none: no name gets here that way. A caller
    /// in C passes whole names, and the kernel lists no name with a slash
    /// in a directory.
    fn of(problem: NameProblem) -> Option<uapi16_name_problem_t> {
        Some(match problem {
            NameProblem::NotUtf8 => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NOT_UTF8,
            NameProblem::Empty => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY,
            NameProblem::TooLong => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_TOO_LONG,
            NameProblem::Reserved => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_RESERVED,
            NameProblem::ControlCharacter => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_CONTROL_CHARACTER,
            NameProblem::Noncharacter => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NONCHARACTER,
            NameProblem::EmptyComponent => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY_COMPONENT,
            NameProblem::DotComponent => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_DOT_COMPONENT,
            NameProblem::Separator => return None,
        })
    }
}

/// The process an object of the C API was made in. After fork() the child
/// has the objects of its parent, and must not use them: they share
/// descriptors, scratch files and a file that is not complete with the
/// parent. A call on such an object fails with ECHILD.
///
/// A process is known by its generation, see [`ForkCheck`]: a number that
/// the child of a fork() does not have in common with its parent. An object
/// has the generation of the process that made it.
///
/// A call is checked in the order sd-bus checks one: what it is given
/// first, an object, a string, a flag, a name or a descriptor, which fails
/// with EINVAL or EBADF, then the process, and then what the options and
/// the writer say of themselves: the features of the options where a
/// writer is made, and whether the writer takes anything more. Nothing is
/// done before the process is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Process {
    /// A process with its generation.
    Known(NonZeroUsize),
    /// A process without a generation, since its line of processes used up
    /// every one of them. No object is an object of such a process, also
    /// none it makes itself.
    Spent,
    /// A process that nothing tells from its children: the kernel gave it
    /// no page that is wiped in a child, see [`ForkCheck::of_process`].
    /// Nothing is checked there. A child uses the objects of its parent
    /// like its own, and frees them like its parent would.
    Untold,
}

impl Process {
    /// The process that is running.
    fn current() -> Process {
        match ForkCheck::of_process() {
            Some(check) => check.generation().map_or(Process::Spent, Process::Known),
            None => Process::Untold,
        }
    }

    /// Fails in any process but this one.
    fn check(self) -> Result<(), uapi16_error> {
        if self.is(Process::current()) {
            Ok(())
        } else {
            Err(uapi16_error::invalid_argument(
                libc::ECHILD,
                c"the object is one of another process: the child of a fork() can't use an object of its parent",
            ))
        }
    }

    /// Whether this is the process `running`, as far as that can be told.
    /// A process without a generation is no process that is known, not even
    /// itself. Where nothing tells a child, every process passes for the
    /// one that is running. So does the process of an object that was made
    /// without a page, also in a process that has one by now.
    fn is(self, running: Process) -> bool {
        match (self, running) {
            (Process::Known(made), Process::Known(now)) => made == now,
            (Process::Spent, _) | (_, Process::Spent) => false,
            (Process::Untold, _) | (_, Process::Untold) => true,
        }
    }
}

/// How a process finds out that it is the child of a fork(), which has the
/// objects of its parent in its memory: by a page of memory that a child
/// gets filled with zeroes, one with MADV_WIPEONFORK, see madvise(2). The
/// page holds the generation of the process, which is never 0. A child
/// finds 0 there and takes the next generation. So a child is known also
/// where it has the PID of its parent, as the first process of a new PID
/// namespace can have, and no call asks the kernel for a PID.
#[derive(Clone, Copy, Debug)]
struct ForkCheck(&'static AtomicUsize);

impl ForkCheck {
    /// How many bytes are mapped for the generation. The kernel maps whole
    /// pages, so this is one page.
    const LEN: usize = size_of::<AtomicUsize>();

    /// The first generation. 0 is what a page holds that has none.
    const FIRST: usize = 1;

    /// The page of this process, by which it and its children are told
    /// apart. None where the kernel makes no such page: an old one, or one
    /// that a seccomp filter keeps a process from. Nothing tells a child
    /// there, and there is nothing to fall back to: the calls go on, in a
    /// child as in its parent. The first call of a process finds that out,
    /// and a child has what its parent found.
    ///
    /// No lock is held for that. Another thread can fork at any time, and
    /// its child has that one thread: a lock that another thread of the
    /// parent held is never released there, and the first call of the child
    /// would wait for it forever. So threads that make the first call at
    /// the same time map a page each. The page that is stored first is the
    /// page of the process, and the other threads unmap theirs. A child that
    /// is forked before a page is stored maps its own.
    fn of_process() -> Option<ForkCheck> {
        /// The page of this process, or null as long as it has none.
        static FOUND: AtomicPtr<AtomicUsize> = AtomicPtr::new(ptr::null_mut());
        /// Whether the kernel refused the page, so that it is asked once
        /// and not at every call.
        ///
        /// A refusal need not last. A mmap() can fail once, in a thread
        /// whose first call comes while another thread stores a page. The
        /// process has its page then, and that one call goes on without
        /// it: an object it makes is of no process that is told, and passes
        /// in every child, see [`Process::is`]. Nothing is done about
        /// that. It is what every object is like where the kernel has no
        /// such page, and there the calls are to go on.
        static REFUSED: AtomicBool = AtomicBool::new(false);
        let mut found = FOUND.load(atomic::Ordering::Acquire);
        if found.is_null() {
            if REFUSED.load(atomic::Ordering::Relaxed) {
                return None;
            }
            let Some(mine) = ForkCheck::wiped_page() else {
                REFUSED.store(true, atomic::Ordering::Relaxed);
                return None;
            };
            let stored = FOUND.compare_exchange(
                ptr::null_mut(),
                mine.as_ptr(),
                atomic::Ordering::AcqRel,
                atomic::Ordering::Acquire,
            );
            found = match stored {
                Ok(_) => mine.as_ptr(),
                Err(theirs) => {
                    // SAFETY: `mine` is a mapping of wiped_page() that was
                    // not stored, so nothing refers to the mapping that
                    // goes.
                    unsafe { libc::munmap(mine.as_ptr().cast(), ForkCheck::LEN) };
                    theirs
                }
            };
        }
        // SAFETY: `found` is a mapping of wiped_page() that was stored as
        // the page of the process, and such a mapping is never unmapped. It
        // is as large as an AtomicUsize at least and starts at a page, so
        // it is aligned for one. It is readable and writable, and it was
        // made of zeroes, which are a value of it. Nothing reads or writes
        // it but through references like this one, and the kernel, which
        // fills it with zeroes for a child: the child starts with that, and
        // an atomic is read anew each time.
        Some(ForkCheck(unsafe { &*found }))
    }

    /// Maps a page that a child of a fork() gets filled with zeroes. None
    /// where the kernel refuses the mapping or does not wipe it.
    fn wiped_page() -> Option<NonNull<AtomicUsize>> {
        // Miri has no such madvise(), and stops at it. So there is no
        // page under Miri, as on a kernel that refuses one.
        if cfg!(miri) {
            return None;
        }
        let protection = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        // SAFETY: a new mapping of memory that belongs to no file, at an
        // address the kernel picks, changes nothing that is mapped.
        let page = unsafe { libc::mmap(ptr::null_mut(), ForkCheck::LEN, protection, flags, -1, 0) };
        if page == libc::MAP_FAILED {
            return None;
        }
        // SAFETY: `page` is the mapping that was just made, and nothing
        // else has it.
        if unsafe { libc::madvise(page, ForkCheck::LEN, libc::MADV_WIPEONFORK) } != 0 {
            // SAFETY: as above, so nothing refers to the mapping that goes.
            unsafe { libc::munmap(page, ForkCheck::LEN) };
            return None;
        }
        NonNull::new(page.cast())
    }

    /// The generation of the process that is running. None for a process
    /// whose line of processes used up every generation.
    fn generation(self) -> Option<NonZeroUsize> {
        /// The generation that is handed out next. A child has the count of
        /// its parent.
        static NEXT: AtomicUsize = AtomicUsize::new(ForkCheck::FIRST);
        ForkCheck::generation_of(self.0, &NEXT)
    }

    /// The generation `page` holds. A page that holds 0 is one that no
    /// generation was stored in yet: that of a process that was just
    /// forked, or one that was just mapped. It gets the generation `next`
    /// counts, which is above every one that was handed out before. Threads
    /// that find 0 at the same time agree on the generation of the one that
    /// stores it first.
    ///
    /// The count stops at its end and does not start over, since a
    /// generation that comes again would be that of an object of a process
    /// long before. A page gets none then, and neither does a page of any
    /// child after it.
    fn generation_of(page: &AtomicUsize, next: &AtomicUsize) -> Option<NonZeroUsize> {
        let held = match page.load(atomic::Ordering::Acquire) {
            0 => {
                let taken = ForkCheck::counted(next)?;
                let stored = page.compare_exchange(0, taken, atomic::Ordering::AcqRel, atomic::Ordering::Acquire);
                stored.map_or_else(|theirs| theirs, |_| taken)
            }
            held => held,
        };
        NonZeroUsize::new(held)
    }

    /// Takes the generation `next` is at, and counts one up. None once the
    /// count is at its end, where it stays.
    fn counted(next: &AtomicUsize) -> Option<usize> {
        let mut taken = next.load(atomic::Ordering::Relaxed);
        loop {
            let after = taken.checked_add(1)?;
            match next.compare_exchange_weak(taken, after, atomic::Ordering::Relaxed, atomic::Ordering::Relaxed) {
                Ok(_) => return Some(taken),
                Err(now) => taken = now,
            }
        }
    }
}

/// The descriptors of callers, and what the library makes of one that a
/// caller lends it. Fields are private to a module and not to a type, so
/// these have a module of their own, and the rest of the module capi can't
/// reach into a [`Descriptor`] or a [`Lent`]. It makes a descriptor only
/// with the unsafe [`Descriptor::new`], but for its tests, which make one
/// of a `BorrowedFd`. It lends one only with the unsafe
/// [`Descriptor::lend`], and gets what a `Lent` holds as a shared
/// reference only, through which nothing can take it out and drop it,
/// which would close the descriptor.
mod lend {
    use std::ffi::c_int;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::marker::PhantomData;
    use std::mem::{self, ManuallyDrop};
    use std::ops::Deref;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::sync::Arc;

    use super::uapi16_error;

    /// A descriptor as a caller passes it: a number, which is one of its
    /// open descriptors unless it is negative.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Descriptor<'fd>(c_int, PhantomData<BorrowedFd<'fd>>);

    impl<'fd> Descriptor<'fd> {
        /// The descriptor `fd` of a caller.
        ///
        /// # Safety
        ///
        /// Unless `fd` is negative, it is an open descriptor, and stays open
        /// for `'fd`.
        pub(super) unsafe fn new(fd: c_int) -> Descriptor<'fd> {
            Descriptor(fd, PhantomData)
        }

        /// Borrows the descriptor. A negative number is none, also
        /// AT_FDCWD, which stands for a directory only where a path is
        /// looked up.
        pub(super) fn borrow(self) -> Result<BorrowedFd<'fd>, uapi16_error> {
            if self.0 < 0 {
                return Err(uapi16_error::invalid_argument(
                    uapi16_error::NO_DESCRIPTOR,
                    c"a descriptor is negative, which is no descriptor",
                ));
            }
            // SAFETY: the number is not negative, so it is not -1, and
            // whoever made this said that it is an open descriptor then,
            // which stays open for `'fd`.
            Ok(unsafe { BorrowedFd::borrow_raw(self.0) })
        }

        /// Lends the descriptor to a `T` made of it, which holds it as if
        /// it owned it. Nothing closes the descriptor all the same, and no
        /// duplicate is made of it: the [`Lent`] this returns gives it back
        /// when it is dropped.
        ///
        /// # Safety
        ///
        /// The descriptor stays open until the `Lent` this returns is
        /// dropped.
        pub(super) unsafe fn lend<T: Borrower>(self) -> Result<Lent<T>, uapi16_error> {
            let fd = self.borrow()?;
            // SAFETY: the descriptor is open, and stays open for as long as
            // the `Lent` lives, as the caller says. It is owned in name
            // only: `T` keeps it, as its impl of Borrower vouches, and
            // `Lent` takes it out of `T` again instead of closing it.
            let owned = unsafe { OwnedFd::from_raw_fd(fd.as_raw_fd()) };
            Ok(Lent(ManuallyDrop::new(T::from(owned))))
        }
    }

    /// The descriptor `fd`, which is open for `'fd`.
    #[cfg(test)]
    impl<'fd> From<BorrowedFd<'fd>> for Descriptor<'fd> {
        fn from(fd: BorrowedFd<'fd>) -> Descriptor<'fd> {
            Descriptor(fd.as_raw_fd(), PhantomData)
        }
    }

    /// What the library makes of a descriptor that a caller lends it, and
    /// that can be taken apart for the descriptor again.
    ///
    /// # Safety
    ///
    /// from() keeps the descriptor it is given and makes no duplicate of
    /// it. into_descriptor() returns that same descriptor, or None while
    /// something still shares it, and nothing ever closes it.
    pub(super) unsafe trait Borrower: From<OwnedFd> {
        /// The descriptor this was made of. None where something shares it
        /// still: nothing closes it then either.
        fn into_descriptor(self) -> Option<OwnedFd>;
    }

    /// The file a manifest is read from or written to.
    // SAFETY: from() makes a file of the descriptor itself, not of a
    // duplicate, and into() hands that same descriptor back. A file closes
    // its descriptor only where it is dropped, and into_descriptor() takes
    // it apart instead.
    unsafe impl Borrower for File {
        fn into_descriptor(self) -> Option<OwnedFd> {
            Some(self.into())
        }
    }

    /// The directory of a new manifest file, which the file shares with
    /// what else the writer keeps there while the manifest is built.
    // SAFETY: from() moves the descriptor into a new Arc, and try_unwrap()
    // hands that same one back where nothing else shares the Arc. Where
    // something does, this Arc is forgotten. Its count then never gets to
    // 0, so nothing drops the descriptor, which would close it.
    unsafe impl Borrower for Arc<OwnedFd> {
        /// A directory that something shares still is forgotten and not
        /// dropped, so that whatever drops it last does not close it.
        fn into_descriptor(self) -> Option<OwnedFd> {
            Arc::try_unwrap(self).map_err(mem::forget).ok()
        }
    }

    /// What the library holds of a descriptor that a caller lends it: `T`
    /// is made of the descriptor as if it owned it. The descriptor stays
    /// the caller's, which keeps it open for as long as this lives. When
    /// this is dropped, `T` is taken apart and the descriptor is left open:
    /// nothing here closes it, and no duplicate is made of it. Until then
    /// `T` stays in here, since nothing but a shared reference to it comes
    /// out.
    #[derive(Debug)]
    pub(super) struct Lent<T: Borrower>(ManuallyDrop<T>);

    impl<T: Borrower> Deref for Lent<T> {
        type Target = T;

        fn deref(&self) -> &T {
            &self.0
        }
    }

    impl<T: Borrower> Drop for Lent<T> {
        fn drop(&mut self) {
            // SAFETY: the value is taken out once, here, and nothing uses
            // this after it was dropped.
            let made = unsafe { ManuallyDrop::take(&mut self.0) };
            if let Some(descriptor) = made.into_descriptor() {
                // The descriptor is the caller's, which closes it.
                let _ = descriptor.into_raw_fd();
            }
        }
    }

    /// Reads through a `&File`, which reads as a `File` does.
    impl Read for Lent<File> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (&**self).read(buf)
        }
    }

    /// Writes through a `&File`, which writes as a `File` does.
    impl Write for Lent<File> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            (&**self).write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            (&**self).flush()
        }
    }
}

/// A string as a caller passes it: NULL, or NUL-terminated.
///
/// It stays the caller's pointer until a call reads it. A caller can pass a
/// string of the object that the call changes, such as the name of a file
/// object to uapi16_file_object_set_name() of that object, and the change
/// frees it. So a call copies what it reads before it changes anything, and
/// no reference to the string is left then, not even one in an argument or
/// in a closure, which would have to stay valid for as long as they last.
#[derive(Clone, Copy, Debug)]
struct Text<'a>(*const c_char, PhantomData<&'a CStr>);

impl<'a> Text<'a> {
    /// The string `text` of a caller.
    ///
    /// # Safety
    ///
    /// `text` is NULL, or points to bytes that end in a NUL and that are
    /// valid and do not change for `'a`, but for the call itself, which can
    /// free them once it read them.
    unsafe fn new(text: *const c_char) -> Text<'a> {
        Text(text, PhantomData)
    }

    /// The string, or None for NULL.
    fn read(self) -> Option<&'a CStr> {
        // SAFETY: the pointer is NULL, or points to bytes that end in a NUL
        // and stay as they are for `'a`, as whoever made the string said,
        // and no call has freed them before it read them.
        (!self.0.is_null()).then(|| unsafe { CStr::from_ptr(self.0) })
    }

    /// The string, which has to be one.
    fn get(self) -> Result<&'a CStr, uapi16_error> {
        self.read().ok_or_else(uapi16_error::misuse)
    }

    /// The string, where NULL is none.
    fn optional(self) -> Option<Text<'a>> {
        (!self.0.is_null()).then_some(self)
    }

    /// The string as text, whatever it is: NULL is the empty string, and
    /// bytes that are not UTF-8 become the replacement character.
    fn lossy(self) -> Cow<'a, str> {
        self.read().map_or(Cow::Borrowed(""), CStr::to_string_lossy)
    }
}

impl uapi16_order_t {
    /// Every order, as C has it and as Rust has it. UAPI16_ORDER_NONE is no
    /// order.
    const ALL: [(uapi16_order_t, Option<Order>); 2] = [
        (uapi16_order_t::UAPI16_ORDER_NONE, None),
        (uapi16_order_t::UAPI16_ORDER_CODEPOINT, Some(Order::Codepoint)),
    ];

    /// The order a caller in C passes as `order`: a number of
    /// uapi16_order_t, of which UAPI16_ORDER_NONE is no order. Any other
    /// number fails, as an order of a later library.
    fn rust_of(order: OrderNumber) -> Result<Option<Order>, uapi16_error> {
        let mut all = uapi16_order_t::ALL.into_iter();
        all.find(|(c, _)| *c as OrderNumber == order)
            .map(|(_, rust)| rust)
            .ok_or_else(uapi16_error::unknown)
    }

    /// The number C has for the order `order`, or for none.
    fn of(order: Option<Order>) -> uapi16_order_t {
        let mut all = uapi16_order_t::ALL.into_iter();
        all.find(|(_, rust)| *rust == order)
            .map_or(uapi16_order_t::UAPI16_ORDER_NONE, |(c, _)| c)
    }
}

impl Name {
    /// The name a caller in C passes as `text`: the empty string for the
    /// root of the tree, which has no name, and the name of a file object
    /// for any other file.
    fn from_text(text: Text<'_>) -> Result<&Name, uapi16_error> {
        let text = text.get()?.to_str();
        let text = text.map_err(|_| uapi16_error::bad_name(NameProblem::NotUtf8))?;
        if text.is_empty() {
            return Ok(Name::ROOT);
        }
        Name::new(text).map_err(uapi16_error::bad_name)
    }
}

impl FilePath {
    /// The path a caller in C passes as `text`: that of a file next to the
    /// manifest.
    fn from_text(text: Text<'_>) -> Result<&FilePath, uapi16_error> {
        let text = text.get()?.to_str();
        let text = text.map_err(|_| uapi16_error::bad_name(NameProblem::NotUtf8))?;
        FilePath::new(text).map_err(uapi16_error::bad_name)
    }
}

impl uapi16_add_flag_t {
    /// Every flag, as C has it and as Rust has it.
    const ALL: [(uapi16_add_flag_t, AddFlags); 3] = [
        (uapi16_add_flag_t::UAPI16_ADD_CROSS_MOUNTS, AddFlags::CROSS_MOUNTS),
        (uapi16_add_flag_t::UAPI16_ADD_GRACEFUL, AddFlags::GRACEFUL),
        (
            uapi16_add_flag_t::UAPI16_ADD_ONLY_AVAILABLE_FEATURES,
            AddFlags::ONLY_AVAILABLE_FEATURES,
        ),
    ];
}

impl AddFlags {
    /// The flags a caller in C passes as `bits`: a set of
    /// uapi16_add_flag_t. A bit that is no flag of this library fails, as
    /// one of a later library.
    fn from_bits(bits: uapi16_add_flags_t) -> Result<AddFlags, uapi16_error> {
        let mut flags = AddFlags::NONE;
        let mut known = 0;
        for (c, rust) in uapi16_add_flag_t::ALL {
            let bit = c as u64;
            known |= bit;
            if bits & bit != 0 {
                flags |= rust;
            }
        }
        if bits & !known != 0 {
            return Err(uapi16_error::unknown());
        }
        Ok(flags)
    }
}

/// Where a call stores its error, as a caller passes it in `reterr_error`:
/// NULL for a caller that wants no error, or a place for one, which a caller
/// is told to set to NULL.
#[derive(Debug)]
struct ErrorPlace<'a>(Option<&'a mut *mut uapi16_error>);

impl<'a> ErrorPlace<'a> {
    /// No place: what a function has that takes no `reterr_error`.
    const NONE: ErrorPlace<'static> = ErrorPlace(None);

    /// The place `reterr_error` of a caller.
    ///
    /// # Safety
    ///
    /// `reterr_error` is NULL, or valid for the read and the write of a
    /// pointer for `'a`, and nothing else uses what it points to for `'a`.
    unsafe fn new(reterr_error: *mut *mut uapi16_error) -> ErrorPlace<'a> {
        // SAFETY: `reterr_error` is NULL or points to a pointer that can be
        // read and written for `'a` and that nothing else uses then, as the
        // caller says.
        ErrorPlace(unsafe { reterr_error.as_mut() })
    }

    /// Whether a call can store an error here: there is no place, or it
    /// holds NULL. A place that holds anything else is not clear, and a
    /// call that is given one is no valid call. What it holds may be an
    /// error that was not freed, which a new one would leak, or no error at
    /// all, so nothing ever reads through it, frees it or replaces it.
    fn is_clear(&self) -> bool {
        self.0.as_deref().is_none_or(|held| held.is_null())
    }

    /// What a call returns that ended as `result`: 0, or the errno of the
    /// error, negated. The error goes to the place if there is one, and
    /// nothing is written there for a call that did not fail. A place that
    /// is not clear keeps what it holds: the call was refused for it.
    fn returned(self, result: Result<(), uapi16_error>) -> c_int {
        let Err(error) = result else {
            return 0;
        };
        let errno = error.errno;
        if let Some(place) = self.0.filter(|place| place.is_null()) {
            *place = error.into_raw();
        }
        -errno
    }

    /// What a call returns that was to read an object and ended as `read`:
    /// the number of what it read, -EAGAIN without an error where the input
    /// has nothing right now, or what [`ErrorPlace::returned`] returns for
    /// the error.
    fn read(self, read: Result<uapi16_read_t, Unread>) -> c_int {
        match read {
            // The numbers of uapi16_read_t are small.
            Ok(read) => read as c_int,
            Err(Unread::Again) => -libc::EAGAIN,
            Err(Unread::Failed(e)) => self.returned(Err(e)),
        }
    }
}

/// An object of the C API. A caller holds it by a pointer, and frees it
/// with the function of its type.
trait Object: Sized {
    /// Hands the object to a caller.
    fn into_raw(self) -> *mut Self {
        Box::into_raw(Box::new(self))
    }

    /// Frees the object `object` points to, unless that is NULL, and
    /// returns NULL.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or came from [`Object::into_raw`], was not freed
    /// since, and is used by nothing else now or later.
    unsafe fn free(object: *mut Self) -> *mut Self {
        if !object.is_null() {
            // SAFETY: `object` is not NULL, so it came from Box::into_raw()
            // and nothing else has it, as the caller says.
            drop(unsafe { Box::from_raw(object) });
        }
        ptr::null_mut()
    }

    /// What a call returns that was to make an object of this type and
    /// ended as `made`: 0 with the object in `ret_object`, or what
    /// [`ErrorPlace::returned`] returns for the error, which goes to
    /// `reterr_error`. A caller that passes NULL for `ret_object` does not
    /// want the object, which is dropped.
    ///
    /// # Safety
    ///
    /// `ret_object` is NULL or valid for the write of a pointer.
    unsafe fn returned(
        made: Result<Self, uapi16_error>,
        ret_object: *mut *mut Self,
        reterr_error: ErrorPlace<'_>,
    ) -> c_int {
        let stored = made.map(|object| {
            if !ret_object.is_null() {
                // SAFETY: `ret_object` is not NULL, so it is valid for the
                // write of a pointer, as the caller says.
                unsafe { ret_object.write(object.into_raw()) };
            }
        });
        reterr_error.returned(stored)
    }

    /// What a setter returns that changes the object `object` points to with
    /// `set`: 0, or a negative errno. NULL is no object.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or an object of a caller that nothing else uses
    /// during the call.
    unsafe fn change(object: *mut Self, set: impl FnOnce(&mut Self) -> Result<(), uapi16_error>) -> c_int {
        // SAFETY: `object` is NULL or an object nothing else uses now, as the
        // caller says.
        let object = unsafe { object.as_mut() };
        ErrorPlace::NONE.returned(object.ok_or_else(uapi16_error::misuse).and_then(set))
    }

    /// What a getter returns that stores in `ret_value` what `get` reads of
    /// the object `object` points to: 0, or a negative errno, for which
    /// nothing is stored. NULL is no object, and no place to store anything.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or an object of a caller that nothing changes during
    /// the call. `ret_value` is NULL, or valid for the write of a `T`.
    unsafe fn read<T>(
        object: *const Self,
        ret_value: *mut T,
        get: impl FnOnce(&Self) -> Result<T, uapi16_error>,
    ) -> c_int {
        // SAFETY: `object` is NULL or an object nothing changes now, as the
        // caller says.
        let object = unsafe { object.as_ref() };
        // SAFETY: `ret_value` is NULL or valid for the write of a `T`, as the
        // caller says.
        let ret_value = unsafe { Place::new(ret_value) };
        let got = match (object, ret_value.needed()) {
            (Some(object), Ok(ret_value)) => get(object).map(|value| ret_value.store(value)),
            _ => Err(uapi16_error::misuse()),
        };
        ErrorPlace::NONE.returned(got)
    }

    /// What a getter of bytes returns that stores where the bytes `get`
    /// finds in the object `object` points to are in `ret_bytes`, and how many
    /// there are in `ret_size`. Both places are needed. NULL is no object.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or an object of a caller that nothing changes during
    /// the call. `ret_bytes` is NULL, or valid for the write of a pointer, and
    /// `ret_size` is NULL, or valid for the write of a size.
    unsafe fn read_bytes(
        object: *const Self,
        ret_bytes: *mut *const c_void,
        ret_size: *mut usize,
        get: impl FnOnce(&Self) -> Result<&[u8], uapi16_error>,
    ) -> c_int {
        // SAFETY: `object` is NULL or an object nothing changes now, as the
        // caller says.
        let object = unsafe { object.as_ref() };
        // SAFETY: each of the two is NULL or valid for the write of what is
        // stored there, as the caller says.
        let (ret_bytes, ret_size) = unsafe { (Place::new(ret_bytes), Place::new(ret_size)) };
        let got = match (object, ret_bytes.needed(), ret_size.needed()) {
            (Some(object), Ok(ret_bytes), Ok(ret_size)) => get(object).map(|bytes| {
                ret_bytes.store(bytes.as_ptr().cast());
                ret_size.store(bytes.len());
            }),
            _ => Err(uapi16_error::misuse()),
        };
        ErrorPlace::NONE.returned(got)
    }
}

/// Where a read stores the object it read, as getline() takes its buffer.
/// What a caller passes in its `ret_` argument points to NULL, and the read
/// makes a new object there, or to an object of the caller, which the read
/// fills again in place of all it held. A read that has no object to store
/// leaves both alone, so the object stays the caller's whatever the read
/// returns.
#[derive(Debug)]
struct Refill<'a, T: Object>(&'a mut *mut T);

impl<'a, T: Object> Refill<'a, T> {
    /// The place `ret_object` of a caller, or None where that is NULL.
    ///
    /// # Safety
    ///
    /// `ret_object` is NULL, or valid for the read and the write of a pointer
    /// for `'a`. That pointer is NULL, or came from [`Object::into_raw`] and
    /// was not freed since. Nothing else uses the pointer or the object
    /// for `'a`.
    unsafe fn new(ret_object: *mut *mut T) -> Option<Refill<'a, T>> {
        // SAFETY: `ret_object` is NULL or points to a pointer that can be read
        // and written for `'a` and that nothing else uses then, as the caller
        // says.
        unsafe { ret_object.as_mut() }.map(Refill)
    }

    /// The object of the caller, if it has one.
    fn object(&self) -> Option<&T> {
        // SAFETY: the pointer is NULL or an object that was not freed and
        // that nothing else uses for `'a`, as whoever made this said.
        unsafe { (*self.0).as_ref() }
    }

    /// Stores `object`: in the object of the caller, in place of all it
    /// held, or as a new object where the caller has none.
    fn store(self, object: T) {
        // SAFETY: the pointer is NULL or an object that was not freed and
        // that nothing else uses for `'a`, as whoever made this said.
        match unsafe { (*self.0).as_mut() } {
            Some(kept) => *kept = object,
            None => *self.0 = object.into_raw(),
        }
    }
}

/// Where a caller holds an object that it hands over to a call, as
/// uapi16_file_object_add_contents_object() takes a contents object. A call
/// that takes the object sets the place to NULL. One that fails leaves both
/// alone, so the object stays the caller's.
#[derive(Debug)]
struct Handover<'a, T: Object>(&'a mut *mut T);

impl<'a, T: Object> Handover<'a, T> {
    /// The place `place` of a caller, or None where that is NULL.
    ///
    /// # Safety
    ///
    /// `place` is NULL, or valid for the read and the write of a pointer
    /// for `'a`. That pointer is NULL, or came from [`Object::into_raw`] and
    /// was not freed since. Nothing else uses the pointer or the object for
    /// `'a`, and the caller uses neither once a call took the object.
    unsafe fn new(place: *mut *mut T) -> Option<Handover<'a, T>> {
        // SAFETY: `place` is NULL or points to a pointer that can be read
        // and written for `'a` and that nothing else uses then, as the
        // caller says.
        unsafe { place.as_mut() }.map(Handover)
    }

    /// The object, if the caller has one there.
    fn object(&self) -> Option<&T> {
        // SAFETY: the pointer is NULL or an object that was not freed and
        // that nothing else uses for `'a`, as whoever made this said.
        unsafe { (*self.0).as_ref() }
    }

    /// Takes the object, and sets the place of the caller to NULL. None
    /// where the place holds none, which stays as it is then.
    fn take(self) -> Option<T> {
        let object = NonNull::new(*self.0)?;
        *self.0 = ptr::null_mut();
        // SAFETY: the pointer is not NULL, so it came from Box::into_raw()
        // and was not freed, and nothing else uses it, as whoever made this
        // said. The caller has it no longer: its place holds NULL now.
        Some(*unsafe { Box::from_raw(object.as_ptr()) })
    }
}

/// Where a caller holds objects that it hands over to a call all at once,
/// as uapi16_file_object_set_contents() takes contents objects: places in a
/// row, as many as the caller says. Every place holds an object, and no
/// object is in two of them. A call that takes the objects sets every place
/// to NULL. One that fails leaves all of them alone, so the objects stay
/// the caller's.
#[derive(Debug)]
struct Handovers<'a, T: Object>(&'a mut [*mut T]);

impl<'a, T: Object> Handovers<'a, T> {
    /// The `count` places at `places` of a caller. NULL and a count of 0
    /// are no places. None for a count that nothing in memory has, for a
    /// place that holds NULL and for an object in two places.
    ///
    /// # Safety
    ///
    /// `places` is NULL, or valid for the read and the write of `count`
    /// pointers for `'a`, unless `count` is 0 or more than anything in
    /// memory holds. Each pointer is NULL, or came from
    /// [`Object::into_raw`] and was not freed since. Nothing else uses the
    /// places or the objects for `'a`, and the caller uses none of the
    /// objects once a call took them.
    unsafe fn new(places: *mut *mut T, count: usize) -> Option<Handovers<'a, T>> {
        if places.is_null() || count == 0 {
            return Some(Handovers(&mut []));
        }
        let size = count.checked_mul(size_of::<*mut T>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return None;
        }
        // SAFETY: `places` is not NULL and the count fits in memory, so the
        // pointer is valid for the read and the write of `count` pointers
        // for `'a`, which nothing else uses then, as the caller says.
        let places = unsafe { slice::from_raw_parts_mut(places, count) };
        let mut objects = BTreeSet::new();
        for &object in places.iter() {
            if object.is_null() || !objects.insert(object) {
                return None;
            }
        }
        Some(Handovers(places))
    }

    /// The objects, in the order of their places.
    fn objects(&self) -> impl Iterator<Item = &T> {
        // SAFETY: every place holds an object that is not NULL, as new()
        // found, which was not freed and which nothing else uses for `'a`,
        // as whoever made this said.
        self.0.iter().map(|&object| unsafe { &*object })
    }

    /// Takes the objects, in the order of their places, and sets every
    /// place of the caller to NULL.
    fn take(self) -> Vec<T> {
        let places = self.0.iter_mut();
        let taken = places.map(|place| {
            let object = mem::replace(place, ptr::null_mut());
            // SAFETY: the pointer is not NULL, as new() found, so it came
            // from Box::into_raw() and was not freed, and nothing else uses
            // it, as whoever made this said. No other place holds it, and
            // the caller has it no longer: its place holds NULL now.
            *unsafe { Box::from_raw(object) }
        });
        taken.collect()
    }
}

/// Bytes as a caller passes them: a pointer and how many there are. They
/// stay the caller's pointer until a call reads them, as a string does, see
/// [`Text`]: they can be bytes of the object that the call changes.
#[derive(Clone, Copy, Debug)]
struct Bytes<'a>(Option<(*const u8, usize)>, PhantomData<&'a [u8]>);

impl<'a> Bytes<'a> {
    /// The `size` bytes at `data` of a caller. Where `size` is 0 there are
    /// none, and `data` is not looked at. A size over `isize::MAX` is one
    /// that nothing in memory has, so there are no bytes for it, as for
    /// NULL.
    ///
    /// # Safety
    ///
    /// Unless `size` is 0 or over `isize::MAX`, `data` is NULL or valid for
    /// the read of `size` bytes, which do not change for `'a`, but for the
    /// call itself, which can free them once it read them.
    unsafe fn new(data: *const c_void, size: usize) -> Bytes<'a> {
        let bytes = match size {
            0 => Some((ptr::null(), 0)),
            _ if data.is_null() || isize::try_from(size).is_err() => None,
            _ => Some((data.cast::<u8>(), size)),
        };
        Bytes(bytes, PhantomData)
    }

    /// The bytes a setter takes: the `size` bytes at `data`, or none at all
    /// for a `data` of NULL, which takes them away whatever the size is.
    ///
    /// # Safety
    ///
    /// `data` is NULL, or as for [`Bytes::new`].
    unsafe fn optional(data: *const c_void, size: usize) -> Option<Bytes<'a>> {
        if data.is_null() {
            return None;
        }
        // SAFETY: `data` is not NULL, so it is as for Bytes::new(), as the
        // caller says.
        Some(unsafe { Bytes::new(data, size) })
    }

    /// The bytes, which have to be there.
    fn get(self) -> Result<&'a [u8], uapi16_error> {
        match self.0 {
            None => Err(uapi16_error::misuse()),
            Some((_, 0)) => Ok(&[]),
            // SAFETY: the size is not 0 and not over isize::MAX, and the
            // pointer is not NULL, so it is valid for the read of as many
            // bytes that stay as they are for `'a`, as whoever made the bytes
            // said, and no call has freed them before it read them.
            Some((data, size)) => Ok(unsafe { slice::from_raw_parts(data, size) }),
        }
    }
}

/// Extended attributes as a caller passes them: a pointer to the first and
/// how many there are. Their names and values stay the caller's pointers
/// until a call reads them, as a string does, see [`Text`]: they can be
/// those of the object that the call changes.
#[derive(Clone, Copy, Debug)]
struct Xattrs<'a>(*const uapi16_xattr_t, usize, PhantomData<&'a [uapi16_xattr_t]>);

impl<'a> Xattrs<'a> {
    /// The `count` extended attributes at `xattrs` of a caller.
    ///
    /// # Safety
    ///
    /// `xattrs` is NULL, or valid for the read of `count` attributes unless
    /// `count` is 0 or more than anything in memory holds. The name and the
    /// value of each are as [`Text::new`] and [`Bytes::new`] take them.
    /// None of it changes for `'a`, but for the call itself, which can free
    /// names and values once it read them.
    unsafe fn new(xattrs: *const uapi16_xattr_t, count: usize) -> Xattrs<'a> {
        Xattrs(xattrs, count, PhantomData)
    }

    /// A copy of the attributes, by their names, or None for NULL, whatever
    /// the count is. An attribute that uapi16_file_object_add_user_xattr()
    /// would not take, a name that comes twice and a count that nothing in
    /// memory has fail with -EINVAL.
    fn copy(self) -> Result<Option<BTreeMap<String, Vec<u8>>>, uapi16_error> {
        let Xattrs(first, count, _) = self;
        if first.is_null() {
            return Ok(None);
        }
        let size = count.checked_mul(size_of::<uapi16_xattr_t>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        let mut xattrs = BTreeMap::new();
        for index in 0..count {
            // SAFETY: the pointer is not NULL and the count fits in memory,
            // so the pointer is valid for the read of `count` attributes, as
            // whoever made this said, and `index` is below that.
            let xattr = unsafe { first.add(index).read() };
            // SAFETY: the name and the value are as Text::new() and
            // Bytes::new() take them, as whoever made this said, and they
            // are read before the call changes anything.
            let (name, value) = unsafe { (Text::new(xattr.name), Bytes::new(xattr.value, xattr.size)) };
            let (name, value) = (text_in(name)?, value.get()?.to_vec());
            if xattrs.insert(name, value).is_some() {
                return Err(uapi16_error::misuse());
            }
        }
        Ok(Some(xattrs))
    }
}

/// Header fields as a caller passes them: a pointer to the first and how
/// many there are. Their names and values stay the caller's pointers until
/// a call reads them, as a string does, see [`Text`]: they can be those of
/// the object that the call changes.
#[derive(Clone, Copy, Debug)]
struct HttpHeaders<'a>(
    *const uapi16_http_header_t,
    usize,
    PhantomData<&'a [uapi16_http_header_t]>,
);

impl<'a> HttpHeaders<'a> {
    /// The `count` header fields at `headers` of a caller.
    ///
    /// # Safety
    ///
    /// `headers` is NULL, or valid for the read of `count` header fields
    /// unless `count` is 0 or more than anything in memory holds. The name
    /// and the value of each are as [`Text::new`] takes them. None of it
    /// changes for `'a`, but for the call itself, which can free names and
    /// values once it copied them.
    unsafe fn new(headers: *const uapi16_http_header_t, count: usize) -> HttpHeaders<'a> {
        HttpHeaders(headers, count, PhantomData)
    }

    /// The header fields, in their order, or none for NULL, whatever the
    /// count is. A field that uapi16_contents_object_add_http_header()
    /// would not take, a name that comes twice, whatever its case, and a
    /// count that nothing in memory has fail with -EINVAL. Nothing is
    /// copied: the strings are those of the caller, which a call copies
    /// before it changes anything.
    fn checked(self) -> Result<Vec<(&'a str, &'a str)>, uapi16_error> {
        let HttpHeaders(first, count, _) = self;
        if first.is_null() {
            return Ok(Vec::new());
        }
        let size = count.checked_mul(size_of::<uapi16_http_header_t>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        let utf8 = |text: Text<'a>| -> Result<&'a str, uapi16_error> {
            text.get()?.to_str().map_err(|_| uapi16_error::misuse())
        };
        let mut headers = Vec::new();
        for index in 0..count {
            // SAFETY: the pointer is not NULL and the count fits in memory,
            // so the pointer is valid for the read of `count` header fields,
            // as whoever made this said, and `index` is below that.
            let header = unsafe { first.add(index).read() };
            // SAFETY: the name and the value are as Text::new() takes them,
            // as whoever made this said, and they are read before the call
            // changes anything.
            let (name, value) = unsafe { (Text::new(header.name), Text::new(header.value)) };
            let (name, value) = (utf8(name)?, utf8(value)?);
            headers.push((name, value));
        }
        // As ContentsObject::set_http_headers() finds a name that comes
        // twice, before the call looks at its process.
        if ContentsObject::name_given_twice(headers.iter().map(|&(name, _)| name)).is_some() {
            return Err(uapi16_error::misuse());
        }
        Ok(headers)
    }
}

/// Features as a caller passes them: a pointer to the first and how many
/// there are, as uapi16_manifest_options_set_features() takes them.
#[derive(Clone, Copy, Debug)]
struct FeatureList<'a>(*const FeatureNumber, usize, PhantomData<&'a [FeatureNumber]>);

impl<'a> FeatureList<'a> {
    /// The `count` features at `features` of a caller.
    ///
    /// # Safety
    ///
    /// `features` is NULL, or aligned as a `u32` and valid for the read of
    /// `count` features unless `count` is 0 or more than anything in memory
    /// holds. They do not change for `'a`.
    unsafe fn new(features: *const FeatureNumber, count: usize) -> FeatureList<'a> {
        FeatureList(features, count, PhantomData)
    }

    /// The features, or none for NULL, whatever the count is, and for a
    /// count of 0. A feature that comes twice is there once. A count that
    /// nothing in memory has and a number that is no feature at all fail
    /// as arguments that the call can't take, wherever they are in the
    /// list. Only then does a feature that this library doesn't have fail,
    /// as one of a later library.
    fn features(self) -> Result<Features, uapi16_error> {
        let mut taken = Features::NONE;
        for &feature in self.numbers()? {
            taken |= uapi16_feature_t::added(feature)?;
        }
        Ok(taken)
    }

    /// The features of this library on the list, for a call that keeps the
    /// fields of the features of a list. They fail as features() fails, but
    /// for a feature that this library doesn't have: an object has no fields
    /// of it, so it is left out.
    fn known_features(self) -> Result<Features, uapi16_error> {
        let mut known = Features::NONE;
        for &feature in self.numbers()? {
            known |= uapi16_feature_t::rust_of(feature).unwrap_or(Features::NONE);
        }
        Ok(known)
    }

    /// The numbers on the list, none for NULL, whatever the count is, and
    /// for a count of 0. A count that nothing in memory has and a number
    /// that is no feature at all fail as arguments that the call can't
    /// take, wherever they are in the list.
    fn numbers(self) -> Result<&'a [FeatureNumber], uapi16_error> {
        let FeatureList(first, count, _) = self;
        if first.is_null() || count == 0 {
            return Ok(&[]);
        }
        let size = count.checked_mul(size_of::<FeatureNumber>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        // SAFETY: the pointer is not NULL and the count fits in memory, so
        // the pointer is aligned and valid for the read of `count` features,
        // which do not change for `'a`, as whoever made this said.
        let numbers = unsafe { slice::from_raw_parts(first, count) };
        if numbers.iter().any(|&feature| uapi16_feature_t::is_none(feature)) {
            return Err(uapi16_error::misuse());
        }
        Ok(numbers)
    }
}

/// Where a call stores a value, as a caller passes it in one of its `ret_`
/// arguments: NULL, or a place for the value.
#[derive(Debug)]
struct Place<'a, T>(*mut T, PhantomData<&'a mut T>);

impl<'a, T> Place<'a, T> {
    /// The place `to` of a caller.
    ///
    /// # Safety
    ///
    /// `to` is NULL, or valid for the write of a `T` for `'a`.
    unsafe fn new(to: *mut T) -> Place<'a, T> {
        Place(to, PhantomData)
    }

    /// The place, which has to be one.
    fn needed(self) -> Result<Place<'a, T>, uapi16_error> {
        if self.0.is_null() {
            return Err(uapi16_error::misuse());
        }
        Ok(self)
    }

    /// Stores `value`, unless there is no place for it.
    fn store(self, value: T) {
        if !self.0.is_null() {
            // SAFETY: the place is not NULL, so it is valid for the write of
            // a `T`, as whoever made it said.
            unsafe { self.0.write(value) };
        }
    }
}

/// Where uapi16_file_object_next_source() stores a source: the
/// uapi16_source_t of a caller, of the size the caller says it has, which
/// can be smaller or larger than that of the library. So no reference to
/// one is ever made: each field is written through the pointer of the
/// caller where it fits, as copy_struct_to_user() fills a struct.
#[derive(Debug)]
struct SourcePlace<'a> {
    to: *mut u8,
    size: usize,
    place: PhantomData<&'a mut [u8]>,
}

impl<'a> SourcePlace<'a> {
    /// The size of the first uapi16_source_t, which every library takes:
    /// up to the end of its last field. A field that is added later goes
    /// after that one, and this stays what it is.
    const SIZE_VER0: usize = mem::offset_of!(uapi16_source_t, data_sha256) + size_of::<uapi16_sha256_digest_t>();

    /// The place `to` of a caller, which is `size` bytes long. NULL is no
    /// place, and neither is a size below [`SourcePlace::SIZE_VER0`] nor
    /// one above isize::MAX, which nothing in memory has.
    ///
    /// # Safety
    ///
    /// Unless the size is no size of a place, `to` is NULL or valid for the
    /// write of `size` bytes for `'a`, which nothing else reads or writes
    /// then.
    unsafe fn new(to: *mut uapi16_source_t, size: usize) -> Result<SourcePlace<'a>, uapi16_error> {
        if to.is_null() || size < SourcePlace::SIZE_VER0 || isize::try_from(size).is_err() {
            return Err(uapi16_error::misuse());
        }
        Ok(SourcePlace {
            to: to.cast(),
            size,
            place: PhantomData,
        })
    }

    /// Writes `value` at `offset`, if it fits, and says whether it did.
    fn put<T: Copy>(&mut self, offset: usize, value: T) -> bool {
        if offset.checked_add(size_of::<T>()).is_none_or(|end| end > self.size) {
            return false;
        }
        // SAFETY: the bytes from `offset` up to the end of the value are
        // inside the place, which is valid for their write, as whoever made
        // it said. An unaligned write needs no alignment.
        unsafe { self.to.add(offset).cast::<T>().write_unaligned(value) };
        true
    }

    /// Stores `source` as copy_struct_to_user() fills a struct of its
    /// caller: each field that fits into the place is written, and its bit
    /// of the mask is set where `source` has it set. Everything else in
    /// the place is cleared: what lies between the fields, the fields that
    /// don't fit, and the bytes after the last one.
    fn store(mut self, source: uapi16_source_t) {
        use uapi16_source_has_t as Has;
        // SAFETY: the place is valid for the write of its size, as whoever
        // made it said.
        unsafe { ptr::write_bytes(self.to, 0, self.size) };
        // Writes the fields of `source` that fit, and says whether all of
        // them did.
        macro_rules! put {
            ($($field:ident),+) => {
                [$(self.put(mem::offset_of!(uapi16_source_t, $field), source.$field)),+]
                    .into_iter()
                    .all(|fits| fits)
            };
        }
        put!(index, kind, flags, refused, offset, stored_offset, cut_offset);
        // The fields of each bit of the mask, which it gets where they fit.
        let fits = [
            (put!(file), Has::UAPI16_SOURCE_HAS_FILE),
            (put!(url, n_http_headers), Has::UAPI16_SOURCE_HAS_URL),
            (put!(literal, literal_size), Has::UAPI16_SOURCE_HAS_LITERAL),
            (put!(encoding), Has::UAPI16_SOURCE_HAS_ENCODING),
            (put!(encoded_size), Has::UAPI16_SOURCE_HAS_ENCODED_SIZE),
            (put!(encoded_sha256), Has::UAPI16_SOURCE_HAS_ENCODED_SHA256),
            (put!(original_size), Has::UAPI16_SOURCE_HAS_ORIGINAL_SIZE),
            (put!(original_sha256), Has::UAPI16_SOURCE_HAS_ORIGINAL_SHA256),
            (put!(stored_size), Has::UAPI16_SOURCE_HAS_STORED_SIZE),
            (put!(stored_sha256), Has::UAPI16_SOURCE_HAS_STORED_SHA256),
            (put!(decoded_size), Has::UAPI16_SOURCE_HAS_DECODED_SIZE),
            (put!(decoded_sha256), Has::UAPI16_SOURCE_HAS_DECODED_SHA256),
            (put!(data_size), Has::UAPI16_SOURCE_HAS_DATA_SIZE),
            (put!(data_sha256), Has::UAPI16_SOURCE_HAS_DATA_SHA256),
        ];
        let fitting = fits.into_iter().filter(|&(fit, _)| fit);
        let mask = fitting.fold(0, |mask, (_, bit)| mask | (source.mask & bit as u64));
        self.put(mem::offset_of!(uapi16_source_t, mask), mask);
    }
}

// A struct that a call fills with the size its caller passes along,
// uapi16_source_t, ends at its last field on every ABI, with no padding
// after it. So the bytes past the struct of the library are those past its
// last field. Where each field is never changes: these are the numbers of
// x86-64 and of i386, which CI builds for, and tests/layout.h holds C to
// them.
const _: () = assert!(size_of::<uapi16_source_t>() == SourcePlace::SIZE_VER0);

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const _: () = {
    // The number of x86-64, or of i386.
    const fn at(x86_64: usize, i386: usize) -> usize {
        if cfg!(target_arch = "x86_64") {
            x86_64
        } else {
            i386
        }
    }
    macro_rules! layout {
        ($struct:ty, $size:expr, $($field:ident: $offset:expr),+ $(,)?) => {
            assert!(size_of::<$struct>() == $size);
            $(assert!(mem::offset_of!($struct, $field) == $offset);)+
        };
    }
    layout!(
        uapi16_source_t,
        at(312, 284),
        mask: 0,
        index: 8,
        kind: at(16, 12),
        flags: at(24, 20),
        refused: at(32, 28),
        file: at(40, 36),
        url: at(48, 40),
        n_http_headers: at(56, 44),
        literal: at(64, 48),
        literal_size: at(72, 52),
        encoding: at(80, 56),
        encoded_size: at(88, 60),
        encoded_sha256: at(96, 68),
        original_size: at(128, 100),
        original_sha256: at(136, 108),
        offset: at(168, 140),
        stored_offset: at(176, 148),
        stored_size: at(184, 156),
        stored_sha256: at(192, 164),
        decoded_size: at(224, 196),
        decoded_sha256: at(232, 204),
        cut_offset: at(264, 236),
        data_size: at(272, 244),
        data_sha256: at(280, 252),
    );
};

impl InodeType {
    /// Every type, with the bits `st_mode` has for it.
    const ST_MODES: [(InodeType, u32); 7] = [
        (InodeType::Regular, libc::S_IFREG),
        (InodeType::Directory, libc::S_IFDIR),
        (InodeType::Symlink, libc::S_IFLNK),
        (InodeType::Fifo, libc::S_IFIFO),
        (InodeType::CharDevice, libc::S_IFCHR),
        (InodeType::BlockDevice, libc::S_IFBLK),
        (InodeType::Socket, libc::S_IFSOCK),
    ];

    /// The type the bits of the file type in `st_mode` are, if they are
    /// one.
    fn from_st_mode(st_mode: u32) -> Option<InodeType> {
        let bits = st_mode & libc::S_IFMT;
        let mut all = InodeType::ST_MODES.into_iter();
        all.find(|(_, known)| *known == bits).map(|(inode_type, _)| inode_type)
    }

    /// The bits `st_mode` has for the type.
    fn st_mode(self) -> u32 {
        let mut all = InodeType::ST_MODES.into_iter();
        all.find(|(inode_type, _)| *inode_type == self)
            .map_or(0, |(_, bits)| bits)
    }
}

/// How a manifest writer writes a manifest: the features it records and
/// whether a new file is synced. Made by uapi16_manifest_options_new(),
/// which gives the default features and does not sync, and freed by
/// uapi16_manifest_options_free().
#[derive(Debug)]
struct uapi16_manifest_options {
    options: ManifestOptions,
    process: Process,
}

impl Object for uapi16_manifest_options {}

impl uapi16_manifest_options {
    /// New options, of this process.
    fn new() -> uapi16_manifest_options {
        uapi16_manifest_options {
            options: ManifestOptions::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_manifest_options_set_features() does, for the features
    /// of its list.
    fn set_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.options.features(features);
        Ok(())
    }

    /// What uapi16_manifest_options_add_feature() does with the feature
    /// with the number `feature`.
    fn add_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::added(feature)?;
        self.process.check()?;
        self.options.features(self.options.features | feature);
        Ok(())
    }

    /// What uapi16_manifest_options_remove_feature() does with the feature
    /// with the number `feature`. One that this library doesn't have is
    /// off anyway.
    fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::removed(feature)?;
        self.process.check()?;
        let kept = self.options.features.without(feature.unwrap_or(Features::NONE));
        self.options.features(kept);
        Ok(())
    }

    /// What uapi16_manifest_options_set_sync() does.
    fn set_sync(&mut self, sync: bool) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.options.sync(sync);
        Ok(())
    }

    /// The name of a new file as a caller passes it in `name`: a path,
    /// which is taken as the bytes it is, as Rust takes a `Path`, and not
    /// as UTF-8, as the other strings that go in are. A name that names no
    /// file below a directory is refused here, as an argument that is not
    /// valid, before anything is looked up.
    fn file_name(name: Text<'_>) -> Result<&Path, uapi16_error> {
        let name = Path::new(OsStr::from_bytes(name.get()?.to_bytes()));
        if NewFile::split(name).is_none() {
            return Err(uapi16_error::misuse());
        }
        Ok(name)
    }

    /// What uapi16_manifest_writer_create_at() does. The writer has `dir`
    /// on loan: a file whose name has one component and what else the
    /// writer keeps in the directory of the file use `dir` itself.
    ///
    /// # Safety
    ///
    /// `dir` stays open until the writer this returns is dropped.
    unsafe fn create_at(&self, dir: Descriptor<'_>, name: Text<'_>) -> Result<uapi16_manifest_writer, uapi16_error> {
        let name = uapi16_manifest_options::file_name(name)?;
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let dir = unsafe { dir.lend::<Arc<OwnedFd>>() }?;
        self.process.check()?;
        let created = self.options.create_at_lent(&dir, name);
        let writer = created.map_err(|e| uapi16_error::from(e).of_new_file())?;
        Ok(uapi16_manifest_writer::new(writer.map_out(Output::NewFile), Some(dir)))
    }

    /// What uapi16_manifest_writer_open() does. The writer has `fd` on
    /// loan, and writes the manifest to it.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    unsafe fn open(&self, fd: Descriptor<'_>) -> Result<uapi16_manifest_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        self.process.check()?;
        let writer = self.options.open(Output::Descriptor(out))?;
        Ok(uapi16_manifest_writer::new(writer, None))
    }
}

/// What a writer or a computation works with until a finish takes it, and
/// what that finish came to after that.
#[derive(Debug)]
enum Finishing<W, T> {
    /// What it works with, while it is not finished.
    Open(W),
    /// What the finish came to, which a finish that comes again returns.
    Finished(Result<T, uapi16_error>),
    /// Neither: a write that failed ended a writer of records before a
    /// finish.
    Ended,
}

impl<W, T> Finishing<W, T> {
    /// What it works with, unless it is finished: one that is takes nothing
    /// more.
    fn working(&mut self) -> Result<&mut W, uapi16_error> {
        match self {
            Finishing::Open(work) => Ok(work),
            Finishing::Finished(_) | Finishing::Ended => Err(uapi16_error::ended()),
        }
    }

    /// What it works with, taken out for a call that consumes it, unless it
    /// is finished. It is ended until that call puts back what came of it,
    /// and stays ended where the call failed.
    fn take(&mut self) -> Result<W, uapi16_error> {
        match mem::replace(self, Finishing::Ended) {
            Finishing::Open(work) => Ok(work),
            other => {
                *self = other;
                Err(uapi16_error::ended())
            }
        }
    }
}

impl<W, T: Clone> Finishing<W, T> {
    /// What `finish` comes to with what it works with the first time, and
    /// the same again for every finish after that.
    fn finish(&mut self, finish: impl FnOnce(W) -> Result<T, uapi16_error>) -> Result<T, uapi16_error> {
        let finished = match mem::replace(self, Finishing::Ended) {
            Finishing::Open(work) => finish(work),
            Finishing::Finished(finished) => finished,
            Finishing::Ended => return Err(uapi16_error::ended()),
        };
        *self = Finishing::Finished(finished.clone());
        finished
    }
}

/// Takes the files a manifest lists, and writes the manifest once it has
/// them all. Made by uapi16_manifest_writer_create_at() and
/// uapi16_manifest_writer_open(), and freed by
/// uapi16_manifest_writer_free().
///
/// The calls come in an order: the adds, of which the walk of
/// uapi16_manifest_writer_add_tree() comes once, then
/// uapi16_manifest_writer_finish_signed_part() where the manifest is signed,
/// and uapi16_manifest_writer_add_signature() any number of times, then
/// uapi16_manifest_writer_finish(). A call out of that order fails with
/// -EINVAL, and changes nothing.
///
/// The manifest lists its file objects in the code point order, and
/// declares it, whatever order the adds came in. Two equal file objects
/// under one name are listed once. A directory added twice is listed with
/// what the first add said of it. Two other files under one name, also a
/// directory and a file that is none, are UAPI16_ERROR_DUPLICATE, from
/// uapi16_manifest_writer_finish().
///
/// An add that fails leaves the writer as it was, as if the add had not
/// been.
struct uapi16_manifest_writer {
    /// The writer, until uapi16_manifest_writer_finish() takes it, and
    /// what that came to after that. A walk that failed ends it, and
    /// uapi16_manifest_writer_finish_signed_part() that failed finishes it
    /// with its error.
    writer: Finishing<WriterStage, ManifestReport>,
    /// The directory the caller lent to uapi16_manifest_writer_create_at(),
    /// in which the new file gets its name. The writer shares it, and is
    /// dropped before it: it comes first.
    directory: Option<Lent<Arc<OwnedFd>>>,
    /// What uapi16_manifest_writer_finish_signed_part() came to, once it was
    /// called, which a call that comes again returns.
    signed_part: Option<Result<ManifestReport, uapi16_error>>,
    process: Process,
}

/// What a writer of a manifest of the C API writes to.
#[derive(Debug)]
enum Output {
    /// The new file of uapi16_manifest_writer_create_at(), which gets its
    /// name when the writer finishes.
    NewFile(File),
    /// The descriptor the caller lent to uapi16_manifest_writer_open().
    Descriptor(Lent<File>),
}

impl Output {
    /// The file the manifest goes to. A `&File` writes as a `File` does.
    fn file(&self) -> &File {
        match self {
            Output::NewFile(file) => file,
            Output::Descriptor(file) => file,
        }
    }
}

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.file().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file().flush()
    }
}

/// A writer of a manifest of the C API, at the stage its calls brought it
/// to. The Rust API has the order of the calls in its types, and the C
/// API checks it here.
enum WriterStage {
    /// It takes adds and one walk.
    Adding(ManifestWriter<Output>),
    /// It took the walk, see uapi16_manifest_writer_add_tree(), and takes
    /// adds.
    Walked(ManifestWriter<Output, WithTree>),
    /// Its signed part is written, see
    /// uapi16_manifest_writer_finish_signed_part(), and it takes signature
    /// objects.
    Signed(SignedManifestWriter<Output>),
}

impl WriterStage {
    /// [`ManifestWriter::add_object`], which comes before the signed part.
    fn add_object(&mut self, object: &FileObject) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Adding(writer) => Ok(writer.add_object(object)?),
            WriterStage::Walked(writer) => Ok(writer.add_object(object)?),
            WriterStage::Signed(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::add_root`], which comes before the signed part.
    /// The root that is refused is the one of the error.
    fn add_root(&mut self, root: &RootObject) -> Result<(), uapi16_error> {
        let added = match self {
            WriterStage::Adding(writer) => writer.add_root(root),
            WriterStage::Walked(writer) => writer.add_root(root),
            WriterStage::Signed(_) => return Err(uapi16_error::misuse()),
        };
        added.map_err(|e| uapi16_error::from(e).of_root())
    }

    /// [`ManifestWriter::finish_signed_part`] with `callback`: the
    /// writer of [`WriterStage::Signed`] and its report.
    fn finish_signed_part(
        self,
        callback: &mut SignedPartFn,
    ) -> Result<(SignedManifestWriter<Output>, ManifestReport), Error> {
        match self {
            WriterStage::Adding(writer) => writer.finish_signed_part(callback),
            WriterStage::Walked(writer) => writer.finish_signed_part(callback),
            WriterStage::Signed(_) => unreachable!("a writer finishes its signed part once"),
        }
    }

    /// [`SignedManifestWriter::add_signature`], which comes once the
    /// signed part is written.
    fn add_signature(&mut self, signature: &SignatureObject) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Signed(writer) => Ok(writer.add_signature(signature)?),
            WriterStage::Adding(_) | WriterStage::Walked(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::finish`], or [`SignedManifestWriter::finish`]
    /// where the signed part is written. Returns the report. What the
    /// manifest was written to is done with here: the new file is closed,
    /// and the descriptor of the caller is left open.
    fn finish(self) -> Result<ManifestReport, Error> {
        let finished = match self {
            WriterStage::Adding(writer) => writer.finish(),
            WriterStage::Walked(writer) => writer.finish(),
            WriterStage::Signed(writer) => writer.finish(),
        };
        Ok(finished?.1)
    }

    /// [`ManifestWriter::abandon`] and [`SignedManifestWriter::abandon`].
    fn abandon(self) {
        match self {
            WriterStage::Adding(writer) => writer.abandon(),
            WriterStage::Walked(writer) => writer.abandon(),
            WriterStage::Signed(writer) => writer.abandon(),
        }
    }
}

impl Object for uapi16_manifest_writer {}

impl uapi16_manifest_writer {
    /// The writer of this process for `writer`, which writes to a new file
    /// in the directory `directory` that the caller lent, or to the
    /// descriptor of the caller where that is None.
    fn new(writer: ManifestWriter<Output>, directory: Option<Lent<Arc<OwnedFd>>>) -> uapi16_manifest_writer {
        uapi16_manifest_writer {
            writer: Finishing::Open(WriterStage::Adding(writer)),
            directory,
            signed_part: None,
            process: Process::current(),
        }
    }

    /// The writer, unless it is finished: one that is takes nothing more.
    fn writer(&mut self) -> Result<&mut WriterStage, uapi16_error> {
        self.writer.working()
    }

    /// What uapi16_manifest_writer_add_object() does. A call that is not
    /// valid fails for that in another process and on a writer that is
    /// finished as well.
    fn add_object(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        if object.is_root() {
            writer.add_root(&object.to_root()?)
        } else {
            writer.add_object(object.as_file(None)?)
        }
    }

    /// What uapi16_manifest_writer_add_tree() does. A writer that took a
    /// walk or wrote its signed part takes none. A `top` that no walk can
    /// start at, such as one that is not a directory, fails before the
    /// walk, and the writer comes back as it was. A walk that fails ends
    /// the writer. A flag of a later library comes after a descriptor that
    /// is none, which no library takes.
    fn add_tree(&mut self, top: Descriptor<'_>, flags: uapi16_add_flags_t) -> Result<(), uapi16_error> {
        let top = top.borrow()?;
        let flags = AddFlags::from_bits(flags)?;
        self.process.check()?;
        let writer = match self.writer.take()? {
            WriterStage::Adding(writer) => writer,
            stage => {
                self.writer = Finishing::Open(stage);
                return Err(uapi16_error::misuse());
            }
        };
        match writer.add_tree(top, flags) {
            Ok(walked) => {
                self.writer = Finishing::Open(WriterStage::Walked(walked));
                Ok(())
            }
            Err(e) => {
                let (error, writer) = e.into_parts();
                if let Some(writer) = writer {
                    self.writer = Finishing::Open(WriterStage::Adding(writer));
                }
                Err(error.into())
            }
        }
    }

    /// What uapi16_manifest_writer_finish_signed_part() does, with
    /// `callback`. One that comes again returns what the first one came
    /// to. One that fails finishes the writer with its error.
    fn finish_signed_part(&mut self, mut callback: SignedPartFn) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        if let Some(ended) = &self.signed_part {
            return Ok(uapi16_manifest_report { report: ended.clone()? });
        }
        match self.writer.take()?.finish_signed_part(&mut callback) {
            Ok((writer, report)) => {
                self.writer = Finishing::Open(WriterStage::Signed(writer));
                self.signed_part = Some(Ok(report));
                Ok(uapi16_manifest_report { report })
            }
            Err(e) => {
                let e = uapi16_error::from(e);
                self.writer = Finishing::Finished(Err(e.clone()));
                self.signed_part = Some(Err(e.clone()));
                Err(e)
            }
        }
    }

    /// What uapi16_manifest_writer_add_signature() does.
    fn add_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        self.writer()?.add_signature(&signature.signature)
    }

    /// What uapi16_manifest_writer_finish() does. The writer is finished
    /// after that, also where it failed, and a finish that comes again
    /// returns what the first one came to, as does one after
    /// uapi16_manifest_writer_finish_signed_part() that failed. Where the
    /// manifest goes to a new file, EEXIST says that its name is taken.
    fn finish(&mut self) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        let new_file = self.directory.is_some();
        let report = self.writer.finish(|writer| {
            writer.finish().map_err(|e| {
                let e = uapi16_error::from(e);
                if new_file {
                    e.of_new_file()
                } else {
                    e
                }
            })
        })?;
        Ok(uapi16_manifest_report { report })
    }
}

impl Drop for uapi16_manifest_writer {
    /// A writer that is freed in the process that made it is dropped as
    /// any writer. In another one, the child of a fork(), nothing of it is
    /// removed: a file that has a name until it is complete is the
    /// parent's, which has the writer still.
    fn drop(&mut self) {
        let Finishing::Open(writer) = mem::replace(&mut self.writer, Finishing::Ended) else {
            return;
        };
        if !self.process.is(Process::current()) {
            writer.abandon();
        }
    }
}

/// What a manifest lists, counted per file object: a file with three names
/// counts three times. Made by uapi16_manifest_writer_finish_signed_part() and
/// uapi16_manifest_writer_finish(), and freed by
/// uapi16_manifest_report_free().
#[derive(Debug)]
struct uapi16_manifest_report {
    report: ManifestReport,
}

impl Object for uapi16_manifest_report {}

/// Why a call failed. A call that fails stores one where its `reterr_error`
/// points to, unless `reterr_error` is NULL, and uapi16_error_free() frees it.
/// `reterr_error` has to point to NULL: a call that finds anything else there,
/// such as an error that was not freed, fails with -EINVAL before it does
/// anything, and leaves what is there as it is.
#[derive(Clone, Debug)]
struct uapi16_error {
    kind: uapi16_error_kind_t,
    /// The errno, a positive number.
    errno: c_int,
    path: Option<CString>,
    hardlink_path: Option<CString>,
    /// The one feature it is about.
    feature: Option<uapi16_feature_t>,
    raw_name: Option<Box<[u8]>>,
    name_problem: Option<uapi16_name_problem_t>,
    /// The field it is about.
    field: Option<Field>,
    /// The record it is about, counting from 0.
    record_number: Option<u64>,
    /// The rule of the specification that is broken.
    problem: Option<ManifestProblem>,
    /// What the error says, see [`uapi16_error_message`].
    message: Cow<'static, CStr>,
}

impl Object for uapi16_error {}

// What the description of the C API leaves open about errors. These are
// the answers until it says.
impl uapi16_error {
    /// The errno of an I/O error that no system call gave one: a link of
    /// procfs that leads to another file than the one it is for, a scratch
    /// file that was changed, and a file of no type a manifest has.
    const WITHOUT_ERRNO: c_int = libc::EIO;
    /// The errno of a descriptor that is negative.
    const NO_DESCRIPTOR: c_int = libc::EBADF;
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
    fn invalid_argument(errno: c_int, message: &'static CStr) -> uapi16_error {
        uapi16_error::new(uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, errno, message)
    }

    /// The error of a call with an object, a string or a `ret_` argument that
    /// is NULL, or with a flag, a bit or a number that is never valid there.
    fn misuse() -> uapi16_error {
        uapi16_error::invalid_argument(
            libc::EINVAL,
            c"the call is not valid: an object, a string or a place for a result is NULL, or a flag, a bit, a number or a size is none the call takes",
        )
    }

    /// The error of a call with a value that this library doesn't know and
    /// a later one may: a feature, an order, a state of validity, a flag or
    /// a bit of flags that a later header names. A call is checked for it
    /// after what fails with EINVAL and EBADF, so it fails with it only
    /// where everything else the call is given is valid, and before its
    /// process.
    fn unknown() -> uapi16_error {
        uapi16_error::invalid_argument(
            libc::EOPNOTSUPP,
            c"the call has a feature, an order, a validity state, a flag or a bit that this library does not know, and a later one may",
        )
    }

    /// The error of a getter of what its object does not have. Such a
    /// getter takes no `reterr_error`, so only its errno gets to a caller.
    fn absent() -> uapi16_error {
        uapi16_error::invalid_argument(uapi16_error::NO_DATA, c"the object does not have what was asked for")
    }

    /// The error of a call on an object that takes nothing more: a writer
    /// or a computation that is finished, and a reader or a writer that
    /// failed.
    fn ended() -> uapi16_error {
        let (kind, errno) = uapi16_error::ENDED;
        uapi16_error::new(
            kind,
            errno,
            c"the object takes nothing more: it is finished, or a read, a write, a walk or its callback failed",
        )
    }

    /// The error of a call with a name that is not the name of a file
    /// object, for `problem`.
    fn bad_name(problem: NameProblem) -> uapi16_error {
        let message = format!("not the name of a file object: {}", problem);
        uapi16_error {
            name_problem: uapi16_name_problem_t::of(problem),
            message: Cow::Owned(CString::new(message).unwrap_or_default()),
            ..uapi16_error::misuse()
        }
    }

    /// The same error as that of a call that makes a new file or gives it
    /// its name. There, EEXIST of a system call says that the name is
    /// taken.
    fn of_new_file(mut self) -> uapi16_error {
        if self.kind == uapi16_error_kind_t::UAPI16_ERROR_IO && self.errno == libc::EEXIST {
            self.kind = uapi16_error_kind_t::UAPI16_ERROR_EXISTS;
        }
        self
    }

    /// The same error, about the file `name` where it names none. The root
    /// is the empty string in C, where Rust names no file.
    fn named(mut self, name: &Name) -> uapi16_error {
        if self.path.is_none() {
            self.path = CString::new(name.as_str()).ok();
        }
        self
    }

    /// The same error as that of a writer of records that refused the
    /// record with the number `record_number`: the number the record would
    /// have had. An error that names a record keeps it.
    fn in_record(mut self, record_number: u64) -> uapi16_error {
        self.record_number.get_or_insert(record_number);
        self
    }

    /// The same error as that of a call that was given the root. Where a
    /// rule of the specification refuses the root, the error is about the
    /// root.
    fn of_root(self) -> uapi16_error {
        if self.problem.is_some() {
            self.named(Name::ROOT)
        } else {
            self
        }
    }

    /// The same error as that of a reader that read the record of the
    /// root. An error about a field of that record is about the root. One
    /// about the record as a whole, such as text that is no JSON, is about
    /// no file.
    fn of_root_record(self) -> uapi16_error {
        if self.field.is_some() {
            self.named(Name::ROOT)
        } else {
            self
        }
    }

    /// The kind and the errno C has for the error `error` of the builder.
    fn kind_of(error: &Error) -> (uapi16_error_kind_t, c_int) {
        match error.kind() {
            ErrorKind::Io => uapi16_error::io_kind_of(error),
            ErrorKind::InvalidArgument => (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL),
            ErrorKind::Callback => (
                uapi16_error_kind_t::UAPI16_ERROR_CALLBACK,
                uapi16_error::io_kind_of(error).1,
            ),
            ErrorKind::Tree(problem) => match problem {
                TreeProblem::Duplicate => (uapi16_error_kind_t::UAPI16_ERROR_DUPLICATE, libc::EEXIST),
                TreeProblem::Changed => (uapi16_error_kind_t::UAPI16_ERROR_CHANGED, libc::ESTALE),
                TreeProblem::HardlinkMismatch => (uapi16_error_kind_t::UAPI16_ERROR_HARDLINK_MISMATCH, libc::ESTALE),
                TreeProblem::UnwritableName => {
                    let errno = match error.name_problem() {
                        Some(NameProblem::NotUtf8) => libc::EILSEQ,
                        Some(NameProblem::TooLong) => libc::ENAMETOOLONG,
                        _ => libc::EINVAL,
                    };
                    (uapi16_error_kind_t::UAPI16_ERROR_UNWRITABLE_NAME, errno)
                }
                TreeProblem::NotDirectory => (uapi16_error_kind_t::UAPI16_ERROR_NOT_DIRECTORY, libc::ENOTDIR),
                TreeProblem::FeatureUnavailable => {
                    (uapi16_error_kind_t::UAPI16_ERROR_FEATURE_UNAVAILABLE, libc::EOPNOTSUPP)
                }
                TreeProblem::FeatureNotForTrees => (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL),
                TreeProblem::Loop => (uapi16_error_kind_t::UAPI16_ERROR_LOOP, libc::ELOOP),
                TreeProblem::MissingParent => (uapi16_error_kind_t::UAPI16_ERROR_MISSING_PARENT, libc::ENOENT),
            },
            ErrorKind::Manifest(ManifestProblem::RecordTooLarge) => {
                (uapi16_error_kind_t::UAPI16_ERROR_TOO_LARGE, libc::E2BIG)
            }
            ErrorKind::Manifest(_) => (uapi16_error_kind_t::UAPI16_ERROR_MANIFEST, libc::EBADMSG),
            ErrorKind::NotValid(problem) => match problem {
                ValidityProblem::Revoked => (uapi16_error_kind_t::UAPI16_ERROR_REVOKED, libc::EKEYREVOKED),
                ValidityProblem::NotYetValid => (uapi16_error_kind_t::UAPI16_ERROR_NOT_YET_VALID, libc::EKEYEXPIRED),
                ValidityProblem::Expired => (uapi16_error_kind_t::UAPI16_ERROR_EXPIRED, libc::EKEYEXPIRED),
            },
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
            feature: error.feature().and_then(uapi16_feature_t::of),
            raw_name: error.raw_name().map(|name| name.as_bytes().into()),
            name_problem: error.name_problem().and_then(uapi16_name_problem_t::of),
            field: error.field(),
            record_number: error.record_number(),
            problem: match error.kind() {
                ErrorKind::Manifest(problem) => Some(problem),
                _ => None,
            },
        }
    }
}

/// How a flag of a `T` is read: whether it is set, cleared or not stated.
/// cbindgen:no-export
type FlagGetter<T> = fn(&T) -> Option<bool>;
/// How a flag of a `T` is stated as set or cleared, or taken away.
/// cbindgen:no-export
type FlagSetter<T> = fn(&mut T, Option<bool>);

/// The strings of a file object as C takes them: each ends in a NUL. Rust
/// keeps none of them that way, so a copy of a string is made when a caller
/// first asks for it, and stays until the object is given another one
/// there.
#[derive(Debug, Default)]
struct Texts {
    name: OnceBox<CString>,
    user_name: OnceBox<Option<CString>>,
    group_name: OnceBox<Option<CString>>,
    fs_label: OnceBox<Option<CString>>,
    gpt_label: OnceBox<Option<CString>>,
    /// The names of the extended attributes, in their order.
    xattr_names: OnceBox<Box<[CString]>>,
    /// The strings of the sources, each at its number, made for all of
    /// them when a caller first asks for one. They go when the contents
    /// objects or the name of the object change. A change of the type
    /// changes none of them, see [`uapi16_file_object::source_texts`].
    sources: OnceBox<Box<[SourceTexts]>>,
}

/// The strings of a source as C takes them, see [`Texts`].
#[derive(Debug, Default)]
struct SourceTexts {
    /// The path of its file, of a source of a file. A contents object that
    /// names no place, and the source that a regular file without any has,
    /// have the object's own name, but for the root, whose name is no file.
    file: Option<CString>,
    /// Its URL, of a source at one.
    url: Option<CString>,
    /// The encoding the data is stored in.
    encoding: Option<CString>,
    /// The names and the values of the header fields of a URL, in their
    /// order. A value is overwritten with zeroes when it goes, as the one
    /// of the contents object is.
    http_headers: Box<[(CString, WipedCString)]>,
}

impl Texts {
    /// The string `text` as a getter stores it, which `slot` keeps:
    /// -ENODATA where there is none, and for one with a NUL, which C can't
    /// take.
    fn stored(slot: &OnceBox<Option<CString>>, text: Option<&str>) -> Result<*const c_char, uapi16_error> {
        let kept = slot.get_or_init(|| text.and_then(|text| CString::new(text).ok()));
        kept.as_deref().map(CStr::as_ptr).ok_or_else(uapi16_error::absent)
    }
}

/// A file object: what a manifest says about one file, or about the root
/// directory of the tree it describes. Made by uapi16_file_object_new() and
/// by uapi16_reader_next(), handed out by uapi16_reader_root(), and freed by
/// uapi16_file_object_free().
///
/// The root is the object with the empty name. It is a directory. Besides
/// its attributes it has what the manifest records and the order it lists
/// its file objects in, the label, the UUID and the FAT serial number of
/// the file system, and the UUID of the disk of a GPT partition table. It
/// has no size, no hash, no target, no device numbers, no token, no DOS
/// attributes and no `gpt` fields of a partition.
///
/// A setter stores what it is given and checks the call alone. A writer
/// checks the object when it gets it. A getter of a field that the object
/// does not have fails with -ENODATA and stores nothing. What a reader
/// filled in reads like any other value: a size and a hash that follow from
/// other fields, and a flag that is cleared, a file that is not read-only,
/// extended attributes there are none of, the flags of the partition of a
/// regular file, which are 0 and false, and the empty label of a file
/// system that has none, where the features of the manifest say so. A
/// writer leaves these out again. A value that a reader filled in and that
/// a caller hands back to a setter counts as stated from then on, as any
/// value a caller sets.
///
/// The object keeps a copy of every string and of all bytes it is given,
/// and takes the contents objects it is given.
#[derive(Debug)]
struct uapi16_file_object {
    /// What the object says of the file. The root is here as well, under
    /// the empty name and as a directory: a setter stores what it is given,
    /// and a writer refuses a root that has what only another file object
    /// has.
    file: FileObject,
    /// What only the root says: the identity of its file system. A writer
    /// refuses any other object that has one.
    file_system: FileSystemIdentity,
    /// `gptDiskUuid`, which only the root says. A writer refuses any other
    /// object that has it, and a manifest writer the root as well.
    gpt_disk_uuid: Option<Uuid>,
    /// `features` and `order`, which only the root says. A root that lists
    /// no features records the default ones, and any other object none, so
    /// neither lists exactly those. A writer refuses any other object that
    /// has either.
    features: Option<Features>,
    order: Option<Order>,
    texts: Texts,
    process: Process,
}

impl Object for uapi16_file_object {}

impl uapi16_file_object {
    /// The Linux inode flags a manifest has: the bit FS_IOC_GETFLAGS has
    /// for each, how it is read and how it is set.
    const INODE_FLAGS: [(IFlags, FlagGetter<InodeAttributes>, FlagSetter<InodeAttributes>); 5] = [
        (
            IFlags::APPEND,
            InodeAttributes::flag_append_only,
            InodeAttributes::set_flag_append_only,
        ),
        (
            IFlags::IMMUTABLE,
            InodeAttributes::flag_immutable,
            InodeAttributes::set_flag_immutable,
        ),
        (
            IFlags::NOATIME,
            InodeAttributes::flag_no_atime,
            InodeAttributes::set_flag_no_atime,
        ),
        (
            IFlags::NOCOW,
            InodeAttributes::flag_no_cow,
            InodeAttributes::set_flag_no_cow,
        ),
        (
            IFlags::NODUMP,
            InodeAttributes::flag_no_dump,
            InodeAttributes::set_flag_no_dump,
        ),
    ];
    /// The DOS attributes a manifest has a field for: the bit a directory
    /// entry of FAT has for each, how it is read and how it is set.
    const DOS_ATTRIBUTES: [(u32, FlagGetter<FileObject>, FlagSetter<FileObject>); 3] = [
        (
            DosAttributes::HIDDEN,
            FileObject::flag_hidden,
            FileObject::set_flag_hidden,
        ),
        (
            DosAttributes::SYSTEM,
            FileObject::flag_system,
            FileObject::set_flag_system,
        ),
        (
            DosAttributes::ARCHIVE,
            FileObject::flag_archive,
            FileObject::set_flag_archive,
        ),
    ];
    /// The flags of a partition that have a field of their own: the bit
    /// gptFlags has for each, how it is read and how it is set.
    const GPT_FLAGS: [(uapi16_gpt_flag_t, FlagGetter<GptPartition>, FlagSetter<GptPartition>); 2] = [
        (
            uapi16_gpt_flag_t::UAPI16_GPT_FLAG_NO_AUTO,
            GptPartition::flag_no_auto,
            GptPartition::set_flag_no_auto,
        ),
        (
            uapi16_gpt_flag_t::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM,
            GptPartition::flag_grow_file_system,
            GptPartition::set_flag_grow_file_system,
        ),
    ];

    /// The object of this process for the file object `object`, which says
    /// nothing of what only the root says.
    fn of_file(object: FileObject) -> uapi16_file_object {
        uapi16_file_object {
            file: object,
            file_system: FileSystemIdentity::default(),
            gpt_disk_uuid: None,
            features: None,
            order: None,
            texts: Texts::default(),
            process: Process::current(),
        }
    }

    /// What uapi16_file_object_new() does. A new root is that of a new root
    /// file object, which declares the code point order.
    fn new(name: Text<'_>) -> Result<uapi16_file_object, uapi16_error> {
        let name = Name::from_text(name)?;
        if name.is_root() {
            return Ok(uapi16_file_object::of_root(&RootObject::default()));
        }
        Ok(uapi16_file_object::of_file(FileObject::new(name.to_owned())))
    }

    /// The object of this process for the root file object `root`, such as
    /// one that a reader read, with all it says. A root that records the
    /// default features lists none, as a writer writes it.
    fn of_root(root: &RootObject) -> uapi16_file_object {
        let mut object = FileObject::new(Name::ROOT.to_owned());
        object.set_inode_type(InodeType::Directory);
        *object.inode_mut() = root.inode().clone();
        object.set_validity_window(root.validity_window());
        let features = root.features();
        uapi16_file_object {
            file_system: root.file_system().clone(),
            gpt_disk_uuid: root.gpt_disk_uuid(),
            features: (features != Features::DEFAULT).then_some(features),
            order: root.order(),
            ..uapi16_file_object::of_file(object)
        }
    }

    /// Whether the object is the root: the one with the empty name.
    fn is_root(&self) -> bool {
        self.file.name().is_root()
    }

    /// The root file object of what the object says, whatever its name is.
    /// Its order is that of the object, also where that is none, and not
    /// the one a new root file object declares.
    fn unchecked_root(&self) -> RootObject {
        let mut root = RootObject::default();
        *root.inode_mut() = self.file.inode().clone();
        *root.file_system_mut() = self.file_system.clone();
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        root.set_features(self.features.unwrap_or(Features::DEFAULT));
        root.set_order(self.order);
        root.set_validity_window(self.file.validity_window());
        root
    }

    /// The error of a writer that is given an object with the field
    /// `field`, which a manifest can't hold on it, as the record with the
    /// number `record_number`, or as one that is in no record yet for None. It
    /// says what a reader says of such a record, which `rule` ends, and names
    /// the record and the object as the errors of a writer of Rust do.
    fn not_permitted(&self, field: Field, record_number: Option<u64>, rule: &str) -> uapi16_error {
        let subject = if self.is_root() {
            Subject::root()
        } else {
            Subject::new(&self.file, record_number)
        };
        let message = format!("{}: '{}' {}", subject, field, rule);
        let error = Error::manifest(ManifestProblem::FieldNotPermitted, message)
            .at(field)
            .named(self.file.name().as_str());
        let error = uapi16_error::from(error);
        match record_number {
            Some(record_number) => error.in_record(record_number),
            None => error,
        }
    }

    /// The object as the root file object a writer takes. The root has no
    /// size, no hash, no contents, no token, no device numbers, no DOS
    /// attributes and no fields of a partition, so an object that states
    /// one of them is refused, as a reader refuses a root with such a
    /// field. An object with another name is no root. The error names the
    /// root as a reader does, and no record: a writer of records puts in
    /// the one of the root.
    fn to_root(&self) -> Result<RootObject, uapi16_error> {
        if !self.is_root() {
            return Err(uapi16_error::misuse());
        }
        let object = &self.file;
        let stated = |field, has: bool| has && !object.filled_in().contains(field);
        let only_files_have = [
            (Field::Size, stated(Field::Size, object.size().is_some())),
            (Field::Sha256, stated(Field::Sha256, object.sha256().is_some())),
            (Field::Contents, !object.contents().is_empty()),
            (Field::InodeToken, object.inode_token().is_some()),
            (Field::Major, object.major().is_some()),
            (Field::Minor, object.minor().is_some()),
            (Field::FlagArchive, object.flag_archive().is_some()),
            (Field::FlagHidden, object.flag_hidden().is_some()),
            (Field::FlagSystem, object.flag_system().is_some()),
        ];
        let mut fields = only_files_have.into_iter();
        let field = fields.find_map(|(field, has)| has.then_some(field));
        match field.or_else(|| object.gpt().and_then(GptPartition::first_field)) {
            Some(field) => Err(self.not_permitted(field, None, "is not permitted on the root file object")),
            None => Ok(self.unchecked_root()),
        }
    }

    /// The object as a file object a writer takes, as the record with the
    /// number `record_number`, or as one in no record yet for None. Only the
    /// root has features, an order and the identity of a file system, so any
    /// other object that has one of them or a part of one is refused, as a
    /// reader refuses it. The root is passed on as it is: the writer says what
    /// it makes of a file object without a name.
    fn as_file(&self, record_number: Option<u64>) -> Result<&FileObject, uapi16_error> {
        match self.root_only_field() {
            Some(field) if !self.is_root() => {
                Err(self.not_permitted(field, record_number, "is only permitted on the root file object"))
            }
            _ => Ok(&self.file),
        }
    }

    /// The first field the object has of those only the root has, which
    /// are kept next to its file object. None for an object without any.
    fn root_only_field(&self) -> Option<Field> {
        let root_only_fields = [
            (Field::FatSerial, self.file_system.fat_serial().is_some()),
            (Field::Features, self.features.is_some()),
            (Field::FsLabel, self.file_system.label().is_some()),
            (Field::FsUuid, self.file_system.uuid().is_some()),
            (Field::GptDiskUuid, self.gpt_disk_uuid.is_some()),
            (Field::Order, self.order.is_some()),
        ];
        let mut fields = root_only_fields.into_iter();
        fields.find(|(_, has)| *has).map(|(field, _)| field)
    }

    /// What uapi16_file_object_set_name() does.
    fn set_name(&mut self, name: Text<'_>) -> Result<(), uapi16_error> {
        let name = Name::from_text(name)?;
        if self.is_root() || name.is_root() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.file.set_name(name.to_owned());
        self.texts.name.reset();
        self.texts.sources.reset();
        Ok(())
    }

    /// What uapi16_file_object_name() stores.
    fn name(&self) -> Result<*const c_char, uapi16_error> {
        let object = self.file()?;
        let name = || CString::new(object.name().as_str()).unwrap_or_default();
        Ok(self.texts.name.get_or_init(name).as_ptr())
    }

    /// What uapi16_file_object_set_type() does.
    fn set_type(&mut self, st_mode: u32) -> Result<(), uapi16_error> {
        let inode_type = InodeType::from_st_mode(st_mode).ok_or_else(uapi16_error::misuse)?;
        if self.is_root() && inode_type != InodeType::Directory {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.file.set_inode_type(inode_type);
        Ok(())
    }

    /// What uapi16_file_object_set_mode() does: UAPI16_MODE_NONE takes the
    /// mode away.
    fn set_mode(&mut self, st_mode: u32) -> Result<(), uapi16_error> {
        let mode = match st_mode {
            UAPI16_MODE_NONE => None,
            st_mode => Some(Mode::new(st_mode & !libc::S_IFMT).map_err(|_| uapi16_error::misuse())?),
        };
        self.process.check()?;
        self.file.inode_mut().set_mode(mode);
        Ok(())
    }

    /// The inode attributes, to change them, in the process that made the
    /// object.
    fn inode_mut(&mut self) -> Result<&mut InodeAttributes, uapi16_error> {
        self.process.check()?;
        Ok(self.file.inode_mut())
    }

    /// The inode attributes, in the process that made the object.
    fn inode(&self) -> Result<&InodeAttributes, uapi16_error> {
        self.process.check()?;
        Ok(self.file.inode())
    }

    /// The file object, to change it, in the process that made the object.
    fn file_mut(&mut self) -> Result<&mut FileObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.file)
    }

    /// The file object, in the process that made the object.
    fn file(&self) -> Result<&FileObject, uapi16_error> {
        self.process.check()?;
        Ok(&self.file)
    }

    /// The identity of the file system, to change it, in the process that
    /// made the object.
    fn file_system_mut(&mut self) -> Result<&mut FileSystemIdentity, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.file_system)
    }

    /// The identity of the file system, in the process that made the
    /// object.
    fn file_system(&self) -> Result<&FileSystemIdentity, uapi16_error> {
        self.process.check()?;
        Ok(&self.file_system)
    }

    /// What uapi16_file_object_set_user_name() does: NULL takes the name
    /// away.
    fn set_user_name(&mut self, name: Text<'_>) -> Result<(), uapi16_error> {
        let name = name.optional().map(text_in).transpose()?;
        self.inode_mut()?.set_user_name(name);
        self.texts.user_name.reset();
        Ok(())
    }

    /// What uapi16_file_object_user_name() stores.
    fn user_name(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.user_name, self.inode()?.user_name())
    }

    /// What uapi16_file_object_set_group_name() does: NULL takes the name
    /// away.
    fn set_group_name(&mut self, name: Text<'_>) -> Result<(), uapi16_error> {
        let name = name.optional().map(text_in).transpose()?;
        self.inode_mut()?.set_group_name(name);
        self.texts.group_name.reset();
        Ok(())
    }

    /// What uapi16_file_object_group_name() stores.
    fn group_name(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.group_name, self.inode()?.group_name())
    }

    /// What uapi16_file_object_set_inode_token() does:
    /// UAPI16_INODE_TOKEN_NONE is no token.
    fn set_inode_token(&mut self, token: uapi16_inode_token_t) -> Result<(), uapi16_error> {
        let token = match token {
            UAPI16_INODE_TOKEN_NONE => None,
            token => NonZeroU64::new(token),
        };
        self.file_mut()?.set_inode_token(token);
        Ok(())
    }

    /// What uapi16_file_object_set_user_xattrs() does: the object lists
    /// the attributes `xattrs` and no other, and NULL takes them away. It
    /// copies all of them before it changes anything, as they can be its
    /// own.
    fn set_user_xattrs(&mut self, xattrs: Xattrs<'_>) -> Result<(), uapi16_error> {
        let xattrs = xattrs.copy()?;
        self.inode_mut()?.set_user_xattrs(xattrs);
        // The names that were handed out are those of the attributes it
        // listed before. The next call that hands one out makes them anew.
        self.texts.xattr_names.reset();
        Ok(())
    }

    /// What uapi16_file_object_add_user_xattr() does.
    fn add_user_xattr(&mut self, name: Text<'_>, value: Bytes<'_>) -> Result<(), uapi16_error> {
        let (name, value) = (text_in(name)?, value.get()?.to_vec());
        self.inode_mut()?.add_user_xattr(name, value);
        self.texts.xattr_names.reset();
        Ok(())
    }

    /// What uapi16_file_object_user_xattrs() does.
    fn user_xattrs(&self) -> Result<usize, uapi16_error> {
        let xattrs = self.inode()?.user_xattrs().ok_or_else(uapi16_error::absent)?;
        Ok(xattrs.len())
    }

    /// What uapi16_file_object_user_xattr() stores: the extended attribute
    /// number `index`. The names are copied once for all of them, and a value
    /// is looked up by its name, so that going through all of them does not
    /// look at each one for every other.
    fn user_xattr(&self, index: usize) -> Result<uapi16_xattr_t, uapi16_error> {
        let inode = self.file.inode();
        // What a call is given comes first, then the process, and the
        // names are made after both.
        if index >= inode.user_xattrs().map_or(0, |xattrs| xattrs.len()) {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let listed = || match inode.user_xattrs() {
            Some(xattrs) => xattrs.map(|(name, _)| CString::new(name).unwrap_or_default()).collect(),
            None => Box::default(),
        };
        let name = self.texts.xattr_names.get_or_init(listed).get(index);
        let name = name.ok_or_else(uapi16_error::misuse)?;
        let value = name.to_str().ok().and_then(|name| inode.user_xattr_value(name));
        let value = value.unwrap_or_default();
        Ok(uapi16_xattr_t {
            name: name.as_ptr(),
            value: value.as_ptr().cast(),
            size: value.len(),
        })
    }

    /// What uapi16_file_object_set_read_only() does.
    fn set_read_only(&mut self, read_only: ReadOnlyNumber) -> Result<(), uapi16_error> {
        let read_only = uapi16_read_only_t::rust_of(read_only)?;
        self.inode_mut()?.set_read_only(read_only);
        Ok(())
    }

    /// What uapi16_file_object_set_inode_flags() does. A bit of `stated`
    /// past the int that FS_IOC_GETFLAGS gives is no flag of any library,
    /// and fails as one that is never valid. Any other bit that is none of
    /// the flags a manifest has fails as a flag a later library can have a
    /// field for. So no flag is dropped without a word.
    fn set_inode_flags(&mut self, flags: uapi16_flags_t) -> Result<(), uapi16_error> {
        if flags.stated > u64::from(u32::MAX) {
            return Err(uapi16_error::misuse());
        }
        let known = uapi16_file_object::INODE_FLAGS
            .into_iter()
            .fold(0, |known, (flag, _, _)| known | u64::from(flag.bits()));
        if flags.stated & !known != 0 {
            return Err(uapi16_error::unknown());
        }
        let inode = self.inode_mut()?;
        for (flag, _, put) in uapi16_file_object::INODE_FLAGS {
            let flag = u64::from(flag.bits());
            put(inode, (flags.stated & flag != 0).then_some(flags.set & flag != 0));
        }
        Ok(())
    }

    /// What uapi16_file_object_inode_flags() stores: the flags the object
    /// states, and those of them that are set.
    fn inode_flags(&self) -> Result<uapi16_flags_t, uapi16_error> {
        let inode = self.inode()?;
        let mut flags = uapi16_flags_t::default();
        for (flag, get, _) in uapi16_file_object::INODE_FLAGS {
            if let Some(set) = get(inode) {
                let flag = u64::from(flag.bits());
                flags.stated |= flag;
                flags.set |= if set { flag } else { 0 };
            }
        }
        Ok(flags)
    }

    /// What uapi16_file_object_set_dos_attributes() does. A bit of `stated`
    /// that the call never takes fails as one that is never valid: the
    /// read-only attribute, which has a setter of its own, the bits that
    /// say what kind of entry a directory entry of FAT is, and those past
    /// its byte of attributes. Any other bit that is none of the attributes
    /// with a field fails as one a later library can have a field for. So
    /// no attribute is dropped without a word.
    fn set_dos_attributes(&mut self, attributes: uapi16_flags_t) -> Result<(), uapi16_error> {
        // ATTR_VOLUME and ATTR_DIR, include/uapi/linux/msdos_fs.h: the
        // entry is the label of the volume, or a directory.
        const VOLUME: u64 = 0x08;
        const DIRECTORY: u64 = 0x10;
        let never = u64::from(DosAttributes::READ_ONLY) | VOLUME | DIRECTORY | !0xff;
        if attributes.stated & never != 0 {
            return Err(uapi16_error::misuse());
        }
        let known = uapi16_file_object::DOS_ATTRIBUTES
            .into_iter()
            .fold(0, |known, (attribute, _, _)| known | u64::from(attribute));
        if attributes.stated & !known != 0 {
            return Err(uapi16_error::unknown());
        }
        let object = self.file_mut()?;
        for (attribute, _, put) in uapi16_file_object::DOS_ATTRIBUTES {
            let attribute = u64::from(attribute);
            let set = attributes.set & attribute != 0;
            put(object, (attributes.stated & attribute != 0).then_some(set));
        }
        Ok(())
    }

    /// What uapi16_file_object_dos_attributes() stores: the attributes the
    /// object states, and those of them that are set.
    fn dos_attributes(&self) -> Result<uapi16_flags_t, uapi16_error> {
        let object = self.file()?;
        let mut attributes = uapi16_flags_t::default();
        for (attribute, get, _) in uapi16_file_object::DOS_ATTRIBUTES {
            if let Some(set) = get(object) {
                let attribute = u64::from(attribute);
                attributes.stated |= attribute;
                attributes.set |= if set { attribute } else { 0 };
            }
        }
        Ok(attributes)
    }

    /// What uapi16_file_object_set_symlink_target() does. What the call is
    /// given is checked first, then the process, and only then the type of
    /// the object, which a call that sets the type changes: an object that
    /// is no symbolic link is no valid one for the call. None for NULL
    /// takes the target away.
    fn set_symlink_target(&mut self, target: Option<Bytes<'_>>) -> Result<(), uapi16_error> {
        let target = target.map(Bytes::get).transpose()?.map(<[u8]>::to_vec);
        self.file_mut()?.set_symlink_target(target)?;
        self.texts.sources.reset();
        Ok(())
    }

    /// What uapi16_file_object_symlink_target() stores.
    fn symlink_target(&self) -> Result<&[u8], uapi16_error> {
        self.file()?.symlink_target().ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_file_object_set_contents() does: the contents objects
    /// the caller hands over take the place of those the object has, in
    /// their order, and no places take them all away. What a call is given
    /// is checked first, then the process of the object and those of the
    /// contents objects, and the contents objects are taken only then.
    fn set_contents(&mut self, contents: Handovers<'_, uapi16_contents_object>) -> Result<(), uapi16_error> {
        self.process.check()?;
        for given in contents.objects() {
            given.process.check()?;
        }
        let taken = contents.take().into_iter().map(|taken| {
            let uapi16_contents_object { contents, .. } = taken;
            contents
        });
        self.file.set_contents(taken.collect());
        self.texts.sources.reset();
        Ok(())
    }

    /// What uapi16_file_object_add_contents_object() does: the contents object
    /// the caller hands over goes after those the object has. What a call is
    /// given is checked first, then the process of the object and that of
    /// the contents object, and the contents object is taken only then.
    fn add_contents_object(&mut self, contents: Handover<'_, uapi16_contents_object>) -> Result<(), uapi16_error> {
        let given = contents.object().ok_or_else(uapi16_error::misuse)?;
        self.process.check()?;
        given.process.check()?;
        let taken = contents.take().ok_or_else(uapi16_error::misuse)?;
        let uapi16_contents_object { contents, .. } = taken;
        self.file.add_contents_object(contents);
        self.texts.sources.reset();
        Ok(())
    }

    /// The strings of the sources, see [`Texts`], made for all of them
    /// when a caller first asks for one. An object without contents
    /// objects has those of the source of a regular file, whatever its
    /// type: the file of its own name. So a change of the type changes
    /// none of them.
    fn source_texts(&self) -> &[SourceTexts] {
        let made = || {
            let object = &self.file;
            let text = |text: &str| CString::new(text).unwrap_or_default();
            if object.contents().is_empty() {
                // The root's own name is the directory of the manifest,
                // which is no file.
                let name = object.name();
                let own = SourceTexts {
                    file: (!name.is_root()).then(|| text(name.as_str())),
                    ..SourceTexts::default()
                };
                return Box::from([own]);
            }
            let texts = (0..object.contents().len()).filter_map(|index| object.source(index, Accept::NONE));
            texts
                .map(|source| {
                    let (file, url) = match source.location() {
                        SourceLocation::File(path) => (Some(text(path.as_str())), None),
                        SourceLocation::Url(url) => (None, Some(text(url))),
                        SourceLocation::NoFile | SourceLocation::Literal(_) => (None, None),
                    };
                    SourceTexts {
                        file,
                        url,
                        encoding: source.encoding().map(text),
                        http_headers: source
                            .http_headers()
                            .map(|(name, value)| (text(name), WipedCString::new(value)))
                            .collect(),
                    }
                })
                .collect()
        };
        self.texts.sources.get_or_init(made)
    }

    /// The source `source` of the object as C has it, with the strings of
    /// `texts`, those of all the sources.
    fn c_source(source: &Source<'_>, texts: &[SourceTexts]) -> uapi16_source_t {
        use uapi16_source_has_t as Has;
        use uapi16_source_kind_t as Kind;
        let none = || uapi16_sha256_digest_t {
            bytes: [0; UAPI16_SHA256_SIZE],
        };
        let hash = |sha256: Option<Sha256>| sha256.map(|sha256| uapi16_sha256_digest_t { bytes: sha256.into() });
        let size = |size: Option<u64>| size.unwrap_or_default();
        let texts = texts.get(source.index());
        let c_str = |text: Option<&CString>| text.map_or(ptr::null(), |text| text.as_ptr());
        let plan = source.plan();
        let location = source.location();
        let (kind, literal, literal_size): (Kind, *const c_void, usize) = match location {
            SourceLocation::File(_) | SourceLocation::NoFile => (Kind::UAPI16_SOURCE_KIND_FILE, ptr::null(), 0),
            SourceLocation::Url(_) => (Kind::UAPI16_SOURCE_KIND_URL, ptr::null(), 0),
            SourceLocation::Literal(bytes) => (Kind::UAPI16_SOURCE_KIND_LITERAL, bytes.as_ptr().cast(), bytes.len()),
        };
        // The root's own name is the directory of the manifest, which is no
        // file, so the source has none.
        let has = [
            (matches!(location, SourceLocation::File(_)), Has::UAPI16_SOURCE_HAS_FILE),
            (matches!(location, SourceLocation::Url(_)), Has::UAPI16_SOURCE_HAS_URL),
            (
                matches!(location, SourceLocation::Literal(_)),
                Has::UAPI16_SOURCE_HAS_LITERAL,
            ),
            (source.encoding().is_some(), Has::UAPI16_SOURCE_HAS_ENCODING),
            (source.encoded_size().is_some(), Has::UAPI16_SOURCE_HAS_ENCODED_SIZE),
            (source.encoded_sha256().is_some(), Has::UAPI16_SOURCE_HAS_ENCODED_SHA256),
            (source.original_size().is_some(), Has::UAPI16_SOURCE_HAS_ORIGINAL_SIZE),
            (
                source.original_sha256().is_some(),
                Has::UAPI16_SOURCE_HAS_ORIGINAL_SHA256,
            ),
            (plan.stored_size.is_some(), Has::UAPI16_SOURCE_HAS_STORED_SIZE),
            (plan.stored_sha256.is_some(), Has::UAPI16_SOURCE_HAS_STORED_SHA256),
            (plan.decoded_size.is_some(), Has::UAPI16_SOURCE_HAS_DECODED_SIZE),
            (plan.decoded_sha256.is_some(), Has::UAPI16_SOURCE_HAS_DECODED_SHA256),
            (plan.data_size.is_some(), Has::UAPI16_SOURCE_HAS_DATA_SIZE),
            (plan.data_sha256.is_some(), Has::UAPI16_SOURCE_HAS_DATA_SHA256),
        ];
        let flags = [
            (source.is_implied(), uapi16_source_flag_t::UAPI16_SOURCE_FLAG_IMPLIED),
            (plan.range, uapi16_source_flag_t::UAPI16_SOURCE_FLAG_RANGE),
            (plan.cut, uapi16_source_flag_t::UAPI16_SOURCE_FLAG_CUT),
        ];
        let has = has.into_iter().filter(|&(there, _)| there);
        let flags = flags.into_iter().filter(|&(set, _)| set);
        uapi16_source_t {
            mask: has.fold(0, |mask, (_, bit)| mask | bit as u64),
            index: source.index(),
            kind: kind as SourceKindNumber,
            flags: flags.fold(0, |flags, (_, flag)| flags | flag as u64),
            refused: uapi16_refused_t::of(source.refused_with(&plan)) as RefusedNumber,
            file: c_str(texts.and_then(|texts| texts.file.as_ref())),
            url: c_str(texts.and_then(|texts| texts.url.as_ref())),
            n_http_headers: source.http_headers().len(),
            literal,
            literal_size,
            encoding: c_str(texts.and_then(|texts| texts.encoding.as_ref())),
            encoded_size: size(source.encoded_size()),
            encoded_sha256: hash(source.encoded_sha256()).unwrap_or_else(none),
            original_size: size(source.original_size()),
            original_sha256: hash(source.original_sha256()).unwrap_or_else(none),
            offset: source.offset(),
            stored_offset: plan.stored_offset,
            stored_size: size(plan.stored_size),
            stored_sha256: hash(plan.stored_sha256).unwrap_or_else(none),
            decoded_size: size(plan.decoded_size),
            decoded_sha256: hash(plan.decoded_sha256).unwrap_or_else(none),
            cut_offset: plan.cut_offset,
            data_size: size(plan.data_size),
            data_sha256: hash(plan.data_sha256).unwrap_or_else(none),
        }
    }

    /// What uapi16_file_object_next_source() does: stores the first source
    /// at `*cursor` or after it whose kind is in `accept`, judged by the
    /// rest of `accept`, and moves the cursor past it. Whether there was
    /// one. The cursor is the number of the source to look at next.
    fn next_source(&self, accept: Accept, cursor: &mut usize, place: SourcePlace<'_>) -> Result<bool, uapi16_error> {
        let object = self.file()?;
        let mut next = (*cursor..object.source_count()).filter_map(|index| object.source(index, accept));
        let Some(source) = next.find(|source| accept.contains(source.kind())) else {
            return Ok(false);
        };
        place.store(uapi16_file_object::c_source(&source, self.source_texts()));
        *cursor = source.index() + 1;
        Ok(true)
    }

    /// What uapi16_file_object_source_http_header() stores: header field
    /// number `index` of the URL of source number `source_index`.
    fn source_http_header(&self, source_index: usize, index: usize) -> Result<uapi16_http_header_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        let source = self.file.source(source_index, Accept::NONE);
        if source.is_none_or(|source| index >= source.http_headers().len()) {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let texts = self.source_texts().get(source_index);
        let field = texts.and_then(|texts| texts.http_headers.get(index));
        let (name, value) = field.ok_or_else(uapi16_error::misuse)?;
        Ok(uapi16_http_header_t {
            name: name.as_ptr(),
            value: value.as_ptr(),
        })
    }

    /// What uapi16_file_object_contents() does.
    fn contents(&self) -> Result<usize, uapi16_error> {
        Ok(self.file()?.contents().len())
    }

    /// What uapi16_file_object_contents_object() does: a copy of contents
    /// object number `index`.
    fn contents_object(&self, index: usize) -> Result<uapi16_contents_object, uapi16_error> {
        // What a call is given comes first, then the process.
        let contents = self.file.contents().get(index).ok_or_else(uapi16_error::misuse)?;
        self.process.check()?;
        Ok(uapi16_contents_object::of(contents.clone()))
    }

    /// What uapi16_file_object_set_fs_label() does: NULL takes the label
    /// away.
    fn set_fs_label(&mut self, label: Text<'_>) -> Result<(), uapi16_error> {
        let label = label.optional().map(text_in).transpose()?;
        self.file_system_mut()?.set_label(label);
        self.texts.fs_label.reset();
        Ok(())
    }

    /// What uapi16_file_object_fs_label() stores.
    fn fs_label(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.fs_label, self.file_system()?.label())
    }

    /// Changes the `gpt` fields of the object with `change`, in the process
    /// that made it. An object that describes no partition gets one with
    /// none of them first, which is no partition either, see
    /// FileObject::gpt().
    fn change_gpt(&mut self, change: impl FnOnce(&mut GptPartition)) -> Result<(), uapi16_error> {
        change(self.file_mut()?.gpt_or_insert_default());
        Ok(())
    }

    /// The `gpt` fields of the object, in the process that made it: None
    /// where it describes no partition.
    fn gpt(&self) -> Result<Option<&GptPartition>, uapi16_error> {
        Ok(self.file()?.gpt())
    }

    /// What `field` reads of the `gpt` fields of the object, in the process
    /// that made it: -ENODATA where the object does not have that field.
    fn gpt_field<T>(&self, field: impl FnOnce(&GptPartition) -> Option<T>) -> Result<T, uapi16_error> {
        self.gpt()?.and_then(field).ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_file_object_set_gpt_label() does: NULL takes the label
    /// away.
    fn set_gpt_label(&mut self, label: Text<'_>) -> Result<(), uapi16_error> {
        let label = label.optional().map(text_in).transpose()?;
        self.change_gpt(|gpt| gpt.set_label(label))?;
        self.texts.gpt_label.reset();
        Ok(())
    }

    /// What uapi16_file_object_gpt_label() stores. A label with a NUL,
    /// which C can't take, is none.
    fn gpt_label(&self) -> Result<*const c_char, uapi16_error> {
        let label = self.gpt()?.and_then(GptPartition::label);
        Texts::stored(&self.texts.gpt_label, label)
    }

    /// What uapi16_file_object_set_gpt_named_flags() does. A bit of
    /// `stated` that is no flag with a field of its own fails, so a flag
    /// that is not one of them is never dropped without a word: the flag
    /// readOnly as a bit the call never takes, since it has a setter of
    /// its own, and any other as one a later library can have a field for.
    fn set_gpt_named_flags(&mut self, flags: uapi16_flags_t) -> Result<(), uapi16_error> {
        if flags.stated & uapi16_gpt_flag_t::UAPI16_GPT_FLAG_READ_ONLY as u64 != 0 {
            return Err(uapi16_error::misuse());
        }
        let named = uapi16_file_object::GPT_FLAGS
            .into_iter()
            .fold(0, |named, (flag, _, _)| named | flag as u64);
        if flags.stated & !named != 0 {
            return Err(uapi16_error::unknown());
        }
        self.change_gpt(|gpt| {
            for (flag, _, put) in uapi16_file_object::GPT_FLAGS {
                let flag = flag as u64;
                put(gpt, (flags.stated & flag != 0).then_some(flags.set & flag != 0));
            }
        })
    }

    /// What uapi16_file_object_gpt_named_flags() stores: the flags with a
    /// field of their own that the object has, and those of them that are
    /// set.
    fn gpt_named_flags(&self) -> Result<uapi16_flags_t, uapi16_error> {
        let gpt = self.gpt()?;
        let mut flags = uapi16_flags_t::default();
        for (flag, get, _) in uapi16_file_object::GPT_FLAGS {
            if let Some(set) = gpt.and_then(get) {
                let flag = flag as u64;
                flags.stated |= flag;
                flags.set |= if set { flag } else { 0 };
            }
        }
        Ok(flags)
    }

    /// What uapi16_file_object_set_gpt_disk_uuid() does with the UUID it
    /// was given, or with None for NULL.
    fn set_gpt_disk_uuid(&mut self, uuid: Option<Uuid>) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.gpt_disk_uuid = uuid;
        Ok(())
    }

    /// What uapi16_file_object_gpt_disk_uuid() stores.
    fn gpt_disk_uuid(&self) -> Result<[u8; UAPI16_UUID_SIZE], uapi16_error> {
        self.process.check()?;
        let uuid = self.gpt_disk_uuid.ok_or_else(uapi16_error::absent)?;
        Ok(*uuid.as_bytes())
    }

    /// The features of an object that lists none: the default ones on the
    /// root, as a manifest that lists none records them, and none on any
    /// other object, which has features only where a setter gave it some.
    fn unlisted_features(&self) -> Features {
        if self.is_root() {
            Features::DEFAULT
        } else {
            Features::NONE
        }
    }

    /// The features the object records, as uapi16_file_object_has_feature()
    /// answers for them: those it lists, or those of an object that lists
    /// none.
    fn recorded_features(&self) -> Features {
        self.features.unwrap_or_else(|| self.unlisted_features())
    }

    /// What uapi16_file_object_set_features() does with the features of its
    /// list. Those of an object that lists none take the list away, as every
    /// setter takes its field away with what the object has without it.
    fn set_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.features = (features != self.unlisted_features()).then_some(features);
        Ok(())
    }

    /// What uapi16_file_object_add_feature() does with the feature with the
    /// number `feature`.
    fn add_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::added(feature)?;
        self.set_features(self.recorded_features() | feature)
    }

    /// What uapi16_file_object_remove_feature() does with the feature with
    /// the number `feature`. One that this library doesn't have is off
    /// anyway.
    fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::removed(feature)?;
        let kept = self.recorded_features().without(feature.unwrap_or(Features::NONE));
        self.set_features(kept)
    }

    /// What uapi16_file_object_set_order() does.
    fn set_order(&mut self, order: OrderNumber) -> Result<(), uapi16_error> {
        let order = uapi16_order_t::rust_of(order)?;
        self.process.check()?;
        self.order = order;
        Ok(())
    }

    /// What uapi16_file_object_order() stores.
    fn order(&self) -> Result<uapi16_order_t, uapi16_error> {
        self.process.check()?;
        let order = self.order.ok_or_else(uapi16_error::absent)?;
        Ok(uapi16_order_t::of(Some(order)))
    }

    /// Changes when the object may be used with `change`, in the process
    /// that made it. The root keeps its window where any other object
    /// does.
    fn change_validity_window(&mut self, change: impl FnOnce(&mut ValidityWindow)) -> Result<(), uapi16_error> {
        change(self.file_mut()?.validity_window_mut());
        Ok(())
    }

    /// When the object may be used, as its own fields say, in the process
    /// that made it. What it inherits is not in them.
    fn validity_window(&self) -> Result<ValidityWindow, uapi16_error> {
        Ok(self.file()?.validity_window())
    }

    /// What uapi16_file_object_set_validity() does.
    fn set_validity(&mut self, validity: ValidityNumber) -> Result<(), uapi16_error> {
        let validity = uapi16_validity_t::rust_of(validity)?;
        self.change_validity_window(|window| window.set_validity(validity))
    }

    /// What uapi16_file_object_has_stated_feature() answers for: the
    /// features of the fields of a file object, which it keeps as a set,
    /// and of those only the root has. A root file object knows the features
    /// of the second. It gets them without what is in them, and gets no
    /// inode attributes, which the file object counts itself: a field that
    /// is there states its feature, whatever it holds. So the call copies
    /// neither the extended attributes nor the label of an object, however
    /// large they are. An object without any field that only the root has
    /// states no feature of one, and no root is asked: that is every file
    /// object of a manifest but one.
    fn stated_features(&self) -> Features {
        if self.root_only_field().is_none() {
            return self.file.stated_features();
        }
        let mut root = RootObject::default();
        let identity = root.file_system_mut();
        identity.set_uuid(self.file_system.uuid());
        let label = self.file_system.label();
        let stated_label = label.filter(|_| !self.file_system.filled_in.contains(Field::FsLabel));
        identity.set_label(stated_label.map(|_| String::new()));
        identity.set_fat_serial(self.file_system.fat_serial());
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        self.file.stated_features() | root.stated_features()
    }

    /// What uapi16_file_object_retain_features() does. What only the root
    /// has is kept next to the file object, so it goes through a root file
    /// object for that, which knows the features of its fields. A string
    /// the object handed out stays where it is as long as its field does.
    fn retain_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        let had_contents = self.file.contents().len();
        self.file.retain_features(features);
        let mut root = RootObject::default();
        *root.file_system_mut() = mem::take(&mut self.file_system);
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        root.retain_features(features);
        self.file_system = mem::take(root.file_system_mut());
        self.gpt_disk_uuid = root.gpt_disk_uuid();
        let inode = self.file.inode();
        if inode.user_name().is_none() {
            self.texts.user_name.reset();
        }
        if inode.group_name().is_none() {
            self.texts.group_name.reset();
        }
        if inode.user_xattrs().is_none() {
            // No attribute is left, so no name is handed out before one is
            // added, which has the names made anew. This frees the old ones
            // early.
            self.texts.xattr_names.reset();
        }
        if self.file_system.label().is_none() {
            self.texts.fs_label.reset();
        }
        if self.file.gpt().and_then(GptPartition::label).is_none() {
            self.texts.gpt_label.reset();
        }
        // The target of a symbolic link goes without its feature, and the
        // strings of its source with it.
        if self.file.contents().len() != had_contents {
            self.texts.sources.reset();
        }
        Ok(())
    }

    /// What uapi16_file_object_check_validity() does. The window of the
    /// root is that of its manifest, which a root file object checks. It
    /// gets the window and nothing else, so the check copies none of the
    /// object's fields.
    fn check_validity(&self, now_usec: u64) -> Result<(), uapi16_error> {
        self.process.check()?;
        if self.is_root() {
            let mut root = RootObject::default();
            root.set_validity_window(self.file.validity_window());
            let checked = root.check_validity(now_usec);
            checked.map_err(|e| uapi16_error::from(e).named(Name::ROOT))?;
        } else {
            self.file.check_validity(now_usec)?;
        }
        Ok(())
    }
}

/// The strings of a contents object as C takes them, made when a caller
/// first asks for them, as those of a file object are, see [`Texts`].
#[derive(Debug, Default)]
struct ContentsTexts {
    file: OnceBox<Option<CString>>,
    url: OnceBox<Option<CString>>,
    encoding: OnceBox<Option<CString>>,
    /// The names and the values of the header fields, in their order. A
    /// value is overwritten with zeroes when it goes, as the one of the
    /// contents object is.
    http_headers: OnceBox<Box<[(CString, WipedCString)]>>,
}

/// A contents object: one place the data of a file object can be taken
/// from, and how the data is stored there. Made by
/// uapi16_contents_object_new() and by uapi16_file_object_contents_object(),
/// and freed by uapi16_contents_object_free().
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
struct uapi16_contents_object {
    contents: ContentsObject,
    texts: ContentsTexts,
    process: Process,
}

impl Object for uapi16_contents_object {}

impl uapi16_contents_object {
    /// The object of this process for the contents object `contents`.
    fn of(contents: ContentsObject) -> uapi16_contents_object {
        uapi16_contents_object {
            contents,
            texts: ContentsTexts::default(),
            process: Process::current(),
        }
    }

    /// The contents object, to change it, in the process that made the
    /// object.
    fn contents_mut(&mut self) -> Result<&mut ContentsObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.contents)
    }

    /// The contents object, in the process that made the object.
    fn contents(&self) -> Result<&ContentsObject, uapi16_error> {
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
    fn set_file(&mut self, file: Text<'_>) -> Result<(), uapi16_error> {
        let Some(file) = file.optional() else {
            return self.set_location(ContentsLocation::Implied);
        };
        let file = FilePath::from_text(file)?;
        self.set_location(ContentsLocation::File(file.to_owned()))
    }

    /// What uapi16_contents_object_file() stores.
    fn file(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.file, self.contents()?.file().map(FilePath::as_str))
    }

    /// What uapi16_contents_object_set_url() does. NULL takes the URL
    /// away, and names no place, as it does for a file.
    fn set_url(&mut self, url: Text<'_>) -> Result<(), uapi16_error> {
        let Some(url) = url.optional() else {
            return self.set_location(ContentsLocation::Implied);
        };
        let url = text_in(url)?;
        self.set_location(ContentsLocation::Url(url))
    }

    /// What uapi16_contents_object_url() stores.
    fn url(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.url, self.contents()?.url())
    }

    /// What uapi16_contents_object_set_literal() does. None for NULL takes
    /// the literal away, and names no place, as it does for a file.
    fn set_literal(&mut self, data: Option<Bytes<'_>>) -> Result<(), uapi16_error> {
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
    fn set_encoding(&mut self, encoding: Text<'_>) -> Result<(), uapi16_error> {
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
    fn set_http_headers(&mut self, headers: HttpHeaders<'_>) -> Result<(), uapi16_error> {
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
    fn add_http_header(&mut self, name: Text<'_>, value: Text<'_>) -> Result<(), uapi16_error> {
        let name = text_in(name)?;
        let value = value.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        let contents = self.contents_mut()?;
        contents.add_http_header(name, value.to_owned());
        self.texts.http_headers.reset();
        Ok(())
    }

    /// What uapi16_contents_object_http_headers() does.
    fn http_headers(&self) -> Result<usize, uapi16_error> {
        Ok(self.contents()?.http_headers().len())
    }

    /// What uapi16_contents_object_http_header() stores: header field number
    /// `index`. The header fields are copied once for all of them.
    fn http_header(&self, index: usize) -> Result<uapi16_http_header_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        if index >= self.contents.http_headers().len() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let listed = || {
            let text = |text: &str| CString::new(text).unwrap_or_default();
            let headers = self.contents.http_headers();
            headers
                .map(|(name, value)| (text(name), WipedCString::new(value)))
                .collect()
        };
        let headers = self.texts.http_headers.get_or_init(listed);
        let (name, value) = headers.get(index).ok_or_else(uapi16_error::misuse)?;
        Ok(uapi16_http_header_t {
            name: name.as_ptr(),
            value: value.as_ptr(),
        })
    }
}

/// A signature object: a signature over the manifest up to the first
/// signature object. Made by uapi16_signature_object_new() and by
/// uapi16_reader_next_signature(), and freed by
/// uapi16_signature_object_free().
///
/// A manifest can carry several. The library reads and writes them, and
/// neither makes nor verifies a signature: that takes an OpenPGP or an X.509
/// implementation.
#[derive(Debug)]
struct uapi16_signature_object {
    signature: SignatureObject,
    /// The mechanism as C takes it, from when a caller first asks for it.
    mechanism: OnceBox<Option<CString>>,
    process: Process,
}

impl Object for uapi16_signature_object {}

impl uapi16_signature_object {
    /// The object of this process for the signature object `signature`.
    fn of(signature: SignatureObject) -> uapi16_signature_object {
        uapi16_signature_object {
            signature,
            mechanism: OnceBox::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_signature_object_new() does.
    fn new(mechanism: Text<'_>) -> Result<uapi16_signature_object, uapi16_error> {
        let mechanism = mechanism.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        Ok(uapi16_signature_object::of(SignatureObject::new(mechanism)))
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

/// Reads a manifest record by record, and checks it. Made by
/// uapi16_reader_open(), uapi16_reader_open_memory() and
/// uapi16_reader_new(), and freed by uapi16_reader_free().
///
/// The reader checks every object against the rules of the specification,
/// and where it comes: right after the object of its directory, and in the
/// order the manifest declares. It keeps one record and a buffer of 64 KiB
/// in memory, whatever the size of the manifest, with the name of the last
/// file object and the windows of validity of the directories that object
/// is in: of each one with a window of its own or that is revoked, the
/// window and the length of its name, see
/// uapi16_file_object_check_validity(). It reads its descriptor once, so a
/// manifest can come through a pipe. A reader of memory reads the bytes it
/// borrows the same way, into that buffer a piece at a time, and never
/// keeps a copy of all of them. A fed reader has no buffer: it takes what
/// its caller feeds it up to the end of the record it reads, see
/// uapi16_reader_feed().
///
/// Making a reader reads nothing. uapi16_reader_next() reads, and says what
/// it read with a uapi16_read_t: UAPI16_READ_ROOT first, once it has read
/// the root, then the file objects. It returns UAPI16_READ_END once it has
/// read and checked the trailer: then the manifest is complete. Where
/// signature objects follow the file objects, it returns
/// UAPI16_READ_SIGNATURES_BEGIN first. A caller that wants them reads them
/// with uapi16_reader_next_signature() then. A caller that does not goes on
/// with uapi16_reader_next(), which passes over them. The signature objects
/// are checked and not verified.
///
/// The reader hands the signed part of the manifest to the callback of its
/// caller as it reads it, see uapi16_reader_open().
///
/// Once one of the two failed to read an object, every later call of them
/// fails with UAPI16_ERROR_ENDED. EAGAIN of a descriptor that does not
/// block, and of a fed reader that needs to be fed, is the exception: the
/// reader lost nothing, also of the root, and reads on with the next call.
#[derive(Debug)]
struct uapi16_reader {
    /// The reader, of what the reader was opened on, with the callback of
    /// the caller as its tee.
    reader: Reader<Input, SignedPartFn>,
    /// The root of the manifest as the file object that
    /// uapi16_reader_root() hands out, once uapi16_reader_next() read it,
    /// which `has_root` says. It is a field of its own, so that the pointer
    /// to it comes from the reader as it is, see uapi16_reader_root().
    root: uapi16_file_object,
    has_root: bool,
    stage: Stage,
    process: Process,
}

/// What a reader of the C API reads its manifest from.
#[derive(Debug)]
enum Input {
    /// The descriptor that the caller lent to uapi16_reader_open().
    Lent(Lent<File>),
    /// The bytes that the caller lent to uapi16_reader_open_memory().
    Memory(LentBytes),
    /// The bytes the caller feeds a reader of uapi16_reader_new() with,
    /// which go to the decoder past the input.
    Fed(Fed),
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Input::Lent(file) => file.read(buf),
            Input::Memory(bytes) => bytes.read(buf),
            Input::Fed(fed) => fed.read(buf),
        }
    }
}

/// The bytes that a caller lent to uapi16_reader_open_memory(): where they
/// are, how many there are, and how many of them were read. They stay
/// where they are and as they are until the reader is freed, which drops
/// this. No reference to them is kept but for each read.
#[derive(Debug)]
struct LentBytes {
    at: *const u8,
    size: usize,
    read: usize,
}

// SAFETY: the bytes stay as they are while this has them, as whoever made
// it said, so any thread can read them. A reader, which has this, is used
// by one thread at a time.
unsafe impl Send for LentBytes {}

impl LentBytes {
    /// The bytes `bytes` of a caller, to read until this is dropped.
    ///
    /// # Safety
    ///
    /// The bytes stay where they are and as they are until this is
    /// dropped, not only for the lifetime of `bytes`.
    unsafe fn new(bytes: &[u8]) -> LentBytes {
        LentBytes {
            at: bytes.as_ptr(),
            size: bytes.len(),
            read: 0,
        }
    }
}

impl Read for LentBytes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: the pointer and the size are those of a slice, whose
        // bytes stay where they are and as they are until this is dropped,
        // as whoever made this said.
        let bytes = unsafe { slice::from_raw_parts(self.at, self.size) };
        let rest = bytes.get(self.read..).unwrap_or_default();
        let count = rest.len().min(buf.len());
        buf[..count].copy_from_slice(&rest[..count]);
        self.read += count;
        Ok(count)
    }
}

/// How far a reader of the C API has got in its manifest.
#[derive(Debug)]
enum Stage {
    /// The root comes.
    Root,
    /// File objects come.
    Files,
    /// The file objects are done and signature objects come. The first of
    /// them was read to find that out, and waits here until a caller takes
    /// it or passes over it.
    Signatures(Option<SignatureObject>),
    /// The trailer was read, so the manifest is complete.
    End,
    /// A call failed to read an object. The reader takes nothing more.
    Failed,
}

impl Object for uapi16_reader {}

impl uapi16_reader {
    /// What uapi16_reader_open() does. The reader has `fd` on loan, and
    /// reads the manifest from it. It hands the signed part to `callback`.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the reader this returns is dropped.
    unsafe fn open(fd: Descriptor<'_>, callback: SignedPartFn) -> Result<uapi16_reader, uapi16_error> {
        // SAFETY: the reader keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let file = unsafe { fd.lend::<File>() }?;
        Ok(uapi16_reader::of(Input::Lent(file), callback))
    }

    /// What uapi16_reader_open_memory() does. The reader reads `bytes` as
    /// it reads a file, through its buffer a piece at a time, and never
    /// keeps a copy of all of them. It hands the signed part to `callback`
    /// from that buffer.
    ///
    /// # Safety
    ///
    /// The bytes stay where they are and as they are until the reader this
    /// returns is dropped.
    unsafe fn open_memory(bytes: &[u8], callback: SignedPartFn) -> uapi16_reader {
        // SAFETY: the reader keeps them until it is dropped, and they stay
        // where they are and as they are for that long, as the caller says.
        uapi16_reader::of(Input::Memory(unsafe { LentBytes::new(bytes) }), callback)
    }

    /// What uapi16_reader_new() does: a reader that its caller feeds.
    fn new(callback: SignedPartFn) -> uapi16_reader {
        uapi16_reader::of(Input::Fed(Fed::default()), callback)
    }

    /// What uapi16_reader_feed() does: the number of the bytes it took, or
    /// a negative errno. It takes no error object, as it parses nothing.
    fn feed(&mut self, bytes: &[u8]) -> Result<usize, uapi16_error> {
        self.process.check()?;
        let fed = match self.reader.get_ref() {
            Input::Fed(fed) => fed,
            Input::Lent(_) | Input::Memory(_) => return Err(uapi16_error::misuse()),
        };
        if fed.has_ended() {
            return Err(uapi16_error::misuse());
        }
        if matches!(self.stage, Stage::Failed) {
            return Err(uapi16_error::ended());
        }
        Ok(self.reader.feed_input(bytes))
    }

    /// What uapi16_reader_feed_end() does.
    fn feed_end(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        match self.reader.get_mut() {
            Input::Fed(fed) => fed.end(),
            Input::Lent(_) | Input::Memory(_) => return Err(uapi16_error::misuse()),
        }
        Ok(())
    }

    /// The reader of the manifest that `input` has, which hands its signed
    /// part to `callback`. It reads nothing yet.
    fn of(input: Input, callback: SignedPartFn) -> uapi16_reader {
        // A fed reader has what it reads fed to it, and needs no buffer.
        let reader = match input {
            Input::Fed(_) => Reader::unbuffered(input, callback),
            Input::Lent(_) | Input::Memory(_) => Reader::open_with_tee(input, callback),
        };
        uapi16_reader {
            reader,
            root: uapi16_file_object::of_root(&RootObject::default()),
            has_root: false,
            stage: Stage::Root,
            process: Process::current(),
        }
    }

    /// Reads the next object of the manifest, or None once its trailer was
    /// read. An error ends the reader where it ended the reader of the
    /// crate, which says so. The one that does not is that of a descriptor
    /// that does not block and has nothing right now: the reader lost
    /// nothing then, and reads on with the next call.
    fn pull(&mut self) -> Result<Option<ReadObject>, Unread> {
        match self.reader.next() {
            Some(Ok(object)) => Ok(Some(object)),
            None => {
                self.stage = Stage::End;
                Ok(None)
            }
            Some(Err(_)) if !self.reader.has_failed() => Err(Unread::Again),
            Some(Err(e)) => {
                self.stage = Stage::Failed;
                Err(Unread::Failed(e.into()))
            }
        }
    }

    /// What uapi16_reader_next() does: what the call returns. A file
    /// object goes to `kept`, which stays as it is where the call returns
    /// anything but UAPI16_READ_FILE: the root as well, which
    /// uapi16_reader_root() hands out. An object of the caller that the
    /// call is to fill is one of this process, as every object a call is
    /// given.
    fn next(&mut self, kept: Refill<'_, uapi16_file_object>) -> Result<uapi16_read_t, Unread> {
        self.process.check()?;
        kept.object().map_or(Ok(()), |object| object.process.check())?;
        loop {
            match self.stage {
                Stage::Failed => return Err(uapi16_error::ended().into()),
                Stage::End => return Ok(uapi16_read_t::UAPI16_READ_END),
                // An error of the record of the root is about the root.
                Stage::Root => match self.pull().map_err(Unread::of_root_record)? {
                    Some(ReadObject::Root(root)) => {
                        self.root = uapi16_file_object::of_root(&root);
                        self.has_root = true;
                        self.stage = Stage::Files;
                        return Ok(uapi16_read_t::UAPI16_READ_ROOT);
                    }
                    other => unreachable!("a reader returns the root first, not {:?}", other),
                },
                Stage::Files => match self.pull()? {
                    Some(ReadObject::File(object)) => {
                        kept.store(uapi16_file_object::of_file(*object));
                        return Ok(uapi16_read_t::UAPI16_READ_FILE);
                    }
                    Some(ReadObject::Signature(signature)) => {
                        self.stage = Stage::Signatures(Some(signature));
                        return Ok(uapi16_read_t::UAPI16_READ_SIGNATURES_BEGIN);
                    }
                    Some(other) => unreachable!("a reader returns the root once, not {:?}", other),
                    None => {}
                },
                // The signature objects are passed over. The reader checks
                // each of them all the same, and that no file object comes
                // after them.
                Stage::Signatures(_) => {
                    self.stage = Stage::Signatures(None);
                    self.pull()?;
                }
            }
        }
    }

    /// What uapi16_reader_next_signature() does: what the call returns. A
    /// signature object goes to `kept`, as a file object of
    /// uapi16_reader_next() does. It is not a valid call while file objects
    /// come. At the end of a manifest it says so, also for a manifest that
    /// has no signature objects.
    fn next_signature(&mut self, kept: Refill<'_, uapi16_signature_object>) -> Result<uapi16_read_t, Unread> {
        self.process.check()?;
        kept.object().map_or(Ok(()), |signature| signature.process.check())?;
        loop {
            let signature = match &mut self.stage {
                Stage::Failed => return Err(uapi16_error::ended().into()),
                Stage::End => return Ok(uapi16_read_t::UAPI16_READ_END),
                Stage::Root | Stage::Files => return Err(uapi16_error::misuse().into()),
                Stage::Signatures(waiting) => waiting.take(),
            };
            let signature = match signature {
                Some(signature) => Some(signature),
                None => match self.pull()? {
                    Some(ReadObject::Signature(signature)) => Some(signature),
                    // The reader refuses a file object after a signature
                    // object, and returns the root once, so neither comes
                    // here.
                    Some(_) | None => None,
                },
            };
            if let Some(signature) = signature {
                kept.store(uapi16_signature_object::of(signature));
                return Ok(uapi16_read_t::UAPI16_READ_SIGNATURE);
            }
        }
    }
}

/// Why a read of a reader of the C API returned no object.
#[derive(Debug)]
enum Unread {
    /// The input has nothing right now, a descriptor that does not block.
    /// The reader lost nothing, and reads on with the next call. That is
    /// -EAGAIN, without an error object: an event loop gets it once a
    /// record, so a loop that passes the same error pointer every time
    /// works, without one to free each time.
    Again,
    /// What went wrong.
    Failed(uapi16_error),
}

impl Unread {
    /// The same, about the record of the root, see
    /// [`uapi16_error::of_root_record`].
    fn of_root_record(self) -> Unread {
        match self {
            Unread::Failed(error) => Unread::Failed(error.of_root_record()),
            Unread::Again => Unread::Again,
        }
    }
}

impl From<uapi16_error> for Unread {
    fn from(error: uapi16_error) -> Unread {
        Unread::Failed(error)
    }
}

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
struct uapi16_writer {
    /// The writer, of the descriptor the caller lent to
    /// uapi16_writer_begin(), with the callback of the caller as its tee,
    /// until uapi16_writer_finish() takes it, and what that came to after
    /// that.
    writer: Finishing<Writer<Lent<File>, SignedPartFn>, ()>,
    process: Process,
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
    unsafe fn begin(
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
    fn write_file(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        let file = object.as_file(writer.next_record_number())?;
        let written = writer.write_file(file);
        let ended = writer.has_failed();
        self.written(written, ended)
    }

    /// What uapi16_writer_write_signature() does.
    fn write_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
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
    fn finish(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.writer.finish(|writer| {
            writer.finish()?;
            Ok(())
        })
    }
}

/// Computes the SHA-256 hash of data that comes in pieces, such as the data
/// of a file while it is copied into an image. Made by
/// uapi16_sha256_context_new(), and freed by uapi16_sha256_context_free().
#[derive(Debug)]
struct uapi16_sha256_context {
    /// The computation, until uapi16_sha256_context_finish() takes it, and the
    /// hash of all the data after that.
    context: Finishing<Sha256Context, [u8; Sha256::SIZE]>,
    process: Process,
}

impl Object for uapi16_sha256_context {}

impl uapi16_sha256_context {
    /// A computation of this process that has taken no data yet.
    fn new() -> uapi16_sha256_context {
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
    fn update(&mut self, data: Bytes<'_>) -> Result<(), uapi16_error> {
        let data = data.get()?;
        self.context()?.update(data);
        Ok(())
    }

    /// What uapi16_sha256_context_update_zeros() does.
    fn update_zeros(&mut self, size: u64) -> Result<(), uapi16_error> {
        self.context()?.update_zeros(size);
        Ok(())
    }

    /// What uapi16_sha256_context_finish() does: the hash of all the data,
    /// also for a finish that comes again.
    fn finish(&mut self) -> Result<[u8; Sha256::SIZE], uapi16_error> {
        self.process.check()?;
        self.context.finish(|context| Ok(context.finish().into()))
    }
}

/// Makes options for a manifest writer with the default features and no
/// syncing, and stores them in `ret_options`. The default features are those
/// of a manifest that lists none: UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID,
/// UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256,
/// UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_DEVICE and
/// UAPI16_FEATURE_HARDLINK. They are freed with
/// uapi16_manifest_options_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_new(ret_options: *mut *mut uapi16_manifest_options) -> c_int {
    let made = if ret_options.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_manifest_options::new())
    };
    // SAFETY: by the rules of the caller `ret_options` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_manifest_options::returned(made, ret_options, ErrorPlace::NONE) }
}

/// Sets the features to record to the `n_features` at `features`, and no
/// others. NULL or a count of 0 is none: the manifest records no features
/// then. A feature that comes twice is recorded once. UAPI16_FEATURE_NONE and
/// a number above INT_MAX are no feature at all, and fail with -EINVAL,
/// wherever they are in the list. If the list has neither, a feature that
/// this library doesn't have fails with -EOPNOTSUPP, as one of a later
/// library. A call that fails changes nothing. The entry it refused is the
/// first one that is UAPI16_FEATURE_NONE or above INT_MAX for -EINVAL, and
/// for -EOPNOTSUPP the first one that uapi16_feature_name() returns NULL
/// for. The features of partitions are taken here, and refused when a
/// manifest writer is made.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_set_features(
    options: *mut uapi16_manifest_options,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features, which do not change
    // during the call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let set = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.set_features(features.features()?));
    ErrorPlace::NONE.returned(set)
}

/// Adds the feature `feature` to the features to record, the default ones
/// of new options or those of uapi16_manifest_options_set_features(). It
/// fails for a number that is no feature as that call does.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_add_feature(
    options: *mut uapi16_manifest_options,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let added = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.add_feature(feature));
    ErrorPlace::NONE.returned(added)
}

/// Takes the feature `feature` out of the features to record. A feature
/// that this library doesn't have is not recorded anyway, and changes
/// nothing. UAPI16_FEATURE_NONE and a number above INT_MAX fail with
/// -EINVAL.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_remove_feature(
    options: *mut uapi16_manifest_options,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let removed = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.remove_feature(feature));
    ErrorPlace::NONE.returned(removed)
}

/// Sets whether the new file of uapi16_manifest_writer_create_at() is
/// written to disk before uapi16_manifest_writer_finish() returns, so that
/// a crash after that does not lose it. It is off unless set.
///
/// The file is synced before it gets its name, so that the name never
/// leads to a manifest that is not all on disk, and once more after it got
/// it, with the directory it is in, so that the name is on disk as well.
/// Nothing else is synced: uapi16_manifest_writer_open() writes to a
/// descriptor of the caller, which the caller syncs.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_set_sync(options: *mut uapi16_manifest_options, sync: bool) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let set = match options {
        Some(options) => options.set_sync(sync),
        None => Err(uapi16_error::misuse()),
    };
    ErrorPlace::NONE.returned(set)
}

/// Frees options. NULL is fine. Returns NULL, so that
/// `options = uapi16_manifest_options_free(options);` clears the pointer. A
/// writer that was made with them does not need them any more.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_options_free(
    options: *mut uapi16_manifest_options,
) -> *mut uapi16_manifest_options {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // were not freed, and nothing uses them after this call.
    unsafe { uapi16_manifest_options::free(options) }
}

/// Makes a writer for a new manifest file `name` in the directory
/// `dir_fd`, and stores it in `ret_writer`. The file appears when
/// uapi16_manifest_writer_finish() gives it its name, with the whole
/// manifest in it. Until then nothing has the name, and a writer that is
/// freed instead leaves nothing behind. The file holds the signed part from
/// uapi16_manifest_writer_finish_signed_part() on, see there.
///
/// The writer borrows `dir_fd` until it is freed: the caller keeps it open
/// until then, and closes it itself.
///
/// `name` is a path, and is taken as the bytes it is, which need not be
/// UTF-8. One with more than one component names a file in a directory
/// below `dir_fd`. The components on the way are opened one at a time,
/// each without following a symbolic link, and the file goes into the
/// directory its last component is in. A symbolic link on the way fails
/// with -ELOOP, and anything else on the way that is no directory with
/// -ENOTDIR. A name that names no file below `dir_fd` fails with -EINVAL
/// before anything is looked up: one that is empty or that ends in a
/// slash, "." or "..", an absolute one, and one with "." or ".." on the
/// way. For a file in a directory that is not below `dir_fd`, open that
/// directory and pass it as `dir_fd`.
///
/// This never replaces a file: where something has the name already, it
/// fails with UAPI16_ERROR_EXISTS. The name is checked again when the file
/// gets it. To write over a file, open it and use
/// uapi16_manifest_writer_open().
///
/// On FAT the new file gets the mode the mount gives every file, and it
/// can't be larger than 4 GiB, so a manifest there holds about 2e7 file
/// objects at most: uapi16_manifest_writer_finish() fails with EFBIG for
/// more. A tree with more than about 9e6 files that have several names
/// fails with EFBIG already while it is added.
///
/// The manifest of a large tree takes room on disk while it is built, in
/// the directory the file goes to. On a file system without O_TMPFILE, such
/// as FAT, the new file is in that directory under a temporary name until
/// uapi16_manifest_writer_finish().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_create_at(
    options: *const uapi16_manifest_options,
    dir_fd: c_int,
    name: *const c_char,
    ret_writer: *mut *mut uapi16_manifest_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing changes during the call.
    let options = unsafe { options.as_ref() };
    // SAFETY: by the rules of the caller `dir_fd` is open during the call
    // unless it is negative.
    let dir = unsafe { Descriptor::new(dir_fd) };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // A writer that nobody takes would be dropped, so no place for it is
    // no call. Neither is a place for the error that holds something.
    let made = match options {
        // SAFETY: by the rules of the caller `dir_fd` stays open until the
        // writer is freed, which is when it is dropped.
        Some(options) if !ret_writer.is_null() && reterr_error.is_clear() => unsafe { options.create_at(dir, name) },
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_writer::returned(made, ret_writer, reterr_error) }
}

/// Makes a writer for a manifest that is written to the descriptor `fd`, and
/// stores it in `ret_writer`. Nothing is written before
/// uapi16_manifest_writer_finish(), or before
/// uapi16_manifest_writer_finish_signed_part(), which writes the signed part,
/// and what that wrote stays on `fd` whatever comes after. The manifest is
/// complete once uapi16_manifest_writer_finish() returns 0. The writer borrows
/// `fd` until it is freed: the caller keeps it open until then, and closes it
/// itself.
///
/// The manifest of a large tree takes room on disk while it is built, in
/// the directory TMPDIR names, or in /var/tmp where it names none. Where it
/// is on FAT, which can't hold a file of more than 4 GiB, a manifest of
/// more than about 3e7 file objects fails with EFBIG, and a tree with
/// more than about 9e6 files that have several names fails with EFBIG
/// already while it is added. A TMPDIR that is set is used as it is. It has
/// to be a directory the caller trusts, since whoever controls it can
/// change the manifest.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_open(
    options: *const uapi16_manifest_options,
    fd: c_int,
    ret_writer: *mut *mut uapi16_manifest_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing changes during the call.
    let options = unsafe { options.as_ref() };
    // SAFETY: by the rules of the caller `fd` is open during the call
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // A writer that nobody takes would be dropped, so no place for it is
    // no call. Neither is a place for the error that holds something.
    let made = match options {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        Some(options) if !ret_writer.is_null() && reterr_error.is_clear() => unsafe { options.open(fd) },
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_writer::returned(made, ret_writer, reterr_error) }
}

/// Adds the file object `object`. It is checked as a writer of records checks
/// a file object, but for where it comes, which
/// uapi16_manifest_writer_finish() checks. An object that is refused is not
/// added, and the writer is as it was. The writer keeps a copy: the caller
/// can change the object, add it again under another name, or free it.
///
/// The objects can come in any order. The object with the empty name is the
/// root, and says what the root directory and its file system are like, and
/// when the manifest may be used: the window of the root is that of the
/// whole manifest. The manifest records the features of the options and
/// declares the code point order, whatever order the root declares. A root
/// with other features than those of the options or the default ones, which
/// a root that lists none has, is refused with UAPI16_ERROR_MANIFEST, and so
/// is one with a GPT disk UUID, as a tree has none: uapi16_writer_begin()
/// writes one. So the root of a reader goes in as it is where the options
/// record its features. The first object of a directory says what the
/// directory is like, but for its window, which comes from the object that
/// has one: the walk of uapi16_manifest_writer_add_tree() reads none, so a
/// root or a directory with a window that is added after the walk keeps
/// what the walk read of it. Two equal objects of one name are listed once,
/// and two that differ and are not both directories are
/// UAPI16_ERROR_DUPLICATE, from uapi16_manifest_writer_finish(), as are two
/// objects of a directory with different windows.
///
/// Objects with the same token are names of one file, and say the same
/// about it. One that does not fails the add with
/// UAPI16_ERROR_HARDLINK_MISMATCH, and uapi16_error_hardlink_path() names the
/// first of them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_object(
    writer: *mut uapi16_manifest_writer,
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
    let added = match (writer, object) {
        (Some(writer), Some(object)) if reterr_error.is_clear() => writer.add_object(object),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Walks the directory `top_fd` and everything below it as the root, and
/// adds what it finds. `flags` is a set of uapi16_add_flag_t, and a bit that
/// is no flag of this library fails with -EOPNOTSUPP, as a flag of a later
/// one, after a `top_fd` that is negative fails with -EBADF.
/// uapi16_manifest_writer_add_object() may come before and after, and a
/// writer takes one walk: a second one fails with -EINVAL, as does one after
/// uapi16_manifest_writer_finish_signed_part(). The writer reads `top_fd`
/// during the call only.
///
/// Symbolic links are recorded and never followed. Mount points are not
/// crossed unless UAPI16_ADD_CROSS_MOUNTS is given: one that is a
/// directory is written as an empty directory. The walk mounts nothing: an
/// automount point that nothing is mounted on yet is written as an empty
/// directory with its own attributes, with any flags. There is one known
/// limit. The walk looks at a directory before it opens it, and a
/// directory that becomes an automount point in between has its file
/// system mounted by that open. The walk fails with UAPI16_ERROR_CHANGED
/// then. That takes someone who can mount in the mount namespace of the
/// caller, or an automount unit that is started at that moment.
///
/// A file that changes while it is read fails with UAPI16_ERROR_CHANGED,
/// where its size, its times or its number of links show the change.
///
/// Where the features record UAPI16_FEATURE_FLAG_HIDDEN,
/// UAPI16_FEATURE_FLAG_SYSTEM or UAPI16_FEATURE_FLAG_ARCHIVE, a tree on a
/// file system without DOS attributes fails before anything is read, unless
/// `flags` has UAPI16_ADD_ONLY_AVAILABLE_FEATURES, which drops them.
///
/// A regular file whose data is hashed, or that is opened for its inode
/// flags or its DOS attributes, is opened again through its handle: with
/// O_EMPTYPATH where the kernel has it, and through the link /proc has for
/// the handle where it does not, which has to lead to the file. Without
/// either, the walk fails at the file with UAPI16_ERROR_IO and ENOSYS. A
/// directory is opened by its name, and `top_fd` as "." in itself, which
/// takes no /proc.
///
/// The data of a regular file of more than 1 TiB is not hashed. Where the
/// manifest records hashes, or hard links and the file has more than one
/// name, the walk fails at such a file with UAPI16_ERROR_IO and EFBIG,
/// before anything is read of it.
///
/// A walk of the directory the new file of uapi16_manifest_writer_create_at()
/// is in passes over what the manifest keeps there, and over the new file
/// under its temporary name. On a file system without O_TMPFILE, such as
/// FAT, a manifest that is created inside the tree it describes can make the
/// walk of a large tree fail with UAPI16_ERROR_CHANGED, since the room it
/// takes changes its own directory while the walk reads it.
///
/// A `top_fd` that is not a directory fails with UAPI16_ERROR_NOT_DIRECTORY
/// before the walk, as does one whose status can't be read, and the writer
/// is as it was: nothing was walked. A walk that fails ends the writer, the
/// one add that does not leave it as it was: a walk can't be undone. It gives
/// back the scratch files of what it kept of the tree, which empties them, and
/// gives up the new file of uapi16_manifest_writer_create_at(), at once, so
/// that nothing of a manifest of half a tree is written or signed. Every later
/// call but uapi16_manifest_writer_free() fails with UAPI16_ERROR_ENDED,
/// uapi16_manifest_writer_finish() included.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_tree(
    writer: *mut uapi16_manifest_writer,
    top_fd: c_int,
    flags: uapi16_add_flags_t,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    // SAFETY: by the rules of the caller `top_fd` is open during the call
    // unless it is negative.
    let top = unsafe { Descriptor::new(top_fd) };
    let added = match writer {
        Some(writer) if reterr_error.is_clear() => writer.add_tree(top, flags),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Writes the signed part of the manifest, the root and the file objects,
/// after the checks of uapi16_manifest_writer_finish(), and stores a report
/// of what the manifest lists in `ret_report`, unless that is NULL. A caller
/// can refuse an incomplete manifest by its counts before it signs it, such
/// as one that uapi16_manifest_report_entries_omitted() says a graceful
/// walk left something out of. The report is the one
/// uapi16_manifest_writer_finish() gives.
///
/// Unless `fn` is NULL, the writer hands the signed part to `fn` with
/// `userdata` as it writes it: in order, each byte once, in pieces that are
/// never empty and never larger than UAPI16_RECORD_SIZE_MAX. A signer takes
/// the digest of the signed part in `fn`, makes its signatures over it, and
/// adds their signature objects with uapi16_manifest_writer_add_signature().
/// uapi16_manifest_writer_finish() writes them and the trailer. `fn` runs
/// inside this call only, and returns and fails as uapi16_reader_open()
/// says: a negative errno fails this call with UAPI16_ERROR_CALLBACK. It
/// may use the library on other objects, but not on the writer, its free
/// function included, as the rules at the top say.
///
/// Adds fail with -EINVAL after this. A second call does nothing, never
/// calls `fn`, and returns what the first one returned: 0 with a report of
/// its own, or the error of the first one. A call that fails finishes the
/// writer: uapi16_manifest_writer_finish() returns its error too, and
/// anything else fails with UAPI16_ERROR_ENDED. It gives back the scratch
/// files, as a successful call does, and gives up the new file of
/// uapi16_manifest_writer_create_at().
///
/// The signed part is in the new file of uapi16_manifest_writer_create_at()
/// now, which still has no name until uapi16_manifest_writer_finish():
/// where the file system has O_TMPFILE, the file goes away if the process
/// dies in between. Where it has not, as on FAT, the file has a temporary
/// name until then, which stays behind if the process dies. The signer, and
/// any prompt for a PIN it shows, run in between. The signed part is on the
/// descriptor of uapi16_manifest_writer_open() now as well, and stays there
/// whatever comes after.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_finish_signed_part(
    writer: *mut uapi16_manifest_writer,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let ended = match writer {
        Some(writer) if reterr_error.is_clear() => {
            // SAFETY: by the rules of the caller `fn` is NULL or a callback
            // as uapi16_signed_part_fn_t says, which takes `userdata`
            // during the call.
            let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
            writer.finish_signed_part(callback)
        }
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(ended, ret_report, reterr_error) }
}

/// Adds the signature object `signature`, which
/// uapi16_manifest_writer_finish() writes behind the signed part. It is
/// encoded now, so one that makes a record too large fails here with
/// UAPI16_ERROR_TOO_LARGE, naming the record it would have been, and one that
/// is refused is not added. One that is the same as one added before is not
/// added again. The writer keeps a copy: the caller can change the signature
/// object, or free it. Fails with -EINVAL before
/// uapi16_manifest_writer_finish_signed_part().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_signature(
    writer: *mut uapi16_manifest_writer,
    signature: *const uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `signature` is NULL or an
    // object that nothing changes during it.
    let (writer, signature) = unsafe { (writer.as_mut(), signature.as_ref()) };
    let added = match (writer, signature) {
        (Some(writer), Some(signature)) if reterr_error.is_clear() => writer.add_signature(signature),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Writes the manifest, and stores a report of what it lists in `ret_report`,
/// unless that is NULL: the signed part, where
/// uapi16_manifest_writer_finish_signed_part() did not write it, then the
/// signature objects of uapi16_manifest_writer_add_signature() and the
/// trailer. With uapi16_manifest_writer_create_at() the file gets its name
/// now, unless something took the name since, which is
/// UAPI16_ERROR_EXISTS. Where something fails once the file has its name,
/// such as the sync of its directory, the file keeps the name, and the
/// call fails all the same.
///
/// What the adds left open fails here: two different files under one
/// name, a directory that was not added where the features need it, a file
/// that is not a directory and that files were added below, and a record
/// that is too large.
///
/// The writer is finished after this, whether it succeeded or failed. A
/// later finish writes nothing and returns what this one returned, with a
/// report of its own in `ret_report`. Every later add fails with
/// UAPI16_ERROR_ENDED, and uapi16_manifest_writer_free() frees it. After
/// uapi16_manifest_writer_finish_signed_part() that failed, this returns its
/// error, and after a walk that failed, UAPI16_ERROR_ENDED.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_finish(
    writer: *mut uapi16_manifest_writer,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish(),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(finished, ret_report, reterr_error) }
}

/// Frees a writer. One that was not finished writes nothing more and leaves
/// no file behind. What uapi16_manifest_writer_finish_signed_part() wrote to
/// the descriptor of uapi16_manifest_writer_open() stays there, and is no
/// manifest: it has no trailer. NULL is fine. Returns NULL. The descriptor
/// of the caller stays open.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_writer_free(writer: *mut uapi16_manifest_writer) -> *mut uapi16_manifest_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_writer::free(writer) }
}

/// Stores in `ret_files` how many regular files the manifest lists.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_files(report: *const uapi16_manifest_report, ret_files: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_files` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_files, |report| Ok(report.report.files())) }
}

/// Stores in `ret_directories` how many directories the manifest lists, the
/// root among them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_directories(
    report: *const uapi16_manifest_report,
    ret_directories: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_directories` is NULL or valid for the write of what
    // is stored there.
    unsafe { uapi16_manifest_report::read(report, ret_directories, |report| Ok(report.report.directories())) }
}

/// Stores in `ret_others` how many other files the manifest lists: symbolic
/// links, FIFOs, device nodes and sockets.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_others(
    report: *const uapi16_manifest_report,
    ret_others: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_others` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_others, |report| Ok(report.report.others())) }
}

/// Stores in `ret_bytes` the sizes of the regular files, added up. The data of
/// a file with more than one name counts for each.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_bytes(report: *const uapi16_manifest_report, ret_bytes: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_bytes` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_bytes, |report| Ok(report.report.bytes())) }
}

/// Stores in `ret_entries_omitted` how many files UAPI16_ADD_GRACEFUL left
/// out, a directory with everything below it as one: those a manifest can't
/// hold as they are, with a name or the name of an extended attribute it
/// can't hold, or automount points of which the open file is to be read,
/// those the walk may not open, list or read, and those whose extended
/// attributes, inode flags or DOS attributes it may not read where the
/// manifest records them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_entries_omitted(
    report: *const uapi16_manifest_report,
    ret_entries_omitted: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_entries_omitted` is NULL or valid for the write of
    // what is stored there.
    unsafe {
        uapi16_manifest_report::read(report, ret_entries_omitted, |report| {
            Ok(report.report.entries_omitted())
        })
    }
}

/// Stores in `ret_fields_omitted` how many fields were left out of the file
/// objects, which have a value that can't be read or that a manifest can't
/// hold: the names of owners that the user database does not have, the user
/// and group IDs 65535 and 4294967295, modification times before 1970 or
/// after 2554, the hash of the data of a regular file that a walk with
/// UAPI16_ADD_GRACEFUL may not read, and a UUID or a volume serial number of
/// a file system that the kernel doesn't tell, see UAPI16_FEATURE_FS_UUID.
/// One that the file system doesn't have is not counted, and neither is a
/// field of a feature that UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_fields_omitted(
    report: *const uapi16_manifest_report,
    ret_fields_omitted: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_fields_omitted` is NULL or valid for the write of
    // what is stored there.
    unsafe { uapi16_manifest_report::read(report, ret_fields_omitted, |report| Ok(report.report.fields_omitted())) }
}

/// Whether the feature `feature` was asked for and
/// UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped it from the manifest, as a file
/// system of the walk can't provide it. The manifest does not declare it then,
/// and no file object has its fields. false without the flag, for a feature
/// this library doesn't have, for UAPI16_FEATURE_NONE and for NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_report_feature_dropped(
    report: *const uapi16_manifest_report,
    feature: FeatureNumber,
) -> bool {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed.
    let report = unsafe { report.as_ref() };
    let feature = uapi16_feature_t::rust_of(feature);
    matches!((report, feature), (Some(report), Some(feature)) if report.report.features_dropped().contains(feature))
}

/// Frees a report. NULL is fine. Returns NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_report_free(report: *mut uapi16_manifest_report) -> *mut uapi16_manifest_report {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_report::free(report) }
}

/// Makes a reader of the manifest that the descriptor `fd` holds, and stores
/// it in `ret_reader`. It reads nothing: uapi16_reader_next() reads the root
/// first, and whatever is wrong with the manifest comes from there, as it
/// does where the descriptor holds nothing at all. The reader borrows `fd`
/// until it is freed: the caller keeps it open until then, and closes it
/// itself. A descriptor that does not block, such as a pipe that an event
/// loop waits on, works as well: where it has nothing right now,
/// uapi16_reader_next() returns -EAGAIN, and reads on with the next call.
///
/// Unless `fn` is NULL, the reader hands the signed part of the manifest to
/// `fn` with `userdata` as it reads it. The signed part is what the
/// signature objects sign: all that comes before the record separator of
/// the first of them, or in a manifest without one all that comes before
/// the record separator of the trailer. Those are the bytes as they are,
/// from the first one on: the record separators, empty records and
/// whitespace, and the objects of other media types that the reader passes
/// over. A caller verifies a signature with a hash of what `fn` gets. A
/// tool that derives the UUID or the volume serial number of a file system
/// from the manifest, as mkfs.erofs does, takes the SHA-256 hash of the same
/// bytes, so that the identifier stays when the manifest is signed.
///
/// `fn` gets them in order, each byte once, in pieces that are never empty
/// and never larger than UAPI16_RECORD_SIZE_MAX, so that an int holds the
/// size of each, as BIO_write() wants. It gets a piece once the reader took
/// what the piece belongs to, a record or what is between records, and
/// never anything past the signed part. The pieces are in a buffer of the
/// reader, never in memory of the caller. Once uapi16_reader_next() returned
/// UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END, `fn` has had all of the
/// signed part.
///
/// `fn` runs inside uapi16_reader_next(), on the thread that calls it, and
/// in no other call. It returns 0, or any other number that is not
/// negative, where it took the piece. A negative errno fails that
/// uapi16_reader_next() with UAPI16_ERROR_CALLBACK and that errno, and ends
/// the reader as a read that fails does: every later read fails with
/// UAPI16_ERROR_ENDED. -EAGAIN, -EWOULDBLOCK and -EINTR, which say that
/// nothing was lost, and a number below -4095 become -EIO, and the error
/// says what `fn` returned. So `userdata` lives until the reader is freed
/// or ended. `fn` may use the library on other objects, such as
/// uapi16_sha256_context_update() on its hash, but not on the reader, its free
/// function included, nor on anything the reader owns, such as the root
/// that uapi16_reader_root() returns, and it does not touch `*ret_object`
/// of the uapi16_reader_next() that runs it, as the rules at the top say.
/// It returns as functions do: no longjmp() out of it, and no C++
/// exception through it, which ends the process.
///
/// Nothing the reader hands out is checked against a signature. What the
/// objects say counts once a signature checked out over what `fn` got and
/// uapi16_reader_next() returned UAPI16_READ_END: the reader can still
/// refuse the manifest after UAPI16_READ_SIGNATURES_BEGIN, such as for a
/// trailer that is none. A manifest that comes to UAPI16_READ_END without
/// UAPI16_READ_SIGNATURES_BEGIN is not signed.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_open(
    fd: c_int,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_reader: *mut *mut uapi16_reader,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if !ret_reader.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // reader is freed, which is when it is dropped.
        unsafe { uapi16_reader::open(fd, callback) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, reterr_error) }
}

/// Makes a reader of the manifest of the `size` bytes at `data`, and stores
/// it in `ret_reader`. It reads nothing, as uapi16_reader_open() does. The
/// reader borrows the bytes and reads them a piece at a time, as it reads a
/// descriptor, and never copies all of them: the caller keeps them alive and
/// unchanged until uapi16_reader_free() returns, and it is the caller's
/// bug to free them or change them earlier. Nothing the reader hands out
/// points into them, so the file objects it read and the errors stay once
/// the bytes are gone. The reader is a reader as any other, and never
/// waits for more. A call that fails leaves the bytes with the caller.
///
/// Unless `fn` is NULL, the reader hands the signed part of the manifest to
/// `fn` with `userdata` as uapi16_reader_open() says. The pieces are in the
/// buffer of the reader, not in the bytes of the caller, so the bytes that
/// `fn` gets are the bytes the reader read.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_open_memory(
    data: *const c_void,
    size: usize,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_reader: *mut *mut uapi16_reader,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes, which do not change until the reader that the call
    // makes is freed, or until the call returns where it makes none.
    let bytes = unsafe { Bytes::new(data, size) };
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if !ret_reader.is_null() && reterr_error.is_clear() {
        bytes.get().map(|bytes| {
            // SAFETY: the bytes stay where they are and as they are until
            // the reader is freed, which is when it is dropped, as the
            // caller says.
            unsafe { uapi16_reader::open_memory(bytes, callback) }
        })
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, reterr_error) }
}

/// Makes a reader that has no input of its own, and stores it in
/// `ret_reader`: its caller feeds it the manifest with uapi16_reader_feed(),
/// and says that it ended with uapi16_reader_feed_end(). It is for bytes
/// that come in callbacks of the caller, such as those of a download. Where
/// the reader needs more of them, uapi16_reader_next() returns -EAGAIN, as
/// for a descriptor that does not block, and reads on once it was fed. It
/// returns UAPI16_READ_END only after uapi16_reader_feed_end(): nothing may
/// follow the trailer, so the trailer is the last record only once the
/// input ended. Unless `fn` is NULL, the reader hands the signed part to
/// `fn` with `userdata`, as uapi16_reader_open() says.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_new(
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_reader: *mut *mut uapi16_reader,
) -> c_int {
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if ret_reader.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_reader::new(callback))
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, ErrorPlace::NONE) }
}

/// Gives a reader of uapi16_reader_new() the `size` bytes at `data`, or as
/// many of them as it takes now, and stores how many it took in
/// `ret_taken`. It takes them up to the end of the record it reads, so it
/// never keeps more than one record: the caller keeps the rest. Once it
/// took the end of a record it takes none until uapi16_reader_next() or
/// uapi16_reader_next_signature() returned -EAGAIN: then the reader has done
/// all it could with what it has, and the caller gives it the rest. The
/// bytes are copied, and the call reads nothing, so nothing about the
/// manifest fails it: what is wrong with it comes from the next read. It
/// never runs the callback of the reader.
///
/// Fails with -EINVAL where `reader` or `ret_taken` is NULL, where `data`
/// is NULL and `size` is not 0, for a reader that has an input of its own,
/// and after uapi16_reader_feed_end(), and with -ESTALE, the errno of
/// UAPI16_ERROR_ENDED, where a read failed and ended the reader. It stores
/// no error.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_feed(
    reader: *mut uapi16_reader,
    data: *const c_void,
    size: usize,
    ret_taken: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes during the call.
    let bytes = unsafe { Bytes::new(data, size) };
    // SAFETY: by the rules of the caller `ret_taken` is NULL or valid for the
    // write of a size.
    let ret_taken = unsafe { Place::new(ret_taken) };
    let fed = match (reader, ret_taken.needed()) {
        (Some(reader), Ok(ret_taken)) => bytes
            .get()
            .and_then(|bytes| reader.feed(bytes))
            .map(|taken| ret_taken.store(taken)),
        _ => Err(uapi16_error::misuse()),
    };
    ErrorPlace::NONE.returned(fed)
}

/// Says that the input of a reader of uapi16_reader_new() ended: the reader
/// reads what it was fed to its end, and takes nothing more. A record that
/// is cut there is one of a manifest that is not complete. A second call
/// changes nothing. Fails with -EINVAL for NULL and for a reader that has
/// an input of its own.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_feed_end(reader: *mut uapi16_reader) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, uapi16_reader::feed_end) }
}

/// Stores the root of the manifest in `ret_root`: an object with the empty
/// name. It belongs to the reader and lives until the reader is freed.
/// -ENODATA before uapi16_reader_next() returned UAPI16_READ_ROOT.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_root(
    reader: *const uapi16_reader,
    ret_root: *mut *const uapi16_file_object,
) -> c_int {
    let root = |reference: &uapi16_reader| {
        reference.process.check()?;
        if !reference.has_root {
            return Err(uapi16_error::absent());
        }
        // SAFETY: `reference` is the object at `reader`, so its root is in
        // bounds of it. The pointer comes from `reader` itself and not from
        // `reference`: the caller keeps it, and the next call that changes
        // the reader takes the reader as a whole, which ends every pointer
        // that came from an earlier reference to it. The root does not
        // change once the reader has it.
        Ok(unsafe { &raw const (*reader).root })
    };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing changes during the call, and `ret_root` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_reader::read(reader, ret_root, root) }
}

/// Reads on, and returns what it read as a uapi16_read_t, or a negative
/// errno:
///
/// - UAPI16_READ_ROOT: the root was read and checked. This comes first,
///   once, and uapi16_reader_root() has the root from now on.
/// - UAPI16_READ_FILE: one file object, which is in `*ret_object`.
/// - UAPI16_READ_SIGNATURES_BEGIN: the file objects have ended, and signature
///   objects follow. The next call passes over them, and checks them.
/// - UAPI16_READ_END: the trailer was read and checked, and the manifest is
///   complete. Every later call returns this again.
/// - -EAGAIN: the descriptor does not block and has nothing right now, or
///   a fed reader needs to be fed, see uapi16_reader_feed(). The reader
///   lost nothing, and reads on with the next call. This is the one failure
///   that stores no error in `reterr_error`: a loop that waits for the
///   descriptor or the bytes gets it once a record, and passes the same
///   pointer to NULL again.
///
/// `ret_object` points to NULL or to a file object of the caller. Where it
/// points to NULL, a file object that is read is stored there as a new object.
/// Where it points to an object, that object is cleared and filled again,
/// and nothing of what it held before is left: the strings and bytes its
/// getters returned before are gone with it. So one object serves a whole
/// loop, as the buffer of getline() does. A call that reads no file object
/// leaves `*ret_object` as it is, one that returns UAPI16_READ_ROOT as well:
/// the root is no object of the caller. The object stays the caller's, to
/// free with uapi16_file_object_free(), also after a call that failed.
///
/// A name that comes again right after itself, or right after the entries
/// of the directory it names, fails the read with UAPI16_ERROR_MANIFEST,
/// and so does one that comes again later in a manifest that declares an
/// order. In a manifest that declares no order, the reader does not find a
/// name that comes again later, and hands it out once more. The
/// specification says a consumer should refuse a name that comes twice: a
/// caller that builds a tree from the file objects finds such a name
/// itself, or refuses a manifest whose root declares no order, see
/// uapi16_file_object_order(). Where a directory comes again so, its later
/// record gives the window of validity that the entries that follow it
/// inherit.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_next(
    reader: *mut uapi16_reader,
    ret_object: *mut *mut uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `ret_object` is NULL or valid for the
    // read and the write of a pointer, which is NULL or a file object that
    // nothing else uses during the call.
    let kept = unsafe { Refill::new(ret_object) };
    let read = match (reader, kept) {
        (Some(reader), Some(kept)) if reterr_error.is_clear() => reader.next(kept),
        _ => Err(uapi16_error::misuse().into()),
    };
    reterr_error.read(read)
}

/// Reads the next signature object, and returns what it read as a
/// uapi16_read_t, or a negative errno:
///
/// - UAPI16_READ_SIGNATURE: one signature object, which is in
///   `*ret_signature`.
/// - UAPI16_READ_END: the trailer was read and checked, and the manifest is
///   complete. Every later call returns this again.
/// - -EAGAIN, without an error in `reterr_error`, as of
///   uapi16_reader_next().
///
/// The signature objects come after the file objects: a call before
/// uapi16_reader_next() returned UAPI16_READ_SIGNATURES_BEGIN or
/// UAPI16_READ_END fails with -EINVAL. `ret_signature` points to NULL or to a
/// signature object of the caller, and is used as uapi16_reader_next() uses
/// its `ret_signature`. The object is freed with
/// uapi16_signature_object_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_next_signature(
    reader: *mut uapi16_reader,
    ret_signature: *mut *mut uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the read and the write of a pointer, which is NULL or a signature object
    // that nothing else uses during the call.
    let kept = unsafe { Refill::new(ret_signature) };
    let read = match (reader, kept) {
        (Some(reader), Some(kept)) if reterr_error.is_clear() => reader.next_signature(kept),
        _ => Err(uapi16_error::misuse().into()),
    };
    reterr_error.read(read)
}

/// Frees a reader, and its root with it. NULL is fine. Returns NULL. The
/// descriptor of the caller stays open.
#[no_mangle]
unsafe extern "C" fn uapi16_reader_free(reader: *mut uapi16_reader) -> *mut uapi16_reader {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_reader::free(reader) }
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
unsafe extern "C" fn uapi16_writer_begin(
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
unsafe extern "C" fn uapi16_writer_begin_signatures(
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
unsafe extern "C" fn uapi16_writer_write_file(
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
unsafe extern "C" fn uapi16_writer_write_signature(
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
unsafe extern "C" fn uapi16_writer_finish(writer: *mut uapi16_writer, reterr_error: *mut *mut uapi16_error) -> c_int {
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
unsafe extern "C" fn uapi16_writer_free(writer: *mut uapi16_writer) -> *mut uapi16_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_writer::free(writer) }
}

/// Makes a signature object of the mechanism `mechanism`, without a key and
/// without data, and stores it in `ret_signature`. The specification has
/// "openpgp" and "pkcs7".
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_new(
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

/// Stores how the signature was made in `ret_mechanism`: its mechanism. The
/// string belongs to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_mechanism(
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
unsafe extern "C" fn uapi16_signature_object_set_key(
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
unsafe extern "C" fn uapi16_signature_object_key(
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
unsafe extern "C" fn uapi16_signature_object_set_data(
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
unsafe extern "C" fn uapi16_signature_object_data(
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
unsafe extern "C" fn uapi16_signature_object_free(
    signature: *mut uapi16_signature_object,
) -> *mut uapi16_signature_object {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_signature_object::free(signature) }
}

/// Makes a file object for the regular file `name` that says nothing else
/// about it, and stores it in `ret_object`. `name` is the path of the file
/// below the root of the tree, as a manifest has it: components separated by
/// single slashes, none of them empty, "." or "..". The empty string makes
/// the root, a directory that says nothing but that the manifest records the
/// default features and declares the code point order: a writer of records
/// then refuses a name that comes after one it sorts before, and so one that
/// comes twice. A caller that writes the file objects in an order of its own
/// takes the order away with uapi16_file_object_set_order() and
/// UAPI16_ORDER_NONE. A name that a manifest can't hold fails with
/// UAPI16_ERROR_INVALID_ARGUMENT, and uapi16_error_name_problem() says which
/// rule it breaks.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_new(
    name: *const c_char,
    ret_object: *mut *mut uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let made = if !ret_object.is_null() && reterr_error.is_clear() {
        uapi16_file_object::new(name)
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_object` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_file_object::returned(made, ret_object, reterr_error) }
}

/// Frees a file object. NULL is fine. Returns NULL. An object of
/// uapi16_reader_root() belongs to its reader and is not freed with this.
#[no_mangle]
unsafe extern "C" fn uapi16_file_object_free(object: *mut uapi16_file_object) -> *mut uapi16_file_object {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_file_object::free(object) }
}

/// Gives the object the name `name`, which uapi16_file_object_new() checks
/// the same way. The names of one file carry the same fields: a caller adds
/// the object under one name, sets the next name and adds it again. A name
/// that is refused leaves the object as it was. The root keeps its name, and
/// no other object takes the empty one: both fail with -EINVAL.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_name(
    object: *mut uapi16_file_object,
    name: *const c_char,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { object.as_mut() };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let set = match object {
        Some(object) if reterr_error.is_clear() => object.set_name(name),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// Stores the name of the file in `ret_name`: its path below the root. The
/// root is the empty string. The string belongs to the object and lives until
/// the name is set again or the object is freed.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_name(object: *const uapi16_file_object, ret_name: *mut *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_name` is NULL or valid for the
    // write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_name, uapi16_file_object::name) }
}

/// Sets the type of the file from an `st_mode` as stat() gives it: S_IFREG,
/// S_IFDIR, S_IFLNK, S_IFIFO, S_IFCHR, S_IFBLK or S_IFSOCK. Only the bits of
/// the file type are read, and bits that are none of these fail with
/// -EINVAL. The root is a directory: S_IFDIR is fine for it, and any other
/// type fails with -EINVAL. A size and a hash that follow from the contents
/// objects are filled in again then, as a reader fills them in, where the
/// type has data.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_type(object: *mut uapi16_file_object, st_mode: u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_type(st_mode)) }
}

/// Stores the type of the file in `ret_type`, as the bits of the file type in
/// an `st_mode`. An object that was given none is a regular file.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_type(object: *const uapi16_file_object, ret_type: *mut u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_type` is NULL or valid for the
    // write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_type, |object| Ok(object.file()?.inode_type().st_mode())) }
}

/// Sets the access mode from an `st_mode` as stat() gives it: the permission
/// bits with the set-user-ID, the set-group-ID and the sticky bit. The bits
/// of the file type are not read, and any other bit fails with -EINVAL.
/// UAPI16_MODE_NONE takes the mode away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_mode(object: *mut uapi16_file_object, st_mode: u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_mode(st_mode)) }
}

/// Stores the access mode in `ret_mode`: the permission bits with the
/// set-user-ID, the set-group-ID and the sticky bit, and no bits of a file
/// type.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_mode(object: *const uapi16_file_object, ret_mode: *mut u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_mode` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_mode, |object| {
            object.inode()?.mode().map(Mode::bits).ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the user ID of the owner. UAPI16_ID_NONE takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_uid(object: *mut uapi16_file_object, uid: u32) -> c_int {
    let uid = (uid != UAPI16_ID_NONE).then_some(uid);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.inode_mut().map(|inode| inode.set_uid(uid))) }
}

/// Stores the user ID of the owner in `ret_uid`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_uid(object: *const uapi16_file_object, ret_uid: *mut u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_uid` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_uid, |object| {
            object.inode()?.uid().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the group ID of the owner. UAPI16_ID_NONE takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gid(object: *mut uapi16_file_object, gid: u32) -> c_int {
    let gid = (gid != UAPI16_ID_NONE).then_some(gid);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.inode_mut().map(|inode| inode.set_gid(gid))) }
}

/// Stores the group ID of the owner in `ret_gid`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gid(object: *const uapi16_file_object, ret_gid: *mut u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gid` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_gid, |object| {
            object.inode()?.gid().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the name of the owning user. NULL takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_user_name(object: *mut uapi16_file_object, name: *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_user_name(name)) }
}

/// Stores the name of the owning user in `ret_user_name`. The string belongs
/// to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_user_name(
    object: *const uapi16_file_object,
    ret_user_name: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_user_name` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_user_name, uapi16_file_object::user_name) }
}

/// Sets the name of the owning group. NULL takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_group_name(object: *mut uapi16_file_object, name: *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_group_name(name)) }
}

/// Stores the name of the owning group in `ret_group_name`. The string belongs
/// to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_group_name(
    object: *const uapi16_file_object,
    ret_group_name: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_group_name` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_group_name, uapi16_file_object::group_name) }
}

/// Sets the modification time, in nanoseconds since 1970. UAPI16_TIME_NONE,
/// a time no manifest has, takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_mtime_nsec(object: *mut uapi16_file_object, nsec: u64) -> c_int {
    let nsec = (nsec != UAPI16_TIME_NONE).then_some(nsec);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.inode_mut().map(|inode| inode.set_mtime_nsec(nsec))
        })
    }
}

/// Stores the modification time in `ret_mtime_nsec`, in nanoseconds since
/// 1970.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_mtime_nsec(
    object: *const uapi16_file_object,
    ret_mtime_nsec: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_mtime_nsec` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_mtime_nsec, |object| {
            object.inode()?.mtime_nsec().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the size of the data in bytes. For a symbolic link that is the
/// length of its target. UAPI16_SIZE_NONE, a size no manifest has, takes it
/// away. A size and a hash that follow from the contents objects are filled
/// in again then, as a reader fills them in, so a size can stay after
/// UAPI16_SIZE_NONE, though the object no longer gives it.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_size(object: *mut uapi16_file_object, size: u64) -> c_int {
    let size = size_in(size);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_size(size))) }
}

/// Stores the size of the data in `ret_size`, in bytes.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_size(object: *const uapi16_file_object, ret_size: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_size` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_size, |object| {
            object.file()?.size().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the SHA-256 hash of the data to the one at `sha256`. NULL takes it
/// away. A size and a hash that follow from the contents objects are filled
/// in again then, as a reader fills them in.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_sha256(
    object: *mut uapi16_file_object,
    sha256: *const uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or valid for the
    // read of a hash, which is its bytes.
    let sha256 = unsafe { sha256.cast::<[u8; UAPI16_SHA256_SIZE]>().as_ref() };
    let sha256 = sha256.map(|sha256| Sha256::from(*sha256));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_sha256(sha256))) }
}

/// Stores the SHA-256 hash of the data in `ret_sha256`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_sha256(
    object: *const uapi16_file_object,
    ret_sha256: *mut uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_sha256` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_sha256.cast::<[u8; UAPI16_SHA256_SIZE]>(), |object| {
            object
                .file()?
                .sha256()
                .map(<[u8; Sha256::SIZE]>::from)
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the major number of a device node. UAPI16_DEVICE_NONE, a number no
/// manifest has, takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_major(object: *mut uapi16_file_object, major: u64) -> c_int {
    let major = (major != UAPI16_DEVICE_NONE).then_some(major);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_major(major))) }
}

/// Stores the major number of a device node in `ret_major`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_major(object: *const uapi16_file_object, ret_major: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_major` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_major, |object| {
            object.file()?.major().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the minor number of a device node. UAPI16_DEVICE_NONE, a number no
/// manifest has, takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_minor(object: *mut uapi16_file_object, minor: u64) -> c_int {
    let minor = (minor != UAPI16_DEVICE_NONE).then_some(minor);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_minor(minor))) }
}

/// Stores the minor number of a device node in `ret_minor`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_minor(object: *const uapi16_file_object, ret_minor: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_minor` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_minor, |object| {
            object.file()?.minor().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the token of the file. The objects that carry the same token are
/// names of one file. Any number but 0 is a token, and
/// UAPI16_INODE_TOKEN_NONE takes the token away.
/// uapi16_manifest_writer_add_object() takes the numbers of the caller as
/// they are and gives the files the numbers the specification asks for.
/// uapi16_writer_write_file() writes the token as it is, so its caller numbers
/// the files itself: from 1, in the order they first come in the manifest.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_inode_token(
    object: *mut uapi16_file_object,
    token: uapi16_inode_token_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_inode_token(token)) }
}

/// Stores the token of the file in `ret_inode_token`. -ENODATA where the
/// object has none: a file of no other name.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_inode_token(
    object: *const uapi16_file_object,
    ret_inode_token: *mut uapi16_inode_token_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_inode_token` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_inode_token, |object| {
            let token = object.file()?.inode_token().map(NonZeroU64::get);
            token.ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the extended attributes of the user namespace that the object lists
/// to the `n_xattrs` at `xattrs`, in place of those it listed. NULL takes
/// them away, whatever `n_xattrs` is: the object says nothing about them
/// then. A pointer that is not NULL with an `n_xattrs` of 0 makes the object
/// list none: the file has none. Each name is the name without "user." in
/// front. Each attribute is checked as uapi16_file_object_add_user_xattr()
/// checks its arguments, and a name that comes twice fails with -EINVAL. A
/// call that fails changes nothing. The names and the values can be those
/// that the object handed out.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_user_xattrs(
    object: *mut uapi16_file_object,
    xattrs: *const uapi16_xattr_t,
    n_xattrs: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `xattrs` is NULL or valid for the
    // read of `n_xattrs` attributes, whose names are strings and whose
    // values are valid for the read of their sizes, and none of it changes
    // during the call, but for what the call frees itself.
    let xattrs = unsafe { Xattrs::new(xattrs, n_xattrs) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_user_xattrs(xattrs)) }
}

/// Adds the extended attribute `name` of the user namespace with the `size`
/// bytes at `value` as its value, or gives it that value where the object
/// lists it already. `name` is the name without "user." in front. The object
/// lists its extended attributes after this.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_add_user_xattr(
    object: *mut uapi16_file_object,
    name: *const c_char,
    value: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `value` is NULL or valid for the
    // read of `size` bytes, unless `size` is 0.
    let value = unsafe { Bytes::new(value, size) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.add_user_xattr(name, value)) }
}

/// Stores in `ret_count` how many extended attributes of the user namespace
/// the object lists. -ENODATA where it says nothing about them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_user_xattrs(object: *const uapi16_file_object, ret_count: *mut usize) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_count, |object| object.user_xattrs()) }
}

/// Stores in `ret_user_xattr` the extended attribute number `index`, counting
/// from 0 in the order of the names. An `index` that is not below the count of
/// uapi16_file_object_user_xattrs() fails with -EINVAL, and so does every
/// `index` of an object that does not list them. The name and the value
/// belong to the object and live until it is changed or freed.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_user_xattr(
    object: *const uapi16_file_object,
    index: usize,
    ret_user_xattr: *mut uapi16_xattr_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_user_xattr` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_user_xattr, |object| object.user_xattr(index)) }
}

/// Sets whether the file is read-only: UAPI16_READ_ONLY_YES or
/// UAPI16_READ_ONLY_NO. UAPI16_READ_ONLY_UNSTATED takes the field away. Any
/// other number fails with -EINVAL, and not with -EOPNOTSUPP: readOnly is
/// true or false, so no later library has another state for it. The field
/// stands for the read-only attribute of DOS too.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_read_only(
    object: *mut uapi16_file_object,
    read_only: ReadOnlyNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_read_only(read_only)) }
}

/// Stores in `ret_read_only` whether the file is read-only:
/// UAPI16_READ_ONLY_NO or UAPI16_READ_ONLY_YES. -ENODATA where the object does
/// not say.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_read_only(
    object: *const uapi16_file_object,
    ret_read_only: *mut ReadOnlyNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_read_only` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_read_only, |object| {
            let read_only = object.inode()?.read_only().ok_or_else(uapi16_error::absent)?;
            Ok(uapi16_read_only_t::of(Some(read_only)) as ReadOnlyNumber)
        })
    }
}

/// Sets the Linux inode flags, as the bits FS_IOC_GETFLAGS gives: those in
/// `stated` of `flags` are the flags the object says something about, and
/// those in `set` the ones of them that are set. A manifest has
/// FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NOCOW_FL and
/// FS_NODUMP_FL. A bit of `stated` from bit 32 on fails with -EINVAL, since
/// FS_IOC_GETFLAGS gives an int. Any other bit of `stated` fails with
/// -EOPNOTSUPP, as a flag that a later library can have a field for, so
/// `stated` holds only the flags the caller means to state. The bits of
/// `set` that are not in `stated` are not read. A flag that is not in
/// `stated` is taken away from the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_inode_flags(
    object: *mut uapi16_file_object,
    flags: uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_inode_flags(flags)) }
}

/// Stores in `ret_inode_flags` the Linux inode flags the object says something
/// about, and those of them that are set, as the bits FS_IOC_GETFLAGS gives.
/// An object that says nothing about any flag stores 0 in both.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_inode_flags(
    object: *const uapi16_file_object,
    ret_inode_flags: *mut uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_inode_flags` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_inode_flags, uapi16_file_object::inode_flags) }
}

/// Sets the DOS attributes hidden, system and archive, as the bits a
/// directory entry of FAT has: 0x02, 0x04 and 0x20. Those in `stated` of
/// `attributes` are the attributes the object says something about, and
/// those in `set` the ones of them that are set. A bit of `stated` that is
/// never valid fails with -EINVAL: the read-only attribute, 0x01, which is
/// uapi16_file_object_set_read_only(), 0x08 and 0x10, which say that an
/// entry is the label of the volume or a directory and are no attributes,
/// and a bit from 0x100 on, past the byte of attributes of an entry. Any
/// other bit of `stated` fails with -EOPNOTSUPP, as an attribute that a
/// later library can have a field for. The bits of `set` that are not in
/// `stated` are not read. An attribute that is not in `stated` is taken
/// away from the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_dos_attributes(
    object: *mut uapi16_file_object,
    attributes: uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_dos_attributes(attributes)) }
}

/// Stores in `ret_dos_attributes` the DOS attributes the object says something
/// about, and those of them that are set, as the bits a directory entry of FAT
/// has. An object that says nothing about any of them stores 0 in both.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_dos_attributes(
    object: *const uapi16_file_object,
    ret_dos_attributes: *mut uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_dos_attributes` is NULL or
    // valid for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_dos_attributes, uapi16_file_object::dos_attributes) }
}

/// Sets the target of a symbolic link: the `size` bytes at `target`, which
/// need not be UTF-8 and which no NUL ends. The manifest carries the target
/// itself. The object gets one contents object with the bytes as its
/// literal, in place of those it had, and what follows from it is filled
/// in, such as the size. A `target` of NULL takes the target away, with
/// all contents objects, whatever the size is. A target of no bytes is
/// any other pointer with the size 0. An object that is no symbolic link
/// fails with -EINVAL: the data that a manifest carries for a regular file
/// is a contents object like any other, see
/// uapi16_contents_object_set_literal() and
/// uapi16_file_object_add_contents_object().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_symlink_target(
    object: *mut uapi16_file_object,
    target: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `target` is NULL or valid for the
    // read of `size` bytes, unless `size` is 0.
    let target = unsafe { Bytes::optional(target, size) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_symlink_target(target)) }
}

/// Stores the target of a symbolic link in `ret_target`, and its size in
/// `ret_size`: the literal the manifest carries for it, whole and as it is
/// stored, the first there is. No NUL ends the bytes. -ENODATA for an
/// object that is no symbolic link, and for one whose target the manifest
/// doesn't carry that way: in an encoding, as a part of a literal, or in a
/// file, or a literal of another size than the object gives. The bytes
/// belong to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_symlink_target(
    object: *const uapi16_file_object,
    ret_target: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and each of `ret_target` and
    // `ret_size` is NULL or valid for the write of what is stored there.
    unsafe { uapi16_file_object::read_bytes(object, ret_target, ret_size, uapi16_file_object::symlink_target) }
}

/// Hands out the sources of `object` in the order of the manifest: stores
/// in `ret_source` the first source at `*cursor` or after it whose kind is
/// in `accept`, with `refused` judged by the rest of `accept`, and moves
/// `*cursor` past it. Returns 1 where it stored one, and 0 where there are
/// no more, as uapi16_reader_next() returns what it read. It stores nothing
/// then. A caller starts with a cursor of 0. The cursor is no number of a
/// source: uapi16_source_t.index has that. Sources of other kinds are
/// passed over without a word, and a bit of `accept` that is no
/// uapi16_accept_flag_t of this library fails with -EOPNOTSUPP, as one a
/// later library can have.
///
/// `size` is sizeof(*ret_source) as the caller has it, as clone3() and
/// openat2() take the size of their struct, so the struct needs no
/// initializer. The library writes what fits and never more, clears the
/// rest, and sets the bits of `mask` only of the fields that fit, as
/// copy_struct_to_user() does. A size below that of the first
/// uapi16_source_t fails with -EINVAL. The cursor is none of the `size`
/// bytes of `*ret_source`.
///
/// Whether the object may be used now is not judged here: a caller checks
/// it with uapi16_file_object_check_validity().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_next_source(
    object: *const uapi16_file_object,
    accept: uapi16_accept_flags_t,
    cursor: *mut usize,
    ret_source: *mut uapi16_source_t,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    // SAFETY: by the rules of the caller `cursor` is NULL or valid for the
    // read and the write of a size that nothing else reads or writes during
    // the call, and that is none of the `size` bytes of `ret_source`.
    let cursor = unsafe { cursor.as_mut() };
    // SAFETY: by the rules of the caller `ret_source` is NULL or valid for
    // the write of `size` bytes, which nothing else reads or writes during
    // the call: not even through `cursor`, which is none of them.
    let place = unsafe { SourcePlace::new(ret_source, size) };
    let found = match (object, cursor, place) {
        (Some(object), Some(cursor), Ok(place)) => match Accept::from_bits(accept) {
            Some(accept) => object.next_source(accept, cursor, place),
            None => Err(uapi16_error::unknown()),
        },
        _ => Err(uapi16_error::misuse()),
    };
    match found {
        Ok(found) => c_int::from(found),
        Err(e) => ErrorPlace::NONE.returned(Err(e)),
    }
}

/// Stores in `ret_http_header` header field number `index`, counting from
/// 0 in their order, of the URL of source number `source_index` of
/// `object`, which is uapi16_source_t.index. A `source_index` that is no
/// source and an `index` that is not below uapi16_source_t.n_http_headers
/// fail with -EINVAL. The strings belong to the object, as those of a
/// uapi16_source_t do, and the value is overwritten with zeroes when it
/// goes.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_source_http_header(
    object: *const uapi16_file_object,
    source_index: usize,
    index: usize,
    ret_http_header: *mut uapi16_http_header_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_http_header` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_http_header, |object| {
            object.source_http_header(source_index, index)
        })
    }
}

/// Stores in `ret_accept` the bit of the content coding `name`, whatever
/// the case of the name, as HTTP has it. -ENODATA for a name without a
/// bit, which only UAPI16_ACCEPT_ENCODING_OTHER takes.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_accept_from_encoding(name: *const c_char, ret_accept: *mut uapi16_accept_flags_t) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `ret_accept` is NULL or valid for
    // the write of a set of flags.
    let ret_accept = unsafe { Place::new(ret_accept) };
    let stored = match (name.read().map(CStr::to_str), ret_accept.needed()) {
        (Some(Ok(name)), Ok(ret_accept)) => {
            let bit = Accept::from_encoding(name).ok_or_else(uapi16_error::absent);
            bit.map(|bit| ret_accept.store(bit.bits()))
        }
        _ => Err(uapi16_error::misuse()),
    };
    ErrorPlace::NONE.returned(stored)
}

/// The name of the refusal `refused`, such as "unverifiable", which never
/// changes: "none" for UAPI16_REFUSED_NONE, and "unknown" for a number that
/// is no uapi16_refused_t of this library. Never NULL. The string is a
/// constant.
#[no_mangle]
extern "C" fn uapi16_refused_name(refused: RefusedNumber) -> *const c_char {
    uapi16_refused_t::name_of(refused).as_ptr()
}

/// Sets the contents objects of `object` to the `n_contents` at `contents`,
/// in their order, in place of those it has, and takes them: the file
/// object frees them, and each pointer at `contents` is NULL after the
/// call, as the set_contents() of the Rust API moves what it is given. NULL
/// takes all contents objects away, whatever `n_contents` is, and so does
/// an `n_contents` of 0: a regular file then has its data in the file of its
/// own name next to the manifest again, as the specification implies. NULL
/// in place of a contents object and a contents object that comes twice
/// fail with -EINVAL, and a contents object of another process with
/// -ECHILD. Where the call fails, nothing changes, and the caller keeps
/// every contents object. What a reader filled in from the contents objects
/// the object had goes with them, and what follows from the new ones is
/// filled in as uapi16_file_object_add_contents_object() fills it in. A writer
/// takes UAPI16_CONTENTS_MAX of them at most.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_contents(
    object: *mut uapi16_file_object,
    contents: *mut *mut uapi16_contents_object,
    n_contents: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL, or valid for
    // the read and the write of `n_contents` pointers, each of which is NULL
    // or an object that nothing else uses during the call, and that the
    // caller uses no more once the call took it.
    let contents = unsafe { Handovers::new(contents, n_contents) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.set_contents(contents.ok_or_else(uapi16_error::misuse)?)
        })
    }
}

/// Adds the contents object `*contents` after the contents objects of
/// `object`, as one more place the data of the file can be taken from, and
/// takes it: the file object frees it, and `*contents` is NULL after the
/// call, as the add_contents_object() of the Rust API moves what it is given.
/// Where the call fails, nothing changes, and the caller keeps the contents
/// object. What follows from the contents objects is filled in as a reader
/// fills it in, such as the size of the data where a contents object gives
/// the size of all of it. A writer takes UAPI16_CONTENTS_MAX of them at
/// most.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_add_contents_object(
    object: *mut uapi16_file_object,
    contents: *mut *mut uapi16_contents_object,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL, or valid for
    // the read and the write of a pointer, which is NULL or an object that
    // nothing else uses during the call, and that the caller uses no more
    // once the call took it.
    let contents = unsafe { Handover::new(contents) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.add_contents_object(contents.ok_or_else(uapi16_error::misuse)?)
        })
    }
}

/// Stores in `ret_count` how many contents objects the object has. A regular
/// file without any has its data in the file of its own name next to the
/// manifest.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_contents(object: *const uapi16_file_object, ret_count: *mut usize) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_count, uapi16_file_object::contents) }
}

/// Makes a copy of contents object number `index` of `object`, counting from 0
/// in their order, and stores it in `ret_contents`. A change of the copy does
/// not change `object`. An `index` that is not below the count of
/// uapi16_file_object_contents() fails with -EINVAL.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_contents_object(
    object: *const uapi16_file_object,
    index: usize,
    ret_contents: *mut *mut uapi16_contents_object,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let made = match object {
        Some(object) if !ret_contents.is_null() => object.contents_object(index),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_contents` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_contents_object::returned(made, ret_contents, ErrorPlace::NONE) }
}

/// Sets the label of the file system. NULL takes it away. Only the root has
/// one.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_fs_label(object: *mut uapi16_file_object, label: *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `label` is NULL or a string that
    // does not change during the call.
    let label = unsafe { Text::new(label) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_fs_label(label)) }
}

/// Stores the label of the file system in `ret_fs_label`. The string belongs
/// to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_fs_label(
    object: *const uapi16_file_object,
    ret_fs_label: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_fs_label` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_fs_label, uapi16_file_object::fs_label) }
}

/// Sets the UUID of the file system to the one at `uuid`. NULL takes it
/// away. Only the root has one.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_fs_uuid(
    object: *mut uapi16_file_object,
    uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let uuid = uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.file_system_mut().map(|file_system| file_system.set_uuid(uuid))
        })
    }
}

/// Stores the UUID of the file system in `ret_fs_uuid`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_fs_uuid(
    object: *const uapi16_file_object,
    ret_fs_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_fs_uuid` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_fs_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(), |object| {
            object
                .file_system()?
                .uuid()
                .map(|uuid| *uuid.as_bytes())
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the volume serial number of a FAT or exFAT file system to the one
/// at `serial`. NULL takes it away. Only the root has one.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_fat_serial(object: *mut uapi16_file_object, serial: *const u32) -> c_int {
    // SAFETY: by the rules of the caller `serial` is NULL or valid for the
    // read of a serial number.
    let serial = unsafe { serial.as_ref() }.copied().map(FatSerial::new);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object
                .file_system_mut()
                .map(|file_system| file_system.set_fat_serial(serial))
        })
    }
}

/// Stores the volume serial number of a FAT or exFAT file system in
/// `ret_fat_serial`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_fat_serial(
    object: *const uapi16_file_object,
    ret_fat_serial: *mut u32,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_fat_serial` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_fat_serial, |object| {
            object
                .file_system()?
                .fat_serial()
                .map(FatSerial::get)
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets gptLabel, the label of the partition, to `label`. NULL takes it
/// away. The empty string is a label, which a writer writes as
/// "gptLabel":"", and not the same as none: a consumer that writes a
/// partition without a label should label it with the name of the file
/// object, as the specification says. Only a regular file has one. A label
/// that is not UTF-8 fails with -EINVAL. A writer refuses a label of more
/// than UAPI16_GPT_LABEL_MAX UTF-16 units or with a control character.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gpt_label(object: *mut uapi16_file_object, label: *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `label` is NULL or a string that
    // does not change during the call.
    let label = unsafe { Text::new(label) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_gpt_label(label)) }
}

/// Stores gptLabel in `ret_gpt_label`. The string belongs to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gpt_label(
    object: *const uapi16_file_object,
    ret_gpt_label: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_label` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_gpt_label, uapi16_file_object::gpt_label) }
}

/// Sets gptUuid, the UUID of the partition, to the one at `uuid`. NULL
/// takes it away. Only a regular file has one.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gpt_uuid(
    object: *mut uapi16_file_object,
    uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let uuid = uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.change_gpt(|gpt| gpt.set_uuid(uuid))) }
}

/// Stores gptUuid in `ret_gpt_uuid`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gpt_uuid(
    object: *const uapi16_file_object,
    ret_gpt_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_uuid` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_gpt_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(), |object| {
            object.gpt_field(GptPartition::uuid).map(|uuid| *uuid.as_bytes())
        })
    }
}

/// Sets gptTypeUuid, the UUID of the type of the partition, to the one at
/// `type_uuid`. NULL takes it away. Only a regular file has one.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gpt_type_uuid(
    object: *mut uapi16_file_object,
    type_uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `type_uuid` is NULL or valid for
    // the read of a UUID, which is its bytes.
    let type_uuid = unsafe { type_uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let type_uuid = type_uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.change_gpt(|gpt| gpt.set_type_uuid(type_uuid))) }
}

/// Stores gptTypeUuid in `ret_gpt_type_uuid`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gpt_type_uuid(
    object: *const uapi16_file_object,
    ret_gpt_type_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_type_uuid` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_gpt_type_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(), |object| {
            object.gpt_field(GptPartition::type_uuid).map(|uuid| *uuid.as_bytes())
        })
    }
}

/// Sets gptFlags to the ones at `flags`: the whole attribute field, every
/// bit as it is. NULL takes them away. Only a regular file has them. A
/// writer checks that they agree with gptFlagNoAuto, gptFlagGrowFileSystem
/// and readOnly. Each of those counts as cleared where it is missing and
/// the manifest lists its feature.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gpt_flags(
    object: *mut uapi16_file_object,
    flags: *const uapi16_gpt_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `flags` is NULL or valid for the
    // read of the flags.
    let flags = unsafe { flags.as_ref() }.copied();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.change_gpt(|gpt| gpt.set_flags(flags))) }
}

/// Stores gptFlags in `ret_gpt_flags`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gpt_flags(
    object: *const uapi16_file_object,
    ret_gpt_flags: *mut uapi16_gpt_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_flags` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_gpt_flags, |object| object.gpt_field(GptPartition::flags)) }
}

/// Sets gptFlagNoAuto and gptFlagGrowFileSystem, as their bits
/// UAPI16_GPT_FLAG_NO_AUTO and UAPI16_GPT_FLAG_GROW_FILE_SYSTEM: those in
/// `stated` of `flags` are the fields the object has, and those in `set`
/// the ones that are true. A flag that is not in `stated` is taken away.
/// UAPI16_GPT_FLAG_READ_ONLY in `stated` fails with -EINVAL: readOnly is
/// uapi16_file_object_set_read_only(). Any other bit of `stated` fails with
/// -EOPNOTSUPP, as a flag that a later library can have a field for. The
/// bits of `set` that are not in `stated` are not read, so `set` can be the
/// whole attribute field, as gptFlags has it. A flag in `stated` counts as
/// stated, also one that a reader filled in and that the caller hands back
/// as it got it, so `stated` holds only the flags the caller means to
/// state. Only a regular file has them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gpt_named_flags(
    object: *mut uapi16_file_object,
    flags: uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_gpt_named_flags(flags)) }
}

/// Stores in `ret_gpt_named_flags` which of gptFlagNoAuto and
/// gptFlagGrowFileSystem the object has, and those of them that are true,
/// as their bits. An object that has neither stores 0 in both.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gpt_named_flags(
    object: *const uapi16_file_object,
    ret_gpt_named_flags: *mut uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_named_flags` is NULL or
    // valid for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_gpt_named_flags, uapi16_file_object::gpt_named_flags) }
}

/// Sets the UUID of the disk of the GPT partition table that the file
/// objects are partitions of to the one at `uuid`. NULL takes it away. Only
/// the root has one.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_gpt_disk_uuid(
    object: *mut uapi16_file_object,
    uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let uuid = uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_gpt_disk_uuid(uuid)) }
}

/// Stores the UUID of the disk of the GPT partition table in
/// `ret_gpt_disk_uuid`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_gpt_disk_uuid(
    object: *const uapi16_file_object,
    ret_gpt_disk_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_disk_uuid` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(
            object,
            ret_gpt_disk_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(),
            uapi16_file_object::gpt_disk_uuid,
        )
    }
}

/// Sets features, what the manifest records, to the `n_features` at
/// `features`, and no others. NULL or a count of 0 is none: the manifest
/// records no features then. It fails for a number that is no feature as
/// uapi16_manifest_options_set_features() does, for the same entry, and
/// changes nothing then. Only the root has features: the setters take them
/// on any object, and a writer refuses any object other than the root that
/// has them. A new root records the default features, as a root that lists
/// none does. So the default features take the list away from the root,
/// and no features take it away from any other object. A writer of records
/// writes what they are, and a manifest writer takes a root with the
/// features of its options or the default ones, see
/// uapi16_manifest_writer_add_object().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_features(
    object: *mut uapi16_file_object,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features, which do not change
    // during the call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_features(features.features()?)) }
}

/// Adds the feature `feature` to features, what the manifest records: to
/// the default ones of a root that lists none, and to none for any other
/// object. It fails for a number that is no feature as
/// uapi16_manifest_options_add_feature() does. Only the root has features:
/// the setters take them on any object, and a writer refuses any object
/// other than the root that has them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_add_feature(object: *mut uapi16_file_object, feature: FeatureNumber) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.add_feature(feature)) }
}

/// Takes the feature `feature` out of features, what the manifest records:
/// out of the default ones of a root that lists none, as
/// uapi16_file_object_add_feature() adds to them. A feature that this
/// library doesn't have is not recorded anyway, and changes nothing.
/// UAPI16_FEATURE_NONE and a number above INT_MAX fail with -EINVAL. Only
/// the root has features: the setters take them on any object, and a
/// writer refuses any object other than the root that has them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_remove_feature(
    object: *mut uapi16_file_object,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.remove_feature(feature)) }
}

/// Whether the manifest records the feature `feature`: whether the root
/// lists it, or where it lists none, whether it is one of the default
/// features, see uapi16_feature_is_default(). Any other object records a
/// feature only where uapi16_file_object_set_features() or
/// uapi16_file_object_add_feature() gave it one. So a file object that
/// uapi16_reader_next() reads has none: ask the root of its reader, see
/// uapi16_reader_root(). false for a feature this library doesn't have, for
/// UAPI16_FEATURE_NONE and for NULL. It can't fail, so it answers for an
/// object of the parent in the child of a fork() as well.
#[no_mangle]
unsafe extern "C" fn uapi16_file_object_has_feature(object: *const uapi16_file_object, feature: FeatureNumber) -> bool {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let feature = uapi16_feature_t::rust_of(feature);
    matches!((object, feature), (Some(object), Some(feature)) if object.recorded_features().contains(feature))
}

/// Sets order, the order the manifest lists its file objects in, to `order`.
/// UAPI16_ORDER_CODEPOINT is the only one, and UAPI16_ORDER_NONE takes it
/// away, for a manifest whose file objects come in the order of its writer.
/// Any other number fails with -EOPNOTSUPP, as an order of a later library.
/// Only the root has one: the setter takes it on any object, and a writer
/// refuses any object other than the root that has one. A new root declares
/// the code point order, see uapi16_file_object_new().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_order(object: *mut uapi16_file_object, order: OrderNumber) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_order(order)) }
}

/// Stores the order the manifest lists its file objects in in `ret_order`.
/// -ENODATA where it declares none.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_order(object: *const uapi16_file_object, ret_order: *mut OrderNumber) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_order` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_order, |object| {
            object.order().map(|order| order as OrderNumber)
        })
    }
}

/// Whether the object has the fields of the feature `feature`. A manifest
/// records every such feature, or the object is not one of its file objects.
/// What a reader filled in does not count. false for a feature this library
/// doesn't have, for UAPI16_FEATURE_NONE and for NULL. It can't fail, so it
/// answers for an object of the parent in the child of a fork() as well.
#[no_mangle]
unsafe extern "C" fn uapi16_file_object_has_stated_feature(
    object: *const uapi16_file_object,
    feature: FeatureNumber,
) -> bool {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let feature = uapi16_feature_t::rust_of(feature);
    matches!((object, feature), (Some(object), Some(feature)) if object.stated_features().contains(feature))
}

/// Takes away the fields of every feature that is not among the `n_features`
/// at `features`. So a caller sets all it knows of a file and keeps what its
/// manifest records. NULL or a count of 0 keeps none. The list can have a
/// feature that this library doesn't have: the object has no fields of it,
/// so keeping it changes nothing, as uapi16_file_object_remove_feature()
/// takes one away. UAPI16_FEATURE_NONE and a number above INT_MAX fail with
/// -EINVAL, wherever they are in the list, and the call changes nothing
/// then. The name, the type and what belongs to no feature stay. The target of a symbolic link goes without UAPI16_FEATURE_SYMLINK.
/// The contents objects of a regular file belong to no feature, and stay. An
/// object whose data starts at an offset in a file reaches to the end of it
/// once its size goes, and a hash that stays no longer fits.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_retain_features(
    object: *mut uapi16_file_object,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features, which do not change
    // during the call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.retain_features(features.known_features()?)) }
}

/// Sets validSinceUSec, the time from which the file may be used, in
/// microseconds since 1970. 0 takes it away: no start. Any object can have
/// these fields, the root as well, whose window is that of the whole
/// manifest. What an object inherits from the directories it is in and
/// from the root counts only in uapi16_file_object_check_validity().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_valid_since_usec(object: *mut uapi16_file_object, usec: u64) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.change_validity_window(|window| window.set_valid_since_usec(usec))
        })
    }
}

/// Stores validSinceUSec in `ret_valid_since_usec`, the object's own. An
/// object without one stores 0, no start. Whether the object may be used
/// is what uapi16_file_object_check_validity() says: the windows of the
/// directories it is in and of the root, and whether one of them is
/// revoked, are in none of its own fields.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_valid_since_usec(
    object: *const uapi16_file_object,
    ret_valid_since_usec: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_valid_since_usec` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_valid_since_usec, |object| {
            Ok(object.validity_window()?.valid_since_usec())
        })
    }
}

/// Sets validUntilUSec, the time from which on the file is not to be used,
/// in microseconds since 1970. UAPI16_TIME_NONE, a time no manifest has,
/// takes it away: no end. 0 is an end like any other.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_valid_until_usec(object: *mut uapi16_file_object, usec: u64) -> c_int {
    let usec = (usec != UAPI16_TIME_NONE).then_some(usec);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.change_validity_window(|window| window.set_valid_until_usec(usec))
        })
    }
}

/// Stores validUntilUSec in `ret_valid_until_usec`, the object's own.
/// Whether the object may be used is what
/// uapi16_file_object_check_validity() says: the windows of the directories
/// it is in and of the root, and whether one of them is revoked, are in
/// none of its own fields.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_valid_until_usec(
    object: *const uapi16_file_object,
    ret_valid_until_usec: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_valid_until_usec` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_valid_until_usec, |object| {
            object
                .validity_window()?
                .valid_until_usec()
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets validity: UAPI16_VALIDITY_REVOKED, or UAPI16_VALIDITY_GOOD, which
/// takes it away. Any other number fails with -EOPNOTSUPP, as a state of a
/// later library.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_validity(
    object: *mut uapi16_file_object,
    validity: ValidityNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_validity(validity)) }
}

/// Stores validity in `ret_validity`, the object's own. An object without
/// it stores UAPI16_VALIDITY_GOOD. Whether the object may be used is what
/// uapi16_file_object_check_validity() says: the windows of the directories
/// it is in and of the root, and whether one of them is revoked, are in
/// none of its own fields.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_validity(
    object: *const uapi16_file_object,
    ret_validity: *mut ValidityNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_validity` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_validity, |object| {
            Ok(uapi16_validity_t::of(object.validity_window()?.validity()) as ValidityNumber)
        })
    }
}

/// Checks that the object may be used at the time `now_usec`, in
/// microseconds since 1970: that it is not revoked, that the time is inside
/// its validity window, and that it is inside the windows of the
/// directories it is in and of the root, none of which is revoked, as the
/// specification has it: "If a directory file object is invalidated via
/// these two settings, then all file objects within it are invalidated
/// implicitly too." and "If a directory file object is revoked, then all
/// file objects within it are revoked implicitly too." A revocation counts
/// before any window. The error names the directory that is revoked or
/// whose window the time is not in, or says the manifest for the root. A
/// reader notes those windows in each object it hands out. An object made
/// with uapi16_file_object_new() inherits none, and neither does one that
/// uapi16_file_object_set_name() moves to another directory.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_check_validity(
    object: *const uapi16_file_object,
    now_usec: u64,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let checked = match object {
        Some(object) if reterr_error.is_clear() => object.check_validity(now_usec),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(checked)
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
unsafe extern "C" fn uapi16_contents_object_new(ret_contents: *mut *mut uapi16_contents_object) -> c_int {
    let made = if ret_contents.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_contents_object::of(ContentsObject::default()))
    };
    // SAFETY: by the rules of the caller `ret_contents` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_contents_object::returned(made, ret_contents, ErrorPlace::NONE) }
}

/// Frees a contents object. NULL is fine. Returns NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_contents_object_free(contents: *mut uapi16_contents_object) -> *mut uapi16_contents_object {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_contents_object::free(contents) }
}

/// Says that the data is in the file `file` next to the manifest, in place
/// of the place the object named. `file` is a path relative to the
/// directory of the manifest, which follows the rules of the name of a file
/// object: UTF-8 of 1 to 4095 bytes without control characters and without
/// Unicode noncharacters, and components separated by single slashes, none
/// of them empty, "." or "..". So it never leads out of that directory. Its
/// first component can be "Uapi16Manifest" or begin with "Uapi16Manifest.",
/// which no name of a file object can: such a file belongs to the manifest,
/// and can hold the data of file objects. One that breaks a rule fails with
/// UAPI16_ERROR_INVALID_ARGUMENT, and uapi16_error_name_problem() says
/// which. A `file` of NULL names no place: the data is in the file of the
/// file object's own name then.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_set_file(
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
unsafe extern "C" fn uapi16_contents_object_file(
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
unsafe extern "C" fn uapi16_contents_object_set_url(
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
unsafe extern "C" fn uapi16_contents_object_url(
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
unsafe extern "C" fn uapi16_contents_object_set_literal(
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
unsafe extern "C" fn uapi16_contents_object_literal(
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
unsafe extern "C" fn uapi16_contents_object_set_encoding(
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
unsafe extern "C" fn uapi16_contents_object_encoding(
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
unsafe extern "C" fn uapi16_contents_object_set_original_size(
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
/// offset.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_contents_object_set_offset(contents: *mut uapi16_contents_object, offset: u64) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_contents_object::put(contents, |contents| contents.set_offset(offset)) }
}

/// Stores where the data of the file object starts in the decoded data in
/// `ret_offset`.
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
unsafe extern "C" fn uapi16_contents_object_set_http_headers(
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
unsafe extern "C" fn uapi16_contents_object_add_http_header(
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
unsafe extern "C" fn uapi16_contents_object_http_headers(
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
unsafe extern "C" fn uapi16_contents_object_http_header(
    contents: *const uapi16_contents_object,
    index: usize,
    ret_http_header: *mut uapi16_http_header_t,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL or an object that
    // nothing changes during the call, and `ret_http_header` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_contents_object::read(contents, ret_http_header, |object| object.http_header(index)) }
}

/// Makes a computation that has taken no data yet, and stores it in
/// `ret_sha256`. It is freed with uapi16_sha256_context_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_sha256_context_new(ret_sha256: *mut *mut uapi16_sha256_context) -> c_int {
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
unsafe extern "C" fn uapi16_sha256_context_update(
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
unsafe extern "C" fn uapi16_sha256_context_finish(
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
unsafe extern "C" fn uapi16_sha256_context_free(sha256: *mut uapi16_sha256_context) -> *mut uapi16_sha256_context {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_sha256_context::free(sha256) }
}

/// Compares two names the way a manifest in code point order lists its file
/// objects: component by component, each by its bytes, so that the name of
/// a directory comes right before the names below it. Returns one of
/// uapi16_name_order_t as an int: UAPI16_NAME_BEFORE where `name` comes before
/// `other`, UAPI16_NAME_SAME where they are the same, and UAPI16_NAME_AFTER
/// where `name` comes after `other`. A comparison function of qsort() returns
/// that as it is. This is not the order of strcmp(): "a/x" comes before "a-b".
/// NULL is the empty name, which comes first. Strings that are not UTF-8 are
/// no names, and they compare after the replacement.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_name_compare(name: *const c_char, other: *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `name` and `other` are NULL or
    // strings that do not change during the call.
    let (name, other) = unsafe { (Text::new(name), Text::new(other)) };
    // A string that is not UTF-8 is no name. Its bytes that are none are
    // taken as the replacement character, so that every two strings have an
    // order.
    let (name, other) = (name.lossy(), other.lossy());
    // The three numbers of uapi16_name_order_t are small.
    uapi16_name_order_t::of(NamePair::new(&name, &other).ordering()) as c_int
}

/// The name the specification has for the feature `feature`, such as
/// "user-xattr" for UAPI16_FEATURE_USER_XATTR. NULL for a number that is not
/// one feature of this library. The string is a constant of the library.
#[no_mangle]
extern "C" fn uapi16_feature_name(feature: FeatureNumber) -> *const c_char {
    uapi16_feature_t::name_of(feature).map_or(ptr::null(), CStr::as_ptr)
}

/// The feature with the name `name`, as the specification spells it.
/// UAPI16_FEATURE_NONE for a name that no feature of this library has, also
/// one that only a later library has, and for NULL. So the calls that take
/// a feature fail with -EINVAL for such a name, and not with -EOPNOTSUPP:
/// a caller that goes by names checks for UAPI16_FEATURE_NONE itself to
/// tell that the library is too old.
#[no_mangle]
unsafe extern "C" fn uapi16_feature_from_name(name: *const c_char) -> FeatureNumber {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = name.get().ok().and_then(|name| name.to_str().ok());
    let feature = name.and_then(|name| name.parse::<Features>().ok());
    let feature = feature.and_then(uapi16_feature_t::of);
    feature.unwrap_or(uapi16_feature_t::UAPI16_FEATURE_NONE) as FeatureNumber
}

/// The feature that comes after `after` among those of the library that is
/// loaded, in the order of their numbers. UAPI16_FEATURE_NONE as `after`
/// gives the first one, and UAPI16_FEATURE_NONE comes back after the last
/// one, and after a number that is no feature of this library. So a walk
/// from UAPI16_FEATURE_NONE gives each feature of the library once, which
/// can be fewer than a later header names.
#[no_mangle]
extern "C" fn uapi16_feature_next(after: FeatureNumber) -> FeatureNumber {
    let next = after
        .checked_add(1)
        .filter(|&next| uapi16_feature_t::place_of(next).is_some());
    next.unwrap_or(uapi16_feature_t::UAPI16_FEATURE_NONE as FeatureNumber)
}

/// Whether the feature `feature` is one of the default features: those a
/// manifest that lists none records, and those of new options and of a new
/// root, see uapi16_manifest_options_new(). false for a feature this library
/// doesn't have and for UAPI16_FEATURE_NONE.
#[no_mangle]
extern "C" fn uapi16_feature_is_default(feature: FeatureNumber) -> bool {
    uapi16_feature_t::rust_of(feature).is_some_and(|feature| Features::DEFAULT.contains(feature))
}

/// What kind of error this is. 0 for NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_error_kind(error: *const uapi16_error) -> ErrorKindNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    error.map_or(0, |error| error.kind as u64)
}

/// The errno of the error, a positive number as errno has it. The call
/// that failed returned it negated. 0 for NULL.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_error_errno(error: *const uapi16_error) -> c_int {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    error.map_or(0, |error| error.errno)
}

/// The name of the file the error is about, as the manifest has it, or
/// NULL if the error is about no file. The root of the tree is the empty
/// string. For a name a manifest can't hold, it is the name of the
/// directory the file is in. The string belongs to the error.
#[no_mangle]
unsafe extern "C" fn uapi16_error_path(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let path = error.and_then(|error| error.path.as_deref());
    path.map_or(ptr::null(), CStr::as_ptr)
}

/// For UAPI16_ERROR_HARDLINK_MISMATCH, the other name of the inode, which
/// the file of uapi16_error_path() was compared with. NULL for any other
/// error. The string belongs to the error.
#[no_mangle]
unsafe extern "C" fn uapi16_error_hardlink_path(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let path = error.and_then(|error| error.hardlink_path.as_deref());
    path.map_or(ptr::null(), CStr::as_ptr)
}

/// The feature the error is about: for UAPI16_ERROR_FEATURE_UNAVAILABLE the
/// one that can't be read, and for a feature of partitions that feature.
/// UAPI16_FEATURE_NONE if the error is about no feature.
#[no_mangle]
unsafe extern "C" fn uapi16_error_feature(error: *const uapi16_error) -> FeatureNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let feature = error.and_then(|error| error.feature);
    feature.unwrap_or(uapi16_feature_t::UAPI16_FEATURE_NONE) as FeatureNumber
}

/// For UAPI16_ERROR_UNWRITABLE_NAME, the name of the file as its directory
/// has it: one component. Its bytes need not be UTF-8, and no NUL ends
/// them. How many there are is stored in `ret_size`, unless that is NULL.
/// For any other error this returns NULL and stores 0. The bytes belong to
/// the error.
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

/// Which rule of a name the name breaks: for UAPI16_ERROR_UNWRITABLE_NAME
/// the name of uapi16_error_raw_name(), and for a name passed to a file
/// object that is no name, that one. 0 for any other error.
#[no_mangle]
unsafe extern "C" fn uapi16_error_name_problem(error: *const uapi16_error) -> NameProblemNumber {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let problem = error.and_then(|error| error.name_problem);
    problem.map_or(0, |problem| problem as u64)
}

/// The field the error is about, as the specification spells it, such as
/// "mode" or "inodeToken". NULL if the error is about no field. The string
/// is a constant of the library.
#[no_mangle]
unsafe extern "C" fn uapi16_error_field(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let field = error.and_then(|error| error.field).and_then(Field::c_name);
    field.map_or(ptr::null(), CStr::as_ptr)
}

/// Stores in `ret_record_number` the number of the record the error is about,
/// counting from 0, which is the record of the root. For a reader that is the
/// record that failed, and for a writer of records the number the record it
/// refused would have had. -ENODATA if the error is about no record, as no
/// error of a manifest writer is.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_error_record_number(error: *const uapi16_error, ret_record_number: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed, which nothing changes, and `ret_record_number` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_error::read(error, ret_record_number, |error| {
            error.record_number.ok_or_else(uapi16_error::absent)
        })
    }
}

/// For UAPI16_ERROR_MANIFEST and UAPI16_ERROR_TOO_LARGE, the rule of the
/// specification that a manifest or a file object breaks, by a name that
/// never changes. NULL for any other error. The string is a constant of the
/// library.
///
/// The names are "notJson", "duplicateKey", "invalidString", "notObject",
/// "notUtf8", "nulByte", "recordSeparator", "recordTooLarge", "empty",
/// "noTrailer", "dataAfterTrailer", "fileAfterSignature", "mediaType",
/// "firstHasName", "firstNotDirectory", "noName", "invalidName",
/// "duplicateName", "misplaced", "outOfOrder", "unlistedFeature",
/// "noTarget", "unknownType", "fieldType", "fieldRange",
/// "fieldNotPermitted", "contradiction", "contents", "signature" and
/// "extendedAttributes".
#[no_mangle]
unsafe extern "C" fn uapi16_error_problem(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    let problem = error.and_then(|error| error.problem).and_then(ManifestProblem::c_name);
    problem.map_or(ptr::null(), CStr::as_ptr)
}

/// What the error says, for a person to read. An error of the builder says
/// what Display says of it in Rust, which names the record, the file and
/// the field it is about where it has them. An error that the C API makes
/// itself says what is wrong with the call: an argument it does not take,
/// a name that is none and why, a negative descriptor, an object of the
/// parent process, or an object that takes nothing more. Every error says
/// something, so this is never NULL but for NULL. The string belongs to the
/// error.
#[no_mangle]
unsafe extern "C" fn uapi16_error_message(error: *const uapi16_error) -> *const c_char {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed.
    let error = unsafe { error.as_ref() };
    error.map_or(ptr::null(), |error| error.message.as_ptr())
}

/// Frees an error. NULL is fine. Returns NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_error_free(error: *mut uapi16_error) -> *mut uapi16_error {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_error::free(error) }
}
