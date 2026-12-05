// SPDX-License-Identifier: LGPL-2.1-or-later
//! The C API of the crate, which the feature `capi` adds: what uapi16.h
//! declares. cbindgen writes that header from this file, see cbindgen.toml:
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
//!   uapi16_file_object_add_contents(), is NULL, or valid for the read and
//!   the write of a pointer, and that pointer is NULL or an object, as
//!   above. The `contents` of uapi16_file_object_set_contents(), which
//!   hands over `n_contents` objects at once, is the same with `n_contents`
//!   pointers in a row, unless that count is 0 or more than anything in
//!   memory holds. The caller uses an object no more once a call took it.
//! - A set of features is NULL, or aligned as a uint64_t and valid for the
//!   read of its size, which is its first 8 bytes. Where that is a size a
//!   set can have, the set is valid for the read of as many bytes, and for
//!   the write of them where the call changes or fills it. Nothing else
//!   changes them during the call.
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
//! Everything else is checked before it is used: an object, a set, a
//! string, bytes, an object handed over or a `ret_` argument that is NULL,
//! a `reterr_error` that points to anything but NULL, a descriptor that is
//! negative, the size of a set or of a source, a flag, a bit or a number
//! that nothing here knows, a name of a file object that is not UTF-8 or
//! that is none for another reason, a name of a new file that names none,
//! and an object that is handed over twice at once. One number is not held
//! to what the library knows: uapi16_features_add() and
//! uapi16_features_remove() take any number that the set of the caller has
//! room for, and a call that takes the set checks its features. The
//! pointers are turned into references, borrowed descriptors, strings and
//! slices where a function begins, a string, bytes and a list of features
//! where a call reads them, in [`Descriptor`], [`Text`], [`Bytes`],
//! [`FeatureList`], [`Place`], [`Refill`], [`Handover`], [`Handovers`],
//! [`ErrorPlace`] and [`Object`], and
//! everything after that is safe code. The exceptions are [`Lent`], which
//! holds a descriptor that a caller lends to an object, [`SetWords`],
//! [`SetWordsMut`] and [`SourcePlace`], which read and write a set of
//! features and a source of a caller a part at a time, since either can be
//! shorter or longer than the library's, and two types that have nothing
//! of a caller: [`ForkCheck`], which maps the page that tells a child of a
//! fork(), and [`OnceBox`], which keeps what is made once.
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

use crate::decode::{Subject, ROOT_RECORD};
use crate::error::{Error, ErrorKind, Field, Problem, TreeProblem, ValidityProblem};
use crate::ioctl::DosAttributes;
use crate::name::NamePair;
use crate::reader::Object as Record;
use crate::sys::NewFile;
use crate::wipe::WipedCString;
use crate::{
    Accept, AddFlags, ContentsObject, ContentsSource, FatSerial, Features, Fed, FileObject, FilePath,
    FileSystemIdentity, GptPartition, InodeAttributes, InodeType, ManifestOptions, ManifestReport, ManifestWriter,
    Mode, Name, NameProblem, Order, Reader, Refused, RootObject, Sha256, Sha256Context, SignatureObject,
    SignedManifestWriter, Source, SourceLocation, Uuid, Validity, ValidityWindow, WithTree, Writer,
};

use lend::{Descriptor, Lent};

/// A feature of a manifest: what its file objects record. The features
/// are those of the specification, which spells them in lower case with
/// dashes: UAPI16_FEATURE_USER_XATTR is user-xattr. A feature is a number,
/// and a set of features is a uapi16_features_t. Later versions add
/// features after the last one.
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
    /// can't provide fails the walk with UAPI16_ERROR_UNSUPPORTED. With it
    /// the feature is dropped from the whole manifest, since a manifest
    /// records a feature for all of its files: it is not declared, and no
    /// file object has its fields, not even those collected before it was
    /// dropped, the root's among them. One file system that can't provide it
    /// drops it, also below a mount point the walk crosses. A file system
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
    UAPI16_ADD_AVAILABLE_FEATURES = 1 << 2,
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
    UAPI16_ERROR_UNSUPPORTED = 8,
    /// The call is not a valid one. EINVAL for a NULL object, set or
    /// string, no place for an object other than a report and a name that
    /// is none. EBADF for a negative descriptor. EOPNOTSUPP for a flag that
    /// this library doesn't know and a later one may, which is checked
    /// after those. ECHILD in a child of fork(). EINVAL for options with a
    /// feature of partitions, which a call that makes a manifest writer
    /// checks after the process.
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
    /// uapi16_error_field() the field and uapi16_error_record() the record.
    /// EBADMSG.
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
    UAPI16_READ_SIGNATURES = 2,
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
    UAPI16_SOURCE_FILE = 0,
    /// A URL, an absolute URI, which the caller fetches.
    UAPI16_SOURCE_URL = 1,
    /// Bytes that the manifest carries.
    UAPI16_SOURCE_LITERAL = 2,
}

/// A flag of uapi16_source_t.flags.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_source_flag_t {
    /// No contents object: the source a regular file without any has, the
    /// file of the object's own name.
    UAPI16_SOURCE_IMPLIED = 1 << 0,
    /// The data is known to be a part of the stored bytes: read just
    /// [stored_offset, stored_offset + stored_size).
    UAPI16_SOURCE_RANGE = 1 << 1,
    /// The data is known to be a part of the source: read all of it, check
    /// it, decode it if it is encoded, and cut out
    /// [cut_offset, cut_offset + data_size).
    UAPI16_SOURCE_CUT = 1 << 2,
}

/// A bit of uapi16_source_t.mask: a field the library filled in. A field
/// without a bit is always filled in.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum uapi16_source_has_t {
    /// `file`.
    UAPI16_SOURCE_HAS_FILE = 1 << 0,
    /// `url` and `http_headers`.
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
    /// No hash covers the data, and UAPI16_ACCEPT_UNVERIFIED is not in
    /// `accept`. The manifest covers a literal.
    UAPI16_REFUSED_UNVERIFIABLE = 6,
    /// The plan has UAPI16_SOURCE_RANGE and `accept` lacks
    /// UAPI16_ACCEPT_RANGE, or it has UAPI16_SOURCE_CUT and `accept` lacks
    /// UAPI16_ACCEPT_CUT. A literal never needs UAPI16_ACCEPT_RANGE.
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
/// UAPI16_ACCEPT_ENCODING_OTHER, UAPI16_ACCEPT_UNVERIFIED,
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
    UAPI16_ACCEPT_UNVERIFIED = 1 << 3,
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
    /// uapi16_accept_encoding() gives.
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
/// uapi16_file_object_add_contents().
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
/// the tap of a reader or a writer of the crate, with the pointer the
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
/// UAPI16_SOURCE_RANGE is set where the data is known to be a part of the
/// stored bytes: it starts past 0, or the size of all of them is known and
/// larger. A plan without it reads the stored bytes from their start, as
/// many as stored_size says, and stored_sha256 finds more where the mask
/// has it. UAPI16_SOURCE_CUT is set where the plan reads all of the source
/// and the data is not known to be all of what that gives: it starts past
/// 0, or it has a size and all of it has none or another one. Where
/// data_sha256 checks the data, UAPI16_SOURCE_CUT is set only where the
/// data is known to be a part, as UAPI16_SOURCE_RANGE is: a caller that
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
/// - UAPI16_SOURCE_RANGE comes neither with an encoding nor with
///   UAPI16_SOURCE_CUT.
/// - A plan with UAPI16_SOURCE_CUT has stored_offset 0, and one without it
///   cut_offset 0. So at most one of the two is not 0, and with neither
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
    /// Always: UAPI16_SOURCE_IMPLIED, UAPI16_SOURCE_RANGE and
    /// UAPI16_SOURCE_CUT.
    flags: u64,
    /// Always: why the caller can't take it, or UAPI16_REFUSED_NONE.
    refused: RefusedNumber,
    /// UAPI16_SOURCE_HAS_FILE: the path of the file of a source of
    /// UAPI16_SOURCE_FILE, relative to the directory of the manifest. It
    /// is UTF-8 without a NUL or another control character, at most 4095
    /// bytes long, and none of its components is "", "." or "..".
    file: *const c_char,
    /// UAPI16_SOURCE_HAS_URL: the URL of a source of UAPI16_SOURCE_URL, an
    /// absolute URI of any scheme.
    url: *const c_char,
    /// UAPI16_SOURCE_HAS_URL: how many header fields the HTTP requests for
    /// the data have, see uapi16_file_object_source_http_header().
    http_headers: usize,
    /// UAPI16_SOURCE_HAS_LITERAL: the bytes of a source of
    /// UAPI16_SOURCE_LITERAL, as they are stored.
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

// A word more is a line more in UAPI16_FEATURES_SET(), which is written by
// hand in cbindgen.toml. A test holds the two together.
/// The number of 64-bit words of a uapi16_features_t, each with room for 64
/// features.
#[allow(unreachable_pub)]
pub const UAPI16_FEATURES_WORDS: usize = 2;
/// The first size of a uapi16_features_t in bytes, which every library
/// takes.
#[allow(unreachable_pub)]
pub const UAPI16_FEATURES_SIZE_VER0: usize = 24;
/// The largest size of a uapi16_features_t in bytes.
#[allow(unreachable_pub)]
pub const UAPI16_FEATURES_SIZE_MAX: usize = 4096;

/// A set of features that a program owns. UAPI16_FEATURES_EMPTY and
/// UAPI16_FEATURES_SET() make one.
#[repr(C)]
struct uapi16_features_t {
    /// sizeof(uapi16_features_t), in bytes.
    size: u64,
    /// The features: feature f is bit (f - 1) % 64 of word (f - 1) / 64.
    words: [u64; UAPI16_FEATURES_WORDS],
}

// A set is its size and its words, each a uint64_t, with nothing between
// them, which is how capi.rs reads the set of a caller. The first size is
// that of the set this library has, and the largest one is a size a set
// can have.
const _: () = {
    assert!(mem::offset_of!(uapi16_features_t, size) == 0);
    assert!(mem::offset_of!(uapi16_features_t, words) == size_of::<u64>());
    assert!(size_of::<uapi16_features_t>() == size_of::<u64>() * (1 + UAPI16_FEATURES_WORDS));
    assert!(size_of::<uapi16_features_t>() == UAPI16_FEATURES_SIZE_VER0);
    assert!(align_of::<uapi16_features_t>() == align_of::<u64>());
    assert!(UAPI16_FEATURES_SIZE_MAX >= UAPI16_FEATURES_SIZE_VER0);
    assert!(UAPI16_FEATURES_SIZE_MAX % size_of::<u64>() == 0);
};

// This is for C, and Rust has it in GptPartition, which the assertion
// below holds it to. rustc 1.85 doesn't count that as a use.
/// The longest label of a partition, in UTF-16 units.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_GPT_LABEL_MAX: usize = 36;

const _: () = assert!(UAPI16_GPT_LABEL_MAX == GptPartition::LABEL_MAX);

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
    fn of_number(read_only: ReadOnlyNumber) -> Result<Option<bool>, uapi16_error> {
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
        (uapi16_accept_flag_t::UAPI16_ACCEPT_UNVERIFIED, Accept::UNVERIFIED),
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
static PROBLEM_NAMES: Constants<{ Problem::ALL.len() }> = Constants::new();
/// The names of the features, each at the place of its feature in
/// [`uapi16_feature_t::ALL`].
static FEATURE_NAMES: Constants<{ uapi16_feature_t::ALL.len() }> = Constants::new();

impl Field {
    /// The field as the specification spells it, as C takes it.
    fn c_name(self) -> Option<&'static CStr> {
        FIELD_NAMES.get(self as usize, self.as_str())
    }
}

impl Problem {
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
    fn taken(feature: FeatureNumber) -> Result<Features, uapi16_error> {
        if uapi16_feature_t::is_none(feature) {
            return Err(uapi16_error::misuse());
        }
        uapi16_feature_t::rust_of(feature).ok_or_else(uapi16_error::unknown)
    }

    /// The feature that a call that turns it off is given as the number
    /// `feature`, or None for one that this library doesn't have, which is
    /// off anyway. A number that is no feature at all fails as an argument
    /// that the call can't take.
    fn dropped(feature: FeatureNumber) -> Result<Option<Features>, uapi16_error> {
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
// - Entry i of the table has the number i + 1, and the feature the match
//   gives it is the bit i and no other. All of them together are every
//   feature of Rust.
// So the numbers of the table have no gap, each of its enumerators has
// the number of the feature of its name, and C has every feature Rust
// has. A set of C has the bit of a feature where the set of Rust has it,
// and room for every feature. The plain enum C has for a feature is as
// wide as the number capi.rs takes for one. None of that builds otherwise.
const _: () = {
    assert!(uapi16_feature_t::ALL.len() <= UAPI16_FEATURES_WORDS * u64::BITS as usize);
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
        let mut word = 0;
        while word < UAPI16_FEATURES_WORDS {
            let bit = if word == next / u64::BITS as usize {
                1 << (next % u64::BITS as usize)
            } else {
                0
            };
            assert!(rust.word(word) == bit);
            word += 1;
        }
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
            NameProblem::ContainsControlCharacter => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_CONTROL_CHARACTER,
            NameProblem::ContainsNoncharacter => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NONCHARACTER,
            NameProblem::EmptyComponent => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY_COMPONENT,
            NameProblem::ContainsDotComponent => uapi16_name_problem_t::UAPI16_NAME_PROBLEM_DOT_COMPONENT,
            NameProblem::ContainsSeparator => return None,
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
            Err(uapi16_error::refused(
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
                return Err(uapi16_error::refused(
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

impl Order {
    /// Every order, as C has it and as Rust has it. UAPI16_ORDER_NONE is no
    /// order.
    const ALL: [(uapi16_order_t, Option<Order>); 2] = [
        (uapi16_order_t::UAPI16_ORDER_NONE, None),
        (uapi16_order_t::UAPI16_ORDER_CODEPOINT, Some(Order::CodePoint)),
    ];

    /// The order a caller in C passes as `order`: a number of
    /// uapi16_order_t, of which UAPI16_ORDER_NONE is no order. Any other
    /// number fails, as an order of a later library.
    fn of_number(order: OrderNumber) -> Result<Option<Order>, uapi16_error> {
        let mut all = Order::ALL.into_iter();
        all.find(|(c, _)| *c as OrderNumber == order)
            .map(|(_, rust)| rust)
            .ok_or_else(uapi16_error::unknown)
    }

    /// The number C has for the order `order`, or for none.
    fn number(order: Option<Order>) -> uapi16_order_t {
        let mut all = Order::ALL.into_iter();
        all.find(|(_, rust)| *rust == order)
            .map_or(uapi16_order_t::UAPI16_ORDER_NONE, |(c, _)| c)
    }
}

impl Name {
    /// The name a caller in C passes as `text`: the empty string for the
    /// root of the tree, which has no name, and the name of a file object
    /// for any other file.
    fn of_text(text: Text<'_>) -> Result<&Name, uapi16_error> {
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
    fn of_text(text: Text<'_>) -> Result<&FilePath, uapi16_error> {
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
            uapi16_add_flag_t::UAPI16_ADD_AVAILABLE_FEATURES,
            AddFlags::AVAILABLE_FEATURES,
        ),
    ];
}

impl AddFlags {
    /// The flags a caller in C passes as `bits`: a set of
    /// uapi16_add_flag_t. A bit that is no flag of this library fails, as
    /// one of a later library.
    fn of_bits(bits: uapi16_add_flags_t) -> Result<AddFlags, uapi16_error> {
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
/// uapi16_file_object_add_contents() takes a contents object. A call that
/// takes the object sets the place to NULL. One that fails leaves both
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
            let (name, value) = (uapi16_file_object::text(name)?, value.get()?.to_vec());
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
            taken |= uapi16_feature_t::taken(feature)?;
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

/// Where the bit of a feature is in a set: the feature with the number f
/// has bit (f - 1) % 64 of word (f - 1) / 64.
#[derive(Clone, Copy, Debug)]
struct FeatureBit {
    /// The word the bit is in, counted from 0.
    word: usize,
    /// The bit, in that word.
    mask: u64,
}

impl FeatureBit {
    /// The bit of the feature with the number `feature`. None for
    /// UAPI16_FEATURE_NONE, which has none.
    fn of(feature: FeatureNumber) -> Option<FeatureBit> {
        let bit = feature.checked_sub(1)?;
        Some(FeatureBit {
            word: (bit / u64::BITS) as usize,
            mask: 1 << (bit % u64::BITS),
        })
    }
}

/// The words of a set of features of a caller, to read: where they are and
/// how many the set has by its size. A set of a caller is as long as its
/// header says, which can be shorter or longer than the uapi16_features_t
/// of this library. So no reference to one is ever made: its size and its
/// words are read through the pointer of the caller, one at a time.
#[derive(Clone, Copy, Debug)]
struct SetWords<'a> {
    first: *const u64,
    count: usize,
    set: PhantomData<&'a u64>,
}

impl<'a> SetWords<'a> {
    /// The bytes of a word of a set, and of its size.
    const WORD_SIZE: u64 = size_of::<u64>() as u64;

    /// How many words a set of `size` bytes has. A size above the largest
    /// one is too large, and a size below the first one or that is no
    /// multiple of a word is none, in the order clone3() checks its size.
    fn count_of(size: u64) -> Result<usize, uapi16_error> {
        if size > UAPI16_FEATURES_SIZE_MAX as u64 {
            return Err(uapi16_error::too_large());
        }
        if size < UAPI16_FEATURES_SIZE_VER0 as u64 || size % SetWords::WORD_SIZE != 0 {
            return Err(uapi16_error::misuse());
        }
        // The size itself is the first word of these.
        Ok((size / SetWords::WORD_SIZE) as usize - 1)
    }

    /// The set `features` of a caller, with the words its size says. NULL is
    /// no set, and neither is one with a size no set has.
    ///
    /// # Safety
    ///
    /// `features` is NULL, or aligned as a `u64` and valid for the read of the
    /// size of a set. Where that is a size a set can have, `features` is valid
    /// for the read of as many bytes. Nothing writes them for `'a` but a call
    /// that changes this very set through a [`SetWordsMut`].
    unsafe fn new(features: *const uapi16_features_t) -> Result<SetWords<'a>, uapi16_error> {
        if features.is_null() {
            return Err(uapi16_error::misuse());
        }
        let size = features.cast::<u64>();
        // SAFETY: `features` is not NULL, so its size can be read, as the
        // caller says.
        let count = SetWords::count_of(unsafe { size.read() })?;
        Ok(SetWords {
            // SAFETY: the size is one a set can have, so the set has words
            // after it, as the caller says.
            first: unsafe { size.add(1) },
            count,
            set: PhantomData,
        })
    }

    /// Word `index` of the set. A word the set does not have counts as 0.
    fn word(self, index: usize) -> u64 {
        if index >= self.count {
            return 0;
        }
        // SAFETY: the set has the word, so it can be read, as whoever made
        // this said.
        unsafe { self.first.add(index).read() }
    }

    /// Whether the set has the feature with the number `feature`.
    fn has(self, feature: FeatureNumber) -> bool {
        FeatureBit::of(feature).is_some_and(|bit| self.word(bit.word) & bit.mask != 0)
    }

    /// The lowest feature of the set above `after`, or UAPI16_FEATURE_NONE
    /// where it has none. It starts at the word of that feature and reads
    /// every word after it once at most, so a walk over a set with this
    /// reads each of its words about once.
    fn next(self, after: FeatureNumber) -> FeatureNumber {
        // The feature after `after` has the bit with the number `after`.
        let mut index = (after / u64::BITS) as usize;
        let mut word = self.word(index) & (u64::MAX << (after % u64::BITS));
        while index < self.count {
            if word != 0 {
                return index as FeatureNumber * u64::BITS + word.trailing_zeros() + 1;
            }
            index += 1;
            word = self.word(index);
        }
        uapi16_feature_t::UAPI16_FEATURE_NONE as FeatureNumber
    }

    /// Whether the set and `other` have the same features, whatever their
    /// sizes are.
    fn equals(self, other: SetWords<'_>) -> bool {
        (0..self.count.max(other.count)).all(|index| self.word(index) == other.word(index))
    }
}

/// The words of a set of features of a caller that a call changes or
/// fills. The size of the set is read and never written.
#[derive(Debug)]
struct SetWordsMut<'a> {
    first: *mut u64,
    count: usize,
    set: PhantomData<&'a mut u64>,
}

impl<'a> SetWordsMut<'a> {
    /// The set `features` of a caller, as [`SetWords::new`] takes one.
    ///
    /// # Safety
    ///
    /// What [`SetWords::new`] asks, and `features` is valid for the write of
    /// the bytes it is valid for the read of. Nothing else reads or writes
    /// them for `'a` but a [`SetWords`] of this very set that this one is
    /// combined with.
    unsafe fn new(features: *mut uapi16_features_t) -> Result<SetWordsMut<'a>, uapi16_error> {
        // SAFETY: `features` is what SetWords::new() takes, as the caller
        // says.
        let words = unsafe { SetWords::new(features) }?;
        Ok(SetWordsMut {
            // SAFETY: the set has words after its size, as above. The
            // pointer comes from `features`, which can be written through.
            first: unsafe { features.cast::<u64>().add(1) },
            count: words.count,
            set: PhantomData,
        })
    }

    /// The words, to read.
    fn words(&self) -> SetWords<'_> {
        SetWords {
            first: self.first,
            count: self.count,
            set: PhantomData,
        }
    }

    /// Makes word `index` of the set `word`. The set has that word.
    fn put(&mut self, index: usize, word: u64) {
        assert!(index < self.count);
        // SAFETY: the set has the word, so it can be written, as whoever
        // made this said.
        unsafe { self.first.add(index).write(word) };
    }

    /// Adds the feature with the number `feature` to the set where `has`
    /// says so, and takes it out where not. UAPI16_FEATURE_NONE is no
    /// feature, and neither is a number the set has no room for.
    fn change(&mut self, feature: FeatureNumber, has: bool) -> Result<(), uapi16_error> {
        let bit = FeatureBit::of(feature).filter(|bit| bit.word < self.count);
        let bit = bit.ok_or_else(uapi16_error::misuse)?;
        let word = self.words().word(bit.word);
        self.put(bit.word, if has { word | bit.mask } else { word & !bit.mask });
        Ok(())
    }

    /// Makes every word of the set what `combine` makes of it and of the
    /// same word of `other`. The set keeps its size: a word `other` does
    /// not have counts as 0, and what `other` has past the words of this
    /// set is dropped. `other` can be this set itself.
    fn combine(&mut self, other: SetWords<'_>, combine: impl Fn(u64, u64) -> u64) {
        for index in 0..self.count {
            let word = combine(self.words().word(index), other.word(index));
            self.put(index, word);
        }
    }

    /// Fills the set with `features`, as copy_struct_to_user() fills a
    /// struct of its caller: the words both have are copied, the words the
    /// set has past them are cleared, and what the set has no room for is
    /// dropped.
    fn fill(&mut self, features: Features) {
        for index in 0..self.count {
            self.put(index, features.word(index));
        }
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
            (put!(url, http_headers), Has::UAPI16_SOURCE_HAS_URL),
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
        http_headers: at(56, 44),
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
    fn of_st_mode(st_mode: u32) -> Option<InodeType> {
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
        let feature = uapi16_feature_t::taken(feature)?;
        self.process.check()?;
        self.options.features(self.options.features | feature);
        Ok(())
    }

    /// What uapi16_manifest_options_remove_feature() does with the feature
    /// with the number `feature`. One that this library doesn't have is
    /// off anyway.
    fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::dropped(feature)?;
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
    fn open(&mut self) -> Result<&mut W, uapi16_error> {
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
/// uapi16_manifest_writer_end_signed_part() where the manifest is signed,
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
    /// uapi16_manifest_writer_end_signed_part() that failed finishes it
    /// with its error.
    writer: Finishing<WriterStage, ManifestReport>,
    /// The directory the caller lent to uapi16_manifest_writer_create_at(),
    /// in which the new file gets its name. The writer shares it, and is
    /// dropped before it: it comes first.
    directory: Option<Lent<Arc<OwnedFd>>>,
    /// What uapi16_manifest_writer_end_signed_part() came to, once it was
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
    /// uapi16_manifest_writer_end_signed_part(), and it takes signature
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

    /// [`ManifestWriter::end_signed_part`] with the callback `tap`: the
    /// writer of [`WriterStage::Signed`] and its report.
    fn end_signed_part(self, tap: &mut SignedPartFn) -> Result<(SignedManifestWriter<Output>, ManifestReport), Error> {
        match self {
            WriterStage::Adding(writer) => writer.end_signed_part(tap),
            WriterStage::Walked(writer) => writer.end_signed_part(tap),
            WriterStage::Signed(_) => unreachable!("a writer ends its signed part once"),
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
        self.writer.open()
    }

    /// What uapi16_manifest_writer_add_object() does. A call that is not
    /// valid fails for that in another process and on a writer that is
    /// finished as well.
    fn add_object(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        if object.is_root() {
            writer.add_root(&object.as_root()?)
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
        let flags = AddFlags::of_bits(flags)?;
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

    /// What uapi16_manifest_writer_end_signed_part() does, with the
    /// callback `tap`. One that comes again returns what the first one came
    /// to. One that fails finishes the writer with its error.
    fn end_signed_part(&mut self, mut tap: SignedPartFn) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        if let Some(ended) = &self.signed_part {
            return Ok(uapi16_manifest_report { report: ended.clone()? });
        }
        match self.writer.take()?.end_signed_part(&mut tap) {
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
    fn add_signature(&mut self, signature: &uapi16_signature) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        self.writer()?.add_signature(&signature.signature)
    }

    /// What uapi16_manifest_writer_finish() does. The writer is finished
    /// after that, also where it failed, and a finish that comes again
    /// returns what the first one came to, as does one after
    /// uapi16_manifest_writer_end_signed_part() that failed. Where the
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
/// counts three times. Made by uapi16_manifest_writer_end_signed_part() and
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
    record: Option<u64>,
    /// The rule of the specification that is broken.
    problem: Option<Problem>,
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
    /// The errno of a set of features that is larger than a set can be, or
    /// that has features in words this library does not have.
    const TOO_LARGE: c_int = libc::E2BIG;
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
            record: None,
            problem: None,
            message: Cow::Borrowed(message),
        }
    }

    /// The error of a call that is refused for how it was made, before it
    /// did anything, with the errno `errno`, which says `message`.
    fn refused(errno: c_int, message: &'static CStr) -> uapi16_error {
        uapi16_error::new(uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, errno, message)
    }

    /// The error of a call with an object, a string or a `ret_` argument that
    /// is NULL, or with a flag, a bit or a number that is never valid there.
    fn misuse() -> uapi16_error {
        uapi16_error::refused(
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
        uapi16_error::refused(
            libc::EOPNOTSUPP,
            c"the call has a feature, an order, a validity state, a flag or a bit that this library does not know, and a later one may",
        )
    }

    /// The error of a call with a set of features that is larger than a
    /// set can be, or that has features in words this library does not
    /// have. Such a call takes no `reterr_error`, so only its errno gets to a
    /// caller.
    fn too_large() -> uapi16_error {
        uapi16_error::refused(
            uapi16_error::TOO_LARGE,
            c"a set of features is larger than this library takes, and has more than zeros past that",
        )
    }

    /// The error of a getter of what its object does not have. Such a
    /// getter takes no `reterr_error`, so only its errno gets to a caller.
    fn absent() -> uapi16_error {
        uapi16_error::refused(uapi16_error::NO_DATA, c"the object does not have what was asked for")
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
    fn about(mut self, name: &Name) -> uapi16_error {
        if self.path.is_none() {
            self.path = CString::new(name.as_str()).ok();
        }
        self
    }

    /// The same error as that of a writer of records that refused the
    /// record `record`: the number the record would have had. An error that
    /// names a record keeps it.
    fn in_record(mut self, record: u64) -> uapi16_error {
        self.record.get_or_insert(record);
        self
    }

    /// The same error as that of a call that was given the root. Where a
    /// rule of the specification refuses the root, the error is about the
    /// root.
    fn of_root(self) -> uapi16_error {
        if self.problem.is_some() {
            self.about(Name::ROOT)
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
            self.about(Name::ROOT)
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
                TreeProblem::FeatureUnavailable => (uapi16_error_kind_t::UAPI16_ERROR_UNSUPPORTED, libc::EOPNOTSUPP),
                TreeProblem::FeatureNotForTrees => (uapi16_error_kind_t::UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL),
                TreeProblem::Loop => (uapi16_error_kind_t::UAPI16_ERROR_LOOP, libc::ELOOP),
                TreeProblem::MissingParent => (uapi16_error_kind_t::UAPI16_ERROR_MISSING_PARENT, libc::ENOENT),
            },
            ErrorKind::Manifest(Problem::RecordTooLarge) => (uapi16_error_kind_t::UAPI16_ERROR_TOO_LARGE, libc::E2BIG),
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
            record: error.record_number(),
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
    object: FileObject,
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
            GptPartition::no_auto,
            GptPartition::set_no_auto,
        ),
        (
            uapi16_gpt_flag_t::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM,
            GptPartition::grow_file_system,
            GptPartition::set_grow_file_system,
        ),
    ];

    /// The object of this process for the file object `object`, which says
    /// nothing of what only the root says.
    fn of_file(object: FileObject) -> uapi16_file_object {
        uapi16_file_object {
            object,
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
        let name = Name::of_text(name)?;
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
        object.set_validity(root.validity());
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
        self.object.name().is_root()
    }

    /// The root file object of what the object says, whatever its name is.
    /// Its order is that of the object, also where that is none, and not
    /// the one a new root file object declares.
    fn root(&self) -> RootObject {
        let mut root = RootObject::default();
        *root.inode_mut() = self.object.inode().clone();
        *root.file_system_mut() = self.file_system.clone();
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        root.set_features(self.features.unwrap_or(Features::DEFAULT));
        root.set_order(self.order);
        root.set_validity(self.object.validity());
        root
    }

    /// The error of a writer that is given an object with the field
    /// `field`, which a manifest can't hold on it, as the record `record`,
    /// or as one that is in no record yet for None. It says what a reader
    /// says of such a record, which `rule` ends, and names the record and
    /// the object as the errors of a writer of Rust do.
    fn not_permitted(&self, field: Field, record: Option<u64>, rule: &str) -> uapi16_error {
        let subject = if self.is_root() {
            Subject::root()
        } else {
            Subject::new(&self.object, record)
        };
        let message = format!("{}: '{}' {}", subject, field, rule);
        let error = Error::manifest(Problem::FieldNotPermitted, message)
            .at(field)
            .named(self.object.name().as_str());
        let error = uapi16_error::from(error);
        match record {
            Some(record) => error.in_record(record),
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
    fn as_root(&self) -> Result<RootObject, uapi16_error> {
        if !self.is_root() {
            return Err(uapi16_error::misuse());
        }
        let object = &self.object;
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
            None => Ok(self.root()),
        }
    }

    /// The object as a file object a writer takes, as the record `record`,
    /// or as one in no record yet for None. Only the root has features, an
    /// order and the identity of a file system, so any other object that
    /// has one of them or a part of one is refused, as a reader refuses it.
    /// The root is passed on as it is: the writer says what it makes of a
    /// file object without a name.
    fn as_file(&self, record: Option<u64>) -> Result<&FileObject, uapi16_error> {
        match self.only_the_root_has() {
            Some(field) if !self.is_root() => {
                Err(self.not_permitted(field, record, "is only permitted on the root file object"))
            }
            _ => Ok(&self.object),
        }
    }

    /// The first field the object has of those only the root has, which
    /// are kept next to its file object. None for an object without any.
    fn only_the_root_has(&self) -> Option<Field> {
        let only_the_root_has = [
            (Field::FatSerial, self.file_system.fat_serial().is_some()),
            (Field::Features, self.features.is_some()),
            (Field::FsLabel, self.file_system.label().is_some()),
            (Field::FsUuid, self.file_system.uuid().is_some()),
            (Field::GptDiskUuid, self.gpt_disk_uuid.is_some()),
            (Field::Order, self.order.is_some()),
        ];
        let mut fields = only_the_root_has.into_iter();
        fields.find(|(_, has)| *has).map(|(field, _)| field)
    }

    /// What uapi16_file_object_set_name() does.
    fn set_name(&mut self, name: Text<'_>) -> Result<(), uapi16_error> {
        let name = Name::of_text(name)?;
        if self.is_root() || name.is_root() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.object.set_name(name.to_owned());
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
        let inode_type = InodeType::of_st_mode(st_mode).ok_or_else(uapi16_error::misuse)?;
        if self.is_root() && inode_type != InodeType::Directory {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.object.set_inode_type(inode_type);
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
        self.object.inode_mut().set_mode(mode);
        Ok(())
    }

    /// The inode attributes, to change them, in the process that made the
    /// object.
    fn inode_mut(&mut self) -> Result<&mut InodeAttributes, uapi16_error> {
        self.process.check()?;
        Ok(self.object.inode_mut())
    }

    /// The inode attributes, in the process that made the object.
    fn inode(&self) -> Result<&InodeAttributes, uapi16_error> {
        self.process.check()?;
        Ok(self.object.inode())
    }

    /// The file object, to change it, in the process that made the object.
    fn file_mut(&mut self) -> Result<&mut FileObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.object)
    }

    /// The file object, in the process that made the object.
    fn file(&self) -> Result<&FileObject, uapi16_error> {
        self.process.check()?;
        Ok(&self.object)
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

    /// A string as a setter takes it: UTF-8, which a caller is told to
    /// pass.
    fn text(text: Text<'_>) -> Result<String, uapi16_error> {
        let text = text.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        Ok(text.to_owned())
    }

    /// What uapi16_file_object_set_user_name() does: NULL takes the name
    /// away.
    fn set_user_name(&mut self, name: Text<'_>) -> Result<(), uapi16_error> {
        let name = name.optional().map(uapi16_file_object::text).transpose()?;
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
        let name = name.optional().map(uapi16_file_object::text).transpose()?;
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
        let (name, value) = (uapi16_file_object::text(name)?, value.get()?.to_vec());
        self.inode_mut()?.insert_user_xattr(name, value);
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
        let inode = self.object.inode();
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
        let value = name.to_str().ok().and_then(|name| inode.user_xattr(name));
        let value = value.unwrap_or_default();
        Ok(uapi16_xattr_t {
            name: name.as_ptr(),
            value: value.as_ptr().cast(),
            size: value.len(),
        })
    }

    /// What uapi16_file_object_set_read_only() does.
    fn set_read_only(&mut self, read_only: ReadOnlyNumber) -> Result<(), uapi16_error> {
        let read_only = uapi16_read_only_t::of_number(read_only)?;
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
        self.object.set_contents(taken.collect());
        self.texts.sources.reset();
        Ok(())
    }

    /// What uapi16_file_object_add_contents() does: the contents object the
    /// caller hands over goes after those the object has. What a call is
    /// given is checked first, then the process of the object and that of
    /// the contents object, and the contents object is taken only then.
    fn add_contents(&mut self, contents: Handover<'_, uapi16_contents_object>) -> Result<(), uapi16_error> {
        let given = contents.object().ok_or_else(uapi16_error::misuse)?;
        self.process.check()?;
        given.process.check()?;
        let taken = contents.take().ok_or_else(uapi16_error::misuse)?;
        let uapi16_contents_object { contents, .. } = taken;
        self.object.add_contents(contents);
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
            let object = &self.object;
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
            SourceLocation::File(_) | SourceLocation::NoFile => (Kind::UAPI16_SOURCE_FILE, ptr::null(), 0),
            SourceLocation::Url(_) => (Kind::UAPI16_SOURCE_URL, ptr::null(), 0),
            SourceLocation::Literal(bytes) => (Kind::UAPI16_SOURCE_LITERAL, bytes.as_ptr().cast(), bytes.len()),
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
            (source.is_implied(), uapi16_source_flag_t::UAPI16_SOURCE_IMPLIED),
            (plan.range, uapi16_source_flag_t::UAPI16_SOURCE_RANGE),
            (plan.cut, uapi16_source_flag_t::UAPI16_SOURCE_CUT),
        ];
        let has = has.into_iter().filter(|&(there, _)| there);
        let flags = flags.into_iter().filter(|&(set, _)| set);
        uapi16_source_t {
            mask: has.fold(0, |mask, (_, bit)| mask | bit as u64),
            index: source.index(),
            kind: kind as SourceKindNumber,
            flags: flags.fold(0, |flags, (_, flag)| flags | flag as u64),
            refused: uapi16_refused_t::of(source.refused_by(&plan)) as RefusedNumber,
            file: c_str(texts.and_then(|texts| texts.file.as_ref())),
            url: c_str(texts.and_then(|texts| texts.url.as_ref())),
            http_headers: source.http_headers().len(),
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
    /// number `header` of the URL of source number `index`.
    fn source_http_header(&self, index: usize, header: usize) -> Result<uapi16_http_header_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        let source = self.object.source(index, Accept::NONE);
        if source.is_none_or(|source| header >= source.http_headers().len()) {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let texts = self.source_texts().get(index);
        let field = texts.and_then(|texts| texts.http_headers.get(header));
        let (name, value) = field.ok_or_else(uapi16_error::misuse)?;
        Ok(uapi16_http_header_t {
            name: name.as_ptr(),
            value: value.as_ptr(),
        })
    }

    /// What uapi16_file_object_contents() does.
    fn contents_count(&self) -> Result<usize, uapi16_error> {
        Ok(self.file()?.contents().len())
    }

    /// What uapi16_file_object_contents_object() does: a copy of contents
    /// object number `index`.
    fn contents_object(&self, index: usize) -> Result<uapi16_contents_object, uapi16_error> {
        // What a call is given comes first, then the process.
        let contents = self.object.contents().get(index).ok_or_else(uapi16_error::misuse)?;
        self.process.check()?;
        Ok(uapi16_contents_object::of(contents.clone()))
    }

    /// What uapi16_file_object_set_fs_label() does: NULL takes the label
    /// away.
    fn set_fs_label(&mut self, label: Text<'_>) -> Result<(), uapi16_error> {
        let label = label.optional().map(uapi16_file_object::text).transpose()?;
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
        change(self.file_mut()?.gpt_or_default());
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
        let label = label.optional().map(uapi16_file_object::text).transpose()?;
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
        let feature = uapi16_feature_t::taken(feature)?;
        self.set_features(self.recorded_features() | feature)
    }

    /// What uapi16_file_object_remove_feature() does with the feature with
    /// the number `feature`. One that this library doesn't have is off
    /// anyway.
    fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::dropped(feature)?;
        let kept = self.recorded_features().without(feature.unwrap_or(Features::NONE));
        self.set_features(kept)
    }

    /// What uapi16_file_object_set_order() does.
    fn set_order(&mut self, order: OrderNumber) -> Result<(), uapi16_error> {
        let order = Order::of_number(order)?;
        self.process.check()?;
        self.order = order;
        Ok(())
    }

    /// What uapi16_file_object_order() stores.
    fn order(&self) -> Result<uapi16_order_t, uapi16_error> {
        self.process.check()?;
        let order = self.order.ok_or_else(uapi16_error::absent)?;
        Ok(Order::number(Some(order)))
    }

    /// Changes when the object may be used with `change`, in the process
    /// that made it. The root keeps its window where any other object
    /// does.
    fn change_validity(&mut self, change: impl FnOnce(&mut ValidityWindow)) -> Result<(), uapi16_error> {
        change(self.file_mut()?.validity_mut());
        Ok(())
    }

    /// When the object may be used, as its own fields say, in the process
    /// that made it. What it inherits is not in them.
    fn validity(&self) -> Result<ValidityWindow, uapi16_error> {
        Ok(self.file()?.validity())
    }

    /// What uapi16_file_object_set_validity() does.
    fn set_validity(&mut self, validity: ValidityNumber) -> Result<(), uapi16_error> {
        let state = uapi16_validity_t::rust_of(validity)?;
        self.change_validity(|window| window.set_state(state))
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
        if self.only_the_root_has().is_none() {
            return self.object.stated_features();
        }
        let mut root = RootObject::default();
        let identity = root.file_system_mut();
        identity.set_uuid(self.file_system.uuid());
        let label = self.file_system.label();
        let stated_label = label.filter(|_| !self.file_system.filled_in.contains(Field::FsLabel));
        identity.set_label(stated_label.map(|_| String::new()));
        identity.set_fat_serial(self.file_system.fat_serial());
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        self.object.stated_features() | root.stated_features()
    }

    /// What uapi16_file_object_retain_features() does. What only the root
    /// has is kept next to the file object, so it goes through a root file
    /// object for that, which knows the features of its fields. A string
    /// the object handed out stays where it is as long as its field does.
    fn retain_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        let had_contents = self.object.contents().len();
        self.object.retain_features(features);
        let mut root = RootObject::default();
        *root.file_system_mut() = mem::take(&mut self.file_system);
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        root.retain_features(features);
        self.file_system = mem::take(root.file_system_mut());
        self.gpt_disk_uuid = root.gpt_disk_uuid();
        let inode = self.object.inode();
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
        if self.object.gpt().and_then(GptPartition::label).is_none() {
            self.texts.gpt_label.reset();
        }
        // The target of a symbolic link goes without its feature, and the
        // strings of its source with it.
        if self.object.contents().len() != had_contents {
            self.texts.sources.reset();
        }
        Ok(())
    }

    /// What uapi16_file_object_check_validity() does. The validity of the
    /// root is that of its manifest, which a root file object checks. It
    /// gets the validity and nothing else, so the check copies none of the
    /// object's fields.
    fn check_validity(&self, now_usec: u64) -> Result<(), uapi16_error> {
        self.process.check()?;
        if self.is_root() {
            let mut root = RootObject::default();
            root.set_validity(self.object.validity());
            let checked = root.check_validity(now_usec);
            checked.map_err(|e| uapi16_error::from(e).about(Name::ROOT))?;
        } else {
            self.object.check_validity(now_usec)?;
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

    /// Makes `source` the place the object names, in place of the one it
    /// named. The strings of that one go with it.
    fn set_source(&mut self, source: ContentsSource) -> Result<(), uapi16_error> {
        self.contents_mut()?.set_source(source);
        self.texts.file.reset();
        self.texts.url.reset();
        Ok(())
    }

    /// What uapi16_contents_object_set_file() does. NULL names no place,
    /// and the empty name is that of the root, which is no file next to a
    /// manifest.
    fn set_file(&mut self, file: Text<'_>) -> Result<(), uapi16_error> {
        let Some(file) = file.optional() else {
            return self.set_source(ContentsSource::Implied);
        };
        let file = FilePath::of_text(file)?;
        self.set_source(ContentsSource::File(file.to_owned()))
    }

    /// What uapi16_contents_object_file() stores.
    fn file(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.file, self.contents()?.file().map(FilePath::as_str))
    }

    /// What uapi16_contents_object_set_url() does. NULL takes the URL
    /// away, and names no place, as it does for a file.
    fn set_url(&mut self, url: Text<'_>) -> Result<(), uapi16_error> {
        let Some(url) = url.optional() else {
            return self.set_source(ContentsSource::Implied);
        };
        let url = uapi16_file_object::text(url)?;
        self.set_source(ContentsSource::Url(url))
    }

    /// What uapi16_contents_object_url() stores.
    fn url(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.url, self.contents()?.url())
    }

    /// What uapi16_contents_object_set_literal() does. None for NULL takes
    /// the literal away, and names no place, as it does for a file.
    fn set_literal(&mut self, data: Option<Bytes<'_>>) -> Result<(), uapi16_error> {
        let Some(data) = data else {
            return self.set_source(ContentsSource::Implied);
        };
        let data = data.get()?.to_vec();
        self.set_source(ContentsSource::Literal(data))
    }

    /// What uapi16_contents_object_literal() stores.
    fn literal(&self) -> Result<&[u8], uapi16_error> {
        self.contents()?.literal().ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_contents_object_set_encoding() does: NULL takes the
    /// encoding away.
    fn set_encoding(&mut self, encoding: Text<'_>) -> Result<(), uapi16_error> {
        let encoding = encoding.optional().map(uapi16_file_object::text).transpose()?;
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
        let name = uapi16_file_object::text(name)?;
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
/// signature object. Made by uapi16_signature_new() and by
/// uapi16_reader_next_signature(), and freed by uapi16_signature_free().
///
/// A manifest can carry several. The library reads and writes them, and
/// neither makes nor verifies a signature: that takes an OpenPGP or an X.509
/// implementation.
#[derive(Debug)]
struct uapi16_signature {
    signature: SignatureObject,
    /// The mechanism as C takes it, from when a caller first asks for it.
    mechanism: OnceBox<Option<CString>>,
    process: Process,
}

impl Object for uapi16_signature {}

impl uapi16_signature {
    /// The object of this process for the signature object `signature`.
    fn of(signature: SignatureObject) -> uapi16_signature {
        uapi16_signature {
            signature,
            mechanism: OnceBox::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_signature_new() does.
    fn new(mechanism: Text<'_>) -> Result<uapi16_signature, uapi16_error> {
        let mechanism = mechanism.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        Ok(uapi16_signature::of(SignatureObject::new(mechanism)))
    }

    /// What uapi16_signature_mechanism() stores.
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
/// UAPI16_READ_SIGNATURES first. A caller that wants them reads them with
/// uapi16_reader_next_signature() then. A caller that does not goes on with
/// uapi16_reader_next(), which passes over them. The signature objects are
/// checked and not verified.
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
    /// the caller as its tap.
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
    fn fed(callback: SignedPartFn) -> uapi16_reader {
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
            Input::Lent(_) | Input::Memory(_) => Reader::open_with_tap(input, callback),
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
    fn pull(&mut self) -> Result<Option<Record>, Unread> {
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
                    Some(Record::Root(root)) => {
                        self.root = uapi16_file_object::of_root(&root);
                        self.has_root = true;
                        self.stage = Stage::Files;
                        return Ok(uapi16_read_t::UAPI16_READ_ROOT);
                    }
                    other => unreachable!("a reader returns the root first, not {:?}", other),
                },
                Stage::Files => match self.pull()? {
                    Some(Record::File(object)) => {
                        kept.store(uapi16_file_object::of_file(*object));
                        return Ok(uapi16_read_t::UAPI16_READ_FILE);
                    }
                    Some(Record::Signature(signature)) => {
                        self.stage = Stage::Signatures(Some(signature));
                        return Ok(uapi16_read_t::UAPI16_READ_SIGNATURES);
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
    fn next_signature(&mut self, kept: Refill<'_, uapi16_signature>) -> Result<uapi16_read_t, Unread> {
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
                    Some(Record::Signature(signature)) => Some(signature),
                    // The reader refuses a file object after a signature
                    // object, and returns the root once, so neither comes
                    // here.
                    Some(_) | None => None,
                },
            };
            if let Some(signature) = signature {
                kept.store(uapi16_signature::of(signature));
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
    /// uapi16_writer_begin(), with the callback of the caller as its tap,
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
        let root = root.map_or_else(|| Ok(RootObject::default()), uapi16_file_object::as_root);
        let root = root.map_err(|e| e.in_record(ROOT_RECORD))?;
        let writer = Writer::begin_with_tap(out, &root, callback).map_err(|e| uapi16_error::from(e).of_root())?;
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
        self.writer.open()
    }

    /// What uapi16_writer_file() does. The object is one of this process
    /// as well, as every object a call is given. An object that is refused
    /// here is refused as the record it would have been, as one that the
    /// writer refuses.
    fn file(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        let file = object.as_file(writer.next_record())?;
        let written = writer.file(file);
        let ended = writer.has_failed();
        self.written(written, ended)
    }

    /// What uapi16_writer_signature() does.
    fn signature(&mut self, signature: &uapi16_signature) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        let writer = self.writer()?;
        let written = writer.signature(&signature.signature);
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
/// of a file while it is copied into an image. Made by uapi16_sha256_new(),
/// and freed by uapi16_sha256_free().
#[derive(Debug)]
struct uapi16_sha256 {
    /// The computation, until uapi16_sha256_finish() takes it, and the
    /// hash of all the data after that.
    context: Finishing<Sha256Context, [u8; Sha256::SIZE]>,
    process: Process,
}

impl Object for uapi16_sha256 {}

impl uapi16_sha256 {
    /// A computation of this process that has taken no data yet.
    fn new() -> uapi16_sha256 {
        uapi16_sha256 {
            context: Finishing::Open(Sha256Context::new()),
            process: Process::current(),
        }
    }

    /// The computation in the process that made it, unless it is finished:
    /// one that is takes nothing more.
    fn context(&mut self) -> Result<&mut Sha256Context, uapi16_error> {
        self.process.check()?;
        self.context.open()
    }

    /// What uapi16_sha256_update() does.
    fn update(&mut self, data: Bytes<'_>) -> Result<(), uapi16_error> {
        let data = data.get()?;
        self.context()?.update(data);
        Ok(())
    }

    /// What uapi16_sha256_update_zeros() does.
    fn update_zeros(&mut self, size: u64) -> Result<(), uapi16_error> {
        self.context()?.update_zeros(size);
        Ok(())
    }

    /// What uapi16_sha256_finish() does: the hash of all the data, also
    /// for a finish that comes again.
    fn finish(&mut self) -> Result<[u8; Sha256::SIZE], uapi16_error> {
        self.process.check()?;
        self.context.finish(|context| Ok(context.finalize().into()))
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
/// uapi16_manifest_writer_end_signed_part() on, see there.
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
/// uapi16_manifest_writer_end_signed_part(), which writes the signed part, and
/// what that wrote stays on `fd` whatever comes after. The manifest is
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
/// uapi16_manifest_writer_end_signed_part(). The writer reads `top_fd` during
/// the call only.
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
/// `flags` has UAPI16_ADD_AVAILABLE_FEATURES, which drops them.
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
unsafe extern "C" fn uapi16_manifest_writer_end_signed_part(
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
            let tap = unsafe { SignedPartFn::new(r#fn, userdata) };
            writer.end_signed_part(tap)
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
/// uapi16_manifest_writer_end_signed_part().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_signature(
    writer: *mut uapi16_manifest_writer,
    signature: *const uapi16_signature,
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
/// uapi16_manifest_writer_end_signed_part() did not write it, then the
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
/// uapi16_manifest_writer_end_signed_part() that failed, this returns its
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
/// no file behind. What uapi16_manifest_writer_end_signed_part() wrote to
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
/// field of a feature that UAPI16_ADD_AVAILABLE_FEATURES dropped.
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
/// UAPI16_ADD_AVAILABLE_FEATURES dropped it from the manifest, as a file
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
/// UAPI16_READ_SIGNATURES or UAPI16_READ_END, `fn` has had all of the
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
/// uapi16_sha256_update() on its hash, but not on the reader, its free
/// function included, nor on anything the reader owns, such as the root
/// that uapi16_reader_root() returns, and it does not touch `*ret_object`
/// of the uapi16_reader_next() that runs it, as the rules at the top say.
/// It returns as functions do: no longjmp() out of it, and no C++
/// exception through it, which ends the process.
///
/// Nothing the reader hands out is checked against a signature. What the
/// objects say counts once a signature checked out over what `fn` got and
/// uapi16_reader_next() returned UAPI16_READ_END: the reader can still
/// refuse the manifest after UAPI16_READ_SIGNATURES, such as for a trailer
/// that is none. A manifest that comes to UAPI16_READ_END without
/// UAPI16_READ_SIGNATURES is not signed.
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
        Ok(uapi16_reader::fed(callback))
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
/// - UAPI16_READ_SIGNATURES: the file objects have ended, and signature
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
/// uapi16_reader_next() returned UAPI16_READ_SIGNATURES or UAPI16_READ_END
/// fails with -EINVAL. `ret_signature` points to NULL or to a signature object
/// of the caller, and is used as uapi16_reader_next() uses its
/// `ret_signature`. The object is freed with uapi16_signature_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_next_signature(
    reader: *mut uapi16_reader,
    ret_signature: *mut *mut uapi16_signature,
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
/// and the record of each file object, which uapi16_writer_file() writes.
/// `fn` gets each record once it went out, whole, and no signature object
/// and no trailer, which are no part of the signed part. So `fn` has all of
/// the signed part before the first uapi16_writer_signature(): a signer
/// finishes its digest then, and passes the signature it made to that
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
/// and the trailer only: uapi16_writer_file() fails on it as after a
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
unsafe extern "C" fn uapi16_writer_file(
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
        (Some(writer), Some(object)) if reterr_error.is_clear() => writer.file(object),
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
unsafe extern "C" fn uapi16_writer_signature(
    writer: *mut uapi16_writer,
    signature: *const uapi16_signature,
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
        (Some(writer), Some(signature)) if reterr_error.is_clear() => writer.signature(signature),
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
unsafe extern "C" fn uapi16_signature_new(
    mechanism: *const c_char,
    ret_signature: *mut *mut uapi16_signature,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanism` is NULL or a string
    // that does not change during the call.
    let mechanism = unsafe { Text::new(mechanism) };
    let made = if ret_signature.is_null() {
        Err(uapi16_error::misuse())
    } else {
        uapi16_signature::new(mechanism)
    };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_signature::returned(made, ret_signature, ErrorPlace::NONE) }
}

/// Stores how the signature was made in `ret_mechanism`: its mechanism. The
/// string belongs to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_mechanism(
    signature: *const uapi16_signature,
    ret_mechanism: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and `ret_mechanism` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_signature::read(signature, ret_mechanism, uapi16_signature::mechanism) }
}

/// Sets what identifies the key, such as its fingerprint: the `size` bytes
/// at `key`. A `key` of NULL takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_set_key(
    signature: *mut uapi16_signature,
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
unsafe extern "C" fn uapi16_signature_key(
    signature: *const uapi16_signature,
    ret_key: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and each of `ret_key` and `ret_size` is
    // NULL or valid for the write of what is stored there.
    unsafe {
        uapi16_signature::read_bytes(signature, ret_key, ret_size, |signature| {
            signature.signature()?.key().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the signature: the `size` bytes at `data`. A `data` of NULL takes it
/// away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_set_data(
    signature: *mut uapi16_signature,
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
unsafe extern "C" fn uapi16_signature_data(
    signature: *const uapi16_signature,
    ret_data: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and each of `ret_data` and `ret_size`
    // is NULL or valid for the write of what is stored there.
    unsafe {
        uapi16_signature::read_bytes(signature, ret_data, ret_size, |signature| {
            signature.signature()?.data().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Frees a signature object. NULL is fine. Returns NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_signature_free(signature: *mut uapi16_signature) -> *mut uapi16_signature {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_signature::free(signature) }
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
/// uapi16_writer_file() writes the token as it is, so its caller numbers the
/// files itself: from 1, in the order they first come in the manifest.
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
/// uapi16_contents_object_set_literal() and uapi16_file_object_add_contents().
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

/// Stores in `ret_http_header` header field number `header`, counting from
/// 0 in their order, of the URL of source number `index` of `object`, which
/// is uapi16_source_t.index. An `index` that is no source and a `header`
/// that is not below uapi16_source_t.http_headers fail with -EINVAL. The
/// strings belong to the object, as those of a uapi16_source_t do, and the
/// value is overwritten with zeroes when it goes.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_source_http_header(
    object: *const uapi16_file_object,
    index: usize,
    header: usize,
    ret_http_header: *mut uapi16_http_header_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_http_header` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_http_header, |object| {
            object.source_http_header(index, header)
        })
    }
}

/// Stores in `ret_accept` the bit of the content coding `name`, whatever
/// the case of the name, as HTTP has it. -ENODATA for a name without a
/// bit, which only UAPI16_ACCEPT_ENCODING_OTHER takes.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_accept_encoding(name: *const c_char, ret_accept: *mut uapi16_accept_flags_t) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `ret_accept` is NULL or valid for
    // the write of a set of flags.
    let ret_accept = unsafe { Place::new(ret_accept) };
    let stored = match (name.read().map(CStr::to_str), ret_accept.needed()) {
        (Some(Ok(name)), Ok(ret_accept)) => {
            let bit = Accept::encoding(name).ok_or_else(uapi16_error::absent);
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
/// filled in as uapi16_file_object_add_contents() fills it in. A writer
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
/// call, as the add_contents() of the Rust API moves what it is given.
/// Where the call fails, nothing changes, and the caller keeps the contents
/// object. What follows from the contents objects is filled in as a reader
/// fills it in, such as the size of the data where a contents object gives
/// the size of all of it. A writer takes UAPI16_CONTENTS_MAX of them at
/// most.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_add_contents(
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
            object.add_contents(contents.ok_or_else(uapi16_error::misuse)?)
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
    unsafe { uapi16_file_object::read(object, ret_count, uapi16_file_object::contents_count) }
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
            object.change_validity(|window| window.set_since_usec(usec))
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
            Ok(object.validity()?.since_usec())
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
            object.change_validity(|window| window.set_until_usec(usec))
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
            object.validity()?.until_usec().ok_or_else(uapi16_error::absent)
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
            Ok(uapi16_validity_t::of(object.validity()?.state()) as ValidityNumber)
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
/// `ret_sha256`. It is freed with uapi16_sha256_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_sha256_new(ret_sha256: *mut *mut uapi16_sha256) -> c_int {
    let made = if ret_sha256.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_sha256::new())
    };
    // SAFETY: by the rules of the caller `ret_sha256` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_sha256::returned(made, ret_sha256, ErrorPlace::NONE) }
}

/// Takes the `size` bytes at `data` as more of the data.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_sha256_update(sha256: *mut uapi16_sha256, data: *const c_void, size: usize) -> c_int {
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
unsafe extern "C" fn uapi16_sha256_update_zeros(sha256: *mut uapi16_sha256, size: u64) -> c_int {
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
unsafe extern "C" fn uapi16_sha256_finish(
    sha256: *mut uapi16_sha256,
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
unsafe extern "C" fn uapi16_sha256_free(sha256: *mut uapi16_sha256) -> *mut uapi16_sha256 {
    // SAFETY: by the rules of the caller `sha256` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_sha256::free(sha256) }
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

/// Adds the feature `feature` to the set `features`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_features_add(features: *mut uapi16_features_t, feature: FeatureNumber) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL or a set that
    // nothing else uses during the call.
    let set = unsafe { SetWordsMut::new(features) };
    ErrorPlace::NONE.returned(set.and_then(|mut set| set.change(feature, true)))
}

/// Takes the feature `feature` out of the set `features`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_features_remove(features: *mut uapi16_features_t, feature: FeatureNumber) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL or a set that
    // nothing else uses during the call.
    let set = unsafe { SetWordsMut::new(features) };
    ErrorPlace::NONE.returned(set.and_then(|mut set| set.change(feature, false)))
}

/// Whether the feature `feature` is in the set `features`. false for NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_features_has(features: *const uapi16_features_t, feature: FeatureNumber) -> bool {
    // SAFETY: by the rules of the caller `features` is NULL or a set that does
    // not change during the call.
    let set = unsafe { SetWords::new(features) };
    set.is_ok_and(|set| set.has(feature))
}

/// The lowest feature of the set `features` above `after`. UAPI16_FEATURE_NONE
/// as `after` gives the first one, and UAPI16_FEATURE_NONE comes back after
/// the last one, and for NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_features_next(features: *const uapi16_features_t, after: FeatureNumber) -> FeatureNumber {
    // SAFETY: by the rules of the caller `features` is NULL or a set that does
    // not change during the call.
    let set = unsafe { SetWords::new(features) };
    set.map_or(uapi16_feature_t::UAPI16_FEATURE_NONE as FeatureNumber, |set| {
        set.next(after)
    })
}

/// Adds the features of the set `other` to the set `features`.
#[no_mangle]
unsafe extern "C" fn uapi16_features_union(features: *mut uapi16_features_t, other: *const uapi16_features_t) {
    // SAFETY: by the rules of the caller each of the two is NULL or a set,
    // `features` is one that nothing else uses during the call and `other`
    // does not change during it but through `features`, which it can be.
    let (set, other) = unsafe { (SetWordsMut::new(features), SetWords::new(other)) };
    if let (Ok(mut set), Ok(other)) = (set, other) {
        set.combine(other, |own, theirs| own | theirs);
    }
}

/// Keeps the features of the set `features` that the set `other` has as well.
#[no_mangle]
unsafe extern "C" fn uapi16_features_intersect(features: *mut uapi16_features_t, other: *const uapi16_features_t) {
    // SAFETY: as in uapi16_features_union().
    let (set, other) = unsafe { (SetWordsMut::new(features), SetWords::new(other)) };
    if let (Ok(mut set), Ok(other)) = (set, other) {
        set.combine(other, |own, theirs| own & theirs);
    }
}

/// Takes the features of the set `other` out of the set `features`.
#[no_mangle]
unsafe extern "C" fn uapi16_features_subtract(features: *mut uapi16_features_t, other: *const uapi16_features_t) {
    // SAFETY: as in uapi16_features_union().
    let (set, other) = unsafe { (SetWordsMut::new(features), SetWords::new(other)) };
    if let (Ok(mut set), Ok(other)) = (set, other) {
        set.combine(other, |own, theirs| own & !theirs);
    }
}

/// Whether the sets `features` and `other` have the same features. false for
/// NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_features_equal(
    features: *const uapi16_features_t,
    other: *const uapi16_features_t,
) -> bool {
    // SAFETY: by the rules of the caller each of the two is NULL or a set
    // that does not change during the call.
    let (features, other) = unsafe { (SetWords::new(features), SetWords::new(other)) };
    matches!((features, other), (Ok(features), Ok(other)) if features.equals(other))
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

/// Stores the default features in `ret_features`: those of a manifest that
/// lists none, and those of new options.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_features_default(ret_features: *mut uapi16_features_t) -> c_int {
    // SAFETY: by the rules of the caller `ret_features` is NULL or a set that
    // nothing else uses during the call.
    let ret_features = unsafe { SetWordsMut::new(ret_features) };
    ErrorPlace::NONE.returned(ret_features.map(|mut ret_features| ret_features.fill(Features::DEFAULT)))
}

/// Stores every feature this library has in `ret_features`.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_features_known(ret_features: *mut uapi16_features_t) -> c_int {
    // SAFETY: by the rules of the caller `ret_features` is NULL or a set that
    // nothing else uses during the call.
    let ret_features = unsafe { SetWordsMut::new(ret_features) };
    ErrorPlace::NONE.returned(ret_features.map(|mut ret_features| ret_features.fill(Features::ALL)))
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

/// The feature the error is about: for UAPI16_ERROR_UNSUPPORTED the one
/// that can't be read, and for a feature of partitions that feature.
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

/// Stores in `ret_record` the number of the record the error is about,
/// counting from 0, which is the record of the root. For a reader that is the
/// record that failed, and for a writer of records the number the record it
/// refused would have had. -ENODATA if the error is about no record, as no
/// error of a manifest writer is.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_error_record(error: *const uapi16_error, ret_record: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `error` is NULL or an error that was
    // not freed, which nothing changes, and `ret_record` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_error::read(error, ret_record, |error| error.record.ok_or_else(uapi16_error::absent)) }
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
    let problem = error.and_then(|error| error.problem).and_then(Problem::c_name);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;
    use crate::NameBuf;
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
            // SAFETY: the writer is dropped before this returns, and the
            // descriptor is open for that long, as whoever made `dir` said.
            let mut writer = unsafe { self.create_at(dir, name) }?;
            writer.add_tree(top, flags)?;
            writer.finish()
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

    /// A set of features as a program in C has one: its size, and after it
    /// its words. It is as long as the test makes it and no longer, so that
    /// Miri finds a call that reads or writes past it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CallerSet(Vec<u64>);

    impl CallerSet {
        /// How many bits a word has.
        const BITS: usize = u64::BITS as usize;
        /// How many words the largest set has.
        const WORDS_MAX: usize = UAPI16_FEATURES_SIZE_MAX / size_of::<u64>() - 1;

        /// A set of `words` words with the features `features`, with the
        /// size a header with as many words gives it.
        fn of(words: usize, features: &[FeatureNumber]) -> CallerSet {
            let mut set = vec![0; 1 + words];
            set[0] = (size_of::<u64>() * (1 + words)) as u64;
            for feature in features {
                let bit = *feature as usize - 1;
                set[1 + bit / CallerSet::BITS] |= 1 << (bit % CallerSet::BITS);
            }
            CallerSet(set)
        }

        /// A set with the size `size`, which no set has, and nothing after
        /// it: nothing of such a set is looked at but its size.
        fn sized(size: u64) -> CallerSet {
            CallerSet(vec![size])
        }

        /// A set with the words `words`, and the size that goes with them.
        fn with_words(words: &[u64]) -> CallerSet {
            let mut set = CallerSet::of(words.len(), &[]);
            set.0[1..].copy_from_slice(words);
            set
        }

        fn as_ptr(&self) -> *const uapi16_features_t {
            self.0.as_ptr().cast()
        }

        fn as_mut_ptr(&mut self) -> *mut uapi16_features_t {
            self.0.as_mut_ptr().cast()
        }

        fn size(&self) -> u64 {
            self.0[0]
        }

        fn words(&self) -> &[u64] {
            &self.0[1..]
        }

        /// The features of the set, lowest first, as its words have them.
        fn features(&self) -> Vec<FeatureNumber> {
            let mut features = Vec::new();
            for (index, word) in self.words().iter().enumerate() {
                let first = (index * CallerSet::BITS) as FeatureNumber + 1;
                let mut bits = *word;
                while bits != 0 {
                    features.push(first + bits.trailing_zeros());
                    bits &= bits - 1;
                }
            }
            features
        }

        /// The features of the set as a walk with uapi16_features_next()
        /// gives them.
        fn walked(&self) -> Vec<FeatureNumber> {
            let mut features = Vec::new();
            // SAFETY: the set is one of a caller, as long as its size says.
            let mut next = unsafe { uapi16_features_next(self.as_ptr(), 0) };
            while next != 0 {
                // A walk gives no feature twice.
                assert!(features.len() < self.words().len() * CallerSet::BITS);
                features.push(next);
                // SAFETY: as above.
                next = unsafe { uapi16_features_next(self.as_ptr(), next) };
            }
            features
        }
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

    /// What the getter `get` of C stores for the object `o` points to, or
    /// the errno it fails with.
    ///
    /// # Safety
    ///
    /// `get` is a getter of this module, which stores a `T` where it
    /// returns 0. `o` is NULL, or an object that nothing changes during the
    /// call.
    unsafe fn got<O, T>(get: unsafe extern "C" fn(*const O, *mut T) -> c_int, o: *const O) -> Result<T, c_int> {
        let mut value = MaybeUninit::uninit();
        // SAFETY: `o` is as the caller says, and `value` is a place for a
        // `T`.
        match unsafe { get(o, value.as_mut_ptr()) } {
            // SAFETY: a getter that returns 0 stored a `T`.
            0 => Ok(unsafe { value.assume_init() }),
            r => Err(-r),
        }
    }

    /// The features the object `o` points to records, as
    /// uapi16_file_object_has_feature() answers for each number from
    /// UAPI16_FEATURE_NONE to one past the last feature, lowest first.
    ///
    /// # Safety
    ///
    /// `o` is NULL, or an object of the C API that nothing changes during
    /// the call.
    unsafe fn recorded(o: *const uapi16_file_object) -> Vec<FeatureNumber> {
        let numbers = 0..=uapi16_feature_t::ALL.len() as FeatureNumber + 1;
        numbers
            .filter(|&feature| {
                // SAFETY: `o` is as the caller says.
                unsafe { uapi16_file_object_has_feature(o, feature) }
            })
            .collect()
    }

    /// The same for the features whose fields the object `o` points to has,
    /// as uapi16_file_object_has_stated_feature() answers for them.
    ///
    /// # Safety
    ///
    /// As for [`recorded`].
    unsafe fn stated(o: *const uapi16_file_object) -> Vec<FeatureNumber> {
        let numbers = 0..=uapi16_feature_t::ALL.len() as FeatureNumber + 1;
        numbers
            .filter(|&feature| {
                // SAFETY: `o` is as the caller says.
                unsafe { uapi16_file_object_has_stated_feature(o, feature) }
            })
            .collect()
    }

    /// A copy of the bytes the getter `get` of C stores for the object `o`
    /// points to, or the errno it fails with.
    ///
    /// # Safety
    ///
    /// `get` is a getter of this module, which stores where `size` bytes of
    /// the object are where it returns 0. `o` is NULL, or an object that
    /// nothing changes during the call.
    unsafe fn got_bytes<O>(
        get: unsafe extern "C" fn(*const O, *mut *const c_void, *mut usize) -> c_int,
        o: *const O,
    ) -> Result<Vec<u8>, c_int> {
        let (mut data, mut size) = (ptr::null(), 0);
        // SAFETY: `o` is as the caller says, and the two are places for a
        // pointer and a size.
        match unsafe { get(o, &mut data, &mut size) } {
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
        uapi16_file_object::new(text(name)).unwrap()
    }

    /// A new root of the C API that records `features`.
    fn root_recording(features: Features) -> uapi16_file_object {
        let mut root = object(c"");
        root.set_features(features).unwrap();
        root
    }

    /// A contents object of the C API that names the file `file`.
    fn in_file(file: &CStr) -> uapi16_contents_object {
        let mut contents = uapi16_contents_object::of(ContentsObject::default());
        contents.set_file(text(file)).unwrap();
        contents
    }

    /// Hands `contents` over to `o`, as a caller in C does with
    /// uapi16_file_object_add_contents(). Where the call fails, it gives
    /// the contents object back with the error.
    fn hand_over(
        o: &mut uapi16_file_object,
        contents: uapi16_contents_object,
    ) -> Result<(), Box<(uapi16_error, uapi16_contents_object)>> {
        let mut held = contents.into_raw();
        // SAFETY: `held` is a local that holds an object nothing else has,
        // and it is not used after the call took the object.
        let handed = unsafe { Handover::new(&mut held) }.unwrap();
        match o.add_contents(handed) {
            Ok(()) => {
                assert!(held.is_null());
                Ok(())
            }
            // SAFETY: a call that fails leaves the object where it was,
            // so `held` still holds it, and nothing else has it.
            Err(e) => Err(Box::new((e, *unsafe { Box::from_raw(held) }))),
        }
    }

    /// Hands the contents objects `contents` over to `o` at once, in place
    /// of those it has, as a caller in C does with
    /// uapi16_file_object_set_contents(). Where the call fails, it gives
    /// them back with the error, in their order.
    fn hand_over_all(
        o: &mut uapi16_file_object,
        contents: Vec<uapi16_contents_object>,
    ) -> Result<(), Box<(uapi16_error, Vec<uapi16_contents_object>)>> {
        let mut held: Vec<_> = contents.into_iter().map(Object::into_raw).collect();
        // SAFETY: `held` is a local that holds objects nothing else has,
        // each once, and none of them is used after the call took them.
        let handed = unsafe { Handovers::new(held.as_mut_ptr(), held.len()) }.unwrap();
        match o.set_contents(handed) {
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
        assert_eq!(uapi16_add_flag_t::UAPI16_ADD_AVAILABLE_FEATURES as u64, 4);
        assert_eq!(UAPI16_INODE_TOKEN_NONE, 0);
        let kinds = [
            (UAPI16_ERROR_IO, 1),
            (UAPI16_ERROR_EXISTS, 2),
            (UAPI16_ERROR_DUPLICATE, 3),
            (UAPI16_ERROR_CHANGED, 4),
            (UAPI16_ERROR_HARDLINK_MISMATCH, 5),
            (UAPI16_ERROR_UNWRITABLE_NAME, 6),
            (UAPI16_ERROR_NOT_DIRECTORY, 7),
            (UAPI16_ERROR_UNSUPPORTED, 8),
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
        assert_eq!(uapi16_source_kind_t::UAPI16_SOURCE_FILE as u64, 0);
        assert_eq!(uapi16_source_kind_t::UAPI16_SOURCE_URL as u64, 1);
        assert_eq!(uapi16_source_kind_t::UAPI16_SOURCE_LITERAL as u64, 2);
        assert_eq!(uapi16_source_flag_t::UAPI16_SOURCE_IMPLIED as u64, 1 << 0);
        assert_eq!(uapi16_source_flag_t::UAPI16_SOURCE_RANGE as u64, 1 << 1);
        assert_eq!(uapi16_source_flag_t::UAPI16_SOURCE_CUT as u64, 1 << 2);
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
            (uapi16_accept_flag_t::UAPI16_ACCEPT_UNVERIFIED, 3),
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
            assert_eq!(uapi16_validity_t::of(rust), c);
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
        assert_eq!(uapi16_read_t::UAPI16_READ_SIGNATURES as u64, 2);
        assert_eq!(uapi16_read_t::UAPI16_READ_SIGNATURE as u64, 3);
        // What a manifest has of the two kinds of flags is what the kernel
        // has for them.
        let inode_flags = uapi16_file_object::INODE_FLAGS.map(|(flag, _, _)| flag.bits());
        assert_eq!(inode_flags, [0x20, 0x10, 0x80, 0x0080_0000, 0x40]);
        let dos_attributes = uapi16_file_object::DOS_ATTRIBUTES.map(|(attribute, _, _)| attribute);
        assert_eq!(dos_attributes, [0x02, 0x04, 0x20]);
    }

    /// Every error of the crate has its kind and its errno in C.
    #[test]
    fn kinds_and_errnos() {
        use uapi16_error_kind_t::*;
        let of = |kind| Error::new(kind, String::new());
        for (kind, c, errno) in [
            (
                ErrorKind::Tree(TreeProblem::Duplicate),
                UAPI16_ERROR_DUPLICATE,
                libc::EEXIST,
            ),
            (
                ErrorKind::Tree(TreeProblem::Changed),
                UAPI16_ERROR_CHANGED,
                libc::ESTALE,
            ),
            (
                ErrorKind::Tree(TreeProblem::HardlinkMismatch),
                UAPI16_ERROR_HARDLINK_MISMATCH,
                libc::ESTALE,
            ),
            (
                ErrorKind::Tree(TreeProblem::UnwritableName),
                UAPI16_ERROR_UNWRITABLE_NAME,
                libc::EINVAL,
            ),
            (
                ErrorKind::Tree(TreeProblem::NotDirectory),
                UAPI16_ERROR_NOT_DIRECTORY,
                libc::ENOTDIR,
            ),
            (
                ErrorKind::Tree(TreeProblem::FeatureUnavailable),
                UAPI16_ERROR_UNSUPPORTED,
                libc::EOPNOTSUPP,
            ),
            (
                ErrorKind::Tree(TreeProblem::FeatureNotForTrees),
                UAPI16_ERROR_INVALID_ARGUMENT,
                libc::EINVAL,
            ),
            (ErrorKind::Tree(TreeProblem::Loop), UAPI16_ERROR_LOOP, libc::ELOOP),
            (
                ErrorKind::Tree(TreeProblem::MissingParent),
                UAPI16_ERROR_MISSING_PARENT,
                libc::ENOENT,
            ),
            (
                ErrorKind::Manifest(Problem::RecordTooLarge),
                UAPI16_ERROR_TOO_LARGE,
                libc::E2BIG,
            ),
            (
                ErrorKind::NotValid(ValidityProblem::Revoked),
                UAPI16_ERROR_REVOKED,
                libc::EKEYREVOKED,
            ),
            (
                ErrorKind::NotValid(ValidityProblem::NotYetValid),
                UAPI16_ERROR_NOT_YET_VALID,
                libc::EKEYEXPIRED,
            ),
            (
                ErrorKind::NotValid(ValidityProblem::Expired),
                UAPI16_ERROR_EXPIRED,
                libc::EKEYEXPIRED,
            ),
            (ErrorKind::Io, UAPI16_ERROR_IO, libc::EIO),
            (ErrorKind::InvalidArgument, UAPI16_ERROR_INVALID_ARGUMENT, libc::EINVAL),
            (ErrorKind::Callback, UAPI16_ERROR_CALLBACK, libc::EIO),
        ] {
            assert_eq!(kind_and_errno(of(kind)), (c, errno), "{:?}", kind);
        }
        // Every rule of the specification but the one of the size of a
        // record is the one kind, with the name of the rule.
        for &problem in Problem::ALL {
            let error = uapi16_error::from(of(ErrorKind::Manifest(problem)));
            let expected = match problem {
                Problem::RecordTooLarge => (UAPI16_ERROR_TOO_LARGE, libc::E2BIG),
                _ => (UAPI16_ERROR_MANIFEST, libc::EBADMSG),
            };
            assert_eq!((error.kind, error.errno), expected, "{:?}", problem);
            assert_eq!(error.problem, Some(problem));
            assert_eq!(problem.c_name().unwrap().to_str(), Ok(problem.as_str()));
        }
        // The errno of a name a manifest cannot hold says which rule it
        // breaks.
        for (problem, errno) in [
            (NameProblem::NotUtf8, libc::EILSEQ),
            (NameProblem::TooLong, libc::ENAMETOOLONG),
            (NameProblem::ContainsControlCharacter, libc::EINVAL),
        ] {
            let error = of(ErrorKind::Tree(TreeProblem::UnwritableName)).because(problem);
            assert_eq!(
                kind_and_errno(error),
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
        // EEXIST where a new file gets its name is the name that is taken.
        let exists = uapi16_error::from(Error::from(io(libc::EEXIST))).of_new_file();
        assert_eq!((exists.kind, exists.errno), (UAPI16_ERROR_EXISTS, libc::EEXIST));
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

    /// The header lists the names of the rules: every one of
    /// [`Problem::ALL`], in its order, and no other.
    #[test]
    fn the_header_names_every_rule() {
        let header = include_str!("uapi16.h");
        let (_, names) = header.split_once(" * The names are ").unwrap();
        let (names, _) = names.split_once(".\n */\nconst char *uapi16_error_problem(").unwrap();
        let listed: Vec<&str> = names.split('"').skip(1).step_by(2).collect();
        let rules: Vec<&str> = Problem::ALL.iter().map(|problem| problem.as_str()).collect();
        assert_eq!(listed, rules);
    }

    /// UAPI16_FEATURES_SET() is written by hand. It has a line for each
    /// word of a uapi16_features_t, in their order, and no other.
    #[test]
    fn the_macro_fills_every_word() {
        let header = include_str!("uapi16.h");
        let (_, set) = header.split_once("#define UAPI16_FEATURES_SET(...) \\\n").unwrap();
        let (set, _) = set.split_once("        } }\n").unwrap();
        let mut lines = set.lines();
        assert_eq!(lines.next(), Some("        { sizeof(uapi16_features_t), { \\"));
        let words: Vec<&str> = lines
            .map(|line| line.trim_end_matches(" \\").trim_end_matches(',').trim())
            .collect();
        let expected: Vec<String> = (0..UAPI16_FEATURES_WORDS)
            .map(|word| format!("UAPI16_FEATURES_OR_({}, __VA_ARGS__)", word))
            .collect();
        assert_eq!(words, expected);
    }

    /// An error says in C what it says in Rust: the names, the feature, the
    /// name as its directory has it with the rule it breaks, the field, the
    /// record and the rule. The names of fields, rules and features are
    /// constants: the same string every time.
    #[test]
    fn what_an_error_is_about() {
        let error = Error::new(ErrorKind::Tree(TreeProblem::HardlinkMismatch), String::new())
            .named("a/second")
            .linked(NameBuf::new("a/first").unwrap());
        let error = uapi16_error::from(error);
        assert_eq!(error.path.as_deref(), Some(c"a/second"));
        assert_eq!(error.hardlink_path.as_deref(), Some(c"a/first"));
        assert_eq!((error.field, error.record, error.problem), (None, None, None));

        let error =
            Error::new(ErrorKind::Tree(TreeProblem::FeatureUnavailable), String::new()).about(Features::USER_XATTR);
        let error = uapi16_error::from(error);
        assert_eq!(error.feature, Some(uapi16_feature_t::UAPI16_FEATURE_USER_XATTR));

        let error = Error::new(ErrorKind::Tree(TreeProblem::UnwritableName), String::new())
            .named("a")
            .raw(OsStr::from_bytes(b"\xff"))
            .because(NameProblem::NotUtf8);
        let error = uapi16_error::from(error);
        assert_eq!(error.raw_name.as_deref(), Some(&b"\xff"[..]));
        assert_eq!(
            error.name_problem,
            Some(uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NOT_UTF8)
        );

        let refused = || {
            let error = Error::manifest(Problem::FieldNotPermitted, String::new());
            uapi16_error::from(error.at(Field::InodeToken).in_record(7).named("x"))
        };
        let error = refused();
        assert_eq!(error.field, Some(Field::InodeToken));
        assert_eq!(error.record, Some(7));
        assert_eq!(error.problem, Some(Problem::FieldNotPermitted));
        // The record as C gets it: 0 is the record of the root, and an
        // error about no record stores none.
        for number in [0, 7] {
            let about = Error::manifest(Problem::FieldNotPermitted, String::new()).in_record(number);
            let e = uapi16_error::from(about).into_raw();
            let mut record = 77u64;
            // SAFETY: `e` is an error that is freed once, here, and `record`
            // is a local.
            unsafe {
                assert_eq!(uapi16_error_record(e, &mut record), 0);
                assert_eq!(record, number);
                assert_eq!(uapi16_error_record(e, ptr::null_mut()), -libc::EINVAL);
                assert_eq!(uapi16_error_record(ptr::null(), &mut record), -libc::EINVAL);
                assert!(uapi16_error_free(e).is_null());
            }
        }
        let e = uapi16_error::misuse().into_raw();
        let mut record = 77u64;
        // SAFETY: as above.
        unsafe {
            assert_eq!(uapi16_error_record(e, &mut record), -libc::ENODATA);
            assert_eq!(record, 77);
            assert!(uapi16_error_free(e).is_null());
        }
        assert_eq!(Field::InodeToken.c_name(), Some(c"inodeToken"));
        assert_eq!(Problem::FieldNotPermitted.c_name(), Some(c"fieldNotPermitted"));
        let again = |name: Option<&CStr>| name.map(CStr::as_ptr);
        assert_eq!(again(Field::InodeToken.c_name()), again(Field::InodeToken.c_name()));
        assert_eq!(
            again(Problem::FieldNotPermitted.c_name()),
            again(Problem::FieldNotPermitted.c_name())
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

    /// The size of a set: one above the largest size is too large, one
    /// below the first size or that is no multiple of 8 is none. Nothing of
    /// a set with such a size is read but the size, and nothing of it is
    /// written. The calls without a result take it for a set without
    /// features and change nothing. No set is none either.
    #[test]
    fn sizes_of_sets() {
        const FIRST: u64 = UAPI16_FEATURES_SIZE_VER0 as u64;
        const MAX: u64 = UAPI16_FEATURES_SIZE_MAX as u64;
        const WORD: u64 = SetWords::WORD_SIZE;
        let words = |size: u64| SetWords::count_of(size).map_err(|e| e.errno);
        assert_eq!(UAPI16_FEATURES_SIZE_VER0, 24);
        for (size, expected) in [
            (FIRST, 2),
            (FIRST + WORD, 3),
            (FIRST + 2 * WORD, 4),
            (MAX - WORD, CallerSet::WORDS_MAX - 1),
            (MAX, CallerSet::WORDS_MAX),
        ] {
            assert_eq!(words(size), Ok(expected), "{}", size);
        }
        let no_sizes = [
            0,
            1,
            WORD,
            FIRST - WORD,
            FIRST - 1,
            FIRST + 1,
            FIRST + WORD / 2,
            FIRST + WORD - 1,
            FIRST + WORD + 1,
            MAX - 1,
        ];
        let too_large = [MAX + 1, MAX + WORD, 1 << 32, (1 << 32) + FIRST, u64::MAX - 7, u64::MAX];
        for size in no_sizes {
            assert_eq!(words(size), Err(libc::EINVAL), "{}", size);
        }
        for size in too_large {
            assert_eq!(words(size), Err(libc::E2BIG), "{}", size);
        }

        for (sizes, errno) in [(&no_sizes[..], libc::EINVAL), (&too_large[..], libc::E2BIG)] {
            for &size in sizes {
                let mut none = CallerSet::sized(size);
                let mut some = CallerSet::of(2, &[1, 65]);
                // SAFETY: each set is as long as it says where its size is
                // one a set has, and its size can be read where it is not.
                unsafe {
                    assert_eq!(uapi16_features_add(none.as_mut_ptr(), 1), -errno);
                    assert_eq!(uapi16_features_remove(none.as_mut_ptr(), 1), -errno);
                    assert!(!uapi16_features_has(none.as_ptr(), 1));
                    assert_eq!(uapi16_features_next(none.as_ptr(), 0), 0);
                    assert!(!uapi16_features_equal(none.as_ptr(), none.as_ptr()));
                    assert!(!uapi16_features_equal(none.as_ptr(), some.as_ptr()));
                    assert!(!uapi16_features_equal(some.as_ptr(), none.as_ptr()));
                    uapi16_features_union(some.as_mut_ptr(), none.as_ptr());
                    uapi16_features_intersect(some.as_mut_ptr(), none.as_ptr());
                    uapi16_features_subtract(some.as_mut_ptr(), none.as_ptr());
                    assert_eq!(some, CallerSet::of(2, &[1, 65]));
                    uapi16_features_union(none.as_mut_ptr(), some.as_ptr());
                    uapi16_features_intersect(none.as_mut_ptr(), some.as_ptr());
                    uapi16_features_subtract(none.as_mut_ptr(), some.as_ptr());
                    assert_eq!(uapi16_features_default(none.as_mut_ptr()), -errno);
                    assert_eq!(uapi16_features_known(none.as_mut_ptr()), -errno);
                }
                assert_eq!(none, CallerSet::sized(size));
            }
        }

        let mut some = CallerSet::of(2, &[1, 65]);
        // SAFETY: NULL is no set, and the others are sets of a caller.
        unsafe {
            assert_eq!(uapi16_features_add(ptr::null_mut(), 1), -libc::EINVAL);
            assert_eq!(uapi16_features_remove(ptr::null_mut(), 1), -libc::EINVAL);
            assert!(!uapi16_features_has(ptr::null(), 1));
            assert_eq!(uapi16_features_next(ptr::null(), 0), 0);
            assert!(!uapi16_features_equal(ptr::null(), ptr::null()));
            assert!(!uapi16_features_equal(some.as_ptr(), ptr::null()));
            assert!(!uapi16_features_equal(ptr::null(), some.as_ptr()));
            uapi16_features_union(some.as_mut_ptr(), ptr::null());
            uapi16_features_intersect(some.as_mut_ptr(), ptr::null());
            uapi16_features_subtract(some.as_mut_ptr(), ptr::null());
            uapi16_features_union(ptr::null_mut(), some.as_ptr());
            uapi16_features_intersect(ptr::null_mut(), some.as_ptr());
            uapi16_features_subtract(ptr::null_mut(), some.as_ptr());
            assert_eq!(uapi16_features_default(ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_features_known(ptr::null_mut()), -libc::EINVAL);
        }
        assert_eq!(some, CallerSet::of(2, &[1, 65]));
    }

    /// The bits of a set: a feature is added, asked for and taken out by
    /// its number, in sets of the first size, of the next one and of the
    /// largest. UAPI16_FEATURE_NONE is no feature, and neither is a number
    /// the set has no room for. A walk gives the features in the order of
    /// their numbers, from any number on, and goes from every word into the
    /// next one. The size is never written.
    #[test]
    fn bits_of_sets() {
        for words in [2, 3, CallerSet::WORDS_MAX] {
            let last = (words * CallerSet::BITS) as FeatureNumber;
            let mut set = CallerSet::of(words, &[]);
            let size = set.size();
            let numbers = [1, 2, 31, 32, 63, 64, 65, 100, 128, last - 64, last - 1, last];
            let mut expected = Vec::new();
            for feature in numbers {
                // SAFETY: the set is as long as its size says.
                unsafe {
                    assert!(!uapi16_features_has(set.as_ptr(), feature) || expected.contains(&feature));
                    assert_eq!(uapi16_features_add(set.as_mut_ptr(), feature), 0);
                    assert_eq!(uapi16_features_add(set.as_mut_ptr(), feature), 0);
                    assert!(uapi16_features_has(set.as_ptr(), feature));
                }
                if !expected.contains(&feature) {
                    expected.push(feature);
                }
                expected.sort_unstable();
                assert_eq!(set.features(), expected, "{} words, {}", words, feature);
                assert_eq!(set.walked(), expected);
            }
            for none in [0, last + 1, last + 64, 1 << 31, FeatureNumber::MAX] {
                // SAFETY: as above.
                unsafe {
                    assert_eq!(uapi16_features_add(set.as_mut_ptr(), none), -libc::EINVAL);
                    assert_eq!(uapi16_features_remove(set.as_mut_ptr(), none), -libc::EINVAL);
                    assert!(!uapi16_features_has(set.as_ptr(), none));
                }
            }
            // A walk goes on from any number, whether the set has it or
            // not, and ends past the last feature. Miri takes minutes for
            // every number of the largest set, so there the walk goes on
            // from the numbers next to every feature and at the two ends
            // of the set.
            let every: Vec<FeatureNumber> = if cfg!(miri) {
                let near = [0, last].into_iter().chain(numbers);
                near.flat_map(|number| [number.saturating_sub(1), number, number + 1])
                    .collect()
            } else {
                (0..=last + 1).collect()
            };
            for after in every {
                let next = expected.iter().copied().find(|feature| *feature > after);
                // SAFETY: as above.
                let walked = unsafe { uapi16_features_next(set.as_ptr(), after) };
                assert_eq!(walked, next.unwrap_or(0), "{} words, after {}", words, after);
            }
            for after in [last + 64, 1 << 31, FeatureNumber::MAX] {
                // SAFETY: as above.
                assert_eq!(unsafe { uapi16_features_next(set.as_ptr(), after) }, 0);
            }
            for feature in numbers {
                // SAFETY: as above.
                unsafe {
                    assert_eq!(uapi16_features_remove(set.as_mut_ptr(), feature), 0);
                    assert_eq!(uapi16_features_remove(set.as_mut_ptr(), feature), 0);
                    assert!(!uapi16_features_has(set.as_ptr(), feature));
                }
                expected.retain(|kept| *kept != feature);
                assert_eq!(set.walked(), expected);
            }
            assert_eq!(set, CallerSet::of(words, &[]));
            assert_eq!(set.size(), size);

            // A walk goes from every word into the next one: over a set
            // with the first and the last feature of each word it gives
            // every one of them, each after the one before it.
            let ends: Vec<FeatureNumber> = (0..words as FeatureNumber)
                .flat_map(|word| [word * u64::BITS + 1, (word + 1) * u64::BITS])
                .collect();
            assert_eq!(CallerSet::of(words, &ends).walked(), ends);
        }
    }

    /// Two sets are combined by the sizes they carry: a word a set does not
    /// have counts as 0, the first set keeps its size, and a union drops
    /// what the first set has no room for. Two sets are equal that have the
    /// same features, whatever their sizes are. A set is combined with
    /// itself as with another.
    #[test]
    fn sets_combined() {
        type Combine = unsafe extern "C" fn(*mut uapi16_features_t, *const uapi16_features_t);
        // What a call makes of a word of the first set and one of the other.
        type Words = fn(u64, u64) -> u64;
        let calls: [(Combine, Words); 3] = [
            (uapi16_features_union, |own, theirs| own | theirs),
            (uapi16_features_intersect, |own, theirs| own & theirs),
            (uapi16_features_subtract, |own, theirs| own & !theirs),
        ];
        let patterns: [&[u64]; 6] = [
            &[0, 0],
            &[0x8000_0000_4000_0003, 1],
            &[0x0000_0001_4000_0002, 0x8000_0000_0000_0001],
            &[1, 0, 0x10],
            &[0x8000_0000_4000_0003, 1, 0, 0x8000_0000_0000_0000],
            &[u64::MAX, u64::MAX, u64::MAX],
        ];
        let word = |words: &[u64], index: usize| words.get(index).copied().unwrap_or(0);
        for own in patterns {
            for theirs in patterns {
                for (call, combined) in calls {
                    let mut set = CallerSet::with_words(own);
                    let other = CallerSet::with_words(theirs);
                    // SAFETY: both are sets of a caller, as long as their
                    // sizes say.
                    unsafe { call(set.as_mut_ptr(), other.as_ptr()) };
                    let expected: Vec<u64> = (0..own.len())
                        .map(|index| combined(own[index], word(theirs, index)))
                        .collect();
                    assert_eq!(set, CallerSet::with_words(&expected), "{:x?} {:x?}", own, theirs);
                    assert_eq!(other, CallerSet::with_words(theirs));
                }
                let same = (0..own.len().max(theirs.len())).all(|index| word(own, index) == word(theirs, index));
                let (a, b) = (CallerSet::with_words(own), CallerSet::with_words(theirs));
                // SAFETY: as above.
                assert_eq!(unsafe { uapi16_features_equal(a.as_ptr(), b.as_ptr()) }, same);
            }
            // With itself: the same set is read and written.
            for (call, combined) in calls {
                let mut set = CallerSet::with_words(own);
                let itself = set.as_mut_ptr();
                // SAFETY: the set is one of a caller, and both arguments
                // are this one set.
                unsafe {
                    call(itself, itself);
                    assert!(uapi16_features_equal(itself, itself));
                }
                let expected: Vec<u64> = own.iter().map(|word| combined(*word, *word)).collect();
                assert_eq!(set, CallerSet::with_words(&expected));
            }
        }
        // A set without a feature in its words past the first size is
        // equal to the shorter one, and the largest set there is to one of
        // the first size.
        let largest = CallerSet::of(CallerSet::WORDS_MAX, &[1, 128]);
        let first = CallerSet::of(2, &[1, 128]);
        // SAFETY: as above.
        unsafe {
            assert!(uapi16_features_equal(largest.as_ptr(), first.as_ptr()));
            assert!(uapi16_features_equal(first.as_ptr(), largest.as_ptr()));
            let last = (CallerSet::WORDS_MAX * CallerSet::BITS) as FeatureNumber;
            let more = CallerSet::of(CallerSet::WORDS_MAX, &[1, 128, last]);
            assert!(!uapi16_features_equal(more.as_ptr(), first.as_ptr()));
            assert!(!uapi16_features_equal(first.as_ptr(), more.as_ptr()));
            let mut union = CallerSet::of(2, &[2]);
            uapi16_features_union(union.as_mut_ptr(), more.as_ptr());
            assert_eq!(union, CallerSet::of(2, &[1, 2, 128]));
        }
    }

    /// The calls that fill a set, with sets that are shorter than the set
    /// of the library, as long and longer. A set is filled by its own size:
    /// the words both have are copied, the rest of the set is cleared, and
    /// its size is never written.
    #[test]
    fn sets_filled() {
        let known = Features::ALL.word(0);
        let default = Features::DEFAULT.word(0);
        assert_eq!(known, (1 << uapi16_feature_t::ALL.len()) - 1);
        assert_eq!((Features::ALL.word(1), Features::ALL.word(usize::MAX)), (0, 0));

        // Filled: every word of the set is written, and no other.
        for words in [2, 3, 4, CallerSet::WORDS_MAX] {
            let ones = vec![u64::MAX; words];
            let mut expected = vec![0; words];
            for (stored, fill) in [
                (default, uapi16_features_default as unsafe extern "C" fn(_) -> _),
                (known, uapi16_features_known),
            ] {
                let mut set = CallerSet::with_words(&ones);
                // SAFETY: the set is as long as its size says.
                assert_eq!(unsafe { fill(set.as_mut_ptr()) }, 0);
                expected[0] = stored;
                assert_eq!(set, CallerSet::with_words(&expected));
            }
        }
        // A set that is shorter than the set of the library gets the words
        // it has room for. No header gives a set that short, so this one
        // is made by hand.
        let mut short = [u64::MAX];
        let mut filled = SetWordsMut {
            first: short.as_mut_ptr(),
            count: short.len(),
            set: PhantomData,
        };
        filled.fill(Features::ALL);
        assert_eq!(short, [known]);

        // A set that is shorter than the set of the library has no feature
        // in the words it lacks.
        let short = [default];
        let read = SetWords {
            first: short.as_ptr(),
            count: short.len(),
            set: PhantomData,
        };
        assert_eq!((read.word(0), read.word(1), read.word(usize::MAX)), (default, 0, 0));
        assert!(read.has(1) && !read.has(65) && !read.has(FeatureNumber::MAX));
        assert_eq!((read.next(0), read.next(64), read.next(FeatureNumber::MAX)), (1, 0, 0));
        // It is compared and combined with a longer one as any other: the
        // longer set loses what the shorter one lacks in an intersection,
        // and keeps it in a union.
        let equal = CallerSet::with_words(&[default, 0, 0]);
        let mut longer = CallerSet::with_words(&[default | (1 << 63), 1, 1]);
        // SAFETY: the sets are as long as their sizes say.
        unsafe {
            let equal = SetWords::new(equal.as_ptr()).unwrap();
            assert!(read.equals(equal) && equal.equals(read) && read.equals(read));
            let mut own = SetWordsMut::new(longer.as_mut_ptr()).unwrap();
            assert!(!read.equals(own.words()) && !own.words().equals(read));
            own.combine(read, |own, theirs| own | theirs);
            assert!(!read.equals(own.words()));
            own.combine(read, |own, theirs| own & theirs);
            assert!(read.equals(own.words()) && own.words().equals(read));
        }
        assert_eq!(longer, CallerSet::with_words(&[default, 0, 0]));
        // And it is changed by its one word: it has room for 64 features,
        // and takes of a longer set what it has room for.
        let longer = CallerSet::with_words(&[2, 1, 1]);
        let mut short = [0];
        let mut changed = SetWordsMut {
            first: short.as_mut_ptr(),
            count: short.len(),
            set: PhantomData,
        };
        assert!(changed.change(64, true).is_ok() && changed.change(1, true).is_ok());
        assert!(changed.change(1, false).is_ok() && changed.words().has(64));
        for none in [0, 65, FeatureNumber::MAX] {
            assert_eq!(changed.change(none, true).unwrap_err().errno, libc::EINVAL);
            assert_eq!(changed.change(none, false).unwrap_err().errno, libc::EINVAL);
        }
        // SAFETY: the set is as long as its size says.
        let other = unsafe { SetWords::new(longer.as_ptr()) }.unwrap();
        changed.combine(other, |own, theirs| own | theirs);
        assert!(!changed.words().equals(other) && !other.equals(changed.words()));
        assert_eq!((changed.words().next(0), changed.words().next(2)), (2, 64));
        assert_eq!(changed.words().next(64), 0);
        changed.combine(other, |own, theirs| own & !theirs);
        assert_eq!(short, [1 << 63]);
    }

    /// What a caller passes is checked before it is used: names, flags,
    /// bits, orders, descriptors, bytes and places.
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
        assert_eq!(Name::of_text(text(c"")).unwrap(), Name::ROOT);
        assert_eq!(Name::of_text(text(c"a/b")).unwrap().as_str(), "a/b");
        assert_eq!(misuse(Name::of_text(Text(ptr::null(), PhantomData)).unwrap_err()), None);
        for (name, problem) in [
            (c"a//b", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY_COMPONENT),
            (c"a/../b", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_DOT_COMPONENT),
            (c"\xff", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_NOT_UTF8),
            (c"Uapi16Manifest", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_RESERVED),
            (c"a\x01", uapi16_name_problem_t::UAPI16_NAME_PROBLEM_CONTROL_CHARACTER),
        ] {
            assert_eq!(
                misuse(Name::of_text(text(name)).unwrap_err()),
                Some(problem),
                "{:?}",
                name
            );
        }

        assert_eq!(AddFlags::of_bits(0).unwrap(), AddFlags::NONE);
        assert_eq!(
            AddFlags::of_bits(3).unwrap(),
            AddFlags::CROSS_MOUNTS | AddFlags::GRACEFUL
        );
        assert_eq!(
            AddFlags::of_bits(7).unwrap(),
            AddFlags::CROSS_MOUNTS | AddFlags::GRACEFUL | AddFlags::AVAILABLE_FEATURES
        );
        for bits in [1 << 3, 1 << 63, u64::MAX] {
            unknown(AddFlags::of_bits(bits).unwrap_err());
        }
        assert_eq!(Order::of_number(1).unwrap(), Some(Order::CodePoint));
        assert_eq!(Order::of_number(0).unwrap(), None);
        for number in [2, u64::MAX] {
            unknown(Order::of_number(number).unwrap_err());
        }
        for (c, rust) in Order::ALL {
            assert_eq!(Order::number(rust), c);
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
        misuse(uapi16_manifest_options::file_name(Text(ptr::null(), PhantomData)).unwrap_err());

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

        // A place is written to once, and one that is needed is not NULL.
        let mut number = 0u64;
        // SAFETY: `number` is a local that nothing else uses.
        unsafe { Place::new(&mut number) }.needed().unwrap().store(7);
        assert_eq!(number, 7);
        // SAFETY: NULL is no place, and nothing is written to it.
        let nowhere = unsafe { Place::<u64>::new(ptr::null_mut()) };
        misuse(nowhere.needed().unwrap_err());
        // SAFETY: as above.
        unsafe { Place::<u64>::new(ptr::null_mut()) }.store(1);

        // A string that is no UTF-8 has an order all the same.
        assert_eq!(Text(ptr::null(), PhantomData).lossy(), "");
        assert_eq!(text(c"a\xffb").lossy(), "a\u{fffd}b");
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
        for (feature, taken, dropped) in [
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
            assert_eq!(uapi16_feature_t::taken(feature).map_err(|e| e.errno), taken);
            assert_eq!(uapi16_feature_t::dropped(feature).map_err(|e| e.errno), dropped);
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
        assert_eq!(uapi16_file_object::of_root(&read).features, None);
        read.set_features(Features::NONE);
        assert_eq!(uapi16_file_object::of_root(&read).features, Some(Features::NONE));
        // Any other object records none, and lists none where it has no
        // features. A setter stores them all the same, and a writer
        // refuses them.
        let mut file = object(c"file");
        assert_eq!((file.features, file.recorded_features()), (None, Features::NONE));
        file.add_feature(mtime).unwrap();
        assert_eq!(file.features, Some(Features::MTIME));
        assert_eq!(file.only_the_root_has(), Some(Field::Features));
        file.remove_feature(mtime).unwrap();
        assert_eq!(file.features, None);
        file.set_features(Features::DEFAULT).unwrap();
        assert_eq!(file.features, Some(Features::DEFAULT));
        file.set_features(Features::NONE).unwrap();
        assert_eq!((file.features, file.only_the_root_has()), (None, None));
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
        assert_eq!(o.object.inode_type().st_mode(), libc::S_IFREG);
        assert!(!o.is_root());

        o.set_name(text(c"dir/other")).unwrap();
        assert_eq!(name(&o).as_c_str(), c"dir/other");
        assert_eq!(o.set_name(text(c"")).unwrap_err().errno, libc::EINVAL);
        assert_eq!(o.set_name(text(c"a//b")).unwrap_err().errno, libc::EINVAL);
        assert_eq!(name(&o).as_c_str(), c"dir/other");

        for (inode_type, st_mode) in InodeType::ST_MODES {
            o.set_type(st_mode | 0o777).unwrap();
            assert_eq!(o.object.inode_type(), inode_type);
            assert_eq!(inode_type.st_mode(), st_mode);
        }
        assert_eq!(o.set_type(0).unwrap_err().errno, libc::EINVAL);
        assert_eq!(o.set_type(0o777).unwrap_err().errno, libc::EINVAL);
        o.set_type(libc::S_IFREG).unwrap();

        absent(o.inode().unwrap().mode().ok_or_else(uapi16_error::absent).unwrap_err());
        o.set_mode(libc::S_IFREG | 0o4755).unwrap();
        assert_eq!(o.object.inode().mode().map(Mode::bits), Some(0o4755));
        assert_eq!(o.object.inode_type(), InodeType::Regular);
        // A bit that is neither of the file type nor of the mode is refused.
        for no_mode in [(libc::S_IFMT | 0o7777) + 1, !libc::S_IFMT] {
            assert_eq!(o.set_mode(no_mode).unwrap_err().errno, libc::EINVAL);
        }
        assert_eq!(o.object.inode().mode().map(Mode::bits), Some(0o4755));

        absent(o.user_name().unwrap_err());
        absent(o.group_name().unwrap_err());
        absent(o.fs_label().unwrap_err());
        o.set_user_name(text(c"root")).unwrap();
        o.set_group_name(text(c"wheel")).unwrap();
        let (user, group) = (o.user_name().unwrap(), o.group_name().unwrap());
        // SAFETY: the two are strings of the object, which is not changed
        // while they are read.
        let (user, group) = unsafe { (CStr::from_ptr(user), CStr::from_ptr(group)) };
        assert_eq!((user, group), (c"root", c"wheel"));
        assert_eq!(o.user_name().unwrap(), o.user_name().unwrap());
        assert_eq!(o.set_user_name(text(c"\xff")).unwrap_err().errno, libc::EINVAL);
        assert_eq!(o.object.inode().user_name(), Some("root"));
        // NULL takes the name away.
        o.set_user_name(Text(ptr::null(), PhantomData)).unwrap();
        assert_eq!(o.object.inode().user_name(), None);
        absent(o.user_name().unwrap_err());
        o.set_user_name(text(c"root")).unwrap();

        o.set_inode_token(7).unwrap();
        assert_eq!(o.object.inode_token().map(NonZeroU64::get), Some(7));
        o.set_inode_token(UAPI16_INODE_TOKEN_NONE).unwrap();
        assert_eq!(o.object.inode_token(), None);

        // Extended attributes: none said, none there, and some, in the
        // order of their names.
        absent(o.user_xattrs().unwrap_err());
        assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
        o.set_user_xattrs(xattrs(&[])).unwrap();
        assert_eq!(o.user_xattrs().unwrap(), 0);
        o.add_user_xattr(text(c"b"), bytes(b"two")).unwrap();
        o.add_user_xattr(text(c"a"), bytes(b"")).unwrap();
        o.add_user_xattr(text(c"b"), bytes(b"2\x00")).unwrap();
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
        o.set_user_xattrs(xattrs(&[])).unwrap();
        assert_eq!(o.user_xattrs().unwrap(), 0);
        // None of the names that were handed out is one of its attributes.
        assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
        // The names that were handed out are made anew after every change:
        // of all the attributes, and of one that is added.
        o.add_user_xattr(text(c"z"), bytes(b"1")).unwrap();
        assert_eq!(xattr(&o, 0), (c"z".to_owned(), b"1".to_vec()));
        o.add_user_xattr(text(c"y"), bytes(b"2")).unwrap();
        assert_eq!(xattr(&o, 0), (c"y".to_owned(), b"2".to_vec()));
        assert_eq!(xattr(&o, 1), (c"z".to_owned(), b"1".to_vec()));
        // A list takes the place of what the object listed. An attribute
        // that add_user_xattr() refuses and a name that comes twice fail,
        // and change nothing, also in another process, where what the
        // call is given comes first.
        let list = [attribute(c"b", b"2"), attribute(c"a", b"")];
        o.set_user_xattrs(xattrs(&list)).unwrap();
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
        for list in wrong {
            assert_eq!(o.set_user_xattrs(xattrs(list)).unwrap_err().errno, libc::EINVAL);
            assert_eq!(o.user_xattrs().unwrap(), 2);
            assert_eq!(xattr(&o, 1), (c"b".to_owned(), b"2".to_vec()));
        }
        if let Some(elsewhere) = Process::elsewhere() {
            let made = mem::replace(&mut o.process, elsewhere);
            assert_eq!(o.set_user_xattrs(xattrs(wrong[0])).unwrap_err().errno, libc::EINVAL);
            assert_eq!(o.set_user_xattrs(xattrs(&list)).unwrap_err().errno, libc::ECHILD);
            o.process = made;
        }
        // NULL takes the list away, whatever the count is, and an empty
        // one lists none.
        // SAFETY: NULL is no attributes.
        o.set_user_xattrs(unsafe { Xattrs::new(ptr::null(), 2) }).unwrap();
        absent(o.user_xattrs().unwrap_err());
        assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
        o.set_user_xattrs(xattrs(&[])).unwrap();
        assert_eq!(o.user_xattrs().unwrap(), 0);

        // Whether it is read-only has three answers, and a setter for
        // each.
        for (c, rust) in uapi16_read_only_t::ALL {
            o.set_read_only(c as u64).unwrap();
            assert_eq!(o.object.inode().read_only(), rust);
            assert_eq!(uapi16_read_only_t::of(rust), c);
        }
        assert_eq!(o.set_read_only(3).unwrap_err().errno, libc::EINVAL);
        assert_eq!(o.object.inode().read_only(), Some(true));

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
        assert_eq!(o.object.inode().read_only(), Some(true));

        // Where the data can be taken from. A regular file without contents
        // objects has it in the file of its own name. The object takes the
        // contents objects it is given, in their order, and hands out
        // copies of them.
        let kinds = Accept::FILE | Accept::URL | Accept::LITERAL;
        let implied = |o: &uapi16_file_object| {
            let sources: Vec<_> = o.object.sources(kinds).map(|source| source.is_implied()).collect();
            sources == [true]
        };
        assert!(implied(&o));
        assert_eq!(o.contents_count().unwrap(), 0);
        assert_eq!(o.contents_object(0).unwrap_err().errno, libc::EINVAL);
        let mut part = in_file(c"blobs/1");
        part.contents_mut().unwrap().set_offset(2);
        hand_over(&mut o, part).unwrap();
        hand_over(&mut o, in_file(c"blobs/2")).unwrap();
        assert!(!implied(&o));
        assert_eq!(o.object.sources(kinds).count(), 2);
        assert_eq!(o.contents_count().unwrap(), 2);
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
        // The strings of a contents object stay until it names another
        // place.
        let mut copy = o.contents_object(0).unwrap();
        assert_eq!(copy.file().unwrap(), copy.file().unwrap());
        absent(copy.url().unwrap_err());
        copy.set_url(text(c"https://example.com/1")).unwrap();
        absent(copy.file().unwrap_err());
        // SAFETY: the URL is a string of the contents object, which is not
        // changed while this reads it.
        assert_eq!(unsafe { CStr::from_ptr(copy.url().unwrap()) }, c"https://example.com/1");
        assert_eq!(named(&o, 0), (c"blobs/1".to_owned(), 2));
        // A list takes the place of the contents objects, in its order, and
        // a copy the object handed out goes back to it as any other does. No
        // list takes them all away.
        let second = o.contents_object(1).unwrap();
        hand_over_all(&mut o, vec![in_file(c"blobs/3"), second]).unwrap();
        assert_eq!(o.contents_count().unwrap(), 2);
        assert_eq!(named(&o, 0), (c"blobs/3".to_owned(), 0));
        assert_eq!(named(&o, 1), (c"blobs/2".to_owned(), 0));
        hand_over_all(&mut o, Vec::new()).unwrap();
        assert_eq!(o.contents_count().unwrap(), 0);
        assert!(implied(&o));
        let empty = copy.set_file(text(c"")).unwrap_err();
        assert_eq!(
            empty.name_problem,
            Some(uapi16_name_problem_t::UAPI16_NAME_PROBLEM_EMPTY)
        );
        o.set_type(libc::S_IFLNK).unwrap();
        o.set_symlink_target(Some(bytes(b"to\xff"))).unwrap();
        assert_eq!(o.symlink_target().unwrap(), b"to\xff");
        let sources: Vec<_> = o.object.sources(kinds).map(|source| source.location()).collect();
        assert_eq!(sources, [SourceLocation::Literal(b"to\xff")]);
        let mut fifo = object(c"fifo");
        fifo.set_type(libc::S_IFIFO).unwrap();
        assert_eq!(fifo.object.sources(kinds).count(), 0);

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
        copy.add_http_header(text(c"Gone"), text(c"1")).unwrap();
        let list = [http_header(c"X-B", c"2"), http_header(c"X-A", c"")];
        copy.set_http_headers(headers(&list)).unwrap();
        assert_eq!(copy.http_headers().unwrap(), 2);
        assert_eq!(field(&copy, 0), (c"X-B".to_owned(), c"2".to_owned()));
        assert_eq!(field(&copy, 1), (c"X-A".to_owned(), c"".to_owned()));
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
        for list in &wrong {
            assert_eq!(copy.set_http_headers(headers(list)).unwrap_err().errno, libc::EINVAL);
            assert_eq!(copy.http_headers().unwrap(), 2);
            assert_eq!(field(&copy, 0), (c"X-B".to_owned(), c"2".to_owned()));
        }
        if let Some(elsewhere) = Process::elsewhere() {
            let made = mem::replace(&mut copy.process, elsewhere);
            assert_eq!(
                copy.set_http_headers(headers(&wrong[4])).unwrap_err().errno,
                libc::EINVAL
            );
            assert_eq!(copy.set_http_headers(headers(&list)).unwrap_err().errno, libc::ECHILD);
            copy.process = made;
        }
        // SAFETY: NULL is no header fields.
        let none = unsafe { HttpHeaders::new(ptr::null(), 2) };
        copy.set_http_headers(none).unwrap();
        assert_eq!(copy.http_headers().unwrap(), 0);
        assert_eq!(copy.http_header(0).unwrap_err().errno, libc::EINVAL);
        copy.set_http_headers(headers(&list)).unwrap();
        copy.set_http_headers(headers(&[])).unwrap();
        assert_eq!(copy.http_headers().unwrap(), 0);

        // What the object states, as the features of its fields.
        let mut plain = object(c"plain");
        assert_eq!(plain.stated_features(), Features::NONE);
        plain.set_mode(0o644).unwrap();
        plain.file_mut().unwrap().set_size(Some(1));
        assert_eq!(plain.stated_features(), Features::MODE | Features::SIZE);
        plain.check_validity(0).unwrap();
        plain.as_file(None).unwrap();
        assert_eq!(plain.as_root().unwrap_err().errno, libc::EINVAL);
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
            assert_eq!(e.problem, Some(Problem::FieldNotPermitted));
            assert_eq!(e.field.and_then(Field::c_name), Some(field));
            e.path
        };
        let mut root = object(c"");
        assert!(root.is_root());
        assert_eq!(root.object.inode_type().st_mode(), libc::S_IFDIR);
        root.set_type(libc::S_IFDIR).unwrap();
        assert_eq!(root.set_type(libc::S_IFREG).unwrap_err().errno, libc::EINVAL);
        assert_eq!(root.set_name(text(c"a")).unwrap_err().errno, libc::EINVAL);
        root.set_mode(0o755).unwrap();
        root.set_fs_label(text(c"label")).unwrap();
        root.file_system_mut().unwrap().set_fat_serial(Some(FatSerial::new(7)));
        // SAFETY: fs_label() returns a string of the object, which is not
        // changed while it is read.
        assert_eq!(unsafe { CStr::from_ptr(root.fs_label().unwrap()) }, c"label");
        assert_eq!(
            root.stated_features(),
            Features::MODE | Features::FS_LABEL | Features::FAT_SERIAL
        );
        let written = root.as_root().unwrap();
        assert_eq!(written.inode().mode().map(Mode::bits), Some(0o755));
        assert_eq!(written.file_system().label(), Some("label"));
        assert_eq!(written.file_system().fat_serial().map(FatSerial::get), Some(7));

        // What a root can't have is stored, and refused when it is written.
        type Setter = fn(&mut uapi16_file_object);
        let setters: [(&CStr, Setter); 6] = [
            (c"size", |o| o.file_mut().unwrap().set_size(Some(1))),
            (c"sha256", |o| o.file_mut().unwrap().set_sha256(Some(Sha256::EMPTY))),
            (c"contents", |o| {
                let literal = ContentsObject::new(ContentsSource::Literal(b"t".to_vec()));
                o.file_mut().unwrap().add_contents(literal)
            }),
            (c"inodeToken", |o| o.set_inode_token(1).unwrap()),
            (c"major", |o| o.file_mut().unwrap().set_major(Some(1))),
            (c"flagHidden", |o| o.set_dos_attributes(flags(0x02, 0)).unwrap()),
        ];
        for (field, set) in setters {
            let mut root = object(c"");
            set(&mut root);
            assert_eq!(refused(root.as_root().unwrap_err(), field).as_deref(), Some(c""));
        }
        // It says what a reader says of such a record.
        let mut sized = object(c"");
        sized.file_mut().unwrap().set_size(Some(1));
        let e = sized.as_root().unwrap_err();
        assert_eq!(
            e.message.as_ref(),
            c"manifest object 0 (root): 'size' is not permitted on the root file object"
        );
        assert_eq!(e.record, None);

        // The other way round, in a record and in none yet.
        let mut file = object(c"a/file");
        file.as_file(Some(3)).unwrap();
        file.set_fs_label(text(c"label")).unwrap();
        assert_eq!(
            refused(file.as_file(None).unwrap_err(), c"fsLabel").as_deref(),
            Some(c"a/file")
        );
        let e = file.as_file(Some(3)).unwrap_err();
        assert_eq!(
            e.message.as_ref(),
            c"manifest object 3 (a/file): 'fsLabel' is only permitted on the root file object"
        );
        assert_eq!(e.record, Some(3));
        let e = file.as_file(None).unwrap_err();
        assert_eq!(
            e.message.as_ref(),
            c"file object (a/file): 'fsLabel' is only permitted on the root file object"
        );
        assert_eq!(e.record, None);
        let mut file = object(c"a/file");
        file.file_system_mut()
            .unwrap()
            .set_uuid(Some(Uuid::new([1; Uuid::SIZE])));
        refused(file.as_file(None).unwrap_err(), c"fsUUID");

        // A root that a reader read keeps all it says, its features and its
        // order too, also where it declares no order.
        let mut read = RootObject::default();
        read.inode_mut().set_uid(Some(1));
        read.set_gpt_disk_uuid(Some(Uuid::new([2; Uuid::SIZE])));
        read.set_features(Features::UID);
        let mut handed_out = uapi16_file_object::of_root(&read);
        assert!(handed_out.is_root());
        assert_eq!(handed_out.as_root().unwrap(), read);
        read.set_order(None);
        assert_eq!(uapi16_file_object::of_root(&read).as_root().unwrap(), read);
        // A manifest writer takes the root directory, its file system and
        // the window of the manifest, with the features of the options or
        // the default ones and any order, and no more: it refuses a root
        // with what only a manifest that was read can say of it, as in Rust.
        let stage = || {
            let out = File::options().write(true).open("/dev/null").unwrap();
            WriterStage::Adding(ManifestOptions::new().open(Output::NewFile(out)).unwrap())
        };
        let e = stage().add_root(&handed_out.as_root().unwrap()).unwrap_err();
        assert_eq!(
            e.message.as_ref(),
            c"manifest object 0 (root): 'features' lists other features than the manifest writer records"
        );
        assert_eq!(refused(e, c"features").as_deref(), Some(c""));
        handed_out.set_features(Features::DEFAULT).unwrap();
        let e = stage().add_root(&handed_out.as_root().unwrap()).unwrap_err();
        assert_eq!(
            e.message.as_ref(),
            c"manifest object 0 (root): 'gptDiskUuid' is not permitted on the root file object of a manifest writer"
        );
        assert_eq!(refused(e, c"gptDiskUuid").as_deref(), Some(c""));
        type Window = fn(&mut ValidityWindow);
        let windows: [Window; 3] = [
            |window| window.set_since_usec(1),
            |window| window.set_until_usec(Some(2)),
            |window| window.set_state(Validity::Revoked),
        ];
        for set in windows {
            let mut read = RootObject::default();
            let mut window = read.validity();
            set(&mut window);
            read.set_validity(window);
            let handed_out = uapi16_file_object::of_root(&read);
            stage().add_root(&handed_out.as_root().unwrap()).unwrap();
        }
        root.as_root().unwrap().check_tree_root(Features::DEFAULT).unwrap();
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
            let reader = unsafe { uapi16_reader::open(descriptor(&file), SignedPartFn::none()) };
            reader.unwrap().next(Kept::new().place()).unwrap_err().into_error()
        };
        let refused = open("{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"size\":1}");
        assert_eq!(refused.problem, Some(Problem::FieldNotPermitted));
        assert_eq!((refused.field, refused.record), (Some(Field::Size), Some(0)));
        assert_eq!(refused.path.as_deref(), Some(c""));
        let no_directory = open("{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"type\":\"reg\"}");
        assert_eq!(no_directory.problem, Some(Problem::RootNotDirectory));
        assert_eq!(no_directory.path.as_deref(), Some(c""));
        // A root with a name has that name.
        let named = open("{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"name\":\"x\"}");
        assert_eq!(named.path.as_deref(), Some(c"x"));
        // What is no root record is about no file.
        for no_root in ["{\"mediaType\":\"nope\"}", "nope"] {
            let e = open(no_root);
            assert_eq!(e.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
            assert_eq!((e.path, e.record), (None, Some(0)));
        }
        let mut revoked = RootObject::default();
        let mut window = revoked.validity();
        window.set_state(Validity::Revoked);
        revoked.set_validity(window);
        let e = uapi16_file_object::of_root(&revoked).check_validity(0).unwrap_err();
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
            assert_eq!(unlisted.problem, Some(Problem::UnlistedFeature));
            assert_eq!(unlisted.field, Some(Field::FatSerial));
            // An error about the root names it: the empty string. It is
            // about no record: a manifest writer has none until it finishes.
            assert_eq!(unlisted.path.as_deref(), Some(c""));
            assert_eq!(unlisted.record, None);
            // A writer of records refuses the root as the record it would
            // have been, the first one, whoever finds what is wrong with it.
            // SAFETY: no writer is made, so nothing keeps `into`.
            let begun = unsafe { uapi16_writer::begin(descriptor(&into), Some(&refused), SignedPartFn::none()) };
            let begun = begun.unwrap_err();
            assert_eq!(begun.problem, Some(Problem::UnlistedFeature));
            assert_eq!(begun.path.as_deref(), Some(c""));
            assert_eq!(begun.record, Some(ROOT_RECORD));
            let mut with_size = object(c"");
            with_size.file_mut().unwrap().set_size(Some(1));
            // SAFETY: as above.
            let begun = unsafe { uapi16_writer::begin(descriptor(&into), Some(&with_size), SignedPartFn::none()) };
            let begun = begun.unwrap_err();
            assert_eq!(begun.problem, Some(Problem::FieldNotPermitted));
            assert_eq!(begun.record, Some(ROOT_RECORD));
            let not_permitted = writer.add_object(&with_size).unwrap_err();
            assert_eq!(not_permitted.problem, Some(Problem::FieldNotPermitted));
            assert_eq!(not_permitted.path.as_deref(), Some(c""));
            assert_eq!(not_permitted.record, None);

            writer.add_object(&object(c"file")).unwrap();
            let mut root = object(c"");
            root.set_mode(0o750).unwrap();
            root.set_fs_label(text(c"label")).unwrap();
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
        let read = reader.reader.root().unwrap();
        assert_eq!(read.inode().mode().map(Mode::bits), Some(0o750));
        assert_eq!(read.file_system().label(), Some("label"));
        assert_eq!(read.file_system().uuid(), Some(Uuid::new([3; Uuid::SIZE])));
        assert_eq!(read.file_system().fat_serial(), None);
        assert_eq!(read.features(), features);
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
        let only_the_root_has: [(Features, Setter); 4] = [
            (Features::FS_LABEL, |o| o.set_fs_label(text(c"label")).unwrap()),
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
            for chosen in 0..1usize << only_the_root_has.len() {
                for with_inode_attributes in [false, true] {
                    let mut o = object(name);
                    let mut expected = Features::NONE;
                    if with_inode_attributes {
                        o.set_mode(0o755).unwrap();
                        o.set_user_xattrs(xattrs(&[])).unwrap();
                        o.add_user_xattr(text(c"key"), bytes(b"value")).unwrap();
                        expected |= Features::MODE | Features::USER_XATTR;
                    }
                    for (place, (feature, set)) in only_the_root_has.iter().enumerate() {
                        if chosen & (1 << place) != 0 {
                            set(&mut o);
                            expected |= *feature;
                        }
                    }
                    assert_eq!(o.stated_features(), expected);
                    assert_eq!(
                        o.stated_features(),
                        o.object.stated_features() | o.root().stated_features()
                    );
                }
            }
        }
    }

    /// The check of when an object may be used answers for the root what a
    /// whole root answers, with the same error, and without a copy of what
    /// the object holds: for every validity, at times before, in and after
    /// it, for a root with and without inode attributes and a label. A file
    /// is checked as itself.
    #[test]
    fn validity_checks() {
        const TIMES: [u64; 4] = [0, 15, 25, u64::MAX];
        type Window = fn(&mut ValidityWindow);
        // Each with the times of TIMES at which it holds.
        let windows: [(Window, [bool; TIMES.len()]); 4] = [
            (|_| {}, [true, true, true, true]),
            (|window| window.set_since_usec(10), [false, true, true, true]),
            (|window| window.set_until_usec(Some(20)), [true, true, false, false]),
            (
                |window| window.set_state(Validity::Revoked),
                [false, false, false, false],
            ),
        ];
        // Every field of an error, to hold one error against another.
        let said = |checked: Result<(), uapi16_error>| checked.map_err(|e| format!("{:?}", e));
        for (set, holds) in windows {
            let mut window = ValidityWindow::default();
            set(&mut window);
            for with_fields in [false, true] {
                let mut read = RootObject::default();
                read.set_validity(window);
                let mut root = uapi16_file_object::of_root(&read);
                let mut file = object(c"dir/file");
                file.object.set_validity(window);
                if with_fields {
                    for o in [&mut root, &mut file] {
                        o.set_mode(0o755).unwrap();
                        o.set_user_xattrs(xattrs(&[])).unwrap();
                        o.add_user_xattr(text(c"key"), bytes(b"value")).unwrap();
                        o.set_fs_label(text(c"label")).unwrap();
                    }
                }
                for (now, valid) in TIMES.into_iter().zip(holds) {
                    let whole = root.root().check_validity(now);
                    let whole = whole.map_err(|e| uapi16_error::from(e).about(Name::ROOT));
                    assert_eq!(root.check_validity(now).is_ok(), valid);
                    assert_eq!(said(root.check_validity(now)), said(whole));
                    let itself = file.object.check_validity(now).map_err(uapi16_error::from);
                    assert_eq!(file.check_validity(now).is_ok(), valid);
                    assert_eq!(said(file.check_validity(now)), said(itself));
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
        o.set_user_name(text(c"user")).unwrap();
        o.set_group_name(text(c"group")).unwrap();
        o.file_mut().unwrap().set_size(Some(3));
        o.set_user_xattrs(xattrs(&[])).unwrap();
        o.add_user_xattr(text(c"key"), bytes(b"value")).unwrap();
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
        assert_eq!(o.object.inode().mode().map(Mode::bits), Some(0o644));
        assert_eq!((o.object.inode().uid(), o.object.size()), (None, Some(3)));
        assert_eq!(o.object.inode_token(), None);
        // The name of the user stays where it was, and the name of the
        // group is gone, with the extended attributes.
        assert_eq!((o.name().unwrap(), o.user_name().unwrap()), (name, user));
        assert_eq!(o.group_name().unwrap_err().errno, libc::ENODATA);
        assert_eq!(o.user_xattrs().unwrap_err().errno, libc::ENODATA);
        assert_eq!(o.user_xattr(0).unwrap_err().errno, libc::EINVAL);
        // The names of the attributes that went are not handed out for the
        // ones that come after them.
        o.add_user_xattr(text(c"later"), bytes(b"1")).unwrap();
        let later = o.user_xattr(0).unwrap().name;
        // SAFETY: the name is a string of the object, which is there.
        assert_eq!(unsafe { CStr::from_ptr(later) }, c"later");
        o.set_user_xattrs(xattrs(&[])).unwrap();
        o.retain_features(kept).unwrap();
        // What belongs to no feature stays.
        assert_eq!(o.object.inode_type(), InodeType::Regular);
        assert_eq!(o.object.contents().len(), 1);

        // No feature at all.
        o.retain_features(Features::NONE).unwrap();
        assert_eq!(o.stated_features(), Features::NONE);
        assert_eq!(o.user_name().unwrap_err().errno, libc::ENODATA);
        assert_eq!(o.name().unwrap(), name);

        // The root loses what only it has the same way.
        let mut root = object(c"");
        root.set_mode(0o755).unwrap();
        root.set_fs_label(text(c"label")).unwrap();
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
        let mut handed_out = uapi16_file_object::of_root(&read);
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

    /// Zero bytes that a caller did not read count as data for a hash.
    #[test]
    fn zeros() {
        const HOLE: u64 = 70_000;
        let mut data = b"head".to_vec();
        data.resize(data.len() + HOLE as usize, 0);
        data.extend_from_slice(b"tail");
        let mut sha256 = uapi16_sha256::new();
        sha256.update(bytes(b"head")).unwrap();
        sha256.update_zeros(HOLE).unwrap();
        sha256.update_zeros(0).unwrap();
        sha256.update(bytes(b"tail")).unwrap();
        let hash = Sha256::from(sha256.finish().unwrap());
        assert_eq!(hash, Sha256::digest(&data));
        assert_eq!(sha256.update_zeros(1).unwrap_err().errno, libc::ESTALE);
        let mut sha256 = uapi16_sha256::new();
        if let Some(elsewhere) = Process::elsewhere() {
            sha256.process = elsewhere;
            assert_eq!(sha256.update_zeros(1).unwrap_err().errno, libc::ECHILD);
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
        let mut created = unsafe { options.create_at(descriptor(&dir), text(c"m")) }.unwrap();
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
        let mut at_url = uapi16_contents_object::of(ContentsObject::default());
        at_url.set_url(text(c"https://example.com/f")).unwrap();
        at_url.add_http_header(text(c"Accept"), text(c"*/*")).unwrap();
        hand_over(&mut fetched, at_url).unwrap();
        let mut contents = in_file(c"blobs/1");
        let mut sha256 = uapi16_sha256::new();
        // SAFETY: as above.
        let records = unsafe { uapi16_writer::begin(descriptor(&nowhere), None, SignedPartFn::none()) };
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
        let read = reader.next(Kept::new().place()).unwrap();
        assert_eq!(read, uapi16_read_t::UAPI16_READ_END);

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
        // SAFETY: as above.
        unsafe {
            child(options.create_at(descriptor(&dir), text(c"n")).err().unwrap());
            child(options.open(descriptor(&nowhere)).err().unwrap());
            child(uapi16_writer::begin(descriptor(&nowhere), Some(&root), SignedPartFn::none()).unwrap_err());
        }
        child(created.add_object(&object(c"x")).unwrap_err());
        child(created.finish().unwrap_err());
        // A writer that is finished says so only in its own process.
        child(finished.finish().unwrap_err());
        child(file.set_mode(0o644).unwrap_err());
        child(file.set_name(text(c"b")).unwrap_err());
        child(file.user_xattrs().unwrap_err());
        child(file.contents_count().unwrap_err());
        // SAFETY: NULL is no places.
        let no_places = unsafe { Handovers::new(ptr::null_mut(), 0) }.unwrap();
        child(file.set_contents(no_places).unwrap_err());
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
        // A target goes to a symbolic link alone, which a call checks for
        // after the process: the type is a field, which set_type() changes.
        child(link.set_symlink_target(Some(bytes(b"to"))).unwrap_err());
        child(link.symlink_target().unwrap_err());
        child(file.symlink_target().unwrap_err());
        child(file.set_symlink_target(Some(bytes(b"to"))).unwrap_err());
        // So do the sources, and a header field that is not there fails
        // for that first.
        let mut source = MaybeUninit::<uapi16_source_t>::uninit();
        // SAFETY: `source` is a local, as large as a source.
        let place = unsafe { SourcePlace::new(source.as_mut_ptr(), size_of::<uapi16_source_t>()) }.unwrap();
        child(fetched.next_source(Accept::URL, &mut 0, place).unwrap_err());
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
        assert_eq!(file.add_contents(handed).unwrap_err().errno, libc::EINVAL);
        let mut contents = contents;
        child(contents.set_file(text(c"d")).unwrap_err());
        child(contents.set_url(text(c"https://example.com/")).unwrap_err());
        child(contents.set_literal(Some(bytes(b"x"))).unwrap_err());
        child(contents.set_encoding(text(c"gzip")).unwrap_err());
        child(contents.add_http_header(text(c"Accept"), text(c"*/*")).unwrap_err());
        let accept = [http_header(c"Accept", c"*/*")];
        child(contents.set_http_headers(headers(&accept)).unwrap_err());
        child(contents.set_http_headers(headers(&[])).unwrap_err());
        child(contents.contents().unwrap_err());
        child(contents.http_headers().unwrap_err());
        assert_eq!(contents.set_file(text(c"")).unwrap_err().errno, libc::EINVAL);
        let twice = [http_header(c"Accept", c"*/*"), http_header(c"accept", c"*/*")];
        let refused = contents.set_http_headers(headers(&twice)).unwrap_err();
        assert_eq!(refused.errno, libc::EINVAL);
        assert_eq!(contents.http_header(0).unwrap_err().errno, libc::EINVAL);
        assert_eq!(file.contents_object(0).unwrap_err().errno, libc::EINVAL);
        child(sha256.update(bytes(b"x")).unwrap_err());
        child(sha256.finish().unwrap_err());
        child(records.file(&object(c"x")).unwrap_err());
        child(records.finish().unwrap_err());
        // The root of a reader fails for the process where it is asked its
        // order. Whether the manifest records a feature can't fail, and is
        // answered as in its own process.
        child(reader.root.order().unwrap_err());
        // An object of another process is none to give to an object of
        // this one either: a file object to the two writers, a root to a
        // writer of records that begins, and a signature object.
        {
            let here = uapi16_manifest_options::new();
            // SAFETY: as above.
            let mut to_descriptor = unsafe { here.open(descriptor(&nowhere)) }.unwrap();
            // SAFETY: as above.
            let of_records = unsafe { uapi16_writer::begin(descriptor(&nowhere), None, SignedPartFn::none()) };
            let mut of_records = of_records.unwrap();
            let mut foreign = object(c"");
            foreign.process = elsewhere;
            child(to_descriptor.add_object(&file).unwrap_err());
            child(to_descriptor.add_object(&foreign).unwrap_err());
            child(of_records.file(&file).unwrap_err());
            // SAFETY: as above.
            let refused = unsafe { uapi16_writer::begin(descriptor(&nowhere), Some(&foreign), SignedPartFn::none()) };
            child(refused.unwrap_err());
            let mut signature = uapi16_signature::new(text(c"openpgp")).unwrap();
            signature.process = elsewhere;
            child(of_records.signature(&signature).unwrap_err());
            of_records.file(&object(c"x")).unwrap();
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
        assert_eq!(file.set_name(text(c"a//b")).unwrap_err().errno, libc::EINVAL);
        assert_eq!(sha256.update(Bytes(None, PhantomData)).unwrap_err().errno, libc::EINVAL);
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
                assert_eq!(e.kind, uapi16_error_kind_t::UAPI16_ERROR_UNSUPPORTED);
                let available = uapi16_add_flag_t::UAPI16_ADD_AVAILABLE_FEATURES as u64;
                let made = hidden
                    .write_manifest(descriptor(&into), descriptor(&top), available)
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
                let mut sha256 = uapi16_sha256::new();
                sha256.update(bytes(data)).unwrap();
                let hash = Sha256::from(sha256.finish().unwrap());
                assert_eq!(Sha256::from(sha256.finish().unwrap()), hash);
                assert_eq!(sha256.update(bytes(data)).unwrap_err().errno, libc::ESTALE);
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
        assert_eq!(writer.add_object(&objects[0]).unwrap_err().errno, libc::ESTALE);
        drop(writer);
        let built = read(into);

        // The record writer takes them in the order of the manifest.
        let records = tempfile(&out);
        let root = root_recording(features);
        // SAFETY: `records` is open until the writer was dropped.
        let record_writer = unsafe { uapi16_writer::begin(descriptor(&records), Some(&root), SignedPartFn::none()) };
        let mut record_writer = record_writer.unwrap();
        // An object that is refused is not written, and the writer goes
        // on as if it had not been given it.
        let misplaced = record_writer.file(&objects[1]).unwrap_err();
        assert_eq!(misplaced.problem, Some(Problem::Misplaced));
        record_writer.file(&objects[2]).unwrap();
        record_writer.file(&objects[1]).unwrap();
        record_writer.file(&objects[0]).unwrap();
        record_writer.finish().unwrap();
        record_writer.finish().unwrap();
        assert_eq!(record_writer.file(&objects[0]).unwrap_err().errno, libc::ESTALE);
        drop(record_writer);
        let written = read(records);
        assert_eq!(String::from_utf8_lossy(&written), String::from_utf8_lossy(&built));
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
        /// A place without an object.
        fn new() -> Kept<T> {
            Kept(ptr::null_mut())
        }

        /// The place as the two read functions of a reader take it.
        fn place(&mut self) -> Refill<'_, T> {
            // SAFETY: the pointer is a field of this, and is NULL or the
            // object a read stored there, which nothing else has.
            unsafe { Refill::new(&mut self.0) }.unwrap()
        }

        /// The object, if a read stored one.
        fn get(&self) -> Option<&T> {
            // SAFETY: as in place().
            unsafe { self.0.as_ref() }
        }
    }

    impl<T: Object> Drop for Kept<T> {
        fn drop(&mut self) {
            // SAFETY: as in place(), and nothing uses the object after this.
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
        assert_eq!(
            reader.next(Kept::new().place()).unwrap(),
            uapi16_read_t::UAPI16_READ_ROOT
        );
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
        unsafe { uapi16_reader::open(descriptor(file), SignedPartFn::none()) }.unwrap()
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
        // SAFETY: the places are locals, each object is made once, freed
        // once, and not used after that, and the bytes are there and as
        // they are until the reader that borrows them is freed.
        unsafe {
            let mut reader = ptr::null_mut();
            let lent = manifest.clone();
            let (null, nothing) = (None, ptr::null_mut());
            assert_eq!(
                uapi16_reader_open_memory(
                    lent.as_ptr().cast(),
                    lent.len(),
                    null,
                    nothing,
                    &mut reader,
                    ptr::null_mut()
                ),
                0
            );
            match (*reader).reader.get_ref() {
                Input::Memory(bytes) => assert_eq!((bytes.at, bytes.size), (lent.as_ptr(), lent.len())),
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
            assert_eq!(
                uapi16_reader_open_memory(ptr::null(), 0, null, nothing, &mut reader, &mut error),
                0
            );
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
                uapi16_reader_open_memory(ptr::null(), 1, null, nothing, &mut reader, ptr::null_mut()),
                -libc::EINVAL
            );
            let (data, size) = (manifest.as_ptr().cast(), manifest.len());
            assert_eq!(
                uapi16_reader_open_memory(data, size, null, nothing, ptr::null_mut(), ptr::null_mut()),
                -libc::EINVAL
            );
            assert!(reader.is_null());
        }
    }

    /// A reader hands out the file objects, says when signature objects
    /// follow, and reads those for a caller that asks for them, or passes
    /// over them. The manifest is complete once it said so. A read fills
    /// the object of its caller, and one that reads no object leaves it as
    /// it is.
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
                match reader.next(kept.place()).unwrap() {
                    UAPI16_READ_FILE => names.push(kept.get().unwrap().object.name().as_str().to_owned()),
                    other => return (names, other),
                }
            }
        };
        let next = |reader: &mut uapi16_reader| reader.next(Kept::new().place()).map_err(Unread::into_error);
        let next_signature =
            |reader: &mut uapi16_reader| reader.next_signature(Kept::new().place()).map_err(Unread::into_error);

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
            assert_eq!(reader.next_signature(kept.place()).unwrap(), UAPI16_READ_END);
            assert!(kept.get().is_none());
            kept.place().store(uapi16_signature::new(text(c"mine")).unwrap());
            let mine = kept.0;
            for _ in 0..2 {
                assert_eq!(reader.next_signature(kept.place()).unwrap(), UAPI16_READ_END);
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
            assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES);
            assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
        }

        // Signature objects that are read, each once, into one object. The
        // end leaves that object as it is.
        {
            let file = manifest(&["openpgp", "pkcs7"], trailer);
            // SAFETY: as above.
            let mut reader = unsafe { reader_of(&file) };
            assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES);
            let mut kept = Kept::new();
            for mechanism in ["openpgp", "pkcs7"] {
                assert_eq!(reader.next_signature(kept.place()).unwrap(), UAPI16_READ_SIGNATURE);
                assert_eq!(kept.get().unwrap().signature.mechanism(), mechanism);
            }
            let last = kept.0;
            assert_eq!(reader.next_signature(kept.place()).unwrap(), UAPI16_READ_END);
            assert_eq!(kept.0, last);
            assert_eq!(kept.get().unwrap().signature.mechanism(), "pkcs7");
            assert_eq!(next(&mut reader).unwrap(), UAPI16_READ_END);
        }

        // One that is read and the rest passed over.
        {
            let file = manifest(&["openpgp", "pkcs7"], trailer);
            // SAFETY: as above.
            let mut reader = unsafe { reader_of(&file) };
            assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES);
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
            assert_eq!(files(&mut reader).1, UAPI16_READ_SIGNATURES);
            let failed = if take {
                assert_eq!(next_signature(&mut reader).unwrap(), UAPI16_READ_SIGNATURE);
                next_signature(&mut reader).unwrap_err()
            } else {
                next(&mut reader).unwrap_err()
            };
            assert_eq!(failed.problem, Some(Problem::FileAfterSignature));
            assert_eq!(failed.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
            let ended = uapi16_error_kind_t::UAPI16_ERROR_ENDED;
            assert_eq!(next(&mut reader).unwrap_err().kind, ended);
            assert_eq!(next_signature(&mut reader).unwrap_err().kind, ended);
        }

        // A manifest that ends without its trailer is not complete. The
        // read that finds that out leaves the object of the caller as the
        // read before left it, and so does every read after it.
        let file = manifest(&[], "");
        // SAFETY: as above.
        let mut reader = unsafe { reader_of(&file) };
        let mut kept = Kept::new();
        let mut names = Vec::new();
        let failed = loop {
            match reader.next(kept.place()) {
                Ok(UAPI16_READ_FILE) => names.push(kept.get().unwrap().object.name().as_str().to_owned()),
                Ok(other) => panic!("{:?}", other),
                Err(e) => break e.into_error(),
            }
        };
        assert_eq!(names, ["a", "a/b"]);
        assert_eq!(failed.problem, Some(Problem::NoTrailer));
        let last = kept.0;
        assert_eq!(kept.get().unwrap().object.name().as_str(), "a/b");
        assert_eq!(reader.next(kept.place()).unwrap_err().into_error().errno, libc::ESTALE);
        assert_eq!(kept.0, last);
        assert_eq!(kept.get().unwrap().object.name().as_str(), "a/b");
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
        full.set_user_name(text(c"user")).unwrap();
        full.set_group_name(text(c"group")).unwrap();
        let file = full.file_mut().unwrap();
        file.set_size(Some(0));
        file.set_sha256(Some(Sha256::digest(b"")));
        full.set_inode_token(9).unwrap();
        full.set_user_xattrs(xattrs(&[])).unwrap();
        full.add_user_xattr(text(c"key"), bytes(b"value")).unwrap();
        full.set_read_only(uapi16_read_only_t::UAPI16_READ_ONLY_YES as u64)
            .unwrap();
        full.set_inode_flags(flags(0x20 | 0x10, 0x20)).unwrap();
        full.set_dos_attributes(flags(0x02 | 0x20, 0x20)).unwrap();
        hand_over(&mut full, in_file(c"blobs/1")).unwrap();
        let root = root_recording(full.stated_features());
        let manifest = tempfile(&out);
        {
            // SAFETY: `manifest` is open until the writer was dropped.
            let writer = unsafe { uapi16_writer::begin(descriptor(&manifest), Some(&root), SignedPartFn::none()) };
            let mut writer = writer.unwrap();
            writer.file(&full).unwrap();
            writer.file(&object(c"plain")).unwrap();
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
                match reader.next(kept.place()).unwrap() {
                    UAPI16_READ_FILE => objects.push(kept),
                    UAPI16_READ_END => break objects,
                    other => panic!("{:?}", other),
                }
            }
        };
        assert_eq!(fresh.len(), 2);
        let same = |a: &uapi16_file_object, b: &uapi16_file_object| {
            assert_eq!(a.object, b.object);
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
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_FILE);
        let first = kept.0;
        same(kept.get().unwrap(), fresh[0].get().unwrap());
        let handed_out = strings(kept.get().unwrap());
        assert_eq!(handed_out, strings(&full));
        assert_eq!(handed_out.1.as_deref(), Some(c"user"));
        assert_eq!(handed_out.4, Some(vec![Some(c"key".to_owned())]));
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_FILE);
        assert_eq!(kept.0, first);
        let plain = kept.get().unwrap();
        same(plain, fresh[1].get().unwrap());
        assert_eq!(strings(plain), strings(fresh[1].get().unwrap()));
        assert_eq!(strings(plain).0.as_deref(), Some(c"plain"));
        assert_eq!(plain.user_name().unwrap_err().errno, libc::ENODATA);
        assert_eq!(plain.group_name().unwrap_err().errno, libc::ENODATA);
        let inode = plain.object.inode();
        assert_eq!(
            (inode.mode(), inode.uid(), inode.gid(), inode.mtime_nsec()),
            (None, None, None, None)
        );
        assert_eq!((plain.object.size(), plain.object.sha256()), (None, None));
        assert_eq!(plain.object.inode_token(), None);
        assert!(plain.object.contents().is_empty());
        // What the manifest records and the object does not say is filled
        // in, as for an object of its own.
        assert_eq!(plain.user_xattrs().unwrap(), 0);
        assert_eq!(inode.read_only(), Some(false));
        // The end leaves the object as it is.
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_END);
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
            assert_eq!(reader.next(kept.place()).unwrap_err().into_error().errno, libc::ECHILD);
            same(kept.get().unwrap(), fresh[1].get().unwrap());
        }
        let mut other = Kept::new();
        assert_eq!(reader.next(other.place()).unwrap(), UAPI16_READ_FILE);
        same(other.get().unwrap(), fresh[0].get().unwrap());

        // One object for two records whose attributes have other names: the
        // names of the first record are not those of the second.
        let named = |name: &CStr, attribute: &CStr| {
            let mut o = object(name);
            o.set_user_xattrs(xattrs(&[])).unwrap();
            o.add_user_xattr(text(attribute), bytes(b"1")).unwrap();
            o
        };
        let root = root_recording(Features::USER_XATTR);
        let attributes = tempfile(&out);
        {
            // SAFETY: `attributes` is open until the writer was dropped.
            let writer = unsafe { uapi16_writer::begin(descriptor(&attributes), Some(&root), SignedPartFn::none()) };
            let mut writer = writer.unwrap();
            writer.file(&named(c"a", c"one")).unwrap();
            writer.file(&named(c"b", c"two")).unwrap();
            writer.finish().unwrap();
        }
        (&attributes).rewind().unwrap();
        // SAFETY: `attributes` is open until the reader was dropped.
        let mut reader = unsafe { reader_of(&attributes) };
        let mut kept = Kept::new();
        for attribute in [c"one", c"two"] {
            assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_FILE);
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
            let failed = no_manifest.next(Kept::new().place()).unwrap_err().into_error();
            assert_eq!(failed.kind, uapi16_error_kind_t::UAPI16_ERROR_MANIFEST);
            drop(no_manifest);
            assert!(open(&empty));

            let mut writer = uapi16_writer::begin(descriptor(&records), None, SignedPartFn::none()).unwrap();
            let lent = writer.writer.open().unwrap().get_ref().as_raw_fd();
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
                let writer = options.create_at(descriptor(&dir), text(name)).unwrap();
                let lent = writer.directory.as_ref().expect("the directory of a new file");
                assert_eq!(lent.as_raw_fd(), dir.as_raw_fd());
                assert_eq!(Arc::strong_count(lent) > 1, shared, "{:?}", name);
                drop(writer);
                assert!(open(&dir));
            }
            let mut writer = options.create_at(descriptor(&dir), text(c"m")).unwrap();
            writer.finish().unwrap();
            assert!(open(&dir));
            drop(writer);
            assert!(open(&dir));
            // A name that is taken makes no writer.
            let exists = options.create_at(descriptor(&dir), text(c"m")).err().unwrap();
            assert_eq!(exists.kind, uapi16_error_kind_t::UAPI16_ERROR_EXISTS);
            assert!(open(&dir));
            // In another process the writer leaves the descriptor open as
            // well.
            let mut writer = options.create_at(descriptor(&dir), text(c"n")).unwrap();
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
        let read = reader.next(Kept::new().place()).unwrap();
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
            let writer = unsafe { uapi16_writer::begin(descriptor(&into), None, SignedPartFn::none()) };
            let mut writer = writer.unwrap();
            let lent = writer.writer.open().unwrap().get_ref().as_raw_fd();
            assert_eq!(lent, into.as_raw_fd());
            for name in [c"a", c"b"] {
                writer.file(&object(name)).unwrap();
            }
            // An object that is refused would have been the next record,
            // whether the writer finds what is wrong with it or this does:
            // one that is out of order, and one with a field of the root.
            let out_of_order = writer.file(&object(c"a")).unwrap_err();
            assert_eq!(out_of_order.problem, Some(Problem::OutOfOrder));
            let mut labeled = object(c"c");
            labeled.set_fs_label(text(c"label")).unwrap();
            let not_permitted = writer.file(&labeled).unwrap_err();
            assert_eq!(not_permitted.problem, Some(Problem::FieldNotPermitted));
            assert_eq!((out_of_order.record, not_permitted.record), (Some(3), Some(3)));
            writer.file(&object(c"c")).unwrap();
            writer
                .signature(&uapi16_signature::new(text(c"openpgp")).unwrap())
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
        let mut places = Vec::new();
        while reader.next(kept.place()).unwrap() == UAPI16_READ_FILE {
            names.push(kept.get().unwrap().object.name().as_str().to_owned());
            places.push(kept.0);
        }
        assert_eq!(names, ["a", "b", "c"]);
        // One object took all three, where the first read made it.
        assert!(!places[0].is_null() && places.iter().all(|place| *place == places[0]));
        let mut signature = Kept::new();
        assert_eq!(reader.next_signature(signature.place()).unwrap(), UAPI16_READ_SIGNATURE);
        assert_eq!(signature.get().unwrap().signature.mechanism(), "openpgp");
        assert_eq!(reader.next_signature(signature.place()).unwrap(), UAPI16_READ_END);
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

    /// A reader of a pipe that does not block fails with EAGAIN while
    /// nothing is there to read, from the first byte on. That does not end
    /// it: it lost nothing, and it reads on with the next call, also where
    /// half a record came in between. The object of the caller stays as it
    /// is until then, and the error pointer as well: EAGAIN stores no error.
    #[test]
    fn no_blocking() {
        use uapi16_read_t::*;
        let mut ends = [0; 2];
        // SAFETY: pipe2() stores two descriptors in the array.
        let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        assert_eq!(made, 0);
        // SAFETY: the two are new descriptors, which nothing else has.
        let (from, mut into) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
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
        assert!(matches!(reader.next(kept.place()), Err(Unread::Again)));
        let (root, rest_of_begin) = begin.split_at(begin.len() / 3);
        into.write_all(root.as_bytes()).unwrap();
        assert!(matches!(reader.next(kept.place()), Err(Unread::Again)));
        into.write_all(rest_of_begin.as_bytes()).unwrap();
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_ROOT);
        assert!(kept.get().is_none());
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_FILE);
        for half in [None, Some("{\"name\":\"b\",")] {
            if let Some(half) = half {
                into.write_all(half.as_bytes()).unwrap();
            }
            assert!(matches!(reader.next(kept.place()), Err(Unread::Again)));
            assert_eq!(kept.get().unwrap().object.name().as_str(), "a");
        }
        // As C sees it: -EAGAIN, and the place of the error stays NULL, so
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
        drop(into);
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_FILE);
        let read = &kept.get().unwrap().object;
        assert_eq!((read.name().as_str(), read.size()), ("b", Some(7)));
        assert_eq!(reader.next(kept.place()).unwrap(), UAPI16_READ_END);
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

    /// The signed part of a manifest as C takes it: the callback of a
    /// reader gets all of it, from the first byte on, each byte once and
    /// nothing behind it, whether or not the manifest is signed. Making the
    /// reader reads nothing, so the callback runs inside a read alone. One
    /// that fails ends the reader with its errno, or EIO for one that says
    /// that nothing was lost and for one that is no errno, and the reader
    /// never says that the manifest is complete after that. This test needs
    /// no file system, so it runs under Miri as well, with the callback of
    /// a caller on a reader of memory.
    #[test]
    fn signed_part_callbacks() {
        use uapi16_read_t::*;
        let signed = concat!(
            "\x1e\x1e \n",
            "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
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
                let opened =
                    uapi16_reader_open_memory(data, size, Some(take), taken.cast(), &mut reader, ptr::null_mut());
                assert_eq!(opened, 0);
                assert_eq!((*taken).calls, 0);
                let mut object = ptr::null_mut();
                let mut reads = Vec::new();
                let mut error = ptr::null_mut();
                loop {
                    let read = uapi16_reader_next(reader, &mut object, &mut error);
                    reads.push(read);
                    if read == UAPI16_READ_SIGNATURES as c_int || read == UAPI16_READ_END as c_int {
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

            // The empty record before the root takes call 1, the one of
            // whitespace 2 and 3, the root 4 and 5, "a" 6 and 7, the object
            // of another media type 8 and 9, and "b" 10 and 11.
            let manifest = &manifests[0];
            for (fail_at, before) in [(1, 0), (5, 0), (6, 1), (11, 2)] {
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
                    let opened =
                        uapi16_reader_open_memory(data, size, Some(take), taken.cast(), &mut reader, ptr::null_mut());
                    assert_eq!(opened, 0);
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
                        let said = format!("the callback returned {}, which is taken as EIO", returns);
                        assert!(message.ends_with(&said), "{}", message);
                    }
                    uapi16_error_free(error);
                    // The reader is ended, and never says that the manifest is
                    // complete.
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
            let tap = SignedPartFn::new(Some(take), taken.cast());
            let mut writer = Writer::begin_with_tap(Vec::new(), &root, tap).unwrap();
            writer.file(&file).unwrap();
            let signed = writer.get_ref().clone();
            writer.signature(&SignatureObject::new("pkcs7")).unwrap();
            writer.finish().unwrap();
            assert_eq!(((*taken).bytes.as_slice(), (*taken).calls), (signed.as_slice(), 2));
            drop(Box::from_raw(taken));

            let taken = Box::into_raw(Box::new(Taken {
                fail_at: 2,
                returns: -libc::EINTR,
                ..Taken::default()
            }));
            let tap = SignedPartFn::new(Some(take), taken.cast());
            let mut writer = Writer::begin_with_tap(Vec::new(), &root, tap).unwrap();
            let e = uapi16_error::from(writer.file(&file).unwrap_err());
            assert_eq!(
                (e.kind, e.errno),
                (uapi16_error_kind_t::UAPI16_ERROR_CALLBACK, libc::EIO)
            );
            assert!(writer.has_failed());
            assert!(writer.file(&file).is_err());
            assert_eq!((*taken).calls, 2);
            drop(writer);
            drop(Box::from_raw(taken));

            let taken = Box::into_raw(Box::<Taken>::default());
            let mut writer = ManifestOptions::new().open(Vec::new()).unwrap();
            writer.add_object(&file).unwrap();
            let mut tap = SignedPartFn::new(Some(take), taken.cast());
            let (signed, _) = writer.end_signed_part(&mut tap).unwrap();
            let (manifest, _) = signed.finish().unwrap();
            assert_eq!((*taken).bytes, manifest[..manifest.len() - trailer.len()]);
            drop(Box::from_raw(taken));
        }
    }

    /// The writers of the C API that take a callback, through the pointers
    /// C passes: a writer of records, one behind a signed part, and a
    /// sorting writer that ends its signed part with a callback, twice,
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
            assert_eq!(uapi16_signature_new(c"pkcs7".as_ptr(), &mut pkcs7), 0);
            let fd = into.as_raw_fd();

            let taken = Box::into_raw(Box::<Taken>::default());
            let mut writer = ptr::null_mut();
            let begun = uapi16_writer_begin(fd, ptr::null(), Some(take), taken.cast(), &mut writer, ptr::null_mut());
            assert_eq!(begun, 0);
            assert_eq!(uapi16_writer_file(writer, object, ptr::null_mut()), 0);
            assert_eq!(uapi16_writer_signature(writer, pkcs7, ptr::null_mut()), 0);
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
            assert_eq!(((*taken).bytes.as_slice(), (*taken).calls), (signed.as_bytes(), 2));
            drop(Box::from_raw(taken));

            let mut behind = ptr::null_mut();
            assert_eq!(uapi16_writer_begin_signatures(fd, &mut behind, ptr::null_mut()), 0);
            assert_eq!(uapi16_writer_signature(behind, pkcs7, ptr::null_mut()), 0);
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
            for report in &mut reports {
                let ended =
                    uapi16_manifest_writer_end_signed_part(sorting, Some(take), taken.cast(), report, ptr::null_mut());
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
            uapi16_signature_free(pkcs7);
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

    /// A fed reader keeps no buffer of what it is fed: it takes it up to the
    /// end of the record it reads, and the decoder holds that.
    #[test]
    fn fed_readers_have_no_buffer() {
        let fed = uapi16_reader::fed(SignedPartFn::none());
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
            "\x1e \n",
            "\x1e{\"name\":\"a\"}\n",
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
                assert_eq!(uapi16_reader_new(Some(take), taken.cast(), &mut reader), 0);
                let (mut object, mut error) = (ptr::null_mut(), ptr::null_mut());
                let mut reads = Vec::new();
                for mut piece in manifest.as_bytes().chunks(size) {
                    while !piece.is_empty() {
                        let mut fed = usize::MAX;
                        let r = uapi16_reader_feed(reader, piece.as_ptr().cast(), piece.len(), &mut fed);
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
                assert_eq!(uapi16_reader_feed(reader, x, 1, &mut fed), -libc::EINVAL);
                assert_eq!(fed, usize::MAX);
                uapi16_file_object_free(object);
                uapi16_reader_free(reader);
                drop(Box::from_raw(taken));
            }

            // What is not valid.
            let mut reader = ptr::null_mut();
            let mut fed = usize::MAX;
            assert_eq!(uapi16_reader_new(None, ptr::null_mut(), ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_reader_new(None, ptr::null_mut(), &mut reader), 0);
            assert_eq!(uapi16_reader_feed(ptr::null_mut(), x, 1, &mut fed), -libc::EINVAL);
            assert_eq!(uapi16_reader_feed(reader, x, 1, ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_reader_feed(reader, ptr::null(), 1, &mut fed), -libc::EINVAL);
            assert_eq!(fed, usize::MAX);
            assert_eq!(uapi16_reader_feed(reader, ptr::null(), 0, &mut fed), 0);
            assert_eq!(fed, 0);
            assert_eq!(uapi16_reader_feed_end(ptr::null_mut()), -libc::EINVAL);
            // A reader whose read failed takes nothing more: what comes
            // before the first record separator is no manifest.
            assert_eq!(uapi16_reader_feed(reader, x, 2, &mut fed), 0);
            assert_eq!(fed, 2);
            let mut object = ptr::null_mut();
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::EBADMSG);
            assert_eq!(uapi16_reader_feed(reader, x, 1, &mut fed), -libc::ESTALE);
            assert_eq!(uapi16_reader_next(reader, &mut object, ptr::null_mut()), -libc::ESTALE);
            assert!(object.is_null());
            uapi16_reader_free(reader);
            // A reader with an input of its own is not fed.
            let (data, size) = (manifest.as_ptr().cast(), manifest.len());
            assert_eq!(
                uapi16_reader_open_memory(data, size, None, ptr::null_mut(), &mut reader, ptr::null_mut()),
                0
            );
            assert_eq!(uapi16_reader_feed(reader, x, 1, &mut fed), -libc::EINVAL);
            assert_eq!(uapi16_reader_feed_end(reader), -libc::EINVAL);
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
            let begun = uapi16_writer_begin(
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
                assert_eq!(uapi16_writer_file(writer, file, ptr::null_mut()), 0);
                uapi16_file_object_free(file);
            }
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
            uapi16_file_object_free(root);
            drop(into);

            let mut reader: *mut uapi16_reader = ptr::null_mut();
            let (null, nothing) = (None, ptr::null_mut());
            assert_eq!(
                uapi16_reader_open(from.as_raw_fd(), null, nothing, &mut reader, ptr::null_mut()),
                0
            );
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
            check_root();
            uapi16_reader_free(reader);
            uapi16_file_object_free(kept);
            assert_eq!(got(uapi16_reader_root, ptr::null()), Err(libc::EINVAL));
            assert_eq!(uapi16_file_object_order(ptr::null(), &mut 7), -libc::EINVAL);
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
            let writer = unsafe { uapi16_writer::begin(descriptor(into), root, SignedPartFn::none()) };
            let mut writer = writer.unwrap();
            let mut said = Vec::new();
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
                said.push(writer.file(&object).err().and_then(|e| e.problem));
            }
            writer.finish().unwrap();
            said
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
                Some(Problem::DuplicateName),
                None,
                // The same name again, right away.
                Some(Problem::DuplicateName),
                // Not right after the object of its directory.
                Some(Problem::Misplaced),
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
            while reader.next(kept.place()).unwrap() == uapi16_read_t::UAPI16_READ_FILE {
                names.push(kept.get().unwrap().object.name().as_str().to_owned());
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
                    Some(Problem::OutOfOrder),
                    Some(Problem::DuplicateName),
                    Some(Problem::DuplicateName),
                    Some(Problem::OutOfOrder),
                    Some(Problem::OutOfOrder),
                    Some(Problem::OutOfOrder),
                ]
            );
        }
        // With it set again, too.
        unordered
            .set_order(uapi16_order_t::UAPI16_ORDER_CODEPOINT as OrderNumber)
            .unwrap();
        let sorted = tempfile(&out);
        assert_eq!(write(Some(&unordered), &sorted)[2], Some(Problem::OutOfOrder));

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
    /// takes the first. A cell that is reset has its value made anew, and
    /// one that is dropped drops its value.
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
        assert_eq!(cell.get_or_init(|| Counted::new(1)).0, 1);
        assert_eq!(cell.get_or_init(|| Counted::new(2)).0, 1);
        assert_eq!(LIVE.load(SeqCst), 1);
        cell.reset();
        assert_eq!(LIVE.load(SeqCst), 0);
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

        let check = ForkCheck(&PAGE);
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

    /// A place for an error takes one error: it is written to once, by a
    /// call that fails, and one that holds something keeps it, whatever it
    /// is. An object that a caller passes no place for is dropped.
    #[test]
    fn error_places() {
        assert!(ErrorPlace::NONE.is_clear());
        assert_eq!(ErrorPlace::NONE.returned(Ok(())), 0);
        assert_eq!(ErrorPlace::NONE.returned(Err(uapi16_error::ended())), -libc::ESTALE);
        let mut e: *mut uapi16_error = ptr::null_mut();
        // SAFETY: `e` is a local that nothing else uses while a place has
        // it.
        let place = unsafe { ErrorPlace::new(&mut e) };
        assert!(place.is_clear());
        assert_eq!(place.returned(Ok(())), 0);
        assert!(e.is_null());
        // SAFETY: as above.
        let place = unsafe { ErrorPlace::new(&mut e) };
        assert_eq!(place.returned(Err(uapi16_error::ended())), -libc::ESTALE);
        let held = e;
        assert!(!held.is_null());
        // SAFETY: as above.
        let place = unsafe { ErrorPlace::new(&mut e) };
        assert!(!place.is_clear());
        assert_eq!(place.returned(Err(uapi16_error::misuse())), -libc::EINVAL);
        assert_eq!(e, held);
        // SAFETY: `e` is the error returned() stored, which is freed once.
        unsafe {
            assert_eq!(uapi16_error_kind(e), uapi16_error_kind_t::UAPI16_ERROR_ENDED as u64);
            assert!(uapi16_error_field(e).is_null() && uapi16_error_problem(e).is_null());
            // It is about no record, and says so without storing one.
            let mut record = 77u64;
            assert_eq!(uapi16_error_record(e, &mut record), -libc::ENODATA);
            assert_eq!(record, 77);
            assert!(uapi16_error_free(e).is_null());
        }
        // What is no error at all is kept as well, and not read through.
        let mut no_error = ptr::dangling_mut::<uapi16_error>();
        // SAFETY: `no_error` is a local that nothing else uses while a
        // place has it.
        let place = unsafe { ErrorPlace::new(&mut no_error) };
        assert!(!place.is_clear());
        assert_eq!(place.returned(Err(uapi16_error::misuse())), -libc::EINVAL);
        assert_eq!(no_error, ptr::dangling_mut());

        // A caller that passes no place for an object does not want it, and
        // the object is dropped. Miri finds one that is not.
        // SAFETY: NULL is a `ret` that nothing is written to.
        let unwanted =
            unsafe { uapi16_file_object::returned(Ok(object(c"unwanted")), ptr::null_mut(), ErrorPlace::NONE) };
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
            // A place that holds an error takes no other.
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

            assert_eq!(uapi16_sha256_new(ptr::null_mut()), -libc::EINVAL);
            let mut sha256: *mut uapi16_sha256 = ptr::null_mut();
            assert_eq!(uapi16_sha256_new(&mut sha256), 0);
            assert_eq!(uapi16_sha256_update(sha256, c"hello".as_ptr().cast(), 5), 0);
            assert_eq!(uapi16_sha256_finish(sha256, ptr::null_mut()), -libc::EINVAL);
            assert_eq!(uapi16_sha256_finish(sha256, &mut read), 0);
            assert_eq!(read.bytes, *Sha256::digest(b"hello").as_bytes());
            read.bytes = [0; UAPI16_SHA256_SIZE];
            assert_eq!(uapi16_sha256_finish(sha256, &mut read), 0);
            assert_eq!(read.bytes, *Sha256::digest(b"hello").as_bytes());
            assert_eq!(uapi16_sha256_update(sha256, c"x".as_ptr().cast(), 1), -libc::ESTALE);
            assert!(uapi16_sha256_free(sha256).is_null());

            let mut signature: *mut uapi16_signature = ptr::null_mut();
            assert_eq!(uapi16_signature_new(ptr::null(), &mut signature), -libc::EINVAL);
            assert_eq!(
                uapi16_signature_new(c"openpgp".as_ptr(), ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(uapi16_signature_new(c"openpgp".as_ptr(), &mut signature), 0);
            assert_eq!(
                CStr::from_ptr(got(uapi16_signature_mechanism, signature).unwrap()),
                c"openpgp"
            );
            assert_eq!(got_bytes(uapi16_signature_key, signature), Err(libc::ENODATA));
            assert_eq!(uapi16_signature_set_key(signature, c"id".as_ptr().cast(), 2), 0);
            assert_eq!(got_bytes(uapi16_signature_key, signature), Ok(b"id".to_vec()));
            assert_eq!(uapi16_signature_set_key(signature, ptr::null(), 2), 0);
            assert_eq!(got_bytes(uapi16_signature_key, signature), Err(libc::ENODATA));
            assert_eq!(got_bytes(uapi16_signature_data, signature), Err(libc::ENODATA));
            assert_eq!(uapi16_signature_set_data(signature, c"".as_ptr().cast(), 0), 0);
            // Bytes that are there and empty are not NULL.
            let (mut data, mut data_size) = (ptr::null(), 9usize);
            assert_eq!(uapi16_signature_data(signature, &mut data, &mut data_size), 0);
            assert!(!data.is_null() && data_size == 0);
            assert_eq!(got(uapi16_signature_mechanism, ptr::null()), Err(libc::EINVAL));
            assert!(uapi16_signature_free(signature).is_null());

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

    /// Contents objects that a caller hands over, as C hands them over, one
    /// at a time and in a list: the file object takes them and leaves NULL
    /// in their places, where the call succeeds, and leaves all of them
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
            assert_eq!(uapi16_file_object_add_contents(ptr::null_mut(), &mut c), -libc::EINVAL);
            assert_eq!(uapi16_file_object_add_contents(o, ptr::null_mut()), -libc::EINVAL);
            let mut none: *mut uapi16_contents_object = ptr::null_mut();
            assert_eq!(uapi16_file_object_add_contents(o, &mut none), -libc::EINVAL);
            assert!(!c.is_null());
            assert_eq!(got_bytes(uapi16_contents_object_literal, c), Ok(b"hi".to_vec()));
            // One that is takes it.
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
            assert!(c.is_null());
            assert_eq!(got(uapi16_file_object_contents, o), Ok(1));
            assert_eq!(uapi16_file_object_contents_object(o, 0, &mut c), 0);
            assert_eq!(got_bytes(uapi16_contents_object_literal, c), Ok(b"hi".to_vec()));
            // The copy goes as well.
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
            assert_eq!(got(uapi16_file_object_contents, o), Ok(2));

            // A list takes the place of all of them, in its order, and leaves
            // NULL in every place. One that is not valid takes nothing and
            // changes nothing: one with NULL in a place or with an object in
            // two places, here the second of three, one of a count that
            // nothing in memory has, and one for no object.
            let mut list: [*mut uapi16_contents_object; 3] = [ptr::null_mut(); 3];
            for (place, literal) in list.iter_mut().zip([c"1", c"2", c"3"]) {
                assert_eq!(uapi16_contents_object_new(place), 0);
                assert_eq!(
                    uapi16_contents_object_set_literal(*place, literal.as_ptr().cast(), 1),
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
            // So a call that comes again with the same places takes nothing.
            assert_eq!(uapi16_file_object_set_contents(o, list.as_mut_ptr(), 3), -libc::EINVAL);
            assert_eq!(got(uapi16_file_object_contents, o), Ok(3));
            // The copies the object hands out go back to it, here the last
            // one first.
            let mut copies: [*mut uapi16_contents_object; 2] = [ptr::null_mut(); 2];
            assert_eq!(uapi16_file_object_contents_object(o, 2, &mut copies[0]), 0);
            assert_eq!(uapi16_file_object_contents_object(o, 0, &mut copies[1]), 0);
            assert_eq!(uapi16_file_object_set_contents(o, copies.as_mut_ptr(), 2), 0);
            assert_eq!(copies, [ptr::null_mut(); 2]);
            assert_eq!(got(uapi16_file_object_contents, o), Ok(2));
            for (index, literal) in [b"3", b"1"].into_iter().enumerate() {
                assert_eq!(uapi16_file_object_contents_object(o, index, &mut c), 0);
                assert_eq!(got_bytes(uapi16_contents_object_literal, c), Ok(literal.to_vec()));
                assert!(uapi16_contents_object_free(c).is_null());
            }
            // NULL takes all of them away, whatever the count is, and so does
            // the count 0, for which the places are not read.
            assert_eq!(uapi16_file_object_set_contents(o, ptr::null_mut(), 3), 0);
            assert_eq!(got(uapi16_file_object_contents, o), Ok(0));
            assert_eq!(uapi16_contents_object_new(&mut c), 0);
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
            assert_eq!(uapi16_file_object_set_contents(o, NonNull::dangling().as_ptr(), 0), 0);
            assert_eq!(got(uapi16_file_object_contents, o), Ok(0));
            assert_eq!(uapi16_contents_object_new(&mut c), 0);
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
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
            assert_eq!((s.index, s.kind), (0, uapi16_source_kind_t::UAPI16_SOURCE_FILE as u64));
            assert_eq!(s.flags, uapi16_source_flag_t::UAPI16_SOURCE_IMPLIED as u64);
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
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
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
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
            assert_eq!(uapi16_contents_object_new(&mut c), 0);
            assert_eq!(uapi16_contents_object_set_literal(c, c"hello".as_ptr().cast(), 5), 0);
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);
            assert_eq!(uapi16_contents_object_new(&mut c), 0);
            assert_eq!(uapi16_file_object_add_contents(o, &mut c), 0);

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
                // The place is all of `larger`.
                let place = ptr::addr_of_mut!(larger).cast::<uapi16_source_t>();
                if uapi16_file_object_next_source(o, kinds, &mut cursor, place, size_of::<Larger>()) != 1 {
                    break;
                }
                assert_eq!(larger.more, [0; 24]);
                let s = larger.source.assume_init_read();
                seen.push((s.index, s.kind, cursor));
                larger.more = [0xff; 24];
            }
            let (file_kind, url_kind, literal_kind) = (
                uapi16_source_kind_t::UAPI16_SOURCE_FILE as u64,
                uapi16_source_kind_t::UAPI16_SOURCE_URL as u64,
                uapi16_source_kind_t::UAPI16_SOURCE_LITERAL as u64,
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
            assert_eq!(s.http_headers, 2);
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
            // first one, no place, no cursor, no object, and a bit that is
            // none.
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
            // has more fields: the place is made for it here.
            let full = || uapi16_source_t {
                mask: (1 << 14) - 1,
                index: 1,
                kind: uapi16_source_kind_t::UAPI16_SOURCE_URL as u64,
                flags: uapi16_source_flag_t::UAPI16_SOURCE_CUT as u64,
                refused: uapi16_refused_t::UAPI16_REFUSED_PART as u64,
                file: c"file".as_ptr(),
                url: c"url".as_ptr(),
                http_headers: 2,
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
                (Has::UAPI16_SOURCE_HAS_URL, end!(http_headers)),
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
                let place = SourcePlace {
                    to: bytes.as_mut_ptr(),
                    size,
                    place: PhantomData,
                };
                place.store(full());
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
            assert_eq!(uapi16_accept_encoding(c"GZip".as_ptr(), &mut bit), 0);
            assert_eq!(bit, uapi16_accept_flag_t::UAPI16_ACCEPT_GZIP as u64);
            bit = 77;
            assert_eq!(uapi16_accept_encoding(c"xz".as_ptr(), &mut bit), -libc::ENODATA);
            assert_eq!(uapi16_accept_encoding(c"\xff".as_ptr(), &mut bit), -libc::EINVAL);
            assert_eq!(uapi16_accept_encoding(ptr::null(), &mut bit), -libc::EINVAL);
            assert_eq!(uapi16_accept_encoding(c"gzip".as_ptr(), ptr::null_mut()), -libc::EINVAL);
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
            assert_eq!(uapi16_refused_t::of(refused), c);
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
            assert_eq!(Accept::encoding(name).map(Accept::bits), Some(c as u64), "{}", name);
        }
        // The first struct is the one of this library.
        assert_eq!(SourcePlace::SIZE_VER0, size_of::<uapi16_source_t>());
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
        send::<uapi16_writer>();
        send::<uapi16_signature>();
        send::<uapi16_sha256>();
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
        let said = rust.to_string();
        let with_nul = Error::manifest(Problem::NotJson, "a\0b".to_string());
        // SAFETY: the places are locals, and each error is made once, freed
        // once, and not used after that.
        unsafe {
            let error = uapi16_error::from(rust).into_raw();
            let message = uapi16_error_message(error);
            assert_eq!(CStr::from_ptr(message).to_str(), Ok(said.as_str()));
            assert_eq!(uapi16_error_message(error), message);
            assert!(uapi16_error_message(ptr::null()).is_null());
            assert!(uapi16_error_free(error).is_null());
            let error = uapi16_error::from(with_nul).into_raw();
            assert_eq!(CStr::from_ptr(uapi16_error_message(error)), c"a\\0b");
            assert!(uapi16_error_free(error).is_null());
            // Those of calls that are not valid, which only C has.
            let mut error = ptr::null_mut();
            let mut reader = ptr::null_mut();
            let (null, nothing) = (None, ptr::null_mut());
            assert_eq!(
                uapi16_reader_open(-1, null, nothing, &mut reader, &mut error),
                -libc::EBADF
            );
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
            for error in [uapi16_error::misuse(), uapi16_error::too_large(), uapi16_error::ended()] {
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
            assert!((*o).object.gpt().is_some());
            assert_eq!(uapi16_file_object_set_gpt_named_flags(o, flags(0, all)), 0);
            assert_eq!(named(o), Ok(flags(0, 0)));
            assert!((*o).object.gpt().is_none());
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
            assert!((*o).object.gpt().is_none());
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
        window.set_since_usec(10);
        window.set_until_usec(Some(20));
        window.set_state(Validity::Revoked);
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
                assert_eq!((*o).object.validity(), window);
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
                assert_eq!((*o).object.validity(), ValidityWindow::default());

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
            let (data, size, null, nothing) = (bytes.as_ptr().cast(), bytes.len(), None, ptr::null_mut());
            assert_eq!(
                uapi16_reader_open_memory(data, size, null, nothing, &mut reader, ptr::null_mut()),
                0
            );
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
                let begun = uapi16_writer_begin(into.as_raw_fd(), root, None, ptr::null_mut(), &mut writer, &mut e);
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
            let begun = uapi16_writer_begin(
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
                assert_eq!(uapi16_writer_file(writer, directory, &mut e), -libc::EBADMSG);
                assert_eq!(CStr::from_ptr(uapi16_error_field(e)), field);
                e = uapi16_error_free(e);
                uapi16_file_object_free(directory);
            }
            // Only the root has the UUID of a disk.
            let mut other: *mut uapi16_file_object = ptr::null_mut();
            assert_eq!(uapi16_file_object_new(c"a".as_ptr(), &mut other, ptr::null_mut()), 0);
            assert_eq!(uapi16_file_object_set_gpt_disk_uuid(other, &uuid(9)), 0);
            assert_eq!(uapi16_writer_file(writer, other, &mut e), -libc::EBADMSG);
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
                assert_eq!(uapi16_writer_file(writer, *file, ptr::null_mut()), 0);
                *file = uapi16_file_object_free(*file);
            }
            assert_eq!(uapi16_writer_finish(writer, ptr::null_mut()), 0);
            uapi16_writer_free(writer);
            uapi16_file_object_free(root);
            drop(into);

            let mut reader: *mut uapi16_reader = ptr::null_mut();
            let (null, nothing) = (None, ptr::null_mut());
            assert_eq!(
                uapi16_reader_open(from.as_raw_fd(), null, nothing, &mut reader, ptr::null_mut()),
                0
            );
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
            assert_eq!(
                uapi16_reader_open(from.as_raw_fd(), null, nothing, &mut reader, ptr::null_mut()),
                0
            );
            assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 4);
            assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 1);
            assert_eq!(named(file), Ok(flags(both, 0)));
            assert_eq!(got(uapi16_file_object_gpt_flags, file), Err(libc::ENODATA));
            assert_eq!(uapi16_reader_next(reader, &mut file, ptr::null_mut()), 0);
            uapi16_file_object_free(file);
            uapi16_reader_free(reader);
        }
    }

    /// The first source of the file object `o`, of any kind.
    ///
    /// # Safety
    ///
    /// `o` is an object, which has a source.
    unsafe fn first_source(o: *const uapi16_file_object) -> uapi16_source_t {
        let mut source = MaybeUninit::<uapi16_source_t>::uninit();
        let mut cursor = 0;
        let kinds = Accept::FILE.bits() | Accept::URL.bits() | Accept::LITERAL.bits();
        let size = size_of::<uapi16_source_t>();
        // SAFETY: `o` is an object, as the caller says, and the source and
        // the cursor are locals.
        let found = unsafe { uapi16_file_object_next_source(o, kinds, &mut cursor, source.as_mut_ptr(), size) };
        assert_eq!(found, 1);
        // SAFETY: the call filled the source.
        unsafe { source.assume_init() }
    }

    /// A call takes a string or bytes of the object it changes, and copies
    /// them before it frees them: the name, the owners, the label, an
    /// extended attribute and the target of a file object, the strings of
    /// its sources, the file, the URL, the encoding, a header field and the
    /// literal of a contents object, and the key and the signature of a
    /// signature object. Miri holds the calls to that, as no reference to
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
                uapi16_file_object_add_user_xattr(
                    o,
                    xattr.name,
                    xattr.value.cast::<u8>().add(1).cast(),
                    xattr.size - 1
                ),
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
            assert_eq!(uapi16_file_object_add_contents(p, &mut blob), 0);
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
            assert_eq!(uapi16_file_object_add_contents(p, &mut blob), 0);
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
            assert!(uapi16_contents_object_free(c).is_null());

            let mut s: *mut uapi16_signature = ptr::null_mut();
            assert_eq!(uapi16_signature_new(c"openpgp".as_ptr(), &mut s), 0);
            assert_eq!(uapi16_signature_set_key(s, c"key".as_ptr().cast(), 3), 0);
            assert_eq!(uapi16_signature_key(s, &mut data, &mut size), 0);
            assert_eq!(
                uapi16_signature_set_key(s, data.cast::<u8>().add(1).cast(), size - 1),
                0
            );
            assert_eq!(uapi16_signature_key(s, &mut data, &mut size), 0);
            assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"ey");
            assert_eq!(uapi16_signature_set_data(s, c"data".as_ptr().cast(), 4), 0);
            assert_eq!(uapi16_signature_data(s, &mut data, &mut size), 0);
            assert_eq!(
                uapi16_signature_set_data(s, data.cast::<u8>().add(1).cast(), size - 1),
                0
            );
            assert_eq!(uapi16_signature_data(s, &mut data, &mut size), 0);
            assert_eq!(slice::from_raw_parts(data.cast::<u8>(), size), b"ata");
            assert!(uapi16_signature_free(s).is_null());
        }
    }
}
