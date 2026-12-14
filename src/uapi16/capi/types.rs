// SPDX-License-Identifier: LGPL-2.1-or-later
//! The types of uapi16.h but its objects: its enums, constants, unions and
//! plain structs, how they convert between C and Rust, and the functions
//! of names and features.

use super::*;

/// uapi16_feature_t names a feature of a manifest: a kind of information
/// that its file objects record. The features are those of the
/// specification, which spells them in lowercase with hyphens:
/// UAPI16_FEATURE_USER_XATTR is user-xattr, see uapi16_feature_name(). A
/// later version of the library adds features after the last one, with the
/// next numbers, and never renumbers one.
///
/// The partition features, UAPI16_FEATURE_GPT_LABEL to
/// UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, do not apply to a tree of
/// files. A manifest writer refuses options that record one of them, but a
/// uapi16_writer accepts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum uapi16_feature_t {
    /// No feature. uapi16_feature_from_name() returns it for a name that no
    /// feature of this version of the library has.
    UAPI16_FEATURE_NONE = 0,
    /// The access mode.
    UAPI16_FEATURE_MODE = 1,
    /// The user ID of the owner.
    UAPI16_FEATURE_UID = 2,
    /// The group ID of the owner.
    UAPI16_FEATURE_GID = 3,
    /// The name of the user that owns the file, from the user database of
    /// the host.
    UAPI16_FEATURE_USER_NAME = 4,
    /// The name of the group that owns the file, from the user database of
    /// the host.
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
    UAPI16_FEATURE_USER_XATTR = 12,
    /// The DOS attribute hidden.
    UAPI16_FEATURE_FLAG_HIDDEN = 13,
    /// The DOS attribute system.
    UAPI16_FEATURE_FLAG_SYSTEM = 14,
    /// The DOS attribute archive.
    UAPI16_FEATURE_FLAG_ARCHIVE = 15,
    /// The inode flag append only, FS_APPEND_FL.
    UAPI16_FEATURE_FLAG_APPEND_ONLY = 16,
    /// The inode flag immutable, FS_IMMUTABLE_FL.
    UAPI16_FEATURE_FLAG_IMMUTABLE = 17,
    /// The inode flag no atime updates, FS_NOATIME_FL.
    UAPI16_FEATURE_FLAG_NO_ATIME = 18,
    /// The inode flag no copy on write, FS_NOCOW_FL.
    UAPI16_FEATURE_FLAG_NO_COW = 19,
    /// The inode flag no dump, FS_NODUMP_FL.
    UAPI16_FEATURE_FLAG_NO_DUMP = 20,
    /// Whether a file is read-only.
    UAPI16_FEATURE_READ_ONLY = 21,
    /// The UUID of the file system of the root.
    UAPI16_FEATURE_FS_UUID = 22,
    /// The label of the file system of the root.
    UAPI16_FEATURE_FS_LABEL = 23,
    /// The volume serial number of the FAT or exFAT file system of the root.
    UAPI16_FEATURE_FAT_SERIAL = 24,
    /// The partition label.
    UAPI16_FEATURE_GPT_LABEL = 25,
    /// The partition UUID.
    UAPI16_FEATURE_GPT_UUID = 26,
    /// The partition type UUID.
    UAPI16_FEATURE_GPT_TYPE_UUID = 27,
    /// The disk UUID of a partition table.
    UAPI16_FEATURE_GPT_DISK_UUID = 28,
    /// The partition attribute flags.
    UAPI16_FEATURE_GPT_FLAGS = 29,
    /// The "no auto" partition attribute flag.
    UAPI16_FEATURE_GPT_FLAG_NO_AUTO = 30,
    /// The "grow file system" partition attribute flag.
    UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM = 31,
}

/// The order in which a manifest lists its file objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_order_t {
    /// No order. uapi16_file_object_set_order() removes the order of the root
    /// with it, and uapi16_file_object_order() fails with ENODATA for a root
    /// without one. With such a root, uapi16_writer_begin() writes a manifest
    /// that declares no order.
    UAPI16_ORDER_NONE = 0,
    /// Code point order: names compared component by component, by their
    /// code points. The specification calls it codepoint.
    UAPI16_ORDER_CODEPOINT = 1,
}

/// Which files of its tree a manifest lists, as the field `complete` of its
/// root declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_complete_t {
    /// The manifest lists every file of its tree ("yes"). This is the
    /// default: uapi16_file_object_set_complete() removes the field with it,
    /// and uapi16_file_object_complete() stores it for an object without the
    /// field.
    UAPI16_COMPLETE_YES = 0,
    /// The manifest lists every file of its tree but the directories, and no
    /// directory but the root ("no-dir").
    UAPI16_COMPLETE_NO_DIR = 1,
    /// The manifest may leave out any file of its tree but the root,
    /// directories among them ("no"). A reader takes any other string as
    /// UAPI16_COMPLETE_NO, as the specification asks.
    UAPI16_COMPLETE_NO = 2,
}

/// uapi16_manifest_writer_add_tree() takes a set of these flags.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_add_flag_t {
    /// No flag.
    // Only C names it: a set without a flag is 0 here.
    #[allow(dead_code)]
    UAPI16_ADD_NONE = 0,
    /// Walk into mount points instead of recording them as empty directories.
    UAPI16_ADD_CROSS_MOUNTS = 1 << 0,
    /// Leave out the files that the walk cannot record, and count them in
    /// uapi16_manifest_report_entries_omitted(), instead of failing. A
    /// directory is left out with everything below it, since the walk never
    /// lists a directory without its entries. The walk leaves out:
    ///
    /// - a file whose name a manifest cannot hold
    /// - a file with an extended attribute whose name a manifest cannot hold,
    ///   if the manifest records extended attributes, since a manifest lists
    ///   all of them or none
    /// - an automount point, if the manifest records inode flags or DOS
    ///   attributes, since the walk would have to open it to read them
    /// - a file that the walk may not open or stat, which fails with EACCES or
    ///   EPERM
    /// - a directory that the walk may not list, such as lost+found of ext4 for
    ///   anybody but root
    /// - a file whose extended attributes, inode flags or DOS attributes the
    ///   walk may not read, if the manifest records them, since its file object
    ///   would state that it has none, or that its flags are cleared
    ///
    /// A regular file whose data the walk may not read is listed without its
    /// hash, which the specification allows, and counted in
    /// uapi16_manifest_report_fields_omitted() if the manifest records hashes.
    /// If the manifest also records extended attributes, which the walk reads
    /// through the same open file, the file is left out instead.
    ///
    /// Any other error still fails the walk, such as EIO, or a file that was
    /// removed while the walk read its directory. So does an error at the root
    /// of the walk, which is never left out.
    ///
    /// In a manifest that lists no directory but the root, see
    /// uapi16_manifest_options_set_complete(), the walk reads nothing of a
    /// directory below its root but its status and its entries, so it leaves
    /// out neither an automount point nor a directory whose extended
    /// attributes, inode flags or DOS attributes it may not read.
    ///
    /// A manifest that the walk left files out of still declares what
    /// uapi16_manifest_options_set_complete() set, by default that it lists
    /// every file. A caller that needs a complete manifest must refuse one
    /// from which the walk left out files, see
    /// uapi16_manifest_report_entries_omitted().
    UAPI16_ADD_GRACEFUL = 1 << 1,
    /// Record only the features that the file systems of the walk provide.
    /// Without this flag, the walk fails with EOPNOTSUPP if the options
    /// record a feature that a file system cannot provide. With it, the walk
    /// drops the feature from the whole manifest, since a manifest records a
    /// feature for all of its files: the manifest does not declare it, and no
    /// file object has its fields. A single file system that cannot provide a
    /// feature drops it, including one below a mount point that the walk
    /// crosses. uapi16_manifest_report_feature_dropped() returns whether a
    /// feature was dropped.
    ///
    /// A file system cannot provide:
    ///
    /// - the inode flags if it has none, which drops every inode flag that the
    ///   options record
    /// - the DOS attributes if it has none, which drops every one of hidden,
    ///   system and archive that the options record
    /// - extended attributes if it has none, or if no /proc is mounted to read
    ///   them through
    /// - the label of the root if it cannot report it, or if a manifest cannot
    ///   hold it, since the root is never left out
    /// - the UUID or the volume serial number of the root if the kernel does
    ///   not report it: the UUID of btrfs and of any file system before Linux
    ///   6.9, and the volume serial number of exFAT. The walk then drops
    ///   UAPI16_FEATURE_FS_UUID or UAPI16_FEATURE_FAT_SERIAL, instead of
    ///   counting the field in uapi16_manifest_report_fields_omitted().
    ///
    /// So the walk drops a feature only if what it records is unknown. A file
    /// system that has no such value does not drop the feature: on FAT, which
    /// has no UUID, or on ext4, which has no volume serial number, the root
    /// has no such field, and the manifest still declares the feature. A
    /// caller can always pass this flag, and treat a feature that it asked
    /// for and that was dropped as an error.
    ///
    /// Nothing else is dropped. What a manifest cannot hold of one file, such
    /// as an extended attribute whose name it cannot hold, or what is read
    /// from the open file of an automount point, still fails the walk, and
    /// UAPI16_ADD_GRACEFUL leaves out that file.
    UAPI16_ADD_ONLY_AVAILABLE_FEATURES = 1 << 2,
}

/// The kinds of errors, as uapi16_error_kind() returns them, each with the
/// errno that a function returns with it. A later version of the library
/// can add kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_error_kind_t {
    /// Reading or writing failed. The errno is that of the system call that
    /// failed, or EIO if none failed.
    UAPI16_ERROR_IO = 1,
    /// A file with the name of the file to create already exists. The errno
    /// is EEXIST.
    UAPI16_ERROR_EXISTS = 2,
    /// Two different files were added under the same name. The errno is
    /// EEXIST.
    UAPI16_ERROR_DUPLICATE = 3,
    /// A file changed while it was read. The errno is ESTALE.
    UAPI16_ERROR_CHANGED = 4,
    /// Two names of one inode do not describe the same file. The errno is
    /// ESTALE.
    UAPI16_ERROR_HARDLINK_MISMATCH = 5,
    /// A file has a name that a manifest cannot hold. The errno is EILSEQ for
    /// a name that is not UTF-8, ENAMETOOLONG for a name that is too long, and
    /// EINVAL for any other name.
    UAPI16_ERROR_UNWRITABLE_NAME = 6,
    /// A file that is not a directory was found where a directory is
    /// needed. The errno is ENOTDIR.
    UAPI16_ERROR_NOT_DIRECTORY = 7,
    /// A file system cannot provide a feature that was asked for, see
    /// uapi16_error_feature(). The errno is EOPNOTSUPP.
    UAPI16_ERROR_FEATURE_UNAVAILABLE = 8,
    /// The call is not valid. The errno is EINVAL for a NULL object, string
    /// or result pointer, a value or a name that the function refuses, or
    /// options that record a partition feature, EBADF for a negative file
    /// descriptor, EOPNOTSUPP for a value that this version of the library
    /// does not define, E2BIG for a struct of a later uapi16.h that sets a
    /// field this version does not know, and ECHILD for an object of the
    /// parent in the child of a fork(2).
    UAPI16_ERROR_INVALID_ARGUMENT = 9,
    /// A directory contains itself through a mount, such as a bind mount of
    /// one of its parents. The errno is ELOOP.
    UAPI16_ERROR_LOOP = 10,
    /// Files were added below a directory that was not added itself, the
    /// manifest is complete, and the features of the manifest need its file
    /// object. The errno is ENOENT.
    UAPI16_ERROR_MISSING_PARENT = 11,
    /// A record is larger than UAPI16_RECORD_SIZE_MAX: a record that a reader
    /// reads, or the record that a writer would write, such as one with more
    /// than 4 MiB of extended attributes. uapi16_error_manifest_problem()
    /// returns UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE. The errno is E2BIG.
    UAPI16_ERROR_TOO_LARGE = 12,
    /// The object accepts no further calls: a writer or a SHA-256 context that
    /// is finished, a writer that failed to write a record or whose callback
    /// failed, a manifest writer whose walk, signed part or verify callback
    /// failed, or a reader that failed to read an object or whose callback
    /// failed. The errno is ESTALE. For a reader or a uapi16_writer, the error
    /// describes what ended the object, with the record and the file where they
    /// are known. A second call to a finish function does not fail this way: it
    /// returns the same result as the first.
    UAPI16_ERROR_ENDED = 13,
    /// A manifest is malformed, or a file object is not one that a manifest
    /// can hold. uapi16_error_manifest_problem() returns the rule that it
    /// breaks, uapi16_error_field() the field, and uapi16_error_record_number()
    /// the record. The errno is EBADMSG.
    UAPI16_ERROR_MANIFEST = 14,
    // 15 to 18 were kinds of errors of the data of files, which the library
    // reads no more. A later kind takes none of their numbers.
    /// A file object or a manifest is revoked. The errno is EKEYREVOKED.
    UAPI16_ERROR_REVOKED = 19,
    /// The time is before the start of the validity window of a file object
    /// or a manifest. The errno is EKEYEXPIRED.
    UAPI16_ERROR_NOT_YET_VALID = 20,
    /// The time is at or after the end of the validity window of a file
    /// object or a manifest. The errno is EKEYEXPIRED.
    UAPI16_ERROR_EXPIRED = 21,
    /// A callback that the caller set failed: one that received the signed
    /// part, see uapi16_reader_set_signed_part_fn() and uapi16_verifier_ops_t,
    /// or one that verified a signature object, see uapi16_verify_fn_t. The
    /// errno is the one that the callback returned, EIO if it returned -EAGAIN,
    /// -EWOULDBLOCK, -EINTR or a number below -4095, and EOPNOTSUPP if it
    /// stored a verdict that this version of the library does not define.
    UAPI16_ERROR_CALLBACK = 22,
    /// The manifest has no signature object, and the verifier of the reader
    /// needs one, see uapi16_reader_set_verifier(). It is also the error of a
    /// writer that is finished without a signature object after it passed its
    /// signed part to be signed, see uapi16_manifest_writer_finish() and
    /// uapi16_writer_finish(). The errno is ENOKEY.
    UAPI16_ERROR_UNSIGNED = 23,
    /// The verifier of the reader did not return UAPI16_VERDICT_VERIFIED for
    /// any signature object, see uapi16_reader_set_verifier(), or the
    /// verifier of a writer did not return UAPI16_VERDICT_VERIFIED for a
    /// signature object, see uapi16_writer_set_verifier(). The errno is
    /// EKEYREJECTED.
    UAPI16_ERROR_NOT_VERIFIED = 24,
    /// A manifest has more signature objects than a reader accepts, or a
    /// writer was given more than it writes, see
    /// uapi16_reader_set_max_signatures(). The errno is E2BIG.
    UAPI16_ERROR_TOO_MANY_SIGNATURES = 25,
}

/// The naming rules of a manifest, as uapi16_error_name_problem() returns
/// the one that a name breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_name_problem_t {
    /// The name is not UTF-8.
    UAPI16_NAME_PROBLEM_NOT_UTF8 = 1,
    /// The name is empty.
    UAPI16_NAME_PROBLEM_EMPTY = 2,
    /// The name is longer than UAPI16_NAME_MAX bytes.
    UAPI16_NAME_PROBLEM_TOO_LONG = 3,
    /// The first component of the name is "Uapi16Manifest" or starts with
    /// "Uapi16Manifest.", which the specification reserves for the manifest
    /// and the files that belong to it. No file object has such a name, but
    /// the file that a contents object names can.
    UAPI16_NAME_PROBLEM_RESERVED = 4,
    /// The name contains a control character: ASCII 0 to 31 or 127.
    UAPI16_NAME_PROBLEM_CONTROL_CHARACTER = 5,
    /// The name contains a Unicode noncharacter.
    UAPI16_NAME_PROBLEM_NONCHARACTER = 6,
    /// A component of the name is empty: the name starts or ends with a slash,
    /// or has two slashes in a row.
    UAPI16_NAME_PROBLEM_EMPTY_COMPONENT = 7,
    /// A component of the name is "." or "..".
    UAPI16_NAME_PROBLEM_DOT_COMPONENT = 8,
}

/// The rules of the specification that a manifest or a file object can
/// break, as uapi16_error_manifest_problem() returns them. Each rule has a
/// name that never changes, given here in parentheses, which
/// uapi16_manifest_problem_name() returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_manifest_problem_t {
    /// A record is not valid JSON ("notJson").
    UAPI16_MANIFEST_PROBLEM_NOT_JSON = 1,
    /// An object of a record has a key twice, which the specification does not
    /// permit ("duplicateKey").
    UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY = 2,
    /// A string contains what the specification does not permit in strings: a
    /// Unicode noncharacter or U+0000, raw or escaped ("invalidString").
    UAPI16_MANIFEST_PROBLEM_INVALID_STRING = 3,
    /// A record is not a JSON object ("notObject").
    UAPI16_MANIFEST_PROBLEM_NOT_OBJECT = 4,
    /// A record is not UTF-8 ("notUtf8").
    UAPI16_MANIFEST_PROBLEM_NOT_UTF8 = 5,
    /// A record contains a null byte ("nulByte").
    UAPI16_MANIFEST_PROBLEM_NUL_BYTE = 6,
    /// A record does not start with the record separator ("recordSeparator").
    UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR = 7,
    /// A record is larger than UAPI16_RECORD_SIZE_MAX ("recordTooLarge").
    /// uapi16_error_manifest_problem() returns it for UAPI16_ERROR_TOO_LARGE,
    /// and for a value that a setter refuses as too large.
    UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE = 8,
    /// The manifest contains no object at all ("empty").
    UAPI16_MANIFEST_PROBLEM_NO_OBJECTS = 9,
    /// The trailer object is missing ("noTrailer").
    UAPI16_MANIFEST_PROBLEM_NO_TRAILER = 10,
    /// Data follows the trailer object ("dataAfterTrailer").
    UAPI16_MANIFEST_PROBLEM_DATA_AFTER_TRAILER = 11,
    /// A file object follows a signature object ("fileAfterSignature").
    UAPI16_MANIFEST_PROBLEM_FILE_AFTER_SIGNATURE = 12,
    /// The first object has no media type, or a media type is not a string,
    /// or is not that of a manifest where the specification requires it
    /// ("mediaType").
    UAPI16_MANIFEST_PROBLEM_INVALID_MEDIA_TYPE = 13,
    /// The root file object has a name ("firstHasName").
    UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME = 14,
    /// The root file object is not a directory ("firstNotDirectory").
    UAPI16_MANIFEST_PROBLEM_ROOT_NOT_DIRECTORY = 15,
    /// An object after the first one has no name ("noName").
    UAPI16_MANIFEST_PROBLEM_NO_NAME = 16,
    /// A name is not one that a file object can have, for the rule that
    /// uapi16_error_name_problem() returns ("invalidName").
    UAPI16_MANIFEST_PROBLEM_INVALID_NAME = 17,
    /// Two objects have the same name ("duplicateName").
    UAPI16_MANIFEST_PROBLEM_DUPLICATE_NAME = 18,
    /// A file object is out of place: it is below one that is not a
    /// directory, or, in a complete manifest, its directory is not listed or
    /// the entries of its directory ended before it. In a manifest that is
    /// not complete, see uapi16_file_object_complete(), it comes after file
    /// objects below it ("misplaced").
    UAPI16_MANIFEST_PROBLEM_MISPLACED = 19,
    /// A file object comes after one that it sorts before, in the order that
    /// the manifest declares ("outOfOrder").
    UAPI16_MANIFEST_PROBLEM_OUT_OF_ORDER = 20,
    /// A file object has a field of a feature that the manifest does not list
    /// in `features`, whatever the field holds ("unlistedFeature").
    UAPI16_MANIFEST_PROBLEM_UNLISTED_FEATURE = 21,
    /// A symbolic link has no target in a manifest that records the targets of
    /// symbolic links ("noTarget").
    UAPI16_MANIFEST_PROBLEM_NO_TARGET = 22,
    /// A file object has an inode type that the specification does not define
    /// ("unknownType").
    UAPI16_MANIFEST_PROBLEM_UNKNOWN_TYPE = 23,
    /// A field has the wrong JSON type or shape ("fieldType").
    UAPI16_MANIFEST_PROBLEM_WRONG_FIELD_TYPE = 24,
    /// The value of a field is out of range ("fieldRange").
    UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE = 25,
    /// An object has a field that it cannot have, whatever the field holds: one
    /// that its inode type does not permit, one that only the root file object
    /// has on another object, or one that only the other file objects have on
    /// the root file object ("fieldNotPermitted").
    UAPI16_MANIFEST_PROBLEM_FIELD_NOT_PERMITTED = 26,
    /// Two fields contradict each other ("contradiction").
    UAPI16_MANIFEST_PROBLEM_CONTRADICTION = 27,
    /// A contents object is malformed, a file object has more than
    /// UAPI16_CONTENTS_MAX of them, or the `contents` field of a regular
    /// file is an empty list ("contents").
    UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS = 28,
    /// A signature object is malformed ("signature").
    UAPI16_MANIFEST_PROBLEM_INVALID_SIGNATURE = 29,
    /// The field `extendedAttributes` is malformed ("extendedAttributes").
    UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES = 30,
    /// An object has a key that is none of the keys that the specification
    /// defines for it, but equals one when ASCII letters are compared without
    /// regard to case, such as `Size` for `size` ("fieldCase").
    UAPI16_MANIFEST_PROBLEM_FIELD_CASE = 31,
    /// A key of an object that the specification defines keys for is not
    /// printable ASCII, 32 to 126. These objects are the object of a record,
    /// whatever its media type, a contents object, the object of
    /// `extendedAttributes` and the value of an extended attribute
    /// ("keyNotPrintable").
    UAPI16_MANIFEST_PROBLEM_KEY_NOT_PRINTABLE = 32,
    /// A record is empty: its record separator is followed by nothing but
    /// whitespace up to the next record separator, or directly by it
    /// ("emptyRecord").
    UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD = 33,
    /// A file object is a directory in a manifest that lists no directory
    /// but the root, as its root declares with UAPI16_COMPLETE_NO_DIR
    /// ("directoryNotPermitted").
    UAPI16_MANIFEST_PROBLEM_DIRECTORY_NOT_PERMITTED = 34,
}

/// The read-only state of a file object, see
/// uapi16_file_object_set_read_only().
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_read_only_t {
    /// The object does not state whether the file is read-only.
    /// uapi16_file_object_set_read_only() removes the field with it, and
    /// uapi16_file_object_read_only() fails with ENODATA for such an object.
    UAPI16_READ_ONLY_UNSTATED = 0,
    /// The file is not read-only.
    UAPI16_READ_ONLY_NO = 1,
    /// The file is read-only.
    UAPI16_READ_ONLY_YES = 2,
}

/// uapi16_name_order_t is the result of uapi16_name_compare(): whether one
/// name sorts before or after another in code point order, or is the
/// same.
#[derive(Clone, Copy, Debug)]
#[repr(i64)]
pub(super) enum uapi16_name_order_t {
    /// The first name comes before the second.
    UAPI16_NAME_BEFORE = -1,
    /// The names are the same.
    UAPI16_NAME_SAME = 0,
    /// The first name comes after the second.
    UAPI16_NAME_AFTER = 1,
}

/// On success, uapi16_reader_next() and uapi16_reader_next_signature()
/// return one of these values to report what they read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_read_t {
    /// The reader has read and checked the trailer, and the input ended after
    /// it. So the manifest is not truncated, and the callbacks of the reader
    /// have received the whole signed part. If the reader has a verifier, the
    /// verifier accepted the manifest, see uapi16_reader_set_verifier().
    /// Every later call returns UAPI16_READ_END again.
    UAPI16_READ_END = 0,
    /// The reader has read a file object, and stored it in `*ret_object`.
    UAPI16_READ_FILE = 1,
    /// The file objects have ended, and signature objects follow. The
    /// callbacks of the reader have received the whole signed part.
    UAPI16_READ_SIGNATURES_BEGIN = 2,
    /// The reader has read a signature object, and stored it in
    /// `*ret_signature`. Only uapi16_reader_next_signature() returns this.
    UAPI16_READ_SIGNATURE = 3,
    /// The reader has read and checked the root. uapi16_reader_next()
    /// returns this once, before anything else, and uapi16_reader_root()
    /// returns the root from then on.
    UAPI16_READ_ROOT = 4,
}

/// A uapi16_verify_fn_t stores one of these verdicts for a signature
/// object. Only UAPI16_VERDICT_VERIFIED counts. Its value does not fit in
/// 32 bits, so that a verifier that stores true or 1 by mistake does not
/// accept a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_verdict_t {
    /// The verifier checked the signature against the signed part, and the
    /// signature is not valid.
    UAPI16_VERDICT_BAD = 0,
    /// The verifier cannot use the signature: it has no key that the
    /// signature names, it does not support the algorithm, or the signature
    /// is valid but does not yet complete a set of required signatures. The
    /// library treats it as UAPI16_VERDICT_BAD, but the error of a reader
    /// that fails distinguishes the two.
    UAPI16_VERDICT_DECLINED = 1,
    /// The verifier checked the signature against the signed part with a
    /// key that it trusts, the signature is valid, and the verifier needs no
    /// other signature. If the verifier needs several signatures, this is
    /// the verdict for the one that completes the set.
    UAPI16_VERDICT_VERIFIED = 0x417274687572,
}

impl uapi16_verdict_t {
    /// Every verdict, as C has it.
    pub(super) const ALL: [uapi16_verdict_t; 3] = [
        uapi16_verdict_t::UAPI16_VERDICT_BAD,
        uapi16_verdict_t::UAPI16_VERDICT_DECLINED,
        uapi16_verdict_t::UAPI16_VERDICT_VERIFIED,
    ];

    /// The verdict of the number `verdict` of a caller in C, None for a
    /// number that is no verdict of this library, which a later one may
    /// have. UAPI16_VERDICT_VERIFIED is the explicit word of the caller,
    /// which the C API takes as the assertion of a verification: this is
    /// the one place that makes it for a caller in C.
    pub(super) fn rust_of(verdict: VerdictNumber) -> Option<Verdict> {
        let c = uapi16_verdict_t::ALL
            .into_iter()
            .find(|&c| c as VerdictNumber == verdict)?;
        Some(match c {
            uapi16_verdict_t::UAPI16_VERDICT_BAD => Verdict::Bad,
            uapi16_verdict_t::UAPI16_VERDICT_DECLINED => Verdict::Declined,
            uapi16_verdict_t::UAPI16_VERDICT_VERIFIED => Verdict::Verified(SignatureVerified::assertion()),
        })
    }
}

/// Where the data of a source is, see uapi16_source_t.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_source_kind_t {
    /// A file below the directory of the manifest.
    UAPI16_SOURCE_KIND_FILE = 0,
    /// A URL, which the caller fetches.
    UAPI16_SOURCE_KIND_URL = 1,
    /// Bytes that the manifest carries.
    UAPI16_SOURCE_KIND_LITERAL = 2,
}

/// The flags of `uapi16_source_t.flags`.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_source_flag_t {
    /// The source is the file of the object's own name, which the specification
    /// implies for a regular file without contents objects.
    UAPI16_SOURCE_FLAG_IMPLIED = 1 << 0,
    /// The data is only a part of the stored bytes. The caller reads only
    /// [`stored_offset`, `stored_offset` + `stored_size`).
    UAPI16_SOURCE_FLAG_RANGE = 1 << 1,
    /// The caller reads and checks all of the source, decodes it if it is
    /// encoded, and cuts out [`cut_offset`, `cut_offset` + `data_size`).
    UAPI16_SOURCE_FLAG_CUT = 1 << 2,
}

/// The bits of `uapi16_source_t.mask`, one for each field that the library
/// filled in. A field without a bit is always filled in.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_source_has_t {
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
    /// `stored_size`.
    UAPI16_SOURCE_HAS_STORED_SIZE = 1 << 8,
    /// `stored_sha256`.
    UAPI16_SOURCE_HAS_STORED_SHA256 = 1 << 9,
    /// `decoded_size`.
    UAPI16_SOURCE_HAS_DECODED_SIZE = 1 << 10,
    /// `decoded_sha256`.
    UAPI16_SOURCE_HAS_DECODED_SHA256 = 1 << 11,
    /// `data_size`.
    UAPI16_SOURCE_HAS_DATA_SIZE = 1 << 12,
    /// `data_sha256`.
    UAPI16_SOURCE_HAS_DATA_SHA256 = 1 << 13,
}

/// Why the caller cannot use a source, as `uapi16_source_t.refused` holds
/// it: the first of these reasons that applies. uapi16_refused_name()
/// returns the name of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_refused_t {
    /// The caller can use the source.
    UAPI16_REFUSED_NONE = 0,
    /// `url` is neither an http nor an https URL, and `accept` does not have
    /// UAPI16_ACCEPT_URL_OTHER.
    UAPI16_REFUSED_URL_SCHEME = 1,
    /// `encoding` is identity, which stands for no encoding. The
    /// specification requires consumers to refuse it.
    UAPI16_REFUSED_IDENTITY_ENCODING = 2,
    /// The contents object names no file, and the file object is the root,
    /// whose name stands for the directory of the manifest.
    UAPI16_REFUSED_NO_FILE = 3,
    /// The bit of the content coding is not in `accept`, or the coding has no
    /// bit and `accept` does not have UAPI16_ACCEPT_ENCODING_OTHER.
    UAPI16_REFUSED_ENCODING = 4,
    /// The HTTP header fields include one that the HTTP client sets itself,
    /// such as Host or Range, whatever the case of the name.
    UAPI16_REFUSED_CLIENT_HEADER_FIELD = 5,
    /// No hash covers the data, and `accept` does not have
    /// UAPI16_ACCEPT_UNVERIFIABLE. A literal is never refused this way, since
    /// the manifest itself covers it.
    UAPI16_REFUSED_UNVERIFIABLE = 6,
    /// The plan has UAPI16_SOURCE_FLAG_RANGE and `accept` lacks
    /// UAPI16_ACCEPT_RANGE, or it has UAPI16_SOURCE_FLAG_CUT and `accept` lacks
    /// UAPI16_ACCEPT_CUT. A literal never needs UAPI16_ACCEPT_RANGE.
    UAPI16_REFUSED_PART = 7,
    /// The source is a literal that is too short for the plan:
    /// [`stored_offset`, `stored_offset` + `stored_size`) does not lie inside
    /// it. No flag waives this. A reader refuses a manifest with such a
    /// literal, so only an object that a caller changed has one, such as an
    /// object with a size larger than its literal.
    UAPI16_REFUSED_SHORT_LITERAL = 8,
}

/// The flags that state which sources of a file object a caller can use.
/// The flags of the kinds select the sources that
/// uapi16_file_object_next_source() returns, and the other flags set the
/// `refused` field of each. A caller can refuse more on its own, but it can
/// waive a refusal of the library only with one of these flags:
/// UAPI16_ACCEPT_URL_OTHER, UAPI16_ACCEPT_ENCODING_OTHER,
/// UAPI16_ACCEPT_UNVERIFIABLE, UAPI16_ACCEPT_RANGE or UAPI16_ACCEPT_CUT.
// Only C names them: the library passes a set on as Accept, see the
// assertion below, which rustc 1.85 does not count as a use.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_accept_flag_t {
    /// Sources that are files below the directory of the manifest.
    UAPI16_ACCEPT_FILE = 1 << 0,
    /// Sources at a URL, which the caller fetches.
    UAPI16_ACCEPT_URL = 1 << 1,
    /// Sources that the manifest carries.
    UAPI16_ACCEPT_LITERAL = 1 << 2,
    /// Sources that no hash covers.
    UAPI16_ACCEPT_UNVERIFIABLE = 1 << 3,
    /// The caller can read a range of the stored bytes, such as with pread(2)
    /// or an HTTP range request. Literals never need it.
    UAPI16_ACCEPT_RANGE = 1 << 4,
    /// The caller can read all of a source, check it, decode it, and cut the
    /// data out.
    UAPI16_ACCEPT_CUT = 1 << 5,
    /// URLs of schemes other than http and https. The caller vets them.
    UAPI16_ACCEPT_URL_OTHER = 1 << 6,
    /// Content codings that have no flag here. The caller vets their names.
    UAPI16_ACCEPT_ENCODING_OTHER = 1 << 7,
    /// The content coding gzip, which the caller decodes. Bits 16 and above
    /// are content codings, named as in the IANA registry, which
    /// uapi16_accept_from_encoding() looks up by name.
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

/// The flags of uapi16_gpt_flags_t that a file object also holds as
/// separate fields, as the Discoverable Partitions Specification defines
/// them for its partition types.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_gpt_flag_t {
    /// The "grow file system" flag, see
    /// uapi16_file_object_set_gpt_named_flags().
    UAPI16_GPT_FLAG_GROW_FILE_SYSTEM = 1u64 << 59,
    /// The "read-only" flag, see uapi16_file_object_set_read_only().
    UAPI16_GPT_FLAG_READ_ONLY = 1u64 << 60,
    /// The "no auto" flag, see uapi16_file_object_set_gpt_named_flags().
    UAPI16_GPT_FLAG_NO_AUTO = 1u64 << 63,
}

const _: () = {
    assert!(uapi16_gpt_flag_t::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM as u64 == GptPartition::FLAG_GROW_FILE_SYSTEM);
    assert!(uapi16_gpt_flag_t::UAPI16_GPT_FLAG_READ_ONLY as u64 == GptPartition::FLAG_READ_ONLY);
    assert!(uapi16_gpt_flag_t::UAPI16_GPT_FLAG_NO_AUTO as u64 == GptPartition::FLAG_NO_AUTO);
};

/// uapi16_add_flags_t holds a set of uapi16_add_flag_t flags, combined with
/// bitwise OR.
pub(super) type uapi16_add_flags_t = u64;

/// uapi16_reader_set_verify_flags() takes a set of these flags.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_verify_flag_t {
    /// No flag.
    // Only C names it: a set without a flag is 0 here.
    #[allow(dead_code)]
    UAPI16_VERIFY_NONE = 0,
    /// Each mechanism of the verifier needs a signature object of its own
    /// for which the verifier returned UAPI16_VERDICT_VERIFIED, as for a
    /// manifest that must be signed with both pkcs7 and openpgp.
    UAPI16_VERIFY_EVERY_MECHANISM = 1 << 0,
}

/// uapi16_verify_flags_t holds a set of uapi16_verify_flag_t flags,
/// combined with bitwise OR.
pub(super) type uapi16_verify_flags_t = u64;

/// uapi16_accept_flags_t holds a set of uapi16_accept_flag_t flags, combined
/// with bitwise OR.
pub(super) type uapi16_accept_flags_t = u64;

/// uapi16_gpt_flags_t holds the attribute field of a GPT partition entry.
/// UEFI defines bits 0 to 2, bits 3 to 47 are reserved, and the partition
/// type defines bits 48 to 63. uapi16_gpt_flag_t names the three of these
/// that a file object also holds as separate fields.
pub(super) type uapi16_gpt_flags_t = u64;

/// uapi16_inode_token_t holds the inode token of a file, see
/// uapi16_file_object_set_inode_token().
pub(super) type uapi16_inode_token_t = u64;

/// The value that removes the inode token of a file object, see
/// uapi16_file_object_set_inode_token(). A manifest treats an inode token
/// of 0 as no token.
// cbindgen writes only the constants that are pub.
#[allow(unreachable_pub)]
pub const UAPI16_INODE_TOKEN_NONE: uapi16_inode_token_t = 0;

/// The value that removes a size, see uapi16_file_object_set_size() and
/// uapi16_contents_object_set_encoded_size(). A reader and a writer refuse
/// it as a size.
#[allow(unreachable_pub)]
pub const UAPI16_SIZE_NONE: u64 = u64::MAX;

/// A string as a setter takes it: UTF-8, which a caller is told to pass.
pub(super) fn text_in(text: Text<'_>) -> Result<String, uapi16_error> {
    text.get()?.into_string().map_err(|_| uapi16_error::misuse())
}

/// An extension field as a setter takes it: the name `name`, which has the
/// form of one, and the value of the JSON text `value`, as
/// ExtensionValue::parse() takes it. NULL is none of either.
pub(super) fn extension_in(name: Text<'_>, value: Text<'_>) -> Result<(ExtensionName, ExtensionValue), uapi16_error> {
    let name = extension_name_in(name.get()?)?;
    let value = extension_value_in(value)?;
    Ok((name, value))
}

/// The string `name` as the name of an extension field, if it is one. The
/// error says why it is none, and has the rule of a name it breaks, as
/// ExtensionName::new() gives it, or NameProblem::NotUtf8 for a name that
/// is not UTF-8.
pub(super) fn extension_name_in(name: CString) -> Result<ExtensionName, uapi16_error> {
    let name = name.into_string().map_err(|_| {
        let message = format!("not an extension name: {}", NameProblem::NotUtf8);
        uapi16_error::bad_extension_name(Some(NameProblem::NotUtf8), message)
    })?;
    ExtensionName::new(name).map_err(|e| uapi16_error::bad_extension_name(e.name_problem(), e.to_string()))
}

/// The string `value` as the value of an extension field, which is JSON
/// text as ExtensionValue::parse() takes it, where NULL is none. The error
/// has the rule of a manifest that the text breaks first, and says at which
/// byte, as ExtensionValue::parse() does. A value that is not UTF-8 breaks
/// ManifestProblem::NotUtf8, at its first byte that is not. One that is
/// too large is refused before that, as a reader refuses a record, and
/// where it is, so that it leaves no copy behind.
pub(super) fn extension_value_in(value: Text<'_>) -> Result<ExtensionValue, uapi16_error> {
    let value = value.get_checked(|size| ExtensionValue::check_size(size).map_err(refused_value))?;
    let value = value.into_string().map_err(|e| {
        let message = format!("the value is not UTF-8 at byte {}", e.utf8_error().valid_up_to());
        uapi16_error::bad_extension_value(Some(ManifestProblem::NotUtf8), message)
    })?;
    ExtensionValue::parse(&value).map_err(refused_value)
}

/// What a setter fails with for the value of an extension field that
/// ExtensionValue::parse() refuses: the rule of a manifest it breaks, and
/// what it says.
fn refused_value(e: ExtensionValueError) -> uapi16_error {
    uapi16_error::bad_extension_value(e.manifest_problem(), e.to_string())
}

/// A size as a setter takes it, where UAPI16_SIZE_NONE is none.
pub(super) fn size_in(size: u64) -> Option<u64> {
    (size != UAPI16_SIZE_NONE).then_some(size)
}

/// The value that removes a user or group ID, see
/// uapi16_file_object_set_uid() and uapi16_file_object_set_gid(). A
/// manifest cannot hold this ID.
#[allow(unreachable_pub)]
pub const UAPI16_ID_NONE: u32 = u32::MAX;

/// The value that removes a mode, see uapi16_file_object_set_mode().
#[allow(unreachable_pub)]
pub const UAPI16_MODE_NONE: u32 = u32::MAX;

/// The value that removes a time, see uapi16_file_object_set_mtime_nsec()
/// and uapi16_file_object_set_valid_until_usec(). A reader and a writer
/// refuse it as a time.
#[allow(unreachable_pub)]
pub const UAPI16_TIME_NONE: u64 = u64::MAX;

/// The value that removes the major or minor number of a device node, see
/// uapi16_file_object_set_major() and uapi16_file_object_set_minor(). A
/// reader and a writer refuse it as either.
#[allow(unreachable_pub)]
pub const UAPI16_DEVICE_NONE: u64 = u64::MAX;

/// The maximum number of contents objects that a writer accepts for a file
/// object, see uapi16_file_object_add_contents_object().
// It is for C, and Rust has MAX_CONTENTS, which the assertion below holds it
// to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_CONTENTS_MAX: usize = 256;

const _: () = assert!(UAPI16_CONTENTS_MAX == crate::MAX_CONTENTS);

/// The default maximum number of signature objects that a reader reads and
/// a writer writes, see uapi16_reader_set_max_signatures(),
/// uapi16_writer_set_max_signatures() and
/// uapi16_manifest_writer_set_max_signatures().
// It is for C, and Rust has DEFAULT_MAX_SIGNATURES, which the assertion
// below holds it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_SIGNATURES_MAX_DEFAULT: u64 = 16;

const _: () = assert!(UAPI16_SIGNATURES_MAX_DEFAULT == crate::DEFAULT_MAX_SIGNATURES);

/// The maximum size of a record that a reader reads and a writer writes,
/// 4 MiB, counted from its record separator up to the next one. No piece of
/// the signed part that a callback receives is larger, see
/// uapi16_reader_set_signed_part_fn().
// It is for C, and Rust has MAX_RECORD_SIZE, which the assertion below holds
// it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_RECORD_SIZE_MAX: usize = 4 * 1024 * 1024;

const _: () = assert!(UAPI16_RECORD_SIZE_MAX == crate::MAX_RECORD_SIZE);

/// The byte that every record starts with, 0x1E, the ASCII record
/// separator.
// It is for C, and Rust has RECORD_SEPARATOR, which the assertion below
// holds it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_RECORD_SEPARATOR: u8 = 0x1E;

const _: () = assert!(UAPI16_RECORD_SEPARATOR == crate::RECORD_SEPARATOR);

/// The maximum length of the name of a file object in bytes, without the
/// terminating null byte.
// It is for C, and Rust has Name::MAX_LEN, which the assertion below holds
// it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_NAME_MAX: usize = 4095;

const _: () = assert!(UAPI16_NAME_MAX == Name::MAX_LEN);

/// A uapi16_signed_part_fn_t receives a piece of the signed part of a
/// manifest: the `size` bytes at `data`, which are valid only during the
/// call. `userdata` is the pointer that was passed with the callback.
/// uapi16_reader_set_signed_part_fn() describes the pieces that a reader
/// passes, and uapi16_writer_set_signed_part_fn() and
/// uapi16_manifest_writer_set_signed_part_fn() those of a writer.
///
/// Return value: The callback returns 0, or another nonnegative number, on
/// success, or a negative errno value on failure. A failure ends the reader
/// or the writer, and the function that ran the callback fails with that
/// errno and the kind UAPI16_ERROR_CALLBACK.
///
/// Errors: If the callback fails, the function that ran it fails with the
/// errno that the callback returned, except in these cases:
///
/// - EIO (UAPI16_ERROR_CALLBACK): The callback returned -EAGAIN,
///   -EWOULDBLOCK or -EINTR, or a number below -4095. The message of the
///   error states what the callback returned.
pub(super) type uapi16_signed_part_fn_t =
    Option<unsafe extern "C-unwind" fn(data: *const c_void, size: usize, userdata: *mut c_void) -> c_int>;

/// A uapi16_verify_fn_t checks the signature object `signature` against
/// the signed part of the manifest, which the verifier has received in
/// full, and stores its verdict in `*ret_verdict`. `*ret_verdict` holds
/// UAPI16_VERDICT_BAD when the call starts. `userdata` is the pointer that
/// was passed with the verifier.
///
/// `signature` is valid only during the call. The callback may read it with
/// the getters of uapi16_signature_object(3), but must not change or free
/// it. Its strings are as in the manifest and can contain control
/// characters, so a callback that prints one must escape it. No signature
/// covers its mechanism, its key and its extension fields: they can help to
/// find the key to check the signature with, but the callback must not let
/// them change what a verified manifest means. A callback for "openpgp"
/// must only accept a signature of a binary document, signature type 0x00,
/// as the specification requires, and store UAPI16_VERDICT_BAD for one of
/// any other type.
///
/// Return value: The callback returns 0, or another nonnegative number, on
/// success, or a negative errno value on failure. A failure ends the reader
/// or the writer, and the function that ran the callback fails with that
/// errno and the kind UAPI16_ERROR_CALLBACK.
///
/// Errors:
///
/// - EIO (UAPI16_ERROR_CALLBACK): The callback returned -EAGAIN,
///   -EWOULDBLOCK or -EINTR, or a number below -4095. The message of the
///   error states what the callback returned.
/// - EOPNOTSUPP (UAPI16_ERROR_CALLBACK): The callback stored a verdict that
///   this version of the library does not define.
pub(super) type uapi16_verify_fn_t = Option<
    unsafe extern "C-unwind" fn(
        signature: *const uapi16_signature_object,
        userdata: *mut c_void,
        ret_verdict: *mut VerdictNumber,
    ) -> c_int,
>;

/// Summary: callbacks of a signature verifier
///
/// A uapi16_verifier_ops_t holds the callbacks of a verifier, which
/// uapi16_reader_set_verifier(), uapi16_writer_set_verifier() and
/// uapi16_manifest_writer_set_verifier() set. `signed_part` receives the
/// signed part of the manifest, and `verify` checks each signature object
/// against it and returns its verdict. The library does not create or
/// verify signatures itself. The verifier does, with keys that the caller
/// trusts.
///
/// The callbacks receive the `userdata` that was passed to the function
/// that set the verifier, which the struct does not hold. That function
/// copies the struct, so one static uapi16_verifier_ops_t can serve every
/// reader and writer.
///
/// A later version of the library can add callbacks at the end of the
/// struct. A NULL callback is not called. The functions that take the
/// struct also take its size, and the caller passes sizeof() of its struct.
/// A function that takes a smaller struct from an earlier uapi16.h treats
/// the missing callbacks as NULL, and fails with E2BIG for a larger struct
/// from a later uapi16.h that sets a callback this version does not know.
///
/// Notes: A callback runs inside a function of the library, on the calling
/// thread. It may use the library on other objects, such as
/// uapi16_sha256_context_update() on a hash that it computes. It must not
/// use the reader or the writer that runs it, including its free function,
/// or anything that object owns, such as the root of a reader, or anything
/// that the running function was given or stores into, such as
/// `*ret_object`, except the signature object that `verify` is given. A
/// callback must return normally, not through longjmp(3). A C++ exception
/// that leaves a callback aborts the process.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct uapi16_verifier_ops_t {
    /// Receives the signed part of the manifest piece by piece, see
    /// uapi16_signed_part_fn_t. A reader needs it. A writer calls it only if
    /// the verifier was set before the writer wrote the signed part.
    pub(super) signed_part: uapi16_signed_part_fn_t,
    /// Checks a signature object and stores its verdict, see
    /// uapi16_verify_fn_t. A reader and a writer need it.
    pub(super) verify: uapi16_verify_fn_t,
}

// How many bytes a UUID has, and how many uint64_t that is. cbindgen writes
// only the constants that are pub, and it takes a number or one name as
// the length of an array, so the second one is a constant of its own.
/// The size of a UUID in bytes, the length of the array `bytes` of
/// uapi16_uuid_t.
#[allow(unreachable_pub)]
pub const UAPI16_UUID_SIZE: usize = 16;
/// The number of 64-bit words of a UUID, the length of the array `qwords`
/// of uapi16_uuid_t.
#[allow(unreachable_pub)]
pub const UAPI16_UUID_QWORDS: usize = 2;

const _: () = assert!(UAPI16_UUID_QWORDS * size_of::<u64>() == UAPI16_UUID_SIZE);

/// uapi16_uuid_t holds a UUID, such as a file system UUID or a partition
/// UUID. The bytes are in the order of the UUID's string form.
#[repr(C)]
pub(super) union uapi16_uuid_t {
    pub(super) bytes: [u8; UAPI16_UUID_SIZE],
    qwords: [u64; UAPI16_UUID_QWORDS],
}

// The same for a SHA-256 hash.
/// The size of a SHA-256 hash in bytes, the length of the array `bytes` of
/// uapi16_sha256_digest_t.
#[allow(unreachable_pub)]
pub const UAPI16_SHA256_SIZE: usize = 32;
/// The number of 64-bit words of a SHA-256 hash, the length of the array
/// `qwords` of uapi16_sha256_digest_t.
#[allow(unreachable_pub)]
pub const UAPI16_SHA256_QWORDS: usize = 4;

const _: () = assert!(UAPI16_SHA256_QWORDS * size_of::<u64>() == UAPI16_SHA256_SIZE);

/// uapi16_sha256_digest_t holds a SHA-256 hash.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) union uapi16_sha256_digest_t {
    pub(super) bytes: [u8; UAPI16_SHA256_SIZE],
    qwords: [u64; UAPI16_SHA256_QWORDS],
}

/// uapi16_flags_t holds flags or attributes as bits: those that an object
/// states, and those of them that are set. Bits of `set` that are not in
/// `stated` are ignored.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct uapi16_flags_t {
    /// The bits that the object states.
    pub(super) stated: u64,
    /// Those of them that are set.
    pub(super) set: u64,
}

/// uapi16_xattr_t holds an extended attribute of the user namespace, as
/// uapi16_file_object_user_xattr() returns it and
/// uapi16_file_object_set_user_xattrs() takes it. The name and the value
/// that a file object returns belong to it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct uapi16_xattr_t {
    /// The name, without the "user." prefix.
    pub(super) name: *const c_char,
    /// The value, which is not null-terminated.
    pub(super) value: *const c_void,
    /// The size of the value in bytes.
    pub(super) size: usize,
}

/// uapi16_http_header_t holds a header field of the HTTP requests for the
/// data at the URL of a contents object, as
/// uapi16_contents_object_http_header() returns it and
/// uapi16_contents_object_set_http_headers() takes it. The strings that a
/// contents object returns belong to it.
///
/// Notes: A header value can carry a credential, so a contents object
/// overwrites its copies of the values with zeros before it frees them. The
/// library does not overwrite other copies: the caller's, those in the
/// buffers of a reader and of its JSON parser, the output of a writer, and
/// the records that a manifest writer sorts.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct uapi16_http_header_t {
    /// The name of the field.
    pub(super) name: *const c_char,
    /// The value of the field.
    pub(super) value: *const c_char,
}

/// uapi16_extension_t holds an extension field of an object, as
/// uapi16_file_object_extension() returns it and
/// uapi16_file_object_set_extensions() takes it: a name of the form
/// x<Vendor>Foobar, such as "xAmutableQuarry", and its value, one JSON value
/// as text. The strings that an object returns belong to it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct uapi16_extension_t {
    /// The name.
    pub(super) name: *const c_char,
    /// The value, as null-terminated JSON text.
    pub(super) value: *const c_char,
}

/// uapi16_source_t describes one place where the data of a file object is
/// stored, as uapi16_file_object_next_source() returns it: a contents
/// object, or, for a regular file without any, the file of its own name. It
/// describes where the data is, how it is stored, and how to get it. The
/// caller reads [`stored_offset`, `stored_offset` + `stored_size`) of the
/// stored bytes and checks it against `stored_sha256`. If the source has an
/// encoding, the caller decodes what it read, and checks all of it against
/// `decoded_size` and `decoded_sha256`. Then it takes
/// [`cut_offset`, `cut_offset` + `data_size`) of the result, and checks
/// that against `data_sha256`. A size whose bit is not in `mask` extends to
/// the end, and a hash whose bit is not in `mask` is not checked.
///
/// The plan depends on the source:
///
/// - An encoded source: the caller reads all of it, checks it against its
///   `encoded_sha256`, decodes it, cuts the data out, and checks the data
///   against the hash of the object.
/// - An unencoded source that has a hash of the object, or is a literal:
///   the caller reads the data, checks it against the hash of all of the
///   source if the data is all of it, and against the hash of the object
///   otherwise, and cuts nothing. `data_sha256` is the hash of the object,
///   unless `stored_sha256` is already that hash.
/// - An unencoded source without a hash of the object, but with a hash of
///   all of it: the caller reads all of it, checks it against its
///   `original_sha256`, and cuts the data out. The plan has no
///   `data_sha256`.
/// - An unencoded source without any hash: the caller reads the data, and
///   checks nothing.
///
/// For an encoded source, `decoded_size` is its `original_size`, and
/// `decoded_sha256` its `original_sha256`, unless that is the same hash as
/// `stored_sha256` or `data_sha256`. The data starts at `offset` in the
/// decoded source, which is `stored_offset` + `cut_offset`, and is
/// `data_size` long.
///
/// UAPI16_SOURCE_FLAG_RANGE is set when the data is only a part of the
/// stored bytes, so the caller reads only
/// [`stored_offset`, `stored_offset` + `stored_size`).
/// UAPI16_SOURCE_FLAG_CUT is set when the caller must read and check all of
/// the source, and then cut the data out of what it read and, for an encoded
/// source, decoded. A source with one of these flags is refused with
/// UAPI16_REFUSED_PART unless `accept` has UAPI16_ACCEPT_RANGE or
/// UAPI16_ACCEPT_CUT, respectively. A literal never needs
/// UAPI16_ACCEPT_RANGE.
///
/// The reader checks a literal as far as it can without decoding it: the stored
/// bytes against `encoded_size` and `encoded_sha256`, the stored bytes of a
/// literal without an encoding also against `original_size` and
/// `original_sha256`, and the data in it, starting at the offset and for the
/// size of the object, against the hash of the object. So a caller does not
/// hash a literal without an encoding again. A caller that decodes a literal
/// checks the result against `decoded_size`, `decoded_sha256` and `data_sha256`
/// itself, as for every source with an encoding.
///
/// Every plan follows these rules, so a caller need not check them:
///
/// - A plan with UAPI16_SOURCE_FLAG_RANGE has neither an encoding nor
///   UAPI16_SOURCE_FLAG_CUT.
/// - A plan with UAPI16_SOURCE_FLAG_CUT has a `stored_offset` of 0, and a
///   plan without it a `cut_offset` of 0. So at most one of the two is not 0,
///   and with neither flag both are 0: the data starts at the start of the
///   source, as it does for the implied one.
/// - Only a source with an encoding has `decoded_size` and `decoded_sha256`.
/// - A literal without an encoding has `stored_size` and `data_size`, and a
///   `cut_offset` of 0: its data is [`stored_offset`, `stored_offset` +
///   `stored_size`) of the literal. An encoded literal has a `stored_offset`
///   of 0 and `stored_size`. The bytes to read lie inside the literal, or the
///   source is refused with UAPI16_REFUSED_SHORT_LITERAL, whatever the caller
///   accepts.
///
/// The strings, the literal and the header fields belong to the object.
/// They stay valid until its contents objects or its name are set again, a
/// reader fills it again, or it is freed. The hashes are copied into the
/// struct. The object overwrites its copy of the value of a header field
/// with zeros when it frees it, since the value can carry a credential, see
/// uapi16_http_header_t.
///
/// A later version of the library can add fields at the end of the struct,
/// each with a new UAPI16_SOURCE_HAS_* bit. The caller passes the size of
/// its struct to the function that fills it, and tests the bit of a field,
/// never its value.
///
/// Notes: A caller should open a file source only below the directory of
/// the manifest: with openat2(2) and RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS
/// and RESOLVE_NO_MAGICLINKS, and with O_RDONLY, O_NONBLOCK, O_NOCTTY and
/// O_CLOEXEC, so that a FIFO there cannot block the open. Otherwise, a
/// privileged copy could follow a symbolic link that someone planted in the
/// directory, and read a file that they cannot read. The caller then uses
/// fstat(2) to check that the source is a regular file of a size that
/// fits: for an unencoded source, at least `offset` + `data_size` long, and
/// `original_size` long if `mask` has its bit, and for an encoded one,
/// `encoded_size` long if `mask` has its bit.
#[repr(C)]
pub(super) struct uapi16_source_t {
    /// The UAPI16_SOURCE_HAS_* bits of the fields that the library filled in.
    pub(super) mask: u64,
    /// The index of its contents object, counting from 0, and 0 for the implied
    /// source.
    pub(super) index: usize,
    /// A uapi16_source_kind_t.
    pub(super) kind: SourceKindNumber,
    /// UAPI16_SOURCE_FLAG_IMPLIED, UAPI16_SOURCE_FLAG_RANGE and
    /// UAPI16_SOURCE_FLAG_CUT.
    pub(super) flags: u64,
    /// Why the caller cannot use the source, or UAPI16_REFUSED_NONE.
    pub(super) refused: RefusedNumber,
    /// With UAPI16_SOURCE_HAS_FILE: the path of the file of a source of
    /// UAPI16_SOURCE_KIND_FILE, relative to the directory of the manifest. It
    /// is UTF-8 without a null byte or another control character, at most
    /// UAPI16_NAME_MAX bytes long, and none of its components is empty, "." or
    /// "..".
    pub(super) file: *const c_char,
    /// With UAPI16_SOURCE_HAS_URL: the URL of a source of
    /// UAPI16_SOURCE_KIND_URL, an absolute URI of any scheme.
    pub(super) url: *const c_char,
    /// With UAPI16_SOURCE_HAS_URL: the number of header fields of the HTTP
    /// requests for the data, see uapi16_file_object_source_http_header().
    pub(super) n_http_headers: usize,
    /// With UAPI16_SOURCE_HAS_LITERAL: the stored bytes of a source of
    /// UAPI16_SOURCE_KIND_LITERAL.
    pub(super) literal: *const c_void,
    /// With UAPI16_SOURCE_HAS_LITERAL: the number of those bytes.
    pub(super) literal_size: usize,
    /// With UAPI16_SOURCE_HAS_ENCODING: the HTTP content coding in which the
    /// data is stored.
    pub(super) encoding: *const c_char,
    /// With UAPI16_SOURCE_HAS_ENCODED_SIZE: the size of all of the stored
    /// source.
    pub(super) encoded_size: u64,
    /// With UAPI16_SOURCE_HAS_ENCODED_SHA256: the hash of all of the stored
    /// source.
    pub(super) encoded_sha256: uapi16_sha256_digest_t,
    /// With UAPI16_SOURCE_HAS_ORIGINAL_SIZE: the size of all of the decoded
    /// data, of which the data of the file object can be a part.
    pub(super) original_size: u64,
    /// With UAPI16_SOURCE_HAS_ORIGINAL_SHA256: the hash of all of the decoded
    /// data.
    pub(super) original_sha256: uapi16_sha256_digest_t,
    /// The offset of the data in the decoded source, and so in the file of
    /// an unencoded source.
    pub(super) offset: u64,
    /// The offset of the bytes to read in the stored bytes.
    pub(super) stored_offset: u64,
    /// With UAPI16_SOURCE_HAS_STORED_SIZE: the number of bytes to read. Without
    /// it, the bytes to read extend to the end.
    pub(super) stored_size: u64,
    /// With UAPI16_SOURCE_HAS_STORED_SHA256: the hash of exactly the bytes to
    /// read.
    pub(super) stored_sha256: uapi16_sha256_digest_t,
    /// With UAPI16_SOURCE_HAS_DECODED_SIZE: the size of all of the decoded
    /// bytes, of an encoded source only.
    pub(super) decoded_size: u64,
    /// With UAPI16_SOURCE_HAS_DECODED_SHA256: the hash of all of the decoded
    /// bytes, of an encoded source only.
    pub(super) decoded_sha256: uapi16_sha256_digest_t,
    /// The offset of the data in what was read and decoded.
    pub(super) cut_offset: u64,
    /// With UAPI16_SOURCE_HAS_DATA_SIZE: the length of the data. Without it,
    /// the data extends to the end.
    pub(super) data_size: u64,
    /// With UAPI16_SOURCE_HAS_DATA_SHA256: the hash of the data.
    pub(super) data_sha256: uapi16_sha256_digest_t,
}

// A struct that a call fills with the size its caller passes along,
// uapi16_source_t, ends at its last field on every ABI, with no padding
// after it. So the bytes past the struct of the library are those past its
// last field. Where each field is never changes: these are the numbers of
// x86-64 and of i386, which CI builds for, and tests/layout.h holds C to
// them.
const _: () = assert!(size_of::<uapi16_source_t>() == SourceOut::SIZE_VER0);
const _: () = assert!(size_of::<uapi16_verifier_ops_t>() == CallerOps::SIZE_VER0);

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
    layout!(uapi16_verifier_ops_t, at(16, 8), signed_part: 0, verify: at(8, 4));
};

// This is for C, and Rust has it in GptPartition, which the assertion
// below holds it to. rustc 1.85 doesn't count that as a use.
/// The maximum length of a partition label, in UTF-16 code units.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_GPT_LABEL_MAX: usize = 36;

const _: () = assert!(UAPI16_GPT_LABEL_MAX == GptPartition::MAX_LABEL_LEN);

/// Whether a file may be used: the validity field of a file object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_validity_t {
    /// The file is not revoked. A reader also reads a value that this
    /// version of the library does not know as UAPI16_VALIDITY_GOOD.
    UAPI16_VALIDITY_GOOD = 0,
    /// The file is revoked and must no longer be used.
    UAPI16_VALIDITY_REVOKED = 1,
}

impl From<Validity> for uapi16_validity_t {
    /// What C has for the state `validity`. The match has every state, so
    /// one that is added does not build until it is here.
    fn from(validity: Validity) -> uapi16_validity_t {
        match validity {
            Validity::Good => uapi16_validity_t::UAPI16_VALIDITY_GOOD,
            Validity::Revoked => uapi16_validity_t::UAPI16_VALIDITY_REVOKED,
        }
    }
}

impl uapi16_validity_t {
    /// Every state, as C has it and as Rust has it.
    pub(super) const ALL: [(uapi16_validity_t, Validity); 2] = [
        (uapi16_validity_t::UAPI16_VALIDITY_GOOD, Validity::Good),
        (uapi16_validity_t::UAPI16_VALIDITY_REVOKED, Validity::Revoked),
    ];

    /// The state a caller in C passes as `validity`, a number of
    /// uapi16_validity_t. One that this library doesn't have can be a state
    /// of a later one.
    pub(super) fn rust_of(validity: ValidityNumber) -> Result<Validity, uapi16_error> {
        let mut all = uapi16_validity_t::ALL.into_iter();
        let found = all.find(|(c, _)| *c as ValidityNumber == validity);
        found.map(|(_, rust)| rust).ok_or_else(uapi16_error::unknown)
    }
}

/// A number of uapi16_order_t as a caller passes it: any number, since
/// nothing holds C to those of the enum. uapi16.h has it as
/// uapi16_order_t, see cbindgen.toml.
/// cbindgen:no-export
pub(super) type OrderNumber = u64;
/// A number of uapi16_complete_t as a caller passes it and gets it.
/// uapi16.h has it as uapi16_complete_t.
/// cbindgen:no-export
pub(super) type CompleteNumber = u64;
/// A number of uapi16_verdict_t as a verifier of a caller stores it: any
/// number. uapi16.h has it as uapi16_verdict_t.
/// cbindgen:no-export
pub(super) type VerdictNumber = u64;
/// A number of uapi16_error_kind_t as a caller gets it, or 0 for none.
/// uapi16.h has it as uapi16_error_kind_t.
/// cbindgen:no-export
pub(super) type ErrorKindNumber = u64;
/// A number of uapi16_feature_t as a caller passes it and gets it, or 0 for
/// none: any number of 32 bits, since nothing holds C to those of the enum.
/// uapi16.h has it as uapi16_feature_t, the one enum that is a plain enum
/// of C and not 64 bits wide.
/// cbindgen:no-export
pub(super) type FeatureNumber = u32;
/// A number of uapi16_name_problem_t as a caller gets it, or 0 for none.
/// uapi16.h has it as uapi16_name_problem_t.
/// cbindgen:no-export
pub(super) type NameProblemNumber = u64;
/// A number of uapi16_manifest_problem_t as a caller gets it and passes
/// it, or 0 for none: any number, since nothing holds C to those of the
/// enum. uapi16.h has it as uapi16_manifest_problem_t.
/// cbindgen:no-export
pub(super) type ManifestProblemNumber = u64;
/// A number of uapi16_read_only_t as a caller passes it and gets it.
/// uapi16.h has it as uapi16_read_only_t.
/// cbindgen:no-export
pub(super) type ReadOnlyNumber = u64;
/// A number of uapi16_source_kind_t as the library stores it. uapi16.h has
/// it as uapi16_source_kind_t.
/// cbindgen:no-export
pub(super) type SourceKindNumber = u64;
/// A number of uapi16_refused_t as a caller gets it and passes it.
/// uapi16.h has it as uapi16_refused_t.
/// cbindgen:no-export
pub(super) type RefusedNumber = u64;
/// A number of uapi16_validity_t as a caller passes it and gets it.
/// uapi16.h has it as uapi16_validity_t.
/// cbindgen:no-export
pub(super) type ValidityNumber = u64;

impl From<Option<bool>> for uapi16_read_only_t {
    /// What C has for what a file object says of `readOnly`. The match
    /// has every answer.
    fn from(read_only: Option<bool>) -> uapi16_read_only_t {
        match read_only {
            None => uapi16_read_only_t::UAPI16_READ_ONLY_UNSTATED,
            Some(false) => uapi16_read_only_t::UAPI16_READ_ONLY_NO,
            Some(true) => uapi16_read_only_t::UAPI16_READ_ONLY_YES,
        }
    }
}

impl uapi16_read_only_t {
    /// Every answer, as C has it and as Rust has it.
    pub(super) const ALL: [(uapi16_read_only_t, Option<bool>); 3] = [
        (uapi16_read_only_t::UAPI16_READ_ONLY_UNSTATED, None),
        (uapi16_read_only_t::UAPI16_READ_ONLY_NO, Some(false)),
        (uapi16_read_only_t::UAPI16_READ_ONLY_YES, Some(true)),
    ];

    /// What a file object says of `readOnly` for the number `read_only` of
    /// a caller. A number that is none of the enum fails.
    pub(super) fn rust_of(read_only: ReadOnlyNumber) -> Result<Option<bool>, uapi16_error> {
        let mut all = uapi16_read_only_t::ALL.into_iter();
        let found = all.find(|(c, _)| *c as ReadOnlyNumber == read_only);
        found.map(|(_, rust)| rust).ok_or_else(uapi16_error::misuse)
    }
}

impl From<Option<Refused>> for uapi16_refused_t {
    /// What C has for the refusal `refused`, or for none. The match has
    /// every refusal, so one that is added does not build until it is
    /// here.
    fn from(refused: Option<Refused>) -> uapi16_refused_t {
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
}

impl uapi16_refused_t {
    /// Every refusal, as C has it, with its name, which is the one Rust
    /// has for it, and "none" for no refusal.
    pub(super) const ALL: [(uapi16_refused_t, &'static CStr); 9] = [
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

    /// The name of the refusal with the number `refused`, and "unknown"
    /// for a number that is none.
    pub(super) fn name_of(refused: RefusedNumber) -> &'static CStr {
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

impl From<Ordering> for uapi16_name_order_t {
    /// What C has for the ordering `ordering` of two names.
    fn from(ordering: Ordering) -> uapi16_name_order_t {
        match ordering {
            Ordering::Less => uapi16_name_order_t::UAPI16_NAME_BEFORE,
            Ordering::Equal => uapi16_name_order_t::UAPI16_NAME_SAME,
            Ordering::Greater => uapi16_name_order_t::UAPI16_NAME_AFTER,
        }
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
    pub(super) fn c_name(self) -> Option<&'static CStr> {
        FIELD_NAMES.get(self as usize, self.as_str())
    }
}

impl ManifestProblem {
    /// The name of the rule, which never changes, as C takes it.
    pub(super) fn c_name(self) -> Option<&'static CStr> {
        PROBLEM_NAMES.get(self as usize, self.as_str())
    }
}

impl From<ManifestProblem> for uapi16_manifest_problem_t {
    /// The number C has for the rule `problem`. The match has every rule,
    /// so one that is added does not build until it is here.
    fn from(problem: ManifestProblem) -> uapi16_manifest_problem_t {
        use uapi16_manifest_problem_t::*;
        match problem {
            ManifestProblem::NotJson => UAPI16_MANIFEST_PROBLEM_NOT_JSON,
            ManifestProblem::DuplicateKey => UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY,
            ManifestProblem::InvalidString => UAPI16_MANIFEST_PROBLEM_INVALID_STRING,
            ManifestProblem::NotObject => UAPI16_MANIFEST_PROBLEM_NOT_OBJECT,
            ManifestProblem::NotUtf8 => UAPI16_MANIFEST_PROBLEM_NOT_UTF8,
            ManifestProblem::NulByte => UAPI16_MANIFEST_PROBLEM_NUL_BYTE,
            ManifestProblem::NoRecordSeparator => UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR,
            ManifestProblem::RecordTooLarge => UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE,
            ManifestProblem::NoObjects => UAPI16_MANIFEST_PROBLEM_NO_OBJECTS,
            ManifestProblem::NoTrailer => UAPI16_MANIFEST_PROBLEM_NO_TRAILER,
            ManifestProblem::DataAfterTrailer => UAPI16_MANIFEST_PROBLEM_DATA_AFTER_TRAILER,
            ManifestProblem::FileAfterSignature => UAPI16_MANIFEST_PROBLEM_FILE_AFTER_SIGNATURE,
            ManifestProblem::InvalidMediaType => UAPI16_MANIFEST_PROBLEM_INVALID_MEDIA_TYPE,
            ManifestProblem::RootHasName => UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME,
            ManifestProblem::RootNotDirectory => UAPI16_MANIFEST_PROBLEM_ROOT_NOT_DIRECTORY,
            ManifestProblem::NoName => UAPI16_MANIFEST_PROBLEM_NO_NAME,
            ManifestProblem::InvalidName => UAPI16_MANIFEST_PROBLEM_INVALID_NAME,
            ManifestProblem::DuplicateName => UAPI16_MANIFEST_PROBLEM_DUPLICATE_NAME,
            ManifestProblem::Misplaced => UAPI16_MANIFEST_PROBLEM_MISPLACED,
            ManifestProblem::OutOfOrder => UAPI16_MANIFEST_PROBLEM_OUT_OF_ORDER,
            ManifestProblem::UnlistedFeature => UAPI16_MANIFEST_PROBLEM_UNLISTED_FEATURE,
            ManifestProblem::NoTarget => UAPI16_MANIFEST_PROBLEM_NO_TARGET,
            ManifestProblem::UnknownType => UAPI16_MANIFEST_PROBLEM_UNKNOWN_TYPE,
            ManifestProblem::WrongFieldType => UAPI16_MANIFEST_PROBLEM_WRONG_FIELD_TYPE,
            ManifestProblem::FieldOutOfRange => UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE,
            ManifestProblem::FieldNotPermitted => UAPI16_MANIFEST_PROBLEM_FIELD_NOT_PERMITTED,
            ManifestProblem::Contradiction => UAPI16_MANIFEST_PROBLEM_CONTRADICTION,
            ManifestProblem::InvalidContents => UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS,
            ManifestProblem::InvalidSignature => UAPI16_MANIFEST_PROBLEM_INVALID_SIGNATURE,
            ManifestProblem::InvalidExtendedAttributes => UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES,
            ManifestProblem::FieldCase => UAPI16_MANIFEST_PROBLEM_FIELD_CASE,
            ManifestProblem::KeyNotPrintable => UAPI16_MANIFEST_PROBLEM_KEY_NOT_PRINTABLE,
            ManifestProblem::EmptyRecord => UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD,
            ManifestProblem::DirectoryNotPermitted => UAPI16_MANIFEST_PROBLEM_DIRECTORY_NOT_PERMITTED,
        }
    }
}

impl uapi16_manifest_problem_t {
    /// The rule a caller in C passes as `problem`, a number of
    /// uapi16_manifest_problem_t. None for a number that is no rule of
    /// this library, 0 among them.
    fn rust_of(problem: ManifestProblemNumber) -> Option<ManifestProblem> {
        let mut all = ManifestProblem::ALL.iter().copied();
        all.find(|&rust| uapi16_manifest_problem_t::from(rust) as ManifestProblemNumber == problem)
    }
}

impl uapi16_feature_t {
    /// Every single feature as C has it, in the order of their numbers. It
    /// has as many entries as Rust has features, so one that is missing
    /// does not build.
    pub(super) const ALL: [uapi16_feature_t; Features::count()] = [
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
    pub(super) const fn rust(self) -> Option<Features> {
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
    pub(super) fn from_features(feature: Features) -> Option<uapi16_feature_t> {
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
    pub(super) fn name_of(feature: FeatureNumber) -> Option<&'static CStr> {
        let place = uapi16_feature_t::place_of(feature)?;
        let name = uapi16_feature_t::ALL[place].rust()?.names().next()?;
        FEATURE_NAMES.get(place, name)
    }

    /// The feature Rust has for the number `feature`. None for
    /// UAPI16_FEATURE_NONE and for a number that is no feature of this
    /// library.
    pub(super) fn rust_of(feature: FeatureNumber) -> Option<Features> {
        uapi16_feature_t::place_of(feature).and_then(|place| uapi16_feature_t::ALL[place].rust())
    }

    /// Whether the number `feature` is no feature of any library:
    /// UAPI16_FEATURE_NONE, or a number above INT_MAX, which no enumerator
    /// of the plain enum of C has. A later library numbers its features on
    /// from the last one, so any other number can be one of its features.
    pub(super) fn is_none(feature: FeatureNumber) -> bool {
        feature == uapi16_feature_t::UAPI16_FEATURE_NONE as FeatureNumber || feature > c_int::MAX.unsigned_abs()
    }

    /// The feature that a call that turns it on is given as the number
    /// `feature`. A number that is no feature at all fails as an argument
    /// that the call can't take, and one that this library doesn't have as
    /// a feature of a later library.
    pub(super) fn added(feature: FeatureNumber) -> Result<Features, uapi16_error> {
        if uapi16_feature_t::is_none(feature) {
            return Err(uapi16_error::misuse());
        }
        uapi16_feature_t::rust_of(feature).ok_or_else(uapi16_error::unknown)
    }

    /// The feature that a call that turns it off is given as the number
    /// `feature`, or None for one that this library doesn't have, which is
    /// off anyway. A number that is no feature at all fails as an argument
    /// that the call can't take.
    pub(super) fn removed(feature: FeatureNumber) -> Result<Option<Features>, uapi16_error> {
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
    pub(super) fn from_problem(problem: NameProblem) -> Option<uapi16_name_problem_t> {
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

impl From<Option<Order>> for uapi16_order_t {
    /// The number C has for the order `order`, or for none. The match has
    /// every order, so one that is added does not build until it is here.
    fn from(order: Option<Order>) -> uapi16_order_t {
        match order {
            None => uapi16_order_t::UAPI16_ORDER_NONE,
            Some(Order::Codepoint) => uapi16_order_t::UAPI16_ORDER_CODEPOINT,
        }
    }
}

impl uapi16_order_t {
    /// Every order, as C has it and as Rust has it. UAPI16_ORDER_NONE is no
    /// order.
    pub(super) const ALL: [(uapi16_order_t, Option<Order>); 2] = [
        (uapi16_order_t::UAPI16_ORDER_NONE, None),
        (uapi16_order_t::UAPI16_ORDER_CODEPOINT, Some(Order::Codepoint)),
    ];

    /// The order a caller in C passes as `order`: a number of
    /// uapi16_order_t, of which UAPI16_ORDER_NONE is no order. Any other
    /// number fails, as an order of a later library.
    pub(super) fn rust_of(order: OrderNumber) -> Result<Option<Order>, uapi16_error> {
        let mut all = uapi16_order_t::ALL.into_iter();
        all.find(|(c, _)| *c as OrderNumber == order)
            .map(|(_, rust)| rust)
            .ok_or_else(uapi16_error::unknown)
    }
}

impl From<Complete> for uapi16_complete_t {
    /// The number C has for what `complete` declares. The match has every
    /// value, so one that is added does not build until it is here.
    fn from(complete: Complete) -> uapi16_complete_t {
        match complete {
            Complete::Yes => uapi16_complete_t::UAPI16_COMPLETE_YES,
            Complete::NoDir => uapi16_complete_t::UAPI16_COMPLETE_NO_DIR,
            Complete::No => uapi16_complete_t::UAPI16_COMPLETE_NO,
        }
    }
}

impl uapi16_complete_t {
    /// Every value, as C has it and as Rust has it.
    pub(super) const ALL: [(uapi16_complete_t, Complete); 3] = [
        (uapi16_complete_t::UAPI16_COMPLETE_YES, Complete::Yes),
        (uapi16_complete_t::UAPI16_COMPLETE_NO_DIR, Complete::NoDir),
        (uapi16_complete_t::UAPI16_COMPLETE_NO, Complete::No),
    ];

    /// What a caller in C passes as `complete`, a number of
    /// uapi16_complete_t. Any other number fails, as a value of a later
    /// library.
    pub(super) fn rust_of(complete: CompleteNumber) -> Result<Complete, uapi16_error> {
        let mut all = uapi16_complete_t::ALL.into_iter();
        let found = all.find(|(c, _)| *c as CompleteNumber == complete);
        found.map(|(_, rust)| rust).ok_or_else(uapi16_error::unknown)
    }
}

impl NameBuf {
    /// The name a caller in C passes as `text`: the empty string for the
    /// root of the tree, which has no name, and the name of a file object
    /// for any other file.
    pub(super) fn from_text(text: Text<'_>) -> Result<NameBuf, uapi16_error> {
        let text = text.get()?.into_string();
        let text = text.map_err(|_| uapi16_error::bad_name(NameProblem::NotUtf8))?;
        if text.is_empty() {
            return Ok(Name::ROOT.to_owned());
        }
        NameBuf::new(text).map_err(|e| uapi16_error::bad_name(e.name_problem()))
    }
}

impl FilePathBuf {
    /// The path a caller in C passes as `text`: that of a file next to the
    /// manifest.
    pub(super) fn from_text(text: Text<'_>) -> Result<FilePathBuf, uapi16_error> {
        let text = text.get()?.into_string();
        let text = text.map_err(|_| uapi16_error::bad_name(NameProblem::NotUtf8))?;
        FilePathBuf::new(text).map_err(|e| uapi16_error::bad_name(e.name_problem()))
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

impl uapi16_verify_flag_t {
    /// Every flag, as C has it and as Rust has it.
    const ALL: [(uapi16_verify_flag_t, VerifyFlags); 1] = [(
        uapi16_verify_flag_t::UAPI16_VERIFY_EVERY_MECHANISM,
        VerifyFlags::EVERY_MECHANISM,
    )];
}

impl VerifyFlags {
    /// The flags a caller in C passes as `bits`: a set of
    /// uapi16_verify_flag_t. A bit that is no flag of this library fails,
    /// as one of a later library.
    pub(super) fn from_bits(bits: uapi16_verify_flags_t) -> Result<VerifyFlags, uapi16_error> {
        let mut flags = VerifyFlags::NONE;
        let mut known = 0;
        for (c, rust) in uapi16_verify_flag_t::ALL {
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

impl AddFlags {
    /// The flags a caller in C passes as `bits`: a set of
    /// uapi16_add_flag_t. A bit that is no flag of this library fails, as
    /// one of a later library.
    pub(super) fn from_bits(bits: uapi16_add_flags_t) -> Result<AddFlags, uapi16_error> {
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

impl InodeType {
    /// The bits `st_mode` has for the type, as InodeType::from_st_mode()
    /// takes them. The match has every type, so one that is added does not
    /// build until it is here.
    pub(super) fn st_mode(self) -> u32 {
        match self {
            InodeType::Regular => libc::S_IFREG,
            InodeType::Directory => libc::S_IFDIR,
            InodeType::Symlink => libc::S_IFLNK,
            InodeType::Fifo => libc::S_IFIFO,
            InodeType::CharDevice => libc::S_IFCHR,
            InodeType::BlockDevice => libc::S_IFBLK,
            InodeType::Socket => libc::S_IFSOCK,
        }
    }
}

/// Summary: compare names in code point order
///
/// uapi16_name_compare() compares the names `name` and `other` in the order
/// in which a manifest in code point order lists its file objects:
/// component by component, each by its bytes, so that the name of a
/// directory comes right before the names below it. This is not the order
/// of strcmp(3): "a/x" comes before "a-b". NULL is the empty name, which
/// comes first. A string that is not UTF-8 is not a name, and compares as
/// if each invalid sequence were the replacement character U+FFFD.
///
/// Return value: UAPI16_NAME_BEFORE if `name` comes before `other`,
/// UAPI16_NAME_SAME if they are the same, and UAPI16_NAME_AFTER if `name`
/// comes after `other`, as an int. A comparison function of qsort(3) can
/// return it unchanged.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_name_compare(name: *const c_char, other: *const c_char) -> c_int {
    // SAFETY: by the rules of the caller `name` and `other` are NULL or
    // strings that do not change during the call.
    let (name, other) = unsafe { (Text::new(name), Text::new(other)) };
    // A string that is not UTF-8 is no name. Its bytes that are none are
    // taken as the replacement character, so that every two strings have an
    // order. The strings are not copied: a sort calls this for every two
    // names it compares, and a copy costs more than the comparison.
    // SAFETY: the call changes nothing, so nothing frees the strings while
    // they are compared.
    let (name, other) = unsafe { (name.lossy(), other.lossy()) };
    // The three numbers of uapi16_name_order_t are small.
    uapi16_name_order_t::from(NamePair::new(&name, &other).ordering()) as c_int
}

/// Summary: convert features to and from their names
///
/// Page: These functions convert features to and from their names, and list
/// the features that the loaded library knows.
///
/// uapi16_feature_name() returns the name that the specification gives the
/// feature `feature`, such as "user-xattr" for
/// UAPI16_FEATURE_USER_XATTR. The string is a constant of the library.
///
/// Return value: the name, or NULL for a number that is not a feature of
/// this version of the library.
#[no_mangle]
pub(super) extern "C" fn uapi16_feature_name(feature: FeatureNumber) -> *const c_char {
    uapi16_feature_t::name_of(feature).map_or(ptr::null(), CStr::as_ptr)
}

/// uapi16_feature_from_name() returns the feature with the name `name`, as
/// the specification spells it. For a name that only a later version of
/// the library knows, it returns UAPI16_FEATURE_NONE. A function given
/// UAPI16_FEATURE_NONE fails with EINVAL. A caller that looks features up
/// by name should check for UAPI16_FEATURE_NONE, which means that the
/// loaded library does not know the name.
///
/// Return value: the feature, or UAPI16_FEATURE_NONE for a name that no
/// feature of this version of the library has, or for NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_feature_from_name(name: *const c_char) -> FeatureNumber {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = name.get().ok().and_then(|name| name.into_string().ok());
    let feature = name.and_then(|name| name.parse::<Features>().ok());
    let feature = feature.and_then(uapi16_feature_t::from_features);
    feature.unwrap_or(uapi16_feature_t::UAPI16_FEATURE_NONE) as FeatureNumber
}

/// uapi16_feature_next() returns the feature after `after` among those of
/// the library that is loaded, in the order of their numbers.
/// With UAPI16_FEATURE_NONE as `after`, it returns the first one. So a loop
/// that starts with UAPI16_FEATURE_NONE and ends when uapi16_feature_next()
/// returns UAPI16_FEATURE_NONE again visits each feature of the library
/// once. A later uapi16.h can name more features than the loaded library
/// knows.
///
/// Return value: the next feature, or UAPI16_FEATURE_NONE after the last
/// one or after a number that is not a feature of this version of the
/// library.
#[no_mangle]
pub(super) extern "C" fn uapi16_feature_next(after: FeatureNumber) -> FeatureNumber {
    let next = after
        .checked_add(1)
        .filter(|&next| uapi16_feature_t::place_of(next).is_some());
    next.unwrap_or(uapi16_feature_t::UAPI16_FEATURE_NONE as FeatureNumber)
}

/// uapi16_feature_is_default() returns whether the feature `feature` is one
/// of the default features: those that a manifest records if its root lists
/// none, and those of new options and of a new root, see
/// uapi16_manifest_options_new() and uapi16_file_object_new().
///
/// Return value: true for a default feature, and false otherwise, including
/// for UAPI16_FEATURE_NONE and for a number that is not a feature of this
/// version of the library.
#[no_mangle]
pub(super) extern "C" fn uapi16_feature_is_default(feature: FeatureNumber) -> bool {
    uapi16_feature_t::rust_of(feature).is_some_and(|feature| Features::DEFAULT.contains(feature))
}

/// uapi16_manifest_problem_name() returns the name of the rule `problem` of
/// the specification, such as "noTrailer" for
/// UAPI16_MANIFEST_PROBLEM_NO_TRAILER. The names never change, see
/// uapi16_manifest_problem_t. The string is a constant of the library.
///
/// Return value: the name, or NULL for a number that is not a rule of this
/// version of the library, such as 0, which uapi16_error_manifest_problem()
/// returns for an error that is not about a rule.
#[no_mangle]
pub(super) extern "C" fn uapi16_manifest_problem_name(problem: ManifestProblemNumber) -> *const c_char {
    let problem = uapi16_manifest_problem_t::rust_of(problem);
    problem
        .and_then(ManifestProblem::c_name)
        .map_or(ptr::null(), CStr::as_ptr)
}
