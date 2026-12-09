// SPDX-License-Identifier: LGPL-2.1-or-later
//! The types of uapi16.h but its objects: its enums, constants, unions and
//! plain structs, how they convert between C and Rust, and the functions
//! of names and features.

use super::*;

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
pub(super) enum uapi16_feature_t {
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
pub(super) enum uapi16_order_t {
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
pub(super) enum uapi16_add_flag_t {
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
pub(super) enum uapi16_error_kind_t {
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
    /// The call is not a valid one. EINVAL for a NULL object or string, a
    /// NULL pointer to store an object other than a report in, and a name
    /// that is none.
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
    /// A record is larger than UAPI16_RECORD_SIZE_MAX: one that a reader
    /// reads, or the one that a writer would write, where what a manifest
    /// records of a file is more than one of its records has room for, such
    /// as more than 4 MiB of extended attributes. Its rule is
    /// UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE. E2BIG.
    UAPI16_ERROR_TOO_LARGE = 12,
    /// The object takes nothing more: a writer or a computation that is
    /// finished, a writer that failed to write a record or whose callback
    /// failed, a manifest writer whose walk failed, or a reader that failed
    /// to read an object or whose callback failed. ESTALE. The error of a
    /// reader or of a writer of records that a read, a write or its callback
    /// ended says what failed, and names its record and its file where
    /// those are known. A finish that comes again is no such call: it
    /// returns what the first one returned. A call is checked for what it
    /// is given first and for its process next, so one that is
    /// UAPI16_ERROR_INVALID_ARGUMENT is that on such an object as well.
    UAPI16_ERROR_ENDED = 13,
    /// A manifest is malformed, or a file object is not one a manifest can
    /// hold. uapi16_error_manifest_problem() gives the rule that is broken,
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
    /// A callback of the caller failed: one that took the signed part, see
    /// uapi16_reader_set_signed_part_fn() and uapi16_verifier_ops_t, or one
    /// that judged a signature object, see uapi16_verify_fn_t. The errno is
    /// the one it returned, EIO for one that says that nothing was lost and
    /// for a number that is no errno, or EOPNOTSUPP for a verdict that this
    /// library doesn't have.
    UAPI16_ERROR_CALLBACK = 22,
    /// The manifest has no signature object that the verifier of the
    /// reader needs, see uapi16_reader_set_verifier(). Or a writer that
    /// handed out its signed part to be signed was to finish without a
    /// signature object, see uapi16_manifest_writer_finish() and
    /// uapi16_writer_finish(). ENOKEY.
    UAPI16_ERROR_UNSIGNED = 23,
    /// No signature object got the verdict UAPI16_VERDICT_VERIFIED that the
    /// reader needs, see uapi16_reader_set_verifier(), or the verifier of a
    /// writer didn't judge a signature object so, see
    /// uapi16_writer_set_verifier(). EKEYREJECTED.
    UAPI16_ERROR_NOT_VERIFIED = 24,
    /// A manifest has more signature objects than a reader takes, or a
    /// writer was given more than it writes, see
    /// uapi16_reader_set_max_signatures(). E2BIG.
    UAPI16_ERROR_TOO_MANY_SIGNATURES = 25,
}

/// Which rule of the names of a manifest a name breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_name_problem_t {
    /// It is not UTF-8.
    UAPI16_NAME_PROBLEM_NOT_UTF8 = 1,
    /// It is empty.
    UAPI16_NAME_PROBLEM_EMPTY = 2,
    /// It is longer than UAPI16_NAME_MAX bytes.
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

/// Which rule of the specification a manifest or a file object breaks, as
/// uapi16_error_manifest_problem() has it. uapi16_manifest_problem_name()
/// gives the name of each, which never changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_manifest_problem_t {
    /// A record is not valid JSON.
    UAPI16_MANIFEST_PROBLEM_NOT_JSON = 1,
    /// An object of a record has a key twice, which the specification does
    /// not permit.
    UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY = 2,
    /// A string holds what the specification does not permit in strings: a
    /// noncharacter or the NUL character, written as it is or with an
    /// escape.
    UAPI16_MANIFEST_PROBLEM_INVALID_STRING = 3,
    /// A record is not a JSON object.
    UAPI16_MANIFEST_PROBLEM_NOT_OBJECT = 4,
    /// A record is not UTF-8.
    UAPI16_MANIFEST_PROBLEM_NOT_UTF8 = 5,
    /// A record contains a NUL byte.
    UAPI16_MANIFEST_PROBLEM_NUL_BYTE = 6,
    /// A record does not start with the record separator.
    UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR = 7,
    /// A record is larger than UAPI16_RECORD_SIZE_MAX, the rule of
    /// UAPI16_ERROR_TOO_LARGE, and of a value that a setter refuses for its
    /// size, as UAPI16_ERROR_INVALID_ARGUMENT.
    UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE = 8,
    /// The manifest holds no object at all.
    UAPI16_MANIFEST_PROBLEM_NO_OBJECTS = 9,
    /// The trailer object is missing.
    UAPI16_MANIFEST_PROBLEM_NO_TRAILER = 10,
    /// Data follows the trailer object.
    UAPI16_MANIFEST_PROBLEM_DATA_AFTER_TRAILER = 11,
    /// A file object follows a signature object.
    UAPI16_MANIFEST_PROBLEM_FILE_AFTER_SIGNATURE = 12,
    /// The media type is missing on the first object, is not a string, or
    /// is not the one of a manifest where it has to be.
    UAPI16_MANIFEST_PROBLEM_INVALID_MEDIA_TYPE = 13,
    /// The root file object has a name.
    UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME = 14,
    /// The root file object is not a directory.
    UAPI16_MANIFEST_PROBLEM_ROOT_NOT_DIRECTORY = 15,
    /// An object after the first has no name.
    UAPI16_MANIFEST_PROBLEM_NO_NAME = 16,
    /// A name is not one a file object can have, for the rule
    /// uapi16_error_name_problem() gives.
    UAPI16_MANIFEST_PROBLEM_INVALID_NAME = 17,
    /// Two objects carry the same name.
    UAPI16_MANIFEST_PROBLEM_DUPLICATE_NAME = 18,
    /// A file object does not come right after the file object of its
    /// directory: the directory is not listed, or its entries ended.
    UAPI16_MANIFEST_PROBLEM_MISPLACED = 19,
    /// A file object comes after one it sorts before, in the order the
    /// manifest declares.
    UAPI16_MANIFEST_PROBLEM_OUT_OF_ORDER = 20,
    /// A file object has a field of a feature the manifest does not list in
    /// `features`, whatever the field holds.
    UAPI16_MANIFEST_PROBLEM_UNLISTED_FEATURE = 21,
    /// A symbolic link has no target in a manifest that records the targets
    /// of symbolic links.
    UAPI16_MANIFEST_PROBLEM_NO_TARGET = 22,
    /// An inode type the specification does not have.
    UAPI16_MANIFEST_PROBLEM_UNKNOWN_TYPE = 23,
    /// A field is of the wrong JSON type or shape.
    UAPI16_MANIFEST_PROBLEM_WRONG_FIELD_TYPE = 24,
    /// The value of a field is out of range.
    UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE = 25,
    /// A field the object cannot have, whatever it holds: one its inode type
    /// does not permit, one only the root file object has on another object,
    /// or one only the other file objects have on the root file object.
    UAPI16_MANIFEST_PROBLEM_FIELD_NOT_PERMITTED = 26,
    /// Two fields contradict each other.
    UAPI16_MANIFEST_PROBLEM_CONTRADICTION = 27,
    /// A contents object is malformed, there are more than
    /// UAPI16_CONTENTS_MAX of them, or a regular file has `contents` without
    /// one.
    UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS = 28,
    /// A signature object is malformed.
    UAPI16_MANIFEST_PROBLEM_INVALID_SIGNATURE = 29,
    /// The `extendedAttributes` field is malformed.
    UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES = 30,
}

/// Whether a file object says that its file is read-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_read_only_t {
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
pub(super) enum uapi16_name_order_t {
    /// The first name comes before the second.
    UAPI16_NAME_BEFORE = -1,
    /// The two names are the same.
    UAPI16_NAME_SAME = 0,
    /// The first name comes after the second.
    UAPI16_NAME_AFTER = 1,
}

/// On success, uapi16_reader_next() and uapi16_reader_next_signature()
/// return one of these values to report what they read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_read_t {
    /// The reader has read and checked the trailer, and the input ended
    /// after it. The manifest is complete, and the callbacks of the reader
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

/// Where a source has its data, see uapi16_source_t. Enums only grow, so
/// a switch over one needs a default case.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(super) enum uapi16_source_kind_t {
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
pub(super) enum uapi16_source_flag_t {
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
pub(super) enum uapi16_refused_t {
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
pub(super) enum uapi16_accept_flag_t {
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
pub(super) enum uapi16_gpt_flag_t {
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

/// A set of uapi16_accept_flag_t: their bitwise OR.
pub(super) type uapi16_accept_flags_t = u64;

/// gptFlags: the attribute field of a GPT partition entry, all 64 bits of
/// it. Bits 0 to 2 are defined by UEFI, bits 3 to 47 are reserved, and bits
/// 48 to 63 are defined by the partition type. uapi16_gpt_flag_t names the
/// three of the latter that a field of a file object stands for.
pub(super) type uapi16_gpt_flags_t = u64;

/// The token of a file, see uapi16_file_object_set_inode_token().
pub(super) type uapi16_inode_token_t = u64;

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

/// The string `name` as the name of an extension field, which has the form
/// of one. The error says why it is none, and has the rule of a name it
/// breaks, as ExtensionName::new() gives them, or NameProblem::NotUtf8 for
/// a name that is not UTF-8.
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

/// The default maximum number of signature objects that a reader reads and
/// a writer writes, see uapi16_reader_set_max_signatures(),
/// uapi16_writer_set_max_signatures() and
/// uapi16_manifest_writer_set_max_signatures().
// It is for C, and Rust has DEFAULT_MAX_SIGNATURES, which the assertion
// below holds it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_SIGNATURES_MAX_DEFAULT: u64 = 16;

const _: () = assert!(UAPI16_SIGNATURES_MAX_DEFAULT == crate::DEFAULT_MAX_SIGNATURES);

/// The largest record a reader takes and a writer writes, from its record
/// separator up to the next one, 4 MiB. No piece of the signed part that a
/// callback gets is larger, see uapi16_reader_set_signed_part_fn().
// It is for C, and Rust has MAX_RECORD_SIZE, which the assertion below holds
// it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_RECORD_SIZE_MAX: usize = 4 * 1024 * 1024;

const _: () = assert!(UAPI16_RECORD_SIZE_MAX == crate::MAX_RECORD_SIZE);

/// The byte every record starts with, 0x1E, the ASCII record separator.
// It is for C, and Rust has RECORD_SEPARATOR, which the assertion below
// holds it to. rustc 1.85 doesn't count that as a use.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_RECORD_SEPARATOR: u8 = 0x1E;

const _: () = assert!(UAPI16_RECORD_SEPARATOR == crate::RECORD_SEPARATOR);

/// The most bytes the name of a file object has, as the specification
/// says, without the NUL that ends it in C, as NAME_MAX counts them.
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
/// characters, so a callback that prints one must escape it.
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
pub(super) union uapi16_uuid_t {
    pub(super) bytes: [u8; UAPI16_UUID_SIZE],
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
pub(super) union uapi16_sha256_digest_t {
    pub(super) bytes: [u8; UAPI16_SHA256_SIZE],
    qwords: [u64; UAPI16_SHA256_QWORDS],
}

/// Flags or attributes as bits: those that an object says something about,
/// and those of them that are set. A bit of `set` that is not in `stated`
/// means nothing.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct uapi16_flags_t {
    /// The bits the object says something about.
    pub(super) stated: u64,
    /// Those of them that are set.
    pub(super) set: u64,
}

/// An extended attribute of the user namespace, as
/// uapi16_file_object_user_xattr() hands it out and
/// uapi16_file_object_set_user_xattrs() takes it. The name and the value
/// that a file object hands out belong to it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct uapi16_xattr_t {
    /// The name, without "user." in front.
    pub(super) name: *const c_char,
    /// The value, which no NUL ends.
    pub(super) value: *const c_void,
    /// How many bytes the value has.
    pub(super) size: usize,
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
pub(super) struct uapi16_http_header_t {
    /// The name of the field.
    pub(super) name: *const c_char,
    /// Its value.
    pub(super) value: *const c_char,
}

/// An extension field of an object: a name of the form x<Vendor>Foobar,
/// such as "xAmutableQuarry", and its value, one JSON value as text, as
/// uapi16_file_object_extension() hands it out and
/// uapi16_file_object_set_extensions() takes it. The strings that an object
/// hands out belong to it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct uapi16_extension_t {
    /// The name.
    pub(super) name: *const c_char,
    /// The value, JSON text, which a NUL ends.
    pub(super) value: *const c_char,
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
pub(super) struct uapi16_source_t {
    /// UAPI16_SOURCE_HAS_* of the fields the library filled in.
    pub(super) mask: u64,
    /// Always: the number of its contents object, counting from 0, and 0
    /// for the implied source.
    pub(super) index: usize,
    /// Always: a uapi16_source_kind_t.
    pub(super) kind: SourceKindNumber,
    /// Always: UAPI16_SOURCE_FLAG_IMPLIED, UAPI16_SOURCE_FLAG_RANGE and
    /// UAPI16_SOURCE_FLAG_CUT.
    pub(super) flags: u64,
    /// Always: why the caller can't take it, or UAPI16_REFUSED_NONE.
    pub(super) refused: RefusedNumber,
    /// UAPI16_SOURCE_HAS_FILE: the path of the file of a source of
    /// UAPI16_SOURCE_KIND_FILE, relative to the directory of the manifest. It
    /// is UTF-8 without a NUL or another control character, at most
    /// UAPI16_NAME_MAX bytes long, and none of its components is "", "." or
    /// "..".
    pub(super) file: *const c_char,
    /// UAPI16_SOURCE_HAS_URL: the URL of a source of UAPI16_SOURCE_KIND_URL,
    /// an absolute URI of any scheme.
    pub(super) url: *const c_char,
    /// UAPI16_SOURCE_HAS_URL: how many header fields the HTTP requests for
    /// the data have, see uapi16_file_object_source_http_header().
    pub(super) n_http_headers: usize,
    /// UAPI16_SOURCE_HAS_LITERAL: the bytes of a source of
    /// UAPI16_SOURCE_KIND_LITERAL, as they are stored.
    pub(super) literal: *const c_void,
    /// UAPI16_SOURCE_HAS_LITERAL: how many there are.
    pub(super) literal_size: usize,
    /// UAPI16_SOURCE_HAS_ENCODING: the HTTP content coding the data is
    /// stored in.
    pub(super) encoding: *const c_char,
    /// UAPI16_SOURCE_HAS_ENCODED_SIZE: the size of all of it as it is
    /// stored.
    pub(super) encoded_size: u64,
    /// UAPI16_SOURCE_HAS_ENCODED_SHA256: the hash of that.
    pub(super) encoded_sha256: uapi16_sha256_digest_t,
    /// UAPI16_SOURCE_HAS_ORIGINAL_SIZE: the size of all of the decoded
    /// data, of which the data of the file object can be a part.
    pub(super) original_size: u64,
    /// UAPI16_SOURCE_HAS_ORIGINAL_SHA256: the hash of that.
    pub(super) original_sha256: uapi16_sha256_digest_t,
    /// Always: where the data starts in the decoded source, and so in the
    /// file of an unencoded one.
    pub(super) offset: u64,
    /// Always: where the bytes to read start in the stored bytes.
    pub(super) stored_offset: u64,
    /// UAPI16_SOURCE_HAS_STORED_SIZE: how many there are.
    pub(super) stored_size: u64,
    /// UAPI16_SOURCE_HAS_STORED_SHA256: the hash of exactly those bytes.
    pub(super) stored_sha256: uapi16_sha256_digest_t,
    /// UAPI16_SOURCE_HAS_DECODED_SIZE: the size of all of the decoded
    /// bytes, of an encoded source only.
    pub(super) decoded_size: u64,
    /// UAPI16_SOURCE_HAS_DECODED_SHA256: their hash, of an encoded source
    /// only.
    pub(super) decoded_sha256: uapi16_sha256_digest_t,
    /// Always: where the data starts in what was read and decoded.
    pub(super) cut_offset: u64,
    /// UAPI16_SOURCE_HAS_DATA_SIZE: how long the data is.
    pub(super) data_size: u64,
    /// UAPI16_SOURCE_HAS_DATA_SHA256: the hash of the data.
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
/// The longest label of a partition, in UTF-16 units.
#[allow(unreachable_pub, dead_code)]
pub const UAPI16_GPT_LABEL_MAX: usize = 36;

const _: () = assert!(UAPI16_GPT_LABEL_MAX == GptPartition::MAX_LABEL_LEN);

/// Whether a file may be used: the field validity of a file object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum uapi16_validity_t {
    /// good, and any value the specification adds later.
    UAPI16_VALIDITY_GOOD = 0,
    /// revoked: the file is not to be used anymore.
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

/// Summary: compare names in the order of a manifest
///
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

/// Summary: features of a manifest
///
/// The name the specification has for the feature `feature`, such as
/// "user-xattr" for UAPI16_FEATURE_USER_XATTR. NULL for a number that is not
/// one feature of this library. The string is a constant of the library.
#[no_mangle]
pub(super) extern "C" fn uapi16_feature_name(feature: FeatureNumber) -> *const c_char {
    uapi16_feature_t::name_of(feature).map_or(ptr::null(), CStr::as_ptr)
}

/// The feature with the name `name`, as the specification spells it.
/// UAPI16_FEATURE_NONE for a name that no feature of this library has, also
/// one that only a later library has, and for NULL. So the calls that take
/// a feature fail with -EINVAL for such a name, and not with -EOPNOTSUPP:
/// a caller that goes by names checks for UAPI16_FEATURE_NONE itself to
/// tell that the library is too old.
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

/// The feature that comes after `after` among those of the library that is
/// loaded, in the order of their numbers. UAPI16_FEATURE_NONE as `after`
/// gives the first one, and UAPI16_FEATURE_NONE comes back after the last
/// one, and after a number that is no feature of this library. So a walk
/// from UAPI16_FEATURE_NONE gives each feature of the library once, which
/// can be fewer than a later header names.
#[no_mangle]
pub(super) extern "C" fn uapi16_feature_next(after: FeatureNumber) -> FeatureNumber {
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
pub(super) extern "C" fn uapi16_feature_is_default(feature: FeatureNumber) -> bool {
    uapi16_feature_t::rust_of(feature).is_some_and(|feature| Features::DEFAULT.contains(feature))
}

/// The name of the rule `problem` of the specification, which never
/// changes, such as "noTrailer" for UAPI16_MANIFEST_PROBLEM_NO_TRAILER, for a
/// caller that passes it on. NULL for a number that is no rule of this
/// library, 0 among them, which uapi16_error_manifest_problem() returns for
/// an error about none. The string is a constant of the library.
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
pub(super) extern "C" fn uapi16_manifest_problem_name(problem: ManifestProblemNumber) -> *const c_char {
    let problem = uapi16_manifest_problem_t::rust_of(problem);
    problem
        .and_then(ManifestProblem::c_name)
        .map_or(ptr::null(), CStr::as_ptr)
}
