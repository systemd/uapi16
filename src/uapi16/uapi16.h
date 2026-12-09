/* SPDX-License-Identifier: LGPL-2.1-or-later */

#ifndef UAPI16_H
#define UAPI16_H

/*
 * cbindgen wrote this file from capi/ and cbindgen.toml. Change those and
 * write it again:
 *
 *     cbindgen --quiet --config cbindgen.toml --output uapi16.h capi/mod.rs
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Summary: C library for UAPI.16 file manifests
 *
 * The C API of uapi16: building UAPI.16 file manifests of trees of files,
 * and reading and writing them record by record.
 * https://uapi-group.org/specifications/specs/file_manifest/
 *
 * What holds for every function:
 *
 * - A function that can fail returns 0, or a negative errno if it fails.
 *   The calls that return what they read are the exception:
 *   uapi16_reader_next() and uapi16_reader_next_signature() return a
 *   uapi16_read_t, and uapi16_file_object_next_source() returns 1 for a
 *   source and 0 when there are no more, or each a negative errno.
 *   uapi16_error_errno() can't fail and returns an errno as a positive
 *   number.
 *
 * - `reterr_error` is NULL or points to NULL. Unless it is NULL, a call
 *   that fails stores a new error there, which the caller frees with
 *   uapi16_error_free(). A call that succeeds does not write to it. A
 *   call whose `reterr_error` points to anything but NULL fails with
 *   -EINVAL before it does anything, and leaves what is there as it is.
 *   -EAGAIN of uapi16_reader_next() and uapi16_reader_next_signature() is
 *   the one failure that stores no error: the reader lost nothing, and a
 *   caller in an event loop gets it once a record.
 *
 * - Every call that makes an object stores it in its `ret_` argument,
 *   such as `ret_reader`, if it succeeds, and does not write to it if it
 *   fails. uapi16_reader_next() and uapi16_reader_next_signature() are
 *   the one exception: `*ret_object` and `*ret_signature` are NULL or an
 *   object of the caller, which is cleared and filled again, and which
 *   stays the caller's whatever the call returns. A caller that does not
 *   want a report passes NULL for its `ret_report`. Every other object
 *   needs its `ret_` argument.
 *
 * - Descriptors, and the bytes of a reader of memory, are borrowed. An
 *   object that keeps a descriptor borrows the caller's until its free
 *   function returns, and never closes it: a reader of a descriptor, a
 *   writer and a writer of records. The caller keeps the descriptor open
 *   until then. A reader of memory borrows the bytes of the caller the
 *   same way, and the caller keeps them alive and unchanged until then.
 *   What a reader hands out owns what it has, and is no part of the
 *   borrow. A function that makes no object borrows a descriptor for the
 *   call. A call that fails to make its object leaves the descriptor or
 *   the bytes with the caller. Where the name of
 *   uapi16_manifest_writer_create_at() has several components, the
 *   library opens the directory of the file itself. A negative number is
 *   no descriptor, AT_FDCWD included, and fails with -EBADF.
 *
 * - Strings that go in are NUL-terminated UTF-8 and are read during the
 *   call. The name of a new manifest file is the exception: `name` of
 *   uapi16_manifest_writer_create_at() is a path, which is taken as the
 *   bytes it is. Strings and bytes that come out belong to the object they
 *   come from. They live until it is freed, or until a call sets their
 *   field again, takes it away or fills the object again. An object that a
 *   call lends, the root of uapi16_reader_root() and a contents object of
 *   uapi16_file_object_contents_object(), belongs to the object it comes
 *   from in the same way: the caller only reads it, with the getters of its
 *   type, and does not change it, free it or hand it to a call that takes
 *   an object.
 *
 * - Strings that come out of a manifest are as the manifest has them, and
 *   can have control characters, which a terminal takes as commands: a
 *   name those of C1, U+0080 to U+009F, and a string such as a mechanism
 *   any but NUL. A caller escapes them before it prints them, as the
 *   programs of examples/ do with examples/escape.h.
 *   uapi16_error_message() has them escaped, and a writer writes delete
 *   and those of C1 as the escapes of JSON, besides those of C0.
 *
 * - uapi16_feature_t is 32 bits wide and unsigned: a feature is a number.
 *   In C++ and from C23 on it is an enum whose underlying type is
 *   uint32_t, and before C23 it is a uint32_t, so it holds a feature of a
 *   later library as well. Later versions add numbers after the last one,
 *   with no gaps, and a number keeps its name. An enumerator is an int
 *   before C23, so UAPI16_FEATURE_NONE and a number above INT_MAX are no
 *   feature of any version. uapi16_feature_name() returns NULL for a
 *   number this library doesn't have. The other enums are 64 bits wide.
 *
 * - The numbers of an enum never change and new ones are only added, so a
 *   switch over one needs a default case. A set of flags has a type of its
 *   own: uapi16_add_flags_t, uapi16_accept_flags_t and
 *   uapi16_verify_flags_t.
 *   uapi16_name_order_t is the one signed enum: it is 64 bits wide like
 *   the others, and its numbers are -1, 0 and 1.
 *
 * - An object is used by one thread at a time, and the library takes no
 *   locks. Reports and errors can be read from any thread. No thread of
 *   the library runs once a call returned, so a caller can fork() between
 *   calls.
 *
 * - A callback of the caller, a uapi16_signed_part_fn_t or a
 *   uapi16_verify_fn_t, also as a field of uapi16_verifier_ops_t, runs
 *   inside a call of the library, on the thread that makes it. It may use
 *   the library on other objects, such as uapi16_sha256_context_update() on
 *   a computation. It uses neither the object of that call, a reader or a
 *   writer, its free function included, nor anything that object owns, such
 *   as the root of a reader. It changes nothing the call was given, such as
 *   the file object of uapi16_writer_write_file(), and touches nothing the
 *   call stores something in, such as `*ret_object`. The call holds all of
 *   them while the callback runs, and such a use is undefined, as using an
 *   object from two threads at once is. The signature object a
 *   uapi16_verify_fn_t is given is the exception: it reads it with the
 *   getters of uapi16_signature_object during the call. A callback that
 *   fails ends the reader or the writer that ran it.
 *
 * - No call makes or verifies a signature. A reader counts the verdicts of
 *   the caller's verifier, see uapi16_reader_set_verifier(), and a writer
 *   refuses what the caller's verifier did not take, see
 *   uapi16_writer_set_verifier(). A verifier judges in its verify, which it
 *   needs. Who verifies is set by the caller before a reader reads, and
 *   nothing in a manifest changes it.
 *
 * - After fork(), the child can't use the objects of its parent: a
 *   function that can fail fails with -ECHILD there. Reports and errors
 *   are the exception: the child reads them as the parent does. So are
 *   the calls that can't fail, which answer there as in the parent, such
 *   as uapi16_file_object_has_feature().
 *
 * - The library installs no signal handlers and changes no signal masks.
 *   A system call that a signal interrupts is made again. SIGPIPE behaves
 *   as with write(2).
 *
 * - A call that is not valid fails with -EINVAL: one with an object or a
 *   string that is NULL, with a NULL pointer for what it stores, with a
 *   `reterr_error` that points to anything but NULL, with a flag, a bit or
 *   a number that is never valid there, or with the size of a struct below
 *   that of its first version. A string, bytes, a list or a value that is
 *   NULL is valid for a setter, which takes its field away with it, and
 *   where a call says what NULL does, as for a list of features, which is
 *   none then. The name of a file object and the mechanism of a signature
 *   object, which every such object has, are the exception. A NULL pointer
 *   is valid for a report, which the caller does not want then. If
 *   memory runs out or the library panics, the process aborts.
 *
 * - A value that this library doesn't know and a later one may, which a
 *   later version of this header names, fails with -EOPNOTSUPP: a feature,
 *   an order, a state of validity, a flag or a bit of flags. So a program
 *   that was built against a later header tells a library that is too old
 *   for it from a call that is wrong. A value that no library takes fails
 *   with -EINVAL: UAPI16_FEATURE_NONE and a number above INT_MAX as a
 *   feature, a bit past its field, a bit that is none of the field, such
 *   as the DOS bits for the kind of an entry, and a bit for a field that
 *   has a setter of its own. A call that turns a feature off takes one
 *   that this library doesn't have, which is off anyway, and so does
 *   uapi16_file_object_retain_features(), as an object has no fields of
 *   it.
 *
 * - A call is checked in this order: what it is given first, which fails
 *   with -EINVAL or -EBADF, and after those with -EOPNOTSUPP or -E2BIG,
 *   then the process it is made in, which fails with -ECHILD, and then its
 *   options, its reader or its writer. Options with a feature of
 *   partitions fail with -EINVAL in the calls that make a manifest
 *   writer, and a writer fails with -ESTALE once it takes nothing more.
 *   So a call that is not valid fails for that in a child and on such a
 *   writer as well, and a child gets -ECHILD for options with a feature
 *   of partitions.
 *
 * - Bytes go in as a pointer and a size, and are copied during the call,
 *   but for those uapi16_reader_open_memory() borrows, see above. The
 *   pointer is not read where the size is 0. Bytes that are there and
 *   empty come out as a pointer that is not NULL, with the size 0. A
 *   list, such as the extended attributes that
 *   uapi16_file_object_set_user_xattrs() takes, goes in the same way: as
 *   a pointer to its first element and how many there are.
 *
 * - A struct that only the library fills, uapi16_source_t, carries no size.
 *   The caller passes sizeof() of it to the call, as clone3() and openat2()
 *   take theirs, and the call fills it as copy_struct_to_user() does: what
 *   fits, with the bit of each field it filled in, and the rest cleared.
 *
 * - A struct that only the library reads, uapi16_verifier_ops_t, carries no
 *   size either. The caller passes sizeof() of it to the call, and the call
 *   reads it as copy_struct_from_user() does: the fields that a smaller
 *   struct of an earlier header lacks are NULL, and a larger struct of a
 *   later header fails with -E2BIG where a field this library doesn't know
 *   is set. Such a struct grows only at its end, by fields that NULL or 0
 *   leaves unused.
 *
 * - Both end at their last field on every ABI, with no padding after it,
 *   so the bytes past the struct of the library are those past its last
 *   field, and where each of its fields is never changes. Their pointers
 *   and sizes have their own types, as the caller and the library share an
 *   ABI, and they have no bools: a flag is a bit.
 *
 * - A getter of a field that an object does not have fails with -ENODATA
 *   and stores nothing. A few store the value of an object without the
 *   field instead: uapi16_file_object_inode_flags(),
 *   uapi16_file_object_dos_attributes() and
 *   uapi16_file_object_gpt_named_flags() store 0 in both `stated` and
 *   `set`, uapi16_file_object_valid_since_usec() stores 0 and
 *   uapi16_file_object_validity() UAPI16_VALIDITY_GOOD,
 *   uapi16_contents_object_offset() stores 0, and the counts
 *   uapi16_file_object_contents(), uapi16_contents_object_http_headers(),
 *   uapi16_file_object_extensions(), uapi16_contents_object_extensions()
 *   and uapi16_signature_object_extensions() store 0. The features are
 *   asked for one at a time, by calls that can't fail and return a bool:
 *   uapi16_file_object_has_feature(),
 *   uapi16_file_object_has_stated_feature() and
 *   uapi16_manifest_report_feature_dropped() return false for a feature
 *   this library doesn't have, for UAPI16_FEATURE_NONE and for NULL.
 *   uapi16_file_object_has_feature() answers for the default features
 *   where the root lists none. uapi16_file_object_is_dos_read_only()
 *   can't fail and returns a bool as well, false for NULL.
 *
 * - Every setter takes its field away, with NULL or with the NONE or
 *   UNSTATED value of its type, such as UAPI16_SIZE_NONE, or, where the
 *   getter stores a value for an object without the field, see above,
 *   with that value. What every object has is the exception: the name
 *   and the type of a file object, the mechanism of a signature object,
 *   and the features of options and of the root. NULL or a count of 0
 *   records no features there, and on the root the default features take
 *   the list away.
 *
 * - A NONE value is never the value of a field, so whatever a getter
 *   stores goes back to its setter as it is: a reader refuses a manifest
 *   that has it and a writer an object that has it, with
 *   UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE. inodeToken 0 reads as no
 *   token, as the specification has it.
 *
 * - A setter of a field fails with -EINVAL for an argument it can't take,
 *   with -EOPNOTSUPP for a value that only a later library knows, see
 *   above, and with -ECHILD in a child after fork(), and in no other way.
 *   The calls that configure a reader or a writer, such as
 *   uapi16_reader_set_verifier() and uapi16_writer_set_max_signatures(),
 *   store no error either and fail as such a setter does, with -E2BIG for
 *   a struct of a later header besides, and also for the state of their
 *   object: a reader with -EINVAL once it read, a writer with -ESTALE once
 *   it takes nothing more and with -EINVAL once it wrote a signature object
 *   for how many it writes, and either with -EINVAL for a second verifier.
 *
 * - A setter that is called again with the same arguments changes nothing
 *   more, and returns what it returned before. The exceptions are
 *   uapi16_file_object_set_contents(), which takes the contents objects it
 *   is given and sets the caller's pointers to them to NULL, so a second
 *   call with them fails with -EINVAL, and uapi16_reader_set_verifier(),
 *   uapi16_writer_set_verifier() and uapi16_manifest_writer_set_verifier(),
 *   as an object takes one verifier, so a second call fails with -EINVAL
 *   whatever its arguments.
 *
 * - A file object that no thread changes can be read from any thread, and
 *   so can the contents objects it lends.
 *
 * - A reader that failed to read an object or whose callback failed, a
 *   writer that failed to write a record or whose callback failed, a
 *   manifest writer whose walk or whose verifier failed, and a writer and a
 *   computation that are finished take nothing more: a later call that
 *   gives them more fails with -ESTALE. A finish that comes again returns
 *   what the first one returned, and writes nothing.
 */

#if (defined(__cplusplus) && __cplusplus >= 201703L) || \
    (!defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L)
#  define UAPI16_NODISCARD [[nodiscard]]
#elif defined(__clang__)
#  define UAPI16_NODISCARD __attribute__((warn_unused_result))
#else
#  define UAPI16_NODISCARD
#endif

/**
 * The media type of a manifest, which its first object carries.
 */
#define UAPI16_MANIFEST_MEDIA_TYPE "application/vnd.uapi.16.manifest"

/**
 * The media type of a signature object.
 */
#define UAPI16_SIGNATURE_MEDIA_TYPE "application/vnd.uapi.16.signature"

/**
 * The media type of the trailer object.
 */
#define UAPI16_TRAILER_MEDIA_TYPE "application/vnd.uapi.16.trailer"

/**
 * The name of a manifest that is stored in the tree it describes.
 */
#define UAPI16_FILE_NAME "Uapi16Manifest"

/**
 * What the name of a manifest ends in that is stored next to what it
 * describes.
 */
#define UAPI16_FILE_NAME_SUFFIX ".Uapi16Manifest"

/**
 * The number that is no size, see uapi16_file_object_set_size() and
 * uapi16_contents_object_set_encoded_size(). No data is that long, and a
 * reader and a writer refuse it as a size.
 */
#define UAPI16_SIZE_NONE UINT64_MAX

/**
 * The number that is no user or group ID, see
 * uapi16_file_object_set_uid() and uapi16_file_object_set_gid(). A
 * manifest holds no ID of that number.
 */
#define UAPI16_ID_NONE UINT32_MAX

/**
 * The number that is no mode, see uapi16_file_object_set_mode(). No mode
 * has its bits.
 */
#define UAPI16_MODE_NONE UINT32_MAX

/**
 * The number that is no time, see uapi16_file_object_set_mtime_nsec() and
 * uapi16_file_object_set_valid_until_usec(). A reader and a writer refuse
 * it as a time.
 */
#define UAPI16_TIME_NONE UINT64_MAX

/**
 * The number that is no major or minor number of a device node, see
 * uapi16_file_object_set_major() and uapi16_file_object_set_minor(). A
 * reader and a writer refuse it as either.
 */
#define UAPI16_DEVICE_NONE UINT64_MAX

/**
 * The most contents objects a writer takes for a file object, see
 * uapi16_file_object_add_contents_object().
 */
#define UAPI16_CONTENTS_MAX 256

/**
 * The default maximum number of signature objects that a reader reads and
 * a writer writes, see uapi16_reader_set_max_signatures(),
 * uapi16_writer_set_max_signatures() and
 * uapi16_manifest_writer_set_max_signatures().
 */
#define UAPI16_SIGNATURES_MAX_DEFAULT 16

/**
 * The largest record a reader takes and a writer writes, from its record
 * separator up to the next one, 4 MiB. No piece of the signed part that a
 * callback gets is larger, see uapi16_reader_set_signed_part_fn().
 */
#define UAPI16_RECORD_SIZE_MAX ((4 * 1024) * 1024)

/**
 * The byte every record starts with, 0x1E, the ASCII record separator.
 */
#define UAPI16_RECORD_SEPARATOR 30

/**
 * The most bytes the name of a file object has, as the specification
 * says, without the NUL that ends it in C, as NAME_MAX counts them.
 */
#define UAPI16_NAME_MAX 4095

/**
 * The size of a UUID in bytes: the length of uapi16_uuid_t's bytes.
 */
#define UAPI16_UUID_SIZE 16

/**
 * The number of 64-bit words of a UUID: the length of uapi16_uuid_t's
 * qwords.
 */
#define UAPI16_UUID_QWORDS 2

/**
 * The size of a SHA-256 hash in bytes: the length of
 * uapi16_sha256_digest_t's bytes.
 */
#define UAPI16_SHA256_SIZE 32

/**
 * The number of 64-bit words of a SHA-256 hash: the length of
 * uapi16_sha256_digest_t's qwords.
 */
#define UAPI16_SHA256_QWORDS 4

/**
 * The longest label of a partition, in UTF-16 units.
 */
#define UAPI16_GPT_LABEL_MAX 36

/**
 * A feature of a manifest: what its file objects record. The features
 * are those of the specification, which spells them in lower case with
 * dashes: UAPI16_FEATURE_USER_XATTR is user-xattr. A feature is a number.
 * Later versions add features after the last one, with the next numbers,
 * and never renumber one: a number keeps its feature. A call takes one
 * feature, or a list of them, and says whether an object has one.
 *
 * The features of partitions, UAPI16_FEATURE_GPT_LABEL to
 * UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, don't apply to a tree of
 * files. No manifest writer is made for options that have one of them. The
 * writer of records takes them.
 */
enum uapi16_feature_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No feature. uapi16_feature_from_name() returns it for a name that no
         * feature of this library has.
         */
        UAPI16_FEATURE_NONE = 0,
        /**
         * The access mode.
         */
        UAPI16_FEATURE_MODE = 1,
        /**
         * The user ID of the owner.
         */
        UAPI16_FEATURE_UID = 2,
        /**
         * The group ID of the owner.
         */
        UAPI16_FEATURE_GID = 3,
        /**
         * The name of the owning user, as the user database of the host has
         * it.
         */
        UAPI16_FEATURE_USER_NAME = 4,
        /**
         * The name of the owning group, as the user database of the host has
         * it.
         */
        UAPI16_FEATURE_GROUP_NAME = 5,
        /**
         * The size of the data of a regular file.
         */
        UAPI16_FEATURE_SIZE = 6,
        /**
         * The SHA-256 hash of the data of a regular file.
         */
        UAPI16_FEATURE_SHA256 = 7,
        /**
         * The targets of symbolic links.
         */
        UAPI16_FEATURE_SYMLINK = 8,
        /**
         * The major and minor numbers of device nodes.
         */
        UAPI16_FEATURE_DEVICE = 9,
        /**
         * Which file objects are names of one file.
         */
        UAPI16_FEATURE_HARDLINK = 10,
        /**
         * The modification time.
         */
        UAPI16_FEATURE_MTIME = 11,
        /**
         * The extended attributes of the user namespace.
         *
         * The walk of uapi16_manifest_writer_add_tree() opens no file for its
         * extended attributes. Those of a file that is open anyway are read
         * from the open file: a directory that is walked into, a regular file
         * whose data is hashed, and a regular file or a directory that is
         * opened for its inode flags, its DOS attributes or the identity of
         * its file system. Those of any other file are read through /proc.
         * Without a /proc they can't be read, and it has to be the one of the
         * kernel: whoever can mount something else there can have such a file
         * recorded with the attributes of another one.
         */
        UAPI16_FEATURE_USER_XATTR = 12,
        /**
         * The DOS attribute hidden.
         */
        UAPI16_FEATURE_FLAG_HIDDEN = 13,
        /**
         * The DOS attribute system.
         */
        UAPI16_FEATURE_FLAG_SYSTEM = 14,
        /**
         * The DOS attribute archive.
         */
        UAPI16_FEATURE_FLAG_ARCHIVE = 15,
        /**
         * The inode flag append only.
         */
        UAPI16_FEATURE_FLAG_APPEND_ONLY = 16,
        /**
         * The inode flag immutable.
         */
        UAPI16_FEATURE_FLAG_IMMUTABLE = 17,
        /**
         * The inode flag no atime updates.
         */
        UAPI16_FEATURE_FLAG_NO_ATIME = 18,
        /**
         * The inode flag no copy on write.
         */
        UAPI16_FEATURE_FLAG_NO_COW = 19,
        /**
         * The inode flag no dump.
         */
        UAPI16_FEATURE_FLAG_NO_DUMP = 20,
        /**
         * Whether a file is read-only.
         */
        UAPI16_FEATURE_READ_ONLY = 21,
        /**
         * The UUID of the file system of the root.
         *
         * UAPI16_FEATURE_FS_UUID and UAPI16_FEATURE_FAT_SERIAL are read from the
         * root. A root whose file system has no UUID is written without one,
         * as FAT and exFAT have none, and so is one whose file system has no
         * volume serial number, which only FAT and exFAT have. That leaves
         * nothing out. A UUID or a volume serial number the file system has
         * and the kernel doesn't tell is left out as well, and counted in
         * uapi16_manifest_report_fields_omitted(): the UUID of btrfs, any UUID
         * before Linux 6.9, and the volume serial number of exFAT. A manifest
         * without a root has neither.
         */
        UAPI16_FEATURE_FS_UUID = 22,
        /**
         * The label of the file system of the root.
         */
        UAPI16_FEATURE_FS_LABEL = 23,
        /**
         * The volume serial number of the FAT file system of the root.
         */
        UAPI16_FEATURE_FAT_SERIAL = 24,
        /**
         * The label of a partition.
         */
        UAPI16_FEATURE_GPT_LABEL = 25,
        /**
         * The UUID of a partition.
         */
        UAPI16_FEATURE_GPT_UUID = 26,
        /**
         * The type UUID of a partition.
         */
        UAPI16_FEATURE_GPT_TYPE_UUID = 27,
        /**
         * The disk UUID of a partition table.
         */
        UAPI16_FEATURE_GPT_DISK_UUID = 28,
        /**
         * The attribute flags of a partition.
         */
        UAPI16_FEATURE_GPT_FLAGS = 29,
        /**
         * The partition attribute flag no auto.
         */
        UAPI16_FEATURE_GPT_FLAG_NO_AUTO = 30,
        /**
         * The partition attribute flag grow file system.
         */
        UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM = 31,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_feature_t uapi16_feature_t;
#else
typedef uint32_t uapi16_feature_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * The order a manifest lists its file objects in.
 */
enum uapi16_order_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No order. uapi16_file_object_set_order() takes the order of the root
         * away with it, and uapi16_file_object_order() fails with -ENODATA for
         * a root without one. With such a root uapi16_writer_begin() writes a
         * manifest that declares none.
         */
        UAPI16_ORDER_NONE = 0,
        /**
         * The order of the code points of the names, component by component:
         * codepoint in the specification.
         */
        UAPI16_ORDER_CODEPOINT = 1,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_order_t uapi16_order_t;
#else
typedef uint64_t uapi16_order_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * uapi16_manifest_writer_add_tree() takes a set of these flags.
 */
enum uapi16_add_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No flag.
         */
        UAPI16_ADD_NONE = 0,
        /**
         * Walk into mount points instead of recording them as empty directories.
         */
        UAPI16_ADD_CROSS_MOUNTS = (1 << 0),
        /**
         * Leave out the files that the walk cannot record, and count them in
         * uapi16_manifest_report_entries_omitted(), instead of failing. A
         * directory is left out with everything below it, since a manifest never
         * lists a directory without its entries. The walk leaves out:
         *
         * - a file whose name a manifest cannot hold
         * - a file with an extended attribute whose name a manifest cannot hold,
         *   if the manifest records extended attributes, since a manifest lists
         *   all of them or none
         * - an automount point, if the manifest records inode flags or DOS
         *   attributes, since the walk would have to open it to read them
         * - a file that the walk may not open or stat, which fails with EACCES or
         *   EPERM
         * - a directory that the walk may not list, such as lost+found of ext4 for
         *   anybody but root
         * - a file whose extended attributes, inode flags or DOS attributes the
         *   walk may not read, if the manifest records them, since its file object
         *   would state that it has none, or that its flags are cleared
         *
         * A regular file whose data the walk may not read is listed without its
         * hash, which the specification allows, and counted in
         * uapi16_manifest_report_fields_omitted() if the manifest records hashes.
         * If the manifest also records extended attributes, which the walk reads
         * through the same open file, the file is left out instead.
         *
         * Any other error still fails the walk, such as EIO, or a file that was
         * removed while the walk read its directory. So does an error at the root
         * of the walk, which is never left out.
         */
        UAPI16_ADD_GRACEFUL = (1 << 1),
        /**
         * Record only the features that the file systems of the walk provide.
         * Without this flag, the walk fails with EOPNOTSUPP if the options
         * record a feature that a file system cannot provide. With it, the walk
         * drops the feature from the whole manifest, since a manifest records a
         * feature for all of its files: the manifest does not declare it, and no
         * file object has its fields. A single file system that cannot provide a
         * feature drops it, including one below a mount point that the walk
         * crosses. uapi16_manifest_report_feature_dropped() returns whether a
         * feature was dropped.
         *
         * A file system cannot provide:
         *
         * - the inode flags if it has none, which drops every inode flag that the
         *   options record
         * - the DOS attributes if it has none, which drops every one of hidden,
         *   system and archive that the options record
         * - extended attributes if it has none, or if no /proc is mounted to read
         *   them through
         * - the label of the root if it cannot report it, or if a manifest cannot
         *   hold it, since the root is never left out
         * - the UUID or the volume serial number of the root if the kernel does
         *   not report it: the UUID of btrfs and of any file system before Linux
         *   6.9, and the volume serial number of exFAT. The walk then drops
         *   UAPI16_FEATURE_FS_UUID or UAPI16_FEATURE_FAT_SERIAL, instead of
         *   counting the field in uapi16_manifest_report_fields_omitted().
         *
         * So the walk drops a feature only if what it records is unknown. A file
         * system that has no such value does not drop the feature: on FAT, which
         * has no UUID, or on ext4, which has no volume serial number, the root
         * has no such field, and the manifest still declares the feature. A
         * caller can always pass this flag, and treat a feature that it asked
         * for and that was dropped as an error.
         *
         * Nothing else is dropped. What a manifest cannot hold of one file, such
         * as an extended attribute whose name it cannot hold, or what is read
         * from the open file of an automount point, still fails the walk, and
         * UAPI16_ADD_GRACEFUL leaves out that file.
         */
        UAPI16_ADD_ONLY_AVAILABLE_FEATURES = (1 << 2),
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_add_flag_t uapi16_add_flag_t;
#else
typedef uint64_t uapi16_add_flag_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * What kind of error a uapi16_error is, with the errno of each kind.
 */
enum uapi16_error_kind_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * Reading or writing failed. The errno is that of the system call
         * that failed, or EIO where none did.
         */
        UAPI16_ERROR_IO = 1,
        /**
         * The name of the file to create is taken. EEXIST.
         */
        UAPI16_ERROR_EXISTS = 2,
        /**
         * The same name was added for two different files that are not both
         * directories. EEXIST.
         */
        UAPI16_ERROR_DUPLICATE = 3,
        /**
         * A file changed while it was read. ESTALE.
         */
        UAPI16_ERROR_CHANGED = 4,
        /**
         * Two names of one inode don't show the same file. ESTALE.
         */
        UAPI16_ERROR_HARDLINK_MISMATCH = 5,
        /**
         * A file has a name that a manifest can't hold. EILSEQ for a name that
         * is not UTF-8, ENAMETOOLONG for one that is too long, and EINVAL for
         * any other.
         */
        UAPI16_ERROR_UNWRITABLE_NAME = 6,
        /**
         * A file that is not a directory is where a directory is needed.
         * ENOTDIR.
         */
        UAPI16_ERROR_NOT_DIRECTORY = 7,
        /**
         * A feature that was asked for can't be read here. EOPNOTSUPP.
         */
        UAPI16_ERROR_FEATURE_UNAVAILABLE = 8,
        /**
         * The call is not a valid one. EINVAL for a NULL object or string, a
         * NULL pointer to store an object other than a report in, and a name
         * that is none.
         * EBADF for a negative descriptor. EOPNOTSUPP for a flag that this
         * library doesn't know and a later one may, which is checked after
         * those. ECHILD in a child of fork(). EINVAL for options with a feature
         * of partitions, which a call that makes a manifest writer checks after
         * the process.
         */
        UAPI16_ERROR_INVALID_ARGUMENT = 9,
        /**
         * A directory is one of the directories it is in, because a mount
         * shows it again. ELOOP.
         */
        UAPI16_ERROR_LOOP = 10,
        /**
         * A directory that files were added below was not added itself, and
         * the features need what it would record. ENOENT.
         */
        UAPI16_ERROR_MISSING_PARENT = 11,
        /**
         * A record is larger than UAPI16_RECORD_SIZE_MAX: one that a reader
         * reads, or the one that a writer would write, where what a manifest
         * records of a file is more than one of its records has room for, such
         * as more than 4 MiB of extended attributes. Its rule is
         * UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE. E2BIG.
         */
        UAPI16_ERROR_TOO_LARGE = 12,
        /**
         * The object takes nothing more: a writer or a computation that is
         * finished, a writer that failed to write a record or whose callback
         * failed, a manifest writer whose walk failed, or a reader that failed
         * to read an object or whose callback failed. ESTALE. The error of a
         * reader or of a writer of records that a read, a write or its callback
         * ended says what failed, and names its record and its file where
         * those are known. A finish that comes again is no such call: it
         * returns what the first one returned. A call is checked for what it
         * is given first and for its process next, so one that is
         * UAPI16_ERROR_INVALID_ARGUMENT is that on such an object as well.
         */
        UAPI16_ERROR_ENDED = 13,
        /**
         * A manifest is malformed, or a file object is not one a manifest can
         * hold. uapi16_error_manifest_problem() gives the rule that is broken,
         * uapi16_error_field() the field and uapi16_error_record_number() the
         * record. EBADMSG.
         */
        UAPI16_ERROR_MANIFEST = 14,
        /**
         * A file object or a manifest is revoked. EKEYREVOKED.
         */
        UAPI16_ERROR_REVOKED = 19,
        /**
         * The time is before the one a file object or a manifest may be used
         * from. EKEYEXPIRED.
         */
        UAPI16_ERROR_NOT_YET_VALID = 20,
        /**
         * The time is not before the one a file object or a manifest may be
         * used until. EKEYEXPIRED.
         */
        UAPI16_ERROR_EXPIRED = 21,
        /**
         * A callback of the caller failed: one that took the signed part, see
         * uapi16_reader_set_signed_part_fn() and uapi16_verifier_ops_t, or one
         * that judged a signature object, see uapi16_verify_fn_t. The errno is
         * the one it returned, EIO for one that says that nothing was lost and
         * for a number that is no errno, or EOPNOTSUPP for a verdict that this
         * library doesn't have.
         */
        UAPI16_ERROR_CALLBACK = 22,
        /**
         * The manifest has no signature object that the verifier of the
         * reader needs, see uapi16_reader_set_verifier(). Or a writer that
         * handed out its signed part to be signed was to finish without a
         * signature object, see uapi16_manifest_writer_finish() and
         * uapi16_writer_finish(). ENOKEY.
         */
        UAPI16_ERROR_UNSIGNED = 23,
        /**
         * No signature object got the verdict UAPI16_VERDICT_VERIFIED that the
         * reader needs, see uapi16_reader_set_verifier(), or the verifier of a
         * writer didn't judge a signature object so, see
         * uapi16_writer_set_verifier(). EKEYREJECTED.
         */
        UAPI16_ERROR_NOT_VERIFIED = 24,
        /**
         * A manifest has more signature objects than a reader takes, or a
         * writer was given more than it writes, see
         * uapi16_reader_set_max_signatures(). E2BIG.
         */
        UAPI16_ERROR_TOO_MANY_SIGNATURES = 25,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_error_kind_t uapi16_error_kind_t;
#else
typedef uint64_t uapi16_error_kind_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Which rule of the names of a manifest a name breaks.
 */
enum uapi16_name_problem_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * It is not UTF-8.
         */
        UAPI16_NAME_PROBLEM_NOT_UTF8 = 1,
        /**
         * It is empty.
         */
        UAPI16_NAME_PROBLEM_EMPTY = 2,
        /**
         * It is longer than UAPI16_NAME_MAX bytes.
         */
        UAPI16_NAME_PROBLEM_TOO_LONG = 3,
        /**
         * Its first component is Uapi16Manifest or begins with
         * Uapi16Manifest., which the specification reserves for the manifest
         * and what belongs to it. No file object has such a name, but the
         * file a contents object names can.
         */
        UAPI16_NAME_PROBLEM_RESERVED = 4,
        /**
         * It has a control character: ASCII 0 to 31 or 127.
         */
        UAPI16_NAME_PROBLEM_CONTROL_CHARACTER = 5,
        /**
         * It has a Unicode noncharacter.
         */
        UAPI16_NAME_PROBLEM_NONCHARACTER = 6,
        /**
         * One of its components is empty: it begins or ends with a slash, or
         * has two slashes in a row.
         */
        UAPI16_NAME_PROBLEM_EMPTY_COMPONENT = 7,
        /**
         * One of its components is "." or "..".
         */
        UAPI16_NAME_PROBLEM_DOT_COMPONENT = 8,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_name_problem_t uapi16_name_problem_t;
#else
typedef uint64_t uapi16_name_problem_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Which rule of the specification a manifest or a file object breaks, as
 * uapi16_error_manifest_problem() has it. uapi16_manifest_problem_name()
 * gives the name of each, which never changes.
 */
enum uapi16_manifest_problem_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * A record is not valid JSON.
         */
        UAPI16_MANIFEST_PROBLEM_NOT_JSON = 1,
        /**
         * An object of a record has a key twice, which the specification does
         * not permit.
         */
        UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY = 2,
        /**
         * A string holds what the specification does not permit in strings: a
         * noncharacter or the NUL character, written as it is or with an
         * escape.
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_STRING = 3,
        /**
         * A record is not a JSON object.
         */
        UAPI16_MANIFEST_PROBLEM_NOT_OBJECT = 4,
        /**
         * A record is not UTF-8.
         */
        UAPI16_MANIFEST_PROBLEM_NOT_UTF8 = 5,
        /**
         * A record contains a NUL byte.
         */
        UAPI16_MANIFEST_PROBLEM_NUL_BYTE = 6,
        /**
         * A record does not start with the record separator.
         */
        UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR = 7,
        /**
         * A record is larger than UAPI16_RECORD_SIZE_MAX, the rule of
         * UAPI16_ERROR_TOO_LARGE, and of a value that a setter refuses for its
         * size, as UAPI16_ERROR_INVALID_ARGUMENT.
         */
        UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE = 8,
        /**
         * The manifest holds no object at all.
         */
        UAPI16_MANIFEST_PROBLEM_NO_OBJECTS = 9,
        /**
         * The trailer object is missing.
         */
        UAPI16_MANIFEST_PROBLEM_NO_TRAILER = 10,
        /**
         * Data follows the trailer object.
         */
        UAPI16_MANIFEST_PROBLEM_DATA_AFTER_TRAILER = 11,
        /**
         * A file object follows a signature object.
         */
        UAPI16_MANIFEST_PROBLEM_FILE_AFTER_SIGNATURE = 12,
        /**
         * The media type is missing on the first object, is not a string, or
         * is not the one of a manifest where it has to be.
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_MEDIA_TYPE = 13,
        /**
         * The root file object has a name.
         */
        UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME = 14,
        /**
         * The root file object is not a directory.
         */
        UAPI16_MANIFEST_PROBLEM_ROOT_NOT_DIRECTORY = 15,
        /**
         * An object after the first has no name.
         */
        UAPI16_MANIFEST_PROBLEM_NO_NAME = 16,
        /**
         * A name is not one a file object can have, for the rule
         * uapi16_error_name_problem() gives.
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_NAME = 17,
        /**
         * Two objects carry the same name.
         */
        UAPI16_MANIFEST_PROBLEM_DUPLICATE_NAME = 18,
        /**
         * A file object does not come right after the file object of its
         * directory: the directory is not listed, or its entries ended.
         */
        UAPI16_MANIFEST_PROBLEM_MISPLACED = 19,
        /**
         * A file object comes after one it sorts before, in the order the
         * manifest declares.
         */
        UAPI16_MANIFEST_PROBLEM_OUT_OF_ORDER = 20,
        /**
         * A file object has a field of a feature the manifest does not list in
         * `features`, whatever the field holds.
         */
        UAPI16_MANIFEST_PROBLEM_UNLISTED_FEATURE = 21,
        /**
         * A symbolic link has no target in a manifest that records the targets
         * of symbolic links.
         */
        UAPI16_MANIFEST_PROBLEM_NO_TARGET = 22,
        /**
         * An inode type the specification does not have.
         */
        UAPI16_MANIFEST_PROBLEM_UNKNOWN_TYPE = 23,
        /**
         * A field is of the wrong JSON type or shape.
         */
        UAPI16_MANIFEST_PROBLEM_WRONG_FIELD_TYPE = 24,
        /**
         * The value of a field is out of range.
         */
        UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE = 25,
        /**
         * A field the object cannot have, whatever it holds: one its inode type
         * does not permit, one only the root file object has on another object,
         * or one only the other file objects have on the root file object.
         */
        UAPI16_MANIFEST_PROBLEM_FIELD_NOT_PERMITTED = 26,
        /**
         * Two fields contradict each other.
         */
        UAPI16_MANIFEST_PROBLEM_CONTRADICTION = 27,
        /**
         * A contents object is malformed, there are more than
         * UAPI16_CONTENTS_MAX of them, or a regular file has `contents` without
         * one.
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS = 28,
        /**
         * A signature object is malformed.
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_SIGNATURE = 29,
        /**
         * The `extendedAttributes` field is malformed.
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES = 30,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_manifest_problem_t uapi16_manifest_problem_t;
#else
typedef uint64_t uapi16_manifest_problem_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Whether a file object says that its file is read-only.
 */
enum uapi16_read_only_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The object does not say. uapi16_file_object_set_read_only() takes
         * the field away with it, and uapi16_file_object_read_only() fails
         * with -ENODATA for an object that does not say.
         */
        UAPI16_READ_ONLY_UNSTATED = 0,
        /**
         * The file is not read-only.
         */
        UAPI16_READ_ONLY_NO = 1,
        /**
         * The file is read-only.
         */
        UAPI16_READ_ONLY_YES = 2,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_read_only_t uapi16_read_only_t;
#else
typedef uint64_t uapi16_read_only_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Where one name comes to another in the code point order, as
 * uapi16_name_compare() returns it. This is the one signed enum: its
 * numbers are those a comparison function of qsort() returns.
 */
enum uapi16_name_order_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The first name comes before the second.
         */
        UAPI16_NAME_BEFORE = -1,
        /**
         * The two names are the same.
         */
        UAPI16_NAME_SAME = 0,
        /**
         * The first name comes after the second.
         */
        UAPI16_NAME_AFTER = 1,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_name_order_t uapi16_name_order_t;
#else
typedef int64_t uapi16_name_order_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * On success, uapi16_reader_next() and uapi16_reader_next_signature()
 * return one of these values to report what they read.
 */
enum uapi16_read_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The reader has read and checked the trailer, and the input ended
         * after it. The manifest is complete, and the callbacks of the reader
         * have received the whole signed part. If the reader has a verifier, the
         * verifier accepted the manifest, see uapi16_reader_set_verifier().
         * Every later call returns UAPI16_READ_END again.
         */
        UAPI16_READ_END = 0,
        /**
         * The reader has read a file object, and stored it in `*ret_object`.
         */
        UAPI16_READ_FILE = 1,
        /**
         * The file objects have ended, and signature objects follow. The
         * callbacks of the reader have received the whole signed part.
         */
        UAPI16_READ_SIGNATURES_BEGIN = 2,
        /**
         * The reader has read a signature object, and stored it in
         * `*ret_signature`. Only uapi16_reader_next_signature() returns this.
         */
        UAPI16_READ_SIGNATURE = 3,
        /**
         * The reader has read and checked the root. uapi16_reader_next()
         * returns this once, before anything else, and uapi16_reader_root()
         * returns the root from then on.
         */
        UAPI16_READ_ROOT = 4,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_read_t uapi16_read_t;
#else
typedef uint64_t uapi16_read_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Where a source has its data, see uapi16_source_t. Enums only grow, so
 * a switch over one needs a default case.
 */
enum uapi16_source_kind_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * A file below the directory of the manifest.
         */
        UAPI16_SOURCE_KIND_FILE = 0,
        /**
         * A URL, an absolute URI, which the caller fetches.
         */
        UAPI16_SOURCE_KIND_URL = 1,
        /**
         * Bytes that the manifest carries.
         */
        UAPI16_SOURCE_KIND_LITERAL = 2,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_source_kind_t uapi16_source_kind_t;
#else
typedef uint64_t uapi16_source_kind_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * A flag of uapi16_source_t.flags.
 */
enum uapi16_source_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No contents object: the source a regular file without any has, the
         * file of the object's own name.
         */
        UAPI16_SOURCE_FLAG_IMPLIED = (1 << 0),
        /**
         * The data is known to be a part of the stored bytes: read just
         * [stored_offset, stored_offset + stored_size).
         */
        UAPI16_SOURCE_FLAG_RANGE = (1 << 1),
        /**
         * The data is known to be a part of the source: read all of it, check
         * it, decode it if it is encoded, and cut out
         * [cut_offset, cut_offset + data_size).
         */
        UAPI16_SOURCE_FLAG_CUT = (1 << 2),
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_source_flag_t uapi16_source_flag_t;
#else
typedef uint64_t uapi16_source_flag_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * A bit of uapi16_source_t.mask: a field the library filled in. A field
 * without a bit is always filled in.
 */
enum uapi16_source_has_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * `file`.
         */
        UAPI16_SOURCE_HAS_FILE = (1 << 0),
        /**
         * `url` and `n_http_headers`.
         */
        UAPI16_SOURCE_HAS_URL = (1 << 1),
        /**
         * `literal` and `literal_size`.
         */
        UAPI16_SOURCE_HAS_LITERAL = (1 << 2),
        /**
         * `encoding`.
         */
        UAPI16_SOURCE_HAS_ENCODING = (1 << 3),
        /**
         * `encoded_size`.
         */
        UAPI16_SOURCE_HAS_ENCODED_SIZE = (1 << 4),
        /**
         * `encoded_sha256`.
         */
        UAPI16_SOURCE_HAS_ENCODED_SHA256 = (1 << 5),
        /**
         * `original_size`.
         */
        UAPI16_SOURCE_HAS_ORIGINAL_SIZE = (1 << 6),
        /**
         * `original_sha256`.
         */
        UAPI16_SOURCE_HAS_ORIGINAL_SHA256 = (1 << 7),
        /**
         * `stored_size`. Without it the stored range reaches to the end.
         */
        UAPI16_SOURCE_HAS_STORED_SIZE = (1 << 8),
        /**
         * `stored_sha256`.
         */
        UAPI16_SOURCE_HAS_STORED_SHA256 = (1 << 9),
        /**
         * `decoded_size`.
         */
        UAPI16_SOURCE_HAS_DECODED_SIZE = (1 << 10),
        /**
         * `decoded_sha256`.
         */
        UAPI16_SOURCE_HAS_DECODED_SHA256 = (1 << 11),
        /**
         * `data_size`. Without it the data reaches to the end.
         */
        UAPI16_SOURCE_HAS_DATA_SIZE = (1 << 12),
        /**
         * `data_sha256`.
         */
        UAPI16_SOURCE_HAS_DATA_SHA256 = (1 << 13),
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_source_has_t uapi16_source_has_t;
#else
typedef uint64_t uapi16_source_has_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Why the caller can't take a source, as uapi16_source_t.refused has it:
 * the first of these that applies. uapi16_refused_name() names each.
 */
enum uapi16_refused_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The caller can take it.
         */
        UAPI16_REFUSED_NONE = 0,
        /**
         * `url` is neither an http nor an https URL, and UAPI16_ACCEPT_URL_OTHER
         * is not in `accept`.
         */
        UAPI16_REFUSED_URL_SCHEME = 1,
        /**
         * `encoding` is identity, which stands for none. The specification
         * has consumers refuse it.
         */
        UAPI16_REFUSED_IDENTITY_ENCODING = 2,
        /**
         * A contents object that names no place on the root: the object's own
         * name is that of the directory of the manifest, which is no file.
         */
        UAPI16_REFUSED_NO_FILE = 3,
        /**
         * The bit of the content coding is not in `accept`, or it has none and
         * UAPI16_ACCEPT_ENCODING_OTHER is not.
         */
        UAPI16_REFUSED_ENCODING = 4,
        /**
         * The HTTP header fields have one that the HTTP client sets itself,
         * such as Host or Range, whatever its case.
         */
        UAPI16_REFUSED_CLIENT_HEADER_FIELD = 5,
        /**
         * No hash covers the data, and UAPI16_ACCEPT_UNVERIFIABLE is not in
         * `accept`. The manifest covers a literal.
         */
        UAPI16_REFUSED_UNVERIFIABLE = 6,
        /**
         * The plan has UAPI16_SOURCE_FLAG_RANGE and `accept` lacks
         * UAPI16_ACCEPT_RANGE, or it has UAPI16_SOURCE_FLAG_CUT and `accept`
         * lacks UAPI16_ACCEPT_CUT. A literal never needs UAPI16_ACCEPT_RANGE.
         */
        UAPI16_REFUSED_PART = 7,
        /**
         * The source is a literal that is too short for the plan:
         * [stored_offset, stored_offset + stored_size) does not lie inside
         * it. Nothing waives it. A reader refuses a manifest with such a
         * literal, so only an object a caller changed has one, such as one
         * given a size larger than its literal.
         */
        UAPI16_REFUSED_SHORT_LITERAL = 8,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_refused_t uapi16_refused_t;
#else
typedef uint64_t uapi16_refused_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * What a caller can take of the sources of a file object. The bits of the
 * kinds select the sources uapi16_file_object_next_source() hands out, and
 * the rest judge them. A caller can refuse more on its own, but it waives
 * a refusal of the library only with a bit here: UAPI16_ACCEPT_URL_OTHER,
 * UAPI16_ACCEPT_ENCODING_OTHER, UAPI16_ACCEPT_UNVERIFIABLE,
 * UAPI16_ACCEPT_RANGE or UAPI16_ACCEPT_CUT. A set of them is a
 * uapi16_accept_flags_t.
 */
enum uapi16_accept_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * Sources that are files below the directory of the manifest.
         */
        UAPI16_ACCEPT_FILE = (1 << 0),
        /**
         * Sources at a URL, which the caller fetches.
         */
        UAPI16_ACCEPT_URL = (1 << 1),
        /**
         * Sources that the manifest carries.
         */
        UAPI16_ACCEPT_LITERAL = (1 << 2),
        /**
         * Sources that no hash covers.
         */
        UAPI16_ACCEPT_UNVERIFIABLE = (1 << 3),
        /**
         * The caller can read a range of the stored bytes: pread(), an HTTP
         * range request. Literals never need it.
         */
        UAPI16_ACCEPT_RANGE = (1 << 4),
        /**
         * The caller can read all of a source, check it, decode it, and cut
         * the data out.
         */
        UAPI16_ACCEPT_CUT = (1 << 5),
        /**
         * URLs of other schemes than http and https. The caller vets them.
         */
        UAPI16_ACCEPT_URL_OTHER = (1 << 6),
        /**
         * Content codings that have no bit here. The caller vets their names.
         */
        UAPI16_ACCEPT_ENCODING_OTHER = (1 << 7),
        /**
         * The content coding gzip, which the caller decodes. Bit 16 and up are
         * content codings by their names in the IANA registry, which
         * uapi16_accept_from_encoding() gives.
         */
        UAPI16_ACCEPT_GZIP = (1 << 16),
        /**
         * The content coding deflate.
         */
        UAPI16_ACCEPT_DEFLATE = (1 << 17),
        /**
         * The content coding br.
         */
        UAPI16_ACCEPT_BR = (1 << 18),
        /**
         * The content coding zstd.
         */
        UAPI16_ACCEPT_ZSTD = (1 << 19),
        /**
         * The content coding compress.
         */
        UAPI16_ACCEPT_COMPRESS = (1 << 20),
        /**
         * The content coding dcb.
         */
        UAPI16_ACCEPT_DCB = (1 << 21),
        /**
         * The content coding dcz.
         */
        UAPI16_ACCEPT_DCZ = (1 << 22),
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_accept_flag_t uapi16_accept_flag_t;
#else
typedef uint64_t uapi16_accept_flag_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * A flag of uapi16_gpt_flags_t that a field of a file object stands for,
 * as the Discoverable Partitions Specification defines it for its
 * partition types.
 */
enum uapi16_gpt_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * gptFlagGrowFileSystem.
         */
        UAPI16_GPT_FLAG_GROW_FILE_SYSTEM = (1ull << 59),
        /**
         * readOnly, see uapi16_file_object_set_read_only().
         */
        UAPI16_GPT_FLAG_READ_ONLY = (1ull << 60),
        /**
         * gptFlagNoAuto.
         */
        UAPI16_GPT_FLAG_NO_AUTO = (1ull << 63),
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_gpt_flag_t uapi16_gpt_flag_t;
#else
typedef uint64_t uapi16_gpt_flag_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Whether a file may be used: the field validity of a file object.
 */
enum uapi16_validity_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * good, and any value the specification adds later.
         */
        UAPI16_VALIDITY_GOOD = 0,
        /**
         * revoked: the file is not to be used anymore.
         */
        UAPI16_VALIDITY_REVOKED = 1,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_validity_t uapi16_validity_t;
#else
typedef uint64_t uapi16_validity_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * A uapi16_verify_fn_t stores one of these verdicts for a signature
 * object. Only UAPI16_VERDICT_VERIFIED counts. Its value does not fit in
 * 32 bits, so that a verifier that stores true or 1 by mistake does not
 * accept a signature.
 */
enum uapi16_verdict_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The verifier checked the signature against the signed part, and the
         * signature is not valid.
         */
        UAPI16_VERDICT_BAD = 0,
        /**
         * The verifier cannot use the signature: it has no key that the
         * signature names, it does not support the algorithm, or the signature
         * is valid but does not yet complete a set of required signatures. The
         * library treats it as UAPI16_VERDICT_BAD, but the error of a reader
         * that fails distinguishes the two.
         */
        UAPI16_VERDICT_DECLINED = 1,
        /**
         * The verifier checked the signature against the signed part with a
         * key that it trusts, the signature is valid, and the verifier needs no
         * other signature. If the verifier needs several signatures, this is
         * the verdict for the one that completes the set.
         */
        UAPI16_VERDICT_VERIFIED = 71959835080050,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_verdict_t uapi16_verdict_t;
#else
typedef uint64_t uapi16_verdict_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * uapi16_reader_set_verify_flags() takes a set of these flags.
 */
enum uapi16_verify_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No flag.
         */
        UAPI16_VERIFY_NONE = 0,
        /**
         * Each mechanism of the verifier needs a signature object of its own
         * for which the verifier returned UAPI16_VERDICT_VERIFIED, as for a
         * manifest that must be signed with both pkcs7 and openpgp.
         */
        UAPI16_VERIFY_EVERY_MECHANISM = (1 << 0),
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_verify_flag_t uapi16_verify_flag_t;
#else
typedef uint64_t uapi16_verify_flag_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * Summary: contents objects: where the data of a file is stored
 *
 * A contents object: one place the data of a file object can be taken
 * from, and how the data is stored there. Made by
 * uapi16_contents_object_new(), and freed by uapi16_contents_object_free().
 * A file object lends its own, see uapi16_file_object_contents_object().
 *
 * It names one place at most: a file next to the manifest, a URL, or the
 * data itself, which the manifest carries as a literal. One that names
 * none has the data in the file of the file object's own name next to the
 * manifest. The data can be stored in an encoding, such as gzip. The
 * encoded size and hash are those of the data as it is stored, and the
 * original ones those of all of the decoded data. The data of the file
 * object is the part of the decoded data that starts at the offset.
 *
 * A setter stores what it is given and checks the call alone, as a setter
 * of a file object does, and a writer checks the contents objects with the
 * file object they belong to. A getter of a field that the object does not
 * have fails with -ENODATA and stores nothing. What a reader filled in
 * reads like any other value: the sizes and the hashes that follow from
 * other fields. A setter of the place, the encoding, a size or a hash
 * takes those away, as they may no longer follow. A setter says what takes
 * its field away, where the object can do without it.
 *
 * The object keeps a copy of every string and of all bytes it is given.
 */
typedef struct uapi16_contents_object uapi16_contents_object;

/**
 * Summary: errors of the C library
 *
 * Why a call failed. A call that fails stores one where its `reterr_error`
 * points to, unless `reterr_error` is NULL, and uapi16_error_free() frees it.
 * `reterr_error` has to point to NULL: a call that finds anything else there,
 * such as an error that was not freed, fails with -EINVAL before it does
 * anything, and leaves what is there as it is.
 */
typedef struct uapi16_error uapi16_error;

/**
 * Summary: file objects of a manifest
 *
 * A file object: what a manifest says about one file, or about the root
 * directory of the tree it describes. Made by uapi16_file_object_new() and
 * by uapi16_reader_next(), handed out by uapi16_reader_root(), and freed by
 * uapi16_file_object_free().
 *
 * The root is the object with the empty name. It is a directory. Besides
 * its attributes it has what the manifest records and the order it lists
 * its file objects in, the label, the UUID and the FAT serial number of
 * the file system, and the UUID of the disk of a GPT partition table. It
 * has no size, no hash, no target, no device numbers, no token, no DOS
 * attributes and no `gpt` fields of a partition.
 *
 * A setter stores what it is given and checks the call alone. A writer
 * checks the object when it gets it. A getter of a field that the object
 * does not have fails with -ENODATA and stores nothing. What a reader
 * filled in reads like any other value: a size and a hash that follow from
 * other fields, and a flag that is cleared, a file that is not read-only,
 * extended attributes there are none of, the flags of the partition of a
 * regular file, which are 0 and false, and the empty label of a file
 * system that has none, where the features of the manifest say so. A
 * writer leaves these out again. A value that a reader filled in and that
 * a caller hands back to a setter counts as stated from then on, as any
 * value a caller sets.
 *
 * The object keeps a copy of every string and of all bytes it is given,
 * and takes the contents objects it is given. It lends its own contents
 * objects, see uapi16_file_object_contents_object().
 */
typedef struct uapi16_file_object uapi16_file_object;

/**
 * Summary: create and set the options of a manifest writer
 *
 * A uapi16_manifest_options holds the options of a manifest writer: the
 * features that the manifest records, and whether the writer syncs a new
 * file. uapi16_manifest_options_new() creates options, and
 * uapi16_manifest_options_free() frees them. A writer copies the options
 * that it is created with.
 *
 * Errors:
 *
 * - EINVAL: `options` is NULL, or one of the `ret_` arguments is NULL.
 * - ECHILD: The function was called in the child of a fork(2) with an
 *   object that the parent created.
 */
typedef struct uapi16_manifest_options uapi16_manifest_options;

/**
 * Summary: get the counts of a written manifest
 *
 * A uapi16_manifest_report counts what a manifest lists, per file object,
 * so a file with three names counts three times.
 * uapi16_manifest_writer_finish_signed_part(),
 * uapi16_manifest_writer_finish() and
 * uapi16_manifest_writer_finish_unsigned() create one, and
 * uapi16_manifest_report_free() frees it. Any thread can read a report,
 * and so can the child of a fork(2).
 *
 * Errors:
 *
 * - EINVAL: `report` is NULL, or one of the `ret_` arguments is NULL.
 */
typedef struct uapi16_manifest_report uapi16_manifest_report;

/**
 * Summary: write the manifest of a tree of files
 *
 * A uapi16_manifest_writer collects the file objects of a manifest, and
 * writes the manifest once it has them all.
 * uapi16_manifest_writer_create_at() and uapi16_manifest_writer_open()
 * create one, and uapi16_manifest_writer_free() frees it.
 *
 * The functions must be called in this order:
 *
 * - uapi16_manifest_writer_add_object() any number of times, and
 *   uapi16_manifest_writer_add_tree() at most once.
 * - For a signed manifest, uapi16_manifest_writer_finish_signed_part(),
 *   then uapi16_manifest_writer_add_signature() for each signature.
 * - uapi16_manifest_writer_finish(), or
 *   uapi16_manifest_writer_finish_unsigned() for a manifest that ends up
 *   unsigned.
 *
 * A call out of order fails with EINVAL and changes nothing.
 * uapi16_manifest_writer_set_verifier() must be called before the manifest
 * is finished, and uapi16_manifest_writer_set_max_signatures() before the
 * first signature object is added.
 *
 * The manifest lists its file objects in code point order, whatever the order
 * in which they were added, and declares that order. A file object that is
 * equal to one that was added before, field by field, is listed once. If two
 * different files are added under the same name, such as a directory and a
 * regular file, uapi16_manifest_writer_finish() fails with EEXIST. A directory
 * that is added more than once is described by its first file object, see
 * uapi16_manifest_writer_add_object() below.
 *
 * An add that fails leaves the writer unchanged. The exception is a failed
 * walk, see uapi16_manifest_writer_add_tree() below.
 *
 * Return value: On failure, the functions that take `reterr_error` also
 * store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
 * kind is the one given in parentheses after the errno below. The caller
 * frees it with uapi16_error_free().
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `writer` or `options` is NULL,
 *   or one of the `ret_` arguments is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
 *   pointer that is not NULL, such as an error that was not freed. In that
 *   case, the function stores no error.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 * - ESTALE (UAPI16_ERROR_ENDED): The writer is finished, or an earlier
 *   walk, write or callback failed and ended it. A later call to a finish
 *   function returns the result of the first instead.
 * - UAPI16_ERROR_IO: uapi16_manifest_writer_create_at(),
 *   uapi16_manifest_writer_add_object(), uapi16_manifest_writer_add_tree(),
 *   uapi16_manifest_writer_finish_signed_part(),
 *   uapi16_manifest_writer_finish() and
 *   uapi16_manifest_writer_finish_unsigned() can also fail with any error of
 *   the system calls that they use to create, read, write, sync and name
 *   files, such as open(2), read(2), write(2) and fsync(2). The kind of such
 *   an error is UAPI16_ERROR_IO.
 * - UAPI16_ERROR_CALLBACK: If a callback of the writer or of its verifier
 *   fails, the function that ran it fails with the errno that the callback
 *   returned. The kind of such an error is UAPI16_ERROR_CALLBACK. The writer
 *   is ended, and the new file of uapi16_manifest_writer_create_at() is
 *   removed. See uapi16_signed_part_fn_t(3) and uapi16_verify_fn_t(3).
 *
 * Notes: While it builds the manifest, the writer keeps its records in a
 * temporary file. For uapi16_manifest_writer_create_at(), this is an
 * O_TMPFILE file in the directory of the new file, see open(2). For
 * uapi16_manifest_writer_open(), and where the file system of the new file
 * has no O_TMPFILE, such as FAT, exFAT and NFS, it is in the directory that
 * the environment variable TMPDIR names, or in /var/tmp. That directory
 * needs room for the manifest, and the caller must trust it, since whoever
 * controls it can change the manifest. If the file system of that
 * directory has no O_TMPFILE either, the writer refuses a temporary file
 * that other users can access, and the add that needs the file fails with
 * EIO.
 *
 * On FAT, a file cannot be larger than 4 GiB. So a manifest file on FAT
 * holds about 20 million file objects at most, and a temporary file on FAT
 * about 30 million, fewer if files have several names. Beyond that, the
 * add or uapi16_manifest_writer_finish() fails with EFBIG.
 */
typedef struct uapi16_manifest_writer uapi16_manifest_writer;

/**
 * Summary: read a manifest record by record
 *
 * A uapi16_reader reads a manifest record by record. It checks each record
 * against the rules of the specification, including that the file objects
 * below a directory follow it directly, in the order that the manifest
 * declares.
 *
 * uapi16_reader_open(), uapi16_reader_open_memory() and
 * uapi16_reader_new() create a reader, and uapi16_reader_free() frees it.
 * uapi16_reader_set_signed_part_fn(), uapi16_reader_set_verifier(),
 * uapi16_reader_set_verify_flags() and uapi16_reader_set_max_signatures()
 * configure it, and must be called before the first read.
 *
 * uapi16_reader_next() returns UAPI16_READ_ROOT once it has read the root,
 * then UAPI16_READ_FILE for each file object, and UAPI16_READ_END once it
 * has read and checked the trailer. If signature objects follow the file
 * objects, it returns UAPI16_READ_SIGNATURES_BEGIN before them. The caller
 * can then read them with uapi16_reader_next_signature(), or call
 * uapi16_reader_next() again, which reads and checks them without
 * returning them.
 *
 * The library does not verify signatures itself. Until a read returns
 * UAPI16_READ_END, the manifest may be incomplete. A caller that needs a
 * signed manifest must set a verifier with uapi16_reader_set_verifier().
 * With a verifier, UAPI16_READ_END means that the manifest is complete and
 * that the verifier accepted it. Without one, it means only that the
 * manifest is complete, and a manifest that ends without
 * UAPI16_READ_SIGNATURES_BEGIN has no signature objects.
 *
 * As the reader reads the signed part of the manifest, the bytes that its
 * signatures cover, it passes them to the callback of
 * uapi16_reader_set_signed_part_fn() and to the verifier.
 *
 * A read that fails ends the reader. Every later call to
 * uapi16_reader_next(), uapi16_reader_next_signature() and
 * uapi16_reader_feed() then fails with ESTALE. A failure with -EAGAIN does
 * not end the reader.
 *
 * Return value: On failure, the functions that take `reterr_error` also
 * store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
 * kind is the one given in parentheses after the errno below. The caller
 * frees it with uapi16_error_free().
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reader` is NULL, or one of
 *   the `ret_` arguments is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
 *   pointer that is not NULL, such as an error that was not freed. In that
 *   case, the function stores no error.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 * - UAPI16_ERROR_IO: uapi16_reader_next() and
 *   uapi16_reader_next_signature() can also fail with any error of read(2).
 *   The kind of such an error is UAPI16_ERROR_IO.
 * - UAPI16_ERROR_CALLBACK: If a callback of the reader or of its verifier
 *   fails, uapi16_reader_next() and uapi16_reader_next_signature() fail
 *   with the errno that the callback returned. The kind of such an error is
 *   UAPI16_ERROR_CALLBACK. See uapi16_signed_part_fn_t(3) and
 *   uapi16_verify_fn_t(3).
 *
 * Notes:
 *
 * A reader keeps at most one record and a buffer of 64 KiB in memory,
 * whatever the size of the manifest. It reads its input once, from start
 * to end, so the input can be a pipe.
 *
 * The reader does not compare the file objects that share an inode token,
 * see uapi16_file_object_inode_token(). A caller that turns the file
 * objects with the same token into hard links of one file must compare
 * each of them with the first file object that has the token, and refuse
 * one that differs in type, mode, owner, size or hash. Otherwise a later
 * name gets the first one's file, whatever its own file object states.
 *
 * Examples:
 *
 * The following program prints the number of regular files that a
 * manifest lists, and the sum of the sizes that the manifest records for
 * them. It sets no verifier, so it reads any complete manifest, signed or
 * not.
 *
 * ```c
 * #include <fcntl.h>
 * #include <inttypes.h>
 * #include <stdio.h>
 * #include <stdlib.h>
 * #include <string.h>
 * #include <sys/stat.h>
 * #include <unistd.h>
 * #include <uapi16.h>
 *
 * int
 * main(int argc, char *argv[])
 * {
 *     int fd, r;
 *     uint32_t type;
 *     uint64_t size, files = 0, bytes = 0;
 *     uapi16_error *error = NULL;
 *     uapi16_reader *reader = NULL;
 *     uapi16_file_object *object = NULL;
 *
 *     if (argc != 2) {
 *         fprintf(stderr, "Usage: %s MANIFEST\n", argv[0]);
 *         exit(EXIT_FAILURE);
 *     }
 *
 *     fd = open(argv[1], O_RDONLY | O_CLOEXEC);
 *     if (fd == -1) {
 *         perror("open");
 *         exit(EXIT_FAILURE);
 *     }
 *
 *     r = uapi16_reader_open(fd, &reader, &error);
 *     while (r >= 0) {
 *         r = uapi16_reader_next(reader, &object, &error);
 *         if (r == UAPI16_READ_END)
 *             break;
 *         if (r != UAPI16_READ_FILE)
 *             continue;
 *         if (uapi16_file_object_type(object, &type) < 0
 *             || !S_ISREG(type))
 *             continue;
 *         files++;
 *         if (uapi16_file_object_size(object, &size) == 0)
 *             bytes += size;
 *     }
 *     if (r < 0) {
 *         const char *message = strerror(-r);
 *
 *         if (error != NULL)
 *             message = uapi16_error_message(error);
 *         fprintf(stderr, "%s: %s\n", argv[1], message);
 *         exit(EXIT_FAILURE);
 *     }
 *
 *     printf("%" PRIu64 " regular files, %" PRIu64 " bytes\n",
 *            files, bytes);
 *
 *     uapi16_file_object_free(object);
 *     uapi16_reader_free(reader);
 *     close(fd);
 *     exit(EXIT_SUCCESS);
 * }
 * ```
 *
 * See also: fsmanifest(1)
 */
typedef struct uapi16_reader uapi16_reader;

/**
 * Summary: compute SHA-256 hashes
 *
 * Computes the SHA-256 hash of data that comes in pieces, such as the data
 * of a file while it is copied into an image. Made by
 * uapi16_sha256_context_new(), and freed by uapi16_sha256_context_free().
 *
 * It is for the hashes a manifest records, of the data of files, and for
 * what a caller checks against them. It is no digest to sign or to verify
 * a signature with: a signer signs the signed part itself, see
 * uapi16_reader_set_signed_part_fn().
 */
typedef struct uapi16_sha256_context uapi16_sha256_context;

/**
 * Summary: create, get and set signature objects
 *
 * A uapi16_signature_object holds a signature over the signed part of a
 * manifest, see uapi16_reader_set_signed_part_fn(). It also holds the
 * name of its mechanism, such as "pkcs7", and data that identifies the
 * key, such as its fingerprint. A manifest can carry several signature
 * objects after its file objects. uapi16_signature_object_new() creates
 * one, uapi16_reader_next_signature() reads one, and
 * uapi16_signature_object_free() frees it. The library reads and writes
 * signature objects, but does not create or verify signatures itself.
 *
 * No signature covers a signature object. Anyone can add, change or remove
 * its mechanism, its key and its extension fields without breaking a
 * signature. The key only helps to pick the certificate to verify a
 * signature with, and the extension fields must not carry anything that a
 * signature is meant to vouch for. Metadata that a signature should cover,
 * such as the purpose of a manifest, belongs in the root, which is signed,
 * see uapi16_file_object_add_extension().
 *
 * A setter stores what it is given, and checks only its arguments. A
 * writer checks the whole object when it writes it.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `signature` is NULL, or one of
 *   the `ret_` arguments is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
 *   pointer that is not NULL, such as an error that was not freed. In that
 *   case, the function stores no error.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 *
 * Notes: A key that signs manifests should sign nothing else. Nothing in a
 * signature of the mechanism "pkcs7" marks it as the signature of a
 * manifest, so a detached CMS signature by the same key over the same
 * bytes for another purpose, such as for a kernel module, verifies as a
 * signature of the manifest.
 */
typedef struct uapi16_signature_object uapi16_signature_object;

/**
 * Summary: write a manifest record by record
 *
 * A uapi16_writer writes a manifest record by record, for a caller that
 * already has its file objects in manifest order: each directory directly
 * followed by everything below it, and the entries of a directory sorted
 * by the bytes of their names.
 *
 * uapi16_writer_open() creates a writer, and uapi16_writer_free() frees it.
 * uapi16_writer_set_signed_part_fn(), uapi16_writer_set_verifier() and
 * uapi16_writer_set_max_signatures() configure it. uapi16_writer_begin()
 * then writes the root, or uapi16_writer_begin_signatures() lets the
 * writer continue after a signed part that the caller wrote itself.
 * uapi16_writer_write_file() writes the file objects,
 * uapi16_writer_write_signature() the signature objects, and
 * uapi16_writer_finish() the trailer.
 *
 * With a root whose order is UAPI16_ORDER_NONE, the manifest declares no
 * order, and the file objects are written in the caller's order.
 * Everything below a directory must still follow it directly.
 *
 * Each function writes its record before it returns. The writer uses no
 * temporary file. A writer that is freed before it is finished leaves a
 * manifest without a trailer, which a reader rejects. A write that fails
 * ends the writer, and so does a callback that fails. Every later call
 * except uapi16_writer_free() then fails with ESTALE.
 *
 * Return value: On failure, the functions that take `reterr_error` also
 * store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
 * kind is the one given in parentheses after the errno below. The caller
 * frees it with uapi16_error_free().
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `writer` is NULL, or one of
 *   the `ret_` arguments is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
 *   pointer that is not NULL, such as an error that was not freed. In that
 *   case, the function stores no error.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 * - ESTALE (UAPI16_ERROR_ENDED): The writer is finished, or an earlier
 *   write or callback failed and ended it. A later call to a finish
 *   function returns the result of the first instead. The error of a
 *   failed write describes that failure, with its record.
 * - UAPI16_ERROR_IO: uapi16_writer_begin(), uapi16_writer_write_file(),
 *   uapi16_writer_write_signature(), uapi16_writer_finish() and
 *   uapi16_writer_finish_unsigned() can also fail with any error of
 *   write(2). The kind of such an error is UAPI16_ERROR_IO.
 * - UAPI16_ERROR_CALLBACK: If a callback of the writer or of its verifier
 *   fails, the function that ran it fails with the errno that the callback
 *   returned, and the writer is ended. The kind of such an error is
 *   UAPI16_ERROR_CALLBACK. See uapi16_signed_part_fn_t(3) and
 *   uapi16_verify_fn_t(3).
 */
typedef struct uapi16_writer uapi16_writer;

/**
 * uapi16_add_flags_t holds a set of uapi16_add_flag_t flags, combined with
 * bitwise OR.
 */
typedef uint64_t uapi16_add_flags_t;

/**
 * A uapi16_signed_part_fn_t receives a piece of the signed part of a
 * manifest: the `size` bytes at `data`, which are valid only during the
 * call. `userdata` is the pointer that was passed with the callback.
 * uapi16_reader_set_signed_part_fn() describes the pieces that a reader
 * passes, and uapi16_writer_set_signed_part_fn() and
 * uapi16_manifest_writer_set_signed_part_fn() those of a writer.
 *
 * Return value: The callback returns 0, or another nonnegative number, on
 * success, or a negative errno value on failure. A failure ends the reader
 * or the writer, and the function that ran the callback fails with that
 * errno and the kind UAPI16_ERROR_CALLBACK.
 *
 * Errors: If the callback fails, the function that ran it fails with the
 * errno that the callback returned, except in these cases:
 *
 * - EIO (UAPI16_ERROR_CALLBACK): The callback returned -EAGAIN,
 *   -EWOULDBLOCK or -EINTR, or a number below -4095. The message of the
 *   error states what the callback returned.
 */
typedef int (*uapi16_signed_part_fn_t)(const void *data, size_t size, void *userdata);

/**
 * A uapi16_verify_fn_t checks the signature object `signature` against
 * the signed part of the manifest, which the verifier has received in
 * full, and stores its verdict in `*ret_verdict`. `*ret_verdict` holds
 * UAPI16_VERDICT_BAD when the call starts. `userdata` is the pointer that
 * was passed with the verifier.
 *
 * `signature` is valid only during the call. The callback may read it with
 * the getters of uapi16_signature_object(3), but must not change or free
 * it. Its strings are as in the manifest and can contain control
 * characters, so a callback that prints one must escape it.
 *
 * Return value: The callback returns 0, or another nonnegative number, on
 * success, or a negative errno value on failure. A failure ends the reader
 * or the writer, and the function that ran the callback fails with that
 * errno and the kind UAPI16_ERROR_CALLBACK.
 *
 * Errors:
 *
 * - EIO (UAPI16_ERROR_CALLBACK): The callback returned -EAGAIN,
 *   -EWOULDBLOCK or -EINTR, or a number below -4095. The message of the
 *   error states what the callback returned.
 * - EOPNOTSUPP (UAPI16_ERROR_CALLBACK): The callback stored a verdict that
 *   this version of the library does not define.
 */
typedef int (*uapi16_verify_fn_t)(const uapi16_signature_object *signature,
                                  void *userdata,
                                  uapi16_verdict_t *ret_verdict);

/**
 * Summary: callbacks of a signature verifier
 *
 * A uapi16_verifier_ops_t holds the callbacks of a verifier, which
 * uapi16_reader_set_verifier(), uapi16_writer_set_verifier() and
 * uapi16_manifest_writer_set_verifier() set. `signed_part` receives the
 * signed part of the manifest, and `verify` checks each signature object
 * against it and returns its verdict. The library does not create or
 * verify signatures itself. The verifier does, with keys that the caller
 * trusts.
 *
 * The callbacks receive the `userdata` that was passed to the function
 * that set the verifier, which the struct does not hold. That function
 * copies the struct, so one static uapi16_verifier_ops_t can serve every
 * reader and writer.
 *
 * A later version of the library can add callbacks at the end of the
 * struct. A NULL callback is not called. The functions that take the
 * struct also take its size, and the caller passes sizeof() of its struct.
 * A function that takes a smaller struct from an earlier uapi16.h treats
 * the missing callbacks as NULL, and fails with E2BIG for a larger struct
 * from a later uapi16.h that sets a callback this version does not know.
 *
 * Notes: A callback runs inside a function of the library, on the calling
 * thread. It may use the library on other objects, such as
 * uapi16_sha256_context_update() on a hash that it computes. It must not
 * use the reader or the writer that runs it, including its free function,
 * or anything that object owns, such as the root of a reader, or anything
 * that the running function was given or stores into, such as
 * `*ret_object`, except the signature object that `verify` is given. A
 * callback must return normally, not through longjmp(3). A C++ exception
 * that leaves a callback aborts the process.
 */
typedef struct {
        /**
         * Receives the signed part of the manifest piece by piece, see
         * uapi16_signed_part_fn_t. A reader needs it. A writer calls it only if
         * the verifier was set before the writer wrote the signed part.
         */
        uapi16_signed_part_fn_t signed_part;
        /**
         * Checks a signature object and stores its verdict, see
         * uapi16_verify_fn_t. A reader and a writer need it.
         */
        uapi16_verify_fn_t verify;
} uapi16_verifier_ops_t;

/**
 * uapi16_verify_flags_t holds a set of uapi16_verify_flag_t flags,
 * combined with bitwise OR.
 */
typedef uint64_t uapi16_verify_flags_t;

/**
 * An extension field of an object: a name of the form x<Vendor>Foobar,
 * such as "xAmutableQuarry", and its value, one JSON value as text, as
 * uapi16_file_object_extension() hands it out and
 * uapi16_file_object_set_extensions() takes it. The strings that an object
 * hands out belong to it.
 */
typedef struct {
        /**
         * The name.
         */
        const char *name;
        /**
         * The value, JSON text, which a NUL ends.
         */
        const char *value;
} uapi16_extension_t;

/**
 * A SHA-256 hash.
 */
typedef union {
        uint8_t bytes[UAPI16_SHA256_SIZE];
        uint64_t qwords[UAPI16_SHA256_QWORDS];
} uapi16_sha256_digest_t;

/**
 * The token of a file, see uapi16_file_object_set_inode_token().
 */
typedef uint64_t uapi16_inode_token_t;

/**
 * An extended attribute of the user namespace, as
 * uapi16_file_object_user_xattr() hands it out and
 * uapi16_file_object_set_user_xattrs() takes it. The name and the value
 * that a file object hands out belong to it.
 */
typedef struct {
        /**
         * The name, without "user." in front.
         */
        const char *name;
        /**
         * The value, which no NUL ends.
         */
        const void *value;
        /**
         * How many bytes the value has.
         */
        size_t size;
} uapi16_xattr_t;

/**
 * Flags or attributes as bits: those that an object says something about,
 * and those of them that are set. A bit of `set` that is not in `stated`
 * means nothing.
 */
typedef struct {
        /**
         * The bits the object says something about.
         */
        uint64_t stated;
        /**
         * Those of them that are set.
         */
        uint64_t set;
} uapi16_flags_t;

/**
 * A set of uapi16_accept_flag_t: their bitwise OR.
 */
typedef uint64_t uapi16_accept_flags_t;

/**
 * One place the data of a file object can be taken from, as
 * uapi16_file_object_next_source() hands it out: a contents object, or
 * for a regular file without any, the file of its own name, which the
 * specification implies. It says where the data is, how it is stored, and
 * the plan to take it: read [stored_offset, stored_offset + stored_size)
 * and check it against stored_sha256, decode it where the source has an
 * encoding and check all of that against decoded_size and decoded_sha256,
 * take [cut_offset, cut_offset + data_size) of it and check that against
 * data_sha256. A size the mask doesn't have reaches to the end, and a hash
 * it doesn't have checks nothing. Each hash is in the plan once, so a
 * caller that checks each one it has checks nothing twice.
 *
 * | Source | Read | stored_sha256 | Decode | Cut | data_sha256 | Flag |
 * |---|---|---|---|---|---|---|
 * | encoded | all of it | encodedSha256 | yes | the data | the object's | CUT |
 * | unencoded, with a hash of the object, or a literal | the data | the hash of all of it where the data is all of it, else the object's | no | none | the object's, unless stored_sha256 is it | RANGE |
 * | unencoded, without, with a hash of all of it | all of it | originalSha256 | no | the data | none | CUT |
 * | unencoded, without any hash | the data | none | no | none | none | RANGE |
 *
 * decoded_size and decoded_sha256 are originalSize and originalSha256 of
 * an encoded source, the hash where it is not that of the data. The data
 * starts at `offset` in the decoded source, which is stored_offset +
 * cut_offset, and is data_size long. A consumer that hands the work to
 * systemd-pull passes those as --source-offset and --source-size.
 *
 * UAPI16_SOURCE_FLAG_RANGE is set where the data is known to be a part of the
 * stored bytes: it starts past 0, or the size of all of them is known and
 * larger. A plan without it reads the stored bytes from their start, as
 * many as stored_size says, and stored_sha256 finds more where the mask
 * has it. UAPI16_SOURCE_FLAG_CUT is set where the plan reads all of the
 * source and the data is not known to be all of what that gives: it starts
 * past 0, or it has a size and all of it has none or another one. Where
 * data_sha256 checks the data, UAPI16_SOURCE_FLAG_CUT is set only where the
 * data is known to be a part, as UAPI16_SOURCE_FLAG_RANGE is: a caller that
 * does not cut keeps all of what it read and decoded, and data_sha256
 * finds more. Without it, a caller that does not cut would keep more than
 * the data and nothing would find it, so the source is refused to it with
 * UAPI16_REFUSED_PART.
 *
 * The reader checks a literal as far as it can without decoding it: the
 * stored bytes against encodedSize and encodedSha256, and those of one
 * without an encoding against originalSize and originalSha256 as well,
 * and against the hash of the object the data in it, from the offset on,
 * as long as the object is. So a caller does not hash a literal without an
 * encoding again. One that decodes a literal checks what that gives
 * against decoded_size, decoded_sha256 and data_sha256 itself, as it does
 * for every source with an encoding.
 *
 * Every plan keeps to these rules, so a caller need not check them:
 *
 * - UAPI16_SOURCE_FLAG_RANGE comes neither with an encoding nor with
 *   UAPI16_SOURCE_FLAG_CUT.
 * - A plan with UAPI16_SOURCE_FLAG_CUT has stored_offset 0, and one without
 *   it cut_offset 0. So at most one of the two is not 0, and with neither
 *   flag both are 0: the data starts at the start of the source, as it
 *   does for the implied one.
 * - Only a source with an encoding has decoded_size and decoded_sha256.
 * - A literal without an encoding has stored_size and data_size, and
 *   cut_offset 0: its data is [stored_offset, stored_offset + stored_size)
 *   of the literal. An encoded one has stored_offset 0 and stored_size.
 *   The bytes to read lie inside the literal, or the source is refused
 *   with UAPI16_REFUSED_SHORT_LITERAL, whatever the caller takes.
 *
 * The caller opens a file source below the directory of the manifest
 * itself, and nowhere else: with openat2() and RESOLVE_BENEATH,
 * RESOLVE_NO_SYMLINKS and RESOLVE_NO_MAGICLINKS, and with O_RDONLY,
 * O_NONBLOCK, O_NOCTTY and O_CLOEXEC, so that a FIFO there can't block the
 * open. A symbolic link planted in the directory could otherwise make a
 * privileged copy read what the planter can't. Then fstat() says whether
 * it is a regular file of a size that fits: for an unencoded source at
 * least offset + data_size long, and original_size long where the mask
 * has that, and for an encoded one encoded_size long where the mask has
 * that. A caller that looks at the file with O_PATH first passes O_PATH
 * with O_CLOEXEC alone: openat2() fails with EINVAL where O_PATH comes
 * with another flag than O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW and, since
 * Linux 7.2, O_EMPTYPATH.
 *
 * The strings, the literal and the header fields belong to the object.
 * They live until its contents objects or its name are set again, a
 * reader fills it again, or it is freed. The hashes are values. The copy
 * of the value of a header field that the object keeps is overwritten
 * with zeroes when it goes, as it can carry a credential, see
 * uapi16_http_header_t.
 *
 * New fields go at the end, each with a new UAPI16_SOURCE_HAS_* bit. The
 * caller passes the size of its struct to the call that fills it, and
 * tests the bit of a field, never its value.
 */
typedef struct {
        /**
         * UAPI16_SOURCE_HAS_* of the fields the library filled in.
         */
        uint64_t mask;
        /**
         * Always: the number of its contents object, counting from 0, and 0
         * for the implied source.
         */
        size_t index;
        /**
         * Always: a uapi16_source_kind_t.
         */
        uapi16_source_kind_t kind;
        /**
         * Always: UAPI16_SOURCE_FLAG_IMPLIED, UAPI16_SOURCE_FLAG_RANGE and
         * UAPI16_SOURCE_FLAG_CUT.
         */
        uint64_t flags;
        /**
         * Always: why the caller can't take it, or UAPI16_REFUSED_NONE.
         */
        uapi16_refused_t refused;
        /**
         * UAPI16_SOURCE_HAS_FILE: the path of the file of a source of
         * UAPI16_SOURCE_KIND_FILE, relative to the directory of the manifest. It
         * is UTF-8 without a NUL or another control character, at most
         * UAPI16_NAME_MAX bytes long, and none of its components is "", "." or
         * "..".
         */
        const char *file;
        /**
         * UAPI16_SOURCE_HAS_URL: the URL of a source of UAPI16_SOURCE_KIND_URL,
         * an absolute URI of any scheme.
         */
        const char *url;
        /**
         * UAPI16_SOURCE_HAS_URL: how many header fields the HTTP requests for
         * the data have, see uapi16_file_object_source_http_header().
         */
        size_t n_http_headers;
        /**
         * UAPI16_SOURCE_HAS_LITERAL: the bytes of a source of
         * UAPI16_SOURCE_KIND_LITERAL, as they are stored.
         */
        const void *literal;
        /**
         * UAPI16_SOURCE_HAS_LITERAL: how many there are.
         */
        size_t literal_size;
        /**
         * UAPI16_SOURCE_HAS_ENCODING: the HTTP content coding the data is
         * stored in.
         */
        const char *encoding;
        /**
         * UAPI16_SOURCE_HAS_ENCODED_SIZE: the size of all of it as it is
         * stored.
         */
        uint64_t encoded_size;
        /**
         * UAPI16_SOURCE_HAS_ENCODED_SHA256: the hash of that.
         */
        uapi16_sha256_digest_t encoded_sha256;
        /**
         * UAPI16_SOURCE_HAS_ORIGINAL_SIZE: the size of all of the decoded
         * data, of which the data of the file object can be a part.
         */
        uint64_t original_size;
        /**
         * UAPI16_SOURCE_HAS_ORIGINAL_SHA256: the hash of that.
         */
        uapi16_sha256_digest_t original_sha256;
        /**
         * Always: where the data starts in the decoded source, and so in the
         * file of an unencoded one.
         */
        uint64_t offset;
        /**
         * Always: where the bytes to read start in the stored bytes.
         */
        uint64_t stored_offset;
        /**
         * UAPI16_SOURCE_HAS_STORED_SIZE: how many there are.
         */
        uint64_t stored_size;
        /**
         * UAPI16_SOURCE_HAS_STORED_SHA256: the hash of exactly those bytes.
         */
        uapi16_sha256_digest_t stored_sha256;
        /**
         * UAPI16_SOURCE_HAS_DECODED_SIZE: the size of all of the decoded
         * bytes, of an encoded source only.
         */
        uint64_t decoded_size;
        /**
         * UAPI16_SOURCE_HAS_DECODED_SHA256: their hash, of an encoded source
         * only.
         */
        uapi16_sha256_digest_t decoded_sha256;
        /**
         * Always: where the data starts in what was read and decoded.
         */
        uint64_t cut_offset;
        /**
         * UAPI16_SOURCE_HAS_DATA_SIZE: how long the data is.
         */
        uint64_t data_size;
        /**
         * UAPI16_SOURCE_HAS_DATA_SHA256: the hash of the data.
         */
        uapi16_sha256_digest_t data_sha256;
} uapi16_source_t;

/**
 * A header field of the HTTP requests for the data at the URL of a
 * contents object, as uapi16_contents_object_http_header() hands it out
 * and uapi16_contents_object_set_http_headers() takes it. The strings that
 * a contents object hands out belong to it. A value can carry a
 * credential, so the library overwrites the copies an object keeps with
 * zeroes before it frees them. Copies elsewhere are not overwritten:
 * those of the caller, those in the buffers a reader reads a manifest
 * into and in those of its JSON parser, what a writer writes, and the
 * records a manifest writer sorts.
 */
typedef struct {
        /**
         * The name of the field.
         */
        const char *name;
        /**
         * Its value.
         */
        const char *value;
} uapi16_http_header_t;

/**
 * A UUID, as the fields fsUUID, gptUuid, gptTypeUuid and gptDiskUuid carry
 * one.
 */
typedef union {
        uint8_t bytes[UAPI16_UUID_SIZE];
        uint64_t qwords[UAPI16_UUID_QWORDS];
} uapi16_uuid_t;

/**
 * gptFlags: the attribute field of a GPT partition entry, all 64 bits of
 * it. Bits 0 to 2 are defined by UEFI, bits 3 to 47 are reserved, and bits
 * 48 to 63 are defined by the partition type. uapi16_gpt_flag_t names the
 * three of the latter that a field of a file object stands for.
 */
typedef uint64_t uapi16_gpt_flags_t;

/**
 * The number that is no token, see uapi16_file_object_set_inode_token().
 */
#define UAPI16_INODE_TOKEN_NONE 0

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * uapi16_manifest_options_new() creates options with the default features
 * and with syncing off, and stores them in `*ret_options`. The default
 * features are those of a manifest that lists none: UAPI16_FEATURE_MODE,
 * UAPI16_FEATURE_UID, UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE,
 * UAPI16_FEATURE_SHA256, UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_DEVICE and
 * UAPI16_FEATURE_HARDLINK.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_manifest_options_new(uapi16_manifest_options **ret_options);

/**
 * uapi16_manifest_options_set_features() sets the features that the
 * manifest records to the `n_features` features at `features`, and no
 * others. If `features` is NULL or `n_features` is 0, the manifest records
 * no features. A feature that is listed twice counts once. On failure, the
 * options are unchanged. The partition features, see
 * uapi16_feature_name(3), are accepted here, but
 * uapi16_manifest_writer_create_at() and uapi16_manifest_writer_open()
 * refuse options that record them.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: The list contains UAPI16_FEATURE_NONE or a number above
 *   INT_MAX.
 * - EOPNOTSUPP: The list contains a feature that this version of the
 *   library does not define, and no value that fails with EINVAL.
 */
UAPI16_NODISCARD
int uapi16_manifest_options_set_features(uapi16_manifest_options *options,
                                         const uapi16_feature_t *features,
                                         size_t n_features);

/**
 * uapi16_manifest_options_add_feature() adds the feature `feature` to the
 * features that the manifest records.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `feature` is UAPI16_FEATURE_NONE or a number above INT_MAX.
 * - EOPNOTSUPP: `feature` is a feature that this version of the library
 *   does not define.
 */
UAPI16_NODISCARD
int uapi16_manifest_options_add_feature(uapi16_manifest_options *options,
                                        uapi16_feature_t feature);

/**
 * uapi16_manifest_options_remove_feature() removes the feature `feature`
 * from the features that the manifest records. A feature that this
 * version of the library does not define cannot be recorded, so removing
 * it has no effect.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `feature` is UAPI16_FEATURE_NONE or a number above INT_MAX.
 */
UAPI16_NODISCARD
int uapi16_manifest_options_remove_feature(uapi16_manifest_options *options,
                                           uapi16_feature_t feature);

/**
 * uapi16_manifest_options_set_sync() sets whether
 * uapi16_manifest_writer_finish() syncs the new file of
 * uapi16_manifest_writer_create_at() and its directory before it returns.
 * By default it does not. The writer never syncs the file descriptor of
 * uapi16_manifest_writer_open(). Its caller must sync it if needed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_manifest_options_set_sync(uapi16_manifest_options *options, bool sync);

/**
 * uapi16_manifest_options_free() frees `options`. `options` may be NULL.
 *
 * Return value: NULL.
 */
uapi16_manifest_options *uapi16_manifest_options_free(uapi16_manifest_options *options);

/**
 * uapi16_manifest_writer_create_at() creates a writer that writes a new
 * manifest file named `name` in the directory `dir_fd`, with the options in
 * `options`, and stores it in `*ret_writer`. The file appears when
 * uapi16_manifest_writer_finish() gives it its name, with the whole
 * manifest in it. Until then no file has the name, and a writer that is
 * freed instead leaves nothing behind. After
 * uapi16_manifest_writer_finish_signed_part(), the file holds the signed
 * part.
 *
 * The writer uses `dir_fd` until uapi16_manifest_writer_free() returns,
 * and never closes it. The caller must keep `dir_fd` open until then. The
 * options can be freed once the function returns.
 *
 * `name` is a path and need not be UTF-8. A name with more than one
 * component names a file in a directory below `dir_fd`. The writer opens
 * the intermediate directories one at a time, without following symbolic
 * links, and creates the file in the directory of the last component. For
 * a file in a directory that is not below `dir_fd`, the caller opens that
 * directory and passes it as `dir_fd`.
 *
 * uapi16_manifest_writer_create_at() never replaces a file. The writer
 * checks again that the name is free when the file gets it. To write over
 * a file, the caller opens it and uses uapi16_manifest_writer_open().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is NULL, or names no
 *   file below `dir_fd`: it is empty or absolute, ends in a slash, "." or
 *   "..", or has "." or ".." as an intermediate component.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `options` record a partition
 *   feature, see uapi16_feature_name(3). uapi16_error_feature() returns
 *   it.
 * - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `dir_fd` is negative.
 * - EEXIST (UAPI16_ERROR_EXISTS): A file named `name` exists.
 * - ELOOP (UAPI16_ERROR_IO): An intermediate component is a symbolic link.
 * - ENOTDIR (UAPI16_ERROR_IO): An intermediate component is not a
 *   directory.
 *
 * Notes: On a file system without O_TMPFILE, such as FAT, exFAT and NFS,
 * the new file has a temporary name in its directory until
 * uapi16_manifest_writer_finish() gives it its name. If the process dies
 * before then, the file stays behind under that name.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_create_at(const uapi16_manifest_options *options,
                                     int dir_fd,
                                     const char *name,
                                     uapi16_manifest_writer **ret_writer,
                                     uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_open() creates a writer that writes a manifest to
 * the file descriptor `fd`, with the options in `options`, and stores it in
 * `*ret_writer`. The writer writes nothing to `fd` before
 * uapi16_manifest_writer_finish_signed_part(),
 * uapi16_manifest_writer_finish() or
 * uapi16_manifest_writer_finish_unsigned(), and never removes what it has
 * written. The manifest is complete once uapi16_manifest_writer_finish()
 * returns 0.
 *
 * The writer uses `fd` until uapi16_manifest_writer_free() returns, and
 * never closes it. The caller must keep `fd` open until then. The options
 * can be freed once the function returns.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `options` record a partition
 *   feature, see uapi16_feature_name(3). uapi16_error_feature() returns
 *   it.
 * - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `fd` is negative.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_open(const uapi16_manifest_options *options,
                                int fd,
                                uapi16_manifest_writer **ret_writer,
                                uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_add_object() adds the file object `object`. The
 * writer checks it as uapi16_writer_write_file(3) does, except for its
 * position, which uapi16_manifest_writer_finish() checks. An object that
 * the writer refuses is not added. The writer keeps a copy, so the caller
 * can change the object, add it again under another name, or free it.
 *
 * The file object with the empty name is the root. It describes the root
 * directory and its file system, and when the manifest may be used: the
 * window of validity of the root applies to the whole manifest. The
 * manifest records the features of the options, and declares the code
 * point order, whatever order the root declares. The writer refuses a root
 * whose features are neither those of the options nor the default ones (a
 * root that lists no features has the default ones), and a root with a GPT
 * disk UUID. So the root of a reader can be added unchanged if the options
 * record its features.
 *
 * When a directory is added more than once, the first file object
 * describes it, except for the window of validity and the extension
 * fields, which can come from a later one. So adding the root or a
 * directory again after the walk of uapi16_manifest_writer_add_tree() can
 * only give it a window of validity or extension fields. If two file
 * objects of a directory have different windows or different extension
 * fields, uapi16_manifest_writer_finish() fails with EEXIST.
 *
 * File objects with the same inode token are names of one file, and must
 * describe it the same way.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The signed part has already
 *   been written.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): `object` breaks a rule of the
 *   specification, or is a root that the writer refuses.
 *   uapi16_error_manifest_problem() and uapi16_error_field() return the
 *   rule and the field.
 * - ESTALE (UAPI16_ERROR_HARDLINK_MISMATCH): `object` has the inode token
 *   of an object that was added before, but describes the file
 *   differently. uapi16_error_hardlink_path() returns the name of the
 *   earlier object.
 * - EFBIG (UAPI16_ERROR_IO): The temporary file has reached the maximum
 *   file size of its file system, see NOTES.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_add_object(uapi16_manifest_writer *writer,
                                      const uapi16_file_object *object,
                                      uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_add_tree() walks the directory `top_fd` and
 * everything below it as the root of the manifest, and adds what it finds.
 * `flags` is a set of uapi16_add_flag_t flags.
 * uapi16_manifest_writer_add_object() can be called before and after the
 * walk. A writer allows one walk. `top_fd` is used only during the call.
 *
 * The walk records symbolic links and never follows them. It does not
 * cross mount points unless `flags` has UAPI16_ADD_CROSS_MOUNTS, and
 * records a directory that is a mount point as an empty directory. It
 * mounts nothing. An automount point that nothing is mounted on yet is
 * recorded as an empty directory with its own attributes, regardless of
 * the flags.
 *
 * If a file changes while the walk reads it, and its size, its times or
 * its number of links show the change, the walk fails with ESTALE. A
 * change that leaves the size, the times and the number of links alone,
 * such as a write through a shared mapping, goes unnoticed.
 *
 * If the options record UAPI16_FEATURE_FLAG_HIDDEN,
 * UAPI16_FEATURE_FLAG_SYSTEM or UAPI16_FEATURE_FLAG_ARCHIVE, the walk of a
 * tree on a file system without DOS attributes fails before it reads
 * anything, unless `flags` has UAPI16_ADD_ONLY_AVAILABLE_FEATURES, which
 * drops them.
 *
 * To hash a regular file or read its flags, the walk opens it again, which
 * needs O_EMPTYPATH or a mounted /proc. The walk reads the extended
 * attributes of some files through /proc, which must be the proc file
 * system of the kernel. The walk skips the files that the writer itself
 * created.
 *
 * A walk that fails ends the writer, unlike any other add, since a walk
 * cannot be undone. The writer removes its temporary file and the new file
 * of uapi16_manifest_writer_create_at(), so that no manifest of part of a
 * tree is written or signed. Every later call except
 * uapi16_manifest_writer_free() fails with ESTALE. If the walk cannot
 * start at `top_fd`, the writer is unchanged.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `top_fd` is negative.
 * - EOPNOTSUPP (UAPI16_ERROR_INVALID_ARGUMENT): `flags` contains a bit that
 *   this version of the library does not define.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has already walked
 *   a tree, or the signed part has already been written.
 * - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): `top_fd` is not a directory. The
 *   writer is not changed.
 * - ESTALE (UAPI16_ERROR_CHANGED): A file changed while the walk read it,
 *   or was removed after its directory listed it.
 * - ESTALE (UAPI16_ERROR_HARDLINK_MISMATCH): Two names of one inode do not
 *   describe the same file, see uapi16_manifest_writer_add_object().
 * - ELOOP (UAPI16_ERROR_LOOP): A directory contains itself through a
 *   mount, such as a bind mount of one of its parents.
 * - EILSEQ (UAPI16_ERROR_UNWRITABLE_NAME): A name is not UTF-8, and `flags`
 *   does not have UAPI16_ADD_GRACEFUL.
 * - ENAMETOOLONG (UAPI16_ERROR_UNWRITABLE_NAME): A name is longer than
 *   UAPI16_NAME_MAX, and `flags` does not have UAPI16_ADD_GRACEFUL.
 * - EINVAL (UAPI16_ERROR_UNWRITABLE_NAME): A name has a control character
 *   or a Unicode noncharacter, or is otherwise a name that a manifest
 *   cannot hold, and `flags` does not have UAPI16_ADD_GRACEFUL.
 *   uapi16_error_name_problem() returns the reason.
 * - EOPNOTSUPP (UAPI16_ERROR_FEATURE_UNAVAILABLE): A file system of the
 *   walk cannot provide a feature that the options record, and `flags` does
 *   not have UAPI16_ADD_ONLY_AVAILABLE_FEATURES. uapi16_error_feature()
 *   returns the feature.
 * - EFBIG (UAPI16_ERROR_IO): A regular file is larger than 1 TiB, and the
 *   manifest records hashes, or records hard links and the file has more
 *   than one name.
 * - ENOSYS (UAPI16_ERROR_IO): The kernel has no O_EMPTYPATH and no /proc
 *   is mounted, so the walk cannot open a regular file again.
 * - EACCES (UAPI16_ERROR_IO): The walk may not open, list or read a file,
 *   and `flags` does not have UAPI16_ADD_GRACEFUL.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_add_tree(uapi16_manifest_writer *writer,
                                    int top_fd,
                                    uapi16_add_flags_t flags,
                                    uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_set_signed_part_fn() sets `fn` as the callback
 * that receives the signed part of the manifest as the writer writes it,
 * with `userdata` as its last argument. `fn` receives the bytes in order,
 * each byte once, in nonempty pieces of at most UAPI16_RECORD_SIZE_MAX
 * bytes. A signer signs the signed part in `fn`, and adds its signature
 * objects with uapi16_manifest_writer_add_signature(), which
 * uapi16_manifest_writer_finish() writes with the trailer. If
 * uapi16_manifest_writer_finish_signed_part() is not called,
 * uapi16_manifest_writer_finish() or
 * uapi16_manifest_writer_finish_unsigned() writes the signed part, and
 * `fn` receives it there.
 *
 * `fn` runs only inside the function that writes the signed part, and
 * returns and fails as uapi16_signed_part_fn_t(3) describes. If `fn`
 * fails, that function fails with an error of the kind
 * UAPI16_ERROR_CALLBACK. `userdata` must stay valid until that function
 * returns. `fn` must not use the writer, see uapi16_verifier_ops_t(3).
 *
 * A writer with such a callback expects a signature.
 * uapi16_manifest_writer_finish() then fails with ENOKEY if no signature
 * object was added, even if it wrote the signed part itself, see
 * uapi16_manifest_writer_finish_unsigned().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `fn` is NULL.
 * - EINVAL: The writer already has a callback.
 * - EINVAL: The signed part has already been written.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_set_signed_part_fn(uapi16_manifest_writer *writer,
                                              uapi16_signed_part_fn_t fn,
                                              void *userdata);

/**
 * uapi16_manifest_writer_finish_signed_part() writes the signed part of
 * the manifest, the root and the file objects, after the same checks as
 * uapi16_manifest_writer_finish(), and stores a report of what the
 * manifest lists in `*ret_report`, unless `ret_report` is NULL. The report
 * is the one that uapi16_manifest_writer_finish() stores. A caller can
 * refuse an incomplete manifest by its counts before it signs it, for
 * example one from which a walk with UAPI16_ADD_GRACEFUL left files out,
 * see uapi16_manifest_report_entries_omitted().
 *
 * The writer passes the signed part to the callback of
 * uapi16_manifest_writer_set_signed_part_fn() and to its verifier as it
 * writes it.
 *
 * After this, uapi16_manifest_writer_finish() needs a signature object,
 * and uapi16_manifest_writer_finish_unsigned() writes the manifest without
 * one. This also holds for a writer without a callback. A second call
 * writes nothing and runs no callback. It returns the same result as the
 * first, and stores a new report. uapi16_manifest_writer_add_object() and
 * uapi16_manifest_writer_add_tree() fail with EINVAL afterwards.
 *
 * A failure ends the writer. uapi16_manifest_writer_finish(),
 * uapi16_manifest_writer_finish_unsigned() and a second call to this
 * function then return the same error, and every other later call fails
 * with ESTALE. The writer removes its temporary file and the new file of
 * uapi16_manifest_writer_create_at().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EEXIST (UAPI16_ERROR_DUPLICATE): Two different files were added under
 *   the same name, or two file objects of a directory differ in their
 *   windows of validity or their extension fields.
 * - ENOENT (UAPI16_ERROR_MISSING_PARENT): Files were added below a
 *   directory that was not added itself, and the features of the manifest
 *   need its file object.
 * - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): Files were added below a file
 *   that is not a directory.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): A file object is out of place in the
 *   manifest.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): A record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_finish_signed_part(uapi16_manifest_writer *writer,
                                              uapi16_manifest_report **ret_report,
                                              uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_add_signature() adds the signature object
 * `signature`, which uapi16_manifest_writer_finish() writes after the
 * signed part. The writer encodes it now, so a signature object whose
 * record is too large fails here. A signature object that is the same as
 * one that was added before is not added again, and the first one stays.
 * The writer keeps a copy, so the caller can change the signature object,
 * or free it.
 *
 * If the writer has a verifier, see uapi16_manifest_writer_set_verifier(),
 * the writer adds only signature objects for which the verifier returns
 * UAPI16_VERDICT_VERIFIED. The writer adds at most the number of signature
 * objects that uapi16_manifest_writer_set_max_signatures() sets. A
 * duplicate is not passed to the verifier. Neither a duplicate nor a
 * refused object counts toward the maximum.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT):
 *   uapi16_manifest_writer_finish_signed_part() has not been called.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): `signature` breaks a rule of the
 *   specification.
 * - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The writer has a verifier, and
 *   the verifier did not return UAPI16_VERDICT_VERIFIED for `signature`, or
 *   `signature` has a mechanism that is not one of the verifier's.
 * - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The writer has already added
 *   the maximum number of signature objects.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_add_signature(uapi16_manifest_writer *writer,
                                         const uapi16_signature_object *signature,
                                         uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_set_verifier() sets a verifier, the callbacks in
 * `ops`, for every signature object that
 * uapi16_manifest_writer_add_signature() is given from then on, as
 * uapi16_writer_set_verifier(3) does for a uapi16_writer. The writer
 * refuses a signature object for which `ops->verify` does not return
 * UAPI16_VERDICT_VERIFIED, and a signature object whose mechanism is not
 * among the `n_mechanisms` in `mechanisms`. A callback that fails ends the
 * writer, and the new file of uapi16_manifest_writer_create_at() is
 * removed.
 *
 * A verifier that is set before uapi16_manifest_writer_finish_signed_part()
 * receives the signed part there, through `ops->signed_part`, after the
 * callback of uapi16_manifest_writer_set_signed_part_fn(). If
 * `ops->signed_part` is NULL, the verifier must check signatures against
 * the data that the callback of uapi16_manifest_writer_set_signed_part_fn()
 * received. A verifier that is set later receives none of the signed part,
 * and its `ops->signed_part` must be NULL. If the writer finishes without
 * uapi16_manifest_writer_finish_signed_part(),
 * uapi16_manifest_writer_finish() or uapi16_manifest_writer_finish_unsigned()
 * writes the signed part, and the verifier receives it there.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `mechanisms` or `ops` is NULL, or `n_mechanisms` is 0.
 * - EINVAL: A mechanism is NULL, is not UTF-8, or contains a Unicode
 *   noncharacter.
 * - EINVAL: `ops->verify` is NULL.
 * - EINVAL: `size` is smaller than the first version of
 *   uapi16_verifier_ops_t, or larger than PTRDIFF_MAX.
 * - E2BIG: `size` is larger than the uapi16_verifier_ops_t of this library,
 *   and `*ops` sets a field that this library does not know.
 * - EINVAL: The writer already has a verifier.
 * - EINVAL: `ops->signed_part` is not NULL, and the signed part has already
 *   been written.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_set_verifier(uapi16_manifest_writer *writer,
                                        const char *const *mechanisms,
                                        size_t n_mechanisms,
                                        const uapi16_verifier_ops_t *ops,
                                        size_t size,
                                        void *userdata);

/**
 * uapi16_manifest_writer_set_max_signatures() limits to `max` the number
 * of signature objects that the writer adds, as
 * uapi16_writer_set_max_signatures(3) does for a uapi16_writer.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: A signature object has already been added.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_set_max_signatures(uapi16_manifest_writer *writer,
                                              uint64_t max);

/**
 * uapi16_manifest_writer_finish() writes the rest of the manifest: the
 * signed part, unless uapi16_manifest_writer_finish_signed_part() wrote
 * it, then the signature objects and the trailer. It stores a report of
 * what the manifest lists in `*ret_report`, unless `ret_report` is NULL.
 * The new file of uapi16_manifest_writer_create_at() gets its name now. If
 * something fails once the file has its name, such as the sync of its
 * directory, the file keeps the name, and the function fails anyway.
 *
 * After uapi16_manifest_writer_finish_signed_part(), or for a writer with
 * a callback of uapi16_manifest_writer_set_signed_part_fn(),
 * uapi16_manifest_writer_finish() fails with ENOKEY if no signature object
 * was added. It then writes no trailer, and removes the new file of
 * uapi16_manifest_writer_create_at(). To finish without a signature
 * object, call uapi16_manifest_writer_finish_unsigned() instead.
 *
 * The writer is finished afterwards, whether the function succeeded or
 * failed. A later call to uapi16_manifest_writer_finish() or
 * uapi16_manifest_writer_finish_unsigned() writes nothing and returns the
 * same result, with a new report, and every other later call except
 * uapi16_manifest_writer_free() fails with ESTALE. After a failed
 * uapi16_manifest_writer_finish_signed_part(), this function returns the
 * error of that call, and after a failed walk ESTALE.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EEXIST (UAPI16_ERROR_DUPLICATE): Two different files were added under
 *   the same name, or two file objects of a directory differ in their
 *   windows of validity or their extension fields.
 * - EEXIST (UAPI16_ERROR_EXISTS): Another file with the name given to
 *   uapi16_manifest_writer_create_at() was created in the meantime.
 * - ENOENT (UAPI16_ERROR_MISSING_PARENT): Files were added below a
 *   directory that was not added itself, and the features of the manifest
 *   need its file object.
 * - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): Files were added below a file
 *   that is not a directory.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): A file object is out of place in the
 *   manifest.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): A record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 * - ENOKEY (UAPI16_ERROR_UNSIGNED): The writer expects a signature, or
 *   uapi16_manifest_writer_finish_signed_part() was called, and no
 *   signature object was added.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_finish(uapi16_manifest_writer *writer,
                                  uapi16_manifest_report **ret_report,
                                  uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_finish_unsigned() writes the rest of the manifest
 * without a signature object, and stores a report of what the manifest
 * lists in `*ret_report`, unless `ret_report` is NULL. It is for a writer
 * that wrote its signed part with
 * uapi16_manifest_writer_finish_signed_part(), or that has a callback of
 * uapi16_manifest_writer_set_signed_part_fn(), and does not sign after
 * all. For a writer without such a callback, and before
 * uapi16_manifest_writer_finish_signed_part(), it is the same as
 * uapi16_manifest_writer_finish(). The writer is finished afterwards, as
 * after uapi16_manifest_writer_finish().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A signature object was added
 *   with uapi16_manifest_writer_add_signature(). In that case, the writer
 *   is not changed.
 * - EEXIST (UAPI16_ERROR_DUPLICATE): Two different files were added under
 *   the same name, or two file objects of a directory differ in their
 *   windows of validity or their extension fields.
 * - EEXIST (UAPI16_ERROR_EXISTS): Another file with the name given to
 *   uapi16_manifest_writer_create_at() was created in the meantime.
 * - ENOENT (UAPI16_ERROR_MISSING_PARENT): Files were added below a
 *   directory that was not added itself, and the features of the manifest
 *   need its file object.
 * - ENOTDIR (UAPI16_ERROR_NOT_DIRECTORY): Files were added below a file
 *   that is not a directory.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): A file object is out of place in the
 *   manifest.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): A record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 */
UAPI16_NODISCARD
int uapi16_manifest_writer_finish_unsigned(uapi16_manifest_writer *writer,
                                           uapi16_manifest_report **ret_report,
                                           uapi16_error **reterr_error);

/**
 * uapi16_manifest_writer_free() frees `writer`. `writer` may be NULL. A
 * writer that is not finished writes nothing more, and leaves no new file
 * of uapi16_manifest_writer_create_at() behind. What
 * uapi16_manifest_writer_finish_signed_part() wrote to the file descriptor
 * of uapi16_manifest_writer_open() stays there, without a trailer. The
 * function does not close the file descriptor.
 *
 * Return value: NULL.
 */
uapi16_manifest_writer *uapi16_manifest_writer_free(uapi16_manifest_writer *writer);

/**
 * uapi16_manifest_report_files() stores the number of regular files that
 * the manifest lists in `*ret_files`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_manifest_report_files(const uapi16_manifest_report *report,
                                 uint64_t *ret_files);

/**
 * uapi16_manifest_report_directories() stores the number of directories
 * that the manifest lists, the root included, in `*ret_directories`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_manifest_report_directories(const uapi16_manifest_report *report,
                                       uint64_t *ret_directories);

/**
 * uapi16_manifest_report_others() stores the number of other files that
 * the manifest lists in `*ret_others`: symbolic links, FIFOs, device nodes
 * and sockets.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_manifest_report_others(const uapi16_manifest_report *report,
                                  uint64_t *ret_others);

/**
 * uapi16_manifest_report_bytes() stores the total size of the regular files
 * in `*ret_bytes`. The data of a file with several names counts once for
 * each name.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_manifest_report_bytes(const uapi16_manifest_report *report,
                                 uint64_t *ret_bytes);

/**
 * uapi16_manifest_report_entries_omitted() stores in
 * `*ret_entries_omitted` the number of files that the walk of
 * uapi16_manifest_writer_add_tree() left out because of
 * UAPI16_ADD_GRACEFUL, see uapi16_add_flag_t. An omitted directory counts
 * once, whatever it contains.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_manifest_report_entries_omitted(const uapi16_manifest_report *report,
                                           uint64_t *ret_entries_omitted);

/**
 * uapi16_manifest_report_fields_omitted() stores in `*ret_fields_omitted`
 * the number of fields that the walk of uapi16_manifest_writer_add_tree()
 * left out of the file objects because it cannot read their value or a
 * manifest cannot hold it:
 *
 * - the names of owners that the user database does not have
 * - the user and group IDs 65535 and 4294967295
 * - modification times before 1970 or after 2554
 * - the hash of the data of a regular file that a walk with
 *   UAPI16_ADD_GRACEFUL may not read
 * - a file system UUID or volume serial number that the kernel does not
 *   report, see UAPI16_ADD_ONLY_AVAILABLE_FEATURES
 *
 * A field that the file system does not have is not counted, and neither
 * is a field of a feature that UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_manifest_report_fields_omitted(const uapi16_manifest_report *report,
                                          uint64_t *ret_fields_omitted);

/**
 * uapi16_manifest_report_feature_dropped() returns whether
 * UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped the feature `feature` from the
 * manifest, because a file system of the walk cannot provide it. The
 * manifest does not declare a dropped feature, and no file object has its
 * fields.
 *
 * Return value: true if the feature was dropped, and false otherwise,
 * including when `report` is NULL, or `feature` is UAPI16_FEATURE_NONE or
 * a feature that this version of the library does not define.
 */
bool uapi16_manifest_report_feature_dropped(const uapi16_manifest_report *report,
                                            uapi16_feature_t feature);

/**
 * uapi16_manifest_report_free() frees `report`. `report` may be NULL.
 *
 * Return value: NULL.
 */
uapi16_manifest_report *uapi16_manifest_report_free(uapi16_manifest_report *report);

/**
 * uapi16_reader_open() creates a reader for the manifest that the file
 * descriptor `fd` refers to, and stores it in `*ret_reader`. It does not
 * read from `fd`. The first call to uapi16_reader_next() reads the root,
 * and fails if the manifest is malformed or empty.
 *
 * The reader uses `fd` until uapi16_reader_free() returns, and never
 * closes it. The caller must keep `fd` open until then.
 *
 * `fd` may be nonblocking, such as a pipe that an event loop polls.
 * uapi16_reader_next() then returns -EAGAIN when `fd` has no data ready.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `fd` is negative.
 */
UAPI16_NODISCARD
int uapi16_reader_open(int fd,
                       uapi16_reader **ret_reader,
                       uapi16_error **reterr_error);

/**
 * uapi16_reader_open_memory() creates a reader for the manifest in the
 * `size` bytes at `data`, and stores it in `*ret_reader`. Like
 * uapi16_reader_open(), it does not read the manifest yet.
 *
 * The reader uses the buffer until uapi16_reader_free() returns, and the
 * caller must not change or free it until then. Nothing that the reader
 * returns points into the buffer, so the objects and errors that it
 * returned stay valid after the buffer is freed. The end of the buffer is
 * the end of the input, so uapi16_reader_next() never returns -EAGAIN for
 * such a reader.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `data` is NULL and `size` is
 *   not 0, or `size` is larger than PTRDIFF_MAX.
 */
UAPI16_NODISCARD
int uapi16_reader_open_memory(const void *data,
                              size_t size,
                              uapi16_reader **ret_reader,
                              uapi16_error **reterr_error);

/**
 * uapi16_reader_new() creates a reader that the caller feeds with
 * uapi16_reader_feed(), and stores it in `*ret_reader`. The caller marks
 * the end of the input with uapi16_reader_feed_end(). This is for a
 * manifest that arrives in pieces, such as in the callbacks of a download.
 *
 * uapi16_reader_next() returns -EAGAIN when the reader needs more input.
 * It returns UAPI16_READ_END only after uapi16_reader_feed_end(), since
 * nothing may follow the trailer.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_reader_new(uapi16_reader **ret_reader);

/**
 * uapi16_reader_set_signed_part_fn() sets `fn` as the callback that
 * receives the signed part of the manifest as the reader reads it, with
 * `userdata` as its last argument.
 *
 * The signed part is what the signature objects sign: the bytes of the
 * manifest before the record separator of the first signature object, or
 * before the record separator of the trailer in a manifest without
 * signature objects. These are the raw bytes of the manifest, with its
 * record separators, empty records, whitespace and the objects of other
 * media types, which the reader otherwise skips. A signer signs exactly
 * these bytes.
 *
 * The reader passes the bytes to `fn` in order, each byte once, in
 * nonempty pieces of at most UAPI16_RECORD_SIZE_MAX bytes. It passes the
 * bytes of a record, and those between two records, once it has read
 * them, and passes nothing after the signed part. A piece is in a buffer
 * of the reader, and is valid only during the call to `fn`. `fn` has
 * received the whole signed part by the time uapi16_reader_next() returns
 * UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END.
 *
 * `fn` runs inside uapi16_reader_next(), on the calling thread, and in no
 * other function. It returns and fails as uapi16_signed_part_fn_t(3)
 * describes. If it fails, the reader ends, and uapi16_reader_next() fails
 * with an error of the kind UAPI16_ERROR_CALLBACK. `userdata` must stay
 * valid until the reader is freed or a read fails. `fn` must not use the
 * reader, its root, or the object in `*ret_object` of the running call.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `fn` is NULL.
 * - EINVAL: The reader already has a callback.
 * - EINVAL: The reader has started reading, see uapi16_reader_next().
 *
 * Notes: A tool that derives an identifier from a manifest, such as a file
 * system UUID, should derive it from the signed part, which does not
 * change when the manifest is signed.
 */
UAPI16_NODISCARD
int uapi16_reader_set_signed_part_fn(uapi16_reader *reader,
                                     uapi16_signed_part_fn_t fn,
                                     void *userdata);

/**
 * uapi16_reader_feed() passes the `size` bytes at `data` to a reader
 * created with uapi16_reader_new(), and stores in `*ret_taken` how many of
 * them the reader took. The reader takes bytes up to the end of the record
 * that it is reading, and holds at most one record. Once it has taken the
 * end of a record, it takes no more bytes until uapi16_reader_next() or
 * uapi16_reader_next_signature() has returned -EAGAIN. So a caller feeds
 * bytes, reads until a read returns -EAGAIN, and then feeds the bytes that
 * the reader did not take.
 *
 * The reader copies the bytes that it takes. uapi16_reader_feed() reads no
 * record and runs no callback, so it does not fail for a malformed
 * manifest. The next read fails instead.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `data` is NULL and `size` is
 *   not 0, or `size` is larger than PTRDIFF_MAX.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The reader was not created
 *   with uapi16_reader_new().
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): uapi16_reader_feed_end() was
 *   already called, even if a read failed after it.
 * - ESTALE (UAPI16_ERROR_ENDED): An earlier read failed and ended the
 *   reader. The error describes that failure, with its record and its
 *   file.
 */
UAPI16_NODISCARD
int uapi16_reader_feed(uapi16_reader *reader,
                       const void *data,
                       size_t size,
                       size_t *ret_taken,
                       uapi16_error **reterr_error);

/**
 * uapi16_reader_feed_end() marks the end of the input of a reader created
 * with uapi16_reader_new(). The reader then reads the rest of what it was
 * fed, and takes no more bytes. If the input ends before the trailer,
 * uapi16_reader_next() fails with EBADMSG. Calling
 * uapi16_reader_feed_end() again has no effect.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: The reader was not created with uapi16_reader_new().
 */
UAPI16_NODISCARD int uapi16_reader_feed_end(uapi16_reader *reader);

/**
 * uapi16_reader_set_verifier() sets a verifier, the callbacks in `ops`,
 * for the signature objects of the `n_mechanisms` mechanisms in
 * `mechanisms`, such as "pkcs7". The callbacks receive `userdata` as their
 * last argument. The read of the trailer then returns UAPI16_READ_END only
 * if the verifier returned UAPI16_VERDICT_VERIFIED for a signature object
 * of one of these mechanisms. With UAPI16_VERIFY_EVERY_MECHANISM, see
 * uapi16_reader_set_verify_flags(), each of the mechanisms needs such a
 * signature object. Signature objects of other mechanisms are not passed
 * to the verifier and do not count. A mechanism that is listed twice
 * counts once.
 *
 * `ops->signed_part` receives the signed part in the same pieces as the
 * callback of uapi16_reader_set_signed_part_fn(), after that callback. The
 * reader calls `ops->verify` for each signature object of these
 * mechanisms, from the function that reads it:
 * uapi16_reader_next_signature(), before it returns the object, or
 * uapi16_reader_next(), which does not return it. By then
 * `ops->signed_part` has received the whole signed part. A signature
 * object whose verdict can no longer change the outcome is not passed to
 * the verifier: a signature object whose mechanism already has a
 * UAPI16_VERDICT_VERIFIED verdict, and, without
 * UAPI16_VERIFY_EVERY_MECHANISM, any signature object after the first such
 * verdict.
 *
 * The callbacks run only inside the functions of the reader, and return
 * and fail as uapi16_signed_part_fn_t(3) and uapi16_verify_fn_t(3)
 * describe. `userdata` must stay valid until the reader is freed or a read
 * fails. The function copies `*ops` and the mechanisms, so one static
 * uapi16_verifier_ops_t can serve every reader. `size` is sizeof(*ops) as
 * compiled by the caller, see uapi16_verifier_ops_t(3).
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `mechanisms` or `ops` is NULL, or `n_mechanisms` is 0.
 * - EINVAL: A mechanism is NULL, is not UTF-8, or contains a Unicode
 *   noncharacter.
 * - EINVAL: `ops->signed_part` or `ops->verify` is NULL.
 * - EINVAL: `size` is smaller than the first version of
 *   uapi16_verifier_ops_t, or larger than PTRDIFF_MAX.
 * - E2BIG: `size` is larger than the uapi16_verifier_ops_t of this library,
 *   and `*ops` sets a field that this library does not know.
 * - EINVAL: The reader already has a verifier.
 * - EINVAL: The reader has started reading, see uapi16_reader_next().
 */
UAPI16_NODISCARD
int uapi16_reader_set_verifier(uapi16_reader *reader,
                               const char *const *mechanisms,
                               size_t n_mechanisms,
                               const uapi16_verifier_ops_t *ops,
                               size_t size,
                               void *userdata);

/**
 * uapi16_reader_set_verify_flags() sets flags that change how the verdicts
 * of the verifier count. `flags` is a set of uapi16_verify_flag_t flags.
 * By default, one signature object for which the verifier returned
 * UAPI16_VERDICT_VERIFIED is enough.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EOPNOTSUPP: `flags` contains a bit that this version of the library
 *   does not define.
 * - EINVAL: The reader has started reading, see uapi16_reader_next().
 */
UAPI16_NODISCARD
int uapi16_reader_set_verify_flags(uapi16_reader *reader,
                                   uapi16_verify_flags_t flags);

/**
 * uapi16_reader_set_max_signatures() limits the number of signature
 * objects that the reader reads, of any mechanism, to `max`. The default
 * is UAPI16_SIGNATURES_MAX_DEFAULT. UINT64_MAX allows any number, and 0
 * allows none. A read past the limit fails with E2BIG and ends the reader.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: The reader has started reading, see uapi16_reader_next().
 */
UAPI16_NODISCARD int uapi16_reader_set_max_signatures(uapi16_reader *reader, uint64_t max);

/**
 * uapi16_reader_root() stores the root of the manifest in `*ret_root`: the
 * file object with the empty name. The root belongs to the reader, and
 * stays valid until the reader is freed. The caller must not change or
 * free it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: uapi16_reader_next() has not returned UAPI16_READ_ROOT yet.
 */
UAPI16_NODISCARD
int uapi16_reader_root(const uapi16_reader *reader,
                       const uapi16_file_object **ret_root);

/**
 * uapi16_reader_next() reads the next part of the manifest, and returns
 * what it read as a uapi16_read_t value: the root, a file object, the
 * start of the signature objects or the end of the manifest. After
 * UAPI16_READ_SIGNATURES_BEGIN, it reads and checks the signature objects
 * without returning them, and passes them to the verifier. It then returns
 * UAPI16_READ_END once it has read the trailer.
 *
 * If it reads a file object, it stores it in `*ret_object`. `*ret_object`
 * must be NULL or point to a file object that the caller owns. If it is
 * NULL, the reader stores a new object there. Otherwise the reader clears
 * the object and fills it again, and the strings and bytes that its
 * getters returned before are no longer valid. So the caller can use one
 * object for the whole manifest. A call that does not return
 * UAPI16_READ_FILE leaves `*ret_object` unchanged. The caller owns the
 * object, even after a failure, and frees it with
 * uapi16_file_object_free().
 *
 * The first call that does not fail with EINVAL or ECHILD starts the
 * reading, whatever it returns. The functions that configure the reader
 * fail with EINVAL after that.
 *
 * Return value: a uapi16_read_t value on success, or a negative errno
 * value on failure.
 *
 * Errors:
 *
 * - EAGAIN: The file descriptor is nonblocking and has no data ready, or a
 *   reader created with uapi16_reader_new() needs more input, see
 *   uapi16_reader_feed(). The reader loses nothing, and the next call
 *   continues the read. No error is stored, so the caller can pass the same
 *   `reterr_error` again.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): The manifest breaks a rule of the
 *   specification, or ends before its trailer.
 *   uapi16_error_manifest_problem(), uapi16_error_field() and
 *   uapi16_error_record_number() return the rule, the field and the
 *   record.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): A record is larger than
 *   UAPI16_RECORD_SIZE_MAX.
 * - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The manifest has more
 *   signature objects than uapi16_reader_set_max_signatures() allows.
 * - ENOKEY (UAPI16_ERROR_UNSIGNED): The reader has a verifier, and the
 *   manifest has no signature object of any of its mechanisms, or, with
 *   UAPI16_VERIFY_EVERY_MECHANISM, lacks one for at least one mechanism.
 * - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The reader has a verifier,
 *   and the verifier did not return UAPI16_VERDICT_VERIFIED for any
 *   signature object, or, with UAPI16_VERIFY_EVERY_MECHANISM, for any
 *   signature object of at least one mechanism.
 * - ESTALE (UAPI16_ERROR_ENDED): An earlier read failed and ended the
 *   reader. The error describes that failure, with its record and its
 *   file.
 *
 * Notes: uapi16_reader_next() fails with EBADMSG for a name that repeats
 * the name directly before it, or the name of the directory whose entries it
 * follows, and for any duplicate name in a manifest that declares an
 * order. In a manifest that declares no order, the reader does not detect
 * other duplicates, and returns a second file object with the same name.
 * The specification says that a consumer should refuse duplicate names,
 * so a caller that builds a tree from the file objects must detect them
 * itself, or refuse a manifest whose root declares no order, see
 * uapi16_file_object_order().
 */
UAPI16_NODISCARD
int uapi16_reader_next(uapi16_reader *reader,
                       uapi16_file_object **ret_object,
                       uapi16_error **reterr_error);

/**
 * uapi16_reader_next_signature() reads the next signature object of the
 * manifest, and returns UAPI16_READ_SIGNATURE, or UAPI16_READ_END once it
 * has read the trailer. It stores the signature object in
 * `*ret_signature`, which is handled like `*ret_object` of
 * uapi16_reader_next(), and the caller frees it with
 * uapi16_signature_object_free(). If the reader has a verifier and the
 * object has one of its mechanisms, the reader passes the object to the
 * verifier before the function returns.
 *
 * The signature objects follow the file objects, so
 * uapi16_reader_next_signature() can only be called after
 * uapi16_reader_next() has returned UAPI16_READ_SIGNATURES_BEGIN or
 * UAPI16_READ_END. No signature covers a signature object, and its key and
 * its other fields are only hints, see uapi16_signature_object(3).
 *
 * Return value: a uapi16_read_t value on success, or a negative errno
 * value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): uapi16_reader_next() has not
 *   returned UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END yet.
 * - EAGAIN: The file descriptor is nonblocking and has no data ready, or a
 *   reader created with uapi16_reader_new() needs more input, see
 *   uapi16_reader_feed(). The reader loses nothing, and the next call
 *   continues the read. No error is stored, so the caller can pass the same
 *   `reterr_error` again.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): The manifest breaks a rule of the
 *   specification, or ends before its trailer.
 *   uapi16_error_manifest_problem(), uapi16_error_field() and
 *   uapi16_error_record_number() return the rule, the field and the
 *   record.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): A record is larger than
 *   UAPI16_RECORD_SIZE_MAX.
 * - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The manifest has more
 *   signature objects than uapi16_reader_set_max_signatures() allows.
 * - ENOKEY (UAPI16_ERROR_UNSIGNED): The reader has a verifier, and the
 *   manifest has no signature object of any of its mechanisms, or, with
 *   UAPI16_VERIFY_EVERY_MECHANISM, lacks one for at least one mechanism.
 * - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The reader has a verifier,
 *   and the verifier did not return UAPI16_VERDICT_VERIFIED for any
 *   signature object, or, with UAPI16_VERIFY_EVERY_MECHANISM, for any
 *   signature object of at least one mechanism.
 * - ESTALE (UAPI16_ERROR_ENDED): An earlier read failed and ended the
 *   reader. The error describes that failure, with its record and its
 *   file.
 */
UAPI16_NODISCARD
int uapi16_reader_next_signature(uapi16_reader *reader,
                                 uapi16_signature_object **ret_signature,
                                 uapi16_error **reterr_error);

/**
 * uapi16_reader_free() frees `reader` and its root. `reader` may be NULL.
 * It does not close the file descriptor of uapi16_reader_open(), and the
 * caller may free the buffer of uapi16_reader_open_memory() once the
 * function returns.
 *
 * Return value: NULL.
 */
uapi16_reader *uapi16_reader_free(uapi16_reader *reader);

/**
 * uapi16_writer_open() creates a writer that writes a manifest to the file
 * descriptor `fd`, and stores it in `*ret_writer`. It does not write to
 * `fd`. Until uapi16_writer_begin() or uapi16_writer_begin_signatures() is
 * called, the writer can be configured, and the functions that write fail
 * with EINVAL.
 *
 * The writer uses `fd` until uapi16_writer_free() returns, and never
 * closes it. The caller must keep `fd` open until then.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `fd` is negative.
 */
UAPI16_NODISCARD
int uapi16_writer_open(int fd,
                       uapi16_writer **ret_writer,
                       uapi16_error **reterr_error);

/**
 * uapi16_writer_set_signed_part_fn() sets `fn` as the callback that
 * receives the signed part of the manifest as the writer writes it, with
 * `userdata` as its last argument. The signed part is the record of the
 * root, which uapi16_writer_begin() writes, and the record of each file
 * object, which uapi16_writer_write_file() writes. `fn` receives each
 * record whole, once the writer has written it. Signature objects and the
 * trailer are not part of the signed part. So `fn` has received the whole
 * signed part before the first call to uapi16_writer_write_signature(). A
 * signer signs it then, and passes the signature object to that function.
 *
 * `fn` returns and fails as uapi16_signed_part_fn_t(3) describes, and must
 * not use the writer or change the root or the file object that is being
 * written. If `fn` fails, the writer ends. The record is written anyway,
 * and the function that wrote it fails with an error of the kind
 * UAPI16_ERROR_CALLBACK. `userdata` must stay valid until the writer is
 * freed or ended.
 *
 * A writer with such a callback expects a signature. uapi16_writer_finish()
 * then fails with ENOKEY if no signature object was written, and
 * uapi16_writer_finish_unsigned() finishes the manifest without one.
 * uapi16_writer_begin_signatures() fails with EINVAL on such a writer,
 * since it writes no signed part.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `fn` is NULL.
 * - EINVAL: The writer already has a callback.
 * - EINVAL: The writer has already begun, see uapi16_writer_begin().
 */
UAPI16_NODISCARD
int uapi16_writer_set_signed_part_fn(uapi16_writer *writer,
                                     uapi16_signed_part_fn_t fn,
                                     void *userdata);

/**
 * uapi16_writer_begin() starts the manifest with the root `root`, and
 * writes its record. `root` is a file object with the empty name. It
 * states what the manifest records and the order in which it lists its
 * file objects, see uapi16_file_object_has_feature() and
 * uapi16_file_object_order(). If `root` is NULL, the writer writes the
 * root that uapi16_file_object_new() creates for the empty name, which
 * records the default features and declares the code point order. With the
 * root of a reader, the new manifest records the same features and
 * declares the same order as the one that was read. A root that the writer
 * refuses is not written, and the writer is not changed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `root` is not a root: its name
 *   is not empty.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has already begun.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): The root breaks a rule of the
 *   specification. uapi16_error_manifest_problem() and uapi16_error_field()
 *   return the rule and the field.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 */
UAPI16_NODISCARD
int uapi16_writer_begin(uapi16_writer *writer,
                        const uapi16_file_object *root,
                        uapi16_error **reterr_error);

/**
 * uapi16_writer_begin_signatures() tells the writer that the caller has
 * already written the signed part to the file descriptor, byte for byte
 * as a reader passed it to its callback. The writer continues after it.
 * This is for a signer that adds a signature to a manifest that another
 * program wrote, or that was signed before. The caller's
 * uapi16_reader_set_signed_part_fn() callback writes the signed part to the
 * file descriptor, and once the reader has read the trailer, the writer
 * writes the signature objects that the reader read, the signature object
 * of the signer, and then the trailer.
 *
 * Such a writer writes only signature objects and the trailer, and
 * uapi16_writer_write_file() fails on it with EBADMSG, as after a
 * signature object. uapi16_writer_begin_signatures() itself writes
 * nothing. uapi16_writer_finish() then needs a signature object.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has already begun.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has a callback, see
 *   uapi16_writer_set_signed_part_fn(), or a verifier with an
 *   `ops->signed_part` callback, see uapi16_writer_set_verifier(). Neither
 *   would receive the signed part.
 */
UAPI16_NODISCARD
int uapi16_writer_begin_signatures(uapi16_writer *writer,
                                   uapi16_error **reterr_error);

/**
 * uapi16_writer_write_file() writes the file object `object`. The writer
 * checks it as a reader does: it has no field of a feature that the
 * manifest does not record, it follows its directory with nothing from
 * outside that directory in between, and it is in the order that the
 * manifest declares. A refused object is not written, and the writer is
 * not changed.
 *
 * In a manifest that declares no order, the writer does not check the
 * order of the names. It still refuses a name that repeats the name
 * directly before it, or the name of the directory whose entries it
 * follows, but no other duplicate.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): `object` breaks a rule of the
 *   specification, or is out of place in the manifest, such as after a
 *   signature object. uapi16_error_manifest_problem() and
 *   uapi16_error_field() return the rule and the field.
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 */
UAPI16_NODISCARD
int uapi16_writer_write_file(uapi16_writer *writer,
                             const uapi16_file_object *object,
                             uapi16_error **reterr_error);

/**
 * uapi16_writer_write_signature() writes the signature object `signature`.
 * No file object can follow it, since the signature would not cover it.
 *
 * If the writer has a verifier, see uapi16_writer_set_verifier(), the
 * writer first passes `signature` to the verifier, and refuses it unless
 * the verifier returns UAPI16_VERDICT_VERIFIED. It also refuses a
 * signature object of a mechanism that is not one of the verifier's. A
 * refused object is not written and does not count, and the writer is not
 * changed. A file object can still follow.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun.
 * - EBADMSG (UAPI16_ERROR_MANIFEST): `signature` breaks a rule of the
 *   specification. uapi16_error_manifest_problem() and uapi16_error_field()
 *   return the rule and the field.
 * - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The writer has a verifier,
 *   and the verifier did not return UAPI16_VERDICT_VERIFIED for `signature`,
 *   or `signature` has a mechanism that is not one of the verifier's.
 * - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The writer has already
 *   written the maximum number of signature objects, see
 *   uapi16_writer_set_max_signatures().
 * - E2BIG (UAPI16_ERROR_TOO_LARGE): The record would be larger than
 *   UAPI16_RECORD_SIZE_MAX.
 */
UAPI16_NODISCARD
int uapi16_writer_write_signature(uapi16_writer *writer,
                                  const uapi16_signature_object *signature,
                                  uapi16_error **reterr_error);

/**
 * uapi16_writer_set_verifier() sets a verifier, the callbacks in `ops`,
 * for every signature object that uapi16_writer_write_signature() is given
 * from then on. The callbacks receive `userdata` as their last argument.
 * The writer writes only the signature objects of the `n_mechanisms`
 * mechanisms in `mechanisms` for which the verifier returns
 * UAPI16_VERDICT_VERIFIED, see uapi16_writer_write_signature(). Unlike the
 * verifier of a reader, the verifier of a writer should check each
 * signature object on its own, and return UAPI16_VERDICT_VERIFIED for each
 * one that is valid with a key that it trusts.
 *
 * A verifier that is set before uapi16_writer_begin() receives the signed
 * part from its first byte through `ops->signed_part`, after the callback
 * of uapi16_writer_set_signed_part_fn(). If `ops->signed_part` is NULL,
 * the verifier must check signatures against the data that the callback
 * of uapi16_writer_set_signed_part_fn() received. A verifier that is set
 * later, or before uapi16_writer_begin_signatures(), which writes no
 * signed part, receives none of it, and its `ops->signed_part` must be
 * NULL.
 *
 * The callbacks return and fail as uapi16_signed_part_fn_t(3) and
 * uapi16_verify_fn_t(3) describe, and a callback that fails ends the
 * writer. `userdata` must stay valid until the writer is freed or ended.
 * The function copies `*ops` and the mechanisms. `size` is sizeof(*ops) as
 * compiled by the caller, as for uapi16_reader_set_verifier().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `mechanisms` or `ops` is NULL, or `n_mechanisms` is 0.
 * - EINVAL: A mechanism is NULL, is not UTF-8, or contains a Unicode
 *   noncharacter.
 * - EINVAL: `ops->verify` is NULL.
 * - EINVAL: `size` is smaller than the first version of
 *   uapi16_verifier_ops_t, or larger than PTRDIFF_MAX.
 * - E2BIG: `size` is larger than the uapi16_verifier_ops_t of this library,
 *   and `*ops` sets a field that this library does not know.
 * - EINVAL: The writer already has a verifier.
 * - EINVAL: `ops->signed_part` is not NULL, and the writer has already
 *   begun.
 */
UAPI16_NODISCARD
int uapi16_writer_set_verifier(uapi16_writer *writer,
                               const char *const *mechanisms,
                               size_t n_mechanisms,
                               const uapi16_verifier_ops_t *ops,
                               size_t size,
                               void *userdata);

/**
 * uapi16_writer_set_max_signatures() limits to `max` the number of
 * signature objects that the writer writes. The default is
 * UAPI16_SIGNATURES_MAX_DEFAULT, which is also the default of a reader,
 * see uapi16_reader_set_max_signatures().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: The writer has already written a signature object.
 */
UAPI16_NODISCARD int uapi16_writer_set_max_signatures(uapi16_writer *writer, uint64_t max);

/**
 * uapi16_writer_finish() ends the manifest with its trailer. The writer is
 * finished afterwards, whether the function succeeded or failed. A later
 * call to uapi16_writer_finish() or uapi16_writer_finish_unsigned() writes
 * nothing and returns the same result, and every other later call except
 * uapi16_writer_free() fails with ESTALE. A writer that was ended by a
 * failed write cannot be finished, and uapi16_writer_finish() fails on it
 * with ESTALE like every other function.
 *
 * If the writer expects a signature, see uapi16_writer_set_signed_part_fn()
 * and uapi16_writer_begin_signatures(), and no signature object was
 * written, uapi16_writer_finish() fails with ENOKEY and writes no trailer.
 * To end such a manifest without a signature object, call
 * uapi16_writer_finish_unsigned() instead.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun. It is
 *   finished anyway.
 * - ENOKEY (UAPI16_ERROR_UNSIGNED): The writer expects a signature, and no
 *   signature object was written.
 */
UAPI16_NODISCARD int uapi16_writer_finish(uapi16_writer *writer, uapi16_error **reterr_error);

/**
 * uapi16_writer_finish_unsigned() ends the manifest with its trailer and
 * without a signature object. Unlike uapi16_writer_finish(), it also
 * succeeds on a writer that expects a signature, for a caller that decides
 * not to sign. The writer is finished afterwards, as after
 * uapi16_writer_finish().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has written a
 *   signature object. In that case, the writer is not changed.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The writer has not begun. It is
 *   finished anyway.
 */
UAPI16_NODISCARD
int uapi16_writer_finish_unsigned(uapi16_writer *writer,
                                  uapi16_error **reterr_error);

/**
 * uapi16_writer_free() frees `writer`. `writer` may be NULL. It does not
 * close the file descriptor of uapi16_writer_open().
 *
 * Return value: NULL.
 */
uapi16_writer *uapi16_writer_free(uapi16_writer *writer);

/**
 * uapi16_signature_object_new() creates a signature object with the
 * mechanism `mechanism` and without a key or data, and stores it in
 * `*ret_signature`. The specification defines the mechanisms "openpgp" and
 * "pkcs7".
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `mechanism` is NULL or not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_signature_object_new(const char *mechanism,
                                uapi16_signature_object **ret_signature);

/**
 * uapi16_signature_object_set_mechanism() sets the mechanism of the
 * signature to `mechanism`, such as "openpgp" or "pkcs7". Every signature
 * object has a mechanism, so it cannot be removed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `mechanism` is NULL or not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_signature_object_set_mechanism(uapi16_signature_object *signature,
                                          const char *mechanism);

/**
 * uapi16_signature_object_mechanism() stores the mechanism of the
 * signature in `*ret_mechanism`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_signature_object_mechanism(const uapi16_signature_object *signature,
                                      const char **ret_mechanism);

/**
 * uapi16_signature_object_set_key() sets the data that identifies the key
 * of the signature, such as its fingerprint, to the `size` bytes at `key`.
 * If `key` is NULL, it removes the key.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `size` is larger than PTRDIFF_MAX.
 */
UAPI16_NODISCARD
int uapi16_signature_object_set_key(uapi16_signature_object *signature,
                                    const void *key,
                                    size_t size);

/**
 * uapi16_signature_object_key() stores a pointer to the data that
 * identifies the key in `*ret_key`, and its size in `*ret_size`. The data
 * is not null-terminated.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no key.
 */
UAPI16_NODISCARD
int uapi16_signature_object_key(const uapi16_signature_object *signature,
                                const void **ret_key,
                                size_t *ret_size);

/**
 * uapi16_signature_object_set_data() sets the signature itself to the
 * `size` bytes at `data`. If `data` is NULL, it removes the signature.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `size` is larger than PTRDIFF_MAX.
 */
UAPI16_NODISCARD
int uapi16_signature_object_set_data(uapi16_signature_object *signature,
                                     const void *data,
                                     size_t size);

/**
 * uapi16_signature_object_data() stores a pointer to the signature itself
 * in `*ret_data`, and its size in `*ret_size`. The data is not
 * null-terminated.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no signature.
 */
UAPI16_NODISCARD
int uapi16_signature_object_data(const uapi16_signature_object *signature,
                                 const void **ret_data,
                                 size_t *ret_size);

/**
 * uapi16_signature_object_set_extensions() replaces the extension fields
 * of the signature object with the `n_extensions` fields at `extensions`,
 * as uapi16_file_object_set_extensions() does for a file object. If
 * `extensions` is NULL or `n_extensions` is 0, the object has no extension
 * fields afterwards. On failure, the object is unchanged.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A field has a name or a value
 *   that uapi16_signature_object_add_extension() refuses, or two fields
 *   have the same name.
 */
UAPI16_NODISCARD
int uapi16_signature_object_set_extensions(uapi16_signature_object *signature,
                                           const uapi16_extension_t *extensions,
                                           size_t n_extensions,
                                           uapi16_error **reterr_error);

/**
 * uapi16_signature_object_add_extension() adds the extension field `name`
 * with the JSON text `value` as its value, or sets the value of the field
 * if the object already has it, as uapi16_file_object_add_extension() does
 * for a file object.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` or `value` is NULL,
 *   `name` is not the name of an extension field, or `value` is not a JSON
 *   value that a reader accepts, see uapi16_file_object_add_extension().
 *   uapi16_error_name_problem() and uapi16_error_manifest_problem() return
 *   the reason.
 */
UAPI16_NODISCARD
int uapi16_signature_object_add_extension(uapi16_signature_object *signature,
                                          const char *name,
                                          const char *value,
                                          uapi16_error **reterr_error);

/**
 * uapi16_signature_object_extensions() stores the number of extension
 * fields of the signature object in `*ret_count`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_signature_object_extensions(const uapi16_signature_object *signature,
                                       size_t *ret_count);

/**
 * uapi16_signature_object_extension() stores the extension field at
 * `index` in `*ret_extension`, counting from 0 in the order of the names.
 * The name and the value belong to the object, and stay valid until the
 * extension fields are changed or the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `index` is not smaller than the number that
 *   uapi16_signature_object_extensions() stores.
 */
UAPI16_NODISCARD
int uapi16_signature_object_extension(const uapi16_signature_object *signature,
                                      size_t index,
                                      uapi16_extension_t *ret_extension);

/**
 * uapi16_signature_object_extension_value() stores the value of the
 * extension field `name` in `*ret_value`. The value belongs to the object,
 * and stays valid until the extension fields are changed or the object is
 * freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is NULL or not UTF-8.
 * - ENODATA: The object has no extension field of that name.
 */
UAPI16_NODISCARD
int uapi16_signature_object_extension_value(const uapi16_signature_object *signature,
                                            const char *name,
                                            const char **ret_value);

/**
 * uapi16_signature_object_free() frees `signature`. `signature` may be
 * NULL.
 *
 * Return value: NULL.
 */
uapi16_signature_object *uapi16_signature_object_free(uapi16_signature_object *signature);

/**
 * Makes a file object for the regular file `name` that says nothing else
 * about it, and stores it in `ret_object`. `name` is the path of the file
 * below the root of the tree, as a manifest has it: components separated by
 * single slashes, none of them empty, "." or "..". The empty string makes
 * the root, a directory that says nothing but that the manifest records the
 * default features and declares the code point order: a writer of records
 * then refuses a name that comes after one it sorts before, and so one that
 * comes twice. A caller that writes the file objects in an order of its own
 * takes the order away with uapi16_file_object_set_order() and
 * UAPI16_ORDER_NONE. A name that a manifest can't hold fails with
 * UAPI16_ERROR_INVALID_ARGUMENT, and uapi16_error_name_problem() says which
 * rule it breaks.
 */
UAPI16_NODISCARD
int uapi16_file_object_new(const char *name,
                           uapi16_file_object **ret_object,
                           uapi16_error **reterr_error);

/**
 * Frees a file object. NULL is fine. Returns NULL. An object of
 * uapi16_reader_root() belongs to its reader and is not freed with this.
 */
uapi16_file_object *uapi16_file_object_free(uapi16_file_object *object);

/**
 * Gives the object the name `name`, which uapi16_file_object_new() checks
 * the same way. The names of one file carry the same fields: a caller adds
 * the object under one name, sets the next name and adds it again. A name
 * that is refused leaves the object as it was. The root keeps its name, and
 * no other object takes the empty one: both fail with -EINVAL.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_name(uapi16_file_object *object,
                                const char *name,
                                uapi16_error **reterr_error);

/**
 * Stores the name of the file in `ret_name`: its path below the root. The
 * root is the empty string. The string belongs to the object and lives until
 * the name is set again or the object is freed.
 */
UAPI16_NODISCARD
int uapi16_file_object_name(const uapi16_file_object *object,
                            const char **ret_name);

/**
 * Sets the type of the file from an `st_mode` as stat() gives it: S_IFREG,
 * S_IFDIR, S_IFLNK, S_IFIFO, S_IFCHR, S_IFBLK or S_IFSOCK. Only the bits of
 * the file type are read, and bits that are none of these fail with
 * -EINVAL. The root is a directory: S_IFDIR is fine for it, and any other
 * type fails with -EINVAL. A size and a hash that follow from the contents
 * objects are filled in again then, as a reader fills them in, where the
 * type has data.
 */
UAPI16_NODISCARD int uapi16_file_object_set_type(uapi16_file_object *object, uint32_t st_mode);

/**
 * Stores the type of the file in `ret_type`, as the bits of the file type in
 * an `st_mode`. An object that was given none is a regular file.
 */
UAPI16_NODISCARD int uapi16_file_object_type(const uapi16_file_object *object, uint32_t *ret_type);

/**
 * Sets the access mode from an `st_mode` as stat() gives it: the permission
 * bits with the set-user-ID, the set-group-ID and the sticky bit. The bits
 * of the file type are not read, and any other bit fails with -EINVAL.
 * UAPI16_MODE_NONE takes the mode away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_mode(uapi16_file_object *object, uint32_t st_mode);

/**
 * Stores the access mode in `ret_mode`: the permission bits with the
 * set-user-ID, the set-group-ID and the sticky bit, and no bits of a file
 * type.
 */
UAPI16_NODISCARD int uapi16_file_object_mode(const uapi16_file_object *object, uint32_t *ret_mode);

/**
 * Sets the user ID of the owner. UAPI16_ID_NONE takes it away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_uid(uapi16_file_object *object, uint32_t uid);

/**
 * Stores the user ID of the owner in `ret_uid`.
 */
UAPI16_NODISCARD int uapi16_file_object_uid(const uapi16_file_object *object, uint32_t *ret_uid);

/**
 * Sets the group ID of the owner. UAPI16_ID_NONE takes it away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_gid(uapi16_file_object *object, uint32_t gid);

/**
 * Stores the group ID of the owner in `ret_gid`.
 */
UAPI16_NODISCARD int uapi16_file_object_gid(const uapi16_file_object *object, uint32_t *ret_gid);

/**
 * Sets the name of the owning user. NULL takes it away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_user_name(uapi16_file_object *object, const char *name);

/**
 * Stores the name of the owning user in `ret_user_name`. The string belongs
 * to the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_user_name(const uapi16_file_object *object,
                                 const char **ret_user_name);

/**
 * Sets the name of the owning group. NULL takes it away.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_group_name(uapi16_file_object *object,
                                      const char *name);

/**
 * Stores the name of the owning group in `ret_group_name`. The string belongs
 * to the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_group_name(const uapi16_file_object *object,
                                  const char **ret_group_name);

/**
 * Sets the modification time, in nanoseconds since 1970. UAPI16_TIME_NONE,
 * a time no manifest has, takes it away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_mtime_nsec(uapi16_file_object *object, uint64_t nsec);

/**
 * Stores the modification time in `ret_mtime_nsec`, in nanoseconds since
 * 1970.
 */
UAPI16_NODISCARD
int uapi16_file_object_mtime_nsec(const uapi16_file_object *object,
                                  uint64_t *ret_mtime_nsec);

/**
 * Sets the size of the data in bytes. For a symbolic link that is the
 * length of its target. UAPI16_SIZE_NONE, a size no manifest has, takes it
 * away. A size and a hash that follow from the contents objects are filled
 * in again then, as a reader fills them in, so a size can stay after
 * UAPI16_SIZE_NONE, though the object no longer gives it.
 */
UAPI16_NODISCARD int uapi16_file_object_set_size(uapi16_file_object *object, uint64_t size);

/**
 * Stores the size of the data in `ret_size`, in bytes.
 */
UAPI16_NODISCARD int uapi16_file_object_size(const uapi16_file_object *object, uint64_t *ret_size);

/**
 * Sets the SHA-256 hash of the data to the one at `sha256`. NULL takes it
 * away. A size and a hash that follow from the contents objects are filled
 * in again then, as a reader fills them in.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_sha256(uapi16_file_object *object,
                                  const uapi16_sha256_digest_t *sha256);

/**
 * Stores the SHA-256 hash of the data in `ret_sha256`.
 */
UAPI16_NODISCARD
int uapi16_file_object_sha256(const uapi16_file_object *object,
                              uapi16_sha256_digest_t *ret_sha256);

/**
 * Sets the major number of a device node. UAPI16_DEVICE_NONE, a number no
 * manifest has, takes it away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_major(uapi16_file_object *object, uint64_t major);

/**
 * Stores the major number of a device node in `ret_major`.
 */
UAPI16_NODISCARD
int uapi16_file_object_major(const uapi16_file_object *object,
                             uint64_t *ret_major);

/**
 * Sets the minor number of a device node. UAPI16_DEVICE_NONE, a number no
 * manifest has, takes it away.
 */
UAPI16_NODISCARD int uapi16_file_object_set_minor(uapi16_file_object *object, uint64_t minor);

/**
 * Stores the minor number of a device node in `ret_minor`.
 */
UAPI16_NODISCARD
int uapi16_file_object_minor(const uapi16_file_object *object,
                             uint64_t *ret_minor);

/**
 * Sets the token of the file. The objects that carry the same token are
 * names of one file. Any number but 0 is a token, and
 * UAPI16_INODE_TOKEN_NONE takes the token away.
 * uapi16_manifest_writer_add_object() takes the numbers of the caller as
 * they are and gives the files the numbers the specification asks for.
 * uapi16_writer_write_file() writes the token as it is, so its caller numbers
 * the files itself: from 1, in the order they first come in the manifest.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_inode_token(uapi16_file_object *object,
                                       uapi16_inode_token_t token);

/**
 * Stores the token of the file in `ret_inode_token`. -ENODATA where the
 * object has none: a file of no other name. A reader doesn't compare the
 * objects that share a token, see uapi16_reader.
 */
UAPI16_NODISCARD
int uapi16_file_object_inode_token(const uapi16_file_object *object,
                                   uapi16_inode_token_t *ret_inode_token);

/**
 * Summary: extended attributes of a file object
 *
 * Page: These functions get and set the extended attributes of a
 * uapi16_file_object(3). A manifest holds only those of the user
 * namespace.
 *
 * Sets the extended attributes of the user namespace that the object lists
 * to the `n_xattrs` at `xattrs`, in place of those it listed. NULL takes
 * them away, whatever `n_xattrs` is: the object says nothing about them
 * then. A pointer that is not NULL with an `n_xattrs` of 0 makes the object
 * list none: the file has none. Each name is the name without "user." in
 * front. Each attribute is checked as uapi16_file_object_add_user_xattr()
 * checks its arguments, and a name that comes twice fails with -EINVAL. A
 * call that fails changes nothing. The names and the values can be those
 * that the object handed out.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_user_xattrs(uapi16_file_object *object,
                                       const uapi16_xattr_t *xattrs,
                                       size_t n_xattrs);

/**
 * Adds the extended attribute `name` of the user namespace with the `size`
 * bytes at `value` as its value, or gives it that value where the object
 * lists it already. `name` is the name without "user." in front. The object
 * lists its extended attributes after this.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_user_xattr(uapi16_file_object *object,
                                      const char *name,
                                      const void *value,
                                      size_t size);

/**
 * Stores in `ret_count` how many extended attributes of the user namespace
 * the object lists. -ENODATA where it says nothing about them.
 */
UAPI16_NODISCARD
int uapi16_file_object_user_xattrs(const uapi16_file_object *object,
                                   size_t *ret_count);

/**
 * Stores in `ret_user_xattr` the extended attribute number `index`, counting
 * from 0 in the order of the names. An `index` that is not below the count of
 * uapi16_file_object_user_xattrs() fails with -EINVAL, and so does every
 * `index` of an object that does not list them. The name and the value
 * belong to the object and live until it is changed or freed.
 */
UAPI16_NODISCARD
int uapi16_file_object_user_xattr(const uapi16_file_object *object,
                                  size_t index,
                                  uapi16_xattr_t *ret_user_xattr);

/**
 * Summary: extension fields of a file object
 *
 * Page: These functions get and set the extension fields of a
 * uapi16_file_object(3), the fields that a vendor adds to it.
 *
 * Puts the `n_extensions` extension fields at `extensions` in place of
 * those of the object. NULL or a count of 0 leaves it none. Each field is
 * checked as uapi16_file_object_add_extension() checks its arguments, and
 * a name that comes twice fails with UAPI16_ERROR_INVALID_ARGUMENT. The
 * message of an error about a field starts with the field: its name, or
 * its number, counting from 0, where its name is refused. A call that
 * fails changes nothing. The names and the values can be those that the
 * object handed out.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_extensions(uapi16_file_object *object,
                                      const uapi16_extension_t *extensions,
                                      size_t n_extensions,
                                      uapi16_error **reterr_error);

/**
 * Adds the extension field `name` with the JSON text `value` as its value,
 * or gives it that value where the object has it already. The object keeps
 * the value without the whitespace between its tokens. A name that is not
 * of the form x<Vendor>Foobar, an x, an ASCII capital letter and then
 * anything a string may hold, fails with UAPI16_ERROR_INVALID_ARGUMENT,
 * and uapi16_error_name_problem() says UAPI16_NAME_PROBLEM_NOT_UTF8 for one
 * that is not UTF-8 and UAPI16_NAME_PROBLEM_NONCHARACTER for one of the
 * form that holds a noncharacter. So does a value that a reader refuses,
 * and uapi16_error_manifest_problem() says the first rule of a manifest it
 * breaks, at a byte that the message names: UAPI16_MANIFEST_PROBLEM_NOT_UTF8
 * for one that is not UTF-8, UAPI16_MANIFEST_PROBLEM_NOT_JSON for one that
 * is not one JSON value, a lone surrogate, a number beyond the range of a
 * double and more than 124 arrays and objects inside each other,
 * UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY for an object with a key twice, and
 * UAPI16_MANIFEST_PROBLEM_INVALID_STRING for a NUL or a noncharacter in a
 * string or a key, raw or escaped. A reader names the same byte for a value
 * that is valid JSON, and can name another for one that is not. A value
 * longer than UAPI16_RECORD_SIZE_MAX, which no record holds, is refused
 * before it is read, with UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE. Null
 * fails as well, and breaks none of them. A name or a value of NULL fails
 * with -EINVAL too: an add takes nothing away,
 * uapi16_file_object_set_extensions() does.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_extension(uapi16_file_object *object,
                                     const char *name,
                                     const char *value,
                                     uapi16_error **reterr_error);

/**
 * Stores in `ret_count` how many extension fields the object has, 0 for
 * none.
 */
UAPI16_NODISCARD
int uapi16_file_object_extensions(const uapi16_file_object *object,
                                  size_t *ret_count);

/**
 * Stores in `ret_extension` the extension field number `index`, counting
 * from 0 in the order of the names. An `index` that is not below the count
 * of uapi16_file_object_extensions() fails with -EINVAL. The name and the
 * value belong to the object and live until it is changed or freed.
 */
UAPI16_NODISCARD
int uapi16_file_object_extension(const uapi16_file_object *object,
                                 size_t index,
                                 uapi16_extension_t *ret_extension);

/**
 * Stores in `ret_value` the value of the extension field `name`. -ENODATA
 * where the object has no field of that name, which is so for every name
 * that is not of the form x<Vendor>Foobar, and -EINVAL for a name that is
 * not UTF-8. The value belongs to the object and lives until it is changed
 * or freed.
 */
UAPI16_NODISCARD
int uapi16_file_object_extension_value(const uapi16_file_object *object,
                                       const char *name,
                                       const char **ret_value);

/**
 * Summary: read-only state, inode flags and DOS attributes of a file object
 *
 * Page: These functions get and set the read-only state, the inode flags
 * and the DOS attributes of a uapi16_file_object(3).
 *
 * Sets whether the file is read-only: UAPI16_READ_ONLY_YES or
 * UAPI16_READ_ONLY_NO. UAPI16_READ_ONLY_UNSTATED takes the field away. Any
 * other number fails with -EINVAL, and not with -EOPNOTSUPP: readOnly is
 * true or false, so no later library has another state for it. The field
 * stands for the read-only attribute of DOS too.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_read_only(uapi16_file_object *object,
                                     uapi16_read_only_t read_only);

/**
 * Stores in `ret_read_only` whether the file is read-only:
 * UAPI16_READ_ONLY_NO or UAPI16_READ_ONLY_YES. -ENODATA where the object does
 * not say.
 */
UAPI16_NODISCARD
int uapi16_file_object_read_only(const uapi16_file_object *object,
                                 uapi16_read_only_t *ret_read_only);

/**
 * Whether the file gets the read-only attribute in a file system with DOS
 * attributes, such as FAT: what readOnly says, or else whether the mode
 * gives nobody write permission. An object with neither is not read-only.
 * The specification lets the mode stand in for readOnly for the DOS
 * attribute only, and only where the manifest does not record the feature
 * read-only. Where it records it, an object without readOnly is not
 * read-only, and a reader fills that in. The read-only flag of a GPT
 * partition, UAPI16_GPT_FLAG_READ_ONLY, is readOnly alone. false for NULL.
 * It can't fail, so it answers for an object of the parent in the child of
 * a fork() as well.
 */
bool uapi16_file_object_is_dos_read_only(const uapi16_file_object *object);

/**
 * Sets the Linux inode flags, as the bits FS_IOC_GETFLAGS gives: those in
 * `stated` of `flags` are the flags the object says something about, and
 * those in `set` the ones of them that are set. A manifest has
 * FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NOCOW_FL and
 * FS_NODUMP_FL. A bit of `stated` from bit 32 on fails with -EINVAL, since
 * FS_IOC_GETFLAGS gives an int. Any other bit of `stated` fails with
 * -EOPNOTSUPP, as a flag that a later library can have a field for, so
 * `stated` holds only the flags the caller means to state. The bits of
 * `set` that are not in `stated` are not read. A flag that is not in
 * `stated` is taken away from the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_inode_flags(uapi16_file_object *object,
                                       uapi16_flags_t flags);

/**
 * Stores in `ret_inode_flags` the Linux inode flags the object says something
 * about, and those of them that are set, as the bits FS_IOC_GETFLAGS gives.
 * An object that says nothing about any flag stores 0 in both.
 */
UAPI16_NODISCARD
int uapi16_file_object_inode_flags(const uapi16_file_object *object,
                                   uapi16_flags_t *ret_inode_flags);

/**
 * Sets the DOS attributes hidden, system and archive, as the bits a
 * directory entry of FAT has: 0x02, 0x04 and 0x20. Those in `stated` of
 * `attributes` are the attributes the object says something about, and
 * those in `set` the ones of them that are set. A bit of `stated` that is
 * never valid fails with -EINVAL: the read-only attribute, 0x01, which is
 * uapi16_file_object_set_read_only(), 0x08 and 0x10, which say that an
 * entry is the label of the volume or a directory and are no attributes,
 * and a bit from 0x100 on, past the byte of attributes of an entry. Any
 * other bit of `stated` fails with -EOPNOTSUPP, as an attribute that a
 * later library can have a field for. The bits of `set` that are not in
 * `stated` are not read. An attribute that is not in `stated` is taken
 * away from the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_dos_attributes(uapi16_file_object *object,
                                          uapi16_flags_t attributes);

/**
 * Stores in `ret_dos_attributes` the DOS attributes the object says something
 * about, and those of them that are set, as the bits a directory entry of FAT
 * has. An object that says nothing about any of them stores 0 in both.
 */
UAPI16_NODISCARD
int uapi16_file_object_dos_attributes(const uapi16_file_object *object,
                                      uapi16_flags_t *ret_dos_attributes);

/**
 * Sets the target of a symbolic link: the `size` bytes at `target`, which
 * need not be UTF-8 and which no NUL ends. The manifest carries the target
 * itself. The object gets one contents object with the bytes as its
 * literal, in place of those it had, and what follows from it is filled
 * in, such as the size. A `target` of NULL takes the target away, with
 * all contents objects, whatever the size is. A target of no bytes is
 * any other pointer with the size 0. An object that is no symbolic link
 * fails with -EINVAL: the data that a manifest carries for a regular file
 * is a contents object like any other, see
 * uapi16_contents_object_set_literal() and
 * uapi16_file_object_add_contents_object().
 */
UAPI16_NODISCARD
int uapi16_file_object_set_symlink_target(uapi16_file_object *object,
                                          const void *target,
                                          size_t size);

/**
 * Stores the target of a symbolic link in `ret_target`, and its size in
 * `ret_size`: the literal the manifest carries for it, whole and as it is
 * stored, the first there is. No NUL ends the bytes. -ENODATA for an
 * object that is no symbolic link, and for one whose target the manifest
 * doesn't carry that way: in an encoding, as a part of a literal, or in a
 * file, or a literal of another size than the object gives. The bytes
 * belong to the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_symlink_target(const uapi16_file_object *object,
                                      const void **ret_target,
                                      size_t *ret_size);

/**
 * Summary: list the sources of the data of a file object
 *
 * Page: These functions list the sources of the data of a
 * uapi16_file_object(3): where a consumer can get the data of the file,
 * and how to check it.
 *
 * Hands out the sources of `object` in the order of the manifest: stores
 * in `ret_source` the first source at `*cursor` or after it whose kind is
 * in `accept`, with `refused` judged by the rest of `accept`, and moves
 * `*cursor` past it. Returns 1 where it stored one, and 0 where there are
 * no more, as uapi16_reader_next() returns what it read. It stores nothing
 * then. A caller starts with a cursor of 0. The cursor is no number of a
 * source: uapi16_source_t.index has that. Sources of other kinds are
 * passed over without a word, and a bit of `accept` that is no
 * uapi16_accept_flag_t of this library fails with -EOPNOTSUPP, as one a
 * later library can have.
 *
 * `size` is sizeof(*ret_source) as the caller has it, as clone3() and
 * openat2() take the size of their struct, so the struct needs no
 * initializer. The library writes what fits and never more, clears the
 * rest, and sets the bits of `mask` only of the fields that fit, as
 * copy_struct_to_user() does. A size below that of the first
 * uapi16_source_t fails with -EINVAL. The cursor is none of the `size`
 * bytes of `*ret_source`.
 *
 * Whether the object may be used now is not judged here: a caller checks
 * it with uapi16_file_object_check_validity().
 */
UAPI16_NODISCARD
int uapi16_file_object_next_source(const uapi16_file_object *object,
                                   uapi16_accept_flags_t accept,
                                   size_t *cursor,
                                   uapi16_source_t *ret_source,
                                   size_t size);

/**
 * Stores in `ret_http_header` header field number `index`, counting from
 * 0 in their order, of the URL of source number `source_index` of
 * `object`, which is uapi16_source_t.index. A `source_index` that is no
 * source and an `index` that is not below uapi16_source_t.n_http_headers
 * fail with -EINVAL. The strings belong to the object, as those of a
 * uapi16_source_t do, and the value is overwritten with zeroes when it
 * goes.
 */
UAPI16_NODISCARD
int uapi16_file_object_source_http_header(const uapi16_file_object *object,
                                          size_t source_index,
                                          size_t index,
                                          uapi16_http_header_t *ret_http_header);

/**
 * Stores in `ret_accept` the bit of the content coding `name`, whatever
 * the case of the name, as HTTP has it. -ENODATA for a name without a
 * bit, which only UAPI16_ACCEPT_ENCODING_OTHER takes. It answers for the
 * library that is loaded, which can have bits for codings that the header
 * a program was built with has none for. So a program asks it at run time
 * for each coding it decodes, rather than naming their bits itself.
 */
UAPI16_NODISCARD
int uapi16_accept_from_encoding(const char *name,
                                uapi16_accept_flags_t *ret_accept);

/**
 * The name of the refusal `refused`, such as "unverifiable", which never
 * changes: "none" for UAPI16_REFUSED_NONE, and "unknown" for a number that
 * is no uapi16_refused_t of this library. Never NULL. The string is a
 * constant.
 */
const char *uapi16_refused_name(uapi16_refused_t refused);

/**
 * Summary: contents objects of a file object
 *
 * Page: These functions get and set the contents objects of a
 * uapi16_file_object(3), which describe where the data of the file is
 * stored, see uapi16_contents_object(3).
 *
 * Sets the contents objects of `object` to the `n_contents` at `contents`,
 * in their order, in place of those it has, and takes them: the file
 * object frees them, and each pointer at `contents` is NULL after the
 * call, as the set_contents() of the Rust API moves what it is given. NULL
 * takes all contents objects away, whatever `n_contents` is, and so does
 * an `n_contents` of 0: a regular file then has its data in the file of its
 * own name next to the manifest again, as the specification implies. NULL
 * in place of a contents object and a contents object that comes twice
 * fail with -EINVAL, and a contents object of another process with
 * -ECHILD. Where the call fails, nothing changes, and the caller keeps
 * every contents object. What a reader filled in from the contents objects
 * the object had goes with them, and what follows from the new ones is
 * filled in as uapi16_file_object_add_contents_object() fills it in. A writer
 * takes UAPI16_CONTENTS_MAX of them at most.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_contents(uapi16_file_object *object,
                                    uapi16_contents_object **contents,
                                    size_t n_contents);

/**
 * Adds the contents object `*contents` after the contents objects of
 * `object`, as one more place the data of the file can be taken from, and
 * takes it: the file object frees it, and `*contents` is NULL after the
 * call, as the add_contents_object() of the Rust API moves what it is given.
 * Where the call fails, nothing changes, and the caller keeps the contents
 * object. What follows from the contents objects is filled in as a reader
 * fills it in, such as the size of the data where a contents object gives
 * the size of all of it. A writer takes UAPI16_CONTENTS_MAX of them at
 * most.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_contents_object(uapi16_file_object *object,
                                           uapi16_contents_object **contents);

/**
 * Stores in `ret_count` how many contents objects the object has. A regular
 * file without any has its data in the file of its own name next to the
 * manifest.
 */
UAPI16_NODISCARD
int uapi16_file_object_contents(const uapi16_file_object *object,
                                size_t *ret_count);

/**
 * Stores in `ret_contents` contents object number `index` of `object`,
 * counting from 0 in their order. It belongs to `object`, which lends it,
 * as it lends its strings: the caller reads it with the getters of a
 * contents object, and does not change it, free it or hand it to a call
 * that takes a contents object. It lives until `object` is freed, or until
 * a call changes the contents objects of `object`:
 * uapi16_file_object_set_contents() and
 * uapi16_file_object_add_contents_object(), which may move them,
 * uapi16_file_object_set_symlink_target(), uapi16_file_object_set_type(),
 * which can fill in what follows from them, and
 * uapi16_file_object_retain_features() where it takes the target of a
 * symbolic link away. A reader that fills `object` again ends it as well.
 * An `index` that is not below the count of uapi16_file_object_contents()
 * fails with -EINVAL.
 */
UAPI16_NODISCARD
int uapi16_file_object_contents_object(const uapi16_file_object *object,
                                       size_t index,
                                       const uapi16_contents_object **ret_contents);

/**
 * Summary: label, UUID and FAT serial number of the file system of the root
 *
 * Page: These functions get and set the label, the UUID and the volume
 * serial number of the file system of the root, the
 * uapi16_file_object(3) with the empty name.
 *
 * Sets the label of the file system. NULL takes it away. Only the root has
 * one.
 */
UAPI16_NODISCARD int uapi16_file_object_set_fs_label(uapi16_file_object *object, const char *label);

/**
 * Stores the label of the file system in `ret_fs_label`. The string belongs
 * to the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_fs_label(const uapi16_file_object *object,
                                const char **ret_fs_label);

/**
 * Sets the UUID of the file system to the one at `uuid`. NULL takes it
 * away. Only the root has one.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_fs_uuid(uapi16_file_object *object,
                                   const uapi16_uuid_t *uuid);

/**
 * Stores the UUID of the file system in `ret_fs_uuid`.
 */
UAPI16_NODISCARD
int uapi16_file_object_fs_uuid(const uapi16_file_object *object,
                               uapi16_uuid_t *ret_fs_uuid);

/**
 * Sets the volume serial number of a FAT or exFAT file system to the one
 * at `serial`. NULL takes it away. Only the root has one.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_fat_serial(uapi16_file_object *object,
                                      const uint32_t *serial);

/**
 * Stores the volume serial number of a FAT or exFAT file system in
 * `ret_fat_serial`.
 */
UAPI16_NODISCARD
int uapi16_file_object_fat_serial(const uapi16_file_object *object,
                                  uint32_t *ret_fat_serial);

/**
 * Stores in `ret_fat_serial` the volume serial number that the
 * specification derives from the file system UUID at `uuid`: its first four
 * bytes, the first of them the highest. A FAT or exFAT file system takes it
 * from fsUUID where the root has no fatSerial. A `uuid` of NULL fails with
 * -EINVAL.
 */
UAPI16_NODISCARD
int uapi16_fat_serial_from_uuid(const uapi16_uuid_t *uuid,
                                uint32_t *ret_fat_serial);

/**
 * Summary: GPT partition fields of a file object
 *
 * Page: These functions get and set the fields of a uapi16_file_object(3)
 * that describe a GPT partition: its label, UUID, type UUID and attribute
 * flags, and the disk UUID of the partition table.
 *
 * Sets gptLabel, the label of the partition, to `label`. NULL takes it
 * away. The empty string is a label, which a writer writes as
 * "gptLabel":"", and not the same as none: a consumer that writes a
 * partition without a label should label it with the name of the file
 * object, as the specification says. Only a regular file has one. A label
 * that is not UTF-8 fails with -EINVAL. A writer refuses a label of more
 * than UAPI16_GPT_LABEL_MAX UTF-16 units or with a control character.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_label(uapi16_file_object *object,
                                     const char *label);

/**
 * Stores gptLabel in `ret_gpt_label`. The string belongs to the object.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_label(const uapi16_file_object *object,
                                 const char **ret_gpt_label);

/**
 * Sets gptUuid, the UUID of the partition, to the one at `uuid`. NULL
 * takes it away. Only a regular file has one.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_uuid(uapi16_file_object *object,
                                    const uapi16_uuid_t *uuid);

/**
 * Stores gptUuid in `ret_gpt_uuid`.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_uuid(const uapi16_file_object *object,
                                uapi16_uuid_t *ret_gpt_uuid);

/**
 * Sets gptTypeUuid, the UUID of the type of the partition, to the one at
 * `type_uuid`. NULL takes it away. Only a regular file has one.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_type_uuid(uapi16_file_object *object,
                                         const uapi16_uuid_t *type_uuid);

/**
 * Stores gptTypeUuid in `ret_gpt_type_uuid`.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_type_uuid(const uapi16_file_object *object,
                                     uapi16_uuid_t *ret_gpt_type_uuid);

/**
 * Sets gptFlags to the ones at `flags`: the whole attribute field, every
 * bit as it is. NULL takes them away. Only a regular file has them. A
 * writer checks that they agree with gptFlagNoAuto, gptFlagGrowFileSystem
 * and readOnly. Each of those counts as cleared where it is missing and
 * the manifest lists its feature.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_flags(uapi16_file_object *object,
                                     const uapi16_gpt_flags_t *flags);

/**
 * Stores gptFlags in `ret_gpt_flags`.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_flags(const uapi16_file_object *object,
                                 uapi16_gpt_flags_t *ret_gpt_flags);

/**
 * Sets gptFlagNoAuto and gptFlagGrowFileSystem, as their bits
 * UAPI16_GPT_FLAG_NO_AUTO and UAPI16_GPT_FLAG_GROW_FILE_SYSTEM: those in
 * `stated` of `flags` are the fields the object has, and those in `set`
 * the ones that are true. A flag that is not in `stated` is taken away.
 * UAPI16_GPT_FLAG_READ_ONLY in `stated` fails with -EINVAL: readOnly is
 * uapi16_file_object_set_read_only(). Any other bit of `stated` fails with
 * -EOPNOTSUPP, as a flag that a later library can have a field for. The
 * bits of `set` that are not in `stated` are not read, so `set` can be the
 * whole attribute field, as gptFlags has it. A flag in `stated` counts as
 * stated, also one that a reader filled in and that the caller hands back
 * as it got it, so `stated` holds only the flags the caller means to
 * state. Only a regular file has them.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_named_flags(uapi16_file_object *object,
                                           uapi16_flags_t flags);

/**
 * Stores in `ret_gpt_named_flags` which of gptFlagNoAuto and
 * gptFlagGrowFileSystem the object has, and those of them that are true,
 * as their bits. An object that has neither stores 0 in both.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_named_flags(const uapi16_file_object *object,
                                       uapi16_flags_t *ret_gpt_named_flags);

/**
 * Sets the UUID of the disk of the GPT partition table that the file
 * objects are partitions of to the one at `uuid`. NULL takes it away. Only
 * the root has one.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_disk_uuid(uapi16_file_object *object,
                                         const uapi16_uuid_t *uuid);

/**
 * Stores the UUID of the disk of the GPT partition table in
 * `ret_gpt_disk_uuid`.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_disk_uuid(const uapi16_file_object *object,
                                     uapi16_uuid_t *ret_gpt_disk_uuid);

/**
 * Summary: features and order of the root of a manifest
 *
 * Page: These functions get and set the features that a manifest records
 * and the order of its file objects. The root of the manifest, the
 * uapi16_file_object(3) with the empty name, holds them.
 *
 * Sets features, what the manifest records, to the `n_features` at
 * `features`, and no others. NULL or a count of 0 is none: the manifest
 * records no features then. It fails for a number that is no feature as
 * uapi16_manifest_options_set_features() does, for the same entry, and
 * changes nothing then. Only the root has features: the setters take them
 * on any object, and a writer refuses any object other than the root that
 * has them. A new root records the default features, as a root that lists
 * none does. So the default features take the list away from the root,
 * and no features take it away from any other object. A writer of records
 * writes what they are, and a manifest writer takes a root with the
 * features of its options or the default ones, see
 * uapi16_manifest_writer_add_object().
 */
UAPI16_NODISCARD
int uapi16_file_object_set_features(uapi16_file_object *object,
                                    const uapi16_feature_t *features,
                                    size_t n_features);

/**
 * Adds the feature `feature` to features, what the manifest records: to
 * the default ones of a root that lists none, and to none for any other
 * object. It fails for a number that is no feature as
 * uapi16_manifest_options_add_feature() does. Only the root has features:
 * the setters take them on any object, and a writer refuses any object
 * other than the root that has them.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_feature(uapi16_file_object *object,
                                   uapi16_feature_t feature);

/**
 * Takes the feature `feature` out of features, what the manifest records:
 * out of the default ones of a root that lists none, as
 * uapi16_file_object_add_feature() adds to them. A feature that this
 * library doesn't have is not recorded anyway, and changes nothing.
 * UAPI16_FEATURE_NONE and a number above INT_MAX fail with -EINVAL. Only
 * the root has features: the setters take them on any object, and a
 * writer refuses any object other than the root that has them.
 */
UAPI16_NODISCARD
int uapi16_file_object_remove_feature(uapi16_file_object *object,
                                      uapi16_feature_t feature);

/**
 * Whether the manifest records the feature `feature`: whether the root
 * lists it, or where it lists none, whether it is one of the default
 * features, see uapi16_feature_is_default(). Any other object records a
 * feature only where uapi16_file_object_set_features() or
 * uapi16_file_object_add_feature() gave it one. So a file object that
 * uapi16_reader_next() reads has none: ask the root of its reader, see
 * uapi16_reader_root(). false for a feature this library doesn't have, for
 * UAPI16_FEATURE_NONE and for NULL. It can't fail, so it answers for an
 * object of the parent in the child of a fork() as well.
 */
bool uapi16_file_object_has_feature(const uapi16_file_object *object, uapi16_feature_t feature);

/**
 * Sets order, the order the manifest lists its file objects in, to `order`.
 * UAPI16_ORDER_CODEPOINT is the only one, and UAPI16_ORDER_NONE takes it
 * away, for a manifest whose file objects come in the order of its writer.
 * Any other number fails with -EOPNOTSUPP, as an order of a later library.
 * Only the root has one: the setter takes it on any object, and a writer
 * refuses any object other than the root that has one. A new root declares
 * the code point order, see uapi16_file_object_new().
 */
UAPI16_NODISCARD int uapi16_file_object_set_order(uapi16_file_object *object, uapi16_order_t order);

/**
 * Stores the order the manifest lists its file objects in in `ret_order`.
 * -ENODATA where it declares none.
 */
UAPI16_NODISCARD
int uapi16_file_object_order(const uapi16_file_object *object,
                             uapi16_order_t *ret_order);

/**
 * Whether the object has the fields of the feature `feature`. A manifest
 * records every such feature, or the object is not one of its file objects.
 * What a reader filled in does not count. false for a feature this library
 * doesn't have, for UAPI16_FEATURE_NONE and for NULL. It can't fail, so it
 * answers for an object of the parent in the child of a fork() as well.
 */
bool uapi16_file_object_has_stated_feature(const uapi16_file_object *object,
                                           uapi16_feature_t feature);

/**
 * Takes away the fields of every feature that is not among the `n_features`
 * at `features`. So a caller sets all it knows of a file and keeps what its
 * manifest records. NULL or a count of 0 keeps none. The list can have a
 * feature that this library doesn't have: the object has no fields of it,
 * so keeping it changes nothing, as uapi16_file_object_remove_feature()
 * takes one away. UAPI16_FEATURE_NONE and a number above INT_MAX fail with
 * -EINVAL, wherever they are in the list, and the call changes nothing
 * then. The name, the type and what belongs to no feature stay. The target of a symbolic link goes without UAPI16_FEATURE_SYMLINK.
 * The contents objects of a regular file belong to no feature, and stay. An
 * object whose data starts at an offset in a file reaches to the end of it
 * once its size goes, and a hash that stays no longer fits.
 */
UAPI16_NODISCARD
int uapi16_file_object_retain_features(uapi16_file_object *object,
                                       const uapi16_feature_t *features,
                                       size_t n_features);

/**
 * Sets validSinceUSec, the time from which the file may be used, in
 * microseconds since 1970. 0 takes it away: no start. Any object can have
 * these fields, the root as well, whose window is that of the whole
 * manifest. What an object inherits from the directories it is in and
 * from the root counts only in uapi16_file_object_check_validity().
 */
UAPI16_NODISCARD
int uapi16_file_object_set_valid_since_usec(uapi16_file_object *object,
                                            uint64_t usec);

/**
 * Stores validSinceUSec in `ret_valid_since_usec`, the object's own. An
 * object without one stores 0, no start. Whether the object may be used
 * is what uapi16_file_object_check_validity() says: the windows of the
 * directories it is in and of the root, and whether one of them is
 * revoked, are in none of its own fields.
 */
UAPI16_NODISCARD
int uapi16_file_object_valid_since_usec(const uapi16_file_object *object,
                                        uint64_t *ret_valid_since_usec);

/**
 * Sets validUntilUSec, the time from which on the file is not to be used,
 * in microseconds since 1970. UAPI16_TIME_NONE, a time no manifest has,
 * takes it away: no end. 0 is an end like any other.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_valid_until_usec(uapi16_file_object *object,
                                            uint64_t usec);

/**
 * Stores validUntilUSec in `ret_valid_until_usec`, the object's own.
 * Whether the object may be used is what
 * uapi16_file_object_check_validity() says: the windows of the directories
 * it is in and of the root, and whether one of them is revoked, are in
 * none of its own fields.
 */
UAPI16_NODISCARD
int uapi16_file_object_valid_until_usec(const uapi16_file_object *object,
                                        uint64_t *ret_valid_until_usec);

/**
 * Sets validity: UAPI16_VALIDITY_REVOKED, or UAPI16_VALIDITY_GOOD, which
 * takes it away. Any other number fails with -EOPNOTSUPP, as a state of a
 * later library.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_validity(uapi16_file_object *object,
                                    uapi16_validity_t validity);

/**
 * Stores validity in `ret_validity`, the object's own. An object without
 * it stores UAPI16_VALIDITY_GOOD. Whether the object may be used is what
 * uapi16_file_object_check_validity() says: the windows of the directories
 * it is in and of the root, and whether one of them is revoked, are in
 * none of its own fields.
 */
UAPI16_NODISCARD
int uapi16_file_object_validity(const uapi16_file_object *object,
                                uapi16_validity_t *ret_validity);

/**
 * Summary: validity of a file object
 *
 * Page: These functions get, set and check the validity of a
 * uapi16_file_object(3): the window of time in which the file may be used,
 * and whether it is revoked.
 *
 * Checks that the object may be used at the time `now_usec`, in
 * microseconds since 1970: that it is not revoked, that the time is inside
 * its validity window, and that it is inside the windows of the
 * directories it is in and of the root, none of which is revoked, as the
 * specification has it: "If a directory file object is invalidated via
 * these two settings, then all file objects within it are invalidated
 * implicitly too." and "If a directory file object is revoked, then all
 * file objects within it are revoked implicitly too." A revocation counts
 * before any window. The error names the directory that is revoked or
 * whose window the time is not in, or says the manifest for the root. A
 * reader notes those windows in each object it hands out. An object made
 * with uapi16_file_object_new() inherits none, and neither does one that
 * uapi16_file_object_set_name() moves to another directory.
 */
UAPI16_NODISCARD
int uapi16_file_object_check_validity(const uapi16_file_object *object,
                                      uint64_t now_usec,
                                      uapi16_error **reterr_error);

/**
 * Makes a contents object that names no place and says nothing else, and
 * stores it in `ret_contents`: the data is in the file of the file object's
 * own name next to the manifest, from its start, as it is stored.
 */
UAPI16_NODISCARD int uapi16_contents_object_new(uapi16_contents_object **ret_contents);

/**
 * Frees a contents object. NULL is fine. Returns NULL. A contents object
 * of uapi16_file_object_contents_object() belongs to its file object and
 * is not freed with this.
 */
uapi16_contents_object *uapi16_contents_object_free(uapi16_contents_object *contents);

/**
 * Says that the data is in the file `file` next to the manifest, in place
 * of the place the object named. `file` is a path relative to the
 * directory of the manifest, which follows the rules of the name of a file
 * object: UTF-8 of 1 to UAPI16_NAME_MAX bytes without control characters
 * and without Unicode noncharacters, and components separated by single
 * slashes, none of them empty, "." or "..". So it never leads out of that
 * directory. Its first component can be "Uapi16Manifest" or begin with
 * "Uapi16Manifest.", which no name of a file object can: such a file
 * belongs to the manifest, and can hold the data of file objects. One that
 * breaks a rule fails with UAPI16_ERROR_INVALID_ARGUMENT, and
 * uapi16_error_name_problem() says which. A `file` of NULL names no place:
 * the data is in the file of the file object's own name then.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_file(uapi16_contents_object *contents,
                                    const char *file,
                                    uapi16_error **reterr_error);

/**
 * Stores the file next to the manifest that the data is in in `ret_file`.
 * -ENODATA where the object names none. The string belongs to the object.
 */
UAPI16_NODISCARD
int uapi16_contents_object_file(const uapi16_contents_object *contents,
                                const char **ret_file);

/**
 * Says that the data is at the URL `url`, in place of the place the object
 * named. The specification has http and https URLs alone, but a writer
 * takes a URL of any scheme, as a reader does: an absolute URI, a scheme
 * and a colon in front of what else it has. A consumer refuses what it
 * can't fetch. A `url` of NULL names no place, as a `file` of NULL does.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_url(uapi16_contents_object *contents,
                                   const char *url);

/**
 * Stores the URL the data is at in `ret_url`. -ENODATA where the object names
 * none. The string belongs to the object.
 */
UAPI16_NODISCARD
int uapi16_contents_object_url(const uapi16_contents_object *contents,
                               const char **ret_url);

/**
 * Says that the data is the `size` bytes at `data`, which the manifest
 * carries itself, in place of the place the object named. The bytes need
 * not be UTF-8, and no NUL ends them. A `data` of NULL names no place, as a
 * `file` of NULL does, whatever the size is. Data of no bytes is any other
 * pointer with the size 0.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_literal(uapi16_contents_object *contents,
                                       const void *data,
                                       size_t size);

/**
 * Stores the data that the manifest carries itself in `ret_literal`, and its
 * size in `ret_size`. No NUL ends the bytes. -ENODATA where the object names
 * no literal. The bytes belong to the object.
 */
UAPI16_NODISCARD
int uapi16_contents_object_literal(const uapi16_contents_object *contents,
                                   const void **ret_literal,
                                   size_t *ret_size);

/**
 * Sets the encoding the data is stored in, an HTTP content coding such as
 * "gzip". A writer takes a name in lower case, but not an empty one. It
 * takes "identity", which stands for no encoding, as a reader does, and a
 * consumer refuses it. An `encoding` of NULL takes it away: the data is
 * stored as it is then.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_encoding(uapi16_contents_object *contents,
                                        const char *encoding);

/**
 * Stores the encoding the data is stored in in `ret_encoding`. -ENODATA where
 * it is stored as it is. The string belongs to the object.
 */
UAPI16_NODISCARD
int uapi16_contents_object_encoding(const uapi16_contents_object *contents,
                                    const char **ret_encoding);

/**
 * Sets the size of the data as it is stored, in bytes. UAPI16_SIZE_NONE, a
 * size no manifest has, takes it away.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_encoded_size(uapi16_contents_object *contents,
                                            uint64_t size);

/**
 * Stores the size of the data as it is stored in `ret_encoded_size`, in
 * bytes.
 */
UAPI16_NODISCARD
int uapi16_contents_object_encoded_size(const uapi16_contents_object *contents,
                                        uint64_t *ret_encoded_size);

/**
 * Sets the SHA-256 hash of the data as it is stored to the one at
 * `sha256`. A `sha256` of NULL takes it away.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_encoded_sha256(uapi16_contents_object *contents,
                                              const uapi16_sha256_digest_t *sha256);

/**
 * Stores the SHA-256 hash of the data as it is stored in
 * `ret_encoded_sha256`.
 */
UAPI16_NODISCARD
int uapi16_contents_object_encoded_sha256(const uapi16_contents_object *contents,
                                          uapi16_sha256_digest_t *ret_encoded_sha256);

/**
 * Sets the size of all of the decoded data, in bytes. The data of the file
 * object can be a part of it. UAPI16_SIZE_NONE, a size no manifest has,
 * takes it away.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_original_size(uapi16_contents_object *contents,
                                             uint64_t size);

/**
 * Stores the size of all of the decoded data in `ret_original_size`, in
 * bytes.
 */
UAPI16_NODISCARD
int uapi16_contents_object_original_size(const uapi16_contents_object *contents,
                                         uint64_t *ret_original_size);

/**
 * Sets the SHA-256 hash of all of the decoded data to the one at `sha256`.
 * A `sha256` of NULL takes it away.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_original_sha256(uapi16_contents_object *contents,
                                               const uapi16_sha256_digest_t *sha256);

/**
 * Stores the SHA-256 hash of all of the decoded data in
 * `ret_original_sha256`.
 */
UAPI16_NODISCARD
int uapi16_contents_object_original_sha256(const uapi16_contents_object *contents,
                                           uapi16_sha256_digest_t *ret_original_sha256);

/**
 * Sets where the data of the file object starts in the decoded data. 0 is
 * the start, which is where it starts in an object that was given no
 * offset, and takes the offset away: a writer writes none then.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_offset(uapi16_contents_object *contents,
                                      uint64_t offset);

/**
 * Stores where the data of the file object starts in the decoded data in
 * `ret_offset`. An object without an offset stores 0, the start, which
 * uapi16_contents_object_set_offset() takes as none.
 */
UAPI16_NODISCARD
int uapi16_contents_object_offset(const uapi16_contents_object *contents,
                                  uint64_t *ret_offset);

/**
 * Sets the header fields of the HTTP requests for the data to the
 * `n_headers` at `headers`, in their order, in place of those the object
 * has. NULL takes them all away, whatever `n_headers` is, and so does an
 * `n_headers` of 0: the requests have none then. Each field is checked as
 * uapi16_contents_object_add_http_header() checks its arguments, and a
 * name that comes twice, whatever its case, fails with -EINVAL. A call
 * that fails changes nothing. The object keeps a copy of every name and
 * value, and they can be those it handed out. A value can carry a
 * credential, so the object overwrites the values it replaces with
 * zeroes, and so it does with every value it frees.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_http_headers(uapi16_contents_object *contents,
                                            const uapi16_http_header_t *headers,
                                            size_t n_headers);

/**
 * Adds the header field `name` with the value `value` to the HTTP requests
 * for the data at the URL, or gives the field of that name, whatever its
 * case, the name `name` and the value `value` where the object has it
 * already. A writer takes header fields only with a URL, with names that
 * HTTP allows and values without a line break. It writes them in the order
 * of their names, so a reader hands them out in that order. A value can
 * carry a credential, so the object overwrites the one it replaces with
 * zeroes, and so it does with every value it frees.
 */
UAPI16_NODISCARD
int uapi16_contents_object_add_http_header(uapi16_contents_object *contents,
                                           const char *name,
                                           const char *value);

/**
 * Stores in `ret_count` how many header fields the object has for the HTTP
 * requests for the data.
 */
UAPI16_NODISCARD
int uapi16_contents_object_http_headers(const uapi16_contents_object *contents,
                                        size_t *ret_count);

/**
 * Stores in `ret_http_header` header field number `index`, counting from 0 in
 * their order. An `index` that is not below the count of
 * uapi16_contents_object_http_headers() fails with -EINVAL. The strings
 * belong to the object and live until it is changed or freed. The value
 * is overwritten with zeroes then, as the one the object keeps is.
 */
UAPI16_NODISCARD
int uapi16_contents_object_http_header(const uapi16_contents_object *contents,
                                       size_t index,
                                       uapi16_http_header_t *ret_http_header);

/**
 * Puts the `n_extensions` extension fields at `extensions` in place of
 * those of the contents object, as uapi16_file_object_set_extensions() does
 * for a file object.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_extensions(uapi16_contents_object *contents,
                                          const uapi16_extension_t *extensions,
                                          size_t n_extensions,
                                          uapi16_error **reterr_error);

/**
 * Adds the extension field `name` with the JSON text `value` as its value
 * to the contents object, or gives it that value, as
 * uapi16_file_object_add_extension() does for a file object, which says
 * what it takes and how it refuses the rest.
 */
UAPI16_NODISCARD
int uapi16_contents_object_add_extension(uapi16_contents_object *contents,
                                         const char *name,
                                         const char *value,
                                         uapi16_error **reterr_error);

/**
 * Stores in `ret_count` how many extension fields the contents object has,
 * 0 for none.
 */
UAPI16_NODISCARD
int uapi16_contents_object_extensions(const uapi16_contents_object *contents,
                                      size_t *ret_count);

/**
 * Stores in `ret_extension` the extension field number `index` of the
 * contents object, counting from 0 in the order of the names. An `index`
 * that is not below the count of uapi16_contents_object_extensions() fails
 * with -EINVAL. The name and the value belong to the object and live until
 * it is changed or freed.
 */
UAPI16_NODISCARD
int uapi16_contents_object_extension(const uapi16_contents_object *contents,
                                     size_t index,
                                     uapi16_extension_t *ret_extension);

/**
 * Stores in `ret_value` the value of the extension field `name` of the
 * contents object. -ENODATA where it has no field of that name, which is so
 * for every name that is not of the form x<Vendor>Foobar, and -EINVAL for a
 * name that is not UTF-8. The value belongs to the object and lives until
 * it is changed or freed.
 */
UAPI16_NODISCARD
int uapi16_contents_object_extension_value(const uapi16_contents_object *contents,
                                           const char *name,
                                           const char **ret_value);

/**
 * Makes a computation that has taken no data yet, and stores it in
 * `ret_sha256`. It is freed with uapi16_sha256_context_free().
 */
UAPI16_NODISCARD int uapi16_sha256_context_new(uapi16_sha256_context **ret_sha256);

/**
 * Takes the `size` bytes at `data` as more of the data.
 */
UAPI16_NODISCARD
int uapi16_sha256_context_update(uapi16_sha256_context *sha256,
                                 const void *data,
                                 size_t size);

/**
 * Ends the computation and stores the hash of all the data in `ret_digest`. A
 * later finish stores the same hash, and a later update fails with
 * -ESTALE.
 */
UAPI16_NODISCARD
int uapi16_sha256_context_finish(uapi16_sha256_context *sha256,
                                 uapi16_sha256_digest_t *ret_digest);

/**
 * Frees a computation. NULL is fine. Returns NULL.
 */
uapi16_sha256_context *uapi16_sha256_context_free(uapi16_sha256_context *sha256);

/**
 * Summary: compare names in the order of a manifest
 *
 * Compares two names the way a manifest in code point order lists its file
 * objects: component by component, each by its bytes, so that the name of
 * a directory comes right before the names below it. Returns one of
 * uapi16_name_order_t as an int: UAPI16_NAME_BEFORE where `name` comes before
 * `other`, UAPI16_NAME_SAME where they are the same, and UAPI16_NAME_AFTER
 * where `name` comes after `other`. A comparison function of qsort() returns
 * that as it is. This is not the order of strcmp(): "a/x" comes before "a-b".
 * NULL is the empty name, which comes first. Strings that are not UTF-8 are
 * no names, and they compare after the replacement.
 */
UAPI16_NODISCARD int uapi16_name_compare(const char *name, const char *other);

/**
 * Summary: features of a manifest
 *
 * The name the specification has for the feature `feature`, such as
 * "user-xattr" for UAPI16_FEATURE_USER_XATTR. NULL for a number that is not
 * one feature of this library. The string is a constant of the library.
 */
const char *uapi16_feature_name(uapi16_feature_t feature);

/**
 * The feature with the name `name`, as the specification spells it.
 * UAPI16_FEATURE_NONE for a name that no feature of this library has, also
 * one that only a later library has, and for NULL. So the calls that take
 * a feature fail with -EINVAL for such a name, and not with -EOPNOTSUPP:
 * a caller that goes by names checks for UAPI16_FEATURE_NONE itself to
 * tell that the library is too old.
 */
uapi16_feature_t uapi16_feature_from_name(const char *name);

/**
 * The feature that comes after `after` among those of the library that is
 * loaded, in the order of their numbers. UAPI16_FEATURE_NONE as `after`
 * gives the first one, and UAPI16_FEATURE_NONE comes back after the last
 * one, and after a number that is no feature of this library. So a walk
 * from UAPI16_FEATURE_NONE gives each feature of the library once, which
 * can be fewer than a later header names.
 */
uapi16_feature_t uapi16_feature_next(uapi16_feature_t after);

/**
 * Whether the feature `feature` is one of the default features: those a
 * manifest that lists none records, and those of new options and of a new
 * root, see uapi16_manifest_options_new(). false for a feature this library
 * doesn't have and for UAPI16_FEATURE_NONE.
 */
bool uapi16_feature_is_default(uapi16_feature_t feature);

/**
 * The name of the rule `problem` of the specification, which never
 * changes, such as "noTrailer" for UAPI16_MANIFEST_PROBLEM_NO_TRAILER, for a
 * caller that passes it on. NULL for a number that is no rule of this
 * library, 0 among them, which uapi16_error_manifest_problem() returns for
 * an error about none. The string is a constant of the library.
 *
 * The names are "notJson", "duplicateKey", "invalidString", "notObject",
 * "notUtf8", "nulByte", "recordSeparator", "recordTooLarge", "empty",
 * "noTrailer", "dataAfterTrailer", "fileAfterSignature", "mediaType",
 * "firstHasName", "firstNotDirectory", "noName", "invalidName",
 * "duplicateName", "misplaced", "outOfOrder", "unlistedFeature",
 * "noTarget", "unknownType", "fieldType", "fieldRange",
 * "fieldNotPermitted", "contradiction", "contents", "signature" and
 * "extendedAttributes".
 */
const char *uapi16_manifest_problem_name(uapi16_manifest_problem_t problem);

/**
 * What kind of error this is. 0 for NULL.
 */
uapi16_error_kind_t uapi16_error_kind(const uapi16_error *error);

/**
 * The errno of the error, a positive number as errno has it. The call
 * that failed returned it negated. 0 for NULL.
 */
UAPI16_NODISCARD int uapi16_error_errno(const uapi16_error *error);

/**
 * The name of the file the error is about, as the manifest has it, or
 * NULL if the error is about no file. The root of the tree is the empty
 * string. For a name a manifest can't hold, it is the name of the
 * directory the file is in. The string belongs to the error.
 */
const char *uapi16_error_path(const uapi16_error *error);

/**
 * For UAPI16_ERROR_HARDLINK_MISMATCH, the other name of the inode, which
 * the file of uapi16_error_path() was compared with. NULL for any other
 * error. The string belongs to the error.
 */
const char *uapi16_error_hardlink_path(const uapi16_error *error);

/**
 * The feature the error is about: for UAPI16_ERROR_FEATURE_UNAVAILABLE the
 * one that can't be read, and for a feature of partitions that feature.
 * UAPI16_FEATURE_NONE if the error is about no feature.
 */
uapi16_feature_t uapi16_error_feature(const uapi16_error *error);

/**
 * For UAPI16_ERROR_UNWRITABLE_NAME, the name of the file as its directory
 * has it: one component. Its bytes need not be UTF-8, and no NUL ends
 * them. How many there are is stored in `ret_size`, unless that is NULL.
 * For any other error this returns NULL and stores 0. The bytes belong to
 * the error.
 */
const void *uapi16_error_raw_name(const uapi16_error *error, size_t *ret_size);

/**
 * Which rule of a name the name breaks: for UAPI16_ERROR_UNWRITABLE_NAME
 * the name of uapi16_error_raw_name(), for UAPI16_ERROR_MANIFEST with
 * UAPI16_MANIFEST_PROBLEM_INVALID_NAME the name of the record, and with
 * UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS about the field "file" the file
 * that a contents object names, and for a name or the path of a file that
 * a call is given and that is none, that one. UAPI16_NAME_PROBLEM_NOT_UTF8
 * or UAPI16_NAME_PROBLEM_NONCHARACTER for the name of an extension field
 * that a setter is given and that is not UTF-8 or holds a noncharacter. 0
 * for any other error.
 */
uapi16_name_problem_t uapi16_error_name_problem(const uapi16_error *error);

/**
 * For UAPI16_ERROR_MANIFEST and UAPI16_ERROR_TOO_LARGE, the rule of the
 * specification that a manifest or a file object breaks, and for
 * UAPI16_ERROR_INVALID_ARGUMENT the rule that the value of an extension
 * field breaks, which a setter refused, see
 * uapi16_file_object_add_extension(). uapi16_manifest_problem_name() names
 * it. 0 for any other error and for NULL.
 */
uapi16_manifest_problem_t uapi16_error_manifest_problem(const uapi16_error *error);

/**
 * The field the error is about, as the specification spells it, such as
 * "mode" or "inodeToken". NULL if the error is about no field. The string
 * is a constant of the library.
 */
const char *uapi16_error_field(const uapi16_error *error);

/**
 * Stores in `ret_record_number` the number of the record the error is about,
 * counting from 0, which is the record of the root. For a reader that is the
 * record that failed. For a writer of records it is the number the record it
 * refused would have had, and so it is for a manifest writer, which writes
 * its records when it finishes: for a signature object that
 * uapi16_manifest_writer_add_signature() refuses, and for an object that a
 * finish refuses where it writes it. -ENODATA if the error is about no
 * record, as those of uapi16_manifest_writer_add_object() and of the walk
 * are.
 */
UAPI16_NODISCARD
int uapi16_error_record_number(const uapi16_error *error,
                               uint64_t *ret_record_number);

/**
 * What the error says, for a person to read. An error of the builder says
 * what Display says of it in Rust. One about a record of a manifest names
 * it first, as uapi16_error_record_number() has it, with the name of the
 * file where it has one, escaped as a Rust string is, as "manifest record
 * 5 (EFI/BOOT): ...", and the root as "manifest record 0: ...". An error
 * that the C API makes itself says what is wrong with the call: an
 * argument it does not take, a name that is none and why, a negative
 * descriptor, an object of the parent process, or an object that takes
 * nothing more. Every error says something, so this is never NULL but for
 * NULL. The string belongs to the error.
 */
const char *uapi16_error_message(const uapi16_error *error);

/**
 * Frees an error. NULL is fine. Returns NULL.
 */
uapi16_error *uapi16_error_free(uapi16_error *error);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

/*
 * The `uapi16_*_freep()` functions below are for variables declared with
 * `__attribute__((cleanup))`. Each takes the address of a pointer to an
 * object. Unless the pointer is NULL, it frees the object with the free
 * function of its type and sets the pointer to NULL. If a program defines
 * UAPI16_NO_FREEP before it includes uapi16.h, these functions are not
 * defined, and the program can define its own functions with these names,
 * for example when it loads the library with dlopen(3).
 */
#ifndef UAPI16_NO_FREEP
static inline void uapi16_manifest_options_freep(uapi16_manifest_options **options) {
        if (*options)
                *options = uapi16_manifest_options_free(*options);
}

static inline void uapi16_manifest_writer_freep(uapi16_manifest_writer **writer) {
        if (*writer)
                *writer = uapi16_manifest_writer_free(*writer);
}

static inline void uapi16_manifest_report_freep(uapi16_manifest_report **report) {
        if (*report)
                *report = uapi16_manifest_report_free(*report);
}

static inline void uapi16_error_freep(uapi16_error **error) {
        if (*error)
                *error = uapi16_error_free(*error);
}

static inline void uapi16_file_object_freep(uapi16_file_object **object) {
        if (*object)
                *object = uapi16_file_object_free(*object);
}

static inline void uapi16_contents_object_freep(uapi16_contents_object **contents) {
        if (*contents)
                *contents = uapi16_contents_object_free(*contents);
}

static inline void uapi16_writer_freep(uapi16_writer **writer) {
        if (*writer)
                *writer = uapi16_writer_free(*writer);
}

static inline void uapi16_signature_object_freep(uapi16_signature_object **signature) {
        if (*signature)
                *signature = uapi16_signature_object_free(*signature);
}

static inline void uapi16_sha256_context_freep(uapi16_sha256_context **sha256) {
        if (*sha256)
                *sha256 = uapi16_sha256_context_free(*sha256);
}

static inline void uapi16_reader_freep(uapi16_reader **reader) {
        if (*reader)
                *reader = uapi16_reader_free(*reader);
}
#endif /* UAPI16_NO_FREEP */

#endif /* UAPI16_H */
