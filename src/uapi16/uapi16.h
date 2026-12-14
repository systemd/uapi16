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
 * Summary: UAPI.16 file manifest library
 *
 * libuapi16 creates, reads and writes UAPI.16 file manifests. A manifest
 * lists the files of a directory tree with their metadata and the hashes
 * of their data, and can carry signatures. The format is specified at
 * https://uapi-group.org/specifications/specs/file_manifest/.
 *
 * To read a manifest, start with uapi16_reader(3) and its example. To
 * create the manifest of a directory tree, see uapi16_manifest_options(3)
 * and uapi16_manifest_writer(3). To write a manifest from file objects that
 * are already in manifest order, see uapi16_writer(3). The pages below
 * describe the objects of the library and their functions. This page
 * describes the rules that apply to all of them.
 *
 * Objects
 * -------
 *
 * On success, a function that creates an object stores it where its `ret_`
 * argument points, such as `*ret_reader`. On failure, it leaves that
 * location unchanged. uapi16_reader_next() and
 * uapi16_reader_next_signature() instead fill an object that the caller
 * owns, and the caller keeps it whatever they return.
 *
 * Each object has a free function, such as uapi16_reader_free(), which
 * accepts NULL and returns NULL. For variables declared with
 * `__attribute__((cleanup))`, uapi16.h also defines a helper for each
 * object, such as uapi16_reader_freep(). It takes the address of the
 * variable, and unless the variable is NULL, frees the object and sets the
 * variable to NULL. If a program defines UAPI16_NO_FREEP before it includes
 * uapi16.h, the header does not define these helpers. A program that loads
 * the library with dlopen(3) can use this to define its own functions with
 * these names.
 *
 * uapi16_reader_root() and uapi16_file_object_contents_object() return an
 * object that belongs to another object. The caller may read it with the
 * getters of its type, but must not change or free it, or pass it to
 * uapi16_file_object_set_contents() or
 * uapi16_file_object_add_contents_object(), which take ownership.
 *
 * uapi16_reader_open(), uapi16_writer_open(), uapi16_manifest_writer_open()
 * and uapi16_manifest_writer_create_at() use the file descriptor that they
 * are given until the object is freed, and never close it. The caller must
 * keep it open until then. A reader created by uapi16_reader_open_memory()
 * uses the caller's buffer in the same way, and the caller must keep the
 * buffer valid and unchanged until then. The objects that a reader returns
 * hold their own copies of the data. Any other function uses a file
 * descriptor only during the call, and a function that fails to create its
 * object does not keep the file descriptor or the buffer.
 *
 * An object must be used by only one thread at a time, and the library
 * takes no locks. Several threads can read a report, an error, or a file
 * object and its contents objects at the same time, as long as no thread
 * changes them.
 *
 * Strings and bytes
 * -----------------
 *
 * The strings that a function takes are null-terminated UTF-8, and the
 * function reads them only during the call. The `name` argument of
 * uapi16_manifest_writer_create_at() is a path and need not be UTF-8. Byte
 * buffers and arrays are passed as a pointer and a size or a count, and
 * the function copies them during the call, except the buffer of
 * uapi16_reader_open_memory(). If the size or the count is 0, the function
 * does not access the buffer.
 *
 * The strings and bytes that a function returns belong to the object that
 * they come from. They stay valid until the object is freed, until a
 * function sets or removes their field, or until a reader fills the object
 * again. An empty field is returned as a non-NULL pointer with a size of
 * 0.
 *
 * The strings of a manifest are returned unchanged, and can contain
 * control characters, which a terminal interprets. A name can contain the
 * C1 control characters, U+0080 to U+009F. Any other string, such as the
 * mechanism of a signature object, can contain any control character
 * except the null byte. A caller must escape them before it prints them.
 * uapi16_error_message() returns them escaped, and a writer writes DEL and
 * the C0 and C1 control characters as JSON escapes.
 *
 * Getters and setters
 * -------------------
 *
 * A getter fails with ENODATA if the object does not have the field, and
 * stores nothing, unless its description says what it stores instead. A
 * setter removes its field if it is given NULL, or the constant of its type
 * whose name ends in `_NONE` or `_UNSTATED`, such as UAPI16_SIZE_NONE,
 * unless its description says otherwise. No field holds such a value, so
 * a value that a getter stores can be passed back to the setter unchanged.
 * Some fields cannot be removed: the name and the type of a file object
 * and the mechanism of a signature object. A NULL list of features sets an
 * empty list.
 *
 * A setter of a field of a file, contents or signature object, or of
 * options, fails only with EINVAL for an argument that it does not accept,
 * EOPNOTSUPP for a value that only a later version of the library defines,
 * or ECHILD in the child of a fork(2). Calling a setter again with the same
 * arguments has no further effect and returns the same result. The
 * exceptions are uapi16_file_object_set_contents() and
 * uapi16_file_object_add_contents_object(), which take ownership of the
 * contents objects, and the functions that set a callback or a verifier,
 * which fail with EINVAL when one is already set.
 *
 * Versions
 * --------
 *
 * Before C23, each enum type is a typedef of uint64_t, except
 * uapi16_feature_t, a uint32_t, and uapi16_name_order_t, an int64_t. In C23
 * and C++, they are enums with these underlying types. A later version of
 * the library only adds values, so a switch over an enum needs a default
 * case. A set of flags has a type of its own, such as uapi16_add_flags_t.
 *
 * A function that is given a value that this version of the library does
 * not define, but that a later version can define, fails with EOPNOTSUPP:
 * a feature, an order, a value of `complete`, a validity state, a flag or a
 * bit. So a program that was built with a later uapi16.h can tell a
 * library that is too old from a call that is wrong. A value that no
 * version accepts fails with EINVAL.
 *
 * uapi16_source_t, which the library fills, and uapi16_verifier_ops_t,
 * which it reads, do not contain their size. Instead, the caller passes
 * the size of its struct to the function, as for clone3(2) and openat2(2).
 * A function that fills such a struct fills the fields that fit and clears
 * the rest. A function that reads such a struct treats the fields that a
 * smaller struct lacks as NULL, and fails with E2BIG if a larger struct
 * sets a field that this version of the library does not know.
 *
 * Return value: A function that can fail returns 0 on success, or a
 * negative errno value on failure, unless its description says otherwise,
 * as for uapi16_reader_next() and uapi16_file_object_next_source(). A
 * function that takes `reterr_error` also stores an error in
 * `*reterr_error` on failure, unless `reterr_error` is NULL, and does not
 * write to it on success. The caller frees the error with
 * uapi16_error_free(). uapi16_reader_next() and
 * uapi16_reader_next_signature() store no error when they fail with
 * -EAGAIN.
 *
 * Errors: The page of each function lists its errors. The following errors
 * are common to many functions. A call that is not valid fails with
 * EINVAL, even in the child of a fork(2) and on an object that has ended.
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): An object, a string or a
 *   pointer to store a result in is NULL, `*reterr_error` is not NULL, a
 *   flag, a bit or a number is not valid for the function, or the size of a
 *   struct is smaller than that of its first version.
 * - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): A file descriptor is negative.
 *   This includes AT_FDCWD.
 * - EOPNOTSUPP (UAPI16_ERROR_INVALID_ARGUMENT): A value is one that this
 *   version of the library does not define, but a later version can.
 * - E2BIG (UAPI16_ERROR_INVALID_ARGUMENT): A struct from a later uapi16.h
 *   sets a field that this version of the library does not know.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 * - ESTALE (UAPI16_ERROR_ENDED): The object is finished, or an earlier call
 *   failed and ended it.
 * - ENODATA: A getter was asked for a field that the object does not have.
 *
 * Notes: The library starts no thread that runs after a call returns, so a
 * caller can call fork(2) between calls. In the child, a function that
 * takes an object of the parent fails with ECHILD, except the functions
 * that read a report or an error, and those that cannot fail.
 *
 * The library installs no signal handlers and changes no signal mask. It
 * restarts a system call that a signal interrupts. SIGPIPE behaves as it
 * does for write(2). If an allocation fails, or the library detects an
 * internal error, the process aborts.
 *
 * The library does not create or verify signatures itself.
 * uapi16_reader(3), uapi16_writer(3) and uapi16_manifest_writer(3) leave
 * that to a verifier that the caller sets, see uapi16_verifier_ops_t(3),
 * which also describes what a callback may do while it runs.
 *
 * uapi16.h marks the functions whose result a caller must check with the
 * macro UAPI16_NODISCARD. It expands to [[nodiscard]] in C23 and C++17, to
 * `__attribute__((warn_unused_result))` with clang before them, and to
 * nothing otherwise.
 *
 * See also: fsmanifest(1)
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
 * The media type of a manifest, which the root of the manifest carries.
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
 * The name of a manifest that is stored in the directory tree that it
 * describes.
 */
#define UAPI16_FILE_NAME "Uapi16Manifest"

/**
 * The suffix of the name of a manifest that is stored next to what it
 * describes.
 */
#define UAPI16_FILE_NAME_SUFFIX ".Uapi16Manifest"

/**
 * The value that removes a size, see uapi16_file_object_set_size() and
 * uapi16_contents_object_set_encoded_size(). A reader and a writer refuse
 * it as a size.
 */
#define UAPI16_SIZE_NONE UINT64_MAX

/**
 * The value that removes a user or group ID, see
 * uapi16_file_object_set_uid() and uapi16_file_object_set_gid(). A
 * manifest cannot hold this ID.
 */
#define UAPI16_ID_NONE UINT32_MAX

/**
 * The value that removes a mode, see uapi16_file_object_set_mode().
 */
#define UAPI16_MODE_NONE UINT32_MAX

/**
 * The value that removes a time, see uapi16_file_object_set_mtime_nsec()
 * and uapi16_file_object_set_valid_until_usec(). A reader and a writer
 * refuse it as a time.
 */
#define UAPI16_TIME_NONE UINT64_MAX

/**
 * The value that removes the major or minor number of a device node, see
 * uapi16_file_object_set_major() and uapi16_file_object_set_minor(). A
 * reader and a writer refuse it as either.
 */
#define UAPI16_DEVICE_NONE UINT64_MAX

/**
 * The maximum number of contents objects that a writer accepts for a file
 * object, see uapi16_file_object_add_contents_object().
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
 * The maximum size of a record that a reader reads and a writer writes,
 * 4 MiB, counted from its record separator up to the next one. No piece of
 * the signed part that a callback receives is larger, see
 * uapi16_reader_set_signed_part_fn().
 */
#define UAPI16_RECORD_SIZE_MAX ((4 * 1024) * 1024)

/**
 * The byte that every record starts with, 0x1E, the ASCII record
 * separator.
 */
#define UAPI16_RECORD_SEPARATOR 30

/**
 * The maximum length of the name of a file object in bytes, without the
 * terminating null byte.
 */
#define UAPI16_NAME_MAX 4095

/**
 * The size of a UUID in bytes, the length of the array `bytes` of
 * uapi16_uuid_t.
 */
#define UAPI16_UUID_SIZE 16

/**
 * The number of 64-bit words of a UUID, the length of the array `qwords`
 * of uapi16_uuid_t.
 */
#define UAPI16_UUID_QWORDS 2

/**
 * The size of a SHA-256 hash in bytes, the length of the array `bytes` of
 * uapi16_sha256_digest_t.
 */
#define UAPI16_SHA256_SIZE 32

/**
 * The number of 64-bit words of a SHA-256 hash, the length of the array
 * `qwords` of uapi16_sha256_digest_t.
 */
#define UAPI16_SHA256_QWORDS 4

/**
 * The maximum length of a partition label, in UTF-16 code units.
 */
#define UAPI16_GPT_LABEL_MAX 36

/**
 * uapi16_feature_t names a feature of a manifest: a kind of information
 * that its file objects record. The features are those of the
 * specification, which spells them in lowercase with hyphens:
 * UAPI16_FEATURE_USER_XATTR is user-xattr, see uapi16_feature_name(). A
 * later version of the library adds features after the last one, with the
 * next numbers, and never renumbers one.
 *
 * The partition features, UAPI16_FEATURE_GPT_LABEL to
 * UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, do not apply to a tree of
 * files. A manifest writer refuses options that record one of them, but a
 * uapi16_writer accepts them.
 */
enum uapi16_feature_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No feature. uapi16_feature_from_name() returns it for a name that no
         * feature of this version of the library has.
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
         * The name of the user that owns the file, from the user database of
         * the host.
         */
        UAPI16_FEATURE_USER_NAME = 4,
        /**
         * The name of the group that owns the file, from the user database of
         * the host.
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
         * The inode flag append only, FS_APPEND_FL.
         */
        UAPI16_FEATURE_FLAG_APPEND_ONLY = 16,
        /**
         * The inode flag immutable, FS_IMMUTABLE_FL.
         */
        UAPI16_FEATURE_FLAG_IMMUTABLE = 17,
        /**
         * The inode flag no atime updates, FS_NOATIME_FL.
         */
        UAPI16_FEATURE_FLAG_NO_ATIME = 18,
        /**
         * The inode flag no copy on write, FS_NOCOW_FL.
         */
        UAPI16_FEATURE_FLAG_NO_COW = 19,
        /**
         * The inode flag no dump, FS_NODUMP_FL.
         */
        UAPI16_FEATURE_FLAG_NO_DUMP = 20,
        /**
         * Whether a file is read-only.
         */
        UAPI16_FEATURE_READ_ONLY = 21,
        /**
         * The UUID of the file system of the root.
         */
        UAPI16_FEATURE_FS_UUID = 22,
        /**
         * The label of the file system of the root.
         */
        UAPI16_FEATURE_FS_LABEL = 23,
        /**
         * The volume serial number of the FAT or exFAT file system of the root.
         */
        UAPI16_FEATURE_FAT_SERIAL = 24,
        /**
         * The partition label.
         */
        UAPI16_FEATURE_GPT_LABEL = 25,
        /**
         * The partition UUID.
         */
        UAPI16_FEATURE_GPT_UUID = 26,
        /**
         * The partition type UUID.
         */
        UAPI16_FEATURE_GPT_TYPE_UUID = 27,
        /**
         * The disk UUID of a partition table.
         */
        UAPI16_FEATURE_GPT_DISK_UUID = 28,
        /**
         * The partition attribute flags.
         */
        UAPI16_FEATURE_GPT_FLAGS = 29,
        /**
         * The "no auto" partition attribute flag.
         */
        UAPI16_FEATURE_GPT_FLAG_NO_AUTO = 30,
        /**
         * The "grow file system" partition attribute flag.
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
 * The order in which a manifest lists its file objects.
 */
enum uapi16_order_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * No order. uapi16_file_object_set_order() removes the order of the root
         * with it, and uapi16_file_object_order() fails with ENODATA for a root
         * without one. With such a root, uapi16_writer_begin() writes a manifest
         * that declares no order.
         */
        UAPI16_ORDER_NONE = 0,
        /**
         * Code point order: names compared component by component, by their
         * code points. The specification calls it codepoint.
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
 * Which files of its tree a manifest lists, as the field `complete` of its
 * root declares.
 */
enum uapi16_complete_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The manifest lists every file of its tree ("yes"). This is the
         * default: uapi16_file_object_set_complete() removes the field with it,
         * and uapi16_file_object_complete() stores it for an object without the
         * field.
         */
        UAPI16_COMPLETE_YES = 0,
        /**
         * The manifest lists every file of its tree but the directories, and no
         * directory but the root ("no-dir").
         */
        UAPI16_COMPLETE_NO_DIR = 1,
        /**
         * The manifest may leave out any file of its tree but the root,
         * directories among them ("no"). A reader takes any other string as
         * UAPI16_COMPLETE_NO, as the specification asks.
         */
        UAPI16_COMPLETE_NO = 2,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_complete_t uapi16_complete_t;
#else
typedef uint64_t uapi16_complete_t;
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
         * directory is left out with everything below it, since the walk never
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
         *
         * In a manifest that lists no directory but the root, see
         * uapi16_manifest_options_set_complete(), the walk reads nothing of a
         * directory below its root but its status and its entries, so it leaves
         * out neither an automount point nor a directory whose extended
         * attributes, inode flags or DOS attributes it may not read.
         *
         * A manifest that the walk left files out of still declares what
         * uapi16_manifest_options_set_complete() set, by default that it lists
         * every file. A caller that needs a complete manifest must refuse one
         * from which the walk left out files, see
         * uapi16_manifest_report_entries_omitted().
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
 * The kinds of errors, as uapi16_error_kind() returns them, each with the
 * errno that a function returns with it. A later version of the library
 * can add kinds.
 */
enum uapi16_error_kind_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * Reading or writing failed. The errno is that of the system call that
         * failed, or EIO if none failed.
         */
        UAPI16_ERROR_IO = 1,
        /**
         * A file with the name of the file to create already exists. The errno
         * is EEXIST.
         */
        UAPI16_ERROR_EXISTS = 2,
        /**
         * Two different files were added under the same name. The errno is
         * EEXIST.
         */
        UAPI16_ERROR_DUPLICATE = 3,
        /**
         * A file changed while it was read. The errno is ESTALE.
         */
        UAPI16_ERROR_CHANGED = 4,
        /**
         * Two names of one inode do not describe the same file. The errno is
         * ESTALE.
         */
        UAPI16_ERROR_HARDLINK_MISMATCH = 5,
        /**
         * A file has a name that a manifest cannot hold. The errno is EILSEQ for
         * a name that is not UTF-8, ENAMETOOLONG for a name that is too long, and
         * EINVAL for any other name.
         */
        UAPI16_ERROR_UNWRITABLE_NAME = 6,
        /**
         * A file that is not a directory was found where a directory is
         * needed. The errno is ENOTDIR.
         */
        UAPI16_ERROR_NOT_DIRECTORY = 7,
        /**
         * A file system cannot provide a feature that was asked for, see
         * uapi16_error_feature(). The errno is EOPNOTSUPP.
         */
        UAPI16_ERROR_FEATURE_UNAVAILABLE = 8,
        /**
         * The call is not valid. The errno is EINVAL for a NULL object, string
         * or result pointer, a value or a name that the function refuses, or
         * options that record a partition feature, EBADF for a negative file
         * descriptor, EOPNOTSUPP for a value that this version of the library
         * does not define, E2BIG for a struct of a later uapi16.h that sets a
         * field this version does not know, and ECHILD for an object of the
         * parent in the child of a fork(2).
         */
        UAPI16_ERROR_INVALID_ARGUMENT = 9,
        /**
         * A directory contains itself through a mount, such as a bind mount of
         * one of its parents. The errno is ELOOP.
         */
        UAPI16_ERROR_LOOP = 10,
        /**
         * Files were added below a directory that was not added itself, the
         * manifest is complete, and the features of the manifest need its file
         * object. The errno is ENOENT.
         */
        UAPI16_ERROR_MISSING_PARENT = 11,
        /**
         * A record is larger than UAPI16_RECORD_SIZE_MAX: a record that a reader
         * reads, or the record that a writer would write, such as one with more
         * than 4 MiB of extended attributes. uapi16_error_manifest_problem()
         * returns UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE. The errno is E2BIG.
         */
        UAPI16_ERROR_TOO_LARGE = 12,
        /**
         * The object accepts no further calls: a writer or a SHA-256 context that
         * is finished, a writer that failed to write a record or whose callback
         * failed, a manifest writer whose walk, signed part or verify callback
         * failed, or a reader that failed to read an object or whose callback
         * failed. The errno is ESTALE. For a reader or a uapi16_writer, the error
         * describes what ended the object, with the record and the file where they
         * are known. A second call to a finish function does not fail this way: it
         * returns the same result as the first.
         */
        UAPI16_ERROR_ENDED = 13,
        /**
         * A manifest is malformed, or a file object is not one that a manifest
         * can hold. uapi16_error_manifest_problem() returns the rule that it
         * breaks, uapi16_error_field() the field, and uapi16_error_record_number()
         * the record. The errno is EBADMSG.
         */
        UAPI16_ERROR_MANIFEST = 14,
        /**
         * A file object or a manifest is revoked. The errno is EKEYREVOKED.
         */
        UAPI16_ERROR_REVOKED = 19,
        /**
         * The time is before the start of the validity window of a file object
         * or a manifest. The errno is EKEYEXPIRED.
         */
        UAPI16_ERROR_NOT_YET_VALID = 20,
        /**
         * The time is at or after the end of the validity window of a file
         * object or a manifest. The errno is EKEYEXPIRED.
         */
        UAPI16_ERROR_EXPIRED = 21,
        /**
         * A callback that the caller set failed: one that received the signed
         * part, see uapi16_reader_set_signed_part_fn() and uapi16_verifier_ops_t,
         * or one that verified a signature object, see uapi16_verify_fn_t. The
         * errno is the one that the callback returned, EIO if it returned -EAGAIN,
         * -EWOULDBLOCK, -EINTR or a number below -4095, and EOPNOTSUPP if it
         * stored a verdict that this version of the library does not define.
         */
        UAPI16_ERROR_CALLBACK = 22,
        /**
         * The manifest has no signature object, and the verifier of the reader
         * needs one, see uapi16_reader_set_verifier(). It is also the error of a
         * writer that is finished without a signature object after it passed its
         * signed part to be signed, see uapi16_manifest_writer_finish() and
         * uapi16_writer_finish(). The errno is ENOKEY.
         */
        UAPI16_ERROR_UNSIGNED = 23,
        /**
         * The verifier of the reader did not return UAPI16_VERDICT_VERIFIED for
         * any signature object, see uapi16_reader_set_verifier(), or the
         * verifier of a writer did not return UAPI16_VERDICT_VERIFIED for a
         * signature object, see uapi16_writer_set_verifier(). The errno is
         * EKEYREJECTED.
         */
        UAPI16_ERROR_NOT_VERIFIED = 24,
        /**
         * A manifest has more signature objects than a reader accepts, or a
         * writer was given more than it writes, see
         * uapi16_reader_set_max_signatures(). The errno is E2BIG.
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
 * The naming rules of a manifest, as uapi16_error_name_problem() returns
 * the one that a name breaks.
 */
enum uapi16_name_problem_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The name is not UTF-8.
         */
        UAPI16_NAME_PROBLEM_NOT_UTF8 = 1,
        /**
         * The name is empty.
         */
        UAPI16_NAME_PROBLEM_EMPTY = 2,
        /**
         * The name is longer than UAPI16_NAME_MAX bytes.
         */
        UAPI16_NAME_PROBLEM_TOO_LONG = 3,
        /**
         * The first component of the name is "Uapi16Manifest" or starts with
         * "Uapi16Manifest.", which the specification reserves for the manifest
         * and the files that belong to it. No file object has such a name, but
         * the file that a contents object names can.
         */
        UAPI16_NAME_PROBLEM_RESERVED = 4,
        /**
         * The name contains a control character: ASCII 0 to 31 or 127.
         */
        UAPI16_NAME_PROBLEM_CONTROL_CHARACTER = 5,
        /**
         * The name contains a Unicode noncharacter.
         */
        UAPI16_NAME_PROBLEM_NONCHARACTER = 6,
        /**
         * A component of the name is empty: the name starts or ends with a slash,
         * or has two slashes in a row.
         */
        UAPI16_NAME_PROBLEM_EMPTY_COMPONENT = 7,
        /**
         * A component of the name is "." or "..".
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
 * The rules of the specification that a manifest or a file object can
 * break, as uapi16_error_manifest_problem() returns them. Each rule has a
 * name that never changes, given here in parentheses, which
 * uapi16_manifest_problem_name() returns.
 */
enum uapi16_manifest_problem_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * A record is not valid JSON ("notJson").
         */
        UAPI16_MANIFEST_PROBLEM_NOT_JSON = 1,
        /**
         * An object of a record has a key twice, which the specification does not
         * permit ("duplicateKey").
         */
        UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY = 2,
        /**
         * A string contains what the specification does not permit in strings: a
         * Unicode noncharacter or U+0000, raw or escaped ("invalidString").
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_STRING = 3,
        /**
         * A record is not a JSON object ("notObject").
         */
        UAPI16_MANIFEST_PROBLEM_NOT_OBJECT = 4,
        /**
         * A record is not UTF-8 ("notUtf8").
         */
        UAPI16_MANIFEST_PROBLEM_NOT_UTF8 = 5,
        /**
         * A record contains a null byte ("nulByte").
         */
        UAPI16_MANIFEST_PROBLEM_NUL_BYTE = 6,
        /**
         * A record does not start with the record separator ("recordSeparator").
         */
        UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR = 7,
        /**
         * A record is larger than UAPI16_RECORD_SIZE_MAX ("recordTooLarge").
         * uapi16_error_manifest_problem() returns it for UAPI16_ERROR_TOO_LARGE,
         * and for a value that a setter refuses as too large.
         */
        UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE = 8,
        /**
         * The manifest contains no object at all ("empty").
         */
        UAPI16_MANIFEST_PROBLEM_NO_OBJECTS = 9,
        /**
         * The trailer object is missing ("noTrailer").
         */
        UAPI16_MANIFEST_PROBLEM_NO_TRAILER = 10,
        /**
         * Data follows the trailer object ("dataAfterTrailer").
         */
        UAPI16_MANIFEST_PROBLEM_DATA_AFTER_TRAILER = 11,
        /**
         * A file object follows a signature object ("fileAfterSignature").
         */
        UAPI16_MANIFEST_PROBLEM_FILE_AFTER_SIGNATURE = 12,
        /**
         * The first object has no media type, or a media type is not a string,
         * or is not that of a manifest where the specification requires it
         * ("mediaType").
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_MEDIA_TYPE = 13,
        /**
         * The root file object has a name ("firstHasName").
         */
        UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME = 14,
        /**
         * The root file object is not a directory ("firstNotDirectory").
         */
        UAPI16_MANIFEST_PROBLEM_ROOT_NOT_DIRECTORY = 15,
        /**
         * An object after the first one has no name ("noName").
         */
        UAPI16_MANIFEST_PROBLEM_NO_NAME = 16,
        /**
         * A name is not one that a file object can have, for the rule that
         * uapi16_error_name_problem() returns ("invalidName").
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_NAME = 17,
        /**
         * Two objects have the same name ("duplicateName").
         */
        UAPI16_MANIFEST_PROBLEM_DUPLICATE_NAME = 18,
        /**
         * A file object is out of place: it is below one that is not a
         * directory, or, in a complete manifest, its directory is not listed or
         * the entries of its directory ended before it. In a manifest that is
         * not complete, see uapi16_file_object_complete(), it comes after file
         * objects below it ("misplaced").
         */
        UAPI16_MANIFEST_PROBLEM_MISPLACED = 19,
        /**
         * A file object comes after one that it sorts before, in the order that
         * the manifest declares ("outOfOrder").
         */
        UAPI16_MANIFEST_PROBLEM_OUT_OF_ORDER = 20,
        /**
         * A file object has a field of a feature that the manifest does not list
         * in `features`, whatever the field holds ("unlistedFeature").
         */
        UAPI16_MANIFEST_PROBLEM_UNLISTED_FEATURE = 21,
        /**
         * A symbolic link has no target in a manifest that records the targets of
         * symbolic links ("noTarget").
         */
        UAPI16_MANIFEST_PROBLEM_NO_TARGET = 22,
        /**
         * A file object has an inode type that the specification does not define
         * ("unknownType").
         */
        UAPI16_MANIFEST_PROBLEM_UNKNOWN_TYPE = 23,
        /**
         * A field has the wrong JSON type or shape ("fieldType").
         */
        UAPI16_MANIFEST_PROBLEM_WRONG_FIELD_TYPE = 24,
        /**
         * The value of a field is out of range ("fieldRange").
         */
        UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE = 25,
        /**
         * An object has a field that it cannot have, whatever the field holds: one
         * that its inode type does not permit, one that only the root file object
         * has on another object, or one that only the other file objects have on
         * the root file object ("fieldNotPermitted").
         */
        UAPI16_MANIFEST_PROBLEM_FIELD_NOT_PERMITTED = 26,
        /**
         * Two fields contradict each other ("contradiction").
         */
        UAPI16_MANIFEST_PROBLEM_CONTRADICTION = 27,
        /**
         * A contents object is malformed, a file object has more than
         * UAPI16_CONTENTS_MAX of them, or the `contents` field of a regular
         * file is an empty list ("contents").
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS = 28,
        /**
         * A signature object is malformed ("signature").
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_SIGNATURE = 29,
        /**
         * The field `extendedAttributes` is malformed ("extendedAttributes").
         */
        UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES = 30,
        /**
         * An object has a key that is none of the keys that the specification
         * defines for it, but equals one when ASCII letters are compared without
         * regard to case, such as `Size` for `size` ("fieldCase").
         */
        UAPI16_MANIFEST_PROBLEM_FIELD_CASE = 31,
        /**
         * A key of an object that the specification defines keys for is not
         * printable ASCII, 32 to 126. These objects are the object of a record,
         * whatever its media type, a contents object, the object of
         * `extendedAttributes` and the value of an extended attribute
         * ("keyNotPrintable").
         */
        UAPI16_MANIFEST_PROBLEM_KEY_NOT_PRINTABLE = 32,
        /**
         * A record is empty: its record separator is followed by nothing but
         * whitespace up to the next record separator, or directly by it
         * ("emptyRecord").
         */
        UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD = 33,
        /**
         * A file object is a directory in a manifest that lists no directory
         * but the root, as its root declares with UAPI16_COMPLETE_NO_DIR
         * ("directoryNotPermitted").
         */
        UAPI16_MANIFEST_PROBLEM_DIRECTORY_NOT_PERMITTED = 34,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum uapi16_manifest_problem_t uapi16_manifest_problem_t;
#else
typedef uint64_t uapi16_manifest_problem_t;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/**
 * The read-only state of a file object, see
 * uapi16_file_object_set_read_only().
 */
enum uapi16_read_only_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The object does not state whether the file is read-only.
         * uapi16_file_object_set_read_only() removes the field with it, and
         * uapi16_file_object_read_only() fails with ENODATA for such an object.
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
 * uapi16_name_order_t is the result of uapi16_name_compare(): whether one
 * name sorts before or after another in code point order, or is the
 * same.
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
         * The names are the same.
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
         * The reader has read and checked the trailer, and the input ended after
         * it. So the manifest is not truncated, and the callbacks of the reader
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
 * Where the data of a source is, see uapi16_source_t.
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
         * A URL, which the caller fetches.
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
 * The flags of `uapi16_source_t.flags`.
 */
enum uapi16_source_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The source is the file of the object's own name, which the specification
         * implies for a regular file without contents objects.
         */
        UAPI16_SOURCE_FLAG_IMPLIED = (1 << 0),
        /**
         * The data is only a part of the stored bytes. The caller reads only
         * [`stored_offset`, `stored_offset` + `stored_size`).
         */
        UAPI16_SOURCE_FLAG_RANGE = (1 << 1),
        /**
         * The caller reads and checks all of the source, decodes it if it is
         * encoded, and cuts out [`cut_offset`, `cut_offset` + `data_size`).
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
 * The bits of `uapi16_source_t.mask`, one for each field that the library
 * filled in. A field without a bit is always filled in.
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
         * `stored_size`.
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
         * `data_size`.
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
 * Why the caller cannot use a source, as `uapi16_source_t.refused` holds
 * it: the first of these reasons that applies. uapi16_refused_name()
 * returns the name of each.
 */
enum uapi16_refused_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The caller can use the source.
         */
        UAPI16_REFUSED_NONE = 0,
        /**
         * `url` is neither an http nor an https URL, and `accept` does not have
         * UAPI16_ACCEPT_URL_OTHER.
         */
        UAPI16_REFUSED_URL_SCHEME = 1,
        /**
         * `encoding` is identity, which stands for no encoding. The
         * specification requires consumers to refuse it.
         */
        UAPI16_REFUSED_IDENTITY_ENCODING = 2,
        /**
         * The contents object names no file, and the file object is the root,
         * whose name stands for the directory of the manifest.
         */
        UAPI16_REFUSED_NO_FILE = 3,
        /**
         * The bit of the content coding is not in `accept`, or the coding has no
         * bit and `accept` does not have UAPI16_ACCEPT_ENCODING_OTHER.
         */
        UAPI16_REFUSED_ENCODING = 4,
        /**
         * The HTTP header fields include one that the HTTP client sets itself,
         * such as Host or Range, whatever the case of the name.
         */
        UAPI16_REFUSED_CLIENT_HEADER_FIELD = 5,
        /**
         * No hash covers the data, and `accept` does not have
         * UAPI16_ACCEPT_UNVERIFIABLE. A literal is never refused this way, since
         * the manifest itself covers it.
         */
        UAPI16_REFUSED_UNVERIFIABLE = 6,
        /**
         * The plan has UAPI16_SOURCE_FLAG_RANGE and `accept` lacks
         * UAPI16_ACCEPT_RANGE, or it has UAPI16_SOURCE_FLAG_CUT and `accept` lacks
         * UAPI16_ACCEPT_CUT. A literal never needs UAPI16_ACCEPT_RANGE.
         */
        UAPI16_REFUSED_PART = 7,
        /**
         * The source is a literal that is too short for the plan:
         * [`stored_offset`, `stored_offset` + `stored_size`) does not lie inside
         * it. No flag waives this. A reader refuses a manifest with such a
         * literal, so only an object that a caller changed has one, such as an
         * object with a size larger than its literal.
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
 * The flags that state which sources of a file object a caller can use.
 * The flags of the kinds select the sources that
 * uapi16_file_object_next_source() returns, and the other flags set the
 * `refused` field of each. A caller can refuse more on its own, but it can
 * waive a refusal of the library only with one of these flags:
 * UAPI16_ACCEPT_URL_OTHER, UAPI16_ACCEPT_ENCODING_OTHER,
 * UAPI16_ACCEPT_UNVERIFIABLE, UAPI16_ACCEPT_RANGE or UAPI16_ACCEPT_CUT.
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
         * The caller can read a range of the stored bytes, such as with pread(2)
         * or an HTTP range request. Literals never need it.
         */
        UAPI16_ACCEPT_RANGE = (1 << 4),
        /**
         * The caller can read all of a source, check it, decode it, and cut the
         * data out.
         */
        UAPI16_ACCEPT_CUT = (1 << 5),
        /**
         * URLs of schemes other than http and https. The caller vets them.
         */
        UAPI16_ACCEPT_URL_OTHER = (1 << 6),
        /**
         * Content codings that have no flag here. The caller vets their names.
         */
        UAPI16_ACCEPT_ENCODING_OTHER = (1 << 7),
        /**
         * The content coding gzip, which the caller decodes. Bits 16 and above
         * are content codings, named as in the IANA registry, which
         * uapi16_accept_from_encoding() looks up by name.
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
 * The flags of uapi16_gpt_flags_t that a file object also holds as
 * separate fields, as the Discoverable Partitions Specification defines
 * them for its partition types.
 */
enum uapi16_gpt_flag_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The "grow file system" flag, see
         * uapi16_file_object_set_gpt_named_flags().
         */
        UAPI16_GPT_FLAG_GROW_FILE_SYSTEM = (1ull << 59),
        /**
         * The "read-only" flag, see uapi16_file_object_set_read_only().
         */
        UAPI16_GPT_FLAG_READ_ONLY = (1ull << 60),
        /**
         * The "no auto" flag, see uapi16_file_object_set_gpt_named_flags().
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
 * Whether a file may be used: the validity field of a file object.
 */
enum uapi16_validity_t
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint64_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
        /**
         * The file is not revoked. A reader also reads a value that this
         * version of the library does not know as UAPI16_VALIDITY_GOOD.
         */
        UAPI16_VALIDITY_GOOD = 0,
        /**
         * The file is revoked and must no longer be used.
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
 * Summary: create, get and set contents objects
 *
 * A uapi16_contents_object describes one place where the data of a file
 * object is stored, and how it is stored there.
 * uapi16_contents_object_new() creates one, and
 * uapi16_contents_object_free() frees it.
 * uapi16_file_object_add_contents_object() gives a contents object to a
 * file object, and uapi16_file_object_contents_object() returns one of the
 * contents objects of a file object.
 *
 * A contents object names one place at most: a file next to the manifest,
 * a URL, or a literal, which is the data itself, carried in the manifest.
 * A contents object that names none has the data in the file of the file
 * object's own name next to the manifest. The data can be stored in an
 * encoding, an HTTP content coding such as gzip. The encoded size and hash
 * are those of the stored data, and the original size and hash are those
 * of all of the decoded data. The data of the file object is the part of
 * the decoded data that starts at the offset.
 *
 * A setter stores what it is given, and checks only its arguments. A
 * writer checks the contents objects together with their file object. A
 * reader fills in the sizes and hashes that follow from other fields, and
 * getters return them like any other value. A setter of the place, the
 * encoding, a size or a hash removes the values that a reader filled in,
 * since they may no longer be correct.
 *
 * The object keeps a copy of every string and all bytes that it is given.
 *
 * Return value: On failure, the functions that take `reterr_error` also
 * store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
 * kind is the one given in parentheses after the errno below. The caller
 * frees it with uapi16_error_free().
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `contents` is NULL, or one of
 *   the `ret_` arguments is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
 *   pointer that is not NULL, such as an error that was not freed. In that
 *   case, the function stores no error.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 */
typedef struct uapi16_contents_object uapi16_contents_object;

/**
 * Summary: get the details of a failed call
 *
 * A uapi16_error describes why a call failed. A function that takes
 * `reterr_error` stores one in `*reterr_error` when it fails, unless
 * `reterr_error` is NULL, and uapi16_error_free() frees it.
 * `*reterr_error` must be NULL. A function that finds anything else there,
 * such as an error that was not freed, fails with EINVAL before it does
 * anything else, and leaves `*reterr_error` unchanged.
 *
 * An error has a kind, see uapi16_error_kind_t, an errno, which the
 * function returned as a negative value, and a human-readable message.
 * Depending on the error, it also names a file, a feature, a rule, a field
 * or a record. The strings and bytes that the functions on this page
 * return belong to the error and stay valid until it is freed, or are
 * constants of the library.
 */
typedef struct uapi16_error uapi16_error;

/**
 * Summary: create file objects and get and set their common fields
 *
 * A uapi16_file_object holds what a manifest states about one file, or
 * about the root directory of the tree that the manifest describes.
 * uapi16_file_object_new() creates one, uapi16_reader_next() reads one,
 * uapi16_reader_root() returns the root of a reader, and
 * uapi16_file_object_free() frees a file object.
 *
 * The root is the file object with the empty name. It is a directory.
 * Besides its own attributes, the root holds the features that the
 * manifest records, the order of its file objects and which files of its
 * tree it lists, see uapi16_file_object_set_features(3), the label, UUID
 * and volume serial number of the file system, see
 * uapi16_file_object_set_fs_label(3), and the disk UUID of a GPT partition
 * table. It has no size, no hash, no target, no device numbers, no inode
 * token, no DOS attributes and no partition fields.
 *
 * A setter stores what it is given, and checks only its arguments. A
 * writer checks the whole object when it writes it. A reader also fills in
 * the values that the manifest implies without stating them: a size and a
 * hash that follow from other fields, and the defaults of the features
 * that the manifest records, such as a cleared flag or an empty list of
 * extended attributes. Getters return them like any other value, and a
 * writer leaves them out again. A filled-in value that the caller passes
 * back to a setter becomes a stated value.
 *
 * A reader refuses a manifest, and a writer an object, with a field that
 * holds one of the `_NONE` values, such as UAPI16_SIZE_NONE.
 *
 * The object keeps a copy of every string and all bytes that it is given,
 * and takes ownership of the contents objects that it is given.
 *
 * Return value: On failure, the functions that take `reterr_error` also
 * store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
 * kind is the one given in parentheses after the errno below. The caller
 * frees it with uapi16_error_free().
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `object` is NULL, or one of the
 *   `ret_` arguments is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
 *   pointer that is not NULL, such as an error that was not freed. In that
 *   case, the function stores no error.
 * - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
 *   child of a fork(2) with an object that the parent created.
 */
typedef struct uapi16_file_object uapi16_file_object;

/**
 * Summary: create and set the options of a manifest writer
 *
 * A uapi16_manifest_options holds the options of a manifest writer: the
 * features that the manifest records, which files of its tree it lists,
 * and whether the writer syncs a new file. uapi16_manifest_options_new()
 * creates options, and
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
 * UAPI16_READ_END, the manifest may be truncated. A caller that needs a
 * signed manifest must set a verifier with uapi16_reader_set_verifier().
 * With a verifier, UAPI16_READ_END means that the manifest is not
 * truncated and that the verifier accepted it. Without one, it means only
 * that the manifest is not truncated, and a manifest that ends without
 * UAPI16_READ_SIGNATURES_BEGIN has no signature objects. A manifest that
 * the verifier accepted need not be current: an older manifest signed
 * with the same key is accepted as well. What makes a manifest expire is
 * the validity window of its root, which
 * uapi16_file_object_check_validity() checks.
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
 * them. It sets no verifier, so it reads any valid manifest, signed or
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
 * A uapi16_sha256_context computes the SHA-256 hash of data that comes in
 * pieces, such as the data of a file while it is copied into an image.
 * uapi16_sha256_context_new() creates one, and
 * uapi16_sha256_context_free() frees it.
 *
 * It computes the hashes of the data of files, both for a manifest that
 * records them and for a caller that checks data against a manifest. A caller
 * does not need it to sign a manifest or to verify a signature: a signer signs
 * the signed part itself, see uapi16_reader_set_signed_part_fn().
 *
 * Errors:
 *
 * - EINVAL: `sha256` is NULL, or one of the `ret_` arguments is NULL.
 * - ECHILD: The function was called in the child of a fork(2) with an
 *   object that the parent created.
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
 * signature, so a caller must not let them change what a verified
 * manifest means. The mechanism and the key only help to pick the
 * verifier and the key for a signature. Metadata that a signature should
 * cover, such as the purpose of a manifest, belongs in the root, which is
 * signed, see uapi16_file_object_add_extension().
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
 * Notes: A key that signs manifests should not also sign data or digests
 * that others choose, as a service that signs submitted build artifacts
 * does. A signature does not say what it was made for, so whoever gets the
 * key to sign the bytes of a manifest, or their digest, has a valid
 * signature of that manifest.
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
 * characters, so a callback that prints one must escape it. No signature
 * covers its mechanism, its key and its extension fields: they can help to
 * find the key to check the signature with, but the callback must not let
 * them change what a verified manifest means. A callback for "openpgp"
 * must only accept a signature of a binary document, signature type 0x00,
 * as the specification requires, and store UAPI16_VERDICT_BAD for one of
 * any other type.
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
 * uapi16_extension_t holds an extension field of an object, as
 * uapi16_file_object_extension() returns it and
 * uapi16_file_object_set_extensions() takes it: a name of the form
 * x<Vendor>Foobar, such as "xAmutableQuarry", and its value, one JSON value
 * as text. The strings that an object returns belong to it.
 */
typedef struct {
        /**
         * The name.
         */
        const char *name;
        /**
         * The value, as null-terminated JSON text.
         */
        const char *value;
} uapi16_extension_t;

/**
 * uapi16_sha256_digest_t holds a SHA-256 hash.
 */
typedef union {
        uint8_t bytes[UAPI16_SHA256_SIZE];
        uint64_t qwords[UAPI16_SHA256_QWORDS];
} uapi16_sha256_digest_t;

/**
 * uapi16_inode_token_t holds the inode token of a file, see
 * uapi16_file_object_set_inode_token().
 */
typedef uint64_t uapi16_inode_token_t;

/**
 * uapi16_xattr_t holds an extended attribute of the user namespace, as
 * uapi16_file_object_user_xattr() returns it and
 * uapi16_file_object_set_user_xattrs() takes it. The name and the value
 * that a file object returns belong to it.
 */
typedef struct {
        /**
         * The name, without the "user." prefix.
         */
        const char *name;
        /**
         * The value, which is not null-terminated.
         */
        const void *value;
        /**
         * The size of the value in bytes.
         */
        size_t size;
} uapi16_xattr_t;

/**
 * uapi16_flags_t holds flags or attributes as bits: those that an object
 * states, and those of them that are set. Bits of `set` that are not in
 * `stated` are ignored.
 */
typedef struct {
        /**
         * The bits that the object states.
         */
        uint64_t stated;
        /**
         * Those of them that are set.
         */
        uint64_t set;
} uapi16_flags_t;

/**
 * uapi16_accept_flags_t holds a set of uapi16_accept_flag_t flags, combined
 * with bitwise OR.
 */
typedef uint64_t uapi16_accept_flags_t;

/**
 * uapi16_source_t describes one place where the data of a file object is
 * stored, as uapi16_file_object_next_source() returns it: a contents
 * object, or, for a regular file without any, the file of its own name. It
 * describes where the data is, how it is stored, and how to get it. The
 * caller reads [`stored_offset`, `stored_offset` + `stored_size`) of the
 * stored bytes and checks it against `stored_sha256`. If the source has an
 * encoding, the caller decodes what it read, and checks all of it against
 * `decoded_size` and `decoded_sha256`. Then it takes
 * [`cut_offset`, `cut_offset` + `data_size`) of the result, and checks
 * that against `data_sha256`. A size whose bit is not in `mask` extends to
 * the end, and a hash whose bit is not in `mask` is not checked.
 *
 * The plan depends on the source:
 *
 * - An encoded source: the caller reads all of it, checks it against its
 *   `encoded_sha256`, decodes it, cuts the data out, and checks the data
 *   against the hash of the object.
 * - An unencoded source that has a hash of the object, or is a literal:
 *   the caller reads the data, checks it against the hash of all of the
 *   source if the data is all of it, and against the hash of the object
 *   otherwise, and cuts nothing. `data_sha256` is the hash of the object,
 *   unless `stored_sha256` is already that hash.
 * - An unencoded source without a hash of the object, but with a hash of
 *   all of it: the caller reads all of it, checks it against its
 *   `original_sha256`, and cuts the data out. The plan has no
 *   `data_sha256`.
 * - An unencoded source without any hash: the caller reads the data, and
 *   checks nothing.
 *
 * For an encoded source, `decoded_size` is its `original_size`, and
 * `decoded_sha256` its `original_sha256`, unless that is the same hash as
 * `stored_sha256` or `data_sha256`. The data starts at `offset` in the
 * decoded source, which is `stored_offset` + `cut_offset`, and is
 * `data_size` long.
 *
 * UAPI16_SOURCE_FLAG_RANGE is set when the data is only a part of the
 * stored bytes, so the caller reads only
 * [`stored_offset`, `stored_offset` + `stored_size`).
 * UAPI16_SOURCE_FLAG_CUT is set when the caller must read and check all of
 * the source, and then cut the data out of what it read and, for an encoded
 * source, decoded. A source with one of these flags is refused with
 * UAPI16_REFUSED_PART unless `accept` has UAPI16_ACCEPT_RANGE or
 * UAPI16_ACCEPT_CUT, respectively. A literal never needs
 * UAPI16_ACCEPT_RANGE.
 *
 * The reader checks a literal as far as it can without decoding it: the stored
 * bytes against `encoded_size` and `encoded_sha256`, the stored bytes of a
 * literal without an encoding also against `original_size` and
 * `original_sha256`, and the data in it, starting at the offset and for the
 * size of the object, against the hash of the object. So a caller does not
 * hash a literal without an encoding again. A caller that decodes a literal
 * checks the result against `decoded_size`, `decoded_sha256` and `data_sha256`
 * itself, as for every source with an encoding.
 *
 * Every plan follows these rules, so a caller need not check them:
 *
 * - A plan with UAPI16_SOURCE_FLAG_RANGE has neither an encoding nor
 *   UAPI16_SOURCE_FLAG_CUT.
 * - A plan with UAPI16_SOURCE_FLAG_CUT has a `stored_offset` of 0, and a
 *   plan without it a `cut_offset` of 0. So at most one of the two is not 0,
 *   and with neither flag both are 0: the data starts at the start of the
 *   source, as it does for the implied one.
 * - Only a source with an encoding has `decoded_size` and `decoded_sha256`.
 * - A literal without an encoding has `stored_size` and `data_size`, and a
 *   `cut_offset` of 0: its data is [`stored_offset`, `stored_offset` +
 *   `stored_size`) of the literal. An encoded literal has a `stored_offset`
 *   of 0 and `stored_size`. The bytes to read lie inside the literal, or the
 *   source is refused with UAPI16_REFUSED_SHORT_LITERAL, whatever the caller
 *   accepts.
 *
 * The strings, the literal and the header fields belong to the object.
 * They stay valid until its contents objects or its name are set again, a
 * reader fills it again, or it is freed. The hashes are copied into the
 * struct. The object overwrites its copy of the value of a header field
 * with zeros when it frees it, since the value can carry a credential, see
 * uapi16_http_header_t.
 *
 * A later version of the library can add fields at the end of the struct,
 * each with a new UAPI16_SOURCE_HAS_* bit. The caller passes the size of
 * its struct to the function that fills it, and tests the bit of a field,
 * never its value.
 *
 * Notes: A caller should open a file source only below the directory of
 * the manifest: with openat2(2) and RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS
 * and RESOLVE_NO_MAGICLINKS, and with O_RDONLY, O_NONBLOCK, O_NOCTTY and
 * O_CLOEXEC, so that a FIFO there cannot block the open. Otherwise, a
 * privileged copy could follow a symbolic link that someone planted in the
 * directory, and read a file that they cannot read. The caller then uses
 * fstat(2) to check that the source is a regular file of a size that
 * fits: for an unencoded source, at least `offset` + `data_size` long, and
 * `original_size` long if `mask` has its bit, and for an encoded one,
 * `encoded_size` long if `mask` has its bit.
 */
typedef struct {
        /**
         * The UAPI16_SOURCE_HAS_* bits of the fields that the library filled in.
         */
        uint64_t mask;
        /**
         * The index of its contents object, counting from 0, and 0 for the implied
         * source.
         */
        size_t index;
        /**
         * A uapi16_source_kind_t.
         */
        uapi16_source_kind_t kind;
        /**
         * UAPI16_SOURCE_FLAG_IMPLIED, UAPI16_SOURCE_FLAG_RANGE and
         * UAPI16_SOURCE_FLAG_CUT.
         */
        uint64_t flags;
        /**
         * Why the caller cannot use the source, or UAPI16_REFUSED_NONE.
         */
        uapi16_refused_t refused;
        /**
         * With UAPI16_SOURCE_HAS_FILE: the path of the file of a source of
         * UAPI16_SOURCE_KIND_FILE, relative to the directory of the manifest. It
         * is UTF-8 without a null byte or another control character, at most
         * UAPI16_NAME_MAX bytes long, and none of its components is empty, "." or
         * "..".
         */
        const char *file;
        /**
         * With UAPI16_SOURCE_HAS_URL: the URL of a source of
         * UAPI16_SOURCE_KIND_URL, an absolute URI of any scheme.
         */
        const char *url;
        /**
         * With UAPI16_SOURCE_HAS_URL: the number of header fields of the HTTP
         * requests for the data, see uapi16_file_object_source_http_header().
         */
        size_t n_http_headers;
        /**
         * With UAPI16_SOURCE_HAS_LITERAL: the stored bytes of a source of
         * UAPI16_SOURCE_KIND_LITERAL.
         */
        const void *literal;
        /**
         * With UAPI16_SOURCE_HAS_LITERAL: the number of those bytes.
         */
        size_t literal_size;
        /**
         * With UAPI16_SOURCE_HAS_ENCODING: the HTTP content coding in which the
         * data is stored.
         */
        const char *encoding;
        /**
         * With UAPI16_SOURCE_HAS_ENCODED_SIZE: the size of all of the stored
         * source.
         */
        uint64_t encoded_size;
        /**
         * With UAPI16_SOURCE_HAS_ENCODED_SHA256: the hash of all of the stored
         * source.
         */
        uapi16_sha256_digest_t encoded_sha256;
        /**
         * With UAPI16_SOURCE_HAS_ORIGINAL_SIZE: the size of all of the decoded
         * data, of which the data of the file object can be a part.
         */
        uint64_t original_size;
        /**
         * With UAPI16_SOURCE_HAS_ORIGINAL_SHA256: the hash of all of the decoded
         * data.
         */
        uapi16_sha256_digest_t original_sha256;
        /**
         * The offset of the data in the decoded source, and so in the file of
         * an unencoded source.
         */
        uint64_t offset;
        /**
         * The offset of the bytes to read in the stored bytes.
         */
        uint64_t stored_offset;
        /**
         * With UAPI16_SOURCE_HAS_STORED_SIZE: the number of bytes to read. Without
         * it, the bytes to read extend to the end.
         */
        uint64_t stored_size;
        /**
         * With UAPI16_SOURCE_HAS_STORED_SHA256: the hash of exactly the bytes to
         * read.
         */
        uapi16_sha256_digest_t stored_sha256;
        /**
         * With UAPI16_SOURCE_HAS_DECODED_SIZE: the size of all of the decoded
         * bytes, of an encoded source only.
         */
        uint64_t decoded_size;
        /**
         * With UAPI16_SOURCE_HAS_DECODED_SHA256: the hash of all of the decoded
         * bytes, of an encoded source only.
         */
        uapi16_sha256_digest_t decoded_sha256;
        /**
         * The offset of the data in what was read and decoded.
         */
        uint64_t cut_offset;
        /**
         * With UAPI16_SOURCE_HAS_DATA_SIZE: the length of the data. Without it,
         * the data extends to the end.
         */
        uint64_t data_size;
        /**
         * With UAPI16_SOURCE_HAS_DATA_SHA256: the hash of the data.
         */
        uapi16_sha256_digest_t data_sha256;
} uapi16_source_t;

/**
 * uapi16_http_header_t holds a header field of the HTTP requests for the
 * data at the URL of a contents object, as
 * uapi16_contents_object_http_header() returns it and
 * uapi16_contents_object_set_http_headers() takes it. The strings that a
 * contents object returns belong to it.
 *
 * Notes: A header value can carry a credential, so a contents object
 * overwrites its copies of the values with zeros before it frees them. The
 * library does not overwrite other copies: the caller's, those in the
 * buffers of a reader and of its JSON parser, the output of a writer, and
 * the records that a manifest writer sorts.
 */
typedef struct {
        /**
         * The name of the field.
         */
        const char *name;
        /**
         * The value of the field.
         */
        const char *value;
} uapi16_http_header_t;

/**
 * uapi16_uuid_t holds a UUID, such as a file system UUID or a partition
 * UUID. The bytes are in the order of the UUID's string form.
 */
typedef union {
        uint8_t bytes[UAPI16_UUID_SIZE];
        uint64_t qwords[UAPI16_UUID_QWORDS];
} uapi16_uuid_t;

/**
 * uapi16_gpt_flags_t holds the attribute field of a GPT partition entry.
 * UEFI defines bits 0 to 2, bits 3 to 47 are reserved, and the partition
 * type defines bits 48 to 63. uapi16_gpt_flag_t names the three of these
 * that a file object also holds as separate fields.
 */
typedef uint64_t uapi16_gpt_flags_t;

/**
 * The value that removes the inode token of a file object, see
 * uapi16_file_object_set_inode_token(). A manifest treats an inode token
 * of 0 as no token.
 */
#define UAPI16_INODE_TOKEN_NONE 0

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * uapi16_manifest_options_new() creates options with the default features,
 * for a manifest that lists every file of its tree and with syncing off,
 * and stores them in `*ret_options`. The default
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
 * uapi16_manifest_options_set_complete() sets the completeness of the
 * manifest to `complete`, see uapi16_complete_t. By default the manifest
 * lists every file of its tree, UAPI16_COMPLETE_YES. The writer declares
 * it in the root that it writes, whatever the root that
 * uapi16_manifest_writer_add_object() adds declares, as it declares the
 * code point order. With UAPI16_COMPLETE_NO, a directory that files were
 * added below, and that was not added itself, is left out instead of made
 * up, and uapi16_manifest_writer_finish() does not fail with ENOENT for it.
 * With UAPI16_COMPLETE_NO_DIR, the manifest lists no directory but the
 * root: uapi16_manifest_writer_add_tree() adds what is in the directories
 * that it walks, but not the directories, and
 * uapi16_manifest_writer_add_object() refuses a directory with EBADMSG. No
 * directory below the top of a walk then drops a feature or fails the walk
 * with EOPNOTSUPP (UAPI16_ERROR_FEATURE_UNAVAILABLE), since nothing that
 * the manifest lists of it needs one, see
 * uapi16_manifest_writer_add_tree().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EOPNOTSUPP: `complete` is a value that this version of the library
 *   does not define.
 */
UAPI16_NODISCARD
int uapi16_manifest_options_set_complete(uapi16_manifest_options *options,
                                         uapi16_complete_t complete);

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
 * written. The whole manifest is written once
 * uapi16_manifest_writer_finish() returns 0.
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
 * manifest records the features of the options, declares the code point
 * order and lists the files that the options say, see
 * uapi16_manifest_options_set_complete(), whatever the root declares of
 * them. The writer refuses a root whose features are neither those of the
 * options nor the default ones (a root that lists no features has the
 * default ones), and a root with a GPT disk UUID. So the root of a reader
 * can be added unchanged if the options record its features.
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
 * created. If the options declare UAPI16_COMPLETE_NO_DIR, see
 * uapi16_manifest_options_set_complete(), the walk adds no directory below
 * `top`, and reads nothing of one but its status and its entries: not its
 * extended attributes, its inode flags, its DOS attributes or the names of
 * its owners. So the walk does not fail, and a walk with
 * UAPI16_ADD_GRACEFUL does not leave the directory out, where it cannot
 * read those, and no field of the directory counts in
 * uapi16_manifest_report_fields_omitted(). Such a directory drops no
 * feature with UAPI16_ADD_ONLY_AVAILABLE_FEATURES either, and fails no walk
 * with EOPNOTSUPP (UAPI16_ERROR_FEATURE_UNAVAILABLE) without it, since
 * nothing that the manifest lists of it needs one.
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
 * refuse a manifest by its counts before it signs it, for example one
 * from which a walk with UAPI16_ADD_GRACEFUL left files out, see
 * uapi16_manifest_report_entries_omitted().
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
 *   directory that was not added itself, the manifest is complete, and the
 *   features of the manifest need its file object.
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
 *   directory that was not added itself, the manifest is complete, and the
 *   features of the manifest need its file object.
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
 *   directory that was not added itself, the manifest is complete, and the
 *   features of the manifest need its file object.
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
 * once, whatever it contains. The manifest still declares what
 * uapi16_manifest_options_set_complete() set, so a caller that needs a
 * complete manifest must refuse one for which this is not 0.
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
 * record separators, whitespace and the objects of other media types,
 * which the reader otherwise skips. A signer signs exactly these bytes.
 *
 * The reader passes the bytes to `fn` in order, each byte once, in
 * nonempty pieces of at most UAPI16_RECORD_SIZE_MAX bytes. It passes the
 * bytes of a record once it has read the record, and passes nothing after
 * the signed part. A piece is in a buffer of the reader, and is valid only
 * during the call to `fn`. `fn` has received the whole signed part by the
 * time uapi16_reader_next() returns UAPI16_READ_SIGNATURES_BEGIN or
 * UAPI16_READ_END.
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
 *
 * A manifest whose root declares that it is not complete, see
 * uapi16_file_object_complete(), may leave out the file objects of
 * directories, and lists the file objects below such a directory
 * together. The reader takes a file object that is not in a directory
 * whose entries it is reading as one in a directory that the manifest
 * leaves out. It still fails with EBADMSG for a file object below one that
 * is not a directory and that comes right before it, for one that comes
 * right after file objects below it, and, if the root declares
 * UAPI16_COMPLETE_NO_DIR, for a directory. In a manifest that declares an
 * order, it also detects those where other file objects come between, and
 * the file objects of a directory that are not together, such as `a/y`
 * after `a/x` and `b`. In a manifest that declares no order, it detects
 * neither, just as it does not detect every duplicate name. A file object
 * below a directory that the manifest lists, but not among the file
 * objects that follow it right away, then does not inherit the window of
 * validity or the revocation of that directory, see
 * uapi16_file_object_check_validity(). A caller that needs the file
 * objects of a directory together, or that relies on the windows or the
 * revocations of directories, must refuse such a manifest if its root
 * declares no order.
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
 * states what the manifest records, the order in which it lists its file
 * objects and which files it lists, see uapi16_file_object_has_feature(),
 * uapi16_file_object_order() and uapi16_file_object_complete(). If `root`
 * is NULL, the writer writes the root that uapi16_file_object_new() creates
 * for the empty name, which records the default features and declares the
 * code point order. With the root of a reader, the new manifest records the
 * same features and declares the same order and the same completeness as
 * the one that was read. A root that the writer refuses is not written,
 * and the writer is not changed.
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
 * manifest declares. A manifest that is not complete may leave out the
 * directory, see uapi16_reader_next(). A refused object is not written,
 * and the writer is not changed.
 *
 * In a manifest that declares no order, the writer does not check the
 * order of the names. It still refuses a name that repeats the name
 * directly before it, or the name of the directory whose entries it
 * follows, but no other duplicate. In a manifest that is not complete, it
 * does not detect the file objects of a directory that are not together
 * either.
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
 * null-terminated. For the mechanism "openpgp" it is an OpenPGP signature
 * of a binary document, signature type 0x00, without ASCII armor. For
 * "pkcs7" it is a signature in DER.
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
 *   value that a reader accepts. uapi16_error_name_problem() and
 *   uapi16_error_manifest_problem() return what they return for
 *   uapi16_file_object_add_extension().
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
 * uapi16_file_object_new() creates a file object for a regular file named
 * `name`, with no other fields set, and stores it in `*ret_object`. `name`
 * is the path of the file below the root of the tree, as in a manifest:
 * components separated by single slashes, none of them empty, "." or
 * "..". An empty name creates the root: a directory that records the
 * default features and declares the code point order, and has no other
 * fields. With that order, uapi16_writer_write_file() refuses file objects
 * that are out of order, which includes duplicate names. A caller that
 * writes file objects in its own order sets the order to
 * UAPI16_ORDER_NONE with uapi16_file_object_set_order().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is NULL, or is not a
 *   name that a manifest can hold. uapi16_error_name_problem() returns the
 *   reason.
 */
UAPI16_NODISCARD
int uapi16_file_object_new(const char *name,
                           uapi16_file_object **ret_object,
                           uapi16_error **reterr_error);

/**
 * uapi16_file_object_free() frees `object`. `object` may be NULL. The root
 * of a reader belongs to the reader and must not be freed with
 * uapi16_file_object_free().
 *
 * Return value: NULL.
 */
uapi16_file_object *uapi16_file_object_free(uapi16_file_object *object);

/**
 * uapi16_file_object_set_name() sets the name of the file to `name`, which
 * it checks as uapi16_file_object_new() does. To add a file with several
 * names, a caller can add the object, set the next name, and add it again.
 * A name that is refused leaves the object unchanged.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is NULL, or is not a
 *   name that a manifest can hold. uapi16_error_name_problem() returns the
 *   reason.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The object is the root, or
 *   `name` is empty.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_name(uapi16_file_object *object,
                                const char *name,
                                uapi16_error **reterr_error);

/**
 * uapi16_file_object_name() stores the name of the file in `*ret_name`:
 * its path below the root. The name of the root is the empty string.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_name(const uapi16_file_object *object,
                            const char **ret_name);

/**
 * uapi16_file_object_set_type() sets the type of the file from `st_mode`,
 * as stat(2) reports it: S_IFREG, S_IFDIR, S_IFLNK, S_IFIFO, S_IFCHR,
 * S_IFBLK or S_IFSOCK. It reads only the S_IFMT bits. If the type has
 * data, the object again fills in the size and the hash that its contents
 * objects imply, as a reader does.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `st_mode & S_IFMT` is none of S_IFREG, S_IFDIR, S_IFLNK,
 *   S_IFIFO, S_IFCHR, S_IFBLK and S_IFSOCK.
 * - EINVAL: The object is the root, and `st_mode` is not S_IFDIR.
 */
UAPI16_NODISCARD int uapi16_file_object_set_type(uapi16_file_object *object, uint32_t st_mode);

/**
 * uapi16_file_object_type() stores the type of the file in `*ret_type`, as
 * the S_IFMT bits of an `st_mode`. An object that was given no type is a
 * regular file.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_type(const uapi16_file_object *object, uint32_t *ret_type);

/**
 * uapi16_file_object_set_mode() sets the access mode from `st_mode`, as
 * stat(2) reports it: the permission bits with the set-user-ID,
 * set-group-ID and sticky bits. It ignores the S_IFMT bits.
 * UAPI16_MODE_NONE removes the mode.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `st_mode` has a bit outside 07777 and S_IFMT, and is not
 *   UAPI16_MODE_NONE.
 */
UAPI16_NODISCARD int uapi16_file_object_set_mode(uapi16_file_object *object, uint32_t st_mode);

/**
 * uapi16_file_object_mode() stores the access mode in `*ret_mode`: the
 * permission bits with the set-user-ID, set-group-ID and sticky bits,
 * without the S_IFMT bits.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no mode.
 */
UAPI16_NODISCARD int uapi16_file_object_mode(const uapi16_file_object *object, uint32_t *ret_mode);

/**
 * uapi16_file_object_set_uid() sets the user ID of the owner of the file
 * to `uid`. UAPI16_ID_NONE removes it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_set_uid(uapi16_file_object *object, uint32_t uid);

/**
 * uapi16_file_object_uid() stores the user ID of the owner of the file in
 * `*ret_uid`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no user ID.
 */
UAPI16_NODISCARD int uapi16_file_object_uid(const uapi16_file_object *object, uint32_t *ret_uid);

/**
 * uapi16_file_object_set_gid() sets the group ID of the owner of the file
 * to `gid`. UAPI16_ID_NONE removes it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_set_gid(uapi16_file_object *object, uint32_t gid);

/**
 * uapi16_file_object_gid() stores the group ID of the owner of the file in
 * `*ret_gid`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no group ID.
 */
UAPI16_NODISCARD int uapi16_file_object_gid(const uapi16_file_object *object, uint32_t *ret_gid);

/**
 * uapi16_file_object_set_user_name() sets the name of the user that owns
 * the file to `name`. If `name` is NULL, it removes the name.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is not UTF-8.
 */
UAPI16_NODISCARD int uapi16_file_object_set_user_name(uapi16_file_object *object, const char *name);

/**
 * uapi16_file_object_user_name() stores the name of the user that owns the
 * file in `*ret_user_name`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no user name.
 */
UAPI16_NODISCARD
int uapi16_file_object_user_name(const uapi16_file_object *object,
                                 const char **ret_user_name);

/**
 * uapi16_file_object_set_group_name() sets the name of the group that owns
 * the file to `name`. If `name` is NULL, it removes the name.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_group_name(uapi16_file_object *object,
                                      const char *name);

/**
 * uapi16_file_object_group_name() stores the name of the group that owns
 * the file in `*ret_group_name`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no group name.
 */
UAPI16_NODISCARD
int uapi16_file_object_group_name(const uapi16_file_object *object,
                                  const char **ret_group_name);

/**
 * uapi16_file_object_set_mtime_nsec() sets the modification time of the
 * file to `nsec` nanoseconds since the Epoch. UAPI16_TIME_NONE removes it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_set_mtime_nsec(uapi16_file_object *object, uint64_t nsec);

/**
 * uapi16_file_object_mtime_nsec() stores the modification time of the file
 * in `*ret_mtime_nsec`, in nanoseconds since the Epoch.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no modification time.
 */
UAPI16_NODISCARD
int uapi16_file_object_mtime_nsec(const uapi16_file_object *object,
                                  uint64_t *ret_mtime_nsec);

/**
 * uapi16_file_object_set_size() sets the size of the data of the file to
 * `size` bytes. The size of a symbolic link is the length of its target.
 * UAPI16_SIZE_NONE removes the size. The object then again fills in the
 * size that its contents objects imply, as a reader does, so the object
 * can still have a size afterwards.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_set_size(uapi16_file_object *object, uint64_t size);

/**
 * uapi16_file_object_size() stores the size of the data of the file in
 * `*ret_size`, in bytes.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no size.
 */
UAPI16_NODISCARD int uapi16_file_object_size(const uapi16_file_object *object, uint64_t *ret_size);

/**
 * uapi16_file_object_set_sha256() sets the SHA-256 hash of the data of the
 * file to the hash at `sha256`. If `sha256` is NULL, it removes the hash.
 * The object then again fills in the size and the hash that its contents
 * objects imply, as a reader does.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_sha256(uapi16_file_object *object,
                                  const uapi16_sha256_digest_t *sha256);

/**
 * uapi16_file_object_sha256() stores the SHA-256 hash of the data of the
 * file in `*ret_sha256`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no hash.
 */
UAPI16_NODISCARD
int uapi16_file_object_sha256(const uapi16_file_object *object,
                              uapi16_sha256_digest_t *ret_sha256);

/**
 * uapi16_file_object_set_major() sets the major number of a device node to
 * `major`. UAPI16_DEVICE_NONE removes it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_set_major(uapi16_file_object *object, uint64_t major);

/**
 * uapi16_file_object_major() stores the major number of a device node in
 * `*ret_major`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no major number.
 */
UAPI16_NODISCARD
int uapi16_file_object_major(const uapi16_file_object *object,
                             uint64_t *ret_major);

/**
 * uapi16_file_object_set_minor() sets the minor number of a device node to
 * `minor`. UAPI16_DEVICE_NONE removes it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_file_object_set_minor(uapi16_file_object *object, uint64_t minor);

/**
 * uapi16_file_object_minor() stores the minor number of a device node in
 * `*ret_minor`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no minor number.
 */
UAPI16_NODISCARD
int uapi16_file_object_minor(const uapi16_file_object *object,
                             uint64_t *ret_minor);

/**
 * uapi16_file_object_set_inode_token() sets the inode token of the file to
 * `token`. The file objects with the same token are names of one file. Any
 * nonzero number is a token, and UAPI16_INODE_TOKEN_NONE, which is 0,
 * removes the token. uapi16_manifest_writer_add_object() accepts any
 * tokens and numbers the files as the specification requires.
 * uapi16_writer_write_file() writes the token unchanged, so its caller must
 * number the files itself, from 1, in the order in which they first appear
 * in the manifest.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_inode_token(uapi16_file_object *object,
                                       uapi16_inode_token_t token);

/**
 * uapi16_file_object_inode_token() stores the inode token of the file in
 * `*ret_inode_token`. A reader does not compare the file objects with the
 * same token, see uapi16_reader(3).
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no token, so its file has no other name.
 */
UAPI16_NODISCARD
int uapi16_file_object_inode_token(const uapi16_file_object *object,
                                   uapi16_inode_token_t *ret_inode_token);

/**
 * Summary: get and set the extended attributes of a file object
 *
 * Page: These functions get and set the extended attributes of a
 * uapi16_file_object(3). A manifest holds only those of the user
 * namespace.
 *
 * uapi16_file_object_set_user_xattrs() replaces the extended attributes of
 * the user namespace that the object states with the `n_xattrs`
 * attributes at `xattrs`. If `xattrs` is NULL, the object no longer states
 * anything about extended attributes, regardless of `n_xattrs`. If `xattrs`
 * is not NULL and `n_xattrs` is 0, the object states that the file has
 * none. The names do not include the "user." prefix. The function checks
 * each attribute as uapi16_file_object_add_user_xattr() checks its
 * arguments. On failure, the object is unchanged. `xattrs` may point to
 * names and values that the object itself returned.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: An attribute has a name that is NULL or not UTF-8, or a value
 *   that is NULL with a size that is not 0, or a size that is larger than
 *   PTRDIFF_MAX.
 * - EINVAL: Two attributes have the same name.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_user_xattrs(uapi16_file_object *object,
                                       const uapi16_xattr_t *xattrs,
                                       size_t n_xattrs);

/**
 * uapi16_file_object_add_user_xattr() adds the extended attribute `name` of
 * the user namespace with the `size` bytes at `value` as its value, or sets
 * the value if the object already has the attribute. `name` does not
 * include the "user." prefix. Afterwards the object states its extended
 * attributes.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is NULL or not UTF-8.
 * - EINVAL: `value` is NULL and `size` is not 0, or `size` is larger than
 *   PTRDIFF_MAX.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_user_xattr(uapi16_file_object *object,
                                      const char *name,
                                      const void *value,
                                      size_t size);

/**
 * uapi16_file_object_user_xattrs() stores the number of extended
 * attributes of the user namespace that the object states in `*ret_count`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object does not state the extended attributes.
 */
UAPI16_NODISCARD
int uapi16_file_object_user_xattrs(const uapi16_file_object *object,
                                   size_t *ret_count);

/**
 * uapi16_file_object_user_xattr() stores the extended attribute at `index`
 * in `*ret_user_xattr`, counting from 0 in the order of the names. The name
 * and the value belong to the object, and stay valid until its extended
 * attributes change or the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `index` is not smaller than the number that
 *   uapi16_file_object_user_xattrs() stores, or the object does not state
 *   the extended attributes.
 */
UAPI16_NODISCARD
int uapi16_file_object_user_xattr(const uapi16_file_object *object,
                                  size_t index,
                                  uapi16_xattr_t *ret_user_xattr);

/**
 * Summary: get and set the extension fields of a file object
 *
 * Page: These functions get and set the extension fields of a
 * uapi16_file_object(3), the fields that a vendor adds to it.
 *
 * uapi16_file_object_set_extensions() replaces the extension fields of the
 * object with the `n_extensions` fields at `extensions`. If `extensions` is
 * NULL or `n_extensions` is 0, the object has no extension fields
 * afterwards. The function checks each field as
 * uapi16_file_object_add_extension() checks its arguments. On failure, the
 * object is unchanged. `extensions` may point to names and values that the
 * object itself returned.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A field has a name or a value
 *   that uapi16_file_object_add_extension() refuses, or two fields have the
 *   same name.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_extensions(uapi16_file_object *object,
                                      const uapi16_extension_t *extensions,
                                      size_t n_extensions,
                                      uapi16_error **reterr_error);

/**
 * uapi16_file_object_add_extension() adds the extension field `name` with
 * the JSON text `value` as its value, or sets the value if the object
 * already has the field. The object keeps the value without the whitespace
 * between its tokens. The name of an extension field has the form
 * x<Vendor>Foobar: an x, an ASCII capital letter, and then any ASCII
 * characters. It contains no control character. The value is one JSON
 * value that a reader accepts, other than null. To remove a field, call
 * uapi16_file_object_set_extensions() without it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` or `value` is NULL.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is not the name of an
 *   extension field. uapi16_error_name_problem() returns
 *   UAPI16_NAME_PROBLEM_NOT_UTF8 for a name that is not UTF-8,
 *   UAPI16_NAME_PROBLEM_CONTROL_CHARACTER for a name of the form that
 *   contains a control character, and 0 for any other.
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `value` is the JSON literal
 *   null, or is not a single JSON value that a reader accepts.
 *   uapi16_error_manifest_problem() returns the rule that it breaks, and
 *   the message names the byte.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_extension(uapi16_file_object *object,
                                     const char *name,
                                     const char *value,
                                     uapi16_error **reterr_error);

/**
 * uapi16_file_object_extensions() stores the number of extension fields of
 * the object in `*ret_count`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_extensions(const uapi16_file_object *object,
                                  size_t *ret_count);

/**
 * uapi16_file_object_extension() stores the extension field at `index` in
 * `*ret_extension`, counting from 0 in the order of the names. The name
 * and the value belong to the object, and stay valid until its extension
 * fields change or the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `index` is not smaller than the number that
 *   uapi16_file_object_extensions() stores.
 */
UAPI16_NODISCARD
int uapi16_file_object_extension(const uapi16_file_object *object,
                                 size_t index,
                                 uapi16_extension_t *ret_extension);

/**
 * uapi16_file_object_extension_value() stores the value of the extension
 * field `name` in `*ret_value`. The value belongs to the object, and stays
 * valid until its extension fields change or the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is NULL or not UTF-8.
 * - ENODATA: The object has no extension field of that name.
 */
UAPI16_NODISCARD
int uapi16_file_object_extension_value(const uapi16_file_object *object,
                                       const char *name,
                                       const char **ret_value);

/**
 * Summary: get and set the read-only state, inode flags and DOS attributes
 * of a file object
 *
 * Page: These functions get and set the read-only state, the inode flags
 * and the DOS attributes of a uapi16_file_object(3).
 *
 * uapi16_file_object_set_read_only() sets whether the file is read-only,
 * to UAPI16_READ_ONLY_YES or UAPI16_READ_ONLY_NO.
 * UAPI16_READ_ONLY_UNSTATED removes the field. The field also sets the DOS
 * read-only attribute.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `read_only` is none of the values of uapi16_read_only_t.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_read_only(uapi16_file_object *object,
                                     uapi16_read_only_t read_only);

/**
 * uapi16_file_object_read_only() stores whether the file is read-only in
 * `*ret_read_only`: UAPI16_READ_ONLY_NO or UAPI16_READ_ONLY_YES.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object does not state whether the file is read-only.
 */
UAPI16_NODISCARD
int uapi16_file_object_read_only(const uapi16_file_object *object,
                                 uapi16_read_only_t *ret_read_only);

/**
 * uapi16_file_object_is_dos_read_only() returns whether the file gets the
 * read-only attribute on a file system with DOS attributes, such as FAT:
 * the read-only state of the object or, if the object has none, whether
 * its mode gives nobody write permission. An object with neither is not
 * read-only. The specification lets the mode stand in for the read-only
 * state only for the DOS attribute, and only if the manifest does not
 * record UAPI16_FEATURE_READ_ONLY. If it records it, an object without a
 * read-only state is not read-only, and a reader fills that in. The
 * read-only flag of a GPT partition, UAPI16_GPT_FLAG_READ_ONLY, follows
 * the read-only state alone.
 *
 * Return value: true if the file gets the read-only attribute, and false
 * otherwise, including when `object` is NULL.
 */
bool uapi16_file_object_is_dos_read_only(const uapi16_file_object *object);

/**
 * uapi16_file_object_set_inode_flags() sets the Linux inode flags, as the
 * FS_IOC_GETFLAGS ioctl(2) reports them, see FS_IOC_SETFLAGS(2const). The
 * bits in `flags.stated` are the flags that the object states, and the
 * bits in `flags.set` are those of them that are set. A manifest can
 * record FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NOCOW_FL and
 * FS_NODUMP_FL. The function ignores the bits of `flags.set` that are not
 * in `flags.stated`, and removes the flags that are not in `flags.stated`
 * from the object. So the caller sets in `flags.stated` only the flags
 * that it means to state.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `flags.stated` has a bit above bit 31 set.
 * - EOPNOTSUPP: `flags.stated` has a bit set that is none of the flags
 *   above.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_inode_flags(uapi16_file_object *object,
                                       uapi16_flags_t flags);

/**
 * uapi16_file_object_inode_flags() stores in `*ret_inode_flags` the Linux
 * inode flags that the object states, and those of them that are set. For
 * an object that states no flag, the function stores 0 in both.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_inode_flags(const uapi16_file_object *object,
                                   uapi16_flags_t *ret_inode_flags);

/**
 * uapi16_file_object_set_dos_attributes() sets the DOS attributes hidden,
 * system and archive, as the bits of a FAT directory entry: 0x02, 0x04 and
 * 0x20. The bits in `attributes.stated` are the attributes that the object
 * states, and the bits in `attributes.set` are those of them that are set.
 * The function ignores the bits of `attributes.set` that are not in
 * `attributes.stated`, and removes the attributes that are not in
 * `attributes.stated` from the object.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `attributes.stated` has the read-only bit 0x01, which
 *   uapi16_file_object_set_read_only() sets, 0x08 or 0x10, which mark a
 *   volume label and a directory and are not attributes, or a bit above
 *   0xff.
 * - EOPNOTSUPP: `attributes.stated` has a bit set that is none of the
 *   attributes above, such as 0x40 or 0x80.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_dos_attributes(uapi16_file_object *object,
                                          uapi16_flags_t attributes);

/**
 * uapi16_file_object_dos_attributes() stores in `*ret_dos_attributes` the
 * DOS attributes that the object states, and those of them that are set,
 * as the bits of a FAT directory entry. For an object that states none of
 * them, the function stores 0 in both.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_dos_attributes(const uapi16_file_object *object,
                                      uapi16_flags_t *ret_dos_attributes);

/**
 * uapi16_file_object_set_symlink_target() sets the target of a symbolic link
 * to the `size` bytes at `target`, which need not be UTF-8 and are not
 * null-terminated. The manifest carries the target itself: the object gets one
 * contents object with the bytes as its literal, in place of the ones it had,
 * and fills in the values that it implies, such as the size. If `target` is
 * NULL, the function removes the target and all contents objects, regardless
 * of `size`. An empty target is set with a `target` that is not NULL and a
 * `size` of 0. To carry the data of a regular file in the manifest, use a
 * contents object with a literal, see uapi16_contents_object_set_literal().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: The object is not a symbolic link.
 * - EINVAL: `size` is larger than PTRDIFF_MAX.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_symlink_target(uapi16_file_object *object,
                                          const void *target,
                                          size_t size);

/**
 * uapi16_file_object_symlink_target() stores a pointer to the target of a
 * symbolic link in `*ret_target`, and its size in `*ret_size`: the literal
 * of the first contents object that holds the whole target, without an
 * encoding. The target is not null-terminated.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object is not a symbolic link, or the manifest does not
 *   carry its target as one whole literal of the size of the object.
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
 * uapi16_file_object_next_source() returns the next source of the data of
 * `object`, in the order of the manifest. It stores in `*ret_source` the
 * first source at or after `*cursor` whose kind is in `accept`, sets its
 * `refused` field from the other bits of `accept`, and moves `*cursor`
 * past it. A caller starts with a cursor of 0. The cursor is not the index
 * of a source, which `uapi16_source_t.index` holds. Sources of other kinds
 * are skipped.
 *
 * `size` is sizeof(*ret_source) as compiled by the caller, as for
 * clone3(2) and openat2(2), so the struct needs no initializer. The
 * function writes the fields that fit and no more, clears the rest, and
 * sets the bits of `mask` only for the fields that fit.
 *
 * uapi16_file_object_next_source() does not check whether the object may
 * be used now. A caller checks that with
 * uapi16_file_object_check_validity().
 *
 * Return value: 1 if it stored a source, or 0 if there are no more
 * sources, in which case it stores nothing. On failure, it returns a
 * negative errno value.
 *
 * Errors:
 *
 * - EINVAL: `cursor` is NULL, or `size` is smaller than the first version
 *   of uapi16_source_t or larger than PTRDIFF_MAX.
 * - EOPNOTSUPP: `accept` contains a bit that this version of the library
 *   does not define.
 */
UAPI16_NODISCARD
int uapi16_file_object_next_source(const uapi16_file_object *object,
                                   uapi16_accept_flags_t accept,
                                   size_t *cursor,
                                   uapi16_source_t *ret_source,
                                   size_t size);

/**
 * uapi16_file_object_source_http_header() stores in `*ret_http_header` the
 * HTTP header field at `index`, counting from 0, of the source of `object`
 * whose `uapi16_source_t.index` is `source_index`. The strings belong to
 * the object, as those of a uapi16_source_t do, and the object overwrites
 * the value with zeros when it frees it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `source_index` is not the index of a source of the object, or
 *   `index` is not smaller than `uapi16_source_t.n_http_headers`.
 */
UAPI16_NODISCARD
int uapi16_file_object_source_http_header(const uapi16_file_object *object,
                                          size_t source_index,
                                          size_t index,
                                          uapi16_http_header_t *ret_http_header);

/**
 * uapi16_accept_from_encoding() stores in `*ret_accept` the bit of the
 * content coding `name`, ignoring the case of the name, as HTTP does. The
 * bit comes from the library that is loaded, which can know codings that
 * the program's uapi16.h does not name. A program can ask it for each
 * coding that it decodes.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is NULL or not UTF-8.
 * - ENODATA: The content coding has no bit. Only
 *   UAPI16_ACCEPT_ENCODING_OTHER accepts it.
 */
UAPI16_NODISCARD
int uapi16_accept_from_encoding(const char *name,
                                uapi16_accept_flags_t *ret_accept);

/**
 * uapi16_refused_name() returns the name of the refusal `refused`, such as
 * "unverifiable". The names never change. The string is a constant.
 *
 * Return value: the name, "none" for UAPI16_REFUSED_NONE, or "unknown" for
 * a value that this version of the library does not define. It never
 * returns NULL.
 */
const char *uapi16_refused_name(uapi16_refused_t refused);

/**
 * Summary: get and set the contents objects of a file object
 *
 * Page: These functions get and set the contents objects of a
 * uapi16_file_object(3), which describe where the data of the file is
 * stored, see uapi16_contents_object(3).
 *
 * uapi16_file_object_set_contents() replaces the contents objects of
 * `object` with the `n_contents` contents objects at `contents`, in their
 * order, and takes ownership of them: the file object frees them, and the
 * function sets each pointer at `contents` to NULL. If `contents` is NULL
 * or `n_contents` is 0, the function removes all contents objects, and a
 * regular file has its data in the file of its own name next to the
 * manifest again. On failure, nothing changes, and the caller keeps every
 * contents object. The values that a reader filled in from the old
 * contents objects are dropped, and the object fills in the values that
 * the new ones imply, as uapi16_file_object_add_contents_object() does.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: A pointer at `contents` is NULL, or two of them point to the
 *   same contents object.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_contents(uapi16_file_object *object,
                                    uapi16_contents_object **contents,
                                    size_t n_contents);

/**
 * uapi16_file_object_add_contents_object() adds the contents object
 * `*contents` after the contents objects of `object`, as one more place to
 * get the data of the file from, and takes ownership of it: the file
 * object frees it, and the function sets `*contents` to NULL. On failure,
 * nothing changes, and the caller keeps the contents object. The object
 * fills in the values that its contents objects imply, as a reader does,
 * such as the size of the data if a contents object gives the size of all
 * of it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `contents` or `*contents` is NULL.
 */
UAPI16_NODISCARD
int uapi16_file_object_add_contents_object(uapi16_file_object *object,
                                           uapi16_contents_object **contents);

/**
 * uapi16_file_object_contents() stores the number of contents objects of
 * the object in `*ret_count`. A regular file without any has its data in
 * the file of its own name next to the manifest.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_contents(const uapi16_file_object *object,
                                size_t *ret_count);

/**
 * uapi16_file_object_contents_object() stores the contents object at
 * `index` in `*ret_contents`, counting from 0 in their order. The contents
 * object belongs to the file object. The caller may read it with the
 * getters of uapi16_contents_object(3), but must not change or free it, or
 * pass it to uapi16_file_object_set_contents() or
 * uapi16_file_object_add_contents_object(). It stays valid until `object`
 * is freed, or until a function changes the contents objects of `object`:
 * uapi16_file_object_set_contents(),
 * uapi16_file_object_add_contents_object(),
 * uapi16_file_object_set_symlink_target(), uapi16_file_object_set_type(),
 * and uapi16_file_object_retain_features() if it removes the target of a
 * symbolic link. It also becomes invalid when a reader fills `object`
 * again.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `index` is not smaller than the number that
 *   uapi16_file_object_contents() stores.
 */
UAPI16_NODISCARD
int uapi16_file_object_contents_object(const uapi16_file_object *object,
                                       size_t index,
                                       const uapi16_contents_object **ret_contents);

/**
 * Summary: get and set the label, UUID and volume serial number of the
 * root's file system
 *
 * Page: These functions get and set the label, the UUID and the volume
 * serial number of the file system of the root, the
 * uapi16_file_object(3) with the empty name.
 *
 * uapi16_file_object_set_fs_label() sets the label of the file system to
 * `label`. If `label` is NULL, it removes the label. Only the root has a
 * label.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `label` is not UTF-8.
 */
UAPI16_NODISCARD int uapi16_file_object_set_fs_label(uapi16_file_object *object, const char *label);

/**
 * uapi16_file_object_fs_label() stores the label of the file system in
 * `*ret_fs_label`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no label.
 */
UAPI16_NODISCARD
int uapi16_file_object_fs_label(const uapi16_file_object *object,
                                const char **ret_fs_label);

/**
 * uapi16_file_object_set_fs_uuid() sets the UUID of the file system to the
 * UUID at `uuid`. If `uuid` is NULL, it removes the UUID. Only the root has
 * one.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_fs_uuid(uapi16_file_object *object,
                                   const uapi16_uuid_t *uuid);

/**
 * uapi16_file_object_fs_uuid() stores the UUID of the file system in
 * `*ret_fs_uuid`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no file system UUID.
 */
UAPI16_NODISCARD
int uapi16_file_object_fs_uuid(const uapi16_file_object *object,
                               uapi16_uuid_t *ret_fs_uuid);

/**
 * uapi16_file_object_set_fat_serial() sets the volume serial number of a
 * FAT or exFAT file system to the number at `serial`. If `serial` is NULL,
 * it removes the number. Only the root has one.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_fat_serial(uapi16_file_object *object,
                                      const uint32_t *serial);

/**
 * uapi16_file_object_fat_serial() stores the volume serial number of a FAT
 * or exFAT file system in `*ret_fat_serial`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no volume serial number.
 */
UAPI16_NODISCARD
int uapi16_file_object_fat_serial(const uapi16_file_object *object,
                                  uint32_t *ret_fat_serial);

/**
 * uapi16_fat_serial_from_uuid() stores in `*ret_fat_serial` the volume
 * serial number that the specification derives from the file system UUID
 * at `uuid`: its first four bytes, read as a big-endian number. A consumer
 * that creates a FAT or exFAT file system uses this number when the root
 * has a UUID but no volume serial number.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `uuid` is NULL.
 */
UAPI16_NODISCARD
int uapi16_fat_serial_from_uuid(const uapi16_uuid_t *uuid,
                                uint32_t *ret_fat_serial);

/**
 * Summary: get and set the GPT partition fields of a file object
 *
 * Page: These functions get and set the fields of a uapi16_file_object(3)
 * that describe a GPT partition: its label, UUID, type UUID and attribute
 * flags, and the disk UUID of the partition table.
 *
 * uapi16_file_object_set_gpt_label() sets the label of the partition to
 * `label`. If `label` is NULL, it removes the label. The empty string is a
 * label, which a writer writes as "gptLabel":"", and differs from no
 * label: a consumer that creates a partition without a label should label
 * it with the name of the file object, as the specification says. Only a
 * regular file has a label. A writer refuses a label of more than
 * UAPI16_GPT_LABEL_MAX UTF-16 code units, or with a control character.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `label` is not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_label(uapi16_file_object *object,
                                     const char *label);

/**
 * uapi16_file_object_gpt_label() stores the label of the partition in
 * `*ret_gpt_label`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no partition label.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_label(const uapi16_file_object *object,
                                 const char **ret_gpt_label);

/**
 * uapi16_file_object_set_gpt_uuid() sets the UUID of the partition to the
 * UUID at `uuid`. If `uuid` is NULL, it removes the UUID. Only a regular
 * file has one.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_uuid(uapi16_file_object *object,
                                    const uapi16_uuid_t *uuid);

/**
 * uapi16_file_object_gpt_uuid() stores the UUID of the partition in
 * `*ret_gpt_uuid`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no partition UUID.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_uuid(const uapi16_file_object *object,
                                uapi16_uuid_t *ret_gpt_uuid);

/**
 * uapi16_file_object_set_gpt_type_uuid() sets the type UUID of the
 * partition to the UUID at `type_uuid`. If `type_uuid` is NULL, it removes
 * the type UUID. Only a regular file has one.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_type_uuid(uapi16_file_object *object,
                                         const uapi16_uuid_t *type_uuid);

/**
 * uapi16_file_object_gpt_type_uuid() stores the type UUID of the partition
 * in `*ret_gpt_type_uuid`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no partition type UUID.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_type_uuid(const uapi16_file_object *object,
                                     uapi16_uuid_t *ret_gpt_type_uuid);

/**
 * uapi16_file_object_set_gpt_flags() sets the attribute flags of the
 * partition to the flags at `flags`: the whole 64-bit attribute field. If
 * `flags` is NULL, it removes the flags. Only a regular file has them. A
 * writer checks that they agree with the flags that
 * uapi16_file_object_set_gpt_named_flags() and
 * uapi16_file_object_set_read_only() set, each of which counts as cleared
 * if it is missing and the manifest records its feature. If the manifest
 * records UAPI16_FEATURE_GPT_FLAGS, a regular file without attribute flags
 * has UAPI16_GPT_FLAG_NO_AUTO and UAPI16_GPT_FLAG_GROW_FILE_SYSTEM set
 * where uapi16_file_object_set_gpt_named_flags() sets them,
 * UAPI16_GPT_FLAG_READ_ONLY set where the file is read-only, and no other
 * flag. A reader fills that in, and the flags it filled in stay as they
 * are when those three are set later. uapi16_file_object_retain_features()
 * takes them from those three as they are before it removes any of them.
 * A writer leaves out attribute flags that are just those.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_flags(uapi16_file_object *object,
                                     const uapi16_gpt_flags_t *flags);

/**
 * uapi16_file_object_gpt_flags() stores the attribute flags of the
 * partition in `*ret_gpt_flags`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no partition attribute flags.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_flags(const uapi16_file_object *object,
                                 uapi16_gpt_flags_t *ret_gpt_flags);

/**
 * uapi16_file_object_set_gpt_named_flags() sets the "no auto" and "grow
 * file system" flags of the partition, as their bits UAPI16_GPT_FLAG_NO_AUTO
 * and UAPI16_GPT_FLAG_GROW_FILE_SYSTEM. The bits in `flags.stated` are the
 * flags that the object states, and the bits in `flags.set` are those of
 * them that are set. The function removes the flags that are not in
 * `flags.stated`, and ignores the bits of `flags.set` that are not in
 * `flags.stated`, so `flags.set` can be the whole attribute field. Every
 * flag in `flags.stated` counts as stated, including one that a reader
 * filled in and that the caller passes back. So the caller sets in
 * `flags.stated` only the flags that it means to state. Only a regular
 * file has these flags.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `flags.stated` has UAPI16_GPT_FLAG_READ_ONLY, which
 *   uapi16_file_object_set_read_only() sets.
 * - EOPNOTSUPP: `flags.stated` has a bit set that is none of the flags
 *   above.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_named_flags(uapi16_file_object *object,
                                           uapi16_flags_t flags);

/**
 * uapi16_file_object_gpt_named_flags() stores in `*ret_gpt_named_flags`
 * which of the "no auto" and "grow file system" flags the object states,
 * and those of them that are set, as their bits. For an object that states
 * neither, the function stores 0 in both.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_named_flags(const uapi16_file_object *object,
                                       uapi16_flags_t *ret_gpt_named_flags);

/**
 * uapi16_file_object_set_gpt_disk_uuid() sets the disk UUID to the UUID at
 * `uuid`. This is the disk UUID of the GPT partition table whose
 * partitions the file objects describe. If `uuid` is NULL, the function
 * removes the disk UUID. Only the root has one.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_gpt_disk_uuid(uapi16_file_object *object,
                                         const uapi16_uuid_t *uuid);

/**
 * uapi16_file_object_gpt_disk_uuid() stores the disk UUID of the GPT
 * partition table in `*ret_gpt_disk_uuid`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no disk UUID.
 */
UAPI16_NODISCARD
int uapi16_file_object_gpt_disk_uuid(const uapi16_file_object *object,
                                     uapi16_uuid_t *ret_gpt_disk_uuid);

/**
 * Summary: get and set the features, the order and the completeness of a
 * manifest
 *
 * Page: These functions get and set the features that a manifest records,
 * the order of its file objects and which files of its tree it lists. The
 * root of the manifest, the uapi16_file_object(3) with the empty name,
 * holds them.
 *
 * uapi16_file_object_set_features() sets the features that the manifest
 * records to the `n_features` features at `features`, and no others. If
 * `features` is NULL or `n_features` is 0, the manifest records no
 * features. On failure, the object is unchanged. Only the root has
 * features. The setters accept them on any object, but a writer refuses
 * any object other than the root that has them. A root that lists no
 * features records the default ones. So setting the default features on
 * the root removes its list, and setting no features removes the list
 * from any other object. uapi16_writer_begin() writes the features
 * unchanged, and a manifest writer accepts a root with the features of its
 * options or with the default ones, see uapi16_manifest_writer_add_object().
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
int uapi16_file_object_set_features(uapi16_file_object *object,
                                    const uapi16_feature_t *features,
                                    size_t n_features);

/**
 * uapi16_file_object_add_feature() adds the feature `feature` to the
 * features that the manifest records. For a root that lists none, it adds
 * the feature to the default features, and for any other object to an
 * empty list.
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
int uapi16_file_object_add_feature(uapi16_file_object *object,
                                   uapi16_feature_t feature);

/**
 * uapi16_file_object_remove_feature() removes the feature `feature` from
 * the features that the manifest records. For a root that lists none, it
 * removes the feature from the default features. A feature that this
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
int uapi16_file_object_remove_feature(uapi16_file_object *object,
                                      uapi16_feature_t feature);

/**
 * uapi16_file_object_has_feature() returns whether the manifest records
 * the feature `feature`: whether the root lists it, or, for a root that
 * lists none, whether it is one of the default features, see
 * uapi16_feature_is_default(). Any other object records a feature only if
 * uapi16_file_object_set_features() or uapi16_file_object_add_feature()
 * gave it one, so a file object that uapi16_reader_next() reads has none.
 * To find out what a manifest records, call the function on the root of
 * the reader, see uapi16_reader_root().
 *
 * Return value: true if the manifest records the feature, and false
 * otherwise, including when `object` is NULL, or `feature` is
 * UAPI16_FEATURE_NONE or a feature that this version of the library does
 * not define.
 */
bool uapi16_file_object_has_feature(const uapi16_file_object *object, uapi16_feature_t feature);

/**
 * uapi16_file_object_set_order() sets the order of the file objects of the
 * manifest to `order`. UAPI16_ORDER_CODEPOINT is the only order.
 * UAPI16_ORDER_NONE removes it, for a manifest whose writer lists the file
 * objects in its own order. Only the root has an order. The setter accepts
 * it on any object, but a writer refuses any object other than the root
 * that has one. A new root declares the code point order, see
 * uapi16_file_object_new().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EOPNOTSUPP: `order` is an order that this version of the library does
 *   not define.
 */
UAPI16_NODISCARD int uapi16_file_object_set_order(uapi16_file_object *object, uapi16_order_t order);

/**
 * uapi16_file_object_order() stores the order of the file objects of the
 * manifest in `*ret_order`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object declares no order.
 */
UAPI16_NODISCARD
int uapi16_file_object_order(const uapi16_file_object *object,
                             uapi16_order_t *ret_order);

/**
 * uapi16_file_object_set_complete() sets the completeness of the manifest
 * to `complete`, see uapi16_complete_t. UAPI16_COMPLETE_YES removes the
 * field. Only the root has the field. The setter accepts it on any object,
 * but a writer refuses any object other than the root that has it.
 * uapi16_writer_begin() writes it unchanged, and a manifest writer declares
 * what its options say instead, see uapi16_manifest_options_set_complete().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EOPNOTSUPP: `complete` is a value that this version of the library
 *   does not define.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_complete(uapi16_file_object *object,
                                    uapi16_complete_t complete);

/**
 * uapi16_file_object_complete() stores the completeness of the manifest in
 * `*ret_complete`. For an object without the field, the function stores
 * UAPI16_COMPLETE_YES. A reader checks the file objects against what the
 * root declares, see uapi16_reader_next(). A consumer that builds a file
 * system from a manifest should refuse one that is not complete, as the
 * specification recommends, rather than make up the directories that the
 * manifest leaves out.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_complete(const uapi16_file_object *object,
                                uapi16_complete_t *ret_complete);

/**
 * uapi16_file_object_has_stated_feature() returns whether the object has a
 * field of the feature `feature`. A manifest that holds the object must
 * record each such feature. Values that a reader filled in do not count.
 *
 * Return value: true if the object has a field of the feature, and false
 * otherwise, including when `object` is NULL, or `feature` is
 * UAPI16_FEATURE_NONE or a feature that this version of the library does
 * not define.
 */
bool uapi16_file_object_has_stated_feature(const uapi16_file_object *object,
                                           uapi16_feature_t feature);

/**
 * uapi16_file_object_retain_features() removes the fields of every feature
 * that is not among the `n_features` features at `features`. A caller can
 * set everything that it knows about a file, and then keep only what its
 * manifest records. If `features` is NULL or `n_features` is 0, the
 * function keeps no fields of any feature. The list can contain a feature
 * that this version of the library does not define, since the object has
 * no fields of it. The name, the type and the fields that belong to no
 * feature stay. Without UAPI16_FEATURE_SYMLINK, the target of a symbolic
 * link is removed. The contents objects of a regular file belong to no
 * feature, and stay. Attribute flags of a partition that a reader filled
 * in take the flags that the read-only state and the "no auto" and "grow
 * file system" flags give before the function removes any of them, and
 * count as stated from then on where one that it removes is set, so that
 * the partition keeps that flag. On failure, the object is unchanged.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: The list contains UAPI16_FEATURE_NONE or a number above
 *   INT_MAX.
 */
UAPI16_NODISCARD
int uapi16_file_object_retain_features(uapi16_file_object *object,
                                       const uapi16_feature_t *features,
                                       size_t n_features);

/**
 * uapi16_file_object_set_valid_since_usec() sets the start of the window
 * of validity to `usec` microseconds since the Epoch: the time from which
 * the file may be used. 0 removes it. Any object can have a start, an end
 * and a validity, the root as well, whose window of validity applies to
 * the whole manifest. What an object inherits from the directories that it
 * is in and from the root counts only in
 * uapi16_file_object_check_validity().
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_valid_since_usec(uapi16_file_object *object,
                                            uint64_t usec);

/**
 * uapi16_file_object_valid_since_usec() stores the start of the window of
 * validity in `*ret_valid_since_usec`, from the object's own field. For an
 * object without the field, the function stores 0. To find out whether
 * the object may be used, call uapi16_file_object_check_validity(): the
 * windows of the directories that the object is in and of the root, and
 * their revocations, are in none of the object's own fields.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_valid_since_usec(const uapi16_file_object *object,
                                        uint64_t *ret_valid_since_usec);

/**
 * uapi16_file_object_set_valid_until_usec() sets the end of the window of
 * validity to `usec` microseconds since the Epoch: the time from which the
 * file must no longer be used. UAPI16_TIME_NONE removes it. Unlike for the
 * start, 0 is a valid end.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_valid_until_usec(uapi16_file_object *object,
                                            uint64_t usec);

/**
 * uapi16_file_object_valid_until_usec() stores the end of the window of
 * validity in `*ret_valid_until_usec`, from the object's own field.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no end of validity.
 */
UAPI16_NODISCARD
int uapi16_file_object_valid_until_usec(const uapi16_file_object *object,
                                        uint64_t *ret_valid_until_usec);

/**
 * uapi16_file_object_set_validity() sets the validity of the file to
 * UAPI16_VALIDITY_REVOKED, or removes it with UAPI16_VALIDITY_GOOD.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EOPNOTSUPP: `validity` is a state that this version of the library
 *   does not define.
 */
UAPI16_NODISCARD
int uapi16_file_object_set_validity(uapi16_file_object *object,
                                    uapi16_validity_t validity);

/**
 * uapi16_file_object_validity() stores the validity of the file in
 * `*ret_validity`, from the object's own field. For an object without the
 * field, the function stores UAPI16_VALIDITY_GOOD.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_file_object_validity(const uapi16_file_object *object,
                                uapi16_validity_t *ret_validity);

/**
 * Summary: get, set and check the validity of a file object
 *
 * Page: These functions get, set and check the validity of a
 * uapi16_file_object(3): the window of time in which the file may be used,
 * and whether it is revoked.
 *
 * uapi16_file_object_check_validity() checks that the object may be used
 * at the time `now_usec`, in microseconds since the Epoch: the object is
 * not revoked, the time is inside its window of validity, and it is inside
 * the windows of the directories that the object is in and of the root,
 * none of which is revoked. The specification says: "If a directory file
 * object is invalidated via these two settings, then all file objects
 * within it are invalidated implicitly too." and "If a directory file
 * object is revoked, then all file objects within it are revoked
 * implicitly too." A revocation takes precedence over the windows. A
 * reader records the inherited windows and revocations in each object that
 * it returns. An object created with uapi16_file_object_new() inherits
 * none, and neither does one that uapi16_file_object_set_name() moves to
 * another directory.
 *
 * In a manifest that is not complete and declares no order, a file object
 * below a directory that the manifest lists, but not among the file
 * objects that follow it right away, does not inherit the window or the
 * revocation of that directory, see uapi16_reader_next(). A caller that
 * relies on the windows or the revocations of directories must refuse
 * such a manifest if its root declares no order.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EKEYREVOKED (UAPI16_ERROR_REVOKED): The object, a directory that it is
 *   in, or the root is revoked. The message names that directory, or the
 *   manifest if it is the root.
 * - EKEYEXPIRED (UAPI16_ERROR_NOT_YET_VALID): `now_usec` is before the
 *   start of the window of the object, of a directory that it is in, or of
 *   the root. The message names that directory, or the manifest if it is
 *   the root's window.
 * - EKEYEXPIRED (UAPI16_ERROR_EXPIRED): `now_usec` is at or after the end
 *   of the window of the object, of a directory that it is in, or of the
 *   root. The message names that directory, or the manifest if it is the
 *   root's window.
 */
UAPI16_NODISCARD
int uapi16_file_object_check_validity(const uapi16_file_object *object,
                                      uint64_t now_usec,
                                      uapi16_error **reterr_error);

/**
 * uapi16_contents_object_new() creates a contents object that names no
 * place and has no other fields, and stores it in `*ret_contents`. The
 * data is then in the file of the file object's own name next to the
 * manifest, from its start, without an encoding.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_contents_object_new(uapi16_contents_object **ret_contents);

/**
 * uapi16_contents_object_free() frees `contents`. `contents` may be NULL.
 * A contents object that uapi16_file_object_contents_object() returned
 * belongs to its file object, and must not be freed with
 * uapi16_contents_object_free().
 *
 * Return value: NULL.
 */
uapi16_contents_object *uapi16_contents_object_free(uapi16_contents_object *contents);

/**
 * uapi16_contents_object_set_file() sets the place of the data to the file
 * `file` next to the manifest. `file` is a path relative to the directory
 * of the manifest, and follows the rules for the name of a file object:
 * UTF-8 of 1 to UAPI16_NAME_MAX bytes without control characters and
 * Unicode noncharacters, and components separated by single slashes, none
 * of them empty, "." or "..". So it cannot lead out of that directory. Its
 * first component can be "Uapi16Manifest" or start with "Uapi16Manifest.",
 * which no name of a file object can: such a file belongs to the manifest,
 * and can hold the data of file objects. If `file` is NULL, the object
 * names no place, and the data is in the file of the file object's own
 * name.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `file` is not a path that a
 *   contents object can name. uapi16_error_name_problem() returns the
 *   reason.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_file(uapi16_contents_object *contents,
                                    const char *file,
                                    uapi16_error **reterr_error);

/**
 * uapi16_contents_object_file() stores in `*ret_file` the path of the file
 * next to the manifest that holds the data.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object names no file.
 */
UAPI16_NODISCARD
int uapi16_contents_object_file(const uapi16_contents_object *contents,
                                const char **ret_file);

/**
 * uapi16_contents_object_set_url() sets the place of the data to the URL
 * `url`. The specification has only http and https URLs, but a writer
 * accepts any absolute URI, as a reader does. A consumer refuses what it
 * cannot fetch, see uapi16_file_object_next_source(). If `url` is NULL,
 * the object names no place, as with a NULL `file`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `url` is not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_url(uapi16_contents_object *contents,
                                   const char *url);

/**
 * uapi16_contents_object_url() stores in `*ret_url` the URL of the data.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object names no URL.
 */
UAPI16_NODISCARD
int uapi16_contents_object_url(const uapi16_contents_object *contents,
                               const char **ret_url);

/**
 * uapi16_contents_object_set_literal() sets the data to the `size` bytes
 * at `data`, which the manifest carries itself as a literal. The bytes
 * need not be UTF-8, and are not null-terminated. If `data` is NULL, the
 * object names no place, as with a NULL `file`, regardless of `size`. An
 * empty literal is set with a `data` pointer that is not NULL and a `size`
 * of 0.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `size` is larger than PTRDIFF_MAX.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_literal(uapi16_contents_object *contents,
                                       const void *data,
                                       size_t size);

/**
 * uapi16_contents_object_literal() stores a pointer to the data that the
 * manifest carries itself in `*ret_literal`, and its size in `*ret_size`.
 * The bytes are not null-terminated.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object names no literal.
 */
UAPI16_NODISCARD
int uapi16_contents_object_literal(const uapi16_contents_object *contents,
                                   const void **ret_literal,
                                   size_t *ret_size);

/**
 * uapi16_contents_object_set_encoding() sets the encoding of the stored
 * data to `encoding`, an HTTP content coding such as "gzip". A writer
 * accepts any nonempty lowercase name. Like a reader, it also accepts
 * "identity", which stands for no encoding, but a consumer refuses it. If
 * `encoding` is NULL, the function removes the encoding, and the data is
 * stored unencoded.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `encoding` is not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_encoding(uapi16_contents_object *contents,
                                        const char *encoding);

/**
 * uapi16_contents_object_encoding() stores in `*ret_encoding` the encoding
 * of the stored data.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The data is stored without an encoding.
 */
UAPI16_NODISCARD
int uapi16_contents_object_encoding(const uapi16_contents_object *contents,
                                    const char **ret_encoding);

/**
 * uapi16_contents_object_set_encoded_size() sets the size of the stored
 * data to `size` bytes. UAPI16_SIZE_NONE removes the size.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_encoded_size(uapi16_contents_object *contents,
                                            uint64_t size);

/**
 * uapi16_contents_object_encoded_size() stores in `*ret_encoded_size` the
 * size of the stored data, in bytes.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no encoded size.
 */
UAPI16_NODISCARD
int uapi16_contents_object_encoded_size(const uapi16_contents_object *contents,
                                        uint64_t *ret_encoded_size);

/**
 * uapi16_contents_object_set_encoded_sha256() sets the SHA-256 hash of the
 * stored data to the hash at `sha256`. If `sha256` is NULL, it removes the
 * hash.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_encoded_sha256(uapi16_contents_object *contents,
                                              const uapi16_sha256_digest_t *sha256);

/**
 * uapi16_contents_object_encoded_sha256() stores in `*ret_encoded_sha256`
 * the SHA-256 hash of the stored data.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no encoded hash.
 */
UAPI16_NODISCARD
int uapi16_contents_object_encoded_sha256(const uapi16_contents_object *contents,
                                          uapi16_sha256_digest_t *ret_encoded_sha256);

/**
 * uapi16_contents_object_set_original_size() sets the size of all of the
 * decoded data to `size` bytes. The data of the file object can be a part
 * of it. UAPI16_SIZE_NONE removes the size.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_original_size(uapi16_contents_object *contents,
                                             uint64_t size);

/**
 * uapi16_contents_object_original_size() stores in `*ret_original_size`
 * the size of all of the decoded data, in bytes.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no original size.
 */
UAPI16_NODISCARD
int uapi16_contents_object_original_size(const uapi16_contents_object *contents,
                                         uint64_t *ret_original_size);

/**
 * uapi16_contents_object_set_original_sha256() sets the SHA-256 hash of
 * all of the decoded data to the hash at `sha256`. If `sha256` is NULL, it
 * removes the hash.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_original_sha256(uapi16_contents_object *contents,
                                               const uapi16_sha256_digest_t *sha256);

/**
 * uapi16_contents_object_original_sha256() stores in
 * `*ret_original_sha256` the SHA-256 hash of all of the decoded data.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - ENODATA: The object has no original hash.
 */
UAPI16_NODISCARD
int uapi16_contents_object_original_sha256(const uapi16_contents_object *contents,
                                           uapi16_sha256_digest_t *ret_original_sha256);

/**
 * uapi16_contents_object_set_offset() sets the offset of the data of the
 * file object within the decoded data to `offset`. 0 is the start, which
 * is also where the data starts in an object without an offset. So 0
 * removes the offset, and a writer then writes none.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_offset(uapi16_contents_object *contents,
                                      uint64_t offset);

/**
 * uapi16_contents_object_offset() stores in `*ret_offset` the offset of
 * the data of the file object within the decoded data. For an object
 * without an offset, the function stores 0.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_offset(const uapi16_contents_object *contents,
                                  uint64_t *ret_offset);

/**
 * uapi16_contents_object_set_http_headers() replaces the header fields of
 * the HTTP requests for the data with the `n_headers` fields at `headers`,
 * in their order. If `headers` is NULL or `n_headers` is 0, the function
 * removes all header fields, and the requests have none. The function
 * checks each field as uapi16_contents_object_add_http_header() checks its
 * arguments. On failure, the object is unchanged. `headers` may point to
 * names and values that the object itself returned.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: A field has a name or a value that is NULL or not UTF-8.
 * - EINVAL: Two fields have the same name, ignoring case.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_http_headers(uapi16_contents_object *contents,
                                            const uapi16_http_header_t *headers,
                                            size_t n_headers);

/**
 * uapi16_contents_object_add_http_header() adds the header field `name`
 * with the value `value` to the HTTP requests for the data at the URL. If
 * the object already has a field of that name, ignoring case, the function
 * sets the name of that field to `name` and its value to `value`. A writer
 * accepts header fields only with a URL, and only names that HTTP allows
 * and values without a line break. It writes them in the order of their
 * names, so a reader returns them in that order.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` or `value` is NULL or not UTF-8.
 */
UAPI16_NODISCARD
int uapi16_contents_object_add_http_header(uapi16_contents_object *contents,
                                           const char *name,
                                           const char *value);

/**
 * uapi16_contents_object_http_headers() stores in `*ret_count` the number
 * of header fields that the object has for the HTTP requests for the data.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_http_headers(const uapi16_contents_object *contents,
                                        size_t *ret_count);

/**
 * uapi16_contents_object_http_header() stores in `*ret_http_header` the
 * header field at `index`, counting from 0 in their order. The strings
 * belong to the object, and stay valid until its header fields change or
 * the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `index` is not smaller than the number that
 *   uapi16_contents_object_http_headers() stores.
 */
UAPI16_NODISCARD
int uapi16_contents_object_http_header(const uapi16_contents_object *contents,
                                       size_t index,
                                       uapi16_http_header_t *ret_http_header);

/**
 * uapi16_contents_object_set_extensions() replaces the extension fields of
 * the contents object with the `n_extensions` fields at `extensions`, as
 * uapi16_file_object_set_extensions() does for a file object.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A field has a name or a value
 *   that uapi16_contents_object_add_extension() refuses, or two fields have
 *   the same name.
 */
UAPI16_NODISCARD
int uapi16_contents_object_set_extensions(uapi16_contents_object *contents,
                                          const uapi16_extension_t *extensions,
                                          size_t n_extensions,
                                          uapi16_error **reterr_error);

/**
 * uapi16_contents_object_add_extension() adds the extension field `name`
 * with the JSON text `value` as its value, or sets the value if the object
 * already has the field, as uapi16_file_object_add_extension() does for a
 * file object.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` or `value` is NULL,
 *   `name` is not the name of an extension field, or `value` is not a JSON
 *   value that a reader accepts, see uapi16_file_object_add_extension().
 */
UAPI16_NODISCARD
int uapi16_contents_object_add_extension(uapi16_contents_object *contents,
                                         const char *name,
                                         const char *value,
                                         uapi16_error **reterr_error);

/**
 * uapi16_contents_object_extensions() stores in `*ret_count` the number of
 * extension fields of the object.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_contents_object_extensions(const uapi16_contents_object *contents,
                                      size_t *ret_count);

/**
 * uapi16_contents_object_extension() stores in `*ret_extension` the
 * extension field at `index`, counting from 0 in the order of the names.
 * The name and the value belong to the object, and stay valid until its
 * extension fields change or the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `index` is not smaller than the number that
 *   uapi16_contents_object_extensions() stores.
 */
UAPI16_NODISCARD
int uapi16_contents_object_extension(const uapi16_contents_object *contents,
                                     size_t index,
                                     uapi16_extension_t *ret_extension);

/**
 * uapi16_contents_object_extension_value() stores in `*ret_value` the value
 * of the extension field `name`. The value belongs to the object, and
 * stays valid until its extension fields change or the object is freed.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `name` is NULL or not UTF-8.
 * - ENODATA: The object has no extension field of that name.
 */
UAPI16_NODISCARD
int uapi16_contents_object_extension_value(const uapi16_contents_object *contents,
                                           const char *name,
                                           const char **ret_value);

/**
 * uapi16_sha256_context_new() creates a context that has received no data
 * yet, and stores it in `*ret_sha256`.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD int uapi16_sha256_context_new(uapi16_sha256_context **ret_sha256);

/**
 * uapi16_sha256_context_update() adds the `size` bytes at `data` to the
 * data whose hash the context computes. `data` may be NULL if `size` is 0.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `data` is NULL and `size` is not 0, or `size` is larger than
 *   PTRDIFF_MAX.
 * - ESTALE: The context is finished.
 */
UAPI16_NODISCARD
int uapi16_sha256_context_update(uapi16_sha256_context *sha256,
                                 const void *data,
                                 size_t size);

/**
 * uapi16_sha256_context_finish() finishes the computation, and stores the
 * hash of all the data in `*ret_digest`. A later call to
 * uapi16_sha256_context_finish() stores the same hash, and a later call to
 * uapi16_sha256_context_update() fails with ESTALE.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 */
UAPI16_NODISCARD
int uapi16_sha256_context_finish(uapi16_sha256_context *sha256,
                                 uapi16_sha256_digest_t *ret_digest);

/**
 * uapi16_sha256_context_free() frees `sha256`. `sha256` may be NULL.
 *
 * Return value: NULL.
 */
uapi16_sha256_context *uapi16_sha256_context_free(uapi16_sha256_context *sha256);

/**
 * Summary: compare names in code point order
 *
 * uapi16_name_compare() compares the names `name` and `other` in the order
 * in which a manifest in code point order lists its file objects:
 * component by component, each by its bytes, so that the name of a
 * directory comes right before the names below it. This is not the order
 * of strcmp(3): "a/x" comes before "a-b". NULL is the empty name, which
 * comes first. A string that is not UTF-8 is not a name, and compares as
 * if each invalid sequence were the replacement character U+FFFD.
 *
 * Return value: UAPI16_NAME_BEFORE if `name` comes before `other`,
 * UAPI16_NAME_SAME if they are the same, and UAPI16_NAME_AFTER if `name`
 * comes after `other`, as an int. A comparison function of qsort(3) can
 * return it unchanged.
 */
UAPI16_NODISCARD int uapi16_name_compare(const char *name, const char *other);

/**
 * Summary: convert features to and from their names
 *
 * Page: These functions convert features to and from their names, and list
 * the features that the loaded library knows.
 *
 * uapi16_feature_name() returns the name that the specification gives the
 * feature `feature`, such as "user-xattr" for
 * UAPI16_FEATURE_USER_XATTR. The string is a constant of the library.
 *
 * Return value: the name, or NULL for a number that is not a feature of
 * this version of the library.
 */
const char *uapi16_feature_name(uapi16_feature_t feature);

/**
 * uapi16_feature_from_name() returns the feature with the name `name`, as
 * the specification spells it. For a name that only a later version of
 * the library knows, it returns UAPI16_FEATURE_NONE. A function given
 * UAPI16_FEATURE_NONE fails with EINVAL. A caller that looks features up
 * by name should check for UAPI16_FEATURE_NONE, which means that the
 * loaded library does not know the name.
 *
 * Return value: the feature, or UAPI16_FEATURE_NONE for a name that no
 * feature of this version of the library has, or for NULL.
 */
uapi16_feature_t uapi16_feature_from_name(const char *name);

/**
 * uapi16_feature_next() returns the feature after `after` among those of
 * the library that is loaded, in the order of their numbers.
 * With UAPI16_FEATURE_NONE as `after`, it returns the first one. So a loop
 * that starts with UAPI16_FEATURE_NONE and ends when uapi16_feature_next()
 * returns UAPI16_FEATURE_NONE again visits each feature of the library
 * once. A later uapi16.h can name more features than the loaded library
 * knows.
 *
 * Return value: the next feature, or UAPI16_FEATURE_NONE after the last
 * one or after a number that is not a feature of this version of the
 * library.
 */
uapi16_feature_t uapi16_feature_next(uapi16_feature_t after);

/**
 * uapi16_feature_is_default() returns whether the feature `feature` is one
 * of the default features: those that a manifest records if its root lists
 * none, and those of new options and of a new root, see
 * uapi16_manifest_options_new() and uapi16_file_object_new().
 *
 * Return value: true for a default feature, and false otherwise, including
 * for UAPI16_FEATURE_NONE and for a number that is not a feature of this
 * version of the library.
 */
bool uapi16_feature_is_default(uapi16_feature_t feature);

/**
 * uapi16_manifest_problem_name() returns the name of the rule `problem` of
 * the specification, such as "noTrailer" for
 * UAPI16_MANIFEST_PROBLEM_NO_TRAILER. The names never change, see
 * uapi16_manifest_problem_t. The string is a constant of the library.
 *
 * Return value: the name, or NULL for a number that is not a rule of this
 * version of the library, such as 0, which uapi16_error_manifest_problem()
 * returns for an error that is not about a rule.
 */
const char *uapi16_manifest_problem_name(uapi16_manifest_problem_t problem);

/**
 * uapi16_error_kind() returns the kind of the error, see
 * uapi16_error_kind_t.
 *
 * Return value: the kind, or 0 if `error` is NULL.
 */
uapi16_error_kind_t uapi16_error_kind(const uapi16_error *error);

/**
 * uapi16_error_errno() returns the errno of `error`, as a positive number.
 * The function that failed returned it negated.
 *
 * Return value: the errno, or 0 if `error` is NULL.
 */
UAPI16_NODISCARD int uapi16_error_errno(const uapi16_error *error);

/**
 * uapi16_error_path() returns the name of the file that `error` is about,
 * as in the manifest. The name of the root is the empty string. For a name
 * that a manifest cannot hold, it is the name of the directory that the
 * file is in, see uapi16_error_raw_name().
 *
 * Return value: the name, or NULL if the error is not about a file, or if
 * `error` is NULL.
 */
const char *uapi16_error_path(const uapi16_error *error);

/**
 * uapi16_error_hardlink_path() returns, for an error of the kind
 * UAPI16_ERROR_HARDLINK_MISMATCH, the other name of the inode, with which
 * the file of uapi16_error_path() was compared.
 *
 * Return value: the name, or NULL for an error of another kind, or if
 * `error` is NULL.
 */
const char *uapi16_error_hardlink_path(const uapi16_error *error);

/**
 * uapi16_error_feature() returns the feature that `error` is about: for
 * UAPI16_ERROR_FEATURE_UNAVAILABLE the feature that cannot be read, and
 * for options that record a partition feature, that feature.
 *
 * Return value: the feature, or UAPI16_FEATURE_NONE if the error is not
 * about a feature, or if `error` is NULL.
 */
uapi16_feature_t uapi16_error_feature(const uapi16_error *error);

/**
 * uapi16_error_raw_name() returns, for an error of the kind
 * UAPI16_ERROR_UNWRITABLE_NAME, the name of the file as its directory lists
 * it: one component. The bytes need not be UTF-8, and are not
 * null-terminated. The function stores their number in `*ret_size`, unless
 * `ret_size` is NULL.
 *
 * Return value: a pointer to the bytes, or NULL for an error of another
 * kind, or if `error` is NULL. `*ret_size` is 0 in that case.
 */
const void *uapi16_error_raw_name(const uapi16_error *error, size_t *ret_size);

/**
 * uapi16_error_name_problem() returns the naming rule that a name breaks,
 * for these errors:
 *
 * - UAPI16_ERROR_UNWRITABLE_NAME, for the name of uapi16_error_raw_name().
 * - UAPI16_ERROR_MANIFEST with UAPI16_MANIFEST_PROBLEM_INVALID_NAME, for
 *   the name of the record.
 * - UAPI16_ERROR_MANIFEST with UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS
 *   about the field "file", for the file that a contents object names.
 * - UAPI16_ERROR_INVALID_ARGUMENT, for a name or a path that a function
 *   was given and refused. For the name of an extension field, it is
 *   UAPI16_NAME_PROBLEM_NOT_UTF8 for a name that is not UTF-8,
 *   UAPI16_NAME_PROBLEM_CONTROL_CHARACTER for a name of the form that
 *   contains a control character, and 0 for any other, see
 *   uapi16_file_object_add_extension().
 *
 * Return value: the rule, or 0 for any other error, or if `error` is
 * NULL.
 */
uapi16_name_problem_t uapi16_error_name_problem(const uapi16_error *error);

/**
 * uapi16_error_manifest_problem() returns the rule of the specification
 * that a manifest or a file object breaks, for an error of the kind
 * UAPI16_ERROR_MANIFEST or UAPI16_ERROR_TOO_LARGE. For
 * UAPI16_ERROR_INVALID_ARGUMENT, it returns the rule that the value of an
 * extension field breaks, which a setter refused, see
 * uapi16_file_object_add_extension(). uapi16_manifest_problem_name()
 * returns the name of the rule.
 *
 * Return value: the rule, or 0 for any other error, or if `error` is
 * NULL.
 */
uapi16_manifest_problem_t uapi16_error_manifest_problem(const uapi16_error *error);

/**
 * uapi16_error_field() returns the name of the field that `error` is
 * about, as the specification spells it, such as "mode" or "inodeToken".
 *
 * Return value: the name, or NULL if the error is not about a field, or if
 * `error` is NULL.
 */
const char *uapi16_error_field(const uapi16_error *error);

/**
 * uapi16_error_record_number() stores in `*ret_record_number` the number
 * of the record that `error` is about, counting from 0 for the record of
 * the root. For a reader, it is the record that failed. For a
 * uapi16_writer, it is the number that the refused record would have had.
 * The same holds for a manifest writer, which writes its records when it
 * finishes: for a signature object that
 * uapi16_manifest_writer_add_signature() refuses, and for a file object
 * that one of the finish functions refuses when it writes it.
 *
 * Return value: 0 on success, or a negative errno value on failure.
 *
 * Errors:
 *
 * - EINVAL: `error` or `ret_record_number` is NULL.
 * - ENODATA: The error is not about a record, such as an error of
 *   uapi16_manifest_writer_add_object() or of
 *   uapi16_manifest_writer_add_tree().
 */
UAPI16_NODISCARD
int uapi16_error_record_number(const uapi16_error *error,
                               uint64_t *ret_record_number);

/**
 * uapi16_error_message() returns the human-readable message of `error`. An
 * error about a record of a manifest names the record first, as
 * uapi16_error_record_number() returns it, and the name of the file if it
 * has one, with control characters escaped, such as \n and \u{1b}:
 * "manifest record 5 (EFI/BOOT): ...", and "manifest record 0: ..." for
 * the root. An error that the C API itself creates states what is wrong
 * with the call: an argument that it does not accept, a name that it
 * refuses and why, a negative file descriptor, an object of the parent
 * process, or an object that accepts no further calls.
 *
 * Return value: the message, which is NULL only if `error` is NULL.
 */
const char *uapi16_error_message(const uapi16_error *error);

/**
 * uapi16_error_free() frees `error`. `error` may be NULL.
 *
 * Return value: NULL.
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
